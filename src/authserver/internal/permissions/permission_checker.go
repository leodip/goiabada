// Package permissions decides what a resource:permission scope means and who holds it: ResolveScope
// turns a scope into the permission row it names, and Checker answers whether a user holds a
// permission scope (directly, through a role, or through a group), one scope at a time or over a
// whole requested scope string, from GetUserPermissionScopes alone. The protocol validators and
// the authorization handlers ask it; none of them resolves a scope or walks a user's grants on its
// own (#425, #1116).
package permissions

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// ScopeOutcome is what resolving a single resource:permission scope against the database can
// conclude. Every value other than ScopeOK is a rejection the caller words itself: the validator
// call sites answer the same conclusion with deliberately different text, so returning an error
// here would either flatten that wording or force the resolver to know which site called it (#124).
type ScopeOutcome int

const (
	ScopeOK ScopeOutcome = iota
	ScopeMalformed
	ScopeResourceUnknown
	ScopePermissionUnknown
)

// ScopeResolution carries the split parts back to the caller as well as the outcome, because every
// rejection message quotes the resource identifier, the permission identifier, or both, and
// re-splitting the scope at the call site is how the two copies drift apart.
type ScopeResolution struct {
	Outcome              ScopeOutcome
	ResourceIdentifier   string             // parts[0], empty when Outcome is ScopeMalformed
	PermissionIdentifier string             // parts[1], empty when Outcome is ScopeMalformed
	Permission           *record.Permission // the resolved row, set only when Outcome is ScopeOK
}

// ScopeResolverDatabase is what resolving one `resource:permission` scope needs: the resource, and
// the permissions declared on it.
//
// Its own narrow port because the protocol validators call ResolveScope and embed it in ports of
// their own, while Checker reads GetUserPermissionScopes alone (#386 decision 3, #1116 decision 7).
type ScopeResolverDatabase interface {
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
}

// IsResourceScope reports whether a scope has the resource:permission shape, which is exactly one
// ':'. It says nothing about whether the resource or the permission exists; ResolveScope answers
// that. It is the one statement of the shape: ResolveScope answers anything else as ScopeMalformed,
// and the refresh arm uses it to tell a stored value this server does not issue from a resource
// scope it must re-check (#425).
func IsResourceScope(scope string) bool {
	return strings.Count(scope, ":") == 1
}

// ResolveScope resolves one resource:permission scope against the database: split on ':', look the
// resource up, look the permission up on that resource. It is the one copy of that sequence: the
// three protocol validators each carried their own until #124, and this package carried a fourth
// until #425, whose unknown-resource and unknown-permission branches returned a nil err by accident
// rather than by rule. Only a resolved row answers the #104 question, which compares permission ids
// rather than bare identifiers. Keep it that way: a caller that re-resolves the permission itself is
// free to compare the identifier again and re-open #104.
//
// A returned error is a genuine database failure and nothing else; it is propagated unwrapped,
// since every caller hands it to a 500. A rejection is an Outcome, never an error.
//
// It lives here rather than beside the validators because what a scope names is this package's
// rule, and protocolvalidation already depends on this package's checker; moving it the other way
// would put a domain rule under a protocol validator (#425 decision 9).
func ResolveScope(ctx context.Context, db ScopeResolverDatabase, scopeStr string) (ScopeResolution, error) {
	if !IsResourceScope(scopeStr) {
		return ScopeResolution{Outcome: ScopeMalformed}, nil
	}
	parts := strings.Split(scopeStr, ":")

	resolution := ScopeResolution{
		ResourceIdentifier:   parts[0],
		PermissionIdentifier: parts[1],
	}

	res, err := db.GetResourceByResourceIdentifier(ctx, nil, resolution.ResourceIdentifier)
	if err != nil {
		return ScopeResolution{}, err
	}
	if res == nil {
		resolution.Outcome = ScopeResourceUnknown
		return resolution, nil
	}

	permissions, err := db.GetPermissionsByResourceID(ctx, nil, res.ID)
	if err != nil {
		return ScopeResolution{}, err
	}

	// Resolve the requested permission ON THIS RESOURCE. permissions is already narrowed to
	// resolution.ResourceIdentifier by the query above, and (permission_identifier, resource_id) is
	// unique on every supported engine via idx_permission_identifier_resource, so at most one row
	// here can match.
	for i := range permissions {
		if permissions[i].PermissionIdentifier == resolution.PermissionIdentifier {
			resolution.Outcome = ScopeOK
			resolution.Permission = &permissions[i]
			return resolution, nil
		}
	}

	resolution.Outcome = ScopePermissionUnknown
	return resolution, nil
}

// permissionCheckerDatabase is what Checker needs: the single reader that returns every
// resource:permission scope a user holds across direct grants, direct roles, groups' own
// permissions and groups' roles (#1116 decision 7).
type permissionCheckerDatabase interface {
	GetUserPermissionScopes(ctx context.Context, tx *sql.Tx, userID int64) ([]string, error)
}

type Checker struct {
	database permissionCheckerDatabase
}

func NewChecker(database permissionCheckerDatabase) *Checker {
	return &Checker{
		database: database,
	}
}

func (pc *Checker) UserHasScopePermission(ctx context.Context, userID int64, scope string) (bool, error) {
	if !IsResourceScope(scope) {
		return false, errs.New("invalid scope format: " + scope + ". expected format: resource_identifier:permission_identifier")
	}

	heldScopes, err := pc.database.GetUserPermissionScopes(ctx, nil, userID)
	if err != nil {
		return false, err
	}

	return slices.Contains(heldScopes, scope), nil
}

// FilterOutScopesWhereUserIsNotAuthorized keeps the claim scopes, offline_access and every
// resource scope the user holds, and strips the rest.
//
// Every non-claim, non-offline_access element is checked with IsResourceScope before the database
// is touched, so a malformed element is an error with no read at all. When at least one resource
// scope is present, GetUserPermissionScopes is read once and each resource scope is checked
// against that set without resolving scopes: a scope in the held set exists, and one outside it is
// not held, whether it names nothing or the user lacks it (#425, #1116 decision 7).
func (pc *Checker) FilterOutScopesWhereUserIsNotAuthorized(ctx context.Context, scope string, user *record.User) (string, error) {
	if user == nil {
		return "", errs.New("user is nil")
	}

	scopes := strings.Split(scope, " ")
	hasResourceScope := false
	for _, scopeStr := range scopes {
		if scopeStr == "" || oidc.IsClaimScope(scopeStr) || oidc.IsOfflineAccessScope(scopeStr) {
			continue
		}
		if !IsResourceScope(scopeStr) {
			return "", errs.New("invalid scope format: " + scopeStr)
		}
		hasResourceScope = true
	}

	var held map[string]struct{}
	if hasResourceScope {
		heldScopes, err := pc.database.GetUserPermissionScopes(ctx, nil, user.ID)
		if err != nil {
			return "", err
		}
		held = make(map[string]struct{}, len(heldScopes))
		for _, s := range heldScopes {
			held[s] = struct{}{}
		}
	}

	var kept []string
	for _, scopeStr := range scopes {
		if scopeStr == "" {
			continue
		}
		if oidc.IsClaimScope(scopeStr) || oidc.IsOfflineAccessScope(scopeStr) {
			kept = append(kept, scopeStr)
			continue
		}
		if _, ok := held[scopeStr]; ok {
			kept = append(kept, scopeStr)
		}
	}

	return strings.Join(kept, " "), nil
}
