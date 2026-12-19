package signinmethods

import (
	"context"
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/identity"
)

// NormalizeSignInIdentifier keeps lookup, the visible attempt budget and audit digests aligned.
func NormalizeSignInIdentifier(identifier string) string {
	return strings.ToLower(strings.TrimSpace(identifier))
}

type AccountLookupDatabase interface {
	GetUserByEmail(context.Context, *sql.Tx, string) (*record.User, error)
	GetUserByUsername(context.Context, *sql.Tx, string) (*record.User, error)
}

// Resolve chooses one namespace. Check the original spelling before folding so
// a non-ASCII input cannot become an accepted username through lowercasing.
func Resolve(ctx context.Context, db AccountLookupDatabase, policy identity.Policy, identifier string) (*record.User, error) {
	if !policy.Valid() {
		return nil, errs.New("invalid sign-in identifier settings")
	}
	if policy.UsesUsername(identifier) {
		if !identity.ValidUsername(strings.TrimSpace(identifier)) {
			return nil, nil
		}
		return db.GetUserByUsername(ctx, nil, NormalizeSignInIdentifier(identifier))
	}
	return db.GetUserByEmail(ctx, nil, NormalizeSignInIdentifier(identifier))
}

// SubjectLimit reserves the account's shared attempt budget for the duration of a credential check.
type SubjectLimit func(context.Context, string) (bool, error)

type AccountResolver struct {
	database AccountLookupDatabase
	Limit    SubjectLimit
}

func NewAccountResolver(database AccountLookupDatabase) *AccountResolver {
	return &AccountResolver{database: database}
}

// ResolveCredential hides a shared refusal behind the missing-account path.
// The caller still performs one dummy comparison and charges the submitted name.
func (r *AccountResolver) ResolveCredential(ctx context.Context, policy identity.Policy, identifier string) (*record.User, error) {
	user, err := Resolve(ctx, r.database, policy, identifier)
	if err != nil || user == nil || policy.Mode != identity.Mixed {
		return user, err
	}
	if r.Limit == nil || user.Subject == "" {
		return nil, errs.New("missing shared credential limit or subject")
	}
	ok, err := r.Limit(ctx, user.Subject)
	if err != nil || !ok {
		return nil, err
	}
	return user, nil
}

func AccountLabel(settings *record.Settings, user *record.User) string {
	if user == nil {
		return ""
	}
	return settings.Identity().Label(user.Email, user.Username, user.Subject)
}
