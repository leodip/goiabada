// Package userclaims owns the one conversion from a stored user row to the OIDC claims a client
// reads: the profile, email, address and phone block, and the group, attribute and role blocks,
// together with the rule for which group, attribute and role rows a scope reads
// (LoadGroupsAttributesAndRoles).
//
// Both /userinfo and issuance build their claims here, so the two cannot drift apart, and building
// the address claim is not on record.User, which is a persistence record with no business
// constructing an OIDC claim (#387 decision 5). LoadGroupsAttributesAndRoles shares its scope tests
// with AddGroupClaims, AddAttributeClaims and AddRoleClaims so the read half and the write half of
// the rule cannot disagree (#912 decision 1, #1119 decision 6): groups reads memberships;
// attributes reads memberships, the groups' attributes and the user's attributes; roles reads
// memberships, direct user roles, the groups' roles, those role rows and visibility links for
// restricted roles; membership is read once when several of those scopes appear, and a scope with
// none of them reads none.
//
// The two things each caller chooses are inputs here, not merges. Each is observable on the wire,
// so the mapper reads neither from anywhere else, and tests pin both (#387 decision 6):
//
//   - the two base URLs the profile and picture claims are built from, which the caller supplies:
//     /userinfo the ones its handler is constructed with, issuance the ones injected into
//     TokenIssuer, all from the loaded configuration. The mapper reads no configuration of its
//     own. That is Mapper.BaseURL, the auth server's, which serves the picture, and
//     Mapper.BaseURL, which serves both the picture claim and (when Settings.AccountHubEnabled is
//     true) the profile claim (#1277).
//   - which of a group's, attribute's or role's two include flags decides. /userinfo reads
//     IncludeInIDToken at every filter site; issuance reads IncludeInAccessToken in the access
//     token and IncludeInIDToken in the ID token. That is Mapper.Inclusion.
//
// updated_at is not an input: every site writes it under the profile scope alone, which is the
// scope OIDC Core 5.4 lists it under and the scope this repository's documentation assigns it to,
// so a grant of "openid email" carries no updated_at in either token or at /userinfo (#422).
//
// Staying with the caller: every gate above these ones -- the openid requirement and the
// per-client IncludeOpenIDConnectClaimsInAccessToken / InIdToken settings issuance applies, and
// /userinfo's decision to answer at all -- together with iss, aud, exp, nonce and everything else
// a token carries that is not read off the user row.
//
// The name claim is written by core/personname, which also names the user in the emails the auth
// server sends and in the admin console, so the three read the same (#662 decision 2). The
// birthdate claim's YYYY-MM-DD format has no reader but the claim, so it is written here, as the
// claim construction it is (#424).
//
// Nothing here takes an http.ResponseWriter, a *http.Request, template data or a status code, and
// nothing here imports a handler package.
package userclaims

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/personname"
)

// Database is what claim loading and construction need: the profile-picture check and the batched
// loads behind the groups, attributes and roles claims.
//
// Declared here rather than taken whole, following #386: the consumer names the methods it calls.
// Both callers already hold a port carrying these methods and hand it on unchanged, so neither
// changes which database it reads.
type Database interface {
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
	GroupsLoadAttributes(ctx context.Context, tx *sql.Tx, groups []record.Group) error
	UserHasProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	UserLoadAttributes(ctx context.Context, tx *sql.Tx, user *record.User) error
	UserLoadGroups(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// Role is one role a user holds (directly or through a group), together with the client ids
// allowed to see its identifier when Role.VisibleToAllClients is false.
type Role struct {
	Role             record.Role
	VisibleClientIDs []int64
}

// LoadGroupsAttributesAndRoles loads the group memberships, group attributes, user attributes and
// user/group roles (with restricted-role client visibility) that the given scopes can return, on
// tx (nil when the caller runs in no transaction).
//
// The rule shares its scope tests with AddGroupClaims, AddAttributeClaims and AddRoleClaims so the
// read half and the write half cannot disagree (#912 decision 1, #1119 decision 6):
//   - groups reads the user's group memberships;
//   - attributes reads the user's group memberships, those groups' attributes and the user's own
//     attributes, because the attributes claim merges the user's attributes with every group's;
//   - roles reads the user's group memberships, direct user roles, those groups' roles, the
//     deduplicated role rows and, for roles not visible to all clients, their visible client links;
//   - membership is read once when several of these scopes appear together;
//   - a scope with none of the three reads none of them.
func LoadGroupsAttributesAndRoles(ctx context.Context, db Database, tx *sql.Tx, user *record.User, scopes []string) ([]Role, error) {
	wantGroups := hasGroupsScope(scopes)
	wantAttributes := hasAttributesScope(scopes)
	wantRoles := hasRolesScope(scopes)
	if !wantGroups && !wantAttributes && !wantRoles {
		return nil, nil
	}

	if err := db.UserLoadGroups(ctx, tx, user); err != nil {
		return nil, err
	}

	if wantAttributes {
		if err := db.GroupsLoadAttributes(ctx, tx, user.Groups); err != nil {
			return nil, err
		}
		if err := db.UserLoadAttributes(ctx, tx, user); err != nil {
			return nil, err
		}
	}

	if !wantRoles {
		return nil, nil
	}

	userRoles, err := db.GetUserRolesByUserID(ctx, tx, user.ID)
	if err != nil {
		return nil, err
	}

	var groupRoles []record.GroupRole
	if len(user.Groups) > 0 {
		groupIDs := make([]int64, 0, len(user.Groups))
		for _, g := range user.Groups {
			groupIDs = append(groupIDs, g.ID)
		}
		groupRoles, err = db.GetGroupRolesByGroupIDs(ctx, tx, groupIDs)
		if err != nil {
			return nil, err
		}
	}

	seenRoleIDs := make(map[int64]struct{}, len(userRoles)+len(groupRoles))
	roleIDs := make([]int64, 0, len(userRoles)+len(groupRoles))
	for _, ur := range userRoles {
		if _, exists := seenRoleIDs[ur.RoleID]; !exists {
			seenRoleIDs[ur.RoleID] = struct{}{}
			roleIDs = append(roleIDs, ur.RoleID)
		}
	}
	for _, gr := range groupRoles {
		if _, exists := seenRoleIDs[gr.RoleID]; !exists {
			seenRoleIDs[gr.RoleID] = struct{}{}
			roleIDs = append(roleIDs, gr.RoleID)
		}
	}

	if len(roleIDs) == 0 {
		return nil, nil
	}

	roles, err := db.GetRolesByIDs(ctx, tx, roleIDs)
	if err != nil {
		return nil, err
	}

	var restrictedRoleIDs []int64
	for _, role := range roles {
		if !role.VisibleToAllClients {
			restrictedRoleIDs = append(restrictedRoleIDs, role.ID)
		}
	}

	visibleByRoleID := make(map[int64][]int64, len(restrictedRoleIDs))
	if len(restrictedRoleIDs) > 0 {
		links, err := db.GetRoleVisibleClientsByRoleIDs(ctx, tx, restrictedRoleIDs)
		if err != nil {
			return nil, err
		}
		for _, link := range links {
			visibleByRoleID[link.RoleID] = append(visibleByRoleID[link.RoleID], link.ClientID)
		}
	}

	loaded := make([]Role, len(roles))
	for i, role := range roles {
		loaded[i] = Role{
			Role:             role,
			VisibleClientIDs: visibleByRoleID[role.ID],
		}
	}
	return loaded, nil
}

func hasGroupsScope(scopes []string) bool {
	return slices.Contains(scopes, "groups")
}

func hasAttributesScope(scopes []string) bool {
	return slices.Contains(scopes, "attributes")
}

func hasRolesScope(scopes []string) bool {
	return slices.Contains(scopes, "roles")
}

// Inclusion names which of the two include flags a group, attribute or role is filtered by. The zero
// value is the ID token's flag, which is what /userinfo and the ID token both read; only the
// access token sets the other.
type Inclusion int

const (
	// InclusionIDToken filters on include_in_id_token.
	InclusionIDToken Inclusion = iota
	// InclusionAccessToken filters on include_in_access_token.
	InclusionAccessToken
)

func (i Inclusion) includesGroup(group record.Group) bool {
	if i == InclusionAccessToken {
		return group.IncludeInAccessToken
	}
	return group.IncludeInIDToken
}

func (i Inclusion) includesUserAttribute(attribute record.UserAttribute) bool {
	if i == InclusionAccessToken {
		return attribute.IncludeInAccessToken
	}
	return attribute.IncludeInIDToken
}

func (i Inclusion) includesGroupAttribute(attribute record.GroupAttribute) bool {
	if i == InclusionAccessToken {
		return attribute.IncludeInAccessToken
	}
	return attribute.IncludeInIDToken
}

func (i Inclusion) includesRole(role record.Role) bool {
	if i == InclusionAccessToken {
		return role.IncludeInAccessToken
	}
	return role.IncludeInIDToken
}

// Mapper writes OIDC claims from a stored user row. Its fields are the port and the two
// divergences, so a call site reads as a statement of which of the two conversions it wants.
type Mapper struct {
	// Database backs the picture claim and is only reached under the profile scope.
	Database Database
	// BaseURL is the auth server's public URL, which the picture claim and (when the Account Hub
	// is enabled) the profile claim are built from (#1277).
	BaseURL string
	// Settings holds the live deployment settings. When Settings != nil &&
	// Settings.AccountHubEnabled, the profile claim is set to BaseURL + "/account/profile";
	// otherwise the profile claim is omitted (OIDC Core §5.1, #1277).
	Settings *record.Settings
	// Inclusion filters groups, attributes and roles. The zero value is the ID token's flag.
	Inclusion Inclusion
}

// AddOpenIDConnectClaims writes the profile, email, address and phone claims the given scopes ask
// for. updated_at rides inside the profile arm with the rest of the claims OIDC Core 5.4 lists
// under that scope, which is also what this repository's own documentation has always said
// (site/src/content/docs/concepts/scopes.mdx and reference/endpoints/userinfo.mdx).
//
// A failed picture lookup is not an error here and never has been: the claim is omitted and the
// rest of the response stands, because a user who cannot be told whether they have a picture still
// has a name and an email.
//
// tx is the transaction the caller runs in, nil for one that runs in none, and the picture lookup
// is made on it. That is not a nicety: this method swallows a failed lookup, so a caller that holds
// a transaction and reads on nil gets no error for it. sqlitedb has one connection, the read waits
// for the connection the caller's transaction is holding until the context expires, and the
// picture claim is silently dropped (#437). /userinfo runs in no transaction and passes nil.
func (m Mapper) AddOpenIDConnectClaims(ctx context.Context, tx *sql.Tx, claims jwt.MapClaims, user *record.User, scopes []string) {

	if slices.Contains(scopes, "profile") {
		claims["updated_at"] = user.UpdatedAt.Time.UTC().Unix()
		addClaimIfNotEmpty(claims, "name", personname.FullName(user.GivenName, user.MiddleName, user.FamilyName))
		addClaimIfNotEmpty(claims, "given_name", user.GivenName)
		addClaimIfNotEmpty(claims, "middle_name", user.MiddleName)
		addClaimIfNotEmpty(claims, "family_name", user.FamilyName)
		addClaimIfNotEmpty(claims, "nickname", user.Nickname)
		addClaimIfNotEmpty(claims, "preferred_username", user.Username)
		addClaimIfNotEmpty(claims, "profile", m.Settings.AccountURL(m.BaseURL, "/account/profile"))
		addClaimIfNotEmpty(claims, "website", user.Website)
		addClaimIfNotEmpty(claims, "gender", user.Gender)
		if user.BirthDate.Valid {
			claims["birthdate"] = user.BirthDate.Time.Format("2006-01-02")
		}
		addClaimIfNotEmpty(claims, "zoneinfo", user.ZoneInfo)
		addClaimIfNotEmpty(claims, "locale", user.Locale)

		hasPicture, err := m.Database.UserHasProfilePicture(ctx, tx, user.ID)
		if err == nil && hasPicture {
			claims["picture"] = fmt.Sprintf("%v/userinfo/picture/%v", m.BaseURL, user.Subject)
		}
	}

	if slices.Contains(scopes, "email") && user.Email != "" {
		addClaimIfNotEmpty(claims, "email", user.Email)
		claims["email_verified"] = user.EmailVerified
	}

	if slices.Contains(scopes, "address") && hasAddress(user) {
		claims["address"] = addressClaim(user)
	}

	if slices.Contains(scopes, "phone") {
		addClaimIfNotEmpty(claims, "phone_number", phoneNumberClaim(user))
		claims["phone_number_verified"] = user.PhoneNumberVerified
	}
}

// AddGroupClaims writes the groups claim when the scopes ask for it and at least one of the user's
// groups carries this mapper's include flag. An empty result writes no claim rather than an empty
// array, which is what both callers did before this package.
func (m Mapper) AddGroupClaims(claims jwt.MapClaims, user *record.User, scopes []string) {
	if !hasGroupsScope(scopes) {
		return
	}

	groups := []string{}
	for _, group := range user.Groups {
		if m.Inclusion.includesGroup(group) {
			groups = append(groups, group.GroupIdentifier)
		}
	}
	if len(groups) > 0 {
		claims["groups"] = groups
	}
}

// AddAttributeClaims writes the attributes claim from the user's own attributes and then from the
// attributes of every group the user belongs to, each filtered by this mapper's include flag. The
// group pass runs second and therefore wins a key collision, as it did at both sites before.
func (m Mapper) AddAttributeClaims(claims jwt.MapClaims, user *record.User, scopes []string) {
	if !hasAttributesScope(scopes) {
		return
	}

	attributes := map[string]string{}
	for _, attribute := range user.Attributes {
		if m.Inclusion.includesUserAttribute(attribute) {
			attributes[attribute.Key] = attribute.Value
		}
	}

	for _, group := range user.Groups {
		for _, attribute := range group.Attributes {
			if m.Inclusion.includesGroupAttribute(attribute) {
				attributes[attribute.Key] = attribute.Value
			}
		}
	}
	if len(attributes) > 0 {
		claims["attributes"] = attributes
	}
}

// AddRoleClaims writes the roles claim when the scopes ask for it and at least one role qualifies
// for this mapper's token switch and clientID (#1119 decisions 3 and 4). Unknown client identity
// (clientID <= 0) never grants access to a restricted role. Matching identifiers are deduplicated
// case-sensitively, sorted predictably, and omitted entirely when empty.
func (m Mapper) AddRoleClaims(claims jwt.MapClaims, roles []Role, clientID int64, scopes []string) {
	if !hasRolesScope(scopes) {
		return
	}

	seen := make(map[string]struct{}, len(roles))
	names := make([]string, 0, len(roles))
	for _, entry := range roles {
		if !m.Inclusion.includesRole(entry.Role) {
			continue
		}
		if !entry.Role.VisibleToAllClients {
			if clientID <= 0 || !slices.Contains(entry.VisibleClientIDs, clientID) {
				continue
			}
		}
		ident := entry.Role.RoleIdentifier
		if ident == "" {
			continue
		}
		if _, dup := seen[ident]; dup {
			continue
		}
		seen[ident] = struct{}{}
		names = append(names, ident)
	}
	if len(names) > 0 {
		slices.Sort(names)
		claims["roles"] = names
	}
}

// addClaimIfNotEmpty writes a claim only when its value is more than whitespace, so an unset
// column is absent from the response rather than present and empty. The value is written as it is
// read, not trimmed: trimming is the test for emptiness, never an edit of what is stored.
func addClaimIfNotEmpty(claims jwt.MapClaims, claimName string, claimValue string) {
	if len(strings.TrimSpace(claimValue)) > 0 {
		claims[claimName] = claimValue
	}
}

// phoneNumberClaim builds the phone_number claim in strict E.164: the stored calling code followed
// by the stored number with its spaces and hyphens removed, so Portugal and "912 345 678" is
// "+351912345678" (#563 decision 4). OIDC Core 1.0 section 5.1 recommends E.164 for the claim and
// requires it when phone_number_verified is true.
//
// A number stored with no calling code is a save from before v0.7, which kept the whole number,
// "+" and code included, in the one column. One that starts with "+" is sent with its separators
// removed; any other carries no country anyone can tell, so it is not sent at all, rather than
// sent as a national number no client could dial (#563 decision 5). The empty string it returns
// then is what keeps the claim out.
//
// Either way the assembled value is sent only when it is E.164, which allows at most 15 digits,
// the calling code's included. A save bounds the number typed and not the code before it, so it
// accepts a Portuguese "9123 4567 89123", which with "+351" makes 16; and a pre-v0.7 row may hold
// anything after its "+". Neither is truncated or reshaped into something the user never entered:
// it is not sent, as a number of no known country is not.
func phoneNumberClaim(user *record.User) string {
	number := strings.NewReplacer(" ", "", "-", "").Replace(user.PhoneNumber)
	if number == "" {
		return ""
	}
	candidate := ""
	if callingCode := strings.TrimSpace(user.PhoneNumberCountryCallingCode); callingCode != "" {
		candidate = callingCode + number
	} else if strings.HasPrefix(number, "+") {
		candidate = number
	}
	if !e164Shape.MatchString(candidate) {
		return ""
	}
	return candidate
}

// e164Shape is an international number as E.164 writes it: a "+", then a calling code, which
// never starts with 0, and the rest of the number, 15 digits at most in all.
var e164Shape = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)

// hasAddress reports whether any of the six address columns holds more than whitespace. It was
// record.User.HasAddress until #387: it exists to gate the address claim and has no other caller.
func hasAddress(user *record.User) bool {
	return len(strings.TrimSpace(user.AddressLine1)) > 0 ||
		len(strings.TrimSpace(user.AddressLine2)) > 0 ||
		len(strings.TrimSpace(user.AddressLocality)) > 0 ||
		len(strings.TrimSpace(user.AddressRegion)) > 0 ||
		len(strings.TrimSpace(user.AddressPostalCode)) > 0 ||
		len(strings.TrimSpace(user.AddressCountry)) > 0
}

// addressClaim builds the OIDC address claim, a JSON object of the members OIDC Core 1.0 5.1.1
// defines. It was record.User.GetAddressClaim until #387.
//
// Two shapes are kept verbatim rather than tidied, because both are observable by a client that
// stores what it is given. street_address joins the two address lines with CRLF whether or not the
// second one is set, so a user with one line has a trailing CRLF in that member; and formatted is
// written only when the country is set, so an address without one carries the members but no
// formatted rendering of them.
func addressClaim(user *record.User) map[string]string {
	claim := make(map[string]string)

	formatted := ""
	streetAddress := fmt.Sprintf("%v\r\n%v", user.AddressLine1, user.AddressLine2)
	if len(strings.TrimSpace(streetAddress)) > 0 {
		claim["street_address"] = streetAddress
		formatted += streetAddress + "\r\n"
	}

	if len(strings.TrimSpace(user.AddressLocality)) > 0 {
		claim["locality"] = user.AddressLocality
		formatted += user.AddressLocality + "\r\n"
	}

	if len(strings.TrimSpace(user.AddressRegion)) > 0 {
		claim["region"] = user.AddressRegion
		formatted += user.AddressRegion + "\r\n"
	}

	if len(strings.TrimSpace(user.AddressPostalCode)) > 0 {
		claim["postal_code"] = user.AddressPostalCode
		formatted += user.AddressPostalCode + "\r\n"
	}

	if len(strings.TrimSpace(user.AddressCountry)) > 0 {
		claim["country"] = user.AddressCountry
		formatted += user.AddressCountry + "\r\n"
	}

	if len(strings.TrimSpace(user.AddressCountry)) > 0 {
		claim["formatted"] = strings.TrimSpace(formatted)
	}

	return claim
}
