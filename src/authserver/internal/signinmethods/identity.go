package signinmethods

import (
	"context"
	"database/sql"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// NormalizeSignInIdentifier normalizes a user-supplied sign-in identifier (email on the password
// form, username on the password grant) by trimming surrounding whitespace and folding to lower
// case. Both password lookup paths, rate-limit account keys and sign-in audit digests share this
// rule so bucket keys, database lookups and email_digest records agree on the same account
// (#219, #522 decision 10, #1109 decision 8).
func NormalizeSignInIdentifier(identifier string) string {
	return strings.ToLower(strings.TrimSpace(identifier))
}

// AccountLookupDatabase is the narrow read the email-backed sign-in resolver makes.
// data.Database satisfies it.
type AccountLookupDatabase interface {
	GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error)
}

// AccountResolver resolves a user-supplied sign-in identifier to the stored account.
// Today only email addresses are resolved (#1109 decision 8); usernames belong to #674.
// Address-specific registration, recovery, verification and mail delivery stay outside this
// resolver and look up addresses directly.
type AccountResolver struct {
	database AccountLookupDatabase
}

// NewEmailAccountResolver builds the email-backed sign-in account resolver over database.
func NewEmailAccountResolver(database AccountLookupDatabase) *AccountResolver {
	return &AccountResolver{database: database}
}

// Resolve normalizes identifier with NormalizeSignInIdentifier and resolves the matching account
// by email, returning (nil, nil) when no account matches.
func (r *AccountResolver) Resolve(ctx context.Context, identifier string) (*record.User, error) {
	return r.database.GetUserByEmail(ctx, nil, NormalizeSignInIdentifier(identifier))
}

// AccountLabel returns the human-readable account label shown when enrolling an authenticator.
// Today every account is labeled by its saved email address (#1109 decision 8); usernames belong
// to #674.
func AccountLabel(user *record.User) string {
	if user == nil {
		return ""
	}
	return user.Email
}
