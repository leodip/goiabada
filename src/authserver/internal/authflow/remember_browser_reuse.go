package authflow

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
)

// rememberedBrowserLookupDatabase is the narrow read-only database port used to look up a
// presented remembered-browser entry by its secret digest during SSO step-up routing.
type rememberedBrowserLookupDatabase interface {
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
}

// evaluateRememberedBrowserReuseReadOnly evaluates whether a canonical remembered-browser marked
// optional session satisfies #1168's PurposeReuse policy and #1169's active matching entry checks
// read-only (taking no locks and writing nothing) for step-up routing at /auth/level1completed and
// prompt=none (#1172 decision 6).
//
// Lookup errors are logged redacted (no secret, digest, or management ID) and fail closed to false
// so interactive SSO routes to ordinary level 2 and prompt=none answers interaction_required
// ("Higher authentication level required").
func evaluateRememberedBrowserReuseReadOnly(ctx context.Context, db rememberedBrowserLookupDatabase,
	policy rememberbrowser.SignInPolicy, settings *record.Settings, client *record.Client,
	authContext *ceremony.AuthContext, user *record.User, session *record.UserSession,
	presentedSecret rememberedbrowser.Secret, hasCookie bool, now time.Time) bool {

	if !policy.Enabled() || !hasCookie || presentedSecret.IsZero() ||
		settings == nil || client == nil || authContext == nil || user == nil || session == nil {
		return false
	}
	if !session.RememberedBrowserManagementID.Valid ||
		!record.IsCanonicalRememberedBrowserManagementID(session.RememberedBrowserManagementID.String) {
		return false
	}

	preDecision := policy.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeReuse,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		Session:          session,
		OTPSetupRequired: authContext.OTPKeyURL != "",
		Entry: rememberbrowser.EntryEvidence{
			Present:               true,
			Valid:                 true,
			UserID:                user.ID,
			MatchesSessionBinding: true,
		},
	})
	if !preDecision.Allowed {
		return false
	}

	rbPolicy := rememberedbrowser.Policy{
		Enabled:      settings.RememberBrowserEnabled,
		LifetimeDays: settings.RememberBrowserLifetimeDays,
	}
	if rbPolicy.Validate() != nil {
		return false
	}

	row, err := db.GetRememberedBrowserBySecretHash(ctx, nil, presentedSecret.Digest())
	if err != nil {
		slog.WarnContext(ctx, "unable to look up remembered-browser entry for optional reuse, requiring second factor",
			"user_id", user.ID, "error", err)
		return false
	}
	if row == nil || row.UserID != user.ID || row.ManagementID != session.RememberedBrowserManagementID.String {
		return false
	}
	if _, active := rememberedbrowser.EvaluateEntryActive(row, user, rbPolicy, now.UTC().Truncate(time.Microsecond)); !active {
		return false
	}

	finalDecision := policy.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeReuse,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		Session:          session,
		OTPSetupRequired: authContext.OTPKeyURL != "",
		Entry: rememberbrowser.EntryEvidence{
			Present:               true,
			Valid:                 true,
			UserID:                row.UserID,
			MatchesSessionBinding: row.ManagementID == session.RememberedBrowserManagementID.String,
		},
	})
	return finalDecision.Allowed
}
