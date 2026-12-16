package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/clientauth"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
)

// respondAuthorizationCode redeems a validated code (RFC 6749 section 4.1.3) and answers with its
// tokens. A code whose claim was lost or whose account was revoked before the first refresh token
// committed is answered as the validator answers an invalid code; a disabled account also writes
// audit.EventUserDisabled once, matching a validation-time refusal (#77, #129, #1220).
func (tr tokenResponder) respondAuthorizationCode(w http.ResponseWriter, r *http.Request,
	settings *record.Settings, clientID string, grant *protocolvalidation.AuthorizationCodeGrant, dpopThumbprint string) {

	tokenResponse, err := tr.issuer.IssueAuthorizationCodeGrant(r.Context(), settings, grant.Code, dpopThumbprint)
	if errors.Is(err, issuance.ErrAuthorizationCodeUserDisabled) {
		slog.WarnContext(r.Context(), "authorization code grant refused: user disabled before issuance",
			"code_id", grant.Code.ID, "user_id", grant.Code.UserID, "client_id", grant.Code.ClientID)
		tr.auditLogger.Log(r.Context(), audit.EventUserDisabled, map[string]interface{}{
			"client_identifier": clientID,
			"user_id":           grant.Code.UserID,
		})
		tr.refuse(w, r, oidc.GrantTypeAuthorizationCode, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			"Code is invalid.", http.StatusBadRequest))
		return
	}
	if errors.Is(err, issuance.ErrAuthorizationCodeStale) {
		slog.WarnContext(r.Context(), "authorization code grant refused: authentication revoked before issuance",
			"code_id", grant.Code.ID, "user_id", grant.Code.UserID, "client_id", grant.Code.ClientID)
		tr.refuse(w, r, oidc.GrantTypeAuthorizationCode, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			"Code is invalid.", http.StatusBadRequest))
		return
	}
	if errors.Is(err, issuance.ErrCodeNotClaimed) {
		tr.refuse(w, r, oidc.GrantTypeAuthorizationCode, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			"Code is invalid.", http.StatusBadRequest))
		return
	}
	if err != nil {
		tr.refuse(w, r, oidc.GrantTypeAuthorizationCode, err)
		return
	}

	if grant.AdminConsoleSecretSlot != clientauth.SecretSlotNone && grant.AdminConsoleSecretRotationID > 0 && hasAdminConsoleSignInScope(grant.Code.Scope) {
		recorded, err := tr.database.RecordAdminConsoleSecretRotationUsage(r.Context(), nil, grant.AdminConsoleSecretRotationID,
			grant.AdminConsoleSecretSlot == clientauth.SecretSlotStaged, true, time.Now().UTC())
		if err != nil {
			slog.WarnContext(r.Context(), "unable to record admin console client secret rotation sign-in", "error", err)
		} else if !recorded {
			slog.InfoContext(r.Context(), "admin console client secret rotation ended before sign-in verification was recorded",
				"rotation_id", grant.AdminConsoleSecretRotationID)
		}
	}

	tr.auditLogger.Log(r.Context(), audit.EventTokenIssuedAuthorizationCodeResponse, map[string]interface{}{
		"code_id":   grant.Code.ID,
		"user_id":   grant.Code.UserID,
		"client_id": grant.Code.ClientID,
	})

	tr.writeTokenResponse(w, r, oidc.GrantTypeAuthorizationCode, tokenResponse)
}

// hasAdminConsoleSignInScope reports whether scope carries an administrative user scope (such as
// authserver:manage), distinguishing a fresh administrator sign-in to the admin console from a
// regular user's /account sign-in (#1033).
func hasAdminConsoleSignInScope(scope string) bool {
	browserSessionsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.BrowserSessionsPermissionIdentifier
	for _, s := range strings.Fields(scope) {
		if s == browserSessionsScope {
			continue
		}
		if permissions.IsAdministrativeScope(s) {
			return true
		}
	}
	return false
}
