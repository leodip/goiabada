package apihandlers

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

type accountSessionsDatabase = accountops.SessionsDatabase

// logoutTokenSender tells the apps an ended session served, with the logout tokens its termination
// collected, once the termination has committed (#784). *backchannel.Sender satisfies it; issuer is
// the tokens' iss, the request's issuer setting.
type logoutTokenSender interface {
	Send(ctx context.Context, issuer string, deliveries []backchannel.Delivery)
}

// HandleAccountSessionsGet - GET /api/v1/account/sessions
func HandleAccountSessionsGet(
	database accountSessionsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtToken, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		sessions, err := accountops.ListSessions(r.Context(), database, accountops.ListSessionsInput{
			Subject:          subject,
			CurrentSessionID: jwtToken.StringClaim("sid"),
			Settings:         settings,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetUserSessionsResponse{Sessions: sessions})
	}
}

// HandleAccountSessionDelete - DELETE /api/v1/account/sessions/{id}
func HandleAccountSessionDelete(
	database accountSessionsDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		sessionIDStr := r.PathValue("id")
		sessionID, err := strconv.ParseInt(sessionIDStr, 10, 64)
		if err != nil || sessionID <= 0 {
			writeJSONError(w, "User session ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		if err := accountops.EndSession(r.Context(), database, auditLogger, logoutTokens, accountops.EndSessionInput{
			Subject:   subject,
			SessionID: sessionID,
			Settings:  settings,
		}); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
