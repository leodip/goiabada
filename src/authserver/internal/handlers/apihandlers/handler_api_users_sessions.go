package apihandlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// usersSessionsDatabase is what the administrator's user session endpoints need: one user's
// sessions.
//
// It embeds the row builder's port because the listing is built by buildSessionDetails, and the
// revocation port because terminating a session goes through
// revocation.TerminateUserSessionWithHooksTx. It embeds what the administrative policy reads to
// judge whether the user is an administrator and takes the administrators' lock inside the
// termination transaction.
type usersSessionsDatabase interface {
	userTargetPolicyDatabase
	sessionDetailsDatabase
	revocation.Database

	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserSessionByID(ctx context.Context, tx *sql.Tx, userSessionID int64) (*record.UserSession, error)
	GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error)
	UserSessionsLoadClients(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error
}

// HandleUserSessionsGet - GET /api/v1/admin/users/{id}/sessions
func HandleUserSessionsGet(
	database usersSessionsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get user ID from URL parameter
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Check if user exists
		user, err := database.GetUserByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Get user sessions
		userSessions, err := database.GetUserSessionsByUserID(r.Context(), nil, user.ID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Load the clients each session authorized; buildSessionDetails hydrates them.
		err = database.UserSessionsLoadClients(r.Context(), nil, userSessions)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		// The caller's own session, when its token names one. An admin token minted through
		// client_credentials carries no sid and correctly gets isCurrent false throughout; a
		// user-bound admin token gets true on its own row, which is the same answer the admin
		// console used to compute for itself from the same claim (#373 decision 1).
		currentSid := ""
		if jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context()); ok {
			currentSid = jwtToken.StringClaim("sid")
		}

		sessions, err := buildSessionDetails(r.Context(), database, userSessions, settings, currentSid)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		response := api.GetUserSessionsResponse{
			Sessions: sessions,
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserSessionDelete - DELETE /api/v1/admin/user-sessions/{id}
func HandleUserSessionDelete(
	database usersSessionsDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get session ID from URL parameter
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "User session ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		sessionID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user session ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Check if session exists
		userSession, err := database.GetUserSessionByID(r.Context(), nil, sessionID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if userSession == nil {
			writeJSONError(w, "User session not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// A session no longer live is already gone, with the same answer as one swept: ending it
		// would revoke what its expiry does not (#651 decision 5). Judged beside the 404 above and
		// before the ceiling, so a dead administrator's session is 404 and audits no refusal.
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !sessionIsLive(userSession, settings) {
			writeJSONError(w, "User session not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the termination transaction under the administrators' lock after acquiring the session
		// row (#1135 decisions 2, 3, 4 and 6).
		if !userTargetCeilingAllows(w, r, database, auditLogger, userSession.UserID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		// Terminate the session rather than merely deleting it: this is the explicit
		// administrative "end this session" action, so it also marks the codes issued through the
		// session revoked and sweeps the refresh tokens those grants produced, all in one
		// transaction (#129 decision 5). The 404s above answer first, so a missing or dead session
		// never opens one. The session is live, as the check above found, so its apps are told (#784
		// decision 1). Each attempt takes AcquireManagePermissionRow first, acquires the session
		// row (even without a subject, so MySQL's snapshot is not fixed before the wait), and for
		// callers below authserver:manage re-checks the user's target ceiling before reading logout
		// recipients or performing any destructive work, taking no user-row lock (#1135 decision 6).
		result, err := revocation.TerminateUserSessionWithHooksTx(r.Context(), database, userSession, true,
			revocation.TerminationHooks{
				BeforeSessionLock: func(tx *sql.Tx) error {
					if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
						return errs.Wrap(lockErr, "unable to take the administrators' lock")
					}
					return nil
				},
				AfterSessionLock: func(tx *sql.Tx) error {
					if !holdsManage {
						if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, userSession.UserID); ceilingErr != nil {
							return ceilingErr
						}
					}
					return nil
				},
			})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Both events, after the commit, neither on the error path above: an audited termination
		// that rolled back would be a false record. deleted_user_session keeps its existing fields,
		// with the reason (#564 decision 7) and the session's user_id (#780) beside them, and
		// terminated_user_session carries the security detail (decision 9).
		loggedInUser := callerSubject(r)
		auditLogger.Log(r.Context(), audit.EventDeletedUserSession, map[string]interface{}{
			"user_session_id": sessionID,
			"user_id":         userSession.UserID,
			"logged_in_user":  loggedInUser,
			"reason":          audit.DeletedUserSessionEndedByAdministrator,
		})
		revocation.LogTerminatedUserSession(r.Context(), auditLogger, userSession, loggedInUser, result)
		logoutTokens.Send(r.Context(), settings.Issuer, result.LogoutDeliveries)

		// Return success response
		response := api.SuccessResponse{
			Success: true,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}
