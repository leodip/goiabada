package apihandlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// clientSessionsDatabase is what the client session endpoint needs: the sessions a client holds,
// the users behind them, and the batch administrative policy reads for each owner's callerCan.
//
// It embeds the row builder's port because the listing is built by buildSessionDetails.
type clientSessionsDatabase interface {
	sessionDetailsDatabase
	usersTargetPolicyDatabase

	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetUserSessionsByClientIDPaginated(ctx context.Context, tx *sql.Tx, clientID int64, page int, pageSize int) ([]record.UserSession, int, error)
	GetUsersByIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) (map[int64]record.User, error)
	UserSessionsLoadClients(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error
}

// HandleClientSessionsGet - GET /api/v1/admin/clients/{id}/sessions
// Returns a paginated list of user sessions associated with a client, and the people they
// belong to. Defaults: page=1, size=50. Caps size to 100. Lists only sessions still active
// under the current settings; an expired one is omitted rather than reported (#373 decision 2).
//
// This is the one session list spanning users, so the console could not name a session's owner
// without reading each one back: it fetched a user per row, up to 50 HTTP round trips to render
// one page. The owners ride along in a normalized users array instead (#373 decision 9).
func HandleClientSessionsGet(
	database clientSessionsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Parse client ID
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		clientID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Ensure client exists
		client, err := database.GetClientByID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Pagination params
		page := 1
		size := 50
		if v := r.URL.Query().Get("page"); v != "" {
			if p, parseErr := strconv.Atoi(v); parseErr == nil && p > 0 {
				page = p
			}
		}
		if v := r.URL.Query().Get("size"); v != "" {
			if s, parseErr := strconv.Atoi(v); parseErr == nil && s > 0 {
				if s > 100 {
					s = 100
				}
				size = s
			}
		}

		// Fetch sessions linked to the client
		userSessions, _, err := database.GetUserSessionsByClientIDPaginated(r.Context(), nil, client.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Load the clients each session authorized; buildSessionDetails hydrates them.
		if userSessionsLoadClientsErr := database.UserSessionsLoadClients(r.Context(), nil, userSessions); userSessionsLoadClientsErr != nil {
			writeInternalServerError(w, r, userSessionsLoadClientsErr)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		// The caller's own session, when its token names one. See the same read in
		// handler_api_users_sessions.go: one mapper decides isCurrent for all three endpoints,
		// so it means the same thing here as it does there (#373 decision 1).
		currentSid := ""
		if jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context()); ok {
			currentSid = jwtToken.StringClaim("sid")
		}

		sessions, err := buildSessionDetails(r.Context(), database, userSessions, settings, currentSid)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		users, err := sessionOwners(r, database, sessions)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		response := api.GetClientSessionsResponse{
			Sessions: sessions,
			Users:    users,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// sessionOwners resolves the people the given sessions belong to, in one query, and answers a
// normalized array: a user holding several sessions appears once, with callerCan.change judged
// together for the page (#1127 decision 28). The order is the order the sessions first name each
// id rather than the map's, because a map's iteration order is random and the response is
// something a wire-bytes case has to be able to write down.
//
// Never nil: the schema declares users a required array, and a nil slice marshals to null, which
// is not an empty array to anything reading the document -- the same invariant the mapper keeps
// for clientIdentifiers.
//
// A session naming a user with no row is refused rather than answered with the owner silently
// missing, for the reason loadSessionClients refuses a client id with no row: user_sessions.user_id
// is a non-null foreign key, so an unresolvable one is a broken row and a page rendering a blank
// email in its place would hide it.
func sessionOwners(r *http.Request, database clientSessionsDatabase, sessions []api.UserSessionDetailResponse) ([]api.SessionOwnerResponse, error) {
	ctx := r.Context()
	userIDs := make([]int64, 0, len(sessions))
	seen := make(map[int64]bool, len(sessions))
	for _, session := range sessions {
		if !seen[session.UserID] {
			seen[session.UserID] = true
			userIDs = append(userIDs, session.UserID)
		}
	}
	if len(userIDs) == 0 {
		return []api.SessionOwnerResponse{}, nil
	}

	usersByID, err := database.GetUsersByIDs(ctx, nil, userIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to get users by ids")
	}

	ordered := make([]record.User, 0, len(userIDs))
	for _, userID := range userIDs {
		user, ok := usersByID[userID]
		if !ok {
			return nil, errs.Errorf("user with id %d not found", userID)
		}
		ordered = append(ordered, user)
	}

	callerCans, err := usersCallerCan(r, database, userIDs)
	if err != nil {
		return nil, err
	}

	owners := apimapping.ToSessionOwnerResponses(ordered)
	for i := range owners {
		owners[i].CallerCan = callerCans[owners[i].ID]
	}
	return owners, nil
}
