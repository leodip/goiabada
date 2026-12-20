package apihandlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/api"
)

type (
	connectedClientsDatabase        = revocation.ConnectedClientsDatabase
	accountConnectedClientsDatabase = accountops.ConnectedClientsDatabase
)

// HandleAccountConnectedClientsGet - GET /api/v1/account/connected-clients
func HandleAccountConnectedClientsGet(
	database accountConnectedClientsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtToken, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		rows, err := accountops.ListConnectedClients(r.Context(), database, accountops.ListConnectedClientsInput{
			Subject:        subject,
			CallerClientID: jwtToken.StringClaim("client_id"),
			Now:            time.Now().UTC(),
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		clients := make([]api.ConnectedClientResponse, len(rows))
		for i, row := range rows {
			clients[i] = row.ConnectedClientResponse
		}
		writeJSON(w, r, http.StatusOK, api.GetConnectedClientsResponse{Clients: clients})
	}
}

// HandleAccountConnectedClientDelete - DELETE /api/v1/account/connected-clients/{clientId}
func HandleAccountConnectedClientDelete(
	database accountConnectedClientsDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		idStr := r.PathValue("clientId")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		clientID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		if err := accountops.DisconnectConnectedClient(r.Context(), database, auditLogger, logoutTokens, accountops.DisconnectConnectedClientInput{
			Subject:  subject,
			ClientID: clientID,
			Settings: settings,
		}); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
