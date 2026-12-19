package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// HandleClientAccountReturnURIsPut - PUT /api/v1/admin/clients/{id}/account-return-uris
//
// Replaces the whole of a client's Account return URIs, the addresses an authserver-hosted account
// card may send the browser back to, and answers the updated client (#1275). It mirrors
// HandleClientPostLogoutRedirectURIsPut: the same browser sign-in flow gate, the same entry and
// list rules through normalizeURIList (accepting https, loopback, hostless private-use custom
// mobile schemes and claimed-https URIs without OAuth redirect reserved-query-parameter checks),
// the same administrator-client ceiling, and the same transaction answering 409 CONCURRENT_UPDATE
// when the stored list differs from expectedAccountReturnURIs.
func HandleClientAccountReturnURIsPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for account return URIs update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !client.HasBrowserSignIn(settings.ImplicitFlowEnabled) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientAccountReturnURIsNoRedirectFlow, nil))
			return
		}

		var req api.UpdateClientAccountReturnURIsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		if req.ExpectedAccountReturnURIs == nil {
			writeJSONError(w, "expectedAccountReturnURIs is required: send the account return URIs as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		expected := expectedURIList(req.ExpectedAccountReturnURIs)

		normalized, carriedBackPass, refusal := normalizeURIList(req.AccountReturnURIs, req.ExpectedAccountReturnURIs, urlmatch.RedirectURIListAccountReturn, accountReturnURIRefusals)
		if refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}

		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		trimmedKey := func(row record.AccountReturnURI) string { return strings.TrimSpace(row.URI) }
		exactKey := func(row record.AccountReturnURI) string { return row.URI }
		rowID := func(row record.AccountReturnURI) int64 { return row.ID }

		var savedClient *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedClient = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client for account return URIs update")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			if loadErr := database.ClientLoadAccountReturnURIs(r.Context(), tx, current); loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client account return URIs before update")
			}
			if !sameSet(current.AccountReturnURIs, trimmedKey, expected) || !allStoredExact(current.AccountReturnURIs, exactKey, carriedBackPass) {
				return errListChanged
			}

			insert, remove := replaceSet(current.AccountReturnURIs, exactKey, rowID, normalized)
			for _, removed := range remove {
				if deleteErr := database.DeleteAccountReturnURI(r.Context(), tx, removed); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting account return URI %d", removed)
				}
			}
			for _, uri := range insert {
				if createErr := database.CreateAccountReturnURI(r.Context(), tx, &record.AccountReturnURI{ClientID: current.ID, URI: uri}); createErr != nil {
					return errs.Wrap(createErr, "database error creating account return URI")
				}
			}
			savedClient = current
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "client_id", client.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventUpdatedAccountReturnURIs, map[string]interface{}{
			"client_id":      savedClient.ID,
			"logged_in_user": callerSubject(r),
		})

		if err := database.ClientLoadRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after account return URIs update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after account return URIs update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after account return URIs update"), "client_id", savedClient.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), savedClient)})
	}
}
