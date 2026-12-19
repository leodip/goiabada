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

// HandleClientPostLogoutRedirectURIsPut - PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris
//
// Replaces the whole of a client's sign-out redirect URIs, the addresses a sign-out may send the
// browser back to, and answers the updated client. It is the redirect URI save with the other list
// (#147 decisions 4 and 5, #712 decision 2): the same redirect-flow gate, the same entry and list
// rules through normalizeURIList (apart from reserved query parameter names, which apply to
// redirect URIs only), the same administrator-client ceiling, and the same transaction, which
// answers 409 when the stored list is not the one the caller loaded. It never reads or writes a
// redirect URI, so a sign-out landing page saved here never becomes a place an authorization code
// is sent.
func HandleClientPostLogoutRedirectURIsPut(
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for sign-out redirect URIs update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// A sign-out returns from a sign-in made through a browser, and the authorization code
		// and implicit flows are the only ones that make one: a client with neither has no
		// sign-out to return from. The gate is the redirect URI save's, read the same way.
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !client.HasBrowserSignIn(settings.ImplicitFlowEnabled) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientPostLogoutRedirectURIsNoRedirectFlow, nil))
			return
		}

		var req api.UpdateClientPostLogoutRedirectURIsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The list as the caller loaded it, required: absent or null decodes to nil and is
		// refused, [] means the caller read an empty list (#428).
		if req.ExpectedPostLogoutRedirectURIs == nil {
			writeJSONError(w, "expectedPostLogoutRedirectURIs is required: send the sign-out redirect URIs as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		expected := expectedURIList(req.ExpectedPostLogoutRedirectURIs)

		normalized, carriedBackPass, refusal := normalizeURIList(req.PostLogoutRedirectURIs, req.ExpectedPostLogoutRedirectURIs, urlmatch.RedirectURIListPostLogout, postLogoutRedirectURIRefusals)
		if refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-5).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		trimmedKey := func(row record.PostLogoutRedirectURI) string { return strings.TrimSpace(row.URI) }
		exactKey := func(row record.PostLogoutRedirectURI) string { return row.URI }
		rowID := func(row record.PostLogoutRedirectURI) int64 { return row.ID }

		// One transaction, as the redirect URI save's: takes AcquireManagePermissionRow first on
		// every attempt for every caller (serializing overlapping saves), reloads the client under
		// that lock (returning 404 without audit if it disappeared), re-checks the client target
		// ceiling for callers below authserver:manage ahead of reading the stored list, and
		// recomputes its plan from the stored rows on every attempt so a deadlock victim can be
		// rerun whole while nothing reaches the response from inside it (#264, #301, #428, #1135).
		var savedClient *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedClient = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client for sign-out redirect URIs update")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			if loadErr := database.ClientLoadPostLogoutRedirectURIs(r.Context(), tx, current); loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client sign-out redirect URIs before update")
			}
			if !sameSet(current.PostLogoutRedirectURIs, trimmedKey, expected) || !allStoredExact(current.PostLogoutRedirectURIs, exactKey, carriedBackPass) {
				return errListChanged
			}

			insert, remove := replaceSet(current.PostLogoutRedirectURIs, exactKey, rowID, normalized)
			for _, removed := range remove {
				if deleteErr := database.DeletePostLogoutRedirectURI(r.Context(), tx, removed); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting sign-out redirect URI %d", removed)
				}
			}
			for _, uri := range insert {
				if createErr := database.CreatePostLogoutRedirectURI(r.Context(), tx, &record.PostLogoutRedirectURI{ClientID: current.ID, URI: uri}); createErr != nil {
					return errs.Wrap(createErr, "database error creating sign-out redirect URI")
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

		// Audit, once the save has committed.
		auditLogger.Log(r.Context(), audit.EventUpdatedPostLogoutRedirectURIs, map[string]interface{}{
			"client_id":      savedClient.ID,
			"logged_in_user": callerSubject(r),
		})

		if err := database.ClientLoadRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after sign-out redirect URIs update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after sign-out redirect URIs update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after sign-out redirect URIs update"), "client_id", savedClient.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), savedClient)})
	}
}
