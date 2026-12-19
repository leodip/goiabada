package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// HandleClientDPoPPut - PUT /api/v1/admin/clients/{id}/dpop
//
// Sets a client's "Require DPoP for token requests", RFC 9449 section 5.2's
// dpop_bound_access_tokens, and answers the client as stored (#42 decision 12). While it is on, the
// token endpoint refuses the client's token requests without a DPoP proof, and the authorization
// endpoint refuses it the response types that return an access token (decision 13).
//
// dpopBoundAccessTokens is required: absent or null is refused rather than read as false, so a body
// that says nothing cannot switch the requirement off. The admin console calls the auth server with
// Bearer tokens, so its own client is refused it on, 400 with a localized validation error, as that
// client's other protected settings are; off is what it already is, and is saved. The route takes
// the scopes of the client's other settings, and the administrator-client ceiling applies as on
// every client save, before and inside the transaction. Every caller takes
// AcquireManagePermissionRow first and AcquireClientRow second on every attempt, re-reads the
// client (answering 404 NOT_FOUND without audit if it disappeared), and callers below
// authserver:manage re-check the target ceiling against the locked row before
// SetClientDPoPBoundAccessTokens writes the column (#1135 decisions 2, 3 and 5). It is recorded as
// updated_client_dpop once the transaction has committed, before the reads answering it can fail.
func HandleClientDPoPPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for dpop update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateClientDPoPRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if req.DPoPBoundAccessTokens == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDPoPBoundAccessTokensRequired, nil))
			return
		}
		required := *req.DPoPBoundAccessTokens

		if client.IsSystemLevelClient() && required {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDPoPAdminConsoleNotAllowed, nil))
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2 and 3).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var saved *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			saved = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if acquireErr := database.AcquireClientRow(r.Context(), tx, client.ID); acquireErr != nil {
				return errs.Wrap(acquireErr, "unable to acquire the client row")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error getting client by ID for dpop update")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			if setErr := database.SetClientDPoPBoundAccessTokens(r.Context(), tx, current.ID, required); setErr != nil {
				return setErr
			}
			saved = current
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client dpop requirement"), "client_id", client.ID)
			return
		}

		// The save has committed: it is recorded now, before the reads building the answer, whose
		// failure answers 500 but does not undo the change.
		auditLogger.Log(r.Context(), audit.EventUpdatedClientDPoP, map[string]interface{}{
			"client_id":                saved.ID,
			"client_identifier":        saved.ClientIdentifier,
			"dpop_bound_access_tokens": required,
			"logged_in_user":           callerSubject(r),
		})

		// The answer is the row as stored, read back after the write.
		client, err = database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client after dpop update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err = database.ClientLoadRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after dpop update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after dpop update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadAccountReturnURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after dpop update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadWebOrigins(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after dpop update"), "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), client)})
	}
}
