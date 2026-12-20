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

// HandleClientTrustedFirstPartyPut - PUT /api/v1/admin/clients/{id}/trusted-first-party
//
// Switches whether the client is a Trusted First-Party client for Tier-2 Account API routes and
// (when confidential) the AlwaysOwed consent exemption (#1278). Only authserver:manage may toggle
// the switch in either direction. Because admin-console-client no longer calls Tier-2 Account API
// routes and administrators are blocked from Tier 2, enabling the switch on admin-console-client
// is refused 400 (matching PUT /clients/{id}/dpop), while false is accepted idempotently.
func HandleClientTrustedFirstPartyPut(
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for trusted first-party update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateClientTrustedFirstPartyRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if req.TrustedFirstParty == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTrustedFirstPartyRequired, nil))
			return
		}
		trusted := *req.TrustedFirstParty

		if client.IsSystemLevelClient() && trusted {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTrustedFirstPartyAdminConsoleNotAllowed, nil))
			return
		}

		if !trustedFirstPartyCeilingAllows(w, r, auditLogger, client) {
			return
		}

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
				return errs.Wrap(readErr, "database error getting client by ID for trusted first-party update")
			}
			if current == nil {
				return errClientNotFound
			}
			if setErr := database.SetClientTrustedFirstParty(r.Context(), tx, current.ID, trusted); setErr != nil {
				return setErr
			}
			saved = current
			return nil
		})
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client trusted first-party switch"), "client_id", client.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventUpdatedClientTrustedFirstParty, map[string]interface{}{
			"client_id":           saved.ID,
			"client_identifier":   saved.ClientIdentifier,
			"trusted_first_party": trusted,
			"logged_in_user":      callerSubject(r),
		})

		client, err = database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client after trusted first-party update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err = database.ClientLoadRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after trusted first-party update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after trusted first-party update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadAccountReturnURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after trusted first-party update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadWebOrigins(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after trusted first-party update"), "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), client)})
	}
}
