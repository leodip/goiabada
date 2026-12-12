package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/imageupload"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// clientLogoDatabase is what the client logo endpoints need: the client and the logo row they
// read, write and delete, the administrators' lock and transaction, and what the administrative
// policy reads to judge whether the client is an administrator.
type clientLogoDatabase interface {
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	ClientHasLogo(ctx context.Context, tx *sql.Tx, clientID int64) (bool, error)
	CreateClientLogo(ctx context.Context, tx *sql.Tx, clientLogo *record.ClientLogo) error
	DeleteClientLogo(ctx context.Context, tx *sql.Tx, clientID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientLogoByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.ClientLogo, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateClientLogo(ctx context.Context, tx *sql.Tx, clientLogo *record.ClientLogo) error
}

// HandleClientLogoPost - POST /api/v1/admin/clients/{id}/logo
func HandleClientLogoPost(
	database clientLogoDatabase,
	auditLogger AuditLogger,
	baseURL string,
	maxUploadBytes int64,
) http.HandlerFunc {
	rules := imageupload.ClientLogo(maxUploadBytes)
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse client ID from URL
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		clientID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get client from database
		client, err := database.GetClientByID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		fileData, ok := readUploadedImage(w, r, rules.MaxBytes())
		if !ok {
			return
		}

		result, err := imageupload.Validate(fileData, rules)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-5).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var savedClient *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedClient = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client for logo upload")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}

			// Decide creation or replacement on the transaction under the administrators' lock.
			existingLogo, readErr := database.GetClientLogoByClientID(r.Context(), tx, current.ID)
			if readErr != nil {
				return readErr
			}

			if existingLogo != nil {
				updated := *existingLogo
				updated.Logo = fileData
				updated.ContentType = result.ContentType
				if updateErr := database.UpdateClientLogo(r.Context(), tx, &updated); updateErr != nil {
					return updateErr
				}
			} else {
				clientLogo := &record.ClientLogo{
					ClientID:    current.ID,
					Logo:        fileData,
					ContentType: result.ContentType,
				}
				if createErr := database.CreateClientLogo(r.Context(), tx, clientLogo); createErr != nil {
					return createErr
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
			writeInternalServerError(w, r, err)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventUpdatedClientLogo, map[string]interface{}{
			"client_id":      savedClient.ID,
			"logged_in_user": loggedInUser,
		})

		response := api.ClientLogoUploadResponse{
			Success:    true,
			PictureURL: baseURL + "/client/logo/" + savedClient.ClientIdentifier,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleClientLogoDelete - DELETE /api/v1/admin/clients/{id}/logo
func HandleClientLogoDelete(
	database clientLogoDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse client ID from URL
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		clientID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get client from database
		client, err := database.GetClientByID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-5).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client for logo deletion")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			return database.DeleteClientLogo(r.Context(), tx, current.ID)
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventDeletedClientLogo, map[string]interface{}{
			"client_id":      client.ID,
			"logged_in_user": loggedInUser,
		})

		response := api.SuccessResponse{Success: true}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleClientLogoGet - GET /api/v1/admin/clients/{id}/logo
func HandleClientLogoGet(
	database clientLogoDatabase,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse client ID from URL
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		clientID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get client from database
		client, err := database.GetClientByID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Check if client has a logo
		hasLogo, err := database.ClientHasLogo(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		response := api.ClientLogoInfoResponse{HasLogo: hasLogo}
		if hasLogo {
			response.LogoURL = baseURL + "/client/logo/" + client.ClientIdentifier
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}
