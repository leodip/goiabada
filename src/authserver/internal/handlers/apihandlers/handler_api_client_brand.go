package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// brandSettingsRowID is the singleton settings row DeleteBrand and SetClientBrand lock (#812
// decision 1, #1135 decision 12).
const brandSettingsRowID int64 = 1

// clientBrandDatabase is what the client's brand assignment reads and writes: the client and what
// its answer loads, what the target ceiling reads, the administrators' and settings row locks, the
// locking client read, the brand it names, and the column's writer with the transaction those locks
// are held in.
type clientBrandDatabase interface {
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	AcquireSettingsRow(ctx context.Context, tx *sql.Tx, settingsID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientByIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadPostLogoutRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadWebOrigins(ctx context.Context, tx *sql.Tx, client *record.Client) error
	GetBrandByID(ctx context.Context, tx *sql.Tx, brandID int64) (*record.Brand, error)
	SetClientBrand(ctx context.Context, tx *sql.Tx, clientID int64, brandID sql.NullInt64) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// HandleClientBrandPut - PUT /api/v1/admin/clients/{id}/brand
//
// Gives a client a brand of its own, or with a null brandId puts it back on the default brand, and
// answers the client as stored (#812 decision 2). brandId is required: a body without it is
// refused rather than read as null, so a body that says nothing cannot reset the brand. A brandId
// that names no brand, also one deleted meanwhile, is refused as a validation error.
//
// The route takes the scopes of the client's other settings, and the administrator-client ceiling
// applies as on every client write, before anything is written and again inside the transaction.
// Every caller takes AcquireManagePermissionRow first, AcquireSettingsRow on row 1 second (the
// same singleton DeleteBrand locks, preserving settings-before-clients order and leaving MySQL's
// snapshot unfixed across the wait), and GetClientByIDForUpdate third before any ordinary read so
// an unchanged assignment leaves clients.updated_at untouched (#1135 decisions 2, 3, 5 and 12).
// If the locked read finds no client the save rolls back and answers 404 NOT_FOUND without audit;
// callers below authserver:manage then re-check the client target ceiling ahead of SetClientBrand
// (which may reacquire the already-held settings lock), while authserver:manage skips target-policy
// reads. An assignment that changed the brand is recorded as updated_client_brand once it has
// committed; one that changed nothing records none.
func HandleClientBrandPut(
	database clientBrandDatabase,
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for brand update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// The body is read as a raw object first, to tell a brandId sent as null from one not sent.
		var fields map[string]json.RawMessage
		if decodeErr := json.NewDecoder(r.Body).Decode(&fields); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		rawBrandID, sent := fields["brandId"]
		if !sent {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientBrandIDRequired, nil))
			return
		}
		var req api.UpdateClientBrandRequest
		if decodeErr := json.Unmarshal(rawBrandID, &req.BrandID); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		var brandID sql.NullInt64
		if req.BrandID != nil {
			brandID = sql.NullInt64{Int64: *req.BrandID, Valid: true}
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2, 3 and 12).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var changed bool
		var brand *record.Brand
		var lockedClient *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			changed, brand, lockedClient = false, nil, nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if lockErr := database.AcquireSettingsRow(r.Context(), tx, brandSettingsRowID); lockErr != nil {
				return errs.Wrap(lockErr, "unable to acquire the settings row")
			}
			current, readErr := database.GetClientByIDForUpdate(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error getting client by ID for brand update")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			var setErr error
			changed, setErr = database.SetClientBrand(r.Context(), tx, current.ID, brandID)
			if setErr != nil {
				return setErr
			}
			if changed && brandID.Valid {
				// Read under the settings lock held by this transaction, so it is the brand just given.
				brand, setErr = database.GetBrandByID(r.Context(), tx, brandID.Int64)
				if setErr != nil {
					return errs.Wrap(setErr, "database error getting the brand given to the client")
				}
				if brand == nil {
					return errs.WithStack(data.ErrBrandNotFound)
				}
			}
			lockedClient = current
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		switch {
		case errors.Is(err, errClientNotFound):
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		case errors.Is(err, data.ErrBrandNotFound):
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientBrandNotFound, nil))
			return
		case err != nil:
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client brand"), "client_id", client.ID)
			return
		}

		// The change has committed: it is recorded now, before the reads building the answer, whose
		// failure answers 500 but does not undo it. Back on the default, the brand is left out.
		if changed {
			details := map[string]interface{}{
				"client_id":         lockedClient.ID,
				"client_identifier": lockedClient.ClientIdentifier,
				"logged_in_user":    callerSubject(r),
			}
			if brand != nil {
				details["brand_id"] = brand.ID
				details["brand_name"] = brand.Name
			}
			auditLogger.Log(r.Context(), audit.EventUpdatedClientBrand, details)
		}

		// The answer is the row as stored, read back after the write.
		client, err = database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client after brand update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err = database.ClientLoadRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after brand update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after brand update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadAccountReturnURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after brand update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadWebOrigins(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after brand update"), "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), client)})
	}
}
