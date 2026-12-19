package apihandlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

type accountLegalDocumentAcceptancesDatabase = accountops.LegalDocumentAcceptancesDatabase

// HandleAccountLegalDocumentAcceptancesGet - GET /api/v1/account/legal-document-acceptances
func HandleAccountLegalDocumentAcceptancesGet(database accountLegalDocumentAcceptancesDatabase,
	baseURL string) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		userID, acceptances, err := accountops.ListLegalDocumentAcceptances(r.Context(), database, subject, baseURL)
		if err != nil {
			if userID > 0 {
				writeAccountOpsError(w, r, err, "user_id", userID)
			} else {
				writeAccountOpsError(w, r, err)
			}
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetLegalDocumentAcceptancesResponse{Acceptances: acceptances})
	}
}

// userLegalDocumentAcceptancesDatabase is what one user's acceptances need: the user, and what
// legaldocuments.AcceptedBy reads.
type userLegalDocumentAcceptancesDatabase interface {
	legaldocuments.AcceptedDatabase

	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// HandleUserLegalDocumentAcceptancesGet - GET /api/v1/admin/users/{id}/legal-document-acceptances
func HandleUserLegalDocumentAcceptancesGet(database userLegalDocumentAcceptancesDatabase,
	baseURL string) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := database.GetUserByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting user by ID for legal document acceptances"), "user_id", id)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		writeLegalDocumentAcceptances(w, r, database, user, baseURL)
	}
}

// writeLegalDocumentAcceptances answers the user's acceptances, the latest first.
func writeLegalDocumentAcceptances(w http.ResponseWriter, r *http.Request, database legaldocuments.AcceptedDatabase,
	user *record.User, baseURL string) {

	accepted, err := legaldocuments.AcceptedBy(r.Context(), database, user.ID)
	if err != nil {
		writeInternalServerError(w, r, err, "user_id", user.ID)
		return
	}

	response := api.GetLegalDocumentAcceptancesResponse{
		Acceptances: make([]api.LegalDocumentAcceptanceResponse, 0, len(accepted)),
	}
	for i := range accepted {
		a := &accepted[i]
		response.Acceptances = append(response.Acceptances,
			apimapping.ToLegalDocumentAcceptanceResponse(&a.Acceptance, &a.Document, &a.Version, baseURL))
	}
	writeJSON(w, r, http.StatusOK, response)
}
