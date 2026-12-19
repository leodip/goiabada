package apihandlers

import (
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

type accountConsentsDatabase = accountops.ConsentsDatabase

// HandleAccountConsentsGet - GET /api/v1/account/consents
func HandleAccountConsentsGet(
	database accountConsentsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		consents, err := accountops.ListConsents(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		resp := api.GetUserConsentsResponse{Consents: apimapping.ToAccountConsentResponses(consents)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleAccountConsentDelete - DELETE /api/v1/account/consents/{id}
func HandleAccountConsentDelete(
	database accountConsentsDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Consent ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		consentID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid consent ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		if err := accountops.DeleteConsent(r.Context(), database, auditLogger, logoutTokens, accountops.DeleteConsentInput{
			Subject:   subject,
			ConsentID: consentID,
			Settings:  settings,
		}); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
