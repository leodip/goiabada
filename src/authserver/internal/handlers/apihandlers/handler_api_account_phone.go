package apihandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/core/api"
)

type accountPhoneDatabase = accountops.PhoneDatabase

// HandleAccountPhonePut - PUT /api/v1/account/phone
func HandleAccountPhonePut(
	database accountPhoneDatabase,
	phoneValidator *accountvalidation.PhoneValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.UpdateAccountPhoneRequest
		if _, ok := decodePutBody(w, r, &req); !ok {
			return
		}

		user, err := accountops.UpdatePhone(r.Context(), database, phoneValidator, auditLogger, accountops.UpdatePhoneInput{
			Subject:              subject,
			PhoneCountryUniqueID: req.PhoneCountryUniqueID,
			PhoneNumber:          req.PhoneNumber,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
