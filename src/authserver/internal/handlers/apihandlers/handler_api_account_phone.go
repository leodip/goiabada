package apihandlers

import (
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

func phoneMissingRefusals(country, number *string) map[string]putFieldRefusal {
	return map[string]putFieldRefusal{
		"phoneCountryUniqueId": func(w http.ResponseWriter, r *http.Request) {
			if strings.TrimSpace(*number) != "" {
				writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodePhoneCountryRequired, nil), "phoneCountryUniqueId"))
				return
			}
			writeMissingPutFieldError(w, putFieldSpec{jsonName: "phoneCountryUniqueId", requirement: putFieldRequired, kind: putKindString})
		},
		"phoneNumber": func(w http.ResponseWriter, r *http.Request) {
			if strings.TrimSpace(*country) != "" {
				writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodePhoneNumberRequired, nil), "phoneNumber"))
				return
			}
			writeMissingPutFieldError(w, putFieldSpec{jsonName: "phoneNumber", requirement: putFieldRequired, kind: putKindString})
		},
	}
}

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
		if _, ok := decodePutBody(w, r, &req, putDecodeOptions{
			missingRefusals: phoneMissingRefusals(&req.PhoneCountryUniqueID, &req.PhoneNumber),
		}); !ok {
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
