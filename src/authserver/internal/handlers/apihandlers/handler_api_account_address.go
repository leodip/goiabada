package apihandlers

import (
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/core/api"
)

type accountAddressDatabase = accountops.AddressDatabase

// HandleAccountAddressPut - PUT /api/v1/account/address
func HandleAccountAddressPut(
	database accountAddressDatabase,
	addressValidator *accountvalidation.AddressValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.UpdateUserAddressRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		user, err := accountops.UpdateAddress(r.Context(), database, addressValidator, auditLogger, accountops.UpdateAddressInput{
			Subject:           subject,
			AddressLine1:      req.AddressLine1,
			AddressLine2:      req.AddressLine2,
			AddressLocality:   req.AddressLocality,
			AddressRegion:     req.AddressRegion,
			AddressPostalCode: req.AddressPostalCode,
			AddressCountry:    req.AddressCountry,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
