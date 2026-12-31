package apihandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/core/api"
)

type (
	accountProfileDatabase = accountops.ProfileReader
	accountProfileWriter   = accountops.ProfileWriter
)

// HandleAccountProfileGet - GET /api/v1/account/profile
func HandleAccountProfileGet(
	database accountProfileDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		resp := api.GetAccountProfileResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleAccountProfilePut - PUT /api/v1/account/profile
func HandleAccountProfilePut(
	database accountProfileWriter,
	profileValidator *accountvalidation.ProfileValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.UpdateUserProfileRequest
		if _, ok := decodePutBody(w, r, &req); !ok {
			return
		}

		user, err := accountops.UpdateProfile(r.Context(), database, profileValidator, auditLogger, accountops.UpdateProfileInput{
			Subject:             subject,
			Username:            req.Username,
			GivenName:           req.GivenName,
			MiddleName:          req.MiddleName,
			FamilyName:          req.FamilyName,
			Nickname:            req.Nickname,
			Website:             req.Website,
			Gender:              req.Gender,
			DateOfBirth:         req.DateOfBirth,
			ZoneInfoCountryName: req.ZoneInfoCountryName,
			ZoneInfo:            req.ZoneInfo,
			Locale:              req.Locale,
			PageLanguage:        req.PageLanguage,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
