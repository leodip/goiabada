package apihandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/imageupload"
	"github.com/leodip/goiabada/core/api"
)

type accountProfilePictureDatabase = accountops.ProfilePictureDatabase

// HandleAccountProfilePicturePost - POST /api/v1/account/profile-picture
func HandleAccountProfilePicturePost(
	database accountProfilePictureDatabase,
	auditLogger AuditLogger,
	baseURL string,
	maxUploadBytes int64,
) http.HandlerFunc {
	rules := imageupload.ProfilePicture(maxUploadBytes)
	return func(w http.ResponseWriter, r *http.Request) {
		_, sub, ok := accountCaller(w, r)
		if !ok {
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, sub)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		pictureData, ok := readUploadedImage(w, r, rules.MaxBytes())
		if !ok {
			return
		}

		pictureURL, err := accountops.UploadProfilePicture(r.Context(), database, auditLogger, user, accountops.UploadProfilePictureInput{
			Subject:        sub,
			PictureData:    pictureData,
			BaseURL:        baseURL,
			MaxUploadBytes: maxUploadBytes,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		response := api.ProfilePictureUploadResponse{
			Success:    true,
			PictureURL: pictureURL,
		}
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleAccountProfilePictureDelete - DELETE /api/v1/account/profile-picture
func HandleAccountProfilePictureDelete(
	database accountProfilePictureDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, sub, ok := accountCaller(w, r)
		if !ok {
			return
		}

		if err := accountops.DeleteProfilePicture(r.Context(), database, auditLogger, sub); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}

// HandleAccountProfilePictureGet - GET /api/v1/account/profile-picture
func HandleAccountProfilePictureGet(
	database accountProfilePictureDatabase,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, sub, ok := accountCaller(w, r)
		if !ok {
			return
		}

		info, err := accountops.GetProfilePicture(r.Context(), database, sub, baseURL)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.ProfilePictureInfoResponse{
			HasPicture: info.HasPicture,
			PictureURL: info.PictureURL,
		})
	}
}
