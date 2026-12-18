package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// accountProfileDatabase is what the account profile endpoints need: the caller's own user row,
// and the narrow write of its profile columns.
type accountProfileDatabase interface {
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	SetUserProfile(ctx context.Context, tx *sql.Tx, user *record.User, withPageLanguage bool) error
}

// HandleAccountProfileGet - GET /api/v1/account/profile
func HandleAccountProfileGet(
	database accountProfileDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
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

		// Parse request body
		var req api.UpdateUserProfileRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Load user
		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Validate profile data
		input := &accountvalidation.ValidateProfileInput{
			Username:            strings.TrimSpace(req.Username),
			GivenName:           accountvalidation.NormalizeName(req.GivenName),
			MiddleName:          accountvalidation.NormalizeName(req.MiddleName),
			FamilyName:          accountvalidation.NormalizeName(req.FamilyName),
			Nickname:            strings.TrimSpace(req.Nickname),
			Website:             strings.TrimSpace(req.Website),
			Gender:              req.Gender,
			DateOfBirth:         strings.TrimSpace(req.DateOfBirth),
			ZoneInfoCountryName: req.ZoneInfoCountryName,
			ZoneInfo:            req.ZoneInfo,
			Locale:              req.Locale,
			PageLanguage:        req.PageLanguage,
			Subject:             user.Subject,
		}

		if validationErr := profileValidator.ValidateProfile(r.Context(), input); validationErr != nil {
			writeValidationError(w, r, validationErr)
			return
		}

		// Update user fields with sanitized values
		user.Username = input.Username
		user.GivenName = input.GivenName
		user.MiddleName = input.MiddleName
		user.FamilyName = input.FamilyName
		user.Nickname = input.Nickname
		user.Website = input.Website

		if len(input.Gender) > 0 {
			if g, ok := accountvalidation.ParseGender(input.Gender); ok {
				user.Gender = g.String()
			}
		} else {
			user.Gender = ""
		}

		if len(input.DateOfBirth) > 0 {
			layout := "2006-01-02"
			if parsed, parseErr := time.Parse(layout, input.DateOfBirth); parseErr == nil {
				user.BirthDate = sql.NullTime{Time: parsed, Valid: true}
			}
		} else {
			user.BirthDate = sql.NullTime{Valid: false}
		}

		user.ZoneInfoCountryName = input.ZoneInfoCountryName
		user.ZoneInfo = input.ZoneInfo
		user.Locale = input.Locale
		// Left out, the page language is not written: the column keeps what the row holds when the
		// save runs, so an application that does not know the field neither resets the user to
		// Automatic nor undoes a choice saved since the read above (#631 decision 8).
		if input.PageLanguage != nil {
			user.PageLanguage = *input.PageLanguage
		}

		// Only the profile columns: writing back the row read above would undo a disable, a
		// password change or an OTP change made since (#471).
		err = withLockedIdentifiers(r.Context(), database, user.ID, func(tx *sql.Tx, locked *record.User, s *record.Settings) error {
			if s.Identity().Mode != identity.Email && locked.Username != input.Username {
				return i18n.NewLocalizedError(i18n.ErrCodeUsernameChangeRequiresPassword, nil)
			}
			return database.SetUserProfile(r.Context(), tx, user, input.PageLanguage != nil)
		})
		if errors.Is(err, data.ErrUniqueViolation) {
			writeUsernameTaken(w, r)
			return
		}
		var localizedErr *i18n.LocalizedError
		if errors.As(err, &localizedErr) {
			writeValidationError(w, r, localizedErr)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Audit
		auditLogger.Log(r.Context(), audit.EventUpdatedOwnProfile, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})

		// Response
		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
