package apihandlers

import (
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/i18n"
)

// HandleSettingsSessionsGet - GET /api/v1/admin/settings/sessions
func HandleSettingsSessionsGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		resp := api.SettingsSessionsResponse{
			UserSessionIdleTimeoutInSeconds:  settings.UserSessionIdleTimeoutInSeconds,
			UserSessionMaxLifetimeInSeconds:  settings.UserSessionMaxLifetimeInSeconds,
			MaxUserSessionsPerUser:           settings.MaxUserSessionsPerUser,
			KeepSignedIn:                     string(settings.KeepSignedIn),
			KeepSignedInIdleTimeoutInSeconds: settings.KeepSignedInIdleTimeoutInSeconds,
			KeepSignedInMaxLifetimeInSeconds: settings.KeepSignedInMaxLifetimeInSeconds,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}

// settingsSessionsDatabase is what the session settings endpoint needs: the settings save.
type settingsSessionsDatabase interface {
	settingsSaveDatabase
}

// HandleSettingsSessionsPut - PUT /api/v1/admin/settings/sessions
func HandleSettingsSessionsPut(
	database settingsSessionsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		currentSettings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		var req api.UpdateSettingsSessionsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validation
		bounds := durationbounds.All().SettingsSessions
		if req.UserSessionIdleTimeoutInSeconds < bounds.UserSessionIdleTimeoutInSeconds.MinSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsIdleTimeoutNotPositive, nil))
			return
		}
		if req.UserSessionMaxLifetimeInSeconds < bounds.UserSessionMaxLifetimeInSeconds.MinSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsMaxLifetimeNotPositive, nil))
			return
		}
		if req.UserSessionIdleTimeoutInSeconds > bounds.UserSessionIdleTimeoutInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsIdleTimeoutTooLarge, map[string]any{"max": bounds.UserSessionIdleTimeoutInSeconds.MaxSeconds}))
			return
		}
		if req.UserSessionMaxLifetimeInSeconds > bounds.UserSessionMaxLifetimeInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsMaxLifetimeTooLarge, map[string]any{"max": bounds.UserSessionMaxLifetimeInSeconds.MaxSeconds}))
			return
		}
		if req.UserSessionIdleTimeoutInSeconds > req.UserSessionMaxLifetimeInSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsIdleTimeoutAboveMaxLifetime, nil))
			return
		}
		// The cap is required: a PUT replaces the whole resource, and an absent or null value read
		// as 0 would turn the cap off for a caller that does not know the field (#564 decision 6).
		if req.MaxUserSessionsPerUser == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsMaxSessionsPerUserRequired, nil))
			return
		}
		const maxSessionsPerUser = 1000
		if *req.MaxUserSessionsPerUser < 0 || *req.MaxUserSessionsPerUser > maxSessionsPerUser {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsMaxSessionsPerUserOutOfRange, map[string]any{"max": maxSessionsPerUser}))
			return
		}

		// The mode is required, as the cap is, and is one of the three: a caller that does not know the
		// field must not choose for the deployment by omission (#743 decision 4).
		keepSignedIn := record.KeepSignedIn(req.KeepSignedIn)
		if keepSignedIn == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInRequired, nil))
			return
		}
		if !keepSignedIn.IsValid() {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInInvalid, nil))
			return
		}

		// Both kept lifetimes are required, within their shared bounds, kept idle <= kept max, and
		// neither shorter than its regular counterpart (#1107 decision 4, #1204 decision 2).
		if req.KeepSignedInIdleTimeoutInSeconds == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutRequired, nil))
			return
		}
		if req.KeepSignedInMaxLifetimeInSeconds == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeRequired, nil))
			return
		}
		keepIdle := *req.KeepSignedInIdleTimeoutInSeconds
		keepMax := *req.KeepSignedInMaxLifetimeInSeconds
		if keepIdle < bounds.KeepSignedInIdleTimeoutInSeconds.MinSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutNotPositive, nil))
			return
		}
		if keepMax < bounds.KeepSignedInMaxLifetimeInSeconds.MinSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeNotPositive, nil))
			return
		}
		if keepIdle > bounds.KeepSignedInIdleTimeoutInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutTooLarge, map[string]any{"max": bounds.KeepSignedInIdleTimeoutInSeconds.MaxSeconds}))
			return
		}
		if keepMax > bounds.KeepSignedInMaxLifetimeInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeTooLarge, map[string]any{"max": bounds.KeepSignedInMaxLifetimeInSeconds.MaxSeconds}))
			return
		}
		if keepIdle > keepMax {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutAboveMaxLifetime, nil))
			return
		}
		if keepIdle < req.UserSessionIdleTimeoutInSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutBelowRegular, nil))
			return
		}
		if keepMax < req.UserSessionMaxLifetimeInSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeBelowRegular, nil))
			return
		}

		// Apply updates, onto the row as stored when the save runs (#407). The old values are that
		// row's, read under the save's lock, which is what the save replaced.
		var oldVals map[string]interface{}
		saved, err := saveSettingsSection(r.Context(), database, currentSettings.ID, func(stored *record.Settings) {
			oldVals = sessionsSettingsAuditValues(stored)
			stored.UserSessionIdleTimeoutInSeconds = req.UserSessionIdleTimeoutInSeconds
			stored.UserSessionMaxLifetimeInSeconds = req.UserSessionMaxLifetimeInSeconds
			stored.MaxUserSessionsPerUser = *req.MaxUserSessionsPerUser
			stored.KeepSignedIn = keepSignedIn
			stored.KeepSignedInIdleTimeoutInSeconds = keepIdle
			stored.KeepSignedInMaxLifetimeInSeconds = keepMax
		})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Audit with old/new values: lowering the cap ends sessions at every user's next sign-in,
		// so the event says what changed and not only who saved (#564 decision 10).
		auditLogger.Log(r.Context(), audit.EventUpdatedSessionsSettings, map[string]interface{}{
			"logged_in_user": callerSubject(r),
			"old":            oldVals,
			"new":            sessionsSettingsAuditValues(saved),
		})

		resp := api.SettingsSessionsResponse{
			UserSessionIdleTimeoutInSeconds:  saved.UserSessionIdleTimeoutInSeconds,
			UserSessionMaxLifetimeInSeconds:  saved.UserSessionMaxLifetimeInSeconds,
			MaxUserSessionsPerUser:           saved.MaxUserSessionsPerUser,
			KeepSignedIn:                     string(saved.KeepSignedIn),
			KeepSignedInIdleTimeoutInSeconds: saved.KeepSignedInIdleTimeoutInSeconds,
			KeepSignedInMaxLifetimeInSeconds: saved.KeepSignedInMaxLifetimeInSeconds,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}

// sessionsSettingsAuditValues is the six session settings as updated_sessions_settings records
// them under old and new.
func sessionsSettingsAuditValues(settings *record.Settings) map[string]interface{} {
	return map[string]interface{}{
		"user_session_idle_timeout_in_seconds":   settings.UserSessionIdleTimeoutInSeconds,
		"user_session_max_lifetime_in_seconds":   settings.UserSessionMaxLifetimeInSeconds,
		"max_user_sessions_per_user":             settings.MaxUserSessionsPerUser,
		"keep_signed_in":                         string(settings.KeepSignedIn),
		"keep_signed_in_idle_timeout_in_seconds": settings.KeepSignedInIdleTimeoutInSeconds,
		"keep_signed_in_max_lifetime_in_seconds": settings.KeepSignedInMaxLifetimeInSeconds,
	}
}
