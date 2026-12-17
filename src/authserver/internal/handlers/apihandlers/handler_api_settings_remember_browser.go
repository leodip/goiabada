package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

const (
	minRememberBrowserLifetimeDays = 1
	maxRememberBrowserLifetimeDays = 90
)

// HandleConsoleVerificationPost serves the console's authenticated session transport.
// The console uses the policy for guidance. The Admin API checks the live policy itself.
func HandleConsoleVerificationPost(w http.ResponseWriter, r *http.Request) {
	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		writeInternalServerError(w, r, reqctx.ErrNoSettings)
		return
	}
	writeJSON(w, r, http.StatusOK, api.ConsoleVerificationResponse{AdminVerification: settings.AdminVerification})
}

// HandleSettingsRememberBrowserGet - GET /api/v1/admin/settings/remember-browser
func HandleSettingsRememberBrowserGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		resp := api.SettingsRememberBrowserResponse{
			Enabled:           settings.RememberBrowserEnabled,
			LifetimeDays:      settings.RememberBrowserLifetimeDays,
			AdminVerification: settings.AdminVerification,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}

// settingsRememberBrowserDatabase is what the remembered-browser settings endpoint needs: the
// settings save and the atomic remembered-browser policy transition inside the same transaction.
type settingsRememberBrowserDatabase interface {
	settingsSaveDatabase
	DeleteAllRememberedBrowsers(ctx context.Context, tx *sql.Tx) (int64, error)
	CapRememberedBrowserExpiries(ctx context.Context, tx *sql.Tx, lifetimeDays int) (int64, error)
}

// HandleSettingsRememberBrowserPut - PUT /api/v1/admin/settings/remember-browser
func HandleSettingsRememberBrowserPut(
	database settingsRememberBrowserDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		currentSettings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		dec := json.NewDecoder(r.Body)
		var req *api.UpdateSettingsRememberBrowserRequest
		if err := dec.Decode(&req); err != nil || req == nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Existing callers send enabled and lifetimeDays. Omission of the newer
		// verification field preserves the stored policy, even after a concurrent edit.
		if req.Enabled == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsRememberBrowserEnabledRequired, nil))
			return
		}
		if req.LifetimeDays == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsRememberBrowserLifetimeDaysRequired, nil))
			return
		}
		if req.AdminVerification != nil && !record.ValidAdminVerification(*req.AdminVerification) {
			writeJSONError(w, "Invalid adminVerification", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		enabled := *req.Enabled
		lifetimeDays := *req.LifetimeDays
		if lifetimeDays < minRememberBrowserLifetimeDays || lifetimeDays > maxRememberBrowserLifetimeDays {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsRememberBrowserLifetimeDaysOutOfRange, map[string]any{
				"min": minRememberBrowserLifetimeDays,
				"max": maxRememberBrowserLifetimeDays,
			}))
			return
		}

		// Apply updates onto the row as stored when the save runs (#407) and execute the
		// remembered-browser storage transition in the same AcquireSettingsRow transaction so
		// disabling deletes all rows and shortening caps surviving deadlines atomically (#1168,
		// #1169 decisions 1, 4 and 7). The old values and transition outcome are read under the
		// save's lock and reset on every deadlock retry (#1170 decision 5).
		var oldVals map[string]interface{}
		var oldPolicy rememberedbrowser.Policy
		var transitionResult rememberedbrowser.PolicyTransitionResult
		newPolicy := rememberedbrowser.Policy{
			Enabled:      enabled,
			LifetimeDays: lifetimeDays,
		}
		saved, err := saveSettingsSectionInTx(r.Context(), database, currentSettings.ID,
			func(stored *record.Settings) error {
				transitionResult = rememberedbrowser.PolicyTransitionResult{}
				oldVals = rememberBrowserSettingsAuditValues(stored)
				oldPolicy = rememberedbrowser.Policy{
					Enabled:      stored.RememberBrowserEnabled,
					LifetimeDays: stored.RememberBrowserLifetimeDays,
				}
				if req.AdminVerification != nil {
					stored.AdminVerification = *req.AdminVerification
				}
				stored.RememberBrowserEnabled = enabled
				stored.RememberBrowserLifetimeDays = lifetimeDays
				return nil
			},
			func(tx *sql.Tx, _ *record.Settings) error {
				transitionResult = rememberedbrowser.PolicyTransitionResult{}
				attemptResult, transErr := rememberedbrowser.ApplyPolicyTransitionTx(r.Context(), database, tx, oldPolicy, newPolicy)
				if transErr != nil {
					return transErr
				}
				transitionResult = attemptResult
				return nil
			},
		)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		loggedInUser := callerSubject(r)
		auditLogger.Log(r.Context(), audit.EventUpdatedRememberBrowserSettings, map[string]interface{}{
			"logged_in_user": loggedInUser,
			"old":            oldVals,
			"new":            rememberBrowserSettingsAuditValues(saved),
		})
		rememberedbrowser.LogPolicyTransition(r.Context(), auditLogger, adminActorSource(r), loggedInUser, transitionResult)

		resp := api.SettingsRememberBrowserResponse{
			Enabled:           saved.RememberBrowserEnabled,
			LifetimeDays:      saved.RememberBrowserLifetimeDays,
			AdminVerification: saved.AdminVerification,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}

// rememberBrowserSettingsAuditValues is the remembered-browser policy settings as
// updated_remember_browser_settings records them under old and new.
func rememberBrowserSettingsAuditValues(settings *record.Settings) map[string]interface{} {
	return map[string]interface{}{
		"enabled":            settings.RememberBrowserEnabled,
		"lifetime_days":      settings.RememberBrowserLifetimeDays,
		"admin_verification": settings.AdminVerification,
	}
}
