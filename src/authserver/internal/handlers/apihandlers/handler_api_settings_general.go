package apihandlers

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/issuerlength"
)

// HandleSettingsGeneralGet - GET /api/v1/admin/settings/general
func HandleSettingsGeneralGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		resp := api.SettingsGeneralResponse{
			AppName:                 settings.AppName,
			Issuer:                  settings.Issuer,
			SelfRegistrationEnabled: settings.SelfRegistrationEnabled,
			SelfRegistrationRequiresEmailVerification: settings.SelfRegistrationRequiresEmailVerification,
			DynamicClientRegistrationEnabled:          settings.DynamicClientRegistrationEnabled,
			PasswordPolicy:                            settings.PasswordPolicy.String(),
			PKCERequired:                              settings.PKCERequired,
			ImplicitFlowEnabled:                       settings.ImplicitFlowEnabled,
			ResourceOwnerPasswordCredentialsEnabled:   settings.ResourceOwnerPasswordCredentialsEnabled,
			AccountDeletionEnabled:                    settings.AccountDeletionEnabled,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}

// settingsGeneralDatabase is what the general settings endpoint needs: the settings save.
type settingsGeneralDatabase interface {
	settingsSaveDatabase
}

// HandleSettingsGeneralPut - PUT /api/v1/admin/settings/general. baseURL is the auth server's
// configured base URL, the one http issuer the rule accepts alongside https issuers.
func HandleSettingsGeneralPut(
	database settingsGeneralDatabase,
	auditLogger AuditLogger,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		currentSettings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		var req api.UpdateSettingsGeneralRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validation: AppName, the rule the first start holds GOIABADA_APPNAME to (#646)
		appName, err := accountvalidation.ValidateAppName(req.AppName)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validation: Issuer. The length limit and angle-bracket refusal (#275) hold every save,
		// an unchanged issuer included, and run before the issuer rule so values already refused by
		// them (such as https://example.org/<b> or a >60-unit non-ASCII issuer) keep their existing
		// error codes instead of the stricter RFC 3986 grammar answering first (#713). Only the
		// issuer rule is limited to an issuer that differs from the stored one: a stored issuer the
		// rule refuses stands until the operator changes it, because changing it makes every relying
		// party that checks iss reject tokens until reconfigured, so the operator picks the moment,
		// and the other general settings still save around it (#576 decision 4).
		issuer := strings.TrimSpace(req.Issuer)
		if issuerlength.Check(issuer) != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralIssuerTooLong, map[string]any{"max": issuerlength.Max}))
			return
		}
		if err = accountvalidation.ValidateNoAngleBrackets(issuer, i18n.ErrCodeSettingsIssuerAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}
		if issuer != currentSettings.Issuer && !oidc.IssuerIsAcceptable(issuer, baseURL) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralIssuerURIInvalid, nil))
			return
		}

		// Validation: Password policy
		passwordPolicy, err := record.PasswordPolicyFromString(strings.TrimSpace(req.PasswordPolicy))
		if err != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralPasswordPolicyInvalid, nil))
			return
		}

		// The account deletion choice is required: a PUT replaces the whole section, and an absent or
		// null value read as false would turn deletion off for a caller that does not know the field
		// (#783 decision 5).
		if req.AccountDeletionEnabled == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralAccountDeletionEnabledRequired, nil))
			return
		}

		// Apply updates, onto the row as stored when the save runs (#407)
		saved, err := saveSettingsSection(r.Context(), database, currentSettings.ID, func(stored *record.Settings) {
			stored.AppName = appName
			stored.Issuer = issuer
			stored.SelfRegistrationEnabled = req.SelfRegistrationEnabled
			// Stored as sent, whether or not self-registration is on. It does nothing while
			// self-registration is off, since the registration page is then a 404, so keeping it
			// costs nothing, and clearing it did: an administrator who turned self-registration off
			// and on again got it back without email verification, which makes which addresses
			// have an account discoverable, with nothing on the page saying it had changed.
			stored.SelfRegistrationRequiresEmailVerification = req.SelfRegistrationRequiresEmailVerification
			stored.DynamicClientRegistrationEnabled = req.DynamicClientRegistrationEnabled
			stored.PasswordPolicy = passwordPolicy
			stored.PKCERequired = req.PKCERequired
			stored.ImplicitFlowEnabled = req.ImplicitFlowEnabled
			stored.ResourceOwnerPasswordCredentialsEnabled = req.ResourceOwnerPasswordCredentialsEnabled
			stored.AccountDeletionEnabled = *req.AccountDeletionEnabled
		})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventUpdatedGeneralSettings, map[string]interface{}{
			"logged_in_user": callerSubject(r),
		})

		resp := api.SettingsGeneralResponse{
			AppName:                 saved.AppName,
			Issuer:                  saved.Issuer,
			SelfRegistrationEnabled: saved.SelfRegistrationEnabled,
			SelfRegistrationRequiresEmailVerification: saved.SelfRegistrationRequiresEmailVerification,
			DynamicClientRegistrationEnabled:          saved.DynamicClientRegistrationEnabled,
			PasswordPolicy:                            saved.PasswordPolicy.String(),
			PKCERequired:                              saved.PKCERequired,
			ImplicitFlowEnabled:                       saved.ImplicitFlowEnabled,
			ResourceOwnerPasswordCredentialsEnabled:   saved.ResourceOwnerPasswordCredentialsEnabled,
			AccountDeletionEnabled:                    saved.AccountDeletionEnabled,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}
