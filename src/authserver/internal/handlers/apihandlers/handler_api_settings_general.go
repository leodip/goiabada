package apihandlers

import (
	"errors"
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
			AccountHubEnabled:                         settings.AccountHubEnabled,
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
		if _, ok := decodePutBody(w, r, &req, putDecodeOptions{
			missingRefusals: map[string]putFieldRefusal{
				"appName":                localizedRequiredField(i18n.ErrCodeSettingsGeneralAppNameRequired, "appName"),
				"accountDeletionEnabled": localizedRequiredField(i18n.ErrCodeSettingsGeneralAccountDeletionEnabledRequired, "accountDeletionEnabled"),
				"accountHubEnabled":      localizedRequiredField(i18n.ErrCodeSettingsGeneralAccountHubEnabledRequired, "accountHubEnabled"),
			},
		}); !ok {
			return
		}

		// Validation: AppName, the rule the first start holds GOIABADA_APPNAME to (#646)
		appName, err := accountvalidation.ValidateAppName(req.AppName)
		if err != nil {
			var localizedErr *i18n.LocalizedError
			if errors.As(err, &localizedErr) && localizedErr.Code == i18n.ErrCodeSettingsGeneralAppNameRequired {
				writeValidationError(w, r, refusalAt(localizedErr, "appName"))
				return
			}
			writeValidationError(w, r, err)
			return
		}

		// Validation: Issuer. A byte-for-byte unchanged stored issuer is preserved verbatim (an
		// older first start could seed a flag value with surrounding whitespace), while any newly
		// entered issuer is trimmed. For a changed issuer, the pre-#713 URL-shape check runs ahead
		// of the length and angle-bracket bounds so overlapping refusals (such as a query holding
		// angle brackets or exceeding 60 characters) keep issuer_uri_invalid, while values that
		// passed the prior URL check (such as https://example.org/<b> or an overlong non-ASCII
		// path) keep their existing length or angle-bracket codes before the stricter RFC 3986
		// grammar check runs (#275, #713). Only the issuer rule stands aside for an unchanged stored
		// issuer — and is re-checked against the locked row on each transaction attempt below — so
		// the other general settings still save around a legacy issuer (#576 decision 4).
		issuer := req.Issuer
		if req.Issuer != currentSettings.Issuer {
			issuer = strings.TrimSpace(req.Issuer)
		}
		issuerChanged := issuer != currentSettings.Issuer
		if issuerChanged && !oidc.IssuerHasValidURLShape(issuer, baseURL) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralIssuerURIInvalid, nil))
			return
		}
		if issuerlength.Check(issuer) != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralIssuerTooLong, map[string]any{"max": issuerlength.Max}))
			return
		}
		if err = accountvalidation.ValidateNoAngleBrackets(issuer, i18n.ErrCodeSettingsIssuerAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}
		needsUnchangedException := !oidc.IssuerIsAcceptable(issuer, baseURL)
		if issuerChanged && needsUnchangedException {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralIssuerURIInvalid, nil))
			return
		}

		// Validation: Password policy
		passwordPolicy, err := record.PasswordPolicyFromString(strings.TrimSpace(req.PasswordPolicy))
		if err != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralPasswordPolicyInvalid, nil))
			return
		}

		// accountDeletionEnabled and accountHubEnabled were verified present and non-null by decodePutBody.

		// Apply updates, onto the row as stored when the save runs (#407). When this save relies
		// on the unchanged-issuer exception, confirm on the locked row that it still holds that
		// exact legacy value so a concurrent save that corrected the issuer is never overwritten
		// with the legacy one (#713).
		saved, err := saveSettingsSectionOrRefuse(r.Context(), database, currentSettings.ID, func(stored *record.Settings) error {
			if needsUnchangedException && stored.Issuer != issuer {
				return i18n.NewLocalizedError(i18n.ErrCodeSettingsGeneralIssuerURIInvalid, nil)
			}
			stored.AppName = appName
			stored.Issuer = issuer
			stored.SelfRegistrationEnabled = req.SelfRegistrationEnabled
			// Stored as sent, whether or not self-registration is on. It does nothing while
			// self-registration is off, since the registration page is then a 404, so keeping it
			// costs nothing, and clearing it did: an administrator who turned self-registration off
			// and on again got it back without email verification, which makes which addresses
			// have an account discoverable, with nothing on the page saying it had changed.
			stored.SelfRegistrationRequiresEmailVerification = req.SelfRegistrationRequiresEmailVerification
			if !stored.SignupCompatible(stored.Identity()) {
				return i18n.NewLocalizedError(i18n.ErrCodeSignupNeedsEmail, nil)
			}
			stored.DynamicClientRegistrationEnabled = req.DynamicClientRegistrationEnabled
			stored.PasswordPolicy = passwordPolicy
			stored.PKCERequired = req.PKCERequired
			stored.ImplicitFlowEnabled = req.ImplicitFlowEnabled
			stored.ResourceOwnerPasswordCredentialsEnabled = req.ResourceOwnerPasswordCredentialsEnabled
			stored.AccountDeletionEnabled = *req.AccountDeletionEnabled
			stored.AccountHubEnabled = *req.AccountHubEnabled
			return nil
		})
		var refusal *i18n.LocalizedError
		if errors.As(err, &refusal) {
			writeValidationError(w, r, refusal)
			return
		}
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
			AccountHubEnabled:                         saved.AccountHubEnabled,
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}
