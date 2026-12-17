package adminsettingshandlers

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/confirmationdraft"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

const (
	rememberBrowserSettingsPath    = "/admin/settings/remember-browser"
	rememberBrowserConfirmPath     = "/admin/settings/remember-browser/confirm"
	minRememberBrowserLifetimeDays = 1
	maxRememberBrowserLifetimeDays = 90
	rememberBrowserDraftTTL        = 30 * time.Minute
	maxRememberBrowserDrafts       = 5
)

type rememberBrowserDraft struct {
	CurrentVerification  string `json:"curVerification"`
	ProposedVerification string `json:"propVerification"`
	ID                   string `json:"id"`
	Subject              string `json:"sub"`
	CurrentEnabled       bool   `json:"curEnabled"`
	CurrentLifetimeDays  int    `json:"curDays"`
	ProposedEnabled      bool   `json:"propEnabled"`
	ProposedLifetimeDays int    `json:"propDays"`
	ExpiresAt            int64  `json:"expiresAt"`
}

func (d rememberBrowserDraft) DraftID() string       { return d.ID }
func (d rememberBrowserDraft) DraftExpiresAt() int64 { return d.ExpiresAt }

// settingsRememberBrowserReadAPI is what the remembered-browser settings page needs to read.
type settingsRememberBrowserReadAPI interface {
	GetSettingsRememberBrowser(ctx context.Context, accessToken string) (*api.SettingsRememberBrowserResponse, error)
}

// settingsRememberBrowserWriteAPI is what saving or confirming remembered-browser settings needs:
// a fresh read to detect irreversible transitions and drift, plus the full PUT write.
type settingsRememberBrowserWriteAPI interface {
	settingsRememberBrowserReadAPI
	UpdateSettingsRememberBrowser(ctx context.Context, accessToken string, request *api.UpdateSettingsRememberBrowserRequest) (*api.SettingsRememberBrowserResponse, error)
}

func HandleRememberBrowserGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsRememberBrowserReadAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		apiResp, err := apiClient.GetSettingsRememberBrowser(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, draftExpired := sess.TakeFlash(r.URL.Path, "draftExpired")
		if savedSuccessfully || draftExpired {
			if err = httpSession.Save(r, w, sess); err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"settings":          settingsRememberBrowserFromAPI(apiResp),
			"savedSuccessfully": savedSuccessfully,
			"draftExpired":      draftExpired,
			"formAction":        rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath),
		}

		if err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_remember_browser.html", bind); err != nil {
			httpHelper.InternalServerError(w, r, err)
		}
	}
}

func HandleRememberBrowserPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsRememberBrowserWriteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {
	return handleRememberBrowserPost(httpHelper, httpSession, apiClient, settingsCache, signIn, baseURL, utcNow)
}

func handleRememberBrowserPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsRememberBrowserWriteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
	nowFunc func() time.Time,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		parseErr := r.ParseForm()
		form, proposedEnabled, proposedDays, errorMsg, errorField := parseRememberBrowserSubmission(r.Context(), r.PostForm, parseErr)

		renderFormError := func(message, field string) {
			bind := map[string]interface{}{
				"settings":   form,
				"error":      message,
				"errorField": field,
				"formAction": rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath),
			}
			if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_remember_browser.html", bind); err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		if errorMsg != "" {
			renderFormError(errorMsg, errorField)
			return
		}

		accessToken := jwtInfo.TokenResponse.AccessToken
		current, err := apiClient.GetSettingsRememberBrowser(r.Context(), accessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearRememberBrowserDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, rememberBrowserSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderFormError(message, "")
			})
			return
		}

		if requiresRememberBrowserConfirmation(current.Enabled, current.LifetimeDays, proposedEnabled, proposedDays) {
			subject := verifiedJWTSubject(jwtInfo)
			if subject == "" {
				httpHelper.InternalServerError(w, r, errs.New("verified user subject is missing"))
				return
			}

			sess, sessErr := httpSession.Get(r, builtin.AdminConsoleSessionName)
			if sessErr != nil {
				httpHelper.InternalServerError(w, r, sessErr)
				return
			}

			draft, draftErr := createAndSaveRememberBrowserDraft(httpSession, w, r, sess, subject, current.Enabled, current.LifetimeDays, proposedEnabled, proposedDays, current.AdminVerification, form.AdminVerification, nowFunc())
			if draftErr != nil {
				httpHelper.InternalServerError(w, r, draftErr)
				return
			}

			renderRememberBrowserConfirmPage(httpHelper, w, r, draft, "")
			return
		}

		updateReq := &api.UpdateSettingsRememberBrowserRequest{
			Enabled:      &proposedEnabled,
			LifetimeDays: &proposedDays,
		}
		if form.AdminVerification != "" {
			updateReq.AdminVerification = &form.AdminVerification
		}
		if _, err = apiClient.UpdateSettingsRememberBrowser(r.Context(), accessToken, updateReq); err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearRememberBrowserDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, rememberBrowserSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderFormError(message, render.ErrorField(err, rememberBrowserErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		if settingsCache != nil {
			settingsCache.Invalidate()
		}
		sess.SetFlash(rememberBrowserSettingsPath, "savedSuccessfully", "true")
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath), http.StatusFound)
	}
}

func HandleRememberBrowserConfirmPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsRememberBrowserWriteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {
	return handleRememberBrowserConfirmPost(httpHelper, httpSession, apiClient, settingsCache, signIn, baseURL, utcNow)
}

func handleRememberBrowserConfirmPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsRememberBrowserWriteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
	nowFunc func() time.Time,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		parseErr := r.ParseForm()

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		redirectDraftExpired := func() {
			sess.SetFlash(rememberBrowserSettingsPath, "draftExpired", "true")
			if saveErr := httpSession.Save(r, w, sess); saveErr != nil {
				httpHelper.InternalServerError(w, r, saveErr)
				return
			}
			http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath), http.StatusFound)
		}

		now := nowFunc()
		draftID, okDraft := parseSingleBodyString(r.PostForm, "draft")
		if parseErr != nil || !okDraft || draftID == "" {
			loadAndPruneRememberBrowserDrafts(sess, now)
			redirectDraftExpired()
			return
		}

		draft, found := consumeRememberBrowserDraft(sess, draftID, now)
		if !found {
			redirectDraftExpired()
			return
		}

		subject := verifiedJWTSubject(jwtInfo)
		if subject == "" || draft.Subject == "" || draft.Subject != subject {
			delete(sess.Values, sessionkeys.RememberBrowserSettingsDrafts)
			redirectDraftExpired()
			return
		}

		// Persist consumption before any further check or API call so a draft can never be used
		// twice and a failed session save never performs an unguarded write.
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		expCurEnabled, okCurEnabled := parseSingleBodyBool(r.PostForm, "expectedCurrentEnabled")
		expCurDays, okCurDays := parseSingleBodyDays(r.PostForm, "expectedCurrentLifetimeDays")
		subPropEnabled, okPropEnabled := parseSingleBodyBool(r.PostForm, "proposedEnabled")
		subPropDays, okPropDays := parseSingleBodyDays(r.PostForm, "proposedLifetimeDays")

		if !okCurEnabled || !okCurDays || !okPropEnabled || !okPropDays ||
			expCurEnabled != draft.CurrentEnabled ||
			expCurDays != draft.CurrentLifetimeDays ||
			subPropEnabled != draft.ProposedEnabled ||
			subPropDays != draft.ProposedLifetimeDays ||
			draft.ProposedLifetimeDays < minRememberBrowserLifetimeDays ||
			draft.ProposedLifetimeDays > maxRememberBrowserLifetimeDays ||
			!validProposedVerification(draft.ProposedVerification) ||
			!requiresRememberBrowserConfirmation(draft.CurrentEnabled, draft.CurrentLifetimeDays, draft.ProposedEnabled, draft.ProposedLifetimeDays) {
			redirectDraftExpired()
			return
		}

		renderFormWith := func(form SettingsRememberBrowser, message, field string) {
			bind := map[string]interface{}{
				"settings":   form,
				"error":      message,
				"errorField": field,
				"formAction": rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath),
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_remember_browser.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		proposedForm := settingsRememberBrowserFromValues(draft.ProposedEnabled, draft.ProposedLifetimeDays)
		proposedForm.AdminVerification = draft.ProposedVerification
		accessToken := jwtInfo.TokenResponse.AccessToken

		// Re-read current settings before writing so any concurrent change since review stops the
		// write and offers a fresh review against the updated state.
		fresh, err := apiClient.GetSettingsRememberBrowser(r.Context(), accessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearRememberBrowserDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, rememberBrowserSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderFormWith(proposedForm, message, "")
			})
			return
		}

		if fresh.Enabled != draft.CurrentEnabled || fresh.LifetimeDays != draft.CurrentLifetimeDays || fresh.AdminVerification != draft.CurrentVerification {
			if requiresRememberBrowserConfirmation(fresh.Enabled, fresh.LifetimeDays, draft.ProposedEnabled, draft.ProposedLifetimeDays) {
				freshDraft, draftErr := createAndSaveRememberBrowserDraft(
					httpSession, w, r, sess, subject,
					fresh.Enabled, fresh.LifetimeDays,
					draft.ProposedEnabled, draft.ProposedLifetimeDays, fresh.AdminVerification, draft.ProposedVerification,
					nowFunc(),
				)
				if draftErr != nil {
					httpHelper.InternalServerError(w, r, draftErr)
					return
				}
				renderRememberBrowserConfirmPage(httpHelper, w, r, freshDraft,
					i18n.T(r.Context(), "adminconsole.admin_settings.remember_browser.confirm.drift_review"))
				return
			}

			renderFormWith(
				settingsRememberBrowserFromAPI(fresh),
				i18n.T(r.Context(), "adminconsole.admin_settings.remember_browser.confirm.drift_changed"),
				"",
			)
			return
		}

		proposedEnabled := draft.ProposedEnabled
		proposedDays := draft.ProposedLifetimeDays
		updateReq := &api.UpdateSettingsRememberBrowserRequest{
			Enabled:      &proposedEnabled,
			LifetimeDays: &proposedDays,
		}
		if proposedForm.AdminVerification != "" {
			updateReq.AdminVerification = &proposedForm.AdminVerification
		}
		if _, err = apiClient.UpdateSettingsRememberBrowser(r.Context(), accessToken, updateReq); err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearRememberBrowserDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, rememberBrowserSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderFormWith(proposedForm, message, render.ErrorField(err, rememberBrowserErrorFields))
			})
			return
		}

		if settingsCache != nil {
			settingsCache.Invalidate()
		}
		sess.SetFlash(rememberBrowserSettingsPath, "savedSuccessfully", "true")
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath), http.StatusFound)
	}
}

func utcNow() time.Time {
	return time.Now().UTC()
}

func verifiedJWTSubject(jwtInfo oauthclient.JWTInfo) string {
	if jwtInfo.IDToken == nil {
		return ""
	}
	return strings.TrimSpace(jwtInfo.IDToken.StringClaim("sub"))
}

func requiresRememberBrowserConfirmation(currentEnabled bool, currentDays int, proposedEnabled bool, proposedDays int) bool {
	if currentEnabled && !proposedEnabled {
		return true
	}
	if currentEnabled && proposedEnabled && proposedDays < currentDays {
		return true
	}
	return false
}

func settingsRememberBrowserFromAPI(resp *api.SettingsRememberBrowserResponse) SettingsRememberBrowser {
	if resp == nil {
		return SettingsRememberBrowser{}
	}
	form := settingsRememberBrowserFromValues(resp.Enabled, resp.LifetimeDays)
	form.AdminVerification = resp.AdminVerification
	return form
}

func settingsRememberBrowserFromValues(enabled bool, lifetimeDays int) SettingsRememberBrowser {
	return SettingsRememberBrowser{
		Enabled:         strconv.FormatBool(enabled),
		LifetimeDays:    strconv.Itoa(lifetimeDays),
		EnabledBool:     enabled,
		LifetimeDaysInt: lifetimeDays,
	}
}

func parseRememberBrowserSubmission(
	ctx context.Context,
	postForm url.Values,
	parseErr error,
) (SettingsRememberBrowser, bool, int, string, string) {
	var form SettingsRememberBrowser
	if parseErr != nil {
		return form, false, 0, i18n.T(ctx, "handler.settings_remember_browser.enabled_required"), "rememberBrowserEnabled"
	}

	form.AdminVerification = postForm.Get("adminVerification")
	enabledVals := postForm["rememberBrowserEnabled"]
	daysVals := postForm["lifetimeDays"]

	if len(enabledVals) == 1 {
		trimmed := strings.TrimSpace(enabledVals[0])
		if trimmed == "true" || trimmed == "false" {
			form.Enabled = trimmed
		}
	}
	if len(daysVals) == 1 {
		form.LifetimeDays = daysVals[0]
	}

	// Keep the unselected option on retries even if another field is also invalid.
	// Otherwise the browser would select the first policy (trust) on redraw.
	if len(postForm["adminVerification"]) > 1 || !validProposedVerification(form.AdminVerification) {
		form.AdminVerification = ""
		return form, false, 0, i18n.T(ctx, "adminconsole.refusal.settings_remember_browser.verification_invalid"), "adminVerification"
	}

	if len(enabledVals) == 0 || (len(enabledVals) == 1 && strings.TrimSpace(enabledVals[0]) == "") {
		return form, false, 0, i18n.T(ctx, "handler.settings_remember_browser.enabled_required"), "rememberBrowserEnabled"
	}
	if len(enabledVals) > 1 {
		return form, false, 0, i18n.T(ctx, "adminconsole.refusal.settings_remember_browser.enabled_invalid"), "rememberBrowserEnabled"
	}
	var enabled bool
	switch strings.TrimSpace(enabledVals[0]) {
	case "true":
		enabled = true
	case "false":
		enabled = false
	default:
		return form, false, 0, i18n.T(ctx, "adminconsole.refusal.settings_remember_browser.enabled_invalid"), "rememberBrowserEnabled"
	}

	if len(daysVals) == 0 || (len(daysVals) == 1 && strings.TrimSpace(daysVals[0]) == "") {
		return form, false, 0, i18n.T(ctx, "handler.settings_remember_browser.lifetime_days_required"), "lifetimeDays"
	}
	if len(daysVals) > 1 {
		return form, false, 0, i18n.T(ctx, "adminconsole.refusal.settings_remember_browser.lifetime_days_invalid"), "lifetimeDays"
	}
	trimmedDays := strings.TrimSpace(daysVals[0])
	if strings.HasPrefix(trimmedDays, "+") {
		return form, false, 0, i18n.T(ctx, "adminconsole.refusal.settings_remember_browser.lifetime_days_invalid"), "lifetimeDays"
	}
	daysInt, err := strconv.Atoi(trimmedDays)
	if err != nil {
		return form, false, 0, i18n.T(ctx, "adminconsole.refusal.settings_remember_browser.lifetime_days_invalid"), "lifetimeDays"
	}
	if daysInt < minRememberBrowserLifetimeDays || daysInt > maxRememberBrowserLifetimeDays {
		return form, false, 0, i18n.T(ctx, "handler.settings_remember_browser.lifetime_days_out_of_range", map[string]any{
			"min": minRememberBrowserLifetimeDays,
			"max": maxRememberBrowserLifetimeDays,
		}), "lifetimeDays"
	}

	form.EnabledBool = enabled
	form.LifetimeDaysInt = daysInt
	return form, enabled, daysInt, "", ""
}

// An omitted or empty policy leaves the stored setting unchanged.
func validProposedVerification(policy string) bool {
	return policy == "" || policy == "trust" || policy == "entry" || policy == "selective"
}

func parseSingleBodyString(postForm url.Values, key string) (string, bool) {
	vals := postForm[key]
	if len(vals) != 1 {
		return "", false
	}
	return strings.TrimSpace(vals[0]), true
}

func parseSingleBodyBool(postForm url.Values, key string) (bool, bool) {
	raw, ok := parseSingleBodyString(postForm, key)
	if !ok {
		return false, false
	}
	switch raw {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func parseSingleBodyDays(postForm url.Values, key string) (int, bool) {
	raw, ok := parseSingleBodyString(postForm, key)
	if !ok || raw == "" || strings.HasPrefix(raw, "+") {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return n, true
}

func createAndSaveRememberBrowserDraft(
	httpSession sessionstore.Store,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	subject string,
	currentEnabled bool,
	currentDays int,
	proposedEnabled bool,
	proposedDays int,
	currentVerification, proposedVerification string,
	now time.Time,
) (rememberBrowserDraft, error) {
	draftID, err := confirmationdraft.NewID()
	if err != nil {
		return rememberBrowserDraft{}, err
	}
	draft := rememberBrowserDraft{
		ID:                   draftID,
		Subject:              subject,
		CurrentEnabled:       currentEnabled,
		CurrentLifetimeDays:  currentDays,
		ProposedEnabled:      proposedEnabled,
		ProposedLifetimeDays: proposedDays,
		CurrentVerification:  currentVerification,
		ProposedVerification: proposedVerification,
		ExpiresAt:            now.Add(rememberBrowserDraftTTL).Unix(),
	}
	if err = upsertRememberBrowserDraft(sess, draft, now); err != nil {
		return rememberBrowserDraft{}, err
	}
	if err = httpSession.Save(r, w, sess); err != nil {
		return rememberBrowserDraft{}, err
	}
	return draft, nil
}

func renderRememberBrowserConfirmPage(
	httpHelper HTTPHelper,
	w http.ResponseWriter,
	r *http.Request,
	draft rememberBrowserDraft,
	errorMsg string,
) {
	isDisabling := draft.CurrentEnabled && !draft.ProposedEnabled
	bind := map[string]interface{}{
		"draftId":                 draft.ID,
		"proposedVerification":    draft.ProposedVerification,
		"currentEnabled":          strconv.FormatBool(draft.CurrentEnabled),
		"currentEnabledBool":      draft.CurrentEnabled,
		"currentLifetimeDays":     strconv.Itoa(draft.CurrentLifetimeDays),
		"currentLifetimeDaysInt":  draft.CurrentLifetimeDays,
		"proposedEnabled":         strconv.FormatBool(draft.ProposedEnabled),
		"proposedEnabledBool":     draft.ProposedEnabled,
		"proposedLifetimeDays":    strconv.Itoa(draft.ProposedLifetimeDays),
		"proposedLifetimeDaysInt": draft.ProposedLifetimeDays,
		"isDisabling":             isDisabling,
		"error":                   errorMsg,
		"formAction":              rememberBrowserPathWithUILocales(r, rememberBrowserConfirmPath),
		"backHref":                rememberBrowserPathWithUILocales(r, rememberBrowserSettingsPath),
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_remember_browser_confirm.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

func rememberBrowserPathWithUILocales(r *http.Request, path string) string {
	if r == nil || r.URL == nil {
		return path
	}
	tags := i18n.SanitizeUILocales(r.URL.Query().Get("ui_locales"))
	if len(tags) == 0 {
		return path
	}
	q := url.Values{}
	q.Set("ui_locales", strings.Join(tags, " "))
	return path + "?" + q.Encode()
}

func clearRememberBrowserDraftsOnStepUp(
	httpSession sessionstore.Store,
	w http.ResponseWriter,
	r *http.Request,
	jwtInfo oauthclient.JWTInfo,
) error {
	if verifiedJWTSubject(jwtInfo) == "" || httpSession == nil {
		return nil
	}
	sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
	if err != nil {
		return err
	}
	if sess.Values[sessionkeys.RememberBrowserSettingsDrafts] == nil {
		return nil
	}
	delete(sess.Values, sessionkeys.RememberBrowserSettingsDrafts)
	return httpSession.Save(r, w, sess)
}

func loadAndPruneRememberBrowserDrafts(sess *sessionstore.Session, now time.Time) []rememberBrowserDraft {
	if sess == nil {
		return nil
	}
	raw, ok := sess.Values[sessionkeys.RememberBrowserSettingsDrafts].(string)
	if !ok || raw == "" {
		return nil
	}
	var drafts []rememberBrowserDraft
	if err := json.Unmarshal([]byte(raw), &drafts); err != nil {
		delete(sess.Values, sessionkeys.RememberBrowserSettingsDrafts)
		return nil
	}
	live, pruned := confirmationdraft.PruneExpired(drafts, now)
	if pruned {
		if len(live) == 0 {
			delete(sess.Values, sessionkeys.RememberBrowserSettingsDrafts)
		} else if encoded, err := json.Marshal(live); err == nil {
			sess.Values[sessionkeys.RememberBrowserSettingsDrafts] = string(encoded)
		}
	}
	return live
}

func storeRememberBrowserDrafts(sess *sessionstore.Session, drafts []rememberBrowserDraft) error {
	if len(drafts) == 0 {
		delete(sess.Values, sessionkeys.RememberBrowserSettingsDrafts)
		return nil
	}
	encoded, err := json.Marshal(drafts)
	if err != nil {
		return errs.Wrap(err, "unable to encode remembered-browser confirmation drafts")
	}
	sess.Values[sessionkeys.RememberBrowserSettingsDrafts] = string(encoded)
	return nil
}

func upsertRememberBrowserDraft(sess *sessionstore.Session, draft rememberBrowserDraft, now time.Time) error {
	drafts := loadAndPruneRememberBrowserDrafts(sess, now)
	filtered := make([]rememberBrowserDraft, 0, len(drafts)+1)
	for _, existing := range drafts {
		if existing.ID != draft.ID {
			filtered = append(filtered, existing)
		}
	}
	filtered = append(filtered, draft)
	filtered = confirmationdraft.KeepLatest(filtered, maxRememberBrowserDrafts)
	return storeRememberBrowserDrafts(sess, filtered)
}

func consumeRememberBrowserDraft(sess *sessionstore.Session, draftID string, now time.Time) (rememberBrowserDraft, bool) {
	drafts := loadAndPruneRememberBrowserDrafts(sess, now)
	if len(drafts) == 0 || draftID == "" {
		return rememberBrowserDraft{}, false
	}
	var matched rememberBrowserDraft
	found := false
	remaining := make([]rememberBrowserDraft, 0, len(drafts))
	for _, d := range drafts {
		if !found && subtle.ConstantTimeCompare([]byte(d.ID), []byte(draftID)) == 1 {
			matched = d
			found = true
			continue
		}
		remaining = append(remaining, d)
	}
	if !found {
		return rememberBrowserDraft{}, false
	}
	_ = storeRememberBrowserDrafts(sess, remaining)
	return matched, true
}
