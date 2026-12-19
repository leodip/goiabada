package adminsettingshandlers

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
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
	"github.com/leodip/goiabada/core/signinmethodadvice"
)

const (
	signInMethodsSettingsPath = "/admin/settings/sign-in-methods"
	signInMethodsConfirmPath  = "/admin/settings/sign-in-methods/confirm"
	signInMethodsDraftTTL     = 30 * time.Minute
	maxSignInMethodsDrafts    = 5
)

type signInMethodsDraft struct {
	ID                       string                      `json:"id"`
	Subject                  string                      `json:"sub"`
	SavedLevel1              []string                    `json:"savedLevel1"`
	SavedLevel2              []string                    `json:"savedLevel2"`
	ProposedLevel1           []string                    `json:"proposedLevel1"`
	ProposedLevel2           []string                    `json:"proposedLevel2"`
	ReviewedSavedHints       []signinmethodadvice.Advice `json:"reviewedSavedHints"`
	ReviewedSavedWarnings    []signinmethodadvice.Advice `json:"reviewedSavedWarnings"`
	ReviewedProposedHints    []signinmethodadvice.Advice `json:"reviewedProposedHints"`
	ReviewedProposedWarnings []signinmethodadvice.Advice `json:"reviewedProposedWarnings"`
	ReviewedNewWarnings      []signinmethodadvice.Advice `json:"reviewedNewWarnings"`
	ReviewedAvailability     map[string]bool             `json:"reviewedAvailability"`
	ExpiresAt                int64                       `json:"expiresAt"`
}

func (d signInMethodsDraft) DraftID() string       { return d.ID }
func (d signInMethodsDraft) DraftExpiresAt() int64 { return d.ExpiresAt }

// settingsSignInMethodsReadAPI is what the sign-in methods settings page needs to read.
type settingsSignInMethodsReadAPI interface {
	GetSettingsSignInMethods(ctx context.Context, accessToken string) (*api.SettingsSignInMethodsResponse, error)
}

// settingsSignInMethodsWriteAPI is what saving, reordering or confirming sign-in methods needs:
// a fresh read for method metadata, warning comparison and drift detection, plus the full PUT write.
type settingsSignInMethodsWriteAPI interface {
	settingsSignInMethodsReadAPI
	UpdateSettingsSignInMethods(ctx context.Context, accessToken string, request *api.UpdateSettingsSignInMethodsRequest) (*api.SettingsSignInMethodsResponse, error)
}

func HandleSignInMethodsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSignInMethodsReadAPI,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		apiResp, err := apiClient.GetSettingsSignInMethods(r.Context(), jwtInfo.TokenResponse.AccessToken)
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
		_, identifierSaved := sess.TakeFlash(r.URL.Path, "identifierSaved")
		identifierError, hasIdentifierError := sess.TakeFlash(r.URL.Path, "identifierError")
		if hasIdentifierError || identifierSaved || savedSuccessfully || draftExpired {
			if err = httpSession.Save(r, w, sess); err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"view":              buildSignInMethodsView(r.Context(), apiResp, apiResp.Level1, apiResp.Level2, "", true),
			"savedSuccessfully": savedSuccessfully,
			"identifierSaved":   identifierSaved,
			"identifierQuery":   r.URL.Query().Get("ui_locales"),
			"identifierError":   identifierError,
			"draftExpired":      draftExpired,
			"formAction":        rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath),
		}

		if err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html", bind); err != nil {
			httpHelper.InternalServerError(w, r, err)
		}
	}
}

func HandleSignInMethodsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSignInMethodsWriteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {
	return handleSignInMethodsPost(httpHelper, httpSession, apiClient, settingsCache, signIn, baseURL, utcNow)
}

func handleSignInMethodsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSignInMethodsWriteAPI,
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
		submittedL1 := postFormMethodSlice(r.PostForm, "level1")
		submittedL2 := postFormMethodSlice(r.PostForm, "level2")
		accessToken := jwtInfo.TokenResponse.AccessToken

		current, err := apiClient.GetSettingsSignInMethods(r.Context(), accessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearSignInMethodsDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, signInMethodsSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				field := signInMethodsErrorField(err)
				bind := map[string]interface{}{
					"view":       buildSignInMethodsSubmittedOnlyView(r.Context(), submittedL1, submittedL2, field),
					"error":      message,
					"errorField": field,
					"formAction": rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath),
				}
				if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html", bind); renderErr != nil {
					httpHelper.InternalServerError(w, r, renderErr)
				}
			})
			return
		}

		renderForm := func(level1, level2 []string, message, field string) {
			bind := map[string]interface{}{
				"view":       buildSignInMethodsView(r.Context(), current, level1, level2, field, false),
				"error":      message,
				"errorField": field,
				"formAction": rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath),
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		if parseErr != nil {
			renderForm(current.Level1, current.Level2, i18n.T(r.Context(), "adminconsole.error.unexpected"), "")
			return
		}

		// Move or preview redraws without writing to the API, using posted body values only (#1110 decision 8).
		if moveVals := r.PostForm["move"]; len(moveVals) > 0 {
			reorderedL1 := filterMovableSelections(current, 1, submittedL1)
			reorderedL2 := filterMovableSelections(current, 2, submittedL2)
			if len(moveVals) == 1 {
				if level, dir, methodID, okMove := parseMoveCommand(moveVals[0]); okMove {
					if level == 1 {
						reorderedL1 = applyMove(reorderedL1, methodID, dir)
					} else {
						reorderedL2 = applyMove(reorderedL2, methodID, dir)
					}
				}
			}
			renderForm(reorderedL1, reorderedL2, "", "")
			return
		}
		if action, okAction := parseOptionalSingleBodyString(r.PostForm, "action"); okAction && action == "preview" {
			renderForm(
				filterMovableSelections(current, 1, submittedL1),
				filterMovableSelections(current, 2, submittedL2),
				"", "",
			)
			return
		}

		// Require confirmation only when a valid-shaped proposal introduces new warnings compared
		// with saved settings (#1110 decision 9). Invalid proposals go straight to PUT so the API
		// returns its authoritative localized refusal and field pointer.
		if canOfferConfirmation(current, submittedL1, submittedL2) {
			savedHints := savedHintsForResponse(current)
			savedWarnings := savedWarningsForResponse(current)
			proposedAdvice := evaluateProposedAdvice(current, submittedL1, submittedL2)
			newWarnings := signinmethodadvice.NewWarnings(savedWarnings, proposedAdvice.Warnings)
			if len(newWarnings) > 0 {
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

				draft, draftErr := createAndSaveSignInMethodsDraft(
					httpSession, w, r, sess, subject,
					current,
					submittedL1, submittedL2,
					savedHints, savedWarnings, proposedAdvice, newWarnings,
					nowFunc(),
				)
				if draftErr != nil {
					httpHelper.InternalServerError(w, r, draftErr)
					return
				}

				renderSignInMethodsConfirmPage(httpHelper, w, r, current, draft, newWarnings, "")
				return
			}
		}

		updateReq := &api.UpdateSettingsSignInMethodsRequest{
			Level1: submittedL1,
			Level2: submittedL2,
		}
		if _, err = apiClient.UpdateSettingsSignInMethods(r.Context(), accessToken, updateReq); err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearSignInMethodsDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, signInMethodsSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderForm(submittedL1, submittedL2, message, signInMethodsErrorField(err))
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
		sess.SetFlash(signInMethodsSettingsPath, "savedSuccessfully", "true")
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath), http.StatusFound)
	}
}

func HandleSignInMethodsConfirmPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSignInMethodsWriteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {
	return handleSignInMethodsConfirmPost(httpHelper, httpSession, apiClient, settingsCache, signIn, baseURL, utcNow)
}

func handleSignInMethodsConfirmPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSignInMethodsWriteAPI,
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
			sess.SetFlash(signInMethodsSettingsPath, "draftExpired", "true")
			if saveErr := httpSession.Save(r, w, sess); saveErr != nil {
				httpHelper.InternalServerError(w, r, saveErr)
				return
			}
			http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath), http.StatusFound)
		}

		now := nowFunc()
		draftID, okDraft := parseSingleBodyString(r.PostForm, "draft")
		if parseErr != nil || !okDraft || draftID == "" {
			loadAndPruneSignInMethodsDrafts(sess, now)
			redirectDraftExpired()
			return
		}

		draft, found := consumeSignInMethodsDraft(sess, draftID, now)
		if !found {
			redirectDraftExpired()
			return
		}

		subject := verifiedJWTSubject(jwtInfo)
		if subject == "" || draft.Subject == "" || draft.Subject != subject {
			delete(sess.Values, sessionkeys.SignInMethodsSettingsDrafts)
			redirectDraftExpired()
			return
		}

		// Persist consumption before any further check or API call so a draft can never be used
		// twice and a failed session save never performs an unguarded write (#1110 decision 9).
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		intent, okIntent := parseOptionalSingleBodyString(r.PostForm, "intent")
		if !okIntent || (intent != "" && intent != "confirm" && intent != "edit") {
			redirectDraftExpired()
			return
		}

		expSavedL1, okSavedL1 := parseSingleBodyStringSliceJSON(r.PostForm, "expectedSavedLevel1")
		expSavedL2, okSavedL2 := parseSingleBodyStringSliceJSON(r.PostForm, "expectedSavedLevel2")
		subPropL1, okPropL1 := parseSingleBodyStringSliceJSON(r.PostForm, "proposedLevel1")
		subPropL2, okPropL2 := parseSingleBodyStringSliceJSON(r.PostForm, "proposedLevel2")

		if !okSavedL1 || !okSavedL2 || !okPropL1 || !okPropL2 ||
			!slices.Equal(expSavedL1, nonNilStrings(draft.SavedLevel1)) ||
			!slices.Equal(expSavedL2, nonNilStrings(draft.SavedLevel2)) ||
			!slices.Equal(subPropL1, nonNilStrings(draft.ProposedLevel1)) ||
			!slices.Equal(subPropL2, nonNilStrings(draft.ProposedLevel2)) ||
			len(draft.ProposedLevel1) == 0 || len(draft.ProposedLevel2) == 0 {
			redirectDraftExpired()
			return
		}

		accessToken := jwtInfo.TokenResponse.AccessToken

		// Re-read current settings before editing or writing so concurrent changes stop the write
		// and either issue a fresh review or return to the fresh form (#1110 decision 9).
		fresh, err := apiClient.GetSettingsSignInMethods(r.Context(), accessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearSignInMethodsDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, signInMethodsSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				field := signInMethodsErrorField(err)
				bind := map[string]interface{}{
					"view":       buildSignInMethodsSubmittedOnlyView(r.Context(), draft.ProposedLevel1, draft.ProposedLevel2, field),
					"error":      message,
					"errorField": field,
					"formAction": rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath),
				}
				if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html", bind); renderErr != nil {
					httpHelper.InternalServerError(w, r, renderErr)
				}
			})
			return
		}

		renderFormWith := func(level1, level2 []string, message, field string, useAPIAdvice bool) {
			bind := map[string]interface{}{
				"view":       buildSignInMethodsView(r.Context(), fresh, level1, level2, field, useAPIAdvice),
				"error":      message,
				"errorField": field,
				"formAction": rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath),
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		if intent == "edit" {
			renderFormWith(draft.ProposedLevel1, draft.ProposedLevel2, "", "", false)
			return
		}

		freshSavedHints := savedHintsForResponse(fresh)
		freshSavedWarnings := savedWarningsForResponse(fresh)
		freshProposedAdvice := evaluateProposedAdvice(fresh, draft.ProposedLevel1, draft.ProposedLevel2)
		freshNewWarnings := signinmethodadvice.NewWarnings(freshSavedWarnings, freshProposedAdvice.Warnings)
		freshAvailability := reviewedMethodAvailability(fresh, fresh.Level1, fresh.Level2, draft.ProposedLevel1, draft.ProposedLevel2)

		drifted := !slices.Equal(nonNilStrings(fresh.Level1), nonNilStrings(draft.SavedLevel1)) ||
			!slices.Equal(nonNilStrings(fresh.Level2), nonNilStrings(draft.SavedLevel2)) ||
			!maps.Equal(freshAvailability, draft.ReviewedAvailability) ||
			!adviceSlicesEqual(freshSavedHints, draft.ReviewedSavedHints) ||
			!adviceSlicesEqual(freshSavedWarnings, draft.ReviewedSavedWarnings) ||
			!adviceSlicesEqual(freshProposedAdvice.Hints, draft.ReviewedProposedHints) ||
			!adviceSlicesEqual(freshProposedAdvice.Warnings, draft.ReviewedProposedWarnings) ||
			!adviceSlicesEqual(freshNewWarnings, draft.ReviewedNewWarnings)

		if drifted {
			if len(freshNewWarnings) > 0 && canOfferConfirmation(fresh, draft.ProposedLevel1, draft.ProposedLevel2) {
				freshDraft, draftErr := createAndSaveSignInMethodsDraft(
					httpSession, w, r, sess, subject,
					fresh,
					draft.ProposedLevel1, draft.ProposedLevel2,
					freshSavedHints, freshSavedWarnings, freshProposedAdvice, freshNewWarnings,
					nowFunc(),
				)
				if draftErr != nil {
					httpHelper.InternalServerError(w, r, draftErr)
					return
				}
				renderSignInMethodsConfirmPage(httpHelper, w, r, fresh, freshDraft, freshNewWarnings,
					i18n.T(r.Context(), "adminconsole.admin_settings.sign_in_methods.confirm.drift_review"))
				return
			}

			renderFormWith(
				fresh.Level1, fresh.Level2,
				i18n.T(r.Context(), "adminconsole.admin_settings.sign_in_methods.confirm.drift_changed"),
				"",
				true,
			)
			return
		}

		if len(freshNewWarnings) == 0 {
			renderFormWith(
				fresh.Level1, fresh.Level2,
				i18n.T(r.Context(), "adminconsole.admin_settings.sign_in_methods.confirm.drift_changed"),
				"",
				true,
			)
			return
		}

		updateReq := &api.UpdateSettingsSignInMethodsRequest{
			Level1: nonNilStrings(draft.ProposedLevel1),
			Level2: nonNilStrings(draft.ProposedLevel2),
		}
		if _, err = apiClient.UpdateSettingsSignInMethods(r.Context(), accessToken, updateReq); err != nil {
			if render.IsStepUpRequired(err) {
				if clearErr := clearSignInMethodsDraftsOnStepUp(httpSession, w, r, jwtInfo); clearErr != nil {
					httpHelper.InternalServerError(w, r, clearErr)
					return
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, signInMethodsSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderFormWith(draft.ProposedLevel1, draft.ProposedLevel2, message, signInMethodsErrorField(err), false)
			})
			return
		}

		if settingsCache != nil {
			settingsCache.Invalidate()
		}
		sess.SetFlash(signInMethodsSettingsPath, "savedSuccessfully", "true")
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath), http.StatusFound)
	}
}

func signInMethodsErrorField(err error) string {
	var apiErr *apiclient.APIError
	if !errors.As(err, &apiErr) {
		return ""
	}
	level, ok := signinmethodadvice.LevelFromFieldPointer(apiErr.Field)
	if !ok {
		return ""
	}
	if level == 1 {
		return "level1"
	}
	return "level2"
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func postFormMethodSlice(postForm url.Values, key string) []string {
	vals := postForm[key]
	if len(vals) == 0 {
		return []string{}
	}
	out := make([]string, len(vals))
	copy(out, vals)
	return out
}

func parseOptionalSingleBodyString(postForm url.Values, key string) (string, bool) {
	vals, exists := postForm[key]
	if !exists || len(vals) == 0 {
		return "", true
	}
	if len(vals) > 1 {
		return "", false
	}
	return strings.TrimSpace(vals[0]), true
}

func parseSingleBodyStringSliceJSON(postForm url.Values, key string) ([]string, bool) {
	raw, ok := parseSingleBodyString(postForm, key)
	if !ok || raw == "" {
		return nil, false
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return nil, false
	}
	return out, true
}

func parseMoveCommand(raw string) (int, string, string, bool) {
	parts := strings.SplitN(raw, ":", 3)
	if len(parts) != 3 || parts[2] == "" {
		return 0, "", "", false
	}
	var level int
	switch parts[0] {
	case "1":
		level = 1
	case "2":
		level = 2
	default:
		return 0, "", "", false
	}
	if parts[1] != "up" && parts[1] != "down" {
		return 0, "", "", false
	}
	return level, parts[1], parts[2], true
}

func applyMove(selected []string, methodID, dir string) []string {
	idx := slices.Index(selected, methodID)
	if idx < 0 {
		return selected
	}
	out := nonNilStrings(selected)
	if dir == "up" && idx > 0 {
		out[idx-1], out[idx] = out[idx], out[idx-1]
	} else if dir == "down" && idx+1 < len(out) {
		out[idx], out[idx+1] = out[idx+1], out[idx]
	}
	return out
}

func filterMovableSelections(resp *api.SettingsSignInMethodsResponse, level int, submitted []string) []string {
	byID := make(map[string]api.SignInMethodResponse, len(resp.Methods))
	for _, m := range resp.Methods {
		byID[m.ID] = m
	}
	savedLevel := resp.Level1
	if level == 2 {
		savedLevel = resp.Level2
	}
	savedSet := make(map[string]struct{}, len(savedLevel))
	for _, id := range savedLevel {
		savedSet[id] = struct{}{}
	}
	seen := make(map[string]struct{}, len(submitted))
	out := make([]string, 0, len(submitted))
	for _, id := range submitted {
		if _, dup := seen[id]; dup {
			continue
		}
		m, ok := byID[id]
		if !ok || !isPrimaryForLevel(m, level) {
			continue
		}
		if !m.Available {
			if _, wasSaved := savedSet[id]; !wasSaved {
				continue
			}
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func canOfferConfirmation(resp *api.SettingsSignInMethodsResponse, level1, level2 []string) bool {
	if resp == nil || len(level1) == 0 || len(level2) == 0 {
		return false
	}
	byID := make(map[string]api.SignInMethodResponse, len(resp.Methods))
	for _, m := range resp.Methods {
		byID[m.ID] = m
	}
	checkLevel := func(ids []string, level int) bool {
		seen := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			if _, dup := seen[id]; dup {
				return false
			}
			m, ok := byID[id]
			if !ok || !isPrimaryForLevel(m, level) || !m.Available {
				return false
			}
			seen[id] = struct{}{}
		}
		return true
	}
	return checkLevel(level1, 1) && checkLevel(level2, 2)
}

func isPrimaryForLevel(m api.SignInMethodResponse, level int) bool {
	if m.Fallback || (m.FallbackOf != nil && *m.FallbackOf != "") {
		return false
	}
	return slices.Contains(m.AllowedLevels, level)
}

func adviceMethodsFromAPI(methods []api.SignInMethodResponse) []signinmethodadvice.Method {
	out := make([]signinmethodadvice.Method, 0, len(methods))
	for _, m := range methods {
		fallbackOf := ""
		if m.FallbackOf != nil {
			fallbackOf = *m.FallbackOf
		}
		out = append(out, signinmethodadvice.Method{
			ID:                 m.ID,
			Kinds:              m.Kinds,
			AllowedLevels:      m.AllowedLevels,
			RequiresEnrollment: m.RequiresEnrollment,
			Fallback:           m.Fallback,
			FallbackOf:         fallbackOf,
			Needs:              m.Needs,
			Available:          m.Available,
		})
	}
	return out
}

func adviceFromAPI(list []api.SignInMethodAdviceResponse) []signinmethodadvice.Advice {
	out := make([]signinmethodadvice.Advice, 0, len(list))
	for _, item := range list {
		out = append(out, signinmethodadvice.Advice{
			Code:  item.Code,
			Level: item.Level,
			Kinds: nonNilStrings(item.Kinds),
		})
	}
	return out
}

func evaluateProposedAdvice(resp *api.SettingsSignInMethodsResponse, level1, level2 []string) signinmethodadvice.Result {
	if resp == nil {
		return signinmethodadvice.Result{Hints: []signinmethodadvice.Advice{}, Warnings: []signinmethodadvice.Advice{}}
	}
	return signinmethodadvice.Evaluate(adviceMethodsFromAPI(resp.Methods), level1, level2)
}

func savedHintsForResponse(resp *api.SettingsSignInMethodsResponse) []signinmethodadvice.Advice {
	if resp == nil {
		return nil
	}
	if resp.Hints != nil {
		return adviceFromAPI(resp.Hints)
	}
	return evaluateProposedAdvice(resp, resp.Level1, resp.Level2).Hints
}

func savedWarningsForResponse(resp *api.SettingsSignInMethodsResponse) []signinmethodadvice.Advice {
	if resp == nil {
		return nil
	}
	if resp.Warnings != nil {
		return adviceFromAPI(resp.Warnings)
	}
	return evaluateProposedAdvice(resp, resp.Level1, resp.Level2).Warnings
}

func reviewedMethodAvailability(resp *api.SettingsSignInMethodsResponse, lists ...[]string) map[string]bool {
	byID := make(map[string]bool)
	if resp != nil {
		for _, m := range resp.Methods {
			byID[m.ID] = m.Available
		}
	}
	out := make(map[string]bool)
	for _, list := range lists {
		for _, id := range list {
			if id == "" {
				continue
			}
			out[id] = byID[id]
		}
	}
	return out
}

func cloneAdviceSlice(in []signinmethodadvice.Advice) []signinmethodadvice.Advice {
	out := make([]signinmethodadvice.Advice, len(in))
	for i, item := range in {
		out[i] = signinmethodadvice.Advice{
			Code:  item.Code,
			Level: item.Level,
			Kinds: nonNilStrings(item.Kinds),
		}
	}
	return out
}

func adviceSlicesEqual(a, b []signinmethodadvice.Advice) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Code != b[i].Code || a[i].Level != b[i].Level || !slices.Equal(a[i].Kinds, b[i].Kinds) {
			return false
		}
	}
	return true
}

// buildSignInMethodsSubmittedOnlyView constructs an editor view carrying only the submitted
// choices (or verified confirmation proposal) when fresh metadata could not be read due to a
// classified refusal, preserving order and checkboxes without exposing saved settings (#1110
// decision 8).
func buildSignInMethodsSubmittedOnlyView(
	ctx context.Context,
	submittedL1 []string,
	submittedL2 []string,
	errorField string,
) SettingsSignInMethodsView {
	return SettingsSignInMethodsView{
		Level1: buildSubmittedOnlyLevelView(ctx, 1, submittedL1, errorField == "level1"),
		Level2: buildSubmittedOnlyLevelView(ctx, 2, submittedL2, errorField == "level2"),
	}
}

func buildSubmittedOnlyLevelView(
	ctx context.Context,
	level int,
	submittedIDs []string,
	focusRefused bool,
) SignInMethodsLevelView {
	view := SignInMethodsLevelView{Level: level, SubmittedOnly: true}
	seen := make(map[string]struct{}, len(submittedIDs))
	deduped := make([]string, 0, len(submittedIDs))
	for _, id := range submittedIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		deduped = append(deduped, id)
	}
	usedDOMIDs := make(map[string]struct{}, len(deduped))
	total := len(deduped)
	for i, id := range deduped {
		name, nameIsID := render.SignInMethodName(ctx, id)
		showMove := total > 1
		row := SignInMethodRow{
			ID:        id,
			DOMID:     uniqueMethodDOMID(level, id, usedDOMIDs),
			Name:      name,
			NameIsID:  nameIsID,
			Checked:   true,
			Available: true,
			ShowOrder: showMove,
			ShowMove:  showMove,
		}
		if showMove {
			row.OrderPosition = i + 1
			row.CanMoveUp = i > 0
			row.CanMoveDown = i+1 < total
		}
		view.Methods = append(view.Methods, row)
		view.SelectedMethods = append(view.SelectedMethods, row)
	}
	if len(view.Methods) > 0 {
		view.HasFocusableControl = true
		if focusRefused {
			view.Methods[0].Focus = true
		}
	}
	return view
}

func buildSignInMethodsView(
	ctx context.Context,
	resp *api.SettingsSignInMethodsResponse,
	selectedL1 []string,
	selectedL2 []string,
	errorField string,
	useAPIAdvice bool,
) SettingsSignInMethodsView {
	if resp == nil {
		return SettingsSignInMethodsView{
			Level1: SignInMethodsLevelView{Level: 1},
			Level2: SignInMethodsLevelView{Level: 2},
		}
	}

	var hints, warnings []signinmethodadvice.Advice
	if useAPIAdvice && (resp.Hints != nil || resp.Warnings != nil) {
		hints = adviceFromAPI(resp.Hints)
		warnings = adviceFromAPI(resp.Warnings)
	} else {
		eval := evaluateProposedAdvice(resp, selectedL1, selectedL2)
		hints = eval.Hints
		warnings = eval.Warnings
	}

	l1View := buildSignInMethodsLevelView(ctx, resp, 1, selectedL1, hints, warnings, errorField == "level1", true)
	l2View := buildSignInMethodsLevelView(ctx, resp, 2, selectedL2, hints, warnings, errorField == "level2", true)
	return SettingsSignInMethodsView{
		Level1:              l1View,
		Level2:              l2View,
		ShowUpdateSelection: levelCanRevealMoveControls(l1View) || levelCanRevealMoveControls(l2View),
	}
}

func levelCanRevealMoveControls(level SignInMethodsLevelView) bool {
	selectable := 0
	uncheckedAvailable := 0
	for _, m := range level.Methods {
		if !m.Disabled {
			selectable++
			if !m.Checked {
				uncheckedAvailable++
			}
		}
	}
	return selectable > 1 && uncheckedAvailable > 0
}

func buildSignInMethodsLevelView(
	ctx context.Context,
	resp *api.SettingsSignInMethodsResponse,
	level int,
	selectedIDs []string,
	hints []signinmethodadvice.Advice,
	warnings []signinmethodadvice.Advice,
	focusRefused bool,
	includeDiagnostics bool,
) SignInMethodsLevelView {
	view := SignInMethodsLevelView{Level: level}
	if resp == nil {
		return view
	}

	byID := make(map[string]api.SignInMethodResponse, len(resp.Methods))
	fallbacksByPrimary := make(map[string][]SignInMethodFallbackItem)
	eligible := make([]api.SignInMethodResponse, 0, len(resp.Methods))
	for _, m := range resp.Methods {
		byID[m.ID] = m
		if m.Fallback || (m.FallbackOf != nil && *m.FallbackOf != "") {
			if len(m.AllowedLevels) == 0 || slices.Contains(m.AllowedLevels, level) {
				name, isID := render.SignInMethodName(ctx, m.ID)
				item := SignInMethodFallbackItem{ID: m.ID, Name: name, NameIsID: isID}
				if m.FallbackOf != nil && *m.FallbackOf != "" {
					fallbacksByPrimary[*m.FallbackOf] = append(fallbacksByPrimary[*m.FallbackOf], item)
				} else {
					view.AccountFallbacks = append(view.AccountFallbacks, item)
				}
			}
			continue
		}
		if slices.Contains(m.AllowedLevels, level) {
			eligible = append(eligible, m)
		}
	}

	selectedSet := make(map[string]struct{}, len(selectedIDs))
	selectedOrdered := make([]api.SignInMethodResponse, 0, len(selectedIDs))
	for _, id := range selectedIDs {
		if _, dup := seenID(selectedSet, id); dup {
			continue
		}
		m, ok := byID[id]
		if !ok || !isPrimaryForLevel(m, level) {
			continue
		}
		selectedSet[id] = struct{}{}
		selectedOrdered = append(selectedOrdered, m)
	}

	usedDOMIDs := make(map[string]struct{}, len(eligible))
	makeRow := func(m api.SignInMethodResponse, checked bool, selectedIdx, totalSelected int) SignInMethodRow {
		name, nameIsID := render.SignInMethodName(ctx, m.ID)
		domID := uniqueMethodDOMID(level, m.ID, usedDOMIDs)
		disabled := !m.Available && !checked
		showMove := checked && totalSelected > 1
		row := SignInMethodRow{
			ID:           m.ID,
			DOMID:        domID,
			Name:         name,
			NameIsID:     nameIsID,
			Checked:      checked,
			Disabled:     disabled,
			Available:    m.Available,
			ShowOrder:    showMove,
			ShowMove:     showMove,
			Kinds:        localizedKinds(ctx, m.Kinds),
			Needs:        localizedNeeds(ctx, m.Needs),
			MissingNeeds: localizedNeeds(ctx, m.MissingNeeds),
			Fallbacks:    fallbacksByPrimary[m.ID],
		}
		if showMove {
			row.OrderPosition = selectedIdx + 1
			row.CanMoveUp = selectedIdx > 0
			row.CanMoveDown = selectedIdx+1 < totalSelected
		}
		return row
	}

	totalSelected := len(selectedOrdered)
	for i, m := range selectedOrdered {
		row := makeRow(m, true, i, totalSelected)
		view.Methods = append(view.Methods, row)
		view.SelectedMethods = append(view.SelectedMethods, row)
	}
	for _, m := range eligible {
		if _, isSelected := selectedSet[m.ID]; isSelected {
			continue
		}
		row := makeRow(m, false, -1, totalSelected)
		view.Methods = append(view.Methods, row)
		view.UnselectedMethods = append(view.UnselectedMethods, row)
	}

	for i := range view.Methods {
		if !view.Methods[i].Disabled {
			view.HasFocusableControl = true
			if focusRefused {
				view.Methods[i].Focus = true
			}
			break
		}
	}

	for _, h := range hints {
		if h.Level == level {
			view.Hints = append(view.Hints, localizedAdviceItem(ctx, h, true))
		}
	}
	for _, w := range warnings {
		if w.Level == level {
			view.Warnings = append(view.Warnings, localizedAdviceItem(ctx, w, false))
		}
	}
	if includeDiagnostics {
		for _, d := range resp.Diagnostics {
			if d.Level == level {
				view.Diagnostics = append(view.Diagnostics, localizedDiagnosticItem(ctx, d))
			}
		}
	}
	return view
}

func seenID(m map[string]struct{}, id string) (struct{}, bool) {
	v, ok := m[id]
	return v, ok
}

func uniqueMethodDOMID(level int, methodID string, used map[string]struct{}) string {
	var b strings.Builder
	b.WriteString("level")
	b.WriteString(strconv.Itoa(level))
	b.WriteByte('-')
	wrote := false
	for i := 0; i < len(methodID); i++ {
		c := methodID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
			wrote = true
		}
	}
	if !wrote {
		b.WriteString("method")
	}
	base := b.String()
	candidate := base
	for suffix := 2; ; suffix++ {
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
		candidate = base + "-" + strconv.Itoa(suffix)
	}
}

func localizedKinds(ctx context.Context, kinds []string) []SignInMethodLabelItem {
	out := make([]SignInMethodLabelItem, 0, len(kinds))
	for _, kind := range kinds {
		label, isRaw := localizedKind(ctx, kind)
		out = append(out, SignInMethodLabelItem{ID: kind, Label: label, IsRaw: isRaw})
	}
	return out
}

func localizedKind(ctx context.Context, kind string) (string, bool) {
	switch kind {
	case signinmethodadvice.KindKnowledge:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.kind.knowledge"), false
	case signinmethodadvice.KindPossession:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.kind.possession"), false
	case signinmethodadvice.KindInherence:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.kind.inherence"), false
	default:
		return kind, true
	}
}

func localizedNeeds(ctx context.Context, needs []string) []SignInMethodLabelItem {
	out := make([]SignInMethodLabelItem, 0, len(needs))
	for _, need := range needs {
		label, isRaw := localizedNeed(ctx, need)
		out = append(out, SignInMethodLabelItem{ID: need, Label: label, IsRaw: isRaw})
	}
	return out
}

func localizedNeed(ctx context.Context, need string) (string, bool) {
	switch need {
	case signinmethodadvice.NeedEmailDelivery:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.need.emailDelivery"), false
	case signinmethodadvice.NeedEmailAddress:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.need.emailAddress"), false
	case signinmethodadvice.NeedVerifiedPhone:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.need.verifiedPhone"), false
	case signinmethodadvice.NeedJavaScript:
		return i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.need.javaScript"), false
	default:
		return need, true
	}
}

func localizedAdviceItem(ctx context.Context, advice signinmethodadvice.Advice, isHint bool) SignInMethodAdviceItem {
	var msg string
	switch advice.Code {
	case signinmethodadvice.CodeRestrictedLevel1:
		if isHint {
			msg = i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.hint.password_only")
		} else {
			msg = i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.warning.restricted_level1")
		}
	case signinmethodadvice.CodeSharedFactorKind:
		sep := i18n.T(ctx, "common.list_separator")
		kindNames := make([]string, 0, len(advice.Kinds))
		for _, k := range advice.Kinds {
			label, _ := localizedKind(ctx, k)
			kindNames = append(kindNames, label)
		}
		msg = i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.warning.shared_factor_kind", map[string]any{
			"kinds": strings.Join(kindNames, sep),
		})
	default:
		msg = advice.Code
	}
	return SignInMethodAdviceItem{
		Code:    advice.Code,
		Level:   advice.Level,
		Message: msg,
	}
}

func localizedDiagnosticItem(ctx context.Context, diag api.SignInMethodDiagnosticResponse) SignInMethodDiagnosticItem {
	args := map[string]any{"level": diag.Level}
	var msg string
	switch diag.Code {
	case signinmethodadvice.DiagnosticInvalidStoredMethods:
		msg = i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.diagnostic.invalid_stored_methods", args)
	case signinmethodadvice.DiagnosticNoUsableMethod:
		msg = i18n.T(ctx, "adminconsole.admin_settings.sign_in_methods.diagnostic.no_usable_method", args)
	default:
		msg = diag.Code
	}
	return SignInMethodDiagnosticItem{
		Code:    diag.Code,
		Level:   diag.Level,
		Message: msg,
	}
}

func renderSignInMethodsConfirmPage(
	httpHelper HTTPHelper,
	w http.ResponseWriter,
	r *http.Request,
	current *api.SettingsSignInMethodsResponse,
	draft signInMethodsDraft,
	newWarnings []signinmethodadvice.Advice,
	errorMsg string,
) {
	savedView := buildSignInMethodsView(r.Context(), current, draft.SavedLevel1, draft.SavedLevel2, "", true)
	proposedView := buildSignInMethodsView(r.Context(), current, draft.ProposedLevel1, draft.ProposedLevel2, "", false)

	localizedNewWarnings := make([]SignInMethodAdviceItem, 0, len(newWarnings))
	for _, nw := range newWarnings {
		localizedNewWarnings = append(localizedNewWarnings, localizedAdviceItem(r.Context(), nw, false))
	}

	confirm := SignInMethodsConfirmView{
		DraftID:                 draft.ID,
		ExpectedSavedLevel1JSON: mustMarshalStringSlice(draft.SavedLevel1),
		ExpectedSavedLevel2JSON: mustMarshalStringSlice(draft.SavedLevel2),
		ProposedLevel1JSON:      mustMarshalStringSlice(draft.ProposedLevel1),
		ProposedLevel2JSON:      mustMarshalStringSlice(draft.ProposedLevel2),
		SavedLevel1:             savedView.Level1,
		ProposedLevel1:          proposedView.Level1,
		SavedLevel2:             savedView.Level2,
		ProposedLevel2:          proposedView.Level2,
		NewWarnings:             localizedNewWarnings,
	}

	bind := map[string]interface{}{
		"confirm":    confirm,
		"error":      errorMsg,
		"formAction": rememberBrowserPathWithUILocales(r, signInMethodsConfirmPath),
		"backHref":   rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath),
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods_confirm.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

func mustMarshalStringSlice(items []string) string {
	b, err := json.Marshal(nonNilStrings(items))
	if err != nil {
		return "[]"
	}
	return string(b)
}

func createAndSaveSignInMethodsDraft(
	httpSession sessionstore.Store,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	subject string,
	current *api.SettingsSignInMethodsResponse,
	proposedL1, proposedL2 []string,
	savedHints, savedWarnings []signinmethodadvice.Advice,
	proposedAdvice signinmethodadvice.Result,
	newWarnings []signinmethodadvice.Advice,
	now time.Time,
) (signInMethodsDraft, error) {
	draftID, err := confirmationdraft.NewID()
	if err != nil {
		return signInMethodsDraft{}, err
	}
	var savedL1, savedL2 []string
	if current != nil {
		savedL1 = nonNilStrings(current.Level1)
		savedL2 = nonNilStrings(current.Level2)
	}
	draft := signInMethodsDraft{
		ID:                       draftID,
		Subject:                  subject,
		SavedLevel1:              nonNilStrings(savedL1),
		SavedLevel2:              nonNilStrings(savedL2),
		ProposedLevel1:           nonNilStrings(proposedL1),
		ProposedLevel2:           nonNilStrings(proposedL2),
		ReviewedSavedHints:       cloneAdviceSlice(savedHints),
		ReviewedSavedWarnings:    cloneAdviceSlice(savedWarnings),
		ReviewedProposedHints:    cloneAdviceSlice(proposedAdvice.Hints),
		ReviewedProposedWarnings: cloneAdviceSlice(proposedAdvice.Warnings),
		ReviewedNewWarnings:      cloneAdviceSlice(newWarnings),
		ReviewedAvailability:     reviewedMethodAvailability(current, savedL1, savedL2, proposedL1, proposedL2),
		ExpiresAt:                now.Add(signInMethodsDraftTTL).Unix(),
	}
	if err = upsertSignInMethodsDraft(sess, draft, now); err != nil {
		return signInMethodsDraft{}, err
	}
	if err = httpSession.Save(r, w, sess); err != nil {
		return signInMethodsDraft{}, err
	}
	return draft, nil
}

func clearSignInMethodsDraftsOnStepUp(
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
	if sess.Values[sessionkeys.SignInMethodsSettingsDrafts] == nil {
		return nil
	}
	delete(sess.Values, sessionkeys.SignInMethodsSettingsDrafts)
	return httpSession.Save(r, w, sess)
}

func loadAndPruneSignInMethodsDrafts(sess *sessionstore.Session, now time.Time) []signInMethodsDraft {
	if sess == nil {
		return nil
	}
	raw, ok := sess.Values[sessionkeys.SignInMethodsSettingsDrafts].(string)
	if !ok || raw == "" {
		return nil
	}
	var drafts []signInMethodsDraft
	if err := json.Unmarshal([]byte(raw), &drafts); err != nil {
		delete(sess.Values, sessionkeys.SignInMethodsSettingsDrafts)
		return nil
	}
	live, pruned := confirmationdraft.PruneExpired(drafts, now)
	if pruned {
		if len(live) == 0 {
			delete(sess.Values, sessionkeys.SignInMethodsSettingsDrafts)
		} else if encoded, err := json.Marshal(live); err == nil {
			sess.Values[sessionkeys.SignInMethodsSettingsDrafts] = string(encoded)
		}
	}
	return live
}

func storeSignInMethodsDrafts(sess *sessionstore.Session, drafts []signInMethodsDraft) error {
	if len(drafts) == 0 {
		delete(sess.Values, sessionkeys.SignInMethodsSettingsDrafts)
		return nil
	}
	encoded, err := json.Marshal(drafts)
	if err != nil {
		return errs.Wrap(err, "unable to encode sign-in methods confirmation drafts")
	}
	sess.Values[sessionkeys.SignInMethodsSettingsDrafts] = string(encoded)
	return nil
}

func upsertSignInMethodsDraft(sess *sessionstore.Session, draft signInMethodsDraft, now time.Time) error {
	drafts := loadAndPruneSignInMethodsDrafts(sess, now)
	filtered := make([]signInMethodsDraft, 0, len(drafts)+1)
	for _, existing := range drafts {
		if existing.ID != draft.ID {
			filtered = append(filtered, existing)
		}
	}
	filtered = append(filtered, draft)
	filtered = confirmationdraft.KeepLatest(filtered, maxSignInMethodsDrafts)
	return storeSignInMethodsDrafts(sess, filtered)
}

func consumeSignInMethodsDraft(sess *sessionstore.Session, draftID string, now time.Time) (signInMethodsDraft, bool) {
	drafts := loadAndPruneSignInMethodsDrafts(sess, now)
	if len(drafts) == 0 || draftID == "" {
		return signInMethodsDraft{}, false
	}
	var matched signInMethodsDraft
	found := false
	remaining := make([]signInMethodsDraft, 0, len(drafts))
	for _, d := range drafts {
		if !found && subtle.ConstantTimeCompare([]byte(d.ID), []byte(draftID)) == 1 {
			matched = d
			found = true
			continue
		}
		remaining = append(remaining, d)
	}
	if !found {
		return signInMethodsDraft{}, false
	}
	_ = storeSignInMethodsDrafts(sess, remaining)
	return matched, true
}
