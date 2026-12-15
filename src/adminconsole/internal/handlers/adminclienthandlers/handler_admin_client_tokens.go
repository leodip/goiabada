package adminclienthandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientTokensGetAPI is what the client tokens page GET needs: the client envelope, which carries
// globalSettings and callerCan beside the client (#1127 decisions 13 and 14).
type clientTokensGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientTokensPostAPI is what the client tokens page POST needs: the client envelope, the token
// settings write, and the write of "Require DPoP for token requests".
type clientTokensPostAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	UpdateClientTokens(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientTokensRequest) (*api.ClientResponse, error)
	UpdateClientDPoP(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientDPoPRequest) (*api.ClientResponse, error)
}

// ClientTokens is what the Tokens tab's inputs show: the client as stored on a first draw (in its
// largest exact whole unit through days, or 0 seconds for inheritance), or as submitted when a
// refused save is drawn again, a duration that is not a number included (#1204 decisions 4-7).
//
// DPoPBoundAccessTokens is "Require DPoP for token requests" (#42 decisions 12 and 13), a switch of
// the tab's one form, saved by its one Save: HandleTokensPost writes it through the auth server's
// route for it, PUT /clients/{id}/dpop, and only when it changed, as the Settings tab writes its
// administrative scopes allowance (#542). The admin console's own client, the system-level one, is
// not offered it: the tab draws no switch for it, and its save never writes it.
type ClientTokens struct {
	TokenExpirationInSeconds                int
	RefreshTokenOfflineIdleTimeoutInSeconds int
	RefreshTokenOfflineMaxLifetimeInSeconds int
	TokenExpiration                         duration.FieldValue
	RefreshTokenOfflineIdleTimeout          duration.FieldValue
	RefreshTokenOfflineMaxLifetime          duration.FieldValue
	IncludeOpenIDConnectClaimsInAccessToken string
	IncludeOpenIDConnectClaimsInIDToken     string
	DPoPBoundAccessTokens                   bool
}

func (s ClientTokens) TokenExpirationField() duration.FieldValue {
	if s.TokenExpiration.Unit != "" {
		return s.TokenExpiration
	}
	return duration.FromSeconds(s.TokenExpirationInSeconds)
}

func (s ClientTokens) RefreshTokenOfflineIdleTimeoutField() duration.FieldValue {
	if s.RefreshTokenOfflineIdleTimeout.Unit != "" {
		return s.RefreshTokenOfflineIdleTimeout
	}
	return duration.FromSeconds(s.RefreshTokenOfflineIdleTimeoutInSeconds)
}

func (s ClientTokens) RefreshTokenOfflineMaxLifetimeField() duration.FieldValue {
	if s.RefreshTokenOfflineMaxLifetime.Unit != "" {
		return s.RefreshTokenOfflineMaxLifetime
	}
	return duration.FromSeconds(s.RefreshTokenOfflineMaxLifetimeInSeconds)
}

// ClientTokensFrom draws the Tokens tab from the client as the auth server answers it.
func ClientTokensFrom(c *api.ClientResponse) ClientTokens {
	return ClientTokens{
		TokenExpirationInSeconds:                c.TokenExpirationInSeconds,
		RefreshTokenOfflineIdleTimeoutInSeconds: c.RefreshTokenOfflineIdleTimeoutInSeconds,
		RefreshTokenOfflineMaxLifetimeInSeconds: c.RefreshTokenOfflineMaxLifetimeInSeconds,
		TokenExpiration:                         duration.FromSeconds(c.TokenExpirationInSeconds),
		RefreshTokenOfflineIdleTimeout:          duration.FromSeconds(c.RefreshTokenOfflineIdleTimeoutInSeconds),
		RefreshTokenOfflineMaxLifetime:          duration.FromSeconds(c.RefreshTokenOfflineMaxLifetimeInSeconds),
		IncludeOpenIDConnectClaimsInAccessToken: c.IncludeOpenIDConnectClaimsInAccessToken,
		IncludeOpenIDConnectClaimsInIDToken:     c.IncludeOpenIDConnectClaimsInIDToken,
		DPoPBoundAccessTokens:                   c.DPoPBoundAccessTokens,
	}
}

func clientTokensFieldSpecs(bounds durationbounds.Tokens) []duration.FieldSpec {
	return []duration.FieldSpec{
		{
			Key:        "tokenExpiration",
			AmountName: "tokenExpirationAmount",
			UnitName:   "tokenExpirationUnit",
			Bounds:     bounds.TokenExpirationInSeconds,
		},
		{
			Key:        "refreshTokenOfflineIdleTimeout",
			AmountName: "refreshTokenOfflineIdleTimeoutAmount",
			UnitName:   "refreshTokenOfflineIdleTimeoutUnit",
			Bounds:     bounds.RefreshTokenOfflineIdleTimeoutInSeconds,
		},
		{
			Key:        "refreshTokenOfflineMaxLifetime",
			AmountName: "refreshTokenOfflineMaxLifetimeAmount",
			UnitName:   "refreshTokenOfflineMaxLifetimeUnit",
			Bounds:     bounds.RefreshTokenOfflineMaxLifetimeInSeconds,
		},
	}
}

func HandleTokensGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientTokensGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("clientId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}
		client := &clientEnvelope.Client

		settingsInfo := ClientTokensFrom(client)

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"settings":          settingsInfo,
			"client":            client,
			"global":            clientEnvelope.GlobalSettings,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// HandleTokensPost saves the Tokens tab: the token settings through the client's tokens route, then
// "Require DPoP for token requests" through its own route when the switch differs from the stored
// requirement. Every field is read from the POST body alone: duration amounts and units follow
// #1204 decisions 4-7, a browser submits an unticked checkbox as nothing, a value in the query is
// no submission of this form, and only the checkbox's own value switches it on. The admin console's
// own client keeps its stored requirement whatever the body says.
//
// The two writes are two requests, so a refused requirement leaves the token settings saved: the tab
// is drawn again from the client as it now stands, saying the settings were saved, with the refusal
// beside the switch.
func HandleTokensPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientTokensPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("clientId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		if parseErr := r.ParseForm(); parseErr != nil {
			httpHelper.InternalServerError(w, r, parseErr)
			return
		}

		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}
		client := &clientEnvelope.Client

		bounds := durationbounds.All().ClientTokens
		specs := clientTokensFieldSpecs(bounds)
		parsedForm := duration.ReadFormBody(
			r.PostForm,
			specs,
			"includeOpenIDConnectClaimsInAccessToken",
			"includeOpenIDConnectClaimsInIdToken",
			"dpopBoundAccessTokens",
		)
		if !parsedForm.Usable {
			// Structurally unusable submission (legacy, mixed, missing, duplicate, unknown,
			// query-only, or invalid-unit parts): make no writes and redraw current authorized
			// stored values with the localized review notice (#1204 decision 6).
			bind := map[string]interface{}{
				"settings":   ClientTokensFrom(client),
				"client":     client,
				"global":     clientEnvelope.GlobalSettings,
				"callerCan":  clientEnvelope.CallerCan,
				"error":      render.StaleSettingsFormMessage(r.Context()),
				"errorField": "",
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
			return
		}

		requireDPoP := r.PostFormValue("dpopBoundAccessTokens") == "on"
		if client.IsSystemLevelClient {
			requireDPoP = client.DPoPBoundAccessTokens
		}

		settingsInfo := ClientTokens{
			TokenExpiration:                         parsedForm.Fields["tokenExpiration"],
			RefreshTokenOfflineIdleTimeout:          parsedForm.Fields["refreshTokenOfflineIdleTimeout"],
			RefreshTokenOfflineMaxLifetime:          parsedForm.Fields["refreshTokenOfflineMaxLifetime"],
			IncludeOpenIDConnectClaimsInAccessToken: strings.TrimSpace(r.PostFormValue("includeOpenIDConnectClaimsInAccessToken")),
			IncludeOpenIDConnectClaimsInIDToken:     strings.TrimSpace(r.PostFormValue("includeOpenIDConnectClaimsInIdToken")),
			DPoPBoundAccessTokens:                   requireDPoP,
		}

		// A refused save draws every input as submitted when editing is still available, each
		// duration amount and unit, both claims choices, and the DPoP switch included; when
		// editing is no longer available (CallerCan.Change is false), the read-only list draws the
		// stored client so fixed durations are not shown as inherited. The title comes from the
		// stored client, and the global values from the client's globalSettings (#1127 decision 14,
		// #1204 decisions 5-7 and 9).
		renderError := func(message, errorField string) {
			settings := settingsInfo
			if !clientEnvelope.CallerCan.Change {
				settings = ClientTokensFrom(client)
			}
			bind := map[string]interface{}{
				"settings":   settings,
				"client":     client,
				"global":     clientEnvelope.GlobalSettings,
				"callerCan":  clientEnvelope.CallerCan,
				"error":      message,
				"errorField": errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Validate each client override against decisions 4-7's whole-number, unit, inheritance
		// (0 in any unit inherits, including +0 and -0), and shared bounds rules before anything
		// reaches the Admin API.
		secondsByKey := make(map[string]int, len(specs))
		for _, spec := range specs {
			fv := parsedForm.Fields[spec.Key]
			res := duration.ParseAmount(fv.Amount, fv.Unit, spec.Bounds)
			if res.Status != duration.ParseOK {
				renderError(duration.BoundRefusalMessage(r.Context(), res.Status, fv.Unit, spec.Bounds), spec.AmountName)
				return
			}
			secondsByKey[spec.Key] = res.Seconds
		}

		tokenExpirationInSeconds := secondsByKey["tokenExpiration"]
		refreshTokenOfflineIdleTimeoutInSeconds := secondsByKey["refreshTokenOfflineIdleTimeout"]
		refreshTokenOfflineMaxLifetimeInSeconds := secondsByKey["refreshTokenOfflineMaxLifetime"]

		updateReq := &api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                tokenExpirationInSeconds,
			RefreshTokenOfflineIdleTimeoutInSeconds: refreshTokenOfflineIdleTimeoutInSeconds,
			RefreshTokenOfflineMaxLifetimeInSeconds: refreshTokenOfflineMaxLifetimeInSeconds,
			IncludeOpenIDConnectClaimsInAccessToken: settingsInfo.IncludeOpenIDConnectClaimsInAccessToken,
			IncludeOpenIDConnectClaimsInIDToken:     settingsInfo.IncludeOpenIDConnectClaimsInIDToken,
		}

		pagePath := fmt.Sprintf("/admin/clients/%v/tokens", client.ID)

		updated, err := apiClient.UpdateClientTokens(r.Context(), jwtInfo.TokenResponse.AccessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				mappedMsg, mappedField := mapClientTokensAPIError(
					r.Context(),
					err,
					settingsInfo,
					bounds,
					tokenExpirationInSeconds,
					refreshTokenOfflineIdleTimeoutInSeconds,
					refreshTokenOfflineMaxLifetimeInSeconds,
					clientEnvelope.GlobalSettings.RefreshTokenOfflineMaxLifetimeInSeconds,
				)
				if mappedMsg != "" {
					renderError(mappedMsg, mappedField)
					return
				}
				renderError(message, render.ErrorField(err, clientTokensErrorFields))
			})
			return
		}

		if requireDPoP != client.DPoPBoundAccessTokens {
			renderDPoPError := func(message string) {
				stored := client
				if updated != nil {
					stored = updated
				}
				bind := map[string]interface{}{
					"settings":          ClientTokensFrom(stored),
					"client":            stored,
					"global":            clientEnvelope.GlobalSettings,
					"callerCan":         clientEnvelope.CallerCan,
					"savedSuccessfully": true,
					"dpopError":         message,
				}
				renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind)
				if renderErr != nil {
					httpHelper.InternalServerError(w, r, renderErr)
				}
			}
			_, err = apiClient.UpdateClientDPoP(r.Context(), jwtInfo.TokenResponse.AccessToken, id,
				&api.UpdateClientDPoPRequest{DPoPBoundAccessTokens: &requireDPoP})
			if err != nil {
				if render.IsStepUpRequired(err) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, err, renderDPoPError)
				return
			}
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}

// mapClientTokensAPIError maps recognized 400 Admin API duration refusal codes to the right amount
// input with localized chosen-unit guidance without parsing the API's translated prose,
// distinguishing any displayed inherited global limit from a possibly changed server limit (#1204
// decision 7).
func mapClientTokensAPIError(
	ctx context.Context,
	err error,
	form ClientTokens,
	bounds durationbounds.Tokens,
	tokenExpSeconds, idleSeconds, maxlifeSeconds, globalMaxSeconds int,
) (string, string) {
	var apiErr *apiclient.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return "", ""
	}
	boundStatus := func(val int, b durationbounds.Bounds) duration.ParseStatus {
		if val < b.MinSeconds {
			return duration.ParseBelowMin
		}
		return duration.ParseAboveMax
	}
	switch apiErr.Code {
	case i18n.ErrCodeClientTokensTokenExpirationOutOfRange:
		return duration.BoundRefusalMessage(ctx, boundStatus(tokenExpSeconds, bounds.TokenExpirationInSeconds), form.TokenExpiration.Unit, bounds.TokenExpirationInSeconds), "tokenExpirationAmount"
	case i18n.ErrCodeClientTokensOfflineIdleTimeoutOutOfRange:
		return duration.BoundRefusalMessage(ctx, boundStatus(idleSeconds, bounds.RefreshTokenOfflineIdleTimeoutInSeconds), form.RefreshTokenOfflineIdleTimeout.Unit, bounds.RefreshTokenOfflineIdleTimeoutInSeconds), "refreshTokenOfflineIdleTimeoutAmount"
	case i18n.ErrCodeClientTokensOfflineMaxLifetimeOutOfRange:
		return duration.BoundRefusalMessage(ctx, boundStatus(maxlifeSeconds, bounds.RefreshTokenOfflineMaxLifetimeInSeconds), form.RefreshTokenOfflineMaxLifetime.Unit, bounds.RefreshTokenOfflineMaxLifetimeInSeconds), "refreshTokenOfflineMaxLifetimeAmount"
	case i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime:
		base := i18n.T(ctx, i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime)
		if maxlifeSeconds <= 0 {
			return base, "refreshTokenOfflineIdleTimeoutAmount"
		}
		return duration.UpperLimitRefusalMessage(ctx, base, form.RefreshTokenOfflineIdleTimeout.Unit, maxlifeSeconds, true), "refreshTokenOfflineIdleTimeoutAmount"
	case i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveGlobalMaxLifetime:
		if globalMaxSeconds > 0 && idleSeconds > globalMaxSeconds {
			base := i18n.T(ctx, "adminconsole.refusal.client_tokens.offline_idle_timeout_above_displayed_global_max", map[string]any{
				"limit": duration.FormatExactSeconds(ctx, globalMaxSeconds),
			})
			return duration.UpperLimitRefusalMessage(ctx, base, form.RefreshTokenOfflineIdleTimeout.Unit, globalMaxSeconds, true), "refreshTokenOfflineIdleTimeoutAmount"
		}
		return i18n.T(ctx, "adminconsole.refusal.client_tokens.offline_idle_timeout_above_changed_global_max"), "refreshTokenOfflineIdleTimeoutAmount"
	default:
		return "", ""
	}
}
