package accounthandlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// accountSessionsGetAPI is what the account sessions page GET needs: the live sessions list and
// the active remembered browsers list.
type accountSessionsGetAPI interface {
	GetAccountSessions(ctx context.Context, accessToken string) ([]api.UserSessionDetailResponse, error)
	GetAccountRememberedBrowsers(ctx context.Context, accessToken string) ([]api.RememberedBrowserResponse, error)
}

// accountSessionsEndAPI is what ending a session from the account sessions page needs.
type accountSessionsEndAPI interface {
	DeleteAccountSession(ctx context.Context, accessToken string, sessionID int64) error
	GetAccountSessions(ctx context.Context, accessToken string) ([]api.UserSessionDetailResponse, error)
}

// accountRememberedBrowserForgetAPI is what forgetting one remembered browser needs.
type accountRememberedBrowserForgetAPI interface {
	ForgetAccountRememberedBrowser(ctx context.Context, accessToken string, managementID string) error
}

// accountRememberedBrowserForgetAllAPI is what forgetting all remembered browsers needs.
type accountRememberedBrowserForgetAllAPI interface {
	ForgetAllAccountRememberedBrowsers(ctx context.Context, accessToken string) error
}

func HandleSessionsGet(
	httpHelper HTTPHelper,
	apiClient accountSessionsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Fetch sessions via API
		sessions, err := apiClient.GetAccountSessions(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		sessionInfoArr := render.SessionInfos(sessions)

		// Fetch active remembered browsers independently so a transient failure keeps live
		// sessions usable, while authentication, authorization and missing-resource responses
		// still route through the page classifier (#1170 decision 7).
		var rememberedBrowsers []render.RememberedBrowserInfo
		rememberedBrowsersLoadError := false
		rawBrowsers, err := apiClient.GetAccountRememberedBrowsers(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			if render.IsPageStopAPIError(err) {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			slog.WarnContext(r.Context(), "unable to fetch account remembered browsers", "error", err)
			rememberedBrowsersLoadError = true
		} else {
			rememberedBrowsers = render.RememberedBrowserInfos(rawBrowsers)
		}

		bind := map[string]interface{}{
			"sessions":                    sessionInfoArr,
			"rememberedBrowsers":          rememberedBrowsers,
			"rememberedBrowsersLoadError": rememberedBrowsersLoadError,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_user_sessions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleSessionsEndSessionPost(
	httpHelper HTTPHelper,
	apiClient accountSessionsEndAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		var data map[string]interface{}
		decoder := json.NewDecoder(r.Body)
		if err := decoder.Decode(&data); err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		userSessionID, ok := data["userSessionId"].(float64)
		if !ok || userSessionID == 0 {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		// Whether the row being deleted is the caller's own is a field on that row. The auth
		// server computes isCurrent from the sid claim of the very token this request forwards,
		// so this is the same comparison the console used to make for itself, now made once and
		// in one place (#373).
		sessions, err := apiClient.GetAccountSessions(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		isDeletingCurrentSession := false
		for _, es := range sessions {
			if es.ID == int64(userSessionID) && es.IsCurrent {
				isDeletingCurrentSession = true
				break
			}
		}

		// If deleting the current session, return special response to trigger logout
		if isDeletingCurrentSession {
			// Return special response telling frontend to redirect to logout endpoint
			// This ensures proper logout flow with auth server
			result := struct {
				Success          bool
				IsCurrentSession bool
			}{Success: true, IsCurrentSession: true}
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		// Delete session via API (server validates ownership and audits)
		if err = apiClient.DeleteAccountSession(r.Context(), jwtInfo.TokenResponse.AccessToken, int64(userSessionID)); err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		result := struct{ Success bool }{Success: true}
		httpHelper.EncodeJSON(w, r, result)
	}
}

// HandleSessionsForgetRememberedBrowserPost forgets one remembered browser for the signed-in user,
// reading the canonical 32-character lowercase hex managementId from the POST body so it never
// enters console paths or queries (#1170 decision 7).
func HandleSessionsForgetRememberedBrowserPost(
	httpHelper HTTPHelper,
	apiClient accountRememberedBrowserForgetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		var body struct {
			ManagementID string `json:"managementId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}
		if !render.IsCanonicalRememberedBrowserManagementID(body.ManagementID) {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		if err := apiClient.ForgetAccountRememberedBrowser(r.Context(), jwtInfo.TokenResponse.AccessToken, body.ManagementID); err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		httpHelper.EncodeJSON(w, r, struct{ Success bool }{Success: true})
	}
}

// HandleSessionsForgetAllRememberedBrowsersPost forgets all remembered browsers for the signed-in
// user via a distinct explicit action (#1170 decision 7).
func HandleSessionsForgetAllRememberedBrowsersPost(
	httpHelper HTTPHelper,
	apiClient accountRememberedBrowserForgetAllAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		if err := apiClient.ForgetAllAccountRememberedBrowsers(r.Context(), jwtInfo.TokenResponse.AccessToken); err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		httpHelper.EncodeJSON(w, r, struct{ Success bool }{Success: true})
	}
}
