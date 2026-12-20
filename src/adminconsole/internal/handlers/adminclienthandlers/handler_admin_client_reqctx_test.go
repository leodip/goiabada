package adminclienthandlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
)

// A request reaching a client page with no token set on its context is a wiring defect: every
// one of these routes is mounted under RequiresAbilities. Each handler answers it with the one
// sentinel reqctx declares, through whichever writer its route answers with, and consults the API
// with nothing (#440).
func TestAdminClientHandlers_AnAbsentTokenSetIsAnsweredWithTheSentinel(t *testing.T) {
	routed := handlertest.WithPathValue("clientId", "3")
	jsonBody := func() handlertest.Option {
		return handlertest.WithBody(strings.NewReader(`{"clientId":3}`))
	}

	testCases := []struct {
		name    string
		build   func(httpHelper *handlersmocks.HTTPHelper, apiClient *ctxRecordingAPIClient) http.HandlerFunc
		request *http.Request
	}{
		{"HandleListGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleListGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients")},
		{"HandleNewPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleNewPost(h, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/new",
			handlertest.WithForm(url.Values{"clientIdentifier": {"a-client"}}))},
		{"HandleAuthenticationGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAuthenticationGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/authentication", routed)},
		{"HandleAuthenticationPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAuthenticationPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/authentication", routed,
			handlertest.WithForm(url.Values{}))},
		{"HandleDeleteGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleDeleteGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/delete", routed)},
		{"HandleDeletePost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleDeletePost(h, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/delete", routed,
			handlertest.WithForm(url.Values{"clientIdentifier": {"a-client"}}))},
		{"HandleLogoGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleLogoGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/logo", routed)},
		{"HandleLogoPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleLogoPost(h, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/logo", routed)},
		{"HandleLogoDelete", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleLogoDelete(h, c, nil, "")
		}, handlertest.Request(http.MethodDelete, "/admin/clients/3/logo", routed)},
		{"HandleOAuth2FlowsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleOAuth2FlowsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/oauth2-flows", routed)},
		{"HandleOAuth2FlowsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleOAuth2FlowsPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/oauth2-flows", routed,
			handlertest.WithForm(url.Values{}))},
		{"HandlePermissionsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandlePermissionsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/permissions", routed)},
		{"HandlePermissionsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandlePermissionsPost(h, nil, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/permissions", routed, jsonBody())},
		{"HandleIntrospectionGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleIntrospectionGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/introspection", routed)},
		{"HandleIntrospectionPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleIntrospectionPost(h, nil, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/introspection", routed, jsonBody())},
		{"HandleRedirectURIsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleRedirectURIsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/redirect-uris", routed)},
		{"HandleRedirectURIsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleRedirectURIsPost(h, nil, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/redirect-uris", routed, jsonBody())},
		{"HandleSignOutRedirectURIsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSignOutRedirectURIsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/sign-out-redirect-uris", routed)},
		{"HandleSignOutRedirectURIsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSignOutRedirectURIsPost(h, nil, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/sign-out-redirect-uris", routed, jsonBody())},
		{"HandleAccountReturnURIsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAccountReturnURIsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/account-return-uris", routed)},
		{"HandleAccountReturnURIsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAccountReturnURIsPost(h, nil, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/account-return-uris", routed, jsonBody())},
		{"HandleBackchannelLogoutGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBackchannelLogoutGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/backchannel-logout", routed)},
		{"HandleBackchannelLogoutPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBackchannelLogoutPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/backchannel-logout", routed,
			handlertest.WithForm(url.Values{"backchannelLogoutUri": {"https://app.example.test/bcl"}}))},
		{"HandleUserSessionsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleUserSessionsGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions", routed)},
		{"HandleUserSessionsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleUserSessionsPost(h, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/user-sessions", routed,
			handlertest.WithBody(strings.NewReader(`{"userSessionId":31}`)),
			handlertest.WithContentType("application/json"))},
		{"HandleSettingsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSettingsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/settings", routed)},
		{"HandleSettingsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSettingsPost(h, nil, c, &invalidationRecorder{}, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/settings", routed,
			// The switch on, so the save reaches the allowance's write too.
			handlertest.WithForm(url.Values{"administrativeScopesAllowed": {"on"}}))},
		{"HandleTokensGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleTokensGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/tokens", routed)},
		{"HandleTokensPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleTokensPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/tokens", routed,
			handlertest.WithForm(url.Values{}))},
		{"HandleWebOriginsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleWebOriginsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/clients/3/web-origins", routed)},
		{"HandleWebOriginsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleWebOriginsPost(h, nil, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/clients/3/web-origins", routed, jsonBody())},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var answered []error
			record := func(args mock.Arguments) { answered = append(answered, args.Get(2).(error)) }
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Run(record).Maybe()
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Run(record).Maybe()

			apiClient := &ctxRecordingAPIClient{}
			tc.build(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), tc.request)

			require.Len(t, answered, 1, "the handler answers once")
			require.ErrorIs(t, answered[0], reqctx.ErrNoJWTInfo, "answered with %v", answered[0])
			assert.Empty(t, apiClient.seen, "nothing is asked of the API without a token")
		})
	}
}
