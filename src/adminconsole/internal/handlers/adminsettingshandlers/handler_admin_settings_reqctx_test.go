package adminsettingshandlers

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

// A request reaching a settings page with no token set on its context is a wiring defect: every
// one of these routes is mounted under RequiresAbilities. Each handler answers it with the one
// sentinel reqctx declares, through whichever writer its route answers with, and consults the API
// with nothing (#440).
func TestAdminSettingsHandlers_AnAbsentTokenSetIsAnsweredWithTheSentinel(t *testing.T) {
	testCases := []struct {
		name    string
		build   func(httpHelper *handlersmocks.HTTPHelper, apiClient *ctxRecordingAPIClient) http.HandlerFunc
		request *http.Request
	}{
		{"HandleAuditLogsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAuditLogsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/audit-logs")},
		{"HandleAuditLogsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAuditLogsPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/audit-logs", handlertest.WithForm(url.Values{}))},
		{"HandleAuditLogViewerGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleAuditLogViewerGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/audit-log-viewer")},
		{"HandleEmailGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleEmailGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/email")},
		{"HandleEmailPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleEmailPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/email", handlertest.WithForm(url.Values{}))},
		{"HandleEmailSendTestGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleEmailSendTestGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/email/send-test-email")},
		{"HandleEmailSendTestPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleEmailSendTestPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/email/send-test-email",
			handlertest.WithForm(url.Values{"destinationEmail": {"jane@example.com"}}))},
		{"HandleGeneralGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleGeneralGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/general")},
		{"HandleGeneralPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleGeneralPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/general", handlertest.WithForm(url.Values{}))},
		{"HandleNewUserDefaultsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleNewUserDefaultsPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults", handlertest.WithForm(url.Values{}))},
		{"HandleSignInMethodsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSignInMethodsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/sign-in-methods")},
		{"HandleSignInMethodsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSignInMethodsPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/sign-in-methods", handlertest.WithForm(url.Values{}))},
		{"HandleSignInMethodsConfirmPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSignInMethodsConfirmPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/sign-in-methods/confirm", handlertest.WithForm(url.Values{}))},
		{"HandleRememberBrowserGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleRememberBrowserGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/remember-browser")},
		{"HandleRememberBrowserPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleRememberBrowserPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/remember-browser", handlertest.WithForm(url.Values{}))},
		{"HandleRememberBrowserConfirmPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleRememberBrowserConfirmPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/remember-browser/confirm", handlertest.WithForm(url.Values{}))},
		{"HandleKeysGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleKeysGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/keys")},
		{"HandleKeysRotatePost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleKeysRotatePost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/keys/rotate")},
		{"HandleKeysRevokePost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleKeysRevokePost(h, c, nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/settings/keys/revoke",
			handlertest.WithBody(strings.NewReader(`{"id":7}`)))},
		{"HandleSessionsGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSessionsGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/sessions")},
		{"HandleSessionsPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleSessionsPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/sessions", handlertest.WithForm(url.Values{}))},
		{"HandleTokensGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleTokensGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/tokens")},
		{"HandleTokensPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleTokensPost(h, nil, c, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/tokens", handlertest.WithForm(url.Values{}))},
		{"HandleTurnstileGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleTurnstileGet(h, nil, c, turnstileAuthServerBaseURL)
		}, handlertest.Request(http.MethodGet, "/admin/settings/turnstile")},
		{"HandleTurnstilePost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleTurnstilePost(h, nil, c, nil, consoleBaseURL, turnstileAuthServerBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/turnstile", handlertest.WithForm(url.Values{}))},
		{"HandleBrandingGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandingGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/branding")},
		{"HandleBrandNewGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandNewGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/branding/new")},
		{"HandleBrandNewPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandNewPost(h, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/branding/new",
			handlertest.WithForm(url.Values{"name": {"Spring"}, "appearance": {"dark"}, "theme": {"plum"}}))},
		{"HandleBrandAssetPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandAssetPost(h, c, "logo", nil, "")
		}, handlertest.Request(http.MethodPost, "/admin/settings/branding/assets/logo")},
		{"HandleBrandGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandGet(h, nil, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/branding/4/edit", handlertest.WithPathValue("brandId", "4"))},
		{"HandleBrandPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit", handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(url.Values{"name": {"Spring"}, "appearance": {"dark"}, "theme": {"plum"}}))},
		{"HandleBrandMakeDefaultPost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandMakeDefaultPost(h, nil, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/branding/4/make-default", handlertest.WithPathValue("brandId", "4"))},
		{"HandleBrandDeleteGet", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandDeleteGet(h, c)
		}, handlertest.Request(http.MethodGet, "/admin/settings/branding/4/delete", handlertest.WithPathValue("brandId", "4"))},
		{"HandleBrandDeletePost", func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
			return HandleBrandDeletePost(h, c, nil, nil, consoleBaseURL)
		}, handlertest.Request(http.MethodPost, "/admin/settings/branding/4/delete", handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(url.Values{"name": {"Autumn"}}))},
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
