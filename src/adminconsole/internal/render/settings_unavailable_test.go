package render

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
)

// A page that cannot render still answers: the title on its own line, then the message and request
// ID joined with the language's sentence separator, at 500, for both causes (#931 decision 6).
func TestSettingsUnavailable_AFailedRenderAnswersInPlainText(t *testing.T) {
	broken := New(fstest.MapFS{
		"settings_unavailable.html": {Data: []byte(`{{ template "never_defined" . }}`)},
	}, fstest.MapFS{"main.css": {Data: []byte("body{}")}})

	cases := []struct {
		name       string
		locale     string
		requestID  string
		titleKey   string
		messageKey string
		want       string
	}{
		{
			name:       "english cannot reach auth server",
			locale:     "en",
			requestID:  "req-en-unreachable",
			titleKey:   "adminconsole.error.settings_unavailable_title",
			messageKey: "adminconsole.error.settings_unavailable",
			want: "Can't reach the auth server\n" +
				"The admin console couldn't load its settings from the auth server. Try again in a moment. " +
				"The server log records the cause under the request ID below. Request ID: req-en-unreachable\n",
		},
		{
			name:       "english missing issuer",
			locale:     "en",
			requestID:  "req-en-issuer",
			titleKey:   "adminconsole.error.issuer_missing_title",
			messageKey: "adminconsole.error.issuer_missing",
			want: "The auth server is out of date\n" +
				"The auth server didn't report an issuer. It may be older than this admin console: " +
				"update both to the same version. Request ID: req-en-issuer\n",
		},
		{
			name:       "japanese cannot reach auth server",
			locale:     "ja",
			requestID:  "req-ja-unreachable",
			titleKey:   "adminconsole.error.settings_unavailable_title",
			messageKey: "adminconsole.error.settings_unavailable",
			want: "認証サーバーに接続できません\n" +
				"管理コンソールは認証サーバーから設定を読み込めませんでした。しばらくしてからもう一度お試しください。" +
				"原因は、以下のリクエスト ID でサーバーログに記録されています。リクエスト ID：req-ja-unreachable\n",
		},
		{
			name:       "japanese missing issuer",
			locale:     "ja",
			requestID:  "req-ja-issuer",
			titleKey:   "adminconsole.error.issuer_missing_title",
			messageKey: "adminconsole.error.issuer_missing",
			want: "認証サーバーのバージョンが古くなっています\n" +
				"認証サーバーが issuer を返しませんでした。この管理コンソールより古いバージョンの可能性があります。" +
				"両方を同じバージョンに更新してください。リクエスト ID：req-ja-issuer\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := routing.New()
			router.Use(requestid.Middleware)
			router.Get("/", func(w http.ResponseWriter, r *http.Request) {
				r = r.WithContext(i18n.WithLocale(r.Context(), true, tc.locale))
				broken.SettingsUnavailable(w, r, tc.titleKey, tc.messageKey)
			})

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Request-Id", tc.requestID)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.Contains(t, w.Header().Get("Content-Type"), "text/plain")
			assert.Equal(t, tc.want, w.Body.String())
		})
	}
}
