package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keepSignedInInput is the box's input element on the password page.
var keepSignedInInput = regexp.MustCompile(`<input[^>]*name="keepSignedIn"[^>]*>`)

// renderPasswordPage renders the password page in English with the values the handler binds.
func renderPasswordPage(t *testing.T, bind map[string]interface{}) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/pwd", nil)
	req.Header.Set("Accept-Language", "en")
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
	req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
	buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
		"layouts/auth_layout.html", "auth_pwd.html", bind)
	require.NoError(t, err)
	return buf.String()
}

// Under Let each user choose the password page shows the Keep me signed in box, unticked, named by
// its label and described by its note, inside the form it is posted with (#743 decisions 2 and 4,
// #1107 decision 6).
func TestPasswordPage_ShowsTheKeepMeSignedInBoxUnticked(t *testing.T) {
	const note = "Uses a cookie on this browser for up to 30 days."
	page := renderPasswordPage(t, map[string]interface{}{
		"keepSignedInAsked": true,
		"keepSignedIn":      false,
		"keepSignedInNote":  note,
	})

	input := keepSignedInInput.FindString(page)
	require.NotEmpty(t, input, "the box is on the page")
	assert.Contains(t, input, `type="checkbox"`)
	assert.Contains(t, input, `value="true"`)
	assert.NotContains(t, input, "checked", "the box starts unticked")
	assert.Contains(t, input, `aria-labelledby="keep-signed-in-label"`)
	assert.Contains(t, input, `aria-describedby="keep-signed-in-note"`)
	assert.Contains(t, page, `id="keep-signed-in-label">Keep me signed in</span>`)
	assert.Contains(t, page, `id="keep-signed-in-note">`+note+`</span>`)
	assert.Regexp(t, `(?s)<form method="post".*name="keepSignedIn".*</form>`, page, "posted with the password")
}

// A refusal draws the box again as the user left it.
func TestPasswordPage_RedrawsATickedBoxTicked(t *testing.T) {
	page := renderPasswordPage(t, map[string]interface{}{"keepSignedInAsked": true, "keepSignedIn": true})

	assert.Contains(t, keepSignedInInput.FindString(page), " checked")
}

// Under Always and Never the page asks nothing.
func TestPasswordPage_ShowsNoBoxUnlessAsked(t *testing.T) {
	page := renderPasswordPage(t, map[string]interface{}{"keepSignedInAsked": false, "keepSignedIn": false})

	assert.Empty(t, keepSignedInInput.FindString(page))
	assert.NotContains(t, page, "Keep me signed in")
}

// KeepSignedInNote states the kept maximum lifetime in the largest whole unit among days, hours,
// minutes and seconds, with no mixed units and no rounding (#1125 decision 1).
func TestKeepSignedInNote_Units(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "en")
	for _, tc := range []struct {
		name       string
		maxSeconds int
		want       string
	}{
		{"default 30 days", 2592000, "Uses a cookie on this browser for up to 30 days."},
		{"1 day", 86400, "Uses a cookie on this browser for up to 1 day."},
		{"2 hours", 7200, "Uses a cookie on this browser for up to 2 hours."},
		{"1 hour", 3600, "Uses a cookie on this browser for up to 1 hour."},
		{"90 minutes", 5400, "Uses a cookie on this browser for up to 90 minutes."},
		{"1 minute", 60, "Uses a cookie on this browser for up to 1 minute."},
		{"86401 seconds (no rounding, no mixed units)", 86401, "Uses a cookie on this browser for up to 86401 seconds."},
		{"61 seconds", 61, "Uses a cookie on this browser for up to 61 seconds."},
		{"1 second", 1, "Uses a cookie on this browser for up to 1 second."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, KeepSignedInNote(ctx, tc.maxSeconds))
		})
	}
}

// KeepSignedInNote renders the default 30-day maximum lifetime in every built-in language,
// choosing each language's plural forms and direction isolation (#1125 decision 1).
func TestKeepSignedInNote_AllFourteenLanguages(t *testing.T) {
	const (
		fsi = "\u2068"
		pdi = "\u2069"
	)
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Uses a cookie on this browser for up to 30 days."},
		{"ar", "يستخدم ملف تعريف ارتباط في هذا المتصفح لمدة تصل إلى " + fsi + "30 يومًا" + pdi + "."},
		{"de", "Verwendet ein Cookie in diesem Browser für bis zu 30 Tage."},
		{"es", "Usa una cookie en este navegador durante hasta 30 días."},
		{"fr", "Utilise un cookie dans ce navigateur jusqu’à 30 jours."},
		{"hi", "इस ब्राउज़र में 30 दिन तक एक कुकी का उपयोग किया जाता है।"},
		{"id", "Menggunakan cookie di browser ini hingga 30 hari."},
		{"it", "Usa un cookie in questo browser fino a 30 giorni."},
		{"ja", "このブラウザーで最大 30 日まで Cookie を使用します。"},
		{"ko", "이 브라우저에서 최대 30일 동안 쿠키를 사용합니다."},
		{"pl", "Używa pliku cookie w tej przeglądarce przez maksymalnie 30 dni."},
		{"pt-BR", "Usa um cookie neste navegador por até 30 dias."},
		{"ru", "Использует файл cookie в этом браузере на срок до 30 дней."},
		{"zh-Hans", "在此浏览器中使用 Cookie，最长30天。"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			ctx := i18n.WithLocale(context.Background(), true, tc.lang)
			assert.Equal(t, tc.want, KeepSignedInNote(ctx, 2592000))
		})
	}
}
