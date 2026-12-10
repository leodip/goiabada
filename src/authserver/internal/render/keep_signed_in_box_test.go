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
	const note = "Uses a cookie to keep you signed in after you close the browser, for up to 7 days without activity and 30 days in all."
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

// KeepSignedInNote names both kept lifetimes when they differ and one when they are equal, each in
// the largest whole unit among days, hours, minutes and seconds, with no mixed units and no
// rounding (#1107 decision 6).
func TestKeepSignedInNote_UnitsAndEquality(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "en")
	for _, tc := range []struct {
		name        string
		idleSeconds int
		maxSeconds  int
		want        string
	}{
		{
			"days and days (defaults)", 604800, 2592000,
			"Uses a cookie to keep you signed in after you close the browser, for up to 7 days without activity and 30 days in all.",
		},
		{
			"equal hours", 7200, 7200,
			"Uses a cookie to keep you signed in after you close the browser, for up to 2 hours.",
		},
		{
			"equal 1 day", 86400, 86400,
			"Uses a cookie to keep you signed in after you close the browser, for up to 1 day.",
		},
		{
			"90 minutes and 86401 seconds", 5400, 86401,
			"Uses a cookie to keep you signed in after you close the browser, for up to 90 minutes without activity and 86401 seconds in all.",
		},
		{
			"1 second and 1 minute", 1, 60,
			"Uses a cookie to keep you signed in after you close the browser, for up to 1 second without activity and 1 minute in all.",
		},
		{
			"61 seconds and 1 hour", 61, 3600,
			"Uses a cookie to keep you signed in after you close the browser, for up to 61 seconds without activity and 1 hour in all.",
		},
		{
			"1 hour and 1 day", 3600, 86400,
			"Uses a cookie to keep you signed in after you close the browser, for up to 1 hour without activity and 1 day in all.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, KeepSignedInNote(ctx, tc.idleSeconds, tc.maxSeconds))
		})
	}
}

// KeepSignedInNote renders in every built-in language, both with distinct lifetimes and with equal
// lifetimes, choosing each language's plural forms and direction isolation (#1107 decision 6).
func TestKeepSignedInNote_AllFourteenLanguages(t *testing.T) {
	const (
		fsi = "\u2068"
		pdi = "\u2069"
	)
	for _, tc := range []struct {
		lang      string
		wantBoth  string
		wantEqual string
	}{
		{
			"en",
			"Uses a cookie to keep you signed in after you close the browser, for up to 7 days without activity and 30 days in all.",
			"Uses a cookie to keep you signed in after you close the browser, for up to 2 hours.",
		},
		{
			"ar",
			"يستخدم ملف تعريف ارتباط لإبقاء تسجيل دخولك بعد إغلاق المتصفح، لمدة تصل إلى " + fsi + "7 أيام" + pdi + " دون نشاط وحتى " + fsi + "30 يومًا" + pdi + " إجمالًا.",
			"يستخدم ملف تعريف ارتباط لإبقاء تسجيل دخولك بعد إغلاق المتصفح، لمدة تصل إلى " + fsi + "ساعتين" + pdi + ".",
		},
		{
			"de",
			"Verwendet ein Cookie, damit Sie nach dem Schließen des Browsers angemeldet bleiben, für bis zu 7 Tage ohne Aktivität und insgesamt 30 Tage.",
			"Verwendet ein Cookie, damit Sie nach dem Schließen des Browsers angemeldet bleiben, für bis zu 2 Stunden.",
		},
		{
			"es",
			"Usa una cookie para mantener tu sesión iniciada después de cerrar el navegador, hasta 7 días sin actividad y 30 días en total.",
			"Usa una cookie para mantener tu sesión iniciada después de cerrar el navegador, hasta 2 horas.",
		},
		{
			"fr",
			"Utilise un cookie pour vous garder connecté après la fermeture du navigateur, jusqu’à 7 jours sans activité et 30 jours au total.", //nolint:misspell // the fr catalog's text: "activité" is French, not a misspelling of "activist"
			"Utilise un cookie pour vous garder connecté après la fermeture du navigateur, jusqu’à 2 heures.",
		},
		{
			"hi",
			"ब्राउज़र बंद करने के बाद भी लॉग इन बनाए रखने के लिए एक कुकी का उपयोग किया जाता है, बिना गतिविधि के 7 दिन तक और कुल 30 दिन तक।",
			"ब्राउज़र बंद करने के बाद भी लॉग इन बनाए रखने के लिए एक कुकी का उपयोग किया जाता है, 2 घंटे तक।",
		},
		{
			"id",
			"Menggunakan cookie agar Anda tetap masuk setelah browser ditutup, hingga 7 hari tanpa aktivitas dan total 30 hari.",
			"Menggunakan cookie agar Anda tetap masuk setelah browser ditutup, hingga 2 jam.",
		},
		{
			"it",
			"Usa un cookie per mantenere l'accesso dopo la chiusura del browser, fino a 7 giorni senza attività e 30 giorni in totale.",
			"Usa un cookie per mantenere l'accesso dopo la chiusura del browser, fino a 2 ore.",
		},
		{
			"ja",
			"Cookie を使用して、ブラウザーを閉じた後も、操作なしで最大 7 日、合計 30 日までログインしたままにします。",
			"Cookie を使用して、ブラウザーを閉じた後も、最大 2 時間までログインしたままにします。",
		},
		{
			"ko",
			"쿠키를 사용하여 브라우저를 닫은 후에도 활동 없이 최대 7일, 전체 최대 30일 동안 로그인 상태를 유지합니다.",
			"쿠키를 사용하여 브라우저를 닫은 후에도 최대 2시간 동안 로그인 상태를 유지합니다.",
		},
		{
			"pl",
			"Używa pliku cookie, aby utrzymać zalogowanie po zamknięciu przeglądarki — przez maksymalnie 7 dni bez aktywności i łącznie 30 dni.",
			"Używa pliku cookie, aby utrzymać zalogowanie po zamknięciu przeglądarki — przez maksymalnie 2 godziny.",
		},
		{
			"pt-BR",
			"Usa um cookie para manter você conectado depois de fechar o navegador, por até 7 dias sem atividade e 30 dias no total.",
			"Usa um cookie para manter você conectado depois de fechar o navegador, por até 2 horas.",
		},
		{
			"ru",
			"Использует файл cookie, чтобы вы оставались в аккаунте после закрытия браузера — до 7 дней без активности и до 30 дней всего.",
			"Использует файл cookie, чтобы вы оставались в аккаунте после закрытия браузера — до 2 часов.",
		},
		{
			"zh-Hans",
			"使用 Cookie，在您关闭浏览器后仍保持登录状态，无活动时最长7天，总计最长30天。",
			"使用 Cookie，在您关闭浏览器后仍保持登录状态，最长2小时。",
		},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			ctx := i18n.WithLocale(context.Background(), true, tc.lang)
			assert.Equal(t, tc.wantBoth, KeepSignedInNote(ctx, 604800, 2592000))
			assert.Equal(t, tc.wantEqual, KeepSignedInNote(ctx, 7200, 7200))
		})
	}
}
