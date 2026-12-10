package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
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
// a sibling native label and described by a separate note paragraph, inside the form it is posted
// with (#743 decisions 2 and 4, #1125 decisions 1 and 2).
func TestPasswordPage_ShowsTheKeepMeSignedInBoxUnticked(t *testing.T) {
	const note = "Uses a cookie on this browser for up to 30 days."
	page := renderPasswordPage(t, map[string]interface{}{
		"keepSignedInAsked": true,
		"keepSignedIn":      false,
		"keepSignedInNote":  note,
	})

	doc, err := html.Parse(strings.NewReader(page))
	require.NoError(t, err)

	box := findElement(doc, func(n *html.Node) bool {
		return n.DataAtom == atom.Input && attrVal(n, "name") == "keepSignedIn"
	})
	require.NotNil(t, box, "the box is on the page")
	assert.Equal(t, "checkbox", attrVal(box, "type"))
	assert.Equal(t, "keepSignedIn", attrVal(box, "id"))
	assert.Equal(t, "true", attrVal(box, "value"))
	assert.False(t, hasAttr(box, "checked"), "the box starts unticked")
	assert.Equal(t, "keep-signed-in-note", attrVal(box, "aria-describedby"))
	assert.False(t, hasAttr(box, "aria-labelledby"), "the native label names the box with no ARIA override")
	assert.Nil(t, ancestorElement(box, atom.Label), "the box is inside no label")

	form := ancestorElement(box, atom.Form)
	require.NotNil(t, form, "posted with the password")
	assert.Equal(t, "post", attrVal(form, "method"))

	lbl := findElement(form, func(n *html.Node) bool {
		return n.DataAtom == atom.Label && attrVal(n, "for") == "keepSignedIn"
	})
	require.NotNil(t, lbl, "a native label for the box is inside the form")
	assert.Equal(t, "Keep me signed in", textContent(lbl))

	noteEl := findElement(form, func(n *html.Node) bool {
		return n.DataAtom == atom.P && attrVal(n, "id") == "keep-signed-in-note"
	})
	require.NotNil(t, noteEl, "the note is a paragraph with its id inside the form")
	assert.Equal(t, note, textContent(noteEl))
	assert.Nil(t, ancestorElement(noteEl, atom.Label), "the note is outside any label")
}

func findElement(root *html.Node, match func(*html.Node) bool) *html.Node {
	if root.Type == html.ElementNode && match(root) {
		return root
	}
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if found := findElement(c, match); found != nil {
			return found
		}
	}
	return nil
}

func ancestorElement(n *html.Node, tag atom.Atom) *html.Node {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && p.DataAtom == tag {
			return p
		}
	}
	return nil
}

func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}

func attrVal(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func textContent(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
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
