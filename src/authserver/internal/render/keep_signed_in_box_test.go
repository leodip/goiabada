package render

import (
	"context"
	"net/http"
	"net/http/httptest"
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

func renderAuthTemplate(t *testing.T, path, templateName string, bind map[string]interface{}) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", "en")
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
	req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
	buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
		"layouts/auth_layout.html", templateName, bind)
	require.NoError(t, err)
	return buf.String()
}

// The password page never renders a Keep me signed in checkbox or note (#1167 decision 1).
func TestPasswordPage_HasNoKeepSignedInControl(t *testing.T) {
	page := renderAuthTemplate(t, "/auth/pwd", "auth_pwd.html", map[string]interface{}{
		"ceremonyId":        "cer-123",
		"keepSignedInAsked": true,
		"keepSignedIn":      true,
		"keepSignedInNote":  "ignored",
	})

	doc, err := html.Parse(strings.NewReader(page))
	require.NoError(t, err)
	assert.Nil(t, findElement(doc, func(n *html.Node) bool {
		return n.DataAtom == atom.Input && attrVal(n, "name") == "keepSignedIn"
	}))
	assert.Nil(t, findElement(doc, func(n *html.Node) bool {
		return n.DataAtom == atom.Input && attrVal(n, "type") == "checkbox"
	}))
	assert.NotContains(t, page, "Keep me signed in")
}

// The post-authentication "Stay signed in on this browser?" page renders the heading, both
// explanatory paragraphs, the hidden ceremonyId, data-submit-once, and two equally weighted
// neutral full-width submit buttons without button-primary or autofocus (#1167 decisions 5–7).
func TestKeepSignedInPage_RendersNeutralChoicesAndInvalidAnswerAlert(t *testing.T) {
	const note = "Choose Yes to stay signed in after you close the browser, for up to 30 days. This uses a cookie on this browser."

	t.Run("normal prompt", func(t *testing.T) {
		page := renderAuthTemplate(t, "/auth/keep-signed-in", "auth_keep_signed_in.html", map[string]interface{}{
			"ceremonyId":       "cer-ksi-1",
			"keepSignedInNote": note,
		})

		doc, err := html.Parse(strings.NewReader(page))
		require.NoError(t, err)

		body := findElement(doc, func(n *html.Node) bool { return n.DataAtom == atom.Body })
		require.NotNil(t, body)
		assert.Equal(t, "keep-signed-in", attrVal(body, "data-page"))

		h1 := findElement(doc, func(n *html.Node) bool { return n.DataAtom == atom.H1 })
		require.NotNil(t, h1)
		assert.Equal(t, "Stay signed in on this browser?", strings.TrimSpace(textContent(h1)))

		assert.Contains(t, page, note)
		assert.Contains(t, page, "On a shared or public computer, choose No.")
		assert.Nil(t, findElement(doc, func(n *html.Node) bool { return attrVal(n, "role") == "alert" }))

		form := findElement(doc, func(n *html.Node) bool { return n.DataAtom == atom.Form })
		require.NotNil(t, form)
		assert.Equal(t, "post", attrVal(form, "method"))
		assert.True(t, hasAttr(form, "data-submit-once"))

		ceremonyField := findElement(form, func(n *html.Node) bool {
			return n.DataAtom == atom.Input && attrVal(n, "type") == "hidden" && attrVal(n, "name") == "ceremonyId"
		})
		require.NotNil(t, ceremonyField)
		assert.Equal(t, "cer-ksi-1", attrVal(ceremonyField, "value"))

		buttons := findAllElements(form, func(n *html.Node) bool { return n.DataAtom == atom.Button })
		require.Len(t, buttons, 2)
		assert.Equal(t, "yes", attrVal(buttons[0], "value"))
		assert.Equal(t, "Yes", strings.TrimSpace(textContent(buttons[0])))
		assert.Equal(t, "no", attrVal(buttons[1], "value"))
		assert.Equal(t, "No", strings.TrimSpace(textContent(buttons[1])))

		for _, btn := range buttons {
			assert.Equal(t, "submit", attrVal(btn, "type"))
			assert.Equal(t, "answer", attrVal(btn, "name"))
			classes := strings.Fields(attrVal(btn, "class"))
			assert.Equal(t, []string{"button", "button-block"}, classes)
			assert.False(t, hasAttr(btn, "autofocus"), "neither button may be autofocused")
		}
	})

	t.Run("invalid answer alert appears above both neutral buttons", func(t *testing.T) {
		const alertText = "We couldn't read your answer. Choose Yes or No to continue signing in."
		page := renderAuthTemplate(t, "/auth/keep-signed-in", "auth_keep_signed_in.html", map[string]interface{}{
			"ceremonyId":       "cer-ksi-1",
			"keepSignedInNote": note,
			"error":            alertText,
		})

		doc, err := html.Parse(strings.NewReader(page))
		require.NoError(t, err)

		alert := findElement(doc, func(n *html.Node) bool {
			return n.DataAtom == atom.Div && attrVal(n, "role") == "alert"
		})
		require.NotNil(t, alert)
		assert.Contains(t, strings.Fields(attrVal(alert, "class")), "notice")
		assert.Contains(t, strings.Fields(attrVal(alert, "class")), "notice-danger")
		assert.Equal(t, alertText, strings.TrimSpace(textContent(alert)))

		alertIdx := strings.Index(page, `role="alert"`)
		yesIdx := strings.Index(page, `value="yes"`)
		noIdx := strings.Index(page, `value="no"`)
		assert.Greater(t, yesIdx, alertIdx, "alert must appear above Yes")
		assert.Greater(t, noIdx, alertIdx, "alert must appear above No")
		assert.NotContains(t, page, "button-primary")
		assert.NotContains(t, page, "autofocus")
	})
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

// KeepSignedInNote states the kept maximum lifetime in the largest whole unit among days, hours,
// minutes and seconds, with no mixed units and no rounding (#1125 decision 1, #1167 decision 5).
func TestKeepSignedInNote_Units(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "en")
	for _, tc := range []struct {
		name       string
		maxSeconds int
		want       string
	}{
		{"default 30 days", 2592000, "Choose Yes to stay signed in after you close the browser, for up to 30 days. This uses a cookie on this browser."},
		{"1 day", 86400, "Choose Yes to stay signed in after you close the browser, for up to 1 day. This uses a cookie on this browser."},
		{"2 hours", 7200, "Choose Yes to stay signed in after you close the browser, for up to 2 hours. This uses a cookie on this browser."},
		{"1 hour", 3600, "Choose Yes to stay signed in after you close the browser, for up to 1 hour. This uses a cookie on this browser."},
		{"90 minutes", 5400, "Choose Yes to stay signed in after you close the browser, for up to 90 minutes. This uses a cookie on this browser."},
		{"1 minute", 60, "Choose Yes to stay signed in after you close the browser, for up to 1 minute. This uses a cookie on this browser."},
		{"86401 seconds (no rounding, no mixed units)", 86401, "Choose Yes to stay signed in after you close the browser, for up to 86401 seconds. This uses a cookie on this browser."},
		{"61 seconds", 61, "Choose Yes to stay signed in after you close the browser, for up to 61 seconds. This uses a cookie on this browser."},
		{"1 second", 1, "Choose Yes to stay signed in after you close the browser, for up to 1 second. This uses a cookie on this browser."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, KeepSignedInNote(ctx, tc.maxSeconds))
		})
	}
}

// KeepSignedInNote isolates the rendered duration from the sentence around it, so a right-to-left
// sentence keeps the number and its unit together (#1125 decision 1, #1167 decision 5). The catalog
// tests hold the other languages' sentences and plural forms.
func TestKeepSignedInNote_IsolatesTheDurationInARightToLeftLanguage(t *testing.T) {
	const (
		fsi = "\u2068"
		pdi = "\u2069"
	)
	ctx := i18n.WithLocale(context.Background(), true, "ar")
	assert.Equal(t,
		"يرجى اختيار نعم للبقاء مسجل الدخول بعد إغلاق المتصفح، لمدة تصل إلى "+fsi+"30 يومًا"+pdi+". يستخدم هذا ملف تعريف ارتباط في هذا المتصفح.",
		KeepSignedInNote(ctx, 2592000))
}
