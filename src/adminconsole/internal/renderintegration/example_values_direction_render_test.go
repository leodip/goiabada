package renderintegration

import (
	"html"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A hint's example, a date of birth or a phone number, is written into an Arabic sentence after an
// Arabic word, whose letters make its digits Arabic numbers: the hyphens of "1980-12-22" and the
// spaces of "+44 20 7946 0958" then hold nothing together, so the date drew as 22-12-1980 and the
// number's groups in reverse (#667 slice 8). Each example is the sentence's value, which a
// right-to-left catalog isolates left to right, U+2066 LEFT-TO-RIGHT ISOLATE to U+2069 POP
// DIRECTIONAL ISOLATE, and a left-to-right one writes as it is, so English reads as it did. The
// date is the same in every language; the phone number is each catalog's own, a key of its own.
func TestRender_AHintsExampleReadsLeftToRightInArabic(t *testing.T) {
	for _, page := range []string{"/account_profile.html", "/admin_users_profile.html"} {
		t.Run(page, func(t *testing.T) {
			english := renderMenuPageIn(t, page, profileBind(), "en", true)
			assert.Contains(t, english, `<p class="field-hint" id="dateOfBirthHint">Use the format YYYY-MM-DD, for example 1980-12-22.</p>`)

			arabic := renderMenuPageIn(t, page, profileBind(), "ar", true)
			example := map[string]string{
				"/account_profile.html":     "مثلًا",
				"/admin_users_profile.html": "على سبيل المثال",
			}[page]
			assert.Contains(t, arabic, `<p class="field-hint" id="dateOfBirthHint">يرجى استخدام التنسيق YYYY-MM-DD، `+
				example+" "+consoleLRI+"1980-12-22"+consolePDI+".</p>")
		})
	}

	t.Run("/admin_settings_branding_brand.html", func(t *testing.T) {
		assert.Contains(t, renderCustomCSSForm(t, "en", "", ""), `<p class="field-hint" id="supportPhoneHint">With the country code, `+
			`such as &#43;44 20 7946 0958. Spaces, hyphens, dots and parentheses are removed when saved.</p>`)
		// Each language gives a number of its own country, which its catalog keeps beside the hint. The
		// page escapes the plus sign.
		assert.Contains(t, renderCustomCSSForm(t, "de", "", ""), `<p class="field-hint" id="supportPhoneHint">Mit der Ländervorwahl, `+
			`etwa &#43;49 30 901820. Leerzeichen, Bindestriche, Punkte und Klammern werden beim Speichern entfernt.</p>`)
		assert.Contains(t, renderCustomCSSForm(t, "ar", "", ""), `<p class="field-hint" id="supportPhoneHint">مع رمز الدولة، مثل `+
			consoleLRI+"&#43;44 20 7946 0958"+consolePDI+". تزال المسافات والشرطات والنقاط والأقواس عند الحفظ.</p>")
	})
}

// A hint or a script's refusal that names a piece of code, a URL scheme, an endpoint's path or a CSS
// rule, names it so that a right-to-left page draws it the right way round (#667). Written into an
// Arabic sentence as text, punctuation at the token's edge sits between the Latin token and the
// Arabic words around it and follows the Arabic: "https://" drew as "//:https", "/userinfo" with
// its slash on the right and "@import" as "import@". So the Arabic names a scheme alone ("https"),
// puts the Latin "endpoint" before a single path, whose slash then sits between two Latin words,
// and passes a token that must keep its punctuation in a list of Arabic words, the four paths of the
// web origins lead and "@import", as the sentence's value, which a right-to-left catalog isolates
// left to right. English reads as it did.
func TestRender_ACodeTokenReadsTheRightWayRoundInArabic(t *testing.T) {
	cases := []struct {
		page            string
		english, arabic string
	}{
		{"/admin_clients_redirect_uris.html",
			"That isn't a valid URL. Include the scheme, such as https://.",
			"هذا ليس عنوان URL صالحًا. يرجى تضمين المخطط، مثل https."},
		{"/admin_clients_sign_out_redirect_uris.html",
			"That isn't a valid URL. Include the scheme, such as https://.",
			"هذا ليس عنوان URL صالحًا. يرجى تضمين المخطط، مثل https."},
		{"/admin_clients_web_origins.html",
			"That isn't a valid origin. Include the scheme, such as https://.",
			"هذا ليس أصلًا صالحًا. يرجى تضمين المخطط، مثل https."},
		{"/admin_clients_web_origins.html",
			"If this client runs in a browser and calls /auth/token, /auth/revoke, /auth/logout or /userinfo, register its origin here",
			"إذا كان هذا العميل يعمل في متصفح ويستدعي " + consoleLRI + "/auth/token" + consolePDI + " أو " + consoleLRI + "/auth/revoke" + consolePDI +
				" أو " + consoleLRI + "/auth/logout" + consolePDI + " أو " + consoleLRI + "/userinfo" + consolePDI + "، فيرجى تسجيل أصله هنا"},
		{"/admin_clients_tokens.html",
			"Without them, a resource server reads them from /userinfo.",
			"بدون ذلك، يقرأ خادم الموارد هذه القيم من الـ endpoint /userinfo."},
		{"/admin_settings_tokens.html",
			"Without them, a resource server reads them from /userinfo.",
			"دونها، يقرؤها خادم الموارد من الـ endpoint /userinfo."},
		{"/admin_users_attributes_add.html",
			"In the attributes claim of the ID token and of /userinfo, when a client asks for the attributes scope.",
			"في الـ claim attributes من الـ ID token ومن الـ endpoint /userinfo، عندما يطلب العميل الـ scope attributes."},
		{"/admin_groups_new.html",
			"In the groups claim of its users' ID tokens and of /userinfo, when a client asks for the groups scope.",
			"في الـ claim groups ضمن كل ID token لمستخدميها وفي الـ endpoint /userinfo، عندما يطلب عميل الـ scope groups."},
		{"/admin_groups_attributes_add.html",
			"In the attributes claim of its users' ID tokens and of /userinfo, when a client asks for the attributes scope.",
			"في الـ claim attributes ضمن كل ID token لمستخدميها وفي الـ endpoint /userinfo، عندما يطلب عميل الـ scope attributes."},
		{"/admin_settings_general.html",
			"Clients can register themselves at /connect/register (RFC 7591), which the discovery document then advertises.",
			"يمكن للعملاء تسجيل أنفسهم عبر الـ endpoint /connect/register (RFC 7591)، ويعلن مستند الاكتشاف عندها عن ذلك."},
	}
	bind := func() map[string]interface{} {
		return map[string]interface{}{
			"client": map[string]interface{}{"ClientID": 7, "ClientIdentifier": "an-app", "CanManageRedirectURIs": true,
				"CanManageSignOutRedirectURIs": true},
			"user":            map[string]interface{}{"ID": 3, "Email": "ana@example.com", "Username": "", "Subject": "test-sub"},
			"callerCan":       map[string]interface{}{"Change": true},
			"groupIdentifier": "staff",
		}
	}
	for _, c := range cases {
		t.Run(c.page, func(t *testing.T) {
			assertHasText(t, html.UnescapeString(renderMenuPageIn(t, c.page, bind(), "en", true)), c.english)
			assertHasText(t, html.UnescapeString(renderMenuPageIn(t, c.page, bind(), "ar", true)), c.arabic)
		})
	}

	t.Run("/admin_settings_branding_brand.html", func(t *testing.T) {
		english := html.UnescapeString(renderCustomCSSForm(t, "en", "", ""))
		assertHasText(t, english, "Each needs a label and an https: address. A row left empty is no link.")
		assertHasText(t, english, `An https: address, linked as "Support page".`)
		assertHasText(t, english, "Up to 64 KB, with no @import and no URL but a data: image.")

		arabic := html.UnescapeString(renderCustomCSSForm(t, "ar", "", ""))
		assertHasText(t, arabic, "يحتاج كل منها إلى تسمية وعنوان https. الصف الفارغ لا يعد رابطًا.")
		assertHasText(t, arabic, `عنوان https، يعرض رابطًا باسم "صفحة الدعم".`)
		assertHasText(t, arabic, "بحجم أقصاه 64 KB، دون "+consoleLRI+"@import"+consolePDI+" ودون أي URL سوى صورة بمخطط data.")
	})
}

// assertHasText reports a page lacking want by want alone, not by the whole page.
func assertHasText(t *testing.T, page, want string) {
	t.Helper()
	if !strings.Contains(page, want) {
		t.Errorf("the page does not hold %q", want)
	}
}
