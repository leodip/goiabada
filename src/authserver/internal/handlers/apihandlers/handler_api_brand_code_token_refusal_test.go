package apihandlers

import (
	"net/http"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A brand refusal that names a piece of code, a URL scheme, a CSS rule or a CSS function, names it
// so that a right-to-left page draws it the right way round (#667). Written into an Arabic sentence
// as text, punctuation at the token's edge, the "://" of "https://", the "@" of "@import", the ":"
// of "data:" or the "()" of "url()", sits between the Latin token and the Arabic words around it and
// follows the Arabic: "https://" drew as "//:https" and "@import" as "import@". So the Arabic says
// the scheme by name ("المخطط https", "بمخطط data") and a function by name ("الدالة url"), and the
// one token that must keep its punctuation, "@import", is the sentence's value, which a right-to-left
// catalog isolates left to right between U+2066 LEFT-TO-RIGHT ISOLATE and U+2069 POP DIRECTIONAL
// ISOLATE. English reads as it did.
func TestBrand_ARefusalNamingCodeReadsTheRightWayRoundInArabic(t *testing.T) {
	cases := []struct {
		name    string
		body    map[string]any
		code    string
		english string
		arabic  string
	}{
		{name: "a footer link that is not https", body: withFooterLinks(footerLink("http://acme.example/terms", "Terms", nil)),
			code:    "handler.brand.footer_link_url_invalid",
			english: "The URL of link 1 must start with https:// and name a site, with no user name or password.",
			arabic:  "يجب أن يستخدم عنوان URL للرابط 1 المخطط https وأن يتضمن اسم موقع، دون اسم مستخدم أو كلمة مرور."},
		{name: "a support page that is not https", body: withContact("supportUrl", "http://acme.example/help"),
			code:    "handler.brand.support_url_invalid",
			english: "The support page URL must start with https:// and name a site, with no user name or password.",
			arabic:  "يجب أن يستخدم عنوان URL لصفحة الدعم المخطط https وأن يتضمن اسم موقع، دون اسم مستخدم أو كلمة مرور."},
		{name: "an @import", body: withCustomCSS("@import \"theme.css\";"),
			code:    "handler.brand.custom_css_import",
			english: "Line 1 of the custom CSS has an @import. Custom CSS cannot load another stylesheet.",
			arabic:  "يحتوي السطر 1 من CSS المخصص على \u2066@import\u2069. لا يمكن لـ CSS المخصص تحميل ورقة أنماط أخرى."},
		{name: "a URL that is not a data: image", body: withCustomCSS(".auth-page { background: url(/static/bg.png); }"),
			code:    "handler.brand.custom_css_url",
			english: "Line 1 of the custom CSS has a URL that is not a data: image. Custom CSS can hold no other URL.",
			arabic:  "يحتوي السطر 1 من CSS المخصص على عنوان URL ليس صورة بمخطط data. لا يمكن أن يحتوي CSS المخصص على أي عنوان URL آخر."},
		{name: "image-set()", body: withCustomCSS(".auth-page { background-image: image-set(\"/x.png\" 1x); }"),
			code:    "handler.brand.custom_css_function",
			english: "Line 1 of the custom CSS uses src(), image() or image-set(). Write a data: image in url() instead.",
			arabic:  "يستخدم السطر 1 من CSS المخصص الدالة src أو image أو image-set. يرجى كتابة صورة بمخطط data داخل الدالة url بدلًا من ذلك."},
		{name: "an unterminated comment", body: withCustomCSS(".auth-card { color: red; } /* never closed"),
			code:    "handler.brand.custom_css_malformed",
			english: "Line 1 of the custom CSS cannot be read as CSS: a comment, a string or a url() is not closed or is written wrongly.",
			arabic:  "لا يمكن قراءة السطر 1 من CSS المخصص على أنه CSS: هناك تعليق أو سلسلة نصية أو دالة url غير مغلقة أو مكتوبة بشكل خاطئ."},
	}
	for _, c := range cases {
		for language, want := range map[string]string{"en": c.english, "ar": c.arabic} {
			t.Run(c.name+"/"+language, func(t *testing.T) {
				req := brandRequest(t, http.MethodPost, c.body)
				req = req.WithContext(i18n.WithLocale(req.Context(), true, language))

				status, answer := serveBrand(HandleBrandCreatePost(datamocks.NewDatabase(t), handlersmocks.NewAuditLogger(t), brandBaseURL), req)

				assert.Equal(t, http.StatusBadRequest, status)
				assert.Equal(t, c.code, errorCode(answer))
				assert.Equal(t, want, answer["error_description"])
			})
		}
	}
}
