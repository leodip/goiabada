package i18n

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request asking for Korean, through ui_locales or the browser's Accept-Language, reads the pages
// and the refusals in Korean, a number joined to its counter. So do Chrome's Korean list, a regional
// tag of North Korea, and a request listing Korean after a language Goiabada does not ship (#664).
func TestKorean_RequestPreferencesAndRefusals(t *testing.T) {
	for _, tc := range []struct{ target, accept string }{
		{"/auth/pwd?ui_locales=ko", "en"},
		{"/auth/pwd?ui_locales=ko-KR", "en"},
		{"/auth/pwd", "ko-KR"},
		{"/auth/pwd", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"},
		{"/auth/pwd", "ko-KP"},
		{"/auth/pwd", "sv-SE,ko;q=0.9"},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "ko", CatalogTag(ctx))
			assert.Equal(t, "로그인", T(ctx, "auth.pwd.title"))
			assert.Equal(t, "로그인", T(ctx, "auth.pwd.button"))
			assert.Equal(t, "비밀번호를 잊으셨습니까?", T(ctx, "auth.pwd.forgot_password"))
			assert.Equal(t, "인증에 실패했습니다.", NewLocalizedError(ErrCodeLoginAuthFailed, nil).Localize(ctx))
			assert.Equal(t, "이메일 주소가 일치하지 않습니다.", T(ctx, "adminconsole.refusal.account_email.confirmation_mismatch"))
			assert.Equal(t, "비밀번호는 15자 이상으로 입력하세요.", T(ctx, "validator.password.too_short", map[string]any{"min": 15}))
		})
	}
}

// A request listing Japanese before Korean reads Japanese: Korean is the second choice, not a
// stand-in for the first.
func TestKorean_JapaneseListedFirstReadsJapanese(t *testing.T) {
	for _, accept := range []string{"ja,ko", "ja-JP,ko-KR;q=0.9"} {
		t.Run(accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/pwd", nil)
			req.Header.Set("Accept-Language", accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "ja", CatalogTag(ctx))
			assert.Equal(t, "ログイン", T(ctx, "auth.pwd.title"))
		})
	}
}

// Korean written in Latin script reads English: the Korean catalog is in Hangul.
func TestKorean_KoreanInLatinScriptReadsEnglish(t *testing.T) {
	req := httptest.NewRequest("GET", "/auth/pwd", nil)
	req.Header.Set("Accept-Language", "ko-Latn")
	ctx := throughLocaleMiddleware(t, req).Context()
	assert.Equal(t, "en", CatalogTag(ctx))
	assert.Equal(t, "Sign in", T(ctx, "auth.pwd.title"))
}

// Every Korean tag reads the one Korean catalog, and keeps its own tag for choosing an email's text.
func TestKorean_RegionalTagsUseTheBuiltInCatalog(t *testing.T) {
	for _, locale := range []string{"ko", "ko-KR", "ko-KP"} {
		t.Run(locale, func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, locale, "en")
			assert.Equal(t, "ko", CatalogTag(ctx))
			assert.Equal(t, locale, LocaleTag(ctx), "email copy selection retains the recipient’s regional tag")
			assert.Equal(t, "비밀번호", T(ctx, "auth.pwd.password_label"))
		})
	}
}

// A known user whose page language is ko reads Korean over a request asking for German and Italian.
func TestKorean_ThePageLanguageWinsOverTheRequest(t *testing.T) {
	ctx := WithPageLanguage(throughLocale(t, nil, "/forgot-password?ui_locales=de", "it"), "ko")
	assert.Equal(t, "ko", CatalogTag(ctx))
	assert.Equal(t, "비밀번호 재설정", T(ctx, "forgot_password.title"))
}

// A recipient on Automatic whose Language and region is ko, ko-KR or ko-KP gets Korean, whatever the
// sender's request read, and one who chose ko gets it over their Language and region.
func TestKorean_TheRecipientReadsKorean(t *testing.T) {
	for _, tc := range []struct{ name, pageLanguage, locale string }{
		{"Automatic, ko", "", "ko"},
		{"Automatic, ko-KR", "", "ko-KR"},
		{"Automatic, ko-KP", "", "ko-KP"},
		{"ko chosen over French", "ko", "fr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := throughLocale(t, nil, "/forgot-password?ui_locales=de", "it")
			require.Equal(t, "Passwort zurücksetzen", T(sender, "forgot_password.title"))

			ctx := WithRecipientLanguage(sender, tc.pageLanguage, tc.locale)
			assert.Equal(t, "ko", CatalogTag(ctx))
			assert.Equal(t, "비밀번호 재설정", T(ctx, "forgot_password.title"))
		})
	}
}

// The user details page and a client's deletion keep client and token in Latin script, each with
// the particle its reading aloud takes attached and no space before it: client는, client를, token을
// (#664 decisions 1 and 5).
func TestKorean_KeptEnglishTermsTakeTheirParticle(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "ko-KR", "en")
	assert.Equal(t, "사용 안 함 상태의 사용자는 로그인할 수 없으며, client는 이 사용자의 token을 갱신할 수 없습니다.", T(ctx, "adminconsole.admin_users.details.field.enabled_hint"))
	assert.Equal(t, "이 client를 삭제하면 사용자가 이 client에 한 동의와 이 client에 할당된 권한을 포함해 연결된 모든 항목도 삭제됩니다. 이 client로 로그인하는 모든 항목이 더 이상 작동하지 않습니다.", T(ctx, "adminconsole.admin_clients.delete.lead"))
	assert.Equal(t, "아직 client가 없습니다.", T(ctx, "adminconsole.admin_clients.list.empty"))
	assert.Equal(t, "이름, 이메일 주소, 사용자 이름 또는 subject", T(ctx, "adminconsole.admin_users.list.search_placeholder"))
}

// Both Korean reserved-query-parameter messages identify the parameter name rather than its value,
// keeping the list of reserved names and including the URI only in the URI-bearing variant.
func TestKorean_ReservedQueryParameterIdentifiesName(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "ko", "en")

	withURI := T(ctx, "handler.client_redirect_uris.reserved_query_parameter", map[string]any{
		"parameter": "code",
		"uri":       "https://app.example/cb?code=abc",
	})
	assert.Equal(t,
		"redirect URI는 예약된 code 쿼리 매개변수 이름을 사용할 수 없습니다(code, state, error, error_description 및 iss는 인가 응답용으로 예약되어 있습니다): https://app.example/cb?code=abc",
		withURI,
	)

	withoutURI := T(ctx, "handler.client_redirect_uris.reserved_query_parameter_no_uri", map[string]any{
		"parameter": "code",
	})
	assert.Equal(t,
		"redirect URI는 예약된 code 쿼리 매개변수 이름을 사용할 수 없습니다(code, state, error, error_description 및 iss는 인가 응답용으로 예약되어 있습니다).",
		withoutURI,
	)
}
