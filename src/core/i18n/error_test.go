package i18n

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLocalizedError_EnglishFallback(t *testing.T) {
	le := NewLocalizedError(ErrCodeLoginAuthFailed, nil)
	assert.Equal(t, "Authentication failed.", le.EnglishFallback())
}

func TestLocalizedError_ErrorReturnsEnglishFallback(t *testing.T) {
	le := NewLocalizedError(ErrCodeLoginAuthFailed, nil)
	// error interface — implementations must satisfy `error`.
	var err error = le
	assert.Equal(t, "Authentication failed.", err.Error())
}

func TestLocalizedError_LocalizePtBR(t *testing.T) {
	le := NewLocalizedError(ErrCodeLoginAuthFailed, nil)
	assert.Equal(t, "Falha na autenticação.", le.Localize(ctxFor("pt-BR")))
}

// A language whose catalog misses the code renders the English message, not the code.
func TestLocalizedError_LocalizeFallsThroughToEnglishWhenLocaleMissesKey(t *testing.T) {
	b := builtInWithout(t, "pt-BR", ErrCodeLoginAuthFailed)

	le := NewLocalizedError(ErrCodeLoginAuthFailed, nil)
	assert.Equal(t, "Authentication failed.", le.Localize(ctxForBundle(b, "pt-BR")))
}

func TestLocalizedError_ArgsSubstituteInEveryRendering(t *testing.T) {
	// 15 production constructors pass Args; all three renderings must
	// substitute them, in the resolved locale and in English.
	le := NewLocalizedError(ErrCodeEmailTooLong, map[string]any{"max": 60})
	const english = "The email address cannot exceed a maximum length of 60 characters."
	assert.Equal(t, english, le.EnglishFallback())
	assert.Equal(t, english, le.Error())
	assert.Equal(t, "O endereço de e-mail não pode ter mais que 60 caracteres.",
		le.Localize(ctxFor("pt-BR")))
}

func TestLocalizedError_UnknownCodeReturnsCodeString(t *testing.T) {
	le := NewLocalizedError("nope.unknown.code", nil)
	// Both EnglishFallback and Localize should return the code string when
	// missing from every catalog (visible-miss policy).
	assert.Equal(t, "nope.unknown.code", le.EnglishFallback())
	assert.Equal(t, "nope.unknown.code", le.Localize(context.Background()))
}

// A Key argument is rendered from the catalog the error is rendered in, so each language gives its
// own value: English's in the English fallback, Korean's in Korean, and Arabic's isolated left to
// right as any string value in a right-to-left sentence (#667). The arguments themselves keep the
// Key, so the same error renders again in another language. A key missing from every catalog
// renders as itself, as a missing message does.
func TestLocalizedError_AKeyArgRendersInTheLanguageOfTheMessage(t *testing.T) {
	args := map[string]any{"example": Key("adminconsole.admin_branding.brand.support.phone_example")}
	le := NewLocalizedError(ErrCodeBrandSupportPhoneInvalid, args)

	assert.Equal(t, "Enter the support phone number in international format: + and the country code, then the number, "+
		"at most 15 digits in all, such as +44 20 7946 0958.", le.EnglishFallback())
	assert.Equal(t, "지원 전화번호를 국제 형식으로 입력하세요. +와 국가 번호 다음에 번호를 쓰며, 모두 합쳐 최대 15자리입니다(예: +82 2 1234 5678).",
		le.Localize(ctxFor("ko")))
	assert.Equal(t, "يرجى إدخال رقم هاتف الدعم بالتنسيق الدولي: علامة + ورمز الدولة، ثم الرقم، بحد أقصى 15 رقمًا إجمالًا، مثل "+
		"\u2066+44 20 7946 0958\u2069.", le.Localize(ctxFor("ar")))
	assert.Equal(t, Key("adminconsole.admin_branding.brand.support.phone_example"), args["example"], "the arguments keep the key")

	missing := NewLocalizedError(ErrCodeBrandSupportPhoneInvalid, map[string]any{"example": Key("nope.unknown.key")})
	assert.Contains(t, missing.Localize(ctxFor("de")), "etwa nope.unknown.key.")
}
