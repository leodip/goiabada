package passwordrules

// The sentence a page that sets a password shows under the field names the length and the kinds of
// character the rules require, in the order the auth server's validator checks them, and under rules
// refusing common passwords or the account's words adds the passphrase guidance and what is refused
// (#550 decisions 10 and 11). The rules are the data the public settings carry, so each case here
// is the rules a policy answers, written out.

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestDescribe_TheSentenceNamesEachRule(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules api.PasswordRulesResponse
		want  string
	}{
		{"one character asks nothing", api.PasswordRulesResponse{MinLength: 1}, ""},
		{"no rules at all asks nothing", api.PasswordRulesResponse{}, ""},
		{"a length alone", api.PasswordRulesResponse{MinLength: 6}, "At least 6 characters."},
		{"one kind", api.PasswordRulesResponse{MinLength: 8, RequiresNumber: true},
			"At least 8 characters, with a number."},
		{"three kinds", api.PasswordRulesResponse{MinLength: 8, RequiresLowercase: true, RequiresUppercase: true, RequiresNumber: true},
			"At least 8 characters, with a lowercase letter, an uppercase letter and a number."},
		{"four kinds", api.PasswordRulesResponse{MinLength: 10, RequiresLowercase: true, RequiresUppercase: true,
			RequiresNumber: true, RequiresSymbol: true},
			"At least 10 characters, with a lowercase letter, an uppercase letter, a number and a symbol."},
		// #550 decision 10's hint, word for word.
		{"the nist rules", api.PasswordRulesResponse{MinLength: 15, RefusesCommon: true, RefusesAccountWords: true},
			"At least 15 characters. A few unrelated words make a long password that's easy to remember. " +
				"Common passwords, and the account's email address or the app's name, are refused."},
		{"refusing common passwords alone still guides", api.PasswordRulesResponse{MinLength: 15, RefusesCommon: true},
			"At least 15 characters. A few unrelated words make a long password that's easy to remember. " +
				"Common passwords, and the account's email address or the app's name, are refused."},
		{"refusing the account's words alone still guides", api.PasswordRulesResponse{MinLength: 15, RefusesAccountWords: true},
			"At least 15 characters. A few unrelated words make a long password that's easy to remember. " +
				"Common passwords, and the account's email address or the app's name, are refused."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, Describe(context.Background(), tc.rules))
		})
	}
}

func TestDescribe_InThePagesLanguage(t *testing.T) {
	portuguese := i18n.WithLocale(context.Background(), true, "pt-BR")

	assert.Equal(t, "Pelo menos 6 caracteres.", Describe(portuguese, api.PasswordRulesResponse{MinLength: 6}))
	assert.Equal(t, "Pelo menos 10 caracteres, com uma letra minúscula, uma letra maiúscula, um número e um símbolo.",
		Describe(portuguese, api.PasswordRulesResponse{MinLength: 10, RequiresLowercase: true, RequiresUppercase: true,
			RequiresNumber: true, RequiresSymbol: true}))
	//nolint:misspell // the pt-BR catalog's text: "relação" is Portuguese, not a misspelling of "real"
	assert.Equal(t, "Pelo menos 15 caracteres. Algumas palavras sem relação entre si formam uma senha longa e "+
		"fácil de lembrar. Senhas comuns, o endereço de e-mail da conta e o nome do aplicativo são recusados.",
		Describe(portuguese, api.PasswordRulesResponse{MinLength: 15, RefusesCommon: true, RefusesAccountWords: true}))
}

// The kinds of character a policy asks for are joined with the separator the page's language puts
// between a list's items, before the catalog's sentence that joins the last: a Latin comma in most,
// and "、" in Japanese and Simplified Chinese, which a Latin comma read as a foreign mark there
// (#667 decision 14). Every other language's hint reads as it did when the code joined with a
// literal ", ", written out here for three and four kinds.
func TestDescribe_JoinsTheKindsWithTheLanguagesSeparator(t *testing.T) {
	three := api.PasswordRulesResponse{MinLength: 8, RequiresLowercase: true, RequiresUppercase: true, RequiresNumber: true}
	four := api.PasswordRulesResponse{MinLength: 10, RequiresLowercase: true, RequiresUppercase: true, RequiresNumber: true,
		RequiresSymbol: true}
	for _, tc := range []struct {
		tag, three, four string
	}{
		{"en", "At least 8 characters, with a lowercase letter, an uppercase letter and a number.",
			"At least 10 characters, with a lowercase letter, an uppercase letter, a number and a symbol."},
		{"ja", "8 文字以上で、英小文字、英大文字と数字を含めてください。",
			"10 文字以上で、英小文字、英大文字、数字と記号を含めてください。"},
		{"zh-Hans", "至少8个字符，且包含小写字母、大写字母和数字。",
			"至少10个字符，且包含小写字母、大写字母、数字和符号。"},
		{"de", "Mindestens 8 Zeichen, davon ein Kleinbuchstabe, ein Großbuchstabe und eine Ziffer.",
			"Mindestens 10 Zeichen, davon ein Kleinbuchstabe, ein Großbuchstabe, eine Ziffer und ein Sonderzeichen."},
		{"es", "Al menos 8 caracteres, con una letra minúscula, una letra mayúscula y un número.",
			"Al menos 10 caracteres, con una letra minúscula, una letra mayúscula, un número y un símbolo."},
		{"fr", "Au moins 8 caractères, dont une lettre minuscule, une lettre majuscule et un chiffre.",
			"Au moins 10 caractères, dont une lettre minuscule, une lettre majuscule, un chiffre et un symbole."},
		{"hi", "कम से कम 8 वर्ण, एक लोअरकेस अक्षर, एक अपरकेस अक्षर और एक अंक के साथ।",
			"कम से कम 10 वर्ण, एक लोअरकेस अक्षर, एक अपरकेस अक्षर, एक अंक और एक सिंबल के साथ।"},
		{"id", "Minimal 8 karakter, dengan satu huruf kecil, satu huruf besar dan satu angka.",
			"Minimal 10 karakter, dengan satu huruf kecil, satu huruf besar, satu angka dan satu simbol."},
		{"it", "Almeno 8 caratteri, con una lettera minuscola, una lettera maiuscola e un numero.",
			"Almeno 10 caratteri, con una lettera minuscola, una lettera maiuscola, un numero e un simbolo."},
		{"ko", "8자 이상이어야 하며 다음을 포함해야 합니다: 영문 소문자, 영문 대문자 및 숫자.",
			"10자 이상이어야 하며 다음을 포함해야 합니다: 영문 소문자, 영문 대문자, 숫자 및 기호."},
		{"pl", "Liczba znaków: co najmniej 8; hasło musi zawierać małą literę, wielką literę i cyfrę.",
			"Liczba znaków: co najmniej 10; hasło musi zawierać małą literę, wielką literę, cyfrę i symbol."},
		{"pt-BR", "Pelo menos 8 caracteres, com uma letra minúscula, uma letra maiúscula e um número.",
			"Pelo menos 10 caracteres, com uma letra minúscula, uma letra maiúscula, um número e um símbolo."},
		{"ru", "Минимальное количество символов: 8; пароль должен содержать строчную букву, заглавную букву и цифру.",
			"Минимальное количество символов: 10; пароль должен содержать строчную букву, заглавную букву, цифру и символ."},
		{"sw", "Angalau herufi 8, ikiwa na herufi ndogo, herufi kubwa na nambari.",
			"Angalau herufi 10, ikiwa na herufi ndogo, herufi kubwa, nambari na alama."},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			ctx := i18n.WithLocale(context.Background(), true, tc.tag)
			assert.Equal(t, tc.three, Describe(ctx, three))
			assert.Equal(t, tc.four, Describe(ctx, four))
		})
	}
}

// An Arabic hint joins the kinds with the Arabic comma and a space, never a Latin comma, and the
// last with و, written onto the next word. Read right to left, each sentence isolates the values it
// is given, the list and its parts, in U+2068 FIRST STRONG ISOLATE and U+2069 POP DIRECTIONAL
// ISOLATE, since each holds Arabic letters; the count is a number, left as it is (#667 decisions 10
// and 14).
func TestDescribe_ArabicJoinsTheKindsWithTheArabicComma(t *testing.T) {
	const fsi, pdi = "\u2068", "\u2069"
	ctx := i18n.WithLocale(context.Background(), true, "ar-EG")
	three := Describe(ctx, api.PasswordRulesResponse{MinLength: 8, RequiresLowercase: true, RequiresUppercase: true, RequiresNumber: true})
	assert.Equal(t, "عدد الأحرف 8 على الأقل، مع "+fsi+fsi+"حرف صغير، حرف كبير"+pdi+" و"+fsi+"رقم"+pdi+pdi+".", three)
	assert.Equal(t, "عدد الأحرف 10 على الأقل، مع "+fsi+fsi+"حرف صغير، حرف كبير، رقم"+pdi+" و"+fsi+"رمز"+pdi+pdi+".",
		Describe(ctx, api.PasswordRulesResponse{MinLength: 10, RequiresLowercase: true, RequiresUppercase: true,
			RequiresNumber: true, RequiresSymbol: true}))
	assert.NotContains(t, three, ",", "no Latin comma")
	assert.Equal(t, "عدد الأحرف 8 على الأقل.", Describe(ctx, api.PasswordRulesResponse{MinLength: 8}))
}

// Under the nist policy the password hint joins the length sentence and the nist guidance with the
// page's language's sentence separator, and the two fixed nist sentences sit in one catalog entry
// joined the same way (#931 decisions 1 and 2): spaces in English and Arabic, nothing after "。" in
// Japanese and Simplified Chinese. Medium (three kinds) is pinned beside it as the other policy the
// agreement names.
func TestDescribe_JoinsTheNistSentencesWithTheLanguagesSeparator(t *testing.T) {
	medium := api.PasswordRulesResponse{MinLength: 8, RequiresLowercase: true, RequiresUppercase: true, RequiresNumber: true}
	nist := api.PasswordRulesResponse{MinLength: 15, RefusesCommon: true, RefusesAccountWords: true}

	for _, tc := range []struct {
		tag    string
		medium string
		nist   string
	}{
		{
			tag:    "en",
			medium: "At least 8 characters, with a lowercase letter, an uppercase letter and a number.",
			nist: "At least 15 characters. A few unrelated words make a long password that's easy to remember. " +
				"Common passwords, and the account's email address or the app's name, are refused.",
		},
		{
			tag:    "ja",
			medium: "8 文字以上で、英小文字、英大文字と数字を含めてください。",
			nist: "15 文字以上で入力してください。" +
				"関連のない単語をいくつか組み合わせると、覚えやすく長いパスワードになります。" +
				"よく使われるパスワード、アカウントのメールアドレス、アプリケーション名は使用できません。",
		},
		{
			tag:    "zh-Hans",
			medium: "至少8个字符，且包含小写字母、大写字母和数字。",
			nist: "至少15个字符。" +
				"把几个互不相关的词组合起来，就能得到一个又长又好记的密码。" +
				"不能使用常见密码、账户的电子邮件地址或应用的名称。",
		},
		{
			tag:    "ar",
			medium: "عدد الأحرف 8 على الأقل، مع \u2068\u2068حرف صغير، حرف كبير\u2069 و\u2068رقم\u2069\u2069.",
			nist: "عدد الأحرف 15 على الأقل. " +
				"بضع كلمات لا علاقة بينها تشكل كلمة مرور طويلة يسهل تذكرها. " +
				"يتم رفض كلمات المرور الشائعة وعنوان البريد الإلكتروني للحساب واسم التطبيق.",
		},
		{
			tag:    "sw",
			medium: "Angalau herufi 8, ikiwa na herufi ndogo, herufi kubwa na nambari.",
			nist: "Angalau herufi 15. " +
				"Maneno machache yasiyohusiana huunda nenosiri refu ambalo ni rahisi kukumbuka. " +
				"Manenosiri ya kawaida, anwani ya barua pepe ya akaunti au jina la programu hukataliwa.",
		},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			ctx := i18n.WithLocale(context.Background(), true, tc.tag)
			assert.Equal(t, tc.medium, Describe(ctx, medium))
			assert.Equal(t, tc.nist, Describe(ctx, nist))
		})
	}
}
