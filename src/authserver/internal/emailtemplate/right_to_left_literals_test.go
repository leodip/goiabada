package emailtemplate

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// Every email's built-in text in a language read right to left writes its literals so that a
// right-to-left line draws them as they are written, in its subject, its body and its button's label
// (#667), by the checker the core catalog test holds the right-to-left catalogs to: a number whose
// groups a hyphen, a plus or a space joins after right-to-left text, and a code token with
// punctuation at its edge beside it, draw in another order. Such an example or token is the
// email's value, which is isolated left to right, or the text names it otherwise.
func TestBuiltIns_RightToLeftLiteralsReadAsWritten(t *testing.T) {
	checked := 0
	for _, email := range BuiltIns() {
		for _, language := range slices.Sorted(maps.Keys(email.BuiltIn)) {
			if i18n.Direction(language) != "rtl" {
				continue
			}
			checked++
			text := email.BuiltIn[language]
			for part, value := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
				assert.Emptyf(t, bidiFragileLiteral(value), "%s: the %s %s says %q; pass the literal as a value, which is isolated left to right, or name it otherwise", email.ID, language, part, value)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no email has built-in text in a language read right to left; this test checks nothing")
	}
}

// placeholderInText matches a placeholder: a catalog's, Go's {{.name}} or the script's {{ name }},
// and an email's {{name}}.
var placeholderInText = regexp.MustCompile(`\{\{[^{}]*\}\}`)

// bidiFragileLiteral answers the first literal of s that a right-to-left line draws in another order
// than it is written, saying how, or "" when there is none. A placeholder stands for a value its
// sentence isolates, which the text around it does not reorder, so it is read as a neutral mark.
//   - A number whose digit groups are joined by a hyphen, a plus or a space, or that has a sign,
//     where the nearest letter before it is right to left. Dots, slashes and colons hold digits
//     together (4.2, 127.0.0.1, 24/10), and a letter left to right before the number, as in NIST SP
//     800-63B, keeps it left to right.
//   - A token that a slash or an @ begins before a Latin letter, where the nearest letter before it
//     is right to left, or there is none and the line's own direction is. One that ends in a slash as
//     well, /legal/, looks the same either way round.
//   - A Latin word ending in a scheme's colon, one followed by punctuation (https://, https:،,
//     data:.), or in a function's brackets, url(), where the nearest letter after it is right to left,
//     or there is none. A colon followed by a space or by nothing is the sentence's (SMTP: ...).
func bidiFragileLiteral(s string) string {
	text := []rune(placeholderInText.ReplaceAllString(s, "￼"))
	at := func(i int) rune {
		if i < 0 || i >= len(text) {
			return 0
		}
		return text[i]
	}
	digit := func(i int) bool { return at(i) >= '0' && at(i) <= '9' }
	latin := func(i int) bool { return unicode.Is(unicode.Latin, at(i)) }
	inToken := func(i int) bool {
		r := at(i)
		return unicode.IsLetter(r) || unicode.IsDigit(r) || r != 0 && strings.ContainsRune("/@.:_-+", r)
	}
	for i := 0; i < len(text); i++ {
		switch {
		case (digit(i) || strings.ContainsRune("+-", at(i)) && digit(i+1)) && !digit(i-1) && !latin(i-1):
			end, joined := numberEnd(text, i)
			if (joined || !digit(i)) && nearestLetter(text, i-1, -1) == 'R' {
				return fmt.Sprintf("%q, after right-to-left text, draws its digit groups or its sign in another order", string(text[i:end]))
			}
			i = end - 1
		case strings.ContainsRune("/@", at(i)) && latin(i+1) && !inToken(i-1) && nearestLetter(text, i-1, -1) != 'L':
			end := i
			for end < len(text) && !unicode.IsSpace(text[end]) {
				end++
			}
			token := strings.TrimRight(string(text[i:end]), ".,،؛؟:!)»\"'￼")
			if at(i) == '/' && len(token) > 1 && strings.HasSuffix(token, "/") {
				i = end - 1
				continue
			}
			return fmt.Sprintf("%q, beside right-to-left text, draws its %q at its other end", token, at(i))
		case latin(i) && !inToken(i-1):
			end := i
			for latin(end) || digit(end) || strings.ContainsRune("+.-", at(end)) && (latin(end+1) || digit(end+1)) {
				end++
			}
			edge := end
			switch {
			case at(end) == ':' && end+1 < len(text) && !unicode.IsSpace(at(end+1)) && !latin(end+1) && !digit(end+1) && at(end+1) != '￼':
				edge = end + 1
				for at(edge) == '/' {
					edge++
				}
			case at(end) == '(' && at(end+1) == ')':
				edge = end + 2
			}
			if edge > end && nearestLetter(text, edge, 1) != 'L' {
				return fmt.Sprintf("%q, beside right-to-left text, draws its %q before the word", string(text[i:edge]), string(text[end:edge]))
			}
			i = end - 1
		}
	}
	return ""
}

// numberEnd answers where the number starting at text[start] ends, its digits joined by dots,
// slashes, colons, hyphens, pluses or spaces, and whether a hyphen, a plus or a space joins two of
// its groups.
func numberEnd(text []rune, start int) (int, bool) {
	digit := func(i int) bool { return i >= 0 && i < len(text) && text[i] >= '0' && text[i] <= '9' }
	end, joined := start+1, false
	for end < len(text) {
		switch {
		case digit(end):
		case strings.ContainsRune("./:", text[end]) && digit(end-1) && digit(end+1):
		case strings.ContainsRune("+- ", text[end]) && digit(end-1) && digit(end+1):
			joined = true
		default:
			return end, joined
		}
		end++
	}
	return end, joined
}

// nearestLetter answers the direction of the first letter met from text[from] on, stepping by
// step: 'R' for a letter of a script written right to left, 'L' for any other, 0 when there is none.
func nearestLetter(text []rune, from, step int) rune {
	for i := from; i >= 0 && i < len(text); i += step {
		if !unicode.IsLetter(text[i]) {
			continue
		}
		if i18n.ValueDirection(string(text[i])) == "rtl" {
			return 'R'
		}
		return 'L'
	}
	return 0
}

func TestBidiFragileLiteral(t *testing.T) {
	for _, v := range []string{
		"يرجى استخدام التنسيق YYYY-MM-DD، مثلًا 1980-12-22.",
		"مع رمز الدولة، مثل +44 20 7946 0958.",
		"رمز الدولة +44",
		"التاريخ 24/10/2026 16:05",
		"يقرأ خادم الموارد هذه القيم من /userinfo.",
		"/auth/token أو /auth/revoke",
		"دون @import ودون أي URL",
		"يرجى تضمين المخطط، مثل https://.",
		"يحتاج كل منها إلى عنوان https:. الصف الفارغ",
		"عنوان https:، يعرض رابطًا",
		"سوى صورة data:.",
		"يرجى كتابة صورة داخل url() بدلًا من ذلك.",
		"الدالة image-set() غير مسموحة",
	} {
		assert.NotEmptyf(t, bidiFragileLiteral(v), "%q holds a literal drawn out of order", v)
	}
	for _, v := range []string{
		"الإصدار 4.2",
		"العنوان 127.0.0.1",
		"وفق معيار NIST SP 800-63B.",
		"الخادم SMTP: المضيف والمنفذ",
		"يجب أن يستخدم الـ URI بروتوكول https أو http: {{.uri}}",
		"المسار /legal/ متبوعًا بالاسم المختصر",
		"مثل https://www.example.com أو https://myapp:8080.",
		"يقرؤها خادم الموارد من الـ endpoint /userinfo.",
		"علامة + ورمز الدولة، بحد أقصى 15 رقمًا إجمالًا، مثل {{.example}}.",
		"قبل 3 دقائق",
		"التاريخ {{.date}} 16:05",
		"عنوان user@example.com",
		"Sign in",
		"",
	} {
		assert.Emptyf(t, bidiFragileLiteral(v), "%q draws its literals as written", v)
	}
}
