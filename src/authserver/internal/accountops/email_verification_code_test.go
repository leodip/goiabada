package accountops

import (
	"regexp"
	"testing"
)

func TestGenerateEmailVerificationCode_Format(t *testing.T) {
	const draws = 2000
	format := regexp.MustCompile(`^[A-Z]{4}[0-9]{4}$`)

	for i := 0; i < draws; i++ {
		if code := GenerateEmailVerificationCode(); !format.MatchString(code) {
			t.Fatalf("draw %d: %q does not match %s", i+1, code, format)
		}
	}
}

func TestGenerateEmailVerificationCode_Distribution(t *testing.T) {
	const draws = 20000

	letters := map[byte]int{}
	digits := map[byte]int{}
	for i := 0; i < draws; i++ {
		code := GenerateEmailVerificationCode()
		for j := 0; j < 4; j++ {
			letters[code[j]]++
		}
		for j := 4; j < 8; j++ {
			digits[code[j]]++
		}
	}

	if len(letters) != 26 {
		t.Errorf("saw %d distinct letters over %d draws, want 26", len(letters), draws)
	}
	if len(digits) != 10 {
		t.Errorf("saw %d distinct digits over %d draws, want 10", len(digits), draws)
	}

	assertEven := func(name string, counts map[byte]int, alphabetSize int) {
		t.Helper()
		expected := draws * 4 / alphabetSize
		lo, hi := expected*70/100, expected*130/100
		for c, n := range counts {
			if n < lo || n > hi {
				t.Errorf("%s %q appeared %d times, outside [%d, %d]", name, c, n, lo, hi)
			}
		}
	}
	assertEven("letter", letters, 26)
	assertEven("digit", digits, 10)
}

func TestOpenEmailVerificationCode_RefusesEmptyAndMalformedPendingPayloads(t *testing.T) {
	t.Run("bare code", func(t *testing.T) {
		code, addr, forPending, ok := OpenEmailVerificationCode("ABCD1234")
		if !ok || forPending || addr != "" || code != "ABCD1234" {
			t.Fatalf("got (%q, %q, %v, %v), want (%q, %q, false, true)", code, addr, forPending, ok, "ABCD1234", "")
		}
	})

	t.Run("sealed pending payload", func(t *testing.T) {
		sealed := SealPendingEmailVerificationCode("ABCD1234", "new@example.com")
		code, addr, forPending, ok := OpenEmailVerificationCode(sealed)
		if !ok || !forPending || addr != "new@example.com" || code != "ABCD1234" {
			t.Fatalf("got (%q, %q, %v, %v), want (%q, %q, true, true)", code, addr, forPending, ok, "ABCD1234", "new@example.com")
		}
	})

	for _, tc := range []struct {
		name      string
		plaintext string
	}{
		{"empty", ""},
		{"pending prefix alone", "pending:"},
		{"pending without newline", "pending:new@example.com"},
		{"pending with empty address", "pending:\nABCD1234"},
		{"pending with empty code", "pending:new@example.com\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, addr, forPending, ok := OpenEmailVerificationCode(tc.plaintext)
			if ok || forPending || code != "" || addr != "" {
				t.Fatalf("OpenEmailVerificationCode(%q) = (%q, %q, %v, %v), want (\"\", \"\", false, false)",
					tc.plaintext, code, addr, forPending, ok)
			}
		})
	}
}
