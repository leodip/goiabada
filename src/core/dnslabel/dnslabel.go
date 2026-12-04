// Package dnslabel holds Check, the RFC 1123 section 2.1 host name label rule: 1 to 63 ASCII
// letters, digits and hyphens, starting and ending with a letter or digit (#713 decision 7).
// The auth server's EHLO name check, the setup wizard's host-name check and the shared email
// rule all call it so they cannot disagree on what a valid label is.
//
// It is a package of its own, importing nothing beyond core/errs and the standard library, for
// core/adminpassword's reason: the setup wizard calls it and links whatever this package imports.
// core/guard's imports_only_lint_test.go holds it to that, from there and not from a test here,
// for the reason core/adminpassword's doc gives (#500).
package dnslabel

import "github.com/leodip/goiabada/core/errs"

// Check reports why label is not a valid RFC 1123 section 2.1 host name label, or nil when it is
// (#713 decision 7). A valid label is 1 to 63 ASCII letters, digits and hyphens, starting and
// ending with a letter or digit.
func Check(label string) error {
	if label == "" {
		return errs.New("label cannot be empty")
	}
	if len(label) > 63 {
		return errs.New("label too long (max 63 characters)")
	}
	for _, r := range label {
		if !isLetDig(r) && r != '-' {
			return errs.Errorf("invalid character %q (only a-z, A-Z, 0-9, '-' allowed)", r)
		}
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return errs.New("label cannot start or end with '-'")
	}
	return nil
}

func isLetDig(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}
