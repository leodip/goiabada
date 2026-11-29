package i18n

import (
	"context"
)

// LocalizedError carries a stable error code and template arguments. The
// rendered message is produced on demand at the response boundary —
// localized for browser surfaces, English-only for protocol surfaces.
//
// The Code field MUST be one of the constants in error_codes.go. Args is
// keyed by the placeholder names used in the catalog template
// (e.g. {"max": 60} renders against "...{{.max}}..."). A Key value is
// rendered from the catalog the error is rendered in, so a value each
// language chooses is given in the reader's language.
type LocalizedError struct {
	Code string
	Args map[string]any
}

// NewLocalizedError is the canonical constructor. Args may be nil for
// codes whose catalog message takes no parameters.
func NewLocalizedError(code string, args map[string]any) *LocalizedError {
	return &LocalizedError{Code: code, Args: args}
}

// Error returns the English rendering, satisfying the error interface.
// Equivalent to EnglishFallback().
func (e *LocalizedError) Error() string { return e.EnglishFallback() }

// EnglishFallback renders the English catalog template for e.Code with
// e.Args substituted. "Fallback" means it does not require a request-bound
// localizer (English is always available as the source-of-truth catalog) —
// it does NOT mean args are dropped. Used at protocol response boundaries
// that must stay English regardless of caller locale (see design §6.2).
//
// If the code is missing from the English catalog, returns e.Code so the gap
// is visible.
func (e *LocalizedError) EnglishFallback() string {
	return builtIn().english.render(e.Code, e.Args)
}

// Localize renders e against the locale carried on ctx, with e.Args
// substituted. Falls back to EnglishFallback() if the key is missing in
// the resolved locale.
func (e *LocalizedError) Localize(ctx context.Context) string {
	out, ok := localizer(ctx).renderOrMiss(e.Code, e.Args)
	if !ok {
		return e.EnglishFallback()
	}
	return out
}
