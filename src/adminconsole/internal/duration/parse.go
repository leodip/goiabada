// Package duration parses and validates whole-number duration values shared across the admin
// console's session and token forms (#1204 decision 7).
package duration

import (
	"strconv"
	"strings"

	"github.com/leodip/goiabada/core/api"
)

// ParseStatus describes why ParseWholeSeconds accepted or rejected an input.
type ParseStatus int

const (
	ParseOK ParseStatus = iota
	ParseMalformed
	ParseBelowMin
	ParseAboveMax
)

// String returns the canonical status name shared with utils.js's parseWholeSeconds.
func (s ParseStatus) String() string {
	switch s {
	case ParseOK:
		return "ok"
	case ParseMalformed:
		return "malformed"
	case ParseBelowMin:
		return "below_min"
	case ParseAboveMax:
		return "above_max"
	default:
		return "unknown"
	}
}

// ParseResult is the outcome of parsing a whole-number duration input in seconds.
type ParseResult struct {
	Seconds int
	Status  ParseStatus
}

// ParseWholeSeconds parses raw as a whole number of seconds against bounds (#1204 decision 7).
// It trims surrounding whitespace, then accepts an optional leading '+' or '-' followed by one
// or more ASCII digits 0 to 9 (including leading zeros). All spellings of zero (0, +0, -0, 000)
// evaluate to 0 and succeed only when bounds.MinSeconds == 0. Negative non-zero values return
// ParseBelowMin; values exceeding bounds.MaxSeconds or overflowing int return ParseAboveMax;
// blank, decimal, non-ASCII digit, or otherwise malformed text returns ParseMalformed.
func ParseWholeSeconds(raw string, bounds api.DurationBounds) ParseResult {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ParseResult{Status: ParseMalformed}
	}

	negative := false
	digits := text
	switch text[0] {
	case '+':
		digits = text[1:]
	case '-':
		negative = true
		digits = text[1:]
	}
	if digits == "" {
		return ParseResult{Status: ParseMalformed}
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return ParseResult{Status: ParseMalformed}
		}
	}

	significant := strings.TrimLeft(digits, "0")
	if significant == "" {
		if 0 < bounds.MinSeconds {
			return ParseResult{Status: ParseBelowMin}
		}
		if 0 > bounds.MaxSeconds {
			return ParseResult{Status: ParseAboveMax}
		}
		return ParseResult{Seconds: 0, Status: ParseOK}
	}
	if negative {
		return ParseResult{Status: ParseBelowMin}
	}

	val, err := strconv.Atoi(significant)
	if err != nil || val > bounds.MaxSeconds {
		return ParseResult{Status: ParseAboveMax}
	}
	if val < bounds.MinSeconds {
		return ParseResult{Status: ParseBelowMin}
	}
	return ParseResult{Seconds: val, Status: ParseOK}
}
