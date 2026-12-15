// Package duration parses and validates whole-number duration values shared across the admin
// console's session and token forms (#1204 decisions 4, 6 and 7).
package duration

// ParseStatus describes why ParseAmount accepted or rejected an input.
type ParseStatus int

const (
	ParseOK ParseStatus = iota
	ParseMalformed
	ParseBelowMin
	ParseAboveMax
)

// String returns the canonical status name shared with utils.js's parseDurationAmount.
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
