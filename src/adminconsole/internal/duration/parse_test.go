package duration

import (
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestParseWholeSeconds_CustomBounds(t *testing.T) {
	t.Parallel()

	bounds := api.DurationBounds{MinSeconds: 60, MaxSeconds: 3600}
	testCases := []struct {
		name string
		raw  string
		want ParseResult
	}{
		{"below custom min", "59", ParseResult{Status: ParseBelowMin}},
		{"at custom min", "60", ParseResult{Seconds: 60, Status: ParseOK}},
		{"at custom min with plus and spaces", " +0060 ", ParseResult{Seconds: 60, Status: ParseOK}},
		{"at custom max", "3600", ParseResult{Seconds: 3600, Status: ParseOK}},
		{"above custom max", "3601", ParseResult{Status: ParseAboveMax}},
		{"zero below custom min", "0", ParseResult{Status: ParseBelowMin}},
		{"negative zero below custom min", "-0", ParseResult{Status: ParseBelowMin}},
		{"negative below custom min", "-60", ParseResult{Status: ParseBelowMin}},
		{"negative overflow below custom min", "-999999999999999999999999", ParseResult{Status: ParseBelowMin}},
		{"positive overflow above custom max", "999999999999999999999999", ParseResult{Status: ParseAboveMax}},
		{"leading zeros on valid number", "000000000000000000000000060", ParseResult{Seconds: 60, Status: ParseOK}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, ParseWholeSeconds(tc.raw, bounds))
		})
	}
}
