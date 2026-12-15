package duration

import (
	"context"
	"math"
	"net/url"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/stretchr/testify/assert"
)

func TestParseAmount_CustomBoundsInSeconds(t *testing.T) {
	t.Parallel()

	bounds := durationbounds.Bounds{MinSeconds: 60, MaxSeconds: 3600}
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
			assert.Equal(t, tc.want, ParseAmount(tc.raw, UnitSeconds, bounds))
		})
	}
}

func TestUnitsAndFromSeconds(t *testing.T) {
	t.Parallel()

	// All six multipliers, including fixed 30-day months (#1204 decision 4).
	assert.Equal(t, []Unit{UnitSeconds, UnitMinutes, UnitHours, UnitDays, UnitWeeks, UnitMonths}, AllUnits())
	assert.Equal(t, 1, UnitSeconds.Multiplier())
	assert.Equal(t, 60, UnitMinutes.Multiplier())
	assert.Equal(t, 3600, UnitHours.Multiplier())
	assert.Equal(t, 86400, UnitDays.Multiplier())
	assert.Equal(t, 604800, UnitWeeks.Multiplier())
	assert.Equal(t, 2592000, UnitMonths.Multiplier())
	assert.Equal(t, 0, Unit("years").Multiplier())

	for _, tc := range []struct {
		seconds int
		want    FieldValue
	}{
		{0, FieldValue{Amount: "0", Unit: UnitSeconds}},
		{1, FieldValue{Amount: "1", Unit: UnitSeconds}},
		{90, FieldValue{Amount: "90", Unit: UnitSeconds}},
		{300, FieldValue{Amount: "5", Unit: UnitMinutes}},
		{3600, FieldValue{Amount: "1", Unit: UnitHours}},
		{5400, FieldValue{Amount: "90", Unit: UnitMinutes}},
		{86400, FieldValue{Amount: "1", Unit: UnitDays}},
		{604800, FieldValue{Amount: "7", Unit: UnitDays}},     // 1 week reopens as 7 days
		{2592000, FieldValue{Amount: "30", Unit: UnitDays}},   // 1 month reopens as 30 days
		{31536000, FieldValue{Amount: "365", Unit: UnitDays}}, // 365 days
		{160000000, FieldValue{Amount: "160000000", Unit: UnitSeconds}},
	} {
		assert.Equal(t, tc.want, FromSeconds(tc.seconds), "FromSeconds(%d)", tc.seconds)
	}
}

func TestParseAmount_MultipliersBoundsAndOverflowBeforeMultiplication(t *testing.T) {
	t.Parallel()

	global := durationbounds.All().SettingsTokens.TokenExpirationInSeconds
	client := durationbounds.All().ClientTokens.TokenExpirationInSeconds
	overflowMonths := strconv.Itoa(math.MaxInt/UnitMonths.Multiplier() + 1)

	for _, tc := range []struct {
		name   string
		raw    string
		unit   Unit
		bounds durationbounds.Bounds
		want   ParseResult
	}{
		{"90 seconds", "90", UnitSeconds, global, ParseResult{Seconds: 90, Status: ParseOK}},
		{"90 minutes", "90", UnitMinutes, global, ParseResult{Seconds: 5400, Status: ParseOK}},
		{"2 hours", "2", UnitHours, global, ParseResult{Seconds: 7200, Status: ParseOK}},
		{"30 days", "30", UnitDays, global, ParseResult{Seconds: 2592000, Status: ParseOK}},
		{"1 week", "1", UnitWeeks, global, ParseResult{Seconds: 604800, Status: ParseOK}},
		{"1 month", "1", UnitMonths, global, ParseResult{Seconds: 2592000, Status: ParseOK}},
		{"61 months at ceiling", "61", UnitMonths, global, ParseResult{Seconds: 61 * 2592000, Status: ParseOK}},
		{"62 months above ceiling", "62", UnitMonths, global, ParseResult{Status: ParseAboveMax}},
		{"multiplication overflow rejected before multiply", overflowMonths, UnitMonths, global, ParseResult{Status: ParseAboveMax}},
		{"client zero in weeks", "0", UnitWeeks, client, ParseResult{Seconds: 0, Status: ParseOK}},
		{"client minus zero in months", "-0", UnitMonths, client, ParseResult{Seconds: 0, Status: ParseOK}},
		{"global zero in weeks rejected", "0", UnitWeeks, global, ParseResult{Status: ParseBelowMin}},
		{"no positive value fits in unit", "1", UnitMinutes, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 30}, ParseResult{Status: ParseAboveMax}},
		{"indivisible custom min rounded up", "1", UnitMinutes, durationbounds.Bounds{MinSeconds: 90, MaxSeconds: 3600}, ParseResult{Status: ParseBelowMin}},
		{"indivisible custom min satisfied", "2", UnitMinutes, durationbounds.Bounds{MinSeconds: 90, MaxSeconds: 3600}, ParseResult{Seconds: 120, Status: ParseOK}},
		{"unknown unit rejected", "5", Unit("years"), global, ParseResult{Status: ParseMalformed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, ParseAmount(tc.raw, tc.unit, tc.bounds))
		})
	}
}

func TestReadFormBody_StrictStructuralValidation(t *testing.T) {
	t.Parallel()

	specs := []FieldSpec{
		{Key: "tok", AmountName: "tokAmount", UnitName: "tokUnit"},
	}

	ok := ReadFormBody(url.Values{
		"tokAmount": {"5"},
		"tokUnit":   {"minutes"},
		"flag":      {"on"},
	}, specs, "flag")
	assert.True(t, ok.Usable)
	assert.Equal(t, FieldValue{Amount: "5", Unit: UnitMinutes}, ok.Fields["tok"])

	for name, form := range map[string]url.Values{
		"legacy key":     {"tokInSeconds": {"300"}},
		"mixed keys":     {"tokAmount": {"5"}, "tokUnit": {"minutes"}, "tokInSeconds": {"300"}},
		"missing amount": {"tokUnit": {"minutes"}},
		"missing unit":   {"tokAmount": {"5"}},
		"duplicate amt":  {"tokAmount": {"5", "6"}, "tokUnit": {"minutes"}},
		"duplicate unit": {"tokAmount": {"5"}, "tokUnit": {"minutes", "hours"}},
		"unknown key":    {"tokAmount": {"5"}, "tokUnit": {"minutes"}, "other": {"1"}},
		"invalid unit":   {"tokAmount": {"5"}, "tokUnit": {"years"}},
		"padded unit":    {"tokAmount": {"5"}, "tokUnit": {" minutes "}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res := ReadFormBody(form, specs, "flag")
			assert.False(t, res.Usable)
		})
	}
}

func TestBoundRefusalMessage_ChosenUnitGuidance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	assert.Equal(t, "Enter a whole number using digits 0 to 9.",
		BoundRefusalMessage(ctx, ParseMalformed, UnitMonths, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 160000000}))
	assert.Equal(t, "Enter at least 1 second.",
		BoundRefusalMessage(ctx, ParseBelowMin, UnitSeconds, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 160000000}))
	assert.Equal(t, "Enter at least 1 minute (minimum: 1 second).",
		BoundRefusalMessage(ctx, ParseBelowMin, UnitMinutes, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 160000000}))
	assert.Equal(t, "Enter at least 2 minutes (minimum: 90 seconds).",
		BoundRefusalMessage(ctx, ParseBelowMin, UnitMinutes, durationbounds.Bounds{MinSeconds: 90, MaxSeconds: 3600}))
	assert.Equal(t, "Enter at most 160000000 seconds.",
		BoundRefusalMessage(ctx, ParseAboveMax, UnitSeconds, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 160000000}))
	assert.Equal(t, "Enter at most 61 months (maximum: 160000000 seconds).",
		BoundRefusalMessage(ctx, ParseAboveMax, UnitMonths, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 160000000}))
	assert.Equal(t, "No whole number fits in this unit (maximum: 30 seconds). Choose a smaller unit.",
		BoundRefusalMessage(ctx, ParseAboveMax, UnitMinutes, durationbounds.Bounds{MinSeconds: 1, MaxSeconds: 30}))
	assert.Equal(t, "No whole number fits in this unit (90 seconds to 110 seconds). Choose a smaller unit.",
		BoundRefusalMessage(ctx, ParseAboveMax, UnitMinutes, durationbounds.Bounds{MinSeconds: 90, MaxSeconds: 110}))
	assert.Equal(t, "No positive whole number fits in this unit (maximum: 30 seconds). Choose a smaller unit, or enter 0 to use the global setting.",
		BoundRefusalMessage(ctx, ParseAboveMax, UnitMinutes, durationbounds.Bounds{MinSeconds: 0, MaxSeconds: 30}))

	// LowerLimitRefusalMessage for cross-field lower bounds (#1204 decisions 7 and 8).
	assert.Equal(t, "Base sentence. Enter at least 2 hours.",
		LowerLimitRefusalMessage(ctx, "Base sentence.", UnitHours, 7200, 160000000))
	assert.Equal(t, "Base sentence. Enter at least 1 day (minimum: 2 hours).",
		LowerLimitRefusalMessage(ctx, "Base sentence.", UnitDays, 7200, 160000000))
	assert.Equal(t, "Base sentence. Enter at least 2 minutes (minimum: 90 seconds).",
		LowerLimitRefusalMessage(ctx, "Base sentence.", UnitMinutes, 90, 160000000))
	assert.Equal(t, "Base sentence. No whole number fits in this unit (160000000 seconds to 160000000 seconds). Choose a smaller unit.",
		LowerLimitRefusalMessage(ctx, "Base sentence.", UnitMonths, 160000000, 160000000))
}
