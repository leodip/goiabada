package duration

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/i18n"
)

// Unit is one of the six exact duration entry units accepted by admin console forms (#1204
// decisions 4 and 6). Weeks and 30-day months are entry choices; stored values remain in seconds
// and reopen in the largest exact whole unit through days.
type Unit string

const (
	UnitSeconds Unit = "seconds"
	UnitMinutes Unit = "minutes"
	UnitHours   Unit = "hours"
	UnitDays    Unit = "days"
	UnitWeeks   Unit = "weeks"
	UnitMonths  Unit = "months"
)

const (
	secondsPerSecond = 1
	secondsPerMinute = 60
	secondsPerHour   = 3600
	secondsPerDay    = 86400
	secondsPerWeek   = 604800
	secondsPerMonth  = 2592000 // Fixed 30-day month (#1204 decision 4).
)

// AllUnits returns the six supported units in selector order.
func AllUnits() []Unit {
	return []Unit{UnitSeconds, UnitMinutes, UnitHours, UnitDays, UnitWeeks, UnitMonths}
}

// ParseUnit validates raw against the six exact canonical unit identifiers. Whitespace, casing
// variations, blank values, and any unit outside the six are rejected (#1204 decision 6).
func ParseUnit(raw string) (Unit, bool) {
	switch Unit(raw) {
	case UnitSeconds, UnitMinutes, UnitHours, UnitDays, UnitWeeks, UnitMonths:
		return Unit(raw), true
	default:
		return "", false
	}
}

// Multiplier returns the exact number of elapsed seconds in one unit, or 0 if u is invalid.
func (u Unit) Multiplier() int {
	switch u {
	case UnitSeconds:
		return secondsPerSecond
	case UnitMinutes:
		return secondsPerMinute
	case UnitHours:
		return secondsPerHour
	case UnitDays:
		return secondsPerDay
	case UnitWeeks:
		return secondsPerWeek
	case UnitMonths:
		return secondsPerMonth
	default:
		return 0
	}
}

// LabelKey returns the catalog key for this unit's selector and fixed-unit label.
func (u Unit) LabelKey() string {
	switch u {
	case UnitSeconds:
		return "adminconsole.admin_settings.common.unit.seconds"
	case UnitMinutes:
		return "adminconsole.admin_settings.common.unit.minutes"
	case UnitHours:
		return "adminconsole.admin_settings.common.unit.hours"
	case UnitDays:
		return "adminconsole.admin_settings.common.unit.days"
	case UnitWeeks:
		return "adminconsole.admin_settings.common.unit.weeks"
	case UnitMonths:
		return "adminconsole.admin_settings.common.unit.months"
	default:
		return ""
	}
}

// CountKey returns the counted catalog key family for formatting "<count> <unit>".
func (u Unit) CountKey() string {
	switch u {
	case UnitSeconds:
		return "adminconsole.admin_settings.common.duration_unit.seconds"
	case UnitMinutes:
		return "adminconsole.admin_settings.common.duration_unit.minutes"
	case UnitHours:
		return "adminconsole.admin_settings.common.duration_unit.hours"
	case UnitDays:
		return "adminconsole.admin_settings.common.duration_unit.days"
	case UnitWeeks:
		return "adminconsole.admin_settings.common.duration_unit.weeks"
	case UnitMonths:
		return "adminconsole.admin_settings.common.duration_unit.months"
	default:
		return ""
	}
}

// FieldValue holds the amount string and unit displayed or submitted for one duration field.
type FieldValue struct {
	Amount string
	Unit   Unit
}

// FromSeconds chooses the largest exact whole unit through days for seconds (#1204 decision 4).
// Zero opens as "0" in seconds (#1204 decision 5). Weeks and months are entry choices only, so a
// week (604,800s) reopens as 7 days and a month (2,592,000s) reopens as 30 days.
func FromSeconds(seconds int) FieldValue {
	if seconds <= 0 {
		return FieldValue{Amount: strconv.Itoa(seconds), Unit: UnitSeconds}
	}
	switch {
	case seconds%secondsPerDay == 0:
		return FieldValue{Amount: strconv.Itoa(seconds / secondsPerDay), Unit: UnitDays}
	case seconds%secondsPerHour == 0:
		return FieldValue{Amount: strconv.Itoa(seconds / secondsPerHour), Unit: UnitHours}
	case seconds%secondsPerMinute == 0:
		return FieldValue{Amount: strconv.Itoa(seconds / secondsPerMinute), Unit: UnitMinutes}
	default:
		return FieldValue{Amount: strconv.Itoa(seconds), Unit: UnitSeconds}
	}
}

// ParseAmount parses raw as a whole number of unit against bounds (#1204 decisions 6 and 7).
// Bounds are checked before multiplication so overflowing inputs never wrap int.
func ParseAmount(raw string, unit Unit, bounds durationbounds.Bounds) ParseResult {
	mult := unit.Multiplier()
	if mult <= 0 {
		return ParseResult{Status: ParseMalformed}
	}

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

	maxInUnit := bounds.MaxSeconds / mult
	minInUnit := 0
	if bounds.MinSeconds > 0 {
		minInUnit = (bounds.MinSeconds + mult - 1) / mult
	}

	val, err := strconv.Atoi(significant)
	if err != nil || val > maxInUnit {
		return ParseResult{Status: ParseAboveMax}
	}
	if val < minInUnit {
		return ParseResult{Status: ParseBelowMin}
	}
	return ParseResult{Seconds: val * mult, Status: ParseOK}
}

// FieldSpec describes one duration field in an admin console POST body.
type FieldSpec struct {
	Key        string
	AmountName string
	UnitName   string
	Bounds     durationbounds.Bounds
}

// FormResult is the structural extraction of duration fields from a POST body. When Usable is
// false, the submission carried legacy, mixed, missing, duplicate, unknown, or invalid-unit parts
// and must be refused for review without calling the Admin API (#1204 decision 6).
type FormResult struct {
	Usable bool
	Fields map[string]FieldValue
}

// ReadFormBody validates postForm strictly against specs and allowedOtherKeys (#1204 decision 6).
// Callers must pass r.PostForm (never r.Form) so query parameters cannot supply or override form
// data.
func ReadFormBody(postForm url.Values, specs []FieldSpec, allowedOtherKeys ...string) FormResult {
	allowed := make(map[string]struct{}, len(specs)*2+len(allowedOtherKeys))
	for _, k := range allowedOtherKeys {
		allowed[k] = struct{}{}
	}
	for _, s := range specs {
		allowed[s.AmountName] = struct{}{}
		allowed[s.UnitName] = struct{}{}
	}

	// Reject legacy seconds names, mixed forms, and any unknown form keys.
	for k := range postForm {
		if _, ok := allowed[k]; !ok {
			return FormResult{Usable: false}
		}
	}

	fields := make(map[string]FieldValue, len(specs))
	for _, s := range specs {
		amountVals := postForm[s.AmountName]
		unitVals := postForm[s.UnitName]
		if len(amountVals) != 1 || len(unitVals) != 1 {
			return FormResult{Usable: false}
		}
		unit, ok := ParseUnit(unitVals[0])
		if !ok {
			return FormResult{Usable: false}
		}
		fields[s.Key] = FieldValue{
			Amount: amountVals[0],
			Unit:   unit,
		}
	}

	return FormResult{Usable: true, Fields: fields}
}

// FormatCount formats count in unit using the active locale's CLDR cardinal plural category.
func FormatCount(ctx context.Context, count int, unit Unit) string {
	key := unit.CountKey()
	if key == "" {
		return strconv.Itoa(count)
	}
	return i18n.TCount(ctx, key, count)
}

// FormatExactSeconds formats seconds in its largest exact whole unit through days.
func FormatExactSeconds(ctx context.Context, seconds int) string {
	fv := FromSeconds(seconds)
	n, err := strconv.Atoi(fv.Amount)
	if err != nil {
		return FormatCount(ctx, seconds, UnitSeconds)
	}
	return FormatCount(ctx, n, fv.Unit)
}

// BoundRefusalMessage builds a localized chosen-unit correction message for status against bounds
// (#1204 decision 7). Lower bounds round up and upper bounds round down in unit, including the
// exact bound in an exact unit when indivisible, and suggesting a smaller unit (or 0 inheritance
// when bounds.MinSeconds == 0) if no positive whole number of unit fits.
func BoundRefusalMessage(ctx context.Context, status ParseStatus, unit Unit, bounds durationbounds.Bounds) string {
	if status == ParseMalformed {
		return i18n.T(ctx, "adminconsole.refusal.duration.invalid")
	}
	mult := unit.Multiplier()
	if mult <= 0 {
		return i18n.T(ctx, "adminconsole.refusal.duration.invalid")
	}

	maxInUnit := bounds.MaxSeconds / mult
	minInUnit := 0
	if bounds.MinSeconds > 0 {
		minInUnit = (bounds.MinSeconds + mult - 1) / mult
	}

	// Check whether no positive whole number of this unit fits in [MinSeconds, MaxSeconds].
	if bounds.MinSeconds > 0 && maxInUnit < minInUnit {
		if bounds.MinSeconds > 1 && bounds.MaxSeconds >= mult {
			return i18n.T(ctx, "adminconsole.refusal.duration.no_unit_fit_range", map[string]any{
				"exactMin": FormatExactSeconds(ctx, bounds.MinSeconds),
				"exactMax": FormatExactSeconds(ctx, bounds.MaxSeconds),
			})
		}
		return i18n.T(ctx, "adminconsole.refusal.duration.no_unit_fit", map[string]any{
			"exactMax": FormatExactSeconds(ctx, bounds.MaxSeconds),
		})
	}
	if bounds.MinSeconds == 0 && status == ParseAboveMax && maxInUnit < 1 {
		return i18n.T(ctx, "adminconsole.refusal.duration.no_unit_fit_inherit", map[string]any{
			"exactMax": FormatExactSeconds(ctx, bounds.MaxSeconds),
		})
	}

	if status == ParseBelowMin {
		minLabel := FormatCount(ctx, minInUnit, unit)
		if bounds.MinSeconds%mult == 0 {
			return i18n.T(ctx, "adminconsole.refusal.duration.min_exact", map[string]any{
				"min": minLabel,
			})
		}
		return i18n.T(ctx, "adminconsole.refusal.duration.min_indivisible", map[string]any{
			"min":      minLabel,
			"exactMin": FormatExactSeconds(ctx, bounds.MinSeconds),
		})
	}

	maxLabel := FormatCount(ctx, maxInUnit, unit)
	if bounds.MaxSeconds%mult == 0 {
		return i18n.T(ctx, "adminconsole.refusal.duration.max_exact", map[string]any{
			"max": maxLabel,
		})
	}
	return i18n.T(ctx, "adminconsole.refusal.duration.max_indivisible", map[string]any{
		"max":      maxLabel,
		"exactMax": FormatExactSeconds(ctx, bounds.MaxSeconds),
	})
}

// UpperLimitRefusalMessage joins a base cross-field refusal sentence (such as offline idle timeout
// exceeding offline maximum lifetime) with chosen-unit guidance for limitSeconds (#1204 decision 7).
func UpperLimitRefusalMessage(ctx context.Context, baseSentence string, unit Unit, limitSeconds int, allowZero bool) string {
	minSeconds := 1
	if allowZero {
		minSeconds = 0
	}
	guidance := BoundRefusalMessage(ctx, ParseAboveMax, unit, durationbounds.Bounds{
		MinSeconds: minSeconds,
		MaxSeconds: limitSeconds,
	})
	return i18n.JoinSentences(ctx, baseSentence, guidance)
}

// LowerLimitRefusalMessage joins a base cross-field refusal sentence (such as a kept-signed-in
// session limit falling below its regular counterpart) with chosen-unit guidance for limitSeconds
// up to maxSeconds (#1204 decisions 7 and 8).
func LowerLimitRefusalMessage(ctx context.Context, baseSentence string, unit Unit, limitSeconds, maxSeconds int) string {
	guidance := BoundRefusalMessage(ctx, ParseBelowMin, unit, durationbounds.Bounds{
		MinSeconds: limitSeconds,
		MaxSeconds: maxSeconds,
	})
	return i18n.JoinSentences(ctx, baseSentence, guidance)
}
