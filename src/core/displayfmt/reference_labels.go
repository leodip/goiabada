package displayfmt

import (
	"context"

	"github.com/leodip/goiabada/core/i18n"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// RefCountry returns the localized country name for an ISO 3166-1 alpha-2 code
// resolved from CLDR for the active catalog locale, falling back to fallback.
func RefCountry(ctx context.Context, alpha2, fallback string) string {
	return localizedRegionName(ctx, alpha2, fallback)
}

// RefPhoneCountry returns the localized phone-country label formatted as
// "<emoji> - <country> (<code>)", with the calling code isolated left to right
// on right-to-left pages.
func RefPhoneCountry(ctx context.Context, emoji, alpha2, callingCode, fallback string) string {
	if name := localizedRegionName(ctx, alpha2, ""); name != "" {
		return emoji + " - " + name + " (" + i18n.Isolate(ctx, callingCode) + ")"
	}
	return fallback
}

// RefTimezone returns the localized timezone display label assembled as
// "<country> - <zone>[ - <comments>]", isolating the zone ID and comments on
// right-to-left pages.
func RefTimezone(ctx context.Context, zoneID, countryCode, countryName, comments string) string {
	name := localizedRegionName(ctx, countryCode, countryName)
	out := name + " - " + i18n.Isolate(ctx, zoneID)
	if comments != "" {
		out += " - " + i18n.Isolate(ctx, comments)
	}
	return out
}

func localizedRegionName(ctx context.Context, alpha2, fallback string) string {
	if alpha2 == "" {
		return fallback
	}
	region, err := language.ParseRegion(alpha2)
	if err != nil {
		return fallback
	}
	tag, err := language.Parse(i18n.CatalogTag(ctx))
	if err != nil {
		return fallback
	}
	name := display.Regions(tag).Name(region)
	if name == "" {
		return fallback
	}
	return name
}
