package render

import (
	"context"

	"github.com/leodip/goiabada/core/i18n"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// The three reference-data labels the admin console's country, phone-country
// and timezone pickers render. They were core/i18n.RefCountry,
// RefPhoneCountry and RefTimezone until #442, which moved them here with
// their one caller: they read nothing of i18n but the catalog tag, through
// i18n.CatalogTag, and in core they put CLDR's display tables into the auth
// server's binary, whose pages render none of these labels.
//
// "The active locale" below is the catalog the page was rendered from, not the
// first preference asked for, so the names are in the language of the page
// around them: a browser asking for sv-SE, with no Swedish catalog, reads an
// English page naming Germany "Germany", and one asking for nl-BE first and
// pt-BR third a pt-BR page naming it "Alemanha" (#645 decision 9).

// refCountry returns the localized country name for an ISO 3166-1 alpha-2
// code, resolved from CLDR (golang.org/x/text/language/display) for the
// active locale. Falls back to `fallback` (typically the English struct
// field) when the code or active-locale tag is unparseable, or CLDR has no
// name for the pair.
func refCountry(ctx context.Context, alpha2, fallback string) string {
	return localizedRegionName(ctx, alpha2, fallback)
}

// refPhoneCountry returns the localized phone-country label for an
// ISO 3166-1 alpha-2 code, formatted "<emoji> - <country> (<code>)". The
// country name is rendered in the active locale via CLDR; the emoji and
// calling code are locale-independent and pass through verbatim. Falls back
// to the pre-assembled English label when the code or active-locale tag is
// unparseable, or CLDR has no name. An option holds no markup, so the calling
// code is isolated by i18n.Isolate, which keeps "+55" reading left to right in
// a right-to-left page and writes nothing in a left-to-right one (#936).
func refPhoneCountry(ctx context.Context, emoji, alpha2, callingCode, fallback string) string {
	if name := localizedRegionName(ctx, alpha2, ""); name != "" {
		return emoji + " - " + name + " (" + i18n.Isolate(ctx, callingCode) + ")"
	}
	return fallback
}

// refTimezone returns the timezone display label keyed by IANA zone ID,
// assembled as "<country> - <zone>[ - <comments>]". The country name is
// rendered in the active locale via CLDR; the zone identifier and IANA
// comments stay in their original (English) form. The zone identifier and the
// comments are isolated, as refPhoneCountry's calling code is, so "Etc/GMT+3"
// holds together and a comment's closing parenthesis stays at its end.
//
// countryCode is the ISO 3166-1 alpha-2 code from the timezones table;
// countryName is the English name kept as a final fallback when CLDR has no
// name for the active locale + region pair. comments may be empty.
func refTimezone(ctx context.Context, zoneID, countryCode, countryName, comments string) string {
	name := localizedRegionName(ctx, countryCode, countryName)
	out := name + " - " + i18n.Isolate(ctx, zoneID)
	if comments != "" {
		out += " - " + i18n.Isolate(ctx, comments)
	}
	return out
}

// localizedRegionName returns the country name for an ISO 3166-1 alpha-2
// region code rendered in the active locale, sourced from CLDR data
// bundled in golang.org/x/text/language/display.
//
// Falls back to the supplied fallback (typically the English country name
// from the static struct) if the code is unparseable, the active locale
// tag is unparseable, or CLDR has no name for the pair.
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
