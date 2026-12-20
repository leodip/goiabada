package displayfmt

import (
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// LocaleLabel renders the viewer-independent label shown in a locale picker for
// a BCP 47 locale id given its English name: "<native> (<english>)" when the
// native endonym exists and differs from englishName, otherwise englishName.
func LocaleLabel(id, englishName string) string {
	native := LocaleOwnName(id, englishName)
	if native == "" {
		return englishName
	}
	return native + " (" + englishName + ")"
}

// LocaleOwnName returns the native language name written in that language, or
// "" when CLDR has no endonym or it equals englishName.
func LocaleOwnName(id, englishName string) string {
	native := nativeLocaleName(id)
	if native == englishName {
		return ""
	}
	return native
}

func nativeLocaleName(id string) string {
	if id == "sw-CD" {
		return "Kiswahili (Kongo - Kinshasa)"
	}
	return cldrNativeLocaleName(id)
}

func cldrNativeLocaleName(id string) string {
	tag, err := language.Parse(id)
	if err != nil {
		return ""
	}
	name := display.Self.Name(tag)
	if name == "" {
		return ""
	}

	base, _ := tag.Base()
	if display.Self.Name(language.Make(base.String())) != name {
		return name
	}

	region, conf := tag.Region()
	if conf != language.Exact {
		return name
	}
	if rn := display.Regions(tag).Name(region); rn != "" {
		return name + " (" + rn + ")"
	}
	return name
}
