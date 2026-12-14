package emailtemplate

import (
	"slices"
	"strconv"
	"time"

	"github.com/leodip/goiabada/core/i18n"
)

// expiryOrder is whether a language writes a duration's number before its unit or the unit before
// its number in {{expiry}}.
type expiryOrder string

const (
	// expiryNumberFirst writes count, join, then unit ("5 minutes", "5分钟").
	expiryNumberFirst expiryOrder = "number_first"
	// expiryUnitFirst writes unit, join, then count ("dakika 5", "saa 24").
	expiryUnitFirst expiryOrder = "unit_first"
)

// expiryUnit is a minute's and an hour's name for the counts of one plural category.
type expiryUnit struct{ minute, hour string }

// expiryNames are how one language writes {{expiry}}: order, whether the number precedes the unit
// or follows it; join, what stands between them; and the unit's names for each plural category,
// keyed as i18n.PluralCategory names it.
type expiryNames struct {
	order expiryOrder
	join  string
	units map[string]expiryUnit
}

// expiryLanguages are a minute's and an hour's names in each built-in language, one per CLDR cardinal
// category the language's whole counts reach (#665 decision 2), so the rule for which name a count
// takes is the catalogs' rule, with the order of number and unit and how the language joins them
// beside them (#663 decision 4, #1182 decision 4): a space in each of these languages but Korean
// and Simplified Chinese, Japanese's too, since every number takes one before Japanese (#662
// decision 6). Polish's names are in the accusative, the case its expiry
// sentences take ("Link wygaśnie za 5 minut.", "Link jest ważny przez 24 godziny."), as an
// administrator's sentence is likelier to run (#665 decision 3). Russian's are in the accusative too
// ("Срок действия ссылки истечет через 21 минуту.", "Ссылка действует 24 часа."): one for 1 and 21,
// few for 2 to 4 and 22 to 24, many for 0 and 5 to 20 (#666 decision 5). Japanese has one name per
// unit, other: "30 分", "24 時間". So has Simplified Chinese, which joins the number to its unit with
// no space, as it writes a number with its measure word: "30分钟", "24小时" (#663 decision 4). So has
// Korean, which joins the number to its unit too, as it writes a number with its counter: "30분",
// "24시간" (#664 decision 5). Hindi's names are in the form that stands before a postposition, as its expiry
// sentences put one after the unit ("यह लिंक 24 घंटे में समाप्त हो जाएगा।"), so घंटे for one hour as
// for many and मिनट for every count, under one, which covers 0 and 1, and other alike (#670
// decision 7). Arabic's names are the ones that follow خلال, as its expiry sentences put them ("تنتهي
// صلاحية الرابط خلال 24 ساعة."), one for each of its six categories: one and two are whole phrases,
// with no digit, the dual in the form after a preposition (دقيقتين, ساعتين); few takes the plural
// after its digit (5 دقائق, 3 ساعات), and many, other and zero the singular (30 دقيقة, 24 ساعة)
// (#667 decision 8). Swahili puts the unit before the number with a space ("dakika 5", "saa 24"),
// using one for 1 and other for 0 and all counts above 1, and frames durations as elapsed time
// ("ndani ya {{expiry}}" in activation, password reset and verification emails, and "kwa muda wa
// {{expiry}}" in the new-user setup email) so "saa 1" is not read as a clock hour (#1182
// decision 4, #1194).
var expiryLanguages = map[string]expiryNames{
	"en": {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"minute", "hour"}, "other": {"minutes", "hours"}}},
	"ar": {expiryNumberFirst, " ", map[string]expiryUnit{
		"zero": {"دقيقة", "ساعة"}, "one": {"دقيقة واحدة", "ساعة واحدة"}, "two": {"دقيقتين", "ساعتين"},
		"few": {"دقائق", "ساعات"}, "many": {"دقيقة", "ساعة"}, "other": {"دقيقة", "ساعة"},
	}},
	"de":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"Minute", "Stunde"}, "other": {"Minuten", "Stunden"}}},
	"es":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"minuto", "hora"}, "other": {"minutos", "horas"}}},
	"fr":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"minute", "heure"}, "other": {"minutes", "heures"}}},
	"hi":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"मिनट", "घंटे"}, "other": {"मिनट", "घंटे"}}},
	"id":      {expiryNumberFirst, " ", map[string]expiryUnit{"other": {"menit", "jam"}}},
	"it":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"minuto", "ora"}, "other": {"minuti", "ore"}}},
	"ja":      {expiryNumberFirst, " ", map[string]expiryUnit{"other": {"分", "時間"}}},
	"ko":      {expiryNumberFirst, "", map[string]expiryUnit{"other": {"분", "시간"}}},
	"pl":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"minutę", "godzinę"}, "few": {"minuty", "godziny"}, "many": {"minut", "godzin"}}},
	"pt-BR":   {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"minuto", "hora"}, "other": {"minutos", "horas"}}},
	"ru":      {expiryNumberFirst, " ", map[string]expiryUnit{"one": {"минуту", "час"}, "few": {"минуты", "часа"}, "many": {"минут", "часов"}}},
	"sw":      {expiryUnitFirst, " ", map[string]expiryUnit{"one": {"dakika", "saa"}, "other": {"dakika", "saa"}}},
	"zh-Hans": {expiryNumberFirst, "", map[string]expiryUnit{"other": {"分钟", "小时"}}},
}

// expiryWholePhrases are the categories whose unit names in expiryLanguages are the whole phrase,
// written with no digit, by language: Arabic's one and two, where the noun says 1 and 2
// itself ("ساعة واحدة", "ساعتين") (#667 decision 8). Each is reached by one whole count alone, so its
// words never stand for another count.
var expiryWholePhrases = map[string][]string{
	"ar": {"one", "two"},
}

// expiryIn writes a lifetime as {{expiry}} reads it (#818 decision 4): a number with its unit in
// lang, in hours when it is a whole number of them and in minutes, rounded up, otherwise, so a
// release that changes a lifetime changes every text that names it. The unit's name is the one of
// the count's plural category in lang, written in the order and with the join lang's entry says, or
// standing alone where it is the whole phrase; a language with no names reads English's, by
// English's rule.
func expiryIn(lang string, lifetime time.Duration) string {
	names, ok := expiryLanguages[lang]
	if !ok {
		lang, names = "en", expiryLanguages["en"]
	}
	if lifetime >= time.Hour && lifetime%time.Hour == 0 {
		return phraseOf(names, lang, int(lifetime/time.Hour), func(unit expiryUnit) string { return unit.hour })
	}
	minutes := int((lifetime + time.Minute - 1) / time.Minute)
	return phraseOf(names, lang, minutes, func(unit expiryUnit) string { return unit.minute })
}

// phraseOf writes count of a unit in lang: the number and the unit's name of count's plural
// category, which name picks out of the category's names, in lang's order separated by lang's join,
// or that name alone where it is the whole phrase.
func phraseOf(names expiryNames, lang string, count int, name func(expiryUnit) string) string {
	category := i18n.PluralCategory(lang, count)
	unit := name(names.units[category])
	if slices.Contains(expiryWholePhrases[lang], category) {
		return unit
	}
	number := strconv.Itoa(count)
	if names.order == expiryUnitFirst {
		return unit + names.join + number
	}
	return number + names.join + unit
}
