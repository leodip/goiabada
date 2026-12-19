package render

import "github.com/leodip/goiabada/core/displayfmt"

func localeLabel(id, englishName string) string {
	return displayfmt.LocaleLabel(id, englishName)
}

func localeOwnName(id, englishName string) string {
	return displayfmt.LocaleOwnName(id, englishName)
}
