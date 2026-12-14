package i18n

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Session device categories synthesized by useragent.Labels ("Desktop", "Mobile", "Tablet",
// "unknown") and its "Unknown" browser-name fallback are localized across every built-in catalog
// (#1048, #1170 decision 8).
func TestCatalog_SessionDeviceCategoriesInEveryBuiltInLanguage(t *testing.T) {
	want := map[string]map[string]string{
		"active.en.toml": {
			"common.device.desktop": "Desktop",
			"common.device.mobile":  "Mobile",
			"common.device.tablet":  "Tablet",
			"common.device.unknown": "Unknown",
		},
		"active.ar.toml": {
			"common.device.desktop": "سطح المكتب",
			"common.device.mobile":  "جوال",
			"common.device.tablet":  "جهاز لوحي",
			"common.device.unknown": "غير معروف",
		},
		"active.de.toml": {
			"common.device.desktop": "Desktop",
			"common.device.mobile":  "Mobilgerät",
			"common.device.tablet":  "Tablet",
			"common.device.unknown": "Unbekannt",
		},
		"active.es.toml": {
			"common.device.desktop": "Escritorio",
			"common.device.mobile":  "Móvil",
			"common.device.tablet":  "Tableta",
			"common.device.unknown": "Desconocido",
		},
		"active.fr.toml": {
			"common.device.desktop": "Ordinateur",
			"common.device.mobile":  "Mobile",
			"common.device.tablet":  "Tablette",
			"common.device.unknown": "Inconnu",
		},
		"active.hi.toml": {
			"common.device.desktop": "डेस्कटॉप",
			"common.device.mobile":  "मोबाइल",
			"common.device.tablet":  "टैबलेट",
			"common.device.unknown": "अज्ञात",
		},
		"active.id.toml": {
			"common.device.desktop": "Desktop",
			"common.device.mobile":  "Seluler",
			"common.device.tablet":  "Tablet",
			"common.device.unknown": "Tidak diketahui",
		},
		"active.it.toml": {
			"common.device.desktop": "Desktop",
			"common.device.mobile":  "Mobile",
			"common.device.tablet":  "Tablet",
			"common.device.unknown": "Sconosciuto",
		},
		"active.ja.toml": {
			"common.device.desktop": "デスクトップ",
			"common.device.mobile":  "モバイル",
			"common.device.tablet":  "タブレット",
			"common.device.unknown": "不明",
		},
		"active.ko.toml": {
			"common.device.desktop": "데스크톱",
			"common.device.mobile":  "모바일",
			"common.device.tablet":  "태블릿",
			"common.device.unknown": "알 수 없음",
		},
		"active.pl.toml": {
			"common.device.desktop": "Komputer",
			"common.device.mobile":  "Urządzenie mobilne",
			"common.device.tablet":  "Tablet",
			"common.device.unknown": "Nieznane",
		},
		"active.pt-BR.toml": {
			"common.device.desktop": "Computador",
			"common.device.mobile":  "Dispositivo móvel",
			"common.device.tablet":  "Tablet",
			"common.device.unknown": "Desconhecido",
		},
		"active.ru.toml": {
			"common.device.desktop": "Компьютер",
			"common.device.mobile":  "Мобильное устройство",
			"common.device.tablet":  "Планшет",
			"common.device.unknown": "Неизвестно",
		},
		"active.sw.toml": {
			"common.device.desktop": "Kompyuta",
			"common.device.mobile":  "Simu",
			"common.device.tablet":  "Kompyuta kibao",
			"common.device.unknown": "Haijulikani",
		},
		"active.zh-Hans.toml": {
			"common.device.desktop": "桌面设备",
			"common.device.mobile":  "移动设备",
			"common.device.tablet":  "平板电脑",
			"common.device.unknown": "未知",
		},
	}

	gotCatalogs := make([]string, 0, len(want))
	for name := range want {
		gotCatalogs = append(gotCatalogs, name)
	}
	assert.ElementsMatch(t, catalogNames(t), gotCatalogs, "every built-in catalog has its expected device labels")

	for name, expected := range want {
		catalog := loadCatalogFlat(t, name)
		for key, value := range expected {
			assert.Equalf(t, value, catalog[key], "%s: %q", name, key)
		}
	}
}
