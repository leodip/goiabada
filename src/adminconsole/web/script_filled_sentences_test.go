package web

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sentence utils.js fills with a duration only the browser can write, the token tab's hint for
// a 0, is a script string: the page hands it over in its #js-i18n block with its placeholder in the
// script's spelling, and utils.js's tFormat fills it, isolating the duration by its own letters on
// a right-to-left page (#667 decision 17).

// builtInLanguages are the catalog tags of the built-in languages, as data-catalog-lang names them.
var builtInLanguages = []string{"en", "ar", "pt-BR", "es", "fr", "it", "de", "id", "pl", "ru", "sw", "hi", "ja", "ko", "zh-Hans"}

func TestBuiltInLanguages_AreTheBuiltInCatalogs(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, i18n.CatalogTags(), builtInLanguages)
}

// The token tab's hint for a 0, with the global setting at an hour and a half, in each built-in
// language's page as the page hands over its strings.
func TestUtilsJS_TheTokenHintIsTheScriptStringFilled(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"en":      "Uses the global setting (1 hour, 30 minutes)",
		"ar":      "يستخدم الإعداد العام (" + jsFSI + "ساعة و30 دقيقة" + jsPDI + ")",
		"pt-BR":   "Usa a configuração global (1 hora e 30 minutos)",
		"es":      "Usa la configuración global (1 hora y 30 minutos)",
		"fr":      "Utilise le paramètre global (1 heure et 30 minutes)",
		"it":      "Usa l'impostazione globale (1 ora e 30 minuti)",
		"de":      "Verwendet die globale Einstellung (1 Stunde, 30 Minuten)",
		"id":      "Menggunakan pengaturan global (1 jam, 30 menit)",
		"pl":      "Używa ustawienia globalnego (1 godzina i 30 minut)",
		"ru":      "Используется глобальная настройка (1 час 30 минут)",
		"sw":      "Hutumia mpangilio wa jumla (saa 1 na dakika 30)",
		"hi":      "ग्लोबल सेटिंग का उपयोग करता है (1 घंटा और 30 मिनट)",
		"ja":      "グローバル設定を使用（1 時間 30 分）",
		"ko":      "전역 설정 사용(1시간 30분)",
		"zh-Hans": "使用全局设置（1小时30分钟）",
	}
	var cases []durationCase
	for _, lang := range builtInLanguages {
		ctx := i18n.WithLocale(context.Background(), true, lang)
		messages, err := json.Marshal(map[string]string{
			"durationZero":   i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_zero"),
			"durationGlobal": "5400",
		})
		require.NoError(t, err)
		c := describeIn(lang, `"0"`, string(messages), want[lang]).with(scriptStringsIn(ctx))
		c.Dir = i18n.Direction(lang)
		cases = append(cases, c)
	}
	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "cases": cases})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "node", "-e", durationRun)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	require.NoError(t, err)
	var answer struct {
		Answers []struct{ Type, Value string }
	}
	require.NoError(t, json.Unmarshal(output, &answer))
	require.Len(t, answer.Answers, len(cases))
	for i, c := range cases {
		assert.Equalf(t, "string", answer.Answers[i].Type, "%s: %s", *c.CatalogLang, answer.Answers[i].Value)
		assert.Equalf(t, c.want, answer.Answers[i].Value, "%s", *c.CatalogLang)
	}
}
