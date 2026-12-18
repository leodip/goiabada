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

// The two sentences a script fills with a duration only the browser can write, the verification
// wait and the token tab's hint for a 0, are script strings: the page hands them over in its
// #js-i18n block with their placeholder in the script's spelling, and utils.js's tFormat fills it,
// isolating the duration by its own letters on a right-to-left page. They were rendered by the
// server with a token in the duration's place, which a right-to-left page isolated left to right
// before the script put an Arabic duration inside it (#667 decision 17). In every built-in
// language each reads as it did; the sentences below are written out as the pages wrote them. On an
// Arabic page, read right to left, the browser's Arabic duration stands after a colon or in brackets,
// inside U+2068 FIRST STRONG ISOLATE and U+2069 POP DIRECTIONAL ISOLATE, never a left-to-right
// isolate, so its words keep their order.

// verificationWaitRun is the program TestEmailVerificationJS_TheWaitIsTheScriptStringFilled runs
// under Node: for each case it loads the served utils.js and the email verification page's script
// against a stand-in of the page, its Send code button and status region, with the console's
// sendAjaxRequest replaced by one answering that too many codes were asked for, and showNotice by a
// recorder. It clicks the button and answers the text the status region was given.
const verificationWaitRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answers = [];
  request.cases.forEach(function (c) {
    const listeners = {};
    const button = { dataset: { sendVerification: "", sent: "Sent." },
      addEventListener: function (type, fn) { listeners[type] = fn; } };
    const status = { id: "verification-status" };
    const block = { textContent: JSON.stringify(c.strings) };
    const byId = { "js-i18n": block, "verification-status": status };
    const context = {
      document: {
        documentElement: { lang: c.catalogLang, dir: c.dir, dataset: { catalogLang: c.catalogLang } },
        getElementById: function (id) { return byId[id] || null; },
        querySelectorAll: function (selector) {
          return selector === "button[data-send-verification]" ? [button] : [];
        }
      },
      window: { addEventListener: function () {}, location: { reload: function () {} } }
    };
    vm.createContext(context);
    const notices = [];
    try {
      vm.runInContext(request.utils, context, { filename: "utils.js" });
      context.sendAjaxRequest = function (props) {
        props.callback({ TooManyRequests: true, WaitInSeconds: c.waitInSeconds });
      };
      context.showNotice = function (region, tone, text) {
        notices.push({ region: region === status, tone: tone, text: text });
      };
      vm.runInContext(request.script, context, { filename: "account-email-verification.js" });
      listeners.click();
      answers.push(notices.length === 1 && notices[0].region && notices[0].tone === "caution" ?
        { type: typeof notices[0].text, value: String(notices[0].text) } :
        { type: "notices", value: JSON.stringify(notices) });
    } catch (err) {
      answers.push({ type: "thrown", value: String(err) });
    }
  });
  process.stdout.write(JSON.stringify(answers));
});
`

// verificationWaitCase is one click of Send code answered with a wait of waitInSeconds, on a page
// rendered from catalogLang, written dir, whose #js-i18n block holds strings.
type verificationWaitCase struct {
	CatalogLang   string            `json:"catalogLang"`
	Dir           string            `json:"dir"`
	Strings       map[string]string `json:"strings"`
	WaitInSeconds int               `json:"waitInSeconds"`
	want          string
}

// builtInLanguages are the catalog tags of the built-in languages, as data-catalog-lang names them.
var builtInLanguages = []string{"en", "ar", "pt-BR", "es", "fr", "it", "de", "id", "pl", "ru", "sw", "hi", "ja", "ko", "zh-Hans"}

func TestBuiltInLanguages_AreTheBuiltInCatalogs(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, i18n.CatalogTags(), builtInLanguages)
}

func TestEmailVerificationJS_TheWaitIsTheScriptStringFilled(t *testing.T) {
	t.Parallel()
	// The wait each built-in language's page says for 4 minutes and 20 seconds.
	want := map[string]string{
		"en":      "Wait 4 minutes, 20 seconds before asking for another code.",
		"ar":      "مدة الانتظار قبل طلب رمز آخر: " + jsFSI + "4 دقائق و20 ثانية" + jsPDI + ".",
		"pt-BR":   "Aguarde 4 minutos e 20 segundos antes de pedir outro código.",
		"es":      "Espera 4 minutos y 20 segundos antes de solicitar otro código.",
		"fr":      "Patientez 4 minutes et 20 secondes avant de demander un nouveau code.",
		"it":      "Attendi 4 minuti e 20 secondi prima di richiedere un altro codice.",
		"de":      "Warten Sie 4 Minuten, 20 Sekunden, bevor Sie einen neuen Code anfordern.",
		"id":      "Tunggu 4 menit, 20 detik sebelum meminta kode lain.",
		"pl":      "Czas do wysłania kolejnego kodu: 4 minuty i 20 sekund.",
		"ru":      "До следующего запроса кода: 4 минуты 20 секунд.",
		"sw":      "Subiri muda wa dakika 4 na sekunde 20 kabla ya kuomba msimbo mwingine.",
		"hi":      "दूसरा कोड मांगने से पहले 4 मिनट और 20 सेकंड रुकें।",
		"ja":      "4 分 20 秒後に、もう一度コードをリクエストできます。",
		"ko":      "4분 20초 후에 코드를 다시 요청하세요.",
		"zh-Hans": "请等待4分钟20秒钟后再请求新的验证码。",
	}
	var cases []verificationWaitCase
	for _, lang := range builtInLanguages {
		ctx := i18n.WithLocale(context.Background(), true, lang)
		cases = append(cases, verificationWaitCase{CatalogLang: lang, Dir: i18n.Direction(lang), Strings: scriptStringsIn(ctx),
			WaitInSeconds: 260, want: want[lang]})
	}
	// On a right-to-left page the duration stands in U+2068 FIRST STRONG ISOLATE and U+2069 POP
	// DIRECTIONAL ISOLATE when it is Arabic, so its words keep their order, and in U+2066
	// LEFT-TO-RIGHT ISOLATE when it is Latin.
	english := map[string]string{"js.email_verification.wait": "Wait {{wait}} before asking for another code."}
	cases = append(cases,
		verificationWaitCase{CatalogLang: "ar", Dir: "rtl", Strings: english, WaitInSeconds: 260,
			want: "Wait " + jsFSI + "4 دقائق و20 ثانية" + jsPDI + " before asking for another code."},
		verificationWaitCase{CatalogLang: "ar", Dir: "rtl", Strings: english, WaitInSeconds: 5400,
			want: "Wait " + jsFSI + "ساعة و30 دقيقة" + jsPDI + " before asking for another code."},
		verificationWaitCase{CatalogLang: "en", Dir: "rtl", Strings: english, WaitInSeconds: 260,
			want: "Wait " + jsLRI + "4 minutes, 20 seconds" + jsPDI + " before asking for another code."},
	)

	script, err := staticFS.ReadFile("static/pages/account-email-verification.js")
	require.NoError(t, err)
	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "script": string(script), "cases": cases})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "node", "-e", verificationWaitRun)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	require.NoError(t, err)
	var answers []struct{ Type, Value string }
	require.NoError(t, json.Unmarshal(output, &answers))
	require.Len(t, answers, len(cases))
	for i, c := range cases {
		assert.Equalf(t, "string", answers[i].Type, "%s, %s: %s", c.CatalogLang, c.Dir, answers[i].Value)
		assert.Equalf(t, c.want, answers[i].Value, "%s, %s", c.CatalogLang, c.Dir)
		assert.NotContainsf(t, answers[i].Value, "wait}", "%s, %s: a placeholder is left", c.CatalogLang, c.Dir)
	}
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
