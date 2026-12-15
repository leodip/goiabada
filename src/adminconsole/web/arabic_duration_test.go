package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The console's duration hints, the token tab's hint and the verification wait read Arabic on a page
// asking for ar-EG, drawn right to left. The browser writes a duration with Western digits, since the
// formatter asks for them by name, and in the form that stands as a subject ("ساعتان ودقيقتان", "0
// ثانية"), so the catalog's sentences place it where that form is right: in brackets in the token
// hint, and after a colon in the verification wait. The script's formatter isolates the Arabic
// duration in U+2068 FIRST STRONG ISOLATE and U+2069 POP DIRECTIONAL ISOLATE, never in a
// left-to-right isolate, so its words keep their order (#667 decisions 6, 8 and 17).
func TestArabic_DurationHintsTokenHintAndVerificationWait(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "ar-EG")
	require.Equal(t, "ar", i18n.CatalogTag(ctx))
	messages, err := json.Marshal(map[string]string{
		"durationInvalid":  i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_invalid"),
		"durationTooShort": i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_too_short"),
		"durationTooLong":  i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_too_long"),
		"durationZero":     i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_zero"),
		"durationGlobal":   "5400",
		"durationMin":      "0",
		"durationMax":      "160000000",
	})
	require.NoError(t, err)
	wait := func(seconds string, want string) durationCase {
		return durationCase{Lang: "ar", CatalogLang: tag("ar"), Dir: "rtl",
			Call: `tFormat("js.email_verification.wait", { wait: formatDuration(` + seconds + `, ` + waitUnits + `) })`, want: want}
	}
	cases := []durationCase{
		formatIn("ar", "0", settingsUnits, "0 ثانية").rightToLeft(),
		formatIn("ar", "60", settingsUnits, "دقيقة").rightToLeft(),
		formatIn("ar", "120", settingsUnits, "دقيقتان").rightToLeft(),
		formatIn("ar", "180", settingsUnits, "3 دقائق").rightToLeft(),
		formatIn("ar", "660", settingsUnits, "11 دقيقة").rightToLeft(),
		formatIn("ar", "5400", settingsUnits, "ساعة و30 دقيقة").rightToLeft(),
		formatIn("ar", "7200", settingsUnits, "ساعتان").rightToLeft(),
		formatIn("ar", "7320", settingsUnits, "ساعتان ودقيقتان").rightToLeft(),
		formatIn("ar", "950400", settingsUnits, "11 يومًا").rightToLeft(),
		formatIn("ar", "277860", settingsUnits, "3 أيام، و5 ساعات، و11 دقيقة").rightToLeft(),
		describeIn("ar", `"0"`, string(messages), "يستخدم الإعداد العام ("+jsFSI+"ساعة و30 دقيقة"+jsPDI+")").rightToLeft(),
		describeIn("ar", `"x"`, string(messages), "يرجى إدخال عدد صحيح من الثواني باستخدام الأرقام من 0 إلى 9.").rightToLeft(),
		describeIn("ar", `"160000001"`, string(messages), "هذه المدة طويلة جدًا. يرجى إدخال مدة أقصر.").rightToLeft(),
		describeIn("ar", `"3600"`, string(messages), "ساعة").rightToLeft(),
		wait("60", "مدة الانتظار قبل طلب رمز آخر: "+jsFSI+"دقيقة"+jsPDI+"."),
		wait("260", "مدة الانتظار قبل طلب رمز آخر: "+jsFSI+"4 دقائق و20 ثانية"+jsPDI+"."),
		wait("7320", "مدة الانتظار قبل طلب رمز آخر: "+jsFSI+"ساعتان ودقيقتان"+jsPDI+"."),
	}
	cases = withStrings(cases, scriptStringsIn(ctx))
	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "cases": cases})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "node", "-e", durationRun)
	cmd.Env = append(os.Environ(), "LC_ALL=fr_FR.UTF-8")
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	require.NoError(t, err)
	var answer struct {
		Answers []struct{ Type, Value string }
	}
	require.NoError(t, json.Unmarshal(output, &answer))
	require.Len(t, answer.Answers, len(cases))
	for i, tc := range cases {
		assert.Equal(t, "string", answer.Answers[i].Type, tc.Call)
		assert.Equal(t, tc.want, answer.Answers[i].Value, tc.Call)
		assert.NotContains(t, answer.Answers[i].Value, jsLRI, "%s: an Arabic duration is never isolated left to right", tc.Call)
		assert.NotContains(t, answer.Answers[i].Value, "{{", tc.Call)
		assert.NotRegexp(t, `[\x{0660}-\x{0669}\x{06F0}-\x{06F9}]`, answer.Answers[i].Value, "%s: Western digits only", tc.Call)
	}
}

// A searchable select's status in Arabic takes the form of the count's category: 0 zero, 1 and 2
// their words with no digit ("نتيجة واحدة", "نتيجتان"), 3 few, 11 many and 100 other, each of the
// others with its digit (#667 decision 7).
func TestUtilsJS_SearchableStatusCountsTheMatchesInArabic(t *testing.T) {
	// A hundred zones. Each threshold's token marks the first that many of them, so the query for a
	// token matches exactly that many, and "zone" matches all 100.
	thresholds := []struct {
		token string
		count int
	}{{"qa", 1}, {"qb", 2}, {"qc", 3}, {"qd", 11}}
	options := []string{"اختيار"}
	for i := 1; i <= 100; i++ {
		option := fmt.Sprintf("Asia/Zone %03d", i)
		for _, threshold := range thresholds {
			if i <= threshold.count {
				option += " " + threshold.token
			}
		}
		options = append(options, option)
	}
	runPlural(t, map[string]map[string]string{"ar": comboboxStrings("ar-EG")}, []pluralCase{{
		Kind: "status", CatalogLang: tag("ar"), Strings: "ar", Options: options,
		Queries: []string{"zzz", "qa", "qb", "qc", "qd", "zone"},
		want:    []string{"0 نتيجة", "نتيجة واحدة", "نتيجتان", "3 نتائج", "11 نتيجة", "100 نتيجة"},
	}})
}
