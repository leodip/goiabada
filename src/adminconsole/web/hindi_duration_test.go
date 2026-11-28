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

// The console's duration hints, the token tab's hint and the verification wait read Hindi for a page
// asking for hi-IN. The browser writes a duration in the form that stands alone ("1 घंटा और 30
// मिनट", "0 सेकंड"), so the catalog's sentences place it where no postposition follows it: in
// brackets in the token hint, and as what is waited for in the verification wait, where "1 घंटा
// तक" would read wrong (#670 decision 7).
func TestHindi_DurationHintsTokenHintAndVerificationWait(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "hi-IN")
	messages, err := json.Marshal(map[string]string{
		"durationInvalid": i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_invalid"),
		"durationTooLong": i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_too_long"),
		"durationZero":    i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_zero"),
		"durationZeroGlobal": i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_zero_global",
			map[string]any{"duration": "{duration}"}),
		"durationGlobal": "5400",
	})
	require.NoError(t, err)
	cases := []durationCase{
		formatIn("hi", "0", settingsUnits, "0 सेकंड"),
		formatIn("hi", "1", settingsUnits, "1 सेकंड"),
		formatIn("hi", "2", settingsUnits, "2 सेकंड"),
		formatIn("hi", "11", settingsUnits, "11 सेकंड"),
		formatIn("hi", "5400", settingsUnits, "1 घंटा और 30 मिनट"),
		formatIn("hi", "86400", settingsUnits, "1 दिन"),
		formatIn("hi", "950400", settingsUnits, "11 दिन"),
		formatIn("hi", "90061", waitUnits, "25 घंटे, 1 मिनट, और 1 सेकंड"),
		formatIn("hi", "59.6", waitUnits, "1 मिनट"),
		formatIn("hi", "660", waitUnits, "11 मिनट"),
		formatIn("hi", "3600", waitUnits, "1 घंटा"),
		describeIn("hi", `"0"`, string(messages), "ग्लोबल सेटिंग का उपयोग करता है (1 घंटा और 30 मिनट)"),
		describeIn("hi", `"x"`, string(messages), "सेकंड की पूरी संख्या दर्ज करें।"),
		describeIn("hi", `"160000001"`, string(messages), "यह बहुत लंबी है। छोटी अवधि दर्ज करें।"),
		describeIn("hi", `"3600"`, string(messages), "1 घंटा"),
	}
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
	}
	for _, tc := range []struct {
		answer int
		want   string
	}{
		{8, "दूसरा कोड मांगने से पहले 1 मिनट रुकें।"},
		{9, "दूसरा कोड मांगने से पहले 11 मिनट रुकें।"},
		{10, "दूसरा कोड मांगने से पहले 1 घंटा रुकें।"},
	} {
		assert.Equal(t, tc.want,
			i18n.T(ctx, "adminconsole.account.email_verification.wait", map[string]any{"wait": answer.Answers[tc.answer].Value}))
	}
}

// A searchable select's status in Hindi has two forms that read alike, मिलान after the count, and
// one covers 0 and 1: "0 मिलान", "1 मिलान", "2 मिलान", "11 मिलान" (#670).
func TestUtilsJS_SearchableStatusCountsTheMatchesInHindi(t *testing.T) {
	// Eleven zones. Each threshold's token marks the first that many of them, so the query for a
	// token matches exactly that many, and "zone" matches all 11.
	thresholds := []struct {
		token string
		count int
	}{{"qa", 1}, {"qb", 2}}
	options := []string{"चुनें"}
	for i := 1; i <= 11; i++ {
		option := fmt.Sprintf("Asia/Zone %02d", i)
		for _, threshold := range thresholds {
			if i <= threshold.count {
				option += " " + threshold.token
			}
		}
		options = append(options, option)
	}
	runPlural(t, map[string]map[string]string{"hi": comboboxStrings("hi")}, []pluralCase{{
		Kind: "status", CatalogLang: tag("hi"), Strings: "hi", Options: options,
		Queries: []string{"zzz", "qa", "qb", "zone"},
		want:    []string{"0 मिलान", "1 मिलान", "2 मिलान", "11 मिलान"},
	}})
}
