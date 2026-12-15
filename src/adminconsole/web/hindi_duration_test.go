package web

import (
	"bytes"
	"context"
	"encoding/json"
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
		"durationInvalid":  i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_invalid"),
		"durationTooShort": i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_too_short"),
		"durationTooLong":  i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_too_long"),
		"durationZero":     i18n.T(ctx, "adminconsole.admin_clients.tokens.duration_zero"),
		"durationGlobal":   "5400",
		"durationMin":      "0",
		"durationMax":      "160000000",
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
		describeIn("hi", `"x"`, string(messages), "0 से 9 तक के अंकों का उपयोग करके सेकंड की पूरी संख्या दर्ज करें।"),
		describeIn("hi", `"160000001"`, string(messages), "यह बहुत लंबी है। छोटी अवधि दर्ज करें।"),
		describeIn("hi", `"3600"`, string(messages), "1 घंटा"),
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
			waitIn(t, ctx, answer.Answers[tc.answer].Value))
	}
}
