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

// The console's duration hints, the token tab's hint and the verification wait read Kiswahili for a
// page asking for sw-KE, with unit-first browser durations ("dakika 1", "saa 1 na dakika 30") and
// verification wait framed as a length of time ("muda wa ...") (#1182 decisions 3 and 4).
func TestSwahili_DurationHintsTokenHintAndVerificationWait(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "sw-KE")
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
		formatIn("sw", "0", settingsUnits, "sekunde 0"),
		formatIn("sw", "1", settingsUnits, "sekunde 1"),
		formatIn("sw", "2", settingsUnits, "sekunde 2"),
		formatIn("sw", "11", settingsUnits, "sekunde 11"),
		formatIn("sw", "5400", settingsUnits, "saa 1 na dakika 30"),
		formatIn("sw", "86400", settingsUnits, "siku 1"),
		formatIn("sw", "950400", settingsUnits, "siku 11"),
		formatIn("sw", "90061", waitUnits, "saa 25, dakika 1 na sekunde 1"),
		formatIn("sw", "59.6", waitUnits, "dakika 1"),
		formatIn("sw", "660", waitUnits, "dakika 11"),
		formatIn("sw", "3600", waitUnits, "saa 1"),
		describeIn("sw", `"0"`, string(messages), "Hutumia mpangilio wa jumla (saa 1 na dakika 30)"),
		describeIn("sw", `"x"`, string(messages), "Ingiza nambari kamili ya sekunde kwa kutumia tarakimu 0 hadi 9."),
		describeIn("sw", `"160000001"`, string(messages), "Muda huo ni mrefu mno. Ingiza muda mfupi zaidi."),
		describeIn("sw", `"3600"`, string(messages), "saa 1"),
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
		{8, "Subiri muda wa dakika 1 kabla ya kuomba msimbo mwingine."},
		{9, "Subiri muda wa dakika 11 kabla ya kuomba msimbo mwingine."},
		{10, "Subiri muda wa saa 1 kabla ya kuomba msimbo mwingine."},
	} {
		assert.Equal(t, tc.want,
			waitIn(t, ctx, answer.Answers[tc.answer].Value))
	}
}
