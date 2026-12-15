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

// The console's duration hints, the token tab's hint and the verification wait read Korean for a
// page asking for ko-KR: the browser writes each unit joined to its number with a space between two
// units (1시간 30분), the same unit at 1, 2 and 11, and the catalog's sentences embed the duration
// as the browser writes it, so the catalog, the emails' {{expiry}} and the durations agree (#664
// decision 5).
func TestKorean_DurationHintsTokenHintAndVerificationWait(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "ko-KR")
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
		formatIn("ko", "0", settingsUnits, "0초"),
		formatIn("ko", "1", settingsUnits, "1초"),
		formatIn("ko", "2", settingsUnits, "2초"),
		formatIn("ko", "11", settingsUnits, "11초"),
		formatIn("ko", "5400", settingsUnits, "1시간 30분"),
		formatIn("ko", "86400", settingsUnits, "1일"),
		formatIn("ko", "950400", settingsUnits, "11일"),
		formatIn("ko", "90061", waitUnits, "25시간 1분 1초"),
		formatIn("ko", "59.6", waitUnits, "1분"),
		formatIn("ko", "660", waitUnits, "11분"),
		describeIn("ko", `"0"`, string(messages), "전역 설정 사용(1시간 30분)"),
		describeIn("ko", `"x"`, string(messages), "숫자 0부터 9까지 사용하여 초 단위의 정수를 입력하세요."),
		describeIn("ko", `"160000001"`, string(messages), "너무 깁니다. 더 짧은 기간을 입력하세요."),
		describeIn("ko", `"3600"`, string(messages), "1시간"),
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
	assert.Equal(t, "1분 후에 코드를 다시 요청하세요.",
		waitIn(t, ctx, answer.Answers[8].Value))
	assert.Equal(t, "11분 후에 코드를 다시 요청하세요.",
		waitIn(t, ctx, answer.Answers[9].Value))
}
