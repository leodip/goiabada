package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// confirmRun evaluates the served static/utils.js changesToConfirm function under Node against a
// minimal stand-in form with one text control carrying data-confirm and data-stored-value.
const confirmRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const context = {
    document: {
      documentElement: { dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function () { return null; },
    },
    window: { addEventListener: function () {} },
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });

  const results = request.cases.map(function (c) {
    const control = {
      type: "text",
      value: c.value,
      dataset: {
        confirm: c.confirm,
        storedValue: c.stored,
      },
      closest: function () { return null; },
    };
    const form = {
      dataset: {},
      querySelectorAll: function (sel) {
        return sel === "[data-confirm]" ? [control] : [];
      },
    };
    return context.changesToConfirm(form);
  });
  process.stdout.write(JSON.stringify(results));
});
`

// TestUtilsJS_ChangesToConfirmMatchesServerComparison runs the served static/utils.js under Node
// and holds changesToConfirm to the same comparison HandleGeneralPost uses: an exact match with
// data-stored-value skips the confirmation warning even when the stored legacy value carries
// surrounding whitespace, while any edited value is trimmed before comparison against the stored
// value (#713).
func TestUtilsJS_ChangesToConfirmMatchesServerComparison(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH: this test runs static/utils.js under Node")

	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err, "reading the served utils.js")

	const warning = "Changing the issuer signs you out."
	type confirmCase struct {
		name    string
		Stored  string `json:"stored"`
		Value   string `json:"value"`
		Confirm string `json:"confirm"`
		want    []string
	}
	cases := []confirmCase{
		{
			name:    "unchanged legacy issuer with trailing space skips warning",
			Stored:  "https://auth.example ",
			Value:   "https://auth.example ",
			Confirm: warning,
			want:    []string{},
		},
		{
			name:    "unchanged legacy issuer with leading space skips warning",
			Stored:  " https://auth.example",
			Value:   " https://auth.example",
			Confirm: warning,
			want:    []string{},
		},
		{
			name:    "deliberately removing trailing space from legacy issuer warns",
			Stored:  "https://auth.example ",
			Value:   "https://auth.example",
			Confirm: warning,
			want:    []string{warning},
		},
		{
			name:    "editing legacy issuer to different surrounding spaces trims and warns",
			Stored:  "https://auth.example ",
			Value:   "https://auth.example  ",
			Confirm: warning,
			want:    []string{warning},
		},
		{
			name:    "unchanged normal issuer skips warning",
			Stored:  "https://auth.example",
			Value:   "https://auth.example",
			Confirm: warning,
			want:    []string{},
		},
		{
			name:    "normal issuer with added surrounding spaces trims to stored and skips warning",
			Stored:  "https://auth.example",
			Value:   "  https://auth.example  ",
			Confirm: warning,
			want:    []string{},
		},
		{
			name:    "edited normal issuer warns",
			Stored:  "https://auth.example",
			Value:   "https://id.example",
			Confirm: warning,
			want:    []string{warning},
		},
	}

	program := filepath.Join(t.TempDir(), "confirm-test.js")
	require.NoError(t, os.WriteFile(program, []byte(confirmRun), 0o600))
	payload, err := json.Marshal(map[string]any{
		"utils": string(utils),
		"cases": cases,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running utils.js under Node: %s", strings.TrimSpace(stderr.String()))

	var got [][]string
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), "decoding answer: %s", stdout.String())
	require.Len(t, got, len(cases))

	for i, tc := range cases {
		assert.Equal(t, tc.want, got[i], tc.name)
	}
}
