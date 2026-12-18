package web

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sessionEndedRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answers = [];
  request.cases.forEach(function (c) {
    let assigned = "";
    const context = {
      document: {
        documentElement: { lang: "en", dataset: { catalogLang: "en" } },
        getElementById: function () { return null; }
      },
      window: {
        location: {
          pathname: c.pathname,
          search: c.search,
          assign: function (url) { assigned = url; }
        }
      }
    };
    vm.createContext(context);
    vm.runInContext(request.utils, context, { filename: "utils.js" });
    vm.runInContext("goToSessionEnded()", context);
    answers.push(assigned);
  });
  process.stdout.write(JSON.stringify(answers));
});
`

// #1127 decision 20: when a page's script gets session_ended, goToSessionEnded navigates to
// /auth/session-ended carrying the current page's path and query (within the 512-byte bound) so
// the next sign-in from the home page returns to the page the script was on.
func TestUtilsJS_GoToSessionEndedCarriesCurrentPagePath(t *testing.T) {
	t.Parallel()
	utilsBytes, err := os.ReadFile(filepath.Join("static", "utils.js"))
	require.NoError(t, err)

	longQuery := "?q=" + string(bytes.Repeat([]byte("a"), 510))
	cases := []struct {
		name     string
		pathname string
		search   string
		want     string
	}{
		{"admin page", "/admin/users/7/permissions", "", "/auth/session-ended?return_to=%2Fadmin%2Fusers%2F7%2Fpermissions"},
		{"admin page with query", "/admin/users", "?page=2&query=alice", "/auth/session-ended?return_to=%2Fadmin%2Fusers%3Fpage%3D2%26query%3Dalice"},
		{"overlong path drops return_to", "/admin/users", longQuery, "/auth/session-ended"},
		{"protocol-relative pathname drops return_to", "//evil.example/admin", "", "/auth/session-ended"},
	}

	type jsCase struct {
		Pathname string `json:"pathname"`
		Search   string `json:"search"`
	}
	payload := struct {
		Utils string   `json:"utils"`
		Cases []jsCase `json:"cases"`
	}{Utils: string(utilsBytes)}
	for _, c := range cases {
		payload.Cases = append(payload.Cases, jsCase{Pathname: c.pathname, Search: c.search})
	}
	rawIn, err := json.Marshal(payload)
	require.NoError(t, err)

	cmd := exec.Command("node", "-e", sessionEndedRun)
	cmd.Stdin = bytes.NewReader(rawIn)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	var got []string
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))
	require.Len(t, got, len(cases))
	for i, c := range cases {
		assert.Equal(t, c.want, got[i], c.name)
	}
}
