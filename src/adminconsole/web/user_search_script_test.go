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

// userSearchRun is the program TestUserSearchJS_DrawsTheFullNameItIsSent runs under Node: it loads
// the served utils.js and page script against a stand-in of the search form, its field, the status region and
// the results table, with the console's sendAjaxRequest replaced by a recorder. It types the query,
// submits the form, hands the one request the answer it is given, and answers what each drawn row
// says under the user's email: the secondary line's text, or null when the row has none.
const userSearchRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);

  function element(props) {
    const map = {};
    const el = Object.assign({ dataset: {}, value: "", hidden: false, className: "", children: [], ownText: "",
      addEventListener: function (type, fn) { (map[type] = map[type] || []).push(fn); },
      fire: function (type, event) { (map[type] || []).forEach(function (fn) { fn(event); }); },
      appendChild: function (child) { el.children.push(child); return child; },
      append: function () { el.children.push.apply(el.children, arguments); },
      replaceChildren: function () { el.children = Array.prototype.slice.call(arguments); } }, props);
    // Its text is its children's, a string among them its own, as a DOM element's is.
    Object.defineProperty(el, "textContent", {
      get: function () {
        return el.children.length ? el.children.map(function (c) { return typeof c === "string" ? c : c.textContent; }).join("") : el.ownText;
      },
      set: function (value) { el.children = []; el.ownText = String(value); }
    });
    return el;
  }

  const searchInput = element({ value: request.query });
  const searchForm = element({ dataset: { searchUrl: "/admin/groups/3/members/search", maxRows: "15",
    signInIdentifier: request.signInIdentifier || "",
    memberKey: "AddedToGroup", memberLabel: "Member", addUrl: "/admin/groups/3/members/add/{userId}",
    addLabel: "Add", added: "Added", subjectLabel: "Subject", prompt: "", none: "", truncated: "" } });
  searchForm.querySelector = function () { return searchInput; };
  const byId = { userSearchForm: searchForm, "row-actions-status": element({}) };
  const bySelector = { "[data-results-region]": element({}), "[data-results-rows]": element({}),
    "[data-results-note]": element({}) };

  const requests = [];
  const context = {
    Number: Number, String: String, URLSearchParams: URLSearchParams,
    setTimeout: function () { return 0; }, clearTimeout: function () {},
    document: {
      getElementById: function (id) { return byId[id] || null; },
      querySelector: function (selector) { return bySelector[selector] || null; },
      createElement: function (tag) { return element({ tagName: tag }); },
    },
    window: { addEventListener: function () {} },
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  context.sendAjaxRequest = function (props) { requests.push(props); };
  vm.runInContext(request.script, context, { filename: "user-search.js" });

  searchForm.fire("submit", { preventDefault: function () {} });
  if (requests.length !== 1) { throw new Error("the search sent " + requests.length + " requests"); }
  requests[0].callback(request.answer);

  const rows = bySelector["[data-results-rows]"].children.map(function (row) {
    const who = row.children[0];
    const link = who.children.find(function (child) { return child.tagName === "a"; });
    const secondary = who.children.find(function (child) { return child.className === "cell-secondary"; });
    const action = row.children[2].children[0];
    const srOnly = action && action.children ? action.children.find(function (child) { return child.className === "sr-only"; }) : null;
    return {
      link: link ? link.textContent : "",
      secondary: secondary ? secondary.textContent : null,
      actionTag: action ? action.tagName : "",
      srOnly: srOnly ? srOnly.textContent : "",
    };
  });
  process.stdout.write(JSON.stringify(rows));
});
`

type userSearchRowOut struct {
	Link      string `json:"link"`
	Secondary any    `json:"secondary"`
	ActionTag string `json:"actionTag"`
	SROnly    string `json:"srOnly"`
}

func runUserSearchRows(t *testing.T, signInIdentifier string, answer map[string]any) []userSearchRowOut {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH: this test runs a page script under Node, which the dev container and "+
		"the test jobs install at the version src/authserver/versions.yaml pins")
	script, err := fs.ReadFile(StaticFS(), "pages/user-search.js")
	require.NoError(t, err, "reading the served script")
	program := filepath.Join(t.TempDir(), "user-search.js")
	require.NoError(t, os.WriteFile(program, []byte(userSearchRun), 0o600))
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err, "reading the served utils.js")
	input, err := json.Marshal(map[string]any{
		"utils":            string(utils),
		"script":           string(script),
		"query":            "a",
		"signInIdentifier": signInIdentifier,
		"answer":           answer,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running the script under Node: %s", strings.TrimSpace(stderr.String()))
	var rows []userSearchRowOut
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &rows), "the program's answer: %s", stdout.String())
	return rows
}

func runUserSearch(t *testing.T, answer map[string]any) []any {
	t.Helper()
	rows := runUserSearchRows(t, "email", answer)
	lines := make([]any, len(rows))
	for i, row := range rows {
		lines[i] = row.Secondary
	}
	return lines
}

// The user search draws the full name its answer sends, as core/personname wrote it on the
// console's server, and joins nothing itself (#662 decision 2): a user the answer sends no full
// name for, as a console that does not send one yet answers in the middle of an upgrade, is drawn
// with the username alone, though the answer carries the three names, and a user with neither is
// drawn with no line under the email.
func TestUserSearchJS_DrawsTheFullNameItIsSent(t *testing.T) {
	t.Parallel()
	lines := runUserSearch(t, map[string]any{"Users": []map[string]any{
		{"Id": 7, "Email": "ana@example.com", "Username": "ana",
			"GivenName": "Ana", "MiddleName": "Maria", "FamilyName": "Silva", "FullName": "Ana Maria Silva"},
		{"Id": 8, "Email": "yamada@example.com", "Username": "yamada",
			"GivenName": "太郎", "MiddleName": "", "FamilyName": "山田", "FullName": "山田太郎"},
		{"Id": 9, "Email": "kim@example.com", "Username": "",
			"GivenName": "민준", "MiddleName": "", "FamilyName": "김", "FullName": "김민준"},
		{"Id": 10, "Email": "old@example.com", "Username": "old",
			"GivenName": "Ana", "MiddleName": "", "FamilyName": "Silva"},
		{"Id": 11, "Email": "nobody@example.com", "Username": "",
			"GivenName": "Ana", "MiddleName": "", "FamilyName": "Silva"},
	}})

	assert.Equal(t, []any{"Ana Maria Silva · ana", "山田太郎 · yamada", "김민준", "old", nil}, lines,
		"each row's line under the email, nil for none")
}

func TestUserSearchJS_OmitsAddButtonForProtectedUsers(t *testing.T) {
	t.Parallel()
	rows := runUserSearchRows(t, "email", map[string]any{"Users": []map[string]any{
		{"Id": 7, "Email": "member@example.com", "AddedToGroup": true, "CanChange": false},
		{"Id": 8, "Email": "ordinary@example.com", "AddedToGroup": false, "CanChange": true},
		{"Id": 9, "Email": "admin@example.com", "AddedToGroup": false, "CanChange": false},
	}})

	require.Len(t, rows, 3)
	assert.Equal(t, "span", rows[0].ActionTag, "existing member keeps its tag")
	assert.Equal(t, "button", rows[1].ActionTag, "ordinary user gets Add button")
	assert.Empty(t, rows[2].ActionTag, "protected user gets no Add button")
}

func TestUserSearchJS_DrawsActiveIdentifierLabel(t *testing.T) {
	t.Parallel()
	users := []map[string]any{
		{"Id": 7, "Email": "ana@example.com", "Username": "Ana23", "Subject": "sub-7", "FullName": "Ana Maria Silva"},
		{"Id": 8, "Email": "", "Username": "SoloUser", "Subject": "sub-8", "FullName": ""},
		{"Id": 9, "Email": "mailonly@example.com", "Username": "", "Subject": "sub-9", "FullName": ""},
		{"Id": 10, "Email": "", "Username": "", "Subject": "sub-disabled-10", "FullName": ""},
	}

	for _, mode := range []string{"username", "email_or_username"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			rows := runUserSearchRows(t, mode, map[string]any{"Users": users})
			require.Len(t, rows, 4)

			assert.Equal(t, "Ana23", rows[0].Link)
			assert.Equal(t, "Ana Maria Silva · ana@example.com", rows[0].Secondary)
			assert.Equal(t, " Ana23", rows[0].SROnly)

			assert.Equal(t, "SoloUser", rows[1].Link)
			assert.Nil(t, rows[1].Secondary)
			assert.Equal(t, " SoloUser", rows[1].SROnly)

			assert.Equal(t, "mailonly@example.com", rows[2].Link)
			assert.Nil(t, rows[2].Secondary)
			assert.Equal(t, " mailonly@example.com", rows[2].SROnly)

			assert.Equal(t, "sub-disabled-10", rows[3].Link)
			assert.Nil(t, rows[3].Secondary)
			assert.Equal(t, " sub-disabled-10", rows[3].SROnly)
		})
	}
}

const userSearchFailureRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  function element(props) {
    const map = {};
    const el = Object.assign({ dataset: {}, value: "", hidden: false, className: "", href: "", children: [], ownText: "",
      addEventListener: function (type, fn) { (map[type] = map[type] || []).push(fn); },
      fire: function (type, event) { (map[type] || []).forEach(function (fn) { fn(event); }); },
      appendChild: function (child) { el.children.push(child); return child; },
      append: function () { el.children.push.apply(el.children, arguments); },
      setAttribute: function () {},
      replaceChildren: function () { el.children = Array.prototype.slice.call(arguments); } }, props);
    Object.defineProperty(el, "textContent", {
      get: function () {
        return el.children.length ? el.children.map(function (c) { return typeof c === "string" ? c : c.textContent; }).join("") : el.ownText;
      },
      set: function (value) { el.ownText = ""; el.children = String(value) === "" ? [] : [String(value)]; }
    });
    return el;
  }

  const searchInput = element({ value: "ana" });
  const searchForm = element({ dataset: {
    searchUrl: "/admin/roles/4/users/search",
    maxRows: "15",
    memberKey: "HoldsRole",
    memberLabel: "Holds role",
    addUrl: "/admin/roles/4/users/add?userId={userId}",
    addLabel: "Give role",
    added: "Role given.",
    subjectLabel: "Subject",
    prompt: "Type to search.",
    none: "No users found.",
    truncated: "Showing the first 15 matches.",
  } });
  searchForm.querySelector = function () { return searchInput; };
  const statusRegion = element({});
  const resultsRegion = element({ hidden: true });
  const resultsRows = element({});
  const resultsNote = element({ ownText: "Type to search." });
  const byId = {
    userSearchForm: searchForm,
    "row-actions-status": statusRegion,
    "js-i18n": { textContent: JSON.stringify({ "js.error.server_error_title": "Server error", "js.error.unexpected_text": "Unexpected: {{detail}}" }) }
  };
  const bySelector = {
    "[data-results-region]": resultsRegion,
    "[data-results-rows]": resultsRows,
    "[data-results-note]": resultsNote,
  };

  let fetchCall = 0;
  let scheduled = null;
  const context = {
    Number, String, Array, Object, JSON, URL, URLSearchParams, Promise,
    setTimeout: function (fn) { scheduled = fn; return 1; },
    clearTimeout: function () { scheduled = null; },
    fetch: function () {
      fetchCall++;
      if (fetchCall === 1) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: function () {
            return Promise.resolve({ Users: [{ Id: 7, Email: "ana@example.com", Subject: "sub-7", HoldsRole: false }] });
          }
        });
      }
      return Promise.resolve({
        ok: false,
        status: 503,
        text: function () { return Promise.resolve(JSON.stringify({ error: "server_error", error_description: "Service unavailable." })); }
      });
    },
    document: {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) { return byId[id] || null; },
      querySelector: function (selector) { return bySelector[selector] || null; },
      createElement: function (tag) { return element({ tagName: tag }); },
      createElementNS: function (_, tag) { return element({ tagName: tag }); },
    },
    window: { addEventListener: function () {}, location: { href: "https://console.example.com/admin/roles/4/users/add", origin: "https://console.example.com" } },
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  vm.runInContext(request.script, context, { filename: "user-search.js" });

  function flush() { return new Promise(function (resolve) { setImmediate(resolve); }); }

  (async function () {
    searchForm.fire("submit", { preventDefault: function () {} });
    await flush();
    await flush();
    const afterFirstCount = resultsRows.children.length;

    searchInput.value = "bruno";
    searchInput.fire("input", {});
    const afterInputCount = resultsRows.children.length;
    const afterInputHidden = resultsRegion.hidden;

    if (scheduled) { scheduled(); }
    await flush();
    await flush();

    process.stdout.write(JSON.stringify({
      afterFirstCount,
      afterInputCount,
      afterInputHidden,
      afterFailCount: resultsRows.children.length,
      afterFailHidden: resultsRegion.hidden,
      statusText: statusRegion.textContent,
    }));
  })().catch(function (err) {
    process.stderr.write(String(err && err.stack || err));
    process.exit(1);
  });
});
`

func TestUserSearchJS_ClearsSupersededRowsOnQueryChangeAndFailedSearch(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	script, err := fs.ReadFile(StaticFS(), "pages/user-search.js")
	require.NoError(t, err)
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	program := filepath.Join(t.TempDir(), "user-search-fail.js")
	require.NoError(t, os.WriteFile(program, []byte(userSearchFailureRun), 0o600))
	input, err := json.Marshal(map[string]any{"utils": string(utils), "script": string(script)})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running user-search.js failure test under Node: %s", strings.TrimSpace(stderr.String()))

	var got struct {
		AfterFirstCount  int    `json:"afterFirstCount"`
		AfterInputCount  int    `json:"afterInputCount"`
		AfterInputHidden bool   `json:"afterInputHidden"`
		AfterFailCount   int    `json:"afterFailCount"`
		AfterFailHidden  bool   `json:"afterFailHidden"`
		StatusText       string `json:"statusText"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), stdout.String())

	assert.Equal(t, 1, got.AfterFirstCount)
	assert.Equal(t, 0, got.AfterInputCount, "changing the search text must clear superseded rows before the next search completes")
	assert.True(t, got.AfterInputHidden)
	assert.Equal(t, 0, got.AfterFailCount, "a failed second search must leave no action buttons from the first search")
	assert.True(t, got.AfterFailHidden)
	assert.Contains(t, got.StatusText, "Service unavailable.")
}
