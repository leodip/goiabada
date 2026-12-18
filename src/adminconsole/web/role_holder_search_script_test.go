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

const roleHolderSearchRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);

  function element(props) {
    const map = {};
    const el = Object.assign({ dataset: {}, attributes: {}, value: "", hidden: false, className: "", dir: "", href: "", children: [], ownText: "",
      addEventListener: function (type, fn) { (map[type] = map[type] || []).push(fn); },
      fire: function (type, event) { (map[type] || []).forEach(function (fn) { fn(event); }); },
      setAttribute: function (k, v) { el.attributes[k] = String(v); },
      appendChild: function (child) { el.children.push(child); return child; },
      append: function () { el.children.push.apply(el.children, arguments); },
      replaceChildren: function () { el.children = Array.prototype.slice.call(arguments); } }, props);
    Object.defineProperty(el, "textContent", {
      get: function () {
        return el.children.length ? el.children.map(function (c) { return typeof c === "string" ? c : c.textContent; }).join("") : el.ownText;
      },
      set: function (value) { el.ownText = ""; el.children = String(value) === "" ? [] : [String(value)]; }
    });
    return el;
  }

  const searchInput = element({ value: request.query });
  const searchForm = element({ dataset: {
    searchUrl: "/admin/roles/4/groups/search",
    detailUrl: "/admin/groups/{id}/settings",
    addUrl: "/admin/roles/4/groups/add?groupId={id}",
    memberKey: "HoldsRole",
    maxRows: String(request.maxRows),
    addLabel: "Give role",
    memberLabel: "Holds role",
    added: "Role given.",
    prompt: "Type to search.",
    none: "No groups found.",
    truncated: "Showing the first " + request.maxRows + " matches.",
  } });
  searchForm.querySelector = function () { return searchInput; };
  const resultsRegion = element({ hidden: true });
  const resultsRows = element({});
  const resultsNote = element({ ownText: "Type to search." });
  const byId = {
    holderSearchForm: searchForm,
    "row-actions-status": element({}),
    "js-i18n": { textContent: JSON.stringify({
      "js.row_description.show_more": "Show more",
      "js.row_description.show_less": "Show less",
    }) },
  };
  const bySelector = {
    "[data-results-region]": resultsRegion,
    "[data-results-rows]": resultsRows,
    "[data-results-note]": resultsNote,
  };

  const requests = [];
  const context = {
    Number: Number, String: String, URLSearchParams: URLSearchParams,
    setTimeout: function () { return 0; }, clearTimeout: function () {},
    document: {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) { return byId[id] || null; },
      querySelector: function (selector) { return bySelector[selector] || null; },
      createElement: function (tag) { return element({ tagName: tag }); },
      createElementNS: function (_ns, tag) { return element({ tagName: tag }); },
    },
    window: { addEventListener: function () {} },
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  context.sendAjaxRequest = function (props) { requests.push(props); };
  vm.runInContext(request.script, context, { filename: "role-holder-search.js" });

  searchForm.fire("submit", { preventDefault: function () {} });
  if (requests.length !== 1) { throw new Error("the search sent " + requests.length + " requests"); }
  requests[0].callback(request.answer);

  const rows = resultsRows.children.map(function (row) {
    const who = row.children[0];
    const link = who.children[0];
    const descBox = who.children.find(function (c) { return c.className && c.className.indexOf("row-description") >= 0; }) || null;
    const hasCellSecondary = who.children.some(function (c) { return c.className && c.className.indexOf("cell-secondary") >= 0; });
    const details = descBox ? descBox.children.find(function (c) { return c.tagName === "details"; }) || null : null;
    const summary = details ? details.children[0] : null;
    const previewBdi = descBox ? (details ? descBox.children[0].children[0] : descBox.children[0]) : null;
    const restBdi = details ? details.children[1].children[0] : null;
    const action = row.children[1].children[0];
    return {
      href: link.href,
      descClass: descBox ? descBox.className : "",
      hasCellSecondary: hasCellSecondary,
      hasDetails: Boolean(details),
      previewText: previewBdi ? previewBdi.textContent : "",
      previewDir: previewBdi ? (previewBdi.dir || "") : "",
      restText: restBdi ? restBdi.textContent : "",
      restDir: restBdi ? (restBdi.dir || "") : "",
      summaryText: summary ? summary.textContent : "",
      actionTag: action ? action.tagName : "",
      actionClass: action ? action.className : "",
      actionUrl: action ? (action.dataset.actionUrl || "") : "",
      actionText: action ? action.textContent : "",
    };
  });
  process.stdout.write(JSON.stringify({
    url: requests[0].url,
    regionHidden: resultsRegion.hidden,
    noteText: resultsNote.textContent,
    noteHidden: resultsNote.hidden,
    rows: rows,
  }));
});
`

type roleHolderSearchOut struct {
	URL          string `json:"url"`
	RegionHidden bool   `json:"regionHidden"`
	NoteText     string `json:"noteText"`
	NoteHidden   bool   `json:"noteHidden"`
	Rows         []struct {
		Href             string `json:"href"`
		DescClass        string `json:"descClass"`
		HasCellSecondary bool   `json:"hasCellSecondary"`
		HasDetails       bool   `json:"hasDetails"`
		PreviewText      string `json:"previewText"`
		PreviewDir       string `json:"previewDir"`
		RestText         string `json:"restText"`
		RestDir          string `json:"restDir"`
		SummaryText      string `json:"summaryText"`
		ActionTag        string `json:"actionTag"`
		ActionClass      string `json:"actionClass"`
		ActionURL        string `json:"actionUrl"`
		ActionText       string `json:"actionText"`
	} `json:"rows"`
}

func runRoleHolderSearch(t *testing.T, query string, maxRows int, answer map[string]any) roleHolderSearchOut {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	script, err := fs.ReadFile(StaticFS(), "pages/role-holder-search.js")
	require.NoError(t, err)
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	program := filepath.Join(t.TempDir(), "role-holder-search.js")
	require.NoError(t, os.WriteFile(program, []byte(roleHolderSearchRun), 0o600))
	input, err := json.Marshal(map[string]any{
		"utils":   string(utils),
		"script":  string(script),
		"query":   query,
		"maxRows": maxRows,
		"answer":  answer,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running role-holder-search.js under Node: %s", strings.TrimSpace(stderr.String()))
	var out roleHolderSearchOut
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "decoding output: %s", stdout.String())
	return out
}

func TestRoleHolderSearchJS_MarksHoldersAndTruncatesAtMaxRows(t *testing.T) {
	t.Parallel()
	t.Run("draws Holds role tag for holders and Give role button for non-holders", func(t *testing.T) {
		got := runRoleHolderSearch(t, "ops", 10, map[string]any{
			"Holders": []map[string]any{
				{"Id": 11, "Identifier": "ops-lead", "Description": "Leads", "HoldsRole": true},
				{"Id": 12, "Identifier": "ops-team", "Description": "Team", "HoldsRole": false},
			},
		})

		assert.Equal(t, "/admin/roles/4/groups/search?query=ops", got.URL)
		assert.False(t, got.RegionHidden)
		assert.True(t, got.NoteHidden)
		require.Len(t, got.Rows, 2)

		assert.Equal(t, "/admin/groups/11/settings", got.Rows[0].Href)
		assert.Equal(t, "span", got.Rows[0].ActionTag)
		assert.Equal(t, "tag tag-positive", got.Rows[0].ActionClass)
		assert.Equal(t, "Holds role", got.Rows[0].ActionText)

		assert.Equal(t, "/admin/groups/12/settings", got.Rows[1].Href)
		assert.Equal(t, "button", got.Rows[1].ActionTag)
		assert.Equal(t, "/admin/roles/4/groups/add?groupId=12", got.Rows[1].ActionURL)
		assert.Equal(t, "Give role ops-team", got.Rows[1].ActionText)
	})

	t.Run("caps drawn rows at maxRows and shows truncation note when more match", func(t *testing.T) {
		got := runRoleHolderSearch(t, "ops", 2, map[string]any{
			"Holders": []map[string]any{
				{"Id": 1, "Identifier": "ops-1", "HoldsRole": false},
				{"Id": 2, "Identifier": "ops-2", "HoldsRole": false},
				{"Id": 3, "Identifier": "ops-3", "HoldsRole": false},
			},
		})

		assert.False(t, got.RegionHidden)
		assert.Len(t, got.Rows, 2)
		assert.False(t, got.NoteHidden)
		assert.Equal(t, "Showing the first 2 matches.", got.NoteText)
	})

	t.Run("omits Give role button for protected holders while keeping the row readable", func(t *testing.T) {
		got := runRoleHolderSearch(t, "ops", 10, map[string]any{
			"Holders": []map[string]any{
				{"Id": 12, "Identifier": "ops-team", "Description": "Team", "HoldsRole": false, "CanChange": true},
				{"Id": 13, "Identifier": "ops-admin", "Description": "Admins", "HoldsRole": false, "CanChange": false},
			},
		})

		require.Len(t, got.Rows, 2)
		assert.Equal(t, "/admin/groups/12/settings", got.Rows[0].Href)
		assert.Equal(t, "button", got.Rows[0].ActionTag)
		assert.Equal(t, "/admin/groups/13/settings", got.Rows[1].Href)
		assert.Empty(t, got.Rows[1].ActionTag)
	})

	t.Run("empty answer hides table and shows none note", func(t *testing.T) {
		got := runRoleHolderSearch(t, "missing", 10, map[string]any{"Holders": []map[string]any{}})

		assert.True(t, got.RegionHidden)
		assert.Empty(t, got.Rows)
		assert.False(t, got.NoteHidden)
		assert.Equal(t, "No groups found.", got.NoteText)
	})

	t.Run("bounds search result descriptions to three lines with localized disclosure and shared direction", func(t *testing.T) {
		got := runRoleHolderSearch(t, "ops", 10, map[string]any{
			"Holders": []map[string]any{
				{"Id": 11, "Identifier": "ops-short", "Description": "One\r\nTwo\rThree", "HoldsRole": false},
				{"Id": 12, "Identifier": "ops-long", "Description": "North\nSouth\r\nEast\rWest <ops>", "HoldsRole": false},
				{"Id": 13, "Identifier": "ops-rtl", "Description": "123!\n456!\n789!\nمرحبا", "HoldsRole": true},
				{"Id": 14, "Identifier": "ops-empty", "Description": "", "HoldsRole": false},
			},
		})

		require.Len(t, got.Rows, 4)

		assert.Equal(t, "row-description row-description-secondary", got.Rows[0].DescClass)
		assert.False(t, got.Rows[0].HasCellSecondary)
		assert.False(t, got.Rows[0].HasDetails)
		assert.Equal(t, "One\nTwo\nThree", got.Rows[0].PreviewText)
		assert.Empty(t, got.Rows[0].PreviewDir)

		assert.Equal(t, "row-description row-description-secondary", got.Rows[1].DescClass)
		assert.False(t, got.Rows[1].HasCellSecondary)
		assert.True(t, got.Rows[1].HasDetails)
		assert.Equal(t, "North\nSouth\nEast", got.Rows[1].PreviewText)
		assert.Equal(t, "ltr", got.Rows[1].PreviewDir)
		assert.Equal(t, "West <ops>", got.Rows[1].RestText)
		assert.Equal(t, "ltr", got.Rows[1].RestDir)
		assert.Equal(t, "Show moreShow less ops-long", got.Rows[1].SummaryText)
		assert.Equal(t, "Give role ops-long", got.Rows[1].ActionText)

		assert.Equal(t, "row-description row-description-secondary", got.Rows[2].DescClass)
		assert.True(t, got.Rows[2].HasDetails)
		assert.Equal(t, "123!\n456!\n789!", got.Rows[2].PreviewText)
		assert.Equal(t, "rtl", got.Rows[2].PreviewDir)
		assert.Equal(t, "مرحبا", got.Rows[2].RestText)
		assert.Equal(t, "rtl", got.Rows[2].RestDir)
		assert.Equal(t, "Show moreShow less ops-rtl", got.Rows[2].SummaryText)

		assert.Empty(t, got.Rows[3].DescClass)
		assert.False(t, got.Rows[3].HasCellSecondary)
		assert.False(t, got.Rows[3].HasDetails)
	})
}

const roleHolderSearchFailureRun = `"use strict";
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

  const searchInput = element({ value: "ops" });
  const searchForm = element({ dataset: {
    searchUrl: "/admin/roles/4/clients/search",
    detailUrl: "/admin/clients/{id}/settings",
    addUrl: "/admin/roles/4/clients/add?clientId={id}",
    memberKey: "HoldsRole",
    maxRows: "10",
    addLabel: "Give role",
    memberLabel: "Holds role",
    added: "Role given.",
    prompt: "Type to search.",
    none: "No clients found.",
    truncated: "Showing the first 10 matches.",
  } });
  searchForm.querySelector = function () { return searchInput; };
  const statusRegion = element({});
  const resultsRegion = element({ hidden: true });
  const resultsRows = element({});
  const resultsNote = element({ ownText: "Type to search." });
  const byId = {
    holderSearchForm: searchForm,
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
            return Promise.resolve({ Holders: [{ Id: 12, Identifier: "ops-cli", HoldsRole: false }] });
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
    window: { addEventListener: function () {}, location: { href: "https://console.example.com/admin/roles/4/clients/add", origin: "https://console.example.com" } },
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  vm.runInContext(request.script, context, { filename: "role-holder-search.js" });

  function flush() { return new Promise(function (resolve) { setImmediate(resolve); }); }

  (async function () {
    // 1. First search succeeds and renders a Give role button.
    searchForm.fire("submit", { preventDefault: function () {} });
    await flush();
    await flush();
    const afterFirstCount = resultsRows.children.length;
    const afterFirstHidden = resultsRegion.hidden;

    // 2. User changes the query to another non-empty name; input clears previous rows immediately.
    searchInput.value = "billing";
    searchInput.fire("input", {});
    const afterInputCount = resultsRows.children.length;
    const afterInputHidden = resultsRegion.hidden;
    const afterInputNote = resultsNote.textContent;

    // 3. Debounced second search runs and fails with 503.
    if (scheduled) { scheduled(); }
    await flush();
    await flush();

    process.stdout.write(JSON.stringify({
      afterFirstCount,
      afterFirstHidden,
      afterInputCount,
      afterInputHidden,
      afterInputNote,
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

func TestRoleHolderSearchJS_ClearsSupersededRowsOnQueryChangeAndFailedSearch(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	script, err := fs.ReadFile(StaticFS(), "pages/role-holder-search.js")
	require.NoError(t, err)
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	program := filepath.Join(t.TempDir(), "role-holder-search-fail.js")
	require.NoError(t, os.WriteFile(program, []byte(roleHolderSearchFailureRun), 0o600))
	input, err := json.Marshal(map[string]any{"utils": string(utils), "script": string(script)})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running role-holder-search.js failure test under Node: %s", strings.TrimSpace(stderr.String()))

	var got struct {
		AfterFirstCount  int    `json:"afterFirstCount"`
		AfterFirstHidden bool   `json:"afterFirstHidden"`
		AfterInputCount  int    `json:"afterInputCount"`
		AfterInputHidden bool   `json:"afterInputHidden"`
		AfterInputNote   string `json:"afterInputNote"`
		AfterFailCount   int    `json:"afterFailCount"`
		AfterFailHidden  bool   `json:"afterFailHidden"`
		StatusText       string `json:"statusText"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), stdout.String())

	assert.Equal(t, 1, got.AfterFirstCount)
	assert.False(t, got.AfterFirstHidden)
	assert.Equal(t, 0, got.AfterInputCount, "changing the search text must clear superseded rows before the next search completes")
	assert.True(t, got.AfterInputHidden)
	assert.Empty(t, got.AfterInputNote, "typing a non-empty query must not flash the no-results note before the search completes")
	assert.Equal(t, 0, got.AfterFailCount, "a failed second search must leave no Give role buttons from the first search")
	assert.True(t, got.AfterFailHidden)
	assert.Contains(t, got.StatusText, "Service unavailable.")
}
