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
    const el = Object.assign({ dataset: {}, value: "", hidden: false, className: "", href: "", children: [], ownText: "",
      addEventListener: function (type, fn) { (map[type] = map[type] || []).push(fn); },
      fire: function (type, event) { (map[type] || []).forEach(function (fn) { fn(event); }); },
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
  const byId = { holderSearchForm: searchForm, "row-actions-status": element({}) };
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
      getElementById: function (id) { return byId[id] || null; },
      querySelector: function (selector) { return bySelector[selector] || null; },
      createElement: function (tag) { return element({ tagName: tag }); },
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
    const link = row.children[0].children[0];
    const action = row.children[1].children[0];
    return {
      href: link.href,
      actionTag: action.tagName,
      actionClass: action.className,
      actionUrl: action.dataset.actionUrl || "",
      actionText: action.textContent,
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
		Href        string `json:"href"`
		ActionTag   string `json:"actionTag"`
		ActionClass string `json:"actionClass"`
		ActionURL   string `json:"actionUrl"`
		ActionText  string `json:"actionText"`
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

	t.Run("empty answer hides table and shows none note", func(t *testing.T) {
		got := runRoleHolderSearch(t, "missing", 10, map[string]any{"Holders": []map[string]any{}})

		assert.True(t, got.RegionHidden)
		assert.Empty(t, got.Rows)
		assert.False(t, got.NoteHidden)
		assert.Equal(t, "No groups found.", got.NoteText)
	})
}
