//go:build !race

package web

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/core/guard"
)

// The early form guard (#995, slice 1).
//
// A browser-posted asking form (form[method=post][data-confirm-dialog]) is held by
// static/form-guard.js until setUpSaveConfirmations in static/utils.js (called by static/shell.js)
// has taken it over and marked it ready with markFormReady(form). The rule holds in both
// directions over the served templates, layouts and scripts:
//   - every layout that draws a held form loads static/form-guard.js as its first executable
//     script in <head>, before {{ template "head" }}, with neither defer nor async;
//   - every browser-posted asking form is held by form-guard.js, decided from the form's own
//     markup and never from a list of pages or ids;
//   - every form form-guard.js holds is taken over by a script its page loads, since a held form
//     nobody takes over can never be sent.

type formGuardFault struct{ path, why string }

type formGuardCounts struct {
	layouts, pages, asking       int
	hasGuard, hasUtils, hasShell bool
}

var (
	fgHeadRe          = regexp.MustCompile(`(?is)<head\b[^>]*>(.*?)</head>`)
	fgScriptOpenRe    = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	fgJSONScriptRe    = regexp.MustCompile(`(?i)\btype\s*=\s*"application/json"`)
	fgDeferOrAsyncRe  = regexp.MustCompile(`(?i)\b(defer|async)\b`)
	fgHeadBlockRe     = regexp.MustCompile(`\{\{-?\s*template\s+"head"`)
	fgTemplateCallRe  = regexp.MustCompile(`\{\{-?\s*template\s+"([^"]+)"`)
	fgDefineBlockRe   = regexp.MustCompile(`\{\{-?\s*define\s+"([^"]+)"`)
	fgFormOpenRe      = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	fgPostMethodRe    = regexp.MustCompile(`(?i)\bmethod\s*=\s*"post"`)
	fgConfirmDialogRe = regexp.MustCompile(`(?i)\bdata-confirm-dialog\b`)
	fgHeldSelectorRe  = regexp.MustCompile(`const\s+heldSelector\s*=\s*"([^"]+)"`)
	fgCaptureSubmitRe = regexp.MustCompile(`(?s)document\.addEventListener\(\s*"submit"\s*,.*?,\s*true\s*\)`)
)

const fgAskingSelector = "form[method=post][data-confirm-dialog]"

type fgLayoutInfo struct {
	path, slot, guardFault string
	loadsUtils, loadsShell bool
}

func analyzeFormGuardLayout(filePath, src string) fgLayoutInfo {
	info := fgLayoutInfo{
		path:       filePath,
		loadsUtils: strings.Contains(src, "/static/utils.js"),
		loadsShell: strings.Contains(src, "/static/shell.js"),
	}
	for _, m := range fgTemplateCallRe.FindAllStringSubmatch(src, -1) {
		if m[1] == "page" || m[1] == "body" {
			info.slot = m[1]
			break
		}
	}
	headMatch := fgHeadRe.FindStringSubmatchIndex(src)
	if headMatch == nil {
		info.guardFault = "has no <head> loading /static/form-guard.js"
		return info
	}
	head := src[headMatch[2]:headMatch[3]]
	headBlock := fgHeadBlockRe.FindStringIndex(head)
	firstExec, guardIdx, guardTag := -1, -1, ""
	for _, s := range fgScriptOpenRe.FindAllStringIndex(head, -1) {
		tag := head[s[0]:s[1]]
		if fgJSONScriptRe.MatchString(tag) {
			continue
		}
		if firstExec < 0 {
			firstExec = s[0]
		}
		if strings.Contains(tag, "/static/form-guard.js") {
			guardIdx, guardTag = s[0], tag
			break
		}
	}
	switch {
	case guardIdx < 0:
		info.guardFault = "does not load /static/form-guard.js in <head>"
	case guardIdx != firstExec:
		info.guardFault = "/static/form-guard.js is not the first executable script in <head>"
	case headBlock != nil && guardIdx > headBlock[0]:
		info.guardFault = `/static/form-guard.js comes after {{ template "head" }}`
	case fgDeferOrAsyncRe.MatchString(guardTag):
		info.guardFault = "/static/form-guard.js must carry neither defer nor async"
	}
	return info
}

func countAskingForms(src string) int {
	n := 0
	for _, tag := range fgFormOpenRe.FindAllString(src, -1) {
		if fgPostMethodRe.MatchString(tag) && fgConfirmDialogRe.MatchString(tag) {
			n++
		}
	}
	return n
}

func checkFormGuardScripts(static fs.FS, counts *formGuardCounts, add func(string, string)) {
	if b, err := fs.ReadFile(static, "static/form-guard.js"); err == nil {
		counts.hasGuard = true
		src := string(b)
		if m := fgHeldSelectorRe.FindStringSubmatch(src); m == nil {
			add("static/form-guard.js", "declares no heldSelector literal")
		} else {
			hasAsking := false
			for _, part := range strings.Split(m[1], ",") {
				sel := strings.TrimSpace(part)
				if strings.ContainsAny(sel, "#/") {
					add("static/form-guard.js", fmt.Sprintf("heldSelector %q names an id or path; decide from the form's own markup", sel))
				}
				if sel == fgAskingSelector {
					hasAsking = true
				} else {
					add("static/form-guard.js", fmt.Sprintf("heldSelector %q is held by the guard with no script taking it over", sel))
				}
			}
			if !hasAsking {
				add("static/form-guard.js", "heldSelector does not hold "+fgAskingSelector)
			}
		}
		if !fgCaptureSubmitRe.MatchString(src) {
			add("static/form-guard.js", "does not register a capturing submit listener on document")
		}
		if !strings.Contains(src, "event.preventDefault()") || !strings.Contains(src, "event.stopImmediatePropagation()") {
			add("static/form-guard.js", "submit listener must call event.preventDefault() and event.stopImmediatePropagation()")
		}
		if !strings.Contains(src, "markFormReady") {
			add("static/form-guard.js", "does not expose markFormReady")
		}
	}
	if b, err := fs.ReadFile(static, "static/utils.js"); err == nil {
		counts.hasUtils = true
		if _, body, ok := functionBody(string(b), "setUpSaveConfirmations"); !ok {
			add("static/utils.js", "declares no setUpSaveConfirmations function")
		} else {
			if !strings.Contains(body, `"`+fgAskingSelector+`"`) {
				add("static/utils.js", "setUpSaveConfirmations no longer selects "+fgAskingSelector)
			}
			if !strings.Contains(body, "markFormReady(form)") {
				add("static/utils.js", "setUpSaveConfirmations does not call markFormReady(form)")
			}
		}
	}
	if b, err := fs.ReadFile(static, "static/shell.js"); err == nil {
		counts.hasShell = true
		if !strings.Contains(string(b), "setUpSaveConfirmations()") {
			add("static/shell.js", "does not call setUpSaveConfirmations()")
		}
	}
}

func findFormGuardFaults(templates fs.FS, static fs.FS) ([]formGuardFault, formGuardCounts, error) {
	var faults []formGuardFault
	var counts formGuardCounts
	add := func(p, why string) { faults = append(faults, formGuardFault{p, why}) }
	checkFormGuardScripts(static, &counts, add)

	layoutsBySlot := map[string]fgLayoutInfo{}
	partialAsking := map[string]int{}
	type pageDoc struct {
		path, src string
		asking    int
	}
	var pages []pageDoc
	err := fs.WalkDir(templates, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return walkErr
		}
		b, readErr := fs.ReadFile(templates, p)
		if readErr != nil {
			return readErr
		}
		src, dir := string(b), path.Dir(p)
		switch {
		case strings.HasSuffix(dir, "/layouts") || dir == "layouts":
			counts.layouts++
			if info := analyzeFormGuardLayout(p, src); info.slot != "" {
				layoutsBySlot[info.slot] = info
			}
		case strings.HasSuffix(dir, "/partials") || dir == "partials":
			n := countAskingForms(src)
			counts.asking += n
			for _, m := range fgDefineBlockRe.FindAllStringSubmatch(src, -1) {
				partialAsking[m[1]] += n
			}
		default:
			counts.pages++
			n := countAskingForms(src)
			counts.asking += n
			pages = append(pages, pageDoc{p, src, n})
		}
		return nil
	})
	if err != nil {
		return nil, counts, err
	}

	checked := map[string]bool{}
	for _, pg := range pages {
		held := pg.asking
		for _, m := range fgTemplateCallRe.FindAllStringSubmatch(pg.src, -1) {
			held += partialAsking[m[1]]
		}
		if held == 0 {
			continue
		}
		layout, hasLayout := fgLayoutInfo{}, false
		for _, m := range fgDefineBlockRe.FindAllStringSubmatch(pg.src, -1) {
			if l, ok := layoutsBySlot[m[1]]; ok {
				layout, hasLayout = l, true
				break
			}
		}
		if !hasLayout {
			if !strings.Contains(strings.ToLower(pg.src), "<html") {
				add(pg.path, "draws a held form without a layout that loads form-guard.js and shell.js")
				continue
			}
			layout = analyzeFormGuardLayout(pg.path, pg.src)
		}
		if !checked[layout.path] {
			checked[layout.path] = true
			if layout.guardFault != "" {
				add(layout.path, "draws a held form (e.g. "+pg.path+") but "+layout.guardFault)
			}
			if !layout.loadsUtils || !layout.loadsShell {
				add(layout.path, "draws a held form (e.g. "+pg.path+") without loading utils.js and shell.js to take it over")
			}
		}
	}
	return faults, counts, nil
}

// assertFormGuard is the reporting half of the form guard rule. A walk that reached no layout, no
// page, fewer asking forms than least, or lacked one of the served scripts is fatal.
func assertFormGuard(r guard.Reporter, leastAsking int, templates fs.FS, static fs.FS) {
	r.Helper()
	faults, counts, err := findFormGuardFaults(templates, static)
	if err != nil {
		r.Fatalf("walking templates for form guard: %v", err)
	}
	if !counts.hasGuard || !counts.hasUtils || !counts.hasShell {
		r.Fatalf("missing served script (guard=%v utils=%v shell=%v); form guard rule cannot run", counts.hasGuard, counts.hasUtils, counts.hasShell)
	}
	if counts.layouts == 0 || counts.pages == 0 {
		r.Fatalf("reached %d layouts and %d pages; form guard rule is checking nothing", counts.layouts, counts.pages)
	}
	if counts.asking < leastAsking {
		r.Fatalf("reached %d browser-posted asking forms, fewer than the %d served", counts.asking, leastAsking)
	}
	for _, f := range faults {
		r.Errorf("%s: %s", f.path, f.why)
	}
}

// TestFormGuard_EveryAskingFormIsHeldAndTakenOver holds the served console layouts, templates and
// scripts to the early form guard rule for the 21 browser-posted asking forms (#995).
func TestFormGuard_EveryAskingFormIsHeldAndTakenOver(t *testing.T) {
	assertFormGuard(t, 21, templateFS, staticFS)
}

func formGuardFixture(overrides map[string]string) (fstest.MapFS, fstest.MapFS) {
	templates := fstest.MapFS{
		"template/layouts/menu_layout.html": &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
  {{ template "head" . }}
</head><body>{{ template "page" . }}</body></html>`)},
		"template/layouts/no_menu_layout.html": &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><head>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  {{ template "head" . }}
</head><body>{{ template "body" . }}</body></html>`)},
		"template/partials/header_actions.html": &fstest.MapFile{Data: []byte(`{{define "header_actions"}}
<form method="post" action="/retire" data-confirm-dialog="confirmRetire"></form>
{{end}}`)},
		// A page with a browser-posted asking form and a partial holding another.
		"template/admin_asking.html": &fstest.MapFile{Data: []byte(`{{define "page"}}
{{ template "header_actions" . }}
<form method="post" data-confirm-dialog="confirmSave"></form>
{{end}}`)},
		// A page in no_menu_layout with a form a script only sends by calling submit() (sign-out):
		// must stay unheld and must not demand form-guard.js on no_menu_layout.
		"template/logout_auto.html": &fstest.MapFile{Data: []byte(`{{define "body"}}
<form method="post" action="/auth/logout" data-auto-submit></form>
{{end}}`)},
		// A page in menu_layout with a form a script only sends via submit() (preview frame) and a
		// form whose submission a script only watches (unsaved changes): neither is demanded held.
		"template/email_editor.html": &fstest.MapFile{Data: []byte(`{{define "page"}}
<form id="editorForm" method="post"></form>
<form id="previewFrameForm" method="post" target="previewFrame"></form>
{{end}}`)},
	}
	static := fstest.MapFS{
		"static/form-guard.js": &fstest.MapFile{Data: []byte(`const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog]";
  document.addEventListener("submit", function (event) {
    const form = event.target;
    if (form && typeof form.matches === "function" && form.matches(heldSelector) && !ready.has(form)) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);
  return function markFormReady(form) { if (form) { ready.add(form); } };
})();`)},
		"static/utils.js": &fstest.MapFile{Data: []byte(`function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    form.addEventListener("submit", function () {});
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
  });
}
`)},
		"static/shell.js": &fstest.MapFile{Data: []byte(`setUpSaveConfirmations();`)},
		"static/pages/email-editor.js": &fstest.MapFile{Data: []byte(`
document.addEventListener("submit", function () { submitting = true; });
frameForm.submit();`)},
	}
	for k, v := range overrides {
		if strings.HasPrefix(k, "template/") {
			if v == "" {
				delete(templates, k)
			} else {
				templates[k] = &fstest.MapFile{Data: []byte(v)}
			}
		} else {
			if v == "" {
				delete(static, k)
			} else {
				static[k] = &fstest.MapFile{Data: []byte(v)}
			}
		}
	}
	return templates, static
}

// TestFormGuard_PassesOnACleanTree checks a clean fixture tree that includes asking forms (directly
// and via a partial) as well as forms a script only sends by submit() or only watches, confirming
// the rule passes and does not demand a guard on those unheld forms.
func TestFormGuard_PassesOnACleanTree(t *testing.T) {
	templates, static := formGuardFixture(nil)
	report := guard.Run(func(r guard.Reporter) {
		assertFormGuard(r, 2, templates, static)
	})
	assert.False(t, report.Failed(), report.Text())
}

// TestFormGuard_FailsOnAFault drives the rule over broken fixture trees for every direction:
// layout script order/attributes, markup-based guard selector, takeover wiring, and a held form on
// a layout whose scripts do not take it over.
func TestFormGuard_FailsOnAFault(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]string
		want      string
	}{
		{
			name: "layout missing form-guard.js",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "does not load /static/form-guard.js in <head>",
		},
		{
			name: "form-guard.js carries defer",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}" defer></script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "must carry neither defer nor async",
		},
		{
			name: "form-guard.js carries async",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}" async></script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "must carry neither defer nor async",
		},
		{
			name: "another script precedes form-guard.js",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "is not the first executable script in <head>",
		},
		{
			name: "form-guard.js comes after template head block",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  {{ template "head" . }}
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: `comes after {{ template "head" }}`,
		},
		{
			name: "guard selector names an id",
			overrides: map[string]string{
				"static/form-guard.js": `const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog], #formClientSettings";
  document.addEventListener("submit", function (event) {
    event.preventDefault(); event.stopImmediatePropagation();
  }, true);
  return function markFormReady(form) { ready.add(form); };
})();`,
			},
			want: "names an id or path",
		},
		{
			name: "guard holds an unknown selector nobody takes over",
			overrides: map[string]string{
				"static/form-guard.js": `const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog], form[data-orphan]";
  document.addEventListener("submit", function (event) {
    event.preventDefault(); event.stopImmediatePropagation();
  }, true);
  return function markFormReady(form) { ready.add(form); };
})();`,
			},
			want: "held by the guard with no script taking it over",
		},
		{
			name: "guard listener is not capturing",
			overrides: map[string]string{
				"static/form-guard.js": `const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog]";
  document.addEventListener("submit", function (event) {
    event.preventDefault(); event.stopImmediatePropagation();
  }, false);
  return function markFormReady(form) { ready.add(form); };
})();`,
			},
			want: "does not register a capturing submit listener on document",
		},
		{
			name: "utils.js does not call markFormReady(form)",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    form.addEventListener("submit", function () {});
  });
}
`,
			},
			want: "does not call markFormReady(form)",
		},
		{
			name: "shell.js does not call setUpSaveConfirmations()",
			overrides: map[string]string{
				"static/shell.js": `setUpSidebar();`,
			},
			want: "does not call setUpSaveConfirmations()",
		},
		{
			name: "asking form drawn on a layout that does not load shell.js",
			overrides: map[string]string{
				"template/layouts/no_menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
</head><body>{{ template "body" . }}</body></html>`,
				"template/logout_auto.html": `{{define "body"}}
<form method="post" data-confirm-dialog="confirmLogout"></form>
{{end}}`,
			},
			want: "without loading utils.js and shell.js to take it over",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			templates, static := formGuardFixture(tc.overrides)
			report := guard.Run(func(r guard.Reporter) {
				assertFormGuard(r, 2, templates, static)
			})
			assert.False(t, report.Stopped, report.Text())
			require.NotEmpty(t, report.Errors, "expected a finding for %s", tc.name)
			assert.Contains(t, report.Text(), tc.want)
		})
	}
}

// TestFormGuard_AWalkThatReachesNothingIsFatal pins the fatal boundaries: unreadable or empty
// trees, missing scripts, and fewer asking forms than expected.
func TestFormGuard_AWalkThatReachesNothingIsFatal(t *testing.T) {
	okTemplates, okStatic := formGuardFixture(nil)
	noGuardTemplates, noGuardStatic := formGuardFixture(map[string]string{"static/form-guard.js": ""})

	for name, tc := range map[string]struct {
		templates fs.FS
		static    fs.FS
		least     int
	}{
		"unreadable templates":     {unreadableFS{}, okStatic, 1},
		"empty templates":          {fstest.MapFS{}, okStatic, 1},
		"missing form-guard.js":    {noGuardTemplates, noGuardStatic, 1},
		"fewer asking forms found": {okTemplates, okStatic, 99},
	} {
		t.Run(name, func(t *testing.T) {
			report := guard.Run(func(r guard.Reporter) {
				assertFormGuard(r, tc.least, tc.templates, tc.static)
			})
			assert.True(t, report.Stopped, report.Text())
		})
	}
}
