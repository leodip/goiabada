//go:build !race

package web

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/core/guard"
)

// The early form guard (#995).
//
// Every form whose submission a script takes over—either a browser-posted asking form
// (form[method=post][data-confirm-dialog], taken over by setUpSaveConfirmations in static/utils.js)
// or a form whose submission a page script takes over to send the request itself
// (form[data-script-submit], taken over by its page script under static/pages/)—is held by
// static/form-guard.js until that script has taken it over and called markFormReady(form).
//
// The rule holds in both directions over the served templates, layouts and scripts:
//   - every layout that draws a held form loads static/form-guard.js as its first executable
//     script in <head>, before {{ template "head" }}, with neither defer nor async;
//   - every browser-posted asking form and every form whose submission a page script takes over
//     is held by form-guard.js, decided from the form's own markup and never from a list of pages
//     or ids;
//   - every form form-guard.js holds is taken over by a script its page loads, since a held form
//     nobody takes over can never be sent;
//   - a form a script only sends by calling submit() (sign-out, email template preview frame) or
//     only watches (unsaved-changes guard, upload-in-progress gate) stays unheld.

type formGuardFault struct{ path, why string }

type formGuardCounts struct {
	layouts, pages, asking, scriptSubmit, takeoverScripts int
	hasGuard, hasUtils, hasShell                          bool
}

type fgFormTag struct {
	id             string
	isAsking       bool
	isScriptSubmit bool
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
	fgFormIDRe        = regexp.MustCompile(`(?i)\bid\s*=\s*"([^"]+)"`)
	fgPostMethodRe    = regexp.MustCompile(`(?i)\bmethod\s*=\s*"post"`)
	fgConfirmDialogRe = regexp.MustCompile(`(?i)\bdata-confirm-dialog\b`)
	fgScriptSubmitRe  = regexp.MustCompile(`(?i)\bdata-script-submit\b`)
	fgPageScriptSrcRe = regexp.MustCompile(`/static/pages/[a-zA-Z0-9._-]+\.js`)
	fgHeldSelectorRe  = regexp.MustCompile(`const\s+heldSelector\s*=\s*"([^"]+)"`)
	fgCaptureSubmitRe = regexp.MustCompile(`(?s)document\.addEventListener\(\s*"submit"\s*,.*?,\s*true\s*\)`)
)

const (
	fgAskingSelector       = "form[method=post][data-confirm-dialog]"
	fgScriptSubmitSelector = "form[data-script-submit]"
)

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

func parseFormTags(src string) []fgFormTag {
	var forms []fgFormTag
	for _, tag := range fgFormOpenRe.FindAllString(src, -1) {
		f := fgFormTag{
			isAsking:       fgPostMethodRe.MatchString(tag) && fgConfirmDialogRe.MatchString(tag),
			isScriptSubmit: fgScriptSubmitRe.MatchString(tag),
		}
		if m := fgFormIDRe.FindStringSubmatch(tag); m != nil {
			f.id = m[1]
		}
		forms = append(forms, f)
	}
	return forms
}

func pageScriptsLoaded(src string) []string {
	var scripts []string
	for _, tag := range fgScriptOpenRe.FindAllString(src, -1) {
		if fgJSONScriptRe.MatchString(tag) {
			continue
		}
		if m := fgPageScriptSrcRe.FindString(tag); m != "" && !slices.Contains(scripts, m) {
			scripts = append(scripts, m)
		}
	}
	return scripts
}

func fgMatchingBracket(toks []guard.ScriptToken, open int) int {
	if open < 0 || open >= len(toks) {
		return -1
	}
	openText := toks[open].Text
	var closeText string
	switch openText {
	case "{":
		closeText = "}"
	case "(":
		closeText = ")"
	default:
		return -1
	}
	depth := 0
	for i := open; i < len(toks); i++ {
		if toks[i].Is(guard.ScriptPunct, openText) {
			depth++
		} else if toks[i].Is(guard.ScriptPunct, closeText) {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// fgCallsUnconditionalPreventDefault reports whether a submit listener body between bodyOpen ('{')
// and bodyClose ('}') calls <evParam>.preventDefault() unconditionally at its top level, outside
// any conditional statement (if/else/for/while/switch/catch).
func fgCallsUnconditionalPreventDefault(toks []guard.ScriptToken, bodyOpen, bodyClose int, evParam string) bool {
	if evParam == "" {
		return false
	}
	skipConditionalBody := func(i int) int {
		if i >= bodyClose {
			return bodyClose
		}
		if toks[i].Is(guard.ScriptPunct, "{") {
			if end := fgMatchingBracket(toks, i); end >= 0 {
				return end
			}
			return bodyClose
		}
		for j := i; j < bodyClose; j++ {
			if toks[j].Is(guard.ScriptPunct, ";") {
				return j
			}
			if j > i && toks[j].Newline {
				return j - 1
			}
		}
		return bodyClose
	}
	for i := bodyOpen + 1; i < bodyClose; i++ {
		tok := toks[i]
		if tok.Is(guard.ScriptPunct, "{") {
			if end := fgMatchingBracket(toks, i); end >= 0 {
				i = end
			}
			continue
		}
		if tok.Kind == guard.ScriptIdent {
			switch tok.Text {
			case "if", "for", "while", "switch", "catch":
				if i+1 < bodyClose && toks[i+1].Is(guard.ScriptPunct, "(") {
					if end := fgMatchingBracket(toks, i+1); end >= 0 {
						i = skipConditionalBody(end + 1)
						continue
					}
				}
			case "else":
				if i+1 < bodyClose && toks[i+1].Is(guard.ScriptIdent, "if") {
					continue
				}
				i = skipConditionalBody(i + 1)
				continue
			}
		}
		if i+4 < bodyClose &&
			toks[i].Is(guard.ScriptIdent, evParam) &&
			toks[i+1].Is(guard.ScriptPunct, ".") &&
			toks[i+2].Is(guard.ScriptIdent, "preventDefault") &&
			toks[i+3].Is(guard.ScriptPunct, "(") &&
			toks[i+4].Is(guard.ScriptPunct, ")") {
			return true
		}
	}
	return false
}

type fgScriptTakeover struct {
	varName    string
	formID     string
	callsReady bool
}

// analyzePageScript scans a static/pages/*.js file for forms whose submit event it takes over
// unconditionally (event.preventDefault() at the listener's top level), matching each variable to
// its document.getElementById("...") id and whether markFormReady(<var>) is called.
func analyzePageScript(src string) []fgScriptTakeover {
	toks := guard.TokenizeScript(src)
	idByVar := map[string]string{}
	readyVars := map[string]bool{}

	for i := 0; i < len(toks); i++ {
		// const|let|var <name> = document.getElementById("<id>")
		if toks[i].Kind == guard.ScriptIdent && (toks[i].Text == "const" || toks[i].Text == "let" || toks[i].Text == "var") &&
			i+8 < len(toks) &&
			toks[i+1].Kind == guard.ScriptIdent &&
			toks[i+2].Is(guard.ScriptPunct, "=") &&
			toks[i+3].Is(guard.ScriptIdent, "document") &&
			toks[i+4].Is(guard.ScriptPunct, ".") &&
			toks[i+5].Is(guard.ScriptIdent, "getElementById") &&
			toks[i+6].Is(guard.ScriptPunct, "(") &&
			toks[i+7].Kind == guard.ScriptString &&
			toks[i+8].Is(guard.ScriptPunct, ")") {
			idByVar[toks[i+1].Text] = toks[i+7].Text
		}
		// markFormReady(<var>)
		if toks[i].Is(guard.ScriptIdent, "markFormReady") &&
			i+3 < len(toks) &&
			toks[i+1].Is(guard.ScriptPunct, "(") &&
			toks[i+2].Kind == guard.ScriptIdent &&
			toks[i+3].Is(guard.ScriptPunct, ")") {
			readyVars[toks[i+2].Text] = true
		}
	}

	var takeovers []fgScriptTakeover
	for i := 0; i+6 < len(toks); i++ {
		// <target>.addEventListener("submit", function (<ev>) { ... })
		// or <target>.addEventListener("submit", (<ev>) => { ... })
		if toks[i].Kind != guard.ScriptIdent ||
			!toks[i+1].Is(guard.ScriptPunct, ".") ||
			!toks[i+2].Is(guard.ScriptIdent, "addEventListener") ||
			!toks[i+3].Is(guard.ScriptPunct, "(") ||
			!toks[i+4].Is(guard.ScriptString, "submit") ||
			!toks[i+5].Is(guard.ScriptPunct, ",") {
			continue
		}
		target := toks[i].Text
		j := i + 6
		var evParam string
		bodyOpen := -1
		if j < len(toks) && toks[j].Is(guard.ScriptIdent, "function") && j+1 < len(toks) && toks[j+1].Is(guard.ScriptPunct, "(") {
			paramClose := fgMatchingBracket(toks, j+1)
			if paramClose >= 0 && paramClose+1 < len(toks) && toks[paramClose+1].Is(guard.ScriptPunct, "{") {
				if j+2 < paramClose && toks[j+2].Kind == guard.ScriptIdent {
					evParam = toks[j+2].Text
				}
				bodyOpen = paramClose + 1
			}
		} else if j < len(toks) && toks[j].Is(guard.ScriptPunct, "(") {
			paramClose := fgMatchingBracket(toks, j)
			if paramClose >= 0 && paramClose+2 < len(toks) &&
				toks[paramClose+1].Is(guard.ScriptPunct, "=>") &&
				toks[paramClose+2].Is(guard.ScriptPunct, "{") {
				if j+1 < paramClose && toks[j+1].Kind == guard.ScriptIdent {
					evParam = toks[j+1].Text
				}
				bodyOpen = paramClose + 2
			}
		}
		if bodyOpen < 0 {
			continue
		}
		bodyClose := fgMatchingBracket(toks, bodyOpen)
		if bodyClose < 0 {
			continue
		}
		if fgCallsUnconditionalPreventDefault(toks, bodyOpen, bodyClose, evParam) {
			takeovers = append(takeovers, fgScriptTakeover{
				varName:    target,
				formID:     idByVar[target],
				callsReady: readyVars[target],
			})
		}
	}
	return takeovers
}

func checkFormGuardScripts(static fs.FS, counts *formGuardCounts, add func(string, string)) map[string][]string {
	if b, err := fs.ReadFile(static, "static/form-guard.js"); err == nil {
		counts.hasGuard = true
		src := string(b)
		if m := fgHeldSelectorRe.FindStringSubmatch(src); m == nil {
			add("static/form-guard.js", "declares no heldSelector literal")
		} else {
			hasAsking, hasScriptSubmit := false, false
			for _, part := range strings.Split(m[1], ",") {
				sel := strings.TrimSpace(part)
				if strings.ContainsAny(sel, "#/") {
					add("static/form-guard.js", fmt.Sprintf("heldSelector %q names an id or path; decide from the form's own markup", sel))
				}
				switch sel {
				case fgAskingSelector:
					hasAsking = true
				case fgScriptSubmitSelector:
					hasScriptSubmit = true
				default:
					add("static/form-guard.js", fmt.Sprintf("heldSelector %q is held by the guard with no script taking it over", sel))
				}
			}
			if !hasAsking {
				add("static/form-guard.js", "heldSelector does not hold "+fgAskingSelector)
			}
			if !hasScriptSubmit {
				add("static/form-guard.js", "heldSelector does not hold "+fgScriptSubmitSelector)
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

	takeoversByScript := map[string][]string{}
	_ = fs.WalkDir(static, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasPrefix(p, "static/pages/") || !strings.HasSuffix(p, ".js") {
			return walkErr
		}
		b, readErr := fs.ReadFile(static, p)
		if readErr != nil {
			return readErr
		}
		takeovers := analyzePageScript(string(b))
		if len(takeovers) == 0 {
			return nil
		}
		counts.takeoverScripts++
		scriptURL := "/" + p
		for _, tk := range takeovers {
			if !tk.callsReady {
				add(p, fmt.Sprintf("takes over %s's submission without calling markFormReady(%s)", tk.varName, tk.varName))
			}
			if tk.formID == "" {
				add(p, fmt.Sprintf("takes over %s's submission without binding it by document.getElementById", tk.varName))
				continue
			}
			if !slices.Contains(takeoversByScript[scriptURL], tk.formID) {
				takeoversByScript[scriptURL] = append(takeoversByScript[scriptURL], tk.formID)
			}
		}
		return nil
	})
	return takeoversByScript
}

func findFormGuardFaults(templates fs.FS, static fs.FS) ([]formGuardFault, formGuardCounts, error) {
	var faults []formGuardFault
	var counts formGuardCounts
	add := func(p, why string) { faults = append(faults, formGuardFault{p, why}) }
	takeoversByScript := checkFormGuardScripts(static, &counts, add)

	layoutsBySlot := map[string]fgLayoutInfo{}
	partialForms := map[string][]fgFormTag{}
	partialScripts := map[string][]string{}
	type pageDoc struct {
		path, src string
		forms     []fgFormTag
		scripts   []string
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
			forms := parseFormTags(src)
			scripts := pageScriptsLoaded(src)
			for _, f := range forms {
				if f.isAsking {
					counts.asking++
				}
				if f.isScriptSubmit {
					counts.scriptSubmit++
				}
				if f.isAsking && f.isScriptSubmit {
					add(p, fmt.Sprintf("form #%s carries both %s and %s; setUpSaveConfirmations would release it before its page script runs", f.id, fgAskingSelector, fgScriptSubmitSelector))
				}
			}
			for _, m := range fgDefineBlockRe.FindAllStringSubmatch(src, -1) {
				partialForms[m[1]] = append(partialForms[m[1]], forms...)
				partialScripts[m[1]] = append(partialScripts[m[1]], scripts...)
			}
		default:
			counts.pages++
			forms := parseFormTags(src)
			scripts := pageScriptsLoaded(src)
			for _, f := range forms {
				if f.isAsking {
					counts.asking++
				}
				if f.isScriptSubmit {
					counts.scriptSubmit++
				}
				if f.isAsking && f.isScriptSubmit {
					add(p, fmt.Sprintf("form #%s carries both %s and %s; setUpSaveConfirmations would release it before its page script runs", f.id, fgAskingSelector, fgScriptSubmitSelector))
				}
			}
			pages = append(pages, pageDoc{p, src, forms, scripts})
		}
		return nil
	})
	if err != nil {
		return nil, counts, err
	}

	checkedGuard := map[string]bool{}
	checkedShell := map[string]bool{}
	for _, pg := range pages {
		allForms := append([]fgFormTag{}, pg.forms...)
		allScripts := append([]string{}, pg.scripts...)
		for _, m := range fgTemplateCallRe.FindAllStringSubmatch(pg.src, -1) {
			allForms = append(allForms, partialForms[m[1]]...)
			for _, s := range partialScripts[m[1]] {
				if !slices.Contains(allScripts, s) {
					allScripts = append(allScripts, s)
				}
			}
		}

		// Direction 1 (scripts -> templates): every form a loaded page script takes over must carry data-script-submit.
		takenOverIDs := map[string]string{}
		for _, s := range allScripts {
			for _, formID := range takeoversByScript[s] {
				takenOverIDs[formID] = s
				matched := false
				for _, f := range allForms {
					if f.id != formID {
						continue
					}
					matched = true
					if !f.isScriptSubmit {
						add(pg.path, fmt.Sprintf("form #%s is taken over by %s but lacks data-script-submit", formID, s))
					}
				}
				if !matched {
					add(pg.path, fmt.Sprintf("loads %s which takes over #%s, but draws no form with that id", s, formID))
				}
			}
		}

		// Direction 2 (templates -> scripts): every data-script-submit form must be taken over by a script this page loads.
		hasAsking, hasScriptSubmit := false, false
		for _, f := range allForms {
			if f.isAsking {
				hasAsking = true
			}
			if f.isScriptSubmit {
				hasScriptSubmit = true
				if f.id == "" {
					add(pg.path, "carries data-script-submit on a form with no id, so no page script can take it over")
				} else if takenOverIDs[f.id] == "" {
					add(pg.path, fmt.Sprintf("form #%s carries data-script-submit, but no script loaded by this page takes it over", f.id))
				}
			}
		}

		if !hasAsking && !hasScriptSubmit {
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
				add(pg.path, "draws a held form without a layout that loads form-guard.js")
				continue
			}
			layout = analyzeFormGuardLayout(pg.path, pg.src)
		}
		if !checkedGuard[layout.path] {
			checkedGuard[layout.path] = true
			if layout.guardFault != "" {
				add(layout.path, "draws a held form (e.g. "+pg.path+") but "+layout.guardFault)
			}
		}
		if hasAsking && !checkedShell[layout.path] {
			checkedShell[layout.path] = true
			if !layout.loadsUtils || !layout.loadsShell {
				add(layout.path, "draws a held form (e.g. "+pg.path+") without loading utils.js and shell.js to take it over")
			}
		}
	}
	return faults, counts, nil
}

// assertFormGuard is the reporting half of the form guard rule. A walk that reached no layout, no
// page, fewer asking or script-submit forms or takeover scripts than least, or lacked one of the
// served scripts is fatal.
func assertFormGuard(r guard.Reporter, leastAsking, leastScriptSubmit, leastTakeoverScripts int, templates fs.FS, static fs.FS) {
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
	if counts.scriptSubmit < leastScriptSubmit {
		r.Fatalf("reached %d data-script-submit forms, fewer than the %d served", counts.scriptSubmit, leastScriptSubmit)
	}
	if counts.takeoverScripts < leastTakeoverScripts {
		r.Fatalf("reached %d takeover page scripts, fewer than the %d served", counts.takeoverScripts, leastTakeoverScripts)
	}
	for _, f := range faults {
		r.Errorf("%s: %s", f.path, f.why)
	}
}

// TestFormGuard_EveryHeldFormIsTakenOver holds the served console layouts, templates and scripts to
// the early form guard rule in both directions for all 21 browser-posted asking forms and all 12
// data-script-submit forms across the seven takeover page scripts (#995).
func TestFormGuard_EveryHeldFormIsTakenOver(t *testing.T) {
	assertFormGuard(t, 21, 12, 7, templateFS, staticFS)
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
		// A page whose form's submission a page script takes over.
		"template/admin_list.html": &fstest.MapFile{Data: []byte(`{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`)},
		// A page in no_menu_layout with a form a script only sends by calling submit() (sign-out):
		// must stay unheld and must not demand form-guard.js on no_menu_layout.
		"template/logout_auto.html": &fstest.MapFile{Data: []byte(`{{define "head"}}
<script src="{{ asset "/static/form-post.js" }}" defer></script>
{{end}}
{{define "body"}}
<form method="post" action="/auth/logout" data-auto-submit></form>
{{end}}`)},
		// A page in menu_layout combining: a watched form (#emailTemplateForm), a form a script
		// only sends via submit() (#previewFrameForm), and a form a script takes over (#sendTestForm).
		// Only #sendTestForm is held.
		"template/email_editor.html": &fstest.MapFile{Data: []byte(`{{define "head"}}
<script src="{{ asset "/static/pages/email-editor.js" }}" defer></script>
<script src="{{ asset "/static/pages/email-preview.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="emailTemplateForm" method="post"></form>
<form id="sendTestForm" method="post" data-script-submit></form>
<form id="previewFrameForm" method="post" target="previewFrame"></form>
{{end}}`)},
		// A page whose script only gates submit while an upload is pending (conditional preventDefault):
		// must stay unheld.
		"template/brand_editor.html": &fstest.MapFile{Data: []byte(`{{define "head"}}
<script src="{{ asset "/static/pages/brand-assets.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="brandForm" method="post"></form>
{{end}}`)},
	}
	static := fstest.MapFS{
		"static/form-guard.js": &fstest.MapFile{Data: []byte(`const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog], form[data-script-submit]";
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
		"static/form-post.js": &fstest.MapFile{Data: []byte(`
document.querySelectorAll("form[data-auto-submit]").forEach(function (form) {
  form.submit();
});`)},
		"static/pages/list.js": &fstest.MapFile{Data: []byte(`
const listForm = document.getElementById("listForm");
listForm.addEventListener("submit", function (event) {
  event.preventDefault();
  save();
});
if (typeof markFormReady === "function") {
  markFormReady(listForm);
}`)},
		"static/pages/email-editor.js": &fstest.MapFile{Data: []byte(`
document.addEventListener("submit", function (event) {
  if (!event.defaultPrevented) { leaving = true; }
});`)},
		"static/pages/email-preview.js": &fstest.MapFile{Data: []byte(`
const frameForm = document.getElementById("previewFrameForm");
frameForm.submit();
const sendForm = document.getElementById("sendTestForm");
sendForm.addEventListener("submit", function (event) {
  event.preventDefault();
  send();
});
if (typeof markFormReady === "function") {
  markFormReady(sendForm);
}`)},
		"static/pages/brand-assets.js": &fstest.MapFile{Data: []byte(`
const form = document.getElementById("brandForm");
form.addEventListener("submit", function (event) {
  if (pending > 0) {
    event.preventDefault();
  }
});`)},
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
// and via a partial), script-submitted forms, and unheld forms (sent by submit(), watched, or
// conditionally gated), confirming the rule passes and does not demand a guard on unheld forms.
func TestFormGuard_PassesOnACleanTree(t *testing.T) {
	templates, static := formGuardFixture(nil)
	report := guard.Run(func(r guard.Reporter) {
		assertFormGuard(r, 2, 2, 2, templates, static)
	})
	assert.False(t, report.Failed(), report.Text())
}

// TestFormGuard_FailsOnAFault drives the rule over broken fixture trees for every direction:
// layout script order/attributes, markup-based guard selector, takeover wiring for both asking and
// script-submitted forms, unheld forms mistakenly marked held, and a held form on a layout without
// the guard or takeover script.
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
  const heldSelector = "form[method=post][data-confirm-dialog], form[data-script-submit], #formClientSettings";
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
  const heldSelector = "form[method=post][data-confirm-dialog], form[data-script-submit], form[data-orphan]";
  document.addEventListener("submit", function (event) {
    event.preventDefault(); event.stopImmediatePropagation();
  }, true);
  return function markFormReady(form) { ready.add(form); };
})();`,
			},
			want: "held by the guard with no script taking it over",
		},
		{
			name: "guard drops data-script-submit from heldSelector",
			overrides: map[string]string{
				"static/form-guard.js": `const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog]";
  document.addEventListener("submit", function (event) {
    event.preventDefault(); event.stopImmediatePropagation();
  }, true);
  return function markFormReady(form) { ready.add(form); };
})();`,
			},
			want: "heldSelector does not hold " + fgScriptSubmitSelector,
		},
		{
			name: "guard listener is not capturing",
			overrides: map[string]string{
				"static/form-guard.js": `const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog], form[data-script-submit]";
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
		{
			name: "page script takes over a form without calling markFormReady",
			overrides: map[string]string{
				"static/pages/list.js": `
const listForm = document.getElementById("listForm");
listForm.addEventListener("submit", function (event) {
  event.preventDefault();
  save();
});`,
			},
			want: "without calling markFormReady(listForm)",
		},
		{
			name: "form taken over by page script lacks data-script-submit",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate></form>
{{end}}`,
			},
			want: "form #listForm is taken over by /static/pages/list.js but lacks data-script-submit",
		},
		{
			name: "data-script-submit form has no loaded page script taking it over",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "preview frame form (only sent by submit()) mistakenly marked data-script-submit",
			overrides: map[string]string{
				"template/email_editor.html": `{{define "head"}}
<script src="{{ asset "/static/pages/email-editor.js" }}" defer></script>
<script src="{{ asset "/static/pages/email-preview.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="emailTemplateForm" method="post"></form>
<form id="sendTestForm" method="post" data-script-submit></form>
<form id="previewFrameForm" method="post" target="previewFrame" data-script-submit></form>
{{end}}`,
			},
			want: "form #previewFrameForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "watched form mistakenly marked data-script-submit",
			overrides: map[string]string{
				"template/email_editor.html": `{{define "head"}}
<script src="{{ asset "/static/pages/email-editor.js" }}" defer></script>
<script src="{{ asset "/static/pages/email-preview.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="emailTemplateForm" method="post" data-script-submit></form>
<form id="sendTestForm" method="post" data-script-submit></form>
<form id="previewFrameForm" method="post" target="previewFrame"></form>
{{end}}`,
			},
			want: "form #emailTemplateForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "auto-submit sign-out form mistakenly marked data-script-submit",
			overrides: map[string]string{
				"template/logout_auto.html": `{{define "head"}}
<script src="{{ asset "/static/form-post.js" }}" defer></script>
{{end}}
{{define "body"}}
<form id="logoutForm" method="post" action="/auth/logout" data-auto-submit data-script-submit></form>
{{end}}`,
			},
			want: "form #logoutForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "form carries both asking selector and data-script-submit",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" method="post" data-confirm-dialog="confirmSave" data-script-submit></form>
{{end}}`,
			},
			want: "setUpSaveConfirmations would release it before its page script runs",
		},
		{
			name: "data-script-submit form on a layout without form-guard.js",
			overrides: map[string]string{
				"template/logout_auto.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "body"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "does not load /static/form-guard.js in <head>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			templates, static := formGuardFixture(tc.overrides)
			report := guard.Run(func(r guard.Reporter) {
				assertFormGuard(r, 2, 1, 2, templates, static)
			})
			assert.False(t, report.Stopped, report.Text())
			require.NotEmpty(t, report.Errors, "expected a finding for %s", tc.name)
			assert.Contains(t, report.Text(), tc.want)
		})
	}
}

// TestFormGuard_AWalkThatReachesNothingIsFatal pins the fatal boundaries: unreadable or empty
// trees, missing scripts, and fewer asking forms, script-submit forms, or takeover page scripts
// than expected.
func TestFormGuard_AWalkThatReachesNothingIsFatal(t *testing.T) {
	okTemplates, okStatic := formGuardFixture(nil)
	noGuardTemplates, noGuardStatic := formGuardFixture(map[string]string{"static/form-guard.js": ""})

	for name, tc := range map[string]struct {
		templates           fs.FS
		static              fs.FS
		leastAsking         int
		leastScriptSubmit   int
		leastTakeoverScript int
	}{
		"unreadable templates":            {unreadableFS{}, okStatic, 1, 1, 1},
		"empty templates":                 {fstest.MapFS{}, okStatic, 1, 1, 1},
		"missing form-guard.js":           {noGuardTemplates, noGuardStatic, 1, 1, 1},
		"fewer asking forms found":        {okTemplates, okStatic, 99, 1, 1},
		"fewer script-submit forms found": {okTemplates, okStatic, 1, 99, 1},
		"fewer takeover scripts found":    {okTemplates, okStatic, 1, 1, 99},
	} {
		t.Run(name, func(t *testing.T) {
			report := guard.Run(func(r guard.Reporter) {
				assertFormGuard(r, tc.leastAsking, tc.leastScriptSubmit, tc.leastTakeoverScript, tc.templates, tc.static)
			})
			assert.True(t, report.Stopped, report.Text())
		})
	}
}
