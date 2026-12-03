//go:build !race

package web

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"text/template/parse"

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

type fgCond struct {
	expr string
	want bool
}

func fgCondsImply(have, need []fgCond) bool {
	for _, n := range need {
		if !slices.Contains(have, n) {
			return false
		}
	}
	return true
}

func fgCondsCompatible(a, b []fgCond) bool {
	for _, ca := range a {
		for _, cb := range b {
			if ca.expr == cb.expr && ca.want != cb.want {
				return false
			}
		}
	}
	return true
}

func fgParseIfCond(pipe *parse.PipeNode, dotRebound bool, nextID *int) fgCond {
	if pipe != nil && len(pipe.Decl) == 0 && len(pipe.Cmds) == 1 {
		args := pipe.Cmds[0].Args
		var isPath func(n parse.Node) bool
		isPath = func(n parse.Node) bool {
			switch n := n.(type) {
			case *parse.FieldNode:
				return !dotRebound
			case *parse.VariableNode:
				return len(n.Ident) > 0 && n.Ident[0] == "$"
			case *parse.ChainNode:
				return isPath(n.Node)
			}
			return false
		}
		if len(args) == 1 && isPath(args[0]) {
			return fgCond{expr: args[0].String(), want: true}
		}
		if len(args) == 2 {
			if id, ok := args[0].(*parse.IdentifierNode); ok && id.Ident == "not" && isPath(args[1]) {
				return fgCond{expr: args[1].String(), want: false}
			}
		}
	}
	*nextID++
	return fgCond{expr: fmt.Sprintf("#%d", *nextID), want: true}
}

func fgParseAssetAction(pipe *parse.PipeNode) (string, bool) {
	if pipe == nil || len(pipe.Decl) != 0 || len(pipe.Cmds) != 1 {
		return "", false
	}
	args := pipe.Cmds[0].Args
	if len(args) != 2 {
		return "", false
	}
	id, ok1 := args[0].(*parse.IdentifierNode)
	str, ok2 := args[1].(*parse.StringNode)
	if !ok1 || !ok2 || id.Ident != "asset" {
		return "", false
	}
	return str.Text, true
}

type fgAttr struct {
	name        string
	value       string
	hasAction   bool
	assetPath   string
	conditional bool
}

type fgFormTag struct {
	id                    string
	idUnsupported         bool
	isPost                bool
	postUnsupported       bool
	hasConfirmDialog      bool
	hasScriptSubmit       bool
	scriptSubmitCond      bool
	unsupportedAttrAction bool
	conds                 []fgCond
}

func (f fgFormTag) isAsking() bool { return f.isPost && f.hasConfirmDialog }

type fgScriptTag struct {
	src            string
	isJSON         bool
	isDeferOrAsync bool
	srcUnsupported bool
	inHead         bool
	afterHeadSlot  bool
	conds          []fgCond
}

type fgTemplateCall struct {
	name  string
	conds []fgCond
}

type fgParsedTree struct {
	forms      []fgFormTag
	scripts    []fgScriptTag
	calls      []fgTemplateCall
	seenHead   bool
	seenHTML   bool
	parseFault []string
}

type fgTagMode uint8

const (
	fgModeTagName fgTagMode = iota
	fgModeSpace
	fgModeAttrName
	fgModeAfterAttrName
	fgModeBeforeVal
	fgModeValQuoted
	fgModeValUnquoted
)

// fgTemplateWalker walks executable Go template AST nodes (comments omitted by parse.Tree.Parse)
// and extracts <form>, <script>, <head>, <html> tags and {{ template }} calls with their branch
// conditions. HTML comments and <script> element bodies are skipped.
type fgTemplateWalker struct {
	out          fgParsedTree
	nextCondID   *int
	dotDepth     int
	inHead       bool
	seenHeadSlot bool
	inComment    bool
	inScriptBody bool

	inTag            bool
	tagNameBuf       strings.Builder
	tagName          string
	tagCondDepth     int
	tagConds         []fgCond
	tagAttrs         []fgAttr
	tagHasBareAction bool
	mode             fgTagMode

	attrName   strings.Builder
	attrCond   bool
	valQuote   byte
	valBuf     strings.Builder
	valActions int
	valAsset   string
	valHasText bool
}

func (w *fgTemplateWalker) walkList(list *parse.ListNode, conds []fgCond) {
	if list == nil {
		return
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.TextNode:
			w.feedText(string(n.Text), conds)
		case *parse.ActionNode:
			if w.inComment || w.inScriptBody || !w.inTag {
				continue
			}
			if n.Pipe != nil && len(n.Pipe.Decl) > 0 {
				continue
			}
			w.feedActionInTag(n.Pipe)
		case *parse.TemplateNode:
			if w.inComment || w.inScriptBody {
				continue
			}
			if w.inTag {
				w.feedActionInTag(nil)
				continue
			}
			w.out.calls = append(w.out.calls, fgTemplateCall{name: n.Name, conds: slices.Clone(conds)})
			if w.inHead && n.Name == "head" {
				w.seenHeadSlot = true
			}
		case *parse.IfNode:
			w.walkBranch(n.BranchNode, fgParseIfCond(n.Pipe, w.dotDepth > 0, w.nextCondID), conds, false)
		case *parse.WithNode:
			*w.nextCondID++
			w.walkBranch(n.BranchNode, fgCond{expr: fmt.Sprintf("#%d", *w.nextCondID), want: true}, conds, true)
		case *parse.RangeNode:
			*w.nextCondID++
			w.walkBranch(n.BranchNode, fgCond{expr: fmt.Sprintf("#%d", *w.nextCondID), want: true}, conds, true)
		}
	}
}

func (w *fgTemplateWalker) walkBranch(b parse.BranchNode, c fgCond, conds []fgCond, rebindDot bool) {
	if w.inComment || w.inScriptBody {
		return
	}
	if w.inTag {
		if w.mode == fgModeValQuoted || w.mode == fgModeValUnquoted {
			w.valActions++
			w.valAsset = ""
			w.walkList(b.List, conds)
			w.walkList(b.ElseList, conds)
			return
		}
		w.finishPendingAttr()
		w.tagCondDepth++
		w.walkList(b.List, conds)
		w.finishPendingAttr()
		w.walkList(b.ElseList, conds)
		w.finishPendingAttr()
		w.tagCondDepth--
		return
	}
	thenConds := append(slices.Clone(conds), c)
	if rebindDot {
		w.dotDepth++
	}
	w.walkList(b.List, thenConds)
	if rebindDot {
		w.dotDepth--
	}
	if w.inTag {
		w.out.parseFault = append(w.out.parseFault, "template branch leaves an HTML start tag open; keep start tags whole")
		w.inTag = false
	}
	if b.ElseList != nil {
		elseConds := append(slices.Clone(conds), fgCond{expr: c.expr, want: !c.want})
		w.walkList(b.ElseList, elseConds)
		if w.inTag {
			w.out.parseFault = append(w.out.parseFault, "template else branch leaves an HTML start tag open; keep start tags whole")
			w.inTag = false
		}
	}
}

func (w *fgTemplateWalker) feedActionInTag(pipe *parse.PipeNode) {
	switch w.mode {
	case fgModeValQuoted, fgModeValUnquoted:
		w.valActions++
		if pipe != nil && w.valActions == 1 && !w.valHasText {
			if p, ok := fgParseAssetAction(pipe); ok {
				w.valAsset = p
			}
		} else {
			w.valAsset = ""
		}
	case fgModeBeforeVal:
		w.mode = fgModeValUnquoted
		w.valBuf.Reset()
		w.valActions = 1
		w.valAsset = ""
		w.valHasText = false
		if pipe != nil {
			if p, ok := fgParseAssetAction(pipe); ok {
				w.valAsset = p
			}
		}
	default:
		w.finishPendingAttr()
		w.tagHasBareAction = true
	}
}

func fgIsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'
}

func fgIsAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func (w *fgTemplateWalker) feedText(s string, conds []fgCond) {
	for i := 0; i < len(s); {
		if w.inComment {
			if k := strings.Index(s[i:], "-->"); k >= 0 {
				i += k + 3
				w.inComment = false
				continue
			}
			return
		}
		if w.inScriptBody {
			if k := strings.Index(strings.ToLower(s[i:]), "</script"); k >= 0 {
				end := strings.IndexByte(s[i+k:], '>')
				if end < 0 {
					return
				}
				i += k + end + 1
				w.inScriptBody = false
				continue
			}
			return
		}
		if !w.inTag {
			if strings.HasPrefix(s[i:], "<!--") {
				w.inComment = true
				i += 4
				continue
			}
			if s[i] == '<' && i+1 < len(s) && (fgIsAlpha(s[i+1]) || (s[i+1] == '/' && i+2 < len(s) && fgIsAlpha(s[i+2]))) {
				w.inTag = true
				w.tagNameBuf.Reset()
				w.tagName = ""
				w.tagCondDepth = 0
				w.tagConds = slices.Clone(conds)
				w.tagAttrs = nil
				w.tagHasBareAction = false
				w.mode = fgModeTagName
				i++
				continue
			}
			i++
			continue
		}

		c := s[i]
		switch w.mode {
		case fgModeTagName:
			switch {
			case c == '/' && w.tagNameBuf.Len() == 0:
				w.tagNameBuf.WriteByte(c)
			case fgIsSpace(c) || c == '>' || c == '/':
				w.tagName = strings.ToLower(w.tagNameBuf.String())
				if c == '>' {
					w.emitTag()
				} else {
					w.mode = fgModeSpace
				}
			default:
				w.tagNameBuf.WriteByte(c)
			}
			i++
		case fgModeSpace:
			switch {
			case fgIsSpace(c) || c == '/':
				i++
			case c == '>':
				w.emitTag()
				i++
			default:
				w.attrName.Reset()
				w.attrName.WriteByte(c)
				w.attrCond = w.tagCondDepth > 0
				w.mode = fgModeAttrName
				i++
			}
		case fgModeAttrName:
			switch {
			case fgIsSpace(c):
				w.mode = fgModeAfterAttrName
			case c == '=':
				w.mode = fgModeBeforeVal
			case c == '>':
				w.pushBoolAttr()
				w.emitTag()
			case c == '/':
				w.pushBoolAttr()
				w.mode = fgModeSpace
			default:
				w.attrName.WriteByte(c)
			}
			i++
		case fgModeAfterAttrName:
			switch {
			case fgIsSpace(c):
				i++
			case c == '=':
				w.mode = fgModeBeforeVal
				i++
			case c == '>':
				w.pushBoolAttr()
				w.emitTag()
				i++
			default:
				w.pushBoolAttr()
				w.mode = fgModeSpace
			}
		case fgModeBeforeVal:
			switch {
			case fgIsSpace(c):
				i++
			case c == '"' || c == '\'':
				w.valQuote = c
				w.valBuf.Reset()
				w.valActions = 0
				w.valAsset = ""
				w.valHasText = false
				w.mode = fgModeValQuoted
				i++
			case c == '>':
				w.pushBoolAttr()
				w.emitTag()
				i++
			default:
				w.valBuf.Reset()
				w.valBuf.WriteByte(c)
				w.valActions = 0
				w.valAsset = ""
				w.valHasText = true
				w.mode = fgModeValUnquoted
				i++
			}
		case fgModeValQuoted:
			if c == w.valQuote {
				w.pushValAttr()
				w.mode = fgModeSpace
			} else {
				w.valBuf.WriteByte(c)
				w.valHasText = true
				w.valAsset = ""
			}
			i++
		case fgModeValUnquoted:
			switch {
			case fgIsSpace(c):
				w.pushValAttr()
				w.mode = fgModeSpace
			case c == '>':
				w.pushValAttr()
				w.emitTag()
			default:
				w.valBuf.WriteByte(c)
				w.valHasText = true
				w.valAsset = ""
			}
			i++
		}
	}
}

func (w *fgTemplateWalker) finishPendingAttr() {
	switch w.mode {
	case fgModeAttrName, fgModeAfterAttrName, fgModeBeforeVal:
		w.pushBoolAttr()
		w.mode = fgModeSpace
	case fgModeValUnquoted:
		w.pushValAttr()
		w.mode = fgModeSpace
	}
}

func (w *fgTemplateWalker) pushBoolAttr() {
	name := strings.ToLower(w.attrName.String())
	if name == "" {
		return
	}
	w.tagAttrs = append(w.tagAttrs, fgAttr{name: name, conditional: w.attrCond})
	w.attrName.Reset()
}

func (w *fgTemplateWalker) pushValAttr() {
	name := strings.ToLower(w.attrName.String())
	if name == "" {
		return
	}
	asset := ""
	if w.valActions == 1 && !w.valHasText {
		asset = w.valAsset
	}
	w.tagAttrs = append(w.tagAttrs, fgAttr{
		name:        name,
		value:       w.valBuf.String(),
		hasAction:   w.valActions > 0,
		assetPath:   asset,
		conditional: w.attrCond,
	})
	w.attrName.Reset()
}

func (w *fgTemplateWalker) emitTag() {
	w.inTag = false
	switch w.tagName {
	case "html":
		w.out.seenHTML = true
	case "head":
		w.inHead = true
		w.out.seenHead = true
	case "/head":
		w.inHead = false
	case "script":
		st := fgScriptTag{
			inHead:        w.inHead,
			afterHeadSlot: w.seenHeadSlot,
			conds:         w.tagConds,
		}
		var hasSrc bool
		for _, a := range w.tagAttrs {
			switch a.name {
			case "type":
				if !a.conditional && !a.hasAction && strings.EqualFold(strings.TrimSpace(a.value), "application/json") {
					st.isJSON = true
				}
			case "defer", "async":
				st.isDeferOrAsync = true
			case "src":
				hasSrc = true
				switch {
				case a.conditional:
					st.srcUnsupported = true
				case !a.hasAction:
					st.src = a.value
				case a.assetPath != "":
					st.src = a.assetPath
				default:
					st.srcUnsupported = true
				}
			}
		}
		if !st.isJSON && (w.tagHasBareAction || !hasSrc) {
			st.srcUnsupported = true
		}
		w.out.scripts = append(w.out.scripts, st)
		w.inScriptBody = true
	case "form":
		f := fgFormTag{
			unsupportedAttrAction: w.tagHasBareAction,
			conds:                 w.tagConds,
		}
		for _, a := range w.tagAttrs {
			switch a.name {
			case "id":
				if a.conditional || a.hasAction {
					f.idUnsupported = true
				} else {
					f.id = a.value
				}
			case "method":
				if a.conditional || a.hasAction {
					f.postUnsupported = true
				} else if strings.EqualFold(strings.TrimSpace(a.value), "post") {
					f.isPost = true
				}
			case "data-confirm-dialog":
				f.hasConfirmDialog = true
			case "data-script-submit":
				f.hasScriptSubmit = true
				if a.conditional {
					f.scriptSubmitCond = true
				}
			}
		}
		w.out.forms = append(w.out.forms, f)
	}
}

func parseTemplateTrees(filePath, src string) (map[string]*parse.Tree, error) {
	tree := parse.New(filePath)
	tree.Mode = parse.SkipFuncCheck
	trees := map[string]*parse.Tree{}
	if _, err := tree.Parse(src, "", "", trees); err != nil {
		return nil, err
	}
	return trees, nil
}

func walkTemplateTree(tree *parse.Tree, nextCondID *int) fgParsedTree {
	if tree == nil || tree.Root == nil {
		return fgParsedTree{}
	}
	if nextCondID == nil {
		var local int
		nextCondID = &local
	}
	w := fgTemplateWalker{nextCondID: nextCondID}
	w.walkList(tree.Root, nil)
	if w.inTag {
		w.out.parseFault = append(w.out.parseFault, "unclosed HTML start tag in template")
	}
	return w.out
}

var (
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

func analyzeFormGuardLayout(filePath string, parsed fgParsedTree) fgLayoutInfo {
	info := fgLayoutInfo{path: filePath}
	for _, c := range parsed.calls {
		if c.name == "page" || c.name == "body" {
			info.slot = c.name
			break
		}
	}
	for _, s := range parsed.scripts {
		if s.isJSON || s.srcUnsupported {
			continue
		}
		if len(s.conds) == 0 {
			if s.src == "/static/utils.js" {
				info.loadsUtils = true
			}
			if s.src == "/static/shell.js" {
				info.loadsShell = true
			}
		}
	}
	if !parsed.seenHead {
		info.guardFault = "has no <head> loading /static/form-guard.js"
		return info
	}
	firstExecIdx, guardIdx := -1, -1
	var guardScript fgScriptTag
	for i, s := range parsed.scripts {
		if !s.inHead || s.isJSON {
			continue
		}
		if firstExecIdx < 0 {
			firstExecIdx = i
		}
		if s.src == "/static/form-guard.js" {
			guardIdx, guardScript = i, s
			break
		}
	}
	switch {
	case guardIdx < 0:
		info.guardFault = "does not load /static/form-guard.js in <head>"
	case len(guardScript.conds) > 0:
		info.guardFault = "/static/form-guard.js must be loaded unconditionally in <head>"
	case guardIdx != firstExecIdx:
		info.guardFault = "/static/form-guard.js is not the first executable script in <head>"
	case guardScript.afterHeadSlot:
		info.guardFault = `/static/form-guard.js comes after {{ template "head" }}`
	case guardScript.isDeferOrAsync:
		info.guardFault = "/static/form-guard.js must carry neither defer nor async"
	}
	return info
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
// its document.getElementById("...") id and whether markFormReady(<var>) is called. Any submit
// listener whose target or callback shape cannot be read (such as a named function reference or
// an onsubmit handler) is reported with the supported spelling.
func analyzePageScript(src string) ([]fgScriptTakeover, []string) {
	toks := guard.TokenizeScript(src)
	idByVar := map[string]string{}
	readyVars := map[string]bool{}
	var faults []string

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
		if toks[i].Is(guard.ScriptPunct, ".") && i+1 < len(toks) && toks[i+1].Is(guard.ScriptIdent, "onsubmit") {
			faults = append(faults, fmt.Sprintf(`line %d: unsupported onsubmit handler; use <form>.addEventListener("submit", function (event) { ... })`, toks[i+1].Line))
		}
	}

	var takeovers []fgScriptTakeover
	for i := 0; i+2 < len(toks); i++ {
		if !toks[i].Is(guard.ScriptIdent, "addEventListener") ||
			!toks[i+1].Is(guard.ScriptPunct, "(") ||
			(!toks[i+2].Is(guard.ScriptString, "submit") && !toks[i+2].Is(guard.ScriptTemplate, "submit")) {
			continue
		}
		if i < 2 || !toks[i-1].Is(guard.ScriptPunct, ".") || toks[i-2].Kind != guard.ScriptIdent ||
			(i >= 3 && toks[i-3].Is(guard.ScriptPunct, ".")) {
			faults = append(faults, fmt.Sprintf(`line %d: unsupported submit listener target; bind the form with const <var> = document.getElementById("<id>") and call <var>.addEventListener("submit", function (event) { ... })`, toks[i].Line))
			continue
		}
		target := toks[i-2].Text
		if i+4 >= len(toks) || !toks[i+3].Is(guard.ScriptPunct, ",") {
			faults = append(faults, fmt.Sprintf(`line %d: unsupported submit listener callback on %s; pass an inline function (event) { ... } or (event) => { ... } callback`, toks[i].Line, target))
			continue
		}
		j := i + 4
		var evParam string
		bodyOpen := -1
		if toks[j].Is(guard.ScriptIdent, "function") && j+1 < len(toks) && toks[j+1].Is(guard.ScriptPunct, "(") {
			paramClose := fgMatchingBracket(toks, j+1)
			if paramClose >= 0 && paramClose+1 < len(toks) && toks[paramClose+1].Is(guard.ScriptPunct, "{") {
				switch paramClose - (j + 2) {
				case 0:
					bodyOpen = paramClose + 1
				case 1:
					if toks[j+2].Kind == guard.ScriptIdent {
						evParam = toks[j+2].Text
						bodyOpen = paramClose + 1
					}
				}
			}
		} else if toks[j].Is(guard.ScriptPunct, "(") {
			paramClose := fgMatchingBracket(toks, j)
			if paramClose >= 0 && paramClose+2 < len(toks) &&
				toks[paramClose+1].Is(guard.ScriptPunct, "=>") &&
				toks[paramClose+2].Is(guard.ScriptPunct, "{") {
				switch paramClose - (j + 1) {
				case 0:
					bodyOpen = paramClose + 2
				case 1:
					if toks[j+1].Kind == guard.ScriptIdent {
						evParam = toks[j+1].Text
						bodyOpen = paramClose + 2
					}
				}
			}
		}
		if bodyOpen < 0 {
			faults = append(faults, fmt.Sprintf(`line %d: unsupported submit listener callback on %s; pass an inline function (event) { ... } or (event) => { ... } callback`, toks[i].Line, target))
			continue
		}
		bodyClose := fgMatchingBracket(toks, bodyOpen)
		if bodyClose < 0 {
			faults = append(faults, fmt.Sprintf(`line %d: unclosed submit listener callback on %s`, toks[i].Line, target))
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
	return takeovers, faults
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
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(p, ".js") || strings.HasPrefix(p, "static/vendor/") {
			return walkErr
		}
		if p == "static/form-guard.js" || p == "static/utils.js" {
			return nil
		}
		b, readErr := fs.ReadFile(static, p)
		if readErr != nil {
			return readErr
		}
		takeovers, scriptFaults := analyzePageScript(string(b))
		if !strings.HasPrefix(p, "static/pages/") {
			if len(takeovers) > 0 || len(scriptFaults) > 0 {
				add(p, `registers a submit listener outside static/pages/; place page submit handlers under static/pages/*.js`)
			}
			return nil
		}
		for _, sf := range scriptFaults {
			add(p, sf)
		}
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

func fgFormLabel(f fgFormTag) string {
	if f.id != "" {
		return "form #" + f.id
	}
	return "form"
}

func fgCheckFormMarkup(filePath string, forms []fgFormTag, counts *formGuardCounts, add func(string, string)) {
	for _, f := range forms {
		if f.isAsking() {
			counts.asking++
		}
		if f.hasScriptSubmit {
			counts.scriptSubmit++
		}
		if f.isAsking() && f.hasScriptSubmit {
			add(filePath, fmt.Sprintf("%s carries both %s and %s; setUpSaveConfirmations would release it before its page script runs", fgFormLabel(f), fgAskingSelector, fgScriptSubmitSelector))
		}
		if f.scriptSubmitCond {
			add(filePath, fmt.Sprintf("%s places data-script-submit inside a template branch; write data-script-submit unconditionally on the <form> start tag", fgFormLabel(f)))
		}
		if f.unsupportedAttrAction {
			add(filePath, fmt.Sprintf("%s uses a template action in attribute position; write form attributes literally on the <form> start tag", fgFormLabel(f)))
		}
		if f.idUnsupported {
			add(filePath, `form places id inside a template branch or dynamic action; write id="<id>" literally on the <form> start tag`)
		}
		if f.postUnsupported {
			add(filePath, `form places method inside a template branch or dynamic action; write method="post" literally on the <form> start tag`)
		}
	}
}

func fgCheckScriptMarkup(filePath string, scripts []fgScriptTag, add func(string, string)) {
	for _, s := range scripts {
		if s.srcUnsupported {
			add(filePath, `script tag uses an unsupported src expression; write <script src="{{ asset "/static/..." }}" defer></script>`)
		}
	}
}

func findFormGuardFaults(templates fs.FS, static fs.FS) ([]formGuardFault, formGuardCounts, error) {
	var faults []formGuardFault
	var counts formGuardCounts
	add := func(p, why string) { faults = append(faults, formGuardFault{p, why}) }
	takeoversByScript := checkFormGuardScripts(static, &counts, add)

	layoutsBySlot := map[string]fgLayoutInfo{}
	partials := map[string]fgParsedTree{}
	type pageDoc struct {
		path    string
		defines []string
		parsed  fgParsedTree
	}
	var pages []pageDoc
	var nextCondID int
	err := fs.WalkDir(templates, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return walkErr
		}
		b, readErr := fs.ReadFile(templates, p)
		if readErr != nil {
			return readErr
		}
		trees, parseErr := parseTemplateTrees(p, string(b))
		if parseErr != nil {
			add(p, "does not parse as a Go template: "+parseErr.Error())
			return nil
		}
		names := make([]string, 0, len(trees))
		for name := range trees {
			names = append(names, name)
		}
		sort.Strings(names)

		dir := path.Dir(p)
		switch {
		case strings.HasSuffix(dir, "/layouts") || dir == "layouts":
			counts.layouts++
			parsed := walkTemplateTree(trees[p], &nextCondID)
			for _, pf := range parsed.parseFault {
				add(p, pf)
			}
			fgCheckScriptMarkup(p, parsed.scripts, add)
			if info := analyzeFormGuardLayout(p, parsed); info.slot != "" {
				layoutsBySlot[info.slot] = info
			}
		case strings.HasSuffix(dir, "/partials") || dir == "partials":
			for _, name := range names {
				if name == p && parse.IsEmptyTree(trees[name].Root) {
					continue
				}
				parsed := walkTemplateTree(trees[name], &nextCondID)
				for _, pf := range parsed.parseFault {
					add(p, pf)
				}
				fgCheckFormMarkup(p, parsed.forms, &counts, add)
				fgCheckScriptMarkup(p, parsed.scripts, add)
				if name != p {
					partials[name] = parsed
				}
			}
		default:
			counts.pages++
			var merged fgParsedTree
			var defines []string
			for _, name := range names {
				if name != p {
					defines = append(defines, name)
				} else if parse.IsEmptyTree(trees[name].Root) {
					continue
				}
				parsed := walkTemplateTree(trees[name], &nextCondID)
				for _, pf := range parsed.parseFault {
					add(p, pf)
				}
				merged.forms = append(merged.forms, parsed.forms...)
				merged.scripts = append(merged.scripts, parsed.scripts...)
				merged.calls = append(merged.calls, parsed.calls...)
				merged.seenHead = merged.seenHead || parsed.seenHead
				merged.seenHTML = merged.seenHTML || parsed.seenHTML
			}
			fgCheckFormMarkup(p, merged.forms, &counts, add)
			fgCheckScriptMarkup(p, merged.scripts, add)
			pages = append(pages, pageDoc{path: p, defines: defines, parsed: merged})
		}
		return nil
	})
	if err != nil {
		return nil, counts, err
	}

	checkedGuard := map[string]bool{}
	checkedShell := map[string]bool{}
	for _, pg := range pages {
		allForms := slices.Clone(pg.parsed.forms)
		allScripts := slices.Clone(pg.parsed.scripts)
		visited := map[string]bool{}
		var expandCalls func(calls []fgTemplateCall, outer []fgCond)
		expandCalls = func(calls []fgTemplateCall, outer []fgCond) {
			for _, call := range calls {
				part, ok := partials[call.name]
				if !ok || visited[call.name] {
					continue
				}
				visited[call.name] = true
				prefix := append(slices.Clone(outer), call.conds...)
				remap := map[string]string{}
				remapConds := func(cs []fgCond) []fgCond {
					out := make([]fgCond, len(cs))
					for i, c := range cs {
						if strings.HasPrefix(c.expr, "#") {
							mapped, ok := remap[c.expr]
							if !ok {
								nextCondID++
								mapped = fmt.Sprintf("#%d", nextCondID)
								remap[c.expr] = mapped
							}
							c.expr = mapped
						}
						out[i] = c
					}
					return out
				}
				for _, f := range part.forms {
					f.conds = append(slices.Clone(prefix), remapConds(f.conds)...)
					allForms = append(allForms, f)
				}
				for _, s := range part.scripts {
					s.conds = append(slices.Clone(prefix), remapConds(s.conds)...)
					allScripts = append(allScripts, s)
				}
				subCalls := make([]fgTemplateCall, len(part.calls))
				for i, sc := range part.calls {
					sc.conds = remapConds(sc.conds)
					subCalls[i] = sc
				}
				expandCalls(subCalls, prefix)
				delete(visited, call.name)
			}
		}
		expandCalls(pg.parsed.calls, nil)

		var pageScripts []fgScriptTag
		for _, s := range allScripts {
			if !s.isJSON && !s.srcUnsupported && strings.HasPrefix(s.src, "/static/pages/") && strings.HasSuffix(s.src, ".js") {
				pageScripts = append(pageScripts, s)
			}
		}

		// Direction 1 (scripts -> templates): every form a loaded page script takes over must carry
		// data-script-submit on every branch where the script applies.
		for _, s := range pageScripts {
			for _, formID := range takeoversByScript[s.src] {
				matched := false
				for _, f := range allForms {
					if f.id != formID || !fgCondsCompatible(f.conds, s.conds) {
						continue
					}
					matched = true
					if !f.hasScriptSubmit {
						add(pg.path, fmt.Sprintf("form #%s is taken over by %s but lacks data-script-submit", formID, s.src))
					}
				}
				if !matched {
					add(pg.path, fmt.Sprintf("loads %s which takes over #%s, but draws no form with that id", s.src, formID))
				}
			}
		}

		// Direction 2 (templates -> scripts): every data-script-submit form must be taken over by a
		// page script loaded on every branch where the form renders.
		hasAsking, hasScriptSubmit := false, false
		for _, f := range allForms {
			if f.isAsking() {
				hasAsking = true
			}
			if !f.hasScriptSubmit {
				continue
			}
			hasScriptSubmit = true
			if f.id == "" {
				if !f.idUnsupported {
					add(pg.path, "carries data-script-submit on a form with no id, so no page script can take it over")
				}
				continue
			}
			covered := false
			narrowScript := ""
			for _, s := range pageScripts {
				if !slices.Contains(takeoversByScript[s.src], f.id) {
					continue
				}
				if fgCondsImply(f.conds, s.conds) {
					covered = true
					break
				}
				narrowScript = s.src
			}
			if !covered {
				if narrowScript != "" {
					add(pg.path, fmt.Sprintf("form #%s carries data-script-submit, but %s is not loaded on every branch where the form renders; load the script unconditionally or under the same condition as the form", f.id, narrowScript))
				} else {
					add(pg.path, fmt.Sprintf("form #%s carries data-script-submit, but no script loaded by this page takes it over", f.id))
				}
			}
		}

		if !hasAsking && !hasScriptSubmit {
			continue
		}
		layout, hasLayout := fgLayoutInfo{}, false
		for _, def := range pg.defines {
			if l, ok := layoutsBySlot[def]; ok {
				layout, hasLayout = l, true
				break
			}
		}
		if !hasLayout {
			if !pg.parsed.seenHTML {
				add(pg.path, "draws a held form without a layout that loads form-guard.js")
				continue
			}
			layout = analyzeFormGuardLayout(pg.path, pg.parsed)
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
		// A page whose form's submission a page script takes over, including a conditional form+script pair.
		"template/admin_list.html": &fstest.MapFile{Data: []byte(`{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit{{ if .isSystem }} data-confirm-always="warn"{{ end }}></form>
{{end}}`)},
		// A page where both the takeover script and its form are gated by the same condition (e.g. introspection/redirect URIs).
		"template/admin_conditional_list.html": &fstest.MapFile{Data: []byte(`{{define "head"}}
{{ if not .isPublic }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ if .isPublic }}
<p>Unavailable</p>
{{ else }}
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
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
		assertFormGuard(r, 2, 3, 2, templates, static)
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
		alsoWant  string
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
		{
			name: "data-script-submit placed inside a template branch on the form tag",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate{{ if .isSystem }} data-script-submit data-confirm-always="warn"{{ end }}></form>
{{end}}`,
			},
			want: "places data-script-submit inside a template branch",
		},
		{
			name: "takeover script tag inside a Go template comment",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
{{/* <script src="{{ asset "/static/pages/list.js" }}" defer></script> */}}
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "takeover script tag inside an HTML comment",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<!-- <script src="{{ asset "/static/pages/list.js" }}" defer></script> -->
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "takeover script loaded only under a narrower condition than its form",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
{{ if .isSystem }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "is not loaded on every branch where the form renders",
		},
		{
			name: "form-guard.js inside a Go template comment in layout",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  {{/* <script src="{{ asset "/static/form-guard.js" }}"></script> */}}
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "does not load /static/form-guard.js in <head>",
		},
		{
			name: "form-guard.js placed in body instead of head",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body><script src="{{ asset "/static/form-guard.js" }}"></script>{{ template "page" . }}</body></html>`,
			},
			want: "does not load /static/form-guard.js in <head>",
		},
		{
			name: "form-guard.js loaded conditionally in layout",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  {{ if .flag }}<script src="{{ asset "/static/form-guard.js" }}"></script>{{ end }}
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "must be loaded unconditionally in <head>",
		},
		{
			name: "named submit listener callback on an unmarked form",
			overrides: map[string]string{
				"template/admin_named.html": `{{define "head"}}
<script src="{{ asset "/static/pages/named.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="namedForm" novalidate></form>
{{end}}`,
				"static/pages/named.js": `
const namedForm = document.getElementById("namedForm");
function handleSubmit(event) {
  event.preventDefault();
  save();
}
namedForm.addEventListener("submit", handleSubmit);`,
			},
			want: "unsupported submit listener callback on namedForm",
		},
		{
			name: "unsupported submit listener target expression",
			overrides: map[string]string{
				"static/pages/named.js": `
document.getElementById("namedForm").addEventListener("submit", function (event) {
  event.preventDefault();
});`,
			},
			want: "unsupported submit listener target",
		},
		{
			name: "unsupported onsubmit handler in page script",
			overrides: map[string]string{
				"static/pages/named.js": `
const namedForm = document.getElementById("namedForm");
namedForm.onsubmit = function (event) { event.preventDefault(); };`,
			},
			want: "unsupported onsubmit handler",
		},
		{
			name: "unsupported dynamic script src expression",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ .scriptURL }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "unsupported src expression",
		},
		{
			name: "submit takeover outside static/pages/",
			overrides: map[string]string{
				"static/extra.js": `
const extraForm = document.getElementById("extraForm");
extraForm.addEventListener("submit", function (event) {
  event.preventDefault();
});`,
			},
			want: "registers a submit listener outside static/pages/",
		},
		{
			name: "conditional id attribute on a form",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form {{ if .flag }}id="listForm"{{ end }} novalidate data-script-submit></form>
{{end}}`,
			},
			want: `form places id inside a template branch or dynamic action`,
		},
		{
			name: "template action in attribute position on a form",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="listForm" {{ .extraAttrs }} data-script-submit></form>
{{end}}`,
			},
			want: "uses a template action in attribute position",
		},
		{
			name: "unrelated opaque conditions in head and page do not match",
			overrides: map[string]string{
				"template/admin_conditional_list.html": `{{define "head"}}
{{ if eq .Mode "edit" }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ if eq .Mode "view" }}
<form id="listForm" novalidate data-script-submit></form>
{{ else }}
<form id="listForm" novalidate></form>
{{ end }}
{{end}}`,
			},
			want:     "form #listForm is taken over by /static/pages/list.js but lacks data-script-submit",
			alsoWant: "is not loaded on every branch where the form renders",
		},
		{
			name: "unrelated opaque conditions in head and partial do not match",
			overrides: map[string]string{
				"template/partials/conditional_list.html": `{{define "conditional_list"}}
{{ if eq .Mode "view" }}
<form id="listForm" novalidate data-script-submit></form>
{{ else }}
<form id="listForm" novalidate></form>
{{ end }}
{{end}}`,
				"template/admin_conditional_list.html": `{{define "head"}}
{{ if eq .Mode "edit" }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ template "conditional_list" . }}
{{end}}`,
			},
			want:     "form #listForm is taken over by /static/pages/list.js but lacks data-script-submit",
			alsoWant: "is not loaded on every branch where the form renders",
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
			if tc.alsoWant != "" {
				assert.Contains(t, report.Text(), tc.alsoWant)
			}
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
