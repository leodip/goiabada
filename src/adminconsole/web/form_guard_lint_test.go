//go:build !race

package web

import (
	"errors"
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

// fgCondsCoveredBy reports whether every truth assignment satisfying need also satisfies at least
// one conjunction in options.
func fgCondsCoveredBy(need []fgCond, options [][]fgCond) bool {
	if !fgCondsCompatible(need, need) {
		return true
	}
	var active [][]fgCond
	var splitExpr string
	for _, opt := range options {
		if !fgCondsCompatible(need, opt) {
			continue
		}
		var rem []fgCond
		for _, c := range opt {
			if !slices.Contains(need, c) {
				rem = append(rem, c)
			}
		}
		if len(rem) == 0 {
			return true
		}
		if splitExpr == "" {
			splitExpr = rem[0].expr
		}
		active = append(active, rem)
	}
	if len(active) == 0 {
		return false
	}
	return fgCondsCoveredBy(append(slices.Clone(need), fgCond{expr: splitExpr, want: true}), active) &&
		fgCondsCoveredBy(append(slices.Clone(need), fgCond{expr: splitExpr, want: false}), active)
}

// fgPipeReassignsRoot reports whether a template pipe declares or assigns to $.
func fgPipeReassignsRoot(pipe *parse.PipeNode) bool {
	if pipe == nil {
		return false
	}
	for _, decl := range pipe.Decl {
		if len(decl.Ident) == 1 && decl.Ident[0] == "$" {
			return true
		}
	}
	return false
}

// fgNodeUsesRootVar reports whether a template AST node references $.
func fgNodeUsesRootVar(n parse.Node) bool {
	switch n := n.(type) {
	case *parse.VariableNode:
		return len(n.Ident) > 0 && n.Ident[0] == "$"
	case *parse.ChainNode:
		return fgNodeUsesRootVar(n.Node)
	case *parse.PipeNode:
		if n == nil {
			return false
		}
		for _, cmd := range n.Cmds {
			for _, arg := range cmd.Args {
				if fgNodeUsesRootVar(arg) {
					return true
				}
			}
		}
	case *parse.CommandNode:
		for _, arg := range n.Args {
			if fgNodeUsesRootVar(arg) {
				return true
			}
		}
	}
	return false
}

// fgExtractDataPath extracts a pure field path relative to the current template's root data
// ("" for "." or "$", ".Child" for ".Child" or "$.Child", etc.). When rootReassigned is true,
// references to $ are rejected and reported via usedReassignedRoot.
func fgExtractDataPath(n parse.Node, dotRebound, rootReassigned bool) (string, bool, bool) {
	switch n := n.(type) {
	case *parse.DotNode:
		if dotRebound {
			return "", false, false
		}
		return "", true, false
	case *parse.FieldNode:
		if dotRebound {
			return "", false, false
		}
		return "." + strings.Join(n.Ident, "."), true, false
	case *parse.VariableNode:
		if len(n.Ident) == 0 || n.Ident[0] != "$" {
			return "", false, false
		}
		if rootReassigned {
			return "", false, true
		}
		if len(n.Ident) == 1 {
			return "", true, false
		}
		return "." + strings.Join(n.Ident[1:], "."), true, false
	case *parse.ChainNode:
		base, ok, usedReassigned := fgExtractDataPath(n.Node, dotRebound, rootReassigned)
		if !ok {
			return "", false, usedReassigned
		}
		return base + "." + strings.Join(n.Field, "."), true, false
	}
	return "", false, false
}

func fgParseTemplateArg(pipe *parse.PipeNode, dotRebound, rootReassigned bool) (string, bool) {
	if pipe == nil || len(pipe.Decl) != 0 || len(pipe.Cmds) != 1 || len(pipe.Cmds[0].Args) != 1 {
		return "", false
	}
	p, ok, _ := fgExtractDataPath(pipe.Cmds[0].Args[0], dotRebound, rootReassigned)
	return p, ok
}

func fgParseIfCond(pipe *parse.PipeNode, dotRebound, rootReassigned bool, nextID *int) (fgCond, bool) {
	usedReassigned := rootReassigned && fgNodeUsesRootVar(pipe)
	if pipe != nil && len(pipe.Decl) == 0 && len(pipe.Cmds) == 1 {
		args := pipe.Cmds[0].Args
		if len(args) == 1 {
			if p, ok, ur := fgExtractDataPath(args[0], dotRebound, rootReassigned); ok {
				return fgCond{expr: "$" + p, want: true}, false
			} else if ur {
				usedReassigned = true
			}
		}
		if len(args) == 2 {
			if id, ok := args[0].(*parse.IdentifierNode); ok && id.Ident == "not" {
				if p, ok, ur := fgExtractDataPath(args[1], dotRebound, rootReassigned); ok {
					return fgCond{expr: "$" + p, want: false}, false
				} else if ur {
					usedReassigned = true
				}
			}
		}
	}
	*nextID++
	return fgCond{expr: fmt.Sprintf("#%d", *nextID), want: true}, usedReassigned || fgPipeReassignsRoot(pipe)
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
	reassignedRoot        bool
	unsupportedCalls      []string
}

func (f fgFormTag) isAsking() bool { return f.isPost && f.hasConfirmDialog }

type fgScriptTag struct {
	src              string
	isJSON           bool
	typeUnsupported  bool
	isDeferOrAsync   bool
	hasDefer         bool
	hasAsync         bool
	srcUnsupported   bool
	inHead           bool
	afterHeadSlot    bool
	conds            []fgCond
	reassignedRoot   bool
	unsupportedCalls []string
}

type fgTemplateCall struct {
	name           string
	argPath        string
	argSupported   bool
	conds          []fgCond
	reassignedRoot bool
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
	out            fgParsedTree
	nextCondID     *int
	dotDepth       int
	rootReassigned bool
	inHead         bool
	seenHeadSlot   bool
	inComment      bool
	inScriptBody   bool

	inTag             bool
	tagNameBuf        strings.Builder
	tagName           string
	tagCondDepth      int
	tagConds          []fgCond
	tagReassignedRoot bool
	tagAttrs          []fgAttr
	tagHasBareAction  bool
	mode              fgTagMode

	attrName   strings.Builder
	attrCond   bool
	valQuote   byte
	valBuf     strings.Builder
	valActions int
	valAsset   string
	valHasText bool
}

func (w *fgTemplateWalker) walkList(list *parse.ListNode, conds []fgCond, reassignedRootCond bool) {
	if list == nil {
		return
	}
	for _, node := range list.Nodes {
		switch n := node.(type) {
		case *parse.TextNode:
			w.feedText(string(n.Text), conds, reassignedRootCond)
		case *parse.ActionNode:
			if fgPipeReassignsRoot(n.Pipe) {
				w.rootReassigned = true
			}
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
			argPath, argSupported := fgParseTemplateArg(n.Pipe, w.dotDepth > 0, w.rootReassigned)
			w.out.calls = append(w.out.calls, fgTemplateCall{
				name:           n.Name,
				argPath:        argPath,
				argSupported:   argSupported,
				conds:          slices.Clone(conds),
				reassignedRoot: reassignedRootCond,
			})
			if w.inHead && n.Name == "head" {
				w.seenHeadSlot = true
			}
		case *parse.IfNode:
			if fgPipeReassignsRoot(n.Pipe) {
				w.rootReassigned = true
			}
			cond, usedReassigned := fgParseIfCond(n.Pipe, w.dotDepth > 0, w.rootReassigned, w.nextCondID)
			w.walkBranch(n.BranchNode, cond, conds, reassignedRootCond || usedReassigned, false)
		case *parse.WithNode:
			if fgPipeReassignsRoot(n.Pipe) {
				w.rootReassigned = true
			}
			*w.nextCondID++
			w.walkBranch(n.BranchNode, fgCond{expr: fmt.Sprintf("#%d", *w.nextCondID), want: true}, conds, reassignedRootCond, true)
		case *parse.RangeNode:
			if fgPipeReassignsRoot(n.Pipe) {
				w.rootReassigned = true
			}
			*w.nextCondID++
			w.walkBranch(n.BranchNode, fgCond{expr: fmt.Sprintf("#%d", *w.nextCondID), want: true}, conds, reassignedRootCond, true)
		}
	}
}

func (w *fgTemplateWalker) walkBranch(b parse.BranchNode, c fgCond, conds []fgCond, reassignedRootCond bool, rebindDot bool) {
	if w.inComment || w.inScriptBody {
		return
	}
	if w.inTag {
		if w.mode == fgModeValQuoted || w.mode == fgModeValUnquoted {
			w.valActions++
			w.valAsset = ""
			w.walkList(b.List, conds, reassignedRootCond)
			w.walkList(b.ElseList, conds, reassignedRootCond)
			return
		}
		w.finishPendingAttr()
		w.tagCondDepth++
		w.walkList(b.List, conds, reassignedRootCond)
		w.finishPendingAttr()
		w.walkList(b.ElseList, conds, reassignedRootCond)
		w.finishPendingAttr()
		w.tagCondDepth--
		return
	}
	thenConds := append(slices.Clone(conds), c)
	if rebindDot {
		w.dotDepth++
	}
	w.walkList(b.List, thenConds, reassignedRootCond)
	if rebindDot {
		w.dotDepth--
	}
	if w.inTag {
		w.out.parseFault = append(w.out.parseFault, "template branch leaves an HTML start tag open; keep start tags whole")
		w.inTag = false
	}
	if b.ElseList != nil {
		elseConds := append(slices.Clone(conds), fgCond{expr: c.expr, want: !c.want})
		w.walkList(b.ElseList, elseConds, reassignedRootCond)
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

func (w *fgTemplateWalker) feedText(s string, conds []fgCond, reassignedRootCond bool) {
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
				w.tagReassignedRoot = reassignedRootCond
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
			inHead:         w.inHead,
			afterHeadSlot:  w.seenHeadSlot,
			conds:          w.tagConds,
			reassignedRoot: w.tagReassignedRoot,
		}
		var hasSrc bool
		for _, a := range w.tagAttrs {
			switch a.name {
			case "type":
				if !a.conditional && !a.hasAction && strings.EqualFold(strings.TrimSpace(a.value), "application/json") {
					if !st.typeUnsupported {
						st.isJSON = true
					}
				} else {
					st.typeUnsupported = true
					st.isJSON = false
				}
			case "defer":
				st.isDeferOrAsync = true
				if !a.conditional {
					st.hasDefer = true
				}
			case "async":
				st.isDeferOrAsync = true
				st.hasAsync = true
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
			reassignedRoot:        w.tagReassignedRoot,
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
	w.walkList(tree.Root, nil, false)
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
	hasHeadCall            bool
	headCallCount          int
	invokesHeadWithRoot    bool
	calls                  []fgTemplateCall
	slotFaults             []string
}

func analyzeFormGuardLayout(filePath string, parsed fgParsedTree) fgLayoutInfo {
	info := fgLayoutInfo{path: filePath, calls: parsed.calls}
	hasValidHeadCall, hasInvalidHeadCall := false, false
	for _, c := range parsed.calls {
		if c.name == "page" || c.name == "body" {
			if info.slot == "" {
				info.slot = c.name
			}
		}
		if c.name == "head" || c.name == "page" || c.name == "body" {
			if c.name == "head" {
				info.hasHeadCall = true
				info.headCallCount++
			}
			switch {
			case len(c.conds) > 0:
				info.slotFaults = append(info.slotFaults, fmt.Sprintf("calls layout slot {{ template %q . }} conditionally; invoke {{ template %q . }} unconditionally in the layout", c.name, c.name))
				if c.name == "head" {
					hasInvalidHeadCall = true
				}
			case !c.argSupported || c.argPath != "":
				info.slotFaults = append(info.slotFaults, fmt.Sprintf("calls layout slot {{ template %q }} with non-root data; invoke {{ template %q . }} with the root data", c.name, c.name))
				if c.name == "head" {
					hasInvalidHeadCall = true
				}
			case c.name == "head":
				hasValidHeadCall = true
			}
		}
	}
	info.invokesHeadWithRoot = hasValidHeadCall && !hasInvalidHeadCall
	for _, s := range parsed.scripts {
		if s.isJSON || s.srcUnsupported || s.typeUnsupported {
			continue
		}
		if len(s.conds) == 0 && (!s.inHead || (s.hasDefer && !s.hasAsync)) {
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
	case guardScript.typeUnsupported:
		info.guardFault = `/static/form-guard.js must be a parser-blocking classic script without a type attribute; write <script src="{{ asset "/static/form-guard.js" }}"></script>`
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

type fgPreventKind uint8

const (
	fgPreventNone fgPreventKind = iota
	fgPreventUnconditional
	fgPreventUnsupported
)

func fgSkipConditionalBody(toks []guard.ScriptToken, i, limit int) int {
	if i >= limit {
		return limit
	}
	if toks[i].Is(guard.ScriptPunct, "{") {
		if end := fgMatchingBracket(toks, i); end >= 0 && end < limit {
			return end
		}
		return limit
	}
	for j := i; j < limit; j++ {
		if toks[j].Is(guard.ScriptPunct, ";") {
			return j
		}
		if j > i && toks[j].Newline {
			return j - 1
		}
		if toks[j].Is(guard.ScriptPunct, "(") || toks[j].Is(guard.ScriptPunct, "{") {
			if end := fgMatchingBracket(toks, j); end >= 0 && end < limit {
				j = end
				continue
			}
			return limit
		}
	}
	return limit
}

func fgCanEndStatement(t guard.ScriptToken) bool {
	switch t.Kind {
	case guard.ScriptString, guard.ScriptTemplate, guard.ScriptValue:
		return true
	case guard.ScriptPunct:
		return t.Text == ")" || t.Text == "]" || t.Text == "++" || t.Text == "--"
	case guard.ScriptIdent:
		switch t.Text {
		case "return", "throw", "case", "yield", "await", "typeof", "void", "delete", "in", "instanceof", "new", "else", "do", "of":
			return false
		}
		return true
	}
	return false
}

func fgCanStartNextStatement(t guard.ScriptToken) bool {
	switch t.Kind {
	case guard.ScriptIdent:
		return t.Text != "in" && t.Text != "instanceof"
	case guard.ScriptPunct:
		return t.Text == ";" || t.Text == "}" || t.Text == "{"
	}
	return false
}

func fgIsControlHeaderClose(toks []guard.ScriptToken, closeIdx int) bool {
	if closeIdx <= 0 || !toks[closeIdx].Is(guard.ScriptPunct, ")") {
		return false
	}
	depth := 0
	for j := closeIdx; j >= 0; j-- {
		if toks[j].Is(guard.ScriptPunct, ")") {
			depth++
		} else if toks[j].Is(guard.ScriptPunct, "(") {
			depth--
			if depth == 0 {
				if j > 0 && toks[j-1].Kind == guard.ScriptIdent {
					switch toks[j-1].Text {
					case "if", "for", "while", "with", "catch":
						return true
					}
				}
				return false
			}
		}
	}
	return false
}

func fgMatchingOpenBracket(toks []guard.ScriptToken, closeIdx int) int {
	if closeIdx < 0 || closeIdx >= len(toks) {
		return -1
	}
	closeText := toks[closeIdx].Text
	var openText string
	switch closeText {
	case "}":
		openText = "{"
	case ")":
		openText = "("
	default:
		return -1
	}
	depth := 0
	for i := closeIdx; i >= 0; i-- {
		if toks[i].Is(guard.ScriptPunct, closeText) {
			depth++
		} else if toks[i].Is(guard.ScriptPunct, openText) {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// fgBraceEndsStatement reports whether the closing brace at closeBrace terminates a statement or
// declaration block (such as a block statement, control-flow body, or function declaration) rather
// than an expression (such as an object literal or function expression).
func fgBraceEndsStatement(toks []guard.ScriptToken, closeBrace, blockStart int) bool {
	if closeBrace < blockStart || !toks[closeBrace].Is(guard.ScriptPunct, "}") {
		return false
	}
	openBrace := fgMatchingOpenBracket(toks, closeBrace)
	if openBrace < blockStart {
		return false
	}
	if openBrace == blockStart || fgAtStatementStart(toks, openBrace, blockStart) {
		return true
	}
	prev := toks[openBrace-1]
	if prev.Kind == guard.ScriptIdent && (openBrace-1 == blockStart || !toks[openBrace-2].Is(guard.ScriptPunct, ".")) {
		switch prev.Text {
		case "else", "try", "finally", "catch":
			return true
		}
	}
	if prev.Is(guard.ScriptPunct, ":") &&
		openBrace >= blockStart+2 &&
		toks[openBrace-2].Kind == guard.ScriptIdent &&
		fgAtStatementStart(toks, openBrace-2, blockStart) {
		return true
	}
	if prev.Is(guard.ScriptPunct, ")") {
		openParen := fgMatchingOpenBracket(toks, openBrace-1)
		if openParen <= blockStart {
			return false
		}
		before := toks[openParen-1]
		if before.Kind != guard.ScriptIdent || (openParen-1 > blockStart && toks[openParen-2].Is(guard.ScriptPunct, ".")) {
			return false
		}
		switch before.Text {
		case "if", "for", "while", "switch", "with", "catch":
			return true
		}
		fnIdx := openParen - 2
		if fnIdx >= blockStart && toks[fnIdx].Is(guard.ScriptPunct, "*") {
			fnIdx--
		}
		if fnIdx >= blockStart && toks[fnIdx].Is(guard.ScriptIdent, "function") {
			if fnIdx > blockStart && toks[fnIdx-1].Is(guard.ScriptIdent, "async") && !toks[fnIdx].Newline {
				fnIdx--
			}
			return fgAtStatementStart(toks, fnIdx, blockStart)
		}
	}
	return false
}

func fgAtStatementStart(toks []guard.ScriptToken, i, blockStart int) bool {
	if i <= blockStart {
		return true
	}
	prev := toks[i-1]
	if prev.Is(guard.ScriptPunct, ";") {
		return true
	}
	if prev.Is(guard.ScriptPunct, "}") {
		if fgBraceEndsStatement(toks, i-1, blockStart) {
			return true
		}
		return toks[i].Newline && fgCanStartNextStatement(toks[i])
	}
	return toks[i].Newline && fgCanEndStatement(prev) && !fgIsControlHeaderClose(toks, i-1)
}

func fgAtStatementEnd(toks []guard.ScriptToken, next, blockEnd int) bool {
	if next >= blockEnd {
		return true
	}
	tok := toks[next]
	if tok.Is(guard.ScriptPunct, ";") {
		return true
	}
	return tok.Newline && fgCanStartNextStatement(tok)
}

func fgRangeHasReturn(toks []guard.ScriptToken, start, end int) bool {
	for i := start; i <= end && i < len(toks); i++ {
		if toks[i].Is(guard.ScriptIdent, "return") || toks[i].Is(guard.ScriptIdent, "throw") {
			return true
		}
	}
	return false
}

func fgIsPreventDefaultCall(toks []guard.ScriptToken, i, limit int, evParam string) bool {
	return i+4 < limit &&
		(i == 0 || !toks[i-1].Is(guard.ScriptPunct, ".")) &&
		toks[i].Is(guard.ScriptIdent, evParam) &&
		toks[i+1].Is(guard.ScriptPunct, ".") &&
		toks[i+2].Is(guard.ScriptIdent, "preventDefault") &&
		toks[i+3].Is(guard.ScriptPunct, "(") &&
		toks[i+4].Is(guard.ScriptPunct, ")")
}

// fgClassifySubmitPreventDefault reports whether a submit listener body between bodyOpen ('{')
// and bodyClose ('}') cancels submission unconditionally with a standalone <evParam>.preventDefault()
// statement at listener entry, conditionally inside a single if (...) { ... } guard (fgPreventNone),
// or via another shape the guard cannot classify safely (fgPreventUnsupported).
func fgClassifySubmitPreventDefault(toks []guard.ScriptToken, bodyOpen, bodyClose int, evParam string) (fgPreventKind, int) {
	if evParam == "" {
		return fgPreventNone, 0
	}
	if fgIsPreventDefaultCall(toks, bodyOpen+1, bodyClose, evParam) &&
		fgAtStatementEnd(toks, bodyOpen+6, bodyClose) {
		return fgPreventUnconditional, toks[bodyOpen+1].Line
	}
	for i := bodyOpen + 1; i < bodyClose; i++ {
		if toks[i].Is(guard.ScriptIdent, "if") &&
			(i == bodyOpen+1 || !toks[i-1].Is(guard.ScriptPunct, ".")) &&
			i+1 < bodyClose && toks[i+1].Is(guard.ScriptPunct, "(") {
			if condClose := fgMatchingBracket(toks, i+1); condClose >= 0 && condClose < bodyClose {
				for j := i + 2; j < condClose; j++ {
					if fgIsPreventDefaultCall(toks, j, condClose, evParam) {
						return fgPreventUnsupported, toks[j].Line
					}
				}
				i = fgSkipConditionalBody(toks, condClose+1, bodyClose)
				continue
			}
		}
		if fgIsPreventDefaultCall(toks, i, bodyClose, evParam) {
			return fgPreventUnsupported, toks[i].Line
		}
	}
	return fgPreventNone, 0
}

func fgParseInlineCallback(toks []guard.ScriptToken, j int) (param string, paramCount int, bodyOpen int, ok bool) {
	if j < 0 || j >= len(toks) {
		return "", 0, -1, false
	}
	if toks[j].Is(guard.ScriptIdent, "function") && j+1 < len(toks) && toks[j+1].Is(guard.ScriptPunct, "(") {
		paramClose := fgMatchingBracket(toks, j+1)
		if paramClose >= 0 && paramClose+1 < len(toks) && toks[paramClose+1].Is(guard.ScriptPunct, "{") {
			switch paramClose - (j + 2) {
			case 0:
				return "", 0, paramClose + 1, true
			case 1:
				if toks[j+2].Kind == guard.ScriptIdent {
					return toks[j+2].Text, 1, paramClose + 1, true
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
				return "", 0, paramClose + 2, true
			case 1:
				if toks[j+1].Kind == guard.ScriptIdent {
					return toks[j+1].Text, 1, paramClose + 2, true
				}
			}
		}
	}
	return "", 0, -1, false
}

func fgEnclosingBraceStack(toks []guard.ScriptToken, pos int) []int {
	var stack []int
	for i := 0; i < pos && i < len(toks); i++ {
		if toks[i].Is(guard.ScriptPunct, "{") {
			stack = append(stack, i)
		} else if toks[i].Is(guard.ScriptPunct, "}") && len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
	}
	return stack
}

func fgEnclosingBlockBounds(toks []guard.ScriptToken, pos int) (int, int) {
	stack := fgEnclosingBraceStack(toks, pos)
	if len(stack) == 0 {
		return 0, len(toks)
	}
	open := stack[len(stack)-1]
	if end := fgMatchingBracket(toks, open); end >= 0 {
		return open + 1, end
	}
	return open + 1, len(toks)
}

// fgIsTopLevelIIFE reports whether the brace block starting at open is the body of a standalone
// top-level immediately invoked function expression: (function () { ... })();
func fgIsTopLevelIIFE(toks []guard.ScriptToken, open int) bool {
	if open < 4 {
		return false
	}
	if !toks[open-4].Is(guard.ScriptPunct, "(") ||
		!toks[open-3].Is(guard.ScriptIdent, "function") ||
		!toks[open-2].Is(guard.ScriptPunct, "(") ||
		!toks[open-1].Is(guard.ScriptPunct, ")") {
		return false
	}
	closeIdx := fgMatchingBracket(toks, open)
	if closeIdx < 0 || closeIdx+3 >= len(toks) {
		return false
	}
	if !toks[closeIdx+1].Is(guard.ScriptPunct, ")") ||
		!toks[closeIdx+2].Is(guard.ScriptPunct, "(") ||
		!toks[closeIdx+3].Is(guard.ScriptPunct, ")") {
		return false
	}
	iifeStart := open - 4
	if iifeStart > 0 && !toks[iifeStart-1].Is(guard.ScriptPunct, ";") {
		if !toks[iifeStart-1].Is(guard.ScriptPunct, "}") || !fgBraceEndsStatement(toks, iifeStart-1, 0) {
			return false
		}
	}
	return fgAtStatementEnd(toks, closeIdx+4, len(toks))
}

func fgSupportedTakeoverEnclosingBlocks(toks []guard.ScriptToken, pos int) bool {
	stack := fgEnclosingBraceStack(toks, pos)
	switch len(stack) {
	case 0:
		return true
	case 1:
		return fgIsTopLevelIIFE(toks, stack[0])
	default:
		return false
	}
}

func fgMatchStandaloneMarkFormReady(toks []guard.ScriptToken, i, blockStart, blockEnd int, target string) bool {
	return i+3 < blockEnd &&
		toks[i].Is(guard.ScriptIdent, "markFormReady") &&
		toks[i+1].Is(guard.ScriptPunct, "(") &&
		toks[i+2].Is(guard.ScriptIdent, target) &&
		toks[i+3].Is(guard.ScriptPunct, ")") &&
		fgAtStatementStart(toks, i, blockStart) &&
		fgAtStatementEnd(toks, i+4, blockEnd)
}

func fgSkipControlStmt(toks []guard.ScriptToken, i, limit int) (int, bool) {
	if toks[i].Kind != guard.ScriptIdent {
		return i, false
	}
	switch toks[i].Text {
	case "if", "for", "while", "switch", "catch":
		if i+1 < limit && toks[i+1].Is(guard.ScriptPunct, "(") {
			if end := fgMatchingBracket(toks, i+1); end >= 0 && end < limit {
				return fgSkipConditionalBody(toks, end+1, limit), true
			}
		}
	case "else":
		if i+1 < limit && toks[i+1].Is(guard.ScriptIdent, "if") {
			return i, true
		}
		return fgSkipConditionalBody(toks, i+1, limit), true
	}
	return i, false
}

func fgMatchTypeofReadyGuard(toks []guard.ScriptToken, k, blockStart, blockEnd int, target string) bool {
	if k+7 >= blockEnd || !fgAtStatementStart(toks, k, blockStart) {
		return false
	}
	if !toks[k].Is(guard.ScriptIdent, "if") ||
		!toks[k+1].Is(guard.ScriptPunct, "(") ||
		!toks[k+2].Is(guard.ScriptIdent, "typeof") ||
		!toks[k+3].Is(guard.ScriptIdent, "markFormReady") ||
		(!toks[k+4].Is(guard.ScriptPunct, "===") && !toks[k+4].Is(guard.ScriptPunct, "==")) ||
		!toks[k+5].Is(guard.ScriptString, "function") ||
		!toks[k+6].Is(guard.ScriptPunct, ")") {
		return false
	}
	body := k + 7
	if toks[body].Is(guard.ScriptPunct, "{") {
		end := fgMatchingBracket(toks, body)
		if end < 0 || end >= blockEnd {
			return false
		}
		return fgHasMarkFormReadyInBlock(toks, body+1, end, target, false)
	}
	return fgMatchStandaloneMarkFormReady(toks, body, body, blockEnd, target)
}

// fgHasMarkFormReadyInBlock reports whether toks[start:blockEnd] reaches a standalone
// markFormReady(<target>) call (or, when allowTypeofGuard is true, the standard typeof guard)
// along an unconditional straight-line path without passing any control-flow statement or exit.
func fgHasMarkFormReadyInBlock(toks []guard.ScriptToken, start, blockEnd int, target string, allowTypeofGuard bool) bool {
	for k := start; k < blockEnd; k++ {
		if allowTypeofGuard && fgMatchTypeofReadyGuard(toks, k, start, blockEnd, target) {
			return true
		}
		if fgMatchStandaloneMarkFormReady(toks, k, start, blockEnd, target) {
			return true
		}
		if toks[k].Is(guard.ScriptPunct, "(") {
			if end := fgMatchingBracket(toks, k); end >= 0 && end < blockEnd {
				k = end
			}
			continue
		}
		if toks[k].Is(guard.ScriptPunct, "{") {
			if fgAtStatementStart(toks, k, start) {
				return false
			}
			if end := fgMatchingBracket(toks, k); end >= 0 && end < blockEnd {
				k = end
			}
			continue
		}
		if toks[k].Kind == guard.ScriptIdent && (k == start || !toks[k-1].Is(guard.ScriptPunct, ".")) {
			switch toks[k].Text {
			case "if", "else", "for", "while", "do", "switch", "try", "catch", "finally", "return", "throw", "break", "continue":
				return false
			}
		}
	}
	return false
}

// fgHasMarkFormReadyAfter reports whether toks[start:blockEnd] contains an initialization-path
// markFormReady(<target>) call at the same block level, either directly or guarded by
// if (typeof markFormReady === "function") { markFormReady(<target>); }.
func fgHasMarkFormReadyAfter(toks []guard.ScriptToken, start, blockEnd int, target string) bool {
	return fgHasMarkFormReadyInBlock(toks, start, blockEnd, target, true)
}

type fgScriptTakeover struct {
	varName    string
	formID     string
	callsReady bool
}

func fgMatchGetElementByIDDecl(toks []guard.ScriptToken, k, scopeStart, limit, blockEnd int) (varName, elemID string, nextIdx int, ok bool) {
	if k+8 >= limit || !fgAtStatementStart(toks, k, scopeStart) {
		return "", "", k, false
	}
	if toks[k].Kind == guard.ScriptIdent && (toks[k].Text == "const" || toks[k].Text == "let" || toks[k].Text == "var") &&
		toks[k+1].Kind == guard.ScriptIdent &&
		toks[k+2].Is(guard.ScriptPunct, "=") &&
		toks[k+3].Is(guard.ScriptIdent, "document") &&
		toks[k+4].Is(guard.ScriptPunct, ".") &&
		toks[k+5].Is(guard.ScriptIdent, "getElementById") &&
		toks[k+6].Is(guard.ScriptPunct, "(") &&
		toks[k+7].Kind == guard.ScriptString &&
		toks[k+8].Is(guard.ScriptPunct, ")") &&
		fgAtStatementEnd(toks, k+9, blockEnd) {
		return toks[k+1].Text, toks[k+7].Text, k + 8, true
	}
	return "", "", k, false
}

func fgSkipNestedFunctionBody(toks []guard.ScriptToken, k, limit int) (int, bool) {
	if toks[k].Is(guard.ScriptIdent, "function") && (k == 0 || !toks[k-1].Is(guard.ScriptPunct, ".")) {
		p := k + 1
		if p < limit && toks[p].Is(guard.ScriptPunct, "*") {
			p++
		}
		if p < limit && toks[p].Kind == guard.ScriptIdent {
			p++
		}
		if p < limit && toks[p].Is(guard.ScriptPunct, "(") {
			paramClose := fgMatchingBracket(toks, p)
			if paramClose >= 0 && paramClose+1 < limit && toks[paramClose+1].Is(guard.ScriptPunct, "{") {
				if bodyClose := fgMatchingBracket(toks, paramClose+1); bodyClose >= 0 && bodyClose < limit {
					return bodyClose, true
				}
			}
		}
	}
	if toks[k].Is(guard.ScriptPunct, "=>") && k+1 < limit && toks[k+1].Is(guard.ScriptPunct, "{") {
		if bodyClose := fgMatchingBracket(toks, k+1); bodyClose >= 0 && bodyClose < limit {
			return bodyClose, true
		}
	}
	return k, false
}

func fgBlockHasDirectExit(toks []guard.ScriptToken, start, end int) (int, bool) {
	for k := start; k < end; k++ {
		if next, skipped := fgSkipNestedFunctionBody(toks, k, end); skipped {
			k = next
			continue
		}
		if (toks[k].Is(guard.ScriptIdent, "return") || toks[k].Is(guard.ScriptIdent, "throw")) &&
			(k == start || !toks[k-1].Is(guard.ScriptPunct, ".")) {
			return toks[k].Line, true
		}
	}
	return 0, false
}

func fgNestedBlockRebindsTarget(toks []guard.ScriptToken, start, end int, target string) bool {
	for k := start; k < end; k++ {
		if next, skipped := fgSkipNestedFunctionBody(toks, k, end); skipped {
			k = next
			continue
		}
		if toks[k].Is(guard.ScriptIdent, "var") && k+1 < end && toks[k+1].Is(guard.ScriptIdent, target) {
			return true
		}
		if toks[k].Is(guard.ScriptIdent, target) &&
			(k == start || !toks[k-1].Is(guard.ScriptPunct, ".")) &&
			(k == start || (toks[k-1].Text != "const" && toks[k-1].Text != "let")) &&
			k+1 < end && toks[k+1].Is(guard.ScriptPunct, "=") {
			return true
		}
	}
	return false
}

func fgResolveScopeBinding(toks []guard.ScriptToken, scopeStart, scopeEnd, beforePos int, target string) (elemID string, found bool, ambiguous bool) {
	for k := scopeStart; k < scopeEnd; k++ {
		if next, skipped := fgSkipNestedFunctionBody(toks, k, scopeEnd); skipped {
			k = next
			continue
		}
		if toks[k].Is(guard.ScriptPunct, "{") {
			closeIdx := fgMatchingBracket(toks, k)
			if closeIdx < 0 || closeIdx >= scopeEnd {
				break
			}
			if k < beforePos && fgNestedBlockRebindsTarget(toks, k+1, min(closeIdx, beforePos), target) {
				ambiguous = true
			}
			k = closeIdx
			continue
		}
		if varName, id, nextIdx, ok := fgMatchGetElementByIDDecl(toks, k, scopeStart, scopeEnd, scopeEnd); ok {
			if varName == target {
				if k >= beforePos || found {
					ambiguous = true
				} else {
					elemID = id
					found = true
				}
			}
			k = nextIdx
			continue
		}
		if toks[k].Kind == guard.ScriptIdent && (toks[k].Text == "const" || toks[k].Text == "let" || toks[k].Text == "var") &&
			k+1 < scopeEnd && toks[k+1].Is(guard.ScriptIdent, target) {
			if k >= beforePos || found {
				ambiguous = true
			} else {
				found = true
				elemID = ""
			}
			if k+2 < scopeEnd && toks[k+2].Is(guard.ScriptPunct, "=") {
				k += 2
			} else {
				k++
			}
			continue
		}
		if toks[k].Is(guard.ScriptIdent, target) &&
			(k == scopeStart || !toks[k-1].Is(guard.ScriptPunct, ".")) &&
			k+1 < scopeEnd && toks[k+1].Is(guard.ScriptPunct, "=") {
			if k < beforePos {
				ambiguous = true
			}
		}
	}
	return elemID, found, ambiguous
}

func fgResolveTargetFormID(toks []guard.ScriptToken, listenerPos int) (formID string, ambiguous bool) {
	target := toks[listenerPos].Text
	stack := fgEnclosingBraceStack(toks, listenerPos)
	if len(stack) == 1 {
		open := stack[0]
		closeIdx := fgMatchingBracket(toks, open)
		if closeIdx < 0 {
			closeIdx = len(toks)
		}
		if id, found, ambig := fgResolveScopeBinding(toks, open+1, closeIdx, listenerPos, target); ambig {
			return "", true
		} else if found {
			return id, false
		}
		iifeStart := max(open-4, 0)
		if id, found, ambig := fgResolveScopeBinding(toks, 0, len(toks), iifeStart, target); ambig {
			return "", true
		} else if found {
			return id, false
		}
		return "", false
	}
	if id, found, ambig := fgResolveScopeBinding(toks, 0, len(toks), listenerPos, target); ambig {
		return "", true
	} else if found {
		return id, false
	}
	return "", false
}

func fgCollectDOMVars(toks []guard.ScriptToken, scopeStart, limit, blockEnd int) map[string]bool {
	domVars := map[string]bool{}
	for k := scopeStart; k < limit; k++ {
		if next, skipped := fgSkipNestedFunctionBody(toks, k, limit); skipped {
			k = next
			continue
		}
		if toks[k].Is(guard.ScriptPunct, "{") {
			closeIdx := fgMatchingBracket(toks, k)
			if closeIdx < 0 || closeIdx >= limit {
				break
			}
			k = closeIdx
			continue
		}
		if varName, _, nextIdx, ok := fgMatchGetElementByIDDecl(toks, k, scopeStart, limit, blockEnd); ok {
			domVars[varName] = true
			k = nextIdx
			continue
		}
		if toks[k].Kind == guard.ScriptIdent && (toks[k].Text == "const" || toks[k].Text == "let" || toks[k].Text == "var") &&
			k+1 < limit && toks[k+1].Kind == guard.ScriptIdent {
			delete(domVars, toks[k+1].Text)
			if k+2 < limit && toks[k+2].Is(guard.ScriptPunct, "=") {
				k += 2
			} else {
				k++
			}
			continue
		}
		if toks[k].Kind == guard.ScriptIdent &&
			(k == scopeStart || !toks[k-1].Is(guard.ScriptPunct, ".")) &&
			k+1 < limit && toks[k+1].Is(guard.ScriptPunct, "=") {
			delete(domVars, toks[k].Text)
		}
	}
	return domVars
}

func fgIsElementNullTerm(toks []guard.ScriptToken, start, end int, domVars map[string]bool) bool {
	switch end - start {
	case 2:
		return toks[start].Is(guard.ScriptPunct, "!") &&
			toks[start+1].Kind == guard.ScriptIdent &&
			domVars[toks[start+1].Text]
	case 3:
		if !toks[start+1].Is(guard.ScriptPunct, "===") && !toks[start+1].Is(guard.ScriptPunct, "==") {
			return false
		}
		if toks[start].Kind == guard.ScriptIdent && domVars[toks[start].Text] && toks[start+2].Is(guard.ScriptIdent, "null") {
			return true
		}
		if toks[start].Is(guard.ScriptIdent, "null") && toks[start+2].Kind == guard.ScriptIdent && domVars[toks[start+2].Text] {
			return true
		}
	}
	return false
}

func fgIsElementNullCond(toks []guard.ScriptToken, start, end int, domVars map[string]bool) bool {
	if start >= end {
		return false
	}
	segStart := start
	for i := start; i <= end; i++ {
		if i < end && !toks[i].Is(guard.ScriptPunct, "||") {
			continue
		}
		if !fgIsElementNullTerm(toks, segStart, i, domVars) {
			return false
		}
		segStart = i + 1
	}
	return segStart == end+1
}

func fgIsSimpleReturnBody(toks []guard.ScriptToken, bodyStart, bodyEnd, limit int) bool {
	if bodyStart >= limit || bodyEnd >= limit {
		return false
	}
	if toks[bodyStart].Is(guard.ScriptPunct, "{") {
		if bodyEnd <= bodyStart || !toks[bodyEnd].Is(guard.ScriptPunct, "}") {
			return false
		}
		inner := toks[bodyStart+1 : bodyEnd]
		return (len(inner) == 1 && inner[0].Is(guard.ScriptIdent, "return")) ||
			(len(inner) == 2 && inner[0].Is(guard.ScriptIdent, "return") && inner[1].Is(guard.ScriptPunct, ";"))
	}
	if !toks[bodyStart].Is(guard.ScriptIdent, "return") {
		return false
	}
	return bodyEnd == bodyStart || (bodyEnd == bodyStart+1 && toks[bodyEnd].Is(guard.ScriptPunct, ";"))
}

// fgUnsupportedEarlyExitBefore reports whether toks[blockStart:limit] contains an exit (return or
// throw) before submit-listener registration that is not a pure element-presence guard of the form
// if (!el || !other) { return; } over document.getElementById bindings in scope.
func fgUnsupportedEarlyExitBefore(toks []guard.ScriptToken, blockStart, limit, blockEnd int, outerDOMVars map[string]bool) (int, bool) {
	domVars := make(map[string]bool, len(outerDOMVars))
	for k, v := range outerDOMVars {
		domVars[k] = v
	}
	for k := blockStart; k < limit; k++ {
		if next, skipped := fgSkipNestedFunctionBody(toks, k, limit); skipped {
			k = next
			continue
		}
		if varName, _, nextIdx, ok := fgMatchGetElementByIDDecl(toks, k, blockStart, limit, blockEnd); ok {
			domVars[varName] = true
			k = nextIdx
			continue
		}
		if toks[k].Kind == guard.ScriptIdent && (toks[k].Text == "const" || toks[k].Text == "let" || toks[k].Text == "var") &&
			k+1 < limit && toks[k+1].Kind == guard.ScriptIdent {
			delete(domVars, toks[k+1].Text)
			if k+2 < limit && toks[k+2].Is(guard.ScriptPunct, "=") {
				k += 2
			} else {
				k++
			}
			continue
		}
		if toks[k].Kind == guard.ScriptIdent &&
			(k == blockStart || !toks[k-1].Is(guard.ScriptPunct, ".")) &&
			k+1 < limit && toks[k+1].Is(guard.ScriptPunct, "=") {
			delete(domVars, toks[k].Text)
		}
		if toks[k].Kind != guard.ScriptIdent || (k > blockStart && toks[k-1].Is(guard.ScriptPunct, ".")) {
			continue
		}
		switch toks[k].Text {
		case "if":
			if k+1 >= limit || !toks[k+1].Is(guard.ScriptPunct, "(") {
				return toks[k].Line, true
			}
			condClose := fgMatchingBracket(toks, k+1)
			if condClose < 0 || condClose >= limit {
				return toks[k].Line, true
			}
			bodyStart := condClose + 1
			bodyEnd := fgSkipConditionalBody(toks, bodyStart, limit)
			exitLine, hasExit := fgBlockHasDirectExit(toks, bodyStart, min(bodyEnd+1, limit))
			hasElse := bodyEnd+1 < limit && toks[bodyEnd+1].Is(guard.ScriptIdent, "else")
			if hasExit {
				if !hasElse && fgIsElementNullCond(toks, k+2, condClose, domVars) && fgIsSimpleReturnBody(toks, bodyStart, bodyEnd, limit) {
					k = bodyEnd
					continue
				}
				return exitLine, true
			}
			k = bodyEnd
		case "else":
			if k+1 < limit && toks[k+1].Is(guard.ScriptIdent, "if") {
				continue
			}
			bodyStart := k + 1
			bodyEnd := fgSkipConditionalBody(toks, bodyStart, limit)
			if exitLine, hasExit := fgBlockHasDirectExit(toks, bodyStart, min(bodyEnd+1, limit)); hasExit {
				return exitLine, true
			}
			k = bodyEnd
		case "for", "while", "switch", "catch":
			if k+1 < limit && toks[k+1].Is(guard.ScriptPunct, "(") {
				condClose := fgMatchingBracket(toks, k+1)
				if condClose < 0 || condClose >= limit {
					return toks[k].Line, true
				}
				bodyStart := condClose + 1
				bodyEnd := fgSkipConditionalBody(toks, bodyStart, limit)
				if exitLine, hasExit := fgBlockHasDirectExit(toks, bodyStart, min(bodyEnd+1, limit)); hasExit {
					return exitLine, true
				}
				k = bodyEnd
			}
		case "try", "finally", "do":
			bodyStart := k + 1
			bodyEnd := fgSkipConditionalBody(toks, bodyStart, limit)
			if exitLine, hasExit := fgBlockHasDirectExit(toks, bodyStart, min(bodyEnd+1, limit)); hasExit {
				return exitLine, true
			}
			k = bodyEnd
		case "return", "throw":
			return toks[k].Line, true
		}
	}
	return 0, false
}

// analyzePageScript scans a static/pages/*.js file for forms whose submit event it takes over
// unconditionally (standalone event.preventDefault() at the listener's top level), matching each
// variable to its document.getElementById("...") id in the listener's scope and whether
// markFormReady(<var>) is called on the initialization path after listener registration. Any submit
// listener whose target, callback, cancellation, or early-exit shape cannot be read is reported
// with the supported spelling.
func analyzePageScript(src string) ([]fgScriptTakeover, []string) {
	toks := guard.TokenizeScript(src)
	var faults []string

	for i := 0; i < len(toks); i++ {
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
		evParam, _, bodyOpen, ok := fgParseInlineCallback(toks, i+4)
		if !ok {
			faults = append(faults, fmt.Sprintf(`line %d: unsupported submit listener callback on %s; pass an inline function (event) { ... } or (event) => { ... } callback`, toks[i].Line, target))
			continue
		}
		bodyClose := fgMatchingBracket(toks, bodyOpen)
		if bodyClose < 0 {
			faults = append(faults, fmt.Sprintf(`line %d: unclosed submit listener callback on %s`, toks[i].Line, target))
			continue
		}
		callClose := fgMatchingBracket(toks, i+1)
		if callClose < 0 {
			faults = append(faults, fmt.Sprintf(`line %d: unclosed submit listener call on %s`, toks[i].Line, target))
			continue
		}
		blockStart, blockEnd := fgEnclosingBlockBounds(toks, i)
		if !fgAtStatementStart(toks, i-2, blockStart) || !fgAtStatementEnd(toks, callClose+1, blockEnd) {
			faults = append(faults, fmt.Sprintf(`line %d: unsupported submit listener expression on %s; register %s.addEventListener("submit", function (event) { ... }) as a standalone statement`, toks[i].Line, target, target))
			continue
		}
		kind, cancelLine := fgClassifySubmitPreventDefault(toks, bodyOpen, bodyClose, evParam)
		switch kind {
		case fgPreventUnsupported:
			faults = append(faults, fmt.Sprintf(`line %d: unsupported submit cancellation on %s; write %s.preventDefault(); as the first statement of the listener for a takeover, or if (...) { %s.preventDefault(); } for a conditional listener`, cancelLine, target, evParam, evParam))
		case fgPreventUnconditional:
			supported := true
			if callClose != bodyClose+1 {
				faults = append(faults, fmt.Sprintf(`line %d: unsupported submit listener options on %s; register %s.addEventListener("submit", function (event) { ... }) with two arguments`, toks[i].Line, target, target))
				supported = false
			}
			enclosingOK := fgSupportedTakeoverEnclosingBlocks(toks, i)
			if !enclosingOK {
				faults = append(faults, fmt.Sprintf(`line %d: unsupported enclosing block for submit listener on %s; register %s.addEventListener("submit", function (event) { ... }) at top level or directly inside a top-level (function () { ... })()`, toks[i].Line, target, target))
				supported = false
			}
			if enclosingOK {
				var outerDOMVars map[string]bool
				if blockStart > 0 {
					outerDOMVars = fgCollectDOMVars(toks, 0, max(blockStart-5, 0), len(toks))
				}
				if exitLine, hasUnsupportedExit := fgUnsupportedEarlyExitBefore(toks, blockStart, i-2, blockEnd, outerDOMVars); hasUnsupportedExit {
					faults = append(faults, fmt.Sprintf(`line %d: unsupported early exit before submit listener on %s; only element presence guards like if (!%s) { return; } are allowed before registering %s.addEventListener("submit", ...)`, exitLine, target, target, target))
					supported = false
				}
			}
			var formID string
			if enclosingOK {
				var ambiguous bool
				formID, ambiguous = fgResolveTargetFormID(toks, i-2)
				if ambiguous {
					faults = append(faults, fmt.Sprintf(`line %d: ambiguous binding for submit listener target %s; bind %s once with const %s = document.getElementById("<id>") in its scope`, toks[i].Line, target, target, target))
					supported = false
				}
			}
			callsReady := fgHasMarkFormReadyAfter(toks, callClose+1, blockEnd, target)
			if !supported {
				if !callsReady {
					faults = append(faults, fmt.Sprintf(`takes over %s's submission without calling markFormReady(%s) unconditionally after registering its submit listener; place if (typeof markFormReady === "function") { markFormReady(%s); } directly after %s.addEventListener("submit", ...)`, target, target, target, target))
				}
				continue
			}
			takeovers = append(takeovers, fgScriptTakeover{
				varName:    target,
				formID:     formID,
				callsReady: callsReady,
			})
		}
	}
	return takeovers, faults
}

func checkSetUpSaveConfirmations(body string, add func(string, string)) {
	toks := guard.TokenizeScript(body)
	for i := 0; i < len(toks); i++ {
		if i+9 < len(toks) &&
			toks[i].Is(guard.ScriptIdent, "document") &&
			toks[i+1].Is(guard.ScriptPunct, ".") &&
			toks[i+2].Is(guard.ScriptIdent, "querySelectorAll") &&
			toks[i+3].Is(guard.ScriptPunct, "(") &&
			toks[i+4].Is(guard.ScriptString, fgAskingSelector) &&
			toks[i+5].Is(guard.ScriptPunct, ")") &&
			toks[i+6].Is(guard.ScriptPunct, ".") &&
			toks[i+7].Is(guard.ScriptIdent, "forEach") &&
			toks[i+8].Is(guard.ScriptPunct, "(") {
			if !fgAtStatementStart(toks, i, 0) {
				add("static/utils.js", `setUpSaveConfirmations uses unsupported wiring; iterate unconditionally with document.querySelectorAll("`+fgAskingSelector+`").forEach(function (form) { form.addEventListener("submit", function (event) { ... }); markFormReady(form); })`)
				return
			}
			forEachClose := fgMatchingBracket(toks, i+8)
			if forEachClose < 0 {
				add("static/utils.js", "setUpSaveConfirmations has an unclosed forEach call")
				return
			}
			if !fgAtStatementEnd(toks, forEachClose+1, len(toks)) {
				add("static/utils.js", `setUpSaveConfirmations uses unsupported wiring; iterate unconditionally with document.querySelectorAll("`+fgAskingSelector+`").forEach(function (form) { form.addEventListener("submit", function (event) { ... }); markFormReady(form); })`)
				return
			}
			formVar, paramCount, loopOpen, ok := fgParseInlineCallback(toks, i+9)
			if !ok || paramCount != 1 {
				add("static/utils.js", `setUpSaveConfirmations uses unsupported wiring; iterate with document.querySelectorAll("`+fgAskingSelector+`").forEach(function (form) { form.addEventListener("submit", function (event) { ... }); markFormReady(form); })`)
				return
			}
			loopClose := fgMatchingBracket(toks, loopOpen)
			if loopClose < 0 || forEachClose != loopClose+1 {
				add("static/utils.js", "setUpSaveConfirmations has an unclosed forEach callback")
				return
			}
			foundListener := false
			foundReadyAfterListener := false
			for k := loopOpen + 1; k < loopClose; k++ {
				if k+4 < loopClose &&
					toks[k].Is(guard.ScriptIdent, formVar) &&
					(k == loopOpen+1 || !toks[k-1].Is(guard.ScriptPunct, ".")) &&
					toks[k+1].Is(guard.ScriptPunct, ".") &&
					toks[k+2].Is(guard.ScriptIdent, "addEventListener") &&
					toks[k+3].Is(guard.ScriptPunct, "(") &&
					(toks[k+4].Is(guard.ScriptString, "submit") || toks[k+4].Is(guard.ScriptTemplate, "submit")) {
					if k+6 >= loopClose || !toks[k+5].Is(guard.ScriptPunct, ",") {
						add("static/utils.js", fmt.Sprintf(`setUpSaveConfirmations uses an unsupported submit listener callback on %s; pass an inline function (event) { ... } or (event) => { ... } callback`, formVar))
						return
					}
					_, _, cbOpen, cbOK := fgParseInlineCallback(toks, k+6)
					if !cbOK {
						add("static/utils.js", fmt.Sprintf(`setUpSaveConfirmations uses an unsupported submit listener callback on %s; pass an inline function (event) { ... } or (event) => { ... } callback`, formVar))
						return
					}
					cbClose := fgMatchingBracket(toks, cbOpen)
					callClose := fgMatchingBracket(toks, k+3)
					if cbClose < 0 || callClose < 0 || callClose >= loopClose {
						add("static/utils.js", fmt.Sprintf("setUpSaveConfirmations has an unclosed submit listener on %s", formVar))
						return
					}
					if callClose != cbClose+1 {
						add("static/utils.js", fmt.Sprintf(`setUpSaveConfirmations uses unsupported submit listener options on %s; register %s.addEventListener("submit", function (event) { ... }) with two arguments`, formVar, formVar))
						return
					}
					if !fgAtStatementStart(toks, k, loopOpen+1) || !fgAtStatementEnd(toks, callClose+1, loopClose) {
						add("static/utils.js", fmt.Sprintf(`setUpSaveConfirmations must register %s.addEventListener("submit", function (event) { ... }) as a standalone statement before calling markFormReady(%s)`, formVar, formVar))
						return
					}
					foundListener = true
					if fgHasMarkFormReadyAfter(toks, callClose+1, loopClose, formVar) {
						foundReadyAfterListener = true
					}
					k = callClose
					continue
				}
				if toks[k].Is(guard.ScriptPunct, "{") || toks[k].Is(guard.ScriptPunct, "(") {
					if end := fgMatchingBracket(toks, k); end >= 0 && end < loopClose {
						k = end
					}
					continue
				}
				if next, skipped := fgSkipControlStmt(toks, k, loopClose); skipped {
					if fgRangeHasReturn(toks, k, next) {
						break
					}
					k = next
					continue
				}
				if toks[k].Is(guard.ScriptIdent, "return") || toks[k].Is(guard.ScriptIdent, "throw") {
					break
				}
			}
			if !foundListener {
				add("static/utils.js", fmt.Sprintf(`setUpSaveConfirmations does not attach a submit listener to %s before calling markFormReady(%s); register %s.addEventListener("submit", function (event) { ... }) first`, formVar, formVar, formVar))
			} else if !foundReadyAfterListener {
				add("static/utils.js", fmt.Sprintf(`setUpSaveConfirmations does not call markFormReady(%s) unconditionally after attaching its submit listener; place if (typeof markFormReady === "function") { markFormReady(%s); } directly after %s.addEventListener("submit", ...)`, formVar, formVar, formVar))
			}
			return
		}
		if end, skipped := fgSkipNestedFunctionBody(toks, i, len(toks)); skipped {
			i = end
			continue
		}
		if toks[i].Is(guard.ScriptPunct, "{") || toks[i].Is(guard.ScriptPunct, "(") {
			if end := fgMatchingBracket(toks, i); end >= 0 && end < len(toks) {
				i = end
			}
			continue
		}
		if next, skipped := fgSkipControlStmt(toks, i, len(toks)); skipped {
			if _, hasExit := fgBlockHasDirectExit(toks, i, min(next+1, len(toks))); hasExit {
				break
			}
			i = next
			continue
		}
		if toks[i].Kind == guard.ScriptIdent && (i == 0 || !toks[i-1].Is(guard.ScriptPunct, ".")) {
			if toks[i].Text == "try" || toks[i].Text == "finally" || toks[i].Text == "do" {
				next := fgSkipConditionalBody(toks, i+1, len(toks))
				if _, hasExit := fgBlockHasDirectExit(toks, i+1, min(next+1, len(toks))); hasExit {
					break
				}
				i = next
				continue
			}
			if toks[i].Text == "return" || toks[i].Text == "throw" {
				break
			}
		}
	}
	if !strings.Contains(body, `"`+fgAskingSelector+`"`) {
		add("static/utils.js", "setUpSaveConfirmations no longer selects "+fgAskingSelector)
	} else {
		add("static/utils.js", `setUpSaveConfirmations uses unsupported wiring; iterate with document.querySelectorAll("`+fgAskingSelector+`").forEach(function (form) { form.addEventListener("submit", function (event) { ... }); markFormReady(form); })`)
	}
}

func checkFormGuardScripts(static fs.FS, counts *formGuardCounts, add func(string, string)) (map[string][]string, error) {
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
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("walking static scripts: static/form-guard.js: %w", err)
	}
	if b, err := fs.ReadFile(static, "static/utils.js"); err == nil {
		counts.hasUtils = true
		if _, body, ok := functionBody(string(b), "setUpSaveConfirmations"); !ok {
			add("static/utils.js", "declares no setUpSaveConfirmations function")
		} else {
			checkSetUpSaveConfirmations(body, add)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("walking static scripts: static/utils.js: %w", err)
	}
	if b, err := fs.ReadFile(static, "static/shell.js"); err == nil {
		counts.hasShell = true
		if !strings.Contains(string(b), "setUpSaveConfirmations()") {
			add("static/shell.js", "does not call setUpSaveConfirmations()")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("walking static scripts: static/shell.js: %w", err)
	}

	takeoversByScript := map[string][]string{}
	if err := fs.WalkDir(static, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("%s: %w", p, walkErr)
		}
		if d.IsDir() || !strings.HasSuffix(p, ".js") || strings.HasPrefix(p, "static/vendor/") {
			return nil
		}
		if p == "static/form-guard.js" || p == "static/utils.js" {
			return nil
		}
		b, readErr := fs.ReadFile(static, p)
		if readErr != nil {
			return fmt.Errorf("%s: %w", p, readErr)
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
				add(p, fmt.Sprintf(`takes over %s's submission without calling markFormReady(%s) unconditionally after registering its submit listener; place if (typeof markFormReady === "function") { markFormReady(%s); } directly after %s.addEventListener("submit", ...)`, tk.varName, tk.varName, tk.varName, tk.varName))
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
	}); err != nil {
		return nil, fmt.Errorf("walking static scripts: %w", err)
	}
	return takeoversByScript, nil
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
		if s.typeUnsupported && s.src != "/static/form-guard.js" {
			add(filePath, `script tag uses an unsupported type attribute; omit type for classic scripts or use type="application/json" for JSON data`)
		}
	}
}

func findFormGuardFaults(templates fs.FS, static fs.FS) ([]formGuardFault, formGuardCounts, error) {
	var faults []formGuardFault
	var counts formGuardCounts
	add := func(p, why string) { faults = append(faults, formGuardFault{p, why}) }
	takeoversByScript, err := checkFormGuardScripts(static, &counts, add)
	if err != nil {
		return nil, counts, err
	}

	layoutsBySlot := map[string]fgLayoutInfo{}
	partials := map[string]fgParsedTree{}
	type pageDoc struct {
		path    string
		defines []string
		head    fgParsedTree
		parsed  fgParsedTree
	}
	var pages []pageDoc
	var nextCondID int
	err = fs.WalkDir(templates, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("%s: %w", p, walkErr)
		}
		if d.IsDir() || !strings.HasSuffix(p, ".html") {
			return nil
		}
		b, readErr := fs.ReadFile(templates, p)
		if readErr != nil {
			return fmt.Errorf("%s: %w", p, readErr)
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
			info := analyzeFormGuardLayout(p, parsed)
			for _, sf := range info.slotFaults {
				add(p, sf)
			}
			if info.slot != "" {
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
			var headParsed fgParsedTree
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
				dst := &merged
				if name == "head" {
					dst = &headParsed
				}
				dst.forms = append(dst.forms, parsed.forms...)
				dst.scripts = append(dst.scripts, parsed.scripts...)
				dst.calls = append(dst.calls, parsed.calls...)
				dst.seenHead = dst.seenHead || parsed.seenHead
				dst.seenHTML = dst.seenHTML || parsed.seenHTML
			}
			fgCheckFormMarkup(p, headParsed.forms, &counts, add)
			fgCheckFormMarkup(p, merged.forms, &counts, add)
			fgCheckScriptMarkup(p, headParsed.scripts, add)
			fgCheckScriptMarkup(p, merged.scripts, add)
			pages = append(pages, pageDoc{path: p, defines: defines, head: headParsed, parsed: merged})
		}
		return nil
	})
	if err != nil {
		return nil, counts, fmt.Errorf("walking templates: %w", err)
	}

	checkedGuard := map[string]bool{}
	checkedShell := map[string]bool{}
	checkedHeadSlot := map[string]bool{}
	checkedExtraSlot := map[string]bool{}
	for _, pg := range pages {
		layout, hasLayout := fgLayoutInfo{}, false
		for _, def := range pg.defines {
			if l, ok := layoutsBySlot[def]; ok {
				layout, hasLayout = l, true
				break
			}
		}
		if !hasLayout && pg.parsed.seenHTML {
			layout = analyzeFormGuardLayout(pg.path, pg.parsed)
		}
		headInvoked := (hasLayout || pg.parsed.seenHTML) && layout.invokesHeadWithRoot

		expandTree := func(tree fgParsedTree) ([]fgFormTag, []fgScriptTag) {
			forms := slices.Clone(tree.forms)
			scripts := slices.Clone(tree.scripts)
			visited := map[string]bool{}
			var expandCalls func(calls []fgTemplateCall, outer []fgCond, outerReassigned bool, scope, unsupportedCall string, outerUnsupported []string)
			expandCalls = func(calls []fgTemplateCall, outer []fgCond, outerReassigned bool, scope, unsupportedCall string, outerUnsupported []string) {
				appendUnique := func(dst []string, item string) []string {
					if item == "" || slices.Contains(dst, item) {
						return dst
					}
					return append(dst, item)
				}
				for _, call := range calls {
					part, ok := partials[call.name]
					if !ok || visited[call.name] {
						continue
					}
					visited[call.name] = true
					prefix := append(slices.Clone(outer), call.conds...)
					prefixReassigned := outerReassigned || call.reassignedRoot
					childScope := scope
					childUnsupported := unsupportedCall
					if childUnsupported == "" {
						if call.argSupported {
							childScope = scope + call.argPath
						} else {
							childUnsupported = call.name
						}
					}
					remap := map[string]string{}
					remapConds := func(cs []fgCond) ([]fgCond, bool) {
						out := make([]fgCond, len(cs))
						usedUnsupported := false
						for i, c := range cs {
							switch {
							case childUnsupported != "":
								usedUnsupported = true
								mapped, ok := remap[c.expr]
								if !ok {
									nextCondID++
									mapped = fmt.Sprintf("#%d", nextCondID)
									remap[c.expr] = mapped
								}
								c.expr = mapped
							case strings.HasPrefix(c.expr, "#"):
								mapped, ok := remap[c.expr]
								if !ok {
									nextCondID++
									mapped = fmt.Sprintf("#%d", nextCondID)
									remap[c.expr] = mapped
								}
								c.expr = mapped
							case strings.HasPrefix(c.expr, "$"):
								c.expr = childScope + strings.TrimPrefix(c.expr, "$")
							}
							out[i] = c
						}
						return out, usedUnsupported
					}
					for _, f := range part.forms {
						remapped, usedUnsupported := remapConds(f.conds)
						f.conds = append(slices.Clone(prefix), remapped...)
						f.reassignedRoot = f.reassignedRoot || prefixReassigned
						f.unsupportedCalls = slices.Clone(outerUnsupported)
						if usedUnsupported {
							f.unsupportedCalls = appendUnique(f.unsupportedCalls, childUnsupported)
						}
						forms = append(forms, f)
					}
					for _, s := range part.scripts {
						remapped, usedUnsupported := remapConds(s.conds)
						s.conds = append(slices.Clone(prefix), remapped...)
						s.reassignedRoot = s.reassignedRoot || prefixReassigned
						s.unsupportedCalls = slices.Clone(outerUnsupported)
						if usedUnsupported {
							s.unsupportedCalls = appendUnique(s.unsupportedCalls, childUnsupported)
						}
						scripts = append(scripts, s)
					}
					for _, sc := range part.calls {
						remapped, usedUnsupported := remapConds(sc.conds)
						sc.conds = remapped
						subOuterUnsupported := slices.Clone(outerUnsupported)
						if usedUnsupported {
							subOuterUnsupported = appendUnique(subOuterUnsupported, childUnsupported)
						}
						expandCalls([]fgTemplateCall{sc}, prefix, prefixReassigned, childScope, childUnsupported, subOuterUnsupported)
					}
					delete(visited, call.name)
				}
			}
			expandCalls(tree.calls, nil, false, "$", "", nil)
			return forms, scripts
		}

		allForms, allScripts := expandTree(pg.parsed)
		headForms, headScripts := expandTree(pg.head)
		for i := range headScripts {
			headScripts[i].inHead = true
		}
		if headInvoked {
			allForms = append(allForms, headForms...)
			allScripts = append(allScripts, headScripts...)
		}

		var pageScripts []fgScriptTag
		for _, s := range allScripts {
			if !s.isJSON && !s.srcUnsupported && !s.typeUnsupported && strings.HasPrefix(s.src, "/static/pages/") && strings.HasSuffix(s.src, ".js") {
				pageScripts = append(pageScripts, s)
			}
		}

		// Direction 1 (scripts -> templates): every form a loaded page script takes over must carry
		// data-script-submit on every branch where the script applies, and a target form must be
		// drawn on every branch where the script loads.
		for _, s := range pageScripts {
			takeoverIDs := takeoversByScript[s.src]
			if len(takeoverIDs) > 0 {
				if s.inHead && (!s.hasDefer || s.hasAsync) {
					add(pg.path, fmt.Sprintf(`takeover script %s in <head> must carry defer without async so it runs after the form is parsed; write <script src="{{ asset %q }}" defer></script>`, s.src, s.src))
				}
				if s.reassignedRoot {
					add(pg.path, fmt.Sprintf(`script %s uses reassigned $ in a template condition; keep $ bound to the root data or bind a named variable instead`, s.src))
				}
				for _, callName := range s.unsupportedCalls {
					add(pg.path, fmt.Sprintf(`script %s depends on template call %q with an unsupported data argument; pass ".", "$", or a field path`, s.src, callName))
				}
			}
			for _, formID := range takeoverIDs {
				matched := false
				var matchedConds [][]fgCond
				for _, f := range allForms {
					if f.id != formID || !fgCondsCompatible(f.conds, s.conds) {
						continue
					}
					matched = true
					matchedConds = append(matchedConds, f.conds)
					if !f.hasScriptSubmit {
						add(pg.path, fmt.Sprintf("form #%s is taken over by %s but lacks data-script-submit", formID, s.src))
					}
				}
				if !matched {
					add(pg.path, fmt.Sprintf("loads %s which takes over #%s, but draws no form with that id", s.src, formID))
				} else if !fgCondsCoveredBy(s.conds, matchedConds) {
					add(pg.path, fmt.Sprintf("loads %s which takes over #%s, but #%s is not drawn on every branch where the script loads", s.src, formID, formID))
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
			if f.reassignedRoot {
				add(pg.path, fmt.Sprintf(`%s uses reassigned $ in a template condition; keep $ bound to the root data or bind a named variable instead`, fgFormLabel(f)))
			}
			for _, callName := range f.unsupportedCalls {
				add(pg.path, fmt.Sprintf(`%s depends on template call %q with an unsupported data argument; pass ".", "$", or a field path`, fgFormLabel(f), callName))
			}
			if f.id == "" {
				if !f.idUnsupported {
					add(pg.path, "carries data-script-submit on a form with no id, so no page script can take it over")
				}
				continue
			}
			var coveringConds [][]fgCond
			narrowScript := ""
			for _, s := range pageScripts {
				if !slices.Contains(takeoversByScript[s.src], f.id) {
					continue
				}
				coveringConds = append(coveringConds, s.conds)
				if narrowScript == "" {
					narrowScript = s.src
				}
			}
			if len(coveringConds) == 0 {
				add(pg.path, fmt.Sprintf("form #%s carries data-script-submit, but no script loaded by this page takes it over", f.id))
			} else if !fgCondsCoveredBy(f.conds, coveringConds) {
				add(pg.path, fmt.Sprintf("form #%s carries data-script-submit, but %s is not loaded on every branch where the form renders; load the script unconditionally or under the same condition as the form", f.id, narrowScript))
			}
		}

		if !hasAsking && !hasScriptSubmit {
			continue
		}
		if !hasLayout && !pg.parsed.seenHTML {
			add(pg.path, "draws a held form without a layout that loads form-guard.js")
			continue
		}
		if (!layout.hasHeadCall || layout.headCallCount > 1) && !checkedHeadSlot[layout.path] {
			headSuppliesTakeover := false
			for _, s := range headScripts {
				if s.isJSON || s.srcUnsupported || s.typeUnsupported {
					continue
				}
				takeoverIDs := takeoversByScript[s.src]
				for _, f := range allForms {
					if f.hasScriptSubmit && f.id != "" && slices.Contains(takeoverIDs, f.id) {
						headSuppliesTakeover = true
						break
					}
				}
				if headSuppliesTakeover {
					break
				}
			}
			if headSuppliesTakeover {
				checkedHeadSlot[layout.path] = true
				if !layout.hasHeadCall {
					add(layout.path, `draws a held form (e.g. `+pg.path+`) whose takeover script is defined in {{define "head"}} without invoking {{ template "head" . }} unconditionally with root data`)
				} else {
					add(layout.path, fmt.Sprintf(`draws a held form (e.g. %s) whose takeover script is defined in {{define "head"}} while invoking {{ template "head" . }} %d times; invoke {{ template "head" . }} once`, pg.path, layout.headCallCount))
				}
			}
		}
		for _, c := range layout.calls {
			if c.name == "head" || c.name == "page" || c.name == "body" || !slices.Contains(pg.defines, c.name) {
				continue
			}
			key := layout.path + ":" + c.name
			if checkedExtraSlot[key] {
				continue
			}
			checkedExtraSlot[key] = true
			if len(c.conds) > 0 {
				add(layout.path, fmt.Sprintf("calls layout slot {{ template %q . }} conditionally; invoke {{ template %q . }} unconditionally in the layout", c.name, c.name))
			} else if !c.argSupported || c.argPath != "" {
				add(layout.path, fmt.Sprintf("calls layout slot {{ template %q }} with non-root data; invoke {{ template %q . }} with the root data", c.name, c.name))
			}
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
		r.Fatalf("form guard: %v", err)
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

	t.Run("root .Enabled and $.Enabled match when $ is not reassigned", func(t *testing.T) {
		rootTemplates, rootStatic := formGuardFixture(map[string]string{
			"template/admin_conditional_list.html": `{{define "head"}}
{{ if .Enabled }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ if $.Enabled }}
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
{{end}}`,
		})
		rootReport := guard.Run(func(r guard.Reporter) {
			assertFormGuard(r, 2, 3, 2, rootTemplates, rootStatic)
		})
		assert.False(t, rootReport.Failed(), rootReport.Text())
	})

	t.Run("top-level immediately invoked wrapper passes", func(t *testing.T) {
		iifeTemplates, iifeStatic := formGuardFixture(map[string]string{
			"static/pages/list.js": `(function () {
  const listForm = document.getElementById("listForm");
  if (!listForm) {
    return;
  }
  listForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(listForm);
  }
})();`,
		})
		iifeReport := guard.Run(func(r guard.Reporter) {
			assertFormGuard(r, 2, 3, 2, iifeTemplates, iifeStatic)
		})
		assert.False(t, iifeReport.Failed(), iifeReport.Text())
	})

	t.Run("top-level IIFE after function declaration, block boundary, and element null checks passes", func(t *testing.T) {
		boundaryTemplates, boundaryStatic := formGuardFixture(map[string]string{
			"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
<div id="listStatus"></div>
<form id="listForm" novalidate data-script-submit{{ if .isSystem }} data-confirm-always="warn"{{ end }}></form>
{{end}}`,
			"template/admin_conditional_list.html": `{{define "head"}}
{{ if not .isPublic }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ if .isPublic }}
<p>Unavailable</p>
{{ else }}
<div id="listStatus"></div>
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
{{end}}`,
			"static/pages/list.js": `function helper(value) {
  return value;
}

if (typeof window !== "undefined") {
  helper("ready");
}

(function () {
  const listForm = document.getElementById("listForm");
  const status = document.getElementById("listStatus");
  if (!listForm || !status) {
    return;
  }
  if (status) {
    status.textContent = "";
  }
  listForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(listForm);
  }
})();`,
		})
		boundaryReport := guard.Run(func(r guard.Reporter) {
			assertFormGuard(r, 2, 3, 2, boundaryTemplates, boundaryStatic)
		})
		assert.False(t, boundaryReport.Failed(), boundaryReport.Text())
	})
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
		{
			name: "conditional expression preventDefault is rejected as unsupported",
			overrides: map[string]string{
				"template/admin_cond_cancel.html": `{{define "head"}}
<script src="{{ asset "/static/pages/cond-cancel.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="condForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/cond-cancel.js": `
const condForm = document.getElementById("condForm");
condForm.addEventListener("submit", function (event) {
  pending && event.preventDefault();
});
if (typeof markFormReady === "function") {
  markFormReady(condForm);
}`,
			},
			want: "unsupported submit cancellation on condForm",
		},
		{
			name: "returned expression preventDefault on an unmarked form is rejected as unsupported",
			overrides: map[string]string{
				"template/admin_return_cancel.html": `{{define "head"}}
<script src="{{ asset "/static/pages/return-cancel.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="returnForm" novalidate></form>
{{end}}`,
				"static/pages/return-cancel.js": `
const returnForm = document.getElementById("returnForm");
returnForm.addEventListener("submit", function (event) {
  return event.preventDefault();
});`,
			},
			want: "unsupported submit cancellation on returnForm",
		},
		{
			name: "markFormReady called inside submit listener does not release form",
			overrides: map[string]string{
				"static/pages/list.js": `
const listForm = document.getElementById("listForm");
listForm.addEventListener("submit", function (event) {
  event.preventDefault();
  if (typeof markFormReady === "function") {
    markFormReady(listForm);
  }
  save();
});`,
			},
			want: "without calling markFormReady(listForm)",
		},
		{
			name: "markFormReady called before submit listener registration",
			overrides: map[string]string{
				"static/pages/list.js": `
const listForm = document.getElementById("listForm");
if (typeof markFormReady === "function") {
  markFormReady(listForm);
}
listForm.addEventListener("submit", function (event) {
  event.preventDefault();
  save();
});`,
			},
			want: "without calling markFormReady(listForm)",
		},
		{
			name: "utils.js calls markFormReady without attaching submit listener",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
  });
}
`,
			},
			want: "does not attach a submit listener to form",
		},
		{
			name: "utils.js calls markFormReady before attaching submit listener",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
    form.addEventListener("submit", function () {});
  });
}
`,
			},
			want: "does not call markFormReady(form)",
		},
		{
			name: "partial condition on child data does not match root script condition",
			overrides: map[string]string{
				"template/partials/child_list.html": `{{define "child_list"}}
{{ if .Enabled }}
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
{{end}}`,
				"template/admin_conditional_list.html": `{{define "head"}}
{{ if .Enabled }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ template "child_list" .Child }}
{{end}}`,
			},
			want:     "is not loaded on every branch where the form renders",
			alsoWant: "is not drawn on every branch where the script loads",
		},
		{
			name: "partial called with unsupported data argument for conditional form",
			overrides: map[string]string{
				"template/partials/child_list.html": `{{define "child_list"}}
{{ if .Enabled }}
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
{{end}}`,
				"template/admin_conditional_list.html": `{{define "head"}}
{{ if .Enabled }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ template "child_list" (args .Enabled) }}
{{end}}`,
			},
			want:     "unsupported data argument",
			alsoWant: "is not loaded on every branch where the form renders",
		},
		{
			name: "unconditional takeover script with conditional target form",
			overrides: map[string]string{
				"template/admin_conditional_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer></script>
{{end}}
{{define "page"}}
{{ if .isPublic }}
<p>Unavailable</p>
{{ else }}
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
{{end}}`,
			},
			want: "#listForm is not drawn on every branch where the script loads",
		},
		{
			name: "reassigned $ condition in page does not match root script condition",
			overrides: map[string]string{
				"template/admin_conditional_list.html": `{{define "head"}}
{{ if .Enabled }}<script src="{{ asset "/static/pages/list.js" }}" defer></script>{{ end }}
{{end}}
{{define "page"}}
{{ $ = .Child }}
{{ if $.Enabled }}
<form id="listForm" novalidate data-script-submit></form>
{{ end }}
{{end}}`,
			},
			want:     "uses reassigned $",
			alsoWant: "is not loaded on every branch where the form renders",
		},
		{
			name: "form-guard.js carries type=module",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script type="module" src="{{ asset "/static/form-guard.js" }}"></script>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
  {{ template "head" . }}
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: "must be a parser-blocking classic script without a type attribute",
		},
		{
			name: "loop that can return before preventDefault is rejected as unsupported",
			overrides: map[string]string{
				"template/admin_loop_cancel.html": `{{define "head"}}
<script src="{{ asset "/static/pages/loop-cancel.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="loopForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/loop-cancel.js": `
const loopForm = document.getElementById("loopForm");
loopForm.addEventListener("submit", function (event) {
  while (pending) {
    return;
  }
  event.preventDefault();
  save();
});
if (typeof markFormReady === "function") {
  markFormReady(loopForm);
}`,
			},
			want: "unsupported submit cancellation on loopForm",
		},
		{
			name: "early return branch before typeof markFormReady guard does not release form",
			overrides: map[string]string{
				"static/pages/list.js": `
(function () {
  const listForm = document.getElementById("listForm");
  listForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (pending) {
    return;
  }
  if (typeof markFormReady === "function") {
    markFormReady(listForm);
  }
})();`,
			},
			want: "without calling markFormReady(listForm)",
		},
		{
			name: "early return branch inside typeof markFormReady guard does not release form",
			overrides: map[string]string{
				"static/pages/list.js": `
(function () {
  const listForm = document.getElementById("listForm");
  listForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    if (pending) {
      return;
    }
    markFormReady(listForm);
  }
})();`,
			},
			want: "without calling markFormReady(listForm)",
		},
		{
			name: "utils.js guards submit listener registration behind short-circuit expression",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    enabled && form.addEventListener("submit", function () {});
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
  });
}
`,
			},
			want: "as a standalone statement",
		},
		{
			name: "page script guards submit listener registration behind short-circuit expression",
			overrides: map[string]string{
				"template/admin_cond_register.html": `{{define "head"}}
<script src="{{ asset "/static/pages/cond-register.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="condRegForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/cond-register.js": `
const condRegForm = document.getElementById("condRegForm");
enabled && condRegForm.addEventListener("submit", function (event) {
  event.preventDefault();
  save();
});
if (typeof markFormReady === "function") {
  markFormReady(condRegForm);
}`,
			},
			want: "unsupported submit listener expression on condRegForm",
		},
		{
			name: "layout calls head slot conditionally",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
  {{ if .Enabled }}{{ template "head" . }}{{ end }}
</head><body>{{ template "page" . }}</body></html>`,
			},
			want:     `calls layout slot {{ template "head" . }} conditionally`,
			alsoWant: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "layout calls head slot with non-root data",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
  {{ template "head" .Child }}
</head><body>{{ template "page" . }}</body></html>`,
			},
			want:     `calls layout slot {{ template "head" }} with non-root data`,
			alsoWant: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "layout omits head slot supplying takeover script",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
</head><body>{{ template "page" . }}</body></html>`,
			},
			want:     `without invoking {{ template "head" . }} unconditionally with root data`,
			alsoWant: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "labeled break between submit listener and markFormReady does not release form",
			overrides: map[string]string{
				"template/admin_break_ready.html": `{{define "head"}}
<script src="{{ asset "/static/pages/break-ready.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="breakForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/break-ready.js": `
outer: {
  const breakForm = document.getElementById("breakForm");
  breakForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  break outer;
  if (typeof markFormReady === "function") {
    markFormReady(breakForm);
  }
}`,
			},
			want:     "without calling markFormReady(breakForm)",
			alsoWant: "unsupported enclosing block for submit listener on breakForm",
		},
		{
			name: "loop continue between submit listener and markFormReady does not release form",
			overrides: map[string]string{
				"template/admin_continue_ready.html": `{{define "head"}}
<script src="{{ asset "/static/pages/continue-ready.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="continueForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/continue-ready.js": `
for (let i = 0; i < 1; i++) {
  const continueForm = document.getElementById("continueForm");
  continueForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  continue;
  if (typeof markFormReady === "function") {
    markFormReady(continueForm);
  }
}`,
			},
			want:     "without calling markFormReady(continueForm)",
			alsoWant: "unsupported enclosing block for submit listener on continueForm",
		},
		{
			name: "passive submit listener option on takeover form is rejected",
			overrides: map[string]string{
				"template/admin_passive_submit.html": `{{define "head"}}
<script src="{{ asset "/static/pages/passive-submit.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="passiveForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/passive-submit.js": `
const passiveForm = document.getElementById("passiveForm");
passiveForm.addEventListener("submit", function (event) {
  event.preventDefault();
  save();
}, { passive: true });
if (typeof markFormReady === "function") {
  markFormReady(passiveForm);
}`,
			},
			want:     "unsupported submit listener options on passiveForm",
			alsoWant: "form #passiveForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "extra submit listener option on takeover form is rejected",
			overrides: map[string]string{
				"template/admin_extra_opt_submit.html": `{{define "head"}}
<script src="{{ asset "/static/pages/extra-opt-submit.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="extraOptForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/extra-opt-submit.js": `
const extraOptForm = document.getElementById("extraOptForm");
extraOptForm.addEventListener("submit", function (event) {
  event.preventDefault();
  save();
}, true);
if (typeof markFormReady === "function") {
  markFormReady(extraOptForm);
}`,
			},
			want:     "unsupported submit listener options on extraOptForm",
			alsoWant: "form #extraOptForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "utils.js passes passive option to submit listener",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    form.addEventListener("submit", function () {}, { passive: true });
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
  });
}
`,
			},
			want: "uses unsupported submit listener options on form",
		},
		{
			name: "conditional enclosing block around takeover submit listener and markFormReady is rejected",
			overrides: map[string]string{
				"template/admin_cond_block.html": `{{define "head"}}
<script src="{{ asset "/static/pages/cond-block.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="condBlockForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/cond-block.js": `
const condBlockForm = document.getElementById("condBlockForm");
if (enabled) {
  condBlockForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(condBlockForm);
  }
}`,
			},
			want:     "unsupported enclosing block for submit listener on condBlockForm",
			alsoWant: "form #condBlockForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "conditional enclosing block inside an immediately invoked function is rejected",
			overrides: map[string]string{
				"template/admin_iife_cond_block.html": `{{define "head"}}
<script src="{{ asset "/static/pages/iife-cond-block.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="iifeCondForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/iife-cond-block.js": `
(function () {
  const iifeCondForm = document.getElementById("iifeCondForm");
  if (enabled) {
    iifeCondForm.addEventListener("submit", function (event) {
      event.preventDefault();
      save();
    });
    if (typeof markFormReady === "function") {
      markFormReady(iifeCondForm);
    }
  }
})();`,
			},
			want:     "unsupported enclosing block for submit listener on iifeCondForm",
			alsoWant: "form #iifeCondForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "layout invokes head slot twice when supplying a takeover script",
			overrides: map[string]string{
				"template/layouts/menu_layout.html": `<!DOCTYPE html><html><head>
  <script src="{{ asset "/static/form-guard.js" }}"></script>
  <script type="application/json" id="js-i18n">{}</script>
  <script src="{{ asset "/static/utils.js" }}" defer></script>
  <script src="{{ asset "/static/shell.js" }}" defer></script>
  {{ template "head" . }}
  {{ template "head" . }}
</head><body>{{ template "page" . }}</body></html>`,
			},
			want: `while invoking {{ template "head" . }} 2 times`,
		},
		{
			name: "classic head takeover script omits defer",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}"></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "must carry defer without async",
		},
		{
			name: "classic head takeover script carries async alongside defer",
			overrides: map[string]string{
				"template/admin_list.html": `{{define "head"}}
<script src="{{ asset "/static/pages/list.js" }}" defer async></script>
{{end}}
{{define "page"}}
<form id="listForm" novalidate data-script-submit></form>
{{end}}`,
			},
			want: "must carry defer without async",
		},
		{
			name: "variable name reused in a second immediately invoked function does not credit the first listener",
			overrides: map[string]string{
				"static/pages/list.js": `(function () {
  const listForm = document.getElementById("otherForm");
  listForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(listForm);
  }
})();
(function () {
  const listForm = document.getElementById("listForm");
})();`,
			},
			want:     "loads /static/pages/list.js which takes over #otherForm, but draws no form with that id",
			alsoWant: "form #listForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "reassigned variable binding in listener scope is rejected as ambiguous",
			overrides: map[string]string{
				"template/admin_ambig_bind.html": `{{define "head"}}
<script src="{{ asset "/static/pages/ambig-bind.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="ambigForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/ambig-bind.js": `(function () {
  let ambigForm = document.getElementById("otherForm");
  ambigForm = document.getElementById("ambigForm");
  ambigForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(ambigForm);
  }
})();`,
			},
			want:     "ambiguous binding for submit listener target ambigForm",
			alsoWant: "form #ambigForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "state-dependent early return before submit listener is rejected",
			overrides: map[string]string{
				"template/admin_early_exit.html": `{{define "head"}}
<script src="{{ asset "/static/pages/early-exit.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="earlyExitForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/early-exit.js": `(function () {
  const earlyExitForm = document.getElementById("earlyExitForm");
  if (!earlyExitForm || earlyExitForm.dataset.pending === "true") {
    return;
  }
  earlyExitForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(earlyExitForm);
  }
})();`,
			},
			want:     "unsupported early exit before submit listener on earlyExitForm",
			alsoWant: "form #earlyExitForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "early return on variable derived from continued getElementById initializer is rejected",
			overrides: map[string]string{
				"template/admin_derived_early_exit.html": `{{define "head"}}
<script src="{{ asset "/static/pages/derived-early-exit.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="derivedExitForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/derived-early-exit.js": `(function () {
  const derivedExitForm = document.getElementById("derivedExitForm");
  const enabled = document.getElementById("derivedExitForm").dataset.enabled === "true";
  if (!enabled) {
    return;
  }
  derivedExitForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(derivedExitForm);
  }
})();`,
			},
			want:     "unsupported early exit before submit listener on derivedExitForm",
			alsoWant: "form #derivedExitForm carries data-script-submit, but no script loaded by this page takes it over",
		},
		{
			name: "utils.js wraps save confirmations loop in a conditional",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  if (document.body.dataset.confirmations === "on") {
    document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
      form.addEventListener("submit", function () {});
      if (typeof markFormReady === "function") {
        markFormReady(form);
      }
    });
  }
}
`,
			},
			want: "setUpSaveConfirmations uses unsupported wiring",
		},
		{
			name: "utils.js returns conditionally before save confirmations loop",
			overrides: map[string]string{
				"static/utils.js": `function setUpSaveConfirmations() {
  if (document.body.dataset.confirmations !== "on") {
    return;
  }
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    form.addEventListener("submit", function () {});
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
  });
}
`,
			},
			want: "setUpSaveConfirmations uses unsupported wiring",
		},
		{
			name: "unterminated object literal before top-level immediately invoked function is rejected",
			overrides: map[string]string{
				"template/admin_obj_iife.html": `{{define "head"}}
<script src="{{ asset "/static/pages/obj-iife.js" }}" defer></script>
{{end}}
{{define "page"}}
<form id="objForm" novalidate data-script-submit></form>
{{end}}`,
				"static/pages/obj-iife.js": `const options = {}
(function () {
  const objForm = document.getElementById("objForm");
  if (!objForm) {
    return;
  }
  objForm.addEventListener("submit", function (event) {
    event.preventDefault();
    save();
  });
  if (typeof markFormReady === "function") {
    markFormReady(objForm);
  }
})();`,
			},
			want:     "unsupported enclosing block for submit listener on objForm",
			alsoWant: "form #objForm carries data-script-submit, but no script loaded by this page takes it over",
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

type failReadFS struct {
	base     fstest.MapFS
	failPath string
}

func (f failReadFS) Open(name string) (fs.File, error) {
	if name == f.failPath {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.base.Open(name)
}

func (f failReadFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return f.base.ReadDir(name)
}

// TestFormGuard_AWalkThatReachesNothingIsFatal pins the fatal boundaries: unreadable or empty
// trees, missing scripts, late static-file read errors, and fewer asking forms, script-submit
// forms, or takeover page scripts than expected.
func TestFormGuard_AWalkThatReachesNothingIsFatal(t *testing.T) {
	okTemplates, okStatic := formGuardFixture(nil)
	noGuardTemplates, noGuardStatic := formGuardFixture(map[string]string{"static/form-guard.js": ""})
	lateTemplates, lateStaticMap := formGuardFixture(map[string]string{"static/zz-unreadable.js": "// unreadable"})
	lateStatic := failReadFS{base: lateStaticMap, failPath: "static/zz-unreadable.js"}

	for name, tc := range map[string]struct {
		templates           fs.FS
		static              fs.FS
		leastAsking         int
		leastScriptSubmit   int
		leastTakeoverScript int
		want                []string
	}{
		"unreadable templates":            {unreadableFS{}, okStatic, 1, 1, 1, []string{"walking templates"}},
		"empty templates":                 {fstest.MapFS{}, okStatic, 1, 1, 1, nil},
		"missing form-guard.js":           {noGuardTemplates, noGuardStatic, 1, 1, 1, nil},
		"late static script read error":   {lateTemplates, lateStatic, 2, 3, 2, []string{"walking static scripts", "static/zz-unreadable.js"}},
		"fewer asking forms found":        {okTemplates, okStatic, 99, 1, 1, nil},
		"fewer script-submit forms found": {okTemplates, okStatic, 1, 99, 1, nil},
		"fewer takeover scripts found":    {okTemplates, okStatic, 1, 1, 99, nil},
	} {
		t.Run(name, func(t *testing.T) {
			report := guard.Run(func(r guard.Reporter) {
				assertFormGuard(r, tc.leastAsking, tc.leastScriptSubmit, tc.leastTakeoverScript, tc.templates, tc.static)
			})
			assert.True(t, report.Stopped, report.Text())
			for _, w := range tc.want {
				assert.Contains(t, report.Text(), w)
			}
		})
	}
}
