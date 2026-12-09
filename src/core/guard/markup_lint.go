package guard

import (
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/template/parse"

	"golang.org/x/net/html"
)

const (
	// markupValPlaceholder replaces a printing {{ ... }} action when flattening a template branch,
	// distinct from nested branches and template calls so <html> lang/dir checks accept only a
	// single value action.
	markupValPlaceholder = "\x1e"
	// markupTemplatePlaceholder replaces a {{ template ... }} call when flattening a branch.
	markupTemplatePlaceholder = "\x1d"
)

// htmlVoidElements are the HTML void elements (WHATWG HTML §13.1.2), which take no end tag.
var htmlVoidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true,
}

// AssertWellFormedTemplates holds every template under root in fsys to well-formed HTML balance,
// duplicate-attribute checks, and dynamic lang and dir on <html> (#617, #645, #936).
//
// Each template is read branch by branch with no composition and no rendering: Go's parse tree
// yields every define body and every arm of if, with and range, each flattened with distinct
// placeholders for value actions and nested branches and tokenized with golang.org/x/net/html:
//   - every element a branch opens is closed in that branch, in order;
//   - a void element is never closed, and a trailing /> closes an element only inside SVG (with
//     open <svg> context carried into nested branches);
//   - no attribute appears twice on one element, including through a branch inside the start tag
//     (with the arms of one if/else read apart);
//   - <html> writes lang and dir, each as a single value action, never a literal or a branch
//     choosing between literals.
//
// A missing root or a walk reaching no .html file is fatal, because nothing would be checked.
func AssertWellFormedTemplates(t *testing.T, fsys fs.FS, root string) {
	t.Helper()

	assertWellFormedTemplates(t, fsys, root)
}

// assertWellFormedTemplates is the reporting half, failing through a Reporter so a rule test can
// drive it against fixture trees. See Reporter in guard.go.
func assertWellFormedTemplates(r Reporter, fsys fs.FS, root string) {
	r.Helper()

	files := map[string]string{}
	n, err := walkHTMLTemplates(fsys, root, func(path, content string) {
		files[path] = content
	})
	if err != nil {
		r.Fatalf("walking templates under %s: %v", root, err)
	}
	if n == 0 {
		r.Fatalf("walked no .html files under %s; this guard is checking nothing", root)
	}

	for _, p := range slices.Sorted(maps.Keys(files)) {
		for _, f := range findWellFormedProblems(p, files[p]) {
			r.Errorf("%s: %s", f.path, f.detail)
		}
	}
}

// findWellFormedProblems is the finder for one template file: parses every tree in content and
// checks each define body and nested branch.
func findWellFormedProblems(path, content string) []templateFinding {
	trees := map[string]*parse.Tree{}
	rootTree := parse.New(path)
	rootTree.Mode = parse.SkipFuncCheck
	if _, err := rootTree.Parse(content, "", "", trees); err != nil {
		return []templateFinding{{path: path, detail: fmt.Sprintf("does not parse: %v", err)}}
	}

	c := &markupChecker{path: path}
	for _, name := range slices.Sorted(maps.Keys(trees)) {
		if trees[name].Root != nil {
			c.checkBranch(trees[name].Root, false)
		}
	}
	return c.found
}

type markupChecker struct {
	path  string
	found []templateFinding
}

func (c *markupChecker) report(format string, args ...any) {
	c.found = append(c.found, templateFinding{path: c.path, detail: fmt.Sprintf(format, args...)})
}

// flattenMarkupBranch renders list's direct nodes into HTML text with value actions, template calls
// and nested branches replaced by distinct placeholders, returning the text and each nested
// branch's non-nil arms indexed by its placeholder number.
func flattenMarkupBranch(list *parse.ListNode) (string, [][]*parse.ListNode) {
	var b strings.Builder
	var branches [][]*parse.ListNode
	addBranch := func(listArm, elseArm *parse.ListNode) {
		arms := []*parse.ListNode{listArm}
		if elseArm != nil {
			arms = append(arms, elseArm)
		}
		fmt.Fprintf(&b, " \x1f%d\x1f ", len(branches))
		branches = append(branches, arms)
	}
	for _, n := range list.Nodes {
		switch n := n.(type) {
		case *parse.TextNode:
			b.Write(n.Text)
		case *parse.ActionNode:
			if n.Pipe != nil && len(n.Pipe.Decl) == 0 {
				b.WriteString(markupValPlaceholder)
			}
		case *parse.TemplateNode:
			b.WriteString(markupTemplatePlaceholder)
		case *parse.IfNode:
			addBranch(n.List, n.ElseList)
		case *parse.WithNode:
			addBranch(n.List, n.ElseList)
		case *parse.RangeNode:
			addBranch(n.List, n.ElseList)
		}
	}
	return b.String(), branches
}

func (c *markupChecker) checkBranch(list *parse.ListNode, inSVG bool) {
	src, branches := flattenMarkupBranch(list)
	z := html.NewTokenizer(strings.NewReader(src))
	var stack []string

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if raw := strings.TrimSpace(string(z.Raw())); raw != "" {
				c.report("unfinished tag: %s", raw)
			}
			break
		}
		curSVG := inSVG || slices.Contains(stack, "svg")
		switch tt {
		case html.TextToken:
			for _, idx := range branchMarkersIn(string(z.Raw()), len(branches)) {
				for _, arm := range branches[idx] {
					c.checkBranch(arm, curSVG)
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			raw := string(z.Raw())
			nameBytes, _ := z.TagName()
			name := string(nameBytes)
			c.checkTagAttrs(name, attrSlice(raw, name, tt == html.SelfClosingTagToken), nil, branches, true)

			if tt == html.SelfClosingTagToken {
				if !curSVG && name != "svg" && !htmlVoidElements[name] {
					c.report("<%s/>: trailing /> closes an element only inside SVG", name)
				}
				continue
			}
			if !curSVG && htmlVoidElements[name] {
				continue
			}
			stack = append(stack, name)
		case html.EndTagToken:
			nameBytes, _ := z.TagName()
			name := string(nameBytes)
			if !curSVG && htmlVoidElements[name] {
				c.report("</%s>: a void element has no end tag", name)
				continue
			}
			at := -1
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i] == name {
					at = i
					break
				}
			}
			if at < 0 {
				c.report("</%s>: closes nothing opened in this branch", name)
				continue
			}
			for i := len(stack) - 1; i > at; i-- {
				c.report("<%s>: not closed before </%s>", stack[i], name)
			}
			stack = stack[:at]
		}
	}
	for i := len(stack) - 1; i >= 0; i-- {
		c.report("<%s>: opened in this branch and never closed", stack[i])
	}
}

type rawAttr struct{ key, val string }

// attrSlice returns the attribute portion of a raw start or self-closing tag token.
// x/net/html's Tokenizer.TagAttr deduplicates attribute names during readTag, so duplicate-attribute
// checks read the tag's raw attribute list directly.
func attrSlice(raw, tagName string, selfClosing bool) string {
	s := strings.TrimSuffix(raw, ">")
	if selfClosing {
		s = strings.TrimSuffix(s, "/")
	}
	if len(s) <= 1+len(tagName) {
		return ""
	}
	return s[1+len(tagName):]
}

// scanTagAttrs parses the attributes in a tag's attribute list without dropping duplicates.
func scanTagAttrs(s string) []rawAttr {
	var attrs []rawAttr
	for i := 0; i < len(s); {
		for i < len(s) && (isHTMLSpace(s[i]) || s[i] == '/') {
			i++
		}
		start := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' && s[i] != '/' && s[i] != '>' {
			i++
		}
		if i == start {
			break
		}
		key := strings.ToLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		val := ""
		if i < len(s) && s[i] == '=' {
			for i++; i < len(s) && isHTMLSpace(s[i]); i++ {
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				if end := strings.IndexByte(s[i:], q); end >= 0 {
					val = s[i : i+end]
					i += end + 1
				} else {
					val, i = s[i:], len(s)
				}
			} else {
				vStart := i
				for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '>' {
					i++
				}
				val = s[vStart:i]
			}
		}
		attrs = append(attrs, rawAttr{key: key, val: val})
	}
	return attrs
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// checkTagAttrs checks the attributes of a start tag or of one branch arm standing inside it and
// returns the attribute names it or its nested branches can write. Each arm of a branch starts
// from the same seen set (so mutually exclusive arms stay separate), and the union of what a
// branch's arms can write joins seen before the next independent branch is checked. On the root
// <html> tag itself lang and dir must each be a single value action.
func (c *markupChecker) checkTagAttrs(tagName, attrText string, baseAttrs map[string]bool, branches [][]*parse.ListNode, isRoot bool) map[string]bool {
	seen := maps.Clone(baseAttrs)
	if seen == nil {
		seen = map[string]bool{}
	}
	written := map[string]bool{}
	var tagBranches []int
	var hasLang, langOK, hasDir, dirOK bool

	for _, attr := range scanTagAttrs(attrText) {
		if ids := branchMarkersIn(attr.key, len(branches)); len(ids) > 0 {
			tagBranches = append(tagBranches, ids...)
			continue
		}
		if attr.key == markupValPlaceholder || attr.key == markupTemplatePlaceholder {
			continue
		}
		if seen[attr.key] {
			c.report("<%s>: duplicate attribute %q", tagName, attr.key)
		} else {
			seen[attr.key] = true
		}
		written[attr.key] = true
		if isRoot && tagName == "html" {
			switch attr.key {
			case "lang":
				if !hasLang {
					hasLang, langOK = true, attr.val == markupValPlaceholder
				}
			case "dir":
				if !hasDir {
					hasDir, dirOK = true, attr.val == markupValPlaceholder
				}
			}
		}
	}
	if isRoot && tagName == "html" {
		if !hasLang || !langOK {
			c.report("<html>: lang must be written as a single template value action")
		}
		if !hasDir || !dirOK {
			c.report("<html>: dir must be written as a single template value action")
		}
	}
	for _, idx := range tagBranches {
		branchWritten := map[string]bool{}
		for _, arm := range branches[idx] {
			armSrc, nested := flattenMarkupBranch(arm)
			maps.Copy(branchWritten, c.checkTagAttrs(tagName, armSrc, seen, nested, false))
		}
		maps.Copy(seen, branchWritten)
		maps.Copy(written, branchWritten)
	}
	return written
}

func branchMarkersIn(s string, limit int) []int {
	var ids []int
	for {
		i := strings.IndexByte(s, '\x1f')
		if i < 0 {
			return ids
		}
		s = s[i+1:]
		j := strings.IndexByte(s, '\x1f')
		if j < 0 {
			return ids
		}
		if idx, err := strconv.Atoi(s[:j]); err == nil && idx >= 0 && idx < limit {
			ids = append(ids, idx)
		}
		s = s[j+1:]
	}
}
