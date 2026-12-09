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

type markupBranch struct {
	arms    []*parse.ListNode
	isRange bool
}

// flattenMarkupBranch renders list's direct nodes into HTML text with value actions, template calls
// and nested branches replaced by distinct placeholders, returning the text and each nested
// branch's non-nil arms indexed by its placeholder number. Padding around a branch marker mirrors
// whether every non-empty arm of that branch begins or ends with HTML whitespace, so complete
// optional attributes separate from a preceding tag name or boolean attribute while a branch that
// splits an attribute name remains glued to its prefix or suffix.
func flattenMarkupBranch(list *parse.ListNode) (string, []markupBranch) {
	var b strings.Builder
	var branches []markupBranch
	addBranch := func(listArm, elseArm *parse.ListNode, isRange bool) {
		arms := []*parse.ListNode{listArm}
		if elseArm != nil {
			arms = append(arms, elseArm)
		}
		if _, ne, sp := branchNodeBoundarySpace(listArm, elseArm, true); ne && sp {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "\x1f%d\x1f", len(branches))
		if _, ne, sp := branchNodeBoundarySpace(listArm, elseArm, false); ne && sp {
			b.WriteByte(' ')
		}
		branches = append(branches, markupBranch{arms: arms, isRange: isRange})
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
			addBranch(n.List, n.ElseList, false)
		case *parse.WithNode:
			addBranch(n.List, n.ElseList, false)
		case *parse.RangeNode:
			addBranch(n.List, n.ElseList, true)
		}
	}
	return b.String(), branches
}

func branchNodeBoundarySpace(listArm, elseArm *parse.ListNode, atStart bool) (canBeEmpty, canBeNonEmpty, allSpace bool) {
	e1, ne1, sp1 := listBoundarySpace(listArm, atStart)
	e2, ne2, sp2 := listBoundarySpace(elseArm, atStart)
	return e1 || e2, ne1 || ne2, sp1 && sp2
}

func listBoundarySpace(list *parse.ListNode, atStart bool) (canBeEmpty, canBeNonEmpty, allSpace bool) {
	if list == nil {
		return true, false, true
	}
	canBeEmpty = true
	allSpace = true
	start, step, end := 0, 1, len(list.Nodes)
	if !atStart {
		start, step, end = len(list.Nodes)-1, -1, -1
	}
	for i := start; i != end && canBeEmpty; i += step {
		switch n := list.Nodes[i].(type) {
		case *parse.TextNode:
			if len(n.Text) == 0 {
				continue
			}
			c := n.Text[0]
			if !atStart {
				c = n.Text[len(n.Text)-1]
			}
			return false, true, allSpace && isHTMLSpace(c)
		case *parse.ActionNode:
			if n.Pipe != nil && len(n.Pipe.Decl) > 0 {
				continue
			}
			return false, true, false
		case *parse.TemplateNode:
			return false, true, false
		case *parse.IfNode:
			e, ne, sp := branchNodeBoundarySpace(n.List, n.ElseList, atStart)
			canBeNonEmpty = canBeNonEmpty || ne
			allSpace = allSpace && sp
			canBeEmpty = e
		case *parse.WithNode:
			e, ne, sp := branchNodeBoundarySpace(n.List, n.ElseList, atStart)
			canBeNonEmpty = canBeNonEmpty || ne
			allSpace = allSpace && sp
			canBeEmpty = e
		case *parse.RangeNode:
			e, ne, sp := branchNodeBoundarySpace(n.List, n.ElseList, atStart)
			canBeNonEmpty = canBeNonEmpty || ne
			allSpace = allSpace && sp
			canBeEmpty = e
		}
	}
	return canBeEmpty, canBeNonEmpty, allSpace
}

func isSVGContext(inSVG bool, stack []string) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i] {
		case "foreignobject":
			return false
		case "svg":
			return true
		}
	}
	return inSVG
}

func (c *markupChecker) checkBranch(list *parse.ListNode, inSVG bool) {
	src, branches := flattenMarkupBranch(list)
	z := html.NewTokenizer(strings.NewReader(src))
	var stack []string
	pendingRawText := ""

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if raw := strings.TrimSpace(string(z.Raw())); raw != "" {
				c.report("unfinished tag: %s", raw)
			}
			break
		}
		curSVG := isSVGContext(inSVG, stack)
		switch tt {
		case html.TextToken:
			rawText := pendingRawText
			pendingRawText = ""
			for _, idx := range branchMarkersIn(string(z.Raw()), len(branches)) {
				for _, arm := range branches[idx].arms {
					if rawText != "" {
						c.checkRawTextBranch(arm, rawText)
					} else {
						c.checkBranch(arm, curSVG)
					}
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			pendingRawText = ""
			raw := string(z.Raw())
			nameBytes, _ := z.TagName()
			name := string(nameBytes)
			if strings.ContainsRune(name, '\x1f') {
				c.report("<%s>: unsupported branch in tag name; write complete elements in if/else arms instead", name)
				continue
			}
			c.checkTagAttrs(name, attrSlice(raw, name, tt == html.SelfClosingTagToken), nil, branches, true)

			if name == "foreignobject" {
				c.report("<foreignObject>: unsupported SVG foreignObject element")
			}
			if tt == html.SelfClosingTagToken {
				if isHTMLRawTextTag(name) {
					z.NextIsNotRawText()
				}
				if !curSVG && name != "svg" && !htmlVoidElements[name] {
					c.report("<%s/>: trailing /> closes an element only inside SVG", name)
				}
				continue
			}
			if !curSVG && htmlVoidElements[name] {
				continue
			}
			if name == "noscript" && !slices.Contains(stack, "head") {
				z.NextIsNotRawText()
			} else if isHTMLRawTextTag(name) {
				pendingRawText = name
			}
			stack = append(stack, name)
		case html.EndTagToken:
			pendingRawText = ""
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

// checkRawTextBranch checks a template branch standing inside a raw-text or RCDATA element (such as
// <textarea> or <script>): content confined to that text context is ignored as text, while a branch
// that can close the element and leave its text context is reported as unsupported.
func (c *markupChecker) checkRawTextBranch(list *parse.ListNode, rawTextTag string) {
	src, branches := flattenMarkupBranch(list)
	z := html.NewTokenizer(strings.NewReader("<" + rawTextTag + ">" + src + ">"))
	z.Next() // consume synthetic opening tag to put the tokenizer into raw/RCDATA mode
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		if tt != html.TextToken {
			c.report("<%s>: unsupported branch that changes <%s> text context", rawTextTag, rawTextTag)
			return
		}
		for _, idx := range branchMarkersIn(string(z.Raw()), len(branches)) {
			for _, arm := range branches[idx].arms {
				c.checkRawTextBranch(arm, rawTextTag)
			}
		}
	}
}

type rawAttr struct {
	key    string
	val    string
	hasVal bool
}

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

// asciiLower folds only ASCII A-Z letters, matching HTML attribute-name case folding so distinct
// non-ASCII attribute names (such as data-Ü and data-ü) are not merged.
func asciiLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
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
		key := asciiLower(s[start:i])
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		val := ""
		hasVal := false
		if i < len(s) && s[i] == '=' {
			hasVal = true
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
		attrs = append(attrs, rawAttr{key: key, val: val, hasVal: hasVal})
	}
	return attrs
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// singleBranchMarker reports whether s is a single branch marker "\x1f<idx>\x1f" with 0 <= idx < limit.
func singleBranchMarker(s string, limit int) (int, bool) {
	if len(s) < 3 || s[0] != '\x1f' || s[len(s)-1] != '\x1f' {
		return 0, false
	}
	idx, err := strconv.Atoi(s[1 : len(s)-1])
	if err != nil || idx < 0 || idx >= limit {
		return 0, false
	}
	return idx, true
}

// checkTagAttrs checks the attributes of a start tag or of one branch arm standing inside it and
// returns the attribute names it or its nested branches can write. Each arm of a branch starts
// from the same seen set (so mutually exclusive arms stay separate), and the union of what a
// branch's arms can write joins seen before the next independent branch is checked. On the root
// <html> tag itself lang and dir must each be a single value action.
func (c *markupChecker) checkTagAttrs(tagName, attrText string, baseAttrs map[string]bool, branches []markupBranch, isRoot bool) map[string]bool {
	seen := maps.Clone(baseAttrs)
	if seen == nil {
		seen = map[string]bool{}
	}
	written := map[string]bool{}
	var tagBranches []int
	var hasLang, langOK, hasDir, dirOK bool

	for _, attr := range scanTagAttrs(attrText) {
		if strings.ContainsRune(attr.key, '\x1f') {
			if !attr.hasVal {
				if idx, ok := singleBranchMarker(attr.key, len(branches)); ok {
					if branches[idx].isRange {
						c.report("<%s>: unsupported range branch in start-tag attribute list; write complete attributes in if/else arms instead", tagName)
					} else {
						tagBranches = append(tagBranches, idx)
					}
					continue
				}
			}
			c.report("<%s>: unsupported branch splitting an attribute name; write complete attributes in if/else arms instead", tagName)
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
		for _, arm := range branches[idx].arms {
			armSrc, nested := flattenMarkupBranch(arm)
			maps.Copy(branchWritten, c.checkTagAttrs(tagName, armSrc, seen, nested, false))
		}
		maps.Copy(seen, branchWritten)
		maps.Copy(written, branchWritten)
	}
	return written
}

func branchMarkersIn(s string, limit int) []int {
	return delimitedMarkersIn(s, '\x1f', limit)
}
