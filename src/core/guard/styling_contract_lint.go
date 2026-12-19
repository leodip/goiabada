package guard

import (
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"text/template/parse"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// pageNameTemplate is the template a page in the styling contract defines to name itself, as
// core/stylingcontract.PageTemplate names it. The guard reads it by its spelling rather than
// importing the contract, which the callers hand it.
const pageNameTemplate = "data-page"

// stylingValPlaceholder replaces a printing template action in flattened markup so a class an
// action completes (such as auth-lead{{ .suffix }}) is not read as a literal hook class. Distinct
// from \x1d (template call markers) and \x1f (nested template branch markers).
const stylingValPlaceholder = "\x1e"

// maxClassAlternatives bounds the number of unfinished class-name prefixes expandClassValue retains
// across adjacent conditional branches within a single class token.
const maxClassAlternatives = 64

// StylingContract is what one server's pages promise a brand's custom CSS (#816), as
// core/stylingcontract lists it for that server.
type StylingContract struct {
	// Dispatch names the partials called by each generated template.
	Dispatch map[string][]string
	// Pages are the data-page values this server's pages carry, one page each.
	Pages []string
	// Classes are the hook classes promised on this server's pages.
	Classes []string
	// Variables are the CSS variables promised, which the server's main.css declares.
	Variables []string
	// Outside names the templates outside the contract, as paths under the root: a path, a pattern
	// path.Match reads, such as admin_*.html or layouts/email_layout.html, or a directory ending in "/".
	Outside []string
}

// AssertStylingContract holds one server's templates to the styling contract (#816 decision 7),
// so a page, a hook class or a variable an administrator's custom CSS relies on cannot leave a
// release unnoticed.
//
// It reads templates alone through Go's parse trees and golang.org/x/net/html, evaluating each
// branch arm and attribute alternative (including the empty arm of an optional branch):
//   - Every page template under root that Outside does not name defines a "data-page" template
//     holding one listed value as text alone, that no other page names.
//   - Every listed value in contract.Pages has a page.
//   - Every hook class in contract.Classes is drawn, in any branch, by a page in the contract, by
//     a partial such a page or a layout reaches through template calls, or by a layout. A class
//     drawn only by a template outside the contract or an unreached partial is drawn by none.
//   - Every template that draws a <body> writes a data-page attribute on it in some branch, unless
//     Outside names it.
//   - Every variable in contract.Variables is declared in css, the server's main.css.
//
// An Outside entry naming no template is reported, so the list holds only what it exempts. No
// .html file under root, no page template, every page outside the contract, and a stylesheet
// declaring no variable are fatal, because nothing would be checked.
func AssertStylingContract(t *testing.T, fsys fs.FS, root string, css []byte, contract StylingContract) {
	t.Helper()

	assertStylingContract(t, fsys, root, css, contract)
}

// assertStylingContract is the reporting half, failing through a Reporter so a rule test can drive
// it against fixture trees. See Reporter in guard.go.
func assertStylingContract(r Reporter, fsys fs.FS, root string, css []byte, contract StylingContract) {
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
	declared := declaredVariables(string(css))
	if len(declared) == 0 {
		r.Fatalf("the stylesheet declares no variable; this guard is checking nothing")
	}

	found, pages, checked := findStylingContractProblems(root, files, contract)
	if pages == 0 {
		r.Fatalf("walked no page templates under %s; this guard is checking nothing", root)
	}
	if checked == 0 {
		r.Fatalf("every page under %s is outside the contract; this guard is checking nothing", root)
	}
	for _, f := range found {
		r.Errorf("%s", f)
	}
	for _, v := range contract.Variables {
		if !declared[v] {
			r.Errorf("%s: promised, and main.css declares no such variable; declare it again, or take it out of the contract in the release notes", v)
		}
	}
}

// findStylingContractProblems is the finder: one finding per broken promise of the templates in
// files, how many page templates were walked, and how many of them are in the contract.
func findStylingContractProblems(root string, files map[string]string, contract StylingContract) ([]string, int, int) {
	order := make([]string, 0, len(files))
	for p := range files {
		order = append(order, p)
	}
	sort.Strings(order)

	var found []string
	reached := map[string]bool{}
	namedBy := map[string]string{}
	partialScans := map[string][]templateScan{}
	var layoutFiles []scannedTemplateFile
	var pageFiles []scannedTemplateFile
	pages, checked := 0, 0

	for _, p := range order {
		rel := contractRelPath(root, p)
		isLayout := strings.HasPrefix(rel, "layouts/")
		isPartial := strings.HasPrefix(rel, "partials/")
		isPage := !isLayout && !isPartial
		if isPage {
			pages++
		}
		if entry, ok := outsideContract(rel, contract.Outside); ok {
			reached[entry] = true
			continue
		}
		if isPage {
			checked++
		}
		content := files[p]
		trees := map[string]*parse.Tree{}
		rootTree := parse.New(p)
		rootTree.Mode = parse.SkipFuncCheck
		if _, err := rootTree.Parse(content, "", "", trees); err != nil {
			found = append(found, fmt.Sprintf("%s: does not parse: %v", p, err))
			continue
		}
		if isPage {
			if problem := pageNameProblem(p, content, trees[pageNameTemplate], contract.Pages, namedBy); problem != "" {
				found = append(found, problem)
			}
		}

		names := make([]string, 0, len(trees))
		for name := range trees {
			names = append(names, name)
		}
		sort.Strings(names)

		hasBody, namedBody := false, false
		var file scannedTemplateFile
		file.defines = map[string]templateScan{}
		for _, name := range names {
			scan := scanTemplateTree(p, trees[name])
			hasBody = hasBody || scan.hasBody
			namedBody = namedBody || scan.namedBody
			if isPartial {
				if name != p {
					partialScans[name] = append(partialScans[name], scan)
				}
				continue
			}
			if name == p {
				file.root = scan
			} else {
				file.defines[name] = scan
			}
		}
		if hasBody && !namedBody {
			found = append(found, fmt.Sprintf("%s: <body> carries no data-page; write data-page=\"{{ . }}\" from .dataPage", p))
		}
		if isLayout {
			layoutFiles = append(layoutFiles, file)
		} else if isPage {
			pageFiles = append(pageFiles, file)
		}
	}

	drawn := map[string]bool{}
	layoutSlots := map[string]bool{}
	partialVisited := map[string]bool{}

	recordScan := func(sc templateScan) {
		for c := range sc.classes {
			drawn[c] = true
		}
		found = append(found, sc.problems...)
	}

	// walkFile follows a layout or page from its document root and any initialSlots through both
	// its own definitions and shared partials, keeping the file's local definitions in scope when a
	// reachable partial calls back into them. Each shared partial's classes and findings are
	// recorded once globally while its calls are still resolved against each calling file's defines.
	walkFile := func(f scannedTemplateFile, initialSlots map[string]bool, recordSlot func(string)) {
		recordScan(f.root)
		localVisited := map[string]bool{}
		filePartialVisited := map[string]bool{}
		var localQueue []string
		var filePartialQueue []string
		enqueue := func(call string) {
			if _, local := f.defines[call]; local {
				if !localVisited[call] {
					localVisited[call] = true
					localQueue = append(localQueue, call)
				}
				return
			}
			if recordSlot != nil {
				recordSlot(call)
			}
			if !filePartialVisited[call] {
				filePartialVisited[call] = true
				filePartialQueue = append(filePartialQueue, call)
			}
		}
		for _, call := range f.root.calls {
			enqueue(call)
		}
		if initialSlots != nil {
			for _, name := range slices.Sorted(maps.Keys(f.defines)) {
				if initialSlots[name] && !localVisited[name] {
					localVisited[name] = true
					localQueue = append(localQueue, name)
				}
			}
		}
		for len(localQueue) > 0 || len(filePartialQueue) > 0 {
			for len(localQueue) > 0 {
				name := localQueue[0]
				localQueue = localQueue[1:]
				sc := f.defines[name]
				recordScan(sc)
				for _, call := range sc.calls {
					enqueue(call)
				}
			}
			for len(filePartialQueue) > 0 {
				name := filePartialQueue[0]
				filePartialQueue = filePartialQueue[1:]
				for _, target := range contract.Dispatch[name] {
					enqueue(target)
				}
				record := !partialVisited[name]
				partialVisited[name] = true
				for _, scan := range partialScans[name] {
					if record {
						recordScan(scan)
					}
					for _, call := range scan.calls {
						enqueue(call)
					}
				}
			}
		}
	}

	// Follow each included layout from its document root through any layout-local defines and
	// partials it reaches, recording every non-local markup-context call target as a layout slot.
	for _, lf := range layoutFiles {
		walkFile(lf, nil, func(call string) {
			layoutSlots[call] = true
		})
	}
	// Follow each included page from its standalone document root and from the page slots called
	// by included layouts, traversing reachable page-local defines and partials in that page's scope.
	for _, pf := range pageFiles {
		walkFile(pf, layoutSlots, nil)
	}

	for _, page := range contract.Pages {
		if _, ok := namedBy[page]; !ok {
			found = append(found, fmt.Sprintf("data-page %q: listed, and no page names it; name a page with it, or take it out of the contract in the release notes", page))
		}
	}
	for _, class := range contract.Classes {
		if !drawn[class] {
			found = append(found, fmt.Sprintf("hook class %q: promised, and no page in the contract draws it; draw it again, or take it out of the contract in the release notes", class))
		}
	}
	for _, entry := range contract.Outside {
		if !reached[entry] {
			found = append(found, fmt.Sprintf("%s: listed as outside the contract, and no template there was reached; remove it from the list", entry))
		}
	}
	return found, pages, checked
}

func contractRelPath(root, p string) string {
	if root == "" || root == "." {
		return p
	}
	return strings.TrimPrefix(p, root+"/")
}

// outsideContract answers the Outside entry naming rel, a template's path under the root, if one does.
func outsideContract(rel string, outside []string) (string, bool) {
	for _, entry := range outside {
		if strings.HasSuffix(entry, "/") {
			if strings.HasPrefix(rel, entry) {
				return entry, true
			}
			continue
		}
		if ok, err := path.Match(entry, rel); err == nil && ok {
			return entry, true
		}
	}
	return "", false
}

// pageNameProblem reads the value a page names in its data-page template, recording it in namedBy,
// and answers what is wrong with it, or "".
func pageNameProblem(filePath, content string, tree *parse.Tree, listed []string, namedBy map[string]string) string {
	if tree == nil || tree.Root == nil || parse.IsEmptyTree(tree.Root) {
		return fmt.Sprintf("%s: defines no %q template; give it the page's data-page value", filePath, pageNameTemplate)
	}
	pos := min(max(int(tree.Root.Pos), 0), len(content))
	line := strings.Count(content[:pos], "\n") + 1
	var name strings.Builder
	for _, node := range tree.Root.Nodes {
		text, ok := node.(*parse.TextNode)
		if !ok {
			return fmt.Sprintf("%s: line %d: its %q template writes more than the page's name; write the value alone", filePath, line, pageNameTemplate)
		}
		name.Write(text.Text)
	}
	value := strings.TrimSpace(name.String())
	if !slices.Contains(listed, value) {
		return fmt.Sprintf("%s: line %d: names data-page %q, which the contract does not list for this server", filePath, line, value)
	}
	if other, ok := namedBy[value]; ok {
		return fmt.Sprintf("%s: line %d: names data-page %q, which %s names too; give each page a value of its own", filePath, line, value, other)
	}
	namedBy[value] = filePath
	return ""
}

type scannedTemplateFile struct {
	root    templateScan
	defines map[string]templateScan
}

// templateScan is what one parsed template tree contributes to the styling contract.
type templateScan struct {
	path      string
	classes   map[string]bool
	calls     []string
	problems  []string
	hasBody   bool
	namedBody bool
}

// scanTemplateTree reads tree's markup with golang.org/x/net/html across every branch arm and
// attribute alternative to collect drawn classes, markup-context template calls and <body> attributes.
func scanTemplateTree(filePath string, tree *parse.Tree) templateScan {
	scan := templateScan{path: filePath}
	if tree == nil || tree.Root == nil {
		return scan
	}
	scan.scanBranch(tree.Root)
	return scan
}

func (s *templateScan) report(format string, args ...any) {
	s.problems = append(s.problems, fmt.Sprintf("%s: %s", s.path, fmt.Sprintf(format, args...)))
}

func (s *templateScan) addClass(cls string) {
	if cls == "" || strings.ContainsAny(cls, stylingValPlaceholder+"\x1d") {
		return
	}
	if s.classes == nil {
		s.classes = map[string]bool{}
	}
	s.classes[cls] = true
}

// flattenStylingBranch flattens list's direct nodes into HTML text, replacing printing actions with
// stylingValPlaceholder, template calls with \x1d<idx>\x1d markers, and nested branches with
// \x1f<idx>\x1f markers (with no added spaces, so a conditional suffix inside a class value stays
// attached to its prefix). Each branch records every arm that can render, including a nil arm when
// there is no else clause.
func flattenStylingBranch(list *parse.ListNode) (string, [][]*parse.ListNode, []string) {
	var b strings.Builder
	var branches [][]*parse.ListNode
	var calls []string
	addBranch := func(listArm, elseArm *parse.ListNode) {
		fmt.Fprintf(&b, "\x1f%d\x1f", len(branches))
		branches = append(branches, []*parse.ListNode{listArm, elseArm})
	}
	for _, n := range list.Nodes {
		switch n := n.(type) {
		case *parse.TextNode:
			b.Write(n.Text)
		case *parse.ActionNode:
			if n.Pipe != nil && len(n.Pipe.Decl) == 0 {
				b.WriteString(stylingValPlaceholder)
			}
		case *parse.TemplateNode:
			fmt.Fprintf(&b, "\x1d%d\x1d", len(calls))
			calls = append(calls, n.Name)
		case *parse.IfNode:
			addBranch(n.List, n.ElseList)
		case *parse.WithNode:
			addBranch(n.List, n.ElseList)
		case *parse.RangeNode:
			addBranch(n.List, n.ElseList)
		}
	}
	return b.String(), branches, calls
}

// isHTMLRawTextTag reports whether golang.org/x/net/html's tokenizer reads the element's content as
// raw text, RCDATA or plaintext, where tag-like text inside it is literal text rather than elements.
func isHTMLRawTextTag(name string) bool {
	switch name {
	case "iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "textarea", "title", "xmp":
		return true
	default:
		return false
	}
}

func (s *templateScan) scanBranch(list *parse.ListNode) {
	if list == nil {
		return
	}
	src, branches, calls := flattenStylingBranch(list)
	z := html.NewTokenizer(strings.NewReader(src))
	rawTextTag := ""
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		switch tt {
		case html.TextToken:
			if rawTextTag != "" {
				continue
			}
			raw := string(z.Raw())
			for _, idx := range delimitedMarkersIn(raw, '\x1d', len(calls)) {
				s.calls = append(s.calls, calls[idx])
			}
			for _, idx := range branchMarkersIn(raw, len(branches)) {
				for _, arm := range branches[idx] {
					s.scanBranch(arm)
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			if rawTextTag != "" {
				continue
			}
			raw := string(z.Raw())
			name := rawTagName(raw)
			isBody := name == "body"
			if isBody {
				s.hasBody = true
			}
			s.scanTagAttrs(attrSlice(raw, name, tt == html.SelfClosingTagToken), branches, isBody)
			if tt == html.StartTagToken && isHTMLRawTextTag(name) {
				rawTextTag = name
			}
		case html.EndTagToken:
			if rawTextTag != "" && rawTextTag != "plaintext" {
				nameBytes, _ := z.TagName()
				if string(nameBytes) == rawTextTag {
					rawTextTag = ""
				}
			}
		}
	}
}

func rawTagName(raw string) string {
	end := 1
	for end < len(raw) {
		c := raw[end]
		if isHTMLSpace(c) || c == '/' || c == '>' || c == '\x1f' || c == '\x1e' || c == '\x1d' {
			break
		}
		end++
	}
	return asciiLower(raw[1:end])
}

func (s *templateScan) scanTagAttrs(attrText string, branches [][]*parse.ListNode, isBody bool) {
	for _, attr := range scanTagAttrs(attrText) {
		if ids := branchMarkersIn(attr.key, len(branches)); len(ids) > 0 {
			for _, idx := range ids {
				for _, arm := range branches[idx] {
					if arm == nil {
						continue
					}
					armSrc, nested, _ := flattenStylingBranch(arm)
					s.scanTagAttrs(armSrc, nested, isBody)
				}
			}
			continue
		}
		if attr.key == "class" {
			if pending, ok := s.expandClassValue(attr.val, branches, map[string]bool{"": true}, false); ok {
				for cls := range pending {
					s.addClass(cls)
				}
			}
			continue
		}
		if attr.key == "data-page" && isBody {
			s.namedBody = true
		}
	}
}

func (s *templateScan) expandClassValue(val string, branches [][]*parse.ListNode, pending map[string]bool, hasSuffix bool) (map[string]bool, bool) {
	for len(val) > 0 {
		i := strings.IndexByte(val, '\x1f')
		if i < 0 {
			if hasSuffix && endsWithIncompleteCharRef(val) {
				s.report("unsupported HTML character reference split by a template branch in class attribute; write the complete reference inside the branch arm")
				return nil, false
			}
			return s.feedClassText(val, pending), true
		}
		j := strings.IndexByte(val[i+1:], '\x1f')
		if j < 0 {
			if hasSuffix && endsWithIncompleteCharRef(val) {
				s.report("unsupported HTML character reference split by a template branch in class attribute; write the complete reference inside the branch arm")
				return nil, false
			}
			return s.feedClassText(val, pending), true
		}
		idx, err := strconv.Atoi(val[i+1 : i+1+j])
		if err != nil || idx < 0 || idx >= len(branches) {
			pending = s.feedClassText(val[:i+1], pending)
			val = val[i+1:]
			continue
		}
		prefix := val[:i]
		if endsWithIncompleteCharRef(prefix) {
			s.report("unsupported HTML character reference split by a template branch in class attribute; write the complete reference inside the branch arm")
			return nil, false
		}
		pending = s.feedClassText(prefix, pending)
		rest := val[i+1+j+1:]
		armHasSuffix := hasSuffix || len(rest) > 0
		nextPending := map[string]bool{}
		for _, arm := range branches[idx] {
			var armPending map[string]bool
			if arm == nil {
				armPending = pending
			} else {
				armSrc, nested, _ := flattenStylingBranch(arm)
				var ok bool
				armPending, ok = s.expandClassValue(armSrc, nested, maps.Clone(pending), armHasSuffix)
				if !ok {
					return nil, false
				}
			}
			for p := range armPending {
				nextPending[p] = true
				if len(nextPending) > maxClassAlternatives {
					s.report("unsupported class attribute with more than %d conditional alternatives; write complete class names in separate arms", maxClassAlternatives)
					return nil, false
				}
			}
		}
		pending = nextPending
		val = rest
	}
	return pending, true
}

// endsWithIncompleteCharRef reports whether s ends with the opening of an HTML character reference
// (such as "&", "&#", "&#45", "&#x2d", or "&dash") with no terminating ";".
func endsWithIncompleteCharRef(s string) bool {
	i := strings.LastIndexByte(s, '&')
	if i < 0 {
		return false
	}
	tail := s[i+1:]
	if len(tail) == 0 {
		return true
	}
	if tail[0] == '#' {
		tail = tail[1:]
		if len(tail) == 0 {
			return true
		}
		if tail[0] == 'x' || tail[0] == 'X' {
			tail = tail[1:]
			for j := 0; j < len(tail); j++ {
				if !isHexDigit(tail[j]) {
					return false
				}
			}
			return true
		}
		for j := 0; j < len(tail); j++ {
			if tail[j] < '0' || tail[j] > '9' {
				return false
			}
		}
		return true
	}
	for j := 0; j < len(tail); j++ {
		c := tail[j]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func (s *templateScan) feedClassText(chunk string, pending map[string]bool) map[string]bool {
	chunk = html.UnescapeString(chunk)
	for i := 0; i < len(chunk); {
		if isHTMLSpace(chunk[i]) {
			for p := range pending {
				s.addClass(p)
			}
			pending = map[string]bool{"": true}
			for i < len(chunk) && isHTMLSpace(chunk[i]) {
				i++
			}
			continue
		}
		start := i
		for i < len(chunk) && !isHTMLSpace(chunk[i]) {
			i++
		}
		word := chunk[start:i]
		next := make(map[string]bool, len(pending))
		for p := range pending {
			next[p+word] = true
		}
		pending = next
	}
	return pending
}

func delimitedMarkersIn(s string, delim byte, limit int) []int {
	var ids []int
	for {
		i := strings.IndexByte(s, delim)
		if i < 0 {
			return ids
		}
		s = s[i+1:]
		j := strings.IndexByte(s, delim)
		if j < 0 {
			return ids
		}
		if idx, err := strconv.Atoi(s[:j]); err == nil && idx >= 0 && idx < limit {
			ids = append(ids, idx)
		}
		s = s[j+1:]
	}
}

// declaredVariables reads the custom properties a stylesheet declares: a name beginning "--"
// followed by a colon, outside comments and strings, where a declaration can start, so a var()
// reading one declares nothing.
func declaredVariables(css string) map[string]bool {
	declared := map[string]bool{}
	start := true
	for i := 0; i < len(css); i++ {
		switch c := css[i]; {
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return declared
			}
			i += end + 3
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(css) && css[j] != c {
				if css[j] == '\\' {
					j++
				}
				j++
			}
			i = j
			start = false
		case c == '{' || c == ';' || c == '}':
			start = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
		case start && strings.HasPrefix(css[i:], "--"):
			name, next := cssIdent(css, i)
			rest := strings.TrimLeft(css[next:], " \t\n\r\f")
			if strings.HasPrefix(rest, ":") {
				declared[name] = true
			}
			i = next - 1
			start = false
		default:
			start = false
		}
	}
	return declared
}

// cssIdent reads the identifier at s[i:], decoding escapes (a backslash and up to six hex digits,
// then one optional space, or a backslash and any other character), and returns it and where it ends.
func cssIdent(s string, i int) (string, int) {
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			j := i + 1
			for j < len(s) && j < i+7 && isHexDigit(s[j]) {
				j++
			}
			if j > i+1 {
				code, _ := strconv.ParseUint(s[i+1:j], 16, 32)
				b.WriteRune(rune(code))
				if j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n') {
					j++
				}
				i = j
				continue
			}
			_, size := utf8.DecodeRuneInString(s[i+1:])
			b.WriteString(s[i+1 : i+1+size])
			i += 1 + size
		case c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80:
			b.WriteByte(c)
			i++
		default:
			return b.String(), i
		}
	}
	return b.String(), i
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
