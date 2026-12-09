package guard

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"text/template/parse"

	"github.com/leodip/goiabada/core/errs"
	"golang.org/x/net/html"
)

// AssertClassesAreDrawn holds every class a page names to a rule in css, the application's
// generated main.css (#617). A class with no rule is a misspelling or a leftover of a stylesheet
// that is gone, and the element is drawn as though it were not there, which nothing else notices.
//
// Pages are read through each template's parse tree: a
// class attribute's value once per combination of the branches inside it, comments left out, so
// class="button{{if .Danger}}-danger{{end}}" names button and button-danger. A class an action
// completes, theme-swatch-{{ . }}, is a prefix, held to some class beginning with it; one an action
// writes whole is not read. The stylesheet's classes are read from its selectors, CSS escapes
// decoded. Classes a script sets are not read: the scripts set a few, by hand.
//
// outOfScope names the files no rule reads, as the walked FS spells them, a path or a directory
// ending in "/": the email templates, which main.css does not style. No tree, a tree that reaches no
// .html file, and a stylesheet that defines no class are fatal, because nothing would be checked.
func AssertClassesAreDrawn(t *testing.T, css []byte, outOfScope []string, trees ...fs.FS) {
	t.Helper()

	assertClassesAreDrawn(t, css, outOfScope, trees...)
}

// assertClassesAreDrawn is the reporting half, failing through a Reporter so a rule test can drive
// it against fixture trees. See Reporter in guard.go.
func assertClassesAreDrawn(r Reporter, css []byte, outOfScope []string, trees ...fs.FS) {
	r.Helper()

	if len(trees) == 0 {
		r.Fatalf("given no tree of pages; this guard is checking nothing")
	}
	drawn := drawnClasses(string(css))
	if len(drawn) == 0 {
		r.Fatalf("the stylesheet defines no class; this guard is checking nothing")
	}
	listed := map[string]bool{}
	for _, tree := range trees {
		named, n, err := findNamedClasses(tree, outOfScope, listed)
		if err != nil {
			r.Fatalf("walking for pages: %v", err)
		}
		if n == 0 {
			r.Fatalf("reached no .html file in one of the trees; this guard is checking nothing")
		}
		for _, c := range named {
			switch {
			case c.prefix && !drawsPrefix(drawn, c.name):
				r.Errorf("%s: line %d: no class in main.css begins with %q; correct the class, or regenerate main.css", c.path, c.line, c.name)
			case !c.prefix && !drawn[c.name]:
				r.Errorf("%s: line %d: class %q has no rule in main.css; correct the class, or regenerate main.css", c.path, c.line, c.name)
			}
		}
	}
	for _, entry := range outOfScope {
		if !listed[entry] {
			r.Errorf("%s: listed as out of scope, and no file there was reached; remove it from the list", entry)
		}
	}
}

// namedClass is a class a page names, or, with prefix, the start of one it completes
// with a value.
type namedClass struct {
	path   string
	line   int
	name   string
	prefix bool
}

func drawsPrefix(drawn map[string]bool, prefix string) bool {
	for name := range drawn {
		if len(name) > len(prefix) && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func findNamedClasses(fsys fs.FS, outOfScope []string, listed map[string]bool) ([]namedClass, int, error) {
	var named []namedClass
	n := 0
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".html") {
			return nil
		}
		for _, entry := range outOfScope {
			if p == entry || (strings.HasSuffix(entry, "/") && strings.HasPrefix(p, entry)) {
				listed[entry] = true
				return nil
			}
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		n++
		found, err := pageClasses(p, string(b))
		if err != nil {
			return err
		}
		named = append(named, found...)
		return nil
	})
	return named, n, err
}

// pageClasses reads the classes of every class attribute in a page through Go's parse tree and
// golang.org/x/net/html, expanding branches inside class values and start tags.
func pageClasses(path, src string) ([]namedClass, error) {
	trees := map[string]*parse.Tree{}
	rootTree := parse.New(path)
	rootTree.Mode = parse.SkipFuncCheck
	if _, err := rootTree.Parse(src, "", "", trees); err != nil {
		return nil, errs.Wrapf(err, "%s does not parse", path)
	}
	names := make([]string, 0, len(trees))
	for name := range trees {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := map[namedClass]bool{}
	var named []namedClass
	add := func(line int, alts []string) {
		for _, text := range alts {
			for _, c := range classesIn(text) {
				c.path, c.line = path, line
				if !seen[c] {
					seen[c] = true
					named = append(named, c)
				}
			}
		}
	}
	lineAt := func(pos int) int {
		pos = min(max(pos, 0), len(src))
		return strings.Count(src[:pos], "\n") + 1
	}
	var walkList func(list *parse.ListNode, attrLine int)
	walkList = func(list *parse.ListNode, attrLine int) {
		if list == nil {
			return
		}
		var b strings.Builder
		type span struct{ off, pos int }
		var spans []span
		var branches [][]*parse.ListNode
		addBranch := func(pos parse.Pos, listArm, elseArm *parse.ListNode) {
			idx := len(branches)
			branches = append(branches, []*parse.ListNode{listArm, elseArm})
			spans = append(spans, span{b.Len(), int(pos)})
			fmt.Fprintf(&b, "\x1f%d\x1f", idx)
		}
		for _, n := range list.Nodes {
			switch n := n.(type) {
			case *parse.TextNode:
				spans = append(spans, span{b.Len(), int(n.Pos)})
				b.Write(n.Text)
			case *parse.ActionNode:
				if n.Pipe != nil && len(n.Pipe.Decl) == 0 {
					spans = append(spans, span{b.Len(), int(n.Pos)})
					b.WriteString("{{.}}")
				}
			case *parse.TemplateNode:
				spans = append(spans, span{b.Len(), int(n.Pos)})
				b.WriteString("{{.}}")
			case *parse.IfNode:
				addBranch(n.Pos, n.List, n.ElseList)
			case *parse.WithNode:
				addBranch(n.Pos, n.List, n.ElseList)
			case *parse.RangeNode:
				addBranch(n.Pos, n.List, n.ElseList)
			}
		}
		flat := b.String()
		posFor := func(off int) int {
			p := 0
			for _, s := range spans {
				if s.off > off {
					break
				}
				p = s.pos + (off - s.off)
			}
			return p
		}
		var expandVal func(val string) []string
		expandVal = func(val string) []string {
			i := strings.IndexByte(val, '\x1f')
			if i < 0 {
				return []string{val}
			}
			j := strings.IndexByte(val[i+1:], '\x1f')
			if j < 0 {
				return []string{val}
			}
			idx, err := strconv.Atoi(val[i+1 : i+1+j])
			if err != nil || idx < 0 || idx >= len(branches) {
				return []string{val}
			}
			prefix, suffix := val[:i], val[i+1+j+1:]
			var out []string
			for _, arm := range branches[idx] {
				var armTexts []string
				if arm == nil {
					armTexts = []string{""}
				} else {
					armTexts = flattenClassAlts(arm)
				}
				for _, t := range armTexts {
					for _, rest := range expandVal(suffix) {
						out = append(out, prefix+t+rest)
					}
				}
			}
			return out
		}
		parseInput := flat
		if attrLine > 0 {
			parseInput = "<x " + flat + ">"
		}
		z := html.NewTokenizer(strings.NewReader(parseInput))
		off := 0
		for {
			tt := z.Next()
			raw := z.Raw()
			tokOff := off
			off += len(raw)
			if tt == html.ErrorToken {
				break
			}
			switch tt {
			case html.StartTagToken, html.SelfClosingTagToken:
				line := attrLine
				if line == 0 {
					line = lineAt(posFor(tokOff))
				}
				name, hasAttr := z.TagName()
				for _, idx := range extractBranchIDs(string(name), len(branches)) {
					for _, arm := range branches[idx] {
						walkList(arm, line)
					}
				}
				for hasAttr {
					var key, val []byte
					key, val, hasAttr = z.TagAttr()
					k := string(key)
					if ids := extractBranchIDs(k, len(branches)); len(ids) > 0 {
						for _, idx := range ids {
							for _, arm := range branches[idx] {
								walkList(arm, line)
							}
						}
						continue
					}
					if k == "class" {
						add(line, expandVal(string(val)))
					}
				}
			case html.TextToken:
				if attrLine > 0 {
					continue
				}
				for _, idx := range extractBranchIDs(string(raw), len(branches)) {
					for _, arm := range branches[idx] {
						walkList(arm, 0)
					}
				}
			}
		}
	}
	for _, name := range names {
		walkList(trees[name].Root, 0)
	}
	return named, nil
}

func extractBranchIDs(s string, limit int) []int {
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

func flattenClassAlts(list *parse.ListNode) []string {
	alts := []string{""}
	appendAll := func(parts []string) {
		next := make([]string, 0, len(alts)*len(parts))
		for _, a := range alts {
			for _, p := range parts {
				if len(next) < 32 {
					next = append(next, a+p)
				}
			}
		}
		alts = next
	}
	for _, n := range list.Nodes {
		switch n := n.(type) {
		case *parse.TextNode:
			appendAll([]string{string(n.Text)})
		case *parse.ActionNode:
			if n.Pipe != nil && len(n.Pipe.Decl) == 0 {
				appendAll([]string{"{{.}}"})
			}
		case *parse.TemplateNode:
			appendAll([]string{"{{.}}"})
		case *parse.IfNode:
			appendAll(branchClassAlts(n.List, n.ElseList))
		case *parse.WithNode:
			appendAll(branchClassAlts(n.List, n.ElseList))
		case *parse.RangeNode:
			appendAll(branchClassAlts(n.List, n.ElseList))
		}
	}
	return alts
}

func branchClassAlts(list, elseList *parse.ListNode) []string {
	out := flattenClassAlts(list)
	if elseList != nil {
		out = append(out, flattenClassAlts(elseList)...)
	} else {
		out = append(out, "")
	}
	return out
}

// printedAction is an action left in an attribute's text, which prints a value.
var printedAction = regexp.MustCompile(`\{\{.*?\}\}`)

// printed stands for the text an action prints, inside a class it completes.
const printed = "\x00"

// classesIn reads the classes one text of a class attribute names.
func classesIn(text string) []namedClass {
	var named []namedClass
	for _, field := range strings.Fields(printedAction.ReplaceAllString(text, printed)) {
		switch cut := strings.Index(field, printed); {
		case cut < 0:
			named = append(named, namedClass{name: field})
		case cut > 0:
			named = append(named, namedClass{name: field[:cut], prefix: true})
		}
	}
	return named
}

// drawnClasses reads the classes a stylesheet's selectors name: the text before each {, outside
// comments and strings, whatever a ; or a } closed before it, so a declaration's value is never read.
func drawnClasses(css string) map[string]bool {
	drawn := map[string]bool{}
	var prelude strings.Builder
	for i := 0; i < len(css); i++ {
		switch c := css[i]; {
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return drawn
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
			prelude.WriteString(" ")
			i = j
		case c == '{':
			if p := strings.TrimSpace(prelude.String()); !strings.HasPrefix(p, "@") {
				for _, name := range selectorClasses(p) {
					drawn[name] = true
				}
			}
			prelude.Reset()
		case c == ';' || c == '}':
			prelude.Reset()
		case c == '\\' && i+1 < len(css):
			prelude.WriteByte(c)
			prelude.WriteByte(css[i+1])
			i++
		default:
			prelude.WriteByte(c)
		}
	}
	return drawn
}

// selectorClasses reads the class names a selector list names, each decoded from its CSS escapes.
func selectorClasses(selector string) []string {
	var names []string
	for i := 0; i < len(selector); i++ {
		if selector[i] != '.' {
			continue
		}
		name, next := cssIdent(selector, i+1)
		if name != "" {
			names = append(names, name)
		}
		i = next - 1
	}
	return names
}
