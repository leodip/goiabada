package guard

import (
	"regexp"
	"slices"
	"strings"
)

// The markup guard's two direction rules (#936 decision 3). A field taking a value read left to
// right by nature, an email address, a URL, a phone number or a one-time code, writes dir="ltr" in
// every branch, so the value reads left to right in a right-to-left page. A monospace element, the
// way the pages show an identifier, a key or a code, states its direction: it writes dir itself, or
// holds its text only inside elements that do, as a table cell holding its value in a
// <bdi dir="ltr"> does to stay aligned with the page. The six monospace places holding free text
// state dir="auto" or the language they are written in. What is monospace is read from the
// stylesheet the pages load, so a new monospace class is held without a list kept by hand.

// monospace is what a stylesheet draws in a monospace font: each compound selector, the last of a
// rule's selector, that sets font-family to one.
type monospace struct {
	compounds []monoCompound
}

// monoCompound is an element name, when the compound names one, and the classes it names.
type monoCompound struct {
	tag     string
	classes []string
}

var monoCompoundSyntax = regexp.MustCompile(`^([a-z][a-z0-9]*)?((?:\.(?:[A-Za-z0-9_-]|\\.)+)*)$`)

// monospaceOf reads css for what it draws in a monospace font: every declaration of font-family
// naming one, on the last compound of its selector, its ancestors ignored. It returns the selectors
// it cannot read as an element and classes, such as one with a pseudo-class, an id or an attribute,
// so the caller reports them rather than leave what they draw unread.
func monospaceOf(css []byte) (monospace, []string, error) {
	decls, err := cssDeclarations(string(css))
	if err != nil {
		return monospace{}, nil, err
	}
	var mono monospace
	var unread []string
	for _, d := range decls {
		if d.property != "font-family" || !strings.Contains(d.value, "mono") {
			continue
		}
		parts := strings.FieldsFunc(d.selector, func(r rune) bool { return r == ' ' || r == '>' || r == '+' || r == '~' })
		m := monoCompoundSyntax.FindStringSubmatch(parts[len(parts)-1])
		if m == nil || (m[1] == "" && m[2] == "") {
			unread = append(unread, d.selector)
			continue
		}
		c := monoCompound{tag: m[1]}
		for _, class := range strings.Split(strings.TrimPrefix(m[2], "."), ".") {
			if class != "" {
				c.classes = append(c.classes, strings.ReplaceAll(class, `\`, ""))
			}
		}
		mono.compounds = append(mono.compounds, c)
	}
	return mono, unread, nil
}

// draws reports whether an element named tag carrying classes is drawn in a monospace font.
func (m monospace) draws(tag string, classes []string) bool {
	for _, c := range m.compounds {
		if c.tag != "" && c.tag != tag {
			continue
		}
		all := true
		for _, class := range c.classes {
			all = all && slices.Contains(classes, class)
		}
		if all {
			return true
		}
	}
	return false
}

// leftToRightFieldModes are the types and input modes of a field taking a value read left to
// right by nature.
var leftToRightFieldModes = map[string]bool{"email": true, "url": true, "tel": true}

// leftToRightField returns the attribute that marks t as a field taking a value read left to right
// in some branch, written as the guard's message names it, or "" when none does.
func leftToRightField(t *markupTag) string {
	if t.name != "input" && t.name != "textarea" {
		return ""
	}
	for _, attr := range []string{"type", "inputmode"} {
		for _, v := range t.texts(attr) {
			if v = strings.ToLower(strings.TrimSpace(v)); leftToRightFieldModes[v] {
				return attr + `="` + v + `"`
			}
		}
	}
	for _, v := range t.texts("autocomplete") {
		if slices.Contains(strings.Fields(strings.ToLower(v)), "one-time-code") {
			return `autocomplete="one-time-code"`
		}
	}
	return ""
}

// directionRules holds an element the reading opens to the two direction rules, and marks on el
// what its content owes: a monospace element that writes no dir holds its text only inside
// elements that do.
func (w *markupWalk) directionRules(t *markupTag, el *openElement) {
	if field := leftToRightField(t); field != "" && !t.every("dir", func(v string) bool { return strings.TrimSpace(v) == "ltr" }) {
		w.reportAt(t.where, `<%s %s> takes a value read left to right: write dir="ltr" on it, in every branch`, t.name, field)
	}
	el.stated = t.has("dir")
	var classes []string
	for _, v := range t.texts("class") {
		for _, class := range strings.Fields(v) {
			if !strings.Contains(class, "{{") {
				classes = append(classes, class)
			}
		}
	}
	if el.stated || !w.set.monospace.draws(t.name, classes) {
		return
	}
	if voidElements[t.name] || rawTextElements[t.name] {
		w.reportAt(t.where, "<%s> is monospace and states no direction: write dir on it", t.name)
		return
	}
	el.mono = true
}

// content records text or an action written in the open elements: the nearest monospace element
// writing no dir holds it inside an element stating its direction, or bare, which is reported.
// unknown is a call the reading cannot follow, whose text the page readings hold.
func (w *markupWalk) content(s *markupState, unknown bool) {
	stated := unknown
	for i := len(s.stack) - 1; i >= 0; i-- {
		e := &s.stack[i]
		if e.mono {
			if stated {
				e.held = true
			} else if !e.bare {
				e.bare = true
				w.reportAt(e.where, "<%s> is monospace and holds text outside an element that states its direction: "+
					`write dir on it, or put its value in a <bdi dir="ltr">`, e.name)
			}
			return
		}
		stated = stated || e.stated
	}
}
