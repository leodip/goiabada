package guard

import (
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/errs"
)

// PhysicalSide is a declaration AssertNoPhysicalSides lets name a physical side: the selector as
// main.css resolves it, the property, and why it stays physical.
type PhysicalSide struct {
	Selector, Property, Reason string
}

// AssertNoPhysicalSides holds css, the application's generated main.css, to logical sides, so a
// page mirrors in a right-to-left language (#936). main.css is what a browser loads, ui.css and
// every utility a template or a script names, so one reading of its declarations covers all three.
//
// A declaration is physical when its property names left or right (margin-left, left,
// border-top-left-radius), when its value does (text-align: right, float: left,
// background-position: right 0.75rem center), when it is a four-value box shorthand whose right and
// left differ (padding: 0.5rem 0.75rem 0.5rem 1.25rem, inset: 0 auto 0 0) or a corner radius
// shorthand that is not symmetric, and when it translates sideways (translateX, translate,
// translate3d, the translate property and Tailwind's --tw-translate-x). Custom properties,
// strings and url() are not read.
//
// One is allowed in a rule scoped to one direction, [dir="ltr"] or [dir="rtl"], when the rule
// scoped to the other, in the same at-rules, declares the same property: that is how a side with no
// logical form inside the browser floor, such as background-position, is written. Otherwise only an
// entry of allowed exempts it, matching the selector and the property exactly; an entry that
// matches nothing, or gives no reason, is reported. A stylesheet the guard cannot read, or that
// declares nothing, is fatal.
func AssertNoPhysicalSides(t *testing.T, css []byte, allowed []PhysicalSide) {
	t.Helper()

	assertNoPhysicalSides(t, css, allowed)
}

// assertNoPhysicalSides is the reporting half, failing through a Reporter so a rule test can drive
// it against fixture stylesheets. See Reporter in guard.go.
func assertNoPhysicalSides(r Reporter, css []byte, allowed []PhysicalSide) {
	r.Helper()

	decls, err := cssDeclarations(string(css))
	if err != nil {
		r.Fatalf("cannot read the stylesheet: %v", err)
	}
	if len(decls) == 0 {
		r.Fatalf("the stylesheet declares nothing; this guard is checking nothing")
	}
	declared := map[string]bool{}
	for _, d := range decls {
		declared[d.context+"\x00"+directionOf.ReplaceAllString(d.selector, `[dir="$1"]`)+"\x00"+d.property] = true
	}
	used := map[PhysicalSide]bool{}
	for _, d := range decls {
		if !physicalSide(d.property, d.value) {
			continue
		}
		key := PhysicalSide{Selector: d.selector, Property: d.property}
		if exempt := allowedSide(allowed, key); exempt != nil {
			used[*exempt] = true
			continue
		}
		dir := directionOf.FindStringSubmatch(d.selector)
		if dir == nil {
			r.Errorf("main.css: %s: %s: names a physical side; write the logical property or value, or a rule for each direction, scoped to [dir=\"ltr\"] and [dir=\"rtl\"]", d.selector, d.property)
			continue
		}
		other := map[string]string{"ltr": "rtl", "rtl": "ltr"}[dir[1]]
		counterpart := directionOf.ReplaceAllString(d.selector, `[dir="`+other+`"]`)
		if !declared[d.context+"\x00"+counterpart+"\x00"+d.property] {
			r.Errorf("main.css: %s: %s: scoped to [dir=%q], and no rule scoped to [dir=%q] declares it; write the other direction's rule beside it", d.selector, d.property, dir[1], other)
		}
	}
	for _, a := range allowed {
		switch {
		case a.Reason == "":
			r.Errorf("main.css: %s: %s: allowed with no reason; say why it stays physical", a.Selector, a.Property)
		case !used[a]:
			r.Errorf("main.css: %s: %s: allowed as a physical side, and no rule declares it; remove it from the list", a.Selector, a.Property)
		}
	}
}

func allowedSide(allowed []PhysicalSide, key PhysicalSide) *PhysicalSide {
	for i, a := range allowed {
		if a.Selector == key.Selector && a.Property == key.Property && a.Reason != "" {
			return &allowed[i]
		}
	}
	return nil
}

// directionOf finds the direction a selector is scoped to, written with or without quotes; the
// guard writes it back quoted, so the selector it looks up is spelled as main.css spells its own.
var directionOf = regexp.MustCompile(`\[dir=["']?(ltr|rtl)["']?\]`)

var (
	sideWord     = regexp.MustCompile(`(^|[^\w-])(left|right)($|[^\w-])`)
	unreadValue  = regexp.MustCompile(`"[^"]*"|'[^']*'|url\([^)]*\)`)
	sidewaysMove = regexp.MustCompile(`\b(translateX|translate|translate3d)\(\s*([^,)\s]+)`)
	zeroLength   = regexp.MustCompile(`^-?0+(\.0+)?([a-z%]+)?$`)
	boxShorthand = map[string]bool{"margin": true, "padding": true, "inset": true, "scroll-margin": true,
		"scroll-padding": true, "border-width": true, "border-color": true, "border-style": true}
)

// physicalSide reports whether one declaration names a physical side.
func physicalSide(property, value string) bool {
	if strings.HasPrefix(property, "--") {
		return strings.HasSuffix(property, "translate-x") && !zeroLength.MatchString(value)
	}
	for _, part := range strings.Split(property, "-") {
		if part == "left" || part == "right" {
			return true
		}
	}
	read := unreadValue.ReplaceAllString(value, " ")
	if sideWord.MatchString(read) {
		return true
	}
	for _, m := range sidewaysMove.FindAllStringSubmatch(read, -1) {
		if !zeroLength.MatchString(m[2]) {
			return true
		}
	}
	values := topLevelFields(read)
	switch {
	case property == "translate":
		return len(values) > 0 && !zeroLength.MatchString(values[0]) && values[0] != "none" &&
			!strings.HasPrefix(values[0], "var(")
	case boxShorthand[property]:
		return len(values) == 4 && values[1] != values[3]
	case property == "border-radius":
		horizontal, _, _ := strings.Cut(strings.Join(values, " "), "/")
		c := strings.Fields(horizontal)
		switch len(c) {
		case 2:
			return c[0] != c[1]
		case 3:
			return c[0] != c[1] || c[2] != c[1]
		case 4:
			return c[0] != c[1] || c[2] != c[3]
		}
	}
	return false
}

// topLevelFields splits a value at the spaces outside parentheses, so calc(1rem + 2px) is one.
func topLevelFields(value string) []string {
	var fields []string
	depth, start := 0, -1
	for i, c := range value + " " {
		switch {
		case c == '(':
			depth++
		case c == ')':
			depth--
		case (c == ' ' || c == '\t' || c == '\n') && depth == 0:
			if start >= 0 {
				fields = append(fields, value[start:i])
			}
			start = -1
			continue
		}
		if start < 0 {
			start = i
		}
	}
	return fields
}

// cssDeclaration is one property a rule declares: the at-rules around it, joined, and the one
// selector of its list it is read for, resolved through the rules it is nested in.
type cssDeclaration struct {
	context, selector, property, value string
}

// cssBlock is a block the reading is inside: the at-rules around it and its selectors.
type cssBlock struct {
	context   string
	selectors []string
}

// cssDeclarations reads every declaration of a stylesheet, nested rules resolved as a browser
// resolves them, comments left out and strings kept whole.
func cssDeclarations(css string) ([]cssDeclaration, error) {
	var decls []cssDeclaration
	stack := []cssBlock{{}}
	var text strings.Builder
	declare := func() {
		prop, value, ok := strings.Cut(text.String(), ":")
		text.Reset()
		top := stack[len(stack)-1]
		if !ok || len(top.selectors) == 0 {
			return
		}
		for _, s := range top.selectors {
			decls = append(decls, cssDeclaration{top.context, s, strings.TrimSpace(prop), strings.Join(strings.Fields(value), " ")})
		}
	}
	for i := 0; i < len(css); i++ {
		switch c := css[i]; {
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return nil, errs.New("a comment is never closed")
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
			text.WriteString(css[i:min(j+1, len(css))])
			i = j
		case c == '{':
			prelude := strings.Join(strings.Fields(text.String()), " ")
			text.Reset()
			top := stack[len(stack)-1]
			if strings.HasPrefix(prelude, "@") {
				stack = append(stack, cssBlock{context: top.context + prelude + "\x00", selectors: nil})
				if !strings.HasPrefix(prelude, "@property") && !strings.HasPrefix(prelude, "@font-face") {
					stack[len(stack)-1].selectors = top.selectors
				}
				continue
			}
			stack = append(stack, cssBlock{context: top.context, selectors: nestSelectors(top.selectors, splitSelectors(prelude))})
		case c == ';':
			declare()
		case c == '}':
			if len(stack) == 1 {
				return nil, errs.New("a block is closed that was never opened")
			}
			declare()
			stack = stack[:len(stack)-1]
		default:
			text.WriteByte(c)
		}
	}
	if len(stack) != 1 {
		return nil, errs.New("a block is never closed")
	}
	return decls, nil
}

// splitSelectors splits a selector list at the commas outside parentheses.
func splitSelectors(list string) []string {
	var selectors []string
	depth, start := 0, 0
	for i, c := range list + "," {
		switch {
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			selectors = append(selectors, strings.TrimSpace(list[start:i]))
			start = i + 1
		}
	}
	return selectors
}

// nestSelectors resolves a nested rule's selectors against its parent's: & stands for the parent,
// and a selector without one is the parent's descendant. A top-level rule has no parent.
func nestSelectors(parents, children []string) []string {
	if len(parents) == 0 {
		return children
	}
	var out []string
	for _, p := range parents {
		for _, c := range children {
			if strings.Contains(c, "&") {
				out = append(out, strings.ReplaceAll(c, "&", p))
			} else {
				out = append(out, p+" "+c)
			}
		}
	}
	return out
}
