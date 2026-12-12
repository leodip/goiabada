package renderintegration

import (
	"slices"
	"strings"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

type checkRowDescription struct {
	id         string
	class      string
	text       string
	outsideRow bool
}

type checkRowWant struct {
	inputID     string
	name        string
	value       string
	checked     bool
	disabled    bool
	invalid     bool
	autofocus   bool
	labelID     string
	labelText   string
	describedBy []checkRowDescription
}

type checkRowTestingT interface {
	require.TestingT
	Helper()
}

// assertCheckRow verifies that a check-row checkbox keeps its native wrapping label targeting the
// checkbox, unique IDs across the rendered page, a single aria-labelledby naming reference pointing
// to the visible label text alone, and ordered aria-describedby targets with exact visible text. The
// page is parsed as a browser parses it, so script and style text holds no elements.
func assertCheckRow(t checkRowTestingT, out string, want checkRowWant) {
	t.Helper()

	doc, err := html.Parse(strings.NewReader(out))
	require.NoError(t, err)

	labels := elementsUnder(doc, func(n *html.Node) bool {
		return n.Data == "label" && nodeAttr(n, "for") == want.inputID
	})
	require.Len(t, labels, 1, "expected one native label targeting %s", want.inputID)
	assert.True(t, hasClassToken(labels[0], "check-row"), "label for %s must have check-row class: %s", want.inputID, startTag(labels[0]))
	row := labels[0]

	assert.Equal(t, 1, countID(doc, want.inputID), "checkbox id %s must be unique in the page", want.inputID)
	inputs := elementsUnder(row, func(n *html.Node) bool {
		return n.Data == "input" && nodeAttr(n, "id") == want.inputID
	})
	require.Len(t, inputs, 1, "checkbox %s must sit inside its check-row label", want.inputID)
	input := inputs[0]
	assert.Equal(t, "checkbox", nodeAttr(input, "type"), "input %s must be a checkbox", want.inputID)
	assert.Equal(t, want.name, nodeAttr(input, "name"), "input %s name", want.inputID)
	wantValue := want.value
	if wantValue == "" {
		wantValue = "on"
	}
	assert.Equal(t, wantValue, checkboxSubmittedValue(input), "input %s value", want.inputID)
	assert.Equal(t, want.checked, nodeHasAttr(input, "checked"), "checked state for %s: %s", want.inputID, startTag(input))
	assert.Equal(t, want.disabled, nodeHasAttr(input, "disabled"), "disabled state for %s: %s", want.inputID, startTag(input))
	if want.invalid {
		assert.Equal(t, "true", nodeAttr(input, "aria-invalid"), "checkbox %s must carry aria-invalid=true: %s", want.inputID, startTag(input))
	} else {
		assert.False(t, nodeHasAttr(input, "aria-invalid"), "checkbox %s must not carry aria-invalid: %s", want.inputID, startTag(input))
	}
	assert.Equal(t, want.autofocus, nodeHasAttr(input, "autofocus"), "autofocus state for %s: %s", want.inputID, startTag(input))

	require.True(t, nodeHasAttr(input, "aria-labelledby"), "checkbox %s must carry aria-labelledby: %s", want.inputID, startTag(input))
	assert.Equal(t, []string{want.labelID}, strings.Fields(nodeAttr(input, "aria-labelledby")), "checkbox %s must name only its visible label", want.inputID)

	assert.Equal(t, 1, countID(doc, want.labelID), "label id %s must be unique in the page", want.labelID)
	labelTargets := elementsUnder(row, func(n *html.Node) bool {
		return nodeAttr(n, "id") == want.labelID
	})
	require.Len(t, labelTargets, 1, "label target %s must sit inside the check-row label for %s", want.labelID, want.inputID)
	assert.True(t, hasClassToken(labelTargets[0], "choice-label"), "label target %s must carry choice-label", want.labelID)
	assert.Equal(t, want.labelText, visibleText(labelTargets[0]), "label target %s text", want.labelID)

	if len(want.describedBy) == 0 {
		assert.False(t, nodeHasAttr(input, "aria-describedby"), "checkbox %s without descriptions must omit aria-describedby: %s", want.inputID, startTag(input))
		return
	}

	require.True(t, nodeHasAttr(input, "aria-describedby"), "checkbox %s must carry aria-describedby: %s", want.inputID, startTag(input))
	wantDescIDs := make([]string, len(want.describedBy))
	for i, d := range want.describedBy {
		wantDescIDs[i] = d.id
	}
	assert.Equal(t, wantDescIDs, strings.Fields(nodeAttr(input, "aria-describedby")), "checkbox %s aria-describedby order", want.inputID)

	for _, d := range want.describedBy {
		assert.Equal(t, 1, countID(doc, d.id), "description id %s must be unique in the page", d.id)
		scope := row
		location := "inside the check-row label for " + want.inputID
		if d.outsideRow {
			scope = doc
			location = "in the page for " + want.inputID
		}
		withID := func(n *html.Node) bool { return nodeAttr(n, "id") == d.id }
		targets := elementsUnder(scope, withID)
		require.Len(t, targets, 1, "description target %s must sit %s", d.id, location)
		if d.outsideRow {
			assert.Empty(t, elementsUnder(row, withID), "external description target %s must stay outside the check-row label for %s", d.id, want.inputID)
		}
		if d.class != "" {
			assert.True(t, hasClassToken(targets[0], d.class), "description target %s must carry %s", d.id, d.class)
		}
		assert.Equal(t, d.text, visibleText(targets[0]), "description target %s text", d.id)
	}
}

// elementsUnder answers the elements below root, in document order, that match.
func elementsUnder(root *html.Node, match func(*html.Node) bool) []*html.Node {
	var found []*html.Node
	for n := range root.Descendants() {
		if n.Type == html.ElementNode && match(n) {
			found = append(found, n)
		}
	}
	return found
}

func nodeAttr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == name {
			return a.Val
		}
	}
	return ""
}

func nodeHasAttr(n *html.Node, name string) bool {
	return slices.ContainsFunc(n.Attr, func(a html.Attribute) bool { return a.Namespace == "" && a.Key == name })
}

func hasClassToken(n *html.Node, want string) bool {
	return slices.Contains(strings.Fields(nodeAttr(n, "class")), want)
}

// checkboxSubmittedValue is what a checked box submits: its value, or "on" when it has none.
func checkboxSubmittedValue(input *html.Node) string {
	if !nodeHasAttr(input, "value") {
		return "on"
	}
	return nodeAttr(input, "value")
}

func countID(doc *html.Node, id string) int {
	return len(elementsUnder(doc, func(n *html.Node) bool { return nodeHasAttr(n, "id") && nodeAttr(n, "id") == id }))
}

// visibleText is the text below n with its whitespace collapsed, as the label or description reads.
func visibleText(n *html.Node) string {
	var b strings.Builder
	for d := range n.Descendants() {
		if d.Type == html.TextNode {
			b.WriteString(d.Data)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// startTag renders n's start tag, for failure messages.
func startTag(n *html.Node) string {
	var b strings.Builder
	b.WriteString("<" + n.Data)
	for _, a := range n.Attr {
		b.WriteString(" " + a.Key + `="` + html.EscapeString(a.Val) + `"`)
	}
	return b.String() + ">"
}
