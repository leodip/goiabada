package renderintegration

import (
	"html"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
// to the visible label text alone, and ordered aria-describedby targets with exact visible text.
func assertCheckRow(t checkRowTestingT, out string, want checkRowWant) {
	t.Helper()

	labels := findHTMLElements(out, func(el htmlElement) bool {
		return el.tag == "label" && el.attrs["for"] == want.inputID
	})
	require.Len(t, labels, 1, "expected one native label targeting %s", want.inputID)
	assert.True(t, hasClassToken(labels[0].attrs["class"], "check-row"), "label for %s must have check-row class: %s", want.inputID, labels[0].startTag)
	row := labels[0].innerHTML

	assert.Equal(t, 1, countIDInHTML(out, want.inputID), "checkbox id %s must be unique in the page", want.inputID)
	inputs := findHTMLElements(row, func(el htmlElement) bool {
		return el.tag == "input" && el.attrs["id"] == want.inputID
	})
	require.Len(t, inputs, 1, "checkbox %s must sit inside its check-row label", want.inputID)
	input := inputs[0]
	assert.Equal(t, "checkbox", input.attrs["type"], "input %s must be a checkbox", want.inputID)
	assert.Equal(t, want.name, input.attrs["name"], "input %s name", want.inputID)
	wantValue := want.value
	if wantValue == "" {
		wantValue = "on"
	}
	assert.Equal(t, wantValue, checkboxSubmittedValue(input), "input %s value", want.inputID)
	assert.Equal(t, want.checked, input.hasAttr["checked"], "checked state for %s: %s", want.inputID, input.startTag)
	assert.Equal(t, want.disabled, input.hasAttr["disabled"], "disabled state for %s: %s", want.inputID, input.startTag)
	if want.invalid {
		assert.Equal(t, "true", input.attrs["aria-invalid"], "checkbox %s must carry aria-invalid=true: %s", want.inputID, input.startTag)
	} else {
		assert.False(t, input.hasAttr["aria-invalid"], "checkbox %s must not carry aria-invalid: %s", want.inputID, input.startTag)
	}
	assert.Equal(t, want.autofocus, input.hasAttr["autofocus"], "autofocus state for %s: %s", want.inputID, input.startTag)

	require.True(t, input.hasAttr["aria-labelledby"], "checkbox %s must carry aria-labelledby: %s", want.inputID, input.startTag)
	assert.Equal(t, []string{want.labelID}, strings.Fields(input.attrs["aria-labelledby"]), "checkbox %s must name only its visible label", want.inputID)

	assert.Equal(t, 1, countIDInHTML(out, want.labelID), "label id %s must be unique in the page", want.labelID)
	labelTargets := findHTMLElements(row, func(el htmlElement) bool {
		return el.attrs["id"] == want.labelID
	})
	require.Len(t, labelTargets, 1, "label target %s must sit inside the check-row label for %s", want.labelID, want.inputID)
	assert.True(t, hasClassToken(labelTargets[0].attrs["class"], "choice-label"), "label target %s must carry choice-label", want.labelID)
	assert.Equal(t, want.labelText, visibleHTMLText(labelTargets[0].innerHTML), "label target %s text", want.labelID)

	if len(want.describedBy) == 0 {
		assert.False(t, input.hasAttr["aria-describedby"], "checkbox %s without descriptions must omit aria-describedby: %s", want.inputID, input.startTag)
		return
	}

	require.True(t, input.hasAttr["aria-describedby"], "checkbox %s must carry aria-describedby: %s", want.inputID, input.startTag)
	wantDescIDs := make([]string, len(want.describedBy))
	for i, d := range want.describedBy {
		wantDescIDs[i] = d.id
	}
	assert.Equal(t, wantDescIDs, strings.Fields(input.attrs["aria-describedby"]), "checkbox %s aria-describedby order", want.inputID)

	for _, d := range want.describedBy {
		assert.Equal(t, 1, countIDInHTML(out, d.id), "description id %s must be unique in the page", d.id)
		scope := row
		location := "inside the check-row label for " + want.inputID
		if d.outsideRow {
			scope = out
			location = "in the page for " + want.inputID
		}
		targets := findHTMLElements(scope, func(el htmlElement) bool {
			return el.attrs["id"] == d.id
		})
		require.Len(t, targets, 1, "description target %s must sit %s", d.id, location)
		if d.outsideRow {
			inside := findHTMLElements(row, func(el htmlElement) bool {
				return el.attrs["id"] == d.id
			})
			assert.Empty(t, inside, "external description target %s must stay outside the check-row label for %s", d.id, want.inputID)
		}
		if d.class != "" {
			assert.True(t, hasClassToken(targets[0].attrs["class"], d.class), "description target %s must carry %s", d.id, d.class)
		}
		assert.Equal(t, d.text, visibleHTMLText(targets[0].innerHTML), "description target %s text", d.id)
	}
}

type htmlElement struct {
	tag       string
	startTag  string
	innerHTML string
	attrs     map[string]string
	hasAttr   map[string]bool
}

func checkboxSubmittedValue(input htmlElement) string {
	if !input.hasAttr["value"] {
		return "on"
	}
	return input.attrs["value"]
}

func hasClassToken(classAttr, want string) bool {
	return slices.Contains(strings.Fields(classAttr), want)
}

func countIDInHTML(doc, id string) int {
	return len(findHTMLElements(doc, func(el htmlElement) bool {
		return el.hasAttr["id"] && el.attrs["id"] == id
	}))
}

func visibleHTMLText(fragment string) string {
	var b strings.Builder
	inTag := false
	for i := 0; i < len(fragment); i++ {
		switch fragment[i] {
		case '<':
			inTag = true
		case '>':
			inTag = false
		default:
			if !inTag {
				b.WriteByte(fragment[i])
			}
		}
	}
	return strings.Join(strings.Fields(html.UnescapeString(b.String())), " ")
}

func isVoidHTMLTag(tag string) bool {
	switch tag {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr":
		return true
	default:
		return false
	}
}

func findHTMLElements(doc string, match func(htmlElement) bool) []htmlElement {
	var results []htmlElement
	i := 0
	for i < len(doc) {
		lt := strings.IndexByte(doc[i:], '<')
		if lt < 0 {
			break
		}
		pos := i + lt
		if strings.HasPrefix(doc[pos:], "<!--") {
			end := strings.Index(doc[pos+4:], "-->")
			if end < 0 {
				break
			}
			i = pos + 4 + end + 3
			continue
		}
		if pos+1 >= len(doc) {
			break
		}
		next := doc[pos+1]
		if next == '/' || next == '!' || next == '?' {
			gt := findTagEnd(doc, pos)
			if gt < 0 {
				break
			}
			i = gt + 1
			continue
		}
		gt := findTagEnd(doc, pos)
		if gt < 0 {
			break
		}
		startTag := doc[pos : gt+1]
		tag, attrs, hasAttrMap := parseHTMLStartTag(startTag)
		if tag == "" {
			i = gt + 1
			continue
		}
		el := htmlElement{
			tag:      tag,
			startTag: startTag,
			attrs:    attrs,
			hasAttr:  hasAttrMap,
		}
		if tag == "script" || tag == "style" {
			closeTag := "</" + tag
			closeIdx := indexFoldASCII(doc[gt+1:], closeTag)
			if match(el) {
				if closeIdx >= 0 {
					el.innerHTML = doc[gt+1 : gt+1+closeIdx]
				} else {
					el.innerHTML = doc[gt+1:]
				}
				results = append(results, el)
			}
			if closeIdx < 0 {
				break
			}
			closeEnd := findTagEnd(doc, gt+1+closeIdx)
			if closeEnd < 0 {
				break
			}
			i = closeEnd + 1
			continue
		}
		if match(el) {
			if !isVoidHTMLTag(tag) && !strings.HasSuffix(strings.TrimSpace(startTag[:len(startTag)-1]), "/") {
				el.innerHTML = extractBalancedInnerHTML(doc, gt+1, tag)
			}
			results = append(results, el)
		}
		i = gt + 1
	}
	return results
}

func findTagEnd(doc string, start int) int {
	var quote byte
	for i := start + 1; i < len(doc); i++ {
		c := doc[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '>' {
			return i
		}
	}
	return -1
}

func parseHTMLStartTag(startTag string) (string, map[string]string, map[string]bool) {
	s := strings.TrimPrefix(startTag, "<")
	s = strings.TrimSuffix(s, ">")
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil, nil
	}
	j := 0
	for j < len(s) && !isHTMLSpace(s[j]) {
		j++
	}
	tag := strings.ToLower(s[:j])
	attrs := make(map[string]string)
	hasAttrMap := make(map[string]bool)

	i := j
	for i < len(s) {
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		nameStart := i
		for i < len(s) && !isHTMLSpace(s[i]) && s[i] != '=' && s[i] != '/' {
			i++
		}
		name := strings.ToLower(s[nameStart:i])
		if name == "" {
			i++
			continue
		}
		for i < len(s) && isHTMLSpace(s[i]) {
			i++
		}
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isHTMLSpace(s[i]) {
				i++
			}
			var val string
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				valStart := i
				for i < len(s) && s[i] != q {
					i++
				}
				val = html.UnescapeString(s[valStart:i])
				if i < len(s) && s[i] == q {
					i++
				}
			} else {
				valStart := i
				for i < len(s) && !isHTMLSpace(s[i]) {
					i++
				}
				val = html.UnescapeString(s[valStart:i])
			}
			attrs[name] = val
			hasAttrMap[name] = true
		} else {
			attrs[name] = ""
			hasAttrMap[name] = true
		}
	}
	return tag, attrs, hasAttrMap
}

func extractBalancedInnerHTML(doc string, contentStart int, targetTag string) string {
	depth := 1
	i := contentStart
	for i < len(doc) {
		lt := strings.IndexByte(doc[i:], '<')
		if lt < 0 {
			return doc[contentStart:]
		}
		pos := i + lt
		if strings.HasPrefix(doc[pos:], "<!--") {
			end := strings.Index(doc[pos+4:], "-->")
			if end < 0 {
				return doc[contentStart:]
			}
			i = pos + 4 + end + 3
			continue
		}
		gt := findTagEnd(doc, pos)
		if gt < 0 {
			return doc[contentStart:]
		}
		raw := doc[pos : gt+1]
		if strings.HasPrefix(raw, "</") {
			closeName := strings.ToLower(strings.TrimSpace(raw[2 : len(raw)-1]))
			if closeName == targetTag {
				depth--
				if depth == 0 {
					return doc[contentStart:pos]
				}
			}
		} else if !strings.HasPrefix(raw, "<!") && !strings.HasPrefix(raw, "<?") {
			openName, _, _ := parseHTMLStartTag(raw)
			if openName == "script" || openName == "style" {
				closeTag := "</" + openName
				closeIdx := indexFoldASCII(doc[gt+1:], closeTag)
				if closeIdx < 0 {
					return doc[contentStart:]
				}
				closeEnd := findTagEnd(doc, gt+1+closeIdx)
				if closeEnd < 0 {
					return doc[contentStart:]
				}
				i = closeEnd + 1
				continue
			}
			if openName == targetTag && !strings.HasSuffix(strings.TrimSpace(raw[:len(raw)-1]), "/") {
				depth++
			}
		}
		i = gt + 1
	}
	return doc[contentStart:]
}

func isHTMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func indexFoldASCII(s, substr string) int {
	return strings.Index(strings.ToLower(s), strings.ToLower(substr))
}

type checkRowFailureRecorder struct {
	failed bool
}

func (r *checkRowFailureRecorder) Errorf(string, ...interface{}) { r.failed = true }
func (r *checkRowFailureRecorder) FailNow()                      { r.failed = true }
func (r *checkRowFailureRecorder) Helper()                       {}

func TestCheckRowHelpers_DefaultValueAndScriptStyleIDs(t *testing.T) {
	rowHTML := func(valueAttr string) string {
		return `<label class="check-row" for="flag">` +
			`<input type="checkbox" id="flag" name="flag"` + valueAttr + ` aria-labelledby="flagLabel">` +
			`<span class="choice-label" id="flagLabel">Flag</span>` +
			`</label>`
	}
	want := checkRowWant{inputID: "flag", name: "flag", labelID: "flagLabel", labelText: "Flag"}

	assertCheckRow(t, rowHTML(""), want)
	assertCheckRow(t, rowHTML(` value="on"`), want)

	for _, badAttr := range []string{` value="true"`, ` value=""`} {
		rec := &checkRowFailureRecorder{}
		assertCheckRow(rec, rowHTML(badAttr), want)
		assert.True(t, rec.failed, "omitted expected value must reject %s", badAttr)
	}

	doc := `<script id="js-i18n">const s = '<span id="js-i18n"></span><span id="inside-script"></span>';</script>` +
		`<style id="page-style">/* <span id="page-style"></span><span id="inside-style"></span> */</style>` +
		`<input id="js-i18n">`
	assert.Equal(t, 2, countIDInHTML(doc, "js-i18n"))
	assert.Equal(t, 1, countIDInHTML(doc, "page-style"))
	assert.Equal(t, 0, countIDInHTML(doc, "inside-script"))
	assert.Equal(t, 0, countIDInHTML(doc, "inside-style"))
}
