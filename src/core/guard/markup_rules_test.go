package guard

// The rule table AssertWellFormedTemplates enforces, each rule over a template it must refuse and one
// it must admit, read through findMarkupProblems; the page rules over fixture trees of pages, layouts
// and partials, read as the renderer assembles them; and the reporting half driven through Run over
// fixture trees: one that breaks a rule, one that breaks none, and the walks that reach nothing.

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// monospaceSheet is the stylesheet the rule tests read what is drawn in a monospace font from: the
// elements a browser's default style sets in one, as Tailwind's preflight declares them, a utility,
// a cell and a control, beside a class set in a sans-serif font.
const monospaceSheet = `code, kbd, samp, pre { font-family: var(--default-mono-font-family, ui-monospace, monospace); }
.font-mono { font-family: var(--font-mono); }
.data-table .cell-mono { font-family: var(--font-mono); font-size: 0.8125rem; }
.control-mono { font-family: var(--font-mono); }
.data-table-stack td[data-label]::before { font-family: var(--font-sans); }
.prose { font-family: var(--font-sans); }
`

func markupDetails(src string) []string {
	mono, unread, err := monospaceOf([]byte(monospaceSheet))
	if err != nil || len(unread) > 0 {
		panic("the rule tests' stylesheet does not read")
	}
	var out []string
	for _, f := range findMarkupProblems("template/t.html", src, mono, true) {
		out = append(out, f.detail)
	}
	return out
}

func TestWellFormedTemplates_TheRuleTable(t *testing.T) {
	branchMismatch := func(ends, began string) string {
		return "line 1: a branch ends " + ends + ", where it began " + began +
			": what a branch opens it closes, so the page reads the same whichever branch runs"
	}
	cases := []struct {
		name string
		src  string
		want []string
	}{
		// Closing.
		{"an element left open", `<div><p>text</p>`,
			[]string{`line 1: <div> is never closed`}},
		{"misnested end tags", `<div><span>x</div></span>`,
			[]string{`line 1: <span> is not closed before </div> on line 1`, `line 1: </span> closes nothing that is open`}},
		{"a void element's end tag", `<br></br>`,
			[]string{`line 1: </br>: a void element has no end tag`}},
		{"a trailing slash on a void element", `<input type="hidden" name="a"/>`,
			[]string{`line 1: <input/>: write a void element without the trailing slash`}},
		{"a trailing slash on a container", `<div/>`,
			[]string{`line 1: <div/>: the slash does not close an HTML element; write </div>`, `line 1: <div> is never closed`}},
		{"self-closing inside SVG is fine", `<svg aria-hidden="true"><path d="M0 0"/></svg>`, nil},
		{"a bare less-than in text", `<p>a < b</p>`,
			[]string{`line 1: a bare < in text: write &lt;`}},
		{"a raw-text end tag is its whole name", `<textarea aria-label="Notes"></textareax> stays text</textarea>`, nil},
		{"a JSON block holding a longer end tag", `<script type="application/json" id="d">{"a": "</scriptx>"}</script>`, nil},

		// Branches.
		{"an element opened in one branch and closed after it",
			`{{if .a}}<a href="/x">{{else}}<span>{{end}}text{{if .a}}</a>{{else}}</span>{{end}}`,
			[]string{
				branchMismatch("in text with <a> open", "in text with no element open"),
				branchMismatch("in text with <span> open", "in text with no element open"),
				`line 1: </a> closes nothing that is open`,
				`line 1: </span> closes nothing that is open`,
			}},
		{"attributes and values in branches",
			`<input type="checkbox" id="c"{{if .on}} checked{{end}} class="{{if .x}}a{{else}}b{{end}}"><label for="c">C</label>`, nil},
		{"an attribute written alone in a branch", `<option{{if .s}} selected{{end}}>x</option>`, nil},

		// Attributes.
		{"an unquoted value", `<div class=box>x</div>`,
			[]string{`line 1: attribute class is not quoted`}},
		{"an unquoted action value", `<div class={{.c}}>x</div>`,
			[]string{`line 1: attribute class is not quoted: write class="{{.c}}"`}},
		{"an attribute twice", `<div class="a" class="b">x</div>`,
			[]string{`line 1: <div> carries class twice`}},
		{"an attribute twice across a branch", `<div class="a"{{if .x}} class="b"{{end}}>x</div>`,
			[]string{`line 1: <div> carries class twice`}},
		{"an attribute once in each of two branches", `<div {{if .x}}class="a"{{else}}class="b"{{end}}>x</div>`, nil},

		// Nesting a browser repairs.
		{"a block in a paragraph", `<p><div>x</div></p>`,
			[]string{`line 1: <div> inside a <p>, which a browser closes before it`}},
		{"a form in a form", `<form><form></form></form>`,
			[]string{`line 1: a <form> inside a <form>, which a browser drops`}},
		{"a button in a link", `<a href="/">x<button>y</button></a>`,
			[]string{`line 1: <button> inside a link or a button`}},
		{"a list item outside a list", `<div><li>x</li></div>`,
			[]string{`line 1: <li> outside a list`}},
		{"a list item from a range in a list", `<ul>{{range .}}<li>{{.}}</li>{{end}}</ul>`, nil},
		{"a div in a table body", `<table><tbody><div>x</div></tbody></table>`,
			[]string{`line 1: <div> directly in a <tbody>, which a browser moves out of it`}},
		{"text in a table row", `<table><tr>x<td>y</td></tr></table>`,
			[]string{`line 1: text directly in a <tr>, which a browser moves out of it`}},
		{"HTML inside an SVG foreignObject is held to HTML's nesting",
			`<svg aria-hidden="true"><foreignObject><p><div>x</div></p></foreignObject></svg>`,
			[]string{`line 1: <div> inside a <p>, which a browser closes before it`}},

		// Script.
		{"an inline script", `<script>alert(1)</script>`,
			[]string{`line 1: an inline <script> runs code: move it to a static file, or make it a <script type="application/json"> data block`}},
		{"an inline module", `<script type="module">x()</script>`,
			[]string{`line 1: an inline <script> runs code: move it to a static file, or make it a <script type="application/json"> data block`}},
		{"a script inside SVG", `<svg aria-hidden="true"><script>alert(1)</script></svg>`,
			[]string{`line 1: a <script> inside SVG runs code: move it to a static file`}},
		{"a JSON data block holding an action", `<script type="application/json" id="d">{"a": {{.a}}, "b": [{{.b}}]}</script>`, nil},
		{"a JSON data block whose branches are each JSON",
			`<script type="application/json" id="d">{{if .x}}{"a": 1}{{else}}[1, {{.b}}]{{end}}</script>`, nil},
		{"a JSON data block with one branch that is not JSON",
			`<script type="application/json" id="d">{{if .x}}{"a": 1}{{else}}{a: 1}{{end}}</script>`,
			[]string{`line 1: the JSON data block is not valid JSON in every branch, reading each action as a value`}},
		{"a javascript: URL in one branch of a value", `<a href="{{if .x}}javascript:go(){{else}}/safe{{end}}">Go</a>`,
			[]string{`line 1: <a href> is a javascript: URL: register the behaviour from a static script`}},
		{"a script whose src is written in one branch alone", `<script{{if .x}} src="/static/x.js"{{end}}>go()</script>`,
			[]string{`line 1: an inline <script> runs code: move it to a static file, or make it a <script type="application/json"> data block`}},
		{"a JSON data block with more branch combinations than are read",
			`<script type="application/json" id="d">[{{if .a}}1{{else}}2{{end}},{{if .b}}1{{else}}2{{end}},{{if .c}}1{{else}}2{{end}},` +
				`{{if .d}}1{{else}}2{{end}},{{if .e}}1{{else}}2{{end}},{{if .f}}1{{else}}2,{{end}}]</script>`,
			[]string{`line 1: this <script> takes more than 32 branch combinations, more than this guard reads; simplify it`}},
		{"a JSON data block that is not JSON", `<script type="application/json" id="d">{a: 1}</script>`,
			[]string{`line 1: the JSON data block is not valid JSON in every branch, reading each action as a value`}},
		{"a javascript: URL in one of two branches writing the attribute", `<a {{if .x}}href="/safe"{{else}}href="javascript:go()"{{end}}>Go</a>`,
			[]string{`line 1: <a href> is a javascript: URL: register the behaviour from a static script`}},
		{"a script typed JavaScript in one branch of its type", `<script type="{{if .x}}application/json{{else}}text/javascript{{end}}">{}</script>`,
			[]string{`line 1: an inline <script> runs code: move it to a static file, or make it a <script type="application/json"> data block`}},
		{"a script file", `<script src="/static/x.js" defer></script>`, nil},
		{"a script file with a body", `<script src="/static/x.js">go()</script>`,
			[]string{`line 1: a <script src> also holds code, which a browser never runs`}},
		{"an event attribute", `<button onclick="go()">Go</button>`,
			[]string{`line 1: <button> carries onclick: register the handler from a static script`}},
		{"a javascript: URL", `<a href="javascript:go()">Go</a>`,
			[]string{`line 1: <a href> is a javascript: URL: register the behaviour from a static script`}},

		// Accessibility.
		{"an unlabelled input", `<input type="text" name="q">`,
			[]string{`line 1: <input> has no label: give it an id a <label for> names, or aria-label`}},
		{"an input whose label names another id", `<label for="b">B</label><input id="a" name="a">`,
			[]string{
				`line 1: the control with id "a" has no <label for="a"> wherever it renders, and no aria-label`,
				`line 1: for names id "b", which is not declared wherever the reference renders`,
			}},
		{"a label shown in one branch for an input always shown",
			`{{if .x}}<label for="a">A</label>{{end}}<input id="a" name="a">`,
			[]string{`line 1: the control with id "a" has no <label for="a"> wherever it renders, and no aria-label`}},
		{"a label always shown for an input shown in one branch",
			`<label for="a">A</label>{{if .x}}<input id="a" name="a">{{end}}`,
			[]string{`line 1: for names id "a", which is not declared wherever the reference renders`}},
		{"a label and its input in one branch",
			`{{if .x}}<label for="a">A</label><input id="a" name="a">{{end}}`, nil},
		{"labelled four ways",
			`<label for="a">A</label><input id="a"><label>B <select name="b"></select></label>` +
				`<textarea aria-label="C"></textarea><input type="hidden" name="d"><input type="submit" value="Go">`, nil},
		{"an image without alt", `<img src="/x.png">`,
			[]string{`line 1: <img> has no alt: describe it, or write alt="" if it only decorates`}},
		{"a decorative image", `<img src="/x.png" alt="">`, nil},
		{"an image with alt in one branch alone", `<img src="/x.png"{{if .x}} alt="X"{{end}}>`,
			[]string{`line 1: <img> has no alt: describe it, or write alt="" if it only decorates`}},
		{"an icon neither hidden nor named", `<svg viewBox="0 0 1 1"></svg>`,
			[]string{`line 1: <svg> is neither hidden with aria-hidden="true" nor named`}},
		{"a button showing only an icon", `<button><svg aria-hidden="true"></svg></button>`,
			[]string{`line 1: <button> has no name in every branch: give it text, or aria-label if it shows only an icon`}},
		{"a button named in one branch alone", `<button>{{if .x}}Save{{end}}</button>`,
			[]string{`line 1: <button> has no name in every branch: give it text, or aria-label if it shows only an icon`}},
		{"a button named in both branches", `<button>{{if .x}}Save{{else}}{{ .label }}{{end}}</button>`, nil},
		{"buttons and links named four ways",
			`<button><svg aria-hidden="true"></svg><span class="sr-only">Close</span></button>` +
				`<button aria-label="Close"></button><a href="/">{{ T $.ctx "home" }}</a><a href="/"><img src="/l.png" alt="Home"></a>`, nil},
		{"a second h1", "<h1>A</h1>\n<h1>B</h1>",
			[]string{`line 2: a second <h1>: a page has one, its title`}},
		{"an h1 in each of two exclusive branches", `{{if .x}}<h1>A</h1>{{else}}<h1>B</h1>{{end}}`, nil},
		{"an h1 in a range", `{{range .rows}}<h1>{{.}}</h1>{{else}}<h1>Empty</h1>{{end}}`,
			[]string{`line 1: an <h1> inside a {{range}} repeats on the page: a page has one, its title`}},
		{"an h1 in a range's else", `{{range .rows}}<p>{{.}}</p>{{else}}<h1>Empty</h1>{{end}}`, nil},
		{"a skipped heading level", `<h1>A</h1><h3>B</h3>`,
			[]string{`line 1: <h3> follows an <h1>: heading levels do not skip on the way down`}},
		{"a heading level skipped on some branches", `<h1>A</h1>{{if .x}}{{if .y}}<h2>B</h2>{{end}}{{end}}<h3>C</h3>`,
			[]string{`line 1: <h3> follows an <h1>: heading levels do not skip on the way down`}},
		{"a heading level reached on every branch", `<h1>A</h1>{{if .x}}<h2>B</h2>{{else}}<h2>C</h2>{{end}}<h3>D</h3>`, nil},
		{"a heading in a range's textarea is text", `<h1>A</h1><h2>B</h2><h3>C</h3>{{range .}}<textarea aria-label="Code"><h2>Example</h2></textarea><h4>Row</h4>{{end}}`, nil},
		{"a heading level a called template skips on the next run of a range",
			`{{define "row"}}{{if .x}}<h2>A</h2>{{else}}<h4>B</h4>{{end}}{{end}}<h1>T</h1><h2>S</h2><h3>U</h3>{{range .}}{{template "row" .}}{{end}}`,
			[]string{`line 1: <h4> follows an <h2>: heading levels do not skip on the way down (where template/t.html line 1 calls it)`}},
		{"a positive tabindex", `<div tabindex="2">x</div>`,
			[]string{`line 1: <div> has tabindex 2: a positive tabindex reorders the keyboard path`}},
		{"a positive tabindex in one branch of its value", `<div tabindex="{{if .x}}0{{else}}2{{end}}">x</div>`,
			[]string{`line 1: <div> has tabindex 2: a positive tabindex reorders the keyboard path`}},
		{"a positive tabindex in one of two branches writing it", `<div {{if .x}}tabindex="0"{{else}}tabindex="2"{{end}}>x</div>`,
			[]string{`line 1: <div> has tabindex 2: a positive tabindex reorders the keyboard path`}},
		{"a html without lang or dir", `<html><body></body></html>`,
			[]string{`line 1: <html> has no lang`, `line 1: <html> has no dir`}},
		{"a html without dir", `<html lang="{{ Lang $.ctx }}"><body></body></html>`,
			[]string{`line 1: <html> has no dir`}},
		{"a html writing lang and dir as literals", `<html lang="en" dir="ltr"><body></body></html>`,
			[]string{
				`line 1: <html> writes lang="en", a literal: write it from the language the document is drawn in`,
				`line 1: <html> writes dir="ltr", a literal: write it from the language the document is drawn in`,
			}},
		{"a html writing dir as a literal in one branch of its value",
			`<html lang="{{ Lang $.ctx }}" dir="{{if .rtl}}rtl{{else}}{{ Dir $.ctx }}{{end}}"><body></body></html>`,
			[]string{`line 1: <html> writes dir="rtl", a literal: write it from the language the document is drawn in`}},
		{"a html writing dir in one branch alone", `<html lang="{{ Lang $.ctx }}"{{if .x}} dir="{{ Dir $.ctx }}"{{end}}><body></body></html>`,
			[]string{`line 1: <html> has no dir`}},
		{"a html whose attributes an action writes", `<html {{ .attrs }}><body></body></html>`,
			[]string{`line 1: <html> has no lang`, `line 1: <html> has no dir`}},
		{"a html writing lang and dir from the page's language",
			`<html lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"{{ with .theme }} data-theme="{{ . }}"{{ end }}><body></body></html>`, nil},
		{"a html writing lang and dir from its data", `<html lang="{{ .page.Lang }}" dir="{{ .page.Dir }}"><body></body></html>`, nil},

		// Direction: a field taking a value left to right by nature, and a monospace element.
		{"an email field without dir", `<input type="email" name="e" aria-label="E">`,
			[]string{`line 1: <input type="email"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a URL field without dir", `<input type="url" name="u" aria-label="U">`,
			[]string{`line 1: <input type="url"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a phone field without dir", `<input type="tel" name="p" aria-label="P">`,
			[]string{`line 1: <input type="tel"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a text field taking an email by its input mode", `<input type="text" inputmode="email" name="e" aria-label="E">`,
			[]string{`line 1: <input inputmode="email"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a text field taking a URL by its input mode", `<input type="text" inputmode="url" name="u" aria-label="U">`,
			[]string{`line 1: <input inputmode="url"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a text field taking a phone number by its input mode", `<input type="text" inputmode="tel" name="p" aria-label="P">`,
			[]string{`line 1: <input inputmode="tel"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a field taking a one-time code", `<input type="text" inputmode="numeric" autocomplete="one-time-code" name="c" aria-label="C">`,
			[]string{`line 1: <input autocomplete="one-time-code"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a text area taking URLs", `<textarea inputmode="url" name="u" aria-label="U"></textarea>`,
			[]string{`line 1: <textarea inputmode="url"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"an email field with dir in one branch alone", `<input type="email" name="e" aria-label="E"{{if .x}} dir="ltr"{{end}}>`,
			[]string{`line 1: <input type="email"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"an email field following its letters", `<input type="email" dir="auto" name="e" aria-label="E">`,
			[]string{`line 1: <input type="email"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"a field an email in one branch of its type", `<input type="{{if .x}}email{{else}}text{{end}}" name="e" aria-label="E">`,
			[]string{`line 1: <input type="email"> takes a value read left to right: write dir="ltr" on it, in every branch`}},
		{"fields marked left to right", `<input type="EMAIL" dir="ltr" name="e" aria-label="E">` +
			`<input type="text" inputmode="url" dir="ltr" name="u" aria-label="U">` +
			`<input autocomplete="off one-time-code" dir="ltr" name="c" aria-label="C">`, nil},
		{"a number, a search and free text are not marked", `<input type="text" inputmode="numeric" name="n" aria-label="N">` +
			`<input type="search" name="q" aria-label="Q"><input type="text" name="name" aria-label="Name">` +
			`<input type="hidden" name="email">`, nil},
		{"a monospace element holding text", `<p>Id: <code>{{ .id }}</code></p>`,
			[]string{`line 1: <code> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"a monospace class holding text", `<span class="font-mono">{{ .id }}</span>`,
			[]string{`line 1: <span> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"a monospace class in one branch of its value", `<span class="tag{{if .x}} font-mono{{end}}">{{ .id }}</span>`,
			[]string{`line 1: <span> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"a monospace element with dir in one branch alone", `<code{{if .x}} dir="ltr"{{end}}>{{ .id }}</code>`,
			[]string{`line 1: <code> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"a monospace cell holding text beside its isolated value",
			`<table class="data-table"><tbody><tr><td class="cell-mono"><bdi dir="ltr">{{ .ip }}</bdi> ({{ .port }})</td></tr></tbody></table>`,
			[]string{`line 1: <td> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"a monospace cell holding a bdi that follows its letters",
			`<table class="data-table"><tbody><tr><td class="cell-mono"><bdi>{{ .ip }}</bdi></td></tr></tbody></table>`,
			[]string{`line 1: <td> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"an empty monospace element a script fills", `<pre id="preview"></pre>`,
			[]string{`line 1: <pre> is monospace and states no direction: write dir on it`}},
		{"a monospace field", `<input class="control control-mono" name="k" aria-label="K">`,
			[]string{`line 1: <input> is monospace and states no direction: write dir on it`}},
		{"a monospace text area", `<textarea class="control-mono" name="k" aria-label="K">{{ .k }}</textarea>`,
			[]string{`line 1: <textarea> is monospace and states no direction: write dir on it`}},
		{"monospace elements stating their direction", `<code dir="ltr">{{ .id }}</code><pre dir="auto">{{ .text }}</pre>` +
			`<pre dir="{{ .editedDir }}" lang="{{ .editedLang }}" id="out"></pre>` +
			`<input class="control-mono" dir="ltr" name="k" aria-label="K"><textarea class="control-mono" dir="auto" name="b" aria-label="B"></textarea>`, nil},
		{"monospace cells holding their values in elements stating their direction",
			`<table class="data-table"><tbody>{{range .rows}}<tr><td class="cell-mono"><bdi dir="ltr">{{ .ip }}</bdi></td>` +
				`<td class="cell-mono"> <a class="text-link" href="/k/{{ .id }}"><bdi dir="ltr">{{ .key }}</bdi></a> </td>` +
				`<td class="cell-mono">{{if .x}}<bdi dir="ltr">{{ .a }}</bdi>{{else}}<span dir="ltr">{{ .b }}</span>{{end}}</td></tr>{{end}}</tbody></table>`, nil},
		{"a monospace cell holding text in one branch", `<table class="data-table"><tbody><tr><td class="cell-mono">` +
			`{{if .x}}<bdi dir="ltr">{{ .a }}</bdi>{{else}}{{ .b }}{{end}}</td></tr></tbody></table>`,
			[]string{`line 1: <td> is monospace and holds text outside an element that states its direction: ` +
				`write dir on it, or put its value in a <bdi dir="ltr">`}},
		{"a class only sans-serif or an unknown class is not monospace",
			`<span class="prose">{{ .a }}</span><span class="cell-monospace mono">{{ .b }}</span>`, nil},
		{"a description naming no id", `<input id="a" aria-describedby="hint" aria-label="A">`,
			[]string{`line 1: aria-describedby names id "hint", which is not declared wherever the reference renders`}},
		{"a description naming an id shown in one branch alone",
			`{{if .x}}<p id="hint">h</p>{{end}}<input id="a" aria-describedby="hint" aria-label="A">`,
			[]string{`line 1: aria-describedby names id "hint", which is not declared wherever the reference renders`}},
		{"a description naming a missing id in one branch of its value",
			`<p id="hint">h</p><input aria-label="A" aria-describedby="{{if .x}}hint{{else}}missing{{end}}">`,
			[]string{`line 1: aria-describedby names id "missing", which is not declared wherever the reference renders`}},
		{"an id in one branch of its value declared again", `<p id="a">x</p><p id="{{if .x}}a{{else}}b{{end}}">y</p>`,
			[]string{`line 1: id "a" is declared twice where both can render`}},
		{"an id in each branch of its value", `<p id="{{if .x}}a{{else}}b{{end}}">x</p><p id="c">y</p>`, nil},
		{"an id declared in every arm of an if, else if and else",
			`{{if .a}}<p id="h">a</p>{{else if .b}}<p id="h">b</p>{{else}}<p id="h">c</p>{{end}}<input aria-label="X" aria-describedby="h">`, nil},
		{"an id declared in two of three arms",
			`{{if .a}}<p id="h">a</p>{{else if .b}}<p id="h">b</p>{{else}}<p>c</p>{{end}}<input aria-label="X" aria-describedby="h">`,
			[]string{`line 1: aria-describedby names id "h", which is not declared wherever the reference renders`}},
		{"a notice and the field naming it under two ifs on one condition",
			`{{if .error}}<p id="e">E</p>{{end}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>`, nil},
		{"the field naming the notice under one more branch",
			`{{if .error}}<p id="e">E</p>{{end}}{{if .y}}<input aria-label="X"{{if .error}}{{if .z}} aria-describedby="e"{{end}}{{end}}>{{end}}`, nil},
		{"the root's field from another dot", `{{if $.error}}<p id="e">E</p>{{end}}` +
			`{{with .form}}<input aria-label="X"{{if $.error}} aria-describedby="e"{{end}}>{{end}}`, nil},
		{"the dot's field and the root's field in the template's own dot",
			`{{if .error}}<p id="e">E</p>{{end}}<input aria-label="X"{{if $.error}} aria-describedby="e"{{end}}>`, nil},
		{"the dot's field and the root's field in a called template's own dot",
			`{{define "field"}}{{if .error}}<p id="e">E</p>{{end}}<input aria-label="X"{{if $.error}} aria-describedby="e"{{end}}>{{end}}` +
				`{{template "field" .form}}`, nil},
		{"$ assigned", `{{if $.error}}<p id="e">E</p>{{end}}{{$ = .form}}<input aria-label="X"{{if $.error}} aria-describedby="e"{{end}}>`,
			[]string{`line 1: rebinds $, which is the data the template was called with: give the value a variable of its own`}},
		{"$ declared", `{{$ := .form}}<p>{{.x}}</p>`,
			[]string{`line 1: rebinds $, which is the data the template was called with: give the value a variable of its own`}},
		{"$ assigned in a nested pipeline",
			`{{if $.error}}<p id="e">E</p>{{end}}{{$ignored := ($ = .form)}}<input aria-label="X"{{if $.error}} aria-describedby="e"{{end}}>`,
			[]string{`line 1: rebinds $, which is the data the template was called with: give the value a variable of its own`}},
		{"$ assigned in a nested pipeline between an id and its second declaration",
			`{{if $.x}}<p id="a">x</p>{{end}}{{$ignored := ($ = .form)}}{{if $.x}}{{else}}<p id="a">y</p>{{end}}`,
			[]string{`line 1: rebinds $, which is the data the template was called with: give the value a variable of its own`}},
		{"$ assigned in a pipeline under a field chain", `{{if ($ = .form).error}}<p>E</p>{{end}}`,
			[]string{`line 1: rebinds $, which is the data the template was called with: give the value a variable of its own`}},
		{"$ declared by a range", `<ul>{{range $i, $ := .rows}}<li>{{$i}}</li>{{end}}</ul>`,
			[]string{`line 1: rebinds $, which is the data the template was called with: give the value a variable of its own`}},
		{"two ifs on different conditions",
			`{{if .error}}<p id="e">E</p>{{end}}<input aria-label="X"{{if .other}} aria-describedby="e"{{end}}>`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders`}},
		{"the same condition read from another dot", `{{if .error}}<p id="e">E</p>{{end}}` +
			`{{with .form}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders`}},
		{"the same condition inside a range", `{{if .error}}<p id="e">E</p>{{end}}` +
			`{{range .rows}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders`}},
		{"the same condition in a template called with the page's data",
			`{{define "field"}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}` +
				`{{if .error}}<p id="e">E</p>{{end}}{{template "field" .}}`, nil},
		{"the same condition in a template called with $ from another dot",
			`{{define "field"}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}` +
				`{{if .error}}<p id="e">E</p>{{end}}{{with .other}}{{template "field" $}}{{end}}`, nil},
		{"a field in a named template called with the page's data naming its field-error in the page",
			`{{define "field"}}<input aria-label="X"{{if .error}}{{if eq .errorField "x"}} aria-invalid="true" aria-describedby="x-error"{{end}}{{end}}>{{end}}` +
				`{{template "field" .}}{{if .error}}{{if eq .errorField "x"}}<p class="field-error" id="x-error">{{.error}}</p>{{end}}{{end}}`, nil},
		{"a notice in the page and a field-error with one id in a named template called with the page's data",
			`{{define "field"}}<input aria-label="X"{{if .error}}{{if eq .errorField "x"}} aria-invalid="true" aria-describedby="x-error"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "x"}}<p class="field-error" id="x-error">{{.error}}</p>{{end}}{{end}}{{end}}` +
				`{{if .error}}{{if not .errorField}}<div class="notice notice-danger" role="alert" id="x-error"><p>{{.error}}</p></div>{{end}}{{end}}` +
				`{{template "field" .}}`, nil},
		{"the same condition in a template called with other data",
			`{{define "field"}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}` +
				`{{if .error}}<p id="e">E</p>{{end}}{{template "field" .form}}`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders (where template/t.html line 1 calls it)`}},
		{"the same condition in a template called with no data",
			`{{define "field"}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}` +
				`{{if .error}}<p id="e">E</p>{{end}}{{template "field"}}`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders (where template/t.html line 1 calls it)`}},
		{"the same condition in a template called with dot inside with",
			`{{define "field"}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}` +
				`{{if .error}}<p id="e">E</p>{{end}}{{with .form}}{{template "field" .}}{{end}}`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders (where template/t.html line 1 calls it)`}},
		{"the caller's dot after calling a template with $ inside with stays the with's dot",
			`{{define "noop"}}<span>ok</span>{{end}}` +
				`{{if .error}}<p id="e">E</p>{{end}}{{with .form}}{{template "noop" $}}<input aria-label="X"{{if .error}} aria-describedby="e"{{end}}>{{end}}`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders`}},
		{"a condition calling an unknown function is its own",
			`{{if customFn .a "x"}}<p id="e">E</p>{{end}}<input aria-label="X"{{if customFn .a "x"}} aria-describedby="e"{{end}}>`,
			[]string{`line 1: aria-describedby names id "e", which is not declared wherever the reference renders`}},
		{"a field naming its message under the same refused-field test",
			`<input id="name" aria-label="Name"{{if .error}}{{if eq .errorField "name"}} aria-invalid="true" aria-describedby="name-error"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "name"}}<p class="field-error" id="name-error">{{.error}}</p>{{end}}{{end}}`, nil},
		{"a field naming its message under and of error and refused-field test",
			`<input id="name" aria-label="Name"{{if and .error (eq .errorField "name")}} aria-invalid="true" aria-describedby="name-error"{{end}}>` +
				`{{if and .error (eq .errorField "name")}}<p class="field-error" id="name-error">{{.error}}</p>{{end}}`, nil},
		{"a field naming its message with printf in a range",
			`{{range $i, $link := .links}}{{$prefix := printf "footerLinks-%d-" $i}}` +
				`<input id="footerLinks-{{$i}}-label" aria-label="Label"{{if $.error}}{{if eq $.errorField (printf "%slabel" $prefix)}} aria-invalid="true" aria-describedby="footerLinks-{{$i}}-label-error"{{end}}{{end}}>` +
				`{{if $.error}}{{if eq $.errorField (printf "%slabel" $prefix)}}<p class="field-error" id="footerLinks-{{$i}}-label-error">{{$.error}}</p>{{end}}{{end}}{{end}}`, nil},
		{"a reassigned variable in eq is not one condition",
			`{{$x := "a"}}{{if eq .errorField $x}}<p class="field-error" id="e">E</p>{{end}}{{$x = "b"}}` +
				`<input aria-label="X"{{if eq .errorField $x}} aria-describedby="e"{{end}}>`,
			[]string{
				`line 1: aria-describedby names id "e", which is not declared wherever the reference renders`,
				`line 1: field-error "e" is not named by any control or group's aria-describedby in the same branch`,
			}},
		{"a notice and a message with one id under not errorField and eq errorField",
			`{{if .error}}{{if not .errorField}}<div class="notice notice-danger" role="alert" id="email-error"><p>{{.error}}</p></div>{{end}}{{end}}` +
				`<input id="email" aria-label="Email"{{if .error}}{{if eq .errorField "email"}} aria-invalid="true" aria-describedby="email-error"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "email"}}<p class="field-error" id="email-error">{{.error}}</p>{{end}}{{end}}`, nil},
		{"a notice and a message with one id under eq empty and eq field",
			`{{if .error}}{{if eq .errorField ""}}<div class="notice notice-danger" role="alert" id="email-error"><p>{{.error}}</p></div>{{end}}{{end}}` +
				`<input id="email" aria-label="Email"{{if .error}}{{if eq .errorField "email"}} aria-invalid="true" aria-describedby="email-error"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "email"}}<p class="field-error" id="email-error">{{.error}}</p>{{end}}{{end}}`, nil},
		{"a notice and a message with one id under else of errorField and eq field",
			`{{if .error}}{{if .errorField}}{{else}}<div class="notice notice-danger" role="alert" id="otp-error"><p>{{.error}}</p></div>{{end}}{{end}}` +
				`<input id="otp" aria-label="Code"{{if .error}}{{if eq .errorField "otp"}} aria-invalid="true" aria-describedby="otp-error"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "otp"}}<p class="field-error" id="otp-error">{{.error}}</p>{{end}}{{end}}`, nil},
		{"a notice and a message with one id that can render together",
			`{{if .error}}<div class="notice notice-danger" role="alert" id="email-error"><p>{{.error}}</p></div>{{end}}` +
				`<input id="email" aria-label="Email"{{if .error}}{{if eq .errorField "email"}} aria-invalid="true" aria-describedby="email-error"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "email"}}<p class="field-error" id="email-error">{{.error}}</p>{{end}}{{end}}`,
			[]string{
				`line 1: id "email-error" is declared twice where both can render`,
				`line 1: <input> is described by refusal notice "email-error": draw a field-error under the field instead`,
			}},

		// Field-error rules (#845 decisions 8, 11, 12, 15).
		{"a refused field described by the refusal's notice",
			`{{if .error}}<div class="notice notice-danger" role="alert" id="form-error"><p>{{.error}}</p></div>{{end}}` +
				`<input id="a" aria-label="A"{{if .error}}{{if eq .errorField "a"}} aria-invalid="true" aria-describedby="form-error"{{end}}{{end}}>`,
			[]string{
				`line 1: <input> is described by refusal notice "form-error": draw a field-error under the field instead`,
				`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`,
			}},
		{"a group described by the refusal's notice with nothing marked invalid",
			`{{if .error}}<div class="notice notice-danger" role="alert" id="brand-error"><p>{{.error}}</p></div>{{end}}` +
				`<fieldset{{if .error}}{{if eq .errorField "logo"}} aria-describedby="brand-error"{{end}}{{end}}><legend>Logo</legend><button type="button">Upload</button></fieldset>`,
			[]string{`line 1: <fieldset> is described by refusal notice "brand-error": draw a field-error under the field instead`}},
		{"a field marked for a refusal with no message describing it",
			`<input id="a" aria-label="A"{{if .error}}{{if eq .errorField "a"}} aria-invalid="true"{{end}}{{end}}>`,
			[]string{`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`}},
		{"a field marked invalid described only by its help",
			`<input id="a" aria-label="A" aria-describedby="aHint"{{if .error}} aria-invalid="true"{{end}}><p class="field-hint" id="aHint">Hint</p>`,
			[]string{`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`}},
		{"a field marked invalid described only by a hidden field-error",
			`<input id="a" aria-label="A" aria-invalid="true" aria-describedby="a-error"><p class="field-error" id="a-error" hidden></p>`,
			[]string{`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`}},
		{"a field marked invalid described by a field-error hidden when .error is true",
			`<input id="a" aria-label="A"{{if .error}} aria-invalid="true" aria-describedby="a-error"{{end}}>` +
				`<p class="field-error" id="a-error"{{if .error}} hidden{{end}}>{{.error}}</p>`,
			[]string{
				`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`,
				`line 1: field-error "a-error" is not named by any control or group's aria-describedby in the same branch`,
			}},
		{"a field marked invalid described by a field-error inside a hidden container",
			`<input id="a" aria-label="A"{{if .error}} aria-invalid="true" aria-describedby="a-error"{{end}}>` +
				`<div hidden>{{if .error}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}</div>`,
			[]string{
				`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`,
				`line 1: field-error "a-error" is not named by any control or group's aria-describedby in the same branch`,
			}},
		{"a field and its field-error inside a container hidden when .error is true",
			`<div{{if .error}} hidden{{end}}>` +
				`<input id="a" aria-label="A"{{if .error}} aria-invalid="true" aria-describedby="a-error"{{end}}>` +
				`{{if .error}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}</div>`,
			[]string{
				`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`,
				`line 1: field-error "a-error" is not named by any control or group's aria-describedby in the same branch`,
			}},
		{"a palette field whose field-error is hidden only when neither refused nor invalid",
			`<fieldset{{if ne $.theme "custom"}} hidden{{end}}><legend>Colors</legend>` +
				`<div{{if not .shown}} hidden{{end}}>` +
				`<input id="c" aria-label="Color"{{if $.error}}{{if .refused}} aria-invalid="true" aria-describedby="c-error"{{else if .invalid}} aria-invalid="true" aria-describedby="c-error"{{end}}{{else if .invalid}} aria-invalid="true" aria-describedby="c-error"{{end}}>` +
				`<p class="field-error" id="c-error"{{if $.error}}{{if .refused}} data-server-error{{else if not .invalid}} hidden{{end}}{{else if not .invalid}} hidden{{end}}>E</p>` +
				`</div></fieldset>`, nil},
		{"an upload slot drawing a field-error that its group does not name",
			`<fieldset><legend>Logo</legend><button type="button">Upload</button>` +
				`{{if .error}}{{if eq .errorField "logo"}}<p class="field-error" id="logo-error">{{.error}}</p>{{end}}{{end}}</fieldset>`,
			[]string{`line 1: field-error "logo-error" is not named by any control or group's aria-describedby in the same branch`}},
		{"an upload button naming a field-error while its fieldset has no description",
			`<fieldset><legend>Logo</legend>` +
				`<button type="button"{{if .error}}{{if eq .errorField "logo"}} aria-describedby="logo-error"{{end}}{{end}}>Upload</button>` +
				`{{if .error}}{{if eq .errorField "logo"}}<p class="field-error" id="logo-error">{{.error}}</p>{{end}}{{end}}</fieldset>`,
			[]string{`line 1: field-error "logo-error" is not named by any control or group's aria-describedby in the same branch`}},
		{"a visible field-error without an id",
			`<input id="a" aria-label="A"><p class="field-error">{{.error}}</p>`,
			[]string{`line 1: field-error has no id for a control or group's aria-describedby to name`}},
		{"an ordinary control inside a fieldset cannot rely on the fieldset's description",
			`<fieldset{{if .error}} aria-describedby="g-error"{{end}}><legend>Group</legend>` +
				`<input id="a" aria-label="A"{{if .error}} aria-invalid="true"{{end}}>` +
				`{{if .error}}<p class="field-error" id="g-error">{{.error}}</p>{{end}}</fieldset>`,
			[]string{`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`}},
		{"a group's options described through their group",
			`<fieldset{{if .error}}{{if eq .errorField "mode"}} aria-describedby="mode-error"{{end}}{{end}}><legend>Mode</legend>` +
				`<label><input type="radio" name="mode" value="a"{{if .error}}{{if eq .errorField "mode"}} aria-invalid="true"{{end}}{{end}}>A</label>` +
				`<label><input type="radio" name="mode" value="b"{{if .error}}{{if eq .errorField "mode"}} aria-invalid="true"{{end}}{{end}}>B</label>` +
				`{{if .error}}{{if eq .errorField "mode"}}<p class="field-error" id="mode-error">{{.error}}</p>{{end}}{{end}}</fieldset>`, nil},
		{"an upload slot's group naming its message with nothing marked invalid",
			`<fieldset aria-describedby="{{if .error}}{{if eq .errorField "logo"}}logo-error {{end}}{{end}}logoHint logoState"><legend id="logoLabel">Logo</legend>` +
				`<p class="field-hint" id="logoHint">Hint</p><span class="field-hint" id="logoState">None</span><button type="button">Upload</button>` +
				`{{if .error}}{{if eq .errorField "logo"}}<p class="field-error" id="logo-error">{{.error}}</p>{{end}}{{end}}</fieldset>`, nil},
		{"a group with two refusable parts each drawing its message under its part",
			`<fieldset aria-describedby="{{if .error}}{{if eq .errorField "bg"}}bg-error {{else if eq .errorField "fit"}}fit-error {{end}}{{end}}bgHint fitHint">` +
				`<legend>Background</legend><p class="field-hint" id="bgHint">Img</p><button type="button">Upload</button>` +
				`{{if .error}}{{if eq .errorField "bg"}}<p class="field-error" id="bg-error">{{.error}}</p>{{end}}{{end}}` +
				`<p class="field-hint" id="fitHint">Fit</p>` +
				`<label><input type="radio" name="fit" value="cover"{{if .error}}{{if eq .errorField "fit"}} aria-invalid="true"{{end}}{{end}}>Cover</label>` +
				`{{if .error}}{{if eq .errorField "fit"}}<p class="field-error" id="fit-error">{{.error}}</p>{{end}}{{end}}</fieldset>`, nil},
		{"a control described by a stored-data caution",
			`{{if .problems}}<div class="notice notice-caution" id="problems"><p>Problem</p></div>{{end}}` +
				`<input id="uri" aria-label="URI"{{if .problems}} aria-describedby="problems"{{end}}>`, nil},
		{"a control marked invalid for .error described only by a stored caution",
			`<div class="notice notice-caution" id="problems"><p>Problem</p></div>` +
				`<input id="subject" aria-label="Subject"{{if .error}} aria-invalid="true" aria-describedby="problems"{{end}}>`,
			[]string{`line 1: <input> is marked aria-invalid="true" without a field-error describing it in the same branch`}},
		{"a control marked invalid for stored data described by its caution and by a field-error on refusal",
			`{{if .invalid}}<div class="notice notice-caution" id="problems"><p>Problem</p></div>{{end}}` +
				`<input id="subject" aria-label="Subject"` +
				`{{- if .error}} aria-describedby="{{if eq .errorField "subject"}}subject-error {{end}}subjectHint"{{if eq .errorField "subject"}} aria-invalid="true"{{end}}` +
				`{{- else if .invalid}} aria-describedby="{{if index .problemIn "subject"}}problems {{end}}subjectHint"{{if index .problemIn "subject"}} aria-invalid="true"{{end}}` +
				`{{- else}} aria-describedby="subjectHint"{{end}}>` +
				`{{if .error}}{{if eq .errorField "subject"}}<p class="field-error" id="subject-error">{{.error}}</p>{{end}}{{end}}` +
				`<p class="field-hint" id="subjectHint">Hint</p>`, nil},
		{"a field's help under its control before its message",
			`<div class="field"><label for="a">A</label>` +
				`<input id="a" aria-describedby="{{if .error}}a-error {{end}}aHint"{{if .error}} aria-invalid="true"{{end}}>` +
				`<p class="field-hint" id="aHint">Hint</p>` +
				`{{if .error}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}</div>`,
			[]string{`line 1: field-hint "aHint" sits under <input> before field-error "a-error": put the message directly under the control, before the help`}},
		{"an unreferenced field-hint inside a field under its control before its message",
			`<div class="field"><label for="a">A</label>` +
				`<input id="a"{{if .error}} aria-invalid="true" aria-describedby="a-error"{{end}}>` +
				`<p class="field-hint">Hint</p>` +
				`{{if .error}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}</div>`,
			[]string{`line 1: field-hint sits under <input> before field-error: put the message directly under the control, before the help`}},
		{"a script field's help under its control before its hidden message outside the field",
			`<div class="field"><label for="p">P</label><select id="p" aria-describedby="pHint p-error"><option>X</option></select>` +
				`<p class="field-hint" id="pHint"></p></div><p class="field-error" id="p-error" hidden></p>`,
			[]string{`line 1: field-hint "pHint" sits under <select> before field-error "p-error": put the message directly under the control, before the help`}},
		{"a group's help under its options before its message",
			`<fieldset aria-describedby="{{if .error}}mode-error {{end}}modeHint"><legend>Mode</legend>` +
				`<label><input type="radio" name="mode" value="a"{{if .error}} aria-invalid="true"{{end}}>A</label>` +
				`<p class="field-hint" id="modeHint">Hint</p>` +
				`{{if .error}}<p class="field-error" id="mode-error">{{.error}}</p>{{end}}</fieldset>`,
			[]string{`line 1: field-hint "modeHint" sits under <fieldset>'s controls before field-error "mode-error": put the message directly under the controls, before the help`}},
		{"a field's message directly under its control before its help",
			`<div class="field"><label for="a">A</label>` +
				`<input id="a" aria-describedby="{{if .error}}a-error {{end}}aHint"{{if .error}} aria-invalid="true"{{end}}>` +
				`{{if .error}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}` +
				`<p class="field-hint" id="aHint">Hint</p></div>`, nil},
		{"help above a control with the message under it",
			`<div class="field"><label for="css">CSS</label><p class="field-hint" id="cssHint">Hint</p>` +
				`<textarea id="css" aria-describedby="{{if .error}}css-error {{end}}cssHint"{{if .error}} aria-invalid="true"{{end}}></textarea>` +
				`{{if .error}}<p class="field-error" id="css-error">{{.error}}</p>{{end}}</div>`, nil},
		{"shared instructions before several fields",
			`<p class="field-hint" id="sharedHint">Shared</p>` +
				`<div class="field"><label for="a">A</label><input id="a" aria-describedby="{{if .error}}{{if eq .errorField "a"}}a-error {{end}}{{end}}sharedHint"{{if .error}}{{if eq .errorField "a"}} aria-invalid="true"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "a"}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}{{end}}</div>` +
				`<div class="field"><label for="b">B</label><input id="b" aria-describedby="{{if .error}}{{if eq .errorField "b"}}b-error {{end}}{{end}}sharedHint"{{if .error}}{{if eq .errorField "b"}} aria-invalid="true"{{end}}{{end}}>` +
				`{{if .error}}{{if eq .errorField "b"}}<p class="field-error" id="b-error">{{.error}}</p>{{end}}{{end}}</div>`, nil},
		{"the preview's picture stays outside the field-error rules",
			`<div class="brand-sample" hidden inert aria-hidden="true">` +
				`<div class="notice notice-danger" id="sample-error"><p>E</p></div>` +
				`<span class="control" aria-invalid="true"></span></div>`, nil},
		{"an h1 in opposite branches of two ifs on one condition", `{{if .x}}<h1>A</h1>{{end}}{{if .x}}{{else}}<h1>B</h1>{{end}}`, nil},
		{"an id in the same branch of two ifs on one condition", `{{if .x}}<p id="a">x</p>{{end}}{{if .x}}<p id="a">y</p>{{end}}`,
			[]string{`line 1: id "a" is declared twice where both can render`}},
		{"ids and references with actions", `{{ $id := .id }}<p id="{{$id}}_t">x</p><dialog aria-labelledby="{{$id}}_t">y</dialog>`, nil},
		{"a static id in a range", `<ul>{{range .}}<li id="row">x</li>{{end}}</ul>`,
			[]string{`line 1: id "row" is written inside a {{range}}, so it repeats on the page`}},
		{"an id declared twice", `<p id="a">x</p><p id="a">y</p>`,
			[]string{`line 1: id "a" is declared twice where both can render`}},
		{"an id declared twice inside one branch", `{{if .x}}<p id="a">x</p><p id="a">y</p>{{end}}`,
			[]string{`line 1: id "a" is declared twice where both can render`}},
		{"an id in each of two exclusive branches", `{{if .x}}<p id="a">x</p>{{else}}<p id="a">y</p>{{end}}`, nil},
		{"a declaration renders nothing", `{{- $x := 1 }}<p>{{ $x }}</p>`, nil},
		{"a template that does not parse", `{{if}}`, []string{"does not parse: template: template/t.html:1: missing value for if"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, markupDetails(tc.src))
		})
	}
}

// Each {{define}} is checked on its own, so a fragment that balances in its block passes, and a
// block that leaves an element open is found whatever the file's other blocks do.
func TestWellFormedTemplates_EachBlockIsCheckedOnItsOwn(t *testing.T) {
	src := `{{define "title"}}Users{{end}}` + "\n" +
		`{{define "body"}}<main><h1>Users</h1></main>{{end}}` + "\n" +
		`{{define "head"}}<div>{{end}}`
	assert.Equal(t, []string{`line 3: <div> is never closed`}, markupDetails(src))
}

// pageDetails reads one page of a fixture tree as the guard does, the page alone and as served in
// the layouts bindings name.
func pageDetails(t *testing.T, fsys fstest.MapFS, bindings map[string][]string, page string) []string {
	t.Helper()
	contents := map[string]string{}
	for path, file := range fsys {
		contents[path] = string(file.Data)
	}
	set := newTemplateSet("template", contents, bindings)
	mono, _, err := monospaceOf([]byte(monospaceSheet))
	require.NoError(t, err)
	set.monospace = mono
	var out []string
	for _, f := range set.problems(page) {
		out = append(out, f.path+": "+f.detail)
	}
	return out
}

const servedLayout = `<!DOCTYPE html><html lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"><head><title>{{template "title" .}}</title></head>` +
	`<body>{{template "body" .}}</body></html>`

// A page is read in each layout a handler renders it in, with the partials, a call resolved where
// it is made: a partial is held to where the page puts it, and the page to the rules about a whole
// page.
func TestWellFormedTemplates_APageIsReadAsServed(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/base.html":     {Data: []byte(servedLayout)},
		"template/layouts/nested.html":   {Data: []byte(`<!DOCTYPE html><html lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"><head><title>{{template "title" .}}</title></head><body><p>{{template "body" .}}</p></body></html>`)},
		"template/layouts/extra.html":    {Data: []byte(`<!DOCTYPE html><html lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"><head><title>{{template "title" .}}</title></head><body>{{template "body" .}}{{template "footer" .}}</body></html>`)},
		"template/partials/notice.html":  {Data: []byte(`{{define "notice"}}<div class="notice">Saved</div>{{end}}`)},
		"template/partials/label.html":   {Data: []byte(`{{define "searchLabel"}}<label for="q">Search</label>{{end}}`)},
		"template/partials/control.html": {Data: []byte(`{{define "queryControl"}}<input name="q">{{end}}{{define "queryItem"}}<li>Query</li>{{end}}`)},
		"template/good.html": {Data: []byte(`{{define "title"}}Good{{end}}` +
			`{{define "body"}}<main><h1 id="t">Good</h1><section aria-labelledby="t">{{template "notice" .}}</section></main>{{end}}`)},
		"template/nested.html": {Data: []byte(`{{define "title"}}Nested{{end}}` +
			`{{define "body"}}<main><h1>Nested</h1><p>{{template "notice" .}}</p></main>{{end}}`)},
		"template/untitled.html": {Data: []byte(`{{define "title"}}Untitled{{end}}` +
			`{{define "body"}}<main><h2>Section</h2></main>{{end}}`)},
		"template/either.html": {Data: []byte(`{{define "title"}}Either{{end}}` +
			`{{define "body"}}<main>{{if .x}}<h1>A</h1>{{else if .y}}<h1>B</h1>{{else}}<h1>C</h1>{{end}}</main>{{end}}`)},
		"template/across.html": {Data: []byte(`{{define "title"}}Across{{end}}` +
			`{{define "body"}}<main><h1 id="heading">Across</h1>{{template "searchLabel" .}}<input id="q" name="q">{{template "more" .}}</main>{{end}}` +
			`{{define "more"}}<section aria-labelledby="heading"><p>More</p></section>{{end}}`)},
		"template/wrapped.html": {Data: []byte(`{{define "title"}}Wrapped{{end}}` +
			`{{define "body"}}<main><h1>Wrapped</h1><label>Query {{template "queryControl" .}}</label><ul>{{template "queryItem" .}}</ul></main>{{end}}`)},
		"template/bare.html": {Data: []byte(`{{define "title"}}Bare{{end}}` +
			`{{define "body"}}<main><h1>Bare</h1>{{template "queryControl" .}}{{template "queryItem" .}}</main>{{end}}`)},
		"template/unbound.html":  {Data: []byte(`{{define "title"}}Unbound{{end}}{{define "body"}}<main><h1>Unbound</h1></main>{{end}}`)},
		"template/footless.html": {Data: []byte(`{{define "title"}}Footless{{end}}{{define "body"}}<main><h1>Footless</h1></main>{{end}}`)},
		"template/whole.html":    {Data: []byte(`<!DOCTYPE html><html lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"><head><title>Whole</title></head><body><h1>Whole</h1>{{template "missing" .}}</body></html>`)},
	}
	bindings := map[string][]string{
		"good.html":     {"layouts/base.html"},
		"nested.html":   {"layouts/base.html"},
		"untitled.html": {"layouts/base.html"},
		"either.html":   {"layouts/base.html"},
		"across.html":   {"layouts/base.html"},
		"footless.html": {"layouts/extra.html"},
		"wrapped.html":  {"layouts/base.html"},
		"bare.html":     {"layouts/base.html"},
	}

	assert.Empty(t, pageDetails(t, fsys, bindings, "template/good.html"), "the layout that would nest the page in a <p> is no handler's, so it is not read")
	assert.Equal(t, []string{
		"template/partials/notice.html: line 1: <div> inside a <p>, which a browser closes before it" +
			" (where template/nested.html line 1 calls it) (in template/layouts/base.html)",
	}, pageDetails(t, fsys, bindings, "template/nested.html"))
	assert.Equal(t, []string{
		"template/untitled.html: line 1: the page has no <h1> on every branch (in template/layouts/base.html)",
	}, pageDetails(t, fsys, bindings, "template/untitled.html"))
	assert.Empty(t, pageDetails(t, fsys, bindings, "template/either.html"), "an <h1> in every arm is an <h1> on every branch")
	assert.Empty(t, pageDetails(t, fsys, bindings, "template/across.html"), "a label in a partial and an id in another template of the page")
	assert.Empty(t, pageDetails(t, fsys, bindings, "template/partials/control.html"), "a partial read alone is held to its structure, its context being the page's")
	assert.Empty(t, pageDetails(t, fsys, bindings, "template/wrapped.html"), "a control a partial writes inside the page's label, a list item inside its list")
	assert.Equal(t, []string{
		"template/partials/control.html: line 1: <input> has no label: give it an id a <label for> names, or aria-label" +
			" (where template/bare.html line 1 calls it) (in template/layouts/base.html)",
		"template/partials/control.html: line 1: <li> outside a list (where template/bare.html line 1 calls it) (in template/layouts/base.html)",
	}, pageDetails(t, fsys, bindings, "template/bare.html"))
	assert.Equal(t, []string{
		"template/unbound.html: line 1: no handler renders this page: no RenderTemplate call names it",
	}, pageDetails(t, fsys, bindings, "template/unbound.html"))
	assert.Equal(t, []string{
		`template/layouts/extra.html: line 1: calls template "footer", which neither the page, its layout nor a partial defines (in template/layouts/extra.html)`,
	}, pageDetails(t, fsys, bindings, "template/footless.html"))
	assert.Equal(t, []string{
		`template/whole.html: line 1: calls template "missing", which neither the page, its layout nor a partial defines`,
	}, pageDetails(t, fsys, bindings, "template/whole.html"))
}

// A condition on the page's own data holds inside a named template — in the page itself or in a
// partial — when the page calls it with that data (. or $), and does not hold when called with
// other data (#932).
func TestWellFormedTemplates_ConditionsFollowIntoNamedTemplatesCalledWithThePagesData(t *testing.T) {
	shared := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(servedLayout)},
		"template/partials/fields.html": {Data: []byte(
			`{{define "partialField"}}<label for="p">P</label><input id="p"{{if .error}}{{if eq .errorField "p"}} aria-invalid="true" aria-describedby="p-error"{{end}}{{end}}>{{end}}`)},
	}
	goodFS := fstest.MapFS{
		"template/layouts/base.html":    shared["template/layouts/base.html"],
		"template/partials/fields.html": shared["template/partials/fields.html"],
		"template/reordered.html": {Data: []byte(
			`{{define "title"}}Profile{{end}}` +
				`{{define "body"}}<main><h1>Profile</h1><form>` +
				`{{if .error}}{{if not .errorField}}<div class="notice notice-danger" role="alert" id="form-error"><p>{{.error}}</p></div>{{end}}{{end}}` +
				`{{if .familyFirst}}{{template "family" .}}{{template "given" .}}{{else}}{{template "given" .}}{{template "family" .}}{{end}}` +
				`{{template "partialField" .}}{{if .error}}{{if eq .errorField "p"}}<p class="field-error" id="p-error">{{.error}}</p>{{end}}{{end}}` +
				`</form></main>{{end}}` +
				`{{define "family"}}<label for="familyName">Family</label><input id="familyName"{{if .error}}{{if eq .errorField "familyName"}} aria-invalid="true" aria-describedby="familyName-error"{{end}}{{end}}>{{if .error}}{{if eq .errorField "familyName"}}<p class="field-error" id="familyName-error">{{.error}}</p>{{end}}{{end}}{{end}}` +
				`{{define "given"}}<label for="givenName">Given</label><input id="givenName"{{if .error}}{{if eq .errorField "givenName"}} aria-invalid="true" aria-describedby="givenName-error"{{end}}{{end}}>{{if .error}}{{if eq .errorField "givenName"}}<p class="field-error" id="givenName-error">{{.error}}</p>{{end}}{{end}}{{end}}`)},
	}
	badFS := fstest.MapFS{
		"template/layouts/base.html":    shared["template/layouts/base.html"],
		"template/partials/fields.html": shared["template/partials/fields.html"],
		"template/other_data.html": {Data: []byte(
			`{{define "title"}}Other{{end}}` +
				`{{define "body"}}<main><h1>Other</h1><form>` +
				`{{template "partialField" .form}}{{if .error}}{{if eq .errorField "p"}}<p class="field-error" id="p-error">{{.error}}</p>{{end}}{{end}}` +
				`</form></main>{{end}}`)},
	}

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, goodFS, "template", handlerSource("reordered.html"), []byte(monospaceSheet), true)
	})
	assert.False(t, report.Failed(), "named templates called with the page's data should pass: %s", report.Text())

	report = Run(func(r Reporter) {
		assertWellFormedTemplates(r, badFS, "template", handlerSource("other_data.html"), []byte(monospaceSheet), true)
	})
	require.True(t, report.Failed(), "a named template called with other data must be refused")
	assert.Contains(t, report.Text(), `aria-describedby names id "p-error", which is not declared wherever the reference renders`)
}

// The pages a handler renders, and the layout it renders each in, are read from the calls it makes:
// a literal, or a variable its function assigns literals and nothing else to; a call passing its
// function's own parameters, never reassigned, forwards and binds nothing; any other call is
// unresolved.
func TestWellFormedTemplates_TheBindingsAreTheHandlersCalls(t *testing.T) {
	handlers := fstest.MapFS{
		"handlers/pages.go": {Data: []byte(`package handlers

func Pwd(h Renderer) {
	h.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_pwd.html", nil)
}

func Otp(h Renderer, enrol bool) {
	template := "/auth_otp.html"
	if enrol {
		template = "/auth_otp_enrollment.html"
	}
	h.RenderTemplate(w, r, "/layouts/auth_layout.html", template, nil)
}

func Mail(h Renderer) {
	h.RenderTemplateToBuffer(r, "/layouts/email_layout.html", "/emails/welcome.html", nil)
}

func (h *Renderer) RenderTemplate(w W, r R, layoutName string, templateName string, data D) error {
	return h.RenderTemplateToBuffer(r, layoutName, templateName, data)
}

func Odd(h Renderer, pages map[string]string) {
	h.RenderTemplate(w, r, "/layouts/auth_layout.html", pages["x"], nil)
}

func Chosen(h Renderer, x bool) {
	page := "/p.html"
	if x {
		page = choosePage()
	}
	h.RenderTemplate(w, r, "/layouts/base.html", page, nil)
}

func Half(h Renderer, layoutName string, pages map[string]string) {
	h.RenderTemplate(w, r, layoutName, pages["x"], nil)
}

func Defaulted(h Renderer, page string) {
	if page == "" {
		page = "/fallback.html"
	}
	h.RenderTemplate(w, r, "/layouts/base.html", page, nil)
}
`)},
		"handlers/pages_test.go": {Data: []byte(`package handlers

func TestX(h Renderer) { h.RenderTemplate(w, r, "/layouts/test.html", "/test.html", nil) }
`)},
	}

	bindings, unresolved, err := findRenderBindings(handlers)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{
		"auth_pwd.html":            {"layouts/auth_layout.html"},
		"auth_otp.html":            {"layouts/auth_layout.html"},
		"auth_otp_enrollment.html": {"layouts/auth_layout.html"},
		"emails/welcome.html":      {"layouts/email_layout.html"},
	}, bindings)
	require.Len(t, unresolved, 4, "a name not read from literals alone, a forwarder's other name unread, a parameter reassigned")
	for i, line := range []string{"24", "32", "36", "43"} {
		assert.Contains(t, unresolved[i], "handlers/pages.go:"+line+":")
		assert.Contains(t, unresolved[i], "cannot tell which page it renders")
	}
}

// A monospace element's value a partial writes is read where the page calls the partial: a value
// the partial isolates in an element stating its direction passes as served, and one it writes bare
// is reported on the monospace element. The page read alone leaves the partial's text to the page
// readings.
func TestWellFormedTemplates_AMonospaceValueAPartialWritesIsReadAsServed(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/base.html":    {Data: []byte(servedLayout)},
		"template/partials/values.html": {Data: []byte(`{{define "isolated"}}<bdi dir="ltr">{{ .ip }}</bdi>{{end}}{{define "bare"}}{{ .ip }}{{end}}`)},
		"template/isolated.html": {Data: []byte(`{{define "title"}}Isolated{{end}}` +
			`{{define "body"}}<main><h1>Isolated</h1><p class="font-mono">{{template "isolated" .}}</p></main>{{end}}`)},
		"template/bare.html": {Data: []byte(`{{define "title"}}Bare{{end}}` +
			`{{define "body"}}<main><h1>Bare</h1><p class="font-mono">{{template "bare" .}}</p></main>{{end}}`)},
	}
	bindings := map[string][]string{"isolated.html": {"layouts/base.html"}, "bare.html": {"layouts/base.html"}}

	assert.Empty(t, pageDetails(t, fsys, bindings, "template/isolated.html"))
	assert.Equal(t, []string{
		`template/bare.html: line 1: <p> is monospace and holds text outside an element that states its direction: ` +
			`write dir on it, or put its value in a <bdi dir="ltr"> (where template/layouts/base.html line 1 calls it) (in template/layouts/base.html)`,
	}, pageDetails(t, fsys, bindings, "template/bare.html"))
}

// What is drawn in a monospace font is read from the stylesheet: an element or a class a rule's
// last compound selector names, its ancestors before it ignored, and each selector of a list on
// its own. A selector the guard cannot read is reported, rather than leaving what it draws unread.
func TestWellFormedTemplates_MonospaceIsReadFromTheStylesheet(t *testing.T) {
	mono, unread, err := monospaceOf([]byte(`code, kbd { font-family: ui-monospace, monospace; }
.legal-text pre, .a > .md\:font-mono { font-family: var(--font-mono); }
.cell.cell-mono { font-family: var(--font-mono); }
.b:hover, #c, .d::before { font-family: monospace; }
@media (min-width: 40rem) { .e { font-family: var(--font-mono); } }
.sans { font-family: var(--font-sans); --font-mono: x; }
`))
	require.NoError(t, err)
	assert.Equal(t, []string{".b:hover", "#c", ".d::before"}, unread)
	for _, tc := range []struct {
		tag, class string
		want       bool
	}{
		{"code", "", true}, {"kbd", "", true}, {"pre", "", true}, {"samp", "", false},
		{"span", "md:font-mono", true}, {"span", "e", true}, {"td", "cell-mono", false}, {"td", "cell cell-mono", true},
		{"span", "sans", false}, {"span", "b", false},
	} {
		assert.Equal(t, tc.want, mono.draws(tc.tag, strings.Fields(tc.class)), "<%s class=%q>", tc.tag, tc.class)
	}
}

func TestWellFormedTemplates_AMonospaceSelectorTheGuardCannotReadIsReported(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(servedLayout)},
		"template/page.html":         {Data: []byte(`{{define "title"}}Fine{{end}}{{define "body"}}<main><h1>Fine</h1></main>{{end}}`)},
	}

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlerSource("page.html"),
			[]byte(monospaceSheet+".key:hover { font-family: var(--font-mono); }"), false)
	})

	require.True(t, report.Failed(), "a monospace rule the guard cannot read passed")
	assert.Contains(t, report.Text(), "main.css: .key:hover: draws text in a monospace font on a selector this guard cannot read")
	assert.NotContains(t, report.Text(), "template/page.html")
}

func TestWellFormedTemplates_AStylesheetDrawingNothingInMonospaceIsFatal(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(servedLayout)},
		"template/page.html":         {Data: []byte(`{{define "title"}}Fine{{end}}{{define "body"}}<main><h1>Fine</h1></main>{{end}}`)},
	}

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlerSource("page.html"), []byte(`.a { font-family: var(--font-sans); }`), false)
	})
	require.True(t, report.Stopped, "a stylesheet drawing nothing in a monospace font leaves the rule checking nothing")
	assert.Contains(t, report.Fatal, "main.css draws nothing in a monospace font")

	report = Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlerSource("page.html"), []byte(`.a { font-family: monospace;`), false)
	})
	require.True(t, report.Stopped, "a stylesheet the guard cannot read must be fatal")
	assert.Contains(t, report.Fatal, "reading main.css for what it draws in a monospace font")
}

// handlerSource is a handler file rendering each page in layouts/base.html.
func handlerSource(pages ...string) fstest.MapFS {
	src := "package handlers\n\nfunc Render(h Renderer) {\n"
	for _, page := range pages {
		src += `	h.RenderTemplate(w, r, "/layouts/base.html", "/` + page + `", nil)` + "\n"
	}
	return fstest.MapFS{"handlers.go": {Data: []byte(src + "}\n")}}
}

func TestWellFormedTemplates_TheGuardFailsOnATreeThatBreaksARule(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(servedLayout)},
		"template/page.html": {Data: []byte(`{{define "title"}}Search{{end}}` +
			`{{define "body"}}<main><h1>Search</h1><form><input name="q"></form></main>{{end}}`)},
	}

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlerSource("page.html"), []byte(monospaceSheet), false)
	})

	require.True(t, report.Failed(), "an unlabelled control passed the guard")
	assert.Contains(t, report.Text(), "template/page.html: line 1: <input> has no label")
}

func TestWellFormedTemplates_TheGuardPassesACleanTree(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(servedLayout)},
		"template/page.html": {Data: []byte(`{{define "title"}}Search{{end}}` +
			`{{define "body"}}<main><h1>Search</h1><form><label for="q">Search</label><input id="q" name="q"></form></main>{{end}}`)},
	}

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlerSource("page.html"), []byte(monospaceSheet), false)
	})

	assert.False(t, report.Failed(), "a clean tree failed the guard: %s", report.Text())
}

// The auth server's cards keep their top notice and stay outside the field-error rules by passing
// false; enabling fieldErrors holds every template in the tree to them.
func TestWellFormedTemplates_FieldErrorRulesScope(t *testing.T) {
	authCard := `{{define "title"}}Sign in{{end}}` +
		`{{define "body"}}<main><h1>Sign in</h1><form>` +
		`{{if .error}}<div class="notice notice-danger" role="alert" id="pwd-error"><p>{{.error}}</p></div>{{end}}` +
		`<label for="email">Email</label><input id="email" type="email" dir="ltr"` +
		`{{if .error}} aria-invalid="true" aria-describedby="pwd-error"{{end}}></form></main>{{end}}`
	cleanPage := `{{define "title"}}Clean{{end}}` +
		`{{define "body"}}<main><h1>Clean</h1><form><label for="a">A</label>` +
		`<input id="a"{{if .error}} aria-invalid="true" aria-describedby="a-error"{{end}}>` +
		`{{if .error}}<p class="field-error" id="a-error">{{.error}}</p>{{end}}</form></main>{{end}}`
	fsys := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(servedLayout)},
		"template/card.html":         {Data: []byte(authCard)},
		"template/clean.html":        {Data: []byte(cleanPage)},
	}
	handlers := handlerSource("card.html", "clean.html")

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlers, []byte(monospaceSheet), false)
	})
	assert.False(t, report.Failed(), "the auth server's card should pass when field-error rules are off: %s", report.Text())

	report = Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template", handlers, []byte(monospaceSheet), true)
	})
	require.True(t, report.Failed(), "a console template on the old notice pattern must fail when field-error rules are on")
	assert.Contains(t, report.Text(), `template/card.html: line 1: <input> is described by refusal notice "pwd-error"`)
	assert.NotContains(t, report.Text(), "template/clean.html")
}

func TestWellFormedTemplates_AWalkThatReachesNothingIsFatal(t *testing.T) {
	empty := fstest.MapFS{"template/readme.txt": {Data: []byte("no pages here")}}
	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, empty, "template", handlerSource("page.html"), []byte(monospaceSheet), false)
	})
	require.True(t, report.Stopped, "an empty walk must be fatal rather than a pass")
	assert.Contains(t, report.Fatal, "walked no .html files under template")

	unserved := fstest.MapFS{"template/emails/a.html": {Data: []byte(`<p>x</p>`)}}
	report = Run(func(r Reporter) {
		assertWellFormedTemplates(r, unserved, "template", fstest.MapFS{"x.go": {Data: []byte("package x\n")}}, []byte(monospaceSheet), false)
	})
	require.True(t, report.Stopped, "handlers naming no page leave every page unread as served, and must be fatal")
	assert.Contains(t, report.Fatal, "found no RenderTemplate call naming a layout and a page")
}
