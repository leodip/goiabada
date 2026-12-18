package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// brandFooterLanguagesRun runs pages/brand-footer-languages.js under Node against a stand-in of
// the brand editor's Footer links section, drawn as admin_settings_branding_brand.html draws it
// (#956): up to three link groups, each with all 15 built-in language rows in the handler's order,
// shown only when holding a label or refused, a picker of the hidden rows' languages beside Add
// (hidden when no row is hidden), a hidden refusal message under the picker, and a status region.
//
// Element.prototype.focus tracks document.activeElement and refuses to focus an element that is
// hidden or inside a hidden ancestor, as a browser does. A document-level input listener records
// every bubbling input event that reaches document (what brand-preview.js listens to).
const brandFooterLanguagesRun = `"use strict";
` + standInDOM + `

function isHidden(el) {
  for (let n = el; n && n.isElement; n = n.parentNode) {
    if (n.hidden) { return true; }
  }
  return false;
}

Element.prototype.focus = function () {
  if (!isHidden(this)) {
    this.ownerDocument.activeElement = this;
  }
};

function build(request) {
  const doc = new Document();
  const win = new Window();
  doc.activeElement = null;
  const el = function (tag, attrs, children) {
    const e = new Element(doc, tag, attrs);
    for (const c of children || []) { e.appendChild(c); }
    return e;
  };
  const withText = function (e, text) { e.textContent = text; return e; };
  const hiddenIf = function (attrs, hidden) { if (hidden) { attrs.hidden = ""; } return attrs; };

  const links = request.links.map(function (link, i) {
    const rows = request.languages.map(function (lang) {
      const id = "footerLinks-" + i + "-labels-" + lang.tag;
      const value = (link.values && link.values[lang.tag]) || "";
      const refused = link.refusedTag === lang.tag;
      const shown = value.trim() !== "" || refused;
      const hintId = "footerLinks-" + i + "-labelsHint";
      const inputAttrs = {
        class: "control",
        id: id,
        type: "text",
        name: id,
        value: value,
        lang: lang.tag,
        dir: lang.tag === "ar" ? "rtl" : "ltr",
        autocomplete: "off",
        "aria-describedby": (refused ? id + "-error " : "") + hintId,
      };
      if (refused) {
        inputAttrs["aria-invalid"] = "true";
        inputAttrs.autofocus = "";
      }
      const controlChildren = [el("input", inputAttrs)];
      if (refused) {
        controlChildren.push(withText(el("p", { class: "field-error", id: id + "-error" }), link.refusedMessage || "Refused."));
      }
      const removeBtn = el("button", { class: "button", type: "button", "data-footer-language-remove": "" }, [
        withText(el("span"), link.removeText || "Remove"),
        withText(el("span", { class: "sr-only" }), " " + lang.label),
      ]);
      return el("div", hiddenIf({
        class: "footer-language-row",
        "data-footer-language": lang.tag,
        "data-footer-language-label": lang.label,
      }, !shown), [
        withText(el("label", { class: "field-label", for: id }), lang.label),
        el("div", { class: "footer-language-control" }, controlChildren),
        removeBtn,
      ]);
    });

    const hiddenLangs = request.languages.filter(function (lang) {
      const value = (link.values && link.values[lang.tag]) || "";
      return value.trim() === "" && link.refusedTag !== lang.tag;
    });
    const options = [withText(el("option", { value: "" }), request.chooseText || "Choose a language")].concat(
      hiddenLangs.map(function (lang) {
        return withText(el("option", { value: lang.tag, lang: lang.tag }), lang.label);
      })
    );
    const selectId = "footerLinks-" + i + "-addLanguage";
    const picker = el("div", hiddenIf({ class: "field", "data-footer-language-picker": "" }, hiddenLangs.length === 0), [
      withText(el("label", { class: "field-label", for: selectId }), "Language to add"),
      el("div", { class: "input-row" }, [
        el("select", { class: "control", id: selectId, "data-footer-language-select": "" }, options),
        withText(el("button", { class: "button", type: "button", id: selectId + "Btn", "data-footer-language-add": "" }), "Add"),
      ]),
      withText(el("p", { class: "field-error", id: selectId + "-error", "data-footer-language-error": "", hidden: "" }), request.chooseErrorText || "Choose a language to add."),
    ]);

    const status = el("p", {
      class: "sr-only",
      id: "footerLinks-" + i + "-labelsStatus",
      role: "status",
      "data-footer-language-status": "",
      "data-removed": request.removedText || "Label removed.",
    });

    return el("fieldset", { class: "footer-link", id: "footerLinks-" + i }, [
      el("div", { class: "footer-languages", role: "group", "data-footer-languages": String(i) }, [
        el("div", { class: "footer-language-rows" }, rows),
        picker,
        status,
      ]),
    ]);
  });

  const html = el("html", { lang: "en" }, [
    el("head"),
    el("body", {}, [el("main", { id: "main" }, [
      el("div", { class: "brand-editor" }, [
        el("form", { class: "panel", method: "post" }, links),
      ]),
    ])]),
  ]);
  doc.appendChild(html);
  doc.documentElement = html;
  doc.defaultView = win;
  return { doc: doc, win: win };
}

function describeActive(el) {
  if (!el) { return ""; }
  if (el.id) { return "#" + el.id; }
  if (el.hasAttribute("data-footer-language-remove")) {
    const row = el.closest("[data-footer-language]");
    const group = el.closest("[data-footer-languages]");
    return "remove:" + (group ? group.getAttribute("data-footer-languages") : "") + ":" + (row ? row.getAttribute("data-footer-language") : "");
  }
  return el.tagName.toLowerCase();
}

function look(doc, inputEvents) {
  const links = doc.querySelectorAll("[data-footer-languages]").map(function (group) {
    const shown = [];
    const hidden = [];
    const rows = {};
    for (const row of group.querySelectorAll("[data-footer-language]")) {
      const tag = row.getAttribute("data-footer-language");
      if (row.hidden) { hidden.push(tag); } else { shown.push(tag); }
      const inp = row.querySelector("input");
      const err = row.querySelector(".field-error");
      rows[tag] = {
        hidden: row.hidden,
        value: inp.value,
        ariaInvalid: inp.getAttribute("aria-invalid") || "",
        ariaDescribedBy: inp.getAttribute("aria-describedby") || "",
        autofocus: inp.hasAttribute("autofocus"),
        hasErrorEl: Boolean(err),
        errorText: err ? err.textContent : "",
      };
    }
    const picker = group.querySelector("[data-footer-language-picker]");
    const select = group.querySelector("[data-footer-language-select]");
    const errEl = group.querySelector("[data-footer-language-error]");
    const status = group.querySelector("[data-footer-language-status]");
    const options = select.children.map(function (o) {
      return { value: o.value, lang: o.getAttribute("lang") || "", text: o.textContent };
    });
    return {
      shown: shown,
      hidden: hidden,
      rows: rows,
      pickerHidden: picker.hidden,
      selectValue: select.value,
      selectAriaInvalid: select.getAttribute("aria-invalid") || "",
      selectAriaDescribedBy: select.getAttribute("aria-describedby") || "",
      options: options,
      errorHidden: errEl.hidden,
      errorText: errEl.textContent,
      statusText: status.textContent,
    };
  });
  return {
    active: describeActive(doc.activeElement),
    inputEvents: inputEvents.slice(),
    links: links,
  };
}

let raw = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (c) { raw += c; });
process.stdin.on("end", function () {
  const request = JSON.parse(raw);
  const env = build(request);
  const doc = env.doc;
  const win = env.win;
  const inputEvents = [];
  doc.addEventListener("input", function (e) {
    inputEvents.push({ id: e.target ? e.target.id : "", value: e.target ? e.target.value : "" });
  });

  let timers = [];
  let nextTimer = 1;
  function setTimeout(fn, delay) {
    const id = nextTimer++;
    timers.push({ id: id, delay: Math.max(0, Number(delay) || 0), fn: fn });
    return id;
  }
  function clearTimeout(id) {
    timers = timers.filter(function (t) { return t.id !== id; });
  }
  function flushTasks() {
    const due = timers.splice(0);
    for (const t of due) {
      t.fn();
    }
  }
  win.setTimeout = setTimeout;
  win.clearTimeout = clearTimeout;

  const sandbox = {
    document: doc,
    window: win,
    Event: Event,
    Array: Array,
    Object: Object,
    String: String,
    Boolean: Boolean,
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
  };
  vm.createContext(sandbox);
  vm.runInContext(request.script, sandbox, { filename: "brand-footer-languages.js" });

  const looks = [];
  for (const step of request.steps) {
    const group = step.link !== undefined ? doc.querySelector('[data-footer-languages="' + step.link + '"]') : null;
    if (step.do === "look") {
      looks.push(look(doc, inputEvents));
    } else if (step.do === "flushTasks") {
      flushTasks();
    } else if (step.do === "clearInputEvents") {
      inputEvents.length = 0;
    } else if (step.do === "choose") {
      const sel = group.querySelector("[data-footer-language-select]");
      sel.value = step.tag || "";
      dispatch(sel, event("change", true), doc, win);
    } else if (step.do === "setSelectValue") {
      const sel = group.querySelector("[data-footer-language-select]");
      sel.value = step.tag || "";
    } else if (step.do === "add") {
      const btn = group.querySelector("[data-footer-language-add]");
      dispatch(btn, event("click", true), doc, win);
    } else if (step.do === "remove") {
      const row = group.querySelector('[data-footer-language="' + step.tag + '"]');
      const btn = row.querySelector("[data-footer-language-remove]");
      const target = step.viaChild && btn.children[0] ? btn.children[0] : btn;
      dispatch(target, event("click", true), doc, win);
    } else if (step.do === "type") {
      const inp = doc.getElementById("footerLinks-" + step.link + "-labels-" + step.tag);
      inp.value = step.value;
      dispatch(inp, event("input", true), doc, win);
    } else if (step.do === "restoreValue") {
      const inp = doc.getElementById("footerLinks-" + step.link + "-labels-" + step.tag);
      inp.value = step.value;
    } else if (step.do === "pageshow") {
      dispatch(win, event("pageshow", false, { persisted: Boolean(step.persisted) }), doc, win);
    } else {
      throw new Error("unknown step: " + step.do);
    }
  }
  process.stdout.write(JSON.stringify(looks));
});
`

type footerLangSpec struct {
	Tag   string `json:"tag"`
	Label string `json:"label"`
}

type footerLinkInit struct {
	Values         map[string]string `json:"values,omitempty"`
	RefusedTag     string            `json:"refusedTag,omitempty"`
	RefusedMessage string            `json:"refusedMessage,omitempty"`
}

type footerLangStep struct {
	Do        string `json:"do"`
	Link      *int   `json:"link,omitempty"`
	Tag       string `json:"tag,omitempty"`
	Value     string `json:"value,omitempty"`
	ViaChild  bool   `json:"viaChild,omitempty"`
	Persisted bool   `json:"persisted,omitempty"`
}

type footerLangRowState struct {
	Hidden          bool   `json:"hidden"`
	Value           string `json:"value"`
	AriaInvalid     string `json:"ariaInvalid"`
	AriaDescribedBy string `json:"ariaDescribedBy"`
	Autofocus       bool   `json:"autofocus"`
	HasErrorEl      bool   `json:"hasErrorEl"`
	ErrorText       string `json:"errorText"`
}

type footerLangOption struct {
	Value string `json:"value"`
	Lang  string `json:"lang"`
	Text  string `json:"text"`
}

type footerLinkLook struct {
	Shown                 []string                      `json:"shown"`
	Hidden                []string                      `json:"hidden"`
	Rows                  map[string]footerLangRowState `json:"rows"`
	PickerHidden          bool                          `json:"pickerHidden"`
	SelectValue           string                        `json:"selectValue"`
	SelectAriaInvalid     string                        `json:"selectAriaInvalid"`
	SelectAriaDescribedBy string                        `json:"selectAriaDescribedBy"`
	Options               []footerLangOption            `json:"options"`
	ErrorHidden           bool                          `json:"errorHidden"`
	ErrorText             string                        `json:"errorText"`
	StatusText            string                        `json:"statusText"`
}

type footerInputEvent struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

type footerLangLook struct {
	Active      string             `json:"active"`
	InputEvents []footerInputEvent `json:"inputEvents"`
	Links       []footerLinkLook   `json:"links"`
}

type footerLangPage struct {
	Languages       []footerLangSpec
	Links           []footerLinkInit
	ChooseText      string
	ChooseErrorText string
	RemovedText     string
}

// builtInFooterLangs lists all 15 built-in languages in the handler's order with their LocaleLabel text.
var builtInFooterLangs = []footerLangSpec{
	{Tag: "en", Label: "English"},
	{Tag: "ar", Label: "العربية (Arabic)"},
	{Tag: "de", Label: "Deutsch (German)"},
	{Tag: "es", Label: "Español (Spanish)"},
	{Tag: "fr", Label: "Français (French)"},
	{Tag: "hi", Label: "हिन्दी (Hindi)"},
	{Tag: "id", Label: "Bahasa Indonesia (Indonesian)"},
	{Tag: "it", Label: "Italiano (Italian)"},
	{Tag: "ja", Label: "日本語 (Japanese)"},
	{Tag: "ko", Label: "한국어 (Korean)"},
	{Tag: "pl", Label: "Polski (Polish)"},
	{Tag: "pt-BR", Label: "Português (Brasil) (Portuguese (Brazil))"},
	{Tag: "ru", Label: "Русский (Russian)"},
	{Tag: "sw", Label: "Kiswahili (Swahili)"},
	{Tag: "zh-Hans", Label: "简体中文 (Chinese (Simplified))"},
}

func linkIdx(i int) *int { return &i }

func flLook() footerLangStep        { return footerLangStep{Do: "look"} }
func flFlushTasks() footerLangStep  { return footerLangStep{Do: "flushTasks"} }
func flClearEvents() footerLangStep { return footerLangStep{Do: "clearInputEvents"} }
func flChoose(link int, tag string) footerLangStep {
	return footerLangStep{Do: "choose", Link: linkIdx(link), Tag: tag}
}
func flSetSelect(link int, tag string) footerLangStep {
	return footerLangStep{Do: "setSelectValue", Link: linkIdx(link), Tag: tag}
}
func flAdd(link int) footerLangStep { return footerLangStep{Do: "add", Link: linkIdx(link)} }
func flRemove(link int, tag string) footerLangStep {
	return footerLangStep{Do: "remove", Link: linkIdx(link), Tag: tag}
}
func flRemoveChild(link int, tag string) footerLangStep {
	return footerLangStep{Do: "remove", Link: linkIdx(link), Tag: tag, ViaChild: true}
}
func flRestore(link int, tag, val string) footerLangStep {
	return footerLangStep{Do: "restoreValue", Link: linkIdx(link), Tag: tag, Value: val}
}
func flPageshow(persisted bool) footerLangStep {
	return footerLangStep{Do: "pageshow", Persisted: persisted}
}

func runBrandFooterLanguages(t *testing.T, page footerLangPage, steps ...footerLangStep) []footerLangLook {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	script, err := fs.ReadFile(StaticFS(), "pages/brand-footer-languages.js")
	require.NoError(t, err)

	langs := page.Languages
	if len(langs) == 0 {
		langs = builtInFooterLangs
	}
	payload, err := json.Marshal(map[string]any{
		"script":          string(script),
		"languages":       langs,
		"links":           page.Links,
		"chooseText":      page.ChooseText,
		"chooseErrorText": page.ChooseErrorText,
		"removedText":     page.RemovedText,
		"steps":           steps,
	})
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "footer-languages.js")
	require.NoError(t, os.WriteFile(program, []byte(brandFooterLanguagesRun), 0o600))
	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running brand-footer-languages.js under Node: %s", strings.TrimSpace(stderr.String()))

	var looks []footerLangLook
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &looks), "answer: %s", stdout.String())
	return looks
}

func optionTags(opts []footerLangOption) []string {
	tags := make([]string, 0, len(opts))
	for _, o := range opts {
		tags = append(tags, o.Value)
	}
	return tags
}

// Add shows the chosen language's row, focuses its input, removes it from the picker, resets the
// picker to its first entry, announces nothing, and hides the picker and Add once the last hidden
// language is added (before anything is typed into it). Each link operates independently.
func TestBrandFooterLanguagesJS_AddShowsRowMovesFocusAndHidesPickerWhenFull(t *testing.T) {
	t.Parallel()
	fourteen := map[string]string{
		"en": "Privacy", "ar": "الخصوصية", "de": "Datenschutz", "es": "Privacidad",
		"fr": "Confidentialité", "hi": "गोपनीयता", "id": "Privasi", "it": "Privacy",
		"ja": "プライバシー", "ko": "개인정보", "pl": "Prywatność", "pt-BR": "Privacidade",
		"ru": "Конфиденциальность", "sw": "Faragha",
	}
	looks := runBrandFooterLanguages(t, footerLangPage{
		Links: []footerLinkInit{
			{Values: map[string]string{"de": "Datenschutz", "pt-BR": "Privacidade"}},
			{},
			{Values: fourteen},
		},
	},
		// Add French on link 0 (do not type anything yet).
		flChoose(0, "fr"), flAdd(0), flLook(),
		// Add English on link 0 while French is still empty.
		flChoose(0, "en"), flAdd(0), flLook(),
		// Add the last remaining language (zh-Hans) on link 2 without typing anything.
		flChoose(2, "zh-Hans"), flAdd(2), flLook(),
	)
	require.Len(t, looks, 3)

	// After adding fr on link 0:
	assert.Equal(t, "#footerLinks-0-labels-fr", looks[0].Active)
	assert.Equal(t, []string{"de", "fr", "pt-BR"}, looks[0].Links[0].Shown)
	assert.Equal(t, []string{"", "en", "ar", "es", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"},
		optionTags(looks[0].Links[0].Options))
	assert.Empty(t, looks[0].Links[0].SelectValue)
	assert.False(t, looks[0].Links[0].PickerHidden)
	assert.Empty(t, looks[0].Links[0].StatusText, "Add announces nothing")
	assert.Empty(t, looks[0].Links[1].Shown, "link 1 is untouched")
	assert.Equal(t, []string{"", "zh-Hans"}, optionTags(looks[0].Links[2].Options), "link 2 is untouched")

	// After adding en on link 0 while fr is still empty: fr stays shown and absent from picker.
	assert.Equal(t, "#footerLinks-0-labels-en", looks[1].Active)
	assert.Equal(t, []string{"en", "de", "fr", "pt-BR"}, looks[1].Links[0].Shown)
	assert.Equal(t, []string{"", "ar", "es", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"},
		optionTags(looks[1].Links[0].Options))
	assert.Empty(t, looks[1].Links[0].SelectValue)

	// After adding zh-Hans (the last hidden language) on link 2 before typing anything:
	assert.Equal(t, "#footerLinks-2-labels-zh-Hans", looks[2].Active)
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"},
		looks[2].Links[2].Shown)
	assert.Empty(t, looks[2].Links[2].Hidden)
	assert.True(t, looks[2].Links[2].PickerHidden, "picker and Add hide when no row is hidden")
	assert.Equal(t, []footerLangOption{{Value: "", Lang: "", Text: "Choose a language"}}, looks[2].Links[2].Options,
		"zh-Hans is offered nowhere")
	assert.Empty(t, looks[2].Links[2].SelectValue)
	assert.Empty(t, looks[2].Links[2].StatusText)
}

// Add with no language chosen moves focus to the picker, marks it invalid, describes it with its
// inline error message, and shows "Choose a language to add." until a language is chosen.
func TestBrandFooterLanguagesJS_AddWithNothingChosenRefusesAtPickerUntilChosen(t *testing.T) {
	t.Parallel()
	looks := runBrandFooterLanguages(t, footerLangPage{
		Links: []footerLinkInit{{}},
	},
		flAdd(0), flLook(),
		// Changing to "" keeps the refusal visible.
		flChoose(0, ""), flLook(),
		// Choosing a language clears the refusal.
		flChoose(0, "ar"), flLook(),
		// Adding now succeeds cleanly.
		flAdd(0), flLook(),
	)
	require.Len(t, looks, 4)

	// Refused at the picker:
	assert.Equal(t, "#footerLinks-0-addLanguage", looks[0].Active)
	assert.False(t, looks[0].Links[0].ErrorHidden)
	assert.Equal(t, "Choose a language to add.", looks[0].Links[0].ErrorText)
	assert.Equal(t, "true", looks[0].Links[0].SelectAriaInvalid)
	assert.Equal(t, "footerLinks-0-addLanguage-error", looks[0].Links[0].SelectAriaDescribedBy)
	assert.Empty(t, looks[0].Links[0].Shown)
	assert.Empty(t, looks[0].Links[0].StatusText)

	// Still refused when placeholder "" is selected:
	assert.False(t, looks[1].Links[0].ErrorHidden)
	assert.Equal(t, "true", looks[1].Links[0].SelectAriaInvalid)

	// Cleared once a language is chosen:
	assert.True(t, looks[2].Links[0].ErrorHidden)
	assert.Empty(t, looks[2].Links[0].SelectAriaInvalid)
	assert.Empty(t, looks[2].Links[0].SelectAriaDescribedBy)

	// Added cleanly:
	assert.Equal(t, "#footerLinks-0-labels-ar", looks[3].Active)
	assert.Equal(t, []string{"ar"}, looks[3].Links[0].Shown)
	assert.True(t, looks[3].Links[0].ErrorHidden)
	assert.Empty(t, looks[3].Links[0].SelectAriaInvalid)
}

// Remove empties the row's input, fires a bubbling input event so the preview drops the label at
// once, hides the row, returns the language to the picker in built-in order (bringing the picker
// back if it was hidden), moves focus to the next shown language's Remove, else the previous, else
// the picker, and announces the removal in the status region.
func TestBrandFooterLanguagesJS_RemoveEmptiesHidesReturnsInOrderMovesFocusFiresInputAndAnnounces(t *testing.T) {
	t.Parallel()
	allFifteen := map[string]string{
		"en": "Privacy", "ar": "الخصوصية", "de": "Datenschutz", "es": "Privacidad",
		"fr": "Confidentialité", "hi": "गोपनीयता", "id": "Privasi", "it": "Privacy",
		"ja": "プライバシー", "ko": "개인정보", "pl": "Prywatność", "pt-BR": "Privacidade",
		"ru": "Конфиденциальность", "sw": "Faragha", "zh-Hans": "隐私",
	}
	looks := runBrandFooterLanguages(t, footerLangPage{
		Links: []footerLinkInit{
			{Values: map[string]string{"en": "Privacy", "de": "Datenschutz", "fr": "Confidentialité", "pt-BR": "Privacidade"}},
			{Values: allFifteen},
		},
	},
		// Remove middle shown row (de) via child element inside Remove button: focus goes to next shown (fr, skipping hidden es).
		flClearEvents(), flRemoveChild(0, "de"), flFlushTasks(), flLook(),
		// Remove last shown row (pt-BR) with no Add between removals: focus goes to previous shown (fr);
		// status clears synchronously before the queued task restores the removal message.
		flClearEvents(), flRemove(0, "pt-BR"), flLook(), flFlushTasks(), flLook(),
		// Remove first shown row (en): focus goes to next shown (fr).
		flClearEvents(), flRemove(0, "en"), flFlushTasks(), flLook(),
		// Remove the last remaining shown row (fr): focus goes to the picker.
		flClearEvents(), flRemove(0, "fr"), flFlushTasks(), flLook(),
		// On link 1 (drawn with all 15 rows on view and picker hidden), remove ja: picker returns holding only ja.
		flClearEvents(), flRemove(1, "ja"), flFlushTasks(), flLook(),
		// Remove ar on link 1: picker holds ar before ja (built-in order).
		flClearEvents(), flRemove(1, "ar"), flFlushTasks(), flLook(),
	)
	require.Len(t, looks, 7)

	// 0: removed de on link 0
	assert.Equal(t, "remove:0:fr", looks[0].Active, "focus moves to next shown row's Remove, skipping hidden es")
	assert.Equal(t, []footerInputEvent{{ID: "footerLinks-0-labels-de", Value: ""}}, looks[0].InputEvents)
	assert.True(t, looks[0].Links[0].Rows["de"].Hidden)
	assert.Empty(t, looks[0].Links[0].Rows["de"].Value)
	assert.Equal(t, []string{"en", "fr", "pt-BR"}, looks[0].Links[0].Shown)
	assert.Equal(t, []string{"", "ar", "de", "es", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"},
		optionTags(looks[0].Links[0].Options))
	assert.Equal(t, footerLangOption{Value: "de", Lang: "de", Text: "Deutsch (German)"}, looks[0].Links[0].Options[2])
	assert.Equal(t, "Label removed.", looks[0].Links[0].StatusText)
	assert.True(t, looks[0].Links[1].PickerHidden, "link 1 is untouched")

	// 1: immediately after second removal (pt-BR) on link 0, before the later task runs
	assert.Equal(t, "remove:0:fr", looks[1].Active, "focus moves to previous shown row's Remove")
	assert.Equal(t, []footerInputEvent{{ID: "footerLinks-0-labels-pt-BR", Value: ""}}, looks[1].InputEvents)
	assert.Equal(t, []string{"en", "fr"}, looks[1].Links[0].Shown)
	assert.Equal(t, []string{"", "ar", "de", "es", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"},
		optionTags(looks[1].Links[0].Options))
	assert.Equal(t, footerLangOption{Value: "pt-BR", Lang: "pt-BR", Text: "Português (Brasil) (Portuguese (Brazil))"},
		looks[1].Links[0].Options[10])
	assert.Empty(t, looks[1].Links[0].StatusText, "second removal clears the status region before re-announcing")

	// 2: after the later task runs for the second removal (pt-BR)
	assert.Equal(t, "Label removed.", looks[2].Links[0].StatusText, "later task restores the removal message")

	// 3: removed en (first shown) on link 0
	assert.Equal(t, "remove:0:fr", looks[3].Active)
	assert.Equal(t, []footerInputEvent{{ID: "footerLinks-0-labels-en", Value: ""}}, looks[3].InputEvents)
	assert.Equal(t, []string{"fr"}, looks[3].Links[0].Shown)
	assert.Equal(t, "Label removed.", looks[3].Links[0].StatusText)

	// 4: removed fr (only remaining shown) on link 0 -> focus goes to link 0's picker
	assert.Equal(t, "#footerLinks-0-addLanguage", looks[4].Active)
	assert.Equal(t, []footerInputEvent{{ID: "footerLinks-0-labels-fr", Value: ""}}, looks[4].InputEvents)
	assert.Empty(t, looks[4].Links[0].Shown)
	assert.Equal(t, []string{"", "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"},
		optionTags(looks[4].Links[0].Options))
	assert.Equal(t, "Label removed.", looks[4].Links[0].StatusText)

	// 5: removed ja on link 1 (which started with all 15 rows shown and picker hidden)
	assert.Equal(t, "remove:1:ko", looks[5].Active)
	assert.Equal(t, []footerInputEvent{{ID: "footerLinks-1-labels-ja", Value: ""}}, looks[5].InputEvents)
	assert.False(t, looks[5].Links[1].PickerHidden, "picker comes back when a row is removed from a full link")
	assert.Equal(t, []footerLangOption{
		{Value: "", Lang: "", Text: "Choose a language"},
		{Value: "ja", Lang: "ja", Text: "日本語 (Japanese)"},
	}, looks[5].Links[1].Options)
	assert.Equal(t, "Label removed.", looks[5].Links[1].StatusText)

	// 6: removed ar on link 1 -> ar sits before ja in built-in order
	assert.Equal(t, "remove:1:de", looks[6].Active)
	assert.Equal(t, []footerLangOption{
		{Value: "", Lang: "", Text: "Choose a language"},
		{Value: "ar", Lang: "ar", Text: "العربية (Arabic)"},
		{Value: "ja", Lang: "ja", Text: "日本語 (Japanese)"},
	}, looks[6].Links[1].Options)
	assert.Equal(t, "Label removed.", looks[6].Links[1].StatusText)
}

// Adding a language before a prior removal's queued announcement task runs cancels that task so Add
// still announces nothing, and does not affect another link's pending announcement.
func TestBrandFooterLanguagesJS_AddCancelsPendingRemovalAnnouncement(t *testing.T) {
	t.Parallel()
	looks := runBrandFooterLanguages(t, footerLangPage{
		Links: []footerLinkInit{
			{Values: map[string]string{"en": "Privacy"}},
			{Values: map[string]string{"de": "Datenschutz"}},
		},
	},
		// Remove on both links, then immediately Add on link 0 before queued tasks run.
		flRemove(0, "en"),
		flRemove(1, "de"),
		flChoose(0, "en"), flAdd(0),
		flFlushTasks(), flLook(),
	)
	require.Len(t, looks, 1)

	assert.Empty(t, looks[0].Links[0].StatusText, "Add cancels link 0's pending removal announcement")
	assert.Equal(t, "Label removed.", looks[0].Links[1].StatusText, "link 1's pending announcement still runs")
}

// A refused row that is empty is on view and not on offer in the picker; Remove on a refused row
// (empty or filled) empties its input, hides the row, drops aria-invalid, removes its error
// message element and error id from aria-describedby while keeping the shared hint, and adding it
// again shows a clean row.
func TestBrandFooterLanguagesJS_RemoveOnRefusedRowClearsRefusalAndKeepsHint(t *testing.T) {
	t.Parallel()
	looks := runBrandFooterLanguages(t, footerLangPage{
		Links: []footerLinkInit{
			{RefusedTag: "de", RefusedMessage: "Label cannot hold < or >."},
			{Values: map[string]string{"en": "Privacy", "pt-BR": "Bad <label>"}, RefusedTag: "pt-BR", RefusedMessage: "Label cannot hold < or >."},
		},
	},
		// Initial state (and after pageshow): empty refused row de stays on view and absent from picker.
		flPageshow(false), flLook(),
		// Remove empty refused row de on link 0.
		flClearEvents(), flRemove(0, "de"), flFlushTasks(), flLook(),
		// Re-add de on link 0: clean row with shared hint only.
		flChoose(0, "de"), flAdd(0), flLook(),
		// Remove filled refused row pt-BR on link 1.
		flClearEvents(), flRemove(1, "pt-BR"), flFlushTasks(), flLook(),
		// Re-add pt-BR on link 1: clean row.
		flChoose(1, "pt-BR"), flAdd(1), flLook(),
	)
	require.Len(t, looks, 5)

	// 0: initial + pageshow on empty refused row de
	assert.Equal(t, []string{"de"}, looks[0].Links[0].Shown)
	assert.NotContains(t, optionTags(looks[0].Links[0].Options), "de", "an empty refused row is not on offer")
	assert.Equal(t, "true", looks[0].Links[0].Rows["de"].AriaInvalid)
	assert.Equal(t, "footerLinks-0-labels-de-error footerLinks-0-labelsHint", looks[0].Links[0].Rows["de"].AriaDescribedBy)
	assert.True(t, looks[0].Links[0].Rows["de"].HasErrorEl)

	// 1: after removing empty refused row de
	assert.Equal(t, "#footerLinks-0-addLanguage", looks[1].Active)
	assert.True(t, looks[1].Links[0].Rows["de"].Hidden)
	assert.Empty(t, looks[1].Links[0].Rows["de"].AriaInvalid)
	assert.False(t, looks[1].Links[0].Rows["de"].Autofocus)
	assert.Equal(t, "footerLinks-0-labelsHint", looks[1].Links[0].Rows["de"].AriaDescribedBy, "shared hint stays, error id removed")
	assert.False(t, looks[1].Links[0].Rows["de"].HasErrorEl, "error message element is removed")
	assert.Contains(t, optionTags(looks[1].Links[0].Options), "de")
	assert.Equal(t, "Label removed.", looks[1].Links[0].StatusText)

	// 2: after re-adding de -> clean row
	assert.Equal(t, "#footerLinks-0-labels-de", looks[2].Active)
	assert.False(t, looks[2].Links[0].Rows["de"].Hidden)
	assert.Empty(t, looks[2].Links[0].Rows["de"].Value)
	assert.Empty(t, looks[2].Links[0].Rows["de"].AriaInvalid)
	assert.Equal(t, "footerLinks-0-labelsHint", looks[2].Links[0].Rows["de"].AriaDescribedBy)
	assert.False(t, looks[2].Links[0].Rows["de"].HasErrorEl)

	// 3: after removing filled refused row pt-BR on link 1
	assert.Equal(t, "remove:1:en", looks[3].Active)
	assert.Equal(t, []footerInputEvent{{ID: "footerLinks-1-labels-pt-BR", Value: ""}}, looks[3].InputEvents)
	assert.True(t, looks[3].Links[1].Rows["pt-BR"].Hidden)
	assert.Empty(t, looks[3].Links[1].Rows["pt-BR"].Value)
	assert.Empty(t, looks[3].Links[1].Rows["pt-BR"].AriaInvalid)
	assert.False(t, looks[3].Links[1].Rows["pt-BR"].Autofocus)
	assert.Equal(t, "footerLinks-1-labelsHint", looks[3].Links[1].Rows["pt-BR"].AriaDescribedBy)
	assert.False(t, looks[3].Links[1].Rows["pt-BR"].HasErrorEl)

	// 4: after re-adding pt-BR -> clean empty row
	assert.Equal(t, "#footerLinks-1-labels-pt-BR", looks[4].Active)
	assert.Empty(t, looks[4].Links[1].Rows["pt-BR"].Value)
	assert.Empty(t, looks[4].Links[1].Rows["pt-BR"].AriaInvalid)
	assert.Equal(t, "footerLinks-1-labelsHint", looks[4].Links[1].Rows["pt-BR"].AriaDescribedBy)
	assert.False(t, looks[4].Links[1].Rows["pt-BR"].HasErrorEl)
}

// On pageshow (as after the browser's Back), each hidden language row whose input the browser
// restored a non-blank value into (by Go's strings.TrimSpace / Unicode White_Space rule, where
// U+0085 is blank and U+FEFF is not) is shown again and leaves the picker; a blank value stays
// hidden and in the picker; a row already on view (even if empty) stays on view; and restoring the
// last hidden row hides the picker and clears any picker refusal.
func TestBrandFooterLanguagesJS_PageshowShowsRestoredNonBlankRows(t *testing.T) {
	t.Parallel()
	fourteen := map[string]string{
		"en": "Privacy", "ar": "الخصوصية", "de": "Datenschutz", "es": "Privacidad",
		"fr": "Confidentialité", "hi": "गोपनीयता", "id": "Privasi", "it": "Privacy",
		"ja": "プライバシー", "ko": "개인정보", "pl": "Prywatność", "pt-BR": "Privacidade",
		"ru": "Конфиденциальность", "sw": "Faragha",
	}
	looks := runBrandFooterLanguages(t, footerLangPage{
		Links: []footerLinkInit{
			{Values: map[string]string{"en": "Privacy"}},
			{Values: fourteen},
		},
	},
		// Add fr on link 0 and leave it empty, and trigger a picker refusal on link 1.
		flChoose(0, "fr"), flAdd(0),
		flAdd(1),
		// Simulate browser restoring form values on Back (no input event).
		flRestore(0, "de", "Datenschutz"),
		flRestore(0, "es", "\ufeff"), // U+FEFF is not Unicode White_Space, so Go strings.TrimSpace keeps it
		flRestore(0, "pt-BR", "  Privacidade  "),
		flRestore(0, "ja", "   \t\n  "),
		flRestore(0, "ko", "\u0085"), // U+0085 (NEXT LINE) is Unicode White_Space, so Go strings.TrimSpace drops it
		flSetSelect(0, "de"),         // browser also restored the select to a language now being shown
		flRestore(1, "zh-Hans", "隐私"),
		flLook(), // before pageshow: restored rows still hidden
		flPageshow(false),
		flLook(), // after pageshow
	)
	require.Len(t, looks, 2)

	// Before pageshow:
	assert.Equal(t, []string{"en", "fr"}, looks[0].Links[0].Shown)
	assert.False(t, looks[0].Links[1].PickerHidden)
	assert.False(t, looks[0].Links[1].ErrorHidden)

	// After pageshow:
	assert.Equal(t, []string{"en", "de", "es", "fr", "pt-BR"}, looks[1].Links[0].Shown,
		"non-blank restored de, es (U+FEFF) and pt-BR are shown, empty added fr stays shown, whitespace ja and ko (U+0085) stay hidden")
	assert.Equal(t, []string{"", "ar", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"},
		optionTags(looks[1].Links[0].Options))
	assert.Empty(t, looks[1].Links[0].SelectValue, "select resets when its previously selected language left the picker")
	assert.False(t, looks[1].Links[0].Rows["es"].Hidden, "U+FEFF is non-blank under Go strings.TrimSpace")
	assert.True(t, looks[1].Links[0].Rows["ja"].Hidden)
	assert.True(t, looks[1].Links[0].Rows["ko"].Hidden, "U+0085 is blank under Go strings.TrimSpace")

	// Link 1 had its last hidden row restored: picker hides and its refusal is cleared.
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"},
		looks[1].Links[1].Shown)
	assert.True(t, looks[1].Links[1].PickerHidden)
	assert.True(t, looks[1].Links[1].ErrorHidden)
	assert.Empty(t, looks[1].Links[1].SelectAriaInvalid)
	assert.Empty(t, looks[1].Links[1].SelectAriaDescribedBy)
}

// The script writes no translated text and no language name of its own: every word in the picker,
// its refusal and the status region comes from the template.
func TestBrandFooterLanguagesJS_WritesNoTextOfItsOwn(t *testing.T) {
	t.Parallel()
	sentinelLangs := []footerLangSpec{
		{Tag: "en", Label: "SENTINEL-EN"},
		{Tag: "de", Label: "SENTINEL-DE"},
	}
	looks := runBrandFooterLanguages(t, footerLangPage{
		Languages:       sentinelLangs,
		Links:           []footerLinkInit{{Values: map[string]string{"en": "Home"}}},
		ChooseText:      "SENTINEL-CHOOSE",
		ChooseErrorText: "SENTINEL-ERROR",
		RemovedText:     "SENTINEL-REMOVED",
	},
		flAdd(0), flLook(),
		flChoose(0, "de"), flAdd(0),
		flRemove(0, "en"), flFlushTasks(), flLook(),
	)
	require.Len(t, looks, 2)

	assert.Equal(t, "SENTINEL-ERROR", looks[0].Links[0].ErrorText)
	assert.Equal(t, []footerLangOption{
		{Value: "", Lang: "", Text: "SENTINEL-CHOOSE"},
		{Value: "de", Lang: "de", Text: "SENTINEL-DE"},
	}, looks[0].Links[0].Options)

	assert.Equal(t, "SENTINEL-REMOVED", looks[1].Links[0].StatusText)
	assert.Equal(t, []footerLangOption{
		{Value: "", Lang: "", Text: "SENTINEL-CHOOSE"},
		{Value: "en", Lang: "en", Text: "SENTINEL-EN"},
	}, looks[1].Links[0].Options)
}
