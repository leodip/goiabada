package renderintegration

import (
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The brand editor's Footer links and Support contact sections (#814 decision 11, #956), drawn
// through the real renderer in pt-BR: after the kit, three rows of a label and a URL, each showing
// only the language rows that hold a label or are refused, with the hidden languages in a picker
// beside Add, a hidden refusal place and a status region, and the contact's three fields; every
// input labelled and none autofilled; a refusal marked at the exact input its error_field points at.

var renderFooterLanguages = []adminsettingshandlers.FooterLanguage{
	{Tag: "en", Name: "English"}, {Tag: "ar", Name: "Arabic"}, {Tag: "de", Name: "German"}, {Tag: "es", Name: "Spanish"},
	{Tag: "fr", Name: "French"}, {Tag: "hi", Name: "Hindi"}, {Tag: "id", Name: "Indonesian"}, {Tag: "it", Name: "Italian"},
	{Tag: "ja", Name: "Japanese"}, {Tag: "ko", Name: "Korean"}, {Tag: "pl", Name: "Polish"},
	{Tag: "pt-BR", Name: "Portuguese (Brazil)"}, {Tag: "ru", Name: "Russian"}, {Tag: "sw", Name: "Swahili"}, {Tag: "zh-Hans", Name: "Chinese (Simplified)"},
}

var defaultRenderFooterLinks = [3]adminsettingshandlers.BrandFooterLinkRow{
	{Label: "Privacy <b>", URL: "https://autumn.example/privacy?a=1&b=2", Labels: map[string]string{"de": "Datenschutz", "pt-BR": "Privacidade"}},
	{Label: "Status", URL: "https://status.autumn.example"},
}

// renderFooterForm draws a stored brand's form holding two links and the whole contact, refused at
// errorField when it names one, and answers the form.
func renderFooterForm(t *testing.T, errorField string) string {
	t.Helper()
	return renderFooterFormWithLinks(t, defaultRenderFooterLinks, errorField)
}

// renderFooterFormWithLinks draws a stored brand's form holding links and the whole contact, refused
// at errorField when it names one, and answers the form.
func renderFooterFormWithLinks(t *testing.T, links [3]adminsettingshandlers.BrandFooterLinkRow, errorField string) string {
	t.Helper()
	bind := map[string]interface{}{
		"isNew":       false,
		"storedBrand": api.BrandResponse{ID: 4, Name: "Autumn", Appearance: "auto", Theme: "plum"},
		"callerCan":   api.BrandCallerCanResponse{ChangeContent: true},
		"brand": adminsettingshandlers.BrandForm{Name: "Autumn", Appearance: "auto", Theme: "plum",
			Corners: "rounded", Font: "system-ui", BackgroundFit: "cover",
			FooterLinks:  links,
			SupportEmail: "help@autumn.example", SupportURL: "https://help.autumn.example", SupportPhone: "+15550100199"},
		"brandThemes":         renderThemes,
		"appearanceTheme":     renderThemes[1],
		"palette":             adminsettingshandlers.NewBrandPaletteView(basicPalette(), "auto", errorField),
		"footerLinkLanguages": adminsettingshandlers.NewBrandFooterLanguagesView(links, renderFooterLanguages, errorField),
	}
	if errorField != "" {
		bind["error"] = "Valor recusado."
		bind["errorField"] = errorField
	}
	out := renderMenuPage(t, "/admin_settings_branding_brand.html", bind)
	editorStart := strings.Index(out, `<div class="brand-editor"`)
	require.GreaterOrEqual(t, editorStart, 0)
	form := out[editorStart:]
	formEnd := strings.Index(form, "</form>")
	require.Positive(t, formEnd)
	return form[:formEnd]
}

// inputTag is the whole <input> whose id is named.
func inputTag(t *testing.T, form, id string) string {
	t.Helper()
	tag := regexp.MustCompile(`<input [^>]*id="` + regexp.QuoteMeta(id) + `"[^>]*>`).FindString(form)
	require.NotEmpty(t, tag, "no input %s", id)
	return tag
}

// footerRow is the fieldset of the row of the index named, from its start to its end.
func footerRow(t *testing.T, form string, index int) string {
	t.Helper()
	start := strings.Index(form, `<fieldset class="footer-link" id="footerLinks-`+string(rune('0'+index))+`">`)
	require.GreaterOrEqual(t, start, 0, "no row %d", index)
	end := strings.Index(form[start:], "</fieldset>")
	require.Positive(t, end)
	return form[start : start+end+len("</fieldset>")]
}

// shownAndHiddenLanguageRows reads the language tags of the shown and hidden .footer-language-row
// elements in row, in the order they appear in the markup.
func shownAndHiddenLanguageRows(row string) (shown, hidden []string) {
	re := regexp.MustCompile(`<div class="footer-language-row"[^>]*>`)
	tagRe := regexp.MustCompile(`data-footer-language="([^"]+)"`)
	for _, opening := range re.FindAllString(row, -1) {
		m := tagRe.FindStringSubmatch(opening)
		if len(m) < 2 {
			continue
		}
		if strings.HasSuffix(opening, " hidden>") || strings.Contains(opening, " hidden ") {
			hidden = append(hidden, m[1])
		} else {
			shown = append(shown, m[1])
		}
	}
	return shown, hidden
}

// pickerSelect is the whole <select> for adding a language in row.
func pickerSelect(t *testing.T, row string, index int) string {
	t.Helper()
	id := "footerLinks-" + string(rune('0'+index)) + "-addLanguage"
	sel := regexp.MustCompile(`(?s)<select [^>]*id="` + regexp.QuoteMeta(id) + `"[^>]*>.*?</select>`).FindString(row)
	require.NotEmpty(t, sel, "no picker select %s", id)
	return sel
}

// pickerOptionValues reads the non-empty option values in a picker <select>, in order.
func pickerOptionValues(selectHTML string) []string {
	re := regexp.MustCompile(`<option value="([^"]*)"[^>]*>`)
	var tags []string
	for _, m := range re.FindAllStringSubmatch(selectHTML, -1) {
		if m[1] != "" {
			tags = append(tags, m[1])
		}
	}
	return tags
}

// pickerDivTag is the opening <div ... data-footer-language-picker...> tag in row.
func pickerDivTag(t *testing.T, row string) string {
	t.Helper()
	tag := regexp.MustCompile(`<div [^>]*data-footer-language-picker[^>]*>`).FindString(row)
	require.NotEmpty(t, tag, "no picker container")
	return tag
}

func TestRender_AdminSettingsBrandingFormLinksFooterLanguagesScript(t *testing.T) {
	bind := map[string]interface{}{
		"isNew":               false,
		"storedBrand":         api.BrandResponse{ID: 4, Name: "Autumn", Appearance: "auto", Theme: "plum"},
		"callerCan":           api.BrandCallerCanResponse{ChangeContent: true},
		"brand":               adminsettingshandlers.BrandForm{Name: "Autumn", Appearance: "auto", Theme: "plum", Corners: "rounded", Font: "system-ui", BackgroundFit: "cover", FooterLinks: defaultRenderFooterLinks},
		"brandThemes":         renderThemes,
		"appearanceTheme":     renderThemes[1],
		"palette":             adminsettingshandlers.NewBrandPaletteView(basicPalette(), "auto", ""),
		"footerLinkLanguages": adminsettingshandlers.NewBrandFooterLanguagesView(defaultRenderFooterLinks, renderFooterLanguages, ""),
	}
	out := renderMenuPage(t, "/admin_settings_branding_brand.html", bind)
	assert.Regexp(t, `<script src="/static/pages/brand-footer-languages\.js\?v=[0-9a-f]+" defer></script>`, out)
}

func TestRender_AdminSettingsBrandingFormDrawsTheFooterSectionsAfterTheKit(t *testing.T) {
	form := renderFooterForm(t, "")

	// No disclosure anywhere in the form.
	assert.NotContains(t, form, "<details")

	// The two sections follow the kit, the background and its fit last among it, each a section of the
	// panel under its own title.
	fit := strings.Index(form, `id="backgroundFit-tile"`)
	links := strings.Index(form, `<h2 class="panel-title" id="footerLinksTitle">Links do rodapé</h2>`)
	contact := strings.Index(form, `<h2 class="panel-title" id="supportContactTitle">Contato de suporte</h2>`)
	require.Positive(t, fit)
	require.Greater(t, links, fit, "the footer links follow the kit")
	require.Greater(t, contact, links, "the contact follows the links")
	assert.Contains(t, form, `<p class="field-hint mt-1" id="footerLinksHint">Até três links, exibidos nesta ordem no rodapé de cada página com esta marca. Cada um precisa de um rótulo e de um endereço https:. Uma linha deixada vazia não é um link.</p>`)

	// Three rows, each a group named by its number, holding the stored link or nothing; every value is
	// text.
	for i, legend := range []string{"Link 1", "Link 2", "Link 3"} {
		row := footerRow(t, form, i)
		assert.Contains(t, row, `<legend class="field-label mb-2">`+legend+`</legend>`)
	}
	assert.Equal(t, 3, strings.Count(form, `<fieldset class="footer-link"`))
	assert.Equal(t, `<input class="control" id="footerLinks-0-label" type="text" name="footerLinks-0-label" value="Privacy &lt;b&gt;" autocomplete="off">`,
		inputTag(t, form, "footerLinks-0-label"))
	assert.Equal(t, `<input class="control" id="footerLinks-0-url" type="url" dir="ltr" name="footerLinks-0-url" value="https://autumn.example/privacy?a=1&amp;b=2" autocomplete="off">`,
		inputTag(t, form, "footerLinks-0-url"))
	assert.Contains(t, form, `<label class="field-label" for="footerLinks-0-label">Rótulo</label>`)
	assert.Contains(t, form, `<label class="field-label" for="footerLinks-0-url">URL</label>`)
	assert.Contains(t, inputTag(t, form, "footerLinks-1-url"), `value="https://status.autumn.example"`)
	assert.Contains(t, inputTag(t, form, "footerLinks-2-label"), `value=""`)
	assert.Contains(t, inputTag(t, form, "footerLinks-2-url"), `value=""`)

	// Link 1 holds labels for German and Brazilian Portuguese: those two rows are on view, every
	// other built-in language's row is hidden, and the picker offers the 13 hidden languages in the
	// built-in order after its first entry.
	row0 := footerRow(t, form, 0)
	assert.Contains(t, row0, `<h3 class="field-label" id="footerLinks-0-labelsTitle">Rótulos em outros idiomas</h3>`)
	assert.Contains(t, row0, `<p class="field-hint mt-1" id="footerLinks-0-labelsHint">Uma página em um idioma sem rótulo aqui mostra o rótulo acima.</p>`)
	shown0, hidden0 := shownAndHiddenLanguageRows(row0)
	assert.Equal(t, []string{"de", "pt-BR"}, shown0)
	assert.Equal(t, []string{"en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"}, hidden0)

	for _, language := range renderFooterLanguages {
		id := "footerLinks-0-labels-" + language.Tag
		tag := inputTag(t, row0, id)
		assert.Contains(t, tag, `name="`+id+`"`)
		assert.Contains(t, tag, ` lang="`+language.Tag+`"`)
		assert.Contains(t, tag, ` autocomplete="off"`)
		assert.Contains(t, tag, ` aria-describedby="footerLinks-0-labelsHint"`)
		assert.Regexp(t, `<label class="field-label" for="`+regexp.QuoteMeta(id)+`">(English|<span lang="`+regexp.QuoteMeta(language.Tag)+
			`" dir="(ltr|rtl)">[^<]+</span> <bdi>\(`+regexp.QuoteMeta(language.Name)+`\)</bdi>)</label>`, row0)
	}
	assert.Contains(t, row0, `<label class="field-label" for="footerLinks-0-labels-de"><span lang="de" dir="ltr">Deutsch</span> <bdi>(German)</bdi></label>`)
	assert.Contains(t, inputTag(t, row0, "footerLinks-0-labels-de"), `value="Datenschutz"`)
	assert.Contains(t, inputTag(t, row0, "footerLinks-0-labels-pt-BR"), `value="Privacidade"`)
	assert.Contains(t, inputTag(t, row0, "footerLinks-0-labels-fr"), `value=""`)
	assert.Contains(t, row0, `<button class="button" type="button" data-footer-language-remove>Remover<span class="sr-only"> <span lang="de" dir="ltr">Deutsch</span> <bdi>(German)</bdi></span></button>`)
	assert.Contains(t, row0, `<button class="button" type="button" data-footer-language-remove>Remover<span class="sr-only"> English</span></button>`)

	assert.NotContains(t, pickerDivTag(t, row0), " hidden", "picker is on view while hidden languages remain")
	assert.Contains(t, row0, `<label class="field-label" for="footerLinks-0-addLanguage">Idioma a adicionar</label>`)
	sel0 := pickerSelect(t, row0, 0)
	assert.Contains(t, sel0, `<option value="">Escolher um idioma</option>`)
	assert.Equal(t, []string{"en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"}, pickerOptionValues(sel0))
	assert.Contains(t, sel0, `<option value="en" lang="en">English</option>`)
	assert.Contains(t, sel0, `<option value="ar" lang="ar">العربية (Arabic)</option>`)
	assert.Contains(t, sel0, `<option value="fr" lang="fr">français (French)</option>`)
	assert.NotContains(t, sel0, `value="de"`)
	assert.NotContains(t, sel0, `value="pt-BR"`)
	assert.Contains(t, row0, `<button class="button" type="button" id="footerLinks-0-addLanguageBtn" data-footer-language-add>Adicionar</button>`)
	assert.Contains(t, row0, `<p class="field-error" id="footerLinks-0-addLanguage-error" data-footer-language-error hidden>Escolha um idioma para adicionar.</p>`)
	assert.Contains(t, row0, `<p class="sr-only" id="footerLinks-0-labelsStatus" role="status" data-footer-language-status data-removed="Rótulo removido."></p>`)

	// Link 2 and Link 3 have no language labels: every language row is hidden and the picker offers
	// all 15 built-in languages in order.
	allBuiltIn := []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"}
	for _, idx := range []int{1, 2} {
		row := footerRow(t, form, idx)
		shown, hidden := shownAndHiddenLanguageRows(row)
		assert.Empty(t, shown, "link %d has no shown language rows", idx)
		assert.Equal(t, allBuiltIn, hidden, "link %d hides every language row in order", idx)
		assert.NotContains(t, pickerDivTag(t, row), " hidden")
		sel := pickerSelect(t, row, idx)
		assert.Contains(t, sel, `<option value="">Escolher um idioma</option>`)
		assert.Equal(t, allBuiltIn, pickerOptionValues(sel))
		assert.Contains(t, sel, `<option value="de" lang="de">Deutsch (German)</option>`)
		assert.Contains(t, sel, `<option value="pt-BR" lang="pt-BR">português (Brasil) (Portuguese (Brazil))</option>`)
	}

	// The contact's three fields, each labelled, of its kind, and not autofilled, since the values are
	// not the administrator's own.
	assert.Equal(t, `<input class="control" id="supportEmail" type="email" dir="ltr" name="supportEmail" value="help@autumn.example" autocomplete="off">`,
		inputTag(t, form, "supportEmail"))
	assert.Equal(t, `<input class="control" id="supportUrl" type="url" dir="ltr" name="supportUrl" value="https://help.autumn.example" autocomplete="off" aria-describedby="supportUrlHint">`,
		inputTag(t, form, "supportUrl"))
	assert.Equal(t, `<input class="control" id="supportPhone" type="tel" dir="ltr" name="supportPhone" value="&#43;15550100199" autocomplete="off" aria-describedby="supportPhoneHint">`,
		inputTag(t, form, "supportPhone"))
	assert.Contains(t, form, `<label class="field-label" for="supportEmail">Endereço de e-mail</label>`)
	assert.Contains(t, form, `<label class="field-label" for="supportUrl">URL da página de suporte</label>`)
	assert.Contains(t, form, `<label class="field-label" for="supportPhone">Número de telefone</label>`)
	assert.Contains(t, form, `<p class="field-hint" id="supportUrlHint">Um endereço https:, exibido como &#34;Página de suporte&#34;.</p>`)
	assert.Contains(t, form, `<p class="field-hint" id="supportPhoneHint">Com o código do país, como &#43;55 11 91234 5678. Espaços, hífens, pontos e parênteses são removidos ao salvar.</p>`)
}

// A link whose every built-in language has a label draws every language row on view, and still draws
// its picker and Add in the page, hidden, offering only the first entry.
func TestRender_AdminSettingsBrandingFormHidesPickerWhenEveryLanguageIsShown(t *testing.T) {
	allLabels := map[string]string{
		"en": "Privacy", "ar": "الخصوصية", "de": "Datenschutz", "es": "Privacidad",
		"fr": "Confidentialité", "hi": "गोपनीयता", "id": "Privasi", "it": "Privacy",
		"ja": "プライバシー", "ko": "개인정보", "pl": "Prywatność", "pt-BR": "Privacidade",
		"ru": "Конфиденциальность", "sw": "Faragha", "zh-Hans": "隐私",
	}
	links := [3]adminsettingshandlers.BrandFooterLinkRow{
		{Label: "Privacy", URL: "https://autumn.example/privacy", Labels: allLabels},
		{Label: "Status", URL: "https://status.autumn.example"},
	}
	form := renderFooterFormWithLinks(t, links, "")

	row0 := footerRow(t, form, 0)
	shown0, hidden0 := shownAndHiddenLanguageRows(row0)
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"}, shown0)
	assert.Empty(t, hidden0)
	assert.Contains(t, pickerDivTag(t, row0), " hidden", "picker is drawn hidden when no language is left to add")
	sel0 := pickerSelect(t, row0, 0)
	assert.Contains(t, sel0, `<option value="">Escolher um idioma</option>`)
	assert.Empty(t, pickerOptionValues(sel0), "picker has no language options")
	assert.Contains(t, row0, `id="footerLinks-0-addLanguageBtn"`, "Add stays in the page inside the hidden picker")

	row1 := footerRow(t, form, 1)
	assert.NotContains(t, pickerDivTag(t, row1), " hidden", "another link's picker stays on view")
}

// A refusal about a link is drawn directly under the exact input its error_field points at, named
// first in its description and focused, with no top notice; one about a language label draws that
// language's row on view and omits it from the picker even when empty; the contact's are drawn under
// their fields, before their help. The server's sentence appears once, at the refused target.
func TestRender_AdminSettingsBrandingFormMarksTheRefusedFooterInput(t *testing.T) {
	const refusal = "Valor recusado."
	marked := func(t *testing.T, form, id string) {
		t.Helper()
		assert.NotContains(t, form, `id="brand-error"`, id)
		assert.NotContains(t, form, `notice-danger`, id)
		assert.NotContains(t, form, "<details", id)
		tag := inputTag(t, form, id)
		assert.Contains(t, tag, ` aria-invalid="true"`, id)
		assert.Contains(t, tag, ` autofocus`, id)
		assert.Regexp(t, `aria-describedby="`+regexp.QuoteMeta(id)+`-error( [^"]*)?"`, tag, id)
		assert.Regexp(t, regexp.QuoteMeta(tag)+`\s*<p class="field-error" id="`+regexp.QuoteMeta(id)+`-error">`+regexp.QuoteMeta(refusal)+`</p>`, form, id)
		assert.Equal(t, 1, strings.Count(form, "autofocus"), "only %s takes the focus", id)
		assert.Equal(t, 1, strings.Count(form, refusal), "only %s shows the server's sentence", id)
	}

	for _, id := range []string{"footerLinks-0-label", "footerLinks-1-url", "footerLinks-2-label", "supportEmail", "supportUrl", "supportPhone"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			form := renderFooterForm(t, id)
			marked(t, form, id)
			shown1, _ := shownAndHiddenLanguageRows(footerRow(t, form, 1))
			assert.Empty(t, shown1, "no language row opens for a refusal outside it")
		})
	}

	t.Run("support contact hints follow their message", func(t *testing.T) {
		urlForm := renderFooterForm(t, "supportUrl")
		assert.Regexp(t, `<p class="field-error" id="supportUrl-error">`+regexp.QuoteMeta(refusal)+`</p>\s*<p class="field-hint" id="supportUrlHint">`, urlForm)
		assert.Contains(t, inputTag(t, urlForm, "supportUrl"), `aria-describedby="supportUrl-error supportUrlHint"`)

		phoneForm := renderFooterForm(t, "supportPhone")
		assert.Regexp(t, `<p class="field-error" id="supportPhone-error">`+regexp.QuoteMeta(refusal)+`</p>\s*<p class="field-hint" id="supportPhoneHint">`, phoneForm)
		assert.Contains(t, inputTag(t, phoneForm, "supportPhone"), `aria-describedby="supportPhone-error supportPhoneHint"`)
	})

	t.Run("an empty refused language label", func(t *testing.T) {
		form := renderFooterForm(t, "footerLinks-1-labels-pt-BR")
		marked(t, form, "footerLinks-1-labels-pt-BR")
		assert.Equal(t, `<input class="control" id="footerLinks-1-labels-pt-BR" type="text" name="footerLinks-1-labels-pt-BR" value="" lang="pt-BR" dir="ltr" autocomplete="off" aria-describedby="footerLinks-1-labels-pt-BR-error footerLinks-1-labelsHint" aria-invalid="true" autofocus>`,
			inputTag(t, form, "footerLinks-1-labels-pt-BR"))

		row1 := footerRow(t, form, 1)
		shown1, hidden1 := shownAndHiddenLanguageRows(row1)
		assert.Equal(t, []string{"pt-BR"}, shown1, "the refused empty row is on view")
		assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"}, hidden1)
		assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"},
			pickerOptionValues(pickerSelect(t, row1, 1)), "the refused empty language is absent from the picker")

		shown0, _ := shownAndHiddenLanguageRows(footerRow(t, form, 0))
		assert.Equal(t, []string{"de", "pt-BR"}, shown0)
		shown2, _ := shownAndHiddenLanguageRows(footerRow(t, form, 2))
		assert.Empty(t, shown2)
	})

	t.Run("a filled refused language label", func(t *testing.T) {
		form := renderFooterForm(t, "footerLinks-0-labels-de")
		marked(t, form, "footerLinks-0-labels-de")
		assert.Equal(t, `<input class="control" id="footerLinks-0-labels-de" type="text" name="footerLinks-0-labels-de" value="Datenschutz" lang="de" dir="ltr" autocomplete="off" aria-describedby="footerLinks-0-labels-de-error footerLinks-0-labelsHint" aria-invalid="true" autofocus>`,
			inputTag(t, form, "footerLinks-0-labels-de"))
		row0 := footerRow(t, form, 0)
		shown0, _ := shownAndHiddenLanguageRows(row0)
		assert.Equal(t, []string{"de", "pt-BR"}, shown0)
		assert.Equal(t, []string{"en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"},
			pickerOptionValues(pickerSelect(t, row0, 0)))
	})

	t.Run("the URL with its whole tag", func(t *testing.T) {
		form := renderFooterForm(t, "footerLinks-1-url")
		assert.Equal(t, `<input class="control" id="footerLinks-1-url" type="url" dir="ltr" name="footerLinks-1-url" value="https://status.autumn.example" autocomplete="off" aria-describedby="footerLinks-1-url-error" aria-invalid="true" autofocus>`,
			inputTag(t, form, "footerLinks-1-url"))
		assert.Equal(t, `<input class="control" id="supportPhone" type="tel" dir="ltr" name="supportPhone" value="&#43;15550100199" autocomplete="off" aria-describedby="supportPhoneHint">`,
			inputTag(t, form, "supportPhone"), "another field is drawn as without a refusal")
	})

	// With no refusal, nothing is marked and no refusal message is drawn.
	form := renderFooterForm(t, "")
	assert.NotContains(t, form, `aria-invalid="true"`)
	assert.NotContains(t, form, "autofocus", "a stored brand's form takes no focus")
	assert.NotContains(t, form, `id="brand-error"`)
	assert.NotContains(t, form, `notice-danger`)
	assert.NotContains(t, form, refusal)
	assert.NotRegexp(t, `id="(?:footerLinks-\d+-(?:label|url|labels-[^"]+)|support[^"]*)-error"`, form)
}
