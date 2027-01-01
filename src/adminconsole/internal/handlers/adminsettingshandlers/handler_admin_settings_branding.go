package adminsettingshandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/brandkit"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// The Branding pages, under /admin/settings/branding (#810): the brands, each with how many clients
// are drawn in it, one of them the default a client with no brand of its own is drawn in (#812
// decision 3); a brand created and edited, its appearance and theme chosen on option cards whose
// swatches are drawn from the auth server's own palettes (GET /brand-themes), its corners, font
// family, background fit and the switch hiding the app name chosen beside them (#813), its footer
// links and support contact typed in after them (#814), then its custom CSS (#816), made the
// default, and deleted, its clients moving to the default. Every write drops the cached public
// settings, whose brand is the console's own client's, which may be the brand written or follow the
// default.

// brandingPath is the list, which a creation and a deletion go back to.
const brandingPath = "/admin/settings/branding"

// The kit's choices a new brand's form starts with, which draw it as a brand nobody has changed is
// drawn (#813 decision 2): rounded corners, the System UI family and a background drawn as cover, the
// app name shown.
const (
	newBrandCorners       = "rounded"
	newBrandFont          = "system-ui"
	newBrandBackgroundFit = "cover"
)

// BrandRow is a brand as the list and the delete page draw it: the brand, with its appearance and
// its theme in words, and the list's marker of its failing contrast pairs, "" for none (#815
// decision 9). The list's swatches are drawn from its colors.
type BrandRow struct {
	api.BrandResponse
	AppearanceName string
	ThemeName      string
	WarningsMarker string
}

// BrandForm is what the brand form holds: the stored brand, the defaults of a new one, or what was
// sent when the auth server refused it. Corners, Font and BackgroundFit are the kit's choices, by the
// value a brand stores, and HideAppName the switch hiding the app name beside a logo (#813). The six
// slots hold the asset each names, nil for an empty one: the stored brand's, or the ones a refused
// form sent, uploaded and not yet saved, read again by their ids (#813 decisions 1 and 10).
//
// FooterLinks are the form's three rows (#814 decision 11): the links in their order, then the empty
// rows, so a refusal naming a link by its index, and its sentence by its number, names the row of that
// number. SupportEmail, SupportURL and SupportPhone are the contact's three fields, as stored or as
// sent. CustomCSS is the brand's custom CSS (#816), as stored or exactly as sent.
type BrandForm struct {
	Name          string
	Appearance    string
	Theme         string
	Corners       string
	Font          string
	BackgroundFit string
	HideAppName   bool

	Logo        *api.BrandAssetResponse
	DarkLogo    *api.BrandAssetResponse
	Favicon     *api.BrandAssetResponse
	Background  *api.BrandAssetResponse
	RegularFont *api.BrandAssetResponse
	BoldFont    *api.BrandAssetResponse

	FooterLinks  [brandFooterRows]BrandFooterLinkRow
	SupportEmail string
	SupportURL   string
	SupportPhone string

	CustomCSS string
}

// brandFooterRows is how many footer link rows the form draws: as many as a brand has links at most
// (#814 decision 5), so the whole list is on screen at once.
const brandFooterRows = 3

// BrandFooterLinkRow is one footer link row of the form: the fallback label, the URL, and the label of
// each built-in language that has one, by language tag, nil when none has. A row whose fields are all
// empty is no link.
type BrandFooterLinkRow struct {
	Label  string
	URL    string
	Labels map[string]string
}

// empty reports whether the row holds nothing: no label, no URL and no language label.
func (row BrandFooterLinkRow) empty() bool {
	return row.Label == "" && row.URL == "" && len(row.Labels) == 0
}

// FooterLanguage is one of the built-in languages a footer link has a label of its own in: its tag,
// which the label's input is named by, and its English name, which the template labels the input with
// as the Page language select labels a language (LocaleLabel).
type FooterLanguage struct {
	Tag  string
	Name string
}

// BrandFooterLanguageRow is one built-in language's label row under a footer link: its tag and
// English name (as language_label takes), the input's id and name, the value it holds, whether the
// save was refused at it, and whether the row is drawn on view.
type BrandFooterLanguageRow struct {
	Tag     string
	Name    string
	ID      string
	Value   string
	Refused bool
	Shown   bool
}

// BrandFooterLinkLanguages is one footer link's language labels as the editor draws them: a row for
// each built-in language in the built-in order, and the languages whose rows are hidden, in the same
// order, for the picker.
type BrandFooterLinkLanguages struct {
	Rows      []BrandFooterLanguageRow
	Available []FooterLanguage
}

// NewBrandFooterLanguagesView builds the per-link language labels for rows over languages, with
// refusedField the id of the field the save was refused at, or "". A language's row is on view when
// its label is not blank once trimmed or when it is the refused field; every other language is
// offered in the picker, in the same order.
func NewBrandFooterLanguagesView(rows [brandFooterRows]BrandFooterLinkRow, languages []FooterLanguage, refusedField string) [brandFooterRows]BrandFooterLinkLanguages {
	var views [brandFooterRows]BrandFooterLinkLanguages
	for i, link := range rows {
		view := BrandFooterLinkLanguages{
			Rows: make([]BrandFooterLanguageRow, 0, len(languages)),
		}
		for _, language := range languages {
			id := fmt.Sprintf("footerLinks-%d-labels-%s", i, language.Tag)
			value := link.Labels[language.Tag]
			refused := refusedField != "" && refusedField == id
			shown := strings.TrimSpace(value) != "" || refused
			view.Rows = append(view.Rows, BrandFooterLanguageRow{
				Tag:     language.Tag,
				Name:    language.Name,
				ID:      id,
				Value:   value,
				Refused: refused,
				Shown:   shown,
			})
			if !shown {
				view.Available = append(view.Available, language)
			}
		}
		views[i] = view
	}
	return views
}

// brandFooterLanguages are the built-in languages, in the order the console lists its catalogs,
// English first (#814 decision 5).
func brandFooterLanguages() []FooterLanguage {
	options := render.PageLanguageOptions()
	languages := make([]FooterLanguage, 0, len(options))
	for _, option := range options {
		languages = append(languages, FooterLanguage(option))
	}
	return languages
}

// brandSlots are the brand form's six slots, by the name of the field holding the asset's id, which
// is the name the admin API gives the slot.
var brandSlots = []string{"logo", "darkLogo", "favicon", "background", "regularFont", "boldFont"}

// slot answers the form's slot named name.
func (f *BrandForm) slot(name string) **api.BrandAssetResponse {
	switch name {
	case "logo":
		return &f.Logo
	case "darkLogo":
		return &f.DarkLogo
	case "favicon":
		return &f.Favicon
	case "background":
		return &f.Background
	case "regularFont":
		return &f.RegularFont
	}
	return &f.BoldFont
}

// brandCornerShapes, brandFontFamilies and brandBackgroundFits are the corner shapes, the font
// families and the background fits the form offers, by the value a brand stores.
var (
	brandCornerShapes   = []string{"square", "rounded", "pill"}
	brandFontFamilies   = []string{"system-ui", "humanist", "geometric", "serif", "neo-grotesque", "rounded", "uploaded"}
	brandBackgroundFits = []string{"cover", "contain", "tile"}
)

// BrandKitStyles is what each corner shape and font family draws, which the editor hands its preview
// script in a JSON data block so the sample takes them as they are picked (#813): the radii of each
// shape and the font-family list of each family that sets any, by the value the form sends. Rounded
// and System UI, today's look, are absent, since they set nothing. With them, the family name the
// uploaded font's files are declared under, which its list names first, the weights each of them
// draws while both are uploaded, and how a background is laid out at each fit.
// They are brandkit's, as the auth server's stylesheet draws them.
type BrandKitStyles struct {
	Corners        map[string]brandkit.Radii      `json:"corners"`
	Fonts          map[string]string              `json:"fonts"`
	UploadedFamily string                         `json:"uploadedFamily"`
	FontWeights    BrandFontWeights               `json:"fontWeights"`
	Backgrounds    map[string]brandkit.Background `json:"backgrounds"`
}

// BrandFontWeights are the weights each file of an uploaded font draws while both are uploaded.
type BrandFontWeights struct {
	Regular string `json:"regular"`
	Bold    string `json:"bold"`
}

// BrandThemeOption is one theme card: the key the form sends, the theme's name in words, and the
// light and dark palettes its swatch is drawn in, as the auth server answered them. The editor
// hands the list to its preview script in a JSON data block (#811), each theme as its key and its
// two palettes; the name is the card's alone.
type BrandThemeOption struct {
	Key   string            `json:"key"`
	Name  string            `json:"-"`
	Light map[string]string `json:"light"`
	Dark  map[string]string `json:"dark"`
}

// brandErrorFields maps the refusals a brand's save can meet to the field each is about: the four
// about the name to the name; the appearance, theme, corners and background fit choices to theirs;
// an unknown family and the uploaded font without a regular font file to the font family (#813
// decision 7); a slot naming no stored asset of its kind to its own field; and a dark logo without a
// logo, and a bold font file without a regular one, to the field that wants a file; and each refusal
// of custom CSS, whose sentence names the line, to its field (#816 decision 4).
var brandErrorFields = map[string]string{
	i18n.ErrCodeBrandNameRequired:                "name",
	i18n.ErrCodeBrandNameTooLong:                 "name",
	i18n.ErrCodeBrandNameAngleBrackets:           "name",
	i18n.ErrCodeBrandNameInUse:                   "name",
	i18n.ErrCodeBrandAppearanceInvalid:           "appearance",
	i18n.ErrCodeBrandThemeInvalid:                "theme",
	i18n.ErrCodeBrandCornersInvalid:              "corners",
	i18n.ErrCodeBrandFontInvalid:                 "font",
	i18n.ErrCodeBrandUploadedFontRegularRequired: "font",
	i18n.ErrCodeBrandBackgroundFitInvalid:        "backgroundFit",
	i18n.ErrCodeBrandLogoAssetInvalid:            "logo",
	i18n.ErrCodeBrandDarkLogoAssetInvalid:        "darkLogo",
	i18n.ErrCodeBrandFaviconAssetInvalid:         "favicon",
	i18n.ErrCodeBrandBackgroundAssetInvalid:      "background",
	i18n.ErrCodeBrandRegularFontAssetInvalid:     "regularFont",
	i18n.ErrCodeBrandBoldFontAssetInvalid:        "boldFont",
	i18n.ErrCodeBrandDarkLogoLogoRequired:        "logo",
	i18n.ErrCodeBrandBoldFontRegularRequired:     "regularFont",
	i18n.ErrCodeBrandSupportEmailInvalid:         "supportEmail",
	i18n.ErrCodeBrandSupportEmailTooLong:         "supportEmail",
	i18n.ErrCodeBrandSupportURLInvalid:           "supportUrl",
	i18n.ErrCodeBrandSupportURLTooLong:           "supportUrl",
	i18n.ErrCodeBrandSupportPhoneInvalid:         "supportPhone",
	i18n.ErrCodeBrandCustomCSSTooLarge:           "customCss",
	i18n.ErrCodeBrandCustomCSSImport:             "customCss",
	i18n.ErrCodeBrandCustomCSSURL:                "customCss",
	i18n.ErrCodeBrandCustomCSSFunction:           "customCss",
	i18n.ErrCodeBrandCustomCSSMalformed:          "customCss",
}

// brandRefusedField answers the form field a refusal of a brand's save is about. A footer link's
// refusal points at the member of the body it is about in error_field (#814 decision 10), which names
// the input: the label, the URL or one language's label of the row of the link's index, the rows
// drawn in the order the links were sent. Any other refusal names its field by its code
// (brandErrorFields), as before; the contact's three fields keep one code each.
func brandRefusedField(err error) string {
	if field := footerLinkInput(render.ErrorPointer(err)); field != "" {
		return field
	}
	if field := paletteInput(render.ErrorPointer(err)); field != "" {
		return field
	}
	return render.ErrorField(err, brandErrorFields)
}

// footerLinkInput answers the id of the footer link input tokens point at, "footerLinks-1-url" for
// /footerLinks/1/url and "footerLinks-0-labels-pt-BR" for /footerLinks/0/labels/pt-BR, or "" when
// they point at no input the form draws: a fourth link, a language it offers no label in, or a
// member a link does not have. An index is a decimal number with no leading zero (RFC 6901 section
// 4).
func footerLinkInput(tokens []string) string {
	if len(tokens) < 3 || tokens[0] != "footerLinks" {
		return ""
	}
	index, err := strconv.Atoi(tokens[1])
	if err != nil || index < 0 || index >= brandFooterRows || strconv.Itoa(index) != tokens[1] {
		return ""
	}
	switch {
	case len(tokens) == 3 && (tokens[2] == "label" || tokens[2] == "url"):
		return fmt.Sprintf("footerLinks-%d-%s", index, tokens[2])
	case len(tokens) == 4 && tokens[2] == "labels" && i18n.IsCatalogTag(tokens[3]):
		return fmt.Sprintf("footerLinks-%d-labels-%s", index, tokens[3])
	}
	return ""
}

// brandThemeNames are the message IDs of the built-in themes' names, and of Custom, a brand drawn in
// its own palette (#815), by key. A theme missing here,
// as a newer auth server's could be, is named by its key.
var brandThemeNames = map[string]string{
	"blueberry":     "adminconsole.admin_branding.theme.blueberry",
	"blackberry":    "adminconsole.admin_branding.theme.blackberry",
	"avocado":       "adminconsole.admin_branding.theme.avocado",
	"plum":          "adminconsole.admin_branding.theme.plum",
	"tangerine":     "adminconsole.admin_branding.theme.tangerine",
	"guava":         "adminconsole.admin_branding.theme.guava",
	"coconut":       "adminconsole.admin_branding.theme.coconut",
	"high-contrast": "adminconsole.admin_branding.theme.high_contrast",
	customTheme:     "adminconsole.admin_branding.theme.custom",
}

// brandAppearanceNames are the message IDs of the three appearances' names.
var brandAppearanceNames = map[string]string{
	"auto":  "adminconsole.admin_branding.appearance.auto",
	"light": "adminconsole.admin_branding.appearance.light",
	"dark":  "adminconsole.admin_branding.appearance.dark",
}

func nameIn(ctx context.Context, names map[string]string, key string) string {
	if id, ok := names[key]; ok {
		return i18n.T(ctx, id)
	}
	return key
}

// brandClientsNote says on a brand's page how many clients are drawn in it, a sentence for none,
// one and more.
func brandClientsNote(ctx context.Context, count int) string {
	return countSentence(ctx, "adminconsole.admin_branding.brand.clients", count, nil)
}

// deleteClientsNote says on the delete confirmation how many clients use the brand and that they
// will move to the default brand, named, or that no client uses it.
func deleteClientsNote(ctx context.Context, count int, defaultBrand string) string {
	return countSentence(ctx, "adminconsole.admin_branding.delete.clients", count, map[string]any{"defaultBrand": defaultBrand})
}

// countSentence is the counted phrase key for count, with args filling its other values: its none
// sentence for zero, and otherwise the plural form i18n.TCount chooses for count in the page's
// language.
func countSentence(ctx context.Context, key string, count int, args map[string]any) string {
	if count == 0 {
		return i18n.T(ctx, key+".none", args)
	}
	return i18n.TCount(ctx, key, count, args)
}

func brandRow(ctx context.Context, brand api.BrandResponse) BrandRow {
	return BrandRow{
		BrandResponse:  brand,
		AppearanceName: nameIn(ctx, brandAppearanceNames, brand.Appearance),
		ThemeName:      nameIn(ctx, brandThemeNames, brand.Theme),
		WarningsMarker: brandWarningsMarker(ctx, brand),
	}
}

func brandThemeOptions(ctx context.Context, themes []api.BrandThemeResponse) []BrandThemeOption {
	options := make([]BrandThemeOption, 0, len(themes))
	for _, theme := range themes {
		options = append(options, BrandThemeOption{
			Key:   theme.Key,
			Name:  nameIn(ctx, brandThemeNames, theme.Key),
			Light: theme.Light,
			Dark:  theme.Dark,
		})
	}
	return options
}

// appearanceTheme is the theme the appearance cards are drawn in: the one the form holds, or the
// first the auth server lists when it holds none of them.
func appearanceTheme(options []BrandThemeOption, key string) BrandThemeOption {
	for _, option := range options {
		if option.Key == key {
			return option
		}
	}
	if len(options) > 0 {
		return options[0]
	}
	return BrandThemeOption{}
}

// brandKitStyles is what each of the form's corner shapes, font families and background fits draws.
func brandKitStyles() BrandKitStyles {
	styles := BrandKitStyles{
		Corners:        map[string]brandkit.Radii{},
		Fonts:          map[string]string{},
		UploadedFamily: strings.Trim(brandkit.UploadedFontFamily, `"`),
		FontWeights:    BrandFontWeights{Regular: brandkit.RegularFontWeights, Bold: brandkit.BoldFontWeights},
		Backgrounds:    map[string]brandkit.Background{},
	}
	for _, fit := range brandBackgroundFits {
		styles.Backgrounds[fit] = brandkit.BackgroundLayout(fit)
	}
	for _, corners := range brandCornerShapes {
		if radii, ok := brandkit.CornerRadii(corners); ok {
			styles.Corners[corners] = radii
		}
	}
	for _, font := range brandFontFamilies {
		if stack, ok := brandkit.FontStack(font); ok {
			styles.Fonts[font] = stack
		}
	}
	return styles
}

// brandFormFrom reads the brand form: the name trimmed, as the auth server stores it, and the
// appearance, theme and kit choices as sent, which the auth server compares exactly. The switch is a
// checkbox, which a browser sends only while it is on. The footer link rows and the contact are read
// trimmed, as the auth server stores them, the phone number with the separators typed, which the auth
// server strips (#814 decision 11). The custom CSS is read exactly as sent: the auth server stores what
// was written, with its line endings made uniform, and counts a refusal's line on it (#816 decision 4).
func brandFormFrom(r *http.Request) BrandForm {
	return BrandForm{
		Name:          strings.TrimSpace(r.PostFormValue("name")),
		Appearance:    r.PostFormValue("appearance"),
		Theme:         r.PostFormValue("theme"),
		Corners:       r.PostFormValue("corners"),
		Font:          r.PostFormValue("font"),
		BackgroundFit: r.PostFormValue("backgroundFit"),
		HideAppName:   r.PostFormValue("hideAppName") == "on",
		FooterLinks:   footerRowsFrom(r),
		SupportEmail:  strings.TrimSpace(r.PostFormValue("supportEmail")),
		SupportURL:    strings.TrimSpace(r.PostFormValue("supportUrl")),
		SupportPhone:  strings.TrimSpace(r.PostFormValue("supportPhone")),
		CustomCSS:     r.PostFormValue("customCss"),
	}
}

// footerRowsFrom reads the three footer link rows, each value trimmed and each blank language label
// left out, and answers them with the empty rows skipped and put last, which is the order the links
// are sent in and saved (#814 decision 11).
func footerRowsFrom(r *http.Request) [brandFooterRows]BrandFooterLinkRow {
	var rows [brandFooterRows]BrandFooterLinkRow
	next := 0
	for i := range brandFooterRows {
		prefix := "footerLinks-" + strconv.Itoa(i) + "-"
		row := BrandFooterLinkRow{
			Label: strings.TrimSpace(r.PostFormValue(prefix + "label")),
			URL:   strings.TrimSpace(r.PostFormValue(prefix + "url")),
		}
		for _, language := range brandFooterLanguages() {
			if label := strings.TrimSpace(r.PostFormValue(prefix + "labels-" + language.Tag)); label != "" {
				if row.Labels == nil {
					row.Labels = map[string]string{}
				}
				row.Labels[language.Tag] = label
			}
		}
		if row.empty() {
			continue
		}
		rows[next] = row
		next++
	}
	return rows
}

// footerLinks are the links the rows hold, as a create or an update names them, in order: every row
// that is not empty, a row with a label and no URL, or the reverse, included, for the admin API to
// refuse at the empty field. Non-nil empty slice, sent as [], for none.
func (f *BrandForm) footerLinks() []api.BrandFooterLink {
	links := []api.BrandFooterLink{}
	for _, row := range f.FooterLinks {
		if row.empty() {
			continue
		}
		links = append(links, api.BrandFooterLink{URL: row.URL, Label: row.Label, Labels: row.Labels})
	}
	return links
}

// footerRowsOf fills the rows with a stored brand's links, in their order, each language label kept
// as stored, the rest of the rows empty.
func footerRowsOf(links []api.BrandFooterLinkResponse) [brandFooterRows]BrandFooterLinkRow {
	var rows [brandFooterRows]BrandFooterLinkRow
	for i, link := range links {
		if i == brandFooterRows {
			break
		}
		row := BrandFooterLinkRow{Label: link.Label, URL: link.URL}
		if len(link.Labels) > 0 {
			row.Labels = link.Labels
		}
		rows[i] = row
	}
	return rows
}

// brandSlotIDs are the asset ids the form's slots hold, by slot, nil for an empty one.
type brandSlotIDs map[string]*int64

// brandSlotIDsFrom reads the form's slots, each the id of the asset it names, which the editor sets
// when a file is uploaded and empties when it is removed. A slot holding no number, which the editor
// never sends, names asset 0, which no store holds, so the admin API refuses it at its field rather
// than the slot being emptied without a word.
func brandSlotIDsFrom(r *http.Request) brandSlotIDs {
	ids := brandSlotIDs{}
	for _, name := range brandSlots {
		value := strings.TrimSpace(r.PostFormValue(name))
		if value == "" {
			continue
		}
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			id = 0
		}
		ids[name] = &id
	}
	return ids
}

// ref names the asset slot holds, as a brand's write names it, or none for an empty slot.
func (ids brandSlotIDs) ref(slot string) *api.BrandAssetRef {
	if id := ids[slot]; id != nil {
		return &api.BrandAssetRef{ID: *id}
	}
	return nil
}

// brandAssetReadAPI is what a refused form needs to draw its slots again: each asset read by its id.
type brandAssetReadAPI interface {
	GetBrandAssetByID(ctx context.Context, accessToken string, assetID int64) (*api.BrandAssetResponse, error)
}

// readFormSlots fills form's slots with the assets ids names, as a refused form is drawn again: each
// read by its id, attached to a brand or not. An asset the admin API no longer holds, swept or never
// stored, leaves its slot empty, for the refusal at its field to be answered with a new upload. Any
// other failed read is answered with the page that says why.
func readFormSlots(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, apiClient brandAssetReadAPI,
	token string, ids brandSlotIDs, form *BrandForm) bool {

	for _, name := range brandSlots {
		id := ids[name]
		if id == nil {
			continue
		}
		asset, err := apiClient.GetBrandAssetByID(r.Context(), token, *id)
		if err != nil {
			var apiErr *apiclient.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				continue
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return false
		}
		*form.slot(name) = asset
	}
	return true
}

// brandIDFrom reads the brand's id from the path, answering the 404 page for one that is not a
// number.
func brandIDFrom(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("brandId"), 10, 64)
	if err != nil {
		httpHelper.NotFound(w, r)
		return 0, false
	}
	return id, true
}

func accessTokenFrom(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request) (string, bool) {
	jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
	if !ok {
		httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
		return "", false
	}
	return jwtInfo.TokenResponse.AccessToken, true
}

// BrandPreviewFooterLink is one footer link handed to brand-preview.js when the footer inputs are
// not drawn (read-only view or a writer without changeContent).
type BrandPreviewFooterLink struct {
	Label  string            `json:"label"`
	Labels map[string]string `json:"labels,omitempty"`
}

// BrandPreviewFooter is the stored footer handed to brand-preview.js when the footer inputs are
// not drawn.
type BrandPreviewFooter struct {
	Links []BrandPreviewFooterLink `json:"links,omitempty"`
	Email string                   `json:"email,omitempty"`
	Phone string                   `json:"phone,omitempty"`
	URL   string                   `json:"url,omitempty"`
}

// BrandPreviewState is the brand's appearance, kit, palette and footer handed to brand-preview.js
// in a JSON data block so the preview still draws accurately when the page omits editable inputs
// (read-only viewers and writers without callerCan.changeContent).
type BrandPreviewState struct {
	Theme         string             `json:"theme"`
	Appearance    string             `json:"appearance"`
	Corners       string             `json:"corners"`
	Font          string             `json:"font"`
	BackgroundFit string             `json:"backgroundFit"`
	HideAppName   bool               `json:"hideAppName"`
	Slots         map[string]string  `json:"slots,omitempty"`
	Custom        *api.BrandColors   `json:"custom,omitempty"`
	Footer        BrandPreviewFooter `json:"footer"`
}

func brandPreviewStateFrom(form BrandForm, palette BrandPaletteForm) BrandPreviewState {
	slots := map[string]string{}
	for _, name := range brandSlots {
		if asset := *form.slot(name); asset != nil && asset.URL != "" {
			slots[name] = asset.URL
		}
	}
	var links []BrandPreviewFooterLink
	for _, row := range form.FooterLinks {
		if row.empty() {
			continue
		}
		links = append(links, BrandPreviewFooterLink{Label: row.Label, Labels: row.Labels})
	}
	state := BrandPreviewState{
		Theme:         form.Theme,
		Appearance:    form.Appearance,
		Corners:       form.Corners,
		Font:          form.Font,
		BackgroundFit: form.BackgroundFit,
		HideAppName:   form.HideAppName,
		Slots:         slots,
		Footer: BrandPreviewFooter{
			Links: links,
			Email: form.SupportEmail,
			Phone: form.SupportPhone,
			URL:   form.SupportURL,
		},
	}
	if form.Theme == customTheme {
		state.Custom = &api.BrandColors{Light: palette.Light, Dark: palette.Dark}
	}
	return state
}

// renderBrandForm draws the brand form, new or of a stored brand, with the theme cards and the kit's
// upload fields, and hands the preview what each theme, corner shape, font family and fit draws.
func renderBrandForm(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, form BrandForm,
	palette BrandPaletteForm, themes []api.BrandThemeResponse, extra map[string]interface{}) {

	options := brandThemeOptions(r.Context(), themes)
	refusedField, _ := extra["errorField"].(string)
	bind := map[string]interface{}{
		"brand":             form,
		"brandThemes":       options,
		"appearanceTheme":   appearanceTheme(options, form.Theme),
		"brandKitStyles":    brandKitStyles(),
		"brandPreviewState": brandPreviewStateFrom(form, palette),
		// The upload field of each kind (#813 decision 1).
		"brandAssetUploads": brandAssetUploads(r.Context()),
		// Each link's per-language label rows and the languages left for its picker (#814 decision 11, #956).
		"footerLinkLanguages": NewBrandFooterLanguagesView(form.FooterLinks, brandFooterLanguages(), refusedField),
		// The Colors section of a custom palette (#815 decision 7).
		"palette": NewBrandPaletteView(palette, form.Appearance, refusedField),
	}
	for key, value := range extra {
		bind[key] = value
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_branding_brand.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

// brandingListAPI is what the list needs: the brands.
type brandingListAPI interface {
	GetAllBrands(ctx context.Context, accessToken string) ([]api.BrandResponse, error)
}

func HandleBrandingGet(
	httpHelper HTTPHelper,
	apiClient brandingListAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := accessTokenFrom(httpHelper, w, r)
		if !ok {
			return
		}

		brands, err := apiClient.GetAllBrands(r.Context(), token)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		rows := make([]BrandRow, 0, len(brands))
		for _, brand := range brands {
			rows = append(rows, brandRow(r.Context(), brand))
		}

		bind := map[string]interface{}{
			"brands": rows,
		}
		if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_branding.html", bind); err != nil {
			httpHelper.InternalServerError(w, r, err)
		}
	}
}

// brandThemesAPI is what the new brand form needs to be drawn: the themes.
type brandThemesAPI interface {
	GetBrandThemes(ctx context.Context, accessToken string) ([]api.BrandThemeResponse, error)
}

// brandNewAPI is what the new brand form needs to be saved: the themes and the uploaded files it is
// drawn again with, and the write.
type brandNewAPI interface {
	brandThemesAPI
	brandAssetReadAPI
	CreateBrand(ctx context.Context, accessToken string, request *api.CreateBrandRequest) (*api.BrandResponse, error)
}

// HandleBrandNewGet draws a new brand automatic, on the first theme the auth server lists, which is
// the built-in one.
func HandleBrandNewGet(
	httpHelper HTTPHelper,
	apiClient brandThemesAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := accessTokenFrom(httpHelper, w, r)
		if !ok {
			return
		}

		themes, err := apiClient.GetBrandThemes(r.Context(), token)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		form := BrandForm{Appearance: "auto", Corners: newBrandCorners, Font: newBrandFont, BackgroundFit: newBrandBackgroundFit}
		if len(themes) > 0 {
			form.Theme = themes[0].Key
		}
		renderBrandForm(httpHelper, w, r, form, brandPaletteFormOf(nil, themes, form.Theme), themes, map[string]interface{}{"isNew": true})
	}
}

func HandleBrandNewPost(
	httpHelper HTTPHelper,
	apiClient brandNewAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		token := jwtInfo.TokenResponse.AccessToken

		themes, err := apiClient.GetBrandThemes(r.Context(), token)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		// The slots name the files uploaded in this form, which Create attaches (#813 decision 1).
		// Footer links, support contact and custom CSS are drawn only for full-administrator and
		// are sent empty for anyone else (#1127 decision 12, assumption 5).
		form := brandFormFrom(r)
		if !jwtInfo.HasAbility(abilities.FullAdministrator) {
			form.FooterLinks = [brandFooterRows]BrandFooterLinkRow{}
			form.SupportEmail = ""
			form.SupportURL = ""
			form.SupportPhone = ""
			form.CustomCSS = ""
		}
		palette := brandPaletteFormFrom(r, nil)
		ids := brandSlotIDsFrom(r)
		_, err = apiClient.CreateBrand(r.Context(), token, &api.CreateBrandRequest{
			Name:          form.Name,
			Appearance:    form.Appearance,
			Theme:         form.Theme,
			Corners:       form.Corners,
			Font:          form.Font,
			BackgroundFit: form.BackgroundFit,
			HideAppName:   form.HideAppName,
			Logo:          ids.ref("logo"),
			DarkLogo:      ids.ref("darkLogo"),
			Favicon:       ids.ref("favicon"),
			Background:    ids.ref("background"),
			RegularFont:   ids.ref("regularFont"),
			BoldFont:      ids.ref("boldFont"),
			FooterLinks:   form.footerLinks(),
			SupportEmail:  form.SupportEmail,
			SupportURL:    form.SupportURL,
			SupportPhone:  form.SupportPhone,
			Palette:       palette.request(form.Theme),
			CustomCSS:     form.CustomCSS,
		})
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, brandingPath+"/new")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if !readFormSlots(httpHelper, w, r, apiClient, token, ids, &form) {
					return
				}
				renderBrandForm(httpHelper, w, r, form, palette, themes, map[string]interface{}{
					"isNew":      true,
					"error":      message,
					"errorField": brandRefusedField(err),
				})
			})
			return
		}

		settingsCache.Invalidate()
		http.Redirect(w, r, baseURL+brandingPath, http.StatusFound)
	}
}

// brandEditReadAPI is what a brand's page needs to be drawn: the brand with callerCan, and the themes.
type brandEditReadAPI interface {
	brandThemesAPI
	GetBrand(ctx context.Context, accessToken string, brandID int64) (*api.GetBrandResponse, error)
}

// brandEditAPI is what a brand's page needs to be saved: what it is drawn with, the uploaded files a
// refused form is drawn again with, and the write.
type brandEditAPI interface {
	brandEditReadAPI
	brandAssetReadAPI
	UpdateBrand(ctx context.Context, accessToken string, brandID int64, request *api.UpdateBrandRequest) (*api.BrandResponse, error)
}

// readBrandPage reads what a brand's page is drawn with, answering the page that says why when it
// cannot.
func readBrandPage(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, apiClient brandEditReadAPI,
	token string, id int64) (*api.GetBrandResponse, []api.BrandThemeResponse, bool) {

	brandResp, err := apiClient.GetBrand(r.Context(), token, id)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return nil, nil, false
	}
	themes, err := apiClient.GetBrandThemes(r.Context(), token)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return nil, nil, false
	}
	return brandResp, themes, true
}

// HandleBrandGet draws a brand's page: the form with what is stored, and Make default for a
// brand that is not the default. It says once that the brand was saved or made the default. A custom
// brand's page lists its failing contrast pairs, as the read answers them (#815 decision 9), which
// is how a save's warnings are shown after the redirect back here.
func HandleBrandGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient brandEditReadAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := brandIDFrom(httpHelper, w, r)
		if !ok {
			return
		}
		token, ok := accessTokenFrom(httpHelper, w, r)
		if !ok {
			return
		}
		brandResp, themes, ok := readBrandPage(httpHelper, w, r, apiClient, token, id)
		if !ok {
			return
		}
		brand := &brandResp.Brand

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, madeDefault := sess.TakeFlash(r.URL.Path, "brandMadeDefault")
		if savedSuccessfully || madeDefault {
			if err := httpSession.Save(r, w, sess); err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		form := BrandForm{Name: brand.Name, Appearance: brand.Appearance, Theme: brand.Theme, Corners: brand.Corners,
			Font: brand.Font, BackgroundFit: brand.BackgroundFit, HideAppName: brand.HideAppName,
			Logo: brand.Logo, DarkLogo: brand.DarkLogo, Favicon: brand.Favicon, Background: brand.Background,
			RegularFont: brand.RegularFont, BoldFont: brand.BoldFont,
			FooterLinks: footerRowsOf(brand.FooterLinks), SupportEmail: brand.SupportEmail,
			SupportURL: brand.SupportURL, SupportPhone: brand.SupportPhone, CustomCSS: brand.CustomCSS}
		renderBrandForm(httpHelper, w, r, form, brandPaletteFormOf(brand, themes, brand.Theme), themes, map[string]interface{}{
			"isNew":             false,
			"storedBrand":       *brand,
			"brandRow":          brandRow(r.Context(), *brand),
			"callerCan":         brandResp.CallerCan,
			"clientsNote":       brandClientsNote(r.Context(), brand.ClientCount),
			"savedSuccessfully": savedSuccessfully,
			"madeDefault":       madeDefault,
			"paletteWarnings":   NewBrandContrastWarnings(r.Context(), *brand),
		})
	}
}

func HandleBrandPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient brandEditAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := brandIDFrom(httpHelper, w, r)
		if !ok {
			return
		}
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		token := jwtInfo.TokenResponse.AccessToken
		brandResp, themes, ok := readBrandPage(httpHelper, w, r, apiClient, token, id)
		if !ok {
			return
		}
		brand := &brandResp.Brand

		// An update replaces every field (#813 decision 10): each slot is sent as the form holds it,
		// the stored asset, a file uploaded in place of it, or none once removed, which Save attaches.
		// When the caller cannot change reserved content fields (footer links, support contact,
		// custom CSS), the form did not draw them, so the console sends back what the Admin API
		// answered when read (#1127 decisions 12 and 13).
		form := brandFormFrom(r)
		canChangeContent := jwtInfo.HasAbility(abilities.FullAdministrator) && brandResp.CallerCan.ChangeContent
		if !canChangeContent {
			form.FooterLinks = footerRowsOf(brand.FooterLinks)
			form.SupportEmail = brand.SupportEmail
			form.SupportURL = brand.SupportURL
			form.SupportPhone = brand.SupportPhone
			form.CustomCSS = brand.CustomCSS
		}
		palette := brandPaletteFormFrom(r, brand)
		ids := brandSlotIDsFrom(r)
		_, err := apiClient.UpdateBrand(r.Context(), token, id, &api.UpdateBrandRequest{
			Name:          form.Name,
			Appearance:    form.Appearance,
			Theme:         form.Theme,
			Corners:       form.Corners,
			Font:          form.Font,
			BackgroundFit: form.BackgroundFit,
			HideAppName:   form.HideAppName,
			Logo:          ids.ref("logo"),
			DarkLogo:      ids.ref("darkLogo"),
			Favicon:       ids.ref("favicon"),
			Background:    ids.ref("background"),
			RegularFont:   ids.ref("regularFont"),
			BoldFont:      ids.ref("boldFont"),
			FooterLinks:   form.footerLinks(),
			SupportEmail:  form.SupportEmail,
			SupportURL:    form.SupportURL,
			SupportPhone:  form.SupportPhone,
			Palette:       palette.request(form.Theme),
			CustomCSS:     form.CustomCSS,
		})
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("%s/%d/edit", brandingPath, id))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if !readFormSlots(httpHelper, w, r, apiClient, token, ids, &form) {
					return
				}
				renderBrandForm(httpHelper, w, r, form, palette, themes, map[string]interface{}{
					"isNew":       false,
					"storedBrand": *brand,
					"brandRow":    brandRow(r.Context(), *brand),
					"callerCan":   brandResp.CallerCan,
					"clientsNote": brandClientsNote(r.Context(), brand.ClientCount),
					"error":       message,
					"errorField":  brandRefusedField(err),
				})
			})
			return
		}

		settingsCache.Invalidate()
		redirectToBrandWithFlash(httpHelper, httpSession, w, r, baseURL, id, "savedSuccessfully")
	}
}

// redirectToBrandWithFlash goes back to the brand's page, which says once what flash names.
func redirectToBrandWithFlash(httpHelper HTTPHelper, httpSession sessionstore.Store, w http.ResponseWriter,
	r *http.Request, baseURL string, id int64, flash string) {

	sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
	if err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	pagePath := fmt.Sprintf("%s/%d/edit", brandingPath, id)
	sess.SetFlash(pagePath, flash, "true")
	if err := httpSession.Save(r, w, sess); err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	//nolint:gosec // G710: the configured base URL and a fixed path around the brand's numeric id
	http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
}

// brandMakeDefaultAPI is what Make default needs: the write.
type brandMakeDefaultAPI interface {
	MakeBrandDefault(ctx context.Context, accessToken string, brandID int64) (*api.BrandResponse, error)
}

// HandleBrandMakeDefaultPost makes a brand the default, which draws in it at once every client with
// no brand of its own, and the pages that belong to no client.
func HandleBrandMakeDefaultPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient brandMakeDefaultAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := brandIDFrom(httpHelper, w, r)
		if !ok {
			return
		}
		token, ok := accessTokenFrom(httpHelper, w, r)
		if !ok {
			return
		}

		if _, err := apiClient.MakeBrandDefault(r.Context(), token, id); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("%s/%d/edit", brandingPath, id))
				return
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		settingsCache.Invalidate()
		redirectToBrandWithFlash(httpHelper, httpSession, w, r, baseURL, id, "brandMadeDefault")
	}
}

// brandDeleteReadAPI is what the delete confirmation page needs to draw: the brand and the brands
// it finds the default among.
type brandDeleteReadAPI interface {
	GetAllBrands(ctx context.Context, accessToken string) ([]api.BrandResponse, error)
	GetBrandByID(ctx context.Context, accessToken string, brandID int64) (*api.BrandResponse, error)
}

// brandDeleteAPI is what the delete submission needs: the reads to redraw on refusal, and the
// deletion.
type brandDeleteAPI interface {
	brandDeleteReadAPI
	DeleteBrand(ctx context.Context, accessToken string, brandID int64) error
}

// renderBrandDelete draws the delete confirmation. For a brand that is not the default it says how
// many clients use it and, when any does, names the default brand they will move to, read from the
// brands the auth server marks it among.
func renderBrandDelete(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, apiClient brandDeleteReadAPI,
	token string, brand api.BrandResponse, extra map[string]interface{}) {

	bind := map[string]interface{}{
		"brand": brandRow(r.Context(), brand),
	}
	if !brand.IsDefault {
		defaultBrand := ""
		if brand.ClientCount > 0 {
			brands, err := apiClient.GetAllBrands(r.Context(), token)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			for _, candidate := range brands {
				if candidate.IsDefault {
					defaultBrand = candidate.Name
				}
			}
		}
		bind["clientsNote"] = deleteClientsNote(r.Context(), brand.ClientCount, defaultBrand)
	}
	for k, v := range extra {
		bind[k] = v
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_branding_delete.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

// HandleBrandDeleteGet draws the delete confirmation, which for the default brand says it cannot
// be deleted.
func HandleBrandDeleteGet(
	httpHelper HTTPHelper,
	apiClient brandDeleteReadAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := brandIDFrom(httpHelper, w, r)
		if !ok {
			return
		}
		token, ok := accessTokenFrom(httpHelper, w, r)
		if !ok {
			return
		}

		brand, err := apiClient.GetBrandByID(r.Context(), token, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		renderBrandDelete(httpHelper, w, r, apiClient, token, *brand, nil)
	}
}

// HandleBrandDeletePost deletes the brand whose name is typed, exactly as stored, and the auth
// server moves the clients that use it to the default brand (#812 decision 1). It refuses deleting
// the default under the settings row's lock, so a brand made the default after the page was drawn
// is refused there, and the page says so.
func HandleBrandDeletePost(
	httpHelper HTTPHelper,
	apiClient brandDeleteAPI,
	settingsCache SettingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := brandIDFrom(httpHelper, w, r)
		if !ok {
			return
		}
		token, ok := accessTokenFrom(httpHelper, w, r)
		if !ok {
			return
		}

		brand, err := apiClient.GetBrandByID(r.Context(), token, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		typed := r.PostFormValue("name")
		renderError := func(message, errorField string) {
			renderBrandDelete(httpHelper, w, r, apiClient, token, *brand, map[string]interface{}{
				"error":      message,
				"errorField": errorField,
				"typedName":  typed,
			})
		}
		if typed == "" {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.brand_delete.name_required"), "name")
			return
		}
		if typed != brand.Name {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.brand_delete.name_mismatch"), "name")
			return
		}

		if err := apiClient.DeleteBrand(r.Context(), token, id); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("%s/%d/delete", brandingPath, id))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				errorField := "name"
				if render.IsAccessRefused(err) {
					errorField = "form"
				}
				renderError(message, errorField)
			})
			return
		}

		settingsCache.Invalidate()
		http.Redirect(w, r, baseURL+brandingPath, http.StatusFound)
	}
}
