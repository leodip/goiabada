package handlers

import (
	"bytes"
	"context"
	"html/template"
	"io/fs"
	"net/http"
	"slices"
	"sync"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// responseParam is one parameter this server writes into a client's redirect URI: an
// authorization response field such as "code", "state", "error" or "access_token".
type responseParam struct{ name, value string }

func toURLMatchParams(params []responseParam) []urlmatch.ResponseParam {
	if len(params) == 0 {
		return nil
	}
	out := make([]urlmatch.ResponseParam, len(params))
	for i, p := range params {
		out[i] = urlmatch.ResponseParam{Name: p.name, Value: p.value}
	}
	return out
}

// encodeResponseParams delegates to urlmatch.EncodeResponseParams.
func encodeResponseParams(params []responseParam) string {
	return urlmatch.EncodeResponseParams(toURLMatchParams(params))
}

// writeResponseParams delegates to urlmatch.WriteResponseParams so authorization, post-logout,
// and account-card return builders share one query-parameter replacement rule (#109, #146, #1275).
func writeResponseParams(redirectURI string, params []responseParam, reservedNames []string) (string, error) {
	return urlmatch.WriteResponseParams(redirectURI, toURLMatchParams(params), reservedNames)
}

// writeAuthorizationResponse answers the client at redirectURI with params, in responseMode:
// "fragment", "form_post", or the query for anything else. The authorization code, the implicit
// tokens and the error emitter all answer through it, so the three encodings are written once each
// (#437).
//
// It appends iss after the caller's params, which end with state when there is one, in the order of
// RFC 9207 section 2.1's example. iss is the issuer setting as read for this request, the value
// discovery's issuer and every token's iss carry, so the three a client compares under RFC 9207
// section 2.4 are one. Appending it here, the one place every encoding and every outcome passes,
// is what makes "every authorization response carries iss" hold, as discovery advertises it does.
// A request without its settings has no issuer to send: it is an error, and nothing is written,
// since a response without iss is one section 2.4 has the client reject (#576, decision 2).
//
// Deciding whether a response may be emitted at all is the caller's: each runs
// checkRedirectURIEmittable, and the error emitter RedirectWillBeEmitted's provenance and
// registration gates, above this call.
func writeAuthorizationResponse(w http.ResponseWriter, r *http.Request, formPost formPostTemplate,
	responseMode string, redirectURI string, params []responseParam) error {

	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		return errs.Wrap(reqctx.ErrNoSettings, "unable to read the issuer for the authorization response")
	}
	params = append(slices.Clip(params), responseParam{"iss", settings.Issuer})

	switch responseMode {
	case "fragment":
		writeFragmentRedirect(w, r, redirectURI, params)
		return nil
	case "form_post":
		page, err := newFormPostPage(r.Context(), settings, formPost.brands)
		if err != nil {
			return err
		}
		return writeFormPost(w, formPost.parsed, page, redirectURI, params)
	default:
		return writeQueryRedirect(w, r, redirectURI, params)
	}
}

// noStoreAuthorizationResponse writes the Cache-Control/Pragma pair RFC 6749 section 5.1 requires of
// any response carrying tokens, credentials or other sensitive information. A successful
// authorization response carries an authorization code or an access token; an error carries
// neither, and is marked all the same, so every authorization response follows one rule whatever
// its mode and outcome. All three encodings call it: the two redirect writers below, so a cache never
// stores and replays a Location carrying the credential (#573), and writeFormPost.
func noStoreAuthorizationResponse(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// implicitResponseMode is the mode an implicit response is delivered in, its tokens or its error:
// the form_post the client asked for, and the fragment for anything else.
//
// Never the query. OAuth 2.0 Multiple Response Type Encoding Practices section 3 says of id_token
// that "the query encoding MUST NOT be used", section 5 says the same of id_token token, and
// RFC 6749 4.2.2 puts the implicit grant's token response in the fragment; section 7 gives the
// reason, that "Access Tokens and ID Tokens MUST NOT be encoded in the query string", since the
// Referer header carries a query to third parties. ValidateRequest refuses a request that names the query for such a response type, and that
// refusal is itself answered through here, in the fragment, because it answers a request whose mode
// it cannot honour. The empty string is the fragment, the default for these response types.
//
// One rule for the success path and the error path, so an explicit "query" never reaches the query
// component of either (#231, #437).
func implicitResponseMode(requested string) string {
	if requested == "form_post" {
		return "form_post"
	}
	return "fragment"
}

// writeFragmentRedirect redirects to redirectURI with params as its fragment, with redirectStatus's
// code: 303 for the declined consent, which answers a POST, and 302 at /auth/issue and
// /auth/authorize.
//
// Appended rather than written through writeResponseParams: the redirect URI cannot carry a
// fragment of its own (RFC 6749 3.1.2 forbids it and checkRedirectURIEmittable refuses one above
// every caller), so there is no registered field list here to preserve or replace. Its query, if it
// registered one, is left exactly as it stands.
func writeFragmentRedirect(w http.ResponseWriter, r *http.Request, redirectURI string, params []responseParam) {
	noStoreAuthorizationResponse(w)
	http.Redirect(w, r, redirectURI+"#"+encodeResponseParams(params), redirectStatus(r))
}

// writeQueryRedirect redirects to redirectURI with params in its query component, with
// redirectStatus's code, as writeFragmentRedirect does.
//
// writeResponseParams, not Query() then Encode(): seeding url.Values from the registered query and
// adding on top would emit two state parameters to a client that registered "?state=fixed", and
// url.Values.Get answers with the registered one, defeating the RP's RFC 9700 2.1 CSRF check;
// re-encoding would also rewrite the registered query, against RFC 6749 3.1.2's "MUST be retained".
// The shared helper's comment carries the detail (#146).
//
// urlmatch.AuthorizationResponseParamNames(), so a registered "code" is dropped from an error
// response and a registered "error" from a success response, and no response says success and
// failure at once. It also drops a registered "?state=fixed" when the request carried no state of
// its own, so the client is never handed a state it did not send (#146).
func writeQueryRedirect(w http.ResponseWriter, r *http.Request, redirectURI string, params []responseParam) error {
	location, err := writeResponseParams(redirectURI, params, urlmatch.AuthorizationResponseParamNames())
	if err != nil {
		return errs.Wrap(err, "unable to build the authorization response redirect")
	}

	noStoreAuthorizationResponse(w)
	http.Redirect(w, r, location, redirectStatus(r))
	return nil
}

// formPostTemplate is the form_post page: form_post.html, parsed once, and where it reads the brand
// it is drawn in, which a nil brands leaves automatic in the built-in colors.
type formPostTemplate struct {
	parsed *parsedFormPost
	brands render.PageBrandReader
}

// newFormPostTemplate is the form_post page read from the template set fsys, drawn in the brand
// brands reads.
func newFormPostTemplate(fsys fs.FS, brands render.PageBrandReader) formPostTemplate {
	return formPostTemplate{parsed: &parsedFormPost{fs: fsys}, brands: brands}
}

// parsedFormPost is form_post.html, parsed the first time a response is posted and kept: the
// built-in templates cannot change while the server runs, so a response only executes it (#819
// decision 5). A page that does not parse is not kept, and is an error at each response. Every
// response, concurrent ones included, shares it.
type parsedFormPost struct {
	fs    fs.FS
	mu    sync.Mutex
	templ *template.Template
}

// template answers the parsed page, parsing it the first time.
func (p *parsedFormPost) template() (*template.Template, error) {
	if p == nil {
		return nil, errs.New("no form_post template set")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.templ == nil {
		templ, err := template.ParseFS(p.fs, "form_post.html")
		if err != nil {
			return nil, errs.Wrap(err, "unable to parse template")
		}
		p.templ = templ
	}
	return p.templ, nil
}

// formPostPage is what the form_post page shows around the response it carries: its language and
// the direction it is read in, its
// brand's data-theme, stylesheet, logo, dark logo, favicon and whether the name gives way to the
// logo, the text in the reader's language, and the stylesheet and script by their fingerprints. The page is parsed alone, with no layout and none of the
// renderer's template functions, so every value it shows arrives here (#617).
//
// Footer is the brand's footer, drawn under the card as the layouts draw it, nil for a brand with no
// links and no contact; NeedHelp, SupportPage and NewTabNotice are its built-in text, which the
// layouts translate themselves (#814).
//
// IsolatedAppName is AppName as the <title> and the logo's alt write it, where a <bdi> cannot go:
// isolated by i18n.Isolate in a right-to-left page, and as it is in a left-to-right one (#936).
type formPostPage struct {
	Lang            string
	Dir             string
	Theme           string
	AppName         string
	IsolatedAppName string
	Title           string
	Message         string
	Button          string
	Stylesheet      string
	BrandStylesheet string
	Logo            string
	DarkLogo        string
	HideAppName     bool
	Favicon         string
	Script          string
	Footer          *render.PageFooter
	NeedHelp        string
	SupportPage     string
	NewTabNotice    string
}

// formPostAssetURL names the page's stylesheet and script by the fingerprints of the built-in static
// files, the ones the built-in page is written against.
var formPostAssetURL = render.NewAssetURLs(web.StaticFS())

// newFormPostPage is the form_post page's presentation for a request in ctx under settings, drawn in
// the brand brands reads as the layouts are drawn (render.RequestPageBrand): the brand of the client
// the response goes to, which ctx names, or the default. Its data-theme for a light or dark brand
// and none for an automatic one, the brand's stylesheet after main.css, and its logo, name and
// favicon as the layouts draw them, and its footer (render.FooterOf). A brand that cannot be read
// leaves the page automatic in main.css's colors, with no footer, and the response is still
// delivered.
func newFormPostPage(ctx context.Context, settings *record.Settings, brands render.PageBrandReader) (formPostPage, error) {
	stylesheet, err := formPostAssetURL("/static/main.css")
	if err != nil {
		return formPostPage{}, err
	}
	script, err := formPostAssetURL("/static/form-post.js")
	if err != nil {
		return formPostPage{}, err
	}
	brand := render.RequestPageBrand(ctx, brands)
	return formPostPage{
		Lang:            i18n.CatalogTag(ctx),
		Dir:             i18n.Direction(i18n.CatalogTag(ctx)),
		Theme:           brand.DataTheme,
		AppName:         settings.AppName,
		IsolatedAppName: i18n.Isolate(ctx, settings.AppName),
		Title:           i18n.T(ctx, "form_post.title"),
		Message:         i18n.T(ctx, "form_post.message"),
		Button:          i18n.T(ctx, "form_post.button"),
		Stylesheet:      stylesheet,
		BrandStylesheet: brand.Stylesheet,
		Logo:            brand.Logo,
		DarkLogo:        brand.DarkLogo,
		HideAppName:     brand.HideAppName,
		Favicon:         brand.Favicon,
		Script:          script,
		Footer:          render.FooterOf(ctx, brand),
		NeedHelp:        i18n.T(ctx, "common.footer.need_help"),
		SupportPage:     i18n.T(ctx, "common.footer.support_page"),
		NewTabNotice:    i18n.T(ctx, "common.link.opens_in_new_tab"),
	}, nil
}

// writeFormPost answers with form_post.html, a form posting params to redirectURI, which its script
// submits at once and its button submits without JavaScript. The page is how an authorization
// response is encoded on the wire, as the query string is for the query encoding, so it posts every
// parameter in params, iss among them, which discovery says every response carries (#576).
//
// The bind map holds redirectURI, page, and exactly the parameters in params, so a parameter the
// caller left out, an empty state above all, is absent rather than present and empty. {{.state}} and
// {{if .state}} cannot tell the two apart, but a template that enumerates the map can: range yields
// the key only when it is present, and len counts it. TestFormPostBindMapOmitsAnAbsentState pins it
// through both emitters (#146).
func writeFormPost(w http.ResponseWriter, formPost *parsedFormPost, page formPostPage, redirectURI string, params []responseParam) error {
	m := make(map[string]interface{}, 2+len(params))
	m["redirectURI"] = redirectURI
	m["page"] = page
	for _, param := range params {
		m[param.name] = param.value
	}

	t, err := formPost.template()
	if err != nil {
		return err
	}

	// Render into a buffer, not straight to w. Execute writes as it walks the template, so a
	// template that parses and then fails part way through would leave a partial body and an
	// implicit 200 already on the wire. Every caller answers an error from here with
	// pageRenderer.InternalServerError as its last resort, and a WriteHeader after the response is
	// committed changes nothing, so the client would be told 200 for a page that was never
	// finished: on the success path, a form carrying an authorization code with no submit to
	// deliver it. Buffering keeps the response uncommitted until there is a whole page to send
	// (#141, #146 decision 10).
	var rendered bytes.Buffer
	err = t.Execute(&rendered, m)
	if err != nil {
		return errs.Wrap(err, "unable to execute template")
	}

	// OAuth 2.0 Form Post Response Mode section 2: "Because the Authorization Response is intended to
	// be used only once, the Authorization Server MUST instruct the User Agent (and any
	// intermediaries) not to store or reuse the content of the response." The page holds the
	// client's state, and on the success path an authorization code, so a cached or reused copy is a
	// replayable response sitting in an intermediary. This pair is what the rest of this codebase
	// writes for a no-store response (#146), and what the two redirect writers write (#573).
	//
	// Set here rather than before Execute deliberately: a render that fails must leave the response
	// completely untouched, so that the caller's last-resort InternalServerError owns every header
	// as well as the status (#141).
	noStoreAuthorizationResponse(w)

	_, err = w.Write(rendered.Bytes())
	if err != nil {
		// The connection itself failed. Nothing can be recovered from here, including the
		// caller's 500, but the error is still worth reporting rather than swallowing.
		return errs.Wrap(err, "unable to write the form_post response")
	}
	return nil
}
