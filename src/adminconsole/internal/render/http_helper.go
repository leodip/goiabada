package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"text/template/parse"

	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/personname"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/stylingcontract"
)

// This renderer is one of two. The auth server has its own copy in
// authserver/internal/render, and about 210 of the lines below are the same in both.
//
// The duplication is deliberate and is what owning a renderer costs. The single copy this
// replaced lived in core and hid two things only one binary ever reached: the loggedInUser and
// admin-menu page data, which the auth server never binds, and a template FuncMap of which this
// application calls all twenty-one entries where the auth server calls four. Passing either in as
// a parameter would have left one shared package behaving differently for its two callers, which
// is the shape #385
// exists to remove. Drift between the two copies is the accepted price; a change worth making in
// one is worth reading the other for (#385).

// SignedInName labels the signed-in user on the home page and in the menu,
// following the active sign-in identifier policy (email, preferred_username,
// or subject).
func SignedInName(ctx context.Context, token *oauth.JWTToken) string {
	if token == nil {
		return ""
	}
	return IdentifierPolicy(ctx).Label(
		token.StringClaim("email"),
		token.StringClaim("preferred_username"),
		token.StringClaim("sub"),
	)
}

// ReleaseChecker reports a newer Goiabada release available to the running console, if one is known.
type ReleaseChecker interface {
	AvailableRelease() (string, bool)
	RunningVersion() string
}

// Renderer renders pages from the template file system it was built over, and writes JSON.
type Renderer struct {
	templateFS     fs.FS
	sets           *templateSets
	assets         *assetFingerprints
	releaseChecker ReleaseChecker
	pageAccess     *PageAccess
}

// New returns a Renderer over templateFS, which holds the layouts and pages, and staticFS, the
// static files the server serves under /static/, which the pages name through the asset template
// function.
func New(templateFS fs.FS, staticFS fs.FS) *Renderer {
	return &Renderer{templateFS: templateFS, sets: newTemplateSets(), assets: newAssetFingerprints(staticFS)}
}

// WithReleaseChecker returns a copy of h that binds a newer-release notice on admin pages from
// checker. Passing nil returns a copy with no release check attached.
func (h *Renderer) WithReleaseChecker(checker ReleaseChecker) *Renderer {
	copyRenderer := *h
	copyRenderer.releaseChecker = checker
	return &copyRenderer
}

// WithPageAccess returns a copy of h that computes canOpenAdmin and adminMenu from access.
// Passing nil returns a copy with no page access attached, which fails closed.
func (h *Renderer) WithPageAccess(access *PageAccess) *Renderer {
	copyRenderer := *h
	copyRenderer.pageAccess = access
	return &copyRenderer
}

// InternalServerError logs err once, with a stack and the request id the page shows, and renders
// the 500 page.
//
// errs.WithStack is applied here rather than at the 876 call sites, which is what lets every one of
// them pass err bare: it is the identity on anything this tree constructed, so the only value it
// changes is a bare error from the standard library or a dependency, which would otherwise log with
// no frames at all. The attributes are structured, and the stack rides inside the error attribute
// because slog's default handler formats an error value with %+v (#279 decisions 9 and 10).
func (h *Renderer) InternalServerError(w http.ResponseWriter, r *http.Request, err error) {
	requestID := requestid.FromContext(r.Context())
	// No request_id attribute: the installed handler reads it off the context this call passes
	// it, so naming it here would write it twice (#320 decision 2). requestID is still read,
	// because the page below shows it to whoever hit the error.
	slog.ErrorContext(r.Context(), "internal server error", "error", errs.WithStack(err))

	// The status travels in the bind map rather than through an early WriteHeader. Committing it
	// first freezes the header map, so every header RenderTemplate sets afterwards is silently
	// dropped: this page has been shipping without the Content-Type the helper writes, and would
	// ship without the cache directives too. RenderTemplate writes the status from _httpStatus, and
	// the http.Error fallback below still writes 500 when the render fails, so the answer is 500
	// either way. It also makes this last-resort path obey the rule the form_post emitters state,
	// that a failed render leaves the response untouched for whoever renders the error (#247).
	err = h.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/error.html", map[string]interface{}{
		"requestId":   requestID,
		"_httpStatus": http.StatusInternalServerError,
	})
	if err != nil {
		// The last resort writes fixed catalog text and never the render error, which named
		// template files and internal state to whoever hit the page. The request id is the one
		// variable, and it is client-chosen: requestid.Middleware adopts an inbound X-Request-Id
		// verbatim, so it is escaped and clipped before it is echoed (#159, #414, #425).
		slog.ErrorContext(r.Context(), "unable to render the error page", "error", err)
		http.Error(w, i18n.JoinSentences(r.Context(),
			i18n.T(r.Context(), "adminconsole.error.body"),
			i18n.T(r.Context(), "adminconsole.error.request_id_label"),
			logging.FieldForLog(requestID)),
			http.StatusInternalServerError)
	}
}

// NotFound renders the 404 page, and logs nothing.
//
// The silence is the point. A URL whose id does not parse, whose id is absent, or that names an
// entity the API says is gone is a fact about the request, not a fault an operator has to
// investigate: answering it with the 500 page spent a stack, a log record and a request id on a
// stale bookmark, and told the administrator that the server had broken. RFC 9110 section 15.5.5:
// 404 "indicates that the origin server did not find a current representation for the target
// resource or is not willing to disclose that one exists" (#279).
//
// A render failure is a real server fault and falls through to InternalServerError, which owns
// every header as well as the status: RenderTemplate buffers the page before it touches the
// response, so nothing has been written when it returns an error.
func (h *Renderer) NotFound(w http.ResponseWriter, r *http.Request) {
	err := h.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/not_found.html", map[string]interface{}{
		"_httpStatus": http.StatusNotFound,
	})
	if err != nil {
		h.InternalServerError(w, r, err)
	}
}

// MethodNotAllowed renders the 405 page with the router's Allow header, and logs nothing (#1153
// decision 3).
//
// Like NotFound, it buffers the rendered page before touching the response headers or status: a
// render failure falls through to InternalServerError without leaving a stale Allow header on the
// 500 response. On success it sends Content-Type, Cache-Control: no-store, Pragma: no-cache (RFC
// 9110 section 15.5.6 and RFC 9111 sections 4.2.2 and 5.2.2.5) and Allow before committing 405.
func (h *Renderer) MethodNotAllowed(w http.ResponseWriter, r *http.Request, allow string) {
	buf, err := h.renderToBuffer(r, "/layouts/no_menu_layout.html", "/method_not_allowed.html", nil)
	if err != nil {
		h.InternalServerError(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if allow != "" {
		w.Header().Set("Allow", allow)
	}
	w.WriteHeader(http.StatusMethodNotAllowed)

	_, _ = buf.WriteTo(w)
}

func (h *Renderer) RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
	data map[string]interface{}) error {

	buf, err := h.renderToBuffer(r, layoutName, templateName, data)
	if err != nil {
		return err
	}

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")

	// Every page built from a template is dynamic, per-user UI, and several of them carry a
	// credential: the password form, the OTP prompt, the enrolment page that shows the TOTP seed,
	// and the consent screen. RFC 6749 section 5.1 makes both header fields a MUST for any response
	// containing tokens, credentials, or other sensitive information, unqualified as to endpoint,
	// and RFC 9111 section 4.2.2 says an origin server that wants to prevent caching has to say so
	// explicitly: a 200 with no directives is heuristically cacheable and a cache may store it.
	// Writing the pair here rather than in a middleware covers every render site in both modules by
	// construction, and structurally cannot reach static assets, images, JWKS or discovery, which
	// must stay cacheable.
	//
	// The position matters as much as the values. It is after renderToBuffer has returned
	// successfully, so a render that fails leaves the response completely untouched and the
	// caller's InternalServerError still owns every header as well as the status (#247).
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if data != nil && data["_httpStatus"] != nil {
		httpStatus, ok := data["_httpStatus"].(int)
		if !ok {
			return errs.New("unable to cast _httpStatus to int")
		}
		w.WriteHeader(httpStatus)
	}

	_, err = buf.WriteTo(w)
	if err != nil {
		return errs.New("unable to write to response writer")
	}
	return nil
}

// renderToBuffer renders a page without touching the response, which is what lets RenderTemplate
// leave a failed render's response untouched. It is unexported because a page is the only thing
// this binary renders: the auth server's twin exports its own for email bodies, and the console
// sends no email (#440).
func (h *Renderer) renderToBuffer(r *http.Request, layoutName string, templateName string,
	data map[string]interface{}) (*bytes.Buffer, error) {

	// Every application route is mounted under the settings-cache middleware, so a render without
	// settings is a wiring defect. It is refused rather than rendered under an invented blank app
	// name and theme, and when the refused page is the error page itself, InternalServerError ends
	// in its plain-text last resort (#440 decision 3).
	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		return nil, reqctx.ErrNoSettings
	}
	// The layout's values are written into the caller's map rather than a copy, and
	// TestRenderTemplate_Binds reads canOpenAdmin and adminMenu back out of it; when a caller
	// supplies no bind map (such as MethodNotAllowed), allocate one here rather than panicking on
	// the first write below. The auth server's twin carries the same guard (#435).
	if data == nil {
		data = map[string]interface{}{}
	}
	data["appName"] = settings.AppName
	data["urlPath"] = r.URL.Path
	policy := IdentifierPolicy(r.Context())
	data["identity"] = policy
	data["smtpEnabled"] = settings.SMTPEnabled
	// The user menu lists Delete account only while users may delete their own account (#783
	// decision 6), and unauthorized.html uses accountHubEnabled to decide whether Home is useful.
	data["accountDeletionEnabled"] = settings.AccountDeletionEnabled
	data["accountHubEnabled"] = settings.AccountHubEnabled
	data["goiabadaVersion"] = buildinfo.Version + " (" + buildinfo.BuildDate + ")"
	// Inject the request context so templates can call {{ T $.ctx "..." }}
	// and every other locale-reading template function. This is this
	// application's one injection point; the auth server's renderer has its
	// own, and the two are deliberately separate (#385).
	data["ctx"] = r.Context()

	if jwtInfo, ok := reqctx.JWTInfoFrom(r.Context()); ok {
		held := jwtInfo.Abilities()
		verifyCredentials, _ := data["verifyCredentials"].(bool)
		if layoutName == "/layouts/menu_layout.html" && verificationHint(r, reqctx.AdminVerificationFrom(r.Context()), jwtInfo.IDToken, held, verifyCredentials) {
			verifyClientSecret, _ := data["verifyClientSecret"].(bool)
			data["verificationReason"] = verificationNotice(jwtInfo.IDToken, verifyClientSecret)
		}
		if jwtInfo.IDToken != nil && jwtInfo.IDToken.Claims["sub"] != nil {
			data["verifiedFactor"] = jwtInfo.IDToken.HasAuthMethod("otp") || jwtInfo.IDToken.HasAuthMethod("recovery_code")
			// Extract user info from ID token claims instead of database lookup
			// The ID token contains: sub, name, email, email_verified, etc.
			claims := jwtInfo.IDToken.Claims
			loggedInUser := make(map[string]interface{})

			// Map claims to match User model field names (capitalized for template access)
			if sub, ok := claims["sub"].(string); ok {
				loggedInUser["Subject"] = sub
			}
			if email, ok := claims["email"].(string); ok {
				loggedInUser["Email"] = email
			}
			if emailVerified, ok := claims["email_verified"].(bool); ok {
				loggedInUser["EmailVerified"] = emailVerified
			}
			if givenName, ok := claims["given_name"].(string); ok {
				loggedInUser["GivenName"] = givenName
			}
			if middleName, ok := claims["middle_name"].(string); ok {
				loggedInUser["MiddleName"] = middleName
			}
			if familyName, ok := claims["family_name"].(string); ok {
				loggedInUser["FamilyName"] = familyName
			}
			username, _ := claims["preferred_username"].(string)
			email, _ := claims["email"].(string)
			sub, _ := claims["sub"].(string)
			loggedInUser["Username"] = username
			loggedInUser["Identifier"] = policy.Label(email, username, sub)
			loggedInUser["MenuName"] = SignedInName(r.Context(), jwtInfo.IDToken)

			// The menu label, written from the ID token's three name claims by core/personname, as
			// every other name the console shows is, an absent claim reading as empty. An empty name
			// has no email fallback here: the template shows the email on its own line (#440, #662).
			givenName, _ := claims["given_name"].(string)
			middleName, _ := claims["middle_name"].(string)
			familyName, _ := claims["family_name"].(string)
			loggedInUser["GetFullName"] = personname.FullName(givenName, middleName, familyName)

			data["loggedInUser"] = loggedInUser
		}
		// The grant the token response records, not the access token, which the console carries
		// without decoding (#427). canOpenAdmin and adminMenu follow the route declarations in
		// pageAccess rather than a single hardcoded scope.
		data["canOpenAdmin"] = h.pageAccess.CanOpenAdmin(held)
		data["adminMenu"] = h.pageAccess.MenuFor(held)
	} else {
		data["canOpenAdmin"] = false
		data["adminMenu"] = AdminMenu{}
	}

	set, err := h.pageSet(layoutName, templateName)
	if err != nil {
		return nil, err
	}

	// A page is drawn in the brand the auth server publishes, the console's own client's or the
	// default (#812 decision 7): the layouts write brandDataTheme on the html element and link
	// brandStylesheet after main.css, as the auth server's own layouts do (#810 decision 3). An admin
	// page, one drawn with the admin menu, links the brand's colors-only stylesheet and keeps
	// Goiabada's icons; every other page links the full one and brandFavicon in their place (#813
	// decisions 4 and 9). Both draw brandLogo and brandDarkLogo beside the app name, or in its place
	// while brandHideAppName (#813 decision 5). The URLs are the auth server's, linked as given. Given
	// no brand, as by an auth server older than brands, a page is drawn automatic in main.css's colors.
	adminPage := set.adminPage
	safeMode := reqctx.SafeModeFrom(r.Context())
	brand := pageBrand(settings.Brand, adminPage, safeMode)
	data["brandDataTheme"] = brand.DataTheme
	data["brandStylesheet"] = brand.Stylesheet
	data["brandLogo"] = brand.Logo
	data["brandDarkLogo"] = brand.DarkLogo
	data["brandHideAppName"] = brand.HideAppName
	data["brandFavicon"] = brand.Favicon
	// Every end-user page draws brandFooter, the brand's footer links and support contact: a card
	// page under its card and an Account page after its content. It is bound only for a brand with
	// either, and never for an admin page, which draws no footer (#814 decisions 6 and 7).
	if !adminPage {
		if footer := footerOf(r.Context(), settings.Brand); footer != nil {
			data["brandFooter"] = footer
		}
	}
	// An admin page says safe mode is on, and how to leave it, so the brand editor's stored palette
	// and the page around it do not disagree without a word: by the auth server's switch, which only
	// unsetting it ends, or by the console session, which signing out ends (#816 decision 2).
	if notice := safeModeNotice(settings.Brand, adminPage, safeMode); notice != "" {
		data["safeModeNotice"] = notice
	}
	// An admin page shows a caution notice when the background release check knows of a newer
	// stable release (#1050 decision 4). End-user and Account pages never bind or draw it.
	if notice := h.adminReleaseNotice(adminPage); notice != nil {
		data["releaseNotice"] = notice
	}
	// After a step-up sign-in brings the browser back to a canonical GET page with
	// ?signed_in_again=1, draw the shared retry guidance banner unless the page binds its own
	// specific notice (as Your data does with signedInAgain) (#1171 decision 5).
	if r.Method == http.MethodGet && IsSignedInAgain(r) && data["signedInAgain"] == nil {
		data["stepUpSignedInAgain"] = true
	}
	// Both layouts write dataPage on <body>, the value an end-user page names in its data-page
	// template, so custom CSS can aim a rule at one page or keep it off the console's (#816
	// decisions 6 and 7). An admin page names none and carries no data-page.
	if set.page != "" {
		data["dataPage"] = set.page
	}

	var buf bytes.Buffer
	err = set.templ.Execute(&buf, data)
	if err != nil {
		return nil, errs.Wrap(err, "unable to execute template")
	}
	return &buf, nil
}

func (h *Renderer) JSONError(w http.ResponseWriter, r *http.Request, err error) {
	// RFC 6749 Section 5.2: Error responses must use application/json
	w.Header().Set("Content-Type", "application/json")

	// RFC 6749 Section 5.1: Cache-Control and Pragma headers MUST be included
	// in any response containing tokens, credentials, or other sensitive information.
	// Error responses may contain sensitive information about client state.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	requestID := requestid.FromContext(r.Context())

	var errorStr, errorDescriptionStr string

	// errors.As rather than a bare assertion, so an *ErrorDetail still decides the status after
	// anything on the way up has wrapped it. The assertion this replaces was correct only while the
	// unwritten rule "never wrap a wire error" held, and a wrap turned a validator's 400 into a 500
	// with the sentence in the log instead of on the wire (#279 decision 6).
	var errorDetail *oauth.ErrorDetail
	if errors.As(err, &errorDetail) {
		// error detail
		statusCode := errorDetail.HTTPStatus()
		if statusCode == 0 {
			statusCode = http.StatusInternalServerError
		}

		w.WriteHeader(statusCode)
		errorStr = errorDetail.Code()
		errorDescriptionStr = errorDetail.Description()
		// A detail answered 500 is a server fault whichever branch of this writer produced it, and
		// whether its status was chosen or defaulted from none above. It therefore owes the same
		// single record and the same request id as the generic branch below, or it is a 500 nobody
		// can find a log line for. A chosen 4xx stays silent, because that is the whole of answering
		// a client's mistake as a client's mistake. An explicit 500 was silent on the strength of the
		// auth server's token endpoint logging it first, a builder this binary has not reached since
		// #385 and which #435 deleted; the auth server's twin records it here too (#279 decisions 9
		// and 12, #435).
		if statusCode == http.StatusInternalServerError {
			slog.ErrorContext(r.Context(), "internal server error", "error", errs.WithStack(err))
			errorDescriptionStr = fmt.Sprintf("%s Request ID: %v", errorDescriptionStr, requestID)
		}
	} else {
		// any other error
		w.WriteHeader(http.StatusInternalServerError)
		slog.ErrorContext(r.Context(), "internal server error", "error", errs.WithStack(err))
		errorStr = "server_error"
		errorDescriptionStr = fmt.Sprintf("An unexpected server error has occurred. For additional information, refer to the server logs. Request ID: %v", requestID)
	}

	values := map[string]string{
		"error":             errorStr,
		"error_description": errorDescriptionStr,
	}
	err = json.NewEncoder(w).Encode(values)
	if err != nil {
		h.InternalServerError(w, r, err)
	}
}

func (h *Renderer) EncodeJSON(w http.ResponseWriter, r *http.Request, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	err := json.NewEncoder(w).Encode(data)
	if err != nil {
		h.JSONError(w, r, err)
	}
}

// PageBrand is what a console page takes from the published brand. DataTheme is the data-theme its
// html element carries, light or dark, or empty for automatic and for an appearance the console does
// not know. Stylesheet is the URL it links the brand's stylesheet by, or empty for none. Logo and
// DarkLogo are the URLs of the logo it draws beside the app name, empty for none; DarkLogo is empty
// too while there is no Logo. HideAppName is whether the logo stands in for the name's text, which it
// does only beside a logo, so the name never disappears with nothing in its place. Favicon is the URL
// of the icon it links in place of Goiabada's, empty for Goiabada's own.
type PageBrand struct {
	DataTheme   string
	Stylesheet  string
	Logo        string
	DarkLogo    string
	HideAppName bool
	Favicon     string
}

// pageBrand is what a page takes from brand. An admin page takes the brand's colors and logo and
// nothing else: the colors-only stylesheet, and Goiabada's icons (#813 decision 9). A page whose
// console session is in safe mode links the safe twin of that stylesheet, or none when the auth
// server publishes no safe links, as an older one does; the rest of the brand stays (#816 decisions
// 1 and 2).
func pageBrand(brand *api.PublicBrandResponse, adminPage, safeMode bool) PageBrand {
	if brand == nil {
		return PageBrand{}
	}
	var page PageBrand
	if brand.Appearance == "light" || brand.Appearance == "dark" {
		page.DataTheme = brand.Appearance
	}
	switch {
	case adminPage && safeMode:
		page.Stylesheet = brand.SafeColorsStylesheetURL
	case adminPage:
		page.Stylesheet = brand.ColorsStylesheetURL
	case safeMode:
		page.Stylesheet = brand.SafeStylesheetURL
	default:
		page.Stylesheet = brand.StylesheetURL
	}
	if !adminPage {
		page.Favicon = brand.FaviconURL
	}
	if brand.LogoURL != "" {
		page.Logo = brand.LogoURL
		page.DarkLogo = brand.DarkLogoURL
		page.HideAppName = brand.HideAppName
	}
	return page
}

// safeModeNotice is the catalog key of the notice an admin page draws while safe mode is on, empty
// for none. The switch's wins, since signing out does not end it.
func safeModeNotice(brand *api.PublicBrandResponse, adminPage, safeMode bool) string {
	switch {
	case !adminPage:
		return ""
	case brand != nil && brand.SafeMode:
		return "adminconsole.layout.safe_mode_switch"
	case safeMode:
		return "adminconsole.layout.safe_mode_session"
	}
	return ""
}

const (
	releaseNotesURLPrefix = "https://github.com/leodip/goiabada/releases/tag/v"
	upgradeGuideURL       = "https://goiabada.dev/deploy/upgrade-goiabada/"
)

// releaseNotice is the newer-release data bound for admin pages while the running console knows
// of a newer stable release (#1050 decision 4). Both URLs are built by the console from the
// validated version rather than taken from any remote response.
type releaseNotice struct {
	Latest          string
	Current         string
	ReleaseNotesURL string
	UpgradeGuideURL string
}

// adminReleaseNotice returns the release notice for an admin page when the checker knows of a
// newer stable release, or nil otherwise.
func (h *Renderer) adminReleaseNotice(adminPage bool) *releaseNotice {
	if !adminPage || h.releaseChecker == nil {
		return nil
	}
	latest, ok := h.releaseChecker.AvailableRelease()
	if !ok || latest == "" {
		return nil
	}
	current := h.releaseChecker.RunningVersion()
	if current == "" {
		return nil
	}
	return &releaseNotice{
		Latest:          latest,
		Current:         current,
		ReleaseNotesURL: releaseNotesURLPrefix + latest,
		UpgradeGuideURL: upgradeGuideURL,
	}
}

// pageSet is the template set a page is drawn from, its layout, its template and every shared
// partial, parsed the first time the page is drawn and kept.
func (h *Renderer) pageSet(layoutName string, templateName string) (*templateSet, error) {
	name := filepath.Base(layoutName)
	templateName = strings.TrimPrefix(templateName, "/")
	layoutName = strings.TrimPrefix(layoutName, "/")

	return h.sets.get(layoutName+"\x00"+templateName, func() (*templateSet, error) {
		templateFiles := []string{
			layoutName,
			templateName,
		}

		files, err := fs.ReadDir(h.templateFS, "partials")
		if err == nil && len(files) > 0 {
			// Partials directory exists and has files, so include them
			for _, file := range files {
				templateFiles = append(templateFiles, "partials/"+file.Name())
			}
		}

		templ, err := template.New(name).Funcs(templateFuncMap).Funcs(template.FuncMap{"asset": h.assets.url}).ParseFS(h.templateFS, templateFiles...)
		if err != nil {
			return nil, errs.Wrap(err, "unable to render template")
		}
		return &templateSet{templ: templ, page: stylingcontract.PageName(templ), adminPage: drawsAdminMenu(templ)}, nil
	})
}

// drawsAdminMenu is whether a page is an admin page: one whose menu is the admin menu. The menu
// layout draws whichever menu the page's "menu" template calls, and a page with no menu is drawn on
// a card, which is never an admin page (#813 decision 9).
func drawsAdminMenu(templ *template.Template) bool {
	menu := templ.Lookup("menu")
	if menu == nil || menu.Tree == nil {
		return false
	}
	return callsTemplate(menu.Tree.Root, "admin_menu")
}

// callsTemplate is whether node, or anything under it, calls the template named.
func callsTemplate(node parse.Node, name string) bool {
	switch n := node.(type) {
	case *parse.TemplateNode:
		return n.Name == name
	case *parse.ListNode:
		if n == nil {
			return false
		}
		for _, child := range n.Nodes {
			if callsTemplate(child, name) {
				return true
			}
		}
	case *parse.IfNode:
		return callsTemplate(n.List, name) || callsTemplate(n.ElseList, name)
	case *parse.WithNode:
		return callsTemplate(n.List, name) || callsTemplate(n.ElseList, name)
	case *parse.RangeNode:
		return callsTemplate(n.List, name) || callsTemplate(n.ElseList, name)
	}
	return false
}
