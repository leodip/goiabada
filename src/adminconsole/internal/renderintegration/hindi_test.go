package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hindiCounts are the counts a Hindi counted phrase is read at where none is drawn as a sentence of
// its own: 1 reads the one form, and 2 and 11 the other.
var hindiCounts = []int{1, 2, 11}

// A console page asked for in Hindi, through ui_locales or the browser, by Chrome's Hindi list, or
// listed after Marathi, Indian English or a language Goiabada does not ship, is drawn in Hindi
// using क्लाइंट for clients. Japanese listed before Hindi reads Japanese, Indian English listed
// before it reads English, and Hindi in Latin script reads English (#670, #1106).
func TestHindi_AdminPageUsesQueryOrHindiHeader(t *testing.T) {
	for _, tc := range []struct {
		target, accept, lang, create, empty string
	}{
		{"/admin/clients?ui_locales=hi", "en", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients?ui_locales=hi-IN", "en", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients", "hi-IN", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients", "hi-IN,hi;q=0.9,en-US;q=0.8,en;q=0.7", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients", "mr,hi;q=0.9", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients", "en-IN,hi;q=0.9", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients", "sv-SE,hi;q=0.9", "hi", "नया क्लाइंट", "अभी कोई क्लाइंट नहीं है।"},
		{"/admin/clients", "ja,hi;q=0.9", "ja", "新しいクライアント", "クライアントはまだありません。"},
		{"/admin/clients", "en-IN,en;q=0.9,hi;q=0.8", "en", "New client", "No clients yet."},
		{"/admin/clients", "hi-Latn", "en", "New client", "No clients yet."},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := handlertest.Request(http.MethodGet, tc.target,
				withFullAdminJWT(),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
			req.Header.Set("Accept-Language", tc.accept)
			req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
			w := httptest.NewRecorder()
			err := render.New(web.TemplateFS(), web.StaticFS()).RenderTemplate(w, req,
				"layouts/menu_layout.html", "admin_clients.html", map[string]interface{}{})
			require.NoError(t, err)
			assert.Contains(t, w.Body.String(), `<html lang="`+tc.lang+`"`)
			assert.Contains(t, w.Body.String(), `data-catalog-lang="`+tc.lang+`"`)
			assert.Contains(t, w.Body.String(), tc.create)
			assert.Contains(t, w.Body.String(), tc.empty)
		})
	}
}

// A client's deletion page in Hindi writes क्लाइंट with its postposition a word of its own
// ("इस क्लाइंट को"), and ends each sentence in the danda (#670 decision 3, #1106).
func TestHindi_AClientsDeletionUsesDevanagariClient(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_clients_delete.html", map[string]interface{}{
		"client":    map[string]interface{}{"ClientIdentifier": "shop", "IsSystemLevelClient": false},
		"callerCan": api.ClientCallerCanResponse{Change: true},
	}, "hi", true)
	assert.Contains(t, out, `<p class="page-lead">इस क्लाइंट को मिटाने से इससे जुड़ी हर चीज़ भी मिट जाएगी, जिसमें उपयोगकर्ताओं की इसे दी गई सहमतियां और इसे दी गई अनुमतियां शामिल हैं। इससे लॉग इन करने वाली हर चीज़ काम करना बंद कर देगी।</p>`)
	assert.NotContains(t, out, "इस client को")
}

// A refusal on a console form in Hindi is drawn on its form, its sentences ending in the danda.
func TestHindi_ConsoleRefusalIsRenderedOnItsForm(t *testing.T) {
	req := handlertest.Request(http.MethodPost, "/admin/resources/7/delete",
		handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithLocale("hi-IN"),
		handlertest.WithForm(url.Values{"resourceIdentifier": {"shipping"}}))
	w := httptest.NewRecorder()
	adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), resourceToDelete{}, "https://console.example.test").ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `lang="hi"`)
	assert.Contains(t, html.UnescapeString(w.Body.String()), "यह इस संसाधन का आइडेंटिफ़ायर नहीं है। इसे ऊपर दिखाए अनुसार टाइप करें।")
	assert.Contains(t, w.Body.String(), `aria-invalid="true"`)
}

// The account's sessions page in Hindi: each instant day/month/year on a 12-hour clock with am or
// pm in lower case, and how long ago it was, the unit in the form that stands before पहले, at 1, 2
// and 11 (#670 decisions 7 and 8).
func TestHindi_TheSessionsPageDrawsDatesAndRelativeTimes(t *testing.T) {
	// Each offset sits half a unit clear of its boundary, so no phrase changes while the case runs.
	now := time.Now().UTC()
	var sessions []render.SessionInfo
	var cells []string
	for i, tc := range []struct {
		count         int
		started, last string
	}{
		{1, "1 दिन पहले", "1 मिनट पहले"},
		{2, "2 दिन पहले", "2 मिनट पहले"},
		{11, "11 दिन पहले", "11 मिनट पहले"},
	} {
		started := now.Add(-time.Duration(tc.count)*24*time.Hour - 12*time.Hour)
		last := now.Add(-time.Duration(tc.count)*time.Minute - 30*time.Second)
		sessions = append(sessions, render.SessionInfo{UserSessionID: int64(i + 1), Started: &started, LastAccessed: &last})
		cells = append(cells,
			`"><bdi dir="ltr">`+started.Format("02/01/2006 3:04 pm")+`</bdi><span class="cell-secondary cell-since">`+tc.started+`</span></td>`,
			`"><bdi dir="ltr">`+last.Format("02/01/2006 3:04 pm")+`</bdi><span class="cell-secondary cell-since">`+tc.last+`</span></td>`)
	}

	out := renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{"sessions": sessions}, "hi", true)

	for _, cell := range cells {
		assert.Contains(t, out, cell)
	}
}

// The account's two-factor page in Hindi says how many recovery codes are unused, at 1, 2 and 10,
// and that none are in a sentence of its own.
func TestHindi_TheRecoveryCodesSectionCountsTheUnusedCodes(t *testing.T) {
	for _, tc := range []struct {
		remaining int
		want      string
	}{
		{1, "आपके 10 रिकवरी कोड में से 1 का उपयोग नहीं हुआ है।"},
		{2, "आपके 10 रिकवरी कोड में से 2 का उपयोग नहीं हुआ है।"},
		{10, "आपके 10 रिकवरी कोड में से 10 का उपयोग नहीं हुआ है।"},
		{0, "आपके पास कोई बिना उपयोग किया रिकवरी कोड नहीं बचा है। नए कोड लें, ताकि ऑथेंटिकेटर खो जाने पर भी लॉग इन किया जा सके।"},
	} {
		t.Run(strconv.Itoa(tc.remaining), func(t *testing.T) {
			out := renderMenuPageIn(t, "/account_otp.html", map[string]interface{}{
				"otpEnabled":             true,
				"recoveryCodesRemaining": tc.remaining,
			}, "hi", true)
			assert.Contains(t, out, tc.want)
		})
	}
}

// hindiBrands is the auth server's brands as the brand list and a brand's deletion read them: a
// brand per count, failing that many contrast pairs and drawn for that many clients, and the
// default brand.
type hindiBrands struct{}

func (hindiBrands) GetAllBrands(context.Context, string) ([]api.BrandResponse, error) {
	brands := []api.BrandResponse{{ID: 100, Name: "मानक", Appearance: "auto", Theme: "blueberry", IsDefault: true}}
	for _, count := range hindiCounts {
		brand, _ := hindiBrands{}.GetBrandByID(context.Background(), "", int64(count))
		brands = append(brands, *brand)
	}
	return brands, nil
}

func (hindiBrands) GetBrandByID(_ context.Context, _ string, brandID int64) (*api.BrandResponse, error) {
	warnings := make([]api.BrandContrastWarning, brandID)
	for i := range warnings {
		warnings[i] = api.BrandContrastWarning{Mode: "light", Foreground: "text", Background: "surface", Ratio: 3, Minimum: 4.5}
	}
	return &api.BrandResponse{ID: brandID, Name: "ब्रांड " + strconv.FormatInt(brandID, 10), Appearance: "light",
		Theme: "plum", ClientCount: int(brandID), ContrastWarnings: warnings}, nil
}

func (hindiBrands) DeleteBrand(context.Context, string, int64) error { return nil }

// The brand list in Hindi marks each brand with how many of its pairs are below the contrast
// minimum: जोड़ी for one, जोड़ियां for 2 and 11.
func TestHindi_TheBrandListCountsTheFailingPairs(t *testing.T) {
	req := handlertest.Request(http.MethodGet, "/admin/settings/branding", handlertest.WithAccessToken(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("hi-IN"))
	w := httptest.NewRecorder()
	adminsettingshandlers.HandleBrandingGet(render.New(web.TemplateFS(), web.StaticFS()), hindiBrands{}).ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	out := w.Body.String()
	assert.Contains(t, out, `lang="hi"`)
	for _, want := range []string{
		"1 जोड़ी न्यूनतम कंट्रास्ट से कम",
		"2 जोड़ियां न्यूनतम कंट्रास्ट से कम",
		"11 जोड़ियां न्यूनतम कंट्रास्ट से कम",
	} {
		assert.Contains(t, out, `<span class="tag tag-caution ms-1">`+want+`</span>`)
	}
}

// A brand's deletion in Hindi says how many clients use it, क्लाइंट uninflected and only its verb
// and pronoun changing between the two forms, and that the default brand, named, takes their place,
// its postposition joined to the name with no comma between (#670 decision 5, #1106).
func TestHindi_ABrandsDeletionCountsItsClients(t *testing.T) {
	for _, tc := range []struct {
		count int
		want  string
	}{
		{1, "ब्रांड मिटा दिया जाएगा। 1 क्लाइंट इसका उपयोग करता है। उसे डिफ़ॉल्ट ब्रांड मानक पर ले जाया जाएगा।"},
		{2, "ब्रांड मिटा दिया जाएगा। 2 क्लाइंट इसका उपयोग करते हैं। उन्हें डिफ़ॉल्ट ब्रांड मानक पर ले जाया जाएगा।"},
		{11, "ब्रांड मिटा दिया जाएगा। 11 क्लाइंट इसका उपयोग करते हैं। उन्हें डिफ़ॉल्ट ब्रांड मानक पर ले जाया जाएगा।"},
	} {
		t.Run(strconv.Itoa(tc.count), func(t *testing.T) {
			id := strconv.Itoa(tc.count)
			req := handlertest.Request(http.MethodGet, "/admin/settings/branding/"+id+"/delete", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", id),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("hi-IN"))
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandDeleteGet(render.New(web.TemplateFS(), web.StaticFS()), hindiBrands{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">`+tc.want+`</p>`)
			assert.NotContains(t, out, ", पर", "no comma stands before a postposition")
		})
	}
}

// A custom brand's editor in Hindi, drawn again after a save, says how many clients use the brand,
// how many of its pairs are below their minimum, and in the saved notice how many pairs fail: the
// one form at 1, the other at 2 and 11.
func TestHindi_ABrandsEditorCountsItsClientsAndFailingPairs(t *testing.T) {
	for _, tc := range []struct {
		count                          int
		clients, warnings, savedNotice string
	}{
		{1, "1 क्लाइंट इस ब्रांड का उपयोग करता है।",
			"1 जोड़ी अपने न्यूनतम से कम है। इस जोड़ी के रंगों में बना टेक्स्ट और सीमाएं WCAG 2.2 लेवल AA कंट्रास्ट को पूरा नहीं करतीं।",
			"इसके रंगों की 1 जोड़ी अपने न्यूनतम कंट्रास्ट से कम है।"},
		{2, "2 क्लाइंट इस ब्रांड का उपयोग करते हैं।",
			"2 जोड़ियां अपने न्यूनतम से कम हैं। इन जोड़ियों के रंगों में बना टेक्स्ट और सीमाएं WCAG 2.2 लेवल AA कंट्रास्ट को पूरा नहीं करतीं।",
			"इसके रंगों की 2 जोड़ियां अपने न्यूनतम कंट्रास्ट से कम हैं।"},
		{11, "11 क्लाइंट इस ब्रांड का उपयोग करते हैं।",
			"11 जोड़ियां अपने न्यूनतम से कम हैं। इन जोड़ियों के रंगों में बना टेक्स्ट और सीमाएं WCAG 2.2 लेवल AA कंट्रास्ट को पूरा नहीं करतीं।",
			"इसके रंगों की 11 जोड़ियां अपने न्यूनतम कंट्रास्ट से कम हैं।"},
	} {
		t.Run(strconv.Itoa(tc.count), func(t *testing.T) {
			id := strconv.Itoa(tc.count)
			path := "/admin/settings/branding/" + id + "/edit"
			store := newRenderSessionStore(t)
			// The save's redirect leaves the saved flash for the brand's page, as HandleBrandPost does.
			saving := handlertest.Request(http.MethodPost, path)
			sess, err := store.Get(saving, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			sess.SetFlash(path, "savedSuccessfully", "true")
			saved := httptest.NewRecorder()
			require.NoError(t, store.Save(saving, saved, sess))

			req := handlertest.Request(http.MethodGet, path, handlertest.WithAccessToken(), handlertest.WithPathValue("brandId", id),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("hi-IN"))
			for _, cookie := range saved.Result().Cookies() {
				req.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandGet(render.New(web.TemplateFS(), web.StaticFS()), store, russianCustomBrand{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">किसी क्लाइंट के पेज इसमें दिखाने के लिए, उस क्लाइंट के सेटिंग टैब पर इसे चुनें। `+tc.clients+`</p>`)
			assert.Contains(t, out, `id="paletteWarningsCount" role="status">`+tc.warnings+`</p>`)
			assert.Regexp(t, `<p>ब्रांड सेव किया गया।\s*`+tc.savedNotice+`\s*`+
				`<a class="text-link" href="#palette-warnings">जोड़ियां देखें</a></p>`, out)
		})
	}
}

// The home page's cards are titled in Hindi, administration as एडमिनिस्ट्रेशन and the account as
// आपका खाता.
func TestHindi_TheHomePageCards(t *testing.T) {
	out := renderPage(t, "/layouts/no_menu_layout.html", "/index.html", map[string]interface{}{
		"AuthServerBaseURL": "https://auth.example",
		"AccountLink":       "/account/profile",
		"AdminLink":         "/admin/clients",
	}, nil, "hi", true)
	assert.Contains(t, out, `<span class="link-row-title">एडमिनिस्ट्रेशन</span>`)
	assert.Contains(t, out, `<span class="link-row-title">आपका खाता</span>`)
}
