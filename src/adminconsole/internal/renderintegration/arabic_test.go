package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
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

// The isolate characters a right-to-left page wraps a sentence's values in, by code point.
const (
	arabicFSI = "\u2068" // FIRST STRONG ISOLATE
	arabicLRI = "\u2066" // LEFT-TO-RIGHT ISOLATE
	arabicPDI = "\u2069" // POP DIRECTIONAL ISOLATE
)

// arabicNoBreak writes s with each space a no-break space, as the Arabic catalog writes a relative
// time.
func arabicNoBreak(s string) string { return strings.ReplaceAll(s, " ", " ") }

// arabicCount is a count a brand of the console's stand-in API is drawn for, with the form of its
// count's plural category in Arabic: zero is drawn by no brand, since a brand with no failing pair
// is not marked.
type arabicCount struct {
	count    int
	category string
}

// arabicCounts are the counts an Arabic counted phrase is read at on a page: 1 and 2, which say
// their count in words, few at 3 and 103, many at 11, and other at 100, 101 and 102 (#667 decision
// 7).
var arabicCounts = []arabicCount{
	{1, "one"}, {2, "two"}, {3, "few"}, {11, "many"}, {100, "other"}, {101, "other"}, {102, "other"}, {103, "few"},
}

// A console page asked for in Arabic, through ui_locales or the browser, by a regional tag, by
// Chrome's Arabic lists, or listed after Persian, Emirati English or a language Goiabada does not
// ship, is drawn in Arabic, marked lang="ar" and dir="rtl", with client in Arabic (عميل). Japanese
// listed before Arabic reads Japanese, Moroccan French listed before it reads French, American
// English listed before it reads English, and Arabic in Latin letters reads English, each left to
// right (#667 decision 1, #1106).
func TestArabic_AdminPageUsesQueryOrArabicHeader(t *testing.T) {
	type page struct{ lang, dir, create, empty string }
	arabic := page{"ar", "rtl", "عميل جديد", "لا يوجد أي عميل بعد."}
	for _, tc := range []struct {
		target, accept string
		want           page
	}{
		{"/admin/clients?ui_locales=ar", "en", arabic},
		{"/admin/clients?ui_locales=ar-EG", "en", arabic},
		{"/admin/clients", "ar-EG", arabic},
		{"/admin/clients", "ar-SA,ar;q=0.9,en;q=0.8", arabic},
		{"/admin/clients", "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7", arabic},
		{"/admin/clients", "fa,ar;q=0.9", arabic},
		{"/admin/clients", "en-AE,ar;q=0.9", arabic},
		{"/admin/clients", "sv-SE,ar;q=0.9", arabic},
		{"/admin/clients", "ja,ar;q=0.9", page{"ja", "ltr", "新しいクライアント", "クライアントはまだありません。"}},
		{"/admin/clients", "fr-MA,ar;q=0.9", page{"fr", "ltr", "Nouveau client", "Aucun client pour le moment."}},
		{"/admin/clients", "en-US,en;q=0.9,ar;q=0.8", page{"en", "ltr", "New client", "No clients yet."}},
		{"/admin/clients", "ar-Latn", page{"en", "ltr", "New client", "No clients yet."}},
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
			assert.Contains(t, w.Body.String(), `<html lang="`+tc.want.lang+`" dir="`+tc.want.dir+`" data-catalog-lang="`+tc.want.lang+`"`)
			assert.Contains(t, w.Body.String(), tc.want.create)
			assert.Contains(t, w.Body.String(), tc.want.empty)
		})
	}
}

// A client's deletion page in Arabic writes client in Arabic (العميل) (#1106).
func TestArabic_AClientsDeletionUsesArabicClientWord(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_clients_delete.html", map[string]interface{}{
		"client":    map[string]interface{}{"ClientIdentifier": "shop", "IsSystemLevelClient": false},
		"callerCan": api.ClientCallerCanResponse{Change: true},
	}, "ar", true)
	assert.Contains(t, out, `<html lang="ar" dir="rtl"`)
	assert.Contains(t, out, `<p class="page-lead">سيؤدي حذف هذا العميل أيضًا إلى حذف كل ما يرتبط به، بما في ذلك الموافقات التي منحها له المستخدمون والأذونات الممنوحة له. سيتوقف عن العمل كل ما يسجل الدخول به.</p>`)
	assert.Contains(t, out, ">حذف العميل</button>")
	assert.NotContains(t, out, "الـ client")
}

// A refusal on a console form in Arabic is drawn on its form, an instruction of يرجى with a verbal
// noun (#667 decision 3).
func TestArabic_ConsoleRefusalIsRenderedOnItsForm(t *testing.T) {
	req := handlertest.Request(http.MethodPost, "/admin/resources/7/delete",
		handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithLocale("ar-EG"),
		handlertest.WithForm(url.Values{"resourceIdentifier": {"shipping"}}))
	w := httptest.NewRecorder()
	adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), resourceToDelete{}, "https://console.example.test").ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `lang="ar" dir="rtl"`)
	assert.Contains(t, html.UnescapeString(w.Body.String()), "هذا ليس معرف هذا المورد. يرجى كتابته كما يظهر أعلاه.")
	assert.Contains(t, w.Body.String(), `aria-invalid="true"`)
}

// The account's sessions page in Arabic: each instant day/month/year on a 24-hour clock, left to
// right in its right-to-left cell, and how long ago it was, with قبل, 1 and 2 said in words and every
// other count with its digit (#667 decisions 7 and 9).
func TestArabic_TheSessionsPageDrawsDatesAndRelativeTimes(t *testing.T) {
	// Each offset sits half a unit clear of its boundary, so no phrase changes while the case runs.
	now := time.Now().UTC()
	var sessions []render.SessionInfo
	var cells []string
	for i, tc := range []struct {
		count         int
		started, last string
	}{
		{1, "قبل يوم واحد", "قبل دقيقة واحدة"},
		{2, "قبل يومين", "قبل دقيقتين"},
		{3, "قبل 3 أيام", "قبل 3 دقائق"},
		{11, "قبل 11 يومًا", "قبل 11 دقيقة"},
		{100, "قبل 100 يوم", "قبل ساعة واحدة"},
	} {
		started := now.Add(-time.Duration(tc.count)*24*time.Hour - 12*time.Hour)
		last := now.Add(-time.Duration(tc.count)*time.Minute - 30*time.Second)
		if tc.count == 100 { // 100 minutes is an hour and 40 minutes
			last = now.Add(-100*time.Minute - 30*time.Second)
		}
		sessions = append(sessions, render.SessionInfo{UserSessionID: int64(i + 1), Started: &started, LastAccessed: &last})
		cells = append(cells,
			`"><bdi dir="ltr">`+started.Format("02/01/2006 15:04")+`</bdi><span class="cell-secondary cell-since">`+arabicNoBreak(tc.started)+`</span></td>`,
			`"><bdi dir="ltr">`+last.Format("02/01/2006 15:04")+`</bdi><span class="cell-secondary cell-since">`+arabicNoBreak(tc.last)+`</span></td>`)
	}

	out := renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{"sessions": sessions}, "ar", true)

	assert.Contains(t, out, `<html lang="ar" dir="rtl"`)
	for _, cell := range cells {
		assert.Contains(t, out, cell)
	}
}

// The account's two-factor page in Arabic says how many recovery codes are unused, 1 and 2 in words
// and every other count with its digit, and that none are in a sentence of its own.
func TestArabic_TheRecoveryCodesSectionCountsTheUnusedCodes(t *testing.T) {
	for _, tc := range []struct {
		remaining int
		want      string
	}{
		{1, "رمز واحد من رموز الاسترداد العشرة غير مستخدم."},
		{2, "رمزان من رموز الاسترداد العشرة غير مستخدمين."},
		{3, "3 من رموز الاسترداد العشرة غير مستخدمة."},
		{10, "10 من رموز الاسترداد العشرة غير مستخدمة."},
		{0, "ليس لديك أي رمز استرداد غير مستخدم. يرجى الحصول على رموز جديدة، ليبقى بإمكانك تسجيل الدخول إذا فقدت تطبيق المصادقة."},
	} {
		t.Run(strconv.Itoa(tc.remaining), func(t *testing.T) {
			out := renderMenuPageIn(t, "/account_otp.html", map[string]interface{}{
				"otpEnabled":             true,
				"recoveryCodesRemaining": tc.remaining,
			}, "ar", true)
			assert.Contains(t, out, tc.want)
		})
	}
}

// arabicBrands is the auth server's brands as the brand list and a brand's deletion read them: a
// brand per count, failing that many contrast pairs and drawn for that many clients, and the
// default brand, named in Arabic.
type arabicBrands struct{}

const arabicDefaultBrandID = 1000

func (arabicBrands) GetAllBrands(context.Context, string) ([]api.BrandResponse, error) {
	brands := []api.BrandResponse{{ID: arabicDefaultBrandID, Name: "أساسية", Appearance: "auto", Theme: "blueberry", IsDefault: true}}
	for _, c := range arabicCounts {
		brand, _ := arabicBrands{}.GetBrandByID(context.Background(), "", int64(c.count))
		brands = append(brands, *brand)
	}
	return brands, nil
}

func (arabicBrands) GetBrandByID(_ context.Context, _ string, brandID int64) (*api.BrandResponse, error) {
	if brandID == arabicDefaultBrandID {
		return &api.BrandResponse{ID: brandID, Name: "أساسية", Appearance: "auto", Theme: "blueberry", IsDefault: true}, nil
	}
	warnings := make([]api.BrandContrastWarning, brandID)
	for i := range warnings {
		warnings[i] = api.BrandContrastWarning{Mode: "light", Foreground: "text", Background: "surface", Ratio: 3, Minimum: 4.5}
	}
	return &api.BrandResponse{ID: brandID, Name: "علامة " + strconv.FormatInt(brandID, 10), Appearance: "light",
		Theme: "plum", ClientCount: int(brandID), ContrastWarnings: warnings}, nil
}

func (arabicBrands) DeleteBrand(context.Context, string, int64) error { return nil }

// The brand list in Arabic, right to left, marks each brand with how many of its pairs are below the
// contrast minimum, in the form of the count's category: "زوج واحد" and "زوجان" with no digit, "3
// أزواج", "11 زوجًا", "100 زوج", "103 أزواج".
func TestArabic_TheBrandListCountsTheFailingPairs(t *testing.T) {
	req := handlertest.Request(http.MethodGet, "/admin/settings/branding", handlertest.WithAccessToken(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ar-EG"))
	w := httptest.NewRecorder()
	adminsettingshandlers.HandleBrandingGet(render.New(web.TemplateFS(), web.StaticFS()), arabicBrands{}).ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	out := w.Body.String()
	assert.Contains(t, out, `lang="ar" dir="rtl"`)
	want := map[int]string{
		1: "زوج واحد", 2: "زوجان", 3: "3 أزواج", 11: "11 زوجًا", 100: "100 زوج", 101: "101 زوج", 102: "102 زوج", 103: "103 أزواج",
	}
	for _, c := range arabicCounts {
		t.Run(strconv.Itoa(c.count)+"/"+c.category, func(t *testing.T) {
			assert.Contains(t, out, `<span class="tag tag-caution ms-1">`+want[c.count]+` دون الحد الأدنى للتباين</span>`)
		})
	}
}

// A brand's deletion in Arabic says how many clients use it in the form of the count's Arabic
// plural category (عميل واحد، عميلان، 3 عملاء، 11 عميلًا، 100 عميل), and that the default brand,
// named and isolated as a value, takes their place (#667 decision 7, #1106).
func TestArabic_ABrandsDeletionCountsItsClients(t *testing.T) {
	want := map[int]string{
		1:   "يستخدمها عميل واحد. سينتقل إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		2:   "يستخدمها عميلان. سينتقلان إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		3:   "يستخدمها 3 عملاء. سينتقلون إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		11:  "يستخدمها 11 عميلًا. سينتقلون إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		100: "يستخدمها 100 عميل. سينتقلون إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		101: "يستخدمها 101 عميل. سينتقلون إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		102: "يستخدمها 102 عميل. سينتقلون إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
		103: "يستخدمها 103 عملاء. سينتقلون إلى العلامة التجارية الافتراضية " + arabicFSI + "أساسية" + arabicPDI + ".",
	}
	for _, c := range arabicCounts {
		t.Run(strconv.Itoa(c.count)+"/"+c.category, func(t *testing.T) {
			id := strconv.Itoa(c.count)
			req := handlertest.Request(http.MethodGet, "/admin/settings/branding/"+id+"/delete", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", id),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ar-EG"))
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandDeleteGet(render.New(web.TemplateFS(), web.StaticFS()), arabicBrands{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">سيتم حذف العلامة التجارية. `+want[c.count]+`</p>`)
		})
	}
}

// A custom brand's editor in Arabic, drawn again after a save, says how many clients use the brand,
// how many of its pairs are below their minimum, and in the saved notice how many pairs fail, each
// in the form of the count's category.
func TestArabic_ABrandsEditorCountsItsClientsAndFailingPairs(t *testing.T) {
	const wcag = " النص والحدود المرسومة %s لا تستوفي تباين WCAG 2.2 بالمستوى AA."
	for _, tc := range []struct {
		arabicCount
		clients, warnings, savedNotice string
	}{
		{arabicCount{1, "one"}, "يستخدم عميل واحد هذه العلامة التجارية.", "زوج واحد دون حده الأدنى." + strings.Replace(wcag, "%s", "به", 1), "زوج واحد من ألوانها دون الحد الأدنى للتباين."},
		{arabicCount{2, "two"}, "يستخدم عميلان هذه العلامة التجارية.", "زوجان دون حدهما الأدنى." + strings.Replace(wcag, "%s", "بهما", 1), "زوجان من ألوانها دون الحد الأدنى للتباين."},
		{arabicCount{3, "few"}, "يستخدم 3 عملاء هذه العلامة التجارية.", "3 أزواج دون حدها الأدنى." + strings.Replace(wcag, "%s", "بها", 1), "3 أزواج من ألوانها دون الحد الأدنى للتباين."},
		{arabicCount{11, "many"}, "يستخدم 11 عميلًا هذه العلامة التجارية.", "11 زوجًا دون حدها الأدنى." + strings.Replace(wcag, "%s", "بها", 1), "11 زوجًا من ألوانها دون الحد الأدنى للتباين."},
		{arabicCount{100, "other"}, "يستخدم 100 عميل هذه العلامة التجارية.", "100 زوج دون حدها الأدنى." + strings.Replace(wcag, "%s", "بها", 1), "100 زوج من ألوانها دون الحد الأدنى للتباين."},
		{arabicCount{103, "few"}, "يستخدم 103 عملاء هذه العلامة التجارية.", "103 أزواج دون حدها الأدنى." + strings.Replace(wcag, "%s", "بها", 1), "103 أزواج من ألوانها دون الحد الأدنى للتباين."},
	} {
		t.Run(strconv.Itoa(tc.count)+"/"+tc.category, func(t *testing.T) {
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
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ar-EG"))
			for _, cookie := range saved.Result().Cookies() {
				req.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandGet(render.New(web.TemplateFS(), web.StaticFS()), store, russianCustomBrand{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">يمكن اختيارها في تبويب الإعدادات للعميل لعرض صفحاته بها. `+tc.clients+`</p>`)
			assert.Contains(t, out, `id="paletteWarningsCount" role="status">`+tc.warnings+`</p>`)
			assert.Regexp(t, `<p>تم حفظ العلامة التجارية.\s*`+tc.savedNotice+`\s*`+
				`<a class="text-link" href="#palette-warnings">عرض الأزواج</a></p>`, out)
		})
	}
}

// The home page's cards are titled in Arabic, administration as الإدارة and the account as حسابك.
func TestArabic_TheHomePageCards(t *testing.T) {
	out := renderPage(t, "/layouts/no_menu_layout.html", "/index.html", map[string]interface{}{
		"AuthServerBaseURL": "https://auth.example",
		"AccountLink":       "/account/profile",
		"AdminLink":         "/admin/clients",
	}, nil, "ar", true)
	assert.Contains(t, out, `<html lang="ar" dir="rtl"`)
	assert.Contains(t, out, `<span class="link-row-title">الإدارة</span>`)
	assert.Contains(t, out, `<span class="link-row-title">حسابك</span>`)
}

// A value a console sentence names is isolated by its own letters on an Arabic page: a name in
// Arabic letters in U+2068 FIRST STRONG ISOLATE, an address in U+2066 LEFT-TO-RIGHT ISOLATE, each
// closed by U+2069 POP DIRECTIONAL ISOLATE (#936 decision 2).
func TestArabic_ASentencesValuesAreIsolatedByTheirOwnLetters(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "ar-EG")
	assert.Equal(t, arabicFSI+"أساسية"+arabicPDI, i18n.Isolate(ctx, "أساسية"))
	assert.Equal(t, arabicLRI+"layla@example.com"+arabicPDI, i18n.Isolate(ctx, "layla@example.com"))
}
