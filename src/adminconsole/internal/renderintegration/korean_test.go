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

// koreanCounts are the counts a Korean counted phrase is read at: Korean has one form, so 1, 2 and
// 11 read alike, each with the number joined to its counter.
var koreanCounts = []int{1, 2, 11}

// A console page asked for in Korean, through ui_locales or the browser, by Chrome's Korean list, by
// a regional tag of North Korea, or listed after a language Goiabada does not ship, is drawn in
// Korean, client written as 클라이언트 with its particle attached. Japanese listed before Korean
// reads Japanese (#664, #1106).
func TestKorean_AdminPageUsesQueryOrKoreanHeader(t *testing.T) {
	for _, tc := range []struct {
		target, accept, lang, create, empty string
	}{
		{"/admin/clients?ui_locales=ko", "en", "ko", "새 클라이언트", "아직 클라이언트가 없습니다."},
		{"/admin/clients?ui_locales=ko-KR", "en", "ko", "새 클라이언트", "아직 클라이언트가 없습니다."},
		{"/admin/clients", "ko-KR", "ko", "새 클라이언트", "아직 클라이언트가 없습니다."},
		{"/admin/clients", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7", "ko", "새 클라이언트", "아직 클라이언트가 없습니다."},
		{"/admin/clients", "ko-KP", "ko", "새 클라이언트", "아직 클라이언트가 없습니다."},
		{"/admin/clients", "sv-SE,ko;q=0.9", "ko", "새 클라이언트", "아직 클라이언트가 없습니다."},
		{"/admin/clients", "ja,ko;q=0.9", "ja", "新しいクライアント", "クライアントはまだありません。"},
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

// A client's deletion page in Korean writes client as 클라이언트, each time with its particle
// attached: 클라이언트를, 클라이언트에, 클라이언트로 (#1106).
func TestKorean_AClientsDeletionWritesClientWithItsParticle(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_clients_delete.html", map[string]interface{}{
		"client":    map[string]interface{}{"ClientIdentifier": "shop", "IsSystemLevelClient": false},
		"callerCan": api.ClientCallerCanResponse{Change: true},
	}, "ko", true)
	assert.Contains(t, out, `<p class="page-lead">이 클라이언트를 삭제하면 사용자가 이 클라이언트에 한 동의와 이 클라이언트에 할당된 권한을 포함해 연결된 모든 항목도 삭제됩니다. 이 클라이언트로 로그인하는 모든 항목이 더 이상 작동하지 않습니다.</p>`)
	assert.NotContains(t, out, "클라이언트 를")
}

func TestKorean_ConsoleRefusalIsRenderedOnItsForm(t *testing.T) {
	req := handlertest.Request(http.MethodPost, "/admin/resources/7/delete",
		handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithLocale("ko-KR"),
		handlertest.WithForm(url.Values{"resourceIdentifier": {"shipping"}}))
	w := httptest.NewRecorder()
	adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), resourceToDelete{}, "https://console.example.test").ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `lang="ko"`)
	assert.Contains(t, html.UnescapeString(w.Body.String()), "이 리소스의 식별자가 아닙니다. 위에 표시된 그대로 입력하세요.")
	assert.Contains(t, w.Body.String(), `aria-invalid="true"`)
}

// The account's sessions page in Korean: each instant year. month. day. on a 24-hour clock, and how
// long ago it was in Korean's one form, the count joined, at 1, 2 and 11.
func TestKorean_TheSessionsPageDrawsDatesAndRelativeTimes(t *testing.T) {
	// Each offset sits half a unit clear of its boundary, so no phrase changes while the case runs.
	now := time.Now().UTC()
	var sessions []render.SessionInfo
	var cells []string
	for i, tc := range []struct {
		count         int
		started, last string
	}{
		{1, "1일\u00a0전", "1분\u00a0전"},
		{2, "2일\u00a0전", "2분\u00a0전"},
		{11, "11일\u00a0전", "11분\u00a0전"},
	} {
		started := now.Add(-time.Duration(tc.count)*24*time.Hour - 12*time.Hour)
		last := now.Add(-time.Duration(tc.count)*time.Minute - 30*time.Second)
		sessions = append(sessions, render.SessionInfo{UserSessionID: int64(i + 1), Started: &started, LastAccessed: &last})
		cells = append(cells,
			`"><bdi dir="ltr">`+started.Format("2006. 1. 2. 15:04")+`</bdi><span class="cell-secondary cell-since">`+tc.started+`</span></td>`,
			`"><bdi dir="ltr">`+last.Format("2006. 1. 2. 15:04")+`</bdi><span class="cell-secondary cell-since">`+tc.last+`</span></td>`)
	}

	out := renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{"sessions": sessions}, "ko", true)

	for _, cell := range cells {
		assert.Contains(t, out, cell)
	}
}

// The account's two-factor page in Korean says how many recovery codes are unused, each count
// joined to its counter, and that none are in a sentence of its own.
func TestKorean_TheRecoveryCodesSectionCountsTheUnusedCodes(t *testing.T) {
	for _, tc := range []struct {
		remaining int
		want      string
	}{
		{1, "복구 코드 10개 중 1개가 사용되지 않았습니다."},
		{2, "복구 코드 10개 중 2개가 사용되지 않았습니다."},
		{10, "복구 코드 10개 중 10개가 사용되지 않았습니다."},
		{0, "사용하지 않은 복구 코드가 없습니다. 인증 앱을 잃어버려도 로그인할 수 있도록 새 코드 세트를 받으세요."},
	} {
		t.Run(strconv.Itoa(tc.remaining), func(t *testing.T) {
			out := renderMenuPageIn(t, "/account_otp.html", map[string]interface{}{
				"otpEnabled":             true,
				"recoveryCodesRemaining": tc.remaining,
			}, "ko", true)
			assert.Contains(t, out, tc.want)
		})
	}
}

// koreanBrands is the auth server's brands as the brand list and a brand's deletion read them: a
// brand per count, failing that many contrast pairs and drawn for that many clients, and the
// default brand.
type koreanBrands struct{}

func (koreanBrands) GetAllBrands(context.Context, string) ([]api.BrandResponse, error) {
	brands := []api.BrandResponse{{ID: 100, Name: "표준", Appearance: "auto", Theme: "blueberry", IsDefault: true}}
	for _, count := range koreanCounts {
		brand, _ := koreanBrands{}.GetBrandByID(context.Background(), "", int64(count))
		brands = append(brands, *brand)
	}
	return brands, nil
}

func (koreanBrands) GetBrandByID(_ context.Context, _ string, brandID int64) (*api.BrandResponse, error) {
	warnings := make([]api.BrandContrastWarning, brandID)
	for i := range warnings {
		warnings[i] = api.BrandContrastWarning{Mode: "light", Foreground: "text", Background: "surface", Ratio: 3, Minimum: 4.5}
	}
	return &api.BrandResponse{ID: brandID, Name: "브랜드 " + strconv.FormatInt(brandID, 10), Appearance: "light",
		Theme: "plum", ClientCount: int(brandID), ContrastWarnings: warnings}, nil
}

func (koreanBrands) DeleteBrand(context.Context, string, int64) error { return nil }

// The brand list in Korean marks each brand with how many of its pairs are below the contrast
// minimum, the count joined to its counter.
func TestKorean_TheBrandListCountsTheFailingPairs(t *testing.T) {
	req := handlertest.Request(http.MethodGet, "/admin/settings/branding", handlertest.WithAccessToken(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ko-KR"))
	w := httptest.NewRecorder()
	adminsettingshandlers.HandleBrandingGet(render.New(web.TemplateFS(), web.StaticFS()), koreanBrands{}).ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	out := w.Body.String()
	assert.Contains(t, out, `lang="ko"`)
	for _, want := range []string{
		"대비 최소 기준 미달 1쌍",
		"대비 최소 기준 미달 2쌍",
		"대비 최소 기준 미달 11쌍",
	} {
		assert.Contains(t, out, `<span class="tag tag-caution ms-1">`+want+`</span>`)
	}
}

// A brand's deletion in Korean says how many clients use it, and that the default brand takes their
// place, with a noun between the brand's name and its particle (#664 decision 4). The clients are
// named back with 해당, which reads right for one client as for eleven: 이 클라이언트 would say "this
// client".
func TestKorean_ABrandsDeletionCountsItsClients(t *testing.T) {
	for _, count := range koreanCounts {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			id := strconv.Itoa(count)
			req := handlertest.Request(http.MethodGet, "/admin/settings/branding/"+id+"/delete", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", id),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ko-KR"))
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandDeleteGet(render.New(web.TemplateFS(), web.StaticFS()), koreanBrands{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">브랜드가 삭제됩니다. 클라이언트 `+id+`개가 이 브랜드를 사용합니다. 해당 클라이언트는 기본 브랜드인 표준 브랜드로 옮겨집니다.</p>`)
			assert.NotContains(t, out, "이 클라이언트는", "no singular demonstrative for a count that may be eleven")
		})
	}
}

// A custom brand's editor in Korean, drawn again after a save, says how many clients use the brand,
// how many of its pairs are below their minimum, and in the saved notice how many pairs fail, each
// count joined to its counter. The pairs are named back with 해당, as for one pair as for eleven.
func TestKorean_ABrandsEditorCountsItsClientsAndFailingPairs(t *testing.T) {
	for _, count := range koreanCounts {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			id := strconv.Itoa(count)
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
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ko-KR"))
			for _, cookie := range saved.Result().Cookies() {
				req.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandGet(render.New(web.TemplateFS(), web.StaticFS()), store, russianCustomBrand{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">클라이언트의 ‘설정’ 탭에서 이 브랜드를 선택하면 그 클라이언트의 페이지가 이 브랜드로 표시됩니다. 클라이언트 `+id+`개가 이 브랜드를 사용합니다.</p>`)
			assert.Contains(t, out, `id="paletteWarningsCount" role="status">`+id+`쌍이 최소 기준에 미달합니다. 해당 쌍으로 표시되는 텍스트와 경계선은 WCAG 2.2 AA 수준의 대비를 충족하지 않습니다.</p>`)
			assert.Regexp(t, `<p>브랜드를 저장했습니다.\s*색상 `+id+`쌍이 대비 최소 기준에 미달합니다.\s*`+
				`<a class="text-link" href="#palette-warnings">해당 쌍 보기</a></p>`, out)
		})
	}
}

// The home page's cards are titled in Korean, administration as 관리 and the account as 내 계정.
func TestKorean_TheHomePageCards(t *testing.T) {
	out := renderPage(t, "/layouts/no_menu_layout.html", "/index.html", map[string]interface{}{
		"AuthServerBaseURL": "https://auth.example",
		"AccountLink":       "/account/profile",
		"AdminLink":         "/admin/clients",
	}, nil, "ko", true)
	assert.Contains(t, out, `<span class="link-row-title">관리</span>`)
	assert.Contains(t, out, `<span class="link-row-title">내 계정</span>`)
}
