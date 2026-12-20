package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renderRightToLeft draws page in layout, requested at path, in Arabic, read right to left, asked
// for as ui_locales asks for it, signed in with claims when there are any.
func renderRightToLeft(t *testing.T, path, layout, page string, bind map[string]interface{}, claims jwt.MapClaims) string {
	t.Helper()
	ctx := reqctx.WithSettings(i18n.WithLocale(context.Background(), true, "ar"), &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true})
	if claims != nil {
		ctx = reqctx.WithJWTInfo(ctx, oauthclient.JWTInfo{IDToken: &oauth.JWTToken{Claims: claims}})
	}
	req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	w := httptest.NewRecorder()
	require.NoError(t, render.New(web.TemplateFS(), web.StaticFS()).RenderTemplate(w, req, layout, page, bind))
	out := w.Body.String()
	require.Contains(t, out, `<html lang="ar" dir="rtl"`)
	return out
}

var (
	backChevron   = `d="M11.78 5.22a.75.75 0 0 1 0 1.06L8.06 10l3.72 3.72`
	nextChevron   = `d="M8.22 5.22a.75.75 0 0 1 1.06 0l4.25 4.25`
	signOutArrow  = `d="M6 10a.75.75 0 0 1 .75-.75h9.546l-1.048-.943`
	drawnSVG      = regexp.MustCompile(`(?s)<svg\b[^>]*>.*?</svg>`)
	svgOpeningTag = regexp.MustCompile(`^<svg\b[^>]*>`)
)

// svgsDrawing is the opening tag of every icon in out that draws shape.
func svgsDrawing(out, shape string) []string {
	var tags []string
	for _, svg := range drawnSVG.FindAllString(out, -1) {
		if strings.Contains(svg, shape) {
			tags = append(tags, svgOpeningTag.FindString(svg))
		}
	}
	return tags
}

// assertEachFlips holds each icon drawing shape to carrying flip-in-rtl, and to there being want.
func assertEachFlips(t *testing.T, out, shape string, want int) {
	t.Helper()
	tags := svgsDrawing(out, shape)
	require.Len(t, tags, want)
	for _, tag := range tags {
		assert.Regexp(t, `\sclass="(?:[^"]* )?flip-in-rtl(?: [^"]*)?"`, tag)
	}
}

// An icon that points sideways carries the class that mirrors it in a right-to-left page, where
// back is to the right: the back link above a record's title, the pager's previous and next
// arrows, the chevron at the end of a row link and the sign-out arrow (#936 decision 8). An icon
// that depicts a thing does not: the user menu's down chevron and its home icon.
func TestRender_IconsThatPointCarryTheClassThatFlipsThem(t *testing.T) {
	t.Run("a back link", func(t *testing.T) {
		out := renderRightToLeft(t, "/admin/clients/new", "/layouts/menu_layout.html", "/admin_clients_new.html", map[string]interface{}{}, nil)
		assertEachFlips(t, out, backChevron, 1)
		assert.Contains(t, out, `<a class="text-link inline-flex items-center gap-1" href="/admin/clients"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="h-4 w-4 flip-in-rtl" aria-hidden="true">`)
	})
	t.Run("the pager", func(t *testing.T) {
		out := renderRightToLeft(t, "/admin/users", "/layouts/menu_layout.html", "/admin_users.html", map[string]interface{}{
			"pageResult": adminuserhandlers.PageResult{
				Users: []api.UserResponse{{ID: 1, Username: "alice", Email: "alice@example.com"}},
				Total: 73, Page: 4, PageSize: 10,
			},
			"paginator":     pagination.New(73, 10, 4, 5),
			"paginatorLink": "/admin/users",
		}, nil)
		assertEachFlips(t, out, backChevron, 1)
		assertEachFlips(t, out, nextChevron, 1)
		assert.Contains(t, out, `<a class="pager-item" href="/admin/users?page=3"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="flip-in-rtl" aria-hidden="true">`)
		assert.Contains(t, out, `<a class="pager-item" href="/admin/users?page=5"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="flip-in-rtl" aria-hidden="true">`)

		first := renderRightToLeft(t, "/admin/users", "/layouts/menu_layout.html", "/admin_users.html", map[string]interface{}{
			"pageResult": adminuserhandlers.PageResult{
				Users: []api.UserResponse{{ID: 1, Username: "alice", Email: "alice@example.com"}},
				Total: 13, Page: 1, PageSize: 10,
			},
			"paginator":     pagination.New(13, 10, 1, 5),
			"paginatorLink": "/admin/users",
		}, nil)
		assertEachFlips(t, first, backChevron, 1)
		assert.Contains(t, first, `<span class="pager-item" aria-disabled="true"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="flip-in-rtl" aria-hidden="true">`, "the previous arrow on the first page, drawn disabled")
		last := renderRightToLeft(t, "/admin/users", "/layouts/menu_layout.html", "/admin_users.html", map[string]interface{}{
			"pageResult": adminuserhandlers.PageResult{
				Users: []api.UserResponse{{ID: 1, Username: "alice", Email: "alice@example.com"}},
				Total: 13, Page: 2, PageSize: 10,
			},
			"paginator":     pagination.New(13, 10, 2, 5),
			"paginatorLink": "/admin/users",
		}, nil)
		assertEachFlips(t, last, nextChevron, 1)
		assert.Contains(t, last, `<span class="pager-item" aria-disabled="true"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="flip-in-rtl" aria-hidden="true">`, "the next arrow on the last page, drawn disabled")
	})
	t.Run("the home page's row links", func(t *testing.T) {
		out := renderRightToLeft(t, "/", "/layouts/no_menu_layout.html", "/index.html", map[string]interface{}{
			"AuthServerBaseURL": "https://auth.example",
			"AdminLink":         "/admin/clients",
		}, nil)
		tags := svgsDrawing(out, nextChevron)
		require.GreaterOrEqual(t, len(tags), 3, "the administration and developers rows at least")
		assertEachFlips(t, out, nextChevron, len(tags))
	})
	t.Run("the user menu", func(t *testing.T) {
		out := renderRightToLeft(t, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			map[string]interface{}{"groups": []api.GroupListItemResponse{}},
			jwt.MapClaims{"sub": "a5f0c6b4-0000-4000-8000-000000000001", "email": "alice@example.com"})
		assertEachFlips(t, out, signOutArrow, 1)
		assert.Contains(t, out, `<a class="user-menu-link" href="/auth/logout"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" class="flip-in-rtl" aria-hidden="true">`)

		// The down chevron opens the menu downward and the home icon is a house: neither flips.
		_, menu, found := strings.Cut(out, `<div class="app-header-end user-menu">`)
		require.True(t, found, "no user menu")
		menu, _, found = strings.Cut(menu, `href="/auth/logout"`)
		require.True(t, found, "no sign-out link in the user menu")
		require.NotEmpty(t, drawnSVG.FindAllString(menu, -1))
		for _, svg := range drawnSVG.FindAllString(menu, -1) {
			assert.NotContains(t, svgOpeningTag.FindString(svg), "flip-in-rtl")
		}
	})
}

// The brand editor's pictures of a page, on the theme and appearance cards, flip with the page, so
// each shows the page as its reader will see it, and so does the brand sample's row chevron; the
// sample's notice icons do not.
func TestRender_TheBrandEditorsPicturesOfAPageFlip(t *testing.T) {
	out := renderRightToLeft(t, "/admin/settings/branding/new", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html", map[string]interface{}{
		"isNew":           true,
		"brand":           adminsettingshandlers.BrandForm{Appearance: "auto", Theme: "blueberry"},
		"brandThemes":     renderThemes,
		"appearanceTheme": renderThemes[0],
	}, nil)

	pictures := svgsDrawing(out, `data-fill="canvas"`)
	// Each theme card draws its light and its dark palette, and the three appearance cards one,
	// one and two.
	require.Len(t, pictures, 2*len(renderThemes)+4)
	for _, tag := range pictures {
		assert.Contains(t, tag, `class="flip-in-rtl"`)
	}
	assertEachFlips(t, out, nextChevron, 2) // the sample's row link, in its light and dark samples
	for _, svg := range svgsDrawing(out, `d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.857-9.809`) {
		assert.NotContains(t, svg, "flip-in-rtl", "a check mark depicts, and does not point")
	}
}

// In the crop dialog the picture keeps its own left and right: the area the cropper draws in and
// the left–right slider are left to right whatever the page's direction, so the frame is drawn on
// the picture and moving the thumb left moves the crop left. The zoom, up–down, width and height
// sliders follow the page (#936 decision 9).
func TestRender_TheCropDialogKeepsThePicturesLeftAndRight(t *testing.T) {
	for _, tc := range []struct {
		name, path, page string
		bind             map[string]interface{}
		sliders          []string
	}{
		{"a square crop", "/admin/users/7/picture", "/admin_users_picture.html", map[string]interface{}{
			"user":      &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"page":      "1",
			"query":     "",
		}, []string{"cropZoom", "cropY"}},
		{"a free crop", "/admin/clients/7/logo", "/admin_clients_logo.html", map[string]interface{}{
			"client":    api.ClientResponse{ID: 7, ClientIdentifier: "web-app"},
			"callerCan": api.ClientCallerCanResponse{Change: true},
		}, []string{"cropZoom", "cropY", "cropWidth", "cropHeight"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderPageWithScope(t, sharedRenderer, tc.path, "/layouts/menu_layout.html", tc.page, tc.bind, nil,
				"openid authserver:manage", "ar", &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true})
			require.Contains(t, out, `<html lang="ar" dir="rtl"`)
			assert.Contains(t, out, `<div class="crop-area" id="cropArea" dir="ltr"></div>`)
			assert.Contains(t, out, `<input class="crop-slider" id="cropX" dir="ltr" type="range" min="0" max="100" step="1" value="50" disabled>`)
			for _, id := range tc.sliders {
				slider := regexp.MustCompile(`<input class="crop-slider" id="` + id + `"[^>]*>`).FindString(out)
				require.NotEmpty(t, slider, "no %s slider", id)
				assert.NotContains(t, slider, "dir=", "%s follows the page", id)
			}
			dialog := regexp.MustCompile(`<dialog class="dialog dialog-wide" id="cropDialog"[^>]*>`).FindString(out)
			require.NotEmpty(t, dialog)
			assert.NotContains(t, dialog, "dir=", "the dialog's labels, buttons and layout follow the page")
		})
	}
}
