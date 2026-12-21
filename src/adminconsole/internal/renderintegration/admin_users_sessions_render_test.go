package renderintegration

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Decision 7 (#1170): a selected user's Sessions tab renders the Remembered browsers section
// beside live sessions with permission/target-ceiling gating, retry on load error that keeps live
// sessions visible, escaped browser labels, and localized timestamps; client sessions pages omit
// remembered browsers.
func TestRender_AdminUsersSessions_RememberedBrowsersPermissionsAndRetry(t *testing.T) {
	t.Run("admin user empty and jump links", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_users_sessions.html", map[string]interface{}{
			"user":      &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"sessions": []render.SessionInfo{
				{UserSessionID: 1, DeviceName: "Chrome 131", DeviceType: "Desktop", DeviceOS: "Linux"},
			},
			"page":  "1",
			"query": "",
		}, "en", true)

		assert.Contains(t, out, `href="#remembered-browsers"`)
		assert.Contains(t, out, `id="live-sessions"`)
		assert.Contains(t, out, `id="remembered-browsers"`)
		assert.Contains(t, out, `href="#live-sessions"`)
		assert.Contains(t, out, `This user has no remembered browsers.`)
		assert.NotContains(t, out, `data-forget-all-remembered-browsers`)
		assert.NotContains(t, out, `id="rememberedBrowsersTable"`)
	})

	t.Run("client sessions page has no remembered browsers section", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_clients_usersessions.html", map[string]interface{}{
			"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
		}, "en", true)

		assert.NotContains(t, out, `remembered-browsers`)
		assert.NotContains(t, out, `remembered-browsers.js`)
	})

	t.Run("populated list escapes hostile labels, distinguishes duplicates by date, and localizes timestamps", func(t *testing.T) {
		const (
			markup = `<script>alert(1)</script>`
			id1    = "0123456789abcdef0123456789abcdef"
			id2    = "fedcba9876543210fedcba9876543210"
			id3    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		)
		now := time.Now().UTC()
		created1 := now.Add(-48*time.Hour - 15*time.Minute)
		created2 := now.Add(-24*time.Hour - 15*time.Minute)
		lastUsed := now.Add(-10*time.Minute - 30*time.Second)
		expires := now.Add(28 * 24 * time.Hour)

		bind := map[string]interface{}{
			"user":      &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"rememberedBrowsers": []render.RememberedBrowserInfo{
				{ManagementID: id1, BrowserName: markup, BrowserOS: "Linux", CreatedAt: created1, LastUsedAt: &lastUsed, ExpiresAt: expires},
				{ManagementID: id2, BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created1, LastUsedAt: nil, ExpiresAt: expires},
				{ManagementID: id3, BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created2, LastUsedAt: nil, ExpiresAt: expires},
			},
			"page":  "1",
			"query": "",
		}

		out := renderMenuPageIn(t, "/admin_users_sessions.html", bind, "en", true)
		assert.NotContains(t, out, markup, "hostile browser label must never render unescaped")
		assert.Contains(t, out, `<bdi>&lt;script&gt;alert(1)&lt;/script&gt;</bdi>`)
		assert.Contains(t, out, `data-forget-url="/admin/users/7/sessions/remembered-browsers/forget"`)
		assert.Contains(t, out, `data-forget-all-url="/admin/users/7/sessions/remembered-browsers/forget-all"`)
		assert.Contains(t, out, `id="forget-all-remembered-browsers"`)
		assert.Contains(t, out, `id="forgetRememberedBrowser_modalDialog"`)
		assert.Contains(t, out, `id="forgetAllRememberedBrowsers_modalDialog"`)
		assert.Contains(t, out, `Never</td>`, "nil LastUsedAt renders Never")

		date1 := created1.Format("01/02/2006 3:04 PM")
		date2 := created2.Format("01/02/2006 3:04 PM")
		assert.Contains(t, out, `data-forget-remembered-browser="`+id2+`" data-dialog="forgetRememberedBrowser" data-confirm="Forget Chrome 131 (macOS) remembered on `+date1+`?`)
		assert.Contains(t, out, `data-forget-remembered-browser="`+id3+`" data-dialog="forgetRememberedBrowser" data-confirm="Forget Chrome 131 (macOS) remembered on `+date2+`?`)
		assert.Contains(t, out, `Forget<span class="sr-only"> Chrome 131 (macOS), `+date1+`</span></button>`)
		assert.Contains(t, out, `Forget<span class="sr-only"> Chrome 131 (macOS), `+date2+`</span></button>`)
		assert.Contains(t, out, `<div class="panel" id="remembered-browsers-empty" hidden>`)

		pt := renderMenuPage(t, "/admin_users_sessions.html", bind)
		const layout = "02/01/2006 15:04"
		assert.Contains(t, pt, `<bdi dir="ltr">`+created1.Format(layout)+`</bdi><span class="cell-secondary cell-since">há`+"\u00a0"+`2`+"\u00a0"+`dias</span></td>`)
		assert.Contains(t, pt, `<bdi dir="ltr">`+lastUsed.Format(layout)+`</bdi><span class="cell-secondary cell-since">há`+"\u00a0"+`10`+"\u00a0"+`minutos</span></td>`)
		assert.Contains(t, pt, `<bdi dir="ltr">`+expires.Format(layout)+`</bdi></td>`)
		assert.Contains(t, pt, `Nunca</td>`)
	})

	t.Run("read-users and support-users with callerCan.Change=false omit forget controls, modals and script", func(t *testing.T) {
		created := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
		expires := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
		browsers := []render.RememberedBrowserInfo{
			{ManagementID: "0123456789abcdef0123456789abcdef", BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created, ExpiresAt: expires},
		}
		settings := &api.PublicSettingsResponse{AppName: "Test"}

		for _, tc := range []struct {
			name      string
			scope     string
			canChange bool
		}{
			{"support-users blocked by target ceiling", "openid authserver:support-users", false},
			{"read-users with callerCan.Change=true", "openid authserver:read-users", true},
			{"read-users with callerCan.Change=false", "openid authserver:read-users", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := renderPageWithScope(t, sharedRenderer, "/admin/users/7/sessions", "/layouts/menu_layout.html", "/admin_users_sessions.html", map[string]interface{}{
					"user":               &api.UserResponse{ID: 7, Email: "alice@example.com"},
					"callerCan":          api.UserCallerCanResponse{Change: tc.canChange},
					"rememberedBrowsers": browsers,
					"page":               "1",
					"query":              "",
				}, nil, tc.scope, "en", settings)

				assert.Contains(t, out, `id="rememberedBrowsersTable"`)
				assert.Contains(t, out, `<bdi>Chrome 131</bdi>`)
				assert.NotContains(t, out, `data-forget-remembered-browser`)
				assert.NotContains(t, out, `data-forget-all-remembered-browsers`)
				assert.NotContains(t, out, `id="remembered-browsers-status"`)
				assert.NotContains(t, out, `id="forgetRememberedBrowser_modalDialog"`)
				assert.NotContains(t, out, `id="forgetAllRememberedBrowsers_modalDialog"`)
				assert.NotContains(t, out, `remembered-browsers.js`)
			})
		}
	})

	t.Run("load error keeps live sessions visible and loads remembered-browsers.js with retry", func(t *testing.T) {
		settings := &api.PublicSettingsResponse{AppName: "Test"}
		sessions := []render.SessionInfo{
			{UserSessionID: 1, DeviceName: "Chrome 131", DeviceType: "Desktop", DeviceOS: "Linux"},
		}

		for _, tc := range []struct {
			name      string
			scope     string
			canChange bool
		}{
			{"read-users", "openid authserver:read-users", true},
			{"support-users with callerCan.Change=false", "openid authserver:support-users", false},
			{"support-users with callerCan.Change=true", "openid authserver:support-users", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := renderPageWithScope(t, sharedRenderer, "/admin/users/7/sessions", "/layouts/menu_layout.html", "/admin_users_sessions.html", map[string]interface{}{
					"user":                        &api.UserResponse{ID: 7, Email: "alice@example.com"},
					"callerCan":                   api.UserCallerCanResponse{Change: tc.canChange},
					"sessions":                    sessions,
					"rememberedBrowsersLoadError": true,
					"page":                        "1",
					"query":                       "",
				}, nil, tc.scope, "en", settings)

				assert.Contains(t, out, `id="sessionsTable"`)
				assert.Contains(t, out, `<bdi>Chrome 131 Desktop Linux</bdi>`)
				assert.Contains(t, out, `id="remembered-browsers-error"`)
				assert.Contains(t, out, `data-remembered-browsers-retry`)
				assert.Contains(t, out, `remembered-browsers.js`)
				assert.NotContains(t, out, `data-forget-all-remembered-browsers`)
			})
		}
	})
}

// The Device cell's tooltip on both admin session pages: the raw User-Agent is attacker-chosen
// request header text, so quotes and angle brackets must stay escaped inside title="..." (#281
// decision 6).
func TestRender_AdminSessionPages_TooltipTheRawUserAgent(t *testing.T) {
	const header = `Mozilla/5.0 "odd" <build>`
	const escaped = `Mozilla/5.0 &#34;odd&#34; &lt;build&gt;`

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, DeviceName: "Chrome 120", DeviceType: "Desktop",
					DeviceOS: "Linux", UserAgent: header,
				}},
				"page":  "1",
				"query": "",
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{{
					UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com",
					DeviceName: "Chrome 120", DeviceType: "Desktop",
					DeviceOS: "Linux", UserAgent: header,
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Regexpf(t, `<td(?: [a-z-]+="[^"]*")* title="`+regexp.QuoteMeta(escaped)+`">\s*(?:<bdi>)?Chrome 120 Computador Linux`, out,
				"%s: the Device cell carries no User-Agent tooltip", tc.page)
			assert.Equal(t, 1, strings.Count(out, escaped),
				"the header belongs in the tooltip and nowhere else")
			assert.NotContains(t, out, header,
				"the raw header must never reach the page unescaped")
		})
	}
}

// The two timestamp cells of both admin session pages, in pt-BR (#373 decision 3), and blank
// rendering for nil instants on the client sessions page.
func TestRender_AdminSessionPages_LocalizeTheTimestampCells(t *testing.T) {
	now := time.Now().UTC()
	started := now.Add(-72*time.Hour - 30*time.Minute)
	lastAccessed := now.Add(-5*time.Minute - 30*time.Second)

	const layout = "02/01/2006 15:04"
	cell := func(date, since string) string {
		date = `<bdi dir="ltr">` + date + `</bdi>`
		return `">` + date + `<span class="cell-secondary cell-since">` + since + `</span></td>`
	}

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, Started: &started, LastAccessed: &lastAccessed,
				}},
				"page":  "1",
				"query": "",
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{{
					UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com",
					Started: &started, LastAccessed: &lastAccessed,
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Containsf(t, out, cell(started.Format(layout), "há\u00a03\u00a0dias"), "%s: the Started cell is not localized", tc.page)
			assert.Containsf(t, out, cell(lastAccessed.Format(layout), "há\u00a05\u00a0minutos"),
				"%s: the Last accessed cell is not localized", tc.page)
			assert.NotContains(t, out, started.Format(time.RFC1123),
				"RFC1123 names the month and weekday in English under every locale")
			assert.NotContains(t, out, "atrás",
				"the relative phrase is one translated string, not a duration with a suffix")
		})
	}

	t.Run("missing instant renders blank", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_clients_usersessions.html", map[string]interface{}{
			"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
			"sessions": []adminclienthandlers.SessionInfo{{
				UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com",
			}},
		})

		assert.Regexp(t, `<td(?: [a-z:-]+="[^"]*")*><span class="cell-secondary cell-since"></span></td>`, out,
			"a nil instant must render an empty cell")
		assert.NotContains(t, out, "0001", "year 1 is what a zero instant renders as")
	})
}

// End-session buttons on both admin session pages escape hostile device labels in data-confirm
// and wire the page's status region URL into user-sessions.js (#120, #281).
func TestRender_AdminSessionPages_AskWithTheirOwnSentence(t *testing.T) {
	const markup = `<script>alert(1)</script>`
	for _, tc := range []struct {
		name   string
		page   string
		bind   map[string]interface{}
		endURL string
	}{
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "admin@example.com"},
				"callerCan": api.UserCallerCanResponse{Change: true},
				"sessions": []render.SessionInfo{
					{UserSessionID: 1, DeviceName: markup, DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "curl/8.5.0", IsCurrent: true},
					{UserSessionID: 2, DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", UserAgent: "curl/8.5.0"},
				},
				"page":  "1",
				"query": "",
			},
			endURL: "/admin/users/7/sessions",
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{
					{UserSessionID: 1, UserID: 7, UserEmail: "admin@example.com", DeviceName: markup, DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "curl/8.5.0", IsCurrent: true, OwnerCanChange: true},
					{UserSessionID: 2, UserID: 8, UserEmail: "someone@example.com", DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", UserAgent: "curl/8.5.0", OwnerCanChange: true},
				},
			},
			endURL: "/admin/clients/3/user-sessions/delete",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.NotContains(t, out, markup, "the device label must never reach the page as markup")
			assert.Regexp(t, `data-end-session="1" data-dialog="endCurrentSession" data-confirm="[^"]*&lt;script&gt;alert\(1\)&lt;/script&gt; Computador Linux`, out,
				"the device in use asks in its own dialog, its label escaped and localized in the sentence")
			assert.Regexp(t, `data-end-session="2" data-dialog="endSession" data-confirm="[^"]*Firefox 128 Computador Windows`, out)
			assert.Contains(t, out, `Firefox 128 Computador Windows</span></button>`,
				"the accessible button name carries the localized device label")
			assert.Contains(t, out, `id="endSession_modalDialog"`)
			assert.Contains(t, out, `id="endCurrentSession_modalDialog"`)
			assert.Regexp(t, `id="endCurrentSession_btnModal2" class="button button-danger">Encerrar sessão e sair</button>`, out,
				"ending the session in use says it signs out")
			assert.Contains(t, out, `id="sessions-status" role="status" data-end-url="`+tc.endURL+`"`,
				"the status region names the route the session is ended through")
		})
	}

	script, err := fs.ReadFile(web.StaticFS(), "pages/user-sessions.js")
	require.NoError(t, err)
	assert.Contains(t, string(script), `showModalDialog(button.dataset.dialog, sessionsStatus.dataset.confirmTitle, button.dataset.confirm,`,
		"the sentence reaches the dialog as its plain message, which is drawn as text")
	assert.Contains(t, string(script), `url: status.dataset.endUrl,`,
		"the session is ended through the route the page names")
}

// Decision 8 (#1107): both admin session pages mark a kept session with a "Kept signed in" badge
// beside its device, following "This device" when also current.
func TestRender_AdminSessionPages_MarkKeptSignedInSessions(t *testing.T) {
	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"sessions": []render.SessionInfo{
					{UserSessionID: 1, DeviceName: "Chrome 130", DeviceType: "Desktop", DeviceOS: "Linux", IsCurrent: true, KeptSignedIn: true},
					{UserSessionID: 2, DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", KeptSignedIn: true},
					{UserSessionID: 3, DeviceName: "Safari 17", DeviceType: "Mobile", DeviceOS: "iOS"},
				},
				"page":  "1",
				"query": "",
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{
					{UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com", DeviceName: "Chrome 130", DeviceType: "Desktop", DeviceOS: "Linux", IsCurrent: true, KeptSignedIn: true},
					{UserSessionID: 2, UserID: 8, UserEmail: "other@example.com", DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", KeptSignedIn: true},
					{UserSessionID: 3, UserID: 9, UserEmail: "third@example.com", DeviceName: "Safari 17", DeviceType: "Mobile", DeviceOS: "iOS"},
				},
			},
		},
	} {
		t.Run(tc.name+" (en)", func(t *testing.T) {
			out := renderMenuPageIn(t, tc.page, tc.bind, "en", false)

			assert.Equal(t, 2, strings.Count(out, `<span class="tag ms-1">Kept signed in</span>`),
				"%s: only the two kept sessions carry the Kept signed in label", tc.page)
			assert.Regexp(t, `<bdi>Chrome 130 Desktop Linux</bdi>\s*<span class="tag tag-note ms-1">This device</span>\s*<span class="tag ms-1">Kept signed in</span>`, out,
				"%s: a current kept session renders Kept signed in after This device", tc.page)
			assert.Regexp(t, `<bdi>Firefox 128 Desktop Windows</bdi>\s*<span class="tag ms-1">Kept signed in</span>`, out,
				"%s: a non-current kept session renders Kept signed in beside its device", tc.page)
			assert.Regexp(t, `<bdi>Safari 17 Mobile iOS</bdi>\s*</td>`, out,
				"%s: an unticked session renders no marker beside its device", tc.page)
		})

		t.Run(tc.name+" (pt-BR)", func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Equal(t, 2, strings.Count(out, `<span class="tag ms-1">Mantido conectado</span>`),
				"%s: the Kept signed in label is localized in pt-BR", tc.page)
			assert.Regexp(t, `<bdi>Chrome 130 Computador Linux</bdi>`, out)
			assert.Regexp(t, `<bdi>Safari 17 Dispositivo móvel iOS</bdi>`, out)
		})
	}
}

// Decision 8 (#1048, #1170): both admin session pages localize synthesized device categories
// ("Desktop", "Mobile", "Tablet", "unknown") and the "Unknown" fallback across the Device cell,
// confirmation sentences, and accessible button names, isolating raw parts in RTL while leaving
// unfamiliar strings and raw User-Agent tooltips intact.
func TestRender_AdminSessionPages_LocalizeDeviceCategories(t *testing.T) {
	type sessionFixture struct {
		id         int64
		name       string
		deviceType string
		os         string
		ua         string
	}
	fixtures := []sessionFixture{
		{id: 1, name: "Chrome 120", deviceType: "Desktop", os: "Linux", ua: "Mozilla/5.0 (X11; Linux)"},
		{id: 2, name: "Safari 17", deviceType: "Mobile", os: "iOS", ua: "Mozilla/5.0 (iPhone)"},
		{id: 3, name: "Safari 17", deviceType: "Tablet", os: "iOS", ua: "Mozilla/5.0 (iPad)"},
		{id: 4, name: "curl 8.5.0", deviceType: "unknown", os: "", ua: "curl/8.5.0"},
		{id: 5, name: "Unknown", deviceType: "Desktop", os: "Linux", ua: "(comment)"},
		{id: 6, name: "Unknown", deviceType: "unknown", os: "", ua: ""},
		{id: 7, name: "Unknown Browser", deviceType: "SmartTV", os: "FreeBSD", ua: "SmartTV/1.0"},
		{id: 8, name: "Chrome 120", deviceType: "", os: "", ua: "Chrome/120"},
		{id: 9, name: "", deviceType: "", os: "", ua: ""},
	}

	makeRenderSessions := func() []render.SessionInfo {
		out := make([]render.SessionInfo, 0, len(fixtures))
		for _, f := range fixtures {
			out = append(out, render.SessionInfo{
				UserSessionID: f.id,
				DeviceName:    f.name,
				DeviceType:    f.deviceType,
				DeviceOS:      f.os,
				UserAgent:     f.ua,
			})
		}
		return out
	}
	makeClientSessions := func() []adminclienthandlers.SessionInfo {
		out := make([]adminclienthandlers.SessionInfo, 0, len(fixtures))
		for _, f := range fixtures {
			out = append(out, adminclienthandlers.SessionInfo{
				UserSessionID:  f.id,
				UserID:         7,
				UserEmail:      "alice@example.com",
				DeviceName:     f.name,
				DeviceType:     f.deviceType,
				DeviceOS:       f.os,
				UserAgent:      f.ua,
				OwnerCanChange: true,
			})
		}
		return out
	}

	pages := []struct {
		name string
		page string
		bind func() map[string]interface{}
	}{
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: func() map[string]interface{} {
				return map[string]interface{}{
					"user":      &api.UserResponse{ID: 7, Email: "alice@example.com"},
					"callerCan": api.UserCallerCanResponse{Change: true},
					"sessions":  makeRenderSessions(),
					"page":      "1",
					"query":     "",
				}
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: func() map[string]interface{} {
				return map[string]interface{}{
					"client":   &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
					"sessions": makeClientSessions(),
				}
			},
		},
	}

	for _, p := range pages {
		t.Run(p.name+" (ja)", func(t *testing.T) {
			out := renderMenuPageIn(t, p.page, p.bind(), "ja", true)

			wantCells := []string{
				`<bdi>Chrome 120 デスクトップ Linux</bdi>`,
				`<bdi>Safari 17 モバイル iOS</bdi>`,
				`<bdi>Safari 17 タブレット iOS</bdi>`,
				`<bdi>curl 8.5.0 不明</bdi>`,
				`<bdi>不明 デスクトップ Linux</bdi>`,
				`<bdi>不明</bdi>`,
				`<bdi>Unknown Browser SmartTV FreeBSD</bdi>`,
				`<bdi>Chrome 120</bdi>`,
				`<bdi></bdi>`,
			}
			for _, cell := range wantCells {
				assert.Contains(t, out, cell)
			}

			assert.Regexp(t, `data-end-session="3"[^>]*data-confirm="[^"]*Safari 17 タブレット iOS`, out)
			assert.Contains(t, out, `Safari 17 タブレット iOS</span></button>`)
			assert.Regexp(t, `data-end-session="4"[^>]*data-confirm="[^"]*curl 8\.5\.0 不明`, out)
			assert.Contains(t, out, `curl 8.5.0 不明</span></button>`)
			assert.Regexp(t, `data-end-session="6"[^>]*data-confirm="[^"]*不明`, out)
			assert.NotContains(t, out, `不明 不明`, "both unknown fallbacks must not duplicate the word")
			assert.Regexp(t, `data-end-session="7"[^>]*data-confirm="[^"]*Unknown Browser SmartTV FreeBSD`, out)

			assert.Contains(t, out, `title="Mozilla/5.0 (iPad)"`)
			assert.NotContains(t, out, consoleLRI)
			assert.NotContains(t, out, consoleFSI)
		})

		t.Run(p.name+" (ar)", func(t *testing.T) {
			out := renderMenuPageIn(t, p.page, p.bind(), "ar", true)

			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Chrome 120`+consolePDI+` سطح المكتب `+consoleLRI+`Linux`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Safari 17`+consolePDI+` جوال `+consoleLRI+`iOS`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Safari 17`+consolePDI+` جهاز لوحي `+consoleLRI+`iOS`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`curl 8.5.0`+consolePDI+` غير معروف</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">غير معروف سطح المكتب `+consoleLRI+`Linux`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">غير معروف</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Unknown Browser`+consolePDI+` `+consoleLRI+`SmartTV`+consolePDI+` `+consoleLRI+`FreeBSD`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Chrome 120`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `title="`+consoleLRI+`Mozilla/5.0 (iPad)`+consolePDI+`"`)
		})
	}
}
