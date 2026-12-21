package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/countries"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/locales"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/phonecountries"
	"github.com/leodip/goiabada/core/timezones"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The user permissions page draws the grants it loaded as rows, which permission-list.js reads
// once, as it loads, and sends with every save (#428).
func TestRender_AdminUsersPermissions_SendsTheLoadedList(t *testing.T) {
	out := renderMenuPage(t, "/admin_users_permissions.html", map[string]interface{}{
		"user":      &api.UserResponse{ID: 5, Email: "someone@example.com"},
		"callerCan": api.UserCallerCanResponse{Change: true},
		"granted": []struct {
			ID               int64
			Scope            string
			IsAdministrative bool
		}{{ID: 3, Scope: "some-resource:read"}, {ID: 4, Scope: "some-resource:write"}},
		"resources":         []render.Choice{},
		"page":              "2",
		"query":             "",
		"savedSuccessfully": false,
	})

	assert.Contains(t, out, `<tr data-id="3">`)
	assert.Contains(t, out, `<tr data-id="4">`)
	assert.Contains(t, out, `data-save-url="/admin/users/5/permissions" data-reload-url="/admin/users/5/permissions?page=2"`)
	assert.Contains(t, out, `data-list-key="assignedPermissionsIds" data-expected-key="expectedPermissionIds"`)
	assert.NotContains(t, out, "data-owner-key", "the route names the user, so the body does not")
	assert.Contains(t, out, `src="/static/pages/permission-list.js`)
	assertListScriptSendsTheLoadedList(t, "pages/permission-list.js", "loadedIds", "grantedIds()")
}

// The user groups page draws the memberships it loaded as rows, which user-groups.js reads once, as
// it loads, and sends with every save, so the auth server can refuse a save from an outdated page
// rather than undo another administrator's change (#428).
func TestRender_AdminUsersGroups_SendsTheLoadedList(t *testing.T) {
	out := renderMenuPage(t, "/admin_users_groups.html", map[string]interface{}{
		"user":      &api.UserResponse{ID: 5, Email: "someone@example.com"},
		"callerCan": api.UserCallerCanResponse{Change: true},
		"memberships": []struct {
			ID              int64
			GroupIdentifier string
		}{{ID: 3, GroupIdentifier: "admins"}, {ID: 4, GroupIdentifier: "auditors"}},
		"groupChoices":      []render.Choice{{ID: 3, Identifier: "admins", Label: "admins"}},
		"page":              "",
		"query":             "",
		"savedSuccessfully": false,
	})

	assert.Contains(t, out, `<tr data-id="3">`)
	assert.Contains(t, out, `<tr data-id="4">`)
	assert.Contains(t, out, `<a class="text-link" href="/admin/groups/4/settings"><bdi dir="ltr">auditors</bdi></a>`)
	assert.Contains(t, out, `data-list-key="assignedGroupsIds" data-expected-key="expectedGroupIds"`)
	assert.Contains(t, out, `src="/static/pages/user-groups.js`)
	assertListScriptSendsTheLoadedList(t, "pages/user-groups.js", "loadedGroupIds", "memberOf()")
}

// TestRender_AdminUsersPaginator is the template hop of the paginator (#271): the partial reads a
// *pagination.Paginator, so what needs proving is that a Go template resolves its exported fields,
// and that addURLParam turns them into page links.
//
// 73 users at 10 a page on page 4 is 8 pages, which exercises both ends of the bar at once:
// "1 2 3 [4] 5 6 ...". The lone "1" is decision 3's rule, the one place this change departs from
// the library, which would have put dots there and left page 1 reachable only by walking back.
func TestRender_AdminUsersPaginator(t *testing.T) {
	out := renderMenuPage(t, "/admin_users.html", map[string]interface{}{
		"pageResult": adminuserhandlers.PageResult{
			// Subject is left empty: the row only has to render.
			Users:    []api.UserResponse{{ID: 1, Username: "alice", Email: "alice@example.com"}},
			Total:    73,
			Query:    "",
			Page:     4,
			PageSize: 10,
		},
		"paginator":     pagination.New(73, 10, 4, 5),
		"paginatorLink": "/admin/users",
	})

	// Page 1 is a link, not dots. Reverting the rule renders "..." here instead.
	assert.Contains(t, out, `href="/admin/users?page=1"`)
	assert.Contains(t, out, `href="/admin/users?page=2"`)
	assert.Contains(t, out, `href="/admin/users?page=6"`)

	// One set of dots, at the trailing end, standing for pages 7 and 8, hidden from assistive
	// technology since it is no page.
	assert.Equal(t, 1, strings.Count(out, `<span class="pager-item" aria-hidden="true">…</span>`), "expected exactly one ellipsis in the bar")

	// Pages 3 and 5 are each a number link and an arrow target, so two occurrences each. That
	// count is what says Previous and Next resolved at all: a field the template cannot read
	// renders as nothing and would leave one.
	assert.Equal(t, 2, strings.Count(out, `href="/admin/users?page=3"`), "page 3 as a number and as the back arrow")
	assert.Equal(t, 2, strings.Count(out, `href="/admin/users?page=5"`), "page 5 as a number and as the forward arrow")

	// The current page is marked as such, and is its number's only link.
	assert.Contains(t, out, `<a class="pager-item" aria-current="page" href="/admin/users?page=4">4</a>`)
	assert.Equal(t, 1, strings.Count(out, `href="/admin/users?page=4"`))

	// The -1 sentinel must never reach addURLParam: it means "ellipsis", not a page.
	assert.NotContains(t, out, "page=-1")

	// A search's pages carry the search as the handler encoded it, a plus-addressed email's "+" as
	// %2B, so the next page searches for the same address rather than for one with a space in it.
	searched := renderMenuPage(t, "/admin_users.html", map[string]interface{}{
		"pageResult": adminuserhandlers.PageResult{
			Users:    []api.UserResponse{{ID: 1, Username: "ana", Email: "ana+test@example.com"}},
			Total:    23,
			Query:    "ana+test@example.com",
			Page:     1,
			PageSize: 10,
		},
		"paginator":     pagination.New(23, 10, 1, 5),
		"paginatorLink": "/admin/users?query=ana%2Btest%40example.com",
	})
	assert.Contains(t, searched, `href="/admin/users?page=2&amp;query=ana%2Btest%40example.com"`)
}

// The two admin user pages that read a timestamp and a full name off the bind. Neither was covered
// here before #350, and between them they carry every template edit the user family's move made:
// the created-at and last-updated cells, which read a *time.Time where they read a sql.NullTime's
// two fields; the full-name cell, which reads a value the handler assembles where it called a
// method on the model; and the delete page's memberships list, which now ranges over groups the
// handler loaded instead of a field the API never filled.
//
// A page that renders is the whole claim: RenderTemplate fails on a field the bind lacks,
// which is the bug this package exists for and the one a DTO swap is most likely to reach.
func TestRender_AdminUserDetails(t *testing.T) {
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updatedAt := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

	out := renderMenuPage(t, "/admin_users_details.html", map[string]interface{}{
		"user": &api.UserResponse{
			ID: 7, Subject: "3f2a1c4e-5b6d-4e8f-9a0b-1c2d3e4f5a6b", Username: "jdoe",
			Email: "jane@example.com", Enabled: true,
			CreatedAt: &createdAt, UpdatedAt: &updatedAt,
		},
		"userFullName":      "Jane Q Doe",
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
		"userCreated":       false,
	})

	assert.Contains(t, out, "jane@example.com")
	assert.Contains(t, out, "Jane Q Doe")

	// The user's id, the number the audit log names users by, is the list's first entry, under
	// the label the audit log's User ID box carries (#780).
	assert.Regexp(t, `<dl class="detail-list">\s*<dt>ID do usuário</dt>\s*<dd class="font-mono text-sm"><bdi dir="ltr">7</bdi></dd>`, out)

	// Both cells render through DateTime, in pt-BR's catalog layout: this page's dates were
	// "02 Jan 2026 03:04:05 UTC" under every locale, month name and all, because the layout
	// lived in the template and Go's time.Format has no locale (#373, decision 8).
	assert.Contains(t, out, ">02/01/2026 03:04<", "the created-at cell renders from the *time.Time")
	assert.Contains(t, out, ">04/03/2026 05:06<", "and so does the last-updated cell")
	assert.NotContains(t, out, "Jan 2026", "an English month name is what the old layout produced")
}

// A user whose timestamps are absent renders an empty cell rather than the year 1: the guard in
// front of each Format call is what stops a nil pointer ending the page in a 500.
func TestRender_AdminUserDetailsWithNoTimestamps(t *testing.T) {
	out := renderMenuPage(t, "/admin_users_details.html", map[string]interface{}{
		"user":              &api.UserResponse{ID: 7, Email: "jane@example.com"},
		"userFullName":      "",
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
		"userCreated":       false,
	})

	assert.NotContains(t, out, "0001", "an absent timestamp must render as nothing, not as the zero time")
}

// Users without an email address show muted "Not set" (matching Name and Username) rather than an
// empty <dd> on Details (both writable and read-only) and Delete (#1243).
func TestRender_AdminUserDetailsAndDelete_EmptyEmailShowsNotSet(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true, SignInIdentifier: "username", EmailCollection: "optional"}
	user := &api.UserResponse{ID: 7, Subject: "3f2a1c4e-5b6d-4e8f-9a0b-1c2d3e4f5a6b", Username: "AdminNoMail", Email: "", Enabled: true}

	for _, tc := range []struct {
		name  string
		scope string
	}{
		{"details writable", "openid authserver:manage"},
		{"details read-only", "openid authserver:read-users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderPageWithScope(t, sharedRenderer, "/admin/users/7/details", "/layouts/menu_layout.html", "/admin_users_details.html", map[string]interface{}{
				"user":      user,
				"callerCan": api.UserCallerCanResponse{Change: tc.scope == "openid authserver:manage"},
				"page":      "1",
				"query":     "",
			}, nil, tc.scope, "en", settings)
			assert.Contains(t, out, `<dd class="break-words"><span class="text-ink-muted">Not set</span></dd>`)
			assert.NotContains(t, out, `<bdi dir="ltr"></bdi>`)
		})
	}

	t.Run("delete page", func(t *testing.T) {
		out := renderPageWith(t, "/admin/users/7/delete", "/layouts/menu_layout.html", "/admin_users_delete.html", map[string]interface{}{
			"user":      user,
			"callerCan": api.UserCallerCanResponse{Change: true},
			"groups":    []api.GroupResponse{},
			"page":      "1",
			"query":     "",
		}, nil, "en", settings)
		assert.Contains(t, out, `<dd class="break-words"><span class="text-ink-muted">Not set</span></dd>`)
		assert.NotContains(t, out, `<bdi dir="ltr"></bdi>`)
	})
}

// /admin/users/new displays a descriptive lead sentence for every identifier policy rather than a
// raw dropdown option label (#1243).
func TestRender_AdminUsersNew_LeadSentencePerIdentifierPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		collection string
		wantLead   string
	}{
		{
			name: "email", mode: "email", collection: "required",
			wantLead: "Create the account with an email address. You can fill in the rest of the profile once it's created.",
		},
		{
			name: "username required", mode: "username", collection: "required",
			wantLead: "Create the account with a username and an email address. You can fill in the rest of the profile once it's created.",
		},
		{
			name: "username optional", mode: "username", collection: "optional",
			wantLead: "Create the account with a username and an optional email address. You can fill in the rest of the profile once it's created.",
		},
		{
			name: "username none", mode: "username", collection: "none",
			wantLead: "Create the account with a username. You can fill in the rest of the profile once it's created.",
		},
		{
			name: "email or username", mode: "email_or_username", collection: "optional",
			wantLead: "Create the account with an email address, a username, or both. You can fill in the rest of the profile once it's created.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := &api.PublicSettingsResponse{
				AppName: "Test", SMTPEnabled: true,
				SignInIdentifier: tc.mode, EmailCollection: tc.collection,
			}
			out := html.UnescapeString(renderPageWith(t, "/admin/users/new", "/layouts/menu_layout.html", "/admin_users_new.html", map[string]interface{}{
				"smtpEnabled":     true,
				"setPasswordType": api.SetPasswordTypeNow,
				"page":            "1",
				"query":           "",
			}, nil, "en", settings))
			assert.Contains(t, out, `<p class="page-lead">`+tc.wantLead+`</p>`)
		})
	}
}

// The delete confirmation, which is the one page in this change whose output moves for a real
// user: the memberships row listed "none" for everybody before, and lists what deleting the user
// will discard now (#350, deferred decision 1).
func TestRender_AdminUserDelete(t *testing.T) {
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	out := renderMenuPage(t, "/admin_users_delete.html", map[string]interface{}{
		"user": &api.UserResponse{
			ID: 7, Subject: "3f2a1c4e-5b6d-4e8f-9a0b-1c2d3e4f5a6b", Username: "jdoe",
			Email: "jane@example.com", CreatedAt: &createdAt,
		},
		"userFullName": "Jane Q Doe",
		"groups": []api.GroupResponse{
			{ID: 2, GroupIdentifier: "admins"},
			{ID: 3, GroupIdentifier: "site-viewers"},
		},
		"page":  "1",
		"query": "",
	})

	assert.Contains(t, out, "Jane Q Doe")
	assert.Contains(t, out, ">02/01/2026 03:04<", "the created-at cell is localized (#373)")
	assert.NotContains(t, out, "Jan 2026", "an English month name is what the old layout produced")
	assert.Contains(t, out, "admins", "the memberships the deletion discards have to be on the page")
	assert.Contains(t, out, "site-viewers")
	assert.NotContains(t, out, ">Nenhum<", "with two groups listed, the none arm must not also render")
	assert.Contains(t, out, "navegadores lembrados", "the deletion summary names remembered browsers in Portuguese")

	enOut := html.UnescapeString(renderMenuPageIn(t, "/admin_users_delete.html", map[string]interface{}{
		"user": &api.UserResponse{
			ID: 7, Subject: "3f2a1c4e-5b6d-4e8f-9a0b-1c2d3e4f5a6b", Username: "jdoe",
			Email: "jane@example.com", CreatedAt: &createdAt,
		},
		"userFullName": "Jane Q Doe",
		"groups":       []api.GroupResponse{},
		"page":         "1",
		"query":        "",
	}, "en", true))
	assert.Contains(t, enOut,
		"Deleting this user will also delete everything linked to them, including their permissions, group memberships, attributes, consents, sessions and remembered browsers. They'll no longer be able to sign in.")
}

// The none arm, which is what every user saw before the fix and what a user in no groups sees now.
func TestRender_AdminUserDeleteWithNoGroups(t *testing.T) {
	out := renderMenuPage(t, "/admin_users_delete.html", map[string]interface{}{
		"user":         &api.UserResponse{ID: 7, Email: "jane@example.com"},
		"userFullName": "",
		"groups":       []api.GroupResponse{},
		"page":         "1",
		"query":        "",
	})

	assert.Contains(t, out, "jane@example.com")
	assert.Contains(t, out, ">Nenhum</span>", "a user in no groups still gets the row's none arm")
}

// The Authentication tab says when the user's authenticator is disabled after 100 wrong codes in a
// row, beside the switch that is the remedy, which the switch names in its description: otpEnabled
// alone still reads on, and every code is refused (#489). The remedy it gives sets a new password in
// the same save, since turning the switch off alone lets the known password sign in. It says nothing
// of the kind otherwise.
func TestRender_AdminUsersAuthentication_SaysWhenTheAuthenticatorIsDisabled(t *testing.T) {
	const notice = `id="otpAuthenticatorDisabled"`
	const disabledText = "The user's authenticator was disabled after 100 wrong one-time codes in a row, so every code is refused, the right one included. Someone who knew their password, or held one of their sessions, sent those codes, so treat the password as known. To let the user back in, set a new password and turn two-factor authentication off in the same save. They can then sign in with the new password and set up a new authenticator."
	const otpHint = "Clear it to turn two-factor authentication off. Only the user can turn it on again, from their account."

	for _, tc := range []struct {
		name       string
		disabled   bool
		otpEnabled bool
	}{
		{name: "disabled and checked", disabled: true, otpEnabled: true},
		{name: "disabled and unchecked", disabled: true, otpEnabled: false},
		{name: "working and checked", disabled: false, otpEnabled: true},
		{name: "working and unchecked", disabled: false, otpEnabled: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_users_authentication.html", map[string]interface{}{
				"user": &api.UserResponse{ID: 5, Email: "someone@example.com", OTPEnabled: true,
					OTPAuthenticatorDisabled: tc.disabled},
				"callerCan":         api.UserCallerCanResponse{Change: true},
				"otpEnabled":        tc.otpEnabled,
				"page":              "",
				"query":             "",
				"savedSuccessfully": false,
			}, "en", true)

			wantDescriptions := []checkRowDescription{{
				id:    "otpEnabledHint",
				class: "field-hint",
				text:  otpHint,
			}}
			if tc.disabled {
				wantDescriptions = append([]checkRowDescription{{
					id:         "otpAuthenticatorDisabled",
					class:      "notice-caution",
					text:       disabledText,
					outsideRow: true,
				}}, wantDescriptions...)
			}
			assertCheckRow(t, out, checkRowWant{
				inputID:     "otpEnabled",
				name:        "otpEnabled",
				checked:     tc.otpEnabled,
				labelID:     "otpEnabledLabel",
				labelText:   "Enabled",
				describedBy: wantDescriptions,
			})

			if !tc.disabled {
				assert.NotContains(t, out, notice)
				return
			}
			assert.Contains(t, out, notice)
			assert.Contains(t, out, "100 wrong one-time codes in a row")
			assert.Contains(t, out, "set a new password and turn two-factor authentication off in the same save",
				"the password whoever sent the codes knew is replaced before the password alone signs in")
			assert.NotContains(t, out, "Only someone who knew their password",
				"a browser holding one of the user's sessions reaches the code form without the password")
		})
	}
}

func TestRender_AdminUsersCheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	t.Run("new user", func(t *testing.T) {
		for _, checked := range []bool{true, false} {
			out := renderMenuPageIn(t, "/admin_users_new.html", map[string]interface{}{
				"emailVerified": checked,
				"page":          "1",
				"query":         "",
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "emailVerified",
				name:      "emailVerified",
				checked:   checked,
				labelID:   "emailVerifiedLabel",
				labelText: "Email verified",
				describedBy: []checkRowDescription{{
					id:    "emailVerifiedHint",
					class: "field-hint",
					text:  "Whether the user has shown they own this address. Clients receive it in the email_verified claim.",
				}},
			})
		}
	})

	for _, tc := range []struct {
		name         string
		access, idOK bool
	}{
		{name: "access only", access: true, idOK: false},
		{name: "id only", access: false, idOK: true},
	} {
		t.Run("user attribute add/"+tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_users_attributes_add.html", map[string]interface{}{
				"user":                 &api.UserResponse{ID: 5, Email: "jane@example.com"},
				"callerCan":            api.UserCallerCanResponse{Change: true},
				"includeInAccessToken": tc.access,
				"includeInIdToken":     tc.idOK,
				"page":                 "1",
				"query":                "",
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInAccessToken",
				name:      "includeInAccessToken",
				checked:   tc.access,
				labelID:   "includeInAccessTokenLabel",
				labelText: "Include in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeInAccessTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of the access token, when a client asks for the attributes scope.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInIdToken",
				name:      "includeInIdToken",
				checked:   tc.idOK,
				labelID:   "includeInIdTokenLabel",
				labelText: "Include in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeInIdTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of the ID token and of /userinfo, when a client asks for the attributes scope.",
				}},
			})
		})

		t.Run("user attribute edit/"+tc.name, func(t *testing.T) {
			attr := api.UserAttributeResponse{
				ID:                   7,
				Key:                  "dept",
				Value:                "engineering",
				IncludeInAccessToken: tc.access,
				IncludeInIDToken:     tc.idOK,
			}
			out := renderMenuPageIn(t, "/admin_users_attributes_edit.html", map[string]interface{}{
				"user":            &api.UserResponse{ID: 5, Email: "jane@example.com"},
				"callerCan":       api.UserCallerCanResponse{Change: true},
				"storedAttribute": attr,
				"attribute":       attr,
				"page":            "1",
				"query":           "",
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInAccessToken",
				name:      "includeInAccessToken",
				checked:   tc.access,
				labelID:   "includeInAccessTokenLabel",
				labelText: "Include in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeInAccessTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of the access token, when a client asks for the attributes scope.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInIdToken",
				name:      "includeInIdToken",
				checked:   tc.idOK,
				labelID:   "includeInIdTokenLabel",
				labelText: "Include in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeInIdTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of the ID token and of /userinfo, when a client asks for the attributes scope.",
				}},
			})
		})
	}
}

// Every page of a user opens with the user header, which links to that user's audit events: the
// audit log filtered by their id (#780, decision 8). Beside it, Download data is a form posting to
// the user's export route, not a link, so another site cannot start the download (#781 decision 7).
func TestRender_AdminUserHeaderLinksToTheUsersAuditEventsAndDownloadsTheirData(t *testing.T) {
	out := renderMenuPage(t, "/admin_users_details.html", map[string]interface{}{
		"user":              &api.UserResponse{ID: 7, Email: "jane@example.com", Enabled: true},
		"userFullName":      "",
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
		"userCreated":       false,
	})

	assert.Contains(t, out, `<div class="page-actions">
    <a class="button" href="/admin/settings/audit-log-viewer?userId=7">Mostrar eventos de auditoria</a>
    <form method="post" action="/admin/users/7/export">
      <button class="button" type="submit">Baixar dados</button>
    </form>
  </div>`)
}

// The button reads as the UI guide words a button, what it does, in English too.
func TestRender_AdminUserHeaderDownloadDataInEnglish(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_users_details.html", map[string]interface{}{
		"user":              &api.UserResponse{ID: 7, Email: "jane@example.com", Enabled: true},
		"userFullName":      "",
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
		"userCreated":       false,
	}, "en", true)

	assert.Contains(t, out, `<button class="button" type="submit">Download data</button>`)
}

// A new user whose setup email could not be sent is shown with a warning and what to do: set a
// password on the Authentication tab, and, only for a verified address, have the user use the
// sign-in page's forgot-password link once email works, since that link goes only to a verified
// address (#725 decision 12).
func TestRender_AdminUserDetailsWarnsOfASetupEmailNotSent(t *testing.T) {
	const notSent = "The setup email couldn&#39;t be sent, so the user can&#39;t sign in yet."
	const setPassword = "Set a password for them on the Authentication tab."
	const forgotPassword = "Or, once email works, ask them to select &#34;Forgot your password?&#34; on the sign-in page."

	page := func(emailVerified, setupEmailNotSent bool) string {
		return renderMenuPageIn(t, "/admin_users_details.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 7, Email: "jane@example.com", EmailVerified: emailVerified},
			"userFullName":      "",
			"page":              "",
			"query":             "",
			"savedSuccessfully": false,
			"userCreated":       true,
			"setupEmailNotSent": setupEmailNotSent,
		}, "en", true)
	}

	verified := page(true, true)
	assert.Contains(t, verified, notSent)
	assert.Contains(t, verified, setPassword)
	assert.Contains(t, verified, forgotPassword)

	unverified := page(false, true)
	assert.Contains(t, unverified, notSent)
	assert.Contains(t, unverified, setPassword)
	assert.NotContains(t, unverified, "Forgot your password?", "a forgot-password link is not sent to an unverified address")

	sent := page(true, false)
	assert.NotContains(t, sent, notSent)
	assert.NotContains(t, sent, setPassword)
}

type userAttributesRenderAPI struct {
	user       *api.UserResponse
	attributes []api.UserAttributeResponse
}

func (a *userAttributesRenderAPI) DeleteUserAttribute(_ context.Context, _ string, _ int64) error {
	return nil
}

func (a *userAttributesRenderAPI) GetUserAttributesByUserID(_ context.Context, _ string, _ int64) ([]api.UserAttributeResponse, error) {
	return a.attributes, nil
}

func (a *userAttributesRenderAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

// The user attributes page through its real handler and renderer: attribute DTO rows, token tags,
// escaping of stored keys/values and the search query carried into add/edit links, and the empty
// state when the user has no attributes.
func TestRender_AdminUserAttributes(t *testing.T) {
	serve := func(attrs []api.UserAttributeResponse, target string) string {
		t.Helper()
		handler := adminuserhandlers.HandleAttributesGet(
			render.New(web.TemplateFS(), web.StaticFS()),
			&userAttributesRenderAPI{
				user:       &api.UserResponse{ID: 5, Email: "jane@example.com"},
				attributes: attrs,
			},
		)
		req := handlertest.Request(http.MethodGet, target,
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{
					AccessToken: handlertest.AccessToken,
					Scope:       "openid authserver:manage",
				},
			}),
			handlertest.WithPathValue("userId", "5"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithLocale("en"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	t.Run("with attributes", func(t *testing.T) {
		out := serve([]api.UserAttributeResponse{
			{ID: 7, Key: `team"<x>`, Value: "<script>alert(1)</script>", UserID: 5, IncludeInAccessToken: true, IncludeInIDToken: true},
			{ID: 8, Key: "note", Value: "plain", UserID: 5},
		}, `/admin/users/5/attributes?page=2&query=ana%2Btest%22%3E%3Csvg%3E`)

		assert.Contains(t, out, `href="/admin/users/5/attributes/add?page=2&query=ana%2btest%22%3e%3csvg%3e"`)
		assert.Contains(t, out, `href="/admin/users/5/attributes/edit/7?page=2&query=ana%2btest%22%3e%3csvg%3e"`)
		assert.NotContains(t, out, `"><svg>`, "untrusted query must stay URL-escaped inside href")
		assert.Contains(t, out, `<bdi dir="ltr">team&#34;&lt;x&gt;</bdi>`)
		assert.Contains(t, out, `<bdi>&lt;script&gt;alert(1)&lt;/script&gt;</bdi>`)
		assert.NotContains(t, out, "<script>alert(1)</script>", "stored attribute value must be HTML-escaped")
		assert.Contains(t, out, `data-action-url="/admin/users/5/attributes/remove/7"`)
		assert.Contains(t, out, `data-confirm="Remove the attribute team&#34;&lt;x&gt;?`)
		assert.Equal(t, 1, strings.Count(out, `<span class="tag">Access token</span>`))
		assert.Equal(t, 1, strings.Count(out, `<span class="tag">ID token</span>`))
		assert.Equal(t, 1, strings.Count(out, `<span class="text-ink-muted">Neither</span>`))
		assert.NotContains(t, out, "No attributes yet.")
	})

	t.Run("with none", func(t *testing.T) {
		out := serve([]api.UserAttributeResponse{}, "/admin/users/5/attributes?page=1")

		assert.Contains(t, out, "No attributes yet.")
		assert.NotContains(t, out, `id="attributesTable"`)
	})
}

func TestAdminAttributesEdit_LocalizedKeyPlacement(t *testing.T) {
	for _, page := range []struct {
		name     string
		template string
		data     func(key string, canChange bool) map[string]interface{}
	}{
		{
			name:     "user attribute",
			template: "/admin_users_attributes_edit.html",
			data: func(key string, canChange bool) map[string]interface{} {
				attr := api.UserAttributeResponse{ID: 7, Key: key, Value: "engineering"}
				return map[string]interface{}{
					"user":            &api.UserResponse{ID: 5, Email: "jane@example.com"},
					"callerCan":       api.UserCallerCanResponse{Change: canChange},
					"storedAttribute": attr,
					"attribute":       attr,
					"page":            "1",
					"query":           "",
					"appName":         "Goiabada",
				}
			},
		},
		{
			name:     "group attribute",
			template: "/admin_groups_attributes_edit.html",
			data: func(key string, canChange bool) map[string]interface{} {
				attr := api.GroupAttributeResponse{ID: 7, Key: key, Value: "engineering"}
				return map[string]interface{}{
					"group":           &api.GroupResponse{ID: 3, GroupIdentifier: "admins"},
					"callerCan":       api.GroupCallerCanResponse{Change: canChange},
					"storedAttribute": attr,
					"attribute":       attr,
					"appName":         "Goiabada",
				}
			},
		},
	} {
		for _, tc := range []struct {
			lang        string
			wantHeading string
			wantTitle   string
		}{
			{"en", `Edit attribute <span class="font-mono"><bdi dir="ltr">department</bdi></span>`, "Edit attribute department"},
			{"de", `Attribut <span class="font-mono"><bdi dir="ltr">department</bdi></span> bearbeiten`, "Attribut department bearbeiten"},
			{"ja", `属性 <span class="font-mono"><bdi dir="ltr">department</bdi></span> を編集`, "属性 department を編集"},
			{"ko", `<span class="font-mono"><bdi dir="ltr">department</bdi></span> 속성 편집`, "department 속성 편집"},
			{"hi", `एट्रिब्यूट <span class="font-mono"><bdi dir="ltr">department</bdi></span> बदलें`, "एट्रिब्यूट department बदलें"},
			{"sw", `Hariri sifa <span class="font-mono"><bdi dir="ltr">department</bdi></span>`, "Hariri sifa department"},
			{"ar", `تعديل السمة <span class="font-mono"><bdi dir="ltr">department</bdi></span>`, "تعديل السمة \u2066department\u2069"},
		} {
			t.Run(page.name+"/"+tc.lang, func(t *testing.T) {
				out := renderMenuPageIn(t, page.template, page.data("department", true), tc.lang, true)
				if !strings.Contains(out, `<h2 class="panel-title">`+tc.wantHeading+`</h2>`) {
					t.Errorf("heading mismatch for %s in %s:\nwant %q", page.template, tc.lang, tc.wantHeading)
				}
				if !strings.Contains(out, "<title>"+tc.wantTitle+" – ") {
					t.Errorf("title mismatch for %s in %s: want prefix %q", page.template, tc.lang, "<title>"+tc.wantTitle+" – ")
				}
			})
		}

		t.Run(page.name+"/de_readonly", func(t *testing.T) {
			out := renderMenuPageIn(t, page.template, page.data("department", false), "de", true)
			wantHeading := `<h2 class="panel-title">Attribut <span class="font-mono"><bdi dir="ltr">department</bdi></span> bearbeiten</h2>`
			if !strings.Contains(out, wantHeading) {
				t.Errorf("read-only heading mismatch for %s:\nwant %q", page.template, wantHeading)
			}
			if !strings.Contains(out, "<title>Attribut department bearbeiten – ") {
				t.Errorf("read-only title mismatch for %s", page.template)
			}
			if strings.Contains(out, `id="attributeKey"`) {
				t.Errorf("read-only view rendered edit input in %s", page.template)
			}
			if !strings.Contains(out, `<dl class="detail-list">`) {
				t.Errorf("read-only detail list missing in %s", page.template)
			}
		})

		t.Run(page.name+"/escapes_html", func(t *testing.T) {
			out := renderMenuPageIn(t, page.template, page.data(`<script>x</script>`, true), "de", true)
			if strings.Contains(out, `<script>x</script>`) {
				t.Fatalf("unescaped key rendered in %s", page.template)
			}
			wantHeading := `<h2 class="panel-title">Attribut <span class="font-mono"><bdi dir="ltr">&lt;script&gt;x&lt;/script&gt;</bdi></span> bearbeiten</h2>`
			if !strings.Contains(out, wantHeading) {
				t.Fatalf("escaped heading missing in %s:\nwant %q", page.template, wantHeading)
			}
			if !strings.Contains(out, "<title>Attribut &lt;script&gt;x&lt;/script&gt; bearbeiten – ") {
				t.Fatalf("escaped title missing in %s", page.template)
			}
		})
	}
}

func TestRender_AdminUsersSelfChangeRefused(t *testing.T) {
	const refusal = "Use Account to change your own email address, password or two-factor authentication."
	for _, tab := range []string{"email", "authentication"} {
		t.Run(tab, func(t *testing.T) {
			out := renderPageAt(t, "/admin/users/42/"+tab, "/layouts/menu_layout.html", "/admin_users_"+tab+".html", map[string]any{
				"user":          &api.UserResponse{ID: 42, Subject: "me", Email: "saved@example.com", OTPEnabled: true},
				"callerCan":     api.UserCallerCanResponse{Change: true},
				"email":         "refused@example.com",
				"emailVerified": true,
				"error":         refusal,
			}, map[string]any{"sub": "me"}, "en", false)
			assert.Contains(t, out, `class="notice notice-danger" role="alert"`)
			assert.Equal(t, 1, strings.Count(out, refusal))
			assert.NotContains(t, out, `id="btnSave"`)
			if tab == "email" {
				assert.NotContains(t, out, "refused@example.com")
				assert.Contains(t, out, `<dd>No</dd>`)
			} else {
				assert.Contains(t, out, "Two-factor authentication is on.")
				assert.Contains(t, out, `<form method="post" action="/auth/account/password">`)
				assert.Contains(t, out, `<form method="post" action="/auth/account/otp">`)
				assert.NotContains(t, out, `href="/account/change-password"`)
				assert.NotContains(t, out, `href="/account/otp"`)
			}
		})
	}
}

func TestRender_AdminUsersTabs_HidesEmailTabWhenCollectionNone(t *testing.T) {
	bind := map[string]interface{}{
		"user":              &api.UserResponse{ID: 7, Username: "alice", Enabled: true},
		"userFullName":      "",
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
		"userCreated":       false,
	}

	noneSettings := &api.PublicSettingsResponse{
		AppName:          "Test",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "none",
	}
	noneOut := renderPageWith(t, "/admin/users/7/details", "/layouts/menu_layout.html", "/admin_users_details.html", bind, nil, "en", noneSettings)
	assert.Contains(t, noneOut, `href="/admin/users/7/details`)
	assert.NotContains(t, noneOut, `href="/admin/users/7/email`)

	optionalSettings := &api.PublicSettingsResponse{
		AppName:          "Test",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "optional",
	}
	optionalOut := renderPageWith(t, "/admin/users/7/details", "/layouts/menu_layout.html", "/admin_users_details.html", bind, nil, "en", optionalSettings)
	assert.Contains(t, optionalOut, `href="/admin/users/7/email`)
}

func TestRender_AdminUsersAuthentication_RecoveryCodes(t *testing.T) {
	const action = "/admin/users/5/authentication/remove-recovery-codes"
	codes := &api.UserRecoveryCodesResponse{Total: 10, Remaining: 3, LockedOut: true}
	bind := map[string]any{
		"user":          &api.UserResponse{ID: 5, Subject: "target", Email: "someone@example.com"},
		"callerCan":     api.UserCallerCanResponse{Change: true},
		"recoveryCodes": codes, "page": "3", "query": "a&b",
	}
	for _, locale := range i18n.CatalogTags() {
		t.Run(locale, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_users_authentication.html", bind, locale, true)
			_, panel, found := strings.Cut(out, `id="recoveryCodes"`)
			require.True(t, found)
			assert.Contains(t, panel, "3 / 10")
			assert.Contains(t, panel, "notice-caution")
			assert.Contains(t, panel, action+"?page=3&amp;query=a%26b")
			assert.Contains(t, panel, `data-confirm-dialog="confirmRemoveRecoveryCodes"`)
			assert.NotContains(t, panel, "adminconsole.admin_users.authentication.")
			if locale == "en" {
				assert.Contains(t, panel, "Remove recovery codes")
			} else {
				assert.NotContains(t, panel, "Remove recovery codes")
			}
		})
	}
	codes.Remaining, codes.LockedOut = 0, false
	renderAs := func(scope, subject string) string {
		return renderPageWithScope(t, sharedRenderer, "/admin/users/5/authentication", "/layouts/menu_layout.html", "/admin_users_authentication.html", bind,
			jwt.MapClaims{"sub": subject}, "openid authserver:"+scope, "en", &api.PublicSettingsResponse{AppName: "Test"})
	}
	out := renderAs("support-users", "other")
	assert.Contains(t, out, "0 / 10")
	assert.Contains(t, out, action)
	assert.NotContains(t, renderAs("manage", "target"), action)
	readOnly := renderAs("read-users", "other")
	assert.Contains(t, readOnly, "0 / 10")
	assert.NotContains(t, readOnly, action)
	bind["callerCan"] = api.UserCallerCanResponse{}
	assert.NotContains(t, renderAs("support-users", "other"), action)
	bind["callerCan"] = api.UserCallerCanResponse{Change: true}
	codes.Total = 0
	bind["recoveryCodesRemoved"] = true
	out = renderAs("support-users", "other")
	assert.NotContains(t, out, action)
	_, panel, _ := strings.Cut(out, `id="recoveryCodes"`)
	assert.Contains(t, panel, "No recovery codes.")
	assert.Contains(t, panel, "Recovery codes removed.")
}

var (
	purposeAttrRe     = regexp.MustCompile(`\sautocomplete="([^"]*)"`)
	localeSelectRe    = regexp.MustCompile(`(?s)<select[^>]*\bid="locale"[^>]*>(.*?)</select>`)
	zoneOptionRe      = regexp.MustCompile(`<option value="([^"]*___[^"]*)"\s*(selected)?>`)
	numberFieldHintRe = regexp.MustCompile(`(?s)<input[^>]*\sname="phoneNumber"[^>]*>(.*?)<(?:input|button|select)\b`)
)

func controlTag(t *testing.T, page, id string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<(?:input|select)\b[^>]*\sid="` + regexp.QuoteMeta(id) + `"[^>]*>`).FindString(page)
	require.NotEmpty(t, m, "the page has no control with id %q", id)
	return m
}

func purposeOf(t *testing.T, page, id string) string {
	t.Helper()
	if m := purposeAttrRe.FindStringSubmatch(controlTag(t, page, id)); m != nil {
		return m[1]
	}
	return ""
}

func addressBind() map[string]interface{} {
	return map[string]interface{}{
		"user":              &api.UserResponse{ID: 7},
		"callerCan":         api.UserCallerCanResponse{Change: true},
		"address":           map[string]interface{}{"AddressCountry": "BR"},
		"countries":         countries.All(),
		"page":              "1",
		"query":             "",
		"savedSuccessfully": false,
	}
}

// The administrator's pages about another user declare none of WCAG 2.2 SC 1.3.5's input purposes,
// since they collect data about someone else and autofill would fill them with the administrator's
// own (#722).
func TestRender_AdminUserPagesDeclareNoInputPurposes(t *testing.T) {
	profile := renderMenuPage(t, "/admin_users_profile.html", profileBind())
	assert.Equal(t, "off", purposeOf(t, profile, "username"), "the user's username")
	assert.Empty(t, purposeOf(t, profile, "locale"), "the user's language and region")
	assert.Empty(t, purposeOf(t, profile, "zoneInfo"), "the user's time zone")

	address := renderMenuPage(t, "/admin_users_address.html", addressBind())
	assert.Empty(t, purposeOf(t, address, "addressCountry"), "the user's country")

	phone := renderMenuPage(t, "/admin_users_phone.html", phoneBind())
	assert.Empty(t, purposeOf(t, phone, "phoneCountryUniqueId"), "the user's phone country")
	assert.NotRegexp(t, `\sdata-calling-code=`, phone, "the user's phone country options")
}

// The admin user profile keeps dateOfBirth in machine YYYY-MM-DD format under pt-BR (#373 decision
// 8), labels locales by their native name with the stored locale selected (#432, #1195), selects
// the stored (country, zone) row rather than the first country sharing that zone (#432), and the
// admin user phone page hints how to type the international number under phoneNumber (#563
// decision 6).
func TestRender_AdminUsersProfile_DateOfBirthMachineFormatAndSelectors(t *testing.T) {
	t.Run("dateOfBirth stays machine format under pt-BR", func(t *testing.T) {
		born := time.Date(1990, 1, 2, 0, 0, 0, 0, time.UTC)
		out := renderMenuPage(t, "/admin_users_profile.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 7, Email: "someone@example.com", BirthDate: &born},
			"callerCan":         api.UserCallerCanResponse{Change: true},
			"timezones":         timezones.All(),
			"locales":           locales.All(),
			"page":              "1",
			"query":             "",
			"savedSuccessfully": false,
		})

		assert.Contains(t, out, `value="1990-01-02"`,
			"the dateOfBirth input must stay the machine format the server parses back")
		assert.NotContains(t, out, `value="02/01/1990"`,
			"the catalog layout here would break the form's round trip")
	})

	t.Run("locales are labelled by native name and stored locale is selected", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_users_profile.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 7, Locale: "sw-CD"},
			"callerCan":         api.UserCallerCanResponse{Change: true},
			"timezones":         timezones.All(),
			"locales":           locales.All(),
			"page":              "1",
			"query":             "",
			"savedSuccessfully": false,
		})

		assert.Contains(t, out, "português (Brasil) (Portuguese (Brazil))")
		m := localeSelectRe.FindStringSubmatch(out)
		require.NotNil(t, m, "the Language and region select is drawn")
		assert.Contains(t, m[1], `<option value="sw-CD" selected>sw-CD – Kiswahili (Kongo - Kinshasa) (Swahili (Congo - Kinshasa))</option>`)
	})

	t.Run("stored timezone row is selected over earlier countries sharing the zone", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_users_profile.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 7, ZoneInfoCountryName: "Sweden", ZoneInfo: "Europe/Berlin"},
			"callerCan":         api.UserCallerCanResponse{Change: true},
			"timezones":         timezones.All(),
			"locales":           locales.All(),
			"page":              "1",
			"query":             "",
			"savedSuccessfully": false,
		})

		var values, selected []string
		for _, m := range zoneOptionRe.FindAllStringSubmatch(out, -1) {
			value := html.UnescapeString(m[1])
			values = append(values, value)
			if m[2] != "" {
				selected = append(selected, value)
			}
		}
		require.Len(t, values, len(timezones.All()), "one option per zone row")
		assert.Contains(t, values, "Germany___Europe/Berlin", "the row sharing the zone is offered")
		assert.Equal(t, []string{"Sweden___Europe/Berlin"}, selected)
	})

	t.Run("phone page hints how to type the number under phoneNumber", func(t *testing.T) {
		hints := map[string]string{
			"en":    "Enter the number as it's dialled from another country, after the country code.",
			"pt-BR": "Digite o número como é discado de outro país, depois do código do país.",
		}
		for locale, hint := range hints {
			t.Run(locale, func(t *testing.T) {
				out := renderMenuPageIn(t, "/admin_users_phone.html", map[string]interface{}{
					"user":                         &api.UserResponse{ID: 7, Email: "someone@example.com"},
					"callerCan":                    api.UserCallerCanResponse{Change: true},
					"selectedPhoneCountryUniqueId": "PRT_0",
					"phoneNumber":                  "912 345 678",
					"phoneNumberVerified":          false,
					"phoneCountries":               phonecountries.All(),
					"page":                         "1",
					"query":                        "",
					"savedSuccessfully":            false,
				}, locale, true)

				m := numberFieldHintRe.FindStringSubmatch(out)
				require.NotNil(t, m, "no form control follows the number field")
				assert.Contains(t, html.UnescapeString(m[1]), hint, "the hint is not under the number field")
			})
		}
	})
}
