package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
)

// TestRender_AdminSettingsAuditLogViewer is seam 8's rendering half (#328). The page test
// above the handler drives a mocked HTTPHelper and therefore renders nothing, so the things that
// can only go wrong in HTML are proved here: each event names its request id and links to that
// request's events, an entry written off a request names none, the details are drawn as keys and
// values with their markup escaped, and an id is escaped wherever it is echoed, in a row's link
// and in the filter input. The id is whatever a client put in X-Request-Id, so the escaping is the
// one thing on this page standing between a stored id and script in an administrator's browser.
func TestRender_AdminSettingsAuditLogViewer(t *testing.T) {
	auditWritten := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	logs := []api.AuditLogResponse{
		{ID: 1, CreatedAt: auditWritten, AuditEvent: "user_login",
			Details: `{"email":"alice@example.com","name":"<b>x</b>"}`, RequestID: "host/Ppg6bHPK5f-000012"},
		{ID: 2, CreatedAt: auditWritten.Add(time.Second), AuditEvent: "revoked_user_auth_state",
			Details: `{}`, RequestID: ""},
		{ID: 3, CreatedAt: auditWritten.Add(2 * time.Second), AuditEvent: "user_login",
			Details: `{}`, RequestID: `x"><b>y</b>&page=9`},
	}
	rows := []adminsettingshandlers.AuditLogRow{
		{AuditLogResponse: logs[0], DetailsParsed: true, DetailPairs: []adminsettingshandlers.AuditLogDetail{
			{Key: "email", Value: "alice@example.com"}, {Key: "name", Value: "<b>x</b>"}}},
		{AuditLogResponse: logs[1], DetailsParsed: true},
		{AuditLogResponse: logs[2], DetailsParsed: true},
	}

	out := renderMenuPage(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult": adminsettingshandlers.AuditLogsPageResult{
			AuditLogs:  logs,
			Rows:       rows,
			Total:      73,
			Page:       4,
			PageSize:   20,
			AuditEvent: "user_login",
			RequestID:  `"><script>alert(1)</script>`,
		},
		"paginator":         pagination.New(73, 20, 4, 5),
		"selectedEvent":     "user_login",
		"selectedRequestId": `"><script>alert(1)</script>`,
		"paginatorLink": "/admin/settings/audit-log-viewer?auditEvent=user_login&requestId=" +
			url.QueryEscape(`"><script>alert(1)</script>`),
		"auditEventTypes":     []string{"user_login", "revoked_user_auth_state"},
		"auditLogsInDatabase": true,
	})

	// Each event names its request id, localized: pt-BR, like every other page in this package.
	// The id links to that request's events, as one query parameter whatever it holds, and an entry
	// written off a request names none.
	assert.Contains(t, out, `ID da requisição: <a class="text-link inline-block max-w-full font-mono wrap-anywhere" dir="ltr" `+
		`href="/admin/settings/audit-log-viewer?requestId=host%2fPpg6bHPK5f-000012">host/Ppg6bHPK5f-000012`+
		`<span class="sr-only"> – mostrar todos os eventos desta requisição</span></a>`)
	assert.Contains(t, out, `href="/admin/settings/audit-log-viewer?requestId=x%22%3e%3cb%3ey%3c%2fb%3e%26page%3d9">`+
		`x&#34;&gt;&lt;b&gt;y&lt;/b&gt;&amp;page=9<span`)
	assert.Equal(t, 2, strings.Count(out, "ID da requisição: <a"), "the entry written off a request names no id")

	// An event's name may break after each underscore, and nowhere else.
	assert.Contains(t, out, "><bdi dir=\"ltr\">revoked_<wbr>user_<wbr>auth_<wbr>state</bdi></span>")

	// The details as keys and values, a value's markup escaped; an empty object says so.
	assert.Contains(t, out, `<dt class="shrink-0 font-semibold"><bdi dir="ltr">email</bdi></dt><dd class="min-w-0 wrap-anywhere"><bdi>alice@example.com</bdi></dd>`)
	assert.Contains(t, out, `<dd class="min-w-0 wrap-anywhere"><bdi>&lt;b&gt;x&lt;/b&gt;</bdi></dd>`)
	assert.NotContains(t, out, "<b>x</b>")
	assert.Equal(t, 2, strings.Count(out, `<span class="text-ink-muted">Nenhum</span>`))

	// The id typed into the filter comes back into the input escaped. The raw sequence
	// would close the value attribute and open a script element; the escaped one cannot.
	assert.NotContains(t, out, `<script>alert(1)</script>`)
	assert.Contains(t, out, "&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;")

	// The paginator's links carry both filters, escaped, and the page number is the only
	// "page" in them: an id holding "&page=" would otherwise win over the real one.
	assert.Contains(t, out, "requestId=%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
	assert.Contains(t, out, "auditEvent=user_login")
	assert.NotContains(t, out, "page=-1")

	// The timestamp column, which is two values in one cell and only one of them is prose.
	// The text a reader sees is localized, in pt-BR's layout; the <time> element's datetime
	// attribute is the machine value the HTML element defines and stays RFC3339 under every
	// locale, which is what a later localization sweep must not "finish" (#373, decision 11).
	assert.Contains(t, out, `<time dir="ltr" datetime="2026-09-12T10:00:00Z">12/09/2026 10:00</time>`)
	assert.NotContains(t, out, ">2026-09-12T10:00:00Z<",
		"the ISO string is the attribute, never the text the page shows")

	// The event filter is a GET form the browser escapes, and the event list filters as typed.
	assert.Contains(t, out, `<form class="mb-5 flex flex-wrap items-end gap-3" method="get" action="/admin/settings/audit-log-viewer" role="search">`)
	assert.Contains(t, out, `<select class="control" id="auditEventFilter" name="auditEvent" data-searchable>`)
	assert.Contains(t, out, `<option value="user_login" selected>user_login</option>`)
	assert.NotContains(t, out, "não está guardando eventos", "events are stored, so the page says nothing of it")
}

// While the auth server stores no events, the page says so, beside the list it still has.
func TestRender_AdminSettingsAuditLogViewerSaysWhenNothingIsStored(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult":          adminsettingshandlers.AuditLogsPageResult{Page: 1, PageSize: 20},
		"paginator":           pagination.New(0, 20, 1, 5),
		"selectedEvent":       "",
		"selectedRequestId":   "",
		"paginatorLink":       "/admin/settings/audit-log-viewer",
		"auditEventTypes":     []string{"user_login"},
		"auditLogsInDatabase": false,
	})

	assert.Contains(t, out, "não está guardando eventos de auditoria no banco de dados")
	assert.Contains(t, out, `<a class="text-link" href="/admin/settings/audit-logs">Configurações do log de auditoria</a>`)
	assert.Contains(t, out, `<p class="empty-state">Nenhum evento de auditoria ainda.</p>`)
}

// The signing keys page, the third of the three dates its handler used to format. Its layout was
// "02 Jan 2006 15:04:05 MST", so it is the one site that showed a zone; the catalog layout carries
// none, which decision 8 recorded as the wrinkle it answers. The values are UTC, as every date in
// this console has always been (#373).
func TestRender_AdminSettingsKeysLocalizesTheCreatedAtCell(t *testing.T) {
	created := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)

	out := renderMenuPage(t, "/admin_settings_keys.html", map[string]interface{}{
		"keys": []adminsettingshandlers.SettingsKey{{
			ID: 1, CreatedAt: &created, State: "current", KeyIdentifier: "key-1",
			Type: "RSA", Algorithm: "RS256",
		}},
	})

	assert.Contains(t, out, `<td data-label="Criada"><bdi dir="ltr">16/09/2026 12:00</bdi></td>`, "the created-at cell is not localized")
	assert.NotContains(t, out, "16 Sep 2026", "an English month name is what the old layout produced")
}

func int64Ptr(v int64) *int64 { return &v }

// The user filter on the audit log page (#780, decision 8). Under each row's event, beside its
// request id, the row names the user it is about and the user who acted, each by id and each
// linking to that user's events; a row naming neither names no one. The User ID box holds the id
// filtered on, and Clear filters and the filtered empty state count it as a filter.
func TestRender_AdminSettingsAuditLogViewerNamesEachRowsUsers(t *testing.T) {
	at := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	logs := []api.AuditLogResponse{
		{ID: 1, CreatedAt: at, AuditEvent: "updated_user_profile", Details: `{}`,
			UserID: int64Ptr(42), LoggedInUserID: int64Ptr(7)},
		{ID: 2, CreatedAt: at, AuditEvent: "user_login", Details: `{}`, UserID: int64Ptr(42)},
		{ID: 3, CreatedAt: at, AuditEvent: "client_created", Details: `{}`},
	}
	rows := make([]adminsettingshandlers.AuditLogRow, 0, len(logs))
	for _, entry := range logs {
		rows = append(rows, adminsettingshandlers.AuditLogRow{AuditLogResponse: entry, DetailsParsed: true})
	}

	out := renderMenuPage(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult": adminsettingshandlers.AuditLogsPageResult{
			AuditLogs: logs, Rows: rows, Total: 3, Page: 1, PageSize: 20, UserID: "42",
		},
		"paginator":           pagination.New(3, 20, 1, 5),
		"selectedEvent":       "",
		"selectedRequestId":   "",
		"selectedUserId":      "42",
		"paginatorLink":       "/admin/settings/audit-log-viewer?userId=42",
		"auditEventTypes":     []string{"user_login"},
		"auditLogsInDatabase": true,
	})

	assert.Contains(t, out, `Usuário: <a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=42">42`+
		`<span class="sr-only"> – mostrar todos os eventos sobre este usuário ou feitos por ele</span></a>`)
	assert.Contains(t, out, `Feito por: <a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=7">7`+
		`<span class="sr-only"> – mostrar todos os eventos sobre este usuário ou feitos por ele</span></a>`)
	assert.Equal(t, 2, strings.Count(out, "Usuário: <a"), "the row about no user names none")
	assert.Equal(t, 1, strings.Count(out, "Feito por: <a"), "only the row made with a user's token names who acted")

	assert.Contains(t, out, `<label class="field-label" for="userIdFilter">ID do usuário</label>`)
	assert.Contains(t, out, `<input class="control" id="userIdFilter" type="search" name="userId" value="42" inputmode="numeric" autocomplete="off" spellcheck="false">`)
	assert.Contains(t, out, `<a class="text-link" href="/admin/settings/audit-log-viewer">Limpar filtros</a>`,
		"the user id alone is a filter to clear")

	enOut := renderMenuPageIn(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult": adminsettingshandlers.AuditLogsPageResult{
			AuditLogs: []api.AuditLogResponse{{
				ID: 1, CreatedAt: at, AuditEvent: "updated_user_profile", Details: `{}`,
				RequestID: "req-en-1", UserID: int64Ptr(42), LoggedInUserID: int64Ptr(7),
			}},
			Rows: []adminsettingshandlers.AuditLogRow{{
				AuditLogResponse: api.AuditLogResponse{
					ID: 1, CreatedAt: at, AuditEvent: "updated_user_profile", Details: `{}`,
					RequestID: "req-en-1", UserID: int64Ptr(42), LoggedInUserID: int64Ptr(7),
				},
				DetailsParsed: true,
			}},
			Total: 1, Page: 1, PageSize: 20,
		},
		"paginator":           pagination.New(1, 20, 1, 5),
		"paginatorLink":       "/admin/settings/audit-log-viewer",
		"auditLogsInDatabase": true,
	}, "en", true)
	assert.Contains(t, enOut, `<label class="field-label" for="requestIdFilter">Request ID</label>`)
	assert.Contains(t, enOut, `<label class="field-label" for="userIdFilter">User ID</label>`)
	assert.Contains(t, enOut, `<span class="mt-0.5 block text-sm text-ink-muted">Request ID: <a class="text-link inline-block max-w-full font-mono wrap-anywhere" dir="ltr" href="/admin/settings/audit-log-viewer?requestId=req-en-1">req-en-1`)
	assert.Contains(t, enOut, `<span class="mt-0.5 block text-sm text-ink-muted">User: <a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=42">42`)
	assert.Contains(t, enOut, `<span class="mt-0.5 block text-sm text-ink-muted">Acted by: <a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=7">7`)
}

// With the user filter alone set and nothing found, the page says no event matches the filters.
func TestRender_AdminSettingsAuditLogViewerUserFilterFindsNothing(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult":          adminsettingshandlers.AuditLogsPageResult{Page: 1, PageSize: 20, UserID: "42"},
		"paginator":           pagination.New(0, 20, 1, 5),
		"selectedEvent":       "",
		"selectedRequestId":   "",
		"selectedUserId":      "42",
		"paginatorLink":       "/admin/settings/audit-log-viewer?userId=42",
		"auditEventTypes":     []string{"user_login"},
		"auditLogsInDatabase": true,
	})

	assert.Contains(t, out, `<p class="empty-state">Nenhum evento de auditoria corresponde a estes filtros.</p>`)
}

// A User ID that is not a positive whole number is the box's error: the box is marked invalid,
// described by the error and focused, keeps what was typed, escaped, and the page lists nothing,
// not even the empty state, since no filter was applied.
func TestRender_AdminSettingsAuditLogViewerRefusedUserID(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult":          adminsettingshandlers.AuditLogsPageResult{Page: 1, PageSize: 20, UserID: `"><b>x</b>`},
		"paginator":           pagination.New(0, 20, 1, 5),
		"selectedEvent":       "",
		"selectedRequestId":   "",
		"selectedUserId":      `"><b>x</b>`,
		"paginatorLink":       "/admin/settings/audit-log-viewer",
		"auditEventTypes":     []string{"user_login"},
		"auditLogsInDatabase": true,
		"error":               "Informe o ID do usuário como um número inteiro maior que 0.",
		"errorField":          "userId",
	})

	assert.Contains(t, out, `<input class="control" id="userIdFilter" type="search" name="userId" value="&#34;&gt;&lt;b&gt;x&lt;/b&gt;" inputmode="numeric" autocomplete="off" spellcheck="false" aria-invalid="true" aria-describedby="userIdFilter-error" autofocus>`)
	assert.Contains(t, out, `<p class="field-error" id="userIdFilter-error">Informe o ID do usuário como um número inteiro maior que 0.</p>`)
	assert.NotContains(t, out, "<b>x</b>")
	assert.NotContains(t, out, `class="empty-state"`, "no filter was applied, so nothing was found or not found")
	assert.NotContains(t, out, `id="auditLogsTable"`)
}

type auditLogsSettingsAPI struct {
	refusal error
}

func (a *auditLogsSettingsAPI) GetAuditEventTypes(context.Context, string) (*api.GetAuditEventTypesResponse, error) {
	return &api.GetAuditEventTypesResponse{}, nil
}

func (a *auditLogsSettingsAPI) GetAuditLogsPaginated(context.Context, string, int, int, string, string, int64) (*api.GetAuditLogsResponse, error) {
	return &api.GetAuditLogsResponse{}, nil
}

func (a *auditLogsSettingsAPI) GetSettingsAuditLogs(context.Context, string) (*api.SettingsAuditLogsResponse, error) {
	return &api.SettingsAuditLogsResponse{}, nil
}

func (a *auditLogsSettingsAPI) UpdateSettingsAuditLogs(context.Context, string, *api.UpdateSettingsAuditLogsRequest) (*api.SettingsAuditLogsResponse, error) {
	return nil, a.refusal
}

// A refusal about the audit log retention (from the console for a non-integer or from the auth
// server for an out-of-range value) draws its message directly under #auditLogRetentionDays before
// its hint, with no top notice; a refusal naming no field keeps #audit-logs-error at the top and
// marks nothing (#845).
func TestRender_AdminSettingsAuditLogsRefusal(t *testing.T) {
	post := func(apiClient *auditLogsSettingsAPI, retention string) string {
		return serveRefusal(t, adminsettingshandlers.HandleAuditLogsPost(render.New(web.TemplateFS(), web.StaticFS()),
			emailTemplatesStore(t), apiClient, nil, "https://console.example"),
			"/admin/settings/audit-logs",
			url.Values{"auditLogsInDatabaseEnabled": {"on"}, "auditLogRetentionDays": {retention}})
	}

	t.Run("non-integer retention refused by console", func(t *testing.T) {
		out := post(&auditLogsSettingsAPI{}, "abc")
		assert.NotContains(t, out, `id="audit-logs-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input class="control" id="auditLogRetentionDays"[^>]* value="abc"[^>]* aria-describedby="auditLogRetentionDays-error retentionDaysHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="auditLogRetentionDays-error">Informe a retenção como um número inteiro de dias\.</p>\s*<p class="field-hint" id="retentionDaysHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Informe a retenção como um número inteiro de dias."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("negative retention refused by API", func(t *testing.T) {
		const refusal = "A retenção não pode ser negativa."
		out := post(&auditLogsSettingsAPI{refusal: &apiclient.APIError{
			Code: i18n.ErrCodeSettingsAuditLogsRetentionDaysNegative, Message: refusal, StatusCode: http.StatusBadRequest,
		}}, "-1")
		assert.NotContains(t, out, `id="audit-logs-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input class="control" id="auditLogRetentionDays"[^>]* value="-1"[^>]* aria-describedby="auditLogRetentionDays-error retentionDaysHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="auditLogRetentionDays-error">`+regexp.QuoteMeta(refusal)+`</p>\s*<p class="field-hint" id="retentionDaysHint">`, out)
		assert.Equal(t, 1, strings.Count(out, refusal))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(&auditLogsSettingsAPI{refusal: &apiclient.APIError{
			Code: "rate_limit", Message: "ignored", StatusCode: http.StatusTooManyRequests,
		}}, "30")
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="audit-logs-error">`)
		assert.Contains(t, out, `<p>Chegaram muitas solicitações deste navegador, ou para esta conta, em pouco tempo. Aguarde alguns minutos e tente novamente.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

func TestRender_AdminSettingsAuditLogsCheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	for _, tc := range []struct {
		name            string
		consoleEnabled  bool
		databaseEnabled bool
	}{
		{"console on, database off", true, false},
		{"console off, database on", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_audit_logs.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsAuditLogsGet{
					AuditLogsInConsoleEnabled:  tc.consoleEnabled,
					AuditLogsInDatabaseEnabled: tc.databaseEnabled,
					AuditLogRetentionDays:      180,
				},
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "auditLogsInConsoleEnabled",
				name:      "auditLogsInConsoleEnabled",
				checked:   tc.consoleEnabled,
				labelID:   "auditLogsInConsoleEnabledLabel",
				labelText: "Write audit events to the server's output",
				describedBy: []checkRowDescription{{
					id:    "auditLogsInConsoleHint",
					class: "field-hint",
					text:  "Each event is written as a structured record to the auth server's standard error (stderr), with its other log records, where a container runtime or log collector picks it up.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "auditLogsInDatabaseEnabled",
				name:      "auditLogsInDatabaseEnabled",
				checked:   tc.databaseEnabled,
				labelID:   "auditLogsInDatabaseEnabledLabel",
				labelText: "Store audit events in the database",
				describedBy: []checkRowDescription{{
					id:    "auditLogsInDatabaseHint",
					class: "field-hint",
					text:  "Each event is saved in the audit_logs table, where the Audit log page shows it.",
				}},
			})
		})
	}
}
