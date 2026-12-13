package renderintegration

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFrench_AdminPageUsesQueryOrCanadianHeader(t *testing.T) {
	for _, tc := range []struct{ target, accept string }{
		{"/admin/clients?ui_locales=fr", "en"},
		{"/admin/clients", "fr-CA"},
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
			assert.Contains(t, w.Body.String(), `<html lang="fr"`)
			assert.Contains(t, w.Body.String(), `data-catalog-lang="fr"`)
			assert.Contains(t, w.Body.String(), "Nouveau client")
			assert.Contains(t, w.Body.String(), "Aucun client pour le moment.")
		})
	}
}

func TestFrench_ConsoleRefusalIsRenderedOnItsForm(t *testing.T) {
	req := handlertest.Request(http.MethodPost, "/admin/resources/7/delete",
		handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithLocale("fr-CA"),
		handlertest.WithForm(url.Values{"resourceIdentifier": {"shipping"}}))
	w := httptest.NewRecorder()
	adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), resourceToDelete{}, nil, "https://console.example.test").ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `lang="fr"`)
	assert.Contains(t, w.Body.String(), "Ce n’est pas l’identifiant de cette ressource. Saisissez-le tel qu’il apparaît ci-dessus.")
	assert.Contains(t, w.Body.String(), `aria-invalid="true"`)
}

// The audit log viewer's three row labels write French's no-break space before the colon, while
// the Request ID filter field keeps its bare label (#931 decision 8).
func TestFrench_AuditLogViewerRowLabelsWriteNoBreakSpaceBeforeColon(t *testing.T) {
	at := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	entry := api.AuditLogResponse{
		ID:             1,
		CreatedAt:      at,
		AuditEvent:     "updated_user_profile",
		Details:        `{}`,
		RequestID:      "req-fr-1",
		UserID:         int64Ptr(42),
		LoggedInUserID: int64Ptr(7),
	}
	out := renderMenuPageIn(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult": adminsettingshandlers.AuditLogsPageResult{
			AuditLogs: []api.AuditLogResponse{entry},
			Rows:      []adminsettingshandlers.AuditLogRow{{AuditLogResponse: entry, DetailsParsed: true}},
			Total:     1, Page: 1, PageSize: 20,
		},
		"paginator":           pagination.New(1, 20, 1, 5),
		"paginatorLink":       "/admin/settings/audit-log-viewer",
		"auditLogsInDatabase": true,
	}, "fr", true)

	assert.Contains(t, out, `<label class="field-label" for="requestIdFilter">Identifiant de demande</label>`)
	assert.Contains(t, out, `<span class="mt-0.5 block text-sm text-ink-muted">Identifiant de demande`+"\u00a0"+`: <a class="text-link inline-block max-w-full font-mono wrap-anywhere" dir="ltr" href="/admin/settings/audit-log-viewer?requestId=req-fr-1">req-fr-1<span class="sr-only"> – voir tous les événements de cette demande</span></a></span>`)
	assert.Contains(t, out, `<span class="mt-0.5 block text-sm text-ink-muted">Utilisateur`+"\u00a0"+`: <a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=42">42<span class="sr-only"> – voir tous les événements concernant cet utilisateur ou effectués par lui</span></a></span>`)
	assert.Contains(t, out, `<span class="mt-0.5 block text-sm text-ink-muted">Effectué par`+"\u00a0"+`: <a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=7">7<span class="sr-only"> – voir tous les événements concernant cet utilisateur ou effectués par lui</span></a></span>`)
}
