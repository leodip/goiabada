package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	publicRadioRe       = regexp.MustCompile(`<input [^>]*id="publicClientRadio"[^>]*>`)
	confidentialRadioRe = regexp.MustCompile(`<input [^>]*id="confidentialClientRadio"[^>]*>`)
	generateSecretBtnRe = regexp.MustCompile(`<button [^>]*id="generateSecretBtn"[^>]*>`)
)

func healthyAdminConsoleClient() *api.ClientResponse {
	return &api.ClientResponse{
		ID:                          7,
		ClientIdentifier:            "admin-console-client",
		Enabled:                     true,
		AuthorizationCodeEnabled:    true,
		ClientCredentialsEnabled:    true,
		IsPublic:                    false,
		AdministrativeScopesAllowed: true,
		IsSystemLevelClient:         true,
	}
}

func ordinaryConfidentialClient() *api.ClientResponse {
	return &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "portal",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		IsSystemLevelClient:      false,
	}
}

func adminConsolePermissions() []api.PermissionResponse {
	return []api.PermissionResponse{
		{
			ID:                   5,
			PermissionIdentifier: "browser-sessions",
			Resource:             api.ResourceResponse{ResourceIdentifier: "authserver"},
		},
		{
			ID:                   9,
			PermissionIdentifier: "read",
			Resource:             api.ResourceResponse{ResourceIdentifier: "orders-api"},
		},
	}
}

// On admin-console-client's Settings tab, Enabled is drawn disabled with its note associated via
// aria-describedby; on a broken disabled row it shows unchecked and disabled with its broken-state
// note; on another client it stays enabled (#1033 decisions 5 and 11).
func TestRender_AdminConsoleGuard_SettingsEnabled(t *testing.T) {
	const (
		baseHint    = "A disabled client can't sign anyone in or get tokens."
		healthyNote = "The admin console's client must stay enabled."
		brokenNote  = "This client is disabled. The admin console's client must be enabled."
	)

	t.Run("healthy admin-console-client", func(t *testing.T) {
		pages := &clientPagesAPI{client: healthyAdminConsoleClient()}
		out := serveClientTab(t, clientTabs(t, pages)["settings"], "settings", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "enabledDisabled",
			name:      "enabled",
			checked:   true,
			disabled:  true,
			labelID:   "enabledDisabledLabel",
			labelText: "Enabled",
			describedBy: []checkRowDescription{{
				id:    "enabledHint",
				class: "field-hint",
				text:  baseHint + " " + healthyNote,
			}},
		})
		assert.NotContains(t, out, "--enable-admin-console-client")
	})

	t.Run("broken disabled admin-console-client", func(t *testing.T) {
		broken := healthyAdminConsoleClient()
		broken.Enabled = false
		pages := &clientPagesAPI{client: broken}
		out := serveClientTab(t, clientTabs(t, pages)["settings"], "settings", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "enabledDisabled",
			name:      "enabled",
			checked:   false,
			disabled:  true,
			labelID:   "enabledDisabledLabel",
			labelText: "Enabled",
			describedBy: []checkRowDescription{{
				id:    "enabledHint",
				class: "field-hint",
				text:  baseHint + " " + brokenNote,
			}},
		})
		row := regexp.MustCompile(`(?s)<label class="check-row" for="enabledDisabled">.*?</label>`).FindString(out)
		require.NotEmpty(t, row)
		assert.NotContains(t, row, "--enable-admin-console-client")
		assert.NotContains(t, row, "--use-configured-admin-console-secret")
		assert.NotContains(t, html.UnescapeString(out), healthyNote)
	})

	t.Run("ordinary client stays editable", func(t *testing.T) {
		pages := &clientPagesAPI{client: ordinaryConfidentialClient()}
		out := serveClientTab(t, clientTabs(t, pages)["settings"], "settings", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "enabledDisabled",
			name:      "enabled",
			checked:   true,
			disabled:  false,
			labelID:   "enabledDisabledLabel",
			labelText: "Enabled",
			describedBy: []checkRowDescription{{
				id:    "enabledHint",
				class: "field-hint",
				text:  baseHint,
			}},
		})
		assert.NotContains(t, html.UnescapeString(out), healthyNote)
		assert.NotContains(t, out, "--enable-admin-console-client")
	})
}

func TestRender_AdminConsoleGuard_OAuth2Flows(t *testing.T) {
	const (
		authCodeBaseHint      = "Signs users in, from a web, single-page or mobile app."
		clientCredsBaseHint   = "For machine-to-machine calls, such as a backend service calling an API as itself with no user signed in."
		clientCredsPublicHint = "Only a confidential client can use it. Change the type on the Authentication tab."
		authCodeNote          = "The admin console's client needs the authorization code flow."
		clientCredsNote       = "The admin console's client needs the client credentials flow."
		authCodeBrokenNote    = "The authorization code flow is off on the admin console's client, which requires it to sign administrators in."
		clientCredsBrokenNote = "The client credentials flow is off on the admin console's client, which requires it to reach its browser sessions."
	)

	t.Run("healthy admin-console-client", func(t *testing.T) {
		pages := &clientPagesAPI{client: healthyAdminConsoleClient()}
		out := serveClientTab(t, clientTabs(t, pages)["oauth2-flows"], "oauth2-flows", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "authCodeEnabled",
			name:      "authCodeEnabled",
			checked:   true,
			disabled:  true,
			labelID:   "authCodeEnabledLabel",
			labelText: "Authorization code with PKCE",
			describedBy: []checkRowDescription{{
				id:    "authCodeHint",
				class: "field-hint",
				text:  authCodeBaseHint + " " + authCodeNote,
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   true,
			disabled:  true,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  clientCredsBaseHint + " " + clientCredsNote,
			}},
		})
		assert.NotContains(t, out, "--enable-admin-console-client")
	})

	t.Run("broken authorization code off", func(t *testing.T) {
		broken := healthyAdminConsoleClient()
		broken.AuthorizationCodeEnabled = false
		pages := &clientPagesAPI{client: broken}
		out := serveClientTab(t, clientTabs(t, pages)["oauth2-flows"], "oauth2-flows", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "authCodeEnabled",
			name:      "authCodeEnabled",
			checked:   false,
			disabled:  true,
			labelID:   "authCodeEnabledLabel",
			labelText: "Authorization code with PKCE",
			describedBy: []checkRowDescription{{
				id:    "authCodeHint",
				class: "field-hint",
				text:  authCodeBaseHint + " " + authCodeBrokenNote,
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   true,
			disabled:  true,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  clientCredsBaseHint + " " + clientCredsNote,
			}},
		})
		row := regexp.MustCompile(`(?s)<label class="check-row" for="authCodeEnabled">.*?</label>`).FindString(out)
		require.NotEmpty(t, row)
		assert.NotContains(t, row, "--enable-admin-console-client")
		assert.NotContains(t, row, "--use-configured-admin-console-secret")
		assert.NotContains(t, html.UnescapeString(out), authCodeNote)
	})

	t.Run("broken client credentials off on confidential console client", func(t *testing.T) {
		broken := healthyAdminConsoleClient()
		broken.ClientCredentialsEnabled = false
		pages := &clientPagesAPI{client: broken}
		out := serveClientTab(t, clientTabs(t, pages)["oauth2-flows"], "oauth2-flows", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   false,
			disabled:  true,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  clientCredsBaseHint + " " + clientCredsBrokenNote,
			}},
		})
		assert.NotContains(t, out, "--enable-admin-console-client")
		assert.NotContains(t, html.UnescapeString(out), clientCredsNote)
	})

	t.Run("ordinary confidential client stays editable", func(t *testing.T) {
		pages := &clientPagesAPI{client: ordinaryConfidentialClient()}
		out := serveClientTab(t, clientTabs(t, pages)["oauth2-flows"], "oauth2-flows", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "authCodeEnabled",
			name:      "authCodeEnabled",
			checked:   true,
			disabled:  false,
			labelID:   "authCodeEnabledLabel",
			labelText: "Authorization code with PKCE",
			describedBy: []checkRowDescription{{
				id:    "authCodeHint",
				class: "field-hint",
				text:  authCodeBaseHint,
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   true,
			disabled:  false,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  clientCredsBaseHint,
			}},
		})
		unescaped := html.UnescapeString(out)
		assert.NotContains(t, unescaped, authCodeNote)
		assert.NotContains(t, unescaped, clientCredsNote)
	})

	t.Run("public client disables client credentials with its explanation", func(t *testing.T) {
		publicClient := ordinaryConfidentialClient()
		publicClient.IsPublic = true
		publicClient.ClientCredentialsEnabled = false
		pages := &clientPagesAPI{client: publicClient}
		out := serveClientTab(t, clientTabs(t, pages)["oauth2-flows"], "oauth2-flows", "en")

		assertCheckRow(t, out, checkRowWant{
			inputID:   "authCodeEnabled",
			name:      "authCodeEnabled",
			checked:   true,
			disabled:  false,
			labelID:   "authCodeEnabledLabel",
			labelText: "Authorization code with PKCE",
			describedBy: []checkRowDescription{{
				id:    "authCodeHint",
				class: "field-hint",
				text:  authCodeBaseHint,
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   false,
			disabled:  true,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  clientCredsPublicHint,
			}},
		})
	})
}

// oauth2FlowsRefusalAPI stubs the OAuth2 flows tab's POST with a 400 refusal from the API.
type oauth2FlowsRefusalAPI struct {
	stored  *api.ClientResponse
	refusal string
	code    string
}

func (s *oauth2FlowsRefusalAPI) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client:         *s.stored,
		GlobalSettings: api.ClientGlobalSettingsResponse{PKCERequired: true},
		CallerCan:      api.ClientCallerCanResponse{Change: true},
	}, nil
}

func (s *oauth2FlowsRefusalAPI) UpdateClientOAuth2Flows(context.Context, string, int64, *api.UpdateClientOAuth2FlowsRequest) (*api.ClientResponse, error) {
	return nil, &apiclient.APIError{Code: s.code, Message: s.refusal, StatusCode: http.StatusBadRequest}
}

// A refused OAuth2 flows save on a broken admin-console-client renders the API's refusal in a
// danger notice on the tab (#1033 decision 11).
func TestRender_AdminConsoleGuard_OAuth2FlowsRefusalNotice(t *testing.T) {
	broken := healthyAdminConsoleClient()
	broken.AuthorizationCodeEnabled = false
	const refusal = "The admin console's client requires the authorization code flow."

	req := handlertest.Request(http.MethodPost, "/admin/clients/7/oauth2-flows",
		withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithForm(url.Values{"implicitGrantEnabled": {"off"}, "ropcEnabled": {"off"}}))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
	rec := httptest.NewRecorder()

	adminclienthandlers.HandleOAuth2FlowsPost(
		render.New(web.TemplateFS(), web.StaticFS()),
		newRenderSessionStore(t),
		&oauth2FlowsRefusalAPI{
			stored:  broken,
			code:    "handler.client_oauth2_flows.admin_console_authorization_code_required",
			refusal: refusal,
		},
		"https://console.example",
	).ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	out := rec.Body.String()
	assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="oauth2-flows-error">`)
	assert.Contains(t, html.UnescapeString(out), refusal)
}

func TestRender_AdminConsoleGuard_AuthenticationPublicChoice(t *testing.T) {
	const (
		healthyNote = "The admin console's client must stay confidential."
		brokenNote  = "This client is public. The admin console's client must be confidential."
	)

	t.Run("healthy admin-console-client blocks direct secret replacement and links to rotation guide", func(t *testing.T) {
		pages := &clientPagesAPI{client: healthyAdminConsoleClient()}
		out := serveClientTab(t, clientTabs(t, pages)["authentication"], "authentication", "en")

		pub := publicRadioRe.FindString(out)
		conf := confidentialRadioRe.FindString(out)
		gen := generateSecretBtnRe.FindString(out)
		require.NotEmpty(t, pub)
		require.NotEmpty(t, conf)
		assert.Empty(t, gen, "Generate a new secret is omitted on admin-console-client")
		assert.NotContains(t, out, `id="btnSave"`, "Save button is omitted on admin-console-client")
		assert.False(t, hasAttr(pub, "checked"))
		assert.True(t, hasAttr(pub, "disabled"))
		assert.Contains(t, pub, `aria-describedby="public-hint"`)
		assert.True(t, hasAttr(conf, "checked"))
		assert.True(t, hasAttr(conf, "disabled"))
		unescaped := html.UnescapeString(out)
		assert.Contains(t, unescaped, healthyNote)
		assert.Contains(t, out, `id="admin-console-secret-rotation-guide"`)
		assert.Contains(t, out, "goiabada-authserver rotate-admin-console-secret")
		assert.Contains(t, out, "https://goiabada.dev/deploy/rotate-secrets/#the-admin-consoles-client-secret")
		assert.NotContains(t, out, `id="admin-console-secret-rotation-pending"`)
		assert.NotContains(t, out, "--use-configured-admin-console-secret")
	})

	t.Run("pending rotation status notice renders each state", func(t *testing.T) {
		startedAt := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)

		waiting := healthyAdminConsoleClient()
		waiting.SecretRotation = &api.ClientSecretRotationStatusResponse{
			Pending:      true,
			StartedAt:    startedAt,
			SafeToCancel: true,
		}
		outWaiting := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: waiting})["authentication"], "authentication", "en")
		assert.Contains(t, outWaiting, `id="admin-console-secret-rotation-pending"`)
		assert.Contains(t, outWaiting, "2026-12-08T22:00:00Z")
		assert.Contains(t, outWaiting, "goiabada-authserver rotate-admin-console-secret complete")
		assert.Contains(t, outWaiting, "goiabada-authserver rotate-admin-console-secret cancel")

		ready := healthyAdminConsoleClient()
		ready.SecretRotation = &api.ClientSecretRotationStatusResponse{
			Pending:         true,
			StartedAt:       startedAt,
			ReadyToComplete: true,
		}
		outReady := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: ready})["authentication"], "authentication", "en")
		assert.Contains(t, outReady, `id="admin-console-secret-rotation-pending"`)
		assert.Contains(t, html.UnescapeString(outReady), "A fresh administrator sign-in with the staged secret succeeded.")

		oldUsed := healthyAdminConsoleClient()
		oldUsed.SecretRotation = &api.ClientSecretRotationStatusResponse{
			Pending:                      true,
			StartedAt:                    startedAt,
			CurrentUsedSinceStagedSignIn: true,
		}
		outOldUsed := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: oldUsed})["authentication"], "authentication", "en")
		assert.Contains(t, outOldUsed, `id="admin-console-secret-rotation-pending"`)
		assert.Contains(t, outOldUsed, "goiabada-authserver rotate-admin-console-secret status")
	})

	t.Run("broken public admin-console-client", func(t *testing.T) {
		broken := healthyAdminConsoleClient()
		broken.IsPublic = true
		pages := &clientPagesAPI{client: broken}
		out := serveClientTab(t, clientTabs(t, pages)["authentication"], "authentication", "en")

		pub := publicRadioRe.FindString(out)
		conf := confidentialRadioRe.FindString(out)
		require.NotEmpty(t, pub)
		require.NotEmpty(t, conf)
		assert.True(t, hasAttr(pub, "checked"), "the stored broken state is shown")
		assert.True(t, hasAttr(pub, "disabled"))
		assert.Contains(t, pub, `aria-describedby="public-hint"`)
		assert.False(t, hasAttr(conf, "checked"))
		assert.True(t, hasAttr(conf, "disabled"))
		assert.Contains(t, html.UnescapeString(out), brokenNote)
		assert.NotContains(t, out, "--use-configured-admin-console-secret")
		assert.NotContains(t, html.UnescapeString(out), healthyNote)
	})

	t.Run("ordinary client stays editable", func(t *testing.T) {
		pages := &clientPagesAPI{client: ordinaryConfidentialClient()}
		out := serveClientTab(t, clientTabs(t, pages)["authentication"], "authentication", "en")

		pub := publicRadioRe.FindString(out)
		gen := generateSecretBtnRe.FindString(out)
		require.NotEmpty(t, pub)
		require.NotEmpty(t, gen)
		assert.False(t, hasAttr(pub, "disabled"))
		assert.Contains(t, out, `id="btnSave"`)
		assert.NotContains(t, out, `id="admin-console-secret-rotation-guide"`)
		assert.NotContains(t, html.UnescapeString(out), healthyNote)
		assert.NotContains(t, out, "--use-configured-admin-console-secret")
	})
}

func TestRender_AdminConsoleGuard_PermissionsBrowserSessions(t *testing.T) {
	const (
		requiredNote       = "The admin console's client needs authserver:browser-sessions."
		missingBSNote      = "The admin console's client is missing authserver:browser-sessions, which it requires to read and write browser sessions."
		clientCredsOffNote = "A client's permissions are scopes it gets with the client credentials flow, which is off on the admin console's client."
	)

	t.Run("healthy admin-console-client locks browser-sessions and keeps other grants editable", func(t *testing.T) {
		pages := &clientPagesAPI{
			client:      healthyAdminConsoleClient(),
			permissions: adminConsolePermissions(),
		}
		out := serveClientTab(t, clientTabs(t, pages)["permissions"], "permissions", "en")

		bsRow := regexp.MustCompile(`(?s)<tr data-id="5">.*?</tr>`).FindString(out)
		otherRow := regexp.MustCompile(`(?s)<tr data-id="9">.*?</tr>`).FindString(out)
		require.NotEmpty(t, bsRow)
		require.NotEmpty(t, otherRow)

		bsBtn := regexp.MustCompile(`<button [^>]*>.*?</button>`).FindString(bsRow)
		otherBtn := regexp.MustCompile(`<button [^>]*>.*?</button>`).FindString(otherRow)
		assert.True(t, hasAttr(bsBtn, "disabled"), "browser-sessions Remove button is disabled: %s", bsBtn)
		assert.Contains(t, bsBtn, `aria-describedby="permissionRequiredNote-5"`)
		assert.NotContains(t, bsBtn, `data-list-remove`)
		assert.Contains(t, html.UnescapeString(bsRow), requiredNote)
		assert.Contains(t, bsRow, `id="permissionRequiredNote-5"`)

		assert.False(t, hasAttr(otherBtn, "disabled"), "other grants stay removable: %s", otherBtn)
		assert.Contains(t, otherBtn, `data-list-remove`)
		assert.Contains(t, out, `data-locked-scope="authserver:browser-sessions"`)
		assert.NotContains(t, out, "--enable-admin-console-client")
	})

	t.Run("broken admin-console-client missing browser-sessions shows notice", func(t *testing.T) {
		pages := &clientPagesAPI{
			client:      healthyAdminConsoleClient(),
			permissions: []api.PermissionResponse{adminConsolePermissions()[1]},
		}
		out := serveClientTab(t, clientTabs(t, pages)["permissions"], "permissions", "en")

		notice := regexp.MustCompile(`(?s)<div class="notice notice-caution" id="browserSessionsRecoverNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, notice)
		assert.Contains(t, out, `data-locked-scope="authserver:browser-sessions"`)
		assert.Contains(t, html.UnescapeString(notice), missingBSNote)
		assert.NotContains(t, notice, "--enable-admin-console-client")
		assert.NotContains(t, notice, "--use-configured-admin-console-secret")
		assert.NotContains(t, html.UnescapeString(out), requiredNote)
	})

	t.Run("broken admin-console-client with client credentials off shows recovery caution above list with browser-sessions locked", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			isPublic bool
		}{
			{"confidential", false},
			{"public", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				broken := healthyAdminConsoleClient()
				broken.ClientCredentialsEnabled = false
				broken.IsPublic = tc.isPublic
				pages := &clientPagesAPI{
					client:      broken,
					permissions: adminConsolePermissions(),
				}
				out := serveClientTab(t, clientTabs(t, pages)["permissions"], "permissions", "en")

				notice := regexp.MustCompile(`(?s)<div class="notice notice-caution" id="clientCredentialsRecoverNotice">.*?</div>`).FindString(out)
				require.NotEmpty(t, notice)
				assert.Contains(t, html.UnescapeString(notice), clientCredsOffNote)
				assert.NotContains(t, notice, "--enable-admin-console-client")
				assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
				assert.NotContains(t, out, `id="publicClientPermissionsNotice"`)
				assert.NotContains(t, out, `id="browserSessionsRecoverNotice"`)
				assert.NotContains(t, html.UnescapeString(out), "These count only while")
				assert.NotContains(t, html.UnescapeString(out), "give it nothing")

				assert.Contains(t, out, `id="permissionListForm"`)
				assert.Contains(t, out, `id="btnSave"`)
				assert.Contains(t, out, `src="/static/pages/permission-list.js`)
				assert.Contains(t, out, `data-locked-scope="authserver:browser-sessions"`)

				bsRow := regexp.MustCompile(`(?s)<tr data-id="5">.*?</tr>`).FindString(out)
				otherRow := regexp.MustCompile(`(?s)<tr data-id="9">.*?</tr>`).FindString(out)
				require.NotEmpty(t, bsRow)
				require.NotEmpty(t, otherRow)

				bsBtn := regexp.MustCompile(`<button [^>]*>.*?</button>`).FindString(bsRow)
				otherBtn := regexp.MustCompile(`<button [^>]*>.*?</button>`).FindString(otherRow)
				assert.True(t, hasAttr(bsBtn, "disabled"), "browser-sessions Remove button is disabled: %s", bsBtn)
				assert.Contains(t, bsBtn, `aria-describedby="permissionRequiredNote-5"`)
				assert.NotContains(t, bsBtn, `data-list-remove`)
				assert.Contains(t, html.UnescapeString(bsRow), requiredNote)
				assert.False(t, hasAttr(otherBtn, "disabled"), "other grants stay removable: %s", otherBtn)
				assert.Contains(t, otherBtn, `data-list-remove`)
			})
		}
	})

	t.Run("broken admin-console-client with client credentials off and missing browser-sessions shows both cautions", func(t *testing.T) {
		broken := healthyAdminConsoleClient()
		broken.ClientCredentialsEnabled = false
		pages := &clientPagesAPI{
			client:      broken,
			permissions: []api.PermissionResponse{adminConsolePermissions()[1]},
		}
		out := serveClientTab(t, clientTabs(t, pages)["permissions"], "permissions", "en")

		credsNotice := regexp.MustCompile(`(?s)<div class="notice notice-caution" id="clientCredentialsRecoverNotice">.*?</div>`).FindString(out)
		bsNotice := regexp.MustCompile(`(?s)<div class="notice notice-caution" id="browserSessionsRecoverNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, credsNotice)
		require.NotEmpty(t, bsNotice)
		assert.Contains(t, html.UnescapeString(credsNotice), clientCredsOffNote)
		assert.Contains(t, html.UnescapeString(bsNotice), missingBSNote)
		assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
		assert.NotContains(t, out, `id="publicClientPermissionsNotice"`)
		assert.Contains(t, out, `id="permissionListForm"`)
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `src="/static/pages/permission-list.js`)
		assert.Contains(t, out, `<tr data-id="9">`)
	})

	t.Run("ordinary client holding browser-sessions can remove it", func(t *testing.T) {
		pages := &clientPagesAPI{
			client:      ordinaryConfidentialClient(),
			permissions: adminConsolePermissions(),
		}
		out := serveClientTab(t, clientTabs(t, pages)["permissions"], "permissions", "en")

		bsRow := regexp.MustCompile(`(?s)<tr data-id="5">.*?</tr>`).FindString(out)
		require.NotEmpty(t, bsRow)
		bsBtn := regexp.MustCompile(`<button [^>]*>.*?</button>`).FindString(bsRow)
		assert.False(t, hasAttr(bsBtn, "disabled"))
		assert.Contains(t, bsBtn, `data-list-remove`)
		assert.NotContains(t, out, `data-locked-scope`)
		assert.NotContains(t, html.UnescapeString(out), requiredNote)
	})
}

func TestRender_AdminConsoleGuard_AllLocales(t *testing.T) {
	leakedKey := regexp.MustCompile(`adminconsole\.[a-z0-9_.]+`)
	englishNotes := []string{
		"The admin console's client must stay enabled.",
		"The admin console's client needs the authorization code flow.",
		"The admin console's client needs the client credentials flow.",
		"The admin console's client must stay confidential.",
		"The admin console's client needs authserver:browser-sessions.",
		"A confidential client can request these permissions as scopes when its client credentials flow is on.",
	}
	startedAt := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)

	for _, locale := range i18n.CatalogTags() {
		t.Run(locale, func(t *testing.T) {
			healthy := &clientPagesAPI{
				client:      healthyAdminConsoleClient(),
				permissions: adminConsolePermissions(),
			}
			tabs := clientTabs(t, healthy)
			for _, tab := range []string{"settings", "oauth2-flows", "authentication", "permissions"} {
				out := serveClientTab(t, tabs[tab], tab, locale)
				assert.Empty(t, leakedKey.FindString(out), "%s %s leaked a catalog key", locale, tab)
				assert.NotContains(t, out, "--enable-admin-console-client")
				assert.NotContains(t, out, "--use-configured-admin-console-secret")
				if locale != "en" {
					unescaped := html.UnescapeString(out)
					for _, en := range englishNotes {
						assert.NotContains(t, unescaped, en, "%s %s should be translated", locale, tab)
					}
				}
			}

			// Pending rotation notice renders cleanly in every locale.
			pendingClient := healthyAdminConsoleClient()
			pendingClient.SecretRotation = &api.ClientSecretRotationStatusResponse{
				Pending:   true,
				StartedAt: startedAt,
			}
			outPending := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: pendingClient})["authentication"], "authentication", locale)
			assert.Empty(t, leakedKey.FindString(outPending))
			assert.Contains(t, outPending, "goiabada-authserver rotate-admin-console-secret")

			// Broken states across all 4 tabs carry no leaked keys and no removed recovery flags.
			brokenSettings := healthyAdminConsoleClient()
			brokenSettings.Enabled = false
			out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: brokenSettings})["settings"], "settings", locale)
			assert.Empty(t, leakedKey.FindString(out))
			assert.NotContains(t, out, "--enable-admin-console-client")

			brokenFlows := healthyAdminConsoleClient()
			brokenFlows.AuthorizationCodeEnabled = false
			brokenFlows.ClientCredentialsEnabled = false
			out = serveClientTab(t, clientTabs(t, &clientPagesAPI{client: brokenFlows})["oauth2-flows"], "oauth2-flows", locale)
			assert.Empty(t, leakedKey.FindString(out))
			assert.NotContains(t, out, "--enable-admin-console-client")

			brokenAuth := healthyAdminConsoleClient()
			brokenAuth.IsPublic = true
			out = serveClientTab(t, clientTabs(t, &clientPagesAPI{client: brokenAuth})["authentication"], "authentication", locale)
			assert.Empty(t, leakedKey.FindString(out))
			assert.NotContains(t, out, "--use-configured-admin-console-secret")

			brokenPerms := &clientPagesAPI{client: healthyAdminConsoleClient(), permissions: nil}
			out = serveClientTab(t, clientTabs(t, brokenPerms)["permissions"], "permissions", locale)
			assert.Empty(t, leakedKey.FindString(out))
			assert.Contains(t, out, "authserver:browser-sessions")
			assert.NotContains(t, out, "--enable-admin-console-client")

			brokenPermsOff := healthyAdminConsoleClient()
			brokenPermsOff.ClientCredentialsEnabled = false
			out = serveClientTab(t, clientTabs(t, &clientPagesAPI{client: brokenPermsOff, permissions: adminConsolePermissions()})["permissions"], "permissions", locale)
			assert.Empty(t, leakedKey.FindString(out))
			assert.NotContains(t, out, "--enable-admin-console-client")

			// Ordinary confidential flow-off and public client Permissions tabs render cleanly in every locale.
			flowOffClient := ordinaryConfidentialClient()
			flowOffClient.ClientCredentialsEnabled = false
			outFlowOff := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: flowOffClient, permissions: adminConsolePermissions()})["permissions"], "permissions", locale)
			assert.Empty(t, leakedKey.FindString(outFlowOff), "%s flow-off permissions leaked a catalog key", locale)
			flowOffNotice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="clientCredentialsOffNotice">.*?</div>`).FindString(outFlowOff)
			require.NotEmpty(t, flowOffNotice, "%s flow-off permissions notice rendered", locale)
			assert.Contains(t, flowOffNotice, `href="/admin/clients/7/oauth2-flows"`)
			if locale != "en" {
				unescaped := html.UnescapeString(flowOffNotice)
				assert.NotContains(t, unescaped, "These count only while this client's Client credentials flow is on. It is off.", "%s flow-off permissions note should be translated", locale)
				assert.NotContains(t, unescaped, ">OAuth2 flows</a>", "%s flow-off permissions link should be translated", locale)
			}

			publicClient := ordinaryConfidentialClient()
			publicClient.IsPublic = true
			publicClient.ClientCredentialsEnabled = false
			outPublic := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: publicClient, permissions: adminConsolePermissions()})["permissions"], "permissions", locale)
			assert.Empty(t, leakedKey.FindString(outPublic), "%s public permissions leaked a catalog key", locale)
			publicNotice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="publicClientPermissionsNotice">.*?</div>`).FindString(outPublic)
			require.NotEmpty(t, publicNotice, "%s public permissions notice rendered", locale)
			assert.Contains(t, publicNotice, `href="/admin/clients/7/authentication"`)
			if locale != "en" {
				unescaped := html.UnescapeString(publicNotice)
				assert.NotContains(t, unescaped, "A public client can't use the client credentials flow, so its permissions give it nothing.", "%s public permissions note should be translated", locale)
				assert.NotContains(t, unescaped, ">Authentication</a>", "%s public permissions link should be translated", locale)
			}
		})
	}
}
