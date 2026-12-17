package adminsettingshandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

// Seam 4 for the settings pages (#386). See accounthandlers' file of the same name for what this
// owns and why the context is the assertion: the compiler accepts context.Background() where
// r.Context() belongs, so nothing else in the tree can see a handler that stopped carrying the
// request's cancellation into its outbound call.

type settingsCtxMarkerKey struct{}

// ctxRecordingAPIClient records the context every settings method is called with and then refuses,
// so the handler takes its error path in the same pass.
type ctxRecordingAPIClient struct {
	seen []context.Context
}

func (s *ctxRecordingAPIClient) record(ctx context.Context) error {
	s.seen = append(s.seen, ctx)
	return errs.New("the auth server refused")
}

func (s *ctxRecordingAPIClient) GetSettingsAuditLogs(ctx context.Context, _ string) (*api.SettingsAuditLogsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsAuditLogs(ctx context.Context, _ string, _ *api.UpdateSettingsAuditLogsRequest) (*api.SettingsAuditLogsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetAuditLogsPaginated(ctx context.Context, _ string, _, _ int, _, _ string, _ int64) (*api.GetAuditLogsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetAuditEventTypes(ctx context.Context, _ string) (*api.GetAuditEventTypesResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsEmail(ctx context.Context, _ string) (*api.SettingsEmailResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsEmail(ctx context.Context, _ string, _ *api.UpdateSettingsEmailRequest) (*api.SettingsEmailResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) SendTestEmail(ctx context.Context, _ string, _ *api.SendTestEmailRequest) (*api.SendTestEmailResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsGeneral(ctx context.Context, _ string) (*api.SettingsGeneralResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsNewUserDefaults(ctx context.Context, _ string) (*api.SettingsNewUserDefaultsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsNewUserDefaults(ctx context.Context, _ string, _ *api.UpdateSettingsNewUserDefaultsRequest) (*api.SettingsNewUserDefaultsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetRoles(ctx context.Context, _ string) ([]api.RoleListItemResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetGroups(ctx context.Context, _ string) ([]api.GroupListItemResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsGeneral(ctx context.Context, _ string, _ *api.UpdateSettingsGeneralRequest) (*api.SettingsGeneralResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsRememberBrowser(ctx context.Context, _ string) (*api.SettingsRememberBrowserResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsRememberBrowser(ctx context.Context, _ string, _ *api.UpdateSettingsRememberBrowserRequest) (*api.SettingsRememberBrowserResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsSignInMethods(ctx context.Context, _ string) (*api.SettingsSignInMethodsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsSignInMethods(ctx context.Context, _ string, _ *api.UpdateSettingsSignInMethodsRequest) (*api.SettingsSignInMethodsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsKeys(ctx context.Context, _ string) ([]api.SettingsSigningKeyResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) RotateSettingsKeys(ctx context.Context, _ string) error {
	return s.record(ctx)
}

func (s *ctxRecordingAPIClient) DeleteSettingsKey(ctx context.Context, _ string, _ int64) error {
	return s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsSessions(ctx context.Context, _ string) (*api.SettingsSessionsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsSessions(ctx context.Context, _ string, _ *api.UpdateSettingsSessionsRequest) (*api.SettingsSessionsResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsTokens(ctx context.Context, _ string) (*api.SettingsTokensResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsTokens(ctx context.Context, _ string, _ *api.UpdateSettingsTokensRequest) (*api.SettingsTokensResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetSettingsTurnstile(ctx context.Context, _ string) (*api.SettingsTurnstileResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateSettingsTurnstile(ctx context.Context, _ string, _ *api.UpdateSettingsTurnstileRequest) (*api.SettingsTurnstileResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetAllBrands(ctx context.Context, _ string) ([]api.BrandResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetBrand(ctx context.Context, _ string, _ int64) (*api.GetBrandResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetBrandByID(ctx context.Context, _ string, _ int64) (*api.BrandResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetBrandThemes(ctx context.Context, _ string) ([]api.BrandThemeResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) GetBrandAssetByID(ctx context.Context, _ string, _ int64) (*api.BrandAssetResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UploadBrandAsset(ctx context.Context, _ string, _ string, _ []byte, _ string) (*api.BrandAssetResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) CreateBrand(ctx context.Context, _ string, _ *api.CreateBrandRequest) (*api.BrandResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) UpdateBrand(ctx context.Context, _ string, _ int64, _ *api.UpdateBrandRequest) (*api.BrandResponse, error) {
	return nil, s.record(ctx)
}

func (s *ctxRecordingAPIClient) DeleteBrand(ctx context.Context, _ string, _ int64) error {
	return s.record(ctx)
}

func (s *ctxRecordingAPIClient) MakeBrandDefault(ctx context.Context, _ string, _ int64) (*api.BrandResponse, error) {
	return nil, s.record(ctx)
}

// newSettingsTestStore is a real store over an in-memory backend: the Get handlers here take a
// flash out of the session before they reach the API, and a nil store faults before the call this
// file is about.
func newSettingsTestStore() *sessionstore.ServerSideStore {
	store, err := sessionstore.NewServerSideStore(
		sessiontest.NewMemoryBackend(),
		sessionkeys.JWT,
		false,
		sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	if err != nil {
		panic(err)
	}
	return store
}

func TestAdminSettingsHandlers_EveryHandlerConsultsTheAPIClientWithTheRequestsContext(t *testing.T) {
	// The cache is never reached: every row's client refuses, and the three handlers holding one
	// invalidate it only after a successful save.
	settingsCache := &invalidationRecorder{}

	confirmStore := newSettingsTestStore()
	confirmSeedReq := httptest.NewRequest(http.MethodGet, rememberBrowserSettingsPath, nil)
	confirmSeedRec := httptest.NewRecorder()
	confirmSess, err := confirmStore.Get(confirmSeedReq, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	draftJSON, err := json.Marshal([]rememberBrowserDraft{{
		ID:                   "ctx-draft-1",
		Subject:              "ctx-admin-sub",
		CurrentEnabled:       true,
		CurrentLifetimeDays:  30,
		ProposedEnabled:      false,
		ProposedLifetimeDays: 30,
		ExpiresAt:            time.Now().UTC().Add(10 * time.Minute).Unix(),
	}})
	require.NoError(t, err)
	confirmSess.Values[sessionkeys.RememberBrowserSettingsDrafts] = string(draftJSON)
	require.NoError(t, confirmStore.Save(confirmSeedReq, confirmSeedRec, confirmSess))
	confirmReq := handlertest.Request(http.MethodPost, "/admin/settings/remember-browser/confirm",
		jwtWithSubject("ctx-admin-sub"),
		handlertest.WithForm(url.Values{
			"draft":                       {"ctx-draft-1"},
			"expectedCurrentEnabled":      {"true"},
			"expectedCurrentLifetimeDays": {"30"},
			"proposedEnabled":             {"false"},
			"proposedLifetimeDays":        {"30"},
		}))
	for _, c := range confirmSeedRec.Result().Cookies() {
		confirmReq.AddCookie(c)
	}

	simConfirmStore := newSettingsTestStore()
	simConfirmSeedReq := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
	simConfirmSeedRec := httptest.NewRecorder()
	simConfirmSess, err := simConfirmStore.Get(simConfirmSeedReq, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	simDraftJSON, err := json.Marshal([]signInMethodsDraft{{
		ID:             "ctx-sim-draft-1",
		Subject:        "ctx-admin-sub",
		SavedLevel1:    []string{"pwd"},
		SavedLevel2:    []string{"otp"},
		ProposedLevel1: []string{"pwd"},
		ProposedLevel2: []string{"otp", "pin_l2"},
		ExpiresAt:      time.Now().UTC().Add(10 * time.Minute).Unix(),
	}})
	require.NoError(t, err)
	simConfirmSess.Values[sessionkeys.SignInMethodsSettingsDrafts] = string(simDraftJSON)
	require.NoError(t, simConfirmStore.Save(simConfirmSeedReq, simConfirmSeedRec, simConfirmSess))
	simConfirmReq := handlertest.Request(http.MethodPost, "/admin/settings/sign-in-methods/confirm",
		jwtWithSubject("ctx-admin-sub"),
		handlertest.WithForm(url.Values{
			"draft":               {"ctx-sim-draft-1"},
			"intent":              {"confirm"},
			"expectedSavedLevel1": {`["pwd"]`},
			"expectedSavedLevel2": {`["otp"]`},
			"proposedLevel1":      {`["pwd"]`},
			"proposedLevel2":      {`["otp","pin_l2"]`},
		}))
	for _, c := range simConfirmSeedRec.Result().Cookies() {
		simConfirmReq.AddCookie(c)
	}

	testCases := []struct {
		name    string
		build   func(httpHelper *handlersmocks.HTTPHelper, apiClient *ctxRecordingAPIClient) http.HandlerFunc
		request *http.Request
	}{
		{
			name: "HandleAuditLogsGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleAuditLogsGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/audit-logs", handlertest.WithAccessToken()),
		},
		{
			name: "HandleAuditLogViewerGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleAuditLogViewerGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/audit-logs/viewer", handlertest.WithAccessToken()),
		},
		{
			name: "HandleEmailGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleEmailGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/email", handlertest.WithAccessToken()),
		},
		{
			name: "HandleEmailPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleEmailPost(h, newSettingsTestStore(), c, settingsCache, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/email",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"hostOrIP": {"smtp.example.com"}, "port": {"587"},
					"fromName": {"Goiabada"}, "fromEmail": {"noreply@example.com"},
				})),
		},
		{
			name: "HandleEmailSendTestGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleEmailSendTestGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/email/send-test",
				handlertest.WithAccessToken()),
		},
		{
			name: "HandleEmailSendTestPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleEmailSendTestPost(h, newSettingsTestStore(), c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/email/send-test",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"destinationEmail": {"jane@example.com"},
				})),
		},
		{
			name: "HandleGeneralGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleGeneralGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/general", handlertest.WithAccessToken()),
		},
		{
			name: "HandleGeneralPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleGeneralPost(h, newSettingsTestStore(), c, settingsCache, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/general",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"appName": {"Goiabada"}, "issuer": {"https://auth.example.com"},
					"passwordPolicy": {"low"},
				})),
		},
		{
			name: "HandleNewUserDefaultsPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleNewUserDefaultsPost(h, newSettingsTestStore(), c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"roleId": {"1"},
				})),
		},
		{
			name: "HandleSignInMethodsGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleSignInMethodsGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/sign-in-methods", handlertest.WithAccessToken()),
		},
		{
			name: "HandleSignInMethodsPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleSignInMethodsPost(h, newSettingsTestStore(), c, nil, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/sign-in-methods",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"level1": {"pwd"},
					"level2": {"otp"},
				})),
		},
		{
			name: "HandleSignInMethodsConfirmPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleSignInMethodsConfirmPost(h, simConfirmStore, c, nil, nil, consoleBaseURL)
			},
			request: simConfirmReq,
		},
		{
			name: "HandleRememberBrowserGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleRememberBrowserGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/remember-browser", handlertest.WithAccessToken()),
		},
		{
			name: "HandleRememberBrowserPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleRememberBrowserPost(h, newSettingsTestStore(), c, nil, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/remember-browser",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"rememberBrowserEnabled": {"true"},
					"lifetimeDays":           {"30"},
				})),
		},
		{
			name: "HandleRememberBrowserConfirmPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleRememberBrowserConfirmPost(h, confirmStore, c, nil, nil, consoleBaseURL)
			},
			request: confirmReq,
		},
		{
			name: "HandleKeysGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleKeysGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/keys", handlertest.WithAccessToken()),
		},
		{
			name: "HandleKeysRotatePost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleKeysRotatePost(h, newSettingsTestStore(), c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/keys/rotate",
				handlertest.WithAccessToken()),
		},
		{
			name: "HandleKeysRevokePost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleKeysRevokePost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/keys/revoke",
				handlertest.WithAccessToken(), handlertest.WithBody(strings.NewReader(`{"id":7}`))),
		},
		{
			name: "HandleSessionsGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleSessionsGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/sessions", handlertest.WithAccessToken()),
		},
		{
			name: "HandleSessionsPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleSessionsPost(h, newSettingsTestStore(), c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"userSessionIdleTimeoutAmount":  {"15"},
					"userSessionIdleTimeoutUnit":    {"minutes"},
					"userSessionMaxLifetimeAmount":  {"1"},
					"userSessionMaxLifetimeUnit":    {"days"},
					"maxUserSessionsPerUser":        {"20"},
					"keepSignedIn":                  {"ask"},
					"keepSignedInIdleTimeoutAmount": {"7"},
					"keepSignedInIdleTimeoutUnit":   {"days"},
					"keepSignedInMaxLifetimeAmount": {"30"},
					"keepSignedInMaxLifetimeUnit":   {"days"},
				})),
		},
		{
			name: "HandleTokensGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleTokensGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/tokens", handlertest.WithAccessToken()),
		},
		{
			name: "HandleTokensPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleTokensPost(h, newSettingsTestStore(), c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/tokens",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"tokenExpirationAmount":                {"5"},
					"tokenExpirationUnit":                  {"minutes"},
					"refreshTokenOfflineIdleTimeoutAmount": {"30"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
					"refreshTokenOfflineMaxLifetimeAmount": {"365"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"days"},
				})),
		},
		{
			name: "HandleTurnstileGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleTurnstileGet(h, newSettingsTestStore(), c, turnstileAuthServerBaseURL)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/turnstile", handlertest.WithAccessToken()),
		},
		{
			name: "HandleTurnstilePost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleTurnstilePost(h, newSettingsTestStore(), c, nil, consoleBaseURL, turnstileAuthServerBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/turnstile",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"turnstileEnabled": {"on"}, "turnstileSiteKey": {"1x00000000000000000000AA"},
				})),
		},
		{
			name: "HandleBrandingGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandingGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/branding", handlertest.WithAccessToken()),
		},
		{
			name: "HandleBrandNewGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandNewGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/branding/new", handlertest.WithAccessToken()),
		},
		{
			name: "HandleBrandNewPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandNewPost(h, c, settingsCache, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/branding/new", handlertest.WithAccessToken(),
				handlertest.WithForm(url.Values{"name": {"Spring"}, "appearance": {"dark"}, "theme": {"plum"}})),
		},
		{
			name: "HandleBrandAssetPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandAssetPost(h, c, "background", nil, "")
			},
			request: uploadRequest(t, "background", "file", "beach.webp", []byte("the-file-bytes")),
		},
		{
			name: "HandleBrandGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandGet(h, newSettingsTestStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/branding/4/edit", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", "4")),
		},
		{
			name: "HandleBrandPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandPost(h, newSettingsTestStore(), c, settingsCache, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", "4"),
				handlertest.WithForm(url.Values{"name": {"Spring"}, "appearance": {"dark"}, "theme": {"plum"}})),
		},
		{
			name: "HandleBrandMakeDefaultPost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandMakeDefaultPost(h, newSettingsTestStore(), c, settingsCache, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/branding/4/make-default", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", "4")),
		},
		{
			name: "HandleBrandDeleteGet",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandDeleteGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/settings/branding/4/delete", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", "4")),
		},
		{
			name: "HandleBrandDeletePost",
			build: func(h *handlersmocks.HTTPHelper, c *ctxRecordingAPIClient) http.HandlerFunc {
				return HandleBrandDeletePost(h, c, settingsCache, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/settings/branding/4/delete", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", "4"), handlertest.WithForm(url.Values{"name": {"Autumn"}})),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("EncodeJSON", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything).Return(nil).Maybe()

			apiClient := &ctxRecordingAPIClient{}

			marked := tc.request.WithContext(
				context.WithValue(tc.request.Context(), settingsCtxMarkerKey{}, tc.name))

			tc.build(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), marked)

			require.NotEmpty(t, apiClient.seen, "the handler must consult its API client")
			for i, seen := range apiClient.seen {
				assert.Equal(t, tc.name, seen.Value(settingsCtxMarkerKey{}),
					"call %d carried a context that is not the request's", i)
			}
		})
	}
}
