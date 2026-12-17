package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The password page never offers a Keep me signed in control under any mode, never binds
// keepSignedIn template data, ignores any legacy keepSignedIn field submitted in body or query,
// and records nil on every fresh password proof so any prior answer is cleared (#1167).

func passwordPageCeremony() *ceremony.AuthContext {
	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: testCeremonyID,
		ClientID:   "my-app",
	})
	ac.AuthState = ceremony.AuthStateLevel1Password
	return ac
}

func TestHandleAuthPwdGet_NeverBindsKeepSignedInUnderAnyMode(t *testing.T) {
	for _, mode := range []record.KeepSignedIn{record.KeepSignedInAsk, record.KeepSignedInAlways, record.KeepSignedInNever} {
		t.Run(string(mode), func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdGet(authPwdGetDeps{pageRenderer: pageRenderer, ceremonyStore: ceremonyStore,
				database: database, auditLogger: handlersmocks.NewAuditLogger(t)})

			req := httptest.NewRequest(http.MethodGet, "/auth/pwd?ceremony="+testCeremonyID, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     mode,
				KeepSignedInIdleTimeoutInSeconds: 604800,
				KeepSignedInMaxLifetimeInSeconds: 2592000,
			}))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)
			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool { rendered = data; return true })).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.NotContains(t, rendered, "keepSignedInAsked")
			assert.NotContains(t, rendered, "keepSignedIn")
			assert.NotContains(t, rendered, "keepSignedInNote")
		})
	}
}

func TestHandleAuthPwdPost_RefusalNeverBindsKeepSignedIn(t *testing.T) {
	for _, mode := range []record.KeepSignedIn{record.KeepSignedInAsk, record.KeepSignedInAlways, record.KeepSignedInNever} {
		t.Run(string(mode), func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdPost(authPwdPostDeps{pageRenderer: pageRenderer, ceremonyStore: ceremonyStore,
				database: database, auditLogger: handlersmocks.NewAuditLogger(t)})

			form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"alice@example.com"}, "keepSignedIn": {"true"}}
			req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     mode,
				KeepSignedInIdleTimeoutInSeconds: 1800,
				KeepSignedInMaxLifetimeInSeconds: 7200,
			}))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)
			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool { rendered = data; return true })).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.Equal(t, "Password is required.", rendered["error"])
			assert.NotContains(t, rendered, "keepSignedInAsked")
			assert.NotContains(t, rendered, "keepSignedIn")
			assert.NotContains(t, rendered, "keepSignedInNote")
		})
	}
}

func TestHandleAuthPwdPost_IgnoresLegacyKeepSignedInAndClearsPriorAnswer(t *testing.T) {
	priorTrue := true
	for _, tc := range []struct {
		name      string
		mode      record.KeepSignedIn
		bodyField string
		query     string
	}{
		{"ask with forged body keepSignedIn=true", record.KeepSignedInAsk, "true", ""},
		{"ask with forged body keepSignedIn=false", record.KeepSignedInAsk, "false", ""},
		{"ask with forged query keepSignedIn=true", record.KeepSignedInAsk, "", "?keepSignedIn=true"},
		{"ask without legacy field", record.KeepSignedInAsk, "", ""},
		{"always with forged body keepSignedIn=true", record.KeepSignedInAlways, "true", ""},
		{"never with forged body keepSignedIn=true", record.KeepSignedInNever, "true", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			handler := buildAuthPwdPost(authPwdPostDeps{pageRenderer: handlersmocks.NewPageRenderer(t),
				ceremonyStore: ceremonyStore, database: database, auditLogger: auditLogger})

			passwordHash, err := passwordhash.Hash("the-right-password")
			require.NoError(t, err)
			form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"alice@example.com"},
				"password": {"the-right-password"}}
			if tc.bodyField != "" {
				form.Set("keepSignedIn", tc.bodyField)
			}
			req := httptest.NewRequest(http.MethodPost, "/auth/pwd"+tc.query, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, KeepSignedIn: tc.mode}))
			rr := httptest.NewRecorder()

			ac := passwordPageCeremony()
			ac.KeepSignedIn = &priorTrue
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil)
			database.On("GetUserByEmail", mock.Anything, mock.Anything, "alice@example.com").
				Return(&record.User{ID: 1, Email: "alice@example.com", PasswordHash: passwordHash, Enabled: true}, nil)
			auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessPwd, mock.Anything).Return()
			ceremonyStore.On("RegenerateSession", rr, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
			var saved *ceremony.AuthContext
			ceremonyStore.On("SaveAuthContext", rr, mock.Anything, mock.MatchedBy(func(savedAC *ceremony.AuthContext) bool {
				saved = savedAC
				return true
			})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			require.NotNil(t, saved)
			assert.Nil(t, saved.KeepSignedIn, "fresh password proof always records nil, clearing any prior answer")
		})
	}
}
