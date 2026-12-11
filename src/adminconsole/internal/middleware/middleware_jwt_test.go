package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/middleware/mocks"
	"github.com/leodip/goiabada/core/sessionstore/mocks"
)

func TestRequiresScope_Authorized(t *testing.T) {
	const testSessionName = "test-session"
	mockTokenParser := new(middlewaremocks.TokenParser)
	mockAuthHelper := new(middlewaremocks.AuthHelper)
	mockSessionStore := new(sessionstoremocks.Store)

	middleware := NewJWT(mockSessionStore, nil, testSessionName, mockTokenParser, nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", "")

	req := httptest.NewRequest("GET", "/", nil)
	rr := httptest.NewRecorder()

	jwtInfo := oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{AccessToken: "validtoken"},
	}
	ctx := req.Context()
	ctx = reqctx.WithJWTInfo(ctx, jwtInfo)
	req = req.WithContext(ctx)

	mockAuthHelper.On("IsAuthorizedToAccessResource", jwtInfo, []string{"required:scope"}).Return(true)

	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})

	handler := middleware.RequiresScope([]string{"required:scope"})(next)
	handler.ServeHTTP(rr, req)

	assert.True(t, nextCalled, "Next handler should have been called")
	assert.Equal(t, http.StatusOK, rr.Code)
	mockAuthHelper.AssertExpectations(t)
}

func TestRequiresScope_Unauthorized(t *testing.T) {
	const testSessionName = "test-session"
	mockTokenParser := new(middlewaremocks.TokenParser)
	mockAuthHelper := new(middlewaremocks.AuthHelper)
	mockSessionStore := new(sessionstoremocks.Store)

	middleware := NewJWT(mockSessionStore, nil, testSessionName, mockTokenParser, nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", "")

	req := httptest.NewRequest("GET", "/", nil)
	rr := httptest.NewRecorder()

	jwtInfo := oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{AccessToken: "validtoken"},
	}
	ctx := req.Context()
	ctx = reqctx.WithJWTInfo(ctx, jwtInfo)
	req = req.WithContext(ctx)

	mockAuthHelper.On("IsAuthorizedToAccessResource", jwtInfo, []string{"required:scope"}).Return(false)
	mockAuthHelper.On("IsAuthenticated", jwtInfo).Return(true)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Next handler should not have been called")
	})

	handler := middleware.RequiresScope([]string{"required:scope"})(next)
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, "/unauthorized?return_to=%2F", rr.Header().Get("Location"))
	mockAuthHelper.AssertExpectations(t)
}

// Where the console returns after sign-in is its own base URL and the request's path and query.
// It was the base URL and the request line as sent, and an absolute-form request line put a whole
// second URL after the base (#426).
func TestRequiresScope_ReturnsToTheBaseURLPlusPathAndQuery(t *testing.T) {
	testCases := []struct {
		name        string
		requestLine string
	}{
		{name: "origin form", requestLine: "/admin/users?page=2&query=a%26b"},
		{name: "absolute form naming another host", requestLine: "http://elsewhere.example/admin/users?page=2&query=a%26b"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			mockAuthHelper := new(middlewaremocks.AuthHelper)
			middleware := NewJWT(new(sessionstoremocks.Store), nil, "test-session", new(middlewaremocks.TokenParser), nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)

			req := httptest.NewRequest("GET", testCase.requestLine, nil)
			require.Equal(t, testCase.requestLine, req.RequestURI, "the request line did not reach the request as sent")

			mockAuthHelper.On("IsAuthorizedToAccessResource", oauthclient.JWTInfo{}, []string{"required:scope"}).Return(false)
			mockAuthHelper.On("IsAuthenticated", oauthclient.JWTInfo{}).Return(false)
			mockAuthHelper.On("RedirToAuthorize", mock.Anything, mock.Anything, builtin.AdminConsoleClientIdentifier,
				mock.AnythingOfType("string"), "http://localhost:9091/admin/users?page=2&query=a%26b").Return(nil)

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("Next handler should not have been called")
			})

			middleware.RequiresScope([]string{"required:scope"})(next).ServeHTTP(httptest.NewRecorder(), req)

			mockAuthHelper.AssertExpectations(t)
		})
	}
}

// A page script's request that meets a session with no tokens, as after a refused refresh, is told
// its sign-in has ended, in the JSON every script follows to the session-ended route, rather than
// sent to sign in: fetch would follow that redirect to the auth server unseen and fail. Nothing is
// sealed for a sign-in. A navigation is still sent to sign in (TestRequiresScope_ReturnsToTheBaseURLPlusPathAndQuery).
func TestRequiresScope_AScriptsRequestWithoutASignInIsToldItEnded(t *testing.T) {
	mockAuthHelper := new(middlewaremocks.AuthHelper)
	middleware := NewJWT(new(sessionstoremocks.Store), nil, "test-session", new(middlewaremocks.TokenParser), nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)

	req := httptest.NewRequest(http.MethodPost, "/admin/settings/branding/assets/logo", nil)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	rr := httptest.NewRecorder()

	mockAuthHelper.On("IsAuthorizedToAccessResource", oauthclient.JWTInfo{}, []string{"required:scope"}).Return(false)
	mockAuthHelper.On("IsAuthenticated", oauthclient.JWTInfo{}).Return(false)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Next handler should not have been called")
	})

	middleware.RequiresScope([]string{"required:scope"})(next).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"error":"session_ended","error_description":"Your sign-in has ended. Sign in again."}`, rr.Body.String())
	assert.Empty(t, rr.Header().Values("Set-Cookie"), "nothing is sealed for a sign-in")
	mockAuthHelper.AssertNotCalled(t, "RedirToAuthorize", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	mockAuthHelper.AssertExpectations(t)
}

// Sign-in asks for the scopes /api/public/settings advertises plus the four always-sent scopes, or
// authserver:manage and the four when settings list none, and never adds the route's own scope
// (#1127 decisions 3 and 4).
func TestRequiresScope_SignInScopeComesFromRequestSettings(t *testing.T) {
	t.Run("lists none: asks for legacy five and never the route scope", func(t *testing.T) {
		mockAuthHelper := new(middlewaremocks.AuthHelper)
		mw := NewJWT(new(sessionstoremocks.Store), nil, "test-session", new(middlewaremocks.TokenParser), nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)

		req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{}))

		mockAuthHelper.On("IsAuthorizedToAccessResource", oauthclient.JWTInfo{}, []string{"authserver:read-users"}).Return(false)
		mockAuthHelper.On("IsAuthenticated", oauthclient.JWTInfo{}).Return(false)
		mockAuthHelper.On("RedirToAuthorize", mock.Anything, mock.Anything, builtin.AdminConsoleClientIdentifier,
			"authserver:manage authserver:manage-account email openid profile", "http://localhost:9091/admin/users").Return(nil)

		mw.RequiresScope([]string{"authserver:read-users"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("anonymous request must not reach handler")
		})).ServeHTTP(httptest.NewRecorder(), req)

		mockAuthHelper.AssertExpectations(t)
	})

	t.Run("lists sixteen: asks for them and the four always-sent scopes", func(t *testing.T) {
		mockAuthHelper := new(middlewaremocks.AuthHelper)
		mw := NewJWT(new(sessionstoremocks.Store), nil, "test-session", new(middlewaremocks.TokenParser), nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)

		req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{
			AdminConsoleScopes: abilities.AdminAPIScopes(),
		}))

		wantScope := "authserver:admin-read authserver:grant-permissions authserver:manage authserver:manage-account " +
			"authserver:manage-branding authserver:manage-clients authserver:manage-keys " +
			"authserver:manage-legal-documents authserver:manage-resources authserver:manage-roles " +
			"authserver:manage-settings authserver:manage-users authserver:read-audit-log " +
			"authserver:read-clients authserver:read-settings authserver:read-users " +
			"authserver:support-users email openid profile"
		mockAuthHelper.On("IsAuthenticated", oauthclient.JWTInfo{}).Return(false)
		mockAuthHelper.On("RedirToAuthorize", mock.Anything, mock.Anything, builtin.AdminConsoleClientIdentifier,
			wantScope, "http://localhost:9091/admin/users").Return(nil)

		mw.RequiresAbilities(abilities.UsersFind)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("anonymous request must not reach handler")
		})).ServeHTTP(httptest.NewRecorder(), req)

		mockAuthHelper.AssertExpectations(t)
	})
}

func TestRequiresAbilities(t *testing.T) {
	t.Run("panics on empty or unknown ability", func(t *testing.T) {
		mw := NewJWT(new(sessionstoremocks.Store), nil, "test-session", nil, nil, new(middlewaremocks.AuthHelper), stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)
		assert.Panics(t, func() { mw.RequiresAbilities() })
		assert.Panics(t, func() { mw.RequiresAbilities(abilities.Ability("no.such.ability")) })
	})

	t.Run("admits single-scope and paired-scope grants and refuses partial pairs", func(t *testing.T) {
		testCases := []struct {
			name     string
			required []abilities.Ability
			scope    string
			wantPass bool
		}{
			{"single scope opens", []abilities.Ability{abilities.UsersFind}, "openid authserver:support-users", true},
			{"paired scope opens users.export", []abilities.Ability{abilities.UsersExport}, "openid authserver:manage-users authserver:read-audit-log", true},
			{"partial pair refused for users.export", []abilities.Ability{abilities.UsersExport}, "openid authserver:manage-users", false},
			{"all required abilities must be held", []abilities.Ability{abilities.RolesRead, abilities.RolesWrite}, "openid authserver:manage-users", false},
			{"all required abilities satisfied together", []abilities.Ability{abilities.RolesRead, abilities.RolesWrite}, "openid authserver:manage-users authserver:manage-clients", true},
		}
		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				mockAuthHelper := new(middlewaremocks.AuthHelper)
				mw := NewJWT(new(sessionstoremocks.Store), nil, "test-session", nil, nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)

				jwtInfo := oauthclient.JWTInfo{
					TokenResponse: oauth.TokenResponse{AccessToken: "tok", Scope: tc.scope},
					IDToken:       &oauth.JWTToken{TokenBase64: "id"},
				}
				mockAuthHelper.On("IsAuthenticated", jwtInfo).Return(true)

				req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
				req = req.WithContext(reqctx.WithJWTInfo(req.Context(), jwtInfo))
				rr := httptest.NewRecorder()
				called := false
				mw.RequiresAbilities(tc.required...)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					called = true
				})).ServeHTTP(rr, req)

				assert.Equal(t, tc.wantPass, called)
				if !tc.wantPass {
					assert.Equal(t, http.StatusFound, rr.Code)
					assert.Equal(t, "/unauthorized?return_to=%2Fadmin%2Fusers", rr.Header().Get("Location"))
				}
				mockAuthHelper.AssertExpectations(t)
			})
		}
	})

	t.Run("refused script request gets 403 JSON refusal instead of redirect", func(t *testing.T) {
		mockAuthHelper := new(middlewaremocks.AuthHelper)
		mw := NewJWT(new(sessionstoremocks.Store), nil, "test-session", nil, nil, mockAuthHelper, stubErrorRenderer{}, "http://localhost:9091", builtin.AdminConsoleClientIdentifier)

		jwtInfo := oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: "tok", Scope: "openid authserver:read-settings"},
			IDToken:       &oauth.JWTToken{TokenBase64: "id"},
		}
		mockAuthHelper.On("IsAuthenticated", jwtInfo).Return(true)

		req := httptest.NewRequest(http.MethodGet, "/admin/get-permissions?resourceId=7", nil)
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req = req.WithContext(reqctx.WithJWTInfo(req.Context(), jwtInfo))
		rr := httptest.NewRecorder()
		mw.RequiresAbilities(abilities.LookupPermissions)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("refused script request must not reach handler")
		})).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusForbidden, rr.Code)
		assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
		assert.JSONEq(t, `{"error":"insufficient_scope","error_description":"You don't have permission to perform this action."}`, rr.Body.String())
		assert.Empty(t, rr.Header().Get("Location"))
		mockAuthHelper.AssertExpectations(t)
	})
}
