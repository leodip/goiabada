package middleware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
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
	assert.Equal(t, "/unauthorized", rr.Header().Get("Location"))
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

// The scope a page's own sign-in asks for is the one RequiresScope's sign-in asks for (#782): for
// the account pages, the console's five default scopes, in order.
func TestSignInScope_IsTheSignInArmsScope(t *testing.T) {
	assert.Equal(t, "authserver:manage authserver:manage-account email openid profile",
		(&JWT{}).SignInScope([]string{"authserver:manage-account"}))
}

func TestBuildScopeString(t *testing.T) {
	middleware := &JWT{}

	manageAccountScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	defaults := fmt.Sprintf("%s %s email openid profile", manageScope, manageAccountScope)

	tests := []struct {
		name     string
		input    []string
		expected string
	}{
		{
			name:     "Empty input",
			input:    []string{},
			expected: defaults,
		},
		{
			name:     "Single scope",
			input:    []string{"scope1"},
			expected: defaults + " scope1",
		},
		{
			name:     "Multiple scopes",
			input:    []string{"scope3", "scope1", "scope2"},
			expected: defaults + " scope1 scope2 scope3",
		},
		{
			name:     "With required scopes already included",
			input:    []string{"openid", "email", manageAccountScope, manageScope},
			expected: defaults,
		},
		{
			name:     "Mixed case scopes",
			input:    []string{"Scope1", "SCOPE2", "scope3"},
			expected: defaults + " scope1 scope2 scope3",
		},
		{
			name:     "Scopes with spaces",
			input:    []string{" scope1 ", " ", " scope2 ", " scope3 "},
			expected: defaults + " scope1 scope2 scope3",
		},
		{
			name:     "Duplicate scopes",
			input:    []string{"scope1", "scope2", "scope1", "scope2"},
			expected: defaults + " scope1 scope2",
		},
		{
			name:     "Special characters",
			input:    []string{"scope:with:colons", "scope-with-dashes", "scope_with_underscores", "scope.with.dots"},
			expected: defaults + " scope-with-dashes scope.with.dots scope:with:colons scope_with_underscores",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, middleware.buildScopeString(tt.input))
		})
	}
}
