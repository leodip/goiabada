package adminuserhandlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// hostileSearch is a search term carrying every character that meant something else when pasted
// into a query string unescaped: & began a parameter, # a fragment, = a value, % an escape, + a
// space, and a space is not allowed in a URL at all.
const hostileSearch = "tom & jerry #2 a=b 100% c+d"

func TestWithListPosition_EscapesThePageAndTheSearch(t *testing.T) {
	testCases := []struct {
		name  string
		page  string
		query string
	}{
		{name: "every reserved character", page: "3", query: hostileSearch},
		{name: "a page that is not a number", page: "2&query=forged", query: "x"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			from := httptest.NewRequest(http.MethodPost, "/admin/users/7/email?"+url.Values{
				"page": {testCase.page}, "query": {testCase.query},
			}.Encode(), nil)

			returnURL := withListPosition(consoleBaseURL, "/admin/users/7/email", from)

			parsed, err := url.Parse(returnURL)
			require.NoError(t, err)
			assert.Empty(t, parsed.Fragment, "part of the search became a fragment")
			assert.Equal(t, "/admin/users/7/email", parsed.Path)
			assert.Equal(t, url.Values{"page": {testCase.page}, "query": {testCase.query}}, parsed.Query(),
				"the list reopens on something other than what the administrator left")
		})
	}
}

// A plain page and search, and none at all, are what almost every redirect carries, and they come
// out exactly as the fmt.Sprintf this replaced wrote them.
func TestWithListPosition_RendersPlainValuesAsBefore(t *testing.T) {
	testCases := []struct {
		name   string
		target string
		want   string
	}{
		{name: "a page and a search", target: "/admin/users/7/email?page=2&query=john", want: "page=2&query=john"},
		{name: "neither", target: "/admin/users/7/email", want: "page=&query="},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			from := httptest.NewRequest(http.MethodPost, testCase.target, nil)

			assert.Equal(t, "https://console.example.test/admin/users/7/email?"+testCase.want,
				withListPosition(consoleBaseURL, "/admin/users/7/email", from))
		})
	}
}

// returnURLStubAPIClient answers every call the ten saving handlers make on their way to the
// redirect, each as a success for user 7. The rest of their ports panic naming the call.
type returnURLStubAPIClient struct{}

func (returnURLStubAPIClient) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{
		User:      api.UserResponse{ID: userID, Email: "someone@example.com"},
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, nil
}

func (returnURLStubAPIClient) UpdateUserAddress(_ context.Context, _ string, userID int64,
	_ *api.UpdateUserAddressRequest) (*api.UserResponse, error) {
	return &api.UserResponse{ID: userID}, nil
}

func (returnURLStubAPIClient) CreateUserAttribute(_ context.Context, _ string,
	request *api.CreateUserAttributeRequest) (*api.UserAttributeResponse, error) {
	return &api.UserAttributeResponse{ID: 3, UserID: request.UserID}, nil
}

func (returnURLStubAPIClient) GetUserAttributeByID(_ context.Context, _ string,
	attributeID int64) (*api.UserAttributeResponse, error) {
	return &api.UserAttributeResponse{ID: attributeID, UserID: 7, Key: "k"}, nil
}

func (returnURLStubAPIClient) UpdateUserAttribute(_ context.Context, _ string, attributeID int64,
	_ *api.UpdateUserAttributeRequest) (*api.UserAttributeResponse, error) {
	return &api.UserAttributeResponse{ID: attributeID, UserID: 7}, nil
}

func (returnURLStubAPIClient) DeleteUser(_ context.Context, _ string, _ int64) error {
	return nil
}

func (returnURLStubAPIClient) UpdateUserEnabled(_ context.Context, _ string, userID int64,
	_ bool) (*api.UserResponse, error) {
	return &api.UserResponse{ID: userID}, nil
}

func (returnURLStubAPIClient) UpdateUserEmail(_ context.Context, _ string, userID int64,
	_ *api.UpdateUserEmailRequest) (*api.UserResponse, error) {
	return &api.UserResponse{ID: userID}, nil
}

func (returnURLStubAPIClient) CreateUserAdmin(_ context.Context, _ string,
	_ *api.CreateUserAdminRequest) (*api.CreateUserResponse, error) {
	return &api.CreateUserResponse{User: api.UserResponse{ID: 7}}, nil
}

func (returnURLStubAPIClient) UpdateUserPhone(_ context.Context, _ string, userID int64,
	_ *api.UpdateUserPhoneRequest) (*api.UserResponse, error) {
	return &api.UserResponse{ID: userID}, nil
}

func (returnURLStubAPIClient) UpdateUserProfile(_ context.Context, _ string, userID int64,
	_ *api.UpdateUserProfileRequest) (*api.UserResponse, error) {
	return &api.UserResponse{ID: userID}, nil
}

// The rest of the ports returnURLStubAPIClient is passed to, which no test here reaches.

func (returnURLStubAPIClient) GetUserGroups(context.Context, string, int64) (*api.UserResponse, []api.GroupResponse, error) {
	panic("unexpected call to GetUserGroups")
}

func (returnURLStubAPIClient) UpdateUserOTP(context.Context, string, int64, *api.UpdateUserOTPRequest) (*api.UserResponse, error) {
	panic("unexpected call to UpdateUserOTP")
}

func (returnURLStubAPIClient) UpdateUserPassword(context.Context, string, int64, *api.UpdateUserPasswordRequest) (*api.UserResponse, error) {
	panic("unexpected call to UpdateUserPassword")
}

// Each of the ten handlers that return to the user list after a save, driven to that redirect with
// a search the list could not have survived unescaped.
func TestUserPageSaves_ReturnToTheListPositionEscaped(t *testing.T) {
	stub := returnURLStubAPIClient{}
	store := newFlashTestStore()

	testCases := []struct {
		name     string
		handler  func(helper *handlersmocks.HTTPHelper) http.HandlerFunc
		form     url.Values
		options  []handlertest.Option
		wantPath string
	}{
		{
			name: "address",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleAddressPost(helper, store, stub, nil, consoleBaseURL)
			},
			wantPath: "/admin/users/7/address",
		},
		{
			name: "attributes add",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleAttributesAddPost(helper, stub, nil, consoleBaseURL)
			},
			form:     url.Values{"attributeKey": {"k"}},
			wantPath: "/admin/users/7/attributes",
		},
		{
			name: "attributes edit",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleAttributesEditPost(helper, stub, nil, consoleBaseURL)
			},
			form:     url.Values{"attributeKey": {"k"}},
			options:  []handlertest.Option{handlertest.WithPathValue("attributeId", "3")},
			wantPath: "/admin/users/7/attributes",
		},
		{
			name: "authentication",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleAuthenticationPost(helper, store, stub, nil, consoleBaseURL)
			},
			wantPath: "/admin/users/7/authentication",
		},
		{
			name: "delete",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleDeletePost(helper, stub, nil, consoleBaseURL)
			},
			form:     url.Values{"email": {"Someone@Example.com"}},
			wantPath: "/admin/users/",
		},
		{
			name: "details",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleDetailsPost(helper, store, stub, nil, consoleBaseURL)
			},
			wantPath: "/admin/users/7/details",
		},
		{
			name: "email",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailPost(helper, store, stub, nil, consoleBaseURL)
			},
			form:     url.Values{"email": {"someone@example.com"}},
			wantPath: "/admin/users/7/email",
		},
		{
			name: "new",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleNewPost(helper, store, stub, nil, consoleBaseURL)
			},
			form:     url.Values{"email": {"someone@example.com"}, "password": {"a password"}},
			options:  []handlertest.Option{handlertest.WithSettings(&api.PublicSettingsResponse{})},
			wantPath: "/admin/users/7/details",
		},
		{
			name: "phone",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandlePhonePost(helper, store, stub, nil, consoleBaseURL)
			},
			wantPath: "/admin/users/7/phone",
		},
		{
			name: "profile",
			handler: func(helper *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleProfilePost(helper, store, stub, nil, consoleBaseURL)
			},
			wantPath: "/admin/users/7/profile",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			options := append([]handlertest.Option{
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "7"),
				handlertest.WithForm(testCase.form),
			}, testCase.options...)
			req := handlertest.Request(http.MethodPost,
				fmt.Sprintf("%v?%v", testCase.wantPath, url.Values{"page": {"3"}, "query": {hostileSearch}}.Encode()),
				options...)
			rec := httptest.NewRecorder()

			testCase.handler(httpHelper).ServeHTTP(rec, req)

			require.Equal(t, http.StatusFound, rec.Code, "the save did not reach its redirect")
			location := rec.Header().Get("Location")
			parsed, err := url.Parse(location)
			require.NoError(t, err)
			assert.Equal(t, "https://console.example.test"+testCase.wantPath,
				(&url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: parsed.Path}).String())
			assert.Empty(t, parsed.Fragment, "part of the search became a fragment")
			assert.Equal(t, url.Values{"page": {"3"}, "query": {hostileSearch}}, parsed.Query(), "Location: %s", location)
		})
	}
}

func (returnURLStubAPIClient) GetUserRecoveryCodes(context.Context, string, int64) (*api.UserRecoveryCodesResponse, error) {
	return &api.UserRecoveryCodesResponse{}, nil
}
