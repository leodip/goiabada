package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
)

// The email form hand-rolled its own 400 arm and sent everything else to the classifier's other
// arms, so the 409 the auth server answers when another account took the address between its check
// and its write (#414, #425) reached the 500 page and the administrator lost the form. It now goes
// through HandleAPIErrorWithCallback, which sends a 400 and a 409 back to the form and the rest
// where they always went.
type userEmailAPIClient struct {
	user      *api.UserResponse
	updateErr error
	getCalls  int
	sent      []*api.UpdateUserEmailRequest
}

func (c *userEmailAPIClient) GetUser(_ context.Context, accessToken string, userID int64) (*api.GetUserResponse, error) {
	c.getCalls++
	if c.user != nil {
		return &api.GetUserResponse{User: *c.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
	}
	return &api.GetUserResponse{
		User:      api.UserResponse{ID: userID, Email: "before@example.com"},
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, nil
}

func (c *userEmailAPIClient) UpdateUserEmail(_ context.Context, accessToken string, userID int64,
	request *api.UpdateUserEmailRequest) (*api.UserResponse, error) {
	c.sent = append(c.sent, request)
	if c.updateErr != nil {
		return nil, c.updateErr
	}
	if c.user != nil {
		cp := *c.user
		return &cp, nil
	}
	return &api.UserResponse{ID: userID}, nil
}

// The Email tab binds the user's pending email address so the template can show it read-only above
// the form while a self-service change is pending (#947 decision 11).
func TestHandleEmailGet_BindsPendingEmail(t *testing.T) {
	for _, tc := range []struct {
		name         string
		pendingEmail string
	}{
		{"with a pending change", "pending@example.com"},
		{"with no pending change", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_email.html").Once()

			user := &api.UserResponse{
				ID:            42,
				Email:         "before@example.com",
				EmailVerified: true,
				PendingEmail:  tc.pendingEmail,
			}

			HandleEmailGet(httpHelper, newFlashTestStore(), &userEmailAPIClient{user: user}).
				ServeHTTP(httptest.NewRecorder(), handlertest.Request(http.MethodGet,
					"/admin/users/42/email?page=2&query=bob", handlertest.WithAccessToken(),
					handlertest.WithPathValue("userId", "42")))

			httpHelper.AssertExpectations(t)
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, user, bind["user"])
			assert.Equal(t, "before@example.com", bind["email"])
			assert.Equal(t, true, bind["emailVerified"])
			pending, ok := bind["pendingEmail"]
			assert.True(t, ok, "pendingEmail should be bound")
			assert.Equal(t, tc.pendingEmail, pending)
			assert.Equal(t, "2", bind["page"])
			assert.Equal(t, "bob", bind["query"])
		})
	}
}

func TestHandleEmailPost_AnswersAFailedWrite(t *testing.T) {
	testCases := []struct {
		name         string
		err          error
		wantNotFound bool
		wantError    bool
		// wantMessage is the sentence the re-rendered form must carry.
		wantMessage string
	}{
		{
			name: "a 409 re-renders the form with the API's sentence",
			err: &apiclient.APIError{Code: "EMAIL_ALREADY_EXISTS", Message: "This email address is already registered",
				StatusCode: http.StatusConflict},
			wantMessage: "This email address is already registered",
		},
		{
			name: "a 400 re-renders the form with the API's sentence",
			err: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "Please enter a valid email address.",
				StatusCode: http.StatusBadRequest},
			wantMessage: "Please enter a valid email address.",
		},
		{
			name:         "a 404 renders the 404 page",
			err:          &apiclient.APIError{Code: "NOT_FOUND", Message: "User not found", StatusCode: http.StatusNotFound},
			wantNotFound: true,
		},
		{
			name: "a 500 renders the 500 page",
			err: &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire",
				StatusCode: http.StatusInternalServerError},
			wantError: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			switch {
			case testCase.wantNotFound:
				httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()
			case testCase.wantError:
				httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()
			default:
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_email.html").Once()
			}

			stored := &api.UserResponse{ID: 42, Email: "before@example.com", PendingEmail: "pending@example.com"}

			// The session store is nil: every row fails before the success path reaches it.
			HandleEmailPost(httpHelper, nil, &userEmailAPIClient{user: stored, updateErr: testCase.err}, nil, consoleBaseURL).
				ServeHTTP(httptest.NewRecorder(), handlertest.Request(http.MethodPost,
					"/admin/users/42/email?page=2&query=bob", handlertest.WithAccessToken(),
					handlertest.WithPathValue("userId", "42"),
					handlertest.WithForm(url.Values{"email": {" Taken@Example.com "}, "emailVerified": {"on"}})))

			httpHelper.AssertExpectations(t)
			if testCase.wantNotFound || testCase.wantError {
				httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
					mock.Anything, mock.Anything)
				return
			}

			// The form comes back as the administrator submitted it, with the API's sentence and
			// the user's still-pending address.
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, testCase.wantMessage, bind["error"])
			assert.Equal(t, "taken@example.com", bind["email"])
			assert.Equal(t, true, bind["emailVerified"])
			assert.Equal(t, "pending@example.com", bind["pendingEmail"])
			assert.Equal(t, "2", bind["page"])
			assert.Equal(t, "bob", bind["query"])
		})
	}
}

func TestHandleEmail_NotFoundWhenEmailCollectionNone(t *testing.T) {
	settings := &api.PublicSettingsResponse{
		AppName:          "Goiabada",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "none",
	}

	t.Run("HandleEmailGet", func(t *testing.T) {
		client := &userEmailAPIClient{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodGet, "/admin/users/42/email",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(settings),
			handlertest.WithPathValue("userId", "42"))
		HandleEmailGet(httpHelper, newFlashTestStore(), client).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
		assert.Zero(t, client.getCalls, "must not call Admin API when EmailCollection is none")
	})

	t.Run("HandleEmailPost", func(t *testing.T) {
		client := &userEmailAPIClient{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodPost, "/admin/users/42/email",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(settings),
			handlertest.WithPathValue("userId", "42"),
			handlertest.WithForm(url.Values{"email": {"user@example.com"}}))
		HandleEmailPost(httpHelper, newFlashTestStore(), client, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
		assert.Zero(t, client.getCalls, "must not call Admin API when EmailCollection is none")
		assert.Empty(t, client.sent)
	})
}

func TestHandleEmailPost_RemovalRequiresBothConfirmationFlags(t *testing.T) {
	settings := &api.PublicSettingsResponse{
		AppName:          "Goiabada",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "optional",
	}
	stored := &api.UserResponse{ID: 42, Username: "alice", Email: "alice@example.com", Enabled: true}

	for _, tc := range []struct {
		name       string
		target     string
		form       url.Values
		wantRemove bool
		wantEmail  string
	}{
		{
			name:       "both body flags send Remove true",
			target:     "/admin/users/42/email",
			form:       url.Values{"remove": {"yes"}, "confirmRemoval": {"on"}},
			wantRemove: true,
		},
		{
			name:       "remove without confirmRemoval sends Remove false",
			target:     "/admin/users/42/email",
			form:       url.Values{"remove": {"yes"}, "email": {"next@example.com"}},
			wantRemove: false,
			wantEmail:  "next@example.com",
		},
		{
			name:       "confirmRemoval without remove sends Remove false",
			target:     "/admin/users/42/email",
			form:       url.Values{"confirmRemoval": {"on"}, "email": {"next@example.com"}},
			wantRemove: false,
			wantEmail:  "next@example.com",
		},
		{
			name:       "flags in query string only send Remove false",
			target:     "/admin/users/42/email?remove=yes&confirmRemoval=on",
			form:       url.Values{"email": {"next@example.com"}},
			wantRemove: false,
			wantEmail:  "next@example.com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newFlashTestStore()
			client := &userEmailAPIClient{user: stored}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			req := handlertest.Request(http.MethodPost, tc.target,
				handlertest.WithAccessToken(),
				handlertest.WithSettings(settings),
				handlertest.WithPathValue("userId", "42"),
				handlertest.WithForm(tc.form))
			rec := httptest.NewRecorder()

			HandleEmailPost(httpHelper, store, client, nil, consoleBaseURL).ServeHTTP(rec, req)

			require.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/users/42/email?page=&query=", rec.Header().Get("Location"))
			require.Len(t, client.sent, 1)
			assert.Equal(t, tc.wantRemove, client.sent[0].Remove)
			assert.Equal(t, tc.wantEmail, client.sent[0].Email)

			checkReq := httptest.NewRequest(http.MethodGet, "/admin/users/42/email", nil)
			for _, c := range rec.Result().Cookies() {
				checkReq.AddCookie(c)
			}
			sess, err := store.Get(checkReq, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			_, saved := sess.TakeFlash("/admin/users/42/email", "savedSuccessfully")
			assert.True(t, saved)
		})
	}
}
