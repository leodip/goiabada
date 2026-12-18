package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// setupEmailUserNewAPI is the auth server creating user 7 and answering setupEmailSent as given,
// nil being an answer without the member.
type setupEmailUserNewAPI struct {
	setupEmailSent *bool
}

func (a setupEmailUserNewAPI) CreateUserAdmin(context.Context, string, *api.CreateUserAdminRequest) (*api.CreateUserResponse, error) {
	return &api.CreateUserResponse{User: api.UserResponse{ID: 7}, SetupEmailSent: a.setupEmailSent}, nil
}

// A new user whose setup email could not be sent is shown with a warning on its details page, once
// (#725 decision 12). The answer's member decides it: false warns, and true or an answer with no
// member, as with email disabled, does not.
func TestHandleNewPost_ASetupEmailNotSentIsShownOnTheNewUsersPage(t *testing.T) {
	sent, notSent := true, false
	for _, tc := range []struct {
		name           string
		setupEmailSent *bool
		wantWarning    bool
	}{
		{"the email was not sent", &notSent, true},
		{"the email was sent", &sent, false},
		{"no email was asked for", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newFlashTestStore()
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			req := handlertest.Request(http.MethodPost, "/admin/users/new",
				handlertest.WithAccessToken(),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Goiabada", SMTPEnabled: true}),
				handlertest.WithForm(url.Values{"email": {"jane.doe@example.com"}, "setPasswordType": {"email"}}))
			rec := httptest.NewRecorder()
			HandleNewPost(httpHelper, store, setupEmailUserNewAPI{setupEmailSent: tc.setupEmailSent}, nil, "https://console.example").
				ServeHTTP(rec, req)

			require.Equal(t, http.StatusFound, rec.Code)
			cookies := rec.Result().Cookies()
			require.Len(t, cookies, 1)

			bind, shown := renderDetails(t, store, cookies[0])
			assert.Equal(t, true, bind["userCreated"])
			assert.Equal(t, tc.wantWarning, bind["setupEmailNotSent"])

			// The warning is taken with the page that showed it, so a reload does not show it again.
			next := cookies[0]
			if saved := shown.Result().Cookies(); len(saved) > 0 {
				next = saved[0]
			}
			reloaded, _ := renderDetails(t, store, next)
			assert.Equal(t, false, reloaded["setupEmailNotSent"], "on reload")
		})
	}
}

type recordingUserNewAPI struct {
	sent []*api.CreateUserAdminRequest
	err  error
}

func (a *recordingUserNewAPI) CreateUserAdmin(
	_ context.Context,
	_ string,
	req *api.CreateUserAdminRequest,
) (*api.CreateUserResponse, error) {
	a.sent = append(a.sent, req)
	if a.err != nil {
		return nil, a.err
	}
	return &api.CreateUserResponse{User: api.UserResponse{ID: 7}}, nil
}

func TestHandleNewPost_IdentifierPolicies(t *testing.T) {
	t.Run("blank email is refused locally without calling API when collection is required", func(t *testing.T) {
		for _, mode := range []string{"email", "username"} {
			t.Run(mode, func(t *testing.T) {
				apiClient := &recordingUserNewAPI{}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_new.html").Once()

				req := handlertest.Request(http.MethodPost, "/admin/users/new?email=query@example.com",
					handlertest.WithAccessToken(),
					handlertest.WithSettings(&api.PublicSettingsResponse{
						AppName:          "Goiabada",
						SignInIdentifier: mode,
						EmailCollection:  "required",
					}),
					handlertest.WithForm(url.Values{
						"username":        {"Ana23"},
						"email":           {"   "},
						"setPasswordType": {api.SetPasswordTypeNow},
						"password":        {"Password123!"},
					}))

				HandleNewPost(httpHelper, newFlashTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				assert.Empty(t, apiClient.sent, "blank email under required collection must be refused before calling API")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "email", bind["errorField"])
				assert.NotEmpty(t, bind["error"])
			})
		}
	})

	t.Run("blank email with trimmed username succeeds ignoring query parameters when collection is optional or none", func(t *testing.T) {
		for _, collection := range []string{"optional", "none"} {
			t.Run(collection, func(t *testing.T) {
				apiClient := &recordingUserNewAPI{}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)

				req := handlertest.Request(
					http.MethodPost,
					"/admin/users/new?username=FromQuery&email=query@example.com",
					handlertest.WithAccessToken(),
					handlertest.WithSettings(&api.PublicSettingsResponse{
						AppName:          "Goiabada",
						SignInIdentifier: "username",
						EmailCollection:  collection,
					}),
					handlertest.WithForm(url.Values{
						"username":        {"  Ana23  "},
						"email":           {""},
						"setPasswordType": {api.SetPasswordTypeNow},
						"password":        {"Password123!"},
					}))
				rec := httptest.NewRecorder()

				HandleNewPost(httpHelper, newFlashTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, consoleBaseURL+"/admin/users/7/details?page=&query=", rec.Header().Get("Location"))
				require.Len(t, apiClient.sent, 1)
				assert.Equal(t, "Ana23", apiClient.sent[0].Username)
				assert.Empty(t, apiClient.sent[0].Email)
			})
		}
	})

	t.Run("submitted username is preserved on re-render when CreateUserAdmin refuses", func(t *testing.T) {
		apiClient := &recordingUserNewAPI{
			err: &apiclient.APIError{
				StatusCode: http.StatusConflict,
				Code:       "USERNAME_ALREADY_EXISTS",
				Message:    "That username is already in use.",
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_new.html").Once()

		req := handlertest.Request(http.MethodPost, "/admin/users/new",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(&api.PublicSettingsResponse{
				AppName:          "Goiabada",
				SignInIdentifier: "username",
				EmailCollection:  "optional",
			}),
			handlertest.WithForm(url.Values{
				"username":        {"Ana23"},
				"setPasswordType": {api.SetPasswordTypeNow},
				"password":        {"Password123!"},
			}))

		HandleNewPost(httpHelper, newFlashTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "Ana23", bind["username"])
		assert.Equal(t, "That username is already in use.", bind["error"])
		assert.Equal(t, "username", bind["errorField"])
	})
}
