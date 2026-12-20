package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userProfileRecorder answers the user read with a fresh copy of the stored user on every call, so
// an echo written onto one call's answer cannot leak into the next, and records every update the
// handler forwards and every user it reads.
type userProfileRecorder struct {
	// pageLanguage is the stored page language every read answers, and an update that leaves the
	// field out keeps.
	pageLanguage string
	// subject is the subject of the user an update saves.
	subject                        string
	credentialVerificationRequired bool
	updateErr                      error
	updates                        []*api.UpdateUserProfileRequest
	updateIDs                      []int64
	reads                          []int64
	tokens                         []string
}

func storedUserProfile(userID int64) *api.UserResponse {
	birthDate := time.Date(1970, time.January, 2, 0, 0, 0, 0, time.UTC)
	return &api.UserResponse{
		ID:                  userID,
		Email:               "stored@example.com",
		Username:            "stored-username",
		GivenName:           "Stored",
		MiddleName:          "S",
		FamilyName:          "Profile",
		Nickname:            "stored",
		Website:             "https://stored.example",
		Gender:              "female",
		BirthDate:           &birthDate,
		ZoneInfoCountryName: "Portugal",
		ZoneInfo:            "Europe/Lisbon",
		Locale:              "en-US",
	}
}

func (c *userProfileRecorder) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	c.reads = append(c.reads, userID)
	user := storedUserProfile(userID)
	user.PageLanguage = c.pageLanguage
	return &api.GetUserResponse{
		User: *user,
		CallerCan: api.UserCallerCanResponse{
			Change:                         true,
			CredentialVerificationRequired: c.credentialVerificationRequired,
		},
	}, nil
}

func (c *userProfileRecorder) UpdateUserProfile(_ context.Context, accessToken string, userID int64,
	request *api.UpdateUserProfileRequest) (*api.UserResponse, error) {
	c.tokens = append(c.tokens, accessToken)
	c.updateIDs = append(c.updateIDs, userID)
	c.updates = append(c.updates, request)
	if c.updateErr != nil {
		return nil, c.updateErr
	}
	saved := storedUserProfile(userID)
	saved.Subject = c.subject
	saved.PageLanguage = c.pageLanguage
	if request.PageLanguage != nil {
		saved.PageLanguage = *request.PageLanguage
	}
	return saved, nil
}

// A refusal from the API redraws the admin user profile page with what the administrator typed
// rather than what is stored, the API's sentence, and the list position the page was opened from
// (#440 decision 7).
func TestHandleProfilePost_ARefusalRedrawsThePageWithTheSubmittedValues(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_profile.html").Once()

	apiClient := &userProfileRecorder{updateErr: &apiclient.APIError{
		Code: "INVALID_WEBSITE", Message: "The website is not valid.", StatusCode: http.StatusBadRequest,
	}}
	form := url.Values{
		"username":     {" jane-doe "},
		"givenName":    {"Jane"},
		"middleName":   {"Q"},
		"familyName":   {"Doe"},
		"nickname":     {"JD"},
		"website":      {"https://jane.example"},
		"gender":       {"2"},
		"dateOfBirth":  {"1990-05-17"},
		"zoneInfo":     {"Brazil___America/Sao_Paulo"},
		"locale":       {"pt-BR"},
		"pageLanguage": {"fr"},
	}

	rr := httptest.NewRecorder()
	HandleProfilePost(httpHelper, nil, apiClient, nil, consoleBaseURL).ServeHTTP(rr, handlertest.Request(http.MethodPost,
		"/admin/users/7/profile?page=3&query=jane", handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"), handlertest.WithForm(form)))

	require.Len(t, apiClient.updates, 1)
	assert.Equal(t, []string{handlertest.AccessToken}, apiClient.tokens)
	assert.Equal(t, []int64{7}, apiClient.updateIDs)
	assert.Equal(t, &api.UpdateUserProfileRequest{
		Username:            "jane-doe",
		GivenName:           "Jane",
		MiddleName:          "Q",
		FamilyName:          "Doe",
		Nickname:            "JD",
		Website:             "https://jane.example",
		Gender:              "2",
		DateOfBirth:         "1990-05-17",
		ZoneInfoCountryName: "Brazil",
		ZoneInfo:            "America/Sao_Paulo",
		Locale:              "pt-BR",
		PageLanguage:        ptr("fr"),
	}, apiClient.updates[0])
	assert.Equal(t, []int64{7}, apiClient.reads, "the page is redrawn over the user the URL names")

	bind := handlertest.Bind(t, httpHelper)
	storedBirthDate := time.Date(1970, time.January, 2, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, &api.UserResponse{
		ID:                  7,
		Email:               "stored@example.com",
		Username:            "jane-doe",
		GivenName:           "Jane",
		MiddleName:          "Q",
		FamilyName:          "Doe",
		Nickname:            "JD",
		Website:             "https://jane.example",
		Gender:              "other",
		BirthDate:           &storedBirthDate,
		ZoneInfoCountryName: "Brazil",
		ZoneInfo:            "America/Sao_Paulo",
		Locale:              "pt-BR",
		PageLanguage:        "fr",
	}, bind["user"], "the page redraws what is stored instead of what the administrator typed")
	assert.Equal(t, storedUserProfile(7), bind["savedUser"], "savedUser keeps the stored profile so the page header and title do not mutate on refusal")
	submittedDateOfBirth := "1990-05-17"
	assert.Equal(t, &submittedDateOfBirth, bind["submittedDateOfBirth"],
		"the date of birth as typed, beside the user, which keeps the stored date (#562 decision 3)")
	assert.Equal(t, "The website is not valid.", bind["error"])
	assert.Equal(t, "3", bind["page"])
	assert.Equal(t, "jane", bind["query"])
	assert.NotEmpty(t, bind["timezones"])
	assert.NotEmpty(t, bind["locales"])
	assert.Equal(t, "fr", bind["pageLanguage"], "the Page language select keeps the submitted choice")
}

// The time-zone select only ever posts a country and a zone joined once by ___. Anything else is a
// hand-edited request, which keeps today's 500 and neither reads nor updates the user (#440
// decision 7).
func TestHandleProfilePost_AMalformedZoneAnswers500AndUpdatesNothing(t *testing.T) {
	for _, zoneInfo := range []string{"America/Sao_Paulo", "Brazil___America___Sao_Paulo"} {
		t.Run(zoneInfo, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

			apiClient := &userProfileRecorder{}
			form := url.Values{"username": {"jane-doe"}, "zoneInfo": {zoneInfo}}

			rr := httptest.NewRecorder()
			HandleProfilePost(httpHelper, nil, apiClient, nil, consoleBaseURL).ServeHTTP(rr, handlertest.Request(http.MethodPost,
				"/admin/users/7/profile", handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "7"), handlertest.WithForm(form)))

			assert.Empty(t, apiClient.updates, "a malformed zone reached the API")
			assert.Empty(t, apiClient.reads)
			httpHelper.AssertNotCalled(t, "RenderTemplate",
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func ptr(s string) *string { return &s }

// The administrator's Page language select lists Automatic and every catalog the console has
// loaded, in the order core/i18n loads them, English first, and selects the user's stored choice; a
// stored tag whose catalog has gone shows Automatic selected, so the next save writes Automatic
// (#631 decisions 3 and 9).
func TestHandleProfileGet_OffersTheLoadedCatalogsAndSelectsTheStoredPageLanguage(t *testing.T) {
	for _, tc := range []struct {
		name, stored, selected string
	}{
		{"a language chosen", "es", "es"},
		{"Automatic", "", ""},
		{"a catalog that has gone", "sv", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_profile.html").Once()
			store := newFlashTestStore()

			HandleProfileGet(httpHelper, store, &userProfileRecorder{pageLanguage: tc.stored}).ServeHTTP(
				httptest.NewRecorder(), handlertest.Request(http.MethodGet, "/admin/users/7/profile",
					handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "7")))

			bind := handlertest.Bind(t, httpHelper)
			selected, bound := bind["pageLanguage"].(string)
			require.True(t, bound, "the selected page language is bound")
			assert.Equal(t, tc.selected, selected)
			assert.Equal(t, []render.PageLanguageOption{
				{Tag: "en", Name: "English"},
				{Tag: "ar", Name: "Arabic"},
				{Tag: "de", Name: "German"},
				{Tag: "es", Name: "Spanish"},
				{Tag: "fr", Name: "French"},
				{Tag: "hi", Name: "Hindi"},
				{Tag: "id", Name: "Indonesian"},
				{Tag: "it", Name: "Italian"},
				{Tag: "ja", Name: "Japanese"},
				{Tag: "ko", Name: "Korean"},
				{Tag: "pl", Name: "Polish"},
				{Tag: "pt-BR", Name: "Portuguese (Brazil)"},
				{Tag: "ru", Name: "Russian"},
				{Tag: "sw", Name: "Swahili"},
				{Tag: "zh-Hans", Name: "Chinese (Simplified)"},
			}, bind["pageLanguages"])
		})
	}
}

func TestHandleProfileGet_BindsVerifyCredentials(t *testing.T) {
	for _, due := range []bool{true, false} {
		name := "not required"
		if due {
			name = "required"
		}
		t.Run(name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_profile.html").Once()

			HandleProfileGet(httpHelper, newFlashTestStore(), &userProfileRecorder{
				credentialVerificationRequired: due,
			}).ServeHTTP(httptest.NewRecorder(), handlertest.Request(http.MethodGet, "/admin/users/7/profile",
				handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "7")))

			bind := handlertest.Bind(t, httpHelper)
			verifyCredentials, bound := bind["verifyCredentials"].(bool)
			require.True(t, bound, "verifyCredentials must be bound")
			assert.Equal(t, due, verifyCredentials)
		})
	}
}

// Saving the user's profile sends the Page language the form posted to the admin profile update,
// "" for Automatic, for the user the address names (#631 decision 9). A post without the field sends
// none, which leaves the stored value unchanged (decision 8), and a page language in the query
// string alone is not sent, the field being read from the body only.
func TestHandleProfilePost_SendsThePageLanguageTheFormPosted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		form   url.Values
		want   *string
	}{
		{"a language chosen", "/admin/users/7/profile", url.Values{"username": {"jane-doe"}, "pageLanguage": {"es"}}, ptr("es")},
		{"Indonesian chosen", "/admin/users/7/profile", url.Values{"username": {"jane-doe"}, "pageLanguage": {"id"}}, ptr("id")},
		{"Automatic chosen", "/admin/users/7/profile", url.Values{"username": {"jane-doe"}, "pageLanguage": {""}}, ptr("")},
		{"no field posted", "/admin/users/7/profile", url.Values{"username": {"jane-doe"}}, nil},
		{"the field in the query only", "/admin/users/7/profile?pageLanguage=de", url.Values{"username": {"jane-doe"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			store := newFlashTestStore()
			apiClient := &userProfileRecorder{pageLanguage: "it"}

			rr := httptest.NewRecorder()
			HandleProfilePost(httpHelper, store, apiClient, nil, consoleBaseURL).ServeHTTP(rr, handlertest.Request(
				http.MethodPost, tc.target, handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "7"), handlertest.WithForm(tc.form)))

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, consoleBaseURL+"/admin/users/7/profile?page=&query=", rr.Header().Get("Location"))
			require.Len(t, apiClient.updates, 1)
			assert.Equal(t, []int64{7}, apiClient.updateIDs)
			assert.Equal(t, tc.want, apiClient.updates[0].PageLanguage)
		})
	}
}

// An administrator who saves a page language on their own user Profile page sees the console's next
// page in it, as returning from the auth server's profile card does: the console's session copy
// follows what the API saved (#631 decision 7). Saving another user's profile, or a session with no
// ID token, leaves the administrator's copy as it was.
func TestHandleProfilePost_AnAdministratorsOwnSaveRefreshesTheConsoleLanguage(t *testing.T) {
	const signedIn = "admin-subject"
	for _, tc := range []struct {
		name     string
		saved    string
		idToken  *oauth.JWTToken
		form     url.Values
		wantCopy string
	}{
		{"their own user, a language chosen", signedIn, adminIDToken(signedIn),
			url.Values{"username": {"jane-doe"}, "pageLanguage": {"es"}}, "es"},
		{"their own user, Automatic chosen", signedIn, adminIDToken(signedIn),
			url.Values{"username": {"jane-doe"}, "pageLanguage": {""}}, ""},
		{"another user", "other-subject", adminIDToken(signedIn),
			url.Values{"username": {"jane-doe"}, "pageLanguage": {"es"}}, "pt-BR"},
		{"no ID token", signedIn, nil,
			url.Values{"username": {"jane-doe"}, "pageLanguage": {"es"}}, "pt-BR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			store := newFlashTestStore()
			cookie := pageLanguageInSession(t, store, "pt-BR")
			apiClient := &userProfileRecorder{pageLanguage: "it", subject: tc.saved}

			req := handlertest.Request(http.MethodPost, "/admin/users/7/profile",
				handlertest.WithJWTInfo(oauthclient.JWTInfo{
					TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
					IDToken:       tc.idToken,
				}),
				handlertest.WithPathValue("userId", "7"), handlertest.WithForm(tc.form))
			req.AddCookie(cookie)
			rr := httptest.NewRecorder()
			HandleProfilePost(httpHelper, store, apiClient, nil, consoleBaseURL).ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			next := httptest.NewRequest(http.MethodGet, "/admin/users/7/profile", nil)
			next.AddCookie(cookie)
			for _, c := range rr.Result().Cookies() {
				next.AddCookie(c)
			}
			sess, err := store.Get(next, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCopy, sess.Values[sessionkeys.PageLanguage])
		})
	}
}

func adminIDToken(subject string) *oauth.JWTToken {
	return &oauth.JWTToken{TokenBase64: "id", Claims: map[string]any{"sub": subject}}
}

// pageLanguageInSession stores a session holding the console's copy of the page language and
// returns the cookie that names it.
func pageLanguageInSession(t *testing.T, store *sessionstore.ServerSideStore, pageLanguage string) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	rec := httptest.NewRecorder()
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	sess.Values[sessionkeys.PageLanguage] = pageLanguage
	require.NoError(t, store.Save(req, rec, sess))
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	return cookies[0]
}
