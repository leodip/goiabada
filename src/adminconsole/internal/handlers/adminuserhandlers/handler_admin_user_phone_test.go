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
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/phonecountries"
)

// refusedPhoneDescription is the sentence the fake refuses a phone save with.
const refusedPhoneDescription = "The phone number is not valid."

// phoneAPIClient answers the user phone page: a user who saved Portugal, and a save the auth
// server refuses as a form error.
type phoneAPIClient struct{}

func (phoneAPIClient) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{
		User: api.UserResponse{
			ID: userID, Username: "jdoe", PhoneNumberCountryUniqueID: "PRT_0",
			PhoneNumberCountryCallingCode: "+351", PhoneNumber: "912 345 678",
		},
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, nil
}

func (phoneAPIClient) UpdateUserPhone(_ context.Context, _ string, _ int64, _ *api.UpdateUserPhoneRequest) (*api.UserResponse, error) {
	return nil, &apiclient.APIError{Code: "VALIDATION_ERROR", Message: refusedPhoneDescription,
		StatusCode: http.StatusBadRequest}
}

// portugal is the core list's entry for Portugal, written out rather than looked up, so the page is
// held to the ids and labels a save stores (#563 decision 1).
var portugal = phonecountries.PhoneCountry{
	UniqueID:    "PRT_0",
	Alpha2:      "PT",
	Emoji:       "🇵🇹",
	CallingCode: "+351",
	Name:        "🇵🇹 - Portugal (+351)",
}

// renderedPhoneCountries is the country list the phone page rendered with.
func renderedPhoneCountries(t *testing.T, bind map[string]interface{}) []phonecountries.PhoneCountry {
	t.Helper()
	rendered, ok := bind["phoneCountries"].([]phonecountries.PhoneCountry)
	require.True(t, ok, "the page renders the core phone country list, got %T", bind["phoneCountries"])
	return rendered
}

// The page builds its country list from core, as the account phone page does, rather than asking
// the admin API for it (#563 decision 1).
func TestHandlePhoneGet_RendersTheCorePhoneCountryList(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_phone.html").Once()

	HandlePhoneGet(httpHelper, newFlashTestStore(), phoneAPIClient{}).ServeHTTP(httptest.NewRecorder(),
		handlertest.Request(http.MethodGet, "/admin/users/42/phone",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42")))

	bind := handlertest.Bind(t, httpHelper)
	rendered := renderedPhoneCountries(t, bind)
	assert.Contains(t, rendered, portugal)
	assert.Equal(t, phonecountries.All(), rendered)
	assert.Equal(t, "PRT_0", bind["selectedPhoneCountryUniqueId"])
	assert.Equal(t, "912 345 678", bind["phoneNumber"])
}

// The auth server refuses the save: the form is drawn again under its sentence, with what the
// administrator submitted and the same core list to pick from.
func TestHandlePhonePost_ARefusedSaveKeepsTheCorePhoneCountryList(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_phone.html").Once()

	HandlePhonePost(httpHelper, newFlashTestStore(), phoneAPIClient{}, nil, consoleBaseURL).ServeHTTP(
		httptest.NewRecorder(),
		handlertest.Request(http.MethodPost, "/admin/users/42/phone",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42"),
			handlertest.WithForm(url.Values{
				"phoneCountryUniqueId": {"PRT_0"},
				"phoneNumber":          {" 912 345 678 "},
			})))

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, refusedPhoneDescription, bind["error"])
	rendered := renderedPhoneCountries(t, bind)
	assert.Contains(t, rendered, portugal)
	assert.Equal(t, phonecountries.All(), rendered)
	assert.Equal(t, "PRT_0", bind["selectedPhoneCountryUniqueId"])
	assert.Equal(t, "912 345 678", bind["phoneNumber"])
}

type failingUserPhoneAPIClient struct {
	err          error
	updateCalled bool
}

func (c *failingUserPhoneAPIClient) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return nil, c.err
}

func (c *failingUserPhoneAPIClient) UpdateUserPhone(_ context.Context, _ string, _ int64, _ *api.UpdateUserPhoneRequest) (*api.UserResponse, error) {
	c.updateCalled = true
	return nil, nil
}

// A failed user lookup before saving stops the update and delegates the error to the API error
// classifier (restoring unit coverage of HandlePhonePost's GetUserByID error path).
func TestHandlePhonePost_ForwardsGetUserErrorBeforeUpdating(t *testing.T) {
	lookupErr := errs.New("auth server unavailable")
	apiClient := &failingUserPhoneAPIClient{err: lookupErr}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var reportedErr error
	httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			reportedErr = args.Get(2).(error)
		}).Return().Once()

	w := httptest.NewRecorder()
	HandlePhonePost(httpHelper, newFlashTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(
		w,
		handlertest.Request(http.MethodPost, "/admin/users/42/phone",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42"),
			handlertest.WithForm(url.Values{
				"phoneCountryUniqueId": {"PRT_0"},
				"phoneNumber":          {"912 345 678"},
			})))

	assert.False(t, apiClient.updateCalled, "must not update phone when user lookup fails")
	require.ErrorIs(t, reportedErr, lookupErr)
	assert.Empty(t, w.Header().Get("Location"))
}
