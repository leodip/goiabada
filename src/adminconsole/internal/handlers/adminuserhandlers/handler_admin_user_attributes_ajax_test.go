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
	"github.com/leodip/goiabada/core/oauth"
)

// Decision 11 answered for an AJAX request, at this handler group's seam. Stage 8 gave the page
// handlers 404 for a stale or malformed URL and left the AJAX ones at 500, because NotFound renders
// a page and these answer JSON. The rule this pins is that the status does not depend on the media
// type: an AJAX request has the same relationship to its target URI as the page beside it, so the
// three conditions RFC 9110 section 15.5.5 covers -- an id the router never bound, one that does
// not parse, an entity that is gone -- answer 404 either way, and only the representation differs.
//
// The last two rows are what keeps the sweep honest, and both would pass if 404 had simply been
// applied to everything: a missing JWT context is an invariant the JWT middleware holds, and a 500
// from the API is a server fault. Both stay 500, with the stack and the request id.
//
// attributesAPIClient answers only the calls these handlers make. The rest of the ports it is
// passed to panic, rather than return a helpful zero value.
type attributesAPIClient struct {
	user       *api.UserResponse
	userErr    error
	attributes []api.UserAttributeResponse
}

func (c *attributesAPIClient) GetUserByID(_ context.Context, accessToken string, userID int64) (*api.UserResponse, error) {
	return c.user, c.userErr
}

func (c *attributesAPIClient) GetUserAttributesByUserID(_ context.Context, accessToken string, userID int64) ([]api.UserAttributeResponse, error) {
	return c.attributes, nil
}

func (c *attributesAPIClient) DeleteUserAttribute(_ context.Context, accessToken string, attributeID int64) error {
	return nil
}

func TestUserAttributesRemove_StaleOrMalformedURLAnswers404AsJSON(t *testing.T) {
	present := &api.UserResponse{ID: 42}
	gone := &apiclient.APIError{Code: "NOT_FOUND", Message: "User not found", StatusCode: http.StatusNotFound}
	broken := &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire", StatusCode: http.StatusInternalServerError}
	attributes := []api.UserAttributeResponse{{ID: 7}}

	testCases := []struct {
		name string
		// target is the URL. userId and attributeId are the path values the route binds from it,
		// both empty for a request the router never bound, which is how an unbound parameter reads
		// from r.PathValue.
		target      string
		userID      string
		attributeID string
		withJWT     bool
		user        *api.UserResponse
		userErr     error
		attributes  []api.UserAttributeResponse
		// wantStatus is the HTTP status the handler must choose; 0 means it must take JSONError's
		// generic 500 arm instead, with a bare error rather than an *ErrorDetail.
		wantStatus int
	}{
		{
			name:        "a user id that does not parse",
			target:      "/admin/users/not-a-number/attributes/7/remove",
			userID:      "not-a-number",
			attributeID: "7",
			withJWT:     true,
			user:        present,
			attributes:  attributes,
			wantStatus:  http.StatusNotFound,
		},
		{
			name:       "a user id the router never bound",
			target:     "/admin/users/42/attributes/7/remove",
			withJWT:    true,
			user:       present,
			attributes: attributes,
			wantStatus: http.StatusNotFound,
		},
		{
			name:        "an attribute id that does not parse",
			target:      "/admin/users/42/attributes/not-a-number/remove",
			userID:      "42",
			attributeID: "not-a-number",
			withJWT:     true,
			user:        present,
			attributes:  attributes,
			wantStatus:  http.StatusNotFound,
		},
		{
			name:        "a user the API says is gone",
			target:      "/admin/users/42/attributes/7/remove",
			userID:      "42",
			attributeID: "7",
			withJWT:     true,
			userErr:     gone,
			wantStatus:  http.StatusNotFound,
		},
		{
			name:        "an attribute that is no longer on the user",
			target:      "/admin/users/42/attributes/7/remove",
			userID:      "42",
			attributeID: "7",
			withJWT:     true,
			user:        present,
			attributes:  []api.UserAttributeResponse{{ID: 99}},
			wantStatus:  http.StatusNotFound,
		},
		{
			name:        "no JWT info in context, which is a middleware invariant and stays a 500",
			target:      "/admin/users/42/attributes/7/remove",
			userID:      "42",
			attributeID: "7",
			withJWT:     false,
			user:        present,
		},
		{
			name:        "a 500 from the API, which is a server fault and stays a 500",
			target:      "/admin/users/42/attributes/7/remove",
			userID:      "42",
			attributeID: "7",
			withJWT:     true,
			userErr:     broken,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var captured error
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					captured, _ = args.Get(2).(error)
				}).Return().Once()

			var opts []handlertest.Option
			if testCase.withJWT {
				opts = append(opts, handlertest.WithAccessToken())
			}
			if testCase.userID != "" {
				opts = append(opts,
					handlertest.WithPathValue("userId", testCase.userID),
					handlertest.WithPathValue("attributeId", testCase.attributeID))
			}
			req := handlertest.Request(http.MethodPost, testCase.target, opts...)

			apiClient := &attributesAPIClient{
				user:       testCase.user,
				userErr:    testCase.userErr,
				attributes: testCase.attributes,
			}
			handler := HandleAttributesRemovePost(httpHelper, apiClient, nil, "")
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			httpHelper.AssertExpectations(t)
			require.Error(t, captured, "the handler answered nothing")

			var detail *oauth.ErrorDetail
			if testCase.wantStatus == 0 {
				assert.NotErrorAs(t, captured, &detail,
					"expected JSONError's generic 500 arm, got a status-carrying %v", captured)
				return
			}
			require.ErrorAs(t, captured, &detail,
				"expected an *ErrorDetail carrying a status, got %v", captured)
			assert.Equal(t, testCase.wantStatus, detail.HTTPStatus())
		})
	}
}

type userAttributeEditAPIClient struct {
	user      *api.UserResponse
	attribute *api.UserAttributeResponse
	updates   int
}

func (c *userAttributeEditAPIClient) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	if c.user == nil {
		return nil, nil
	}
	return &api.GetUserResponse{User: *c.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (c *userAttributeEditAPIClient) GetUserAttributeByID(context.Context, string, int64) (*api.UserAttributeResponse, error) {
	return c.attribute, nil
}

func (c *userAttributeEditAPIClient) UpdateUserAttribute(context.Context, string, int64, *api.UpdateUserAttributeRequest) (*api.UserAttributeResponse, error) {
	c.updates++
	return nil, nil
}

// HandleAttributesEditGet and HandleAttributesEditPost fetch the attribute by its own ID, so both
// must verify it belongs to the URL's user and answer 404 without updating anything when it is nil
// or owned by another user.
func TestHandleAttributesEdit_RefusesAnAttributeOwnedByAnotherUser(t *testing.T) {
	testCases := []struct {
		name      string
		attribute *api.UserAttributeResponse
	}{
		{name: "attribute belongs to another user", attribute: &api.UserAttributeResponse{ID: 99, UserID: 999, Key: "dept", Value: "ops"}},
		{name: "attribute is nil", attribute: nil},
	}

	for _, tc := range testCases {
		t.Run("GET/"+tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			apiClient := &userAttributeEditAPIClient{user: &api.UserResponse{ID: 42}, attribute: tc.attribute}
			req := handlertest.Request(http.MethodGet, "/admin/users/42/attributes/99/edit",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "42"),
				handlertest.WithPathValue("attributeId", "99"))

			HandleAttributesEditGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			httpHelper.AssertExpectations(t)
		})

		t.Run("POST/"+tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			apiClient := &userAttributeEditAPIClient{user: &api.UserResponse{ID: 42}, attribute: tc.attribute}
			req := handlertest.Request(http.MethodPost, "/admin/users/42/attributes/99/edit",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "42"),
				handlertest.WithPathValue("attributeId", "99"),
				handlertest.WithForm(url.Values{"attributeKey": {"dept"}, "attributeValue": {"hijacked"}}))
			rec := httptest.NewRecorder()

			HandleAttributesEditPost(httpHelper, apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

			httpHelper.AssertExpectations(t)
			assert.Zero(t, apiClient.updates, "must not update another user's attribute")
			assert.Empty(t, rec.Header().Get("Location"))
		})
	}
}
