package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// The auth server refuses a change that would leave no enabled user holding authserver:manage with
// 409 LAST_ADMINISTRATOR, and the console shows its sentence on every page that can meet it: on the
// user's details page (disabling), its delete page, its permissions page and its groups page (#402
// decision 12). A 409 handed to HandleAPIError was the 500 page, which blamed the server for a
// refusal the administrator can resolve by granting manage to someone else first.

// lastAdministratorSentence is decision 12's description, written out here rather than read from
// the auth server.
const lastAdministratorSentence = "This change would leave no enabled user holding authserver:manage. Grant it to another user first."

func lastAdministratorRefusal() error {
	return &apiclient.APIError{Code: "LAST_ADMINISTRATOR", Message: lastAdministratorSentence, StatusCode: http.StatusConflict}
}

// lastAdministratorUserAPIClient answers the reads a re-rendered page makes and refuses every
// write as the last administrator's.
type lastAdministratorUserAPIClient struct {
	user   *api.UserResponse
	groups []api.GroupResponse
}

func (c *lastAdministratorUserAPIClient) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	if c.user == nil {
		return nil, nil
	}
	return &api.GetUserResponse{User: *c.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (c *lastAdministratorUserAPIClient) GetUserGroups(context.Context, string, int64) (*api.UserResponse, []api.GroupResponse, error) {
	return c.user, c.groups, nil
}

func (*lastAdministratorUserAPIClient) UpdateUserEnabled(context.Context, string, int64, bool) (*api.UserResponse, error) {
	return nil, lastAdministratorRefusal()
}

func (*lastAdministratorUserAPIClient) DeleteUser(context.Context, string, int64) error {
	return lastAdministratorRefusal()
}

// Disabling the last administrator renders the details page again, with the user as stored and the
// sentence where the page shows an error, and no saved notice.
func TestHandleDetailsPost_TheLastAdministratorRefusalIsShownOnThePage(t *testing.T) {
	user := &api.UserResponse{ID: 7, Email: "admin@example.com", GivenName: "Ada", FamilyName: "Admin", Enabled: true}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_details.html").Once()

	req := handlertest.Request(http.MethodPost, "/admin/users/7/details",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"),
		handlertest.WithForm(url.Values{}),
	)

	HandleDetailsPost(httpHelper, nil, &lastAdministratorUserAPIClient{user: user}, nil, "https://console.example.com").
		ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, lastAdministratorSentence, bind["error"])
	assert.Equal(t, user, bind["user"], "the page shows the user as stored, still enabled")
	assert.Equal(t, "Ada Admin", bind["userFullName"])
	assert.NotEqual(t, true, bind["savedSuccessfully"], "nothing was saved")
}

// Deleting the last administrator renders the confirmation page again, with what it showed before
// and the sentence where the page shows an error.
func TestHandleDeletePost_TheLastAdministratorRefusalIsShownOnThePage(t *testing.T) {
	user := &api.UserResponse{ID: 7, Email: "admin@example.com", GivenName: "Ada", FamilyName: "Admin", Enabled: true}
	groups := []api.GroupResponse{{ID: 2, GroupIdentifier: "admins"}}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_delete.html").Once()

	req := handlertest.Request(http.MethodPost, "/admin/users/7/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"),
		handlertest.WithForm(url.Values{"email": {"admin@example.com"}}),
	)
	rec := httptest.NewRecorder()

	HandleDeletePost(httpHelper, &lastAdministratorUserAPIClient{user: user, groups: groups}, nil, "https://console.example.com").
		ServeHTTP(rec, req)

	assert.Empty(t, rec.Header().Get("Location"), "no redirect to the list: the user was not deleted")
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, lastAdministratorSentence, bind["error"])
	assert.Equal(t, user, bind["user"])
	assert.Equal(t, "Ada Admin", bind["userFullName"])
	assert.Equal(t, groups, bind["groups"])
}
