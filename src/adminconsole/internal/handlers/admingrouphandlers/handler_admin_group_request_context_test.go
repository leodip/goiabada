package admingrouphandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// Seam 4 for the group pages (#386 stage 11).
//
// It owns one thing: every handler here consults its API client with the request's own context,
// and answers when the client refuses. It cannot own more -- the executor's table lives in
// apiclient and the wire shapes in wire_characterization_table_test.go -- and repeating either
// here would break on every refactor while proving nothing.
//
// The context matters because nothing else can see it. The compiler accepts context.Background()
// where r.Context() belongs, so a handler that stopped carrying the request's cancellation would
// compile, pass every other test, and quietly hold a goroutine open against an auth server that
// had stopped answering. The marker below is the whole assertion.

type groupCtxMarkerKey struct{}

// groupCtxRecordingAPIClient records the context every stage-11 group method is called with and
// then refuses, so the handler takes its error path in the same pass. The tables below are typed on
// it, so a method a handler's port gains and this fake lacks fails to compile rather than passing
// silently.
type groupCtxRecordingAPIClient struct {
	seen []context.Context
}

func (s *groupCtxRecordingAPIClient) record(ctx context.Context) error {
	s.seen = append(s.seen, ctx)
	return errs.New("the auth server refused")
}

// GetLookupResources is the permissions page's resource lookup.
func (s *groupCtxRecordingAPIClient) GetLookupResources(ctx context.Context, _ string) ([]api.LookupResourceResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroups(ctx context.Context, _ string) ([]api.GroupListItemResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetAllGroups(ctx context.Context, _ string) ([]api.GroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) CreateGroup(ctx context.Context, _ string, _ *api.CreateGroupRequest) (*api.GroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroup(ctx context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroupByID(ctx context.Context, _ string, _ int64) (*api.GroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) UpdateGroup(ctx context.Context, _ string, _ int64, _ *api.UpdateGroupRequest) (*api.GroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) DeleteGroup(ctx context.Context, _ string, _ int64) error {
	return s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroupMembers(ctx context.Context, _ string, _ int64, _, _ int) ([]api.UserResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroupClientMembers(ctx context.Context, _ string, _ int64, _, _ int) ([]api.ClientResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetUser(ctx context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetClient(ctx context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetAllClients(ctx context.Context, _ string) ([]api.ClientResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) AddUserToGroup(ctx context.Context, _ string, _ int64, _ int64) error {
	return s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) RemoveUserFromGroup(ctx context.Context, _ string, _ int64, _ int64) error {
	return s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) AddClientToGroup(ctx context.Context, _ string, _ int64, _ int64) error {
	return s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) RemoveClientFromGroup(ctx context.Context, _ string, _ int64, _ int64) error {
	return s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) SearchUsersWithGroupAnnotation(ctx context.Context, _, _ string, _ int64, _, _ int) ([]api.UserWithGroupMembershipResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroupPermissions(ctx context.Context, _ string, _ int64) (*api.GroupResponse, []api.PermissionResponse, error) {
	return nil, nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) UpdateGroupPermissions(ctx context.Context, _ string, _ int64, _ *api.UpdateGroupPermissionsRequest) error {
	return s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroupAttributesByGroupID(ctx context.Context, _ string, _ int64) ([]api.GroupAttributeResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) GetGroupAttributeByID(ctx context.Context, _ string, _ int64) (*api.GroupAttributeResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) CreateGroupAttribute(ctx context.Context, _ string, _ *api.CreateGroupAttributeRequest) (*api.GroupAttributeResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) UpdateGroupAttribute(ctx context.Context, _ string, _ int64, _ *api.UpdateGroupAttributeRequest) (*api.GroupAttributeResponse, error) {
	return nil, s.record(ctx)
}

func (s *groupCtxRecordingAPIClient) DeleteGroupAttribute(ctx context.Context, _ string, _ int64) error {
	return s.record(ctx)
}

func TestAdminGroupHandlers_EveryHandlerConsultsTheAPIClientWithTheRequestsContext(t *testing.T) {
	// The handlers taking a session store reach it only after the API answered, and the client
	// here always refuses, so nil is never dereferenced.
	testCases := []struct {
		name    string
		build   func(httpHelper *handlersmocks.HTTPHelper, apiClient *groupCtxRecordingAPIClient) http.HandlerFunc
		request *http.Request
	}{
		{
			name: "HandleListGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleListGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups", handlertest.WithAccessToken()),
		},
		{
			name: "HandleNewPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleNewPost(h, c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/new",
				handlertest.WithAccessToken(),
				handlertest.WithForm(url.Values{"groupIdentifier": {"support"}})),
		},
		{
			name: "HandlePermissionsGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandlePermissionsGet(h, nil, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/permissions",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleSettingsGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleSettingsGet(h, nil, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleSettingsPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleSettingsPost(h, nil, c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5"),
				handlertest.WithForm(url.Values{
					"groupIdentifier":  {"support"},
					"description":      {""},
					"expectedSettings": {encodeExpectedGroupStruct(t, &api.GroupResponse{GroupIdentifier: "support"})},
				})),
		},
		{
			name: "HandleDeleteGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleDeleteGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/delete",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleDeletePost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleDeletePost(h, c, nil, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/delete",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5"),
				handlertest.WithForm(url.Values{"groupIdentifier": {"support"}})),
		},
		{
			name: "HandleMembersGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleMembersGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/members",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleMembersAddGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleMembersAddGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/members/add",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleMembersSearchGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleMembersSearchGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/members/search?query=jane",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleMembersAddPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleMembersAddPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/members/add?userId=42",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleMembersRemoveUserPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleMembersRemoveUserPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/members/42/remove",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("userId", "42")),
		},
		{
			name: "HandleClientMembersAddGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleClientMembersAddGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/members/clients/add",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleClientMembersSearchGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleClientMembersSearchGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/members/clients/search?query=sync",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleClientMembersAddPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleClientMembersAddPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/members/clients/add?clientId=13",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleClientMembersRemovePost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleClientMembersRemovePost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/members/clients/remove/13",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("clientId", "13")),
		},
		{
			name: "HandlePermissionsPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandlePermissionsPost(h, nil, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/permissions",
				handlertest.WithAccessToken(),
				handlertest.WithBody(strings.NewReader(`{"groupId":5,"assignedPermissionsIds":[8]}`)),
				handlertest.WithContentType("application/json")),
		},
		{
			name: "HandleAttributesGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleAttributesGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/attributes",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleAttributesRemovePost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleAttributesRemovePost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/attributes/11/remove",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("attributeId", "11")),
		},
		{
			name: "HandleAttributesAddGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleAttributesAddGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/attributes/add",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5")),
		},
		{
			name: "HandleAttributesAddPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleAttributesAddPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/attributes/add",
				handlertest.WithAccessToken(), handlertest.WithPathValue("groupId", "5"),
				handlertest.WithForm(url.Values{"attributeKey": {"k"}, "attributeValue": {"v"}})),
		},
		{
			name: "HandleAttributesEditGet",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleAttributesEditGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/groups/5/attributes/11/edit",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("attributeId", "11")),
		},
		{
			name: "HandleAttributesEditPost",
			build: func(h *handlersmocks.HTTPHelper, c *groupCtxRecordingAPIClient) http.HandlerFunc {
				return HandleAttributesEditPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/groups/5/attributes/11/edit",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("attributeId", "11"),
				handlertest.WithForm(url.Values{"attributeKey": {"k"}, "attributeValue": {"v"}})),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			// Every writer is admitted: which one a handler picks is not what this test checks.
			// What this case needs is only that the handler answered rather than carrying on.
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("EncodeJSON", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Maybe()
			httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything).Return(nil).Maybe()

			apiClient := &groupCtxRecordingAPIClient{}

			marked := testCase.request.WithContext(
				context.WithValue(testCase.request.Context(), groupCtxMarkerKey{}, testCase.name))

			testCase.build(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), marked)

			require.NotEmpty(t, apiClient.seen, "the handler must consult its API client")
			for i, seen := range apiClient.seen {
				assert.Equal(t, testCase.name, seen.Value(groupCtxMarkerKey{}),
					"call %d carried a context that is not the request's", i)
			}
		})
	}
}
