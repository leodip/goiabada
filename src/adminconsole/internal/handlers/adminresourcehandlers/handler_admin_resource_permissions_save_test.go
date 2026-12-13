package adminresourcehandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

// resourcePermissionsSaveAPIClient records the request the save hands the API and answers it with
// err.
type resourcePermissionsSaveAPIClient struct {
	err  error
	sent *api.UpdateResourcePermissionsRequest
}

func (s *resourcePermissionsSaveAPIClient) GetResourceByID(_ context.Context, _ string, resourceID int64) (*api.ResourceResponse, error) {
	return &api.ResourceResponse{ID: resourceID}, nil
}

func (s *resourcePermissionsSaveAPIClient) UpdateResourcePermissions(_ context.Context, _ string, _ int64, request *api.UpdateResourcePermissionsRequest) error {
	s.sent = request
	return s.err
}

// The rest of the ports resourcePermissionsSaveAPIClient is passed to, which no test here reaches.

func (*resourcePermissionsSaveAPIClient) GetPermissionsByResource(context.Context, string, int64) ([]api.ResourcePermissionResponse, error) {
	panic("unexpected call to GetPermissionsByResource")
}

// serveResourcePermissionsSave posts body to the save with the resource id as the path value the
// route binds, so it reaches the handler as it does in production.
func serveResourcePermissionsSave(stub *resourcePermissionsSaveAPIClient, body string) *httptest.ResponseRecorder {
	req := handlertest.Request(http.MethodPost, "/admin/resources/3/permissions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("resourceId", "3"),
		handlertest.WithBody(bytes.NewBufferString(body)),
	)
	rec := httptest.NewRecorder()
	HandlePermissionsPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, req)
	return rec
}

// The page posts the list as it loaded it beside the list it wants, and the handler hands the
// loaded one to the API as sent: the auth server compares each entry with the stored one exactly,
// so the handler trims the wanted entries and not the loaded ones (#428). The empty and absent
// rows pin the distinction the API reads: [] is a page that loaded no permissions and must reach
// the wire as [], and a body without the field must reach it as null, which the API refuses,
// rather than be defaulted to a list that would pass.
func TestHandlePermissionsPost_SendsTheLoadedList(t *testing.T) {
	testCases := []struct {
		name         string
		body         string
		wantExpected []api.ResourcePermissionUpsert
		wantWire     string
	}{
		{
			name: "the loaded list passes through as sent beside the wanted one",
			body: `{"resourceId":3,"permissions":[{"id":9,"permissionIdentifier":" ler ","description":"Ler"}],` +
				`"expectedPermissions":[{"id":9,"permissionIdentifier":"ler","description":" Ler faturas "}]}`,
			wantExpected: []api.ResourcePermissionUpsert{{ID: 9, PermissionIdentifier: "ler", Description: " Ler faturas "}},
			wantWire:     `"expectedPermissions":[{"id":9,"permissionIdentifier":"ler","description":" Ler faturas "}]`,
		},
		{
			name:         "an empty loaded list stays an empty list",
			body:         `{"resourceId":3,"permissions":[],"expectedPermissions":[]}`,
			wantExpected: []api.ResourcePermissionUpsert{},
			wantWire:     `"expectedPermissions":[]`,
		},
		{
			name:         "an absent loaded list stays absent",
			body:         `{"resourceId":3,"permissions":[]}`,
			wantExpected: nil,
			wantWire:     `"expectedPermissions":null`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// The API refuses, so the handler returns before the nil session is touched; the
			// request it sent is what is under test.
			stub := &resourcePermissionsSaveAPIClient{err: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest}}
			serveResourcePermissionsSave(stub, tc.body)

			require.NotNil(t, stub.sent)
			assert.Equal(t, tc.wantExpected, stub.sent.ExpectedPermissions)
			wire, err := json.Marshal(stub.sent)
			require.NoError(t, err)
			assert.Contains(t, string(wire), tc.wantWire)
		})
	}

	t.Run("the wanted entries are trimmed as before", func(t *testing.T) {
		stub := &resourcePermissionsSaveAPIClient{err: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest}}
		serveResourcePermissionsSave(stub, testCases[0].body)

		require.NotNil(t, stub.sent)
		assert.Equal(t, []api.ResourcePermissionUpsert{{ID: 9, PermissionIdentifier: "ler", Description: "Ler"}}, stub.sent.Permissions)
	})
}
