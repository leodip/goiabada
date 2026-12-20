package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/requestid"
)

// This handler carried the console's only caller-side error log: a slog.Error on every apiClient
// failure, written before HandleAPIErrorJSON had classified it. An upstream 500 was therefore
// recorded twice, once here and once in JSONError, and a 400, 404 or 409 that the classifier
// forwards silently on purpose was still announced at ERROR with a stack. Counting records is the
// only way to see either: the status and the body are identical with the extra line and without it.
//
// The real HTTPHelper rather than the mock, for the same reason: the mock's JSONError logs nothing,
// so a handler that logged once would look correct against it (#279).

type permissionsByResourceClient struct {
	resources     []api.LookupResourceResponse
	resourcesErr  error
	resourcesSeen bool
	permissions   []api.LookupPermissionResponse
	err           error

	// seen is the context the call carried, for the seam 4 case at the foot of this file.
	seen context.Context
}

func (c *permissionsByResourceClient) GetLookupResources(_ context.Context, _ string) ([]api.LookupResourceResponse, error) {
	c.resourcesSeen = true
	return c.resources, c.resourcesErr
}

func (c *permissionsByResourceClient) GetLookupResourcePermissions(ctx context.Context, accessToken string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	c.seen = ctx
	return c.permissions, c.err
}

// permissionRecords runs the handler over a router carrying the request id middleware, and
// returns the response together with every ERROR line the whole chain wrote.
func permissionRecords(t *testing.T, client *permissionsByResourceClient, query string) (*httptest.ResponseRecorder, []string) {
	t.Helper()
	return permissionRecordsWithScope(t, client, query, "openid authserver:manage")
}

func permissionRecordsWithScope(t *testing.T, client *permissionsByResourceClient, query, scope string) (*httptest.ResponseRecorder, []string) {
	t.Helper()

	capture := logtest.CaptureSlog(t)

	httpHelper := render.New(fstest.MapFS{}, nil)

	router := routing.New()
	router.Use(requestid.Middleware)
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := reqctx.WithJWTInfo(r.Context(),
				oauthclient.JWTInfo{TokenResponse: oauth.TokenResponse{AccessToken: "an-access-token", Scope: scope}})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	router.Get("/admin/permissions", HandleAdminGetPermissionsGet(httpHelper, client))

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/permissions?"+query, nil))

	var errorLines []string
	for _, line := range strings.Split(strings.TrimSpace(capture.Text()), "\n") {
		if strings.Contains(line, "level=ERROR") {
			errorLines = append(errorLines, line)
		}
	}
	return recorder, errorLines
}

// A server fault is logged once and answered with a request id, which is what every other 500 in
// the tree does. Twice is the defect: an operator counting 500s in the log counts this endpoint's
// twice, and the second record is the one with no request id on it.
func TestAdminGetPermissions_AnUpstreamServerFaultIsLoggedOnce(t *testing.T) {
	client := &permissionsByResourceClient{err: &apiclient.APIError{
		Code:       "INTERNAL_SERVER_ERROR",
		Message:    "the database is on fire",
		StatusCode: http.StatusInternalServerError,
	}}

	recorder, errorLines := permissionRecords(t, client, "resourceId=7")

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	require.Len(t, errorLines, 1, "one record per 500, and JSONError is the one that writes it")
	assert.Contains(t, errorLines[0], "unable to get the permissions of resource 7",
		"the id the caller-side line carried survives, in the message the one record logs")

	var body map[string]string
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	assert.Equal(t, "server_error", body["error"])
}

// A client's mistake the classifier forwards is not an event an operator has to read, and the
// caller-side line announced every one of them at ERROR with a stack behind it.
func TestAdminGetPermissions_AForwardedClientErrorIsSilent(t *testing.T) {
	client := &permissionsByResourceClient{err: &apiclient.APIError{
		Code:       "VALIDATION_ERROR",
		Message:    "resourceId must name a resource",
		StatusCode: http.StatusBadRequest,
	}}

	recorder, errorLines := permissionRecords(t, client, "resourceId=7")

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Empty(t, errorLines, "a forwarded 400 is the administrator's to read, not the operator's")

	var body map[string]string
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	assert.Equal(t, "VALIDATION_ERROR", body["error"])
	assert.Equal(t, "resourceId must name a resource", body["error_description"],
		"wrapping the error to keep the resource id must not cost the API's own sentence")
}

// And the wrap that carries the resource id has to stay invisible to the classifier, which is
// decision 6's whole claim: errors.As sees the *APIError through it, so a row the API says is gone
// still reaches the console's own 404 sentence rather than the generic 500.
func TestAdminGetPermissions_AMissingResourceStillAnswers404(t *testing.T) {
	client := &permissionsByResourceClient{err: &apiclient.APIError{
		Code:       "NOT_FOUND",
		Message:    "Resource not found",
		StatusCode: http.StatusNotFound,
	}}

	recorder, errorLines := permissionRecords(t, client, "resourceId=7")

	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Empty(t, errorLines)

	var body map[string]string
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	assert.Equal(t, "not_found", body["error"])
}

// The success path, so the rows above cannot be satisfied by a handler that fails everything.
//
// The literal is also this endpoint's wire shape, and it moved. The array used to hold
// record.Permission, which declares no json tags, so its members reached the console's own scripts
// as "PermissionIdentifier"; they are api.PermissionResponse now and arrive lowerCamelCase. The
// three scripts that read this body moved with it (#350). The outer "Permissions" key did not: it
// belongs to GetPermissionsResult, a console-local view type rather than part of the auth server's
// contract, and both halves are asserted here so neither can drift unnoticed.
func TestAdminGetPermissions_ReturnsThePermissions(t *testing.T) {
	client := &permissionsByResourceClient{permissions: []api.LookupPermissionResponse{{ID: 3, PermissionIdentifier: "read"}}}

	recorder, errorLines := permissionRecords(t, client, "resourceId=7")

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Empty(t, errorLines)
	assert.JSONEq(t, `{"Permissions":[{"id":3,"permissionIdentifier":"read","description":""}]}`, recorder.Body.String())
}

// Seam 4 for this package's one API call (#386 stage 12). See admingrouphandlers'
// handler_admin_group_request_context_test.go for what this owns and why the context is the
// assertion: the compiler accepts context.Background() where r.Context() belongs, so nothing else
// in the tree can see a handler that stopped carrying the request's cancellation outward.
func TestAdminGetPermissions_TheCallCarriesTheRequestsContext(t *testing.T) {
	client := &permissionsByResourceClient{permissions: []api.LookupPermissionResponse{{ID: 8}}}

	recorder, _ := permissionRecords(t, client, "resourceId=7")

	assert.Equal(t, http.StatusOK, recorder.Code)
	require.NotNil(t, client.seen, "the handler must consult its API client")
	assert.NotEmpty(t, requestid.FromContext(client.seen),
		"the call carried the request's own context, which is where the request id lives")
}

// Without a token set on the request the endpoint answers the JSON 500 and logs the one sentinel,
// rather than a message of its own: every route reaching it is mounted under RequiresAbilities, so the
// absence is a wiring defect an operator has to find (#440).
func TestAdminGetPermissions_WithoutATokenSetAnswersTheSentinel(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	client := &permissionsByResourceClient{}

	router := routing.New()
	router.Use(requestid.Middleware)
	router.Get("/admin/permissions", HandleAdminGetPermissionsGet(render.New(fstest.MapFS{}, nil), client))

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/permissions?resourceId=7", nil))

	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.Nil(t, client.seen, "nothing is asked of the API without a bearer to send")
	var body map[string]string
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	assert.Equal(t, "server_error", body["error"])

	records := capture.Records()
	require.Len(t, records, 1)
	logged, isError := records[0].Attrs["error"].(error)
	require.True(t, isError, "the error attribute carries the error value")
	assert.ErrorIs(t, logged, reqctx.ErrNoJWTInfo)
}

// Administrative permissions on the authserver resource are offered only to full-administrator;
// non-full-administrators still see authserver:manage-account, custom authserver permissions, and
// permissions of any other resource even when named "manage" (#1127 decision 14).
func TestAdminGetPermissions_OffersAdministrativePermissionsOnlyToFullAdministrator(t *testing.T) {
	authServerPerms := []api.LookupPermissionResponse{
		{ID: 1, PermissionIdentifier: "manage-account", Description: "Account"},
		{ID: 2, PermissionIdentifier: "manage", Description: "Full admin"},
		{ID: 3, PermissionIdentifier: "support-users", Description: "Support"},
		{ID: 4, PermissionIdentifier: "custom-perm", Description: "Custom"},
	}
	resources := []api.LookupResourceResponse{
		{ID: 1, ResourceIdentifier: "authserver"},
		{ID: 7, ResourceIdentifier: "orders"},
	}

	t.Run("non-full-administrator sees only non-administrative permissions on authserver", func(t *testing.T) {
		client := &permissionsByResourceClient{resources: resources, permissions: authServerPerms}
		rec, errorLines := permissionRecordsWithScope(t, client, "resourceId=1", "openid authserver:grant-permissions")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, errorLines)
		assert.True(t, client.resourcesSeen)
		assert.JSONEq(t, `{"Permissions":[
			{"id":1,"permissionIdentifier":"manage-account","description":"Account"},
			{"id":4,"permissionIdentifier":"custom-perm","description":"Custom"}
		]}`, rec.Body.String())
	})

	t.Run("full-administrator sees every authserver permission", func(t *testing.T) {
		client := &permissionsByResourceClient{resources: resources, permissions: authServerPerms}
		rec, errorLines := permissionRecordsWithScope(t, client, "resourceId=1", "openid authserver:manage")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, errorLines)
		assert.False(t, client.resourcesSeen)
		assert.JSONEq(t, `{"Permissions":[
			{"id":1,"permissionIdentifier":"manage-account","description":"Account"},
			{"id":2,"permissionIdentifier":"manage","description":"Full admin"},
			{"id":3,"permissionIdentifier":"support-users","description":"Support"},
			{"id":4,"permissionIdentifier":"custom-perm","description":"Custom"}
		]}`, rec.Body.String())
	})

	t.Run("non-full-administrator keeps manage on a non-authserver resource", func(t *testing.T) {
		client := &permissionsByResourceClient{
			resources:   resources,
			permissions: []api.LookupPermissionResponse{{ID: 10, PermissionIdentifier: "manage", Description: "Manage orders"}},
		}
		rec, errorLines := permissionRecordsWithScope(t, client, "resourceId=7", "openid authserver:grant-permissions")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, errorLines)
		assert.JSONEq(t, `{"Permissions":[{"id":10,"permissionIdentifier":"manage","description":"Manage orders"}]}`, rec.Body.String())
	})
}
