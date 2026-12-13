package adminclienthandlers

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

type abilityAuthAPI struct {
	envelope    *api.GetClientResponse
	secret      string
	secretReads int
	updates     []*api.UpdateClientAuthenticationRequest
}

func (a *abilityAuthAPI) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
	return a.envelope, nil
}

func (a *abilityAuthAPI) GetClientSecret(context.Context, string, int64) (string, error) {
	a.secretReads++
	return a.secret, nil
}

func (a *abilityAuthAPI) UpdateClientAuthentication(_ context.Context, _ string, _ int64, req *api.UpdateClientAuthenticationRequest) (*api.ClientResponse, error) {
	a.updates = append(a.updates, req)
	return &a.envelope.Client, nil
}

// Decision 15 (#1127): Authentication reads the secret only when both clients.secret and
// callerCan.readOrReplaceSecret hold; a confidential Save without secret controls sends nothing,
// while switching confidential -> public or public -> confidential still saves.
func TestHandleAuthentication_SecretGatingAndReservedConfidentialSave(t *testing.T) {
	t.Run("GET skips GetClientSecret without clients.secret", func(t *testing.T) {
		stub := &abilityAuthAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
				CallerCan: api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: true},
			},
			secret: "top-secret-value",
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/authentication",
			withTestScope("openid authserver:read-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleAuthenticationGet(httpHelper, newTestSessionStore(), stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Zero(t, stub.secretReads)
		bound := httpHelper.bind["client"].(ClientAuthentication)
		assert.Empty(t, bound.ClientSecret)
	})

	t.Run("GET skips GetClientSecret when callerCan.readOrReplaceSecret is false", func(t *testing.T) {
		stub := &abilityAuthAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
				CallerCan: api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: false},
			},
			secret: "top-secret-value",
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/authentication",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleAuthenticationGet(httpHelper, newTestSessionStore(), stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Zero(t, stub.secretReads)
		bound := httpHelper.bind["client"].(ClientAuthentication)
		assert.Empty(t, bound.ClientSecret)
	})

	t.Run("POST confidential without secret permission sends nothing and redirects", func(t *testing.T) {
		stub := &abilityAuthAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
				CallerCan: api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: false},
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{"publicConfidential": {"confidential"}, "clientSecret": {"forged-secret"}}))
		rec := httptest.NewRecorder()

		HandleAuthenticationPost(httpHelper, newTestSessionStore(), stub, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Empty(t, stub.updates, "confidential save without secret controls must not write")
	})

	t.Run("POST confidential to public without secret permission still saves", func(t *testing.T) {
		stub := &abilityAuthAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
				CallerCan: api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: false},
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{"publicConfidential": {"public"}}))
		rec := httptest.NewRecorder()

		HandleAuthenticationPost(httpHelper, newTestSessionStore(), stub, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.Len(t, stub.updates, 1)
		assert.True(t, stub.updates[0].IsPublic)
		assert.Empty(t, stub.updates[0].ClientSecret)
	})

	t.Run("POST public to confidential with clients.write saves new secret even when ReadOrReplaceSecret is false", func(t *testing.T) {
		stub := &abilityAuthAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true},
				CallerCan: api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: false},
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{"publicConfidential": {"confidential"}, "clientSecret": {"brand-new-secret-123456"}}))
		rec := httptest.NewRecorder()

		HandleAuthenticationPost(httpHelper, newTestSessionStore(), stub, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.Len(t, stub.updates, 1)
		assert.False(t, stub.updates[0].IsPublic)
		assert.Equal(t, "brand-new-secret-123456", stub.updates[0].ClientSecret)
	})
}

type abilityBackchannelAPI struct {
	envelope *api.GetClientResponse
	sent     *api.UpdateClientBackchannelLogoutRequest
}

func (a *abilityBackchannelAPI) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
	return a.envelope, nil
}

func (a *abilityBackchannelAPI) UpdateClientBackchannelLogout(_ context.Context, _ string, _ int64, req *api.UpdateClientBackchannelLogoutRequest) (*api.ClientResponse, error) {
	a.sent = req
	return &a.envelope.Client, nil
}

// Decision 16 (#1127): a restricted writer's Save sends keepBackchannelLogoutUri: true with
// backchannelLogoutUri nil; Clear sends an empty URI with keepBackchannelLogoutUri false; a full
// administrator with callerCan.setBackchannelLogoutUri sends the typed URI.
func TestHandleBackchannelLogoutPost_KeepURIFieldForRestrictedWriters(t *testing.T) {
	baseClient := api.ClientResponse{
		ID:                               7,
		ClientIdentifier:                 "portal",
		AuthorizationCodeEnabled:         true,
		BackchannelLogoutURI:             "https://app.example.com/bcl",
		BackchannelLogoutSessionRequired: true,
	}

	t.Run("manage-clients Save sends keepBackchannelLogoutUri true and omits URI", func(t *testing.T) {
		stub := &abilityBackchannelAPI{
			envelope: &api.GetClientResponse{
				Client:    baseClient,
				CallerCan: api.ClientCallerCanResponse{Change: true, SetBackchannelLogoutURI: false},
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/backchannel-logout",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{
				"backchannelLogoutUri":             {"https://forged.example.com/bcl"},
				"backchannelLogoutSessionRequired": {"on"},
			}))
		rec := httptest.NewRecorder()

		HandleBackchannelLogoutPost(httpHelper, newTestSessionStore(), stub, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, stub.sent)
		assert.True(t, stub.sent.KeepBackchannelLogoutURI)
		assert.Nil(t, stub.sent.BackchannelLogoutURI)
		require.NotNil(t, stub.sent.BackchannelLogoutSessionRequired)
		assert.True(t, *stub.sent.BackchannelLogoutSessionRequired)
	})

	t.Run("manage-clients Clear sends empty URI and keepBackchannelLogoutUri false", func(t *testing.T) {
		stub := &abilityBackchannelAPI{
			envelope: &api.GetClientResponse{
				Client:    baseClient,
				CallerCan: api.ClientCallerCanResponse{Change: true, SetBackchannelLogoutURI: false},
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/backchannel-logout",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{"action": {"clear"}}))
		rec := httptest.NewRecorder()

		HandleBackchannelLogoutPost(httpHelper, newTestSessionStore(), stub, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, stub.sent)
		assert.False(t, stub.sent.KeepBackchannelLogoutURI)
		require.NotNil(t, stub.sent.BackchannelLogoutURI)
		assert.Empty(t, *stub.sent.BackchannelLogoutURI)
		require.NotNil(t, stub.sent.BackchannelLogoutSessionRequired)
		assert.True(t, *stub.sent.BackchannelLogoutSessionRequired, "Clear preserves stored session-required flag")
	})
}

type abilityPermissionsAPI struct {
	envelope       *api.GetClientResponse
	perms          []api.PermissionResponse
	effectiveResp  *api.GetEffectivePermissionsResponse
	effectiveErr   error
	effectivePages []int
	lookupRes      []api.LookupResourceResponse
	lookupCalls    int
}

func (a *abilityPermissionsAPI) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
	return a.envelope, nil
}

func (a *abilityPermissionsAPI) GetClientPermissions(context.Context, string, int64) (*api.ClientResponse, []api.PermissionResponse, error) {
	return &a.envelope.Client, a.perms, nil
}

func (a *abilityPermissionsAPI) GetClientEffectivePermissions(_ context.Context, _ string, _ int64, page, size int) (*api.GetEffectivePermissionsResponse, error) {
	a.effectivePages = append(a.effectivePages, page)
	if a.effectiveErr != nil {
		return nil, a.effectiveErr
	}
	if a.effectiveResp != nil {
		resp := *a.effectiveResp
		resp.Page = page
		resp.Size = size
		return &resp, nil
	}
	return &api.GetEffectivePermissionsResponse{
		Permissions: []api.EffectivePermissionResponse{},
		Total:       0,
		Page:        page,
		Size:        size,
	}, nil
}

func (a *abilityPermissionsAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	a.lookupCalls++
	return a.lookupRes, nil
}

func TestHandlePermissionsGet_LookupAndAdministrativeFlags(t *testing.T) {
	perms := []api.PermissionResponse{
		{ID: 1, PermissionIdentifier: "read-users", Resource: api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver"}},
		{ID: 2, PermissionIdentifier: "read", Resource: api.ResourceResponse{ID: 2, ResourceIdentifier: "orders"}},
	}

	t.Run("read-clients skips lookup resources and marks administrative permissions", func(t *testing.T) {
		stub := &abilityPermissionsAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "svc", ClientCredentialsEnabled: true},
				CallerCan: api.ClientCallerCanResponse{Change: false},
			},
			perms:     perms,
			lookupRes: []api.LookupResourceResponse{{ID: 2, ResourceIdentifier: "orders"}},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/permissions",
			withTestScope("openid authserver:read-clients"), handlertest.WithPathValue("clientId", "7"))

		HandlePermissionsGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Zero(t, stub.lookupCalls)
		bound := httpHelper.bind["client"].(ClientPermissions)
		require.Len(t, bound.Permissions, 2)
		assert.True(t, bound.Permissions[0].IsAdministrative)
		assert.False(t, bound.Permissions[1].IsAdministrative)
	})

	t.Run("manage-clients with callerCan.change reads lookup resources", func(t *testing.T) {
		stub := &abilityPermissionsAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "svc", ClientCredentialsEnabled: true},
				CallerCan: api.ClientCallerCanResponse{Change: true},
			},
			perms:     perms,
			lookupRes: []api.LookupResourceResponse{{ID: 2, ResourceIdentifier: "orders"}},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/permissions",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"))

		HandlePermissionsGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, 1, stub.lookupCalls)
		choices := httpHelper.bind["resources"].([]render.Choice)
		require.Len(t, choices, 1)
		assert.Equal(t, "orders", choices[0].Identifier)
	})
}

type abilityIntrospectionAPI struct {
	envelope    *api.GetClientResponse
	listed      []api.ResourceResponse
	lookupRes   []api.LookupResourceResponse
	lookupCalls int
}

func (a *abilityIntrospectionAPI) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
	return a.envelope, nil
}

func (a *abilityIntrospectionAPI) GetClientIntrospectionResources(context.Context, string, int64) (*api.ClientResponse, []api.ResourceResponse, error) {
	return &a.envelope.Client, a.listed, nil
}

func (a *abilityIntrospectionAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	a.lookupCalls++
	return a.lookupRes, nil
}

func TestHandleIntrospectionGet_FiltersAuthServerChoiceForNonFullAdmin(t *testing.T) {
	resources := []api.LookupResourceResponse{
		{ID: 1, ResourceIdentifier: "authserver", Description: "Auth server"},
		{ID: 2, ResourceIdentifier: "orders", Description: "Orders API"},
	}

	t.Run("manage-clients omits authserver from lookup choices", func(t *testing.T) {
		stub := &abilityIntrospectionAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "svc"},
				CallerCan: api.ClientCallerCanResponse{Change: true, AddAuthServerToIntrospection: false},
			},
			lookupRes: resources,
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/introspection",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleIntrospectionGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, 1, stub.lookupCalls)
		choices := httpHelper.bind["resources"].([]render.Choice)
		require.Len(t, choices, 1)
		assert.Equal(t, "orders", choices[0].Identifier)
	})

	t.Run("full-administrator includes authserver in lookup choices", func(t *testing.T) {
		stub := &abilityIntrospectionAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "svc"},
				CallerCan: api.ClientCallerCanResponse{Change: true, AddAuthServerToIntrospection: true},
			},
			lookupRes: resources,
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/introspection",
			withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"))

		HandleIntrospectionGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		choices := httpHelper.bind["resources"].([]render.Choice)
		require.Len(t, choices, 2)
		assert.Equal(t, "authserver", choices[0].Identifier)
		assert.Equal(t, "orders", choices[1].Identifier)
	})
}

type abilitySessionsAPI struct {
	client *api.ClientResponse
	resp   *api.GetClientSessionsResponse
}

func (a *abilitySessionsAPI) GetClientByID(context.Context, string, int64) (*api.ClientResponse, error) {
	return a.client, nil
}

func (a *abilitySessionsAPI) GetClientSessionsByClientID(context.Context, string, int64, int, int) (*api.GetClientSessionsResponse, error) {
	return a.resp, nil
}

// Decision 28 (#1127): HandleUserSessionsGet carries each session owner's callerCan.change into
// SessionInfo.OwnerCanChange (defaulting to false when an owner entry is absent).
func TestHandleUserSessionsGet_CarriesOwnerCallerCanChange(t *testing.T) {
	stub := &abilitySessionsAPI{
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal"},
		resp: &api.GetClientSessionsResponse{
			Sessions: []api.UserSessionDetailResponse{
				{ID: 101, UserID: 10},
				{ID: 102, UserID: 20},
				{ID: 103, UserID: 30},
			},
			Users: []api.SessionOwnerResponse{
				{ID: 10, Email: "regular@example.com", CallerCan: api.UserCallerCanResponse{Change: true}},
				{ID: 20, Email: "admin@example.com", CallerCan: api.UserCallerCanResponse{Change: false}},
			},
		},
	}
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/user-sessions",
		withTestScope("openid authserver:read-clients authserver:support-users"), handlertest.WithPathValue("clientId", "7"))

	HandleUserSessionsGet(httpHelper, stub).ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	sessions := httpHelper.bind["sessions"].([]SessionInfo)
	require.Len(t, sessions, 3)
	byID := make(map[int64]SessionInfo, len(sessions))
	for _, s := range sessions {
		byID[s.UserSessionID] = s
	}
	assert.True(t, byID[101].OwnerCanChange, "regular user session can be ended")
	assert.False(t, byID[102].OwnerCanChange, "privileged owner session cannot be ended")
	assert.False(t, byID[103].OwnerCanChange, "missing owner fails closed")
}

func TestHandleRolesGet_SkipsGetAllRolesWithoutWriteOrRolesRead(t *testing.T) {
	t.Run("read-clients skips GetAllRoles because picker is not drawn", func(t *testing.T) {
		fakeAPI := &clientRolesFakeAPI{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", ClientCredentialsEnabled: true},
			clientRoles: []api.RoleResponse{
				{ID: 4, RoleIdentifier: "billing-viewer"},
			},
			allRoles: []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/roles",
			withTestScope("openid authserver:read-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleRolesGet(httpHelper, newTestSessionStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Zero(t, fakeAPI.getAllCalls, "read-clients does not draw the picker")
		assert.Empty(t, httpHelper.bind["roleChoices"])
	})

	t.Run("non-full-admin filters out protected candidate roles while keeping ordinary candidates and existing assignments", func(t *testing.T) {
		fakeAPI := &clientRolesFakeAPI{
			client:      &api.ClientResponse{ID: 7, ClientIdentifier: "portal", ClientCredentialsEnabled: true},
			clientRoles: []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
			allRoles: []api.RoleResponse{
				{ID: 4, RoleIdentifier: "billing-viewer"},
				{ID: 5, RoleIdentifier: "settings-reader"},
			},
			roleCan: map[int64]bool{4: true, 5: false},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/roles",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleRolesGet(httpHelper, newTestSessionStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, 1, fakeAPI.getAllCalls)
		choices, ok := httpHelper.bind["roleChoices"].([]render.Choice)
		require.True(t, ok)
		require.Len(t, choices, 1)
		assert.Equal(t, "billing-viewer", choices[0].Identifier)
		client := httpHelper.bind["client"].(ClientRoles)
		assert.Equal(t, []AssignedRole{{ID: 4, RoleIdentifier: "billing-viewer"}}, client.Roles)
	})
}

func TestHandleRolesPost_404WithoutRolesReadSkipsGetAllRoles(t *testing.T) {
	fakeAPI := &clientRolesFakeAPI{
		client:    &api.ClientResponse{ID: 7, ClientIdentifier: "portal"},
		updateErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
	}
	httpHelper := render.New(nil, nil)
	req := handlertest.Request(http.MethodPost, "/admin/clients/7/roles",
		withTestScope("openid"),
		handlertest.WithPathValue("clientId", "7"),
		handlertest.WithBody(bytes.NewBufferString(`{"roleIds":[9],"expectedRoleIds":[9]}`)),
	)
	rec := httptest.NewRecorder()

	HandleRolesPost(httpHelper, newTestSessionStore(), fakeAPI, nil, "").ServeHTTP(rec, req)

	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Zero(t, fakeAPI.getAllCalls, "must not call GetAllRoles without roles.read")
}
