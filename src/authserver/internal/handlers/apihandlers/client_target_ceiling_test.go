package apihandlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The target ceiling on clients: a client holding an administrative permission (directly, through
// any of its roles, or through any of its groups — the group's own permissions or its roles) is an
// administrator, and so is the admin console's own client, whatever it holds, and any client
// allowed to request the administrative scopes. Only an authserver:manage token writes to one in
// any way, or reads its secret. A granular token is refused 403 MANAGE_SCOPE_REQUIRED after the
// request's own 400 and 404 answers and before any write, with one administrator_change_refused
// record under ceiling "target" naming the client, and keeps full control of every client that is
// not an administrator (#402 decisions 1, 2, 4, 5 and 8, #1116 decision 11, #1120 decision 5).

const (
	targetClientID = int64(58)
	// targetClientSecret is the plaintext the target client's sealed secret opens to.
	targetClientSecret = "the-target-client-secret"
)

// clientHolding is what a target client is, as the policy reads it: its identifier, its grants, its
// roles, and its groups with what each holds directly and through its roles.
type clientHolding struct {
	name        string
	identifier  string
	grants      []int64
	roles       []heldRole
	groups      []heldGroup
	wantRoleIDs []int64
	// administrator is what the holding makes the client, written out rather than derived.
	administrator bool
	// readsNothing says the policy decides this client without reading its grants.
	readsNothing bool
	// allowed is the client's stored allowance to request the administrative scopes.
	allowed bool
	// trustedFirstParty is the client's stored trusted first-party switch (#1278).
	trustedFirstParty bool
	// clientCredentialsDisabled leaves the client credentials flow off on the target client.
	clientCredentialsDisabled bool
	// isPublic makes the target client a public client.
	isPublic bool
}

var (
	clientHoldingManage = clientHolding{
		name:          "a client holding manage",
		identifier:    "target-client",
		grants:        []int64{6, permManage},
		administrator: true,
	}
	// A client holding manage counts as an administrator whatever its client credentials switch
	// says (#1024 decision 7).
	clientHoldingManageFlowOff = clientHolding{
		name:                      "a client holding manage with client credentials off",
		identifier:                "target-client",
		grants:                    []int64{6, permManage},
		administrator:             true,
		clientCredentialsDisabled: true,
	}
	clientHoldingBrowserSessions = clientHolding{
		name:          "a client holding browser-sessions",
		identifier:    "target-client",
		grants:        []int64{permCustomOnAuthServer, permBrowserSessions},
		administrator: true,
	}
	clientHoldingAdminRole = clientHolding{
		name:          "a client holding an administrative role",
		identifier:    "target-client",
		grants:        []int64{6},
		roles:         []heldRole{{id: heldAdminRoleID, permissionIDs: []int64{permManage}}},
		wantRoleIDs:   []int64{heldAdminRoleID},
		administrator: true,
	}
	// A client holding an administrative role counts as an administrator whether its client
	// credentials flow is on or off and whether it is public (#1116 decision 11).
	clientHoldingAdminRoleFlowOff = clientHolding{
		name:                      "a client holding an administrative role with client credentials off",
		identifier:                "target-client",
		roles:                     []heldRole{{id: heldAdminRoleID, permissionIDs: []int64{permManage}}},
		wantRoleIDs:               []int64{heldAdminRoleID},
		administrator:             true,
		clientCredentialsDisabled: true,
	}
	publicClientHoldingAdminRole = clientHolding{
		name:                      "a public client holding an administrative role",
		identifier:                "target-client",
		roles:                     []heldRole{{id: heldAdminRoleID, permissionIDs: []int64{permManage}}},
		wantRoleIDs:               []int64{heldAdminRoleID},
		administrator:             true,
		clientCredentialsDisabled: true,
		isPublic:                  true,
	}
	clientHoldingAdminGroup = clientHolding{
		name:       "a client holding an administrative permission through a group",
		identifier: "target-client",
		grants:     []int64{6},
		groups: []heldGroup{
			{id: heldOrdinaryGroupID, permissionIDs: []int64{permCustomOnAuthServer}},
			{id: heldAdminGroupID, permissionIDs: []int64{6, permBrowserSessions}},
		},
		administrator: true,
	}
	clientHoldingAdminGroupRole = clientHolding{
		name:       "a client holding an administrative permission through a group's role",
		identifier: "target-client",
		grants:     []int64{6},
		groups: []heldGroup{
			{
				id:            heldAdminRoleGroupID,
				permissionIDs: []int64{permCustomOnAuthServer},
				roles:         []heldRole{{id: heldGroupAdminRoleID, permissionIDs: []int64{6, permBrowserSessions}}},
			},
		},
		wantRoleIDs:   []int64{heldGroupAdminRoleID},
		administrator: true,
	}
	// A client inheriting an administrative permission through a group counts as an administrator
	// whether its client credentials flow is on or off and whether it is public (#1120 decision 5).
	clientHoldingAdminGroupFlowOff = clientHolding{
		name:                      "a client holding an administrative permission through a group with client credentials off",
		identifier:                "target-client",
		groups:                    []heldGroup{{id: heldAdminGroupID, permissionIDs: []int64{permManage}}},
		administrator:             true,
		clientCredentialsDisabled: true,
	}
	publicClientHoldingAdminGroup = clientHolding{
		name:                      "a public client holding an administrative permission through a group",
		identifier:                "target-client",
		groups:                    []heldGroup{{id: heldAdminGroupID, permissionIDs: []int64{permManage}}},
		administrator:             true,
		clientCredentialsDisabled: true,
		isPublic:                  true,
	}
	publicClientHoldingAdminGroupRole = clientHolding{
		name:       "a public client holding an administrative permission through a group's role",
		identifier: "target-client",
		groups: []heldGroup{{
			id:    heldAdminRoleGroupID,
			roles: []heldRole{{id: heldGroupAdminRoleID, permissionIDs: []int64{permManage}}},
		}},
		wantRoleIDs:               []int64{heldGroupAdminRoleID},
		administrator:             true,
		clientCredentialsDisabled: true,
		isPublic:                  true,
	}
	// The admin console's own client is an administrator by what it is: it is the client every
	// administrator signs in through, so holding nothing makes it no less one.
	theConsoleClient = clientHolding{
		name:          "the admin console's own client holding nothing",
		identifier:    "admin-console-client",
		administrator: true,
		readsNothing:  true,
	}
	// A client allowed to request the administrative scopes is an administrator by that alone:
	// manage-clients could otherwise add its own redirect URI to it, or read its secret, and send one
	// link (#499 decision 4).
	theAllowedClient = clientHolding{
		name:          "a client allowed to request the administrative scopes, holding nothing",
		identifier:    "target-client",
		allowed:       true,
		administrator: true,
		readsNothing:  true,
	}
	// A trusted first-party client holds the same target ceiling as an administrator client so
	// manage-clients cannot redirect, alter, or read the secret of a client that can call Tier-2
	// Account API endpoints (#1278).
	theTrustedFirstPartyClient = clientHolding{
		name:              "a trusted first-party client holding nothing",
		identifier:        "target-client",
		trustedFirstParty: true,
		administrator:     true,
		readsNothing:      true,
	}
	ordinaryClient = clientHolding{
		name:       "an ordinary client",
		identifier: "target-client",
		grants:     []int64{6, permManageAccount, permCustomOnAuthServer},
		roles:      []heldRole{{id: heldOrdinaryRoleID, permissionIDs: []int64{6, permManageAccount}}},
		groups: []heldGroup{{
			id:            heldOrdinaryGroupID,
			permissionIDs: []int64{permCustomOnAuthServer},
			roles:         []heldRole{{id: heldOrdinaryRoleID, permissionIDs: []int64{6, permManageAccount}}},
		}},
	}
)

// targetClient is the client GetClientByID answers for a holding: confidential (unless isPublic is
// set), with the code flow on and, unless clientCredentialsDisabled is set, the client credentials
// flow on as well.
func targetClient(t *testing.T, holding clientHolding) *record.Client {
	t.Helper()
	var sealed []byte
	if !holding.isPublic {
		var err error
		sealed, err = testDataCipher.Encrypt(targetClientSecret)
		require.NoError(t, err)
	}
	return &record.Client{
		ID:                          targetClientID,
		ClientIdentifier:            holding.identifier,
		Enabled:                     true,
		IsPublic:                    holding.isPublic,
		AuthorizationCodeEnabled:    true,
		ClientCredentialsEnabled:    !holding.clientCredentialsDisabled && !holding.isPublic,
		ClientSecretEncrypted:       sealed,
		AdministrativeScopesAllowed: holding.allowed,
		TrustedFirstParty:           holding.trustedFirstParty,
	}
}

// expectClientHolding registers the policy's reads of what the target client holds, outside any
// transaction: its grants, its roles, its groups, what those hold and, when it holds any
// permission by any route, the administrative set.
func expectClientHolding(database *datamocks.Database, holding clientHolding) {
	if holding.readsNothing {
		return
	}
	var grants []record.ClientPermission
	for _, permissionID := range holding.grants {
		grants = append(grants, record.ClientPermission{ClientID: targetClientID, PermissionID: permissionID})
	}
	database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(grants, nil).Once()

	var roles []record.ClientRole
	var roleIDs []int64
	rolePermMap := make(map[int64][]int64)
	for _, role := range holding.roles {
		roles = append(roles, record.ClientRole{ClientID: targetClientID, RoleID: role.id})
		roleIDs = append(roleIDs, role.id)
		rolePermMap[role.id] = role.permissionIDs
	}
	database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(roles, nil).Once()

	var memberships []record.ClientGroup
	var groupIDs []int64
	var groupGrants []record.GroupPermission
	var groupRoles []record.GroupRole
	for _, group := range holding.groups {
		memberships = append(memberships, record.ClientGroup{ClientID: targetClientID, GroupID: group.id})
		groupIDs = append(groupIDs, group.id)
		for _, permissionID := range group.permissionIDs {
			groupGrants = append(groupGrants, record.GroupPermission{GroupID: group.id, PermissionID: permissionID})
		}
		for _, role := range group.roles {
			groupRoles = append(groupRoles, record.GroupRole{GroupID: group.id, RoleID: role.id})
			roleIDs = append(roleIDs, role.id)
			rolePermMap[role.id] = role.permissionIDs
		}
	}
	database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(memberships, nil).Once()
	if len(groupIDs) > 0 {
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), groupIDs).Return(groupGrants, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), groupIDs).Return(groupRoles, nil).Once()
	}

	uniqueRoleIDs := firstOccurrences(roleIDs)
	var roleGrants []record.RolePermission
	for _, roleID := range uniqueRoleIDs {
		for _, permissionID := range rolePermMap[roleID] {
			roleGrants = append(roleGrants, record.RolePermission{RoleID: roleID, PermissionID: permissionID})
		}
	}
	if len(uniqueRoleIDs) > 0 {
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), uniqueRoleIDs).Return(roleGrants, nil).Once()
	}
	if len(grants) > 0 || len(groupGrants) > 0 || len(roleGrants) > 0 {
		expectAuthServerPermissions(database)
	}
}

// clientTargetWrite is one of the client routes the target ceiling guards.
type clientTargetWrite struct {
	name string
	// serve runs the route against client, as a caller holding scope, or no validated token when
	// scope is empty.
	serve func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder
	// expectReads registers the reads the route makes before the target ceiling judges it,
	// including what the grant ceiling reads ahead of it.
	expectReads func(database *datamocks.Database, client *record.Client)
	// expectGranularReads registers grant-ceiling reads that run only for callers below manage.
	expectGranularReads func(database *datamocks.Database)
	// writes is every write the route makes, none of which a refusal may reach.
	writes []string
	// expectFirstWrite registers the route's first write past the ceiling, failing, so a route the
	// ceiling lets through ends in one 500 there. Nil for the secret read, which writes nothing.
	expectFirstWrite func(database *datamocks.Database)
	// expectFirstGranularWrite overrides expectFirstWrite for a granular caller when only granular
	// callers open a transaction to re-check the ceiling under the administrators' lock.
	expectFirstGranularWrite func(database *datamocks.Database)
	// refusedEarlierForTheConsoleClient says the route answers the admin console's own client 400
	// before the ceiling, as deleting a system-level client does.
	refusedEarlierForTheConsoleClient bool
	// credentials says the route reads or sets the client's secret, which the credentials ceiling
	// also holds for a client listed for the authserver resource's tokens (#676 decision 14).
	credentials bool
}

// clientRequest builds a request for one of the routes, with its id path value set.
func clientRequest(method, target, body, scope string) *http.Request {
	return membershipRequest(method, target, body, scope, map[string]string{"id": "58"})
}

func expectTheTargetClient(client *record.Client) func(database *datamocks.Database) {
	return func(database *datamocks.Database) {
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
	}
}

// The grant ceiling lets an ordinary permission through; the target ceiling judges whom it is
// granted to.
var clientPermissionsOrdinaryGrantWrite = clientTargetWrite{
	name: "PUT /clients/{id}/permissions granting an ordinary permission",
	serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions", `{"permissionIds":[5],"expectedPermissionIds":[]}`, scope)
		rr := httptest.NewRecorder()
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
		return rr
	},
	expectReads: func(database *datamocks.Database, _ *record.Client) {
		expectPermissionsExist(database, 5)
		expectAuthServerPermissions(database)
	},
	writes:                            []string{"RunInTransaction", "CreateClientPermission", "DeleteClientPermission"},
	expectFirstWrite:                  failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	refusedEarlierForTheConsoleClient: true,
}

var clientTargetWrites = []clientTargetWrite{
	{
		name: "PUT /clients/{id}",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
				withExpectedClientSettingsJSON(`{"clientIdentifier":"`+client.ClientIdentifier+`","description":"changed","enabled":true}`, client), scope)
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "UpdateClient"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/authentication",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication", `{"isPublic":true}`, scope)
			rr := httptest.NewRecorder()
			HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
			return rr
		},
		writes:                            []string{"RunInTransaction", "SetClientPublic", "DeleteClientIntrospectionResourcesByClientID", "UpdateClient"},
		expectFirstWrite:                  failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		refusedEarlierForTheConsoleClient: true,
	},
	{
		name: "PUT /clients/{id}/authentication rotating the secret",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication",
				`{"isPublic":false,"clientSecret":"`+strings.Repeat("s", 60)+`"}`, scope)
			rr := httptest.NewRecorder()
			HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
			return rr
		},
		writes:                            []string{"RunInTransaction", "SetClientPublic", "DeleteClientIntrospectionResourcesByClientID", "UpdateClient", "SetClientRememberConsent"},
		expectFirstWrite:                  failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		refusedEarlierForTheConsoleClient: true,
		credentials:                       true,
	},
	{
		name: "PUT /clients/{id}/oauth2-flows",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
				`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`, scope)
			rr := httptest.NewRecorder()
			HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "UpdateClient"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/redirect-uris",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/redirect-uris",
				`{"redirectURIs":["https://attacker.example/cb"],"expectedRedirectURIs":[]}`, scope)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "CreateRedirectURI", "DeleteRedirectURI"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/post-logout-redirect-uris",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/post-logout-redirect-uris",
				`{"postLogoutRedirectURIs":["https://attacker.example/bye"],"expectedPostLogoutRedirectURIs":[]}`, scope)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientPostLogoutRedirectURIsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "CreatePostLogoutRedirectURI", "DeletePostLogoutRedirectURI"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/web-origins",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/web-origins",
				`{"webOrigins":["https://attacker.example"],"expectedWebOrigins":[]}`, scope)
			rr := httptest.NewRecorder()
			HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "CreateWebOrigin", "DeleteWebOrigin"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/tokens",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens",
				`{"tokenExpirationInSeconds":160000000,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"on","includeOpenIDConnectClaimsInIdToken":"default"}`, scope)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "UpdateClient"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/dpop",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/dpop", `{"dpopBoundAccessTokens":true}`, scope)
			rr := httptest.NewRecorder()
			HandleClientDPoPPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:                            []string{"RunInTransaction", "SetClientDPoPBoundAccessTokens"},
		expectFirstWrite:                  failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		refusedEarlierForTheConsoleClient: true,
	},
	{
		name: "PUT /clients/{id}/backchannel-logout",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/backchannel-logout",
				`{"backchannelLogoutUri":"","backchannelLogoutSessionRequired":true}`, scope)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "SetClientBackchannelLogout"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/brand",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, scope)
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "SetClientBrand"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/permissions",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions", `{"permissionIds":[],"expectedPermissionIds":[]}`, scope)
			rr := httptest.NewRecorder()
			HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:                            []string{"RunInTransaction", "CreateClientPermission", "DeleteClientPermission"},
		expectFirstWrite:                  failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		refusedEarlierForTheConsoleClient: true,
	},
	clientPermissionsOrdinaryGrantWrite,
	{
		// Keeping authserver:browser-sessions passes the console client's lockout guard; adding an
		// ordinary permission passes the grant ceiling; the target ceiling still reserves the write
		// to authserver:manage.
		name: "PUT /clients/{id}/permissions granting an ordinary permission while keeping browser-sessions",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions", `{"permissionIds":[16,5],"expectedPermissionIds":[16]}`, scope)
			rr := httptest.NewRecorder()
			HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, client *record.Client) {
			database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permBrowserSessions).
				Return(&record.Permission{ID: permBrowserSessions, PermissionIdentifier: "browser-sessions", ResourceID: ceilingResourceID}, nil).Once()
			expectPermissionsExist(database, 5)
			if client.IsSystemLevelClient() {
				database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").
					Return(&record.Resource{ID: ceilingResourceID, ResourceIdentifier: "authserver"}, nil).Once()
			}
			expectAuthServerPermissions(database)
		},
		writes:           []string{"RunInTransaction", "CreateClientPermission", "DeleteClientPermission"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "DELETE /clients/{id}",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58", "", scope)
			rr := httptest.NewRecorder()
			HandleClientDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:                            []string{"RunInTransaction", "DeleteClient"},
		expectFirstWrite:                  failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		refusedEarlierForTheConsoleClient: true,
	},
	{
		name: "POST /clients/{id}/logo",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/clients/58/logo", "picture", createTestPNG(100, 100))
			require.NoError(t, err)
			r.SetPathValue("id", "58")
			if scope != "" {
				r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
			}
			rr := httptest.NewRecorder()
			HandleClientLogoPost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "CreateClientLogo", "UpdateClientLogo"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "DELETE /clients/{id}/logo",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58/logo", "", scope)
			rr := httptest.NewRecorder()
			HandleClientLogoDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		writes:           []string{"RunInTransaction", "DeleteClientLogo"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/introspection-resources",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
				`{"resourceIds":[3],"expectedResourceIds":[]}`, scope)
			rr := httptest.NewRecorder()
			HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ *record.Client) {
			database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(3)).
				Return(&record.Resource{ID: 3, ResourceIdentifier: "product-api"}, nil).Once()
		},
		writes:           []string{"RunInTransaction", "CreateClientIntrospectionResource", "DeleteClientIntrospectionResource"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /clients/{id}/groups joining an ordinary group",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/groups", `{"groupIds":[8],"expectedGroupIds":[]}`, scope)
			rr := httptest.NewRecorder()
			HandleClientGroupsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ *record.Client) {
			database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{ordinaryGroupID}).
				Return([]record.Group{{ID: ordinaryGroupID, GroupIdentifier: "ordinary"}}, nil).Once()
		},
		expectGranularReads: func(database *datamocks.Database) {
			expectGroupPermissions(database, ordinaryGroupID)
			expectAuthServerPermissions(database)
		},
		writes:           []string{"RunInTransaction", "CreateClientGroup", "DeleteClientGroup"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "POST /groups/{id}/client-members adding to an ordinary group",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, scope, map[string]string{"id": "8"})
			rr := httptest.NewRecorder()
			HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ *record.Client) {
			expectGroup(database, ordinaryGroupID)
			database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), targetClientID, ordinaryGroupID).
				Return((*record.ClientGroup)(nil), nil).Once()
		},
		expectGranularReads: func(database *datamocks.Database) {
			expectGroupPermissions(database, ordinaryGroupID)
			expectAuthServerPermissions(database)
		},
		writes:           []string{"RunInTransaction", "CreateClientGroup"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "DELETE /groups/{id}/client-members/{clientId} removing from an ordinary group",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/8/client-members/58", "", scope, map[string]string{"id": "8", "clientId": "58"})
			rr := httptest.NewRecorder()
			HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ *record.Client) {
			expectGroup(database, ordinaryGroupID)
			database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), targetClientID, ordinaryGroupID).
				Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: targetClientID, GroupID: ordinaryGroupID}, nil).Once()
		},
		expectGranularReads: func(database *datamocks.Database) {
			expectGroupPermissions(database, ordinaryGroupID)
			expectAuthServerPermissions(database)
		},
		writes:           []string{"RunInTransaction", "DeleteClientGroup"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		// Reading an administrator client's secret is signing in as it (#402 decision 8).
		name: "GET /clients/{id}/secret",
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, client *record.Client) *httptest.ResponseRecorder {
			r := clientRequest(http.MethodGet, "/api/v1/admin/clients/58/secret", "", scope)
			rr := httptest.NewRecorder()
			HandleClientSecretGet(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
			return rr
		},
		credentials: true,
	},
}

// clientTargetCase is one route against one holding of its target.
type clientTargetCase struct {
	write   clientTargetWrite
	holding clientHolding
}

func (c clientTargetCase) name() string { return c.write.name + "/" + c.holding.name }

// administratorClientTargets is every route against each administrator holding, but for a route
// answering the admin console's own client before the ceiling.
func administratorClientTargets() []clientTargetCase {
	var cases []clientTargetCase
	for _, write := range clientTargetWrites {
		for _, holding := range []clientHolding{
			clientHoldingManage,
			clientHoldingBrowserSessions,
			clientHoldingAdminRole,
			clientHoldingAdminGroup,
			clientHoldingAdminGroupRole,
			theConsoleClient,
			theAllowedClient,
			theTrustedFirstPartyClient,
		} {
			if holding.identifier == theConsoleClient.identifier && write.refusedEarlierForTheConsoleClient {
				continue
			}
			cases = append(cases, clientTargetCase{write, holding})
		}
	}
	return cases
}

// granularScopeOfClients is the granular write scope every client route admits.
const granularScopeOfClients = "authserver:manage-clients"

// serveClientCase runs one case's route with its reads registered, and the records it logged, if
// any: a route that fails past the ceiling logs none.
func serveClientCase(t *testing.T, c clientTargetCase, scope string, database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger) (*httptest.ResponseRecorder, *[]loggedEvent) {
	t.Helper()
	client := targetClient(t, c.holding)
	expectTheTargetClient(client)(database)
	if c.write.expectReads != nil {
		c.write.expectReads(database, client)
	}
	if scope != "authserver:manage" && c.write.expectGranularReads != nil {
		c.write.expectGranularReads(database)
	}
	expectClientHolding(database, c.holding)
	records := &[]loggedEvent{}
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			*records = append(*records, loggedEvent{event: args.String(1), details: args.Get(2).(map[string]interface{})})
		}).Return().Maybe()
	return c.write.serve(t, database, auditLogger, scope, client), records
}

func TestClientTargetCeiling_AGranularTokenWritingToAnAdministratorClientIsRefused(t *testing.T) {
	cases := append(administratorClientTargets(),
		clientTargetCase{write: clientPermissionsOrdinaryGrantWrite, holding: clientHoldingManageFlowOff},
		clientTargetCase{write: clientPermissionsOrdinaryGrantWrite, holding: clientHoldingAdminRoleFlowOff},
		clientTargetCase{write: clientPermissionsOrdinaryGrantWrite, holding: publicClientHoldingAdminRole},
		clientTargetCase{write: clientTargetWrites[0], holding: publicClientHoldingAdminRole},
		clientTargetCase{write: clientPermissionsOrdinaryGrantWrite, holding: clientHoldingAdminGroupFlowOff},
		clientTargetCase{write: clientTargetWrites[3], holding: clientHoldingAdminGroupFlowOff},
		clientTargetCase{write: clientPermissionsOrdinaryGrantWrite, holding: publicClientHoldingAdminGroup},
		clientTargetCase{write: clientTargetWrites[0], holding: publicClientHoldingAdminGroup},
		clientTargetCase{write: clientTargetWrites[0], holding: publicClientHoldingAdminGroupRole},
	)
	for _, c := range cases {
		t.Run(c.name(), func(t *testing.T) {
			require.True(t, c.holding.administrator)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr, records := serveClientCase(t, c, granularScopeOfClients, database, auditLogger)

			status := rr.Code
			assert.NotContains(t, rr.Body.String(), targetClientSecret, "the refusal discloses no secret")
			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, status, code, description)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, c.write.writes...)

			require.Len(t, *records, 1, "one record per refused request, and no viewed_client_secret")
			refusal := (*records)[0]
			assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
			assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
			assert.Contains(t, refusal.details, "method")
			assert.Contains(t, refusal.details, "route")
			assert.Equal(t, "target", refusal.details["ceiling"])
			assert.Equal(t, "client", refusal.details["target_kind"])
			assert.Equal(t, targetClientID, refusal.details["target_id"])
			assert.NotContains(t, refusal.details, "user_id", "a client target names no user")
			assert.NotContains(t, refusal.details, "permission_ids", "a target refusal names the target, not permissions")
			if len(c.holding.wantRoleIDs) > 0 {
				assert.Equal(t, c.holding.wantRoleIDs, refusal.details["role_ids"])
			} else {
				assert.NotContains(t, refusal.details, "role_ids")
			}
		})
	}
}

// Every token below authserver:manage is held to the ceiling, and so is a request that reached the
// handler with no validated token at all: the policy fails closed.
func TestClientTargetCeiling_EveryOtherCallerIsHeldToIt(t *testing.T) {
	callers := []struct {
		name  string
		scope string
	}{
		{name: "admin-read", scope: "authserver:admin-read"},
		{name: "every granular scope", scope: "authserver:manage-users authserver:manage-clients authserver:manage-settings authserver:browser-sessions"},
		{name: "a scope that only resembles manage", scope: "authserver:manage-account other:manage"},
		{name: "no validated token", scope: ""},
	}

	for _, c := range administratorClientTargets() {
		for _, caller := range callers {
			t.Run(c.name()+"/"+caller.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				rr, records := serveClientCase(t, c, caller.scope, database, auditLogger)

				status := rr.Code
				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, status, code, description)
				assertNotAttemptedOnClientDatabase(t, database, c.write.writes...)
				require.Len(t, *records, 1)
				assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
				assert.Equal(t, "target", (*records)[0].details["ceiling"])
			})
		}
	}
}

// assertReachedPastTheCeiling holds a response to the route having gone on past the ceiling: a
// write's failing first write answered 500, and the secret read answered the secret.
func assertReachedPastTheCeiling(t *testing.T, write clientTargetWrite, rr *httptest.ResponseRecorder, records *[]loggedEvent) {
	t.Helper()
	assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	for _, logged := range *records {
		assert.NotEqual(t, audit.EventAdministratorChangeRefused, logged.event)
	}
	if write.expectFirstWrite == nil {
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"clientSecret":"`+targetClientSecret+`"}`, rr.Body.String())
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventViewedClientSecret, (*records)[0].event)
		return
	}
	assert.Equal(t, http.StatusInternalServerError, rr.Code, "the write past the ceiling was reached: %s", rr.Body.String())
}

// A granular token keeps writing to every client that is not an administrator, and reading its
// secret: holding manage-account, a custom authserver permission and a permission of another
// resource makes no client an administrator.
func TestClientTargetCeiling_AGranularTokenWritingToAnOrdinaryClientProceeds(t *testing.T) {
	for _, write := range clientTargetWrites {
		t.Run(write.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			if write.expectFirstGranularWrite != nil {
				write.expectFirstGranularWrite(database)
			} else if write.expectFirstWrite != nil {
				write.expectFirstWrite(database)
			}
			if write.credentials {
				expectIntrospectionResources(database)
			}

			rr, records := serveClientCase(t, clientTargetCase{write, ordinaryClient}, granularScopeOfClients, database, auditLogger)

			assertReachedPastTheCeiling(t, write, rr, records)
			database.AssertExpectations(t)
		})
	}
}

// An authserver:manage caller writes to administrator clients, the admin console's own included,
// and reads nothing for the target ceiling: whatever the client holds, its token already carries
// every authority.
func TestClientTargetCeiling_AManageTokenWritesToAdministratorClientsAndReadsNothingForIt(t *testing.T) {
	for _, write := range clientTargetWrites {
		for _, holding := range []clientHolding{clientHoldingManage, theConsoleClient} {
			if holding.readsNothing && write.refusedEarlierForTheConsoleClient {
				continue
			}
			t.Run(write.name+"/"+holding.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				if write.expectFirstWrite != nil {
					write.expectFirstWrite(database)
				}

				rr, records := serveClientCase(t, clientTargetCase{write, clientHolding{name: holding.name, identifier: holding.identifier, readsNothing: true}},
					"authserver:manage", database, auditLogger)

				assertReachedPastTheCeiling(t, write, rr, records)
				database.AssertExpectations(t)
				for _, call := range database.Calls {
					if (call.Method == "GetClientPermissionsByClientID" || call.Method == "GetClientRolesByClientID" || call.Method == "GetClientGroupsByClientID") &&
						call.Arguments.Get(1) == (*sql.Tx)(nil) {
						t.Errorf("%s was read for the target ceiling", call.Method)
					}
				}
			})
		}
	}
}

// The policy failing to read what the client holds is one 500, with no write, no secret and no
// record: a route the policy could not judge is not let through.
func TestClientTargetCeiling_AFailedPolicyReadIsOneFiveHundred(t *testing.T) {
	for _, write := range clientTargetWrites {
		t.Run(write.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			client := targetClient(t, ordinaryClient)
			expectTheTargetClient(client)(database)
			if write.expectReads != nil {
				write.expectReads(database, client)
			}
			if write.expectGranularReads != nil {
				write.expectGranularReads(database)
			}
			database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(nil, errors.New("the read failed")).Once()

			rr := write.serve(t, database, auditLogger, granularScopeOfClients, client)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			assert.NotContains(t, rr.Body.String(), targetClientSecret)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, write.writes...)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	groupReadFailures := []struct {
		name  string
		setup func(database *datamocks.Database)
	}{
		{
			name: "client groups read fails",
			setup: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(nil, errors.New("groups read failed")).Once()
			},
		},
		{
			name: "client groups permissions read fails",
			setup: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminGroupID}).
					Return(nil, errors.New("group permissions read failed")).Once()
			},
		},
		{
			name: "client groups roles read fails",
			setup: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminGroupID}).
					Return([]record.GroupPermission{}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminGroupID}).
					Return(nil, errors.New("group roles read failed")).Once()
			},
		},
	}
	secretRead := clientTargetWrites[len(clientTargetWrites)-1]
	for _, tc := range groupReadFailures {
		t.Run("GET /clients/{id}/secret/"+tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			client := targetClient(t, ordinaryClient)
			expectTheTargetClient(client)(database)
			tc.setup(database)

			rr := secretRead.serve(t, database, auditLogger, granularScopeOfClients, client)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			assert.NotContains(t, rr.Body.String(), targetClientSecret)
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The refusal comes after the request's 404 and 400 answers: a client that does not exist and a body
// the route refuses are answered as before, with nothing read for the policy and nothing audited.
func TestClientTargetCeiling_TheRoutesAnswerTheirOwnFourHundredsFirst(t *testing.T) {
	assertNoClientPolicyRead := func(t *testing.T, database *datamocks.Database) {
		t.Helper()
		assertNotAttemptedOnClientDatabase(t, database, "GetClientPermissionsByClientID", "GetClientRolesByClientID",
			"GetClientGroupsByClientID", "GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs",
			"GetRolePermissionsByRoleIDs", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID")
	}

	t.Run("a client that does not exist", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(nil, nil).Once()

		rr := httptest.NewRecorder()
		HandleClientSecretGet(database, auditLogger, testDataCipher).ServeHTTP(rr,
			clientRequest(http.MethodGet, "/api/v1/admin/clients/58/secret", "", granularScopeOfClients))

		assert.Equal(t, http.StatusNotFound, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a redirect URI that is not absolute", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTheTargetClient(targetClient(t, clientHoldingManage))(database)

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/redirect-uris",
			`{"redirectURIs":["/relative/cb"],"expectedRedirectURIs":[]}`, granularScopeOfClients)
		r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a sign-out redirect URI that is not absolute", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTheTargetClient(targetClient(t, clientHoldingManage))(database)

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/post-logout-redirect-uris",
			`{"postLogoutRedirectURIs":["/relative/bye"],"expectedPostLogoutRedirectURIs":[]}`, granularScopeOfClients)
		r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()
		HandleClientPostLogoutRedirectURIsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a client secret too short", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTheTargetClient(targetClient(t, clientHoldingManage))(database)

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication", `{"isPublic":false,"clientSecret":"short"}`, granularScopeOfClients)
		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a brand assignment without brandId", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTheTargetClient(targetClient(t, clientHoldingManage))(database)

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{}`, granularScopeOfClients)
		rr := httptest.NewRecorder()
		HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a logo that is no image", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTheTargetClient(targetClient(t, clientHoldingManage))(database)

		r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/clients/58/logo", "picture", []byte("not an image"))
		require.NoError(t, err)
		r.SetPathValue("id", "58")
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": granularScopeOfClients, "sub": grantCaller})
		rr := httptest.NewRecorder()
		HandleClientLogoPost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("deleting the admin console's own client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTheTargetClient(targetClient(t, theConsoleClient))(database)

		rr := httptest.NewRecorder()
		HandleClientDelete(database, auditLogger).ServeHTTP(rr, clientRequest(http.MethodDelete, "/api/v1/admin/clients/58", "", granularScopeOfClients))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoClientPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
