package apihandlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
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

// The target ceiling on users and groups: a user holding an administrative permission, directly,
// through any of their roles, or through any of their groups (the groups' own permissions or the
// groups' roles), and a group holding one (directly or through any of its roles), are
// administrators, and only an authserver:manage token writes to one in any way. A granular token
// is refused 403 MANAGE_SCOPE_REQUIRED after the write's own 400 and 404 answers and before any
// write, with one administrator_change_refused record under ceiling "target" naming the target,
// and keeps full control of every user and group that is not an administrator (#402 decisions 1,
// 2, 4 and 5, #1116 decision 11).
//
// Deleting a group and changing its members are the grant ceiling's, which refuses exactly the
// administrative groups (membership_ceiling_test.go); a change of membership is here for its user.

// The targets the cases write to, and the rows that point at them.
const (
	targetUserID         = int64(52)
	targetGroupID        = int64(57)
	targetAttributeID    = int64(90)
	targetSessionID      = int64(91)
	targetConsentID      = int64(92)
	targetMembershipID   = int64(93)
	heldAdminGroupID     = int64(70)
	heldOrdinaryGroupID  = int64(71)
	heldAdminRoleGroupID = int64(72)
	heldAdminRoleID      = int64(80)
	heldOrdinaryRoleID   = int64(81)
	heldGroupAdminRoleID = int64(82)
)

// targetHolding is what a target holds, as the policy reads it: for a user, its direct grants, its
// roles, and its groups with what each holds directly and through its roles; for a group, its
// direct grants and its roles.
type targetHolding struct {
	name        string
	direct      []int64
	roles       []heldRole
	groups      []heldGroup
	wantRoleIDs []int64
	// administrator is what the holding makes the target, written out rather than derived.
	administrator bool
}

type heldRole struct {
	id            int64
	permissionIDs []int64
}

type heldGroup struct {
	id            int64
	permissionIDs []int64
	roles         []heldRole
}

// The users the cases write to: an administrator directly, through a group, through a role, and
// through a group's role, plus an ordinary user who holds manage-account, an ordinary role, and a
// group holding a custom authserver permission and an ordinary role.
var (
	userAdministratorDirectly = targetHolding{
		name:          "an administrator directly",
		direct:        []int64{permManageAccount, permManageUsers},
		administrator: true,
	}
	userAdministratorThroughAGroup = targetHolding{
		name:   "an administrator through a group",
		direct: []int64{permManageAccount},
		groups: []heldGroup{
			{id: heldOrdinaryGroupID, permissionIDs: []int64{permCustomOnAuthServer}},
			{id: heldAdminGroupID, permissionIDs: []int64{6, permBrowserSessions}},
		},
		administrator: true,
	}
	userAdministratorThroughARole = targetHolding{
		name:   "an administrator through a role",
		direct: []int64{permManageAccount},
		roles: []heldRole{
			{id: heldOrdinaryRoleID, permissionIDs: []int64{permCustomOnAuthServer}},
			{id: heldAdminRoleID, permissionIDs: []int64{6, permManageUsers}},
		},
		wantRoleIDs:   []int64{heldAdminRoleID},
		administrator: true,
	}
	userAdministratorThroughAGroupsRole = targetHolding{
		name:   "an administrator through a group's role",
		direct: []int64{permManageAccount},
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
	ordinaryUser = targetHolding{
		name:   "an ordinary user",
		direct: []int64{permManageAccount},
		roles:  []heldRole{{id: heldOrdinaryRoleID, permissionIDs: []int64{permCustomOnAuthServer}}},
		groups: []heldGroup{{
			id:            heldOrdinaryGroupID,
			permissionIDs: []int64{permCustomOnAuthServer},
			roles:         []heldRole{{id: heldOrdinaryRoleID, permissionIDs: []int64{permCustomOnAuthServer}}},
		}},
	}
)

// The groups the cases write to: one holding manage-settings directly, one holding manage-settings
// through a role, and one holding only ordinary permissions directly and through a role.
var (
	administrativeTargetGroup             = targetHolding{name: "an administrative group", direct: []int64{6, permManageSettings}, administrator: true}
	administrativeTargetGroupThroughARole = targetHolding{
		name:          "an administrative group through a role",
		direct:        []int64{permManageAccount},
		roles:         []heldRole{{id: heldAdminRoleID, permissionIDs: []int64{6, permManageSettings}}},
		wantRoleIDs:   []int64{heldAdminRoleID},
		administrator: true,
	}
	ordinaryTargetGroup = targetHolding{
		name:   "an ordinary group",
		direct: []int64{permManageAccount, permCustomOnAuthServer},
		roles:  []heldRole{{id: heldOrdinaryRoleID, permissionIDs: []int64{6, permManageAccount}}},
	}
)

// expectUserHolding registers the policy's reads of what targetUserID holds, outside any
// transaction: its grants, its roles, its groups, what those hold, and the administrative set.
func expectUserHolding(database *datamocks.Database, holding targetHolding) {
	var grants []record.UserPermission
	for _, permissionID := range holding.direct {
		grants = append(grants, record.UserPermission{UserID: targetUserID, PermissionID: permissionID})
	}
	database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(grants, nil).Once()

	var userRoles []record.UserRole
	var roleIDs []int64
	rolePermMap := make(map[int64][]int64)
	for _, role := range holding.roles {
		userRoles = append(userRoles, record.UserRole{UserID: targetUserID, RoleID: role.id})
		roleIDs = append(roleIDs, role.id)
		rolePermMap[role.id] = role.permissionIDs
	}
	database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(userRoles, nil).Once()

	var memberships []record.UserGroup
	var groupIDs []int64
	var groupGrants []record.GroupPermission
	var groupRoles []record.GroupRole
	for _, group := range holding.groups {
		memberships = append(memberships, record.UserGroup{UserID: targetUserID, GroupID: group.id})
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
	database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(memberships, nil).Once()
	if len(groupIDs) > 0 {
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), groupIDs).Return(groupGrants, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), groupIDs).Return(groupRoles, nil).Once()
	}
	uniqueRoleIDs := firstOccurrences(roleIDs)
	var roleGrants []record.RolePermission
	if len(uniqueRoleIDs) > 0 {
		for _, roleID := range uniqueRoleIDs {
			for _, permissionID := range rolePermMap[roleID] {
				roleGrants = append(roleGrants, record.RolePermission{RoleID: roleID, PermissionID: permissionID})
			}
		}
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), uniqueRoleIDs).Return(roleGrants, nil).Once()
	}
	if len(grants) > 0 || len(groupGrants) > 0 || len(roleGrants) > 0 {
		expectAuthServerPermissions(database)
	}
}

// expectGroupHolding registers the policy's reads of what targetGroupID holds, outside any
// transaction.
func expectGroupHolding(database *datamocks.Database, holding targetHolding) {
	var grants []record.GroupPermission
	for _, permissionID := range holding.direct {
		grants = append(grants, record.GroupPermission{GroupID: targetGroupID, PermissionID: permissionID})
	}
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).Return(grants, nil).Once()

	var groupRoles []record.GroupRole
	var roleIDs []int64
	var roleGrants []record.RolePermission
	for _, role := range holding.roles {
		groupRoles = append(groupRoles, record.GroupRole{GroupID: targetGroupID, RoleID: role.id})
		roleIDs = append(roleIDs, role.id)
		for _, permissionID := range role.permissionIDs {
			roleGrants = append(roleGrants, record.RolePermission{RoleID: role.id, PermissionID: permissionID})
		}
	}
	database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).Return(groupRoles, nil).Once()
	if len(roleIDs) > 0 {
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), firstOccurrences(roleIDs)).Return(roleGrants, nil).Once()
	}
	if len(grants) > 0 || len(roleGrants) > 0 {
		expectAuthServerPermissions(database)
	}
}

// targetWrite is one of the writes the target ceiling guards.
type targetWrite struct {
	name string
	// kind is the target's kind, user or group.
	kind string
	// serve runs the write against its target, as a caller holding scope, or no validated token
	// when scope is empty.
	serve func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder
	// expectReads registers the reads the write makes before the target ceiling judges it,
	// including what the grant ceiling reads ahead of it on a write it also judges. granular says
	// whether the caller is held to the ceilings.
	expectReads func(database *datamocks.Database, granular bool)
	// writes is every write the route makes, none of which a refusal may reach.
	writes []string
	// expectFirstWrite registers the write's first write past the ceiling, failing, so a write the
	// ceiling lets through ends in one 500 there.
	expectFirstWrite func(database *datamocks.Database)
	// expectFirstGranularWrite overrides expectFirstWrite for a granular caller when only granular
	// callers open a transaction to re-check the ceiling under the administrators' lock.
	expectFirstGranularWrite func(database *datamocks.Database)
}

var errFirstWriteFails = errors.New("the first write past the ceiling fails")

// targetRequest builds a request for one of the routes, with its path values set.
func targetRequest(method, target, body, scope string, params map[string]string) *http.Request {
	return membershipRequest(method, target, body, scope, params)
}

// withPasswordSettings puts the settings the password write validates against on the request.
func withPasswordSettings(r *http.Request) *http.Request {
	return r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{PasswordPolicy: record.PasswordPolicyLow}))
}

func expectTargetUser(database *datamocks.Database, user *record.User) {
	if user == nil {
		user = &record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true}
	}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(user, nil).Once()
}

func expectTargetGroup(database *datamocks.Database) {
	database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
		Return(&record.Group{ID: targetGroupID, GroupIdentifier: "target-group"}, nil).Once()
}

func failingWrite(method string, arguments ...interface{}) func(database *datamocks.Database) {
	return func(database *datamocks.Database) {
		database.On(method, arguments...).Return(errFirstWriteFails).Once()
	}
}

var userTargetWrites = []targetWrite{
	{
		name: "PUT /users/{id}/enabled disabling",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/enabled", `{"enabled":false}`, scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"RunInTransaction", "TrySetUserEnabled"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /users/{id}/enabled enabling",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/enabled", `{"enabled":true}`, scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"RunInTransaction", "TrySetUserEnabled"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /users/{id}/profile",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/profile", `{"givenName":"Ann"}`, scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"SetUserProfile"},
		expectFirstWrite: failingWrite("SetUserProfile", mock.Anything, (*sql.Tx)(nil), mock.Anything, mock.Anything),
	},
	{
		name: "PUT /users/{id}/address",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/address", `{"addressLine1":"1 Long Road"}`, scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserAddressPut(database, accountvalidation.NewAddressValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"SetUserAddress"},
		expectFirstWrite: failingWrite("SetUserAddress", mock.Anything, (*sql.Tx)(nil), mock.Anything),
	},
	{
		name: "PUT /users/{id}/email",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/email", `{"email":"taken-over@example.com","emailVerified":true}`, scope,
				map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserEmailPut(database, accountvalidation.NewEmailValidator(database), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			expectTargetUser(database, nil)
			database.On("GetUserBySubject", mock.Anything, mock.Anything, "sub-52").
				Return(&record.User{ID: targetUserID, Subject: "sub-52"}, nil).Once()
			database.On("GetUserByEmail", mock.Anything, mock.Anything, "taken-over@example.com").Return(nil, nil).Once()
		},
		writes:                   []string{"RunInTransaction", "SetUserEmail"},
		expectFirstWrite:         failingWrite("SetUserEmail", mock.Anything, (*sql.Tx)(nil), mock.Anything),
		expectFirstGranularWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "POST /users/{id}/email/verification-code",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPost, "/api/v1/admin/users/52/email/verification-code", "", scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:      []string{"TryIssueEmailVerificationCode"},
		expectFirstWrite: func(database *datamocks.Database) {
			database.On("TryIssueEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), targetUserID, "target@example.com",
				mock.Anything, mock.Anything).Return(false, errFirstWriteFails).Once()
		},
	},
	{
		name: "PUT /users/{id}/phone",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/phone", `{"phoneCountryUniqueId":"","phoneNumber":""}`, scope,
				map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserPhonePut(database, accountvalidation.NewPhoneValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"SetUserPhone"},
		expectFirstWrite: failingWrite("SetUserPhone", mock.Anything, (*sql.Tx)(nil), mock.Anything),
	},
	{
		name: "PUT /users/{id}/password",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/password", `{"newPassword":"a new password to sign in with"}`, scope,
				map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).ServeHTTP(rr, withPasswordSettings(r))
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"RunInTransaction", "SetUserPasswordHash"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /users/{id}/otp",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/otp", `{"enabled":false}`, scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			expectTargetUser(database, &record.User{ID: targetUserID, Subject: "sub-52", OTPEnabled: true})
		},
		writes:           []string{"RunInTransaction"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "POST /users/{id}/profile-picture",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/users/52/profile-picture", "picture", createTestPNG(100, 100))
			require.NoError(t, err)
			r.SetPathValue("id", "52")
			if scope != "" {
				r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
			}
			rr := httptest.NewRecorder()
			HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:      []string{"CreateUserProfilePicture", "UpdateUserProfilePicture"},
		expectFirstWrite: func(database *datamocks.Database) {
			database.On("GetUserProfilePictureByUserID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(nil, nil).Once()
			database.On("CreateUserProfilePicture", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(errFirstWriteFails).Once()
		},
	},
	{
		name: "DELETE /users/{id}/profile-picture",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52/profile-picture", "", scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserProfilePictureDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"DeleteUserProfilePicture"},
		expectFirstWrite: failingWrite("DeleteUserProfilePicture", mock.Anything, (*sql.Tx)(nil), targetUserID),
	},
	{
		name: "DELETE /users/{id}",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52", "", scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserDelete(database, auditLogger, discardNotices{}, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"RunInTransaction", "DeleteUser"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "POST /user-attributes",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPost, "/api/v1/admin/user-attributes", `{"userId":52,"key":"tier","value":"gold"}`, scope, nil)
			rr := httptest.NewRecorder()
			HandleUserAttributeCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"CreateUserAttribute"},
		expectFirstWrite: failingWrite("CreateUserAttribute", mock.Anything, (*sql.Tx)(nil), mock.Anything),
	},
	{
		name: "PUT /user-attributes/{id}",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/user-attributes/90", `{"key":"tier","value":"platinum"}`, scope, map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleUserAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			database.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.UserAttribute{ID: targetAttributeID, UserID: targetUserID, Key: "tier", Value: "gold"}, nil).Once()
		},
		writes:           []string{"UpdateUserAttribute"},
		expectFirstWrite: failingWrite("UpdateUserAttribute", mock.Anything, (*sql.Tx)(nil), mock.Anything),
	},
	{
		name: "DELETE /user-attributes/{id}",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/user-attributes/90", "", scope, map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleUserAttributeDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			database.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.UserAttribute{ID: targetAttributeID, UserID: targetUserID, Key: "tier"}, nil).Once()
		},
		writes:           []string{"DeleteUserAttribute"},
		expectFirstWrite: failingWrite("DeleteUserAttribute", mock.Anything, (*sql.Tx)(nil), targetAttributeID),
	},
	{
		name: "DELETE /user-sessions/{id}",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/user-sessions/91", "", scope, map[string]string{"id": "91"})
			r = r.WithContext(reqctx.WithSettings(r.Context(), sessionSettings))
			rr := httptest.NewRecorder()
			HandleUserSessionDelete(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			database.On("GetUserSessionByID", mock.Anything, (*sql.Tx)(nil), targetSessionID).
				Return(liveSessionOf(targetSessionID, "sid-91", targetUserID), nil).Once()
			// The termination reads the session's user's subject before its transaction (#784).
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-91"}, nil).Maybe()
		},
		writes:           []string{"RunInTransaction", "DeleteUserSession"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "DELETE /user-consents/{id}",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/user-consents/92", "", scope, map[string]string{"id": "92"})
			rr := httptest.NewRecorder()
			HandleUserConsentDelete(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			database.On("GetUserConsentByID", mock.Anything, (*sql.Tx)(nil), targetConsentID).
				Return(&record.UserConsent{ID: targetConsentID, UserID: targetUserID, ClientID: 3}, nil).Once()
		},
		writes:           []string{"RunInTransaction", "DeleteUserConsent"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "DELETE /users/{id}/connected-clients/{clientId}",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52/connected-clients/3", "", scope,
				map[string]string{"id": "52", "clientId": "3"})
			rr := httptest.NewRecorder()
			HandleUserConnectedClientDelete(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			expectTargetUser(database, nil)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(3)).
				Return(&record.Client{ID: 3, ClientIdentifier: "app-3"}, nil).Once()
		},
		writes:           []string{"RunInTransaction", "DeleteUserConsent"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		// A save that changes nothing gives the grant ceiling nothing to judge; the target is what
		// is refused.
		name: "PUT /users/{id}/groups",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/groups", `{"groupIds":[],"expectedGroupIds":[]}`, scope, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"RunInTransaction", "CreateUserGroup", "DeleteUserGroup"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "PUT /users/{id}/permissions",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/permissions", `{"permissionIds":[],"expectedPermissionIds":[]}`, scope,
				map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetUser(database, nil) },
		writes:           []string{"RunInTransaction", "CreateUserPermission", "DeleteUserPermission"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		// Granting an administrator an ordinary permission changes no administrative one, so the
		// grant ceiling lets it through and the target ceiling refuses it.
		name: "PUT /users/{id}/permissions granting an ordinary permission",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/permissions", `{"permissionIds":[6],"expectedPermissionIds":[]}`, scope,
				map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			expectTargetUser(database, nil)
			expectPermissionsExist(database, 6)
			// The grant ceiling's read of the administrative set, which an authserver:manage caller
			// makes too, for the save's records.
			expectAuthServerPermissions(database)
		},
		writes:           []string{"RunInTransaction", "CreateUserPermission", "DeleteUserPermission"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		// Moving an administrator into an ordinary group grants nothing administrative, so the grant
		// ceiling lets it through and the target ceiling refuses it.
		name: "POST /groups/{id}/members of an ordinary group",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPost, "/api/v1/admin/groups/8/members", `{"userId":52}`, scope, map[string]string{"id": "8"})
			rr := httptest.NewRecorder()
			HandleGroupMemberAddPost(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, granular bool) {
			expectGroup(database, ordinaryGroupID)
			expectTargetUser(database, nil)
			database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), targetUserID, ordinaryGroupID).
				Return((*record.UserGroup)(nil), nil).Once()
			if granular {
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
			}
		},
		writes:           []string{"RunInTransaction", "CreateUserGroup"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
	{
		name: "DELETE /groups/{id}/members/{userId} of an ordinary group",
		kind: targetKindUser,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/8/members/52", "", scope, map[string]string{"id": "8", "userId": "52"})
			rr := httptest.NewRecorder()
			HandleGroupMemberDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, granular bool) {
			expectGroup(database, ordinaryGroupID)
			expectTargetUser(database, nil)
			database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), targetUserID, ordinaryGroupID).
				Return(&record.UserGroup{ID: targetMembershipID, UserID: targetUserID, GroupID: ordinaryGroupID}, nil).Once()
			if granular {
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
			}
		},
		writes:           []string{"RunInTransaction", "DeleteUserGroup"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
	},
}

var groupTargetWrites = []targetWrite{
	{
		name: "PUT /groups/{id}",
		kind: targetKindGroup,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57", `{"groupIdentifier":"renamed-group","description":"Renamed"}`, scope,
				map[string]string{"id": "57"})
			rr := httptest.NewRecorder()
			HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			expectTargetGroup(database)
			database.On("GetGroupByGroupIdentifier", mock.Anything, (*sql.Tx)(nil), "renamed-group").Return(nil, nil).Once()
		},
		writes:           []string{"UpdateGroup"},
		expectFirstWrite: failingWrite("UpdateGroup", mock.Anything, (*sql.Tx)(nil), mock.Anything),
	},
	{
		name: "POST /group-attributes",
		kind: targetKindGroup,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPost, "/api/v1/admin/group-attributes", `{"groupId":57,"key":"tier","value":"gold"}`, scope, nil)
			rr := httptest.NewRecorder()
			HandleGroupAttributeCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetGroup(database) },
		writes:           []string{"CreateGroupAttribute"},
		expectFirstWrite: failingWrite("CreateGroupAttribute", mock.Anything, (*sql.Tx)(nil), mock.Anything),
	},
	{
		name: "PUT /group-attributes/{id}",
		kind: targetKindGroup,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/group-attributes/90", `{"key":"tier","value":"platinum"}`, scope, map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleGroupAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			database.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.GroupAttribute{ID: targetAttributeID, GroupID: targetGroupID, Key: "tier", Value: "gold"}, nil).Once()
		},
		writes: []string{"UpdateGroupAttribute"},
		expectFirstWrite: func(database *datamocks.Database) {
			// The group, read for the record after the ceiling.
			expectTargetGroup(database)
			failingWrite("UpdateGroupAttribute", mock.Anything, (*sql.Tx)(nil), mock.Anything)(database)
		},
	},
	{
		name: "DELETE /group-attributes/{id}",
		kind: targetKindGroup,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodDelete, "/api/v1/admin/group-attributes/90", "", scope, map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleGroupAttributeDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			database.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.GroupAttribute{ID: targetAttributeID, GroupID: targetGroupID, Key: "tier"}, nil).Once()
		},
		writes: []string{"DeleteGroupAttribute"},
		expectFirstWrite: func(database *datamocks.Database) {
			// The group, read for the record after the ceiling.
			expectTargetGroup(database)
			failingWrite("DeleteGroupAttribute", mock.Anything, (*sql.Tx)(nil), targetAttributeID)(database)
		},
	},
	{
		name: "PUT /groups/{id}/permissions",
		kind: targetKindGroup,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57/permissions", `{"permissionIds":[],"expectedPermissionIds":[]}`, scope,
				map[string]string{"id": "57"})
			rr := httptest.NewRecorder()
			HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads:      func(database *datamocks.Database, _ bool) { expectTargetGroup(database) },
		writes:           []string{"RunInTransaction", "CreateGroupPermission", "DeleteGroupPermission"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		expectFirstGranularWrite: func(database *datamocks.Database) {
			database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).Return(0, nil).Once()
			failingWrite("RunInTransaction", mock.Anything, mock.Anything)(database)
		},
	},
	{
		name: "PUT /groups/{id}/permissions granting an ordinary permission",
		kind: targetKindGroup,
		serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
			r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57/permissions", `{"permissionIds":[5],"expectedPermissionIds":[]}`, scope,
				map[string]string{"id": "57"})
			rr := httptest.NewRecorder()
			HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, _ bool) {
			expectTargetGroup(database)
			expectPermissionsExist(database, 5)
			expectAuthServerPermissions(database)
		},
		writes:           []string{"RunInTransaction", "CreateGroupPermission", "DeleteGroupPermission"},
		expectFirstWrite: failingWrite("RunInTransaction", mock.Anything, mock.Anything),
		expectFirstGranularWrite: func(database *datamocks.Database) {
			database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).Return(0, nil).Once()
			failingWrite("RunInTransaction", mock.Anything, mock.Anything)(database)
		},
	},
}

// targetCase is one write against one holding of its target.
type targetCase struct {
	write   targetWrite
	holding targetHolding
}

func (c targetCase) name() string { return c.write.name + "/" + c.holding.name }

func (c targetCase) targetID() int64 {
	if c.write.kind == targetKindGroup {
		return targetGroupID
	}
	return targetUserID
}

func (c targetCase) expectHolding(database *datamocks.Database) {
	if c.write.kind == targetKindGroup {
		expectGroupHolding(database, c.holding)
	} else {
		expectUserHolding(database, c.holding)
	}
}

// administratorTargets is every write against each administrator holding of its target's kind.
func administratorTargets() []targetCase {
	var cases []targetCase
	for _, write := range userTargetWrites {
		cases = append(cases,
			targetCase{write, userAdministratorDirectly},
			targetCase{write, userAdministratorThroughAGroup},
			targetCase{write, userAdministratorThroughARole},
			targetCase{write, userAdministratorThroughAGroupsRole},
		)
	}
	for _, write := range groupTargetWrites {
		cases = append(cases,
			targetCase{write, administrativeTargetGroup},
			targetCase{write, administrativeTargetGroupThroughARole},
		)
	}
	return cases
}

// ordinaryTargets is every write against an ordinary target of its kind.
func ordinaryTargets() []targetCase {
	var cases []targetCase
	for _, write := range userTargetWrites {
		cases = append(cases, targetCase{write, ordinaryUser})
	}
	for _, write := range groupTargetWrites {
		cases = append(cases, targetCase{write, ordinaryTargetGroup})
	}
	return cases
}

// granularScopeOfTarget is the granular write scope every user and group write admits.
const granularScopeOfTarget = "authserver:manage-users"

func TestTargetCeiling_AGranularTokenWritingToAnAdministratorIsRefused(t *testing.T) {
	for _, c := range administratorTargets() {
		t.Run(c.name(), func(t *testing.T) {
			require.True(t, c.holding.administrator)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			c.write.expectReads(database, true)
			c.expectHolding(database)
			records := recordLoggedEvents(auditLogger)

			rr := c.write.serve(t, database, auditLogger, granularScopeOfTarget)

			status := rr.Code
			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, status, code, description)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, c.write.writes...)

			require.Len(t, *records, 1, "one record per refused request")
			refusal := (*records)[0]
			assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
			assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
			assert.Contains(t, refusal.details, "method")
			assert.Contains(t, refusal.details, "route")
			assert.Equal(t, "target", refusal.details["ceiling"])
			assert.Equal(t, c.write.kind, refusal.details["target_kind"])
			assert.Equal(t, c.targetID(), refusal.details["target_id"])
			assertUserIDOfAUserTarget(t, refusal.details, c.write.kind, c.targetID())
			assert.NotContains(t, refusal.details, "permission_ids", "a target refusal names the target, not permissions")
			assert.NotContains(t, refusal.details, "group_ids")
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
func TestTargetCeiling_EveryOtherCallerIsHeldToIt(t *testing.T) {
	callers := []struct {
		name  string
		scope string
	}{
		{name: "admin-read", scope: "authserver:admin-read"},
		{name: "two granular scopes", scope: "authserver:manage-users authserver:manage-clients authserver:manage-settings"},
		{name: "a scope that only resembles manage", scope: "authserver:manage-account other:manage"},
		{name: "no validated token", scope: ""},
	}

	for _, c := range administratorTargets() {
		for _, caller := range callers {
			t.Run(c.name()+"/"+caller.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				c.write.expectReads(database, true)
				c.expectHolding(database)
				records := recordLoggedEvents(auditLogger)

				rr := c.write.serve(t, database, auditLogger, caller.scope)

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

// A granular token keeps writing to every user and group that is not an administrator: holding
// manage-account, belonging to a group that holds a custom authserver permission, and holding one
// itself make nobody an administrator. The write goes on past the ceiling.
func TestTargetCeiling_AGranularTokenWritingToAnOrdinaryTargetProceeds(t *testing.T) {
	for _, c := range ordinaryTargets() {
		t.Run(c.name(), func(t *testing.T) {
			require.False(t, c.holding.administrator)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			c.write.expectReads(database, true)
			c.expectHolding(database)
			if c.write.expectFirstGranularWrite != nil {
				c.write.expectFirstGranularWrite(database)
			} else {
				c.write.expectFirstWrite(database)
			}

			rr := c.write.serve(t, database, auditLogger, granularScopeOfTarget)

			assert.Equal(t, http.StatusInternalServerError, rr.Code, "the write past the ceiling was reached: %s", rr.Body.String())
			assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything)
		})
	}
}

// An authserver:manage caller writes to administrators, and reads nothing for the target ceiling:
// whatever the target holds, its token already carries every authority.
func TestTargetCeiling_AManageTokenWritesToAdministratorsAndReadsNothingForIt(t *testing.T) {
	for _, write := range append(append([]targetWrite{}, userTargetWrites...), groupTargetWrites...) {
		t.Run(write.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			write.expectReads(database, false)
			write.expectFirstWrite(database)

			rr := write.serve(t, database, auditLogger, "authserver:manage")

			assert.Equal(t, http.StatusInternalServerError, rr.Code, "the write past the ceiling was reached: %s", rr.Body.String())
			database.AssertExpectations(t)
			for _, call := range database.Calls {
				if call.Arguments.Get(1) != (*sql.Tx)(nil) {
					continue
				}
				switch call.Method {
				case "GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID":
					t.Errorf("%s was read for the target ceiling", call.Method)
				case "GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs":
					if ids, ok := call.Arguments.Get(2).([]int64); ok && len(ids) == 1 && ids[0] == targetGroupID {
						t.Errorf("the target group's %s were read for the target ceiling", call.Method)
					}
				}
			}
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything)
		})
	}
}

// The policy failing to read what the target holds is one 500, with no write and no record: a write
// the policy could not judge is not let through.
func TestTargetCeiling_AFailedPolicyReadIsOneFiveHundred(t *testing.T) {
	for _, write := range append(append([]targetWrite{}, userTargetWrites...), groupTargetWrites...) {
		t.Run(write.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			write.expectReads(database, true)
			if write.kind == targetKindGroup {
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
					Return(nil, errors.New("the read failed")).Once()
			} else {
				database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), targetUserID).
					Return(nil, errors.New("the read failed")).Once()
			}

			rr := write.serve(t, database, auditLogger, granularScopeOfTarget)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, write.writes...)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything)
		})
	}
}

// The refusal comes after the request's 404 and 400 answers: a target that does not exist and a
// body the write refuses are answered as before, with nothing read for the policy and nothing
// audited.
func TestTargetCeiling_TheWritesAnswerTheirOwnFourHundredsFirst(t *testing.T) {
	assertNoTargetPolicyRead := func(t *testing.T, database *datamocks.Database) {
		t.Helper()
		assertNotAttemptedOnClientDatabase(t, database, "GetUserPermissionsByUserID", "GetUserRolesByUserID",
			"GetUserGroupsByUserID", "GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs",
			"GetRolePermissionsByRoleIDs", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID")
	}

	t.Run("a user that does not exist", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(nil, nil).Once()

		r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52", "", granularScopeOfTarget, map[string]string{"id": "52"})
		rr := httptest.NewRecorder()
		HandleUserDelete(database, auditLogger, discardNotices{}, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))

		assert.Equal(t, http.StatusNotFound, rr.Code)
		assertNoTargetPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a user attribute that does not exist", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).Return(nil, nil).Once()

		r := targetRequest(http.MethodDelete, "/api/v1/admin/user-attributes/90", "", granularScopeOfTarget, map[string]string{"id": "90"})
		rr := httptest.NewRecorder()
		HandleUserAttributeDelete(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusNotFound, rr.Code)
		assertNoTargetPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a password the policy refuses", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTargetUser(database, nil)

		r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/password", `{"newPassword":"x"}`, granularScopeOfTarget, map[string]string{"id": "52"})
		rr := httptest.NewRecorder()
		HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).ServeHTTP(rr, withPasswordSettings(r))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoTargetPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a group identifier another group holds", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectTargetGroup(database)
		database.On("GetGroupByGroupIdentifier", mock.Anything, (*sql.Tx)(nil), "renamed-group").
			Return(&record.Group{ID: 99, GroupIdentifier: "renamed-group"}, nil).Once()

		r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57", `{"groupIdentifier":"renamed-group"}`, granularScopeOfTarget,
			map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assertNoTargetPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// expectHoldsNothing registers the target ceiling's reads of a user who holds no grant, directly,
// through a role, or through a group, for a caller without authserver:manage: an ordinary user,
// whose write goes on.
func expectHoldsNothing(database *datamocks.Database, userID int64) {
	database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), userID).Return([]record.UserPermission{}, nil).Once()
	database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), userID).Return([]record.UserRole{}, nil).Once()
	database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), userID).Return([]record.UserGroup{}, nil).Once()
}
