package api

import "time"

type RoleResponse struct {
	ID                   int64      `json:"id"`
	CreatedAt            *time.Time `json:"createdAt"`
	UpdatedAt            *time.Time `json:"updatedAt"`
	RoleIdentifier       string     `json:"roleIdentifier"`
	Description          string     `json:"description"`
	IncludeInIDToken     bool       `json:"includeInIdToken"`
	IncludeInAccessToken bool       `json:"includeInAccessToken"`
	VisibleToAllClients  bool       `json:"visibleToAllClients"`
	ClientIDs            []int64    `json:"clientIds"`
	UserCount            int        `json:"userCount"`
	GroupCount           int        `json:"groupCount"`
	ClientCount          int        `json:"clientCount"`
}

// RoleVisibleClientResponse names one client chosen for a restricted role's visibility, returned
// on GET /api/v1/admin/roles/{id} so readers without lookup.clients still see the chosen clients'
// identifiers (#1119 decision 12).
type RoleVisibleClientResponse struct {
	ID               int64  `json:"id"`
	ClientIdentifier string `json:"clientIdentifier"`
}

// RoleListItemResponse is one role in GET /api/v1/admin/roles, carrying callerCan and
// eligibleForNewUserDefaults beside the role fields so list and picker callers can judge
// administrative roles without a detail call per row (#1127 D1, #1122 decision 12).
type RoleListItemResponse struct {
	RoleResponse
	CallerCan                  RoleCallerCanResponse `json:"callerCan"`
	EligibleForNewUserDefaults bool                  `json:"eligibleForNewUserDefaults"`
}

type GetRolesResponse struct {
	Roles []RoleListItemResponse `json:"roles"`
}

type CreateRoleRequest struct {
	RoleIdentifier       string   `json:"roleIdentifier"`
	Description          string   `json:"description"`
	PermissionIDs        []int64  `json:"permissionIds"`
	IncludeInIDToken     *bool    `json:"includeInIdToken,omitempty"`
	IncludeInAccessToken *bool    `json:"includeInAccessToken,omitempty"`
	VisibleToAllClients  *bool    `json:"visibleToAllClients,omitempty"`
	ClientIDs            *[]int64 `json:"clientIds,omitempty"`
}

type CreateRoleResponse struct {
	Role RoleResponse `json:"role"`
}

// RoleCallerCanResponse reports which guarded actions on a role the administrative policy lets the
// caller take, returned on GET /api/v1/admin/roles and GET /api/v1/admin/roles/{id} (#1131, #1127 D1).
type RoleCallerCanResponse struct {
	Change bool `json:"change"`
}

type GetRoleResponse struct {
	Role           RoleResponse                `json:"role"`
	CallerCan      RoleCallerCanResponse       `json:"callerCan"`
	VisibleClients []RoleVisibleClientResponse `json:"visibleClients"`
}

type UpdateRoleRequest struct {
	RoleIdentifier               string   `json:"roleIdentifier" put:"required"`
	ExpectedRoleIdentifier       string   `json:"expectedRoleIdentifier" put:"required"`
	Description                  *string  `json:"description,omitempty" put:"optional"`
	ExpectedDescription          *string  `json:"expectedDescription,omitempty" put:"conditional"`
	IncludeInIDToken             *bool    `json:"includeInIdToken,omitempty" put:"optional"`
	ExpectedIncludeInIDToken     *bool    `json:"expectedIncludeInIdToken,omitempty" put:"conditional"`
	IncludeInAccessToken         *bool    `json:"includeInAccessToken,omitempty" put:"optional"`
	ExpectedIncludeInAccessToken *bool    `json:"expectedIncludeInAccessToken,omitempty" put:"conditional"`
	VisibleToAllClients          *bool    `json:"visibleToAllClients,omitempty" put:"optional"`
	ClientIDs                    *[]int64 `json:"clientIds,omitempty" put:"conditional"`
	ExpectedVisibleToAllClients  *bool    `json:"expectedVisibleToAllClients,omitempty" put:"conditional"`
	ExpectedClientIDs            *[]int64 `json:"expectedClientIds,omitempty" put:"conditional"`
}

type UpdateRoleResponse struct {
	Role RoleResponse `json:"role"`
}

type GetRolePermissionsResponse struct {
	Role        RoleResponse         `json:"role"`
	Permissions []PermissionResponse `json:"permissions"`
}

// UpdateRolePermissionsRequest replaces the whole set of permissions on a role.
// ExpectedPermissionIDs is required as on every list save (#428). ExpectedUserCount,
// ExpectedGroupCount and ExpectedClientCount carry the direct holder counts the caller was shown
// (#1116 decision 17). ExpectedReachFingerprint is required when adding an administrative
// permission and ignored otherwise (#1116 decision 18).
type UpdateRolePermissionsRequest struct {
	PermissionIDs            []int64 `json:"permissionIds" put:"required"`
	ExpectedPermissionIDs    []int64 `json:"expectedPermissionIds" put:"required"`
	ExpectedUserCount        *int    `json:"expectedUserCount" put:"required"`
	ExpectedGroupCount       *int    `json:"expectedGroupCount" put:"required"`
	ExpectedClientCount      *int    `json:"expectedClientCount" put:"required"`
	ExpectedReachFingerprint string  `json:"expectedReachFingerprint" put:"conditional"`
}

type RoleReachUserResponse struct {
	UserResponse
	IsAdministrator bool `json:"isAdministrator"`
}

type RoleReachClientResponse struct {
	ClientResponse
	IsAdministrator bool `json:"isAdministrator"`
}

type GetRoleReachResponse struct {
	Users       []RoleReachUserResponse   `json:"users"`
	UserTotal   int                       `json:"userTotal"`
	Clients     []RoleReachClientResponse `json:"clients"`
	ClientTotal int                       `json:"clientTotal"`
	Page        int                       `json:"page"`
	Size        int                       `json:"size"`
	Fingerprint string                    `json:"fingerprint"`
}

type GetRolesByPermissionResponse struct {
	Roles []RoleResponse `json:"roles"`
	Total int            `json:"total"`
	Page  int            `json:"page"`
	Size  int            `json:"size"`
}

type GetUserRolesResponse struct {
	User  UserResponse   `json:"user"`
	Roles []RoleResponse `json:"roles"`
}

// UpdateUserRolesRequest replaces the whole set of roles assigned directly to a user.
// ExpectedRoleIDs is required as on every list save (#428, #1116 decision 16).
type UpdateUserRolesRequest struct {
	RoleIDs         []int64 `json:"roleIds" put:"required"`
	ExpectedRoleIDs []int64 `json:"expectedRoleIds" put:"required"`
}

type GetGroupRolesResponse struct {
	Group GroupResponse  `json:"group"`
	Roles []RoleResponse `json:"roles"`
}

// UpdateGroupRolesRequest replaces the whole set of roles assigned directly to a group.
// ExpectedRoleIDs is required as on every list save (#428, #1116 decision 16).
type UpdateGroupRolesRequest struct {
	RoleIDs         []int64 `json:"roleIds" put:"required"`
	ExpectedRoleIDs []int64 `json:"expectedRoleIds" put:"required"`
}

type GetClientRolesResponse struct {
	Client ClientResponse `json:"client"`
	Roles  []RoleResponse `json:"roles"`
}

// UpdateClientRolesRequest replaces the whole set of roles assigned directly to a client.
// ExpectedRoleIDs is required as on every list save (#428, #1116 decision 16).
type UpdateClientRolesRequest struct {
	RoleIDs         []int64 `json:"roleIds" put:"required"`
	ExpectedRoleIDs []int64 `json:"expectedRoleIds" put:"required"`
}

type GetRoleUsersResponse struct {
	Users []UserResponse `json:"users"`
	Total int            `json:"total"`
	Page  int            `json:"page"`
	Size  int            `json:"size"`
}

type AddRoleUserRequest struct {
	UserID int64 `json:"userId"`
}

type GetRoleGroupsResponse struct {
	Groups []GroupResponse `json:"groups"`
	Total  int             `json:"total"`
	Page   int             `json:"page"`
	Size   int             `json:"size"`
}

type AddRoleGroupRequest struct {
	GroupID int64 `json:"groupId"`
}

type GetRoleClientsResponse struct {
	Clients []ClientResponse `json:"clients"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	Size    int              `json:"size"`
}

type AddRoleClientRequest struct {
	ClientID int64 `json:"clientId"`
}
