package api

import "time"

type RoleResponse struct {
	ID             int64      `json:"id"`
	CreatedAt      *time.Time `json:"createdAt"`
	UpdatedAt      *time.Time `json:"updatedAt"`
	RoleIdentifier string     `json:"roleIdentifier"`
	Description    string     `json:"description"`
	UserCount      int        `json:"userCount"`
	GroupCount     int        `json:"groupCount"`
	ClientCount    int        `json:"clientCount"`
}

type GetRolesResponse struct {
	Roles []RoleResponse `json:"roles"`
}

type CreateRoleRequest struct {
	RoleIdentifier string  `json:"roleIdentifier"`
	Description    string  `json:"description"`
	PermissionIDs  []int64 `json:"permissionIds"`
}

type CreateRoleResponse struct {
	Role RoleResponse `json:"role"`
}

type GetRoleResponse struct {
	Role RoleResponse `json:"role"`
}

type UpdateRoleRequest struct {
	RoleIdentifier string `json:"roleIdentifier"`
	Description    string `json:"description"`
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
	PermissionIDs            []int64 `json:"permissionIds"`
	ExpectedPermissionIDs    []int64 `json:"expectedPermissionIds"`
	ExpectedUserCount        *int    `json:"expectedUserCount"`
	ExpectedGroupCount       *int    `json:"expectedGroupCount"`
	ExpectedClientCount      *int    `json:"expectedClientCount"`
	ExpectedReachFingerprint string  `json:"expectedReachFingerprint"`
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
