package api

import (
	"time"
)

type GroupResponse struct {
	ID                   int64      `json:"id"`
	CreatedAt            *time.Time `json:"createdAt"`
	UpdatedAt            *time.Time `json:"updatedAt"`
	GroupIdentifier      string     `json:"groupIdentifier"`
	Description          string     `json:"description"`
	IncludeInIDToken     bool       `json:"includeInIdToken"`
	IncludeInAccessToken bool       `json:"includeInAccessToken"`
	MemberCount          int        `json:"memberCount"`
	ClientMemberCount    int        `json:"clientMemberCount"`
}

// GroupListItemResponse is one group in GET /api/v1/admin/groups, carrying callerCan beside the
// group fields so list and assignment-picker callers can judge administrative groups without a
// detail call per row (#1127 D1).
type GroupListItemResponse struct {
	GroupResponse
	CallerCan GroupCallerCanResponse `json:"callerCan"`
}

type GetGroupsResponse struct {
	Groups []GroupListItemResponse `json:"groups"`
}

type CreateGroupRequest struct {
	GroupIdentifier      string `json:"groupIdentifier"`
	Description          string `json:"description"`
	IncludeInIDToken     bool   `json:"includeInIdToken"`
	IncludeInAccessToken bool   `json:"includeInAccessToken"`
}

type CreateGroupResponse struct {
	Group GroupResponse `json:"group"`
}

// GroupCallerCanResponse reports which guarded actions on a group the caller may take, returned on
// GET /api/v1/admin/groups and GET /api/v1/admin/groups/{id} (#1131, #1127 D1, #1120 decision 11).
// Change keeps the administrative target ceiling alone (settings, attributes and user moves).
// ChangeHoldings and Delete combine that ceiling with the route's write ability and, when the group
// has client members, authserver:manage-clients.
type GroupCallerCanResponse struct {
	Change         bool `json:"change"`
	ChangeHoldings bool `json:"changeHoldings"`
	Delete         bool `json:"delete"`
}

type GetGroupResponse struct {
	Group     GroupResponse          `json:"group"`
	CallerCan GroupCallerCanResponse `json:"callerCan"`
}

type UpdateGroupRequest struct {
	GroupIdentifier      string `json:"groupIdentifier"`
	Description          string `json:"description"`
	IncludeInIDToken     bool   `json:"includeInIdToken"`
	IncludeInAccessToken bool   `json:"includeInAccessToken"`
}

type UpdateGroupResponse struct {
	Group GroupResponse `json:"group"`
}

type AddGroupMemberRequest struct {
	UserID int64 `json:"userId"`
}

type GetGroupMembersResponse struct {
	Members []UserResponse `json:"members"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	Size    int            `json:"size"`
}

type GroupAttributeResponse struct {
	ID                   int64      `json:"id"`
	CreatedAt            *time.Time `json:"createdAt"`
	UpdatedAt            *time.Time `json:"updatedAt"`
	Key                  string     `json:"key"`
	Value                string     `json:"value"`
	IncludeInIDToken     bool       `json:"includeInIdToken"`
	IncludeInAccessToken bool       `json:"includeInAccessToken"`
	GroupID              int64      `json:"groupId"`
}

type GetGroupAttributesResponse struct {
	Attributes []GroupAttributeResponse `json:"attributes"`
}

type GetGroupAttributeResponse struct {
	Attribute GroupAttributeResponse `json:"attribute"`
}

type CreateGroupAttributeRequest struct {
	Key                  string `json:"key"`
	Value                string `json:"value"`
	IncludeInIDToken     bool   `json:"includeInIdToken"`
	IncludeInAccessToken bool   `json:"includeInAccessToken"`
	GroupID              int64  `json:"groupId"`
}

type CreateGroupAttributeResponse struct {
	Attribute GroupAttributeResponse `json:"attribute"`
}

type UpdateGroupAttributeRequest struct {
	Key                  string `json:"key"`
	Value                string `json:"value"`
	IncludeInIDToken     bool   `json:"includeInIdToken"`
	IncludeInAccessToken bool   `json:"includeInAccessToken"`
}

type UpdateGroupAttributeResponse struct {
	Attribute GroupAttributeResponse `json:"attribute"`
}

// UpdateGroupPermissionsRequest replaces the whole set of permissions granted to a group.
// ExpectedPermissionIDs is as on UpdateUserPermissionsRequest (#428).
type UpdateGroupPermissionsRequest struct {
	PermissionIDs         []int64 `json:"permissionIds"`
	ExpectedPermissionIDs []int64 `json:"expectedPermissionIds"`
}

type GetGroupPermissionsResponse struct {
	Group       GroupResponse        `json:"group"`
	Permissions []PermissionResponse `json:"permissions"`
}

// GroupWithPermissionResponse embeds group info and indicates whether
// the group has a specific permission (used for annotated group search).
type GroupWithPermissionResponse struct {
	GroupResponse
	HasPermission bool `json:"hasPermission"`
}

// SearchGroupsWithPermissionAnnotationResponse returns paginated groups
// annotated with whether they have a specific permission assigned.
type SearchGroupsWithPermissionAnnotationResponse struct {
	Groups []GroupWithPermissionResponse `json:"groups"`
	Total  int                           `json:"total"`
	Page   int                           `json:"page"`
	Size   int                           `json:"size"`
}
