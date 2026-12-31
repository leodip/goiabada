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

// GroupListItemResponse is one group in GET /api/v1/admin/groups, carrying callerCan and
// eligibleForNewUserDefaults beside the group fields so list and picker callers can judge
// administrative groups without a detail call per row (#1127 D1, #1122 decision 12).
type GroupListItemResponse struct {
	GroupResponse
	CallerCan                  GroupCallerCanResponse `json:"callerCan"`
	EligibleForNewUserDefaults bool                   `json:"eligibleForNewUserDefaults"`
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

// ExpectedGroupSettings carries the group's settings as the caller last read them from
// GET /api/v1/admin/groups/{id}. PUT /api/v1/admin/groups/{id} compares every field byte-for-byte
// under the administrators' lock before writing (#1202 decision 6).
type ExpectedGroupSettings struct {
	GroupIdentifier      string `json:"groupIdentifier"`
	Description          string `json:"description"`
	IncludeInIDToken     bool   `json:"includeInIdToken"`
	IncludeInAccessToken bool   `json:"includeInAccessToken"`
}

type UpdateGroupRequest struct {
	GroupIdentifier      string                 `json:"groupIdentifier" put:"required"`
	Description          string                 `json:"description" put:"required"`
	IncludeInIDToken     bool                   `json:"includeInIdToken" put:"required"`
	IncludeInAccessToken bool                   `json:"includeInAccessToken" put:"required"`
	ExpectedSettings     *ExpectedGroupSettings `json:"expectedSettings,omitempty" put:"required"`
}

type UpdateGroupResponse struct {
	Group GroupResponse `json:"group"`
}

type AddGroupMemberRequest struct {
	UserID int64 `json:"userId"`
}

// AddGroupClientMemberRequest adds one client to a group on
// POST /api/v1/admin/groups/{id}/client-members (#1120 decision 7).
type AddGroupClientMemberRequest struct {
	ClientID int64 `json:"clientId"`
}

type GetGroupMembersResponse struct {
	Members []UserResponse `json:"members"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	Size    int            `json:"size"`
}

// GetGroupClientMembersResponse returns a page of clients belonging to a group, separate from
// user members on GET /api/v1/admin/groups/{id}/members (#1120 decision 7).
type GetGroupClientMembersResponse struct {
	Members []ClientResponse `json:"members"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	Size    int              `json:"size"`
}

// GroupHoldingsCallerCanResponse reports the single client-membership decision returned beside the
// limited holdings preview on GET /api/v1/admin/groups/{id}/holdings (#1120 decision 10).
// ChangeClientMembers is false only when the administrative policy would refuse moving clients on
// this group with MANAGE_SCOPE_REQUIRED; combine it with the client's callerCan.change and the
// clients.write ability.
type GroupHoldingsCallerCanResponse struct {
	ChangeClientMembers bool `json:"changeClientMembers"`
}

// GetGroupHoldingsResponse is the limited holdings preview answered by
// GET /api/v1/admin/groups/{id}/holdings: narrow group identity, the group's own permissions, its
// assigned roles, and the caller's single client-membership decision (#1120 decisions 8 and 10).
type GetGroupHoldingsResponse struct {
	Group       LookupGroupResponse            `json:"group"`
	Permissions []PermissionResponse           `json:"permissions"`
	Roles       []RoleResponse                 `json:"roles"`
	CallerCan   GroupHoldingsCallerCanResponse `json:"callerCan"`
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
	Key                  string `json:"key" put:"required"`
	Value                string `json:"value" put:"required"`
	IncludeInIDToken     bool   `json:"includeInIdToken" put:"required"`
	IncludeInAccessToken bool   `json:"includeInAccessToken" put:"required"`
}

type UpdateGroupAttributeResponse struct {
	Attribute GroupAttributeResponse `json:"attribute"`
}

// UpdateGroupPermissionsRequest replaces the whole set of permissions granted to a group.
// ExpectedPermissionIDs is as on UpdateUserPermissionsRequest (#428).
type UpdateGroupPermissionsRequest struct {
	PermissionIDs         []int64 `json:"permissionIds" put:"required"`
	ExpectedPermissionIDs []int64 `json:"expectedPermissionIds" put:"required"`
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
