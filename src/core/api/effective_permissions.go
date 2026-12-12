package api

// Values PermissionRouteResponse.Kind may take.
const (
	PermissionRouteKindDirect    = "direct"
	PermissionRouteKindRole      = "role"
	PermissionRouteKindGroup     = "group"
	PermissionRouteKindGroupRole = "group_role"
)

// PermissionRouteResponse is one route through which a user, client or group holds a permission
// or role (#1121). Direct carries neither intermediary; role carries only roleId and
// roleIdentifier; group carries only groupId and groupIdentifier; group_role carries both.
type PermissionRouteResponse struct {
	Kind            string `json:"kind"`
	RoleID          int64  `json:"roleId,omitempty"`
	RoleIdentifier  string `json:"roleIdentifier,omitempty"`
	GroupID         int64  `json:"groupId,omitempty"`
	GroupIdentifier string `json:"groupIdentifier,omitempty"`
}

// EffectivePermissionResponse is one distinct permission held by a user or client together with
// every route through which it is held (#1121).
type EffectivePermissionResponse struct {
	ID                   int64                     `json:"id"`
	PermissionIdentifier string                    `json:"permissionIdentifier"`
	Description          string                    `json:"description"`
	ResourceID           int64                     `json:"resourceId"`
	ResourceIdentifier   string                    `json:"resourceIdentifier"`
	Routes               []PermissionRouteResponse `json:"routes"`
}

// GetEffectivePermissionsResponse is one paged page of effective permissions for a user or client
// (#1121). Permissions is an empty array when there are none, never null.
type GetEffectivePermissionsResponse struct {
	Permissions []EffectivePermissionResponse `json:"permissions"`
	Total       int                           `json:"total"`
	Page        int                           `json:"page"`
	Size        int                           `json:"size"`
}
