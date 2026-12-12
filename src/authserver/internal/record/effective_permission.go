package record

// PermissionRouteKind identifies how a holder obtains a permission or role (#1121).
type PermissionRouteKind string

const (
	PermissionRouteKindDirect    PermissionRouteKind = "direct"
	PermissionRouteKindRole      PermissionRouteKind = "role"
	PermissionRouteKindGroup     PermissionRouteKind = "group"
	PermissionRouteKindGroupRole PermissionRouteKind = "group_role"
)

// PermissionRoute is one distinct path through which a user, client or group holds a permission
// or role (#1121). Direct leaves RoleID/GroupID zero; role sets RoleID/RoleIdentifier; group sets
// GroupID/GroupIdentifier; group_role sets both.
type PermissionRoute struct {
	Kind            PermissionRouteKind
	RoleID          int64
	RoleIdentifier  string
	GroupID         int64
	GroupIdentifier string
}

// EffectivePermission is one distinct permission held by a user or client together with every
// distinct route through which it is held (#1121).
type EffectivePermission struct {
	ID                   int64
	PermissionIdentifier string
	Description          string
	ResourceID           int64
	ResourceIdentifier   string
	Routes               []PermissionRoute
}
