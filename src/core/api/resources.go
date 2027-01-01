package api

import "time"

type ResourceResponse struct {
	ID                 int64  `json:"id"`
	ResourceIdentifier string `json:"resourceIdentifier"`
	Description        string `json:"description"`
	// IsSystemLevelResource travels because the API enforces it and a consumer has to mirror it:
	// the resource handlers refuse a rename and a delete on a system-level resource, and the admin
	// console disables those controls to match. It is on the wire rather than recomputed by each
	// consumer, the way IsSystemLevelClient already is, because a local copy of the rule can
	// disagree with the server's and offer a control the API then refuses (#350).
	IsSystemLevelResource bool `json:"isSystemLevelResource"`
}

type GetResourcesResponse struct {
	Resources []ResourceResponse `json:"resources"`
}

// CreateResourceRequest is used to create a new resource via the admin API.
// Validation (required fields, identifier format, uniqueness, description length)
// is performed by the authserver.
type CreateResourceRequest struct {
	ResourceIdentifier string `json:"resourceIdentifier"`
	Description        string `json:"description"`
}

type CreateResourceResponse struct {
	Resource ResourceResponse `json:"resource"`
}

// GetResourceResponse returns the details of a single resource
type GetResourceResponse struct {
	Resource ResourceResponse `json:"resource"`
}

// ExpectedResourceSettings carries the resource's settings as the caller last read them from
// GET /api/v1/admin/resources/{id}. PUT /api/v1/admin/resources/{id} compares every field
// byte-for-byte under the locking resource read before writing (#1202 decision 6).
type ExpectedResourceSettings struct {
	ResourceIdentifier string `json:"resourceIdentifier"`
	Description        string `json:"description"`
}

// UpdateResourceRequest is used to update an existing resource via the admin API.
// Validation (required fields, identifier format, uniqueness, description length)
// is performed by the authserver.
type UpdateResourceRequest struct {
	ResourceIdentifier string                    `json:"resourceIdentifier" put:"required"`
	Description        string                    `json:"description" put:"required"`
	ExpectedSettings   *ExpectedResourceSettings `json:"expectedSettings,omitempty" put:"required"`
}

// UpdateResourceResponse returns the updated resource
type UpdateResourceResponse struct {
	Resource ResourceResponse `json:"resource"`
}

type PermissionResponse struct {
	ID                   int64            `json:"id"`
	PermissionIdentifier string           `json:"permissionIdentifier"`
	Description          string           `json:"description"`
	ResourceID           int64            `json:"resourceId"`
	Resource             ResourceResponse `json:"resource"`
}

// ResourcePermissionResponse is one entry of GET /api/v1/admin/resources/{resourceId}/permissions.
// It extends PermissionResponse with optional upgrade-rename metadata that belongs to that
// operation alone; user, group, client and role permission reads and user export keep
// PermissionResponse (#1126 decision 20).
type ResourcePermissionResponse struct {
	PermissionResponse
	RenamedFrom string     `json:"renamedFrom,omitempty"`
	RenamedAt   *time.Time `json:"renamedAt,omitempty"`
}

type GetPermissionsByResourceResponse struct {
	Permissions []ResourcePermissionResponse `json:"permissions"`
}

// UpdateResourcePermissionsRequest replaces the set of permission definitions
// for a resource. The auth server validates, sanitizes, applies create/update/delete,
// and audits.
//
// ExpectedPermissions is the resource's permissions as the caller last read them, each entry's id,
// identifier and description as stored, required and compared as ExpectedPermissionIDs is on
// UpdateUserPermissionsRequest: absent or null is refused, [] means the caller read none, and a
// stored list that differs answers 409 CONCURRENT_UPDATE (#428).
type UpdateResourcePermissionsRequest struct {
	Permissions         []ResourcePermissionUpsert `json:"permissions" put:"required"`
	ExpectedPermissions []ResourcePermissionUpsert `json:"expectedPermissions" put:"required"`
}

// ResourcePermissionUpsert represents a permission to create or update.
// If ID <= 0 or omitted, a new permission is created.
type ResourcePermissionUpsert struct {
	ID                   int64  `json:"id,omitempty"`
	PermissionIdentifier string `json:"permissionIdentifier"`
	Description          string `json:"description"`
}

// GetUsersByPermissionResponse returns users that have a given permission
// with pagination metadata.
type GetUsersByPermissionResponse struct {
	Users []UserResponse `json:"users"`
	Total int            `json:"total"`
	Page  int            `json:"page"`
	Size  int            `json:"size"`
}
