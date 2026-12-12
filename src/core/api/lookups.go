package api

// LookupResourceResponse is one entry of GET /api/v1/admin/lookups/resources: only the fields a
// caller needs to offer a resource choice without opening the full resources read (#1131).
type LookupResourceResponse struct {
	ID                 int64  `json:"id"`
	ResourceIdentifier string `json:"resourceIdentifier"`
	Description        string `json:"description"`
}

// GetLookupResourcesResponse is the whole, sorted list answered by
// GET /api/v1/admin/lookups/resources.
type GetLookupResourcesResponse struct {
	Resources []LookupResourceResponse `json:"resources"`
}

// LookupPermissionResponse is one entry of GET /api/v1/admin/lookups/resources/{id}/permissions:
// only the fields a caller needs to offer a permission choice, carrying no rename metadata (#1131).
type LookupPermissionResponse struct {
	ID                   int64  `json:"id"`
	PermissionIdentifier string `json:"permissionIdentifier"`
	Description          string `json:"description"`
}

// GetLookupPermissionsResponse is the whole, sorted list answered by
// GET /api/v1/admin/lookups/resources/{id}/permissions.
type GetLookupPermissionsResponse struct {
	Permissions []LookupPermissionResponse `json:"permissions"`
}

// LookupClientResponse is one entry of GET /api/v1/admin/lookups/clients: only the fields a caller
// needs to offer a client choice without reading redirect URIs or other client settings (#1131).
type LookupClientResponse struct {
	ID                  int64  `json:"id"`
	ClientIdentifier    string `json:"clientIdentifier"`
	Description         string `json:"description"`
	IsSystemLevelClient bool   `json:"isSystemLevelClient"`
}

// GetLookupClientsResponse is the whole, sorted list answered by GET /api/v1/admin/lookups/clients.
type GetLookupClientsResponse struct {
	Clients []LookupClientResponse `json:"clients"`
}

// LookupBrandResponse is one entry of GET /api/v1/admin/lookups/brands: only the fields a caller
// needs to offer a brand choice without reading a brand's full configuration (#1131).
type LookupBrandResponse struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	IsDefault bool   `json:"isDefault"`
}

// GetLookupBrandsResponse is the whole, sorted list answered by GET /api/v1/admin/lookups/brands.
type GetLookupBrandsResponse struct {
	Brands []LookupBrandResponse `json:"brands"`
}

// LookupGroupResponse is one entry of GET /api/v1/admin/lookups/groups, of the narrow group
// identity on GET /api/v1/admin/groups/{id}/holdings, and of GET /api/v1/admin/clients/{id}/groups:
// only the fields a caller needs to identify or offer a group choice without reading settings,
// attributes, or member counts (#1120 decisions 7 and 8).
type LookupGroupResponse struct {
	ID              int64  `json:"id"`
	GroupIdentifier string `json:"groupIdentifier"`
	Description     string `json:"description"`
}

// GetLookupGroupsResponse is the whole, sorted list answered by GET /api/v1/admin/lookups/groups.
type GetLookupGroupsResponse struct {
	Groups []LookupGroupResponse `json:"groups"`
}
