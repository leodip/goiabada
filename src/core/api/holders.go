package api

// Values HolderResponse.Kind may take.
const (
	HolderKindUser   = "user"
	HolderKindGroup  = "group"
	HolderKindClient = "client"
)

// HolderResponse is one distinct user, group or client holding a role or permission, together
// with every distinct route through which it is held (#1121).
type HolderResponse struct {
	Subject                  string                    `json:"subject,omitempty"`
	Kind                     string                    `json:"kind"`
	ID                       int64                     `json:"id"`
	Email                    string                    `json:"email,omitempty"`
	Username                 string                    `json:"username,omitempty"`
	GivenName                string                    `json:"givenName,omitempty"`
	MiddleName               string                    `json:"middleName,omitempty"`
	FamilyName               string                    `json:"familyName,omitempty"`
	GroupIdentifier          string                    `json:"groupIdentifier,omitempty"`
	ClientIdentifier         string                    `json:"clientIdentifier,omitempty"`
	Description              string                    `json:"description,omitempty"`
	Enabled                  *bool                     `json:"enabled,omitempty"`
	IsPublic                 *bool                     `json:"isPublic,omitempty"`
	ClientCredentialsEnabled *bool                     `json:"clientCredentialsEnabled,omitempty"`
	Routes                   []PermissionRouteResponse `json:"routes"`
}

// HolderPartResponse is one independently paged part of a holders response (#1121).
// Holders is an empty array when there are none, never null.
type HolderPartResponse struct {
	Holders []HolderResponse `json:"holders"`
	Total   int              `json:"total"`
	Page    int              `json:"page"`
	Size    int              `json:"size"`
}

// GetHoldersResponse is the response of GET /api/v1/admin/roles/{id}/holders and
// GET /api/v1/admin/permissions/{id}/holders (#1121). Each part is present only when the caller
// holds the ability that opens it (users.access.read for usersAndGroups, clients.read for clients).
type GetHoldersResponse struct {
	UsersAndGroups *HolderPartResponse `json:"usersAndGroups,omitempty"`
	Clients        *HolderPartResponse `json:"clients,omitempty"`
}
