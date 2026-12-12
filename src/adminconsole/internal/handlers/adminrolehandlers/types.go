package adminrolehandlers

import (
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

type PageResult struct {
	Page     int
	PageSize int
	Total    int
	Query    string
	Roles    []api.RoleResponse
}

type UsersPageResult struct {
	Page     int
	PageSize int
	Total    int
	Users    []api.UserResponse
}

// UserResult is one user the role's add-users search found, as user-search.js reads it. Each field
// declares the key the script reads, so a Go rename cannot move a wire key (#482 decision 7).
type UserResult struct {
	ID         int64  `json:"Id"`
	Subject    string `json:"Subject"`
	Username   string `json:"Username"`
	Email      string `json:"Email"`
	GivenName  string `json:"GivenName"`
	MiddleName string `json:"MiddleName"`
	FamilyName string `json:"FamilyName"`
	FullName   string `json:"FullName"`
	HoldsRole  bool   `json:"HoldsRole"`
	CanChange  bool   `json:"CanChange"`
}

type UserSearchResult struct {
	Users []UserResult
}

type GroupsPageResult struct {
	Page     int
	PageSize int
	Total    int
	Groups   []api.GroupResponse
}

type ClientsPageResult struct {
	Page     int
	PageSize int
	Total    int
	Clients  []api.ClientResponse
}

// HolderResult is one group or client the role's add search found, as role-holder-search.js reads
// it. Each field declares the key the script reads, so a Go rename cannot move a wire key
// (#482 decision 7).
type HolderResult struct {
	ID          int64  `json:"Id"`
	Identifier  string `json:"Identifier"`
	Description string `json:"Description"`
	HoldsRole   bool   `json:"HoldsRole"`
	CanChange   bool   `json:"CanChange"`
}

type HolderSearchResult struct {
	Holders []HolderResult `json:"Holders"`
}

// roleErrorFields maps the refusals a role's identifier and description form can meet to the field
// each is about.
var roleErrorFields = map[string]string{
	i18n.ErrCodeRoleIdentifierRequired:   "roleIdentifier",
	i18n.ErrCodeRoleIdentifierInUse:      "roleIdentifier",
	i18n.ErrCodeIdentifierInvalidFormat:  "roleIdentifier",
	i18n.ErrCodeIdentifierTooShort:       "roleIdentifier",
	i18n.ErrCodeIdentifierTooLong:        "roleIdentifier",
	i18n.ErrCodeRoleDescriptionTooLong:   "description",
	i18n.ErrCodeDescriptionAngleBrackets: "description",
}

type RolePermissionsDisplay struct {
	RoleID         int64
	RoleIdentifier string
}

type GrantedPermission struct {
	ID               int64
	Scope            string
	IsAdministrative bool
}

type PermissionsPostInput struct {
	PermissionIDs         []int64           `json:"permissionIds"`
	ExpectedPermissionIDs []int64           `json:"expectedPermissionIds"`
	PermissionScopes      map[string]string `json:"permissionScopes"`
}

type PermissionsDraftResult struct {
	Success     bool   `json:"Success"`
	RedirectURL string `json:"redirectUrl"`
}

// RoleVisibleClientChoice is one client offered in a role's Details visibility picker. Unlike
// legal documents, the admin console's own client is included because it can receive roles claims.
type RoleVisibleClientChoice struct {
	ID          int64
	Identifier  string
	Description string
	Selected    bool
}

// NewAdminEntry is one user or client named on the role-permissions confirmation page as becoming
// an administrator when the save adds an administrative permission (#1117 decision 7).
type NewAdminEntry struct {
	Kind        string
	Primary     string
	FullName    string
	Username    string
	Description string
}
