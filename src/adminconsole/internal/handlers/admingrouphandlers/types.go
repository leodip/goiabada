package admingrouphandlers

import (
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// UserResult is one user the member search found, as the add-members script reads it. Each field
// declares the key the script reads, so a field is respelled without moving its key (#482 decision 7).
// FullName is the name the script draws, written by core/personname; the three names it is written
// from stay under their keys for a page left open across an upgrade (#662 decision 2).
type UserResult struct {
	ID           int64  `json:"Id"`
	Subject      string `json:"Subject"`
	Username     string `json:"Username"`
	Email        string `json:"Email"`
	GivenName    string `json:"GivenName"`
	MiddleName   string `json:"MiddleName"`
	FamilyName   string `json:"FamilyName"`
	FullName     string `json:"FullName"`
	AddedToGroup bool   `json:"AddedToGroup"`
	CanChange    bool   `json:"CanChange"`
}

type SearchResult struct {
	Users []UserResult
}

type PageResult struct {
	Page     int
	PageSize int
	Total    int
	Users    []api.UserResponse
}

type ClientsPageResult struct {
	Page     int
	PageSize int
	Total    int
	Clients  []api.ClientResponse
}

// ClientHolderResult is one client returned by the add-clients search, matching the keys
// role-holder-search.js reads.
type ClientHolderResult struct {
	ID           int64  `json:"Id"`
	Identifier   string `json:"Identifier"`
	Description  string `json:"Description"`
	AddedToGroup bool   `json:"AddedToGroup"`
	CanChange    bool   `json:"CanChange"`
}

type ClientHolderSearchResult struct {
	Holders []ClientHolderResult `json:"Holders"`
}

type PermissionsPostInput struct {
	GroupID                int64   `json:"groupId"`
	AssignedPermissionsIDs []int64 `json:"assignedPermissionsIds"`
	// ExpectedPermissionIDs is the set as the page loaded it, passed through unchanged so the auth
	// server can refuse a save from an outdated page (#428).
	ExpectedPermissionIDs []int64 `json:"expectedPermissionIds"`
}

// RolesPostInput is the group Roles tab's save: the role IDs wanted, the role IDs as the page
// loaded them, and each chosen row's identifier so a refusal can name a role deleted meanwhile.
type RolesPostInput struct {
	RoleIDs         []int64           `json:"roleIds"`
	ExpectedRoleIDs []int64           `json:"expectedRoleIds"`
	RoleIdentifiers map[string]string `json:"roleIdentifiers"`
}

// grantedPermission is a permission a group holds, as the group's permissions tab lists it: the
// permission's id, which the save sends, its scope, resource:permission, which the row shows, and
// whether it confers administrative authority (removable only by full-administrator).
type grantedPermission struct {
	ID               int64
	Scope            string
	IsAdministrative bool
}

// assignedRole is a role a group holds directly, as the group's Roles tab lists it: the role's id,
// which the save sends, and its identifier, which the row shows.
type assignedRole struct {
	ID             int64
	RoleIdentifier string
}

// groupErrorFields maps the refusals a group's settings can meet to the field each is about: the
// identifier the API requires, validates and finds in use, and the description it bounds.
var groupErrorFields = map[string]string{
	i18n.ErrCodeGroupIdentifierRequired:  "groupIdentifier",
	i18n.ErrCodeGroupIdentifierInUse:     "groupIdentifier",
	i18n.ErrCodeIdentifierInvalidFormat:  "groupIdentifier",
	i18n.ErrCodeIdentifierTooShort:       "groupIdentifier",
	i18n.ErrCodeIdentifierTooLong:        "groupIdentifier",
	i18n.ErrCodeGroupDescriptionTooLong:  "description",
	i18n.ErrCodeDescriptionAngleBrackets: "description",
}
