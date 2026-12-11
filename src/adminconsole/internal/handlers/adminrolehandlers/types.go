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
}

type UserSearchResult struct {
	Users []UserResult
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
