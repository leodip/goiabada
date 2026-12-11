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
