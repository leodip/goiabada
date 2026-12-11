package handlers

import "github.com/leodip/goiabada/core/api"

type GetPermissionsResult struct {
	Permissions []api.LookupPermissionResponse
}
