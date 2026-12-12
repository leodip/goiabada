package apimapping

import (
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
)

// ToPermissionRouteResponses converts persistence routes to their wire representation (#1121).
func ToPermissionRouteResponses(routes []record.PermissionRoute) []api.PermissionRouteResponse {
	result := make([]api.PermissionRouteResponse, len(routes))
	for i, rt := range routes {
		result[i] = api.PermissionRouteResponse{
			Kind:            string(rt.Kind),
			RoleID:          rt.RoleID,
			RoleIdentifier:  rt.RoleIdentifier,
			GroupID:         rt.GroupID,
			GroupIdentifier: rt.GroupIdentifier,
		}
	}
	return result
}

// ToEffectivePermissionResponses converts paged effective permissions to their wire
// representation, always returning a non-nil slice so empty pages serialize as [] (#1121).
func ToEffectivePermissionResponses(perms []record.EffectivePermission) []api.EffectivePermissionResponse {
	result := make([]api.EffectivePermissionResponse, len(perms))
	for i, p := range perms {
		result[i] = api.EffectivePermissionResponse{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
			ResourceID:           p.ResourceID,
			ResourceIdentifier:   p.ResourceIdentifier,
			Routes:               ToPermissionRouteResponses(p.Routes),
		}
	}
	return result
}
