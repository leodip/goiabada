package apimapping

import (
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
)

// ToLookupResourceResponses projects resources to their names-only lookup shape, always returning
// a non-nil slice so an empty result marshals as [] rather than null (#1131).
func ToLookupResourceResponses(resources []record.Resource) []api.LookupResourceResponse {
	responses := make([]api.LookupResourceResponse, 0, len(resources))
	for i := range resources {
		responses = append(responses, api.LookupResourceResponse{
			ID:                 resources[i].ID,
			ResourceIdentifier: resources[i].ResourceIdentifier,
			Description:        resources[i].Description,
		})
	}
	return responses
}

// ToLookupPermissionResponses projects permissions to their names-only lookup shape, carrying no
// resource details or rename metadata, and always returning a non-nil slice (#1131).
func ToLookupPermissionResponses(permissions []record.Permission) []api.LookupPermissionResponse {
	responses := make([]api.LookupPermissionResponse, 0, len(permissions))
	for i := range permissions {
		responses = append(responses, api.LookupPermissionResponse{
			ID:                   permissions[i].ID,
			PermissionIdentifier: permissions[i].PermissionIdentifier,
			Description:          permissions[i].Description,
		})
	}
	return responses
}

// ToLookupClientResponses projects clients to their names-only lookup shape, always returning a
// non-nil slice (#1131).
func ToLookupClientResponses(clients []record.Client) []api.LookupClientResponse {
	responses := make([]api.LookupClientResponse, 0, len(clients))
	for i := range clients {
		responses = append(responses, api.LookupClientResponse{
			ID:                  clients[i].ID,
			ClientIdentifier:    clients[i].ClientIdentifier,
			Description:         clients[i].Description,
			IsSystemLevelClient: clients[i].IsSystemLevelClient(),
		})
	}
	return responses
}

// ToLookupBrandResponses projects brands to their names-only lookup shape, marking the brand whose
// id matches defaultBrandID as default, and always returning a non-nil slice (#1131).
func ToLookupBrandResponses(brands []record.Brand, defaultBrandID int64) []api.LookupBrandResponse {
	responses := make([]api.LookupBrandResponse, 0, len(brands))
	for i := range brands {
		responses = append(responses, api.LookupBrandResponse{
			ID:        brands[i].ID,
			Name:      brands[i].Name,
			IsDefault: defaultBrandID != 0 && brands[i].ID == defaultBrandID,
		})
	}
	return responses
}
