package apiclient

import (
	"context"
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// The four names-only lookups (#1131 decision 6, #1127 decision 14): short lists for cross-area
// choices, answering only the fields needed to pick an entry rather than opening another area's
// full read.

// GetLookupResources reads the names-only resource list for permission and introspection pickers.
func (c *AuthServerClient) GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error) {
	response, err := execute[api.GetLookupResourcesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/lookups/resources", c.baseURL),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LookupPermissions},
	})
	if err != nil {
		return nil, err
	}
	return response.Resources, nil
}

// GetLookupResourcePermissions reads the names-only permissions of one resource for permission pickers.
func (c *AuthServerClient) GetLookupResourcePermissions(ctx context.Context, accessToken string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	response, err := execute[api.GetLookupPermissionsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/lookups/resources/%d/permissions", c.baseURL, resourceID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LookupPermissions},
	})
	if err != nil {
		return nil, err
	}
	return response.Permissions, nil
}

// GetLookupClients reads the names-only client list for legal document app selection and role
// visibility selection.
func (c *AuthServerClient) GetLookupClients(ctx context.Context, accessToken string) ([]api.LookupClientResponse, error) {
	response, err := execute[api.GetLookupClientsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/lookups/clients", c.baseURL),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LookupClients},
	})
	if err != nil {
		return nil, err
	}
	return response.Clients, nil
}

// GetLookupBrands reads the names-only brand list, default marked, for a client's Brand select.
func (c *AuthServerClient) GetLookupBrands(ctx context.Context, accessToken string) ([]api.LookupBrandResponse, error) {
	response, err := execute[api.GetLookupBrandsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/lookups/brands", c.baseURL),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LookupBrands},
	})
	if err != nil {
		return nil, err
	}
	return response.Brands, nil
}
