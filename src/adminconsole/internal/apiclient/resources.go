package apiclient

import (
	"context"
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetAllResources retrieves all resources from the auth server
func (c *AuthServerClient) GetAllResources(ctx context.Context, accessToken string) ([]api.ResourceResponse, error) {
	response, err := execute[api.GetResourcesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/resources", c.baseURL),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ResourcesRead},
	})
	if err != nil {
		return nil, err
	}
	return response.Resources, nil
}

// CreateResource creates a new resource via the auth server admin API
func (c *AuthServerClient) CreateResource(ctx context.Context, accessToken string, request *api.CreateResourceRequest) (*api.ResourceResponse, error) {
	response, err := execute[api.CreateResourceResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/resources", c.baseURL),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.ResourcesWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Resource, nil
}

// GetResourceByID retrieves a single resource by ID via the auth server admin API
func (c *AuthServerClient) GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error) {
	response, err := execute[api.GetResourceResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/resources/%d", c.baseURL, resourceID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ResourcesRead},
	})
	if err != nil {
		return nil, err
	}
	return &response.Resource, nil
}

// UpdateResource updates an existing resource via the auth server admin API
func (c *AuthServerClient) UpdateResource(ctx context.Context, accessToken string, resourceID int64, request *api.UpdateResourceRequest) (*api.ResourceResponse, error) {
	response, err := execute[api.UpdateResourceResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/resources/%d", c.baseURL, resourceID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ResourcesWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Resource, nil
}

// DeleteResource deletes a resource via the auth server admin API
func (c *AuthServerClient) DeleteResource(ctx context.Context, accessToken string, resourceID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/resources/%d", c.baseURL, resourceID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ResourcesWrite},
	})
	return err
}
