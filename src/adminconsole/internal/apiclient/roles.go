package apiclient

import (
	"context"
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/core/api"
)

func (c *AuthServerClient) GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error) {
	response, err := execute[api.GetRolesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles", c.baseURL),
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, err
	}
	return response.Roles, nil
}

func (c *AuthServerClient) CreateRole(ctx context.Context, accessToken string, request *api.CreateRoleRequest) (*api.RoleResponse, error) {
	response, err := execute[api.CreateRoleResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/roles", c.baseURL),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
	})
	if err != nil {
		return nil, err
	}
	return &response.Role, nil
}

func (c *AuthServerClient) GetRoleByID(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, error) {
	response, err := execute[api.GetRoleResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d", c.baseURL, roleID),
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, err
	}
	return &response.Role, nil
}

func (c *AuthServerClient) UpdateRole(ctx context.Context, accessToken string, roleID int64, request *api.UpdateRoleRequest) (*api.RoleResponse, error) {
	response, err := execute[api.UpdateRoleResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d", c.baseURL, roleID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, err
	}
	return &response.Role, nil
}

func (c *AuthServerClient) DeleteRole(ctx context.Context, accessToken string, roleID int64, expectedUserCount, expectedGroupCount, expectedClientCount int) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method: "DELETE",
		url: fmt.Sprintf("%s/api/v1/admin/roles/%d?expectedUserCount=%d&expectedGroupCount=%d&expectedClientCount=%d",
			c.baseURL, roleID, expectedUserCount, expectedGroupCount, expectedClientCount),
		successStatus: http.StatusOK,
	})
	return err
}
