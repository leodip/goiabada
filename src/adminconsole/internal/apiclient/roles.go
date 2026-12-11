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

func (c *AuthServerClient) GetRoleUsers(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.UserResponse, int, error) {
	response, err := execute[api.GetRoleUsersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/users?page=%d&size=%d", c.baseURL, roleID, page, size),
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Users, response.Total, nil
}

func (c *AuthServerClient) AddRoleUser(ctx context.Context, accessToken string, roleID, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/users", c.baseURL, roleID),
		jsonBody:      api.AddRoleUserRequest{UserID: userID},
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
	})
	return err
}

func (c *AuthServerClient) RemoveRoleUser(ctx context.Context, accessToken string, roleID, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/users/%d", c.baseURL, roleID, userID),
		successStatus: http.StatusOK,
	})
	return err
}

func (c *AuthServerClient) GetUserRoles(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.RoleResponse, error) {
	response, err := execute[api.GetUserRolesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/roles", c.baseURL, userID),
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.User, response.Roles, nil
}
