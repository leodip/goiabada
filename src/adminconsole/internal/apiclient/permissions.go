package apiclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetUserPermissions retrieves user permissions from the auth server, two values out of one
// envelope: the user the endpoint resolved and the permissions it holds.
func (c *AuthServerClient) GetUserPermissions(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.PermissionResponse, error) {
	response, err := execute[api.GetUserPermissionsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/permissions", c.baseURL, userID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.User, response.Permissions, nil
}

// GetUserEffectivePermissions retrieves a paged list of every permission a user holds together
// with every route through which each permission is held (#1121).
func (c *AuthServerClient) GetUserEffectivePermissions(ctx context.Context, accessToken string, userID int64, page, size int) (*api.GetEffectivePermissionsResponse, error) {
	return execute[api.GetEffectivePermissionsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/effective-permissions?page=%d&size=%d", c.baseURL, userID, page, size),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessRead},
	})
}

// UpdateUserPermissions updates user permissions via the auth server
func (c *AuthServerClient) UpdateUserPermissions(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserPermissionsRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/permissions", c.baseURL, userID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessWrite},
	})
	return err
}

// GetPermissionsByResource retrieves permissions for a specific resource from the auth server
func (c *AuthServerClient) GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error) {
	response, err := execute[api.GetPermissionsByResourceResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/resources/%d/permissions", c.baseURL, resourceID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ResourcesRead},
	})
	if err != nil {
		return nil, err
	}
	return response.Permissions, nil
}

// UpdateResourcePermissions replaces the full set of permission definitions for a resource
func (c *AuthServerClient) UpdateResourcePermissions(ctx context.Context, accessToken string, resourceID int64, request *api.UpdateResourcePermissionsRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/resources/%d/permissions", c.baseURL, resourceID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ResourcesWrite},
	})
	return err
}

// GetUsersByPermission retrieves users that have the given permission with pagination
func (c *AuthServerClient) GetUsersByPermission(ctx context.Context, accessToken string, permissionID int64, page, size int) ([]api.UserResponse, int, error) {
	response, err := execute[api.GetUsersByPermissionResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/permissions/%d/users?page=%d&size=%d", c.baseURL, permissionID, page, size),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Users, response.Total, nil
}

// SearchUsersWithPermissionAnnotation searches users and annotates with HasPermission for a permissionID
func (c *AuthServerClient) SearchUsersWithPermissionAnnotation(ctx context.Context, accessToken string, permissionID int64, query string, page, size int) ([]api.UserWithPermissionResponse, int, error) {
	base := fmt.Sprintf("%s/api/v1/admin/users/search?annotatePermissionId=%d&page=%d&size=%d", c.baseURL, permissionID, page, size)
	if query != "" {
		base = base + "&query=" + url.QueryEscape(query)
	}

	// No Content-Type: this request carries no body and has never set the header.
	response, err := execute[api.SearchUsersWithPermissionAnnotationResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           base,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersFind, abilities.UsersAccessRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Users, response.Total, nil
}

// GetPermissionHolders retrieves authorized holder parts (users and groups, and/or clients) for a
// permission, always sending both page and clientsPage explicitly (#1121).
func (c *AuthServerClient) GetPermissionHolders(ctx context.Context, accessToken string, permissionID int64, page, clientsPage, size int) (*api.GetHoldersResponse, error) {
	return execute[api.GetHoldersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/permissions/%d/holders?page=%d&clientsPage=%d&size=%d", c.baseURL, permissionID, page, clientsPage, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.PermissionsHoldersRead},
	})
}
