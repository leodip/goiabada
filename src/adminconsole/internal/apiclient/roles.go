package apiclient

import (
	"context"
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetRoles retrieves all roles together with each role's callerCan permissions and new-user default
// eligibility (#1127 D1, #1122 decision 12).
func (c *AuthServerClient) GetRoles(ctx context.Context, accessToken string) ([]api.RoleListItemResponse, error) {
	response, err := execute[api.GetRolesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles", c.baseURL),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesRead},
	})
	if err != nil {
		return nil, err
	}
	return response.Roles, nil
}

func (c *AuthServerClient) GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error) {
	items, err := c.GetRoles(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	roles := make([]api.RoleResponse, len(items))
	for i, item := range items {
		roles[i] = item.RoleResponse
	}
	return roles, nil
}

func (c *AuthServerClient) CreateRole(ctx context.Context, accessToken string, request *api.CreateRoleRequest) (*api.RoleResponse, error) {
	response, err := execute[api.CreateRoleResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/roles", c.baseURL),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.RolesWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Role, nil
}

// GetRole retrieves one role together with its callerCan permissions (#1127 decision 13).
func (c *AuthServerClient) GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error) {
	return execute[api.GetRoleResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d", c.baseURL, roleID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesRead},
	})
}

func (c *AuthServerClient) GetRoleByID(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, error) {
	response, err := c.GetRole(ctx, accessToken, roleID)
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
		abilities:     []abilities.Ability{abilities.RolesWrite},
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
		abilities:     []abilities.Ability{abilities.RolesWrite},
	})
	return err
}

func (c *AuthServerClient) GetRoleUsers(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.UserResponse, int, error) {
	response, err := execute[api.GetRoleUsersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/users?page=%d&size=%d", c.baseURL, roleID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessRead},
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
		abilities:     []abilities.Ability{abilities.UsersAccessWrite},
	})
	return err
}

func (c *AuthServerClient) RemoveRoleUser(ctx context.Context, accessToken string, roleID, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/users/%d", c.baseURL, roleID, userID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessWrite},
	})
	return err
}

func (c *AuthServerClient) GetUserRoles(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.RoleResponse, error) {
	response, err := execute[api.GetUserRolesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/roles", c.baseURL, userID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.User, response.Roles, nil
}

func (c *AuthServerClient) UpdateUserRoles(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserRolesRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/roles", c.baseURL, userID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessWrite},
	})
	return err
}

func (c *AuthServerClient) GetGroupRoles(ctx context.Context, accessToken string, groupID int64) (*api.GroupResponse, []api.RoleResponse, error) {
	response, err := execute[api.GetGroupRolesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/roles", c.baseURL, groupID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.Group, response.Roles, nil
}

func (c *AuthServerClient) UpdateGroupRoles(ctx context.Context, accessToken string, groupID int64, request *api.UpdateGroupRolesRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/roles", c.baseURL, groupID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsAccessWrite},
	})
	return err
}

func (c *AuthServerClient) GetClientRoles(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.RoleResponse, error) {
	response, err := execute[api.GetClientRolesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/clients/%d/roles", c.baseURL, clientID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.Client, response.Roles, nil
}

func (c *AuthServerClient) UpdateClientRoles(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientRolesRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/clients/%d/roles", c.baseURL, clientID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	return err
}

func (c *AuthServerClient) GetRoleGroups(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.GroupResponse, int, error) {
	response, err := execute[api.GetRoleGroupsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/groups?page=%d&size=%d", c.baseURL, roleID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Groups, response.Total, nil
}

func (c *AuthServerClient) AddRoleGroup(ctx context.Context, accessToken string, roleID, groupID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/groups", c.baseURL, roleID),
		jsonBody:      api.AddRoleGroupRequest{GroupID: groupID},
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.GroupsAccessWrite},
	})
	return err
}

func (c *AuthServerClient) RemoveRoleGroup(ctx context.Context, accessToken string, roleID, groupID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/groups/%d", c.baseURL, roleID, groupID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsAccessWrite},
	})
	return err
}

func (c *AuthServerClient) GetRoleClients(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.ClientResponse, int, error) {
	response, err := execute[api.GetRoleClientsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/clients?page=%d&size=%d", c.baseURL, roleID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Clients, response.Total, nil
}

func (c *AuthServerClient) AddRoleClient(ctx context.Context, accessToken string, roleID, clientID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/clients", c.baseURL, roleID),
		jsonBody:      api.AddRoleClientRequest{ClientID: clientID},
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	return err
}

func (c *AuthServerClient) RemoveRoleClient(ctx context.Context, accessToken string, roleID, clientID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/clients/%d", c.baseURL, roleID, clientID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	return err
}

func (c *AuthServerClient) GetRolesByPermission(ctx context.Context, accessToken string, permissionID int64, page, size int) ([]api.RoleResponse, int, error) {
	response, err := execute[api.GetRolesByPermissionResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/permissions/%d/roles?page=%d&size=%d", c.baseURL, permissionID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Roles, response.Total, nil
}

func (c *AuthServerClient) GetRolePermissions(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, []api.PermissionResponse, error) {
	response, err := execute[api.GetRolePermissionsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/permissions", c.baseURL, roleID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.Role, response.Permissions, nil
}

func (c *AuthServerClient) UpdateRolePermissions(ctx context.Context, accessToken string, roleID int64, request *api.UpdateRolePermissionsRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/permissions", c.baseURL, roleID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesWrite},
	})
	return err
}

func (c *AuthServerClient) GetRoleReach(ctx context.Context, accessToken string, roleID int64, page, size int) (*api.GetRoleReachResponse, error) {
	response, err := execute[api.GetRoleReachResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/reach?page=%d&size=%d", c.baseURL, roleID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesReachRead},
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (c *AuthServerClient) GetRoleHolders(ctx context.Context, accessToken string, roleID int64, page, clientsPage, size int) (*api.GetHoldersResponse, error) {
	return execute[api.GetHoldersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/roles/%d/holders?page=%d&clientsPage=%d&size=%d", c.baseURL, roleID, page, clientsPage, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.RolesHoldersRead},
	})
}
