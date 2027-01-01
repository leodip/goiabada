package apiclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetGroups retrieves all groups together with each group's callerCan permissions and new-user
// default eligibility (#1127 D1, #1122 decision 12).
func (c *AuthServerClient) GetGroups(ctx context.Context, accessToken string) ([]api.GroupListItemResponse, error) {
	// No Content-Type: this request carries no body and has never set the header.
	response, err := execute[api.GetGroupsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups", c.baseURL),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsRead},
	})
	if err != nil {
		return nil, err
	}
	return response.Groups, nil
}

func (c *AuthServerClient) GetAllGroups(ctx context.Context, accessToken string) ([]api.GroupResponse, error) {
	items, err := c.GetGroups(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	groups := make([]api.GroupResponse, len(items))
	for i, item := range items {
		groups[i] = item.GroupResponse
	}
	return groups, nil
}

func (c *AuthServerClient) CreateGroup(ctx context.Context, accessToken string, request *api.CreateGroupRequest) (*api.GroupResponse, error) {
	response, err := execute[api.CreateGroupResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/groups", c.baseURL),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.GroupsWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Group, nil
}

// GetGroup retrieves one group together with its callerCan permissions (#1127 decision 13).
func (c *AuthServerClient) GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error) {
	return execute[api.GetGroupResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d", c.baseURL, groupID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsRead},
	})
}

// GetGroupHoldings retrieves the limited holdings preview of one group: narrow group identity, its
// own permissions, its roles, and callerCan.changeClientMembers (#1120 decisions 8 and 10).
func (c *AuthServerClient) GetGroupHoldings(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupHoldingsResponse, error) {
	return execute[api.GetGroupHoldingsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/holdings", c.baseURL, groupID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsHoldingsRead},
	})
}

// GetGroupByID returns the group by ID. The member count used to be a second return value, because
// the record.Group this rebuilt did not carry one. api.GroupResponse does, filled by the same
// handler from the same query, so the delete page reads it off the response like every other field
// (#350).
func (c *AuthServerClient) GetGroupByID(ctx context.Context, accessToken string, groupID int64) (*api.GroupResponse, error) {
	response, err := c.GetGroup(ctx, accessToken, groupID)
	if err != nil {
		return nil, err
	}
	return &response.Group, nil
}

func (c *AuthServerClient) UpdateGroup(ctx context.Context, accessToken string, groupID int64, request *api.UpdateGroupRequest) (*api.GroupResponse, error) {
	response, err := execute[api.UpdateGroupResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d", c.baseURL, groupID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Group, nil
}

func (c *AuthServerClient) DeleteGroup(ctx context.Context, accessToken string, groupID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d", c.baseURL, groupID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsWrite},
	})
	return err
}

// GetUserGroups answers two values out of one envelope: the user the endpoint resolved and the
// groups it holds. UpdateUserGroups below returns the same envelope for the same reason.
func (c *AuthServerClient) GetUserGroups(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.GroupResponse, error) {
	response, err := execute[api.GetUserGroupsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/groups", c.baseURL, userID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.User, response.Groups, nil
}

func (c *AuthServerClient) GetGroupMembers(ctx context.Context, accessToken string, groupID int64, page, size int) ([]api.UserResponse, int, error) {
	response, err := execute[api.GetGroupMembersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/members?page=%d&size=%d", c.baseURL, groupID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Members, response.Total, nil
}

func (c *AuthServerClient) AddUserToGroup(ctx context.Context, accessToken string, groupID int64, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/members", c.baseURL, groupID),
		jsonBody:      api.AddGroupMemberRequest{UserID: userID},
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.GroupsAccessWrite},
	})
	return err
}

func (c *AuthServerClient) RemoveUserFromGroup(ctx context.Context, accessToken string, groupID int64, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/members/%d", c.baseURL, groupID, userID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsAccessWrite},
	})
	return err
}

func (c *AuthServerClient) GetGroupClientMembers(ctx context.Context, accessToken string, groupID int64, page, size int) ([]api.ClientResponse, int, error) {
	response, err := execute[api.GetGroupClientMembersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members?page=%d&size=%d", c.baseURL, groupID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Members, response.Total, nil
}

func (c *AuthServerClient) AddClientToGroup(ctx context.Context, accessToken string, groupID int64, clientID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", c.baseURL, groupID),
		jsonBody:      api.AddGroupClientMemberRequest{ClientID: clientID},
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	return err
}

func (c *AuthServerClient) RemoveClientFromGroup(ctx context.Context, accessToken string, groupID int64, clientID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members/%d", c.baseURL, groupID, clientID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	return err
}

func (c *AuthServerClient) SearchUsersWithGroupAnnotation(ctx context.Context, accessToken, query string, groupID int64, page, size int) ([]api.UserWithGroupMembershipResponse, int, error) {
	response, err := execute[api.SearchUsersWithGroupAnnotationResponse](ctx, c, accessToken, apiRequest{
		method: "GET",
		url: fmt.Sprintf("%s/api/v1/admin/users/search?query=%s&annotateGroupMembership=%d&page=%d&size=%d",
			c.baseURL, url.QueryEscape(query), groupID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersFind, abilities.UsersAccessRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Users, response.Total, nil
}

// SearchGroupsWithPermissionAnnotation queries groups with a HasPermission flag
// for the given permissionID, using server-side pagination.
func (c *AuthServerClient) SearchGroupsWithPermissionAnnotation(ctx context.Context, accessToken string, permissionID int64, page, size int) ([]api.GroupWithPermissionResponse, int, error) {
	response, err := execute[api.SearchGroupsWithPermissionAnnotationResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/groups/search?annotatePermissionId=%d&page=%d&size=%d", c.baseURL, permissionID, page, size),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.GroupsRead},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Groups, response.Total, nil
}

func (c *AuthServerClient) UpdateUserGroups(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserGroupsRequest) (*api.UserResponse, []api.GroupResponse, error) {
	response, err := execute[api.GetUserGroupsResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/groups", c.baseURL, userID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersAccessWrite},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.User, response.Groups, nil
}
