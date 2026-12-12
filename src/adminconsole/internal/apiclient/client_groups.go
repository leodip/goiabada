package apiclient

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetClientGroups retrieves a client and the narrow identities of the groups it belongs to
// (#1120 decision 7).
func (c *AuthServerClient) GetClientGroups(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.LookupGroupResponse, error) {
	response, err := execute[api.GetClientGroupsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/groups",
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.Client, response.Groups, nil
}

// UpdateClientGroups replaces the full set of groups a client belongs to (#1120 decision 7).
func (c *AuthServerClient) UpdateClientGroups(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientGroupsRequest) (*api.ClientResponse, []api.LookupGroupResponse, error) {
	response, err := execute[api.GetClientGroupsResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/groups",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.Client, response.Groups, nil
}
