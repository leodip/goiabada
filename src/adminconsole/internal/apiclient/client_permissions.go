package apiclient

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetClientPermissions retrieves client and its permissions, two values out of one envelope.
func (c *AuthServerClient) GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error) {
	// No Content-Type: this request carries no body and has never set the header.
	response, err := execute[api.GetClientPermissionsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/permissions",
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
	if err != nil {
		return nil, nil, err
	}
	return &response.Client, response.Permissions, nil
}

// GetClientEffectivePermissions retrieves a paged list of every permission a client holds together
// with every route through which each permission is held (#1121).
func (c *AuthServerClient) GetClientEffectivePermissions(ctx context.Context, accessToken string, clientID int64, page, size int) (*api.GetEffectivePermissionsResponse, error) {
	return execute[api.GetEffectivePermissionsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/clients/%d/effective-permissions?page=%d&size=%d", c.baseURL, clientID, page, size),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
}

// UpdateClientPermissions replaces the set of permissions assigned to a client.
func (c *AuthServerClient) UpdateClientPermissions(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientPermissionsRequest) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/permissions",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsWrite},
	})
	return err
}
