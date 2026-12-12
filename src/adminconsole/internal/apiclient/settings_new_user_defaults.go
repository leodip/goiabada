package apiclient

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetSettingsNewUserDefaults fetches the roles and groups given to every newly created user via
// the authenticated admin API (#1122 decision 8).
func (c *AuthServerClient) GetSettingsNewUserDefaults(ctx context.Context, accessToken string) (*api.SettingsNewUserDefaultsResponse, error) {
	return execute[api.SettingsNewUserDefaultsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/settings/new-user-defaults",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsRead},
	})
}

// UpdateSettingsNewUserDefaults replaces both new-user default lists atomically via the
// authenticated admin API (#1122 decision 8).
func (c *AuthServerClient) UpdateSettingsNewUserDefaults(ctx context.Context, accessToken string, request *api.UpdateSettingsNewUserDefaultsRequest) (*api.SettingsNewUserDefaultsResponse, error) {
	return execute[api.SettingsNewUserDefaultsResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/settings/new-user-defaults",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.NewUserDefaultsWrite},
	})
}
