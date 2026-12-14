package apiclient

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

func (c *AuthServerClient) GetSettingsRememberBrowser(ctx context.Context, accessToken string) (*api.SettingsRememberBrowserResponse, error) {
	return execute[api.SettingsRememberBrowserResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/settings/remember-browser",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsRead},
	})
}

func (c *AuthServerClient) UpdateSettingsRememberBrowser(ctx context.Context, accessToken string, request *api.UpdateSettingsRememberBrowserRequest) (*api.SettingsRememberBrowserResponse, error) {
	return execute[api.SettingsRememberBrowserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/settings/remember-browser",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsWrite},
	})
}
