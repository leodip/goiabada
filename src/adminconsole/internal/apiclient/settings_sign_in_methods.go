package apiclient

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

func (c *AuthServerClient) GetSettingsSignInMethods(ctx context.Context, accessToken string) (*api.SettingsSignInMethodsResponse, error) {
	return execute[api.SettingsSignInMethodsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/settings/sign-in-methods",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsRead},
	})
}

func (c *AuthServerClient) UpdateSettingsSignInMethods(ctx context.Context, accessToken string, request *api.UpdateSettingsSignInMethodsRequest) (*api.SettingsSignInMethodsResponse, error) {
	return execute[api.SettingsSignInMethodsResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/settings/sign-in-methods",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsWrite},
	})
}

func (c *AuthServerClient) UpdateSettingsSignInIdentifier(ctx context.Context, accessToken string, request *api.UpdateSettingsSignInIdentifierRequest) (*api.SettingsSignInIdentifierResponse, error) {
	return execute[api.SettingsSignInIdentifierResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/settings/sign-in-identifier",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsWrite},
	})
}
