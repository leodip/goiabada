package apiclient

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// Settings General Client - AUTHENTICATED admin API for managing general settings
//
// This file implements methods on AuthServerClient for AUTHENTICATED operations on general settings.
// These methods call /api/v1/admin/settings/general which REQUIRES a valid access token with admin permissions.
//
// Key differences from publicsettings.Client:
//
//  1. AUTHENTICATION:
//     - This file: REQUIRES authentication (Bearer token) - used for admin operations
//     - publicsettings.Client: NO authentication - used by middleware for public data
//
//  2. ENDPOINT:
//     - This file: /api/v1/admin/settings/general (authenticated admin API)
//     - publicsettings.Client: /api/public/settings (public unauthenticated API)
//
//  3. DATA SCOPE:
//     - This file: Full general settings (appName, issuer, passwordPolicy, selfRegistration, etc.)
//     - publicsettings.Client: api.PublicSettingsResponse (only values safe to share with anyone)
//
//  4. OPERATIONS:
//     - This file: GET (read) and PUT (update) operations
//     - publicsettings.Client: GET only (read-only public access)
//
//  5. USE CASE:
//     - This file: Admin UI pages for configuring general settings
//     - publicsettings.Client: Middleware that needs settings on every request (cached)

// GetSettingsGeneral fetches general settings via the authenticated admin API.
// Requires an access token with admin permissions.
// Returns all general settings including sensitive configuration.
func (c *AuthServerClient) GetSettingsGeneral(ctx context.Context, accessToken string) (*api.SettingsGeneralResponse, error) {
	return execute[api.SettingsGeneralResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/settings/general",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsRead},
	})
}

// UpdateSettingsGeneral updates general settings via the authenticated admin API.
// Requires an access token with admin permissions.
// Returns the updated general settings.
func (c *AuthServerClient) UpdateSettingsGeneral(ctx context.Context, accessToken string, request *api.UpdateSettingsGeneralRequest) (*api.SettingsGeneralResponse, error) {
	return execute[api.SettingsGeneralResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/settings/general",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.SettingsWrite},
	})
}
