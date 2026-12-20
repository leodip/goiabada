package apiclient

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// GetAccountProfile retrieves the current user's profile (used for pageLanguage synchronization).
func (c *AuthServerClient) GetAccountProfile(ctx context.Context, accessToken string) (*api.UserResponse, error) {
	response, err := execute[api.GetUserResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/account/profile",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

// CreateAccountLogoutRequest asks the auth server to prepare a logout operation. Exactly one of the
// two returns is non-nil, and which one the endpoint chooses is what request.ResponseMode asked for.
//
// The two shapes share no field, so they are told apart by what survived the unmarshal rather than
// by a discriminator: encoding/json fills neither struct from the other's body, and a body that
// fills neither is an error rather than a nil pair, because the caller would otherwise dereference
// whichever it expected. That is why this one takes the body from the executor and decodes it
// itself rather than naming a single response type.
func (c *AuthServerClient) CreateAccountLogoutRequest(ctx context.Context, accessToken string, request *api.AccountLogoutRequest) (*api.AccountLogoutFormPostResponse, *api.AccountLogoutRedirectResponse, error) {
	body, err := c.do(ctx, accessToken, apiRequest{
		method:        "POST",
		url:           c.baseURL + "/api/v1/account/logout-request",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		anySuccess2xx: true,
	})
	if err != nil {
		return nil, nil, err
	}

	// Try to decode as form_post response first
	var formResp api.AccountLogoutFormPostResponse
	if err := json.Unmarshal(body, &formResp); err == nil && formResp.Method != "" && formResp.Endpoint != "" && len(formResp.Params) > 0 {
		return &formResp, nil, nil
	}

	// Fallback: redirect response
	var redirResp api.AccountLogoutRedirectResponse
	if err := json.Unmarshal(body, &redirResp); err == nil && redirResp.LogoutURL != "" {
		return nil, &redirResp, nil
	}

	return nil, nil, errs.Errorf("unexpected logout-request response format")
}
