package apiclient

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetUserRememberedBrowsersByUserID lists a selected user's currently active remembered browsers
// through the Admin API (#1170 decisions 2, 3 and 6).
func (c *AuthServerClient) GetUserRememberedBrowsersByUserID(ctx context.Context, accessToken string, userID int64) ([]api.RememberedBrowserResponse, error) {
	response, err := execute[api.GetRememberedBrowsersResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodGet,
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/remembered-browsers",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSessionsRead},
	})
	if err != nil {
		return nil, err
	}
	return response.RememberedBrowsers, nil
}

// GetAccountRememberedBrowsers lists the authenticated user's currently active remembered browsers
// through the Account API (#1170 decisions 2, 3 and 6).
func (c *AuthServerClient) GetAccountRememberedBrowsers(ctx context.Context, accessToken string) ([]api.RememberedBrowserResponse, error) {
	response, err := execute[api.GetRememberedBrowsersResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodGet,
		url:           c.baseURL + "/api/v1/account/remembered-browsers",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, err
	}
	return response.RememberedBrowsers, nil
}
