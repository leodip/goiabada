package apiclient

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// IsCanonicalRememberedBrowserManagementID reports whether id is exactly 32 lowercase ASCII hex
// characters, rejecting invalid or path-altering values before building an API URL (#1170
// decisions 2 and 7).
func IsCanonicalRememberedBrowserManagementID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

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

// ForgetUserRememberedBrowser forgets one remembered browser for a selected user through the Admin
// API (#1170 decisions 2, 3 and 7).
func (c *AuthServerClient) ForgetUserRememberedBrowser(ctx context.Context, accessToken string, userID int64, managementID string) error {
	if !IsCanonicalRememberedBrowserManagementID(managementID) {
		return errs.New("invalid remembered browser management ID")
	}
	response, err := execute[api.SuccessResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodDelete,
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/remembered-browsers/" + managementID,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSupport},
	})
	if err != nil {
		return err
	}
	if !response.Success {
		return errs.Errorf("API returned success=false")
	}
	return nil
}

// ForgetAllUserRememberedBrowsers forgets all remembered browsers for a selected user through the
// Admin API (#1170 decisions 2, 3 and 7).
func (c *AuthServerClient) ForgetAllUserRememberedBrowsers(ctx context.Context, accessToken string, userID int64) error {
	response, err := execute[api.SuccessResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodPost,
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/remembered-browsers/forget-all",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSupport},
	})
	if err != nil {
		return err
	}
	if !response.Success {
		return errs.Errorf("API returned success=false")
	}
	return nil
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

// ForgetAccountRememberedBrowser forgets one remembered browser for the authenticated user through
// the Account API (#1170 decisions 2, 3 and 7).
func (c *AuthServerClient) ForgetAccountRememberedBrowser(ctx context.Context, accessToken string, managementID string) error {
	if !IsCanonicalRememberedBrowserManagementID(managementID) {
		return errs.New("invalid remembered browser management ID")
	}
	response, err := execute[api.SuccessResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodDelete,
		url:           c.baseURL + "/api/v1/account/remembered-browsers/" + managementID,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
	})
	if err != nil {
		return err
	}
	if !response.Success {
		return errs.Errorf("API returned success=false")
	}
	return nil
}

// ForgetAllAccountRememberedBrowsers forgets all remembered browsers for the authenticated user
// through the Account API (#1170 decisions 2, 3 and 7).
func (c *AuthServerClient) ForgetAllAccountRememberedBrowsers(ctx context.Context, accessToken string) error {
	response, err := execute[api.SuccessResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodPost,
		url:           c.baseURL + "/api/v1/account/remembered-browsers/forget-all",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
	})
	if err != nil {
		return err
	}
	if !response.Success {
		return errs.Errorf("API returned success=false")
	}
	return nil
}
