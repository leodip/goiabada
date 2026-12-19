package apiclient

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

func (c *AuthServerClient) SearchUsersPaginated(ctx context.Context, accessToken, query string, page, pageSize int) ([]api.UserResponse, int, error) {
	// url.Values.Encode sorts its keys, so the query this endpoint has always been sent is
	// page, then query, then size, whatever order they are added in.
	params := url.Values{}
	params.Add("page", strconv.Itoa(page))
	params.Add("size", strconv.Itoa(pageSize))
	if query != "" {
		params.Add("query", query)
	}

	response, err := execute[api.SearchUsersResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/users/search?" + params.Encode(),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersFind},
	})
	if err != nil {
		return nil, 0, err
	}
	return response.Users, response.Total, nil
}

// GetUser reads one user together with its callerCan permissions (#1127 decision 13).
func (c *AuthServerClient) GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error) {
	return execute[api.GetUserResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersFind},
	})
}

func (c *AuthServerClient) GetUserByID(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, error) {
	response, err := c.GetUser(ctx, accessToken, userID)
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserEnabled(ctx context.Context, accessToken string, userID int64, enabled bool) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/enabled",
		jsonBody:      api.UpdateUserEnabledRequest{Enabled: enabled},
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSupport},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserProfile(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserProfileRequest) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/profile",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserAddress(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserAddressRequest) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/address",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserPhone(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserPhoneRequest) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/phone",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserEmail(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserEmailRequest) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/email",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserPassword(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserPasswordRequest) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/password",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSupport},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

func (c *AuthServerClient) UpdateUserOTP(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserOTPRequest) (*api.UserResponse, error) {
	response, err := execute[api.UpdateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/otp",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSupport},
	})
	if err != nil {
		return nil, err
	}
	return &response.User, nil
}

// CreateUserAdmin answers the whole of the create's answer: the user, and whether its setup email
// was sent when one was asked for (#725).
func (c *AuthServerClient) CreateUserAdmin(ctx context.Context, accessToken string, request *api.CreateUserAdminRequest) (*api.CreateUserResponse, error) {
	return execute[api.CreateUserResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           c.baseURL + "/api/v1/admin/users/create",
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		// Only a user given a setup email waits for a send; an absent type means a password now.
		sendsMail: request.SetPasswordType == api.SetPasswordTypeEmail,
		abilities: []abilities.Ability{abilities.UsersWrite},
	})
}

func (c *AuthServerClient) GetUserProfilePicture(ctx context.Context, accessToken string, userID int64) (*api.ProfilePictureInfoResponse, error) {
	return execute[api.ProfilePictureInfoResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/profile-picture",
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersFind},
	})
}

// UploadUserProfilePicture uploads a profile picture for a user (admin)
func (c *AuthServerClient) UploadUserProfilePicture(ctx context.Context, accessToken string, userID int64, pictureData []byte, filename string) (*api.ProfilePictureUploadResponse, error) {
	body, contentType, err := multipartPicture(filename, pictureData)
	if err != nil {
		return nil, err
	}

	return execute[api.ProfilePictureUploadResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/profile-picture",
		rawBody:       body,
		contentType:   contentType,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
}

// DeleteUserProfilePicture deletes a user's profile picture (admin)
func (c *AuthServerClient) DeleteUserProfilePicture(ctx context.Context, accessToken string, userID int64) error {
	// No Content-Type: this request carries no body, and the header it never set is left unset.
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/profile-picture",
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
	return err
}

func (c *AuthServerClient) DeleteUser(ctx context.Context, accessToken string, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersWrite},
	})
	return err
}

// UserExport is the auth server's answer to GET /api/v1/admin/users/{id}/export, to hand to the
// browser as it came (#781 decision 5): Body holds the bytes as they arrived, compressed when
// ContentEncoding says so, and the other fields are the headers describing them, each empty when
// the auth server sent none. The caller reads Body and must close it.
type UserExport struct {
	ContentType        string
	ContentEncoding    string
	ContentLength      string
	ContentDisposition string
	Body               io.ReadCloser
}

// GetUserExport asks for one user's export, their data as one JSON document. It
// asks for gzip and never decodes or reads the answer, so the document's size is not held to the
// ceiling every other answer is.
func (c *AuthServerClient) GetUserExport(ctx context.Context, accessToken string, userID int64) (*UserExport, error) {
	//nolint:bodyclose // the body is the caller's: UserExport hands it on, and the caller closes it
	resp, err := c.passThrough(ctx, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/export",
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersExport},
	})
	if err != nil {
		return nil, err
	}
	return userExportFrom(resp), nil
}

// userExportFrom is a passed-through export answer as a UserExport: its body and the headers
// describing it.
func userExportFrom(resp *http.Response) *UserExport {
	return &UserExport{
		ContentType:        resp.Header.Get("Content-Type"),
		ContentEncoding:    resp.Header.Get("Content-Encoding"),
		ContentLength:      resp.Header.Get("Content-Length"),
		ContentDisposition: resp.Header.Get("Content-Disposition"),
		Body:               resp.Body,
	}
}

func (c *AuthServerClient) GetUserRecoveryCodes(ctx context.Context, accessToken string, userID int64) (*api.UserRecoveryCodesResponse, error) {
	return execute[api.UserRecoveryCodesResponse](ctx, c, accessToken, apiRequest{
		method:        http.MethodGet,
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/recovery-codes",
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersFind},
	})
}

func (c *AuthServerClient) DeleteUserRecoveryCodes(ctx context.Context, accessToken string, userID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        http.MethodDelete,
		url:           c.baseURL + "/api/v1/admin/users/" + strconv.FormatInt(userID, 10) + "/recovery-codes",
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersSupport},
	})
	return err
}
