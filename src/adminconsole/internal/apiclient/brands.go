package apiclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// GetAllBrands retrieves every brand, sorted by name, the default marked.
func (c *AuthServerClient) GetAllBrands(ctx context.Context, accessToken string) ([]api.BrandResponse, error) {
	response, err := execute[api.GetBrandsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/brands", c.baseURL),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsRead},
	})
	if err != nil {
		return nil, err
	}
	return response.Brands, nil
}

// CreateBrand creates a brand from its name, appearance and theme.
func (c *AuthServerClient) CreateBrand(ctx context.Context, accessToken string, request *api.CreateBrandRequest) (*api.BrandResponse, error) {
	response, err := execute[api.CreateBrandResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/brands", c.baseURL),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.BrandsWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Brand, nil
}

// GetBrand retrieves one brand together with its callerCan permissions (#1127 decision 13).
func (c *AuthServerClient) GetBrand(ctx context.Context, accessToken string, brandID int64) (*api.GetBrandResponse, error) {
	return execute[api.GetBrandResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/brands/%d", c.baseURL, brandID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsRead},
	})
}

// GetBrandByID retrieves one brand.
func (c *AuthServerClient) GetBrandByID(ctx context.Context, accessToken string, brandID int64) (*api.BrandResponse, error) {
	response, err := c.GetBrand(ctx, accessToken, brandID)
	if err != nil {
		return nil, err
	}
	return &response.Brand, nil
}

// UpdateBrand replaces a brand's name, appearance and theme.
func (c *AuthServerClient) UpdateBrand(ctx context.Context, accessToken string, brandID int64, request *api.UpdateBrandRequest) (*api.BrandResponse, error) {
	response, err := execute[api.UpdateBrandResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/brands/%d", c.baseURL, brandID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Brand, nil
}

// DeleteBrand deletes a brand; the auth server refuses the default.
func (c *AuthServerClient) DeleteBrand(ctx context.Context, accessToken string, brandID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/brands/%d", c.baseURL, brandID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsWrite},
	})
	return err
}

// MakeBrandDefault makes a brand the default, the one every page is drawn in.
func (c *AuthServerClient) MakeBrandDefault(ctx context.Context, accessToken string, brandID int64) (*api.BrandResponse, error) {
	response, err := execute[api.MakeBrandDefaultResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/brands/%d/make-default", c.baseURL, brandID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.Brand, nil
}

// GetBrandThemes retrieves the built-in themes in display order, with their light and dark
// palettes, which the Branding pages draw their swatches from.
func (c *AuthServerClient) GetBrandThemes(ctx context.Context, accessToken string) ([]api.BrandThemeResponse, error) {
	response, err := execute[api.GetBrandThemesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/brand-themes", c.baseURL),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsRead},
	})
	if err != nil {
		return nil, err
	}
	return response.BrandThemes, nil
}

// UploadBrandAsset uploads a file as a brand asset of kind (logo, favicon, background or font), in
// the multipart field "file", and answers the stored asset, which no brand names until a brand's
// create or update names it (#813 decision 1).
func (c *AuthServerClient) UploadBrandAsset(ctx context.Context, accessToken string, kind string, data []byte, filename string) (*api.BrandAssetResponse, error) {
	body, contentType, err := multipartFile("file", filename, data)
	if err != nil {
		return nil, err
	}
	response, err := execute[api.CreateBrandAssetResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/brand-assets/%s", c.baseURL, url.PathEscape(kind)),
		rawBody:       body,
		contentType:   contentType,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.BrandsWrite},
	})
	if err != nil {
		return nil, err
	}
	return &response.BrandAsset, nil
}

// GetBrandAssetByID retrieves a stored brand asset without its bytes, attached to a brand or not,
// which the brand editor draws a slot's asset from when it was uploaded and not yet saved.
func (c *AuthServerClient) GetBrandAssetByID(ctx context.Context, accessToken string, assetID int64) (*api.BrandAssetResponse, error) {
	response, err := execute[api.GetBrandAssetResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/brand-assets/%d", c.baseURL, assetID),
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.BrandsRead},
	})
	if err != nil {
		return nil, err
	}
	return &response.BrandAsset, nil
}
