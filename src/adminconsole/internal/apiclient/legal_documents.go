package apiclient

import (
	"context"
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// The admin API's legal documents (#622), in its settings domain. Every operation on one document
// answers the document with its draft and its versions, which is what the console's pages draw.

func (c *AuthServerClient) GetAllLegalDocuments(ctx context.Context, accessToken string) ([]api.LegalDocumentResponse, error) {
	response, err := execute[api.GetLegalDocumentsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents", c.baseURL),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsRead},
	})
	if err != nil {
		return nil, err
	}
	return response.LegalDocuments, nil
}

func (c *AuthServerClient) CreateLegalDocument(ctx context.Context, accessToken string,
	request *api.CreateLegalDocumentRequest) (*api.LegalDocumentDetailResponse, error) {
	return execute[api.LegalDocumentDetailResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents", c.baseURL),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusCreated,
		abilities:     []abilities.Ability{abilities.LegalDocumentsWrite},
	})
}

// PreviewLegalDocument answers markdown as the document's public page will render it, by the auth
// server's renderer, which is the one that guards what the HTML may hold.
func (c *AuthServerClient) PreviewLegalDocument(ctx context.Context, accessToken string, markdown string) (string, error) {
	response, err := execute[api.PreviewLegalDocumentResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/preview", c.baseURL),
		jsonBody:      api.PreviewLegalDocumentRequest{Markdown: markdown},
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsWrite},
	})
	if err != nil {
		return "", err
	}
	return response.HTML, nil
}

func (c *AuthServerClient) GetLegalDocumentByID(ctx context.Context, accessToken string,
	legalDocumentID int64) (*api.LegalDocumentDetailResponse, error) {
	return execute[api.LegalDocumentDetailResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/%d", c.baseURL, legalDocumentID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsRead},
	})
}

func (c *AuthServerClient) SaveLegalDocumentDraft(ctx context.Context, accessToken string, legalDocumentID int64,
	request *api.SaveLegalDocumentDraftRequest) (*api.LegalDocumentDetailResponse, error) {
	return execute[api.LegalDocumentDetailResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/%d/draft", c.baseURL, legalDocumentID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsWrite},
	})
}

// PublishLegalDocument publishes the document's saved draft as its next version. The request has no
// body: what is published is the draft as stored.
func (c *AuthServerClient) PublishLegalDocument(ctx context.Context, accessToken string,
	legalDocumentID int64) (*api.LegalDocumentDetailResponse, error) {
	return c.legalDocumentAction(ctx, accessToken, legalDocumentID, "publish")
}

func (c *AuthServerClient) RetireLegalDocument(ctx context.Context, accessToken string,
	legalDocumentID int64) (*api.LegalDocumentDetailResponse, error) {
	return c.legalDocumentAction(ctx, accessToken, legalDocumentID, "retire")
}

func (c *AuthServerClient) RestoreLegalDocument(ctx context.Context, accessToken string,
	legalDocumentID int64) (*api.LegalDocumentDetailResponse, error) {
	return c.legalDocumentAction(ctx, accessToken, legalDocumentID, "restore")
}

// legalDocumentAction posts one of the bodiless actions on a document.
func (c *AuthServerClient) legalDocumentAction(ctx context.Context, accessToken string, legalDocumentID int64,
	action string) (*api.LegalDocumentDetailResponse, error) {
	return execute[api.LegalDocumentDetailResponse](ctx, c, accessToken, apiRequest{
		method:        "POST",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/%d/%s", c.baseURL, legalDocumentID, action),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsWrite},
	})
}

func (c *AuthServerClient) DeleteLegalDocument(ctx context.Context, accessToken string, legalDocumentID int64) error {
	_, err := c.do(ctx, accessToken, apiRequest{
		method:        "DELETE",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/%d", c.baseURL, legalDocumentID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsWrite},
	})
	return err
}

func (c *AuthServerClient) GetLegalDocumentVersion(ctx context.Context, accessToken string, legalDocumentID int64,
	version int) (*api.GetLegalDocumentVersionResponse, error) {
	return execute[api.GetLegalDocumentVersionResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/%d/versions/%d", c.baseURL, legalDocumentID, version),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsRead},
	})
}

// UpdateLegalDocumentApps sets the document's Applies to and replaces its list of apps whole, with
// the list as the page read it, so the auth server refuses a save from an outdated page.
func (c *AuthServerClient) UpdateLegalDocumentApps(ctx context.Context, accessToken string, legalDocumentID int64,
	request *api.UpdateLegalDocumentAppsRequest) (*api.LegalDocumentDetailResponse, error) {
	return execute[api.LegalDocumentDetailResponse](ctx, c, accessToken, apiRequest{
		method:        "PUT",
		url:           fmt.Sprintf("%s/api/v1/admin/legal-documents/%d/apps", c.baseURL, legalDocumentID),
		jsonBody:      request,
		contentType:   contentTypeJSON,
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.LegalDocumentsWrite},
	})
}

// GetClientLegalDocuments reads the client and the legal documents that apply to it, a read of the
// client's that the clients-read scopes reach.
func (c *AuthServerClient) GetClientLegalDocuments(ctx context.Context, accessToken string,
	clientID int64) (*api.GetClientLegalDocumentsResponse, error) {
	return execute[api.GetClientLegalDocumentsResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/clients/%d/legal-documents", c.baseURL, clientID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.ClientsRead},
	})
}

// GetUserLegalDocumentAcceptances reads the legal document versions a user accepted, the latest
// acceptance first, read with the users-read scopes.
func (c *AuthServerClient) GetUserLegalDocumentAcceptances(ctx context.Context, accessToken string,
	userID int64) ([]api.LegalDocumentAcceptanceResponse, error) {
	response, err := execute[api.GetLegalDocumentAcceptancesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           fmt.Sprintf("%s/api/v1/admin/users/%d/legal-document-acceptances", c.baseURL, userID),
		successStatus: http.StatusOK,
		abilities:     []abilities.Ability{abilities.UsersRecordsRead},
	})
	if err != nil {
		return nil, err
	}
	return response.Acceptances, nil
}

// GetAccountLegalDocumentAcceptances reads the legal document versions the signed-in user accepted,
// the latest acceptance first.
func (c *AuthServerClient) GetAccountLegalDocumentAcceptances(ctx context.Context,
	accessToken string) ([]api.LegalDocumentAcceptanceResponse, error) {
	response, err := execute[api.GetLegalDocumentAcceptancesResponse](ctx, c, accessToken, apiRequest{
		method:        "GET",
		url:           c.baseURL + "/api/v1/account/legal-document-acceptances",
		successStatus: http.StatusOK,
	})
	if err != nil {
		return nil, err
	}
	return response.Acceptances, nil
}
