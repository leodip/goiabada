package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToken_ClientIDIsMissing(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	httpClient := createHTTPClient(t)

	formData := url.Values{}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_request", data["error"])
	assert.Equal(t, "Missing required client_id parameter.", data["error_description"])
}

// The client is public, so it authenticates by its identifier alone: grant_type is read only once
// the client has authenticated (#905 decision 2).
func TestToken_InvalidGrantType(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type": {"invalid_grant_type"},
		"client_id":  {client.ClientIdentifier},
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "unsupported_grant_type", data["error"])
	assert.Equal(t, "Unsupported grant_type.", data["error_description"])
}

// TestToken_UnparseableForm_IsInvalidRequest: a token request whose body will not parse is the
// client's malformed request, RFC 6749 section 5.2's invalid_request, through the real server.
//
// A body of "%" is not a valid application/x-www-form-urlencoded document, and a form larger than
// the endpoint's 64 KiB row in the request-body table is cut by the limit, so r.ParseForm() fails
// before any client is identified in both. Both answered the generic 500 until #426, and the first
// was how #213 reached that arm from outside, with a hostile X-Request-Id the description
// interpolated. The header is still sent: the answer is now a fixed sentence that carries no
// request id at all. The generic arm's own conformance is pinned by
// TestJSONError_ConformsTheFinalDescription in render, since no request from outside reaches
// it through this path any more.
func TestToken_UnparseableForm_IsInvalidRequest(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	httpClient := createHTTPClient(t)

	tests := []struct {
		name        string
		contentType string
		body        string
		wantDesc    string
	}{
		{"a broken percent-encoding", "application/x-www-form-urlencoded", "%", "The request body could not be parsed."},
		{"a form over the request-body limit", "application/x-www-form-urlencoded", "grant_type=client_credentials&client_id=a-client&pad=" + strings.Repeat("x", 64<<10), "The request body could not be parsed."},
		{"a JSON body under application/json", "application/json", `{"grant_type":"client_credentials","client_id":"a-client","client_secret":"a-secret"}`, "Missing required client_id parameter."},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest("POST", destURL, strings.NewReader(test.body))
			require.NoError(t, err)
			request.Header.Set("Content-Type", test.contentType)
			request.Header.Set("X-Request-Id", "caller\U0001F4A3id\"x\\y")

			resp, err := httpClient.Do(request)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			body, err := io.ReadAll(resp.Body)
			assert.NoError(t, err)

			var data map[string]interface{}
			assert.NoError(t, json.Unmarshal(body, &data))

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, "invalid_request", data["error"])
			assert.Equal(t, test.wantDesc, data["error_description"])
			assert.NotContains(t, data, "access_token")
		})
	}
}

// RFC 6749 section 2.3.1: client_id and client_secret MUST NOT be included in the request URI;
// the token endpoint reads them from the POST body (or Authorization header) and ignores query
// parameters carrying them.
func TestToken_ClientCredentialsInQueryAreIgnored(t *testing.T) {
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	resource := createResourceWithID(t, "query-cred-svc-"+fake.LetterN(8))
	permission := createPermissionWithID(t, resource.ID, "read-"+fake.LetterN(8))
	scope := resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	client := &record.Client{
		ClientIdentifier:         "query-cred-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	require.NoError(t, database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permission.ID,
	}))

	query := url.Values{
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
	}
	form := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {scope},
	}
	status, body, err := concurrentTokenPost(createHTTPClient(t),
		appConfig.AuthServer.BaseURL+"/auth/token/?"+query.Encode(), form)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_request", body["error"])
	assert.NotContains(t, body, "access_token")

	// Control: the same credentials in the POST body succeed.
	form.Set("client_id", client.ClientIdentifier)
	form.Set("client_secret", clientSecret)
	ok := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", form)
	assert.NotEmpty(t, ok["access_token"])
}

// RFC 6749 section 3.2: the client MUST use the HTTP POST method when making access token
// requests; a GET with credentials in the query is refused with 405 and issues nothing.
func TestToken_GetMethodIsRefused(t *testing.T) {
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	resource := createResourceWithID(t, "get-token-svc-"+fake.LetterN(8))
	permission := createPermissionWithID(t, resource.ID, "read-"+fake.LetterN(8))

	client := &record.Client{
		ClientIdentifier:         "get-token-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	require.NoError(t, database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permission.ID,
	}))

	query := url.Values{
		"grant_type":    {"client_credentials"},
		"scope":         {resource.ResourceIdentifier + ":" + permission.PermissionIdentifier},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
	}
	answer := requestWithoutRedirects(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/auth/token?"+query.Encode())

	assert.Equal(t, http.StatusMethodNotAllowed, answer.status)
	assert.NotContains(t, strings.Split(strings.ReplaceAll(answer.header.Get("Allow"), " ", ""), ","), http.MethodGet)
	assert.NotContains(t, string(answer.body), "access_token")
}
