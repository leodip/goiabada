package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToken_ClientCred_ClientSecretBasic_Success(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	// Create resources and permissions with random identifiers
	resourceIdentifier := "backend-svc-" + fake.LetterN(8)
	resource := createResourceWithID(t, resourceIdentifier)
	permissionIdentifier := "read-data-" + fake.LetterN(8)
	permission := createPermissionWithID(t, resource.ID, permissionIdentifier)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Assign permission to the client
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permission.ID,
	})
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	// Use Basic auth - no client_id or client_secret in form body
	formData := url.Values{
		"grant_type": {"client_credentials"},
	}
	data := postToTokenEndpointWithBasicAuth(t, httpClient, destURL, formData, client.ClientIdentifier, clientSecret)

	assert.NotNil(t, data["access_token"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.NotNil(t, data["expires_in"])
}

// RFC 6749 section 2.3.1 has the client form-urlencode its identifier and secret before it puts
// them in the Basic header. openid-client escapes every character but a letter or a digit, so a
// client named test-client-x with a generated secret, which holds '-', '.' and '_', arrives as
// test%2Dclient%2Dx and must still authenticate.
func TestToken_ClientCred_ClientSecretBasic_FormEncodedCredentials(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32) + "-._"
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	resource := createResourceWithID(t, "backend-svc-"+fake.LetterN(8))
	permission := createPermissionWithID(t, resource.ID, "read-data-"+fake.LetterN(8))

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permission.ID,
	})
	require.NoError(t, err)

	// Every byte but a letter or a digit as %XX, as openid-client's formUrlEncode writes it.
	escapeAll := func(value string) string {
		var b strings.Builder
		for i := 0; i < len(value); i++ {
			c := value[i]
			if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				b.WriteByte(c)
				continue
			}
			fmt.Fprintf(&b, "%%%02X", c)
		}
		return b.String()
	}
	require.Contains(t, escapeAll(client.ClientIdentifier), "%2D")

	formData := url.Values{
		"grant_type": {"client_credentials"},
	}
	data := postToTokenEndpointWithBasicAuth(t, createHTTPClient(t), destURL, formData,
		escapeAll(client.ClientIdentifier), escapeAll(clientSecret))

	assert.Nil(t, data["error"], "error_description: %v", data["error_description"])
	assert.NotNil(t, data["access_token"])
}

// The authentication scheme name is case-insensitive (RFC 9110 section 11.1), so a client that
// writes basic or BASIC authenticates as one writing Basic does. Sending both methods is still
// refused, whatever the case.
func TestToken_ClientCred_ClientSecretBasic_SchemeInAnyCase(t *testing.T) {
	_, client, clientSecret := createAdminClientWithTokenAndSecret(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	credentials := base64.StdEncoding.EncodeToString([]byte(client.ClientIdentifier + ":" + clientSecret))

	post := func(t *testing.T, authorization string, form url.Values) (int, map[string]interface{}) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, appConfig.AuthServer.BaseURL+"/auth/token/",
			strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", authorization)
		resp, err := createHTTPClient(t).Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		var data map[string]interface{}
		require.NoError(t, json.Unmarshal(body, &data), string(body))
		return resp.StatusCode, data
	}

	for _, scheme := range []string{"basic", "BASIC", "bAsIc"} {
		t.Run(scheme, func(t *testing.T) {
			status, data := post(t, scheme+" "+credentials, url.Values{"grant_type": {"client_credentials"}})
			require.Equal(t, http.StatusOK, status, "%v", data)
			assert.NotEmpty(t, data["access_token"])

			status, data = post(t, scheme+" "+credentials, url.Values{
				"grant_type": {"client_credentials"}, "client_secret": {clientSecret},
			})
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_request", data["error"])
		})
	}
}

func TestToken_ClientCred_ClientSecretBasic_WrongSecret(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type": {"client_credentials"},
	}
	data := postToTokenEndpointWithBasicAuth(t, httpClient, destURL, formData, client.ClientIdentifier, "wrong_secret")

	assert.Equal(t, "invalid_client", data["error"])
	assert.Equal(t, "Client authentication failed. Please review your client_secret.", data["error_description"])
}

// ============================================================================
// Original client_credentials tests
// ============================================================================

func TestToken_ClientCred_FlowIsNotEnabled(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// The client's own secret, so it authenticates and the refusal is the flow's: a wrong one is
	// answered invalid_client first (#905).
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false, // Client credentials flow is not enabled
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "unauthorized_client", data["error"])
	assert.Equal(t, "The client associated with the provided client_id does not support client credentials flow.", data["error_description"])
}

func TestToken_ClientCred_ClientSecretIsMissing(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false, // Set to false to require a client secret
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type": {"client_credentials"},
		"client_id":  {client.ClientIdentifier},
		// Intentionally omitting client_secret
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	// RFC 6749 Section 5.2: invalid_client for missing client credentials
	assert.Equal(t, "invalid_client", data["error"])
	assert.Equal(t, "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed.", data["error_description"])
}

func TestToken_ClientCred_ClientAuthFailed(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {"incorrect_secret"}, // Intentionally using an incorrect secret
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_client", data["error"])
	assert.Equal(t, "Client authentication failed. Please review your client_secret.", data["error_description"])
}

func TestToken_ClientCred_InvalidScope(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// Create a client for testing
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Create a resource and permission for the last test cases
	resourceIdentifier := "backend-svcA-" + fake.LetterN(8)
	permissionIdentifier := "read-product-" + fake.LetterN(8)
	resource := createResourceWithID(t, resourceIdentifier)
	createPermissionWithID(t, resource.ID, permissionIdentifier)

	testCases := []struct {
		scope            string
		errorCode        string
		errorDescription string
	}{
		{
			scope:            "openid",
			errorCode:        "invalid_scope",
			errorDescription: "Id token scopes (such as 'openid') are not supported in the client credentials flow. Please use scopes in the format 'resource:permission' (e.g., 'backendA:read'). Multiple scopes can be specified, separated by spaces.",
		},
		{
			scope:            "groups",
			errorCode:        "invalid_scope",
			errorDescription: "Id token scopes (such as 'groups') are not supported in the client credentials flow. Please use scopes in the format 'resource:permission' (e.g., 'backendA:read'). Multiple scopes can be specified, separated by spaces.",
		},
		{
			scope:            "aaa",
			errorCode:        "invalid_scope",
			errorDescription: "Invalid scope format: 'aaa'. Scopes must adhere to the resource-identifier:permission-identifier format. For instance: backend-service:create-product.",
		},
		{
			scope:            "invalid:perm",
			errorCode:        "invalid_scope",
			errorDescription: "Invalid scope: 'invalid:perm'. Could not find a resource with identifier 'invalid'.",
		},
		{
			// The authserver resource has no userinfo permission since #449.
			scope:            "authserver:userinfo",
			errorCode:        "invalid_scope",
			errorDescription: "Scope 'authserver:userinfo' is not recognized. The resource identified by 'authserver' doesn't grant the 'userinfo' permission.",
		},
		{
			scope:            resourceIdentifier + ":perm",
			errorCode:        "invalid_scope",
			errorDescription: fmt.Sprintf("Scope '%s:perm' is not recognized. The resource identified by '%s' doesn't grant the 'perm' permission.", resourceIdentifier, resourceIdentifier),
		},
		{
			scope:            resourceIdentifier + ":" + permissionIdentifier,
			errorCode:        "invalid_scope",
			errorDescription: fmt.Sprintf("Permission to access scope '%s:%s' is not granted to the client.", resourceIdentifier, permissionIdentifier),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.scope, func(t *testing.T) {
			httpClient := createHTTPClient(t)

			formData := url.Values{
				"grant_type":    {"client_credentials"},
				"client_id":     {client.ClientIdentifier},
				"client_secret": {clientSecret},
				"scope":         {testCase.scope},
			}
			data := postToTokenEndpoint(t, httpClient, destURL, formData)

			assert.Equal(t, testCase.errorCode, data["error"])
			assert.Equal(t, testCase.errorDescription, data["error_description"])
		})
	}
}

// TestToken_ClientCred_NoScopeFromAClientHoldingNothing: with scope omitted the grant's default is
// every permission the client holds, so a client holding none has no default, and RFC 6749
// section 3.3 says the request fails as invalid_scope. It reached the issuer with an empty scope
// and was answered 500 server_error. An explicitly empty scope is the same request, since a
// parameter sent without a value counts as omitted (RFC 6749 section 3.1).
func TestToken_ClientCred_NoScopeFromAClientHoldingNothing(t *testing.T) {
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))

	for name, form := range map[string]url.Values{
		"scope omitted":  {"grant_type": {"client_credentials"}},
		"scope is empty": {"grant_type": {"client_credentials"}, "scope": {""}},
	} {
		t.Run(name, func(t *testing.T) {
			refusal := postTokenRequest(t, form, true, client.ClientIdentifier, clientSecret)

			assert.Equal(t, http.StatusBadRequest, refusal.status)
			assert.Equal(t, "invalid_scope", refusal.body["error"])
			assert.Equal(t, "The client holds no permissions, so a request without a scope has nothing to grant.",
				refusal.body["error_description"])
		})
	}
}

func TestToken_ClientCred_NoScopesGiven(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// Create a client for testing
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Create resources and permissions with random identifiers
	resourceAIdentifier := "backend-svcA-" + fake.LetterN(8)
	resourceA := createResourceWithID(t, resourceAIdentifier)
	permissionAIdentifier := "create-product-" + fake.LetterN(8)
	permissionA := createPermissionWithID(t, resourceA.ID, permissionAIdentifier)

	resourceBIdentifier := "backend-svcB-" + fake.LetterN(8)
	resourceB := createResourceWithID(t, resourceBIdentifier)
	permissionBIdentifier := "read-info-" + fake.LetterN(8)
	permissionB := createPermissionWithID(t, resourceB.ID, permissionBIdentifier)

	// Assign permissions to the client
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permissionA.ID,
	})
	require.NoError(t, err)
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permissionB.ID,
	})
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	// When no scopes are required, it should include all scopes that the client has access to
	assert.NotNil(t, data["access_token"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.NotNil(t, data["expires_in"])

	scope, ok := data["scope"].(string)
	assert.True(t, ok, "scope should be a string")
	parts := strings.Split(scope, " ")
	assert.Len(t, parts, 2)
	expectedScopeA := fmt.Sprintf("%s:%s", resourceAIdentifier, permissionAIdentifier)
	expectedScopeB := fmt.Sprintf("%s:%s", resourceBIdentifier, permissionBIdentifier)
	assert.Contains(t, parts, expectedScopeA)
	assert.Contains(t, parts, expectedScopeB)
}

func TestToken_ClientCred_SpecificScope(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// Create a client for testing
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Create resources and permissions with random identifiers
	resourceAIdentifier := "backend-svcA-" + fake.LetterN(8)
	resourceA := createResourceWithID(t, resourceAIdentifier)
	permissionAIdentifier := "create-product-" + fake.LetterN(8)
	permissionA := createPermissionWithID(t, resourceA.ID, permissionAIdentifier)

	resourceBIdentifier := "backend-svcB-" + fake.LetterN(8)
	resourceB := createResourceWithID(t, resourceBIdentifier)
	permissionBIdentifier := "read-info-" + fake.LetterN(8)
	permissionB := createPermissionWithID(t, resourceB.ID, permissionBIdentifier)

	// Assign permissions to the client
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permissionA.ID,
	})
	require.NoError(t, err)
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permissionB.ID,
	})
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	// Request only one specific scope
	requestedScope := fmt.Sprintf("%s:%s", resourceAIdentifier, permissionAIdentifier)
	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {requestedScope},
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	// Verify the response
	assert.NotNil(t, data["access_token"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.NotNil(t, data["expires_in"])

	scope, ok := data["scope"].(string)
	assert.True(t, ok, "scope should be a string")
	assert.Equal(t, requestedScope, scope, "Returned scope should match the requested scope")

	// Ensure the other scope is not present in the returned scope
	unrequestedScope := fmt.Sprintf("%s:%s", resourceBIdentifier, permissionBIdentifier)
	assert.NotContains(t, scope, unrequestedScope, "Returned scope should not contain the unrequested scope")
}

// TestToken_ClientCred_CrossResourcePermissionCollision covers #104: permission
// identifiers are scoped to their resource, so a grant on one resource must convey
// nothing about a same-named permission on another. Before the fix the ownership check
// compared only the bare identifier against the client's permissions across every
// resource, so the denied leg below returned a token.
//
// Both resources deliberately define the SAME permission identifier. The client is
// granted resource A's permission only.
func TestToken_ClientCred_CrossResourcePermissionCollision(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// One permission identifier, defined on two different resources.
	sharedPermissionIdentifier := "read-product-" + fake.LetterN(8)

	resourceAIdentifier := "billing-api-" + fake.LetterN(8)
	resourceA := createResourceWithID(t, resourceAIdentifier)
	permissionA := createPermissionWithID(t, resourceA.ID, sharedPermissionIdentifier)

	resourceBIdentifier := "reports-api-" + fake.LetterN(8)
	resourceB := createResourceWithID(t, resourceBIdentifier)
	createPermissionWithID(t, resourceB.ID, sharedPermissionIdentifier)

	// The client holds resource A's permission and nothing else.
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permissionA.ID,
	})
	require.NoError(t, err)

	scopeA := fmt.Sprintf("%s:%s", resourceAIdentifier, sharedPermissionIdentifier)
	scopeB := fmt.Sprintf("%s:%s", resourceBIdentifier, sharedPermissionIdentifier)

	// Denied leg: same permission identifier, different resource. Client credentials
	// consumes no one-shot resource, so the two legs may run in either order.
	t.Run("the same identifier on an ungranted resource is denied", func(t *testing.T) {
		httpClient := createHTTPClient(t)
		data := postToTokenEndpoint(t, httpClient, destURL, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"scope":         {scopeB},
		})

		assert.Equal(t, "invalid_scope", data["error"])
		assert.Equal(t,
			fmt.Sprintf("Permission to access scope '%s' is not granted to the client.", scopeB),
			data["error_description"])
		assert.Nil(t, data["access_token"], "no token may be issued for an ungranted resource")
	})

	// Granted leg: the positive control. Without it the test above would also pass
	// against an implementation that rejected everything.
	t.Run("the granted resource still works", func(t *testing.T) {
		httpClient := createHTTPClient(t)
		data := postToTokenEndpoint(t, httpClient, destURL, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"scope":         {scopeA},
		})

		assert.NotNil(t, data["access_token"])
		scope, ok := data["scope"].(string)
		assert.True(t, ok, "scope should be a string")
		assert.Equal(t, scopeA, scope)
	})
}

// TestToken_ClientCred_AuthServerScopeNotReachableByCollision is the escalation case
// from #104, against the REAL authserver resource and its real built-in "manage"
// permission as seeded at startup, rather than a fixture that resembles them.
//
// "manage" is exactly the kind of generic identifier the docs encourage on a custom
// resource, and authserver:manage is full Admin API access. Before the fix, a client
// holding <custom>:manage received a token carrying authserver:manage.
func TestToken_ClientCred_AuthServerScopeNotReachableByCollision(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// A custom resource whose permission identifier collides with the built-in one.
	customResourceIdentifier := "billing-api-" + fake.LetterN(8)
	customResource := createResourceWithID(t, customResourceIdentifier)
	customManage := createPermissionWithID(t, customResource.ID, builtin.ManagePermissionIdentifier)

	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: customManage.ID,
	})
	require.NoError(t, err)

	// Confirm the collision really exists against the seeded authserver resource,
	// otherwise this test could pass because there was nothing to collide with.
	authserverResource, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	assert.NotNil(t, authserverResource)
	authserverPermissions, err := database.GetPermissionsByResourceID(context.Background(), nil, authserverResource.ID)
	require.NoError(t, err)
	foundBuiltInManage := false
	for _, perm := range authserverPermissions {
		if perm.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			foundBuiltInManage = true
			assert.NotEqual(t, customManage.ID, perm.ID,
				"the fixture must be two distinct permission rows sharing one identifier")
			break
		}
	}
	assert.True(t, foundBuiltInManage,
		"the authserver resource must define the built-in 'manage' permission for this test to mean anything")

	escalatedScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	httpClient := createHTTPClient(t)
	data := postToTokenEndpoint(t, httpClient, destURL, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {escalatedScope},
	})

	assert.Equal(t, "invalid_scope", data["error"])
	assert.Equal(t,
		fmt.Sprintf("Permission to access scope '%s' is not granted to the client.", escalatedScope),
		data["error_description"])
	assert.Nil(t, data["access_token"], "an admin-capable token must not be issued")

	// The client's genuine grant is unaffected.
	genuineScope := fmt.Sprintf("%s:%s", customResourceIdentifier, builtin.ManagePermissionIdentifier)
	data = postToTokenEndpoint(t, httpClient, destURL, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {genuineScope},
	})
	assert.NotNil(t, data["access_token"])
	assert.Equal(t, genuineScope, data["scope"])
}

// TestToken_ClientCred_ScopeSeparators is the end-to-end half of the scope grammar at the client
// credentials grant: one space (U+0020) between each two scopes, none at either end (RFC 6749
// section 3.3).
//
// A tab used to separate two scopes here, and before that answered 500 because the issuer split on
// spaces alone. Since #244 a tab separates nothing, so a tab between two granted scopes is one scope
// the resolver cannot read, refused invalid_scope; a run of spaces is refused as malformed. Neither
// issues a token. The single-space request is the control both vary from, and its claim is matched
// with the real HasScope, the matcher the Admin API middleware uses, over the decoded token.
func TestToken_ClientCred_ScopeSeparators(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	resourceIdentifier := "billing-api-" + fake.LetterN(8)
	resource := createResourceWithID(t, resourceIdentifier)
	readPermission := createPermissionWithID(t, resource.ID, "read-"+fake.LetterN(6))
	writePermission := createPermissionWithID(t, resource.ID, "write-"+fake.LetterN(6))

	for _, permission := range []*record.Permission{readPermission, writePermission} {
		err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
			ClientID:     client.ID,
			PermissionID: permission.ID,
		})
		require.NoError(t, err)
	}

	readScope := resourceIdentifier + ":" + readPermission.PermissionIdentifier
	writeScope := resourceIdentifier + ":" + writePermission.PermissionIdentifier

	request := func(scope string) map[string]interface{} {
		return postToTokenEndpoint(t, createHTTPClient(t), destURL, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"scope":         {scope},
		})
	}

	t.Run("a tab joins two granted scopes into one it cannot read", func(t *testing.T) {
		refused := request(readScope + "\t" + writeScope)

		assert.Equal(t, "invalid_scope", refused["error"], "%v", refused)
		assert.Contains(t, refused["error_description"], "Invalid scope format: '")
		assert.NotContains(t, refused, "access_token")
	})

	t.Run("a run of spaces is malformed", func(t *testing.T) {
		refused := request(readScope + "  " + writeScope)

		assert.Equal(t, "invalid_scope", refused["error"], "%v", refused)
		assert.Equal(t, "The 'scope' parameter is malformed. Separate its values with a single space, with no space before the first value or after the last.",
			refused["error_description"])
		assert.NotContains(t, refused, "access_token")
	})

	// The control: one space between the same two scopes.
	data := request(readScope + " " + writeScope)

	assert.Nil(t, data["error"], "the request should succeed: %v", data)

	responseScope, ok := data["scope"].(string)
	assert.True(t, ok, "scope should be a string")
	assert.Equal(t, readScope+" "+writeScope, responseScope)

	accessToken, ok := data["access_token"].(string)
	assert.True(t, ok)

	// The claim as the client receives it, matched with production's own matcher.
	claims := decodeJWTPayload(t, accessToken)
	jwtToken := oauth.JWTToken{Claims: claims}
	assert.True(t, jwtToken.HasScope(readScope),
		"HasScope must match %q in claim %q", readScope, claims["scope"])
	assert.True(t, jwtToken.HasScope(writeScope),
		"HasScope must match %q in claim %q", writeScope, claims["scope"])
}

// TestToken_ClientCred_InvalidScopeWithEmoji_DescriptionIsConformed proves the token endpoint's
// error_description carries no byte RFC 6749 forbids, even when the description interpolates the
// caller's own text.
//
// RFC 6749 Appendix A.8 gives error-description = 1*NQSCHAR (%x20-21 / %x23-5B / %x5D-7E), and
// section 5.2 is one of the sections that production governs. The scope below is deliberately not a
// bare emoji: the ASCII either side of the offending rune must survive, which is what proves the
// filter replaces rather than drops and so still tells the integrator which scope was refused
// (#213).
//
// Thin on purpose. The character set itself is owned by TestConformErrorDescription in
// src/core/oauth; what is left for this tier is only that the filter is on the path.
func TestToken_ClientCred_InvalidScopeWithEmoji_DescriptionIsConformed(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)

	formData := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"emoji💣scope"},
	}
	data := postToTokenEndpointWithBasicAuth(t, httpClient, destURL, formData, client.ClientIdentifier, clientSecret)

	assert.Equal(t, "invalid_scope", data["error"])
	assert.Equal(t,
		"Invalid scope format: 'emoji?scope'. Scopes must adhere to the resource-identifier:permission-identifier format. For instance: backend-service:create-product.",
		data["error_description"])
}

// TestToken_ClientCred_TokenLifetime proves the client credentials access token lives as long as
// every other grant's: the client's own lifetime when it sets one, else the server's, in both
// expires_in and the token's exp. It used to read the server's setting alone (#437 decision 11).
// The rule's branches are owned by TestTokenLifetimeSeconds in internal/issuance; this shows one
// of each on the wire.
func TestToken_ClientCred_TokenLifetime(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	serverLifetime := settings.TokenExpirationInSeconds

	tests := []struct {
		name             string
		clientLifetime   int
		expectedLifetime int
	}{
		// Differs from the server's by construction, so a token carrying the server's fails.
		{name: "client override", clientLifetime: serverLifetime + 1234, expectedLifetime: serverLifetime + 1234},
		{name: "no override inherits the server's", clientLifetime: 0, expectedLifetime: serverLifetime},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientSecret := fake.Password(32)
			clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
			require.NoError(t, err)

			resource := createResourceWithID(t, "lifetime-svc-"+fake.LetterN(8))
			permission := createPermissionWithID(t, resource.ID, "read-"+fake.LetterN(8))

			client := &record.Client{
				ClientIdentifier:         "test-client-" + fake.LetterN(8),
				Enabled:                  true,
				ClientCredentialsEnabled: true,
				DefaultACRLevel:          record.ACRLevel2Optional,
				IsPublic:                 false,
				ClientSecretEncrypted:    clientSecretEncrypted,
				TokenExpirationInSeconds: tt.clientLifetime,
			}
			err = database.CreateClient(context.Background(), nil, client)
			require.NoError(t, err)
			err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
				ClientID:     client.ID,
				PermissionID: permission.ID,
			})
			require.NoError(t, err)

			httpClient := createHTTPClient(t)
			formData := url.Values{
				"grant_type": {"client_credentials"},
			}
			data := postToTokenEndpointWithBasicAuth(t, httpClient, destURL, formData, client.ClientIdentifier, clientSecret)

			assert.InDelta(t, float64(tt.expectedLifetime), data["expires_in"], 0)

			accessToken, ok := data["access_token"].(string)
			if !assert.True(t, ok, "access_token should be a string") {
				return
			}
			claims := decodeJWTPayload(t, accessToken)
			iat, _ := claims["iat"].(float64)
			exp, _ := claims["exp"].(float64)
			assert.InDelta(t, float64(tt.expectedLifetime), exp-iat, 0, "exp - iat should be the token's lifetime")
		})
	}
}
