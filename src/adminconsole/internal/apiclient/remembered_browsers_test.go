package apiclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthServerClient_RememberedBrowserListsDecodeWireFields(t *testing.T) {
	t.Parallel()

	methods := []struct {
		name    string
		wantURI string
		call    func(c *AuthServerClient) ([]api.RememberedBrowserResponse, error)
	}{
		{
			name:    "GetUserRememberedBrowsersByUserID",
			wantURI: "/api/v1/admin/users/42/remembered-browsers",
			call: func(c *AuthServerClient) ([]api.RememberedBrowserResponse, error) {
				return c.GetUserRememberedBrowsersByUserID(context.Background(), "an-access-token", 42)
			},
		},
		{
			name:    "GetAccountRememberedBrowsers",
			wantURI: "/api/v1/account/remembered-browsers",
			call: func(c *AuthServerClient) ([]api.RememberedBrowserResponse, error) {
				return c.GetAccountRememberedBrowsers(context.Background(), "an-access-token")
			},
		},
	}

	const wireBody = `{"rememberedBrowsers":[` +
		`{"managementId":"0123456789abcdef0123456789abcdef","browserName":"Chrome 131","browserOS":"macOS",` +
		`"createdAt":"2026-09-16T10:00:00.123456Z","lastUsedAt":"2026-09-17T11:30:00Z","expiresAt":"2026-10-16T10:00:00.123456Z"},` +
		`{"managementId":"fedcba9876543210fedcba9876543210","browserName":"Firefox 132","browserOS":"Linux",` +
		`"createdAt":"2026-09-15T08:00:00Z","lastUsedAt":null,"expiresAt":"2026-10-15T08:00:00Z"}` +
		`]}`

	for _, method := range methods {
		t.Run(method.name, func(t *testing.T) {
			t.Parallel()
			client, recorded := servesSessions(t, wireBody)

			browsers, err := method.call(client)
			require.NoError(t, err)
			require.Len(t, browsers, 2)

			gotURI, gotAuthorization := recorded()
			assert.Equal(t, method.wantURI, gotURI)
			assert.Equal(t, "Bearer an-access-token", gotAuthorization)

			assert.Equal(t, "0123456789abcdef0123456789abcdef", browsers[0].ManagementID)
			assert.Equal(t, "Chrome 131", browsers[0].BrowserName)
			assert.Equal(t, "macOS", browsers[0].BrowserOS)
			assert.Equal(t, time.Date(2026, time.September, 16, 10, 0, 0, 123_456_000, time.UTC), browsers[0].CreatedAt.UTC())
			require.NotNil(t, browsers[0].LastUsedAt)
			assert.Equal(t, time.Date(2026, time.September, 17, 11, 30, 0, 0, time.UTC), browsers[0].LastUsedAt.UTC())
			assert.Equal(t, time.Date(2026, time.October, 16, 10, 0, 0, 123_456_000, time.UTC), browsers[0].ExpiresAt.UTC())

			assert.Equal(t, "fedcba9876543210fedcba9876543210", browsers[1].ManagementID)
			assert.Equal(t, "Firefox 132", browsers[1].BrowserName)
			assert.Equal(t, "Linux", browsers[1].BrowserOS)
			assert.Nil(t, browsers[1].LastUsedAt)
		})

		t.Run(method.name+"/empty", func(t *testing.T) {
			t.Parallel()
			client, _ := servesSessions(t, `{"rememberedBrowsers":[]}`)

			browsers, err := method.call(client)
			require.NoError(t, err)
			assert.NotNil(t, browsers)
			assert.Empty(t, browsers)
		})
	}
}

func TestAuthServerClient_RememberedBrowserWrites(t *testing.T) {
	t.Parallel()

	const validID = "0123456789abcdef0123456789abcdef"

	methods := []struct {
		name       string
		wantMethod string
		wantURI    string
		call       func(c *AuthServerClient) error
	}{
		{
			name:       "ForgetUserRememberedBrowser",
			wantMethod: http.MethodDelete,
			wantURI:    "/api/v1/admin/users/42/remembered-browsers/" + validID,
			call: func(c *AuthServerClient) error {
				return c.ForgetUserRememberedBrowser(context.Background(), "an-access-token", 42, validID)
			},
		},
		{
			name:       "ForgetAllUserRememberedBrowsers",
			wantMethod: http.MethodPost,
			wantURI:    "/api/v1/admin/users/42/remembered-browsers/forget-all",
			call: func(c *AuthServerClient) error {
				return c.ForgetAllUserRememberedBrowsers(context.Background(), "an-access-token", 42)
			},
		},
		{
			name:       "ForgetAccountRememberedBrowser",
			wantMethod: http.MethodDelete,
			wantURI:    "/api/v1/account/remembered-browsers/" + validID,
			call: func(c *AuthServerClient) error {
				return c.ForgetAccountRememberedBrowser(context.Background(), "an-access-token", validID)
			},
		},
		{
			name:       "ForgetAllAccountRememberedBrowsers",
			wantMethod: http.MethodPost,
			wantURI:    "/api/v1/account/remembered-browsers/forget-all",
			call: func(c *AuthServerClient) error {
				return c.ForgetAllAccountRememberedBrowsers(context.Background(), "an-access-token")
			},
		},
	}

	for _, tc := range methods {
		t.Run(tc.name+"/success true", func(t *testing.T) {
			t.Parallel()
			var gotMethod, gotURI, gotAuth, gotBody string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotURI = r.URL.RequestURI()
				gotAuth = r.Header.Get("Authorization")
				raw, _ := io.ReadAll(r.Body)
				gotBody = string(raw)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":true}`))
			}))
			t.Cleanup(server.Close)

			err := tc.call(NewAuthServerClient(server.URL, nil, nil))
			require.NoError(t, err)
			assert.Equal(t, tc.wantMethod, gotMethod)
			assert.Equal(t, tc.wantURI, gotURI)
			assert.Equal(t, "Bearer an-access-token", gotAuth)
			assert.Empty(t, gotBody, "remembered-browser forget writes must send no request body")
		})

		t.Run(tc.name+"/success false refused", func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"success":false}`))
			}))
			t.Cleanup(server.Close)

			err := tc.call(NewAuthServerClient(server.URL, nil, nil))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "success=false")
		})
	}
}

func TestAuthServerClient_RememberedBrowserForgetRejectsMalformedIDBeforeRequest(t *testing.T) {
	t.Parallel()

	badIDs := []string{
		"",
		"forget-all",
		"../forget-all",
		"0123456789ABCDEF0123456789ABCDEF",  // uppercase hex
		"0123456789abcdef0123456789abcde",   // 31 chars
		"0123456789abcdef0123456789abcdef0", // 33 chars
		"0123456789abcdef0123456789abcdeg",  // non-hex
		"0123456789abcdef/123456789abcdef",  // slash
		"0123456789abcdef?123456789abcdef",  // query
	}

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(server.Close)
	client := NewAuthServerClient(server.URL, nil, nil)

	for _, id := range badIDs {
		t.Run("user/"+id, func(t *testing.T) {
			err := client.ForgetUserRememberedBrowser(context.Background(), "tok", 42, id)
			require.Error(t, err)
		})
		t.Run("account/"+id, func(t *testing.T) {
			err := client.ForgetAccountRememberedBrowser(context.Background(), "tok", id)
			require.Error(t, err)
		})
	}
	assert.Zero(t, calls.Load(), "malformed management IDs must be rejected before constructing an API request")
}
