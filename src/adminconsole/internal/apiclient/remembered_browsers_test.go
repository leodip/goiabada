package apiclient

import (
	"context"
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
