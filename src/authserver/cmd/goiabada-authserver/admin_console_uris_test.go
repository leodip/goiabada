package main

import (
	"context"
	"database/sql"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
)

// The auth server warns once at start when either of the configured admin console URL's addresses
// is not registered on admin-console-client, naming the missing list(s) and recover
// --register-admin-console-uris as the remedy; when the database holds no admin-console-client it
// warns of the absent client with no registration remedy; and a failed read stops nothing (#738
// decisions 9 and 13).

type adminConsoleClientStub struct {
	client            *record.Client
	redirectURIs      []record.RedirectURI
	postLogoutURIs    []record.PostLogoutRedirectURI
	getClientErr      error
	loadRedirectErr   error
	loadPostLogoutErr error

	gotIdentifier string
	gotTx         []*sql.Tx
}

func (s *adminConsoleClientStub) GetClientByClientIdentifier(_ context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error) {
	s.gotIdentifier = clientIdentifier
	s.gotTx = append(s.gotTx, tx)
	if s.getClientErr != nil {
		return nil, s.getClientErr
	}
	return s.client, nil
}

func (s *adminConsoleClientStub) ClientLoadRedirectURIs(_ context.Context, tx *sql.Tx, client *record.Client) error {
	s.gotTx = append(s.gotTx, tx)
	if s.loadRedirectErr != nil {
		return s.loadRedirectErr
	}
	client.RedirectURIs = append([]record.RedirectURI(nil), s.redirectURIs...)
	return nil
}

func (s *adminConsoleClientStub) ClientLoadPostLogoutRedirectURIs(_ context.Context, tx *sql.Tx, client *record.Client) error {
	s.gotTx = append(s.gotTx, tx)
	if s.loadPostLogoutErr != nil {
		return s.loadPostLogoutErr
	}
	client.PostLogoutRedirectURIs = append([]record.PostLogoutRedirectURI(nil), s.postLogoutURIs...)
	return nil
}

func TestLogUnregisteredAdminConsoleURIs_MissingAddressesAreReportedOnce(t *testing.T) {
	cases := []struct {
		name           string
		baseURL        string
		redirectURIs   []string
		postLogoutURIs []string
		wantLists      []string
	}{
		{
			name:           "both lists missing",
			baseURL:        "https://admin.example.com",
			redirectURIs:   []string{"https://old.example.com/auth/callback"},
			postLogoutURIs: []string{"https://old.example.com"},
			wantLists:      []string{"redirect URIs", "sign-out redirect URIs"},
		},
		{
			name:           "only redirect URI missing",
			baseURL:        "https://admin.example.com",
			redirectURIs:   []string{"https://old.example.com/auth/callback"},
			postLogoutURIs: []string{"https://admin.example.com"},
			wantLists:      []string{"redirect URIs"},
		},
		{
			name:           "only sign-out redirect URI missing",
			baseURL:        "https://admin.example.com",
			redirectURIs:   []string{"https://admin.example.com/auth/callback"},
			postLogoutURIs: []string{"https://old.example.com"},
			wantLists:      []string{"sign-out redirect URIs"},
		},
		{
			name:           "loopback port difference counts as missing",
			baseURL:        "http://localhost:9091",
			redirectURIs:   []string{"http://localhost:9092/auth/callback"},
			postLogoutURIs: []string{"http://localhost:9092"},
			wantLists:      []string{"redirect URIs", "sign-out redirect URIs"},
		},
		{
			name:           "trailing slash difference counts as missing",
			baseURL:        "https://admin.example.com/",
			redirectURIs:   []string{"https://admin.example.com/auth/callback"},
			postLogoutURIs: []string{"https://admin.example.com"},
			wantLists:      []string{"redirect URIs", "sign-out redirect URIs"},
		},
		{
			name:           "case difference counts as missing",
			baseURL:        "https://admin.example.com",
			redirectURIs:   []string{"https://ADMIN.example.com/auth/callback"},
			postLogoutURIs: []string{"https://ADMIN.example.com"},
			wantLists:      []string{"redirect URIs", "sign-out redirect URIs"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			stub := &adminConsoleClientStub{
				client: &record.Client{ID: 1, ClientIdentifier: "admin-console-client"},
			}
			for _, u := range tc.redirectURIs {
				stub.redirectURIs = append(stub.redirectURIs, record.RedirectURI{ClientID: 1, URI: u})
			}
			for _, u := range tc.postLogoutURIs {
				stub.postLogoutURIs = append(stub.postLogoutURIs, record.PostLogoutRedirectURI{ClientID: 1, URI: u})
			}

			logUnregisteredAdminConsoleURIs(context.Background(), stub, tc.baseURL)

			assert.Equal(t, "admin-console-client", stub.gotIdentifier)
			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "admin-console-client", records[0].Attrs["client_identifier"])
			assert.Equal(t, tc.baseURL, records[0].Attrs["admin_console_base_url"])
			assert.Equal(t, tc.wantLists, records[0].Attrs["missing_lists"])
			remedy, _ := records[0].Attrs["remedy"].(string)
			assert.Contains(t, remedy, "goiabada-authserver recover --register-admin-console-uris")
			assert.Contains(t, remedy, "configuration")
		})
	}
}

func TestLogUnregisteredAdminConsoleURIs_BothRegisteredWritesNothing(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	stub := &adminConsoleClientStub{
		client: &record.Client{ID: 1, ClientIdentifier: "admin-console-client"},
		redirectURIs: []record.RedirectURI{
			{ClientID: 1, URI: "https://old.example.com/auth/callback"},
			{ClientID: 1, URI: "https://admin.example.com/auth/callback"},
		},
		postLogoutURIs: []record.PostLogoutRedirectURI{
			{ClientID: 1, URI: "https://old.example.com"},
			{ClientID: 1, URI: "https://admin.example.com"},
		},
	}

	logUnregisteredAdminConsoleURIs(context.Background(), stub, "https://admin.example.com")

	assert.Equal(t, "admin-console-client", stub.gotIdentifier)
	assert.Empty(t, logs.Records())
}

func TestLogUnregisteredAdminConsoleURIs_AbsentClientIsReportedWithoutRegistrationRemedy(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	stub := &adminConsoleClientStub{client: nil}

	logUnregisteredAdminConsoleURIs(context.Background(), stub, "https://admin.example.com")

	assert.Equal(t, "admin-console-client", stub.gotIdentifier)
	records := logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Contains(t, records[0].Message, "admin console client")
	assert.Equal(t, "admin-console-client", records[0].Attrs["client_identifier"])
	assert.NotContains(t, records[0].Attrs, "remedy")
	assert.NotContains(t, records[0].Attrs, "missing_lists")
	text := logs.Text()
	assert.NotContains(t, text, "recover")
	assert.NotContains(t, text, "--register-admin-console-uris")
}

func TestLogUnregisteredAdminConsoleURIs_AFailedReadIsReported(t *testing.T) {
	cases := []struct {
		name string
		stub *adminConsoleClientStub
	}{
		{
			name: "reading the client fails",
			stub: &adminConsoleClientStub{
				getClientErr: errs.New("database unreachable"),
			},
		},
		{
			name: "reading redirect URIs fails",
			stub: &adminConsoleClientStub{
				client:          &record.Client{ID: 1, ClientIdentifier: "admin-console-client"},
				loadRedirectErr: errs.New("database unreachable"),
			},
		},
		{
			name: "reading sign-out redirect URIs fails",
			stub: &adminConsoleClientStub{
				client:            &record.Client{ID: 1, ClientIdentifier: "admin-console-client"},
				loadPostLogoutErr: errs.New("database unreachable"),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			logUnregisteredAdminConsoleURIs(context.Background(), tc.stub, "https://admin.example.com")

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Contains(t, records[0].Message, "not checked")
			assert.Equal(t, "admin-console-client", records[0].Attrs["client_identifier"])
			assert.NotContains(t, records[0].Attrs, "remedy")
			assert.Contains(t, logs.Text(), "database unreachable")
		})
	}
}

// A misconfigured console URL carrying user info (or any "@" in its raw text, RFC 3986 section
// 3.2.1) must not write credentials to the startup warning while still reporting the client,
// missing lists and remedy.
func TestLogUnregisteredAdminConsoleURIs_RedactsConsoleURLContainingAt(t *testing.T) {
	const placeholderSecret = "placeholder-console-secret"
	cases := []struct {
		name    string
		baseURL string
	}{
		{
			name:    "https URL with userinfo password",
			baseURL: "https://admin:" + placeholderSecret + "@admin.example.com",
		},
		{
			name:    "unparseable URL with userinfo password",
			baseURL: "https://admin:" + placeholderSecret + "@bad host:notaport/\x7f",
		},
		{
			name:    "at-sign in path",
			baseURL: "https://admin.example.com/user@tenant",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			stub := &adminConsoleClientStub{
				client: &record.Client{ID: 1, ClientIdentifier: "admin-console-client"},
				redirectURIs: []record.RedirectURI{
					{ClientID: 1, URI: "https://old.example.com/auth/callback"},
				},
				postLogoutURIs: []record.PostLogoutRedirectURI{
					{ClientID: 1, URI: "https://old.example.com"},
				},
			}

			logUnregisteredAdminConsoleURIs(context.Background(), stub, tc.baseURL)

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "admin-console-client", records[0].Attrs["client_identifier"])
			assert.Equal(t, "[redacted]", records[0].Attrs["admin_console_base_url"])
			assert.Equal(t, []string{"redirect URIs", "sign-out redirect URIs"}, records[0].Attrs["missing_lists"])
			remedy, _ := records[0].Attrs["remedy"].(string)
			assert.Contains(t, remedy, "goiabada-authserver recover --register-admin-console-uris")

			text := logs.Text()
			assert.NotContains(t, text, placeholderSecret)
			assert.NotContains(t, text, "admin.example.com")
			assert.NotContains(t, text, "@")
		})
	}
}
