package datatests

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// beforeTransactionHookDB wraps a real data.Database and runs beforeTx once right before the first
// RunInTransaction call. Handlers read the client before opening their transaction, so this hook
// deterministically interleaves another committed save between the initial load and the write
// transaction on every engine, SQLite's single connection included (#1157).
type beforeTransactionHookDB struct {
	data.Database
	beforeTx func()
	fired    bool
}

func (d *beforeTransactionHookDB) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if !d.fired && d.beforeTx != nil {
		d.fired = true
		d.beforeTx()
	}
	return d.Database.RunInTransaction(ctx, fn)
}

func TestClientSectionSaves_OverlappingEditsPreserveAllSections(t *testing.T) {
	managePermissionRow(t)
	ctx := context.Background()
	boolPtr := func(v bool) *bool { return &v }
	globalSettings := &record.Settings{
		ID:                                      1,
		RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
	}

	seedClient := func(t *testing.T) *record.Client {
		t.Helper()
		client := &record.Client{
			ClientIdentifier:                        "ov-" + fake.LetterN(10),
			Description:                             "initial-desc",
			WebsiteURL:                              "https://initial.example",
			DisplayName:                             "Initial App",
			Enabled:                                 true,
			ConsentRequired:                         false,
			RememberConsent:                         true,
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("initial-encrypted-secret"),
			DefaultACRLevel:                         record.ACRLevel1,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(false),
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(false),
			TokenExpirationInSeconds:                300,
			RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
			IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
		}
		require.NoError(t, database.CreateClient(ctx, nil, client))
		return client
	}

	putClientSection := func(t *testing.T, db data.Database, clientID int64, suffix string, body any,
		handler func(data.Database) http.HandlerFunc) *httptest.ResponseRecorder {
		t.Helper()
		target := "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + suffix
		req := adminRequest(t, http.MethodPut, target, body, globalSettings)
		req.SetPathValue("id", strconv.FormatInt(clientID, 10))
		rr := httptest.NewRecorder()
		handler(db).ServeHTTP(rr, req)
		return rr
	}

	decodeClientResponse := func(t *testing.T, rr *httptest.ResponseRecorder) api.ClientResponse {
		t.Helper()
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		return resp.Client
	}

	expectedFor := func(c *record.Client) map[string]any {
		return map[string]any{
			"clientIdentifier":         c.ClientIdentifier,
			"description":              c.Description,
			"websiteUrl":               c.WebsiteURL,
			"privacyPolicyUrl":         c.PrivacyPolicyURL,
			"termsOfServiceUrl":        c.TermsOfServiceURL,
			"displayName":              c.DisplayName,
			"enabled":                  c.Enabled,
			"consentRequired":          c.ConsentRequired,
			"rememberConsent":          c.RememberConsent,
			"showLogo":                 c.ShowLogo,
			"showDisplayName":          c.ShowDisplayName,
			"showDescription":          c.ShowDescription,
			"showWebsiteUrl":           c.ShowWebsiteURL,
			"defaultAcrLevel":          string(c.DefaultACRLevel),
			"allowRememberedBrowser":   c.AllowRememberedBrowser,
			"disabledSignInMethods":    []string{},
			"isPublic":                 c.IsPublic,
			"authorizationCodeEnabled": c.AuthorizationCodeEnabled,
		}
	}

	t.Run("nested flow save inside general settings save inside token save preserves all three", func(t *testing.T) {
		client := seedClient(t)

		var flowsResp api.ClientResponse
		var settingsResp api.ClientResponse

		settingsDB := &beforeTransactionHookDB{
			Database: database,
			beforeTx: func() {
				rr := putClientSection(t, database, client.ID, "/oauth2-flows", api.UpdateClientOAuth2FlowsRequest{
					AuthorizationCodeEnabled:                true,
					ClientCredentialsEnabled:                false,
					PKCERequired:                            nil,
					ImplicitGrantEnabled:                    boolPtr(true),
					ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientOAuth2FlowsPut(db, &countingAuditLogger{})
				})
				flowsResp = decodeClientResponse(t, rr)
			},
		}

		tokensDB := &beforeTransactionHookDB{
			Database: database,
			beforeTx: func() {
				rr := putClientSection(t, settingsDB, client.ID, "", map[string]any{
					"clientIdentifier":       client.ClientIdentifier,
					"description":            "updated-desc",
					"websiteUrl":             "https://updated.example",
					"privacyPolicyUrl":       "",
					"termsOfServiceUrl":      "",
					"displayName":            "Updated App",
					"enabled":                false,
					"consentRequired":        true,
					"showLogo":               false,
					"showDisplayName":        true,
					"showDescription":        false,
					"showWebsiteUrl":         false,
					"defaultAcrLevel":        string(record.ACRLevel2Mandatory),
					"allowRememberedBrowser": true,
					"expectedSettings":       expectedFor(client),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), &countingAuditLogger{})
				})
				settingsResp = decodeClientResponse(t, rr)
			},
		}

		rr := putClientSection(t, tokensDB, client.ID, "/tokens", api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                900,
			RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
			RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
			IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingOn.String(),
			IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingOff.String(),
		}, func(db data.Database) http.HandlerFunc {
			return apihandlers.HandleClientTokensPut(db, &countingAuditLogger{})
		})
		tokensResp := decodeClientResponse(t, rr)

		require.True(t, tokensDB.fired, "settings save must run between tokens load and transaction")
		require.True(t, settingsDB.fired, "flows save must run between settings load and transaction")

		// Flows committed first: sees its own edits and initial settings/tokens.
		assert.True(t, flowsResp.AuthorizationCodeEnabled)
		assert.False(t, flowsResp.ClientCredentialsEnabled)
		assert.Nil(t, flowsResp.PKCERequired)
		require.NotNil(t, flowsResp.ImplicitGrantEnabled)
		assert.True(t, *flowsResp.ImplicitGrantEnabled)
		require.NotNil(t, flowsResp.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *flowsResp.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, "initial-desc", flowsResp.Description)
		assert.Equal(t, 300, flowsResp.TokenExpirationInSeconds)

		// Settings committed second: sees its own edits plus the prior flows commit, and initial tokens.
		assert.Equal(t, "updated-desc", settingsResp.Description)
		assert.Equal(t, "https://updated.example", settingsResp.WebsiteURL)
		assert.Equal(t, "Updated App", settingsResp.DisplayName)
		assert.False(t, settingsResp.Enabled)
		assert.True(t, settingsResp.ConsentRequired)
		assert.True(t, settingsResp.ShowDisplayName)
		assert.Equal(t, string(record.ACRLevel2Mandatory), settingsResp.DefaultACRLevel)
		assert.True(t, settingsResp.AuthorizationCodeEnabled)
		assert.False(t, settingsResp.ClientCredentialsEnabled)
		assert.Nil(t, settingsResp.PKCERequired)
		require.NotNil(t, settingsResp.ImplicitGrantEnabled)
		assert.True(t, *settingsResp.ImplicitGrantEnabled)
		assert.Equal(t, 300, settingsResp.TokenExpirationInSeconds)

		// Tokens committed third: sees its own edits plus both prior commits.
		assert.Equal(t, 900, tokensResp.TokenExpirationInSeconds)
		assert.Equal(t, 3600, tokensResp.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 86400, tokensResp.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOn.String(), tokensResp.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOff.String(), tokensResp.IncludeOpenIDConnectClaimsInIDToken)
		assert.Equal(t, "updated-desc", tokensResp.Description)
		assert.False(t, tokensResp.Enabled)
		assert.Equal(t, string(record.ACRLevel2Mandatory), tokensResp.DefaultACRLevel)
		assert.True(t, tokensResp.AuthorizationCodeEnabled)
		assert.False(t, tokensResp.ClientCredentialsEnabled)
		assert.Nil(t, tokensResp.PKCERequired)

		// Independently read the final stored row and verify every edit survived.
		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.Equal(t, client.ClientIdentifier, stored.ClientIdentifier)
		assert.False(t, stored.IsPublic)
		assert.Equal(t, []byte("initial-encrypted-secret"), stored.ClientSecretEncrypted)
		assert.Equal(t, "updated-desc", stored.Description)
		assert.Equal(t, "https://updated.example", stored.WebsiteURL)
		assert.Equal(t, "Updated App", stored.DisplayName)
		assert.False(t, stored.Enabled)
		assert.True(t, stored.ConsentRequired)
		assert.True(t, stored.ShowDisplayName)
		assert.Equal(t, record.ACRLevel2Mandatory, stored.DefaultACRLevel)
		assert.True(t, stored.AllowRememberedBrowser, "concurrent allowRememberedBrowser edit must survive overlapping token save")
		assert.True(t, stored.AuthorizationCodeEnabled)
		assert.False(t, stored.ClientCredentialsEnabled)
		assert.Nil(t, stored.PKCERequired)
		require.NotNil(t, stored.ImplicitGrantEnabled)
		assert.True(t, *stored.ImplicitGrantEnabled)
		require.NotNil(t, stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 900, stored.TokenExpirationInSeconds)
		assert.Equal(t, 3600, stored.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 86400, stored.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOn.String(), stored.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOff.String(), stored.IncludeOpenIDConnectClaimsInIDToken)
	})

	t.Run("delayed oauth2 flows save preserves committed general settings and token edits", func(t *testing.T) {
		client := seedClient(t)

		flowsDB := &beforeTransactionHookDB{
			Database: database,
			beforeTx: func() {
				rrSettings := putClientSection(t, database, client.ID, "", map[string]any{
					"clientIdentifier":       client.ClientIdentifier,
					"description":            "settings-committed-first",
					"websiteUrl":             "",
					"privacyPolicyUrl":       "",
					"termsOfServiceUrl":      "",
					"displayName":            "",
					"enabled":                false,
					"consentRequired":        true,
					"showLogo":               false,
					"showDisplayName":        false,
					"showDescription":        false,
					"showWebsiteUrl":         false,
					"defaultAcrLevel":        string(record.ACRLevel2Mandatory),
					"allowRememberedBrowser": true,
					"expectedSettings":       expectedFor(client),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), &countingAuditLogger{})
				})
				decodeClientResponse(t, rrSettings)

				rrTokens := putClientSection(t, database, client.ID, "/tokens", api.UpdateClientTokensRequest{
					TokenExpirationInSeconds:                0,
					RefreshTokenOfflineIdleTimeoutInSeconds: 0,
					RefreshTokenOfflineMaxLifetimeInSeconds: 0,
					IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingOff.String(),
					IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingOn.String(),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientTokensPut(db, &countingAuditLogger{})
				})
				decodeClientResponse(t, rrTokens)
			},
		}

		rr := putClientSection(t, flowsDB, client.ID, "/oauth2-flows", api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled:                false,
			ClientCredentialsEnabled:                false,
			PKCERequired:                            nil,
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: nil,
		}, func(db data.Database) http.HandlerFunc {
			return apihandlers.HandleClientOAuth2FlowsPut(db, &countingAuditLogger{})
		})
		flowsResp := decodeClientResponse(t, rr)
		require.True(t, flowsDB.fired)

		assert.False(t, flowsResp.AuthorizationCodeEnabled)
		assert.False(t, flowsResp.ClientCredentialsEnabled)
		assert.Nil(t, flowsResp.PKCERequired)
		assert.Equal(t, "settings-committed-first", flowsResp.Description)
		assert.False(t, flowsResp.Enabled)
		assert.True(t, flowsResp.ConsentRequired)
		assert.Equal(t, string(record.ACRLevel2Mandatory), flowsResp.DefaultACRLevel)
		assert.Equal(t, 0, flowsResp.TokenExpirationInSeconds)
		assert.Equal(t, record.ThreeStateSettingOff.String(), flowsResp.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOn.String(), flowsResp.IncludeOpenIDConnectClaimsInIDToken)

		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.False(t, stored.AuthorizationCodeEnabled)
		assert.False(t, stored.ClientCredentialsEnabled)
		assert.Nil(t, stored.PKCERequired)
		assert.Nil(t, stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, "settings-committed-first", stored.Description)
		assert.False(t, stored.Enabled)
		assert.True(t, stored.ConsentRequired)
		assert.Equal(t, record.ACRLevel2Mandatory, stored.DefaultACRLevel)
		assert.True(t, stored.AllowRememberedBrowser, "committed allowRememberedBrowser edit must survive delayed oauth2 flows save")
		assert.Equal(t, 0, stored.TokenExpirationInSeconds)
		assert.Equal(t, 0, stored.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 0, stored.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOff.String(), stored.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOn.String(), stored.IncludeOpenIDConnectClaimsInIDToken)
	})

	t.Run("settings save submitting default ACR is refused after concurrent flow save disables authorization code", func(t *testing.T) {
		client := seedClient(t)

		settingsDB := &beforeTransactionHookDB{
			Database: database,
			beforeTx: func() {
				rrFlows := putClientSection(t, database, client.ID, "/oauth2-flows", api.UpdateClientOAuth2FlowsRequest{
					AuthorizationCodeEnabled: false,
					ClientCredentialsEnabled: true,
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientOAuth2FlowsPut(db, &countingAuditLogger{})
				})
				decodeClientResponse(t, rrFlows)
			},
		}

		rr := putClientSection(t, settingsDB, client.ID, "", map[string]any{
			"clientIdentifier":       "should-not-rename-" + fake.LetterN(6),
			"description":            "should-not-save",
			"websiteUrl":             "",
			"privacyPolicyUrl":       "",
			"termsOfServiceUrl":      "",
			"displayName":            "",
			"enabled":                false,
			"consentRequired":        false,
			"showLogo":               false,
			"showDisplayName":        false,
			"showDescription":        false,
			"showWebsiteUrl":         false,
			"defaultAcrLevel":        string(record.ACRLevel2Mandatory),
			"allowRememberedBrowser": true,
			"expectedSettings":       expectedFor(client),
		}, func(db data.Database) http.HandlerFunc {
			return apihandlers.HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), &countingAuditLogger{})
		})
		require.True(t, settingsDB.fired)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())

		var errResp map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "handler.client.default_acr_not_applicable", errResp["error_code"])

		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.False(t, stored.AuthorizationCodeEnabled, "concurrent flow edit must survive")
		assert.Equal(t, client.ClientIdentifier, stored.ClientIdentifier, "refused settings save must not rename")
		assert.Equal(t, "initial-desc", stored.Description, "refused settings save must not update description")
		assert.True(t, stored.Enabled, "refused settings save must not update enabled")
		assert.Equal(t, record.ACRLevel1, stored.DefaultACRLevel, "refused settings save must not change default ACR")
		assert.False(t, stored.AllowRememberedBrowser, "refused settings save must not change allowRememberedBrowser")
	})

	t.Run("delayed confidential authentication save preserves committed settings, flows and tokens", func(t *testing.T) {
		client := seedClient(t)
		cipher, err := encryption.NewDataCipher(bytes.Repeat([]byte("k"), 32))
		require.NoError(t, err)

		authDB := &beforeTransactionHookDB{
			Database: database,
			beforeTx: func() {
				rrSettings := putClientSection(t, database, client.ID, "", map[string]any{
					"clientIdentifier":       client.ClientIdentifier,
					"description":            "auth-conf-settings",
					"websiteUrl":             "https://conf.example",
					"privacyPolicyUrl":       "",
					"termsOfServiceUrl":      "",
					"displayName":            "Conf App",
					"enabled":                false,
					"consentRequired":        true,
					"showLogo":               false,
					"showDisplayName":        true,
					"showDescription":        false,
					"showWebsiteUrl":         false,
					"defaultAcrLevel":        string(record.ACRLevel2Mandatory),
					"allowRememberedBrowser": true,
					"expectedSettings":       expectedFor(client),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), &countingAuditLogger{})
				})
				decodeClientResponse(t, rrSettings)

				rrFlows := putClientSection(t, database, client.ID, "/oauth2-flows", api.UpdateClientOAuth2FlowsRequest{
					AuthorizationCodeEnabled:                false,
					ClientCredentialsEnabled:                true,
					PKCERequired:                            boolPtr(false),
					ImplicitGrantEnabled:                    boolPtr(true),
					ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientOAuth2FlowsPut(db, &countingAuditLogger{})
				})
				decodeClientResponse(t, rrFlows)

				rrTokens := putClientSection(t, database, client.ID, "/tokens", api.UpdateClientTokensRequest{
					TokenExpirationInSeconds:                1200,
					RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
					RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
					IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingOn.String(),
					IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingOff.String(),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientTokensPut(db, &countingAuditLogger{})
				})
				decodeClientResponse(t, rrTokens)
			},
		}

		newSecret := strings.Repeat("Cf7", 20)
		rr := putClientSection(t, authDB, client.ID, "/authentication", api.UpdateClientAuthenticationRequest{
			IsPublic:     false,
			ClientSecret: newSecret,
		}, func(db data.Database) http.HandlerFunc {
			return apihandlers.HandleClientAuthenticationPut(db, &countingAuditLogger{}, cipher)
		})
		authResp := decodeClientResponse(t, rr)
		require.True(t, authDB.fired)

		assert.False(t, authResp.IsPublic)
		assert.True(t, authResp.RememberConsent)
		assert.Equal(t, "auth-conf-settings", authResp.Description)
		assert.Equal(t, "https://conf.example", authResp.WebsiteURL)
		assert.Equal(t, "Conf App", authResp.DisplayName)
		assert.False(t, authResp.Enabled)
		assert.True(t, authResp.ConsentRequired)
		assert.True(t, authResp.ShowDisplayName)
		assert.Equal(t, string(record.ACRLevel2Mandatory), authResp.DefaultACRLevel)
		assert.False(t, authResp.AuthorizationCodeEnabled)
		assert.True(t, authResp.ClientCredentialsEnabled)
		require.NotNil(t, authResp.PKCERequired)
		assert.False(t, *authResp.PKCERequired)
		require.NotNil(t, authResp.ImplicitGrantEnabled)
		assert.True(t, *authResp.ImplicitGrantEnabled)
		require.NotNil(t, authResp.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *authResp.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 1200, authResp.TokenExpirationInSeconds)
		assert.Equal(t, 3600, authResp.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 86400, authResp.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOn.String(), authResp.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOff.String(), authResp.IncludeOpenIDConnectClaimsInIDToken)

		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.False(t, stored.IsPublic)
		assert.True(t, stored.RememberConsent)
		decrypted, err := cipher.Decrypt(stored.ClientSecretEncrypted)
		require.NoError(t, err)
		assert.Equal(t, newSecret, decrypted)
		assert.Equal(t, "auth-conf-settings", stored.Description)
		assert.Equal(t, "https://conf.example", stored.WebsiteURL)
		assert.Equal(t, "Conf App", stored.DisplayName)
		assert.False(t, stored.Enabled)
		assert.True(t, stored.ConsentRequired)
		assert.True(t, stored.ShowDisplayName)
		assert.Equal(t, record.ACRLevel2Mandatory, stored.DefaultACRLevel)
		assert.True(t, stored.AllowRememberedBrowser, "committed allowRememberedBrowser edit must survive delayed confidential authentication save")
		assert.False(t, stored.AuthorizationCodeEnabled)
		assert.True(t, stored.ClientCredentialsEnabled)
		require.NotNil(t, stored.PKCERequired)
		assert.False(t, *stored.PKCERequired)
		require.NotNil(t, stored.ImplicitGrantEnabled)
		assert.True(t, *stored.ImplicitGrantEnabled)
		require.NotNil(t, stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 1200, stored.TokenExpirationInSeconds)
		assert.Equal(t, 3600, stored.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 86400, stored.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOn.String(), stored.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOff.String(), stored.IncludeOpenIDConnectClaimsInIDToken)
	})

	t.Run("delayed public authentication save preserves committed settings, non-overridden flows and tokens while enforcing public invariants", func(t *testing.T) {
		client := &record.Client{
			ClientIdentifier:                        "ov-pub-" + fake.LetterN(10),
			Description:                             "initial-desc",
			WebsiteURL:                              "https://initial.example",
			DisplayName:                             "Initial App",
			Enabled:                                 true,
			ConsentRequired:                         false,
			RememberConsent:                         true,
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("initial-encrypted-secret"),
			TokenEndpointAuthMethod:                 "client_secret_post",
			DefaultACRLevel:                         record.ACRLevel1,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(false),
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(false),
			TokenExpirationInSeconds:                300,
			RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
			IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
		}
		require.NoError(t, database.CreateClient(ctx, nil, client))

		cipher, err := encryption.NewDataCipher(bytes.Repeat([]byte("k"), 32))
		require.NoError(t, err)

		authDB := &beforeTransactionHookDB{
			Database: database,
			beforeTx: func() {
				rrSettings := putClientSection(t, database, client.ID, "", map[string]any{
					"clientIdentifier":       client.ClientIdentifier,
					"description":            "auth-pub-settings",
					"websiteUrl":             "https://pub.example",
					"privacyPolicyUrl":       "",
					"termsOfServiceUrl":      "",
					"displayName":            "Pub App",
					"enabled":                false,
					"consentRequired":        true,
					"showLogo":               false,
					"showDisplayName":        true,
					"showDescription":        false,
					"showWebsiteUrl":         false,
					"defaultAcrLevel":        string(record.ACRLevel2Mandatory),
					"allowRememberedBrowser": true,
					"expectedSettings":       expectedFor(client),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), &countingAuditLogger{})
				})
				decodeClientResponse(t, rrSettings)

				rrFlows := putClientSection(t, database, client.ID, "/oauth2-flows", api.UpdateClientOAuth2FlowsRequest{
					AuthorizationCodeEnabled:                true,
					ClientCredentialsEnabled:                true,
					PKCERequired:                            boolPtr(false),
					ImplicitGrantEnabled:                    boolPtr(true),
					ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientOAuth2FlowsPut(db, &countingAuditLogger{})
				})
				decodeClientResponse(t, rrFlows)

				rrTokens := putClientSection(t, database, client.ID, "/tokens", api.UpdateClientTokensRequest{
					TokenExpirationInSeconds:                1500,
					RefreshTokenOfflineIdleTimeoutInSeconds: 4500,
					RefreshTokenOfflineMaxLifetimeInSeconds: 90000,
					IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingOff.String(),
					IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingOn.String(),
				}, func(db data.Database) http.HandlerFunc {
					return apihandlers.HandleClientTokensPut(db, &countingAuditLogger{})
				})
				decodeClientResponse(t, rrTokens)
			},
		}

		rr := putClientSection(t, authDB, client.ID, "/authentication", api.UpdateClientAuthenticationRequest{
			IsPublic: true,
		}, func(db data.Database) http.HandlerFunc {
			return apihandlers.HandleClientAuthenticationPut(db, &countingAuditLogger{}, cipher)
		})
		authResp := decodeClientResponse(t, rr)
		require.True(t, authDB.fired)

		assert.True(t, authResp.IsPublic)
		assert.False(t, authResp.RememberConsent)
		assert.Empty(t, authResp.TokenEndpointAuthMethod)
		assert.False(t, authResp.ClientCredentialsEnabled)
		require.NotNil(t, authResp.PKCERequired)
		assert.True(t, *authResp.PKCERequired)
		assert.Equal(t, "auth-pub-settings", authResp.Description)
		assert.Equal(t, "https://pub.example", authResp.WebsiteURL)
		assert.Equal(t, "Pub App", authResp.DisplayName)
		assert.False(t, authResp.Enabled)
		assert.True(t, authResp.ConsentRequired)
		assert.True(t, authResp.ShowDisplayName)
		assert.Equal(t, string(record.ACRLevel2Mandatory), authResp.DefaultACRLevel)
		assert.True(t, authResp.AuthorizationCodeEnabled)
		require.NotNil(t, authResp.ImplicitGrantEnabled)
		assert.True(t, *authResp.ImplicitGrantEnabled)
		require.NotNil(t, authResp.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *authResp.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 1500, authResp.TokenExpirationInSeconds)
		assert.Equal(t, 4500, authResp.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 90000, authResp.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOff.String(), authResp.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOn.String(), authResp.IncludeOpenIDConnectClaimsInIDToken)

		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.True(t, stored.IsPublic)
		assert.Nil(t, stored.ClientSecretEncrypted)
		assert.False(t, stored.RememberConsent)
		assert.Empty(t, stored.TokenEndpointAuthMethod)
		assert.False(t, stored.ClientCredentialsEnabled)
		require.NotNil(t, stored.PKCERequired)
		assert.True(t, *stored.PKCERequired)
		assert.Equal(t, "auth-pub-settings", stored.Description)
		assert.Equal(t, "https://pub.example", stored.WebsiteURL)
		assert.Equal(t, "Pub App", stored.DisplayName)
		assert.False(t, stored.Enabled)
		assert.True(t, stored.ConsentRequired)
		assert.True(t, stored.ShowDisplayName)
		assert.Equal(t, record.ACRLevel2Mandatory, stored.DefaultACRLevel)
		assert.True(t, stored.AllowRememberedBrowser, "committed allowRememberedBrowser edit must survive delayed public authentication save")
		assert.True(t, stored.AuthorizationCodeEnabled)
		require.NotNil(t, stored.ImplicitGrantEnabled)
		assert.True(t, *stored.ImplicitGrantEnabled)
		require.NotNil(t, stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *stored.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 1500, stored.TokenExpirationInSeconds)
		assert.Equal(t, 4500, stored.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 90000, stored.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, record.ThreeStateSettingOff.String(), stored.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, record.ThreeStateSettingOn.String(), stored.IncludeOpenIDConnectClaimsInIDToken)
	})
}
