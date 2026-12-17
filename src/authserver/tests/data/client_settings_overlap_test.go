package datatests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func expectedClientSettingsOf(c *record.Client) *api.ExpectedClientSettings {
	return &api.ExpectedClientSettings{
		DisabledSignInMethods:    []string{},
		ClientIdentifier:         c.ClientIdentifier,
		Description:              c.Description,
		WebsiteURL:               c.WebsiteURL,
		PrivacyPolicyURL:         c.PrivacyPolicyURL,
		TermsOfServiceURL:        c.TermsOfServiceURL,
		DisplayName:              c.DisplayName,
		Enabled:                  c.Enabled,
		ConsentRequired:          c.ConsentRequired,
		RememberConsent:          c.RememberConsent,
		ShowLogo:                 c.ShowLogo,
		ShowDisplayName:          c.ShowDisplayName,
		ShowDescription:          c.ShowDescription,
		ShowWebsiteURL:           c.ShowWebsiteURL,
		DefaultACRLevel:          string(c.DefaultACRLevel),
		AllowRememberedBrowser:   c.AllowRememberedBrowser,
		IsPublic:                 c.IsPublic,
		AuthorizationCodeEnabled: c.AuthorizationCodeEnabled,
	}
}

func createClientSettingsOverlapFixture(t *testing.T, db data.Database) *record.Client {
	t.Helper()
	ctx := context.Background()
	ensureManagePermissionOn(t, db)
	client := &record.Client{
		ClientIdentifier:                        "cli_ov_" + fake.LetterN(8),
		Description:                             "Sales\nSupport",
		WebsiteURL:                              "https://initial.example",
		PrivacyPolicyURL:                        "https://initial.example/privacy",
		TermsOfServiceURL:                       "https://initial.example/terms",
		DisplayName:                             "Initial App",
		Enabled:                                 true,
		ConsentRequired:                         false,
		RememberConsent:                         true,
		ShowLogo:                                true,
		ShowDisplayName:                         true,
		ShowDescription:                         false,
		ShowWebsiteURL:                          true,
		DefaultACRLevel:                         record.ACRLevel2Optional,
		AllowRememberedBrowser:                  true,
		IsPublic:                                false,
		AuthorizationCodeEnabled:                true,
		ClientCredentialsEnabled:                true,
		IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
		IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
	}
	require.NoError(t, db.CreateClient(ctx, nil, client))
	t.Cleanup(func() { _ = db.DeleteClient(context.Background(), nil, client.ID) })
	return client
}

func runClientSettingsOverlapTest(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	client := createClientSettingsOverlapFixture(t, primary)
	clientIDStr := strconv.FormatInt(client.ID, 10)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	expected := expectedClientSettingsOf(client)

	winnerBody, err := json.Marshal(api.UpdateClientSettingsRequest{
		ClientIdentifier:  client.ClientIdentifier + "_won",
		Description:       "Sales\r\nSupport",
		WebsiteURL:        client.WebsiteURL,
		PrivacyPolicyURL:  client.PrivacyPolicyURL,
		TermsOfServiceURL: client.TermsOfServiceURL,
		DisplayName:       "Winner App",
		Enabled:           true,
		ConsentRequired:   false,
		ShowLogo:          true,
		ShowDisplayName:   true,
		ShowDescription:   false,
		ShowWebsiteURL:    true,
		DefaultACRLevel:   string(record.ACRLevel2Optional),
		ExpectedSettings:  expected,
	})
	require.NoError(t, err)

	// Competing writer edits a disjoint field (consentRequired) from the same loaded baseline.
	loserBody, err := json.Marshal(api.UpdateClientSettingsRequest{
		ClientIdentifier:  client.ClientIdentifier,
		Description:       client.Description,
		WebsiteURL:        client.WebsiteURL,
		PrivacyPolicyURL:  client.PrivacyPolicyURL,
		TermsOfServiceURL: client.TermsOfServiceURL,
		DisplayName:       client.DisplayName,
		Enabled:           true,
		ConsentRequired:   true,
		ShowLogo:          true,
		ShowDisplayName:   true,
		ShowDescription:   false,
		ShowWebsiteURL:    true,
		DefaultACRLevel:   string(record.ACRLevel2Optional),
		ExpectedSettings:  expected,
	})
	require.NoError(t, err)

	b := newBarrier(t, "winning client settings save")
	winnerAudit := &recoveryAuditRecorder{}
	winnerDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		// Park right after AcquireManagePermissionRow (before AcquireClientRow updates the clients
		// row), so the competing writer passes its pre-transaction GetClientByID on every engine
		// (including locking READ COMMITTED on SQL Server) and blocks on AcquireManagePermissionRow.
		winnerDone <- serveAdminAPI(ctx,
			apihandlers.HandleClientUpdatePut(&parkedAfterAcquireManageLock{Database: primary, b: b}, inputvalidation.NewIdentifierValidator(), winnerAudit),
			http.MethodPut, "/api/v1/admin/clients/"+clientIDStr,
			map[string]string{"id": clientIDStr}, winnerBody, "editor-a", manageScope)
	}()
	holder := b.awaitParked(t)

	loserAudit := &recoveryAuditRecorder{}
	loser := goBlocked(t, "competing client settings save waiting for administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		loserDB := &beforeTxHook{Database: secondary, hook: reached}
		return serveAdminAPI(ctx,
			apihandlers.HandleClientUpdatePut(loserDB, inputvalidation.NewIdentifierValidator(), loserAudit),
			http.MethodPut, "/api/v1/admin/clients/"+clientIDStr,
			map[string]string{"id": clientIDStr}, loserBody, "editor-b", manageScope)
	})
	loser.requireBlocked(t)
	loser.requireStillWaiting(t)

	b.releaseParked()
	winnerRR := awaitWorker(t, "winning client settings save", winnerDone)
	require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

	afterWinner, err := primary.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	require.NotNil(t, afterWinner)

	loserRR := loser.await(t)
	require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.NotContains(t, loserRR.Body.String(), client.ClientIdentifier+"_won", "conflict must not disclose current values")
	assert.NotContains(t, loserRR.Body.String(), "Winner App", "conflict must not disclose current values")

	afterLoser, err := primary.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	require.NotNil(t, afterLoser)
	assert.Equal(t, client.ClientIdentifier+"_won", afterLoser.ClientIdentifier)
	assert.Equal(t, "Sales\r\nSupport", afterLoser.Description)
	assert.Equal(t, "Winner App", afterLoser.DisplayName)
	assert.False(t, afterLoser.ConsentRequired)
	assert.Equal(t, afterWinner.UpdatedAt, afterLoser.UpdatedAt, "refused stale save must not change updated_at")

	assert.Equal(t, []string{audit.EventRevokedClientGrants, audit.EventUpdatedClientSettings}, winnerAudit.events)
	assert.Empty(t, loserAudit.events, "refused stale save must emit no audit event")
}

func TestClientSettingsSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused(t *testing.T) {
	skipIfSQLite(t)
	runClientSettingsOverlapTest(t, database, secondDatabase(t))
}

func TestClientSettingsSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runClientSettingsOverlapTest(t, f.primary, f.secondary)
}

func TestClientSettingsSave_SequentialStaleWriteRefusedOnEveryEngine(t *testing.T) {
	ctx := context.Background()
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	t.Run("line-ending-only change after pre-tx read refuses competing write with 409", func(t *testing.T) {
		client := createClientSettingsOverlapFixture(t, database)
		clientIDStr := strconv.FormatInt(client.ID, 10)
		expected := expectedClientSettingsOf(client)

		interveningBody, err := json.Marshal(api.UpdateClientSettingsRequest{
			ClientIdentifier:  client.ClientIdentifier,
			Description:       "Sales\r\nSupport",
			WebsiteURL:        client.WebsiteURL,
			PrivacyPolicyURL:  client.PrivacyPolicyURL,
			TermsOfServiceURL: client.TermsOfServiceURL,
			DisplayName:       client.DisplayName,
			Enabled:           client.Enabled,
			ConsentRequired:   client.ConsentRequired,
			ShowLogo:          client.ShowLogo,
			ShowDisplayName:   client.ShowDisplayName,
			ShowDescription:   client.ShowDescription,
			ShowWebsiteURL:    client.ShowWebsiteURL,
			DefaultACRLevel:   string(client.DefaultACRLevel),
			ExpectedSettings:  expected,
		})
		require.NoError(t, err)

		staleBody, err := json.Marshal(api.UpdateClientSettingsRequest{
			ClientIdentifier:  client.ClientIdentifier + "_stale",
			Description:       client.Description,
			WebsiteURL:        client.WebsiteURL,
			PrivacyPolicyURL:  client.PrivacyPolicyURL,
			TermsOfServiceURL: client.TermsOfServiceURL,
			DisplayName:       "Stale App",
			Enabled:           client.Enabled,
			ConsentRequired:   true,
			ShowLogo:          client.ShowLogo,
			ShowDisplayName:   client.ShowDisplayName,
			ShowDescription:   client.ShowDescription,
			ShowWebsiteURL:    client.ShowWebsiteURL,
			DefaultACRLevel:   string(client.DefaultACRLevel),
			ExpectedSettings:  expected,
		})
		require.NoError(t, err)

		var interveningRR *httptest.ResponseRecorder
		staleDB := &beforeTxHook{
			Database: database,
			hook: func() {
				interveningRR = serveAdminAPI(ctx,
					apihandlers.HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/clients/"+clientIDStr,
					map[string]string{"id": clientIDStr}, interveningBody, "editor-a", manageScope)
			},
		}

		staleAudit := &recoveryAuditRecorder{}
		staleRR := serveAdminAPI(ctx,
			apihandlers.HandleClientUpdatePut(staleDB, inputvalidation.NewIdentifierValidator(), staleAudit),
			http.MethodPut, "/api/v1/admin/clients/"+clientIDStr,
			map[string]string{"id": clientIDStr}, staleBody, "editor-b", manageScope)

		require.True(t, staleDB.fired)
		require.NotNil(t, interveningRR)
		require.Equal(t, http.StatusOK, interveningRR.Code, interveningRR.Body.String())

		require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(staleRR.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
		assert.Empty(t, staleAudit.events)

		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		assert.Equal(t, client.ClientIdentifier, stored.ClientIdentifier)
		assert.Equal(t, "Sales\r\nSupport", stored.Description)
		assert.Equal(t, "Initial App", stored.DisplayName)
		assert.False(t, stored.ConsentRequired)
	})

	t.Run("controlling authorizationCodeEnabled flip with omitted defaultAcrLevel refuses with 409", func(t *testing.T) {
		client := createClientSettingsOverlapFixture(t, database)
		clientIDStr := strconv.FormatInt(client.ID, 10)
		expected := expectedClientSettingsOf(client)

		flowsBody, err := json.Marshal(api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled: false,
			ClientCredentialsEnabled: true,
		})
		require.NoError(t, err)

		staleBody, err := json.Marshal(api.UpdateClientSettingsRequest{
			ClientIdentifier:  client.ClientIdentifier,
			Description:       "Edited without defaultAcrLevel",
			WebsiteURL:        client.WebsiteURL,
			PrivacyPolicyURL:  client.PrivacyPolicyURL,
			TermsOfServiceURL: client.TermsOfServiceURL,
			DisplayName:       client.DisplayName,
			Enabled:           client.Enabled,
			ConsentRequired:   client.ConsentRequired,
			ShowLogo:          client.ShowLogo,
			ShowDisplayName:   client.ShowDisplayName,
			ShowDescription:   client.ShowDescription,
			ShowWebsiteURL:    client.ShowWebsiteURL,
			ExpectedSettings:  expected,
		})
		require.NoError(t, err)

		var flowsRR *httptest.ResponseRecorder
		staleDB := &beforeTxHook{
			Database: database,
			hook: func() {
				flowsRR = serveAdminAPI(ctx,
					apihandlers.HandleClientOAuth2FlowsPut(database, &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/clients/"+clientIDStr+"/oauth2-flows",
					map[string]string{"id": clientIDStr}, flowsBody, "editor-a", manageScope)
			},
		}

		staleAudit := &recoveryAuditRecorder{}
		staleRR := serveAdminAPI(ctx,
			apihandlers.HandleClientUpdatePut(staleDB, inputvalidation.NewIdentifierValidator(), staleAudit),
			http.MethodPut, "/api/v1/admin/clients/"+clientIDStr,
			map[string]string{"id": clientIDStr}, staleBody, "editor-b", manageScope)

		require.True(t, staleDB.fired)
		require.NotNil(t, flowsRR)
		require.Equal(t, http.StatusOK, flowsRR.Code, flowsRR.Body.String())

		require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(staleRR.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
		assert.Empty(t, staleAudit.events)

		stored, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		assert.False(t, stored.AuthorizationCodeEnabled)
		assert.Equal(t, "Sales\nSupport", stored.Description)
	})
}
