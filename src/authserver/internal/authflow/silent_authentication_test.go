package authflow

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestSilentAuthentication_Run_TrustedFirstPartyManageAccountConsent guards the IsPublic and
// TrustedFirstParty fact wiring in SilentAuthentication.Run: a confidential Trusted First-Party
// client skips the consent check for authserver:manage-account without reading the consent table,
// while a public Trusted First-Party client still requires stored consent and is refused
// consent_required when none exists (#1278).
func TestSilentAuthentication_Run_TrustedFirstPartyManageAccountConsent(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	settings := &record.Settings{
		SignInMethodsLevel1: `["pwd"]`,
		SignInMethodsLevel2: `["otp"]`,
	}
	makeSession := func() *record.UserSession {
		return &record.UserSession{
			ID:                10,
			SessionIdentifier: "sid-tfp",
			UserID:            7,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			AuthTime:          now.Add(-time.Minute),
			Level1AuthTime:    now.Add(-time.Minute),
			User: record.User{
				ID:      7,
				Subject: "sub-7",
				Enabled: true,
			},
		}
	}

	t.Run("confidential trusted first-party client advances to ready_to_issue_code with no stored consent", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		session := makeSession()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid-tfp").Return(session, nil).Once()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), session).Return(nil).Once()

		client := &record.Client{
			ID:                42,
			ClientIdentifier:  "tfp-confidential",
			Enabled:           true,
			IsPublic:          false,
			TrustedFirstParty: true,
			ConsentRequired:   false,
			DefaultACRLevel:   record.ACRLevel1,
		}
		ac := ceremony.NewAuthContext(ceremony.Request{
			ClientID: client.ClientIdentifier,
			Prompt:   "none",
		})
		ac.SetScope("openid authserver:manage-account")

		browser := &activePolicyBrowserStub{}
		sessions := &activePolicySilentSessionsStub{valid: true}
		op := NewSilentAuthentication(db, sessions, passThroughScopes{}, &fakeAuditLogger{}, noLegalDocuments{}, rememberbrowser.SignInPolicy{}).
			WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, client, "sid-tfp", "127.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, res.Refusal)
		require.NoError(t, res.SaveErr)
		assert.Equal(t, 1, sessions.bumped)
		require.Len(t, browser.saves, 1)
		assert.Equal(t, ceremony.AuthStateReadyToIssueCode, browser.saves[0].AuthState)
		assert.Equal(t, "openid authserver:manage-account", browser.saves[0].Scope)
	})

	t.Run("public trusted first-party client is refused consent_required with no stored consent", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		session := makeSession()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sid-tfp").Return(session, nil).Once()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), session).Return(nil).Once()
		db.EXPECT().GetConsentByUserIDAndClientID(mock.Anything, (*sql.Tx)(nil), int64(7), int64(43)).Return(nil, nil).Once()

		client := &record.Client{
			ID:                43,
			ClientIdentifier:  "tfp-public",
			Enabled:           true,
			IsPublic:          true,
			RememberConsent:   true,
			TrustedFirstParty: true,
			ConsentRequired:   false,
			DefaultACRLevel:   record.ACRLevel1,
		}
		ac := ceremony.NewAuthContext(ceremony.Request{
			ClientID: client.ClientIdentifier,
			Prompt:   "none",
		})
		ac.SetScope("openid authserver:manage-account")

		browser := &activePolicyBrowserStub{}
		sessions := &activePolicySilentSessionsStub{valid: true}
		op := NewSilentAuthentication(db, sessions, passThroughScopes{}, &fakeAuditLogger{}, noLegalDocuments{}, rememberbrowser.SignInPolicy{}).
			WithNow(func() time.Time { return now })

		res, err := op.Run(context.Background(), browser, settings, ac, client, "sid-tfp", "127.0.0.1")
		require.NoError(t, err)
		require.NotNil(t, res.Refusal)
		assert.Equal(t, oidc.ErrorConsentRequired, res.Refusal.Code)
		assert.Equal(t, "User consent is required", res.Refusal.Description)
		assert.Zero(t, sessions.bumped)
		assert.Empty(t, browser.saves)
	})
}
