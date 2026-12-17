package usersession

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Tests for shouldUpgradeACRLevel
// =============================================================================

func TestShouldUpgradeACRLevel(t *testing.T) {
	// Test all valid ACR level upgrade scenarios
	t.Run("level1 to level2_optional should upgrade", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel1,
			record.ACRLevel2Optional,
		)
		assert.True(t, result, "level1 → level2_optional should return true (upgrade)")
	})

	t.Run("level1 to level2_mandatory should upgrade", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel1,
			record.ACRLevel2Mandatory,
		)
		assert.True(t, result, "level1 → level2_mandatory should return true (upgrade)")
	})

	t.Run("level2_optional to level2_mandatory should upgrade", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel2Optional,
			record.ACRLevel2Mandatory,
		)
		assert.True(t, result, "level2_optional → level2_mandatory should return true (upgrade)")
	})

	// Test all valid ACR level NO upgrade scenarios (same or downgrade)
	t.Run("level2_optional to level1 should NOT upgrade (downgrade)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel2Optional,
			record.ACRLevel1,
		)
		assert.False(t, result, "level2_optional → level1 should return false (no downgrade)")
	})

	t.Run("level2_mandatory to level1 should NOT upgrade (downgrade)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel2Mandatory,
			record.ACRLevel1,
		)
		assert.False(t, result, "level2_mandatory → level1 should return false (no downgrade)")
	})

	t.Run("level2_mandatory to level2_optional should NOT upgrade (downgrade)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel2Mandatory,
			record.ACRLevel2Optional,
		)
		assert.False(t, result, "level2_mandatory → level2_optional should return false (no downgrade)")
	})

	// Test same level scenarios
	t.Run("level1 to level1 should NOT upgrade (same)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel1,
			record.ACRLevel1,
		)
		assert.False(t, result, "level1 → level1 should return false (same level)")
	})

	t.Run("level2_optional to level2_optional should NOT upgrade (same)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel2Optional,
			record.ACRLevel2Optional,
		)
		assert.False(t, result, "level2_optional → level2_optional should return false (same level)")
	})

	t.Run("level2_mandatory to level2_mandatory should NOT upgrade (same)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel2Mandatory,
			record.ACRLevel2Mandatory,
		)
		assert.False(t, result, "level2_mandatory → level2_mandatory should return false (same level)")
	})

	// Test unknown/invalid ACR levels (fail-safe behavior)
	t.Run("unknown current ACR should NOT upgrade (fail-safe)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			"unknown:acr:level",
			record.ACRLevel2Mandatory,
		)
		assert.False(t, result, "unknown current ACR should return false (fail-safe)")
	})

	t.Run("unknown new ACR should NOT upgrade (fail-safe)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel1,
			"unknown:acr:level",
		)
		assert.False(t, result, "unknown new ACR should return false (fail-safe)")
	})

	t.Run("both unknown ACRs should NOT upgrade (fail-safe)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			"unknown:acr:level1",
			"unknown:acr:level2",
		)
		assert.False(t, result, "both unknown ACRs should return false (fail-safe)")
	})

	t.Run("empty current ACR should NOT upgrade (fail-safe)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			"",
			record.ACRLevel2Mandatory,
		)
		assert.False(t, result, "empty current ACR should return false (fail-safe)")
	})

	t.Run("empty new ACR should NOT upgrade (fail-safe)", func(t *testing.T) {
		result := shouldUpgradeACRLevel(
			record.ACRLevel1,
			"",
		)
		assert.False(t, result, "empty new ACR should return false (fail-safe)")
	})

	t.Run("both empty ACRs should NOT upgrade (fail-safe)", func(t *testing.T) {
		result := shouldUpgradeACRLevel("", "")
		assert.False(t, result, "both empty ACRs should return false (fail-safe)")
	})
}

// =============================================================================
// Tests for BumpUserSession - Step-up Authentication Logic
// =============================================================================

func TestBumpUserSession_StepUpAuthentication(t *testing.T) {
	// Helper to create a user session with specific ACR/AMR
	createUserSession := func(acrLevel record.ACRLevel, authMethods string) *record.UserSession {
		return &record.UserSession{
			ID:                1,
			SessionIdentifier: "test-session-id",
			UserID:            123,
			ACRLevel:          acrLevel,
			AuthMethods:       authMethods,
			IPAddress:         "192.168.1.1",
			LastAccessed:      time.Now().UTC().Add(-1 * time.Hour),
			Clients:           []record.UserSessionClient{},
		}
	}

	t.Run("Step-up: level1 to level2_optional upgrades ACR and updates AuthMethods", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		// Session starts at level1 with password only
		userSession := createUserSession(record.ACRLevel1, "pwd")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// Verify the session was updated with new ACR and AuthMethods
			return s.ACRLevel == record.ACRLevel2Optional &&
				s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		// Step-up to level2_optional with pwd+otp
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel2Optional, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Optional, result.ACRLevel)
		assert.Equal(t, "pwd otp", result.AuthMethods)

		database.AssertExpectations(t)
	})

	t.Run("Step-up: level1 to level2_mandatory upgrades ACR and updates AuthMethods", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel1, "pwd")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel2Mandatory &&
				s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel2Mandatory, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Mandatory, result.ACRLevel)
		assert.Equal(t, "pwd otp", result.AuthMethods)

		database.AssertExpectations(t)
	})

	t.Run("Step-up: level2_optional to level2_mandatory upgrades ACR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		// Already at level2_optional with pwd+otp
		userSession := createUserSession(record.ACRLevel2Optional, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// ACR should upgrade, AuthMethods should stay the same
			return s.ACRLevel == record.ACRLevel2Mandatory &&
				s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel2Mandatory, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Mandatory, result.ACRLevel)

		database.AssertExpectations(t)
	})

	t.Run("No downgrade: level2_mandatory to level1 preserves higher ACR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		// Session is at level2_mandatory
		userSession := createUserSession(record.ACRLevel2Mandatory, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// ACR should NOT be downgraded, should remain level2_mandatory
			return s.ACRLevel == record.ACRLevel2Mandatory
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		// Request level1, but session should stay at level2_mandatory
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel1, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Mandatory, result.ACRLevel,
			"ACR should NOT be downgraded from level2_mandatory to level1")

		database.AssertExpectations(t)
	})

	t.Run("No downgrade: level2_optional to level1 preserves higher ACR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel2Optional, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel2Optional
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel1, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Optional, result.ACRLevel,
			"ACR should NOT be downgraded from level2_optional to level1")

		database.AssertExpectations(t)
	})

	t.Run("Same level: no ACR change when levels are equal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel2Optional, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel2Optional &&
				s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel2Optional, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Optional, result.ACRLevel)

		database.AssertExpectations(t)
	})

	t.Run("Empty authMethods preserves existing AuthMethods", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel1, "pwd")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// AuthMethods should remain "pwd" when empty string passed
			return s.AuthMethods == "pwd"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		// Pass empty authMethods - should preserve existing
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"", record.ACRLevel1, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, "pwd", result.AuthMethods,
			"AuthMethods should be preserved when empty string is passed")

		database.AssertExpectations(t)
	})

	t.Run("Empty acrLevel preserves existing ACRLevel", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel2Optional, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// ACRLevel should remain level2_optional when empty string passed
			return s.ACRLevel == record.ACRLevel2Optional
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		// Pass empty acrLevel - should preserve existing
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", "", "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Optional, result.ACRLevel,
			"ACRLevel should be preserved when empty string is passed")

		database.AssertExpectations(t)
	})

	t.Run("Both empty strings preserve existing ACR and AuthMethods (refresh token scenario)", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel2Mandatory, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// Both should be preserved
			return s.ACRLevel == record.ACRLevel2Mandatory &&
				s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		// This is the refresh token scenario - both empty
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456, "", "", "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, record.ACRLevel2Mandatory, result.ACRLevel)
		assert.Equal(t, "pwd otp", result.AuthMethods)

		database.AssertExpectations(t)
	})

	t.Run("AuthMethods updated when different (same ACR level)", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		// Edge case: same ACR but different auth methods string
		// (This shouldn't normally happen, but we should handle it)
		userSession := createUserSession(record.ACRLevel2Optional, "pwd")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			// AuthMethods should be updated
			return s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd otp", record.ACRLevel2Optional, "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, "pwd otp", result.AuthMethods)

		database.AssertExpectations(t)
	})

	// A bump only ever raises. "pwd" over a "pwd otp" session is what a prompt=login ceremony at a
	// level 1 client passes, and until #537 it replaced the session's methods while the level stayed
	// at level 3, every later token from the session then saying level 3 beside ["pwd"] (#239 F4).
	// A ceremony that authenticated afresh replaces the session's authentication itself, on
	// /auth/completed's reuse arm, and never through this.
	t.Run("Fewer methods never shrink the session's (#537)", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := createUserSession(record.ACRLevel2Mandatory, "pwd otp")

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel2Mandatory && s.AuthMethods == "pwd otp"
		})).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 456,
			"pwd", record.ACRLevel1, "192.168.1.1")

		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Mandatory, result.ACRLevel)
		assert.Equal(t, "pwd otp", result.AuthMethods)
		database.AssertExpectations(t)
	})

	t.Run("Session not found returns error", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		// The row is taken on the transaction before anything is read, and a session that is not
		// there is answered by the taking: nothing is read (#542).
		stub := datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, "non-existent-session").Return(false, nil).Once()

		result, err := manager.BumpUserSession(context.Background(), "non-existent-session", 456,
			"pwd", record.ACRLevel1, "192.168.1.1")

		require.Error(t, err)
		assert.Nil(t, result)
		assert.Contains(t, err.Error(), "can't bump user session because user session is nil")
		require.Error(t, stub.BodyErr, "the transaction rolled back, and nothing was written")

		database.AssertExpectations(t)
		database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
	})
}

// =============================================================================
// Tests for BumpUserSession - Client and IP Tracking (existing functionality)
// =============================================================================

func TestBumpUserSession_ClientTracking(t *testing.T) {
	t.Run("New client is added to session", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database}

		userSession := &record.UserSession{
			ID:                1,
			SessionIdentifier: "test-session-id",
			UserID:            123,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			IPAddress:         "192.168.1.1",
			LastAccessed:      time.Now().UTC().Add(-1 * time.Hour),
			Clients: []record.UserSessionClient{
				{ID: 1, ClientID: 100, UserSessionID: 1},
			},
		}

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, userSession).Return(nil)
		database.On("UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything).Return(nil)
		database.On("CreateUserSessionClient", mock.Anything, mock.Anything, mock.MatchedBy(func(c *record.UserSessionClient) bool {
			return c.ClientID == 200
		})).Return(nil)

		// Add new client 200
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 200, "", "", "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Len(t, result.Clients, 2, "Should have 2 clients now")

		database.AssertExpectations(t)
	})

	t.Run("Existing client updates LastAccessed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		manager := &Manager{database: database, now: func() time.Time { return fixedNow }}

		oldTime := fixedNow.Add(-1 * time.Hour)
		userSession := &record.UserSession{
			ID:                1,
			SessionIdentifier: "test-session-id",
			UserID:            123,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			IPAddress:         "192.168.1.1",
			LastAccessed:      oldTime,
			Clients: []record.UserSessionClient{
				{ID: 1, ClientID: 100, UserSessionID: 1, LastAccessed: oldTime},
			},
		}

		database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
			Return(userSession, nil)
		database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
			Return(nil)
		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("UpdateUserSession", mock.Anything, mock.Anything, userSession).Return(nil)
		database.On("UpdateUserSessionClient", mock.Anything, mock.Anything, mock.MatchedBy(func(c *record.UserSessionClient) bool {
			return c.ClientID == 100 && c.LastAccessed.Equal(fixedNow)
		})).Return(nil)

		// Same client 100 again
		result, err := manager.BumpUserSession(context.Background(), "test-session-id", 100, "", "", "192.168.1.1")

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Equal(t, fixedNow, result.LastAccessed)
		assert.Len(t, result.Clients, 1, "Should still have 1 client")

		database.AssertExpectations(t)
	})
}

// TestBumpUserSession_RecordsTheLatestAddress is decision 17 of #433 at the manager: a session
// holds the latest address its browser was seen from, one address and no history. A bump given an
// address overwrites the recorded one, whatever the two have in common, and a bump given none
// leaves it, which is what the token endpoint's refresh bump relies on (#243).
func TestBumpUserSession_RecordsTheLatestAddress(t *testing.T) {
	testCases := []struct {
		name      string
		stored    string
		given     string
		wantAfter string
	}{
		{"a new address replaces the recorded one", "192.168.1.1", "10.0.0.1", "10.0.0.1"},
		// The substring test this replaced read 10.0.0.1 as already present in 10.0.0.12 and kept
		// the old value.
		{"an address the recorded one contains still replaces it", "10.0.0.12", "10.0.0.1", "10.0.0.1"},
		{"a history left by an earlier binary collapses to the latest address", "192.168.1.1,10.0.0.1", "172.16.0.5", "172.16.0.5"},
		{"the same address stays as it is", "192.168.1.1", "192.168.1.1", "192.168.1.1"},
		{"an empty address leaves the recorded one", "192.168.1.1", "", "192.168.1.1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			userSession := &record.UserSession{
				ID:                1,
				SessionIdentifier: "test-session-id",
				UserID:            123,
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				IPAddress:         tc.stored,
				LastAccessed:      time.Now().UTC().Add(-1 * time.Hour),
				Clients:           []record.UserSessionClient{},
			}

			database.On("AcquireUserSessionRow", mock.Anything, mock.Anything, "test-session-id").Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session-id").
				Return(userSession, nil)
			database.On("UserSessionLoadClients", mock.Anything, mock.Anything, userSession).
				Return(nil)
			datamocks.ExpectRunInTransaction(database, txSentinel)
			database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
				return s.IPAddress == tc.wantAfter
			})).Return(nil).Once()
			database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

			result, err := manager.BumpUserSession(context.Background(), "test-session-id", 100, "", "", tc.given)

			require.NoError(t, err)
			assert.Equal(t, tc.wantAfter, result.IPAddress)
		})
	}
}

// =============================================================================
// Tests for HasValidUserSession
// =============================================================================

// TestHasValidUserSession is the manager's row of the services table: it judges a session on its
// own clock with the two lifetimes its caller passes, in that order. Idle and max lifetime are
// distinct in every case, so a manager that swapped the two adjacent ints fails one (#433
// decision 9). The validity rules themselves are UserSession.IsValid's, tested in record.
func TestHasValidUserSession(t *testing.T) {
	now := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	manager := &Manager{now: func() time.Time { return now }}

	const idle = 3600         // one hour
	const maxLifetime = 86400 // one day

	t.Run("nil session returns false", func(t *testing.T) {
		assert.False(t, manager.HasValidUserSession(nil, idle, maxLifetime, nil))
	})

	t.Run("valid session within idle and max lifetime returns true", func(t *testing.T) {
		userSession := &record.UserSession{
			Started:      now.Add(-2 * time.Hour),
			LastAccessed: now.Add(-10 * time.Minute),
			AuthTime:     now.Add(-2 * time.Hour),
		}
		assert.True(t, manager.HasValidUserSession(userSession, idle, maxLifetime, nil))
	})

	t.Run("the first int is the idle timeout, measured from LastAccessed", func(t *testing.T) {
		// Idle for two hours, well inside the day's lifetime: invalid only if the first int is
		// the idle bound. Swapped, two hours of idleness against a day would pass.
		userSession := &record.UserSession{
			Started:      now.Add(-3 * time.Hour),
			LastAccessed: now.Add(-2 * time.Hour),
			AuthTime:     now.Add(-3 * time.Hour),
		}
		assert.False(t, manager.HasValidUserSession(userSession, idle, maxLifetime, nil))
	})

	t.Run("the second int is the max lifetime, measured from Started", func(t *testing.T) {
		// Started two hours ago and used a minute ago: valid only if the second int is the
		// lifetime. Swapped, two hours against the one-hour idle value would refuse it.
		userSession := &record.UserSession{
			Started:      now.Add(-2 * time.Hour),
			LastAccessed: now.Add(-time.Minute),
			AuthTime:     now.Add(-2 * time.Hour),
		}
		assert.True(t, manager.HasValidUserSession(userSession, idle, maxLifetime, nil))

		expired := &record.UserSession{
			Started:      now.Add(-25 * time.Hour),
			LastAccessed: now.Add(-time.Minute),
			AuthTime:     now.Add(-25 * time.Hour),
		}
		assert.False(t, manager.HasValidUserSession(expired, idle, maxLifetime, nil))
	})

	t.Run("max_age is measured from AuthTime on the manager's clock", func(t *testing.T) {
		userSession := &record.UserSession{
			Started:      now.Add(-20 * time.Hour),
			LastAccessed: now.Add(-time.Minute),
			AuthTime:     now.Add(-5 * time.Minute),
		}
		maxAge := int64(3600)
		assert.True(t, manager.HasValidUserSession(userSession, idle, maxLifetime, &maxAge))

		userSession.AuthTime = now.Add(-2 * time.Hour)
		assert.False(t, manager.HasValidUserSession(userSession, idle, maxLifetime, &maxAge))
	})

	t.Run("the clock is the manager's, not the wall clock", func(t *testing.T) {
		// Valid against the fixed now, and long expired against the real one.
		userSession := &record.UserSession{
			Started:      now.Add(-time.Minute),
			LastAccessed: now.Add(-time.Minute),
			AuthTime:     now.Add(-time.Minute),
		}
		assert.True(t, manager.HasValidUserSession(userSession, idle, maxLifetime, nil))
		assert.False(t, (&Manager{now: func() time.Time { return now.Add(48 * time.Hour) }}).
			HasValidUserSession(userSession, idle, maxLifetime, nil))
	})
}

// =============================================================================
// Tests for WillRaisePrivilege
// =============================================================================

// TestWillRaisePrivilege pins the predicate /auth/completed gates the browser session's
// identifier rotation on (#266 decision 6).
//
// It is worth its own cases rather than being left to the step-up tests above, because a
// wrong answer here is silent in both directions: false when it should be true drops the
// rotation and leaves an identifier stolen at level 1 working after a step-up, and neither
// the bump nor the token that follows looks any different for it.
func TestWillRaisePrivilege(t *testing.T) {
	tests := []struct {
		name        string
		userSession *record.UserSession
		authMethods string
		acrLevel    record.ACRLevel
		expected    bool
	}{
		{
			name:        "Nil session raises nothing",
			userSession: nil,
			authMethods: "pwd otp",
			acrLevel:    record.ACRLevel2Mandatory,
			expected:    false,
		},
		{
			name:        "Neither changes",
			userSession: &record.UserSession{AuthMethods: "pwd", ACRLevel: record.ACRLevel1},
			authMethods: "pwd",
			acrLevel:    record.ACRLevel1,
			expected:    false,
		},
		{
			name:        "Auth methods rise",
			userSession: &record.UserSession{AuthMethods: "pwd", ACRLevel: record.ACRLevel1},
			authMethods: "pwd otp",
			acrLevel:    record.ACRLevel1,
			expected:    true,
		},
		{
			name:        "ACR level rises",
			userSession: &record.UserSession{AuthMethods: "pwd", ACRLevel: record.ACRLevel1},
			authMethods: "pwd",
			acrLevel:    record.ACRLevel2Mandatory,
			expected:    true,
		},
		{
			// The session already holds the stronger level, so this ceremony is not a
			// step-up and rotating would spend a write on nothing.
			name:        "ACR level would be downgraded",
			userSession: &record.UserSession{AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory},
			authMethods: "pwd otp",
			acrLevel:    record.ACRLevel1,
			expected:    false,
		},
		{
			// Fewer methods than the session holds are not a raise, and the bump keeps the
			// session's. Until #537 any difference counted, so a prompt=login ceremony at a
			// level 1 client over a level 3 session rotated the identifier for a drop.
			name:        "Fewer auth methods are not a raise",
			userSession: &record.UserSession{AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory},
			authMethods: "pwd",
			acrLevel:    record.ACRLevel1,
			expected:    false,
		},
		{
			// The same methods in another order add nothing.
			name:        "The same auth methods in another order are not a raise",
			userSession: &record.UserSession{AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional},
			authMethods: "otp pwd",
			acrLevel:    record.ACRLevel2Optional,
			expected:    false,
		},
		{
			// An empty incoming value means the ceremony recorded nothing, which is not a
			// change. Reading it as one would rotate on every SSO reuse.
			name:        "Empty inputs change nothing",
			userSession: &record.UserSession{AuthMethods: "pwd", ACRLevel: record.ACRLevel1},
			authMethods: "",
			acrLevel:    "",
			expected:    false,
		},
		{
			// Stepping up a marked optional session to real OTP at equal ACR still raises privilege
			// and rotates the browser session identifier (#1172 decision 7).
			name:        "Marked session stepping up to OTP at equal optional ACR raises privilege",
			userSession: &record.UserSession{AuthMethods: "pwd remembered_browser", ACRLevel: record.ACRLevel2Optional},
			authMethods: "pwd otp",
			acrLevel:    record.ACRLevel2Optional,
			expected:    true,
		},
		{
			name:        "Marked session stepping up to recovery code at equal optional ACR raises privilege",
			userSession: &record.UserSession{AuthMethods: "pwd remembered_browser", ACRLevel: record.ACRLevel2Optional},
			authMethods: "pwd recovery_code",
			acrLevel:    record.ACRLevel2Optional,
			expected:    true,
		},
		{
			name:        "Marked session stepping up to mandatory OTP raises privilege",
			userSession: &record.UserSession{AuthMethods: "pwd remembered_browser", ACRLevel: record.ACRLevel2Optional},
			authMethods: "pwd otp",
			acrLevel:    record.ACRLevel2Mandatory,
			expected:    true,
		},
		{
			name:        "Marked session SSO reuse at level 1 or equal optional ACR does not raise privilege",
			userSession: &record.UserSession{AuthMethods: "pwd remembered_browser", ACRLevel: record.ACRLevel2Optional},
			authMethods: "pwd remembered_browser",
			acrLevel:    record.ACRLevel1,
			expected:    false,
		},
		{
			name:        "Lowered password-only session does not treat remembered_browser as a raise",
			userSession: &record.UserSession{AuthMethods: "pwd", ACRLevel: record.ACRLevel2Optional},
			authMethods: "pwd remembered_browser",
			acrLevel:    record.ACRLevel2Optional,
			expected:    false,
		},
		{
			name:        "Malformed mixed marked session stepping up to genuine OTP at equal optional ACR raises privilege",
			userSession: &record.UserSession{AuthMethods: "pwd otp remembered_browser", ACRLevel: record.ACRLevel2Optional},
			authMethods: "pwd otp",
			acrLevel:    record.ACRLevel2Optional,
			expected:    true,
		},
		{
			name:        "Malformed incoming skip marker variations do not raise privilege",
			userSession: &record.UserSession{AuthMethods: "pwd", ACRLevel: record.ACRLevel2Optional},
			authMethods: "remembered_browser  pwd\tremembered_browser",
			acrLevel:    record.ACRLevel2Optional,
			expected:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected,
				WillRaisePrivilege(tt.userSession, tt.authMethods, tt.acrLevel))
		})
	}

	t.Run("WillRaisePrivilegeWithRegistry recognizes synthetic level-2 and standalone MFA proofs", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDPassword,
					FactorKinds: signinmethods.FactorKnowledge,
					AMRValues:   []string{"pwd"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level1,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
					Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "webauthn",
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil },
					Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:                    "passkey",
					FactorKinds:           signinmethods.FactorPossession | signinmethods.FactorInherence,
					StandaloneMultiFactor: true,
					AMRValues:             []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level1,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil },
					Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
				},
			},
		)
		require.NoError(t, err)

		// Malformed marked sessions that already mention a factor still count as a privilege raise
		// when a registry-recognized level-2 or standalone MFA proof replaces the skip marker.
		assert.True(t, WillRaisePrivilegeWithRegistry(reg,
			&record.UserSession{AuthMethods: "pwd webauthn remembered_browser", ACRLevel: record.ACRLevel2Optional},
			"pwd webauthn", record.ACRLevel2Optional))
		assert.True(t, WillRaisePrivilegeWithRegistry(reg,
			&record.UserSession{AuthMethods: "passkey remembered_browser", ACRLevel: record.ACRLevel2Optional},
			"passkey", record.ACRLevel2Optional))
		// Unregistered token already present beside remembered_browser is not recognized as level-2 proof.
		assert.False(t, WillRaisePrivilegeWithRegistry(reg,
			&record.UserSession{AuthMethods: "pwd unknown remembered_browser", ACRLevel: record.ACRLevel2Optional},
			"pwd unknown", record.ACRLevel2Optional))
	})
}

// The two halves of "a bump only adds methods" (#537): raisesAuthMethods decides whether the
// session's methods change, and mergeAuthMethods what they change to. The session's methods come
// first, in their order, so amr keeps the order the methods were used in.
func TestAuthMethodsOnlyGrow(t *testing.T) {
	tests := []struct {
		current, incoming string
		raises            bool
		merged            string
	}{
		{"pwd", "pwd otp", true, "pwd otp"},
		{"pwd otp", "pwd", false, "pwd otp"},
		{"pwd otp", "pwd otp", false, "pwd otp"},
		{"pwd otp", "otp pwd", false, "pwd otp"},
		{"pwd", "otp", true, "pwd otp"},
		{"pwd", "", false, "pwd"},
		{"", "pwd", true, "pwd"},
		{"", "", false, ""},
		{"pwd", "pwd remembered_browser", false, "pwd"},
		{"pwd otp", "pwd remembered_browser", false, "pwd otp"},
		{"pwd remembered_browser", "pwd", false, "pwd remembered_browser"},
		{"pwd remembered_browser", "pwd remembered_browser", false, "pwd remembered_browser"},
	}
	for _, tt := range tests {
		t.Run(tt.current+" + "+tt.incoming, func(t *testing.T) {
			assert.Equal(t, tt.raises, raisesAuthMethods(tt.current, tt.incoming))
			assert.Equal(t, tt.merged, mergeAuthMethods(tt.current, tt.incoming))
		})
	}
}
