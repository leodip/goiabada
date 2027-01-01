package usersession

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// TestStartNewUserSession_InternalAccountZeroClientIDWritesNoSessionClient verifies P4:
// internal account ceremonies start sessions with clientID == 0 and never write a
// user_session_clients row (so no referring client is subscribed to back-channel logout tokens).
func TestStartNewUserSession_InternalAccountZeroClientIDWritesNoSessionClient(t *testing.T) {
	db := datamocks.NewDatabase(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(db)
	mgr.now = func() time.Time { return now }

	tx := new(sql.Tx)
	db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).
		Return(&record.User{ID: 42, Subject: "sub-42", Enabled: true}, nil).Once()
	datamocks.ExpectRunInTransaction(db, tx)
	db.On("GetUserSessionsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserSession{}, nil).Once()
	db.On("AcquireUserRow", mock.Anything, tx, int64(42)).Return(nil).Once()
	db.On("CreateUserSession", mock.Anything, tx, mock.Anything).
		Run(func(args mock.Arguments) {
			us := args.Get(2).(*record.UserSession)
			us.ID = 77
		}).Return(nil).Once()

	authTime := now.Add(-5 * time.Second)
	sess, removals, err := mgr.StartNewUserSession(context.Background(), 0, Authentication{
		UserID:         42,
		AuthMethods:    "pwd otp",
		ACRLevel:       record.ACRLevel2Optional,
		AuthTime:       &authTime,
		Level1AuthTime: &authTime,
		KeepSignedIn:   false,
	}, 1, nil, Device{Identifier: "dev-1", Name: "Browser", Type: "desktop", OS: "Linux"}, "127.0.0.1", nil, &record.Settings{})

	require.NoError(t, err)
	assert.Empty(t, removals)
	require.NotNil(t, sess)
	assert.Empty(t, sess.Clients)
	db.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
	db.AssertExpectations(t)
}

// TestBindUserSession_InternalInPlaceRefreshPreservesKeepSignedInAndClearsRememberedBrowser
// verifies P4 + P7: an internal account step-up ceremony binds with clientID == 0, replace == false,
// and a fresh Level1AuthTime, preserving keep_signed_in = true, updating AuthTime and Level1AuthTime,
// stripping remembered_browser and clearing remembered_browser_management_id, keeping level2_mandatory
// without downgrading, and writing no user_session_clients rows.
func TestBindUserSession_InternalInPlaceRefreshPreservesKeepSignedInAndClearsRememberedBrowser(t *testing.T) {
	db := datamocks.NewDatabase(t)
	now := time.Date(2026, 12, 19, 12, 30, 0, 0, time.UTC)
	mgr := NewManager(db)
	mgr.now = func() time.Time { return now }

	tx := new(sql.Tx)
	datamocks.ExpectRunInTransaction(db, tx)
	// Lock order: users -> user_sessions because refreshedLevel1 sets mayClearAssociation.
	db.On("GetUserByIDForUpdate", mock.Anything, tx, int64(42)).
		Return(&record.User{ID: 42, Enabled: true}, nil).Once()
	db.On("AcquireUserSessionRow", mock.Anything, tx, "sess-1").Return(true, nil).Once()

	oldTime := now.Add(-20 * time.Minute)
	stored := &record.UserSession{
		ID:                            99,
		SessionIdentifier:             "sess-1",
		UserID:                        42,
		AuthMethods:                   ceremony.CanonicalRememberedBrowserMethods,
		ACRLevel:                      record.ACRLevel2Mandatory,
		AuthTime:                      oldTime,
		Level1AuthTime:                oldTime,
		KeepSignedIn:                  true,
		RememberedBrowserManagementID: sql.NullString{String: "mgmt-123", Valid: true},
	}
	db.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "sess-1").Return(stored, nil).Once()
	db.On("UserSessionLoadClients", mock.Anything, tx, stored).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.UserSession).Clients = []record.UserSessionClient{
				{ID: 5, UserSessionID: 99, ClientID: 10},
			}
		}).Return(nil).Once()

	var updated *record.UserSession
	db.On("UpdateUserSession", mock.Anything, tx, mock.Anything).
		Run(func(args mock.Arguments) {
			cp := *args.Get(2).(*record.UserSession)
			updated = &cp
		}).Return(nil).Once()
	db.On("ClearUserSessionRememberedBrowserManagementID", mock.Anything, tx, int64(99), int64(42)).Return(true, nil).Once()

	freshLevel1 := now.Add(-10 * time.Second)
	freshAuth := now.Add(-3 * time.Second)
	bumped, err := mgr.BindUserSession(context.Background(), "sess-1", 0, Authentication{
		UserID:         42,
		AuthMethods:    "pwd otp",
		ACRLevel:       record.ACRLevel2Optional,
		AuthTime:       &freshAuth,
		Level1AuthTime: &freshLevel1,
		KeepSignedIn:   false, // must be IGNORED because replace == false
	}, false, nil, "127.0.0.1")

	require.NoError(t, err)
	require.NotNil(t, bumped)
	require.NotNil(t, updated)
	assert.True(t, updated.KeepSignedIn, "keep_signed_in must be preserved in place")
	assert.Equal(t, record.ACRLevel2Mandatory, updated.ACRLevel, "higher session ACR must never downgrade")
	assert.Equal(t, "pwd otp", updated.AuthMethods, "remembered_browser marker must be replaced by genuine factors")
	assert.Equal(t, freshAuth.UTC(), updated.AuthTime)
	assert.Equal(t, freshLevel1.UTC(), updated.Level1AuthTime)
	assert.False(t, bumped.RememberedBrowserManagementID.Valid, "remembered_browser_management_id must be cleared")
	db.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
	db.AssertExpectations(t)
}
