package usersession

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// BuildSessionDetails is the loop all session list endpoints and user exports run (#373). This
// file owns the filtering, the single hydrating query, and the error paths.

var sessionDetailTestSettings = &record.Settings{
	Issuer:                          "https://auth.example.com",
	UserSessionIdleTimeoutInSeconds: 86400,
	UserSessionMaxLifetimeInSeconds: 604800,
}

func detailTestLiveSession(id int64, identifier string, clientIDs ...int64) record.UserSession {
	now := time.Now().UTC()
	session := record.UserSession{
		ID:                id,
		SessionIdentifier: identifier,
		Started:           now.Add(-time.Hour),
		LastAccessed:      now.Add(-time.Minute),
		UserID:            42,
	}
	for _, clientID := range clientIDs {
		session.Clients = append(session.Clients, record.UserSessionClient{
			UserSessionID: id,
			ClientID:      clientID,
			Started:       now.Add(-time.Hour),
			LastAccessed:  now.Add(-time.Minute),
		})
	}
	return session
}

func TestBuildSessionDetails_LoadsEveryClientInOneQuery(t *testing.T) {
	database := datamocks.NewDatabase(t)

	sessions := []record.UserSession{
		detailTestLiveSession(1, "sid-1", 5, 6),
		detailTestLiveSession(2, "sid-2", 5),
		detailTestLiveSession(3, "sid-3", 6),
	}

	var gotClientIDs []int64
	database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) { gotClientIDs = args.Get(2).([]int64) }).
		Return([]record.Client{
			{ID: 5, ClientIdentifier: "portal"},
			{ID: 6, ClientIdentifier: "backoffice"},
		}, nil).Once()

	details, err := BuildSessionDetails(context.Background(), database, sessions, sessionDetailTestSettings, "")

	require.NoError(t, err)
	require.Len(t, details, 3)
	database.AssertExpectations(t)

	assert.ElementsMatch(t, []int64{5, 6}, gotClientIDs)
	assert.Len(t, gotClientIDs, 2)

	assert.Equal(t, []string{"portal", "backoffice"}, details[0].ClientIdentifiers)
	assert.Equal(t, []string{"portal"}, details[1].ClientIdentifiers)
	assert.Equal(t, []string{"backoffice"}, details[2].ClientIdentifiers)
}

func TestBuildSessionDetails_NoClientsRunsNoQuery(t *testing.T) {
	database := datamocks.NewDatabase(t)

	details, err := BuildSessionDetails(context.Background(), database, []record.UserSession{detailTestLiveSession(1, "sid-1")}, sessionDetailTestSettings, "")

	require.NoError(t, err)
	require.Len(t, details, 1)
	assert.Equal(t, []string{}, details[0].ClientIdentifiers)
	database.AssertExpectations(t)
}

func TestBuildSessionDetails_DropsSessionsThatAreNoLongerValid(t *testing.T) {
	database := datamocks.NewDatabase(t)

	now := time.Now().UTC()
	idle := detailTestLiveSession(2, "sid-idle", 9)
	idle.LastAccessed = now.Add(-48 * time.Hour)
	expired := detailTestLiveSession(3, "sid-expired", 9)
	expired.Started = now.Add(-30 * 24 * time.Hour)

	sessions := []record.UserSession{detailTestLiveSession(1, "sid-live", 5), idle, expired}

	var gotClientIDs []int64
	database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) { gotClientIDs = args.Get(2).([]int64) }).
		Return([]record.Client{{ID: 5, ClientIdentifier: "portal"}}, nil).Once()

	details, err := BuildSessionDetails(context.Background(), database, sessions, sessionDetailTestSettings, "")

	require.NoError(t, err)
	require.Len(t, details, 1)
	assert.Equal(t, int64(1), details[0].ID)
	assert.Equal(t, []int64{5}, gotClientIDs)
}

func TestBuildSessionDetails_PassesTheCallersSidThrough(t *testing.T) {
	database := datamocks.NewDatabase(t)

	details, err := BuildSessionDetails(context.Background(), database,
		[]record.UserSession{detailTestLiveSession(1, "sid-1"), detailTestLiveSession(2, "sid-2")},
		sessionDetailTestSettings, "sid-2")

	require.NoError(t, err)
	require.Len(t, details, 2)
	assert.False(t, details[0].IsCurrent)
	assert.True(t, details[1].IsCurrent)
}

func TestBuildSessionDetails_PassesSettingsToKeptSignedIn(t *testing.T) {
	database := datamocks.NewDatabase(t)

	kept := detailTestLiveSession(1, "sid-1")
	kept.KeepSignedIn = true
	regular := detailTestLiveSession(2, "sid-2")

	askSettings := &record.Settings{
		Issuer:                           "https://auth.example.com",
		UserSessionIdleTimeoutInSeconds:  86400,
		UserSessionMaxLifetimeInSeconds:  604800,
		KeepSignedIn:                     record.KeepSignedInAsk,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}

	details, err := BuildSessionDetails(context.Background(), database,
		[]record.UserSession{kept, regular}, askSettings, "")
	require.NoError(t, err)
	require.Len(t, details, 2)
	assert.True(t, details[0].KeptSignedIn)
	assert.False(t, details[1].KeptSignedIn)

	alwaysSettings := *askSettings
	alwaysSettings.KeepSignedIn = record.KeepSignedInAlways
	details, err = BuildSessionDetails(context.Background(), database,
		[]record.UserSession{kept}, &alwaysSettings, "")
	require.NoError(t, err)
	require.Len(t, details, 1)
	assert.False(t, details[0].KeptSignedIn)
}

func TestBuildSessionDetails_SurfacesTheClientQueryError(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Return(nil, errors.New("connection reset")).Once()

	details, err := BuildSessionDetails(context.Background(), database,
		[]record.UserSession{detailTestLiveSession(1, "sid-1", 5)}, sessionDetailTestSettings, "")

	require.Error(t, err)
	assert.Nil(t, details)
	assert.Contains(t, err.Error(), "connection reset")
}

func TestBuildSessionDetails_RefusesAClientIDWithNoRow(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Return([]record.Client{{ID: 5, ClientIdentifier: "portal"}}, nil).Once()

	details, err := BuildSessionDetails(context.Background(), database,
		[]record.UserSession{detailTestLiveSession(1, "sid-1", 5, 99)}, sessionDetailTestSettings, "")

	require.Error(t, err)
	assert.Nil(t, details)
	assert.Contains(t, err.Error(), "client with id 99 not found")
}

func TestBuildSessionDetails_EmptyListIsAnEmptySlice(t *testing.T) {
	database := datamocks.NewDatabase(t)

	details, err := BuildSessionDetails(context.Background(), database, nil, sessionDetailTestSettings, "")

	require.NoError(t, err)
	require.NotNil(t, details)
	assert.Empty(t, details)
}

func TestBuildSessionDetails_LoadsClientsUnderTheCallersContext(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")

	database := datamocks.NewDatabase(t)
	database.On("GetClientsByIDs", mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	}), (*sql.Tx)(nil), mock.Anything).
		Return([]record.Client{{ID: 5, ClientIdentifier: "portal"}}, nil).Once()

	_, err := BuildSessionDetails(ctx, database, []record.UserSession{detailTestLiveSession(1, "sid-1", 5)}, sessionDetailTestSettings, "")

	require.NoError(t, err)
	database.AssertExpectations(t)
}
