package sessionbackend

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The auth server's MaxLifetime rule reads the user session the browser session points to and
// answers the maximum lifetime from Settings.UserSessionLifetimes, falling back to the regular
// maximum when the pointer names no stored row (#1107 decision 9).

func TestMaxLifetime_ReadsTheUserSessionAndAnswersFromTheLifetimesRule(t *testing.T) {
	type marker struct{}
	settings := &record.Settings{
		KeepSignedIn:                     record.KeepSignedInAsk,
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}

	for name, tc := range map[string]struct {
		keepSignedIn bool
		want         time.Duration
	}{
		"regular user session": {keepSignedIn: false, want: 86400 * time.Second},
		"ticked user session":  {keepSignedIn: true, want: 2592000 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			ctx := reqctx.WithSettings(context.WithValue(context.Background(), marker{}, "the-request"), settings)
			row := &record.UserSession{
				SessionIdentifier: "user-session-1",
				KeepSignedIn:      tc.keepSignedIn,
			}
			database.EXPECT().GetUserSessionBySessionIdentifier(
				mock.MatchedBy(func(c context.Context) bool { return c.Value(marker{}) == "the-request" }),
				(*sql.Tx)(nil),
				"user-session-1",
			).Return(row, nil)

			got, err := NewMaxLifetime(database)(ctx, map[string]any{
				sessionkeys.SessionIdentifier: "user-session-1",
			})

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			database.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// When the browser session points to a user session that no longer exists, the rule answers the
// regular maximum without error.
func TestMaxLifetime_PointerNamingNoSessionGetsTheRegularMaximum(t *testing.T) {
	database := datamocks.NewDatabase(t)
	ctx := reqctx.WithSettings(context.Background(), &record.Settings{
		KeepSignedIn:                     record.KeepSignedInAsk,
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	})
	database.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "gone-session").
		Return(nil, nil)

	got, err := NewMaxLifetime(database)(ctx, map[string]any{
		sessionkeys.SessionIdentifier: "gone-session",
	})

	require.NoError(t, err)
	assert.Equal(t, 86400*time.Second, got)
}

// When the values carry no usable session identifier, the rule answers the regular maximum without
// querying user_sessions.
func TestMaxLifetime_AbsentOrEmptySessionIdentifierGetsTheRegularMaximumWithoutReading(t *testing.T) {
	for name, values := range map[string]map[string]any{
		"nil values":            nil,
		"empty values":          {},
		"empty identifier":      {sessionkeys.SessionIdentifier: ""},
		"non-string identifier": {sessionkeys.SessionIdentifier: 42},
	} {
		t.Run(name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			ctx := reqctx.WithSettings(context.Background(), &record.Settings{
				UserSessionMaxLifetimeInSeconds: 43200,
			})

			got, err := NewMaxLifetime(database)(ctx, values)

			require.NoError(t, err)
			assert.Equal(t, 43200*time.Second, got)
			database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// With no settings on the request context the rule reads the settings row, as NewKeepSignedIn does,
// and a failed or missing settings read fails closed without reading user_sessions.
func TestMaxLifetime_ReadsTheSettingsRowWithoutARequestValue(t *testing.T) {
	t.Run("reads settings and user session", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetSettingsByID(mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(&record.Settings{UserSessionMaxLifetimeInSeconds: 43200}, nil)
		database.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sess-1").
			Return(&record.UserSession{SessionIdentifier: "sess-1"}, nil)

		got, err := NewMaxLifetime(database)(context.Background(), map[string]any{
			sessionkeys.SessionIdentifier: "sess-1",
		})

		require.NoError(t, err)
		assert.Equal(t, 43200*time.Second, got)
	})

	t.Run("failed settings read is an error", func(t *testing.T) {
		cause := errors.New("settings failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetSettingsByID(mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, cause)

		_, err := NewMaxLifetime(database)(context.Background(), map[string]any{
			sessionkeys.SessionIdentifier: "sess-1",
		})

		require.ErrorIs(t, err, cause)
		database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("missing settings row is an error", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetSettingsByID(mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil)

		_, err := NewMaxLifetime(database)(context.Background(), map[string]any{
			sessionkeys.SessionIdentifier: "sess-1",
		})

		require.Error(t, err)
		database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
	})
}

// A failed user-session lookup is returned as an error rather than falling back to the regular
// maximum.
func TestMaxLifetime_FailedUserSessionReadIsAnError(t *testing.T) {
	cause := errors.New("user session lookup failed")
	database := datamocks.NewDatabase(t)
	ctx := reqctx.WithSettings(context.Background(), &record.Settings{
		UserSessionMaxLifetimeInSeconds: 86400,
	})
	database.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "sess-1").
		Return(nil, cause)

	_, err := NewMaxLifetime(database)(ctx, map[string]any{
		sessionkeys.SessionIdentifier: "sess-1",
	})

	require.ErrorIs(t, err, cause)
}
