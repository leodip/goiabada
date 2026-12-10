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
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var fixedNow = time.Date(2026, time.September, 13, 12, 0, 0, 0, time.UTC)

func testSettings() *record.Settings {
	return &record.Settings{
		UserSessionIdleTimeoutInSeconds: 2 * 60 * 60,
		UserSessionMaxLifetimeInSeconds: 90 * 60,
	}
}

func settingsContext() context.Context {
	return reqctx.WithSettings(context.Background(), testSettings())
}

func testBackend(database *datamocks.Database, owner string) *dbBackend {
	backend := newBackend(database, owner, true)
	backend.now = func() time.Time { return fixedNow }
	return backend
}

func requireWrappedCause(t *testing.T, err, cause error) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, cause)
	assert.NotErrorIs(t, err, sessionstore.ErrNotFound)
}

func TestDatabaseBackend_Load(t *testing.T) {
	const (
		owner = "owner"
		id    = "load-id"
	)

	t.Run("maps a row", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		row := &record.BrowserSession{
			Data:          "ciphertext",
			LastAccessed:  fixedNow.Add(-time.Minute),
			ExpiresAt:     fixedNow.Add(time.Hour),
			SessionIDHash: hashutil.HashString(id),
		}
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hashutil.HashString(id), fixedNow).
			Return(row, nil)

		stored, err := testBackend(database, owner).Load(context.Background(), id)

		require.NoError(t, err)
		assert.Equal(t, []byte("ciphertext"), stored.Data)
		assert.Equal(t, row.LastAccessed, stored.LastAccessed)
		assert.Equal(t, row.ExpiresAt, stored.ExpiresAt)
	})

	t.Run("maps an absent row to not found", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hashutil.HashString(id), fixedNow).
			Return(nil, nil)

		stored, err := testBackend(database, owner).Load(context.Background(), id)

		assert.Nil(t, stored)
		assert.ErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("wraps a failed read", func(t *testing.T) {
		cause := errors.New("read failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hashutil.HashString(id), fixedNow).
			Return(nil, cause)

		stored, err := testBackend(database, owner).Load(context.Background(), id)

		assert.Nil(t, stored)
		requireWrappedCause(t, err, cause)
	})
}

func TestDatabaseBackend_Create(t *testing.T) {
	const (
		owner = "owner"
		id    = "create-id"
	)

	for _, tc := range []struct {
		name          string
		authenticated bool
		wantExpiry    time.Time
	}{
		{name: "unauthenticated deadline", wantExpiry: fixedNow.Add(sessionstore.PreAuthLifetime)},
		{name: "authenticated deadline", authenticated: true, wantExpiry: fixedNow.Add(90 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
				return row.Owner == owner &&
					row.SessionID == id &&
					row.SessionIDHash == hashutil.HashString(id) &&
					row.Data == "ciphertext" &&
					row.LastAccessed.Equal(fixedNow) &&
					row.ExpiresAt.Equal(tc.wantExpiry)
			})).Return(nil)

			expiresAt, err := testBackend(database, owner).Create(settingsContext(), id, []byte("ciphertext"), tc.authenticated)

			require.NoError(t, err)
			assert.Equal(t, tc.wantExpiry, expiresAt)
		})
	}

	t.Run("wraps a failed insert", func(t *testing.T) {
		cause := errors.New("insert failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(cause)

		expiresAt, err := testBackend(database, owner).Create(settingsContext(), id, []byte("ciphertext"), true)

		assert.True(t, expiresAt.IsZero())
		requireWrappedCause(t, err, cause)
	})
}

func TestDatabaseBackend_Update(t *testing.T) {
	const (
		owner = "owner"
		id    = "update-id"
	)
	hash := hashutil.HashString(id)
	createdAt := fixedNow.Add(-time.Hour)
	wantExpiry := fixedNow.Add(30 * time.Minute)

	t.Run("authenticated reads created at", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), owner, hash, "ciphertext", fixedNow, wantExpiry).
			Return(true, nil)

		expiresAt, err := testBackend(database, owner).Update(settingsContext(), id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, wantExpiry, expiresAt)
	})

	t.Run("absent write is not found", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), owner, hash, "ciphertext", fixedNow, wantExpiry).
			Return(false, nil)

		_, err := testBackend(database, owner).Update(settingsContext(), id, []byte("ciphertext"), true)

		assert.ErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("failed pre-read wraps", func(t *testing.T) {
		cause := errors.New("pre-read failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(nil, cause)

		_, err := testBackend(database, owner).Update(settingsContext(), id, []byte("ciphertext"), true)

		requireWrappedCause(t, err, cause)
		database.AssertNotCalled(t, "UpdateBrowserSessionData", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("absent pre-read is not found", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(nil, nil)

		_, err := testBackend(database, owner).Update(settingsContext(), id, []byte("ciphertext"), true)

		require.ErrorIs(t, err, sessionstore.ErrNotFound)
		database.AssertNotCalled(t, "UpdateBrowserSessionData", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unauthenticated reads nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(sessionstore.PreAuthLifetime)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), owner, hash, "ciphertext", fixedNow, want).
			Return(true, nil)

		expiresAt, err := testBackend(database, owner).Update(context.Background(), id, []byte("ciphertext"), false)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
		database.AssertNotCalled(t, "GetBrowserSessionByOwnerAndSessionIDHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("write failure wraps its cause", func(t *testing.T) {
		cause := errors.New("update failed")
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(sessionstore.PreAuthLifetime)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), owner, hash, "ciphertext", fixedNow, want).
			Return(false, cause)

		_, err := testBackend(database, owner).Update(context.Background(), id, []byte("ciphertext"), false)

		requireWrappedCause(t, err, cause)
	})
}

func TestDatabaseBackend_Touch(t *testing.T) {
	const (
		owner = "owner"
		id    = "touch-id"
	)
	hash := hashutil.HashString(id)
	createdAt := fixedNow.Add(-time.Hour)
	wantExpiry := fixedNow.Add(30 * time.Minute)

	t.Run("authenticated reads created at", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow, wantExpiry).Return(true, nil)

		expiresAt, err := testBackend(database, owner).Touch(settingsContext(), id, true)

		require.NoError(t, err)
		assert.Equal(t, wantExpiry, expiresAt)
	})

	t.Run("absent write is not found", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow, wantExpiry).Return(false, nil)

		_, err := testBackend(database, owner).Touch(settingsContext(), id, true)

		assert.ErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("failed pre-read wraps", func(t *testing.T) {
		cause := errors.New("pre-read failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(nil, cause)

		_, err := testBackend(database, owner).Touch(settingsContext(), id, true)

		requireWrappedCause(t, err, cause)
		database.AssertNotCalled(t, "TouchBrowserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("absent pre-read is not found", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
			Return(nil, nil)

		_, err := testBackend(database, owner).Touch(settingsContext(), id, true)

		require.ErrorIs(t, err, sessionstore.ErrNotFound)
		database.AssertNotCalled(t, "TouchBrowserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unauthenticated reads nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(sessionstore.PreAuthLifetime)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow, want).Return(true, nil)

		expiresAt, err := testBackend(database, owner).Touch(context.Background(), id, false)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
		database.AssertNotCalled(t, "GetBrowserSessionByOwnerAndSessionIDHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("write failure wraps its cause", func(t *testing.T) {
		cause := errors.New("touch failed")
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(sessionstore.PreAuthLifetime)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow, want).Return(false, cause)

		_, err := testBackend(database, owner).Touch(context.Background(), id, false)

		requireWrappedCause(t, err, cause)
	})
}

func TestDatabaseBackend_InvalidCreatedAtFallsBackToNow(t *testing.T) {
	const (
		owner = "owner"
		id    = "invalid-created-at"
	)
	hash := hashutil.HashString(id)
	wantExpiry := fixedNow.Add(90 * time.Minute)

	for _, tc := range []struct {
		name  string
		write func(*datamocks.Database)
		call  func(*dbBackend) (time.Time, error)
	}{
		{
			name: "update",
			write: func(database *datamocks.Database) {
				database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), owner, hash, "ciphertext", fixedNow, wantExpiry).Return(true, nil)
			},
			call: func(backend *dbBackend) (time.Time, error) {
				return backend.Update(settingsContext(), id, []byte("ciphertext"), true)
			},
		},
		{
			name: "touch",
			write: func(database *datamocks.Database) {
				database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow, wantExpiry).Return(true, nil)
			},
			call: func(backend *dbBackend) (time.Time, error) {
				return backend.Touch(settingsContext(), id, true)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, hash, fixedNow).
				Return(&record.BrowserSession{CreatedAt: sql.NullTime{Valid: false}}, nil)
			tc.write(database)

			expiresAt, err := tc.call(testBackend(database, owner))

			require.NoError(t, err)
			assert.Equal(t, wantExpiry, expiresAt)
		})
	}
}

func TestDatabaseBackend_Lifetimes(t *testing.T) {
	t.Run("uses request settings without a read", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		idle, maximum, err := testBackend(database, "owner").lifetimes(settingsContext())

		require.NoError(t, err)
		assert.Equal(t, 2*time.Hour, idle)
		assert.Equal(t, 90*time.Minute, maximum)
		database.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("reads settings without a request value", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetSettingsByID(mock.Anything, (*sql.Tx)(nil), int64(1)).Return(testSettings(), nil)

		idle, maximum, err := testBackend(database, "owner").lifetimes(context.Background())

		require.NoError(t, err)
		assert.Equal(t, 2*time.Hour, idle)
		assert.Equal(t, 90*time.Minute, maximum)
	})

	t.Run("missing settings is an error", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetSettingsByID(mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil)

		_, _, err := testBackend(database, "owner").lifetimes(context.Background())

		require.Error(t, err)
		assert.NotErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("failed settings read wraps", func(t *testing.T) {
		cause := errors.New("settings failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetSettingsByID(mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, cause)

		_, _, err := testBackend(database, "owner").lifetimes(context.Background())

		requireWrappedCause(t, err, cause)
	})
}

func TestDatabaseBackend_Delete(t *testing.T) {
	const (
		owner = "owner"
		id    = "delete-id"
	)

	t.Run("passes owner and digest", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().DeleteBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hashutil.HashString(id)).Return(nil)

		require.NoError(t, testBackend(database, owner).Delete(context.Background(), id))
	})

	t.Run("wraps a failure", func(t *testing.T) {
		cause := errors.New("delete failed")
		database := datamocks.NewDatabase(t)
		database.EXPECT().DeleteBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, hashutil.HashString(id)).Return(cause)

		err := testBackend(database, owner).Delete(context.Background(), id)

		requireWrappedCause(t, err, cause)
	})
}

// TestDatabaseBackend_DigestVectorsReachTheDatabase pins the stored digest to literals. The
// backend computes it with hashutil.HashString, which it shares with the code tables, so a change
// to that function would sign every browser out at deploy; these rows fail first (#433).
func TestDatabaseBackend_DigestVectorsReachTheDatabase(t *testing.T) {
	for _, tc := range []struct {
		id     string
		digest string
	}{
		{
			id:     "a-known-session-id",
			digest: "8fe71c16e048ac49c3c7dfaa834953d1af7d4903c398c5b23e8c925bf35a3873",
		},
		{
			id:     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			digest: "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e",
		},
	} {
		t.Run(tc.id, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), "owner", tc.digest, fixedNow).
				Return(nil, nil)

			_, err := testBackend(database, "owner").Load(context.Background(), tc.id)

			assert.ErrorIs(t, err, sessionstore.ErrNotFound)
		})
	}
}

func TestDatabaseBackend_OnlyDigestsReachStringArguments(t *testing.T) {
	const (
		owner  = "owner"
		id     = "a-known-session-id"
		digest = "8fe71c16e048ac49c3c7dfaa834953d1af7d4903c398c5b23e8c925bf35a3873"
	)

	t.Run("load", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), owner, digest, fixedNow).Return(nil, nil)
		_, _ = testBackend(database, owner).Load(context.Background(), id)
	})
	t.Run("update", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), owner, digest, "data", fixedNow,
			fixedNow.Add(sessionstore.PreAuthLifetime)).Return(true, nil)
		_, _ = testBackend(database, owner).Update(context.Background(), id, []byte("data"), false)
	})
	t.Run("touch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, digest, fixedNow,
			fixedNow.Add(sessionstore.PreAuthLifetime)).Return(true, nil)
		_, _ = testBackend(database, owner).Touch(context.Background(), id, false)
	})
	t.Run("delete", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().DeleteBrowserSession(mock.Anything, (*sql.Tx)(nil), owner, digest).Return(nil)
		_ = testBackend(database, owner).Delete(context.Background(), id)
	})
	t.Run("create carries the digest in the model", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.SessionID == id && row.SessionIDHash == digest
		})).Return(nil)
		_, _ = testBackend(database, owner).Create(settingsContext(), id, []byte("data"), false)
	})
}

func TestDatabaseBackend_ConstructorsFixEveryOperationOwner(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner string
		new   func(database *datamocks.Database) sessionstore.Backend
	}{
		{
			name:  "auth server",
			owner: sessionkeys.AuthServerSessionName,
			new:   func(database *datamocks.Database) sessionstore.Backend { return NewAuthServerBackend(database) },
		},
		{
			name:  "admin console",
			owner: builtin.AdminConsoleSessionName,
			new:   func(database *datamocks.Database) sessionstore.Backend { return NewAdminConsoleBackend(database) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("load", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil), tc.owner, mock.Anything, mock.Anything).Return(nil, nil)
				_, _ = tc.new(database).Load(context.Background(), "id")
			})
			t.Run("create", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
					return row.Owner == tc.owner
				})).Return(nil)
				_, _ = tc.new(database).Create(settingsContext(), "id", []byte("data"), false)
			})
			t.Run("update", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil), tc.owner, mock.Anything, "data", mock.Anything, mock.Anything).Return(true, nil)
				_, _ = tc.new(database).Update(context.Background(), "id", []byte("data"), false)
			})
			t.Run("touch", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil), tc.owner, mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
				_, _ = tc.new(database).Touch(context.Background(), "id", false)
			})
			t.Run("delete", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().DeleteBrowserSession(mock.Anything, (*sql.Tx)(nil), tc.owner, mock.Anything).Return(nil)
				_ = tc.new(database).Delete(context.Background(), "id")
			})
		})
	}
}

// The auth server's signed-in browser session has no idle deadline of its own: its row ends one
// maximum lifetime after it was created, uncapped, and an update, conditional update or touch
// recomputes the end from that same creation instant without moving it, leaving idle timeout
// enforcement to user_sessions. The admin console's keeps both deadlines, and a sign-in in progress
// keeps its flat 30 minutes on either backend (#1107 decision 2).
func TestDatabaseBackend_AuthServerHasNoIdleDeadlineWhileAdminConsoleKeepsBoth(t *testing.T) {
	const id = "deadline-policy-id"
	hash := hashutil.HashString(id)
	ctx := reqctx.WithSettings(context.Background(), &record.Settings{
		UserSessionIdleTimeoutInSeconds: 2 * 60 * 60,
		UserSessionMaxLifetimeInSeconds: 24 * 60 * 60,
	})
	authBackend := func(database *datamocks.Database) *dbBackend {
		b := NewAuthServerBackend(database).(*dbBackend)
		b.now = func() time.Time { return fixedNow }
		return b
	}
	adminBackend := func(database *datamocks.Database) *dbBackend {
		b := NewAdminConsoleBackend(database).(*dbBackend)
		b.now = func() time.Time { return fixedNow }
		return b
	}

	t.Run("auth server signed-in create gets the full maximum lifetime", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(24 * time.Hour)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.Owner == sessionkeys.AuthServerSessionName && row.ExpiresAt.Equal(want)
		})).Return(nil)

		expiresAt, err := authBackend(database).Create(ctx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("auth server signed-in update recomputes from creation without moving it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		createdAt := fixedNow.Add(-3 * time.Hour) // past the 2h idle timeout
		want := fixedNow.Add(21 * time.Hour)      // createdAt + 24h
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, "ciphertext", fixedNow, want).Return(true, nil)

		expiresAt, err := authBackend(database).Update(ctx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("auth server signed-in conditional update recomputes from creation without moving it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		createdAt := fixedNow.Add(-3 * time.Hour)
		want := fixedNow.Add(21 * time.Hour)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().UpdateBrowserSessionDataIfUnchanged(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, "old", "new", fixedNow, want).Return(true, nil)

		expiresAt, err := authBackend(database).UpdateIfUnchanged(ctx, id, []byte("old"), []byte("new"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("auth server signed-in touch recomputes from creation without moving it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		createdAt := fixedNow.Add(-3 * time.Hour)
		want := fixedNow.Add(21 * time.Hour)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow, want).Return(true, nil)

		expiresAt, err := authBackend(database).Touch(ctx, id, true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("auth server row expiry is not capped at 400 days", func(t *testing.T) {
		const fiveHundredDays = 500 * 24 * 60 * 60
		longCtx := reqctx.WithSettings(context.Background(), &record.Settings{
			UserSessionIdleTimeoutInSeconds: 2 * 60 * 60,
			UserSessionMaxLifetimeInSeconds: fiveHundredDays,
		})
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(500 * 24 * time.Hour)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.ExpiresAt.Equal(want)
		})).Return(nil)

		expiresAt, err := authBackend(database).Create(longCtx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("admin console signed-in create keeps its idle deadline", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(2 * time.Hour)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.Owner == builtin.AdminConsoleSessionName && row.ExpiresAt.Equal(want)
		})).Return(nil)

		expiresAt, err := adminBackend(database).Create(ctx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("admin console signed-in update and touch keep both idle and maximum deadlines", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			createdAt time.Time
			want      time.Time
		}{
			{"idle binds early", fixedNow.Add(-time.Hour), fixedNow.Add(2 * time.Hour)},
			{"maximum binds near the end", fixedNow.Add(-23 * time.Hour), fixedNow.Add(time.Hour)},
		} {
			t.Run(tc.name+"/update", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
					builtin.AdminConsoleSessionName, hash, fixedNow).
					Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: tc.createdAt, Valid: true}}, nil)
				database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil),
					builtin.AdminConsoleSessionName, hash, "ciphertext", fixedNow, tc.want).Return(true, nil)

				expiresAt, err := adminBackend(database).Update(ctx, id, []byte("ciphertext"), true)

				require.NoError(t, err)
				assert.Equal(t, tc.want, expiresAt)
			})

			t.Run(tc.name+"/touch", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
					builtin.AdminConsoleSessionName, hash, fixedNow).
					Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: tc.createdAt, Valid: true}}, nil)
				database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil),
					builtin.AdminConsoleSessionName, hash, fixedNow, tc.want).Return(true, nil)

				expiresAt, err := adminBackend(database).Touch(ctx, id, true)

				require.NoError(t, err)
				assert.Equal(t, tc.want, expiresAt)
			})
		}
	})

	t.Run("admin console keeps its existing update and touch write when maximum lifetime is lowered", func(t *testing.T) {
		loweredCtx := reqctx.WithSettings(context.Background(), &record.Settings{
			UserSessionIdleTimeoutInSeconds: 60 * 60,
			UserSessionMaxLifetimeInSeconds: 90 * 60,
		})
		createdAt := fixedNow.Add(-2 * time.Hour)
		wantExpiry := fixedNow.Add(-30 * time.Minute) // createdAt + 90m

		t.Run("update", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
				builtin.AdminConsoleSessionName, hash, fixedNow).
				Return(&record.BrowserSession{
					CreatedAt: sql.NullTime{Time: createdAt, Valid: true},
					ExpiresAt: fixedNow.Add(time.Hour),
				}, nil)
			database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil),
				builtin.AdminConsoleSessionName, hash, "ciphertext", fixedNow, wantExpiry).Return(true, nil)

			expiresAt, err := adminBackend(database).Update(loweredCtx, id, []byte("ciphertext"), true)

			require.NoError(t, err)
			assert.Equal(t, wantExpiry, expiresAt)
			database.AssertNotCalled(t, "DeleteBrowserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("touch", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
				builtin.AdminConsoleSessionName, hash, fixedNow).
				Return(&record.BrowserSession{
					CreatedAt: sql.NullTime{Time: createdAt, Valid: true},
					ExpiresAt: fixedNow.Add(time.Hour),
				}, nil)
			database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil),
				builtin.AdminConsoleSessionName, hash, fixedNow, wantExpiry).Return(true, nil)

			expiresAt, err := adminBackend(database).Touch(loweredCtx, id, true)

			require.NoError(t, err)
			assert.Equal(t, wantExpiry, expiresAt)
			database.AssertNotCalled(t, "DeleteBrowserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("sign-in in progress keeps 30 minutes on both backends", func(t *testing.T) {
		want := fixedNow.Add(30 * time.Minute)
		for _, tc := range []struct {
			name  string
			owner string
			make  func(*datamocks.Database) *dbBackend
		}{
			{"auth server", sessionkeys.AuthServerSessionName, authBackend},
			{"admin console", builtin.AdminConsoleSessionName, adminBackend},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
					return row.Owner == tc.owner && row.ExpiresAt.Equal(want)
				})).Return(nil)
				database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil),
					tc.owner, hash, "ciphertext", fixedNow, want).Return(true, nil)
				database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil),
					tc.owner, hash, fixedNow, want).Return(true, nil)

				b := tc.make(database)
				gotCreate, err := b.Create(ctx, id, []byte("ciphertext"), false)
				require.NoError(t, err)
				assert.Equal(t, want, gotCreate)

				gotUpdate, err := b.Update(ctx, id, []byte("ciphertext"), false)
				require.NoError(t, err)
				assert.Equal(t, want, gotUpdate)

				gotTouch, err := b.Touch(ctx, id, false)
				require.NoError(t, err)
				assert.Equal(t, want, gotTouch)
			})
		}
	})
}

// When the store's MaxLifetime rule attaches a session-specific maximum lifetime to the write
// context (#1107 decision 9), the auth server backend honors it on create, update, conditional
// update and touch (uncapped, even past 400 days, and without needing a settings read). A sign-in
// in progress ignores it and keeps its flat 30 minutes.
func TestDatabaseBackend_MaxLifetimeFromContextOverridesTheSettingsMaximum(t *testing.T) {
	const (
		id              = "max-lifetime-override-id"
		thirtyDays      = 30 * 24 * time.Hour
		fiveHundredDays = 500 * 24 * time.Hour
	)
	hash := hashutil.HashString(id)
	authBackend := func(database *datamocks.Database) *dbBackend {
		b := NewAuthServerBackend(database).(*dbBackend)
		b.now = func() time.Time { return fixedNow }
		return b
	}
	// Context with regular 24h settings, overridden by 30d from the rule.
	ctx := sessionstore.WithMaxLifetime(reqctx.WithSettings(context.Background(), &record.Settings{
		UserSessionIdleTimeoutInSeconds: 2 * 60 * 60,
		UserSessionMaxLifetimeInSeconds: 24 * 60 * 60,
	}), thirtyDays)

	t.Run("create uses the supplied maximum lifetime without reading settings", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(thirtyDays)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.Owner == sessionkeys.AuthServerSessionName && row.ExpiresAt.Equal(want)
		})).Return(nil)

		// No settings on context: auth server backend needs none when MaxLifetime is supplied.
		noSettingsCtx := sessionstore.WithMaxLifetime(context.Background(), thirtyDays)
		expiresAt, err := authBackend(database).Create(noSettingsCtx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
		database.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("update recomputes from created_at with the supplied maximum lifetime", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		createdAt := fixedNow.Add(-5 * 24 * time.Hour)
		want := createdAt.Add(thirtyDays)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, "ciphertext", fixedNow, want).Return(true, nil)

		expiresAt, err := authBackend(database).Update(ctx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("conditional update recomputes from created_at with the supplied maximum lifetime", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		createdAt := fixedNow.Add(-5 * 24 * time.Hour)
		want := createdAt.Add(thirtyDays)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().UpdateBrowserSessionDataIfUnchanged(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, "old", "new", fixedNow, want).Return(true, nil)

		expiresAt, err := authBackend(database).UpdateIfUnchanged(ctx, id, []byte("old"), []byte("new"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("touch recomputes from created_at with the supplied maximum lifetime", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		createdAt := fixedNow.Add(-5 * 24 * time.Hour)
		want := createdAt.Add(thirtyDays)
		database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow).
			Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow, want).Return(true, nil)

		expiresAt, err := authBackend(database).Touch(ctx, id, true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("supplied maximum lifetime past 400 days is not capped on the row", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(fiveHundredDays)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.ExpiresAt.Equal(want)
		})).Return(nil)

		longCtx := sessionstore.WithMaxLifetime(context.Background(), fiveHundredDays)
		expiresAt, err := authBackend(database).Create(longCtx, id, []byte("ciphertext"), true)

		require.NoError(t, err)
		assert.Equal(t, want, expiresAt)
	})

	t.Run("unauthenticated writes ignore the supplied maximum lifetime", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		want := fixedNow.Add(sessionstore.PreAuthLifetime)
		database.EXPECT().CreateBrowserSession(mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(row *record.BrowserSession) bool {
			return row.ExpiresAt.Equal(want)
		})).Return(nil)
		database.EXPECT().UpdateBrowserSessionData(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, "ciphertext", fixedNow, want).Return(true, nil)
		database.EXPECT().UpdateBrowserSessionDataIfUnchanged(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, "old", "new", fixedNow, want).Return(true, nil)
		database.EXPECT().TouchBrowserSession(mock.Anything, (*sql.Tx)(nil),
			sessionkeys.AuthServerSessionName, hash, fixedNow, want).Return(true, nil)

		b := authBackend(database)
		gotCreate, err := b.Create(ctx, id, []byte("ciphertext"), false)
		require.NoError(t, err)
		assert.Equal(t, want, gotCreate)

		gotUpdate, err := b.Update(ctx, id, []byte("ciphertext"), false)
		require.NoError(t, err)
		assert.Equal(t, want, gotUpdate)

		gotCond, err := b.UpdateIfUnchanged(ctx, id, []byte("old"), []byte("new"), false)
		require.NoError(t, err)
		assert.Equal(t, want, gotCond)

		gotTouch, err := b.Touch(ctx, id, false)
		require.NoError(t, err)
		assert.Equal(t, want, gotTouch)
	})

	t.Run("update and touch treat a row whose recomputed deadline has passed as expired", func(t *testing.T) {
		shortCtx := sessionstore.WithMaxLifetime(context.Background(), 24*time.Hour)
		createdAt := fixedNow.Add(-25 * time.Hour)

		t.Run("update", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
				sessionkeys.AuthServerSessionName, hash, fixedNow).
				Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
			database.EXPECT().DeleteBrowserSession(mock.Anything, (*sql.Tx)(nil),
				sessionkeys.AuthServerSessionName, hash).Return(nil)

			_, err := authBackend(database).Update(shortCtx, id, []byte("ciphertext"), true)

			require.ErrorIs(t, err, sessionstore.ErrNotFound)
			database.AssertNotCalled(t, "UpdateBrowserSessionData", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("touch", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetBrowserSessionByOwnerAndSessionIDHash(mock.Anything, (*sql.Tx)(nil),
				sessionkeys.AuthServerSessionName, hash, fixedNow).
				Return(&record.BrowserSession{CreatedAt: sql.NullTime{Time: createdAt, Valid: true}}, nil)
			database.EXPECT().DeleteBrowserSession(mock.Anything, (*sql.Tx)(nil),
				sessionkeys.AuthServerSessionName, hash).Return(nil)

			_, err := authBackend(database).Touch(shortCtx, id, true)

			require.ErrorIs(t, err, sessionstore.ErrNotFound)
			database.AssertNotCalled(t, "TouchBrowserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	})
}
