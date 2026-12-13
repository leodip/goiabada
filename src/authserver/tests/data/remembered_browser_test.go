package datatests

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestManagementID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func createRememberedBrowserSettingsOn(t *testing.T, db data.Database, enabled bool, lifetimeDays int) *record.Settings {
	t.Helper()
	settings := createTestSettingsOn(t, db)
	settings.RememberBrowserEnabled = enabled
	settings.RememberBrowserLifetimeDays = lifetimeDays
	require.NoError(t, db.UpdateSettings(context.Background(), nil, settings))
	return settings
}

func createRememberedBrowserSettings(t *testing.T, enabled bool, lifetimeDays int) *record.Settings {
	t.Helper()
	return createRememberedBrowserSettingsOn(t, database, enabled, lifetimeDays)
}

func createRememberedBrowserClientOn(t *testing.T, db data.Database, allowed bool) *record.Client {
	t.Helper()
	client := createTestClientOn(t, db)
	client.AllowRememberedBrowser = allowed
	require.NoError(t, db.UpdateClient(context.Background(), nil, client))
	return client
}

func createRememberedBrowserClient(t *testing.T, allowed bool) *record.Client {
	t.Helper()
	return createRememberedBrowserClientOn(t, database, allowed)
}

func newTestRememberedBrowser(userID int64, now time.Time) (*record.RememberedBrowser, rememberedbrowser.Secret) {
	secret := rememberedbrowser.MintSecret()
	entry := &record.RememberedBrowser{
		UserID:              userID,
		ManagementID:        newTestManagementID(),
		BrowserName:         "Chrome 130",
		BrowserOS:           "Linux",
		CreatedAt:           now.UTC().Truncate(time.Microsecond),
		ExpiresAt:           now.UTC().Truncate(time.Microsecond).Add(30 * 24 * time.Hour),
		AuthStateGeneration: 3,
		OTPConfigGeneration: 5,
	}
	return entry, secret
}

func rememberedBrowserExists(t *testing.T, id int64) bool {
	t.Helper()
	var n int
	require.NoError(t, rawSQLHandle(t).QueryRow(
		fmt.Sprintf("SELECT COUNT(*) FROM remembered_browsers WHERE id = %d", id)).Scan(&n))
	return n > 0
}

// TestRememberedBrowser_ColumnHoldsTheDigestAndNeverTheSecret mirrors
// TestParkedRequest_ColumnHoldsTheHashAndNeverTheHandle: inspect the stored column directly by raw
// SQL to confirm only the SHA-256 digest of the canonical cookie text is stored (never the raw
// secret), and confirm safe record reads never expose the digest.
func TestRememberedBrowser_ColumnHoldsTheDigestAndNeverTheSecret(t *testing.T) {
	ctx := context.Background()
	user := createTestUser(t)

	rawSecret := hex.EncodeToString(func() []byte {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return b
	}())
	secret, ok := rememberedbrowser.ParseSecret(rawSecret)
	require.True(t, ok)

	now := time.Date(2026, 6, 1, 10, 20, 30, 654_321_000, time.UTC)
	entry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        newTestManagementID(),
		BrowserName:         "Safari 18",
		BrowserOS:           "macOS",
		CreatedAt:           now,
		ExpiresAt:           now.Add(14 * 24 * time.Hour),
		AuthStateGeneration: 4,
		OTPConfigGeneration: 2,
	}
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))
	require.NotZero(t, entry.ID)

	var storedHash, storedMgmtID, storedName, storedOS string
	require.NoError(t, rawSQLHandle(t).QueryRow(
		fmt.Sprintf("SELECT secret_hash, management_id, browser_name, browser_os FROM remembered_browsers WHERE id = %d", entry.ID)).
		Scan(&storedHash, &storedMgmtID, &storedName, &storedOS))

	wantDigest := sha256Hex(rawSecret)
	if storedHash != wantDigest {
		t.Error("secret_hash column must store SHA-256 hex digest of canonical cookie text")
	}
	if storedHash == rawSecret {
		t.Error("secret_hash column must not equal raw secret")
	}
	if strings.Contains(storedHash, rawSecret) {
		t.Error("secret_hash column must not contain raw secret")
	}
	assert.Equal(t, entry.ManagementID, storedMgmtID)
	assert.Equal(t, "Safari 18", storedName)
	assert.Equal(t, "macOS", storedOS)

	// Safe projections from all three reads must never contain the digest or raw secret.
	byID, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
	require.NoError(t, err)
	require.NotNil(t, byID)
	byMgmt, err := database.GetRememberedBrowserByManagementID(ctx, nil, entry.ManagementID)
	require.NoError(t, err)
	require.NotNil(t, byMgmt)
	byHash, err := database.GetRememberedBrowserBySecretHash(ctx, nil, secret.Digest())
	require.NoError(t, err)
	require.NotNil(t, byHash)

	for _, loaded := range []*record.RememberedBrowser{byID, byMgmt, byHash} {
		assert.Equal(t, entry.ID, loaded.ID)
		assert.Equal(t, user.ID, loaded.UserID)
		assert.Equal(t, entry.ManagementID, loaded.ManagementID)
		assert.Equal(t, "Safari 18", loaded.BrowserName)
		assert.Equal(t, "macOS", loaded.BrowserOS)
		assert.True(t, now.Equal(loaded.CreatedAt), "created_at microsecond UTC round-trip: got %v want %v", loaded.CreatedAt, now)
		assert.Equal(t, time.UTC, loaded.CreatedAt.Location())
		assert.False(t, loaded.LastUsedAt.Valid, "last_used_at starts NULL")
		assert.True(t, now.Add(14*24*time.Hour).Equal(loaded.ExpiresAt))
		assert.Equal(t, time.UTC, loaded.ExpiresAt.Location())
		assert.Equal(t, int64(4), loaded.AuthStateGeneration)
		assert.Equal(t, int64(2), loaded.OTPConfigGeneration)

		rendered := fmt.Sprintf("%#v", loaded)
		if strings.Contains(rendered, wantDigest) {
			t.Error("loaded record must not expose secret_hash")
		}
		if strings.Contains(rendered, rawSecret) {
			t.Error("loaded record must not expose raw secret")
		}
	}
}

func TestRememberedBrowser_NullableLastUsedAtAndBoundedDisplayLabels(t *testing.T) {
	ctx := context.Background()
	user := createTestUser(t)

	createdAt := time.Date(2026, 7, 15, 8, 30, 45, 987_654_000, time.UTC)
	lastUsedAt := createdAt.Add(2*time.Hour + 111111*time.Microsecond)
	expiresAt := createdAt.Add(90 * 24 * time.Hour)

	entry, secret := newTestRememberedBrowser(user.ID, createdAt)
	entry.BrowserName = strings.Repeat("a", record.RememberedBrowserNameMaxLen)
	entry.BrowserOS = strings.Repeat("b", record.RememberedBrowserOSMaxLen)
	entry.LastUsedAt = sql.NullTime{Time: lastUsedAt, Valid: true}
	entry.ExpiresAt = expiresAt

	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

	loaded, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
	require.NoError(t, err)
	require.NotNil(t, loaded)
	assert.Equal(t, entry.BrowserName, loaded.BrowserName)
	assert.Equal(t, entry.BrowserOS, loaded.BrowserOS)
	assert.True(t, createdAt.Equal(loaded.CreatedAt))
	require.True(t, loaded.LastUsedAt.Valid)
	assert.True(t, lastUsedAt.Equal(loaded.LastUsedAt.Time))
	assert.Equal(t, time.UTC, loaded.LastUsedAt.Time.Location())
	assert.True(t, expiresAt.Equal(loaded.ExpiresAt))
}

func TestRememberedBrowser_BothUniqueKeysAreEnforcedWithSanitizedErrors(t *testing.T) {
	ctx := context.Background()
	userA := createTestUser(t)
	userB := createTestUser(t)
	now := time.Date(2026, 8, 1, 9, 0, 0, 123_456_000, time.UTC)

	first, secret := newTestRememberedBrowser(userA.ID, now)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, first, secret.Digest()))

	var storedHash string
	require.NoError(t, rawSQLHandle(t).QueryRow(
		fmt.Sprintf("SELECT secret_hash FROM remembered_browsers WHERE id = %d", first.ID)).Scan(&storedHash))

	t.Run("duplicate secret_hash across users", func(t *testing.T) {
		dup := &record.RememberedBrowser{
			UserID:              userB.ID,
			ManagementID:        newTestManagementID(),
			BrowserName:         "Firefox 128",
			BrowserOS:           "Linux",
			CreatedAt:           now,
			ExpiresAt:           now.Add(24 * time.Hour),
			AuthStateGeneration: 1,
			OTPConfigGeneration: 1,
		}
		err := database.CreateRememberedBrowser(ctx, nil, dup, secret.Digest())
		require.Error(t, err)
		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Zero(t, dup.ID)

		for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
			rendered := fmt.Sprintf(verb, err)
			if strings.Contains(rendered, storedHash) {
				t.Errorf("verb %s leaked secret_hash", verb)
			}
			if strings.Contains(rendered, first.ManagementID) {
				t.Errorf("verb %s leaked management_id", verb)
			}
		}

		logs := logtest.CaptureSlog(t)
		slog.ErrorContext(ctx, "duplicate remembered browser digest", "error", err)
		records := logs.Records()
		if len(records) != 1 {
			t.Fatalf("expected 1 log record, got %d", len(records))
		}
		if strings.Contains(fmt.Sprint(records[0].Attrs["error"]), storedHash) {
			t.Error("logged error must not leak secret_hash")
		}
	})

	t.Run("duplicate management_id across users", func(t *testing.T) {
		otherSecret := rememberedbrowser.MintSecret()
		dup := &record.RememberedBrowser{
			UserID:              userB.ID,
			ManagementID:        first.ManagementID,
			BrowserName:         "Edge 130",
			BrowserOS:           "Windows",
			CreatedAt:           now,
			ExpiresAt:           now.Add(24 * time.Hour),
			AuthStateGeneration: 1,
			OTPConfigGeneration: 1,
		}
		err := database.CreateRememberedBrowser(ctx, nil, dup, otherSecret.Digest())
		require.Error(t, err)
		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Zero(t, dup.ID)

		for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
			rendered := fmt.Sprintf(verb, err)
			if strings.Contains(rendered, first.ManagementID) {
				t.Errorf("verb %s leaked management_id", verb)
			}
		}
	})
}

func TestRememberedBrowser_ExactLookupRejectsNonCanonicalAndFoldedValues(t *testing.T) {
	ctx := context.Background()
	user := createTestUser(t)
	now := time.Date(2026, 8, 2, 9, 0, 0, 0, time.UTC)

	entry, secret := newTestRememberedBrowser(user.ID, now)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

	// Noncanonical management IDs are rejected before database comparisons and return (nil, nil).
	for name, badID := range map[string]string{
		"empty":          "",
		"uppercase":      strings.ToUpper(entry.ManagementID),
		"trailing space": entry.ManagementID + " ",
		"leading space":  " " + entry.ManagementID,
		"short":          entry.ManagementID[:31],
		"long":           entry.ManagementID + "0",
		"non-hex":        "g" + entry.ManagementID[1:],
	} {
		t.Run("management_id/"+name, func(t *testing.T) {
			got, err := database.GetRememberedBrowserByManagementID(ctx, nil, badID)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}

	// Unknown canonical management ID and secret hash return (nil, nil).
	missingByMgmt, err := database.GetRememberedBrowserByManagementID(ctx, nil, newTestManagementID())
	require.NoError(t, err)
	assert.Nil(t, missingByMgmt)

	missingByHash, err := database.GetRememberedBrowserBySecretHash(ctx, nil, rememberedbrowser.MintSecret().Digest())
	require.NoError(t, err)
	assert.Nil(t, missingByHash)

	// Zero secret hash is refused as a caller bug.
	_, err = database.GetRememberedBrowserBySecretHash(ctx, nil, record.RememberedBrowserSecretHash{})
	require.Error(t, err)

	// Even if an uppercase secret_hash or management_id is written directly by raw SQL, lookup by
	// its lowercase canonical counterpart must not match (case-sensitive collation on all engines).
	upperMgmt := strings.ToUpper(newTestManagementID())
	lowerSecret := rememberedbrowser.MintSecret()
	val, err := lowerSecret.Digest().Value()
	require.NoError(t, err)
	upperHash := strings.ToUpper(val.(string))

	insertRaw := "INSERT INTO remembered_browsers " +
		"(user_id, management_id, secret_hash, browser_name, browser_os, created_at, expires_at, auth_state_generation, otp_config_generation) " +
		"VALUES (" + seedBinds(9) + ")"
	_, err = rawSQLHandle(t).ExecContext(ctx, insertRaw,
		user.ID, upperMgmt, upperHash, "Chrome", "Linux", now, now.Add(time.Hour), 0, 0)
	require.NoError(t, err)

	gotLowerMgmt, err := database.GetRememberedBrowserByManagementID(ctx, nil, strings.ToLower(upperMgmt))
	require.NoError(t, err)
	assert.Nil(t, gotLowerMgmt, "lowercase lookup must not match uppercase DB row")

	gotLowerHash, err := database.GetRememberedBrowserBySecretHash(ctx, nil, lowerSecret.Digest())
	require.NoError(t, err)
	assert.Nil(t, gotLowerHash, "lowercase digest lookup must not match uppercase DB row")
}

func TestRememberedBrowser_CreateRefusesInvalidInputs(t *testing.T) {
	ctx := context.Background()
	user := createTestUser(t)
	now := time.Date(2026, 8, 3, 9, 0, 0, 0, time.UTC)
	validHash := rememberedbrowser.MintSecret().Digest()

	require.Error(t, database.CreateRememberedBrowser(ctx, nil, nil, validHash))

	base := func() *record.RememberedBrowser {
		return &record.RememberedBrowser{
			UserID:       user.ID,
			ManagementID: newTestManagementID(),
			BrowserName:  "Chrome 130",
			BrowserOS:    "Linux",
			CreatedAt:    now,
			ExpiresAt:    now.Add(24 * time.Hour),
		}
	}

	e := base()
	e.UserID = 0
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, validHash))

	e = base()
	e.ManagementID = strings.ToUpper(e.ManagementID)
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, validHash))

	e = base()
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, record.RememberedBrowserSecretHash{}))

	e = base()
	e.CreatedAt = time.Time{}
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, validHash))

	e = base()
	e.ExpiresAt = time.Time{}
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, validHash))

	e = base()
	e.BrowserName = strings.Repeat("x", record.RememberedBrowserNameMaxLen+1)
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, validHash))

	e = base()
	e.BrowserOS = strings.Repeat("y", record.RememberedBrowserOSMaxLen+1)
	require.Error(t, database.CreateRememberedBrowser(ctx, nil, e, validHash))
}

func TestRememberedBrowser_AccountDeleteCascadesAndSessionDeleteLeavesEntryIntact(t *testing.T) {
	ctx := context.Background()
	owner := createTestUser(t)
	other := createTestUser(t)
	now := time.Date(2026, 8, 4, 9, 0, 0, 0, time.UTC)

	ownerEntry, ownerSecret := newTestRememberedBrowser(owner.ID, now)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, ownerEntry, ownerSecret.Digest()))

	otherEntry, otherSecret := newTestRememberedBrowser(other.ID, now)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, otherEntry, otherSecret.Digest()))

	// Associate a session of owner with ownerEntry, then delete that session: the remembered browser
	// must survive untouched.
	session := createTestUserSession(t, owner.ID)
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		ok, err := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, session.ID, owner.ID, ownerEntry.ManagementID)
		require.NoError(t, err)
		require.True(t, ok)
		return nil
	}))

	require.NoError(t, database.DeleteUserSession(ctx, nil, session.ID))
	stillThere, err := database.GetRememberedBrowserByID(ctx, nil, ownerEntry.ID)
	require.NoError(t, err)
	require.NotNil(t, stillThere, "deleting a session must leave its remembered browser intact")

	// Deleting the owning user cascades away ownerEntry immediately while leaving otherEntry intact.
	require.NoError(t, database.DeleteUser(ctx, nil, owner.ID))
	assert.False(t, rememberedBrowserExists(t, ownerEntry.ID), "deleting a user must cascade delete remembered_browsers")
	assert.True(t, rememberedBrowserExists(t, otherEntry.ID), "another user's remembered browser must remain")
}

func TestRememberedBrowser_CreateEnlistsInTransactionRollback(t *testing.T) {
	ctx := context.Background()
	user := createTestUser(t)
	now := time.Date(2026, 8, 5, 9, 0, 0, 0, time.UTC)

	tx, err := database.BeginTransaction(ctx)
	require.NoError(t, err)
	defer func() { _ = database.RollbackTransaction(ctx, tx) }()

	entry, secret := newTestRememberedBrowser(user.ID, now)
	require.NoError(t, database.CreateRememberedBrowser(ctx, tx, entry, secret.Digest()))
	require.NoError(t, database.RollbackTransaction(ctx, tx))

	assert.False(t, rememberedBrowserExists(t, entry.ID))
	got, err := database.GetRememberedBrowserBySecretHash(ctx, nil, secret.Digest())
	require.NoError(t, err)
	assert.Nil(t, got)
}
