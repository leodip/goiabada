package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestParseRotateAdminConsoleSecretArgs_NeverEchoesTypedSecrets(t *testing.T) {
	base := config.DatabaseConfig{Type: "sqlite", DSN: "file:test.db"}
	leakedSecret := "SuperSecretValue1234567890abcdefghijklmnopqrstuvwxyz1234567890"

	cases := []struct {
		name string
		args []string
	}{
		{"secret attached to --secret-stdin", []string{"prepare", "--secret-stdin=" + leakedSecret}},
		{"secret attached to --from-config", []string{"prepare", "--from-config=" + leakedSecret}},
		{"secret as unrecognized flag", []string{"prepare", "--" + leakedSecret}},
		{"secret as unrecognized action", []string{leakedSecret}},
		{"secret as extra positional arg", []string{"prepare", "--secret-stdin", leakedSecret}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			_, ok := readRotateAdminConsoleSecretCommand(tc.args, base, "", strings.NewReader(""), &stderr)
			require.False(t, ok)
			assert.NotContains(t, stderr.String(), leakedSecret, "secret value must never be echoed on stderr")
		})
	}
}

func TestReadRotateAdminConsoleSecretCommand_ValidAndInvalidForms(t *testing.T) {
	base := config.DatabaseConfig{Type: "sqlite", DSN: "file:test.db"}
	secret := strings.Repeat("s", 64)

	t.Run("prepare --secret-stdin reads first line", func(t *testing.T) {
		var stderr bytes.Buffer
		inv, ok := readRotateAdminConsoleSecretCommand([]string{"prepare", "--secret-stdin"}, base, "", strings.NewReader(secret+"\n"), &stderr)
		require.True(t, ok, stderr.String())
		assert.Equal(t, rotateActionPrepare, inv.action)
		assert.Equal(t, secret, inv.replacementSecret)
	})

	t.Run("prepare --secret-stdin refuses empty stdin", func(t *testing.T) {
		var stderr bytes.Buffer
		_, ok := readRotateAdminConsoleSecretCommand([]string{"prepare", "--secret-stdin"}, base, "", strings.NewReader(""), &stderr)
		require.False(t, ok)
		assert.Contains(t, stderr.String(), "--secret-stdin read nothing")
	})

	t.Run("prepare --from-config reads configured secret", func(t *testing.T) {
		var stderr bytes.Buffer
		inv, ok := readRotateAdminConsoleSecretCommand([]string{"prepare", "--from-config"}, base, secret, strings.NewReader(""), &stderr)
		require.True(t, ok, stderr.String())
		assert.Equal(t, secret, inv.replacementSecret)
	})

	t.Run("prepare --from-config refuses empty config", func(t *testing.T) {
		var stderr bytes.Buffer
		_, ok := readRotateAdminConsoleSecretCommand([]string{"prepare", "--from-config"}, base, "", strings.NewReader(""), &stderr)
		require.False(t, ok)
		assert.Contains(t, stderr.String(), "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET")
	})

	t.Run("prepare requires exactly one source", func(t *testing.T) {
		var stderr bytes.Buffer
		_, ok := readRotateAdminConsoleSecretCommand([]string{"prepare"}, base, secret, strings.NewReader(""), &stderr)
		require.False(t, ok)
		stderr.Reset()
		_, ok = readRotateAdminConsoleSecretCommand([]string{"prepare", "--from-config", "--secret-stdin"}, base, secret, strings.NewReader(secret+"\n"), &stderr)
		require.False(t, ok)
	})

	t.Run("status, complete and cancel reject secret flags", func(t *testing.T) {
		for _, act := range []string{"status", "complete", "cancel"} {
			var stderr bytes.Buffer
			_, ok := readRotateAdminConsoleSecretCommand([]string{act, "--from-config"}, base, secret, strings.NewReader(""), &stderr)
			require.False(t, ok)
		}
	})
}

func TestRunRotateAdminConsoleSecret_OutputContainsNoSecrets(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cipher, err := encryption.NewDataCipher(key)
	require.NoError(t, err)

	currentSecret := strings.Repeat("x", 64)
	stagedSecret := strings.Repeat("y", 64)
	sealedCurrent, err := cipher.Encrypt(currentSecret)
	require.NoError(t, err)
	sealedStaged, err := cipher.Encrypt(stagedSecret)
	require.NoError(t, err)

	head := &stubSchemaReader{version: 101, head: 101}

	t.Run("status prints pending details without secrets", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(&record.Client{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier, ClientSecretEncrypted: sealedCurrent}, nil).Once()
		now := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(&record.AdminConsoleSecretRotation{
				ID:                     1,
				ClientID:               1,
				StagedSecretEncrypted:  sealedStaged,
				StartedAt:              now,
				StagedLastUsedAt:       sql.NullTime{Time: now.Add(time.Minute), Valid: true},
				StagedSignInVerifiedAt: sql.NullTime{Time: now.Add(2 * time.Minute), Valid: true},
			}, nil).Once()

		var stdout, stderr bytes.Buffer
		code := runRotateAdminConsoleSecret(context.Background(),
			rotateAdminConsoleSecretInvocation{action: rotateActionStatus}, db, head, aud, cipher, &stdout, &stderr)
		assert.Equal(t, migrateExitOK, code)
		assert.Empty(t, stderr.String())
		assert.Contains(t, stdout.String(), "pending")
		assert.Contains(t, stdout.String(), "ready to complete: yes")
		assert.NotContains(t, stdout.String(), currentSecret)
		assert.NotContains(t, stdout.String(), stagedSecret)
	})

	// Each action runs the operation it names: prepare stages a rotation, complete refuses one no
	// fresh sign-in has verified, and cancel discards an unused one, each without touching the client.
	expectRotationTx := func(db *datamocks.Database, tx *sql.Tx, rotation *record.AdminConsoleSecretRotation) {
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(&record.Client{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).
			Return(&record.Client{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier, ClientSecretEncrypted: sealedCurrent}, nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rotation, nil).Once()
	}
	unused := func() *record.AdminConsoleSecretRotation {
		return &record.AdminConsoleSecretRotation{
			ID:                    1,
			ClientID:              1,
			StagedSecretEncrypted: sealedStaged,
			StartedAt:             time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC),
		}
	}

	t.Run("prepare stages the replacement secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		expectRotationTx(db, tx, nil)
		db.On("CreateAdminConsoleSecretRotation", mock.Anything, tx, mock.MatchedBy(func(r *record.AdminConsoleSecretRotation) bool {
			return r.ClientID == 1
		})).Return(nil).Once()
		aud.On("Log", mock.Anything, audit.EventPreparedAdminConsoleClientSecretRotation, mock.Anything).Return().Once()

		var stdout, stderr bytes.Buffer
		code := runRotateAdminConsoleSecret(context.Background(),
			rotateAdminConsoleSecretInvocation{action: rotateActionPrepare, replacementSecret: stagedSecret}, db, head, aud, cipher, &stdout, &stderr)
		assert.Equal(t, migrateExitOK, code, stderr.String())
		assert.Contains(t, stdout.String(), "staged replacement client secret")
		assert.NotContains(t, stdout.String()+stderr.String(), stagedSecret)
		assert.NotContains(t, stdout.String()+stderr.String(), currentSecret)
	})

	t.Run("complete with no fresh sign-in is refused and keeps the current secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		expectRotationTx(db, &sql.Tx{}, unused())

		var stdout, stderr bytes.Buffer
		code := runRotateAdminConsoleSecret(context.Background(),
			rotateAdminConsoleSecretInvocation{action: rotateActionComplete}, db, head, aud, cipher, &stdout, &stderr)
		assert.Equal(t, migrateExitError, code)
		assert.Contains(t, stderr.String(), "no fresh admin sign-in")
		db.AssertNotCalled(t, "UpdateClient", mock.Anything, mock.Anything, mock.Anything)
		aud.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("cancel discards an unused rotation and keeps the current secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		expectRotationTx(db, tx, unused())
		db.On("DeleteAdminConsoleSecretRotationByClientID", mock.Anything, tx, int64(1)).Return(nil).Once()
		aud.On("Log", mock.Anything, audit.EventCancelledAdminConsoleClientSecretRotation, mock.Anything).Return().Once()

		var stdout, stderr bytes.Buffer
		code := runRotateAdminConsoleSecret(context.Background(),
			rotateAdminConsoleSecretInvocation{action: rotateActionCancel}, db, head, aud, cipher, &stdout, &stderr)
		assert.Equal(t, migrateExitOK, code, stderr.String())
		assert.Contains(t, stdout.String(), "cancelled")
		db.AssertNotCalled(t, "UpdateClient", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("schema behind head is refused", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		behind := &stubSchemaReader{version: 100, head: 101}
		var stdout, stderr bytes.Buffer
		code := runRotateAdminConsoleSecret(context.Background(),
			rotateAdminConsoleSecretInvocation{action: rotateActionStatus}, db, behind, aud, cipher, &stdout, &stderr)
		assert.Equal(t, migrateExitError, code)
		assert.Contains(t, stderr.String(), "refusing to rotate admin console client secret")
	})
}

type stubSchemaReader struct {
	version int
	head    int
	dirty   bool
	err     error
}

func (s *stubSchemaReader) Version(context.Context) (int, bool, error) {
	return s.version, s.dirty, s.err
}

func (s *stubSchemaReader) Head() int { return s.head }

// TestRotateAdminConsoleSecretCommand_NeverCreatesTheDatabase: on every server engine the opener is
// handed a configuration that does not create the database, whatever the base or a --db-create
// after the action asks, so a mistyped name is refused as missing, as reencrypt refuses it.
func TestRotateAdminConsoleSecretCommand_NeverCreatesTheDatabase(t *testing.T) {
	for _, engine := range []string{"mysql", "postgres", "mssql"} {
		t.Run(engine, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			base := config.DatabaseConfig{Type: engine, Host: "localhost", Port: 5432,
				Name: "goiabada_typo", Create: true}

			var stdout, stderr bytes.Buffer
			inv, ok := readRotateAdminConsoleSecretCommand([]string{"status", "--db-create=true"}, base, "", strings.NewReader(""), &stderr)
			require.True(t, ok, "stderr: %s", stderr.String())

			var opened []config.DatabaseConfig
			open := func(_ context.Context, c *config.DatabaseConfig, _ bool) (datafactory.Migratable, error) {
				opened = append(opened, *c)
				return nil, errors.New(`database "goiabada_typo" does not exist`)
			}
			code := runRotateAdminConsoleSecretCommand(inv, open, recoverDataKey{}, &stdout, &stderr)

			require.Equal(t, migrateExitError, code)
			require.Len(t, opened, 1)
			assert.False(t, opened[0].Create, "rotate-admin-console-secret asked the opener to create the database")
			assert.Contains(t, stderr.String(), `unable to open the database: database "goiabada_typo" does not exist`)
			require.Len(t, logs.Records(), 1, "logs: %s", logs.Text())
			assert.Equal(t, "GOIABADA_DB_CREATE", logs.Records()[0].Attrs["setting"])
		})
	}
}
