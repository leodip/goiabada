package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000048 sits between. Literals rather than a datafactory constant,
// because unlike 000047 nothing in production code names this number: the drop has no pre-flight
// and no Go-side gate, which is decision 8 of #359 and is the whole of what ships with it.
const (
	beforeDropOTPSecret000048 = 47
	dropOTPSecret000048       = 48
)

// TestMigration000048_DropOTPSecret exercises the migration that removes users.otp_secret, the
// plaintext TOTP seed column (#98, #262), against a REAL engine of the configured dialect (see
// migration_testdb_helper_test.go).
//
// Four engines matter here rather than one. The column's declared type differs on every one of
// them -- TEXT, varchar(64), character varying(64), nvarchar(64) -- so the up statement is written
// four times and the down statement restores four different shapes, including a collation on two
// of them. Nothing but the data tier runs mysql, postgres and mssql at all.
//
// The properties, in order:
//
//  1. The column is gone from the catalog once 000048 has run, and otp_secret_encrypted beside it
//     survives. Read from the engine's own catalog rather than from a query failing, because a
//     failing SELECT is also what a typo in the test looks like.
//
//  2. Rolling back 000048 before walking to head leaves the user's encrypted seed untouched, so
//     the roll back costs an enrolled user nothing. That the down restores users.otp_secret with
//     its original shape and 000048 applies again is held by
//     TestMigrationChain_EveryDownRestoresTheCatalog.
//
//  3. A user row written BEFORE the drop, carrying an encrypted seed, reads back at head through
//     the data layer with otp_secret_encrypted intact and the stored seed still decrypting. That is
//     the claim the release rests on: 1.6.x moved every seed to the encrypted column, so dropping
//     the plaintext one costs a database that has booted 1.6.x nothing.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000048_DropOTPSecret
func TestMigration000048_DropOTPSecret(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	// FORWARD to 000047 from an empty database.
	//
	// The user is seeded through the shared SQL seed rather than the ORM: the record follows the
	// head schema, so the next column any migration adds to users would break the seeding at
	// 000047 for a reason this migration does not own (#510). otp_secret_encrypted is bound as
	// bytes, the one value no engine-neutral literal can carry; record.User carries no
	// OTPSecret field since #98.
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), beforeDropOTPSecret000048),
		"migrate an empty database up to 000047 on %s", dbType())

	_, ok := schemadump.TableShape(dumpTable(t, h, "users")).Column("otp_secret")
	require.Truef(t, ok,
		"users.otp_secret must exist at 000047 on %s, or this migration has nothing to drop and every assertion below is vacuous",
		dbType())

	const seed = "JBSWY3DPEHPK3PXP"
	encrypted, err := dataCipher.Encrypt(seed)
	require.NoError(t, err, "the process cipher is initialized in TestMain")

	user := &record.User{ID: seedUser(t, h, userSeed{
		Enabled:            true,
		Subject:            "00000000-0000-0000-0000-000000048001",
		Username:           "mig48user",
		Email:              "mig48@example.com",
		PasswordHash:       "not-a-real-hash",
		OTPEnabled:         true,
		OTPSecretEncrypted: encrypted,
	})}

	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), dropOTPSecret000048), "apply 000048 on %s", dbType())

	// 1. Gone from the catalog.
	afterDrop := schemadump.TableShape(dumpTable(t, h, "users"))
	_, stillThere := afterDrop.Column("otp_secret")
	assert.Falsef(t, stillThere,
		"users.otp_secret is still in the catalog on %s after 000048: the column the migration names is the one it must drop",
		dbType())

	// And the migration dropped only that column. otp_secret_encrypted shares a prefix with it,
	// which is the plausible way a hand-written four-engine statement takes the wrong one.
	_, encryptedSurvives := afterDrop.Column("otp_secret_encrypted")
	require.Truef(t, encryptedSurvives,
		"users.otp_secret_encrypted is gone on %s: 000048 dropped the column carrying every seed rather than the empty one beside it",
		dbType())

	// 2. Roll back 000048 before walking to head: the encrypted seed is untouched by the down
	// migration. Read in SQL, since the database is at 000047, below head.
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), beforeDropOTPSecret000048), "roll back 000048 on %s", dbType())

	var rolledBack []byte
	require.NoError(t, h.SQL.QueryRowContext(context.Background(), fmt.Sprintf(
		"SELECT otp_secret_encrypted FROM users WHERE id = %d", user.ID)).Scan(&rolledBack),
		"read the encrypted seed back after the roll back")
	stillDecrypts, err := dataCipher.Decrypt(rolledBack)
	require.NoErrorf(t, err, "the encrypted seed is untouched by the roll back on %s", dbType())
	assert.Equal(t, seed, stillDecrypts,
		"a down migration that restores a shape must not disturb the column that actually carries the seed")

	// 3. The row survives with its seed readable through the ORM at head: its SELECT names every
	// column the record declares, so a read below head would fail on the next column any migration
	// adds to users (#510). Up also re-applies 000048 on the way to head.
	require.NoErrorf(t, h.Migrator.Up(context.Background()), "migrate to head on %s", dbType())
	got, err := h.DB.GetUserByID(context.Background(), nil, user.ID)
	require.NoErrorf(t, err, "read users.id=%d back after the drop on %s", user.ID, dbType())
	require.NotNilf(t, got, "users.id=%d is gone; this migration deletes no rows", user.ID)
	assert.Truef(t, got.OTPEnabled, "the drop must not disturb otp_enabled on %s", dbType())

	decrypted, err := dataCipher.Decrypt(got.OTPSecretEncrypted)
	require.NoErrorf(t, err, "the encrypted seed must still decrypt after the drop on %s", dbType())
	assert.Equalf(t, seed, decrypted,
		"the seed has to survive the drop: a user whose authenticator stops working is what dropping the wrong column looks like on %s",
		dbType())
}
