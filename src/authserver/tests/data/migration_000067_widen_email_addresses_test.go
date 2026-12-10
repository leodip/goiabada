package datatests

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// column000067 is one of the four columns 000067 widens.
type column000067 struct{ Table, Column string }

func (c column000067) String() string { return c.Table + "." + c.Column }

// columns000067 are the four columns 000067 widens, in the order its up file alters them.
var columns000067 = []column000067{
	{"users", "email"},
	{"pre_registrations", "email"},
	{"settings", "smtp_from_email"},
	{"settings", "smtp_username"},
}

// tables000067 are the three tables 000067 alters, in the order its files alter them.
var tables000067 = []string{"users", "pre_registrations", "settings"}

// skipWithout000067 skips on SQLite, which stores all four columns as TEXT and has no 000067.
func skipWithout000067(t *testing.T) {
	t.Helper()
	if dbType() == data.SQLite {
		t.Skip("sqlite stores these columns as TEXT and has no 000067")
	}
}

// emailOfLength254 is an address of exactly 254 characters, the longest RFC 5321 section
// 4.5.3.1.3 lets a path carry (#632): a 64-character local part, the most section 4.5.3.1.1
// allows, and a 189-character domain of labels no longer than 63. The local part is drawn, so two
// calls give two addresses and the unique index on users.email admits both.
func emailOfLength254() string {
	local := strings.ToLower(fake.LetterN(64))
	domain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 57) + ".com"
	return local + "@" + domain
}

// dumpTables000067 reads the three tables 000067 alters.
func dumpTables000067(t *testing.T, h *isolatedDB) map[string]tableShape {
	t.Helper()
	shapes := map[string]tableShape{}
	for _, table := range tables000067 {
		shapes[table] = dumpTable(t, h, table)
	}
	return shapes
}

// widened000067 is what the tables must read once 000067 has run: the shapes before it with the
// four columns' types replaced and nothing else touched.
func widened000067(t *testing.T, before map[string]tableShape) map[string]tableShape {
	t.Helper()
	want := map[string]tableShape{}
	for table, shape := range before {
		shape.Columns = slices.Clone(shape.Columns)
		for i := range shape.Columns {
			if slices.Contains(columns000067, column000067{table, shape.Columns[i].Name}) {
				shape.Columns[i].Type = varchar000052(t, 254)
			}
		}
		want[table] = shape
	}
	return want
}

// TestEmailAddressColumns_StoreTheLongestAddress holds each of the four columns an email address is
// stored in to taking the longest address SMTP can carry, 254 characters (#632), on every engine:
// on the three that size the columns because 000067 widened them, and on SQLite because TEXT has
// no width. Through the data layer's own writes and reads, on the shared database, since the
// column a value lands in is what is under test and not any one migration.
func TestEmailAddressColumns_StoreTheLongestAddress(t *testing.T) {
	ctx := context.Background()

	userEmail, preRegistrationEmail := emailOfLength254(), emailOfLength254()
	fromEmail, smtpUsername := emailOfLength254(), emailOfLength254()
	for _, address := range []string{userEmail, preRegistrationEmail, fromEmail, smtpUsername} {
		require.Len(t, address, 254, "the fixture must be the 254 characters the columns are widened to")
	}

	user := &record.User{Subject: fake.UUID(), Username: fake.Username(), Email: userEmail}
	require.NoError(t, database.CreateUser(ctx, nil, user), "create a user with a 254-character address")
	storedUser, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, userEmail, storedUser.Email, "users.email")

	preRegistration := &record.PreRegistration{
		Email:                     preRegistrationEmail,
		VerificationCodeEncrypted: []byte(fake.UUID()),
		VerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		VerificationCodeHash:      codeHashOf(t, fake.UUID()),
	}
	require.NoError(t, database.CreatePreRegistration(ctx, nil, preRegistration),
		"create a pre-registration with a 254-character address")
	storedPreRegistration, err := database.GetPreRegistrationByID(ctx, nil, preRegistration.ID)
	require.NoError(t, err)
	assert.Equal(t, preRegistrationEmail, storedPreRegistration.Email, "pre_registrations.email")

	settings := settingsRow000067()
	settings.SMTPFromEmail = fromEmail
	settings.SMTPUsername = smtpUsername
	require.NoError(t, database.CreateSettings(ctx, nil, settings),
		"create a settings row with a 254-character sender address and SMTP username")
	storedSettings, err := database.GetSettingsByID(ctx, nil, settings.ID)
	require.NoError(t, err)
	assert.Equal(t, fromEmail, storedSettings.SMTPFromEmail, "settings.smtp_from_email")
	assert.Equal(t, smtpUsername, storedSettings.SMTPUsername, "settings.smtp_username")
}

// settingsRow000067 is a settings row the data layer accepts, its email values short.
func settingsRow000067() *record.Settings {
	return &record.Settings{
		AppName:                                 "Goiabada",
		Issuer:                                  "https://example.com",
		PasswordPolicy:                          record.PasswordPolicyMedium,
		TokenExpirationInSeconds:                3600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 86400,
		RefreshTokenOfflineMaxLifetimeInSeconds: 604800,
		UserSessionIdleTimeoutInSeconds:         1800,
		UserSessionMaxLifetimeInSeconds:         43200,
		MaxUserSessionsPerUser:                  35,
		AESEncryptionKeyLegacy:                  []byte("testaes"),
		SMTPHost:                                "smtp.example.com",
		SMTPPort:                                587,
		SMTPUsername:                            "username",
		SMTPFromName:                            "Goiabada",
		SMTPFromEmail:                           "sender@example.com",
		SMTPEncryption:                          "starttls",
	}
}

// TestMigration000067_WidensTheFourColumnsAndNothingElse holds the migration to its claim (#632):
// users.email, pre_registrations.email, settings.smtp_from_email and settings.smtp_username go from
// 64 to 254 and nothing else about the three tables moves. ALTER COLUMN and MODIFY replace a
// column's whole definition, so a file that forgot to restate the collation pin or the column's
// NULL would widen it and quietly change another thing; comparing whole table shapes, indexes
// included, is what shows the restatement is complete, which the golden files cannot.
//
// It then runs the up file a second time over the widened columns, which is what an operator does
// after clearing a dirty version (MySQL's DDL is not transactional, so a part-applied file is a
// real state).
//
// Skipped on SQLite, which has no 000067.
func TestMigration000067_WidensTheFourColumnsAndNothingElse(t *testing.T) {
	t.Parallel()

	skipWithout000067(t)
	ctx := context.Background()
	h := newIsolatedDB(t)
	require.NoError(t, h.Migrator.Migrate(ctx, 66), "migrate to 66")

	before := dumpTables000067(t, h)
	for _, c := range columns000067 {
		require.Equalf(t, varchar000052(t, 64), before[c.Table].column(t, c.Column).Type,
			"%s is 64 wide at 000066, so the comparison below observes a widening", c)
	}

	require.NoError(t, h.Migrator.Migrate(ctx, 67), "migrate to 67")
	widened := dumpTables000067(t, h)
	want := widened000067(t, before)
	for _, table := range tables000067 {
		assert.Equalf(t, want[table], widened[table],
			"%s must differ from its 000066 shape in the widths of the columns 000067 widens and nowhere else, "+
				"the collation, nullability, defaults, indexes and foreign keys included", table)
	}

	// Running the file again over columns already 254 wide completes without change.
	require.NoError(t, h.Migrator.Force(ctx, 66), "clear the version, as an operator does after a dirty run")
	require.NoError(t, h.Migrator.Migrate(ctx, 67), "the up file must run again over the widened columns")
	for _, table := range tables000067 {
		assert.Equalf(t, widened[table], dumpTable(t, h, table), "a second run of the up file must change nothing in %s", table)
	}
}

// TestMigration000067_UpRollsBackALateFailure holds SQL Server's 000067 to being atomic, for the
// reason 000049's case gives: the runner hands the file to one Exec and opens no transaction, so
// each ALTER COLUMN would autocommit on its own, and a failure on the last would leave the first
// three widened and the version dirty. The file opens its own transaction under SET XACT_ABORT ON.
//
// The other engines skip: MySQL has no transactional DDL, and its file says so and is idempotent
// instead, which the first case shows, and PostgreSQL runs a file in one statement batch.
//
// On its own isolated database, as 000049's is, because its first attempt ends dirty.
func TestMigration000067_UpRollsBackALateFailure(t *testing.T) {
	t.Parallel()

	if dbType() != data.MSSQL {
		t.Skipf("%s has no transactional 000067 up file to roll back", dbType())
	}
	ctx := context.Background()
	h := newIsolatedDB(t)
	require.NoError(t, h.Migrator.Migrate(ctx, 66), "migrate to 66")

	// The failure, injected as a dependency the migration knows nothing about: a schema-bound view
	// over settings.smtp_username, which SQL Server refuses to ALTER a column under (Msg 4922). On
	// the LAST column the file alters, deliberately, so the refusal lands after users.email,
	// pre_registrations.email and settings.smtp_from_email have all been widened. A failure on the
	// first statement would pass against an unwrapped file too.
	const unmanagedView = "v_operators_own_000067"
	mustExec(t, h.SQL, "CREATE VIEW ["+unmanagedView+"] WITH SCHEMABINDING AS SELECT [smtp_username] FROM [dbo].[settings]")

	before := dumpTables000067(t, h)

	err := h.Migrator.Migrate(ctx, 67)
	require.Error(t, err, "an ALTER COLUMN under a schema-bound view must fail")
	// Msg 4922 names the column. Asserted because the failure has to be the one injected here;
	// any other error would prove the rollback of something else.
	assert.Containsf(t, strings.ToLower(err.Error()), "alter column smtp_username",
		"the failure must be the injected one, on the last column the file alters: %v", err)

	for _, table := range tables000067 {
		assert.Equalf(t, before[table], dumpTable(t, h, table),
			"the failed up must leave %s exactly as it found it, including a column it had already widened before the failure", table)
	}

	// And the recovery works: resolve the dependency, clear the dirty version, run it again.
	mustExec(t, h.SQL, "DROP VIEW ["+unmanagedView+"]")
	require.NoError(t, h.Migrator.Force(ctx, 66),
		"clear the dirty version the deliberate failure left, which is the operator's own step")
	require.NoError(t, h.Migrator.Migrate(ctx, 67),
		"the retry must reach 67; if it does not, the first attempt left something it cannot redo")

	want := widened000067(t, before)
	for _, table := range tables000067 {
		assert.Equalf(t, want[table], dumpTable(t, h, table), "%s after the retry", table)
	}
}
