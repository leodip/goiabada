package datatests

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/require"
)

// The SQL seeds the per-migration tests share (#510). The repository's CRUD writes every column
// the current Go record declares, so it only fits the schema at head: the next migration that adds
// a column to users, groups, resources, permissions, one of the three grant tables, user_consents,
// user_session_clients, web_origins or clients would break every test that seeds one of those
// tables below head, on every engine, for a reason unrelated to the migration under test. #499 hit
// exactly that for clients; seedClient, which it wrote for that, lives here beside the rest.
//
// Each helper names only the columns every version it is used at carries, so a column a later
// migration adds is simply absent from the statement. Identifiers and descriptions the tests write
// are plain ASCII with no quote or backslash, inlined as engine-neutral literals, as in the
// h.SQL.Exec seeds of 000046 and 000055. Free text a fixture controls is bound instead, through
// the engine's own placeholders (seedBinds): users, for 000048's and 000059's OTP ciphertext, which no literal can carry, and
// web_origins, whose fixtures carry a backslash, which MySQL's default sql_mode reads as an escape
// inside a literal. A write that is what its test tests -- 000039's codes, 000046's user_sessions,
// 000055's duplicate refusals -- keeps the ORM, with a comment saying so where it stands.

// userSeed is the users row a migration test needs: the NOT NULL columns every version from the
// oldest seed onwards carries, plus the OTP pair only 000048's and 000059's fixtures hold a value
// for. Empty fields are generated, the username and email derived from the subject, so two seeds
// in one database stay distinct on every unique key.
type userSeed struct {
	Enabled             bool
	Subject             string
	Username            string
	Email               string
	PasswordHash        string
	EmailVerified       bool
	PhoneNumberVerified bool
	OTPEnabled          bool
	// OTPSecretEncrypted is bound as bytes and its column named only when non-nil: no engine
	// shares a literal spelling for a blob, and only the two OTP migrations seed one.
	OTPSecretEncrypted []byte
}

// seedUser writes a users row and reads its id back by its subject. NOT NULL columns every seed
// version carries are named (created_at and updated_at are nullable and left to the engine);
// every other column -- the country pair, the verification codes, the address -- is nullable and
// none of the fixtures below head needs a value in one.
func seedUser(t *testing.T, h *isolatedDB, seed userSeed) int64 {
	t.Helper()

	if seed.Subject == "" {
		seed.Subject = fake.UUID()
	}
	if seed.Username == "" {
		seed.Username = "u-" + seed.Subject[:8]
	}
	// A distinct address rather than NULL: SQL Server's unique indexes treat two NULLs as
	// equal, and a fixture that seeds two users must not lose the second to idx_email there.
	if seed.Email == "" {
		seed.Email = seed.Subject + "@example.com"
	}
	if seed.PasswordHash == "" {
		seed.PasswordHash = "not-a-real-hash"
	}

	cols := []string{"enabled", "subject", "username", "email", "email_verified",
		"phone_number_verified", "password_hash", "otp_enabled",
		// The profile text columns every version carries, as empty strings rather than NULL:
		// GetUserByID scans them into plain Go strings, which cannot hold SQL NULL, and the
		// ORM's insert used to leave exactly these non-NULL for the same reason.
		"given_name", "middle_name", "family_name", "nickname", "website", "gender", "locale",
		"zone_info_country_name", "zone_info", "phone_number", "address_line1", "address_line2",
		"address_locality", "address_region", "address_postal_code", "address_country",
		"phone_number_country_uniqueid", "phone_number_country_callingcode"}
	emptyStrings := make([]any, 18)
	for i := range emptyStrings {
		emptyStrings[i] = ""
	}
	values := append([]any{seed.Enabled, seed.Subject, seed.Username, seed.Email, seed.EmailVerified,
		seed.PhoneNumberVerified, seed.PasswordHash, seed.OTPEnabled}, emptyStrings...)
	if seed.OTPSecretEncrypted != nil {
		cols = append(cols, "otp_secret_encrypted")
		values = append(values, seed.OTPSecretEncrypted)
	}

	insert := "INSERT INTO users (" + strings.Join(cols, ", ") + ") VALUES (" + seedBinds(len(values)) + ")"
	_, err := h.SQL.ExecContext(context.Background(), insert, values...)
	require.NoError(t, err, "seed user %s", seed.Username)

	var id int64
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM users WHERE subject = "+seedBindAt(1), seed.Subject).Scan(&id),
		"read back the seeded user id")
	return id
}

// seedBindAt is the configured engine's placeholder for the i-th value a statement binds, counting
// from 1: ? on SQLite and MySQL, $i on PostgreSQL, @pi on SQL Server. seedRefreshToken000039
// binds its literal-hostile values with it too.
func seedBindAt(i int) string {
	switch dbType() {
	case data.Postgres:
		return "$" + strconv.Itoa(i)
	case data.MSSQL:
		return "@p" + strconv.Itoa(i)
	default:
		return "?"
	}
}

// seedBinds is the placeholders for a statement's first n values, comma-separated.
func seedBinds(n int) string {
	binds := make([]string, n)
	for i := range binds {
		binds[i] = seedBindAt(i + 1)
	}
	return strings.Join(binds, ", ")
}

// seedGroup writes a groups row with both include switches off, which is what the ORM wrote for
// the zero record every migration test seeds, and reads its id back by its identifier.
func seedGroup(t *testing.T, h *isolatedDB, identifier, description string) int64 {
	t.Helper()

	falseLit, _ := boolLiterals000031()
	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO %s (group_identifier, description, include_in_id_token, include_in_access_token) VALUES ('%s', '%s', %s, %s)",
		groupsTable(), identifier, description, falseLit, falseLit))
	require.NoError(t, err, "seed group %s", identifier)

	return seedIDByIdentifier(t, h, groupsTable(), "group_identifier", identifier)
}

// groupsTable is the groups table's name quoted per engine, because MySQL 8.0.2 made GROUPS a
// reserved word, so the bare name parses on three engines and fails on the fourth.
func groupsTable() string {
	switch dbType() {
	case data.MySQL:
		return "`groups`"
	case data.MSSQL:
		return "[groups]"
	default: // sqlite, postgres
		return `"groups"`
	}
}

// seedClient inserts a client with client_credentials_enabled off and reads its id back by an
// exact match on its identifier, which 000040 relies on to seed a case-variant pair. Every NOT
// NULL column without a default is named, so the insert does not depend on per-engine defaults
// agreeing.
func seedClient(t *testing.T, h *isolatedDB, identifier string) int64 {
	t.Helper()

	falseLit, trueLit := boolLiterals000031()

	_, err := h.SQL.Exec(fmt.Sprintf(`INSERT INTO clients
		(client_identifier, enabled, consent_required, is_public, authorization_code_enabled,
		 client_credentials_enabled, token_expiration_in_seconds,
		 refresh_token_offline_idle_timeout_in_seconds, refresh_token_offline_max_lifetime_in_seconds,
		 include_open_id_connect_claims_in_access_token, default_acr_level)
		VALUES ('%s', %s, %s, %s, %s, %s, 300, 2592000, 5184000,
		        'default', 'urn:goiabada:level2_optional')`,
		identifier, trueLit, falseLit, falseLit, trueLit, falseLit))
	require.NoErrorf(t, err, "seed the %s client", identifier)

	var id int64
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
		`SELECT id FROM clients WHERE client_identifier = '%s'`, identifier)).Scan(&id),
		"read back the seeded client id")
	return id
}

// seedResource writes a resources row and reads its id back by its identifier.
func seedResource(t *testing.T, h *isolatedDB, identifier, description string) int64 {
	t.Helper()

	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO resources (resource_identifier, description) VALUES ('%s', '%s')", identifier, description))
	require.NoError(t, err, "seed resource %s", identifier)

	return seedIDByIdentifier(t, h, "resources", "resource_identifier", identifier)
}

// seedPermission writes a permissions row and reads its id back by identifier and resource.
// Parameters are bound so free-text fixtures (such as non-ASCII or collation-ignorable edits) are
// preserved verbatim across every engine.
func seedPermission(t *testing.T, h *isolatedDB, resourceID int64, identifier, description string) int64 {
	t.Helper()

	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO permissions (permission_identifier, description, resource_id) VALUES ("+seedBinds(3)+")",
		identifier, description, resourceID)
	require.NoError(t, err, "seed the %s permission", identifier)

	var id int64
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM permissions WHERE permission_identifier = "+seedBindAt(1)+" AND resource_id = "+seedBindAt(2),
		identifier, resourceID).Scan(&id),
		"read back the seeded %s permission id", identifier)
	return id
}

// seedUserPermission, seedGroupPermission and seedClientPermission write one grant row each. No id
// back: no fixture reads a grant by it, and the tables carry no identifier to look one up by.
func seedUserPermission(t *testing.T, h *isolatedDB, userID, permissionID int64) {
	t.Helper()
	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO users_permissions (user_id, permission_id) VALUES (%d, %d)", userID, permissionID))
	require.NoError(t, err, "seed the user permission grant")
}

func seedGroupPermission(t *testing.T, h *isolatedDB, groupID, permissionID int64) {
	t.Helper()
	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO groups_permissions (group_id, permission_id) VALUES (%d, %d)", groupID, permissionID))
	require.NoError(t, err, "seed the group permission grant")
}

func seedClientPermission(t *testing.T, h *isolatedDB, clientID, permissionID int64) {
	t.Helper()
	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO clients_permissions (client_id, permission_id) VALUES (%d, %d)", clientID, permissionID))
	require.NoError(t, err, "seed the client permission grant")
}

// seedUserConsent writes a consent row below 000055, which has no key to refuse a second, and
// answers its id. The id is the MAXIMUM of the pair's rows rather than a lookup, because the
// absence of that key is this migration's subject: the row just written is the newest the pair
// holds, on every engine's auto-increment.
func seedUserConsent(t *testing.T, h *isolatedDB, userID, clientID int64, scope string) int64 {
	t.Helper()

	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO user_consents (user_id, client_id, scope, granted_at) VALUES (%d, %d, '%s', CURRENT_TIMESTAMP)",
		userID, clientID, scope))
	require.NoError(t, err, "seed a consent while no key refuses a second")

	return seedMaxID(t, h, "user_consents", fmt.Sprintf("user_id = %d AND client_id = %d", userID, clientID))
}

// seedUserSessionClient writes an association below 000055 and answers its id, for the same
// reason seedUserConsent reads a MAXIMUM back: started and last_accessed are NOT NULL but nothing
// asserts their values, so CURRENT_TIMESTAMP serves on every engine.
func seedUserSessionClient(t *testing.T, h *isolatedDB, sessionID, clientID int64) int64 {
	t.Helper()

	_, err := h.SQL.Exec(fmt.Sprintf(
		"INSERT INTO user_session_clients (user_session_id, client_id, started, last_accessed) VALUES (%d, %d, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
		sessionID, clientID))
	require.NoError(t, err, "seed an association while no key refuses a second")

	return seedMaxID(t, h, "user_session_clients", fmt.Sprintf("user_session_id = %d AND client_id = %d", sessionID, clientID))
}

// seedWebOrigin writes the origin verbatim and answers its id. Both statements bind the origin
// rather than inline it, because 000034's fixtures carry a backslash, which MySQL's default
// sql_mode reads as an escape inside a literal: inlined, MySQL stored a different origin than the
// fixture names. Bound, the row holds what the data layer's own write would -- the validation
// 000034 exists to backfill has only ever lived in the API handler.
func seedWebOrigin(t *testing.T, h *isolatedDB, clientID int64, origin string) int64 {
	t.Helper()

	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO web_origins (origin, client_id) VALUES ("+seedBinds(2)+")", origin, clientID)
	require.NoError(t, err, "seed web origin %s", origin)

	var id int64
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM web_origins WHERE origin = "+seedBindAt(1)+" AND client_id = "+seedBindAt(2),
		origin, clientID).Scan(&id),
		"read back the seeded web origin id")
	return id
}

// seedSettings writes a settings row naming only the columns every version from 000003 onwards
// carries and answers its id. Every column scanned into a non-nullable Go field by GetSettingsByID
// is populated so a test that later migrates to head can read the row back through the data layer.
func seedSettings(t *testing.T, h *isolatedDB) int64 {
	t.Helper()

	cols := []string{
		"app_name", "issuer", "ui_theme", "password_policy",
		"self_registration_enabled", "self_registration_requires_email_verification",
		"token_expiration_in_seconds",
		"refresh_token_offline_idle_timeout_in_seconds", "refresh_token_offline_max_lifetime_in_seconds",
		"user_session_idle_timeout_in_seconds", "user_session_max_lifetime_in_seconds",
		"include_open_id_connect_claims_in_access_token", "aes_encryption_key",
		"smtp_host", "smtp_port", "smtp_username", "smtp_password_encrypted",
		"smtp_from_name", "smtp_from_email", "smtp_encryption", "smtp_enabled",
	}
	values := []any{
		"Migration test", "https://migration.test", "", 0,
		false, false,
		300,
		86400, 604800,
		7200, 86400,
		false, []byte("testaes"),
		"", 0, "", []byte{},
		"", "", "", false,
	}
	insert := "INSERT INTO settings (" + strings.Join(cols, ", ") + ") VALUES (" + seedBinds(len(values)) + ")"
	_, err := h.SQL.ExecContext(context.Background(), insert, values...)
	require.NoError(t, err, "seed settings row")

	return seedMaxID(t, h, "settings", "1 = 1")
}

// seedIDByIdentifier reads the one row a fresh identifier has back.
func seedIDByIdentifier(t *testing.T, h *isolatedDB, table, column, identifier string) int64 {
	t.Helper()

	var id int64
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
		"SELECT id FROM %s WHERE %s = '%s'", table, column, identifier)).Scan(&id),
		"read back the seeded %s id", identifier)
	return id
}

// seedMaxID reads the newest row a predicate matches, which a seed that just inserted it is.
func seedMaxID(t *testing.T, h *isolatedDB, table, predicate string) int64 {
	t.Helper()

	var id int64
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
		"SELECT MAX(id) FROM %s WHERE %s", table, predicate)).Scan(&id),
		"read back the seeded %s id", table)
	return id
}

// assertUniqueRefusal holds a raw SQL refusal to its cause: the unique key the engine reports, in
// the engine's own spelling -- SQLite a column list, the other three the key's name -- so an
// insert refused for a different reason fails here rather than passing (#510). The two callers
// write duplicates of rows their fixture already holds, on indexes their migration created.
func assertUniqueRefusal(t *testing.T, err error, sqliteColumns, keyName string, msg string) {
	t.Helper()

	require.Error(t, err, msg)
	reported := keyName
	if dbType() == data.SQLite {
		reported = "UNIQUE constraint failed: " + sqliteColumns
	}
	require.ErrorContainsf(t, err, reported, "%s: the refusal must be the unique key, not another fault", msg)
}
