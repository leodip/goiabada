package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 000039 carries two of #282's divergences at once, because both need the same SQLite
// table rebuild: codes.code_challenge and code_challenge_method become nullable there
// (divergence 3), and refresh_tokens.user_id and client_id come down to ON DELETE NO
// ACTION on the three engines that still cascade (divergence 5). SQL Server has been at
// the final state on both counts since its own 000007 and 000011, so it gets no file.
//
// predecessor000039 is the version this migration follows ON THIS ENGINE. The histories
// are sparse and the runner refuses a target its source does not carry, so Migrate(38)
// fails outright on sqlite, mysql and postgres rather than migrating to the nearest
// version they do have.
func predecessor000039() int {
	switch dbType() {
	case data.MySQL:
		return 37 // 000037 is MySQL's own, the audit_logs default
	case data.Postgres:
		return 35 // PostgreSQL has none of 000036 to 000038
	case data.MSSQL:
		return 38 // 000038 is SQL Server's own, the nvarchar columns; its head
	default: // sqlite
		return 36 // 000036 is SQLite's own, the refresh_tokens(client_id) index
	}
}

// hasMigration000039 is false on SQL Server alone, which needs no file.
func hasMigration000039() bool { return dbType() != data.MSSQL }

func isSQLite000039() bool { return dbType() == data.SQLite }

// TestMigration000039_ShapeDifferenceIsExactlyIntended is decision 5's whole purpose. The
// SQLite half of this migration hand-writes codes (22 columns, 2 foreign keys, 3 indexes)
// and refresh_tokens (17 columns, 3 foreign keys, 5 indexes) in the up file and again in
// the down, and a dropped column, a lost index or a changed foreign key action would be
// silent: PRAGMA foreign_key_check does not see any of them.
//
// So the assertion is not a list of things someone remembered to check. It builds the
// EXPECTED after-shape by applying only the intended edits to the before-shape, and
// requires the real after-shape to equal it. Anything else that moved fails, including
// something the test author never thought of.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000039_ShapeDifferenceIsExactlyIntended
func TestMigration000039_ShapeDifferenceIsExactlyIntended(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	pred := predecessor000039()
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "migrate to %06d", pred)

	codesBefore := dumpTable(t, h, "codes")
	rtBefore := dumpTable(t, h, "refresh_tokens")

	codesWant := intendedCodes000039(codesBefore)
	rtWant := intendedRefreshTokens000039(rtBefore)

	if !hasMigration000039() {
		// SQL Server: the intended edit set is empty on both tables, so the shape at its
		// head IS the final shape. Asserting that here is what stops "no file needed"
		// being taken on trust.
		require.Equal(t, codesWant, codesBefore, "the intended edit set must be empty on mssql")
		require.Equal(t, rtWant, rtBefore, "the intended edit set must be empty on mssql")
		assertFinalShape000039(t, "at 000038", codesBefore, rtBefore)
		return
	}

	require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "apply 000039")
	assertShape000039(t, h, "after apply", codesWant, rtWant)
	assertFinalShape000039(t, "after apply", dumpTable(t, h, "codes"), dumpTable(t, h, "refresh_tokens"))

	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "roll back to %06d", pred)
	assertShape000039(t, h, "after down", codesBefore, rtBefore)

	require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "re-apply 000039")
	assertShape000039(t, h, "after down/up round trip", codesWant, rtWant)
	assertFinalShape000039(t, "after round trip", dumpTable(t, h, "codes"), dumpTable(t, h, "refresh_tokens"))
}

// intendedCodes000039 is the before-shape with divergence 3's edit applied and nothing
// else: both PKCE columns nullable. On the three engines where they already are, the edit
// changes nothing, which is the correct expectation there rather than a special case.
func intendedCodes000039(before tableShape) tableShape {
	want := copyShape000039(before)
	for i := range want.Columns {
		switch want.Columns[i].Name {
		case "code_challenge", "code_challenge_method":
			want.Columns[i].Nullable = true
		}
	}
	return want
}

// intendedRefreshTokens000039 is the before-shape with divergence 5's edit applied and
// nothing else: user_id and client_id move to NO ACTION. code_id is deliberately left
// alone; its cascade is the one action all four engines already agree on, and a rebuild
// that dropped it would delete a token's row when its code expired for a different
// reason than the one intended.
func intendedRefreshTokens000039(before tableShape) tableShape {
	want := copyShape000039(before)
	for i := range want.ForeignKeys {
		switch want.ForeignKeys[i].Column {
		case "user_id", "client_id":
			want.ForeignKeys[i].OnDelete = "NO ACTION"
		}
	}
	return want
}

// copyShape000039 deep-copies a tableShape so the intended-edit helpers cannot mutate the
// before-shape they are handed. Without this the down leg would compare the after-shape
// against itself and pass whatever the down did.
func copyShape000039(s tableShape) tableShape {
	out := tableShape{
		Columns:     append([]columnShape(nil), s.Columns...),
		Indexes:     append([]indexShape(nil), s.Indexes...),
		ForeignKeys: append([]foreignKeyShape(nil), s.ForeignKeys...),
	}
	for i := range out.Indexes {
		out.Indexes[i].Columns = append([]string(nil), s.Indexes[i].Columns...)
	}
	return out
}

func assertShape000039(t *testing.T, h *isolatedDB, phase string, codesWant, rtWant tableShape) {
	t.Helper()
	assert.Equalf(t, codesWant, dumpTable(t, h, "codes"),
		"[%s] codes must differ from the previous version by exactly the intended edit on %s", phase, dbType())
	assert.Equalf(t, rtWant, dumpTable(t, h, "refresh_tokens"),
		"[%s] refresh_tokens must differ from the previous version by exactly the intended edit on %s", phase, dbType())
}

// assertFinalShape000039 states goals 3 and 6 in absolute terms rather than as a
// difference, on all four engines. It is what gives the empty edit set on SQL Server a
// meaning: that engine is already here, and the other three arrive.
func assertFinalShape000039(t *testing.T, phase string, codes, rt tableShape) {
	t.Helper()

	assert.Truef(t, codes.column(t, "code_challenge").Nullable,
		"[%s] codes.code_challenge must be nullable on %s (goal 3)", phase, dbType())
	assert.Truef(t, codes.column(t, "code_challenge_method").Nullable,
		"[%s] codes.code_challenge_method must be nullable on %s (goal 3)", phase, dbType())

	assert.Equalf(t, "NO ACTION", rt.foreignKey(t, "user_id").OnDelete,
		"[%s] refresh_tokens.user_id must be NO ACTION on %s (goal 6)", phase, dbType())
	assert.Equalf(t, "NO ACTION", rt.foreignKey(t, "client_id").OnDelete,
		"[%s] refresh_tokens.client_id must be NO ACTION on %s (goal 6)", phase, dbType())
	assert.Equalf(t, "CASCADE", rt.foreignKey(t, "code_id").OnDelete,
		"[%s] refresh_tokens.code_id keeps its cascade on %s: it is the action all four engines already agree on",
		phase, dbType())

	// The index 000036 added, checked here as well as in its own test, because the
	// SQLite rebuild recreates all five by hand and dropping this one from that list
	// would undo the previous migration in the same change without failing anything else.
	clientIdx := rt.index("idx_refresh_tokens_client_id")
	require.Truef(t, clientIdx.Exists,
		"[%s] idx_refresh_tokens_client_id must survive the rebuild on %s", phase, dbType())
	assert.Equalf(t, []string{"client_id"}, clientIdx.Columns,
		"[%s] idx_refresh_tokens_client_id must still cover exactly client_id", phase)
}

// TestMigration000039_RowValuesSurviveTheRebuild covers what a shape dump cannot see. The
// SQLite rebuild copies both tables through hand-written INSERT ... SELECT column lists,
// and two columns of the same type swapped between them produces an identical shape and
// corrupted data. Variant E of the probe proved the ROWS survive; this proves their
// COLUMNS do.
//
// Whole-struct equality against a baseline read back at the predecessor, rather than
// field-by-field, so a column added to either model later is covered without anyone
// remembering to extend this.
//
//	--run TestMigration000039_RowValuesSurviveTheRebuild
func TestMigration000039_RowValuesSurviveTheRebuild(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	pred := predecessor000039()
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "migrate to %06d", pred)

	client := seedClient000039(t, h)
	user := seedUser000039(t, h)
	code := seedCode000039(t, h, client, user, sql.NullString{String: "challenge-value", Valid: true})

	// The two shapes a refresh token comes in, which are also the two variant E used: one
	// issued through the authorization code flow, carrying a CodeID and no user or client,
	// and one ROPC-shaped, carrying a UserID and ClientID and no code.
	authCodeToken := seedRefreshToken000039(t, h, record.RefreshToken{
		CodeID: sql.NullInt64{Int64: code.ID, Valid: true},
	})
	ropcToken := seedRefreshToken000039(t, h, record.RefreshToken{
		UserID:   sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID: sql.NullInt64{Int64: client.ID, Valid: true},
	})

	baselineCode := readCode000039(t, h, code.ID)
	baselineAuth := readRefreshToken000039(t, h, authCodeToken.ID)
	baselineRopc := readRefreshToken000039(t, h, ropcToken.ID)

	assertRows000039 := func(phase string) {
		t.Helper()
		assert.Equalf(t, baselineCode, readCode000039(t, h, code.ID),
			"[%s] every codes column must still hold its own value on %s", phase, dbType())
		assert.Equalf(t, baselineAuth, readRefreshToken000039(t, h, authCodeToken.ID),
			"[%s] every refresh_tokens column must still hold its own value (auth code shape) on %s", phase, dbType())
		assert.Equalf(t, baselineRopc, readRefreshToken000039(t, h, ropcToken.ID),
			"[%s] every refresh_tokens column must still hold its own value (ROPC shape) on %s", phase, dbType())
	}

	if !hasMigration000039() {
		// SQL Server rebuilds nothing, so there is no round trip to run. The baseline
		// read above is still worth keeping: it is the same seeding path the other three
		// engines use, so a model or driver problem shows up on all four.
		assertRows000039("at 000038, no migration to apply")
		return
	}

	require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "apply 000039")
	assertRows000039("after apply")

	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "roll back to %06d", pred)
	assertRows000039("after down")

	require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "re-apply 000039")
	assertRows000039("after down/up round trip")
}

// TestMigration000039_ChallengelessCodeIsStorable is the probe's failing insert turned
// into a test, at seam 3. It is goal 3 stated at the boundary a caller actually crosses:
// CodeIssuer.IssueAuthCode leaves both NullStrings at Valid:false when the authorization
// request carried no challenge, and on SQLite that insert has been failing with a 500 at
// /auth/issue for every confidential client configured for PKCE-optional.
//
//	--run TestMigration000039_ChallengelessCodeIsStorable
func TestMigration000039_ChallengelessCodeIsStorable(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	pred := predecessor000039()
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "migrate to %06d", pred)

	client := seedClient000039(t, h)
	user := seedUser000039(t, h)

	err := createChallengelessCode000039(t, h, client, user, nil)
	if isSQLite000039() {
		require.ErrorContainsf(t, err, "NOT NULL constraint failed: codes.code_challenge",
			"at %06d SQLite still holds codes.code_challenge NOT NULL: the refusal must name the column, and only that failure is the defect", pred)
	} else {
		require.NoErrorf(t, err, "the other three engines have accepted a NULL challenge since their own 000007 (%s)", dbType())
	}

	if !hasMigration000039() {
		return // SQL Server is already at the final state, asserted above
	}

	require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "apply 000039")

	var applied record.Code
	require.NoErrorf(t, createChallengelessCode000039(t, h, client, user, &applied),
		"a challenge-less code must be storable on %s after 000039 (goal 3)", dbType())
	stored := readCode000039(t, h, applied.ID)
	assert.False(t, stored.CodeChallenge.Valid, "the stored challenge must be NULL, not an empty string")
	assert.False(t, stored.CodeChallengeMethod.Valid, "the stored method must be NULL, not an empty string")

	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "roll back to %06d", pred)

	if isSQLite000039() {
		// The down's UPDATE, doing its job: the row written while 000039 was applied
		// survives the rollback as '' rather than blocking it. Lossless for every reader,
		// since all three tests in ValidateTokenRequest's downgrade mitigation treat ''
		// and NULL alike.
		afterDown := readCode000039(t, h, applied.ID)
		assert.True(t, afterDown.CodeChallenge.Valid, "the down converts NULL to '' rather than losing the row")
		assert.Empty(t, afterDown.CodeChallenge.String, "the down writes an empty string")
		assert.True(t, afterDown.CodeChallengeMethod.Valid, "the down converts the method column too")
		assert.Empty(t, afterDown.CodeChallengeMethod.String, "the down writes an empty string")

		require.ErrorContainsf(t, createChallengelessCode000039(t, h, client, user, nil), "NOT NULL constraint failed: codes.code_challenge",
			"after the down SQLite must refuse a NULL challenge again: the constraint is back, and the refusal must name the column it refused")
	} else {
		require.NoError(t, createChallengelessCode000039(t, h, client, user, nil),
			"the down does not touch nullability on %s, which was never the divergence there", dbType())
	}

	require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "re-apply 000039")
	require.NoErrorf(t, createChallengelessCode000039(t, h, client, user, nil),
		"a challenge-less code must be storable again after the round trip on %s", dbType())
}

// TestMigration000039_RopcTokenBlocksUserDelete is NO ACTION in effect rather than in the
// catalog, at seam 4. A shape dump reads what the catalog says; this reads what the engine
// does, which is the assertion the whole change is actually making.
//
// It also states the property that makes levelling down unobservable: DeleteUser clears
// the user's refresh tokens first, so the Go path still succeeds where a raw DELETE is
// now refused. That is why SQL Server has run this way since 000011 with nobody noticing.
//
//	--run TestMigration000039_RopcTokenBlocksUserDelete
func TestMigration000039_RopcTokenBlocksUserDelete(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	pred := predecessor000039()
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), pred), "migrate to %06d", pred)

	client := seedClient000039(t, h)

	if hasMigration000039() {
		// At the predecessor the cascade is still in force on these three, so a raw
		// DELETE takes the token with it. Asserting the OLD behaviour is what makes the
		// assertion after the apply mean the migration did something.
		doomed := seedUser000039(t, h)
		token := seedRefreshToken000039(t, h, record.RefreshToken{
			UserID:   sql.NullInt64{Int64: doomed.ID, Valid: true},
			ClientID: sql.NullInt64{Int64: client.ID, Valid: true},
		})
		_, err := h.SQL.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %d", doomed.ID))
		require.NoErrorf(t, err, "at %06d the cascade lets a raw user delete through on %s", pred, dbType())
		assert.Zerof(t, countRefreshTokens000039(t, h, token.ID),
			"at %06d the cascade removes the token with its user on %s", pred, dbType())

		require.NoError(t, h.Migrator.Migrate(context.Background(), 39), "apply 000039")
	}

	user := seedUser000039(t, h)
	token := seedRefreshToken000039(t, h, record.RefreshToken{
		UserID:   sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID: sql.NullInt64{Int64: client.ID, Valid: true},
	})

	_, err := h.SQL.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %d", user.ID))
	require.Errorf(t, err,
		"a raw user delete must be REFUSED on %s once refresh_tokens.user_id is NO ACTION (goal 6)", dbType())
	assert.Equalf(t, 1, countRefreshTokens000039(t, h, token.ID),
		"the refused delete must leave the token in place on %s", dbType())

	// The Go layer is exercised at the HEAD schema rather than at this migration's, because
	// record.User and its neighbours always name every column the head declares: a column added
	// by any later migration, user_sessions.user_agent at 000045 for one, makes DeleteUser's
	// session sweep select a column an older catalog does not have. Everything asserted above
	// this line is what 000039 changed, and none of it is reversed between here and the head, so
	// the claim below is the same claim with the schema the code actually runs against (#281).
	require.NoError(t, h.Migrator.Up(context.Background()), "migrate to the head before exercising the Go layer")

	// And the invariant that makes all of this unobservable: DeleteUser clears the
	// user's refresh tokens inside the same transaction, so the supported path still
	// works. cascade_delete_test.go asserts the same thing across every dependent table.
	require.NoErrorf(t, h.DB.DeleteUser(context.Background(), nil, user.ID),
		"DeleteUser clears refresh tokens first, so it must still succeed on %s", dbType())
	assert.Zerof(t, countRefreshTokens000039(t, h, token.ID),
		"DeleteUser must have removed the token on %s", dbType())
}

// --- seeding -------------------------------------------------------------------------
//
// Through the repository's own CRUD rather than raw SQL, unlike the older migration tests
// here: the point of the row-value case is that every column arrives where the Go model
// says it should, and hand-written INSERTs per dialect would be asserting the test's own
// column list rather than the migration's.
//
// The client and the user are the exceptions. 000039 rebuilds codes and refresh_tokens, not
// clients, and only the client's id is read here; the record names columns later migrations add
// to clients, administrative_scopes_allowed (000060) among them, so the ORM's insert no longer
// fits the schema before 000039. The user goes through the shared SQL seed for the same reason
// (#510): only its id is read, and users is not what this migration tests.

func seedClient000039(t *testing.T, h *isolatedDB) *record.Client {
	t.Helper()
	identifier := "c-" + fake.UUID()[:8]
	return &record.Client{ID: seedClient(t, h, identifier), ClientIdentifier: identifier}
}

func seedUser000039(t *testing.T, h *isolatedDB) *record.User {
	t.Helper()
	return &record.User{ID: seedUser(t, h, userSeed{Enabled: true})}
}

// seedCode000039 gives every column its own recognisable value, so a copy that crossed two
// of them is visible in the comparison rather than hidden behind two equal defaults.
func seedCode000039(t *testing.T, h *isolatedDB, client *record.Client, user *record.User,
	challenge sql.NullString) *record.Code {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Microsecond)
	code := &record.Code{
		CodeHash:            "hash-" + fake.UUID(),
		ClientID:            client.ID,
		UserID:              user.ID,
		CodeChallenge:       challenge,
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: challenge.Valid},
		Scope:               "openid profile scope-value",
		State:               "state-value",
		Nonce:               "nonce-value",
		RedirectURI:         "https://example.com/redirect-uri-value",
		IPAddress:           "203.0.113.7",
		UserAgent:           "user-agent-value",
		ResponseMode:        "form_post",
		AuthenticatedAt:     now.Add(-3 * time.Minute),
		SessionIdentifier:   "session-identifier-value",
		ACRLevel:            "urn:goiabada:level2_mandatory",
		AuthMethods:         "pwd otp",
		Used:                true,
		Revoked:             true,
		AuthStateGeneration: 7,
	}
	require.NoError(t, insertCode000039(h, code), "seed code")
	return code
}

// codeColumns000039 are the codes columns as 000039 leaves them, and the order insertCode000039
// writes and readCode000039 scans them in. Named here rather than taken from the data layer, whose
// statements follow the head schema: through it this test named dpop_jkt, which 000088 adds,
// against a table that does not have it yet, as refreshTokenColumns000039 records for 000051.
var codeColumns000039 = []string{
	"created_at", "updated_at", "code_hash", "client_id", "code_challenge", "code_challenge_method",
	"scope", "state", "nonce", "redirect_uri", "user_id", "ip_address", "user_agent", "response_mode",
	"authenticated_at", "session_identifier", "acr_level", "auth_methods", "used", "revoked",
	"auth_state_generation",
}

// codeFields000039 are code's fields in codeColumns000039's order, as scan targets.
func codeFields000039(code *record.Code) []any {
	return []any{
		&code.CreatedAt, &code.UpdatedAt, &code.CodeHash, &code.ClientID, &code.CodeChallenge,
		&code.CodeChallengeMethod, &code.Scope, &code.State, &code.Nonce, &code.RedirectURI, &code.UserID,
		&code.IPAddress, &code.UserAgent, &code.ResponseMode, &code.AuthenticatedAt, &code.SessionIdentifier,
		&code.ACRLevel, &code.AuthMethods, &code.Used, &code.Revoked, &code.AuthStateGeneration,
	}
}

// insertCode000039 writes code over codeColumns000039, its timestamps set as CreateCode sets them,
// and reads its id back. It returns the insert's error rather than requiring success, because being
// refused is the assertion on one side of this migration.
func insertCode000039(h *isolatedDB, code *record.Code) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	code.CreatedAt = sql.NullTime{Time: now, Valid: true}
	code.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	values := make([]any, 0, len(codeColumns000039))
	for _, field := range codeFields000039(code) {
		values = append(values, reflect.ValueOf(field).Elem().Interface())
	}
	insert := "INSERT INTO codes (" + strings.Join(codeColumns000039, ", ") + ") VALUES (" + seedBinds(len(values)) + ")"
	if _, err := h.SQL.ExecContext(context.Background(), insert, values...); err != nil {
		return err
	}
	return h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM codes WHERE code_hash = "+seedBindAt(1), code.CodeHash).Scan(&code.ID)
}

// refreshTokenColumns000039 are the refresh_tokens columns as 000039 leaves them, and the order
// seedRefreshToken000039 writes and readRefreshToken000039 scans them in. Named here rather than
// taken from record.RefreshToken, which follows the head schema: through the data layer this test
// named authenticated_at, which 000051 adds, against a table that does not have it yet (#125).
var refreshTokenColumns000039 = []string{
	"created_at", "updated_at", "code_id", "user_id", "client_id", "refresh_token_jti",
	"previous_refresh_token_jti", "first_refresh_token_jti", "session_identifier",
	"refresh_token_type", "scope", "issued_at", "expires_at", "max_lifetime", "revoked",
	"auth_state_generation",
}

// refreshTokenFields000039 are token's fields in refreshTokenColumns000039's order, as scan targets.
func refreshTokenFields000039(token *record.RefreshToken) []any {
	return []any{
		&token.CreatedAt, &token.UpdatedAt, &token.CodeID, &token.UserID, &token.ClientID,
		&token.RefreshTokenJTI, &token.PreviousRefreshTokenJTI, &token.FirstRefreshTokenJTI,
		&token.SessionIdentifier, &token.RefreshTokenType, &token.Scope, &token.IssuedAt,
		&token.ExpiresAt, &token.MaxLifetime, &token.Revoked, &token.AuthStateGeneration,
	}
}

// seedRefreshToken000039 fills every column that is not part of the caller's chosen shape,
// for the same reason seedCode000039 does, over refreshTokenColumns000039. The seed and the read
// bind their values through the engine's placeholders (seedBinds) rather than formatting
// timestamps into literals four ways.
func seedRefreshToken000039(t *testing.T, h *isolatedDB, shape record.RefreshToken) *record.RefreshToken {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Microsecond)
	token := shape
	token.CreatedAt = sql.NullTime{Time: now, Valid: true}
	token.UpdatedAt = sql.NullTime{Time: now, Valid: true}
	token.RefreshTokenJTI = "jti-" + fake.UUID()
	token.PreviousRefreshTokenJTI = "previous-jti-value"
	token.FirstRefreshTokenJTI = "first-jti-value"
	token.SessionIdentifier = "session-identifier-value"
	token.RefreshTokenType = "Offline"
	token.Scope = "openid offline_access"
	token.IssuedAt = sql.NullTime{Time: now.Add(-2 * time.Minute), Valid: true}
	token.ExpiresAt = sql.NullTime{Time: now.Add(time.Hour), Valid: true}
	token.MaxLifetime = sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true}
	token.Revoked = true
	token.AuthStateGeneration = 11

	values := make([]any, 0, len(refreshTokenColumns000039))
	for _, field := range refreshTokenFields000039(&token) {
		values = append(values, reflect.ValueOf(field).Elem().Interface())
	}
	insert := "INSERT INTO refresh_tokens (" + strings.Join(refreshTokenColumns000039, ", ") +
		") VALUES (" + seedBinds(len(values)) + ")"
	_, err := h.SQL.ExecContext(context.Background(), insert, values...)
	require.NoError(t, err, "seed refresh token")

	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM refresh_tokens WHERE refresh_token_jti = "+seedBindAt(1),
		token.RefreshTokenJTI).Scan(&token.ID),
		"read back the seeded refresh token's id")
	return &token
}

// createChallengelessCode000039 builds exactly what CodeIssuer.IssueAuthCode builds when
// the authorization request carried no challenge: both NullStrings at their zero value,
// which is Valid:false. It returns the error rather than requiring success, because being
// refused is the assertion on one side of this migration.
func createChallengelessCode000039(t *testing.T, h *isolatedDB, client *record.Client,
	user *record.User, out *record.Code) error {
	t.Helper()

	code := &record.Code{
		CodeHash:            "hash-" + fake.UUID(),
		ClientID:            client.ID,
		UserID:              user.ID,
		CodeChallenge:       sql.NullString{},
		CodeChallengeMethod: sql.NullString{},
		Scope:               "openid",
		RedirectURI:         "https://example.com/cb",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   fake.UUID(),
		ACRLevel:            "urn:goiabada:level1",
		AuthMethods:         "pwd",
	}
	err := insertCode000039(h, code)
	if err == nil && out != nil {
		*out = *code
	}
	return err
}

func readCode000039(t *testing.T, h *isolatedDB, id int64) *record.Code {
	t.Helper()
	code := &record.Code{ID: id}
	read := "SELECT " + strings.Join(codeColumns000039, ", ") + " FROM codes WHERE id = " + seedBindAt(1)
	require.NoErrorf(t, h.SQL.QueryRowContext(context.Background(), read, id).Scan(codeFields000039(code)...),
		"read code %d back", id)
	return code
}

func readRefreshToken000039(t *testing.T, h *isolatedDB, id int64) *record.RefreshToken {
	t.Helper()
	token := &record.RefreshToken{ID: id}
	read := "SELECT " + strings.Join(refreshTokenColumns000039, ", ") + " FROM refresh_tokens WHERE id = " +
		seedBindAt(1)
	require.NoErrorf(t, h.SQL.QueryRowContext(context.Background(), read, id).Scan(refreshTokenFields000039(token)...),
		"read refresh token %d back", id)
	return token
}

func countRefreshTokens000039(t *testing.T, h *isolatedDB, id int64) int {
	t.Helper()
	var n int
	require.NoError(t,
		h.SQL.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM refresh_tokens WHERE id = %d", id)).Scan(&n),
		"count refresh tokens")
	return n
}
