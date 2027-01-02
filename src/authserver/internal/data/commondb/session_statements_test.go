package commondb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The statements of a session's records, held on all four engines to what each asks of the
// engine: user sessions, the clients a session has signed in to, browser sessions and consents
// (#644).
//
// Most of these exist for their condition or for what they leave alone. A promotion writes its one
// generation and no other column; the lowering at an authenticator's removal reaches only the
// user's sessions that claim more than a password or still carry a remembered-browser association,
// in one statement; a browser session is read,
// written and touched only while it is live, and the conditional writes only while it still holds
// what the store read. Both are in the statement's text and nowhere else, so this reads the text
// with each placeholder rendered as the value it binds, one expected statement for all four
// engines, as the users' narrow writes are read. The columns of a read of whole records are left
// to the record mapping test.

const (
	sessionUserID       = 7
	sessionID           = 9
	sessionClientID     = 3
	sessionIdentifier   = "sid-1"
	sessionOwner        = "authserver"
	sessionIDHash       = "hash-1"
	sessionData         = "sealed-new"
	sessionExpectedData = "sealed-old"
	rememberedMgmtID    = "0123456789abcdef0123456789abcdef"
	rememberedDigestHex = "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"
)

var sessionExpiresAt = time.Date(2004, 4, 4, 0, 0, 0, 0, time.UTC)

// browserSessionRow is one live browser session as the engine answers a read of whole records.
func browserSessionRow() *scriptedRows {
	return &scriptedRows{
		cols: []string{"id", "created_at", "updated_at", "owner", "session_id_hash", "data", "last_accessed", "expires_at"},
		values: [][]driver.Value{{int64(1), issuedAt, issuedAt, sessionOwner, sessionIDHash, sessionData,
			issuedAt, sessionExpiresAt}},
	}
}

func sessionStatements() []narrowWrite {
	return []narrowWrite{
		// User sessions.
		{
			name: "GetUserSessionByID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionByID(ctx, nil, sessionID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_sessions WHERE id = 9"},
		},
		{
			name: "GetUserSessionBySessionIdentifier",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_sessions WHERE session_identifier = 'sid-1'"},
		},
		{
			name: "GetUserSessionBySessionIdentifier with an empty identifier",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionBySessionIdentifier(ctx, nil, "")
				return nil, err
			},
		},
		{
			name: "GetUserSessionsByUserID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionsByUserID(ctx, nil, sessionUserID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_sessions WHERE user_id = 7"},
			// SQL Server seeks idx_user_sessions_user_id instead of scanning past other users'
			// uncommitted sign-ins under locking READ COMMITTED (#1071).
			statementsOn: map[data.Dialect][]string{data.MSSQL: {
				"SELECT <columns> FROM user_sessions WITH (FORCESEEK) WHERE user_id = 7",
			}},
		},
		{
			name: "DeleteUserSession",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.DeleteUserSession(ctx, nil, sessionID)
			},
			statements: []string{"DELETE FROM user_sessions WHERE id = 9"},
		},
		{
			name: "AcquireUserSessionRow",
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
					return d.AcquireUserSessionRow(ctx, tx, sessionIdentifier)
				})
			},
			answer:     true,
			statements: []string{"UPDATE user_sessions SET updated_at = <now> WHERE session_identifier = 'sid-1'"},
		},
		{
			name:  "AcquireUserSessionRow when the session is gone",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
					return d.AcquireUserSessionRow(ctx, tx, sessionIdentifier)
				})
			},
			answer:     false,
			statements: []string{"UPDATE user_sessions SET updated_at = <now> WHERE session_identifier = 'sid-1'"},
			// MySQL counts rows changed, so it is asked whether the row is there.
			statementsOn: map[data.Dialect][]string{data.MySQL: {
				"UPDATE user_sessions SET updated_at = <now> WHERE session_identifier = 'sid-1'",
				"SELECT id FROM user_sessions WHERE session_identifier = 'sid-1' FOR UPDATE",
			}},
		},
		{
			name: "PromoteUserSessionGeneration",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.PromoteUserSessionGeneration(ctx, nil, sessionID, 4)
			},
			statements: []string{"UPDATE user_sessions SET auth_state_generation = 4, updated_at = <now> WHERE id = 9"},
		},
		{
			name: "PromoteUserSessionLevel2Generation",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.PromoteUserSessionLevel2Generation(ctx, nil, sessionID, 4)
			},
			statements: []string{"UPDATE user_sessions SET otp_config_generation = 4, updated_at = <now> WHERE id = 9"},
		},
		{
			name:  "PromoteUserSessionLevel2Generation when MySQL reports zero changed rows for an existing session",
			execs: []*scriptedExec{{rowsAffected: 0}},
			rows: []*scriptedRows{{
				cols:   []string{"1"},
				values: [][]driver.Value{{int64(1)}},
			}},
			run: func(ctx context.Context, d *Database) (any, error) {
				err := d.PromoteUserSessionLevel2Generation(ctx, nil, sessionID, 4)
				if d.Dialect == data.MySQL {
					return err == nil, err
				}
				return err != nil, nil
			},
			answer: true,
			statements: []string{
				"UPDATE user_sessions SET otp_config_generation = 4, updated_at = <now> WHERE id = 9",
			},
			statementsOn: map[data.Dialect][]string{data.MySQL: {
				"UPDATE user_sessions SET otp_config_generation = 4, updated_at = <now> WHERE id = 9",
				"SELECT 1 FROM user_sessions WHERE id = 9",
			}},
		},
		{
			name:  "PromoteUserSessionLevel2Generation when the session is absent",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				err := d.PromoteUserSessionLevel2Generation(ctx, nil, sessionID, 4)
				return err != nil, nil
			},
			answer: true,
			statements: []string{
				"UPDATE user_sessions SET otp_config_generation = 4, updated_at = <now> WHERE id = 9",
			},
			statementsOn: map[data.Dialect][]string{data.MySQL: {
				"UPDATE user_sessions SET otp_config_generation = 4, updated_at = <now> WHERE id = 9",
				"SELECT 1 FROM user_sessions WHERE id = 9",
			}},
		},
		{
			name: "LowerUserSessions to optional",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.LowerUserSessions(ctx, nil, sessionUserID, "pwd", record.ACRLevel2Optional)
			},
			statements: []string{
				"UPDATE user_sessions SET auth_methods = 'pwd', " +
					"acr_level = CASE WHEN acr_level IN ('urn:goiabada:level2_mandatory', 'urn:goiabada:level2_mandatory') THEN 'urn:goiabada:level2_optional' ELSE acr_level END, " +
					"auth_time = password_auth_time, remembered_browser_management_id = NULL, updated_at = <now> " +
					"WHERE user_id = 7 AND (auth_methods <> 'pwd' OR acr_level IN ('urn:goiabada:level2_mandatory', 'urn:goiabada:level2_mandatory') OR remembered_browser_management_id IS NOT NULL)",
			},
		},
		{
			name: "LowerUserSessions to level 1",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.LowerUserSessions(ctx, nil, sessionUserID, "pwd", record.ACRLevel1)
			},
			statements: []string{
				"UPDATE user_sessions SET auth_methods = 'pwd', " +
					"acr_level = CASE WHEN acr_level IN ('urn:goiabada:level2_mandatory', 'urn:goiabada:level2_optional') THEN 'urn:goiabada:level1' ELSE acr_level END, " +
					"auth_time = password_auth_time, remembered_browser_management_id = NULL, updated_at = <now> " +
					"WHERE user_id = 7 AND (auth_methods <> 'pwd' OR acr_level IN ('urn:goiabada:level2_mandatory', 'urn:goiabada:level2_optional') OR remembered_browser_management_id IS NOT NULL)",
			},
		},
		{
			name: "SetUserSessionRememberedBrowserManagementID",
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
					return d.SetUserSessionRememberedBrowserManagementID(ctx, tx, sessionID, sessionUserID, rememberedMgmtID)
				})
			},
			answer: true,
			statements: []string{
				"UPDATE user_sessions SET remembered_browser_management_id = '" + rememberedMgmtID + "', updated_at = <now> WHERE id = 9 AND user_id = 7",
			},
		},
		{
			name:  "SetUserSessionRememberedBrowserManagementID when the session is absent or foreign",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
					return d.SetUserSessionRememberedBrowserManagementID(ctx, tx, sessionID, sessionUserID, rememberedMgmtID)
				})
			},
			answer: false,
			statements: []string{
				"UPDATE user_sessions SET remembered_browser_management_id = '" + rememberedMgmtID + "', updated_at = <now> WHERE id = 9 AND user_id = 7",
			},
			statementsOn: map[data.Dialect][]string{data.MySQL: {
				"UPDATE user_sessions SET remembered_browser_management_id = '" + rememberedMgmtID + "', updated_at = <now> WHERE id = 9 AND user_id = 7",
				"SELECT 1 FROM user_sessions WHERE id = 9 AND user_id = 7",
			}},
		},
		{
			name: "ClearUserSessionRememberedBrowserManagementID",
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
					return d.ClearUserSessionRememberedBrowserManagementID(ctx, tx, sessionID, sessionUserID)
				})
			},
			answer: true,
			statements: []string{
				"UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = <now> WHERE id = 9 AND user_id = 7",
			},
		},
		{
			name:  "ClearUserSessionRememberedBrowserManagementID when the session is absent or foreign",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
					return d.ClearUserSessionRememberedBrowserManagementID(ctx, tx, sessionID, sessionUserID)
				})
			},
			answer: false,
			statements: []string{
				"UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = <now> WHERE id = 9 AND user_id = 7",
			},
			statementsOn: map[data.Dialect][]string{data.MySQL: {
				"UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = <now> WHERE id = 9 AND user_id = 7",
				"SELECT 1 FROM user_sessions WHERE id = 9 AND user_id = 7",
			}},
		},

		// Remembered browsers.
		{
			name: "GetRememberedBrowserByID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetRememberedBrowserByID(ctx, nil, sessionID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM remembered_browsers WHERE id = 9"},
		},
		{
			name: "GetRememberedBrowserByManagementID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetRememberedBrowserByManagementID(ctx, nil, rememberedMgmtID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM remembered_browsers WHERE management_id = '" + rememberedMgmtID + "'"},
			statementsOn: map[data.Dialect][]string{data.MSSQL: {
				"SELECT <columns> FROM remembered_browsers WHERE management_id = '" + rememberedMgmtID + "' AND DATALENGTH(management_id) = DATALENGTH('" + rememberedMgmtID + "')",
			}},
		},
		{
			name: "GetRememberedBrowserByManagementID rejects noncanonical ID before querying",
			run: func(ctx context.Context, d *Database) (any, error) {
				got, err := d.GetRememberedBrowserByManagementID(ctx, nil, strings.ToUpper(rememberedMgmtID))
				return got == nil, err
			},
			answer: true,
		},
		{
			name: "GetRememberedBrowserBySecretHash",
			run: func(ctx context.Context, d *Database) (any, error) {
				h, ok := record.ParseRememberedBrowserSecretHash(rememberedDigestHex)
				if !ok {
					panic("invalid rememberedDigestHex")
				}
				_, err := d.GetRememberedBrowserBySecretHash(ctx, nil, h)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM remembered_browsers WHERE secret_hash = '" + rememberedDigestHex + "'"},
			statementsOn: map[data.Dialect][]string{data.MSSQL: {
				"SELECT <columns> FROM remembered_browsers WHERE secret_hash = '" + rememberedDigestHex + "' AND DATALENGTH(secret_hash) = DATALENGTH('" + rememberedDigestHex + "')",
			}},
		},
		{
			name: "GetRememberedBrowserBySecretHashForUpdate",
			run: func(ctx context.Context, d *Database) (any, error) {
				h, ok := record.ParseRememberedBrowserSecretHash(rememberedDigestHex)
				if !ok {
					panic("invalid rememberedDigestHex")
				}
				return inTx(ctx, d, func(tx *sql.Tx) (any, error) {
					_, err := d.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, h)
					return nil, err
				})
			},
			statementsOn: map[data.Dialect][]string{
				data.SQLite: {
					"SELECT <columns> FROM remembered_browsers WHERE secret_hash = '" + rememberedDigestHex + "'",
				},
				data.MySQL: {
					"SELECT <columns> FROM remembered_browsers WHERE secret_hash = '" + rememberedDigestHex + "' FOR UPDATE",
				},
				data.Postgres: {
					"SELECT <columns> FROM remembered_browsers WHERE secret_hash = '" + rememberedDigestHex + "' FOR UPDATE",
				},
				data.MSSQL: {
					"SELECT <columns> FROM remembered_browsers WITH (UPDLOCK, ROWLOCK) WHERE secret_hash = '" + rememberedDigestHex + "' AND DATALENGTH(secret_hash) = DATALENGTH('" + rememberedDigestHex + "')",
				},
			},
		},
		{
			name:  "DeleteAllRememberedBrowsers",
			execs: []*scriptedExec{{rowsAffected: 3}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTx(ctx, d, func(tx *sql.Tx) (any, error) {
					return d.DeleteAllRememberedBrowsers(ctx, tx)
				})
			},
			answer:     int64(3),
			statements: []string{"DELETE FROM remembered_browsers"},
		},
		{
			name:  "CapRememberedBrowserExpiries",
			execs: []*scriptedExec{{rowsAffected: 1}},
			rows: []*scriptedRows{{
				cols: []string{"id", "created_at", "expires_at"},
				values: [][]driver.Value{
					{
						int64(11),
						time.Date(2026, 3, 7, 12, 0, 0, 123_456_000, time.UTC),
						time.Date(2026, 4, 6, 12, 0, 0, 123_456_000, time.UTC),
					},
					{
						int64(12),
						time.Date(2026, 3, 7, 12, 0, 0, 123_456_000, time.UTC),
						time.Date(2026, 3, 12, 12, 0, 0, 123_456_000, time.UTC),
					},
				},
			}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return inTx(ctx, d, func(tx *sql.Tx) (any, error) {
					return d.CapRememberedBrowserExpiries(ctx, tx, 7)
				})
			},
			answer: int64(1),
			statementsOn: map[data.Dialect][]string{
				data.SQLite: {
					"SELECT <columns> FROM remembered_browsers ORDER BY id",
					"UPDATE remembered_browsers SET expires_at = 2026-03-14T12:00:00.123456Z WHERE id = 11",
				},
				data.MySQL: {
					"UPDATE remembered_browsers SET expires_at = DATE_ADD(created_at, INTERVAL 7 DAY) WHERE expires_at > DATE_ADD(created_at, INTERVAL 7 DAY)",
				},
				data.Postgres: {
					"UPDATE remembered_browsers SET expires_at = created_at + (7 * INTERVAL '24 hours') WHERE expires_at > created_at + (7 * INTERVAL '24 hours')",
				},
				data.MSSQL: {
					"UPDATE remembered_browsers SET expires_at = DATEADD(day, 7, created_at) WHERE expires_at > DATEADD(day, 7, created_at)",
				},
			},
		},
		{
			name:  "DeleteExpiredOrInvalidatedRememberedBrowsers",
			execs: []*scriptedExec{{rowsAffected: 2}, {rowsAffected: 0}},
			rows: []*scriptedRows{{
				cols: []string{"id", "expires_at"},
				values: [][]driver.Value{
					{int64(11), time.Date(2026, 6, 15, 12, 30, 0, 123_456_000, time.UTC)},
					{int64(12), time.Date(2026, 6, 15, 12, 30, 0, 123_457_000, time.UTC)},
				},
			}},
			run: func(ctx context.Context, d *Database) (any, error) {
				saoPaulo := time.FixedZone("BRT", -3*60*60)
				now := time.Date(2026, 6, 15, 9, 30, 0, 123_456_789, saoPaulo)
				return d.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, now)
			},
			answer: int64(2),
			statementsOn: map[data.Dialect][]string{
				data.SQLite: {
					"DELETE FROM remembered_browsers WHERE NOT EXISTS (SELECT 1 FROM users WHERE users.id = remembered_browsers.user_id AND users.enabled = true AND users.otp_enabled = true AND users.otp_secret_encrypted IS NOT NULL AND LENGTH(users.otp_secret_encrypted) > 0 AND users.otp_consecutive_failures < 100 AND users.auth_state_generation = remembered_browsers.auth_state_generation AND users.otp_config_generation = remembered_browsers.otp_config_generation)",
					"SELECT <columns> FROM remembered_browsers ORDER BY id",
					"DELETE FROM remembered_browsers WHERE id IN (11)",
				},
				data.MySQL: {
					"DELETE FROM remembered_browsers WHERE expires_at <= 2026-06-15T12:30:00.123456Z OR NOT EXISTS (SELECT 1 FROM users WHERE users.id = remembered_browsers.user_id AND users.enabled = true AND users.otp_enabled = true AND users.otp_secret_encrypted IS NOT NULL AND OCTET_LENGTH(users.otp_secret_encrypted) > 0 AND users.otp_consecutive_failures < 100 AND users.auth_state_generation = remembered_browsers.auth_state_generation AND users.otp_config_generation = remembered_browsers.otp_config_generation)",
				},
				data.Postgres: {
					"DELETE FROM remembered_browsers WHERE expires_at <= 2026-06-15T12:30:00.123456Z OR NOT EXISTS (SELECT 1 FROM users WHERE users.id = remembered_browsers.user_id AND users.enabled = true AND users.otp_enabled = true AND users.otp_secret_encrypted IS NOT NULL AND OCTET_LENGTH(users.otp_secret_encrypted) > 0 AND users.otp_consecutive_failures < 100 AND users.auth_state_generation = remembered_browsers.auth_state_generation AND users.otp_config_generation = remembered_browsers.otp_config_generation)",
				},
				data.MSSQL: {
					"DELETE FROM remembered_browsers WHERE expires_at <= 2026-06-15T12:30:00.123456Z OR NOT EXISTS (SELECT 1 FROM users WHERE users.id = remembered_browsers.user_id AND users.enabled = true AND users.otp_enabled = true AND users.otp_secret_encrypted IS NOT NULL AND DATALENGTH(users.otp_secret_encrypted) > 0 AND users.otp_consecutive_failures < 100 AND users.auth_state_generation = remembered_browsers.auth_state_generation AND users.otp_config_generation = remembered_browsers.otp_config_generation)",
				},
			},
		},

		// The clients a session has signed in to.
		{
			name: "GetUserSessionClientByID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionClientByID(ctx, nil, sessionID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_session_clients WHERE id = 9"},
		},
		{
			name: "GetUserSessionClientsByUserSessionID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionClientsByUserSessionID(ctx, nil, sessionID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_session_clients WHERE user_session_id = 9"},
			// SQL Server seeks idx_user_session_clients_user_session_id_client_id instead of
			// scanning past other users' uncommitted sign-ins under locking READ COMMITTED (#1071).
			statementsOn: map[data.Dialect][]string{data.MSSQL: {
				"SELECT <columns> FROM user_session_clients WITH (FORCESEEK) WHERE user_session_id = 9",
			}},
		},
		{
			name: "GetUserSessionClientsByUserSessionIDs",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionClientsByUserSessionIDs(ctx, nil, []int64{4, 5})
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_session_clients WHERE user_session_id IN (4, 5)"},
			// SQL Server seeks idx_user_session_clients_user_session_id_client_id instead of
			// scanning past other users' uncommitted sign-ins under locking READ COMMITTED (#1071).
			statementsOn: map[data.Dialect][]string{data.MSSQL: {
				"SELECT <columns> FROM user_session_clients WITH (FORCESEEK) WHERE user_session_id IN (4, 5)",
			}},
		},
		{
			name: "GetUserSessionsClientByIDs",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserSessionsClientByIDs(ctx, nil, []int64{4, 5})
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_session_clients WHERE id IN (4, 5)"},
			// Shares selectUserSessionClientsWhere with GetUserSessionClientsByUserSessionIDs, so
			// SQL Server carries the same hint and seeks the primary key (#1071).
			statementsOn: map[data.Dialect][]string{data.MSSQL: {
				"SELECT <columns> FROM user_session_clients WITH (FORCESEEK) WHERE id IN (4, 5)",
			}},
		},
		{
			name: "DeleteUserSessionClient",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.DeleteUserSessionClient(ctx, nil, sessionID)
			},
			statements: []string{"DELETE FROM user_session_clients WHERE id = 9"},
		},

		// Browser sessions.
		{
			name: "GetBrowserSessionByOwnerAndSessionIDHash",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetBrowserSessionByOwnerAndSessionIDHash(ctx, nil, sessionOwner, sessionIDHash, issuedAt)
				return nil, err
			},
			statements: []string{
				"SELECT <columns> FROM browser_sessions " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name: "UpdateBrowserSessionData",
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.UpdateBrowserSessionData(ctx, nil, sessionOwner, sessionIDHash, sessionData, issuedAt, sessionExpiresAt)
			},
			answer: true,
			statements: []string{
				"UPDATE browser_sessions SET data = 'sealed-new', last_accessed = 2001-01-01T00:00:00Z, " +
					"expires_at = 2004-04-04T00:00:00Z, updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name:  "UpdateBrowserSessionData when the session is gone",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.UpdateBrowserSessionData(ctx, nil, sessionOwner, sessionIDHash, sessionData, issuedAt, sessionExpiresAt)
			},
			answer: false,
			statements: []string{
				"UPDATE browser_sessions SET data = 'sealed-new', last_accessed = 2001-01-01T00:00:00Z, " +
					"expires_at = 2004-04-04T00:00:00Z, updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name: "TouchBrowserSession",
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.TouchBrowserSession(ctx, nil, sessionOwner, sessionIDHash, issuedAt, sessionExpiresAt)
			},
			answer: true,
			statements: []string{
				"UPDATE browser_sessions SET last_accessed = 2001-01-01T00:00:00Z, expires_at = 2004-04-04T00:00:00Z, " +
					"updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			// MySQL counts rows changed, so a touch writing what the row already holds reports none,
			// and the session is confirmed by a read under the same predicate.
			name:  "TouchBrowserSession when no row changed and the session is live",
			execs: []*scriptedExec{{rowsAffected: 0}},
			rows:  []*scriptedRows{browserSessionRow()},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.TouchBrowserSession(ctx, nil, sessionOwner, sessionIDHash, issuedAt, sessionExpiresAt)
			},
			answer: true,
			statements: []string{
				"UPDATE browser_sessions SET last_accessed = 2001-01-01T00:00:00Z, expires_at = 2004-04-04T00:00:00Z, " +
					"updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
				"SELECT <columns> FROM browser_sessions " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name:  "TouchBrowserSession when the session is gone",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.TouchBrowserSession(ctx, nil, sessionOwner, sessionIDHash, issuedAt, sessionExpiresAt)
			},
			answer: false,
			statements: []string{
				"UPDATE browser_sessions SET last_accessed = 2001-01-01T00:00:00Z, expires_at = 2004-04-04T00:00:00Z, " +
					"updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
				"SELECT <columns> FROM browser_sessions " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name: "DeleteBrowserSession",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.DeleteBrowserSession(ctx, nil, sessionOwner, sessionIDHash)
			},
			statements: []string{"DELETE FROM browser_sessions WHERE owner = 'authserver' AND session_id_hash = 'hash-1'"},
		},
		{
			name: "UpdateBrowserSessionDataIfUnchanged",
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.UpdateBrowserSessionDataIfUnchanged(ctx, nil, sessionOwner, sessionIDHash,
					sessionExpectedData, sessionData, issuedAt, sessionExpiresAt)
			},
			answer: true,
			statements: []string{
				"UPDATE browser_sessions SET data = 'sealed-new', last_accessed = 2001-01-01T00:00:00Z, " +
					"expires_at = 2004-04-04T00:00:00Z, updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND data = 'sealed-old' " +
					"AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name:  "UpdateBrowserSessionDataIfUnchanged when another write landed",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.UpdateBrowserSessionDataIfUnchanged(ctx, nil, sessionOwner, sessionIDHash,
					sessionExpectedData, sessionData, issuedAt, sessionExpiresAt)
			},
			answer: false,
			statements: []string{
				"UPDATE browser_sessions SET data = 'sealed-new', last_accessed = 2001-01-01T00:00:00Z, " +
					"expires_at = 2004-04-04T00:00:00Z, updated_at = 2001-01-01T00:00:00Z " +
					"WHERE owner = 'authserver' AND session_id_hash = 'hash-1' AND data = 'sealed-old' " +
					"AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name: "DeleteBrowserSessionIfUnchanged",
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.DeleteBrowserSessionIfUnchanged(ctx, nil, sessionOwner, sessionIDHash, sessionExpectedData, issuedAt)
			},
			answer: true,
			statements: []string{
				"DELETE FROM browser_sessions WHERE owner = 'authserver' AND session_id_hash = 'hash-1' " +
					"AND data = 'sealed-old' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name:  "DeleteBrowserSessionIfUnchanged when another write landed",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.DeleteBrowserSessionIfUnchanged(ctx, nil, sessionOwner, sessionIDHash, sessionExpectedData, issuedAt)
			},
			answer: false,
			statements: []string{
				"DELETE FROM browser_sessions WHERE owner = 'authserver' AND session_id_hash = 'hash-1' " +
					"AND data = 'sealed-old' AND expires_at > 2001-01-01T00:00:00Z",
			},
		},
		{
			name: "DeleteExpiredBrowserSessions",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.DeleteExpiredBrowserSessions(ctx, nil, staleBefore)
			},
			statements: []string{"DELETE FROM browser_sessions WHERE expires_at < 2003-03-03T00:00:00Z"},
		},

		// Consents.
		{
			name: "GetUserConsentByID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetUserConsentByID(ctx, nil, sessionID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_consents WHERE id = 9"},
		},
		{
			name: "GetConsentByUserIDAndClientID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetConsentByUserIDAndClientID(ctx, nil, sessionUserID, sessionClientID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_consents WHERE user_id = 7 AND client_id = 3"},
		},
		{
			name: "GetConsentsByUserID",
			run: func(ctx context.Context, d *Database) (any, error) {
				_, err := d.GetConsentsByUserID(ctx, nil, sessionUserID)
				return nil, err
			},
			statements: []string{"SELECT <columns> FROM user_consents WHERE user_id = 7"},
		},
		{
			name:  "DeleteUserConsent",
			execs: []*scriptedExec{{rowsAffected: 1}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.DeleteUserConsent(ctx, nil, sessionID)
			},
			answer:     true,
			statements: []string{"DELETE FROM user_consents WHERE id = 9"},
		},
		{
			// A row another request deleted first: the statement matched nothing, and the answer
			// says so, which is what a consent DELETE's 404 is decided from (#135 decision 2).
			name:  "DeleteUserConsent of a row already gone",
			execs: []*scriptedExec{{rowsAffected: 0}},
			run: func(ctx context.Context, d *Database) (any, error) {
				return d.DeleteUserConsent(ctx, nil, sessionID)
			},
			answer:     false,
			statements: []string{"DELETE FROM user_consents WHERE id = 9"},
		},
		{
			name: "DeleteAllUserConsent",
			run: func(ctx context.Context, d *Database) (any, error) {
				return nil, d.DeleteAllUserConsent(ctx, nil)
			},
			statements: []string{"DELETE FROM user_consents"},
		},
	}
}

// inTxBool runs a write answering a bool inside a transaction, for the writes that refuse to run
// outside one.
func inTxBool(ctx context.Context, d *Database, write func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error)) (any, error) {
	return inTx(ctx, d, func(tx *sql.Tx) (any, error) {
		return write(ctx, d, tx)
	})
}

func TestSessionStatements_SendTheirStatementOnEveryEngine(t *testing.T) {
	assertNarrowWritesOnEveryEngine(t, sessionStatements(), true)
}

// The transaction a sign-in waited for can have written the session's row in the microsecond this one
// stamps it with, and MySQL then counts no row changed. The session is live all the same.
func TestAcquireUserSessionRow_MySQLFindsARowThatAlreadyHoldsTheInstant(t *testing.T) {
	assertNarrowWriteOn(t, narrowWrite{
		execs: []*scriptedExec{{rowsAffected: 0}},
		rows:  []*scriptedRows{{cols: []string{"id"}, values: [][]driver.Value{{int64(9)}}}},
		run: func(ctx context.Context, d *Database) (any, error) {
			return inTxBool(ctx, d, func(ctx context.Context, d *Database, tx *sql.Tx) (bool, error) {
				return d.AcquireUserSessionRow(ctx, tx, "sid-1")
			})
		},
		answer: true,
		statements: []string{
			"UPDATE user_sessions SET updated_at = <now> WHERE session_identifier = 'sid-1'",
			"SELECT id FROM user_sessions WHERE session_identifier = 'sid-1' FOR UPDATE",
		},
	}, data.MySQL, false)
}

// TestSessionStatements_TheEnginesPageAClientsSessions holds the page of a client's sessions to its
// join, its total order and each engine's paging, with the page size and the offset each bound to
// the clause that reads it, and the count beside it to the same join and condition.
func TestSessionStatements_TheEnginesPageAClientsSessions(t *testing.T) {
	const page = "SELECT <columns> FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = 3 ORDER BY user_sessions.last_accessed DESC, user_sessions.id DESC "
	const count = "SELECT count(*) FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = 3"
	run := func(ctx context.Context, d *Database) (any, error) {
		_, _, err := d.GetUserSessionsByClientIDPaginated(ctx, nil, sessionClientID, 3, 10)
		return nil, err
	}

	for _, dialect := range allDialects {
		paging := "LIMIT 10 OFFSET 20"
		if dialect == data.MSSQL {
			paging = "OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY"
		}
		t.Run(string(dialect), func(t *testing.T) {
			assertNarrowWriteOn(t, narrowWrite{run: run, statements: []string{page + paging, count}}, dialect, true)
		})
	}
}

// TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration holds the two session reapers to
// their columns, to keep_signed_in partitioning regular and kept rows, and to cutoffs in the past:
// a session idle past its own timeout, or older than its own lifetime, and no other.
func TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration(t *testing.T) {
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	fixedNow := time.Date(2026, 6, 15, 9, 30, 0, 0, saoPaulo)
	wantRegularCutoff := time.Date(2026, 6, 15, 11, 30, 0, 0, time.UTC)
	wantKeptCutoff := time.Date(2026, 6, 15, 8, 30, 0, 0, time.UTC)

	for _, c := range []struct {
		name string
		run  func(ctx context.Context, d *Database) error
		want string
	}{
		{"DeleteIdleSessions", func(ctx context.Context, d *Database) error {
			return d.DeleteIdleSessions(ctx, nil, time.Hour, 4*time.Hour)
		}, "DELETE FROM user_sessions WHERE (keep_signed_in = false AND last_accessed < 2026-06-15T11:30:00Z) OR (keep_signed_in = true AND last_accessed < 2026-06-15T08:30:00Z)"},
		{"DeleteExpiredSessions", func(ctx context.Context, d *Database) error {
			return d.DeleteExpiredSessions(ctx, nil, time.Hour, 4*time.Hour)
		}, "DELETE FROM user_sessions WHERE (keep_signed_in = false AND started < 2026-06-15T11:30:00Z) OR (keep_signed_in = true AND started < 2026-06-15T08:30:00Z)"},
	} {
		for _, dialect := range allDialects {
			t.Run(c.name+"/"+string(dialect), func(t *testing.T) {
				script := &scriptedDriver{}
				db := scriptedDBFor(t, script, dialect)
				db.now = func() time.Time { return fixedNow }
				require.NoError(t, c.run(context.Background(), db))

				require.Len(t, script.statements, 1)
				require.Len(t, script.execArgs, 1)
				rendered, problems := renderStatement(dialect, script.statements[0], script.execArgs[0], time.Time{})
				assert.Empty(t, problems, "\n%s", strings.Join(problems, "\n"))
				assert.Equal(t, c.want, rendered)

				require.Len(t, script.execArgs[0], 4)
				assert.Equal(t, false, script.execArgs[0][0])
				regularAt, ok := script.execArgs[0][1].(time.Time)
				require.True(t, ok, "the regular cutoff is bound as a time")
				assert.Equal(t, time.UTC, regularAt.Location())
				assert.Equal(t, wantRegularCutoff, regularAt)

				assert.Equal(t, true, script.execArgs[0][2])
				keptAt, ok := script.execArgs[0][3].(time.Time)
				require.True(t, ok, "the kept cutoff is bound as a time")
				assert.Equal(t, time.UTC, keptAt.Location())
				assert.Equal(t, wantKeptCutoff, keptAt)
			})
		}
	}

	// Verify the default system clock path when db.now is left nil (tolerating up to 1 minute
	// of wall-clock step under #872 rule 3).
	t.Run("default clock", func(t *testing.T) {
		script := &scriptedDriver{}
		db := scriptedDBFor(t, script, data.SQLite)
		before := time.Now().UTC()
		require.NoError(t, db.DeleteIdleSessions(context.Background(), nil, time.Hour, 4*time.Hour))
		after := time.Now().UTC()

		require.Len(t, script.execArgs, 1)
		require.Len(t, script.execArgs[0], 4)
		regularAt, ok := script.execArgs[0][1].(time.Time)
		require.True(t, ok, "the regular cutoff is bound as a time")
		assert.Equal(t, time.UTC, regularAt.Location())
		assert.False(t, regularAt.Before(before.Add(-time.Hour-time.Minute)), "regular cutoff %v precedes lower bound", regularAt)
		assert.False(t, regularAt.After(after.Add(-time.Hour+time.Minute)), "regular cutoff %v exceeds upper bound", regularAt)

		keptAt, ok := script.execArgs[0][3].(time.Time)
		require.True(t, ok, "the kept cutoff is bound as a time")
		assert.Equal(t, time.UTC, keptAt.Location())
		assert.Equal(t, 3*time.Hour, regularAt.Sub(keptAt), "both cutoffs come from the same clock reading")
	})
}
