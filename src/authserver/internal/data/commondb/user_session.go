package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// userSessionColumns is the user_sessions table as scanUserSession reads it, each column qualified
// by its table, because the page of a client's sessions reads it in a join with
// user_session_clients, which has an id, timestamps, started and last_accessed of its own.
var userSessionColumns = columnList{
	sqlite: "user_sessions.id, user_sessions.created_at, user_sessions.updated_at, user_sessions.session_identifier, " +
		"user_sessions.started, user_sessions.last_accessed, user_sessions.auth_methods, user_sessions.acr_level, " +
		"user_sessions.auth_time, user_sessions.password_auth_time, user_sessions.keep_signed_in, user_sessions.ip_address, " +
		"user_sessions.device_name, user_sessions.device_type, user_sessions.device_os, user_sessions.user_agent, " +
		"user_sessions.device_id, user_sessions.auth_state_generation, user_sessions.otp_config_generation, " +
		"user_sessions.remembered_browser_management_id, user_sessions.user_id",
	mysql: "user_sessions.id, user_sessions.created_at, user_sessions.updated_at, user_sessions.session_identifier, " +
		"user_sessions.started, user_sessions.last_accessed, user_sessions.auth_methods, user_sessions.acr_level, " +
		"user_sessions.auth_time, user_sessions.password_auth_time, user_sessions.keep_signed_in, user_sessions.ip_address, " +
		"user_sessions.device_name, user_sessions.device_type, user_sessions.device_os, user_sessions.user_agent, " +
		"user_sessions.device_id, user_sessions.auth_state_generation, user_sessions.otp_config_generation, " +
		"user_sessions.remembered_browser_management_id, user_sessions.user_id",
	postgres: "user_sessions.id, user_sessions.created_at, user_sessions.updated_at, user_sessions.session_identifier, " +
		"user_sessions.started, user_sessions.last_accessed, user_sessions.auth_methods, user_sessions.acr_level, " +
		"user_sessions.auth_time, user_sessions.password_auth_time, user_sessions.keep_signed_in, user_sessions.ip_address, " +
		"user_sessions.device_name, user_sessions.device_type, user_sessions.device_os, user_sessions.user_agent, " +
		"user_sessions.device_id, user_sessions.auth_state_generation, user_sessions.otp_config_generation, " +
		"user_sessions.remembered_browser_management_id, user_sessions.user_id",
	mssql: "user_sessions.id, user_sessions.created_at, user_sessions.updated_at, user_sessions.session_identifier, " +
		"user_sessions.started, user_sessions.last_accessed, user_sessions.auth_methods, user_sessions.acr_level, " +
		"user_sessions.auth_time, user_sessions.password_auth_time, user_sessions.keep_signed_in, user_sessions.ip_address, " +
		"user_sessions.device_name, user_sessions.device_type, user_sessions.device_os, user_sessions.user_agent, " +
		"user_sessions.device_id, user_sessions.auth_state_generation, user_sessions.otp_config_generation, " +
		"user_sessions.remembered_browser_management_id, user_sessions.user_id",
}

// scanUserSession reads one row selected with userSessionColumns.
func scanUserSession(row rowScanner, userSession *record.UserSession) error {
	return row.Scan(
		&userSession.ID,
		&userSession.CreatedAt,
		&userSession.UpdatedAt,
		&userSession.SessionIdentifier,
		&userSession.Started,
		&userSession.LastAccessed,
		&userSession.AuthMethods,
		&userSession.ACRLevel,
		&userSession.AuthTime,
		&userSession.Level1AuthTime,
		&userSession.KeepSignedIn,
		&userSession.IPAddress,
		&userSession.DeviceName,
		&userSession.DeviceType,
		&userSession.DeviceOS,
		&userSession.UserAgent,
		&userSession.DeviceID,
		&userSession.AuthStateGeneration,
		&userSession.Level2Generation,
		&userSession.RememberedBrowserManagementID,
		&userSession.UserID,
	)
}

// insertUserSession writes every column but id, the dont-update ones included: a new session
// starts at the generations and remembered-browser snapshot it was created under and belongs to
// its user for good.
var insertUserSession = statement{
	sqlite: "INSERT INTO user_sessions (created_at, updated_at, session_identifier, started, last_accessed, " +
		"auth_methods, acr_level, auth_time, password_auth_time, keep_signed_in, ip_address, device_name, device_type, " +
		"device_os, user_agent, device_id, auth_state_generation, otp_config_generation, remembered_browser_management_id, user_id) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	mysql: "INSERT INTO user_sessions (created_at, updated_at, session_identifier, started, last_accessed, " +
		"auth_methods, acr_level, auth_time, password_auth_time, keep_signed_in, ip_address, device_name, device_type, " +
		"device_os, user_agent, device_id, auth_state_generation, otp_config_generation, remembered_browser_management_id, user_id) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	postgres: "INSERT INTO user_sessions (created_at, updated_at, session_identifier, started, last_accessed, " +
		"auth_methods, acr_level, auth_time, password_auth_time, keep_signed_in, ip_address, device_name, device_type, " +
		"device_os, user_agent, device_id, auth_state_generation, otp_config_generation, remembered_browser_management_id, user_id) " +
		"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING id",
	mssql: "INSERT INTO user_sessions (created_at, updated_at, session_identifier, started, last_accessed, " +
		"auth_methods, acr_level, auth_time, password_auth_time, keep_signed_in, ip_address, device_name, device_type, " +
		"device_os, user_agent, device_id, auth_state_generation, otp_config_generation, remembered_browser_management_id, user_id) " +
		"OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10, @p11, @p12, @p13, @p14, " +
		"@p15, @p16, @p17, @p18, @p19, @p20)",
}

// updateUserSession writes the whole row but created_at, auth_state_generation,
// otp_config_generation, remembered_browser_management_id and user_id, which are dont-update:
// BumpUserSession writes the whole row on every request, so a stale record written back cannot
// regress a generation or clobber the remembered-browser snapshot, and SQL Server does not
// re-check the foreign key to users, which would take the users row in the reverse of the order
// a ceremony takes it (#106, #139, #242, #1169).
var updateUserSession = statement{
	sqlite: "UPDATE user_sessions SET updated_at = ?, session_identifier = ?, started = ?, last_accessed = ?, " +
		"auth_methods = ?, acr_level = ?, auth_time = ?, password_auth_time = ?, keep_signed_in = ?, ip_address = ?, " +
		"device_name = ?, device_type = ?, device_os = ?, user_agent = ?, device_id = ? WHERE id = ?",
	mysql: "UPDATE user_sessions SET updated_at = ?, session_identifier = ?, started = ?, last_accessed = ?, " +
		"auth_methods = ?, acr_level = ?, auth_time = ?, password_auth_time = ?, keep_signed_in = ?, ip_address = ?, " +
		"device_name = ?, device_type = ?, device_os = ?, user_agent = ?, device_id = ? WHERE id = ?",
	postgres: "UPDATE user_sessions SET updated_at = $1, session_identifier = $2, started = $3, last_accessed = $4, " +
		"auth_methods = $5, acr_level = $6, auth_time = $7, password_auth_time = $8, keep_signed_in = $9, " +
		"ip_address = $10, device_name = $11, device_type = $12, device_os = $13, user_agent = $14, " +
		"device_id = $15 WHERE id = $16",
	mssql: "UPDATE user_sessions SET updated_at = @p1, session_identifier = @p2, started = @p3, " +
		"last_accessed = @p4, auth_methods = @p5, acr_level = @p6, auth_time = @p7, password_auth_time = @p8, " +
		"keep_signed_in = @p9, ip_address = @p10, device_name = @p11, device_type = @p12, device_os = @p13, " +
		"user_agent = @p14, device_id = @p15 WHERE id = @p16",
}

var selectUserSessionByID = statement{
	sqlite:   "SELECT " + userSessionColumns.sqlite + " FROM user_sessions WHERE id = ?",
	mysql:    "SELECT " + userSessionColumns.mysql + " FROM user_sessions WHERE id = ?",
	postgres: "SELECT " + userSessionColumns.postgres + " FROM user_sessions WHERE id = $1",
	mssql:    "SELECT " + userSessionColumns.mssql + " FROM user_sessions WHERE id = @p1",
}

var selectUserSessionBySessionIdentifier = statement{
	sqlite:   "SELECT " + userSessionColumns.sqlite + " FROM user_sessions WHERE session_identifier = ?",
	mysql:    "SELECT " + userSessionColumns.mysql + " FROM user_sessions WHERE session_identifier = ?",
	postgres: "SELECT " + userSessionColumns.postgres + " FROM user_sessions WHERE session_identifier = $1",
	mssql:    "SELECT " + userSessionColumns.mssql + " FROM user_sessions WHERE session_identifier = @p1",
}

// selectUserSessionsByUserID forces an index seek on SQL Server (idx_user_sessions_user_id) so
// under locking READ COMMITTED it does not scan past other users' uncommitted sign-ins and form
// deadlock cycles (#1071). The hint is an access path only: isolation and the explicit row locks
// still govern what the read sees.
var selectUserSessionsByUserID = statement{
	sqlite:   "SELECT " + userSessionColumns.sqlite + " FROM user_sessions WHERE user_id = ?",
	mysql:    "SELECT " + userSessionColumns.mysql + " FROM user_sessions WHERE user_id = ?",
	postgres: "SELECT " + userSessionColumns.postgres + " FROM user_sessions WHERE user_id = $1",
	mssql:    "SELECT " + userSessionColumns.mssql + " FROM user_sessions WITH (FORCESEEK) WHERE user_id = @p1",
}

// selectUserSessionsByClientIDPage binds the client id, the page size, then the offset; SQL Server
// reads the two in the other order, OFFSET before FETCH NEXT.
//
// last_accessed does not order the rows totally: two sessions touched in the same instant tie, and
// paging over a non-total order can repeat one session on the next page and skip another. The id
// breaks the tie. See SearchUsersPaginated in user.go for the full reason (#112).
var selectUserSessionsByClientIDPage = statement{
	sqlite: "SELECT " + userSessionColumns.sqlite + " FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = ? " +
		"ORDER BY user_sessions.last_accessed DESC, user_sessions.id DESC LIMIT ? OFFSET ?",
	mysql: "SELECT " + userSessionColumns.mysql + " FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = ? " +
		"ORDER BY user_sessions.last_accessed DESC, user_sessions.id DESC LIMIT ? OFFSET ?",
	postgres: "SELECT " + userSessionColumns.postgres + " FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = $1 " +
		"ORDER BY user_sessions.last_accessed DESC, user_sessions.id DESC LIMIT $2 OFFSET $3",
	mssql: "SELECT " + userSessionColumns.mssql + " FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = @p1 " +
		"ORDER BY user_sessions.last_accessed DESC, user_sessions.id DESC OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

// countUserSessionsByClientID counts the rows selectUserSessionsByClientIDPage pages through, over
// the same join.
var countUserSessionsByClientID = statement{
	sqlite: "SELECT count(*) FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = ?",
	mysql: "SELECT count(*) FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = ?",
	postgres: "SELECT count(*) FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = $1",
	mssql: "SELECT count(*) FROM user_sessions " +
		"INNER JOIN user_session_clients ON user_sessions.id = user_session_clients.user_session_id " +
		"WHERE user_session_clients.client_id = @p1",
}

var deleteUserSession = statement{
	sqlite:   "DELETE FROM user_sessions WHERE id = ?",
	mysql:    "DELETE FROM user_sessions WHERE id = ?",
	postgres: "DELETE FROM user_sessions WHERE id = $1",
	mssql:    "DELETE FROM user_sessions WHERE id = @p1",
}

// acquireUserSessionRow binds updated_at, then the session identifier.
var acquireUserSessionRow = statement{
	sqlite:   "UPDATE user_sessions SET updated_at = ? WHERE session_identifier = ?",
	mysql:    "UPDATE user_sessions SET updated_at = ? WHERE session_identifier = ?",
	postgres: "UPDATE user_sessions SET updated_at = $1 WHERE session_identifier = $2",
	mssql:    "UPDATE user_sessions SET updated_at = @p1 WHERE session_identifier = @p2",
}

// selectUserSessionForUpdateMySQL binds the session identifier. Only MySQL runs it: see
// AcquireUserSessionRow.
const selectUserSessionForUpdateMySQL = "SELECT id FROM user_sessions WHERE session_identifier = ? FOR UPDATE"

// deleteIdleSessions binds false and the regular cutoff, then true and the kept cutoff, so each
// session is reaped by its own keep_signed_in answer.
var deleteIdleSessions = statement{
	sqlite:   "DELETE FROM user_sessions WHERE (keep_signed_in = ? AND last_accessed < ?) OR (keep_signed_in = ? AND last_accessed < ?)",
	mysql:    "DELETE FROM user_sessions WHERE (keep_signed_in = ? AND last_accessed < ?) OR (keep_signed_in = ? AND last_accessed < ?)",
	postgres: "DELETE FROM user_sessions WHERE (keep_signed_in = $1 AND last_accessed < $2) OR (keep_signed_in = $3 AND last_accessed < $4)",
	mssql:    "DELETE FROM user_sessions WHERE (keep_signed_in = @p1 AND last_accessed < @p2) OR (keep_signed_in = @p3 AND last_accessed < @p4)",
}

// deleteExpiredSessions binds false and the regular cutoff, then true and the kept cutoff, so each
// session is reaped by its own keep_signed_in answer.
var deleteExpiredSessions = statement{
	sqlite:   "DELETE FROM user_sessions WHERE (keep_signed_in = ? AND started < ?) OR (keep_signed_in = ? AND started < ?)",
	mysql:    "DELETE FROM user_sessions WHERE (keep_signed_in = ? AND started < ?) OR (keep_signed_in = ? AND started < ?)",
	postgres: "DELETE FROM user_sessions WHERE (keep_signed_in = $1 AND started < $2) OR (keep_signed_in = $3 AND started < $4)",
	mssql:    "DELETE FROM user_sessions WHERE (keep_signed_in = @p1 AND started < @p2) OR (keep_signed_in = @p3 AND started < @p4)",
}

// promoteUserSessionGeneration binds the generation, updated_at, then the id.
var promoteUserSessionGeneration = statement{
	sqlite:   "UPDATE user_sessions SET auth_state_generation = ?, updated_at = ? WHERE id = ?",
	mysql:    "UPDATE user_sessions SET auth_state_generation = ?, updated_at = ? WHERE id = ?",
	postgres: "UPDATE user_sessions SET auth_state_generation = $1, updated_at = $2 WHERE id = $3",
	mssql:    "UPDATE user_sessions SET auth_state_generation = @p1, updated_at = @p2 WHERE id = @p3",
}

// promoteUserSessionLevel2Generation binds the generation, updated_at, then the id.
var promoteUserSessionLevel2Generation = statement{
	sqlite:   "UPDATE user_sessions SET otp_config_generation = ?, updated_at = ? WHERE id = ?",
	mysql:    "UPDATE user_sessions SET otp_config_generation = ?, updated_at = ? WHERE id = ?",
	postgres: "UPDATE user_sessions SET otp_config_generation = $1, updated_at = $2 WHERE id = $3",
	mssql:    "UPDATE user_sessions SET otp_config_generation = @p1, updated_at = @p2 WHERE id = @p3",
}

// lowerUserSessions binds remainingAuthMethods, the two higher-ACR match slots, reachableACRLevel,
// updated_at, userID, then remainingAuthMethods and the two higher-ACR match slots again for the
// WHERE condition.
var lowerUserSessions = statement{
	sqlite: "UPDATE user_sessions SET auth_methods = ?, " +
		"acr_level = CASE WHEN acr_level IN (?, ?) THEN ? ELSE acr_level END, " +
		"auth_time = password_auth_time, remembered_browser_management_id = NULL, updated_at = ? " +
		"WHERE user_id = ? AND (auth_methods <> ? OR acr_level IN (?, ?) OR remembered_browser_management_id IS NOT NULL)",
	mysql: "UPDATE user_sessions SET auth_methods = ?, " +
		"acr_level = CASE WHEN acr_level IN (?, ?) THEN ? ELSE acr_level END, " +
		"auth_time = password_auth_time, remembered_browser_management_id = NULL, updated_at = ? " +
		"WHERE user_id = ? AND (auth_methods <> ? OR acr_level IN (?, ?) OR remembered_browser_management_id IS NOT NULL)",
	postgres: "UPDATE user_sessions SET auth_methods = $1, " +
		"acr_level = CASE WHEN acr_level IN ($2, $3) THEN $4 ELSE acr_level END, " +
		"auth_time = password_auth_time, remembered_browser_management_id = NULL, updated_at = $5 " +
		"WHERE user_id = $6 AND (auth_methods <> $7 OR acr_level IN ($8, $9) OR remembered_browser_management_id IS NOT NULL)",
	mssql: "UPDATE user_sessions SET auth_methods = @p1, " +
		"acr_level = CASE WHEN acr_level IN (@p2, @p3) THEN @p4 ELSE acr_level END, " +
		"auth_time = password_auth_time, remembered_browser_management_id = NULL, updated_at = @p5 " +
		"WHERE user_id = @p6 AND (auth_methods <> @p7 OR acr_level IN (@p8, @p9) OR remembered_browser_management_id IS NOT NULL)",
}

// setUserSessionRememberedBrowserManagementID binds the management id, updated_at, session id,
// then owning user id.
var setUserSessionRememberedBrowserManagementID = statement{
	sqlite:   "UPDATE user_sessions SET remembered_browser_management_id = ?, updated_at = ? WHERE id = ? AND user_id = ?",
	mysql:    "UPDATE user_sessions SET remembered_browser_management_id = ?, updated_at = ? WHERE id = ? AND user_id = ?",
	postgres: "UPDATE user_sessions SET remembered_browser_management_id = $1, updated_at = $2 WHERE id = $3 AND user_id = $4",
	mssql:    "UPDATE user_sessions SET remembered_browser_management_id = @p1, updated_at = @p2 WHERE id = @p3 AND user_id = @p4",
}

// clearUserSessionRememberedBrowserManagementID binds updated_at, session id, then owning user id.
var clearUserSessionRememberedBrowserManagementID = statement{
	sqlite:   "UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = ? WHERE id = ? AND user_id = ?",
	mysql:    "UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = ? WHERE id = ? AND user_id = ?",
	postgres: "UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = $1 WHERE id = $2 AND user_id = $3",
	mssql:    "UPDATE user_sessions SET remembered_browser_management_id = NULL, updated_at = @p1 WHERE id = @p2 AND user_id = @p3",
}

// selectUserSessionExists confirms existence on MySQL when an idempotent narrow promotion write
// lands within the same microsecond with identical values (MySQL RowsAffected counts changed rows
// rather than matched rows).
var selectUserSessionExists = statement{
	sqlite:   "SELECT 1 FROM user_sessions WHERE id = ?",
	mysql:    "SELECT 1 FROM user_sessions WHERE id = ?",
	postgres: "SELECT 1 FROM user_sessions WHERE id = $1",
	mssql:    "SELECT 1 FROM user_sessions WHERE id = @p1",
}

// selectOwnedUserSessionExists confirms existence on MySQL when an idempotent narrow association
// write lands within the same microsecond with identical values (MySQL RowsAffected counts changed
// rows rather than matched rows).
var selectOwnedUserSessionExists = statement{
	sqlite:   "SELECT 1 FROM user_sessions WHERE id = ? AND user_id = ?",
	mysql:    "SELECT 1 FROM user_sessions WHERE id = ? AND user_id = ?",
	postgres: "SELECT 1 FROM user_sessions WHERE id = $1 AND user_id = $2",
	mssql:    "SELECT 1 FROM user_sessions WHERE id = @p1 AND user_id = @p2",
}

func (d *Database) CreateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error {

	if userSession.UserID == 0 {
		return errs.New("user id must be greater than 0")
	}
	if userSession.RememberedBrowserManagementID.Valid &&
		!record.IsCanonicalRememberedBrowserManagementID(userSession.RememberedBrowserManagementID.String) {
		return errs.New("user session remembered_browser_management_id must be a canonical 32-character lowercase hex id")
	}

	now := time.Now().UTC()

	originalCreatedAt := userSession.CreatedAt
	originalUpdatedAt := userSession.UpdatedAt
	userSession.CreatedAt = sql.NullTime{Time: now, Valid: true}
	userSession.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertUserSession, "userSession",
		userSession.CreatedAt, userSession.UpdatedAt, userSession.SessionIdentifier, userSession.Started,
		userSession.LastAccessed, userSession.AuthMethods, userSession.ACRLevel, userSession.AuthTime,
		userSession.Level1AuthTime, userSession.KeepSignedIn, userSession.IPAddress, userSession.DeviceName,
		userSession.DeviceType, userSession.DeviceOS, userSession.UserAgent, userSession.DeviceID,
		userSession.AuthStateGeneration, userSession.Level2Generation,
		userSession.RememberedBrowserManagementID, userSession.UserID)
	if err != nil {
		userSession.CreatedAt = originalCreatedAt
		userSession.UpdatedAt = originalUpdatedAt
		return err
	}

	userSession.ID = id
	return nil
}

func (d *Database) UpdateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error {

	if userSession.ID == 0 {
		return errs.New("can't update userSession with id 0")
	}

	originalUpdatedAt := userSession.UpdatedAt
	userSession.UpdatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

	_, err := d.ExecSQL(ctx, tx, updateUserSession.text(d.Dialect),
		userSession.UpdatedAt, userSession.SessionIdentifier, userSession.Started, userSession.LastAccessed,
		userSession.AuthMethods, userSession.ACRLevel, userSession.AuthTime, userSession.Level1AuthTime,
		userSession.KeepSignedIn, userSession.IPAddress, userSession.DeviceName, userSession.DeviceType,
		userSession.DeviceOS, userSession.UserAgent, userSession.DeviceID, userSession.ID)
	if err != nil {
		userSession.UpdatedAt = originalUpdatedAt
		return errs.Wrap(err, "unable to update userSession")
	}

	return nil
}

func (d *Database) GetUserSessionByID(ctx context.Context, tx *sql.Tx, userSessionID int64) (*record.UserSession, error) {
	return queryOne(ctx, d, tx, selectUserSessionByID.text(d.Dialect), []any{userSessionID},
		scanUserSession, "userSession")
}

func (d *Database) GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error) {

	if sessionIdentifier == "" {
		return nil, nil
	}

	return queryOne(ctx, d, tx, selectUserSessionBySessionIdentifier.text(d.Dialect), []any{sessionIdentifier},
		scanUserSession, "userSession")
}

func (d *Database) GetUserSessionsByClientIDPaginated(ctx context.Context, tx *sql.Tx, clientID int64, page int, pageSize int) ([]record.UserSession, int, error) {
	if clientID <= 0 {
		return nil, 0, errs.New("client id must be greater than 0")
	}

	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 10
	}

	userSessions, err := queryAll(ctx, d, tx, nil, selectUserSessionsByClientIDPage.text(d.Dialect),
		[]any{clientID, pageSize, PageOffset(page, pageSize)}, scanUserSession, "userSession")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countUserSessionsByClientID.text(d.Dialect), clientID)
	if err != nil {
		return nil, 0, err
	}

	return userSessions, total, nil
}

func (d *Database) UserSessionsLoadUsers(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error {

	if userSessions == nil {
		return nil
	}

	userIDs := make([]int64, 0, len(userSessions))
	for _, userSession := range userSessions {
		userIDs = append(userIDs, userSession.UserID)
	}

	users, err := d.GetUsersByIDs(ctx, tx, userIDs)
	if err != nil {
		return errs.Wrap(err, "unable to load users")
	}

	usersByID := make(map[int64]record.User)
	for _, user := range users {
		usersByID[user.ID] = user
	}

	for i, userSession := range userSessions {
		user, ok := usersByID[userSession.UserID]
		if !ok {
			return errs.Errorf("unable to find user with id %v", userSession.ID)
		}
		userSessions[i].User = user
	}

	return nil
}

func (d *Database) UserSessionsLoadClients(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error {
	if userSessions == nil {
		return nil
	}

	userSessionIDs := make([]int64, 0, len(userSessions))
	for _, userSession := range userSessions {
		userSessionIDs = append(userSessionIDs, userSession.ID)
	}

	userSessionClients, err := d.GetUserSessionClientsByUserSessionIDs(ctx, tx, userSessionIDs)
	if err != nil {
		return errs.Wrap(err, "unable to load userSessionClients")
	}

	userSessionClientsByUserSessionID := make(map[int64][]record.UserSessionClient)
	for _, userSessionClient := range userSessionClients {
		userSessionClientsByUserSessionID[userSessionClient.UserSessionID] = append(userSessionClientsByUserSessionID[userSessionClient.UserSessionID], userSessionClient)
	}

	for i, userSession := range userSessions {
		userSessions[i].Clients = userSessionClientsByUserSessionID[userSession.ID]
	}

	return nil
}

func (d *Database) UserSessionLoadClients(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error {

	if userSession == nil {
		return nil
	}

	userSessionClients, err := d.GetUserSessionClientsByUserSessionID(ctx, tx, userSession.ID)
	if err != nil {
		return errs.Wrap(err, "unable to load userSessionClients")
	}

	userSession.Clients = userSessionClients

	return nil
}

func (d *Database) UserSessionLoadUser(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error {

	if userSession == nil {
		return nil
	}

	user, err := d.GetUserByID(ctx, tx, userSession.UserID)
	if err != nil {
		return errs.Wrap(err, "unable to load user")
	}

	if user != nil {
		userSession.User = *user
	}
	return nil
}

func (d *Database) GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error) {
	return queryAll(ctx, d, tx, nil, selectUserSessionsByUserID.text(d.Dialect), []any{userID},
		scanUserSession, "userSession")
}

func (d *Database) DeleteUserSession(ctx context.Context, tx *sql.Tx, userSessionID int64) error {

	_, err := d.ExecSQL(ctx, tx, deleteUserSession.text(d.Dialect), userSessionID)
	if err != nil {
		return errs.Wrap(err, "unable to delete userSession")
	}

	return nil
}

// AcquireUserSessionRow takes the session's row and holds it for the rest of the caller's
// transaction. It is one unconditional UPDATE that writes only updated_at, a column nothing
// reads: session validity is measured from last_accessed and started, and neither moves.
//
// WHAT IT BUYS. An authorization ceremony inserting a code and an explicit termination sweeping
// that session's grants touch no common row, so nothing makes one wait for the other and a code
// can be inserted after the sweep ran and before it committed. That code escapes the sweep and
// yields a refresh token outliving the session. With both sides writing this row before the
// session's grants, one of them waits, and the one that waited reads its answer after the wait: either the
// termination sweeps after the insert committed and marks the new code, or the acquisition here
// matches no rows and the ceremony refuses without writing a code at all (#139).
//
// It keys on the session identifier rather than the id because that is what a ceremony holds. The
// column is UNIQUE on all four engines, so the statement is a single-row lock everywhere, which is
// what AcquireClientRow relies on for its own key (#245).
func (d *Database) AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error) {

	// The transaction is required for AcquireClientRow's stated reason: without one the statement
	// autocommits and releases the row before the caller can use it, which is the whole of what
	// this buys.
	if tx == nil {
		return false, errs.New("acquiring a user session row requires a transaction: an autocommitted statement releases the row before the caller can use it")
	}

	// No row carries an empty session identifier, so the statement would match nothing and report
	// the session gone for every session there is.
	if sessionIdentifier == "" {
		return false, errs.New("can't acquire a user session row with an empty session identifier")
	}

	result, err := d.ExecSQL(ctx, tx, acquireUserSessionRow.text(d.Dialect), d.currentTime().UTC(), sessionIdentifier)
	if err != nil {
		return false, errs.Wrap(err, "unable to acquire user session row")
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, errs.Wrap(err, "unable to get the number of rows affected acquiring a user session row")
	}

	// Existence is reported rather than only errors, because "the row is gone" is the answer the
	// caller acts on and no later read re-asks the question. A failure above returns the error
	// instead of a benign false: a statement that did not run has not established that the session
	// is absent.
	//
	// On MySQL, RowsAffected counts changed rows rather than matched ones, so a row that already holds
	// this microsecond, written by the transaction this one waited for, reports 0. The read that
	// settles it is a locking one, which answers the row as it is now rather than from a snapshot.
	if rowsAffected == 0 && d.Dialect == data.MySQL {
		id, err := queryOne(ctx, d, tx, selectUserSessionForUpdateMySQL, []any{sessionIdentifier},
			func(row rowScanner, id *int64) error { return row.Scan(id) }, "user session id")
		if err != nil {
			return false, errs.Wrap(err, "unable to confirm that the user session exists")
		}
		return id != nil, nil
	}
	return rowsAffected == 1, nil
}

// DeleteIdleSessions deletes user sessions whose last_accessed is past their idle timeout:
// idleTimeout for regular sessions (keep_signed_in = false) and keptIdleTimeout for kept
// sessions (keep_signed_in = true).
func (d *Database) DeleteIdleSessions(ctx context.Context, tx *sql.Tx, idleTimeout time.Duration, keptIdleTimeout time.Duration) error {
	now := d.currentTime().UTC()
	_, err := d.ExecSQL(ctx, tx, deleteIdleSessions.text(d.Dialect),
		false, now.Add(-idleTimeout), true, now.Add(-keptIdleTimeout))
	if err != nil {
		return errs.Wrap(err, "unable to delete idle sessions")
	}

	return nil
}

// DeleteExpiredSessions deletes user sessions whose started time is past their maximum lifetime:
// maxLifetime for regular sessions (keep_signed_in = false) and keptMaxLifetime for kept
// sessions (keep_signed_in = true).
func (d *Database) DeleteExpiredSessions(ctx context.Context, tx *sql.Tx, maxLifetime time.Duration, keptMaxLifetime time.Duration) error {
	now := d.currentTime().UTC()
	_, err := d.ExecSQL(ctx, tx, deleteExpiredSessions.text(d.Dialect),
		false, now.Add(-maxLifetime), true, now.Add(-keptMaxLifetime))
	if err != nil {
		return errs.Wrap(err, "unable to delete expired sessions")
	}

	return nil
}

// PromoteUserSessionGeneration moves one session to a new authentication generation.
//
// Narrow on purpose: auth_state_generation is tagged dont-update, so it is excluded
// from UpdateUserSession and can only be changed here. That matters most for the
// session this promotion exists to serve: BumpUserSession writes the whole row on
// every request, so if the column were in the ordinary update set the first bump after
// a password change would undo the promotion and sign the user out. (#106)
func (d *Database) PromoteUserSessionGeneration(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error {

	if userSessionID == 0 {
		return errs.New("can't promote the generation of user session with id 0")
	}

	result, err := d.ExecSQL(ctx, tx, promoteUserSessionGeneration.text(d.Dialect),
		generation, d.currentTime().UTC(), userSessionID)
	if err != nil {
		return errs.Wrap(err, "unable to promote user session generation")
	}

	// A promotion that matched nothing is an error, not a no-op. The caller is
	// preserving one session and its refresh tokens together; silently promoting the
	// tokens while the session was never promoted leaves that preservation half
	// applied, so the session is rejected on the next request while its tokens live on.
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return errs.Wrap(err, "unable to get rows affected when promoting user session generation")
	}
	if rowsAffected != 1 {
		return errs.New("user session not found when promoting its auth state generation")
	}

	return nil
}

// PromoteUserSessionLevel2Generation records that this session has satisfied the level
// 2 question against the given level-2 configuration generation (otp_config_generation), so it
// stops owing a re-prompt until the user's counter moves again.
//
// Narrow for the same reason PromoteUserSessionGeneration is: otp_config_generation is
// tagged dont-update, so it is excluded from UpdateUserSession and can only be changed
// here. BumpUserSession writes the whole row on every request, so in the ordinary update
// set the first bump would carry whatever the caller's stale model held.
//
// Called from usersession.Manager.BindUserSession inside the binding transaction for
// /auth/completed's reuse arm, with a value captured earlier in the ceremony. Reading the counter
// live here instead would launder a level-2 credential change that landed after the ceremony asked
// its level 2 question (#242, #106 decision 11, #1172 decision 7, #1109 decision 6).
func (d *Database) PromoteUserSessionLevel2Generation(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error {

	if userSessionID == 0 {
		return errs.New("can't promote the level 2 generation of user session with id 0")
	}

	result, err := d.ExecSQL(ctx, tx, promoteUserSessionLevel2Generation.text(d.Dialect),
		generation, d.currentTime().UTC(), userSessionID)
	if err != nil {
		return errs.Wrap(err, "unable to promote user session level 2 generation")
	}

	// A promotion that matched nothing is an error, not a no-op, as above: the caller has
	// just completed a ceremony that answered the level 2 question, and silently failing
	// to record that leaves the session re-prompted on every later request.
	//
	// On MySQL, RowsAffected counts changed rows rather than matched rows, so an idempotent
	// promotion running right after UpdateUserSession inside the same microsecond with the same
	// generation reports 0 even though the locked row exists; confirm existence on the same tx.
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return errs.Wrap(err, "unable to get rows affected when promoting user session level 2 generation")
	}
	if rowsAffected != 1 {
		if rowsAffected == 0 && d.Dialect == data.MySQL {
			exists, existsErr := d.confirmUserSessionExists(ctx, tx, userSessionID)
			if existsErr != nil {
				return existsErr
			}
			if exists {
				return nil
			}
		}
		return errs.New("user session not found when promoting its level 2 generation")
	}

	return nil
}

func (d *Database) confirmUserSessionExists(ctx context.Context, tx *sql.Tx, userSessionID int64) (bool, error) {
	hit, err := queryOne(ctx, d, tx, selectUserSessionExists.text(d.Dialect), []any{userSessionID}, scanInt64,
		"user session existence when promoting its level 2 generation")
	return hit != nil, err
}

// LowerUserSessions lowers every session of userID that claims more than remainingAuthMethods,
// reaches above reachableACRLevel, or still carries a remembered-browser association to what the
// remaining level-1 method alone reaches when a level-2 credential is removed: auth_methods becomes
// remainingAuthMethods, any acr_level higher than reachableACRLevel is reduced to
// reachableACRLevel while preserving lower levels, auth_time becomes password_auth_time (the
// original first-proof time), and remembered_browser_management_id is cleared to NULL (#542, #1172
// decision 7, #1109 decision 6).
//
// remainingAuthMethods and reachableACRLevel are derived by the caller from the sign-in method
// registry (today "pwd" and record.ACRLevel2Optional), keeping storage decoupled from method
// policy. Today every session starts with the single registered level-1 method, so per-session
// filtering waits for a second independent first method.
//
// ONE STATEMENT, AND THAT IS THE POINT. The lowering used to read each session and write the whole
// row back, so a sign-in binding to the session between the read and the write was undone, and the
// lowering could restore a level and an auth_time a prompt=login had just replaced. An UPDATE
// evaluates each row as it writes it, and waits for a transaction writing a row it would lower.
//
// It does not wait for one writing a row it would not lower as committed: on PostgreSQL a session
// claiming no level-2 proof is passed over even while a sign-in is writing a level-2 proof onto it.
// That sign-in holds the user's row, though, which it takes to check its evidence
// (signinmethods.Level2Evidence.Recheck), and the removal this runs in took the user's row first,
// so the two never overlap.
func (d *Database) LowerUserSessions(ctx context.Context, tx *sql.Tx, userID int64,
	remainingAuthMethods string, reachableACRLevel record.ACRLevel) error {

	if userID == 0 {
		return errs.New("can't lower the user sessions of user id 0")
	}
	if remainingAuthMethods == "" {
		return errs.New("can't lower user sessions to no authentication method")
	}

	var higher1, higher2 string
	switch reachableACRLevel {
	case record.ACRLevel2Optional:
		higher1 = record.ACRLevel2Mandatory.String()
		higher2 = record.ACRLevel2Mandatory.String()
	case record.ACRLevel1:
		higher1 = record.ACRLevel2Mandatory.String()
		higher2 = record.ACRLevel2Optional.String()
	default:
		return errs.Errorf("cannot lower user sessions to ACR level %q", reachableACRLevel)
	}

	if _, err := d.ExecSQL(ctx, tx, lowerUserSessions.text(d.Dialect),
		remainingAuthMethods, higher1, higher2, reachableACRLevel.String(), d.currentTime().UTC(),
		userID, remainingAuthMethods, higher1, higher2); err != nil {
		return errs.Wrap(err, "unable to lower user sessions")
	}
	return nil
}

func (d *Database) SetUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64,
	userID int64, managementID string) (bool, error) {

	if tx == nil {
		return false, errs.New("setting a user session remembered browser management id requires a transaction")
	}
	if userSessionID <= 0 {
		return false, errs.New("can't set remembered browser management id of user session with id <= 0")
	}
	if userID <= 0 {
		return false, errs.New("can't set remembered browser management id for user id <= 0")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return false, errs.New("remembered browser management_id must be a canonical 32-character lowercase hex id")
	}

	result, err := d.ExecSQL(ctx, tx, setUserSessionRememberedBrowserManagementID.text(d.Dialect),
		managementID, d.currentTime().UTC(), userSessionID, userID)
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to set user session remembered browser management id")
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to read rows affected setting user session remembered browser management id")
	}
	if rowsAffected == 1 {
		return true, nil
	}
	if d.Dialect == data.MySQL {
		return d.confirmOwnedUserSessionExists(ctx, tx, userSessionID, userID)
	}
	return false, nil
}

func (d *Database) ClearUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64,
	userID int64) (bool, error) {

	if tx == nil {
		return false, errs.New("clearing a user session remembered browser management id requires a transaction")
	}
	if userSessionID <= 0 {
		return false, errs.New("can't clear remembered browser management id of user session with id <= 0")
	}
	if userID <= 0 {
		return false, errs.New("can't clear remembered browser management id for user id <= 0")
	}

	result, err := d.ExecSQL(ctx, tx, clearUserSessionRememberedBrowserManagementID.text(d.Dialect),
		d.currentTime().UTC(), userSessionID, userID)
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to clear user session remembered browser management id")
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to read rows affected clearing user session remembered browser management id")
	}
	if rowsAffected == 1 {
		return true, nil
	}
	if d.Dialect == data.MySQL {
		return d.confirmOwnedUserSessionExists(ctx, tx, userSessionID, userID)
	}
	return false, nil
}

func (d *Database) confirmOwnedUserSessionExists(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64) (bool, error) {
	hit, err := queryOne(ctx, d, tx, selectOwnedUserSessionExists.text(d.Dialect), []any{userSessionID, userID}, scanInt64,
		"user session ownership")
	return hit != nil, d.sanitizeRememberedBrowserError(err, "unable to confirm user session ownership")
}
