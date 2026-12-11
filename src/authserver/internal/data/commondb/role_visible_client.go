package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// The clients allowed to receive a restricted role's identifier (#1119 decisions 9 and 11). A row
// is created and deleted, never rewritten, so there is no whole-row UPDATE.

// roleVisibleClientColumns is the roles_visible_clients table as scanRoleVisibleClient reads it.
var roleVisibleClientColumns = columnList{
	sqlite:   "id, created_at, role_id, client_id",
	mysql:    "id, created_at, role_id, client_id",
	postgres: "id, created_at, role_id, client_id",
	mssql:    "id, created_at, role_id, client_id",
}

// scanRoleVisibleClient reads one row selected with roleVisibleClientColumns.
func scanRoleVisibleClient(row rowScanner, link *record.RoleVisibleClient) error {
	return row.Scan(
		&link.ID,
		&link.CreatedAt,
		&link.RoleID,
		&link.ClientID,
	)
}

var insertRoleVisibleClient = statement{
	sqlite:   "INSERT INTO roles_visible_clients (created_at, role_id, client_id) VALUES (?, ?, ?)",
	mysql:    "INSERT INTO roles_visible_clients (created_at, role_id, client_id) VALUES (?, ?, ?)",
	postgres: "INSERT INTO roles_visible_clients (created_at, role_id, client_id) VALUES ($1, $2, $3) RETURNING id",
	mssql:    "INSERT INTO roles_visible_clients (created_at, role_id, client_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3)",
}

var selectRoleVisibleClientByID = statement{
	sqlite:   "SELECT " + roleVisibleClientColumns.sqlite + " FROM roles_visible_clients WHERE id = ?",
	mysql:    "SELECT " + roleVisibleClientColumns.mysql + " FROM roles_visible_clients WHERE id = ?",
	postgres: "SELECT " + roleVisibleClientColumns.postgres + " FROM roles_visible_clients WHERE id = $1",
	mssql:    "SELECT " + roleVisibleClientColumns.mssql + " FROM roles_visible_clients WHERE id = @p1",
}

var selectRoleVisibleClientByRoleIDAndClientID = statement{
	sqlite:   "SELECT " + roleVisibleClientColumns.sqlite + " FROM roles_visible_clients WHERE role_id = ? AND client_id = ?",
	mysql:    "SELECT " + roleVisibleClientColumns.mysql + " FROM roles_visible_clients WHERE role_id = ? AND client_id = ?",
	postgres: "SELECT " + roleVisibleClientColumns.postgres + " FROM roles_visible_clients WHERE role_id = $1 AND client_id = $2",
	mssql:    "SELECT " + roleVisibleClientColumns.mssql + " FROM roles_visible_clients WHERE role_id = @p1 AND client_id = @p2",
}

var selectRoleVisibleClientsByRoleID = statement{
	sqlite:   "SELECT " + roleVisibleClientColumns.sqlite + " FROM roles_visible_clients WHERE role_id = ? ORDER BY id",
	mysql:    "SELECT " + roleVisibleClientColumns.mysql + " FROM roles_visible_clients WHERE role_id = ? ORDER BY id",
	postgres: "SELECT " + roleVisibleClientColumns.postgres + " FROM roles_visible_clients WHERE role_id = $1 ORDER BY id",
	mssql:    "SELECT " + roleVisibleClientColumns.mssql + " FROM roles_visible_clients WHERE role_id = @p1 ORDER BY id",
}

// selectRoleVisibleClientsByRoleIDsPrefix and selectRoleVisibleClientsByRoleIDsSuffix surround the
// IN list of role_id values to read each named role's visible clients in id order.
var selectRoleVisibleClientsByRoleIDsPrefix = statement{
	sqlite:   "SELECT " + roleVisibleClientColumns.sqlite + " FROM roles_visible_clients WHERE ",
	mysql:    "SELECT " + roleVisibleClientColumns.mysql + " FROM roles_visible_clients WHERE ",
	postgres: "SELECT " + roleVisibleClientColumns.postgres + " FROM roles_visible_clients WHERE ",
	mssql:    "SELECT " + roleVisibleClientColumns.mssql + " FROM roles_visible_clients WHERE ",
}

var selectRoleVisibleClientsByRoleIDsSuffix = statement{
	sqlite:   " ORDER BY id",
	mysql:    " ORDER BY id",
	postgres: " ORDER BY id",
	mssql:    " ORDER BY id",
}

var selectRoleVisibleClientsByClientID = statement{
	sqlite:   "SELECT " + roleVisibleClientColumns.sqlite + " FROM roles_visible_clients WHERE client_id = ? ORDER BY id",
	mysql:    "SELECT " + roleVisibleClientColumns.mysql + " FROM roles_visible_clients WHERE client_id = ? ORDER BY id",
	postgres: "SELECT " + roleVisibleClientColumns.postgres + " FROM roles_visible_clients WHERE client_id = $1 ORDER BY id",
	mssql:    "SELECT " + roleVisibleClientColumns.mssql + " FROM roles_visible_clients WHERE client_id = @p1 ORDER BY id",
}

var deleteRoleVisibleClient = statement{
	sqlite:   "DELETE FROM roles_visible_clients WHERE id = ?",
	mysql:    "DELETE FROM roles_visible_clients WHERE id = ?",
	postgres: "DELETE FROM roles_visible_clients WHERE id = $1",
	mssql:    "DELETE FROM roles_visible_clients WHERE id = @p1",
}

func (d *Database) CreateRoleVisibleClient(ctx context.Context, tx *sql.Tx, link *record.RoleVisibleClient) error {
	if link.RoleID == 0 {
		return errs.New("can't create role visible client with role_id 0")
	}
	if link.ClientID == 0 {
		return errs.New("can't create role visible client with client_id 0")
	}

	originalCreatedAt := link.CreatedAt
	link.CreatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

	id, err := d.insert(ctx, tx, insertRoleVisibleClient, "role visible client",
		link.CreatedAt, link.RoleID, link.ClientID)
	if err != nil {
		link.CreatedAt = originalCreatedAt
		return err
	}

	link.ID = id
	return nil
}

func (d *Database) GetRoleVisibleClientByID(ctx context.Context, tx *sql.Tx, roleVisibleClientID int64) (*record.RoleVisibleClient, error) {
	return queryOne(ctx, d, tx, selectRoleVisibleClientByID.text(d.Dialect), []any{roleVisibleClientID},
		scanRoleVisibleClient, "role visible client")
}

func (d *Database) GetRoleVisibleClientByRoleIDAndClientID(ctx context.Context, tx *sql.Tx, roleID, clientID int64) (*record.RoleVisibleClient, error) {
	return queryOne(ctx, d, tx, selectRoleVisibleClientByRoleIDAndClientID.text(d.Dialect),
		[]any{roleID, clientID}, scanRoleVisibleClient, "role visible client")
}

func (d *Database) GetRoleVisibleClientsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RoleVisibleClient, error) {
	return queryAll(ctx, d, tx, nil, selectRoleVisibleClientsByRoleID.text(d.Dialect), []any{roleID},
		scanRoleVisibleClient, "role visible client")
}

func (d *Database) GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error) {
	if len(roleIDs) == 0 {
		return nil, nil
	}

	var links []record.RoleVisibleClient
	err := forEachIDBatch(roleIDs, func(batch []int64) error {
		query := selectRoleVisibleClientsByRoleIDsPrefix.text(d.Dialect) +
			inList(d.Dialect, "role_id", 1, len(batch)) +
			selectRoleVisibleClientsByRoleIDsSuffix.text(d.Dialect)
		var err error
		links, err = queryAll(ctx, d, tx, links, query, int64Args(batch),
			scanRoleVisibleClient, "role visible client")
		return err
	})
	if err != nil {
		return nil, err
	}

	return links, nil
}

func (d *Database) GetRoleVisibleClientsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.RoleVisibleClient, error) {
	return queryAll(ctx, d, tx, nil, selectRoleVisibleClientsByClientID.text(d.Dialect), []any{clientID},
		scanRoleVisibleClient, "role visible client")
}

func (d *Database) DeleteRoleVisibleClient(ctx context.Context, tx *sql.Tx, roleVisibleClientID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteRoleVisibleClient.text(d.Dialect), roleVisibleClientID)
	if err != nil {
		return errs.Wrap(err, "unable to delete role visible client")
	}
	return nil
}
