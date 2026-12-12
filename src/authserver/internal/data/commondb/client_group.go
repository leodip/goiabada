package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// Client memberships in groups (#1120 decision 2). A membership is created and deleted, never
// rewritten, so there is no whole-row UPDATE.

// clientGroupColumns is the clients_groups table as scanClientGroup reads it.
var clientGroupColumns = columnList{
	sqlite:   "id, created_at, updated_at, client_id, group_id",
	mysql:    "id, created_at, updated_at, client_id, group_id",
	postgres: "id, created_at, updated_at, client_id, group_id",
	mssql:    "id, created_at, updated_at, client_id, group_id",
}

// scanClientGroup reads one row selected with clientGroupColumns.
func scanClientGroup(row rowScanner, clientGroup *record.ClientGroup) error {
	return row.Scan(
		&clientGroup.ID,
		&clientGroup.CreatedAt,
		&clientGroup.UpdatedAt,
		&clientGroup.ClientID,
		&clientGroup.GroupID,
	)
}

var insertClientGroup = statement{
	sqlite:   "INSERT INTO clients_groups (created_at, updated_at, client_id, group_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO clients_groups (created_at, updated_at, client_id, group_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO clients_groups (created_at, updated_at, client_id, group_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO clients_groups (created_at, updated_at, client_id, group_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectClientGroupByID = statement{
	sqlite:   "SELECT " + clientGroupColumns.sqlite + " FROM clients_groups WHERE id = ?",
	mysql:    "SELECT " + clientGroupColumns.mysql + " FROM clients_groups WHERE id = ?",
	postgres: "SELECT " + clientGroupColumns.postgres + " FROM clients_groups WHERE id = $1",
	mssql:    "SELECT " + clientGroupColumns.mssql + " FROM clients_groups WHERE id = @p1",
}

var selectClientGroupByClientIDAndGroupID = statement{
	sqlite:   "SELECT " + clientGroupColumns.sqlite + " FROM clients_groups WHERE client_id = ? AND group_id = ?",
	mysql:    "SELECT " + clientGroupColumns.mysql + " FROM clients_groups WHERE client_id = ? AND group_id = ?",
	postgres: "SELECT " + clientGroupColumns.postgres + " FROM clients_groups WHERE client_id = $1 AND group_id = $2",
	mssql:    "SELECT " + clientGroupColumns.mssql + " FROM clients_groups WHERE client_id = @p1 AND group_id = @p2",
}

var selectClientGroupsByClientID = statement{
	sqlite:   "SELECT " + clientGroupColumns.sqlite + " FROM clients_groups WHERE client_id = ? ORDER BY id",
	mysql:    "SELECT " + clientGroupColumns.mysql + " FROM clients_groups WHERE client_id = ? ORDER BY id",
	postgres: "SELECT " + clientGroupColumns.postgres + " FROM clients_groups WHERE client_id = $1 ORDER BY id",
	mssql:    "SELECT " + clientGroupColumns.mssql + " FROM clients_groups WHERE client_id = @p1 ORDER BY id",
}

// selectClientGroupsByClientIDsPrefix and selectClientGroupsByClientIDsSuffix surround the IN list
// of client_id values to read each named client's memberships in id order.
var selectClientGroupsByClientIDsPrefix = statement{
	sqlite:   "SELECT " + clientGroupColumns.sqlite + " FROM clients_groups WHERE ",
	mysql:    "SELECT " + clientGroupColumns.mysql + " FROM clients_groups WHERE ",
	postgres: "SELECT " + clientGroupColumns.postgres + " FROM clients_groups WHERE ",
	mssql:    "SELECT " + clientGroupColumns.mssql + " FROM clients_groups WHERE ",
}

var selectClientGroupsByClientIDsSuffix = statement{
	sqlite:   " ORDER BY id",
	mysql:    " ORDER BY id",
	postgres: " ORDER BY id",
	mssql:    " ORDER BY id",
}

var deleteClientGroup = statement{
	sqlite:   "DELETE FROM clients_groups WHERE id = ?",
	mysql:    "DELETE FROM clients_groups WHERE id = ?",
	postgres: "DELETE FROM clients_groups WHERE id = $1",
	mssql:    "DELETE FROM clients_groups WHERE id = @p1",
}

func (d *Database) CreateClientGroup(ctx context.Context, tx *sql.Tx, clientGroup *record.ClientGroup) error {
	if clientGroup.ClientID == 0 {
		return errs.New("can't create clientGroup with client_id 0")
	}
	if clientGroup.GroupID == 0 {
		return errs.New("can't create clientGroup with group_id 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := clientGroup.CreatedAt
	originalUpdatedAt := clientGroup.UpdatedAt
	clientGroup.CreatedAt = sql.NullTime{Time: now, Valid: true}
	clientGroup.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertClientGroup, "clientGroup",
		clientGroup.CreatedAt, clientGroup.UpdatedAt, clientGroup.ClientID, clientGroup.GroupID)
	if err != nil {
		clientGroup.CreatedAt = originalCreatedAt
		clientGroup.UpdatedAt = originalUpdatedAt
		return err
	}

	clientGroup.ID = id
	return nil
}

func (d *Database) GetClientGroupByID(ctx context.Context, tx *sql.Tx, clientGroupID int64) (*record.ClientGroup, error) {
	return queryOne(ctx, d, tx, selectClientGroupByID.text(d.Dialect), []any{clientGroupID},
		scanClientGroup, "clientGroup")
}

func (d *Database) GetClientGroupByClientIDAndGroupID(ctx context.Context, tx *sql.Tx, clientID, groupID int64) (*record.ClientGroup, error) {
	return queryOne(ctx, d, tx, selectClientGroupByClientIDAndGroupID.text(d.Dialect),
		[]any{clientID, groupID}, scanClientGroup, "clientGroup")
}

func (d *Database) GetClientGroupsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientGroup, error) {
	return queryAll(ctx, d, tx, nil, selectClientGroupsByClientID.text(d.Dialect), []any{clientID},
		scanClientGroup, "clientGroup")
}

func (d *Database) GetClientGroupsByClientIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.ClientGroup, error) {
	if len(clientIDs) == 0 {
		return nil, nil
	}

	var clientGroups []record.ClientGroup
	err := forEachIDBatch(clientIDs, func(batch []int64) error {
		query := selectClientGroupsByClientIDsPrefix.text(d.Dialect) +
			inList(d.Dialect, "client_id", 1, len(batch)) +
			selectClientGroupsByClientIDsSuffix.text(d.Dialect)
		var err error
		clientGroups, err = queryAll(ctx, d, tx, clientGroups, query, int64Args(batch),
			scanClientGroup, "clientGroup")
		return err
	})
	if err != nil {
		return nil, err
	}

	return clientGroups, nil
}

func (d *Database) DeleteClientGroup(ctx context.Context, tx *sql.Tx, clientGroupID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteClientGroup.text(d.Dialect), clientGroupID)
	if err != nil {
		return errs.Wrap(err, "unable to delete clientGroup")
	}
	return nil
}
