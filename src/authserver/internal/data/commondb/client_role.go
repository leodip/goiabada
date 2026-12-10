package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// clientRoleColumns is the clients_roles table as scanClientRole reads it.
var clientRoleColumns = columnList{
	sqlite:   "id, created_at, updated_at, client_id, role_id",
	mysql:    "id, created_at, updated_at, client_id, role_id",
	postgres: "id, created_at, updated_at, client_id, role_id",
	mssql:    "id, created_at, updated_at, client_id, role_id",
}

// scanClientRole reads one row selected with clientRoleColumns.
func scanClientRole(row rowScanner, clientRole *record.ClientRole) error {
	return row.Scan(
		&clientRole.ID,
		&clientRole.CreatedAt,
		&clientRole.UpdatedAt,
		&clientRole.ClientID,
		&clientRole.RoleID,
	)
}

var insertClientRole = statement{
	sqlite:   "INSERT INTO clients_roles (created_at, updated_at, client_id, role_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO clients_roles (created_at, updated_at, client_id, role_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO clients_roles (created_at, updated_at, client_id, role_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO clients_roles (created_at, updated_at, client_id, role_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectClientRoleByID = statement{
	sqlite:   "SELECT " + clientRoleColumns.sqlite + " FROM clients_roles WHERE id = ?",
	mysql:    "SELECT " + clientRoleColumns.mysql + " FROM clients_roles WHERE id = ?",
	postgres: "SELECT " + clientRoleColumns.postgres + " FROM clients_roles WHERE id = $1",
	mssql:    "SELECT " + clientRoleColumns.mssql + " FROM clients_roles WHERE id = @p1",
}

var selectClientRoleByClientIDAndRoleID = statement{
	sqlite:   "SELECT " + clientRoleColumns.sqlite + " FROM clients_roles WHERE client_id = ? AND role_id = ?",
	mysql:    "SELECT " + clientRoleColumns.mysql + " FROM clients_roles WHERE client_id = ? AND role_id = ?",
	postgres: "SELECT " + clientRoleColumns.postgres + " FROM clients_roles WHERE client_id = $1 AND role_id = $2",
	mssql:    "SELECT " + clientRoleColumns.mssql + " FROM clients_roles WHERE client_id = @p1 AND role_id = @p2",
}

var selectClientRolesByClientID = statement{
	sqlite:   "SELECT " + clientRoleColumns.sqlite + " FROM clients_roles WHERE client_id = ?",
	mysql:    "SELECT " + clientRoleColumns.mysql + " FROM clients_roles WHERE client_id = ?",
	postgres: "SELECT " + clientRoleColumns.postgres + " FROM clients_roles WHERE client_id = $1",
	mssql:    "SELECT " + clientRoleColumns.mssql + " FROM clients_roles WHERE client_id = @p1",
}

// selectClientRolesWhere is completed by an IN list of client ids.
var selectClientRolesWhere = statement{
	sqlite:   "SELECT " + clientRoleColumns.sqlite + " FROM clients_roles WHERE ",
	mysql:    "SELECT " + clientRoleColumns.mysql + " FROM clients_roles WHERE ",
	postgres: "SELECT " + clientRoleColumns.postgres + " FROM clients_roles WHERE ",
	mssql:    "SELECT " + clientRoleColumns.mssql + " FROM clients_roles WHERE ",
}

var deleteClientRole = statement{
	sqlite:   "DELETE FROM clients_roles WHERE id = ?",
	mysql:    "DELETE FROM clients_roles WHERE id = ?",
	postgres: "DELETE FROM clients_roles WHERE id = $1",
	mssql:    "DELETE FROM clients_roles WHERE id = @p1",
}

func (d *Database) CreateClientRole(ctx context.Context, tx *sql.Tx, clientRole *record.ClientRole) error {
	if clientRole.ClientID == 0 {
		return errs.New("can't create clientRole with client_id 0")
	}
	if clientRole.RoleID == 0 {
		return errs.New("can't create clientRole with role_id 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := clientRole.CreatedAt
	originalUpdatedAt := clientRole.UpdatedAt
	clientRole.CreatedAt = sql.NullTime{Time: now, Valid: true}
	clientRole.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertClientRole, "clientRole",
		clientRole.CreatedAt, clientRole.UpdatedAt, clientRole.ClientID, clientRole.RoleID)
	if err != nil {
		clientRole.CreatedAt = originalCreatedAt
		clientRole.UpdatedAt = originalUpdatedAt
		return err
	}

	clientRole.ID = id
	return nil
}

func (d *Database) GetClientRoleByID(ctx context.Context, tx *sql.Tx, clientRoleID int64) (*record.ClientRole, error) {
	return queryOne(ctx, d, tx, selectClientRoleByID.text(d.Dialect), []any{clientRoleID},
		scanClientRole, "clientRole")
}

func (d *Database) GetClientRoleByClientIDAndRoleID(ctx context.Context, tx *sql.Tx, clientID, roleID int64) (*record.ClientRole, error) {
	return queryOne(ctx, d, tx, selectClientRoleByClientIDAndRoleID.text(d.Dialect),
		[]any{clientID, roleID}, scanClientRole, "clientRole")
}

func (d *Database) GetClientRolesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientRole, error) {
	return queryAll(ctx, d, tx, nil, selectClientRolesByClientID.text(d.Dialect), []any{clientID},
		scanClientRole, "clientRole")
}

func (d *Database) GetClientRolesByClientIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.ClientRole, error) {
	if len(clientIDs) == 0 {
		return nil, nil
	}

	var clientRoles []record.ClientRole
	err := forEachIDBatch(clientIDs, func(batch []int64) error {
		query := selectClientRolesWhere.text(d.Dialect) + inList(d.Dialect, "client_id", 1, len(batch))
		var err error
		clientRoles, err = queryAll(ctx, d, tx, clientRoles, query, int64Args(batch),
			scanClientRole, "clientRole")
		return err
	})
	if err != nil {
		return nil, err
	}

	return clientRoles, nil
}

func (d *Database) DeleteClientRole(ctx context.Context, tx *sql.Tx, clientRoleID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteClientRole.text(d.Dialect), clientRoleID)
	if err != nil {
		return errs.Wrap(err, "unable to delete clientRole")
	}
	return nil
}
