package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// clientPermissionColumns is the clients_permissions table as scanClientPermission reads it.
var clientPermissionColumns = columnList{
	sqlite:   "id, created_at, updated_at, client_id, permission_id",
	mysql:    "id, created_at, updated_at, client_id, permission_id",
	postgres: "id, created_at, updated_at, client_id, permission_id",
	mssql:    "id, created_at, updated_at, client_id, permission_id",
}

// scanClientPermission reads one row selected with clientPermissionColumns.
func scanClientPermission(row rowScanner, clientPermission *record.ClientPermission) error {
	return row.Scan(
		&clientPermission.ID,
		&clientPermission.CreatedAt,
		&clientPermission.UpdatedAt,
		&clientPermission.ClientID,
		&clientPermission.PermissionID,
	)
}

var insertClientPermission = statement{
	sqlite:   "INSERT INTO clients_permissions (created_at, updated_at, client_id, permission_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO clients_permissions (created_at, updated_at, client_id, permission_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO clients_permissions (created_at, updated_at, client_id, permission_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO clients_permissions (created_at, updated_at, client_id, permission_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

// updateClientPermission writes the whole row but created_at, which is dont-update.
var updateClientPermission = statement{
	sqlite:   "UPDATE clients_permissions SET updated_at = ?, client_id = ?, permission_id = ? WHERE id = ?",
	mysql:    "UPDATE clients_permissions SET updated_at = ?, client_id = ?, permission_id = ? WHERE id = ?",
	postgres: "UPDATE clients_permissions SET updated_at = $1, client_id = $2, permission_id = $3 WHERE id = $4",
	mssql:    "UPDATE clients_permissions SET updated_at = @p1, client_id = @p2, permission_id = @p3 WHERE id = @p4",
}

var selectClientPermissionByID = statement{
	sqlite:   "SELECT " + clientPermissionColumns.sqlite + " FROM clients_permissions WHERE id = ?",
	mysql:    "SELECT " + clientPermissionColumns.mysql + " FROM clients_permissions WHERE id = ?",
	postgres: "SELECT " + clientPermissionColumns.postgres + " FROM clients_permissions WHERE id = $1",
	mssql:    "SELECT " + clientPermissionColumns.mssql + " FROM clients_permissions WHERE id = @p1",
}

var selectClientPermissionByClientIDAndPermissionID = statement{
	sqlite:   "SELECT " + clientPermissionColumns.sqlite + " FROM clients_permissions WHERE client_id = ? AND permission_id = ?",
	mysql:    "SELECT " + clientPermissionColumns.mysql + " FROM clients_permissions WHERE client_id = ? AND permission_id = ?",
	postgres: "SELECT " + clientPermissionColumns.postgres + " FROM clients_permissions WHERE client_id = $1 AND permission_id = $2",
	mssql:    "SELECT " + clientPermissionColumns.mssql + " FROM clients_permissions WHERE client_id = @p1 AND permission_id = @p2",
}

var selectClientPermissionsByClientID = statement{
	sqlite:   "SELECT " + clientPermissionColumns.sqlite + " FROM clients_permissions WHERE client_id = ?",
	mysql:    "SELECT " + clientPermissionColumns.mysql + " FROM clients_permissions WHERE client_id = ?",
	postgres: "SELECT " + clientPermissionColumns.postgres + " FROM clients_permissions WHERE client_id = $1",
	mssql:    "SELECT " + clientPermissionColumns.mssql + " FROM clients_permissions WHERE client_id = @p1",
}

var deleteClientPermission = statement{
	sqlite:   "DELETE FROM clients_permissions WHERE id = ?",
	mysql:    "DELETE FROM clients_permissions WHERE id = ?",
	postgres: "DELETE FROM clients_permissions WHERE id = $1",
	mssql:    "DELETE FROM clients_permissions WHERE id = @p1",
}

// selectClientPermissionScopes reads the distinct (resource_identifier, permission_identifier)
// pairs a client holds across all resources, directly, through any of its roles, or through any
// of its groups (the groups' own permissions or the groups' roles) (#969 decision 5, #1116
// decision 7, #1120 decision 3). Each UNION branch starts at client_id so it seeks
// idx_clients_permissions_client_id, idx_clients_groups_client_id and idx_clients_roles_client_id
// rather than scanning other clients' grants.
var selectClientPermissionScopes = statement{
	sqlite: "SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_permissions " +
		"INNER JOIN permissions ON permissions.id = clients_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_permissions.client_id = ? " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_permissions ON groups_permissions.group_id = clients_groups.group_id " +
		"INNER JOIN permissions ON permissions.id = groups_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = ? " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_roles " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = clients_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_roles.client_id = ? " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_roles ON groups_roles.group_id = clients_groups.group_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = groups_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = ?",
	mysql: "SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_permissions " +
		"INNER JOIN permissions ON permissions.id = clients_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_permissions.client_id = ? " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_permissions ON groups_permissions.group_id = clients_groups.group_id " +
		"INNER JOIN permissions ON permissions.id = groups_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = ? " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_roles " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = clients_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_roles.client_id = ? " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_roles ON groups_roles.group_id = clients_groups.group_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = groups_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = ?",
	postgres: "SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_permissions " +
		"INNER JOIN permissions ON permissions.id = clients_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_permissions.client_id = $1 " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_permissions ON groups_permissions.group_id = clients_groups.group_id " +
		"INNER JOIN permissions ON permissions.id = groups_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = $2 " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_roles " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = clients_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_roles.client_id = $3 " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_roles ON groups_roles.group_id = clients_groups.group_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = groups_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = $4",
	mssql: "SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_permissions " +
		"INNER JOIN permissions ON permissions.id = clients_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_permissions.client_id = @p1 " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_permissions ON groups_permissions.group_id = clients_groups.group_id " +
		"INNER JOIN permissions ON permissions.id = groups_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = @p2 " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_roles " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = clients_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_roles.client_id = @p3 " +
		"UNION " +
		"SELECT resources.resource_identifier, permissions.permission_identifier " +
		"FROM clients_groups " +
		"INNER JOIN groups_roles ON groups_roles.group_id = clients_groups.group_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = groups_roles.role_id " +
		"INNER JOIN permissions ON permissions.id = roles_permissions.permission_id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"WHERE clients_groups.client_id = @p4",
}

func (d *Database) CreateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error {

	if clientPermission.ClientID == 0 {
		return errs.New("can't create clientPermission with client_id 0")
	}

	if clientPermission.PermissionID == 0 {
		return errs.New("can't create clientPermission with permission_id 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := clientPermission.CreatedAt
	originalUpdatedAt := clientPermission.UpdatedAt
	clientPermission.CreatedAt = sql.NullTime{Time: now, Valid: true}
	clientPermission.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertClientPermission, "clientPermission",
		clientPermission.CreatedAt, clientPermission.UpdatedAt, clientPermission.ClientID, clientPermission.PermissionID)
	if err != nil {
		clientPermission.CreatedAt = originalCreatedAt
		clientPermission.UpdatedAt = originalUpdatedAt
		return err
	}

	clientPermission.ID = id
	return nil
}

func (d *Database) UpdateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error {

	if clientPermission.ID == 0 {
		return errs.New("can't update clientPermission with id 0")
	}

	originalUpdatedAt := clientPermission.UpdatedAt
	clientPermission.UpdatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

	_, err := d.ExecSQL(ctx, tx, updateClientPermission.text(d.Dialect),
		clientPermission.UpdatedAt, clientPermission.ClientID, clientPermission.PermissionID,
		clientPermission.ID)
	if err != nil {
		clientPermission.UpdatedAt = originalUpdatedAt
		return errs.Wrap(err, "unable to update clientPermission")
	}

	return nil
}

func (d *Database) GetClientPermissionByID(ctx context.Context, tx *sql.Tx, clientPermissionID int64) (*record.ClientPermission, error) {
	return queryOne(ctx, d, tx, selectClientPermissionByID.text(d.Dialect), []any{clientPermissionID},
		scanClientPermission, "clientPermission")
}

func (d *Database) GetClientPermissionByClientIDAndPermissionID(ctx context.Context, tx *sql.Tx, clientID, permissionID int64) (*record.ClientPermission, error) {
	return queryOne(ctx, d, tx, selectClientPermissionByClientIDAndPermissionID.text(d.Dialect),
		[]any{clientID, permissionID}, scanClientPermission, "clientPermission")
}

func (d *Database) GetClientPermissionsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientPermission, error) {
	return queryAll(ctx, d, tx, nil, selectClientPermissionsByClientID.text(d.Dialect), []any{clientID},
		scanClientPermission, "clientPermission")
}

func (d *Database) DeleteClientPermission(ctx context.Context, tx *sql.Tx, clientPermissionID int64) error {

	_, err := d.ExecSQL(ctx, tx, deleteClientPermission.text(d.Dialect), clientPermissionID)
	if err != nil {
		return errs.Wrap(err, "unable to delete clientPermission")
	}

	return nil
}

// GetClientPermissionScopes returns the distinct permission scopes (resource:permission) clientID
// holds across all resources, directly, through any of its roles, or through any of its groups
// (the groups' own permissions or the groups' roles), in one indexed read (#969 decision 5, #1116
// decision 7, #1120 decision 3).
func (d *Database) GetClientPermissionScopes(ctx context.Context, tx *sql.Tx, clientID int64) ([]string, error) {
	if clientID <= 0 {
		return nil, errs.New("client id must be greater than 0")
	}

	return queryAll(ctx, d, tx, nil, selectClientPermissionScopes.text(d.Dialect),
		[]any{clientID, clientID, clientID, clientID}, scanPermissionScope, "client permission scope")
}
