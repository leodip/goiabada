package commondb

import (
	"context"
	"database/sql"
	"sort"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// permissionRenameColumns is the permission_renames table as scanPermissionRename reads it.
var permissionRenameColumns = columnList{
	sqlite:   "id, permission_id, old_permission_identifier, new_permission_identifier, renamed_at",
	mysql:    "id, permission_id, old_permission_identifier, new_permission_identifier, renamed_at",
	postgres: "id, permission_id, old_permission_identifier, new_permission_identifier, renamed_at",
	mssql:    "id, permission_id, old_permission_identifier, new_permission_identifier, renamed_at",
}

// scanPermissionRename reads one row selected with permissionRenameColumns and normalizes
// RenamedAt to UTC so callers always receive the recorded instant in UTC on every engine.
func scanPermissionRename(row rowScanner, rename *record.PermissionRename) error {
	if err := row.Scan(
		&rename.ID,
		&rename.PermissionID,
		&rename.OldPermissionIdentifier,
		&rename.NewPermissionIdentifier,
		&rename.RenamedAt,
	); err != nil {
		return err
	}
	rename.RenamedAt = rename.RenamedAt.UTC()
	return nil
}

var selectAllPermissionRenames = statement{
	sqlite:   "SELECT " + permissionRenameColumns.sqlite + " FROM permission_renames ORDER BY id",
	mysql:    "SELECT " + permissionRenameColumns.mysql + " FROM permission_renames ORDER BY id",
	postgres: "SELECT " + permissionRenameColumns.postgres + " FROM permission_renames ORDER BY id",
	mssql:    "SELECT " + permissionRenameColumns.mssql + " FROM permission_renames ORDER BY id",
}

// selectPermissionRenamesWhere is completed by an IN list of old_permission_identifier values.
var selectPermissionRenamesWhere = statement{
	sqlite:   "SELECT " + permissionRenameColumns.sqlite + " FROM permission_renames WHERE ",
	mysql:    "SELECT " + permissionRenameColumns.mysql + " FROM permission_renames WHERE ",
	postgres: "SELECT " + permissionRenameColumns.postgres + " FROM permission_renames WHERE ",
	mssql:    "SELECT " + permissionRenameColumns.mssql + " FROM permission_renames WHERE ",
}

func (d *Database) GetAllPermissionRenames(ctx context.Context, tx *sql.Tx) ([]record.PermissionRename, error) {
	return queryAll(ctx, d, tx, nil, selectAllPermissionRenames.text(d.Dialect), nil,
		scanPermissionRename, "permission rename")
}

// GetPermissionRenamesByOldIdentifiers answers every permission rename whose
// old_permission_identifier matches one of oldIdentifiers exactly, in id order. Each returned row
// is compared in Go against the requested set so SQL Server trailing-space padding and NFC/NFD
// folding cannot match a different identifier (see engineFoldedTheMatch).
func (d *Database) GetPermissionRenamesByOldIdentifiers(ctx context.Context, tx *sql.Tx,
	oldIdentifiers []string) ([]record.PermissionRename, error) {

	unique := make([]string, 0, len(oldIdentifiers))
	wanted := make(map[string]struct{}, len(oldIdentifiers))
	for _, ident := range oldIdentifiers {
		if ident == "" {
			continue
		}
		if _, seen := wanted[ident]; seen {
			continue
		}
		wanted[ident] = struct{}{}
		unique = append(unique, ident)
	}
	if len(unique) == 0 {
		return nil, nil
	}

	var raw []record.PermissionRename
	for start := 0; start < len(unique); start += maxIDsPerStatement {
		end := start + maxIDsPerStatement
		if end > len(unique) {
			end = len(unique)
		}
		batch := unique[start:end]
		args := make([]any, len(batch))
		for i, ident := range batch {
			args[i] = ident
		}
		query := selectPermissionRenamesWhere.text(d.Dialect) +
			inList(d.Dialect, "old_permission_identifier", 1, len(batch)) + " ORDER BY id"
		var err error
		raw, err = queryAll(ctx, d, tx, raw, query, args, scanPermissionRename, "permission rename")
		if err != nil {
			return nil, err
		}
	}

	renames := make([]record.PermissionRename, 0, len(raw))
	for _, r := range raw {
		if _, ok := wanted[r.OldPermissionIdentifier]; !ok {
			continue
		}
		renames = append(renames, r)
	}
	if len(unique) > maxIDsPerStatement {
		sort.Slice(renames, func(i, j int) bool { return renames[i].ID < renames[j].ID })
	}
	return renames, nil
}
