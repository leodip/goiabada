package main

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
)

// permissionRenameReader is what the start reads recorded permission renames and their current
// permission rows from. data.Database satisfies it.
type permissionRenameReader interface {
	GetAllPermissionRenames(ctx context.Context, tx *sql.Tx) ([]record.PermissionRename, error)
	GetPermissionsByIDs(ctx context.Context, tx *sql.Tx, permissionIDs []int64) ([]record.Permission, error)
}

// logPermissionRenames writes one Warn record at each start for every permission_renames row whose
// permission still exists, naming old_scope, new_scope and renamed_at so operators see that
// applications asking for the old scope must ask for the new one (#1126 decision 19). A record row
// whose permission was deleted stays in permission_renames for the access-token check, and is not
// reported here. A failed read stops nothing.
func logPermissionRenames(ctx context.Context, reader permissionRenameReader) {
	renames, err := reader.GetAllPermissionRenames(ctx, nil)
	if err != nil {
		slog.WarnContext(ctx, "unable to read the permission renames, so they are not reported", "error", err)
		return
	}
	if len(renames) == 0 {
		return
	}

	seenIDs := make(map[int64]struct{}, len(renames))
	permissionIDs := make([]int64, 0, len(renames))
	for _, rename := range renames {
		if _, dup := seenIDs[rename.PermissionID]; dup {
			continue
		}
		seenIDs[rename.PermissionID] = struct{}{}
		permissionIDs = append(permissionIDs, rename.PermissionID)
	}

	existing, err := reader.GetPermissionsByIDs(ctx, nil, permissionIDs)
	if err != nil {
		slog.WarnContext(ctx, "unable to read the renamed permissions, so they are not reported", "error", err)
		return
	}
	exists := make(map[int64]struct{}, len(existing))
	for _, perm := range existing {
		exists[perm.ID] = struct{}{}
	}

	for _, rename := range renames {
		if _, ok := exists[rename.PermissionID]; !ok {
			continue
		}
		slog.WarnContext(ctx, "an upgrade renamed a custom authserver permission; applications asking for the old scope must ask for the new scope",
			"old_scope", builtin.AuthServerResourceIdentifier+":"+rename.OldPermissionIdentifier,
			"new_scope", builtin.AuthServerResourceIdentifier+":"+rename.NewPermissionIdentifier,
			"renamed_at", rename.RenamedAt.UTC())
	}
}
