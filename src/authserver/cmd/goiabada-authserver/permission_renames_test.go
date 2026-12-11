package main

import (
	"context"
	"database/sql"
	"log/slog"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each start of the auth server logs one Warn record per permission_renames row whose permission
// still exists, naming old_scope, new_scope and renamed_at, and none for a row whose permission
// has been deleted (#1126 decision 19).

type stubPermissionRenameReader struct {
	renames           []record.PermissionRename
	renamesErr        error
	permissions       []record.Permission
	permissionsErr    error
	permissionsCalled bool
}

func (s *stubPermissionRenameReader) GetAllPermissionRenames(context.Context, *sql.Tx) ([]record.PermissionRename, error) {
	return s.renames, s.renamesErr
}

func (s *stubPermissionRenameReader) GetPermissionsByIDs(context.Context, *sql.Tx, []int64) ([]record.Permission, error) {
	s.permissionsCalled = true
	return s.permissions, s.permissionsErr
}

func TestLogPermissionRenames_OneWarningPerExistingRenamedPermission(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	firstTime := time.Date(2026, 12, 10, 8, 15, 0, 0, time.UTC)
	secondTime := time.Date(2026, 12, 10, 8, 15, 1, 0, time.UTC)
	thirdTime := time.Date(2026, 12, 10, 8, 15, 2, 0, time.UTC)

	reader := &stubPermissionRenameReader{
		renames: []record.PermissionRename{
			{
				ID:                      1,
				PermissionID:            101,
				OldPermissionIdentifier: "read-users",
				NewPermissionIdentifier: "read-users-custom",
				RenamedAt:               firstTime,
			},
			{
				ID:                      2,
				PermissionID:            102,
				OldPermissionIdentifier: "manage-roles",
				NewPermissionIdentifier: "manage-roles-custom",
				RenamedAt:               secondTime,
			},
			{
				ID:                      3,
				PermissionID:            103,
				OldPermissionIdentifier: "read-clients",
				NewPermissionIdentifier: "read-clients-custom-103",
				RenamedAt:               thirdTime,
			},
		},
		// Permission 102 was deleted after the upgrade; 101 and 103 still exist.
		permissions: []record.Permission{
			{ID: 101, PermissionIdentifier: "read-users-custom"},
			{ID: 103, PermissionIdentifier: "read-clients-custom-103"},
		},
	}

	logPermissionRenames(context.Background(), reader)

	records := logs.Records()
	require.Len(t, records, 2, "one warning per rename row whose permission still exists, none for the deleted one")
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Equal(t, "authserver:read-users", records[0].Attrs["old_scope"])
	assert.Equal(t, "authserver:read-users-custom", records[0].Attrs["new_scope"])
	assert.Equal(t, firstTime, records[0].Attrs["renamed_at"])

	assert.Equal(t, slog.LevelWarn, records[1].Level)
	assert.Equal(t, "authserver:read-clients", records[1].Attrs["old_scope"])
	assert.Equal(t, "authserver:read-clients-custom-103", records[1].Attrs["new_scope"])
	assert.Equal(t, thirdTime, records[1].Attrs["renamed_at"])
}

func TestLogPermissionRenames_NothingToReport(t *testing.T) {
	t.Run("no rename rows makes no permission lookup and logs nothing", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		reader := &stubPermissionRenameReader{}

		logPermissionRenames(context.Background(), reader)

		assert.Empty(t, logs.Records())
		assert.False(t, reader.permissionsCalled)
	})

	t.Run("all renamed permissions deleted logs nothing", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		reader := &stubPermissionRenameReader{
			renames: []record.PermissionRename{
				{
					ID:                      1,
					PermissionID:            201,
					OldPermissionIdentifier: "read-users",
					NewPermissionIdentifier: "read-users-custom",
					RenamedAt:               time.Date(2026, 12, 10, 8, 15, 0, 0, time.UTC),
				},
			},
		}

		logPermissionRenames(context.Background(), reader)

		assert.Empty(t, logs.Records())
	})
}

func TestLogPermissionRenames_FailedReadIsReported(t *testing.T) {
	t.Run("renames read fails", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		reader := &stubPermissionRenameReader{renamesErr: errs.New("database unreachable")}

		logPermissionRenames(context.Background(), reader)

		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, slog.LevelWarn, records[0].Level)
		assert.Contains(t, logs.Text(), "database unreachable")
	})

	t.Run("permissions read fails", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		reader := &stubPermissionRenameReader{
			renames: []record.PermissionRename{
				{
					ID:                      1,
					PermissionID:            301,
					OldPermissionIdentifier: "read-users",
					NewPermissionIdentifier: "read-users-custom",
					RenamedAt:               time.Date(2026, 12, 10, 8, 15, 0, 0, time.UTC),
				},
			},
			permissionsErr: errs.New("permissions query failed"),
		}

		logPermissionRenames(context.Background(), reader)

		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, slog.LevelWarn, records[0].Level)
		assert.Contains(t, logs.Text(), "permissions query failed")
	})
}
