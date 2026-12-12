package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every change to who is an administrator is alertable: a grant or revocation of an administrative
// permission, on a user, a group or a client, and a user joining or leaving a group that holds one,
// leaves one administrative_permission_changed row beside the rows the write already left. The
// client permission save's own row names what it granted and revoked. Deleting an administrative
// group keeps its own row alone (#402 decision 6).

// auditRows is the rows of event one request left, details decoded.
func auditRows(t *testing.T, readerToken, event, requestID string) []map[string]any {
	t.Helper()
	logs := requireAuditLogs(t, readerToken, "auditEvent="+url.QueryEscape(event)+"&requestId="+url.QueryEscape(requestID))
	var rows []map[string]any
	for _, entry := range logs.AuditLogs {
		var details map[string]any
		require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
		rows = append(rows, details)
	}
	return rows
}

// withUserIDForAUserTarget is want with the user_id a user target's row carries beside target_id,
// and want unchanged for a group or a client (#780 decision 5).
func withUserIDForAUserTarget(want map[string]any, kind string, targetID int64) map[string]any {
	if kind == "user" {
		want["user_id"] = float64(targetID)
	}
	return want
}

// administrativeChangeRows is the administrative_permission_changed rows one request left.
func administrativeChangeRows(t *testing.T, readerToken, requestID string) []map[string]any {
	t.Helper()
	return auditRows(t, readerToken, "administrative_permission_changed", requestID)
}

func TestAdministrativePermissionChanged_GrantingAndRevokingAnAdministrativePermissionIsRecorded(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, manageClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClient.ID) })

	for _, target := range grantCeilingTargets {
		t.Run(target.kind, func(t *testing.T) {
			targetID := target.create(t)
			manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)
			manageClients := authServerPermissionID(t, builtin.ManageClientsPermissionIdentifier)
			manageAccount := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)

			// Granting manage and manage-clients beside manage-account, which is not administrative.
			resp, requestID := putPermissions(t, manageToken, target.path(targetID), []int64{manage, manageAccount, manageClients}, []int64{})
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			rows := administrativeChangeRows(t, manageToken, requestID)
			require.Len(t, rows, 1, "one row for the grant")
			wantGranted := withUserIDForAUserTarget(map[string]any{
				"change":                 "granted",
				"target_kind":            target.kind,
				"target_id":              float64(targetID),
				"permission_identifiers": []any{"authserver:manage", "authserver:manage-clients"},
				"logged_in_user":         manageClient.ClientIdentifier,
			}, target.kind, targetID)
			if target.kind == "group" {
				wantGranted["user_count"] = float64(0)
				wantGranted["client_count"] = float64(0)
			}
			assert.Equal(t, wantGranted, rows[0])

			// Revoking manage and keeping the rest.
			resp, requestID = putPermissions(t, manageToken, target.path(targetID),
				[]int64{manageAccount, manageClients}, []int64{manage, manageAccount, manageClients})
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			rows = administrativeChangeRows(t, manageToken, requestID)
			require.Len(t, rows, 1, "one row for the revocation")
			wantRevoked := withUserIDForAUserTarget(map[string]any{
				"change":                 "revoked",
				"target_kind":            target.kind,
				"target_id":              float64(targetID),
				"permission_identifiers": []any{"authserver:manage"},
				"logged_in_user":         manageClient.ClientIdentifier,
			}, target.kind, targetID)
			if target.kind == "group" {
				wantRevoked["user_count"] = float64(0)
				wantRevoked["client_count"] = float64(0)
			}
			assert.Equal(t, wantRevoked, rows[0])
		})
	}
}

// The new row is written beside the save's own rows, never instead of them, so a filter on those
// still sees every grant.
func TestAdministrativePermissionChanged_TheSavesOwnRowsAreStillWritten(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, manageClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClient.ID) })

	ownEvent := map[string]string{
		"user":   "added_user_permission",
		"group":  "added_group_permission",
		"client": "updated_client_permissions",
	}
	for _, target := range grantCeilingTargets {
		t.Run(target.kind, func(t *testing.T) {
			targetID := target.create(t)
			manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

			resp, requestID := putPermissions(t, manageToken, target.path(targetID), []int64{manage}, []int64{})
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			assert.Len(t, auditRows(t, manageToken, ownEvent[target.kind], requestID), 1)
			assert.Len(t, administrativeChangeRows(t, manageToken, requestID), 1)
		})
	}
}

// A save changing only permissions that are not administrative leaves no
// administrative_permission_changed row, whoever makes it.
func TestAdministrativePermissionChanged_AnOrdinaryChangeIsNotRecorded(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, manageClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClient.ID) })

	authServer, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	custom := createTestPermission(t, authServer.ID, "alert-custom-"+strings.ToLower(fake.LetterN(6)), "An operator's own permission")
	t.Cleanup(func() { _ = database.DeletePermission(context.Background(), nil, custom.ID) })
	manageAccount := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)

	for _, target := range grantCeilingTargets {
		granularToken, caller := createClientWithGranularScope(t, target.granularScope)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, caller.ID) })

		for _, token := range []struct{ name, value string }{{"manage", manageToken}, {"granular", granularToken}} {
			t.Run(target.kind+"/"+token.name, func(t *testing.T) {
				targetID := target.create(t)

				resp, requestID := putPermissions(t, token.value, target.path(targetID), []int64{manageAccount, custom.ID}, []int64{})
				_ = resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Empty(t, administrativeChangeRows(t, manageToken, requestID))

				resp, requestID = putPermissions(t, token.value, target.path(targetID), []int64{}, []int64{manageAccount, custom.ID})
				_ = resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Empty(t, administrativeChangeRows(t, manageToken, requestID))
			})
		}
	}
}

// updated_client_permissions names the permissions the save granted and those it revoked, where it
// named only the client, so a grant of authserver:manage to a client says which permission it was.
func TestAdministrativePermissionChanged_TheClientPermissionsRowNamesWhatChanged(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, manageClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClient.ID) })

	target := grantCeilingTargets[2]
	require.Equal(t, "client", target.kind)
	targetID := target.create(t)
	manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)
	manageAccount := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)
	adminRead := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
	target.grant(t, targetID, adminRead)
	target.grant(t, targetID, manageAccount)

	resp, requestID := putPermissions(t, manageToken, target.path(targetID), []int64{manage, manageAccount}, []int64{adminRead, manageAccount})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	rows := auditRows(t, manageToken, "updated_client_permissions", requestID)
	require.Len(t, rows, 1)
	assert.Equal(t, map[string]any{
		"client_id":              float64(targetID),
		"granted_permission_ids": []any{float64(manage)},
		"revoked_permission_ids": []any{float64(adminRead)},
		"logged_in_user":         manageClient.ClientIdentifier,
	}, rows[0])
}

// Joining or leaving an administrative group grants or revokes what it holds, so each of the four
// membership changes leaves one row naming the user, the group and the group's administrative
// permissions, not its other one. A group holding none leaves no row.
func TestAdministrativePermissionChanged_MovingAUserThroughAnAdministrativeGroupIsRecorded(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, manageClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClient.ID) })

	change := map[string]string{
		"PUT users groups joining": "granted",
		"PUT users groups leaving": "revoked",
		"POST group members":       "granted",
		"DELETE group member":      "revoked",
	}
	for _, membership := range membershipCeilingChanges {
		if membership.targetKind != "user" {
			continue
		}
		t.Run(membership.name, func(t *testing.T) {
			require.Contains(t, change, membership.name)
			userID := newMembershipUser(t)
			groupID := newGroupHolding(t,
				authServerPermissionID(t, builtin.ManageUsersPermissionIdentifier),
				authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
			membership.prepare(t, userID, groupID)

			resp, requestID := membership.send(t, manageToken, userID, groupID)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.Less(t, resp.StatusCode, 300, string(body))
			require.True(t, membership.done(t, userID, groupID))

			rows := administrativeChangeRows(t, manageToken, requestID)
			require.Len(t, rows, 1)
			assert.Equal(t, map[string]any{
				"change":                 change[membership.name],
				"target_kind":            "user",
				"target_id":              float64(userID),
				"user_id":                float64(userID),
				"group_id":               float64(groupID),
				"permission_identifiers": []any{"authserver:manage-users"},
				"logged_in_user":         manageClient.ClientIdentifier,
			}, rows[0])
		})

		t.Run(membership.name+"/ordinary group", func(t *testing.T) {
			userID := newMembershipUser(t)
			groupID := ordinaryGroup(t)
			membership.prepare(t, userID, groupID)

			resp, requestID := membership.send(t, manageToken, userID, groupID)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.Less(t, resp.StatusCode, 300, string(body))
			assert.Empty(t, administrativeChangeRows(t, manageToken, requestID))
		})
	}
}

// Deleting an administrative group leaves deleted_group followed by one group-target
// administrative_permission_changed revocation with pre-deletion member counts, even for a
// users-only group (#1120 decision 15).
func TestAdministrativePermissionChanged_DeletingAnAdministrativeGroupRecordsRevocation(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, manageClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClient.ID) })

	t.Run("users-only group with direct administrative permission", func(t *testing.T) {
		userID := newMembershipUser(t)
		groupID := newGroupHolding(t, authServerPermissionID(t, builtin.ManagePermissionIdentifier))
		joinGroup(t, userID, groupID)

		resp, requestID := sendAdmin(t, manageToken, http.MethodDelete, fmt.Sprintf("/api/v1/admin/groups/%d", groupID), nil)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.Less(t, resp.StatusCode, 300, string(body))
		require.False(t, groupExists(t, groupID))

		assert.Len(t, auditRows(t, manageToken, "deleted_group", requestID), 1)
		rows := administrativeChangeRows(t, manageToken, requestID)
		require.Len(t, rows, 1)
		assert.Equal(t, map[string]any{
			"change":                 "revoked",
			"target_kind":            "group",
			"target_id":              float64(groupID),
			"permission_identifiers": []any{"authserver:manage"},
			"user_count":             float64(1),
			"client_count":           float64(0),
			"logged_in_user":         manageClient.ClientIdentifier,
		}, rows[0])
	})

	t.Run("mixed group holding administrative role reports counts and role_ids", func(t *testing.T) {
		ctx := context.Background()
		userID := newMembershipUser(t)
		memberClient := &record.Client{ClientIdentifier: "del-audit-client-" + fake.LetterN(8), Enabled: true}
		require.NoError(t, database.CreateClient(ctx, nil, memberClient))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, memberClient.ID) })

		adminRole := createTestRoleWithPermissions(t, authServerPermissionID(t, builtin.AdminReadPermissionIdentifier))
		group := createTestGroup(t)
		t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
		require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: adminRole.ID}))
		joinGroup(t, userID, group.ID)
		require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: memberClient.ID, GroupID: group.ID}))

		resp, requestID := sendAdmin(t, manageToken, http.MethodDelete, fmt.Sprintf("/api/v1/admin/groups/%d", group.ID), nil)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.Less(t, resp.StatusCode, 300, string(body))
		require.False(t, groupExists(t, group.ID))

		assert.Len(t, auditRows(t, manageToken, "deleted_group", requestID), 1)
		rows := administrativeChangeRows(t, manageToken, requestID)
		require.Len(t, rows, 1)
		assert.Equal(t, map[string]any{
			"change":                 "revoked",
			"target_kind":            "group",
			"target_id":              float64(group.ID),
			"permission_identifiers": []any{"authserver:admin-read"},
			"role_ids":               []any{float64(adminRole.ID)},
			"user_count":             float64(1),
			"client_count":           float64(1),
			"logged_in_user":         manageClient.ClientIdentifier,
		}, rows[0])
	})
}
