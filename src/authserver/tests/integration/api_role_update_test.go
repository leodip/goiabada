package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func roleAPICall(t *testing.T, accessToken, method, path string, body any) (int, map[string]any, string) {
	t.Helper()
	resp, requestID := sendAdmin(t, accessToken, method, path, body)
	defer func() { _ = resp.Body.Close() }()
	var answer map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&answer)
	return resp.StatusCode, answer, requestID
}

// Two editors open the same role over HTTP (#1151): A renames it, B submits a competing rename
// with description, switch and visibility changes against the old name and gets 409
// CONCURRENT_UPDATE with A's state preserved untouched, then B reads the refreshed role and saves
// an intentional edit using the current originals.
func TestAPIRoleUpdate_TwoEditorsPreventStaleRenameAndRetryAfterReview(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	role := createTestRoleWithPermissions(t)
	client := createTestClient(t, "role-vis-"+strings.ToLower(fake.LetterN(8)))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	rolePath := fmt.Sprintf("/api/v1/admin/roles/%d", role.ID)

	// Both editors read the same initial role.
	statusA, readA, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, statusA, "%v", readA)
	statusB, readB, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, statusB, "%v", readB)

	initialA := readA["role"].(map[string]any)
	initialB := readB["role"].(map[string]any)
	oldName := initialA["roleIdentifier"].(string)
	require.Equal(t, oldName, initialB["roleIdentifier"])
	require.Equal(t, "Integration test role", initialA["description"])
	require.Equal(t, true, initialA["includeInIdToken"])
	require.Equal(t, true, initialA["includeInAccessToken"])
	require.Equal(t, true, initialA["visibleToAllClients"])
	require.Equal(t, []any{}, initialA["clientIds"])

	// Editor A renames the role, omitting description, switches and visibility so they stay untouched.
	nameA := "role-a-" + strings.ToLower(fake.LetterN(8))
	status, body, _ := roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":         nameA,
		"expectedRoleIdentifier": oldName,
	})
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.Equal(t, nameA, body["role"].(map[string]any)["roleIdentifier"])
	assert.Equal(t, "Integration test role", body["role"].(map[string]any)["description"])

	// Editor B submits a competing rename with description, switch and visibility changes against
	// the old name while the other originals are still valid.
	nameB := "role-b-" + strings.ToLower(fake.LetterN(8))
	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":               nameB,
		"expectedRoleIdentifier":       oldName,
		"description":                  "Competing description",
		"expectedDescription":          initialB["description"],
		"includeInIdToken":             false,
		"expectedIncludeInIdToken":     true,
		"includeInAccessToken":         false,
		"expectedIncludeInAccessToken": true,
		"visibleToAllClients":          false,
		"clientIds":                    []int64{client.ID},
		"expectedVisibleToAllClients":  true,
		"expectedClientIds":            []int64{},
	})
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.NotContains(t, fmt.Sprint(body["error_description"]), nameA)

	// Read again: A's saved state is intact and none of B's edits were applied.
	status, refreshed, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, status, "%v", refreshed)
	afterConflict := refreshed["role"].(map[string]any)
	assert.Equal(t, nameA, afterConflict["roleIdentifier"])
	assert.Equal(t, "Integration test role", afterConflict["description"])
	assert.Equal(t, true, afterConflict["includeInIdToken"])
	assert.Equal(t, true, afterConflict["includeInAccessToken"])
	assert.Equal(t, true, afterConflict["visibleToAllClients"])
	assert.Equal(t, []any{}, afterConflict["clientIds"])

	// Legacy/unpaired switch requests return 400 VALIDATION_ERROR naming the missing field.
	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":         nameA,
		"expectedRoleIdentifier": nameA,
		"includeInAccessToken":   false,
	})
	require.Equal(t, http.StatusBadRequest, status, "%v", body)
	assert.Equal(t, "VALIDATION_ERROR", body["error_code"])
	assert.Equal(t, "/expectedIncludeInAccessToken", body["error_field"])

	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":           nameA,
		"expectedRoleIdentifier":   nameA,
		"expectedIncludeInIdToken": true,
	})
	require.Equal(t, http.StatusBadRequest, status, "%v", body)
	assert.Equal(t, "VALIDATION_ERROR", body["error_code"])
	assert.Equal(t, "/includeInIdToken", body["error_field"])

	// Editor B reviews the refreshed role and retries an intentional edit with the current originals.
	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":               nameA,
		"expectedRoleIdentifier":       nameA,
		"description":                  "Reviewed description",
		"expectedDescription":          afterConflict["description"],
		"includeInAccessToken":         false,
		"expectedIncludeInAccessToken": true,
		"visibleToAllClients":          false,
		"clientIds":                    []int64{client.ID},
		"expectedVisibleToAllClients":  true,
		"expectedClientIds":            []int64{},
	})
	require.Equal(t, http.StatusOK, status, "%v", body)

	// Read back and verify B's reviewed edit persisted.
	status, finalRead, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, status, "%v", finalRead)
	finalRole := finalRead["role"].(map[string]any)
	assert.Equal(t, nameA, finalRole["roleIdentifier"])
	assert.Equal(t, "Reviewed description", finalRole["description"])
	assert.Equal(t, true, finalRole["includeInIdToken"])
	assert.Equal(t, false, finalRole["includeInAccessToken"])
	assert.Equal(t, false, finalRole["visibleToAllClients"])
	assert.Equal(t, ids(client.ID), finalRole["clientIds"])

	// Stale expectedIncludeInAccessToken returns 409 CONCURRENT_UPDATE without modifying fields or updatedAt.
	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":               nameA,
		"expectedRoleIdentifier":       nameA,
		"description":                  "Should not save",
		"expectedDescription":          "Reviewed description",
		"includeInAccessToken":         false,
		"expectedIncludeInAccessToken": true,
	})
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.Equal(t, "This role's token settings changed after they were loaded. Nothing was saved: read the role again, review it and try again.", body["error_description"])

	status, afterAccessConflictRead, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, status, "%v", afterAccessConflictRead)
	assert.Equal(t, finalRole, afterAccessConflictRead["role"].(map[string]any))

	// Stale expectedIncludeInIdToken also returns 409 CONCURRENT_UPDATE after Editor A turns it off.
	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":           nameA,
		"expectedRoleIdentifier":   nameA,
		"includeInIdToken":         false,
		"expectedIncludeInIdToken": true,
	})
	require.Equal(t, http.StatusOK, status, "%v", body)

	// Read back the persisted role before the stale request so updatedAt reflects database precision
	// across SQLite, PostgreSQL, MySQL and SQL Server.
	status, afterIDOffRead, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, status, "%v", afterIDOffRead)
	afterIDOffRole := afterIDOffRead["role"].(map[string]any)
	require.NotEmpty(t, afterIDOffRole["updatedAt"])

	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":           nameA,
		"expectedRoleIdentifier":   nameA,
		"includeInIdToken":         false,
		"expectedIncludeInIdToken": true,
	})
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.Equal(t, "This role's token settings changed after they were loaded. Nothing was saved: read the role again, review it and try again.", body["error_description"])

	// Verify nothing changed on the refused request (including updatedAt) and omitted switches
	// preserve concurrent switch values when updating description.
	status, checkRead, _ := roleAPICall(t, accessToken, http.MethodGet, rolePath, nil)
	require.Equal(t, http.StatusOK, status, "%v", checkRead)
	checkRole := checkRead["role"].(map[string]any)
	assert.Equal(t, "Reviewed description", checkRole["description"])
	assert.Equal(t, false, checkRole["includeInIdToken"])
	assert.Equal(t, false, checkRole["includeInAccessToken"])
	assert.Equal(t, afterIDOffRole["updatedAt"], checkRole["updatedAt"])
	assert.Equal(t, afterIDOffRole, checkRole)

	// Updating only description (omitting both switch pairs) preserves both false switches;
	// line-ending-only description mismatch still returns 409 CONCURRENT_UPDATE.
	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":         nameA,
		"expectedRoleIdentifier": nameA,
		"description":            "Line 1\nLine 2",
		"expectedDescription":    "Reviewed description",
	})
	require.Equal(t, http.StatusOK, status, "%v", body)
	assert.Equal(t, false, body["role"].(map[string]any)["includeInIdToken"])
	assert.Equal(t, false, body["role"].(map[string]any)["includeInAccessToken"])

	status, body, _ = roleAPICall(t, accessToken, http.MethodPut, rolePath, map[string]any{
		"roleIdentifier":         nameA,
		"expectedRoleIdentifier": nameA,
		"description":            "Should fail on CRLF vs LF",
		"expectedDescription":    "Line 1\r\nLine 2",
	})
	require.Equal(t, http.StatusConflict, status, "%v", body)
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
}
