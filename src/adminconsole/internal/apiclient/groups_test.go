package apiclient

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Seam 2 for the group family (#350).
//
// The console used to decode api.GroupResponse and rebuild a record.Group from it, field by field,
// in six methods. It hands the decoded response to the handlers now, so the decode is the only
// place a renamed json tag is still invisible. The bodies below are therefore written as literal
// JSON text rather than marshalled from the struct they check: a body produced by the same tags it
// is meant to hold proves nothing.
//
// serves lives in users_test.go.
const groupBodyFields = `
	"id": 4,
	"createdAt": "2026-01-02T03:04:05Z",
	"updatedAt": null,
	"groupIdentifier": "admins",
	"description": "Administrators",
	"includeInIdToken": true,
	"includeInAccessToken": false,
	"memberCount": 17,
	"clientMemberCount": 4`

// The member count used to arrive as a second return value beside a record.Group that did not
// carry one. It is a field on the response now, filled by the same handler from the same query, so
// a method that answered the group but dropped the count would leave the delete confirmation
// offering to delete a group it says has no members.
func TestAuthServerClient_GetGroupByIDDecodesEveryFieldTheGroupPagesBind(t *testing.T) {
	client, recorded := serves(t, `{"group":{`+groupBodyFields+`}}`)

	group, err := client.GetGroupByID(context.Background(), "an-access-token", 4)
	require.NoError(t, err)
	require.NotNil(t, group)

	gotPath, gotAuthorization := recorded()
	assert.Equal(t, "/api/v1/admin/groups/4", gotPath)
	assert.Equal(t, "Bearer an-access-token", gotAuthorization)

	assert.Equal(t, int64(4), group.ID)
	assert.Equal(t, "admins", group.GroupIdentifier)
	assert.Equal(t, "Administrators", group.Description)
	assert.True(t, group.IncludeInIDToken)
	assert.False(t, group.IncludeInAccessToken)
	assert.Equal(t, 17, group.MemberCount, "the member count is a field on the group, not a return beside it")
	assert.Equal(t, 4, group.ClientMemberCount, "the client member count is decoded beside memberCount")

	require.NotNil(t, group.CreatedAt, "a present timestamp must arrive as a time, not as nil")
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), group.CreatedAt.UTC())
	assert.Nil(t, group.UpdatedAt, "a null timestamp must arrive as nil rather than as a zero time")
}

// The list behind /admin/groups, whose members column is per row: a decode that filled the count
// from the wrong row, or from nothing, is invisible in a one-row fixture.
func TestAuthServerClient_GetAllGroupsDecodesEachRowsMemberCount(t *testing.T) {
	client, recorded := serves(t, `{"groups":[{`+groupBodyFields+`},`+
		`{"id":5,"groupIdentifier":"site-viewers","description":"Viewers","memberCount":3,"clientMemberCount":1}]}`)

	groups, err := client.GetAllGroups(context.Background(), "an-access-token")
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/groups", gotPath)

	require.Len(t, groups, 2)
	assert.Equal(t, "admins", groups[0].GroupIdentifier)
	assert.Equal(t, 17, groups[0].MemberCount)
	assert.Equal(t, 4, groups[0].ClientMemberCount)
	assert.Equal(t, int64(5), groups[1].ID)
	assert.Equal(t, "site-viewers", groups[1].GroupIdentifier)
	assert.Equal(t, "Viewers", groups[1].Description)
	assert.Equal(t, 3, groups[1].MemberCount)
	assert.Equal(t, 1, groups[1].ClientMemberCount)
}

func TestAuthServerClient_GetGroupsDecodesEachRowsCallerCan(t *testing.T) {
	client, recorded := serves(t, `{"groups":[{`+groupBodyFields+`,"callerCan":{"change":true,"changeHoldings":true,"delete":true},"eligibleForNewUserDefaults":false},`+
		`{"id":5,"groupIdentifier":"site-viewers","description":"Viewers","memberCount":3,"clientMemberCount":2,"callerCan":{"change":true,"changeHoldings":false,"delete":false},"eligibleForNewUserDefaults":true}]}`)

	groups, err := client.GetGroups(context.Background(), "an-access-token")
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/groups", gotPath)

	require.Len(t, groups, 2)
	assert.Equal(t, "admins", groups[0].GroupIdentifier)
	assert.True(t, groups[0].CallerCan.Change)
	assert.True(t, groups[0].CallerCan.ChangeHoldings)
	assert.True(t, groups[0].CallerCan.Delete)
	assert.False(t, groups[0].EligibleForNewUserDefaults)
	assert.Equal(t, "site-viewers", groups[1].GroupIdentifier)
	assert.True(t, groups[1].CallerCan.Change)
	assert.False(t, groups[1].CallerCan.ChangeHoldings)
	assert.False(t, groups[1].CallerCan.Delete)
	assert.True(t, groups[1].EligibleForNewUserDefaults)
	assert.Equal(t, 2, groups[1].ClientMemberCount)
}

// One body carries the user and the memberships, and both halves are bound: the user by the page's
// title, the groups by its list. UpdateUserGroups decodes the same shape from the PUT.
func TestAuthServerClient_GetUserGroupsReturnsTheUserAndTheMemberships(t *testing.T) {
	client, recorded := serves(t, `{"user":{"id":42,"email":"jane@example.com"},"groups":[{`+groupBodyFields+`}]}`)

	user, groups, err := client.GetUserGroups(context.Background(), "an-access-token", 42)
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/users/42/groups", gotPath)

	require.NotNil(t, user)
	assert.Equal(t, int64(42), user.ID)
	assert.Equal(t, "jane@example.com", user.Email)

	require.Len(t, groups, 1)
	assert.Equal(t, int64(4), groups[0].ID)
	assert.Equal(t, "admins", groups[0].GroupIdentifier)
}

func TestAuthServerClient_UpdateUserGroupsReturnsTheMembershipsItSaved(t *testing.T) {
	client, recorded := serves(t, `{"user":{"id":42,"email":"jane@example.com"},"groups":[{`+groupBodyFields+`}]}`)

	user, groups, err := client.UpdateUserGroups(context.Background(), "an-access-token", 42, nil)
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/users/42/groups", gotPath)

	require.NotNil(t, user)
	assert.Equal(t, int64(42), user.ID)
	require.Len(t, groups, 1)
	assert.Equal(t, "admins", groups[0].GroupIdentifier)
}

// CreateGroup and UpdateGroup both answer the saved group, and both feed a redirect rather than a
// page, so the id is the field that matters: a decode that lost it sends the administrator to
// /admin/groups/0/settings.
func TestAuthServerClient_CreateAndUpdateGroupReturnTheSavedGroup(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		client, recorded := servesStatus(t, http.StatusCreated, `{"group":{`+groupBodyFields+`}}`)

		group, err := client.CreateGroup(context.Background(), "an-access-token", nil)
		require.NoError(t, err)
		require.NotNil(t, group)

		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/groups", gotPath)
		assert.Equal(t, int64(4), group.ID)
		assert.Equal(t, "admins", group.GroupIdentifier)
	})

	t.Run("update", func(t *testing.T) {
		client, recorded := serves(t, `{"group":{`+groupBodyFields+`}}`)

		group, err := client.UpdateGroup(context.Background(), "an-access-token", 4, nil)
		require.NoError(t, err)
		require.NotNil(t, group)

		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/groups/4", gotPath)
		assert.Equal(t, int64(4), group.ID)
		assert.True(t, group.IncludeInIDToken)
		assert.False(t, group.IncludeInAccessToken)
	})
}
