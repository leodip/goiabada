package datatests

import (
	"context"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetRoleHoldersPaginated(t *testing.T) {
	ctx := context.Background()
	prefix := "rh_" + strings.ToLower(fake.LetterN(5))

	role := &record.Role{
		RoleIdentifier:       prefix + "_order_mgr",
		Description:          "Order manager",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		VisibleToAllClients:  true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, role))

	otherRole := &record.Role{
		RoleIdentifier:       prefix + "_unrelated",
		Description:          "Unrelated role",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		VisibleToAllClients:  true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, otherRole))

	userSeq := 0
	newNamedUser := func(t *testing.T, given, family string, enabled bool) *record.User {
		t.Helper()
		userSeq++
		seq := strconv.Itoa(userSeq)
		u := &record.User{
			Subject:    uuid.New().String(),
			Enabled:    enabled,
			Email:      prefix + "_" + strings.ToLower(given) + "_" + seq + "@example.com",
			Username:   prefix + "_" + strings.ToLower(given) + "_" + seq,
			GivenName:  given,
			FamilyName: family,
		}
		require.NoError(t, database.CreateUser(ctx, nil, u))
		return u
	}

	newNamedClient := func(ident, desc string, enabled, isPublic, clientCreds bool) *record.Client {
		c := &record.Client{
			ClientIdentifier:         prefix + "_" + ident,
			Description:              desc,
			Enabled:                  enabled,
			IsPublic:                 isPublic,
			ClientCredentialsEnabled: clientCreds,
		}
		require.NoError(t, database.CreateClient(ctx, nil, c))
		return c
	}

	newNamedGroup := func(t *testing.T, ident, desc string) *record.Group {
		t.Helper()
		g := &record.Group{
			GroupIdentifier: prefix + "_" + ident,
			Description:     desc,
		}
		require.NoError(t, database.CreateGroup(ctx, nil, g))
		return g
	}

	// Users (sorted by given_name ASC, id ASC):
	// 1. Ana: holds role directly AND through groupAlpha AND through groupBeta (enabled)
	// 2. Bo: holds role ONLY through groupAlpha (disabled)
	// 3. Cora: holds role directly only (enabled)
	userAna := newNamedUser(t, "Ana", "Silva", true)
	userBo := newNamedUser(t, "Bo", "Lee", false)
	userCora := newNamedUser(t, "Cora", "Diaz", true)
	userOther := newNamedUser(t, "Zed", "Other", true)

	// Groups (sorted by group_identifier ASC, id ASC):
	// 1. alpha: has Ana, Bo, clientSync
	// 2. beta: has Ana, clientSync
	// 3. empty: has NO members at all, still listed as a holder!
	groupAlpha := newNamedGroup(t, "a_alpha", "Alpha team")
	groupBeta := newNamedGroup(t, "b_beta", "Beta team")
	groupEmpty := newNamedGroup(t, "c_empty", "Empty team")
	groupOther := newNamedGroup(t, "z_other", "Unrelated group")

	// Clients (sorted by client_identifier ASC, id ASC):
	// 1. a_disabled_public: disabled AND public (direct)
	// 2. b_flow_off: enabled confidential with client_credentials_enabled=false (via groupAlpha)
	// 3. c_sync: enabled confidential with client_credentials_enabled=true (direct + groupAlpha + groupBeta)
	clientDisabledPublic := newNamedClient("a_disabled_public", "Disabled SPA", false, true, false)
	clientFlowOff := newNamedClient("b_flow_off", "Flow off worker", true, false, false)
	clientSync := newNamedClient("c_sync", "Warehouse sync", true, false, true)
	clientOther := newNamedClient("z_other", "Unrelated client", true, false, true)

	// Assign role to holders.
	giveRoleToUser(t, database, userAna.ID, role.ID)
	giveRoleToUser(t, database, userCora.ID, role.ID)
	giveRoleToGroup(t, database, groupAlpha.ID, role.ID)
	giveRoleToGroup(t, database, groupBeta.ID, role.ID)
	giveRoleToGroup(t, database, groupEmpty.ID, role.ID)
	giveRoleToClient(t, database, clientDisabledPublic.ID, role.ID)
	giveRoleToClient(t, database, clientSync.ID, role.ID)

	// Group memberships.
	joinGroup(t, database, userAna.ID, groupAlpha.ID)
	joinGroup(t, database, userAna.ID, groupBeta.ID)
	joinGroup(t, database, userBo.ID, groupAlpha.ID)
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientFlowOff.ID, GroupID: groupAlpha.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientSync.ID, GroupID: groupAlpha.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientSync.ID, GroupID: groupBeta.ID}))

	// Unrelated role holders must never leak into role's results.
	giveRoleToUser(t, database, userOther.ID, otherRole.ID)
	giveRoleToGroup(t, database, groupOther.ID, otherRole.ID)
	giveRoleToClient(t, database, clientOther.ID, otherRole.ID)
	joinGroup(t, database, userOther.ID, groupOther.ID)
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientOther.ID, GroupID: groupOther.ID}))

	wantUsersAndGroups := []record.Holder{
		{
			Kind:    record.HolderKindUser,
			ID:      userAna.ID,
			Subject: userAna.Subject, Email: userAna.Email,
			Username:   userAna.Username,
			GivenName:  userAna.GivenName,
			FamilyName: userAna.FamilyName,
			Enabled:    true,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindGroup, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroup, GroupID: groupBeta.ID, GroupIdentifier: groupBeta.GroupIdentifier},
			},
		},
		{
			Kind:    record.HolderKindUser,
			ID:      userBo.ID,
			Subject: userBo.Subject, Email: userBo.Email,
			Username:   userBo.Username,
			GivenName:  userBo.GivenName,
			FamilyName: userBo.FamilyName,
			Enabled:    false,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindGroup, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
			},
		},
		{
			Kind:    record.HolderKindUser,
			ID:      userCora.ID,
			Subject: userCora.Subject, Email: userCora.Email,
			Username:   userCora.Username,
			GivenName:  userCora.GivenName,
			FamilyName: userCora.FamilyName,
			Enabled:    true,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
			},
		},
		{
			Kind:            record.HolderKindGroup,
			ID:              groupAlpha.ID,
			GroupIdentifier: groupAlpha.GroupIdentifier,
			Description:     groupAlpha.Description,
			Routes:          []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}},
		},
		{
			Kind:            record.HolderKindGroup,
			ID:              groupBeta.ID,
			GroupIdentifier: groupBeta.GroupIdentifier,
			Description:     groupBeta.Description,
			Routes:          []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}},
		},
		{
			Kind:            record.HolderKindGroup,
			ID:              groupEmpty.ID,
			GroupIdentifier: groupEmpty.GroupIdentifier,
			Description:     groupEmpty.Description,
			Routes:          []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}},
		},
	}

	wantClients := []record.Holder{
		{
			Kind:                     record.HolderKindClient,
			ID:                       clientDisabledPublic.ID,
			ClientIdentifier:         clientDisabledPublic.ClientIdentifier,
			Description:              clientDisabledPublic.Description,
			Enabled:                  false,
			IsPublic:                 true,
			ClientCredentialsEnabled: false,
			Routes:                   []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}},
		},
		{
			Kind:                     record.HolderKindClient,
			ID:                       clientFlowOff.ID,
			ClientIdentifier:         clientFlowOff.ClientIdentifier,
			Description:              clientFlowOff.Description,
			Enabled:                  true,
			IsPublic:                 false,
			ClientCredentialsEnabled: false,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindGroup, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
			},
		},
		{
			Kind:                     record.HolderKindClient,
			ID:                       clientSync.ID,
			ClientIdentifier:         clientSync.ClientIdentifier,
			Description:              clientSync.Description,
			Enabled:                  true,
			IsPublic:                 false,
			ClientCredentialsEnabled: true,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindGroup, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroup, GroupID: groupBeta.ID, GroupIdentifier: groupBeta.GroupIdentifier},
			},
		},
	}

	t.Run("users and groups return all direct, inherited, disabled, and empty-group holders in stable order", func(t *testing.T) {
		got, total, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 6, total)
		assert.Equal(t, wantUsersAndGroups, got)
	})

	t.Run("users and groups page cuts by holder across multi-route entries without slicing routes", func(t *testing.T) {
		p1, total1, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, role.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, total1)
		assert.Equal(t, wantUsersAndGroups[0:2], p1)

		p2, total2, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, role.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, total2)
		assert.Equal(t, wantUsersAndGroups[2:4], p2)

		p3, total3, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, role.ID, 3, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, total3)
		assert.Equal(t, wantUsersAndGroups[4:6], p3)

		pastEnd, totalPast, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, role.ID, 4, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, totalPast)
		assert.Empty(t, pastEnd)

		hugePage, totalHuge, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, role.ID, math.MaxInt, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, totalHuge)
		assert.Empty(t, hugePage)
	})

	t.Run("clients return all direct, inherited, disabled, public, and flow-off holders with independent paging", func(t *testing.T) {
		got, total, err := database.GetRoleClientHoldersPaginated(ctx, nil, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		assert.Equal(t, wantClients, got)

		p1, total1, err := database.GetRoleClientHoldersPaginated(ctx, nil, role.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total1)
		assert.Equal(t, wantClients[0:2], p1)

		p2, total2, err := database.GetRoleClientHoldersPaginated(ctx, nil, role.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total2)
		assert.Equal(t, wantClients[2:3], p2)

		pastEnd, totalPast, err := database.GetRoleClientHoldersPaginated(ctx, nil, role.ID, 3, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, totalPast)
		assert.Empty(t, pastEnd)

		hugePage, totalHuge, err := database.GetRoleClientHoldersPaginated(ctx, nil, role.ID, math.MaxInt, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, totalHuge)
		assert.Empty(t, hugePage)
	})

	t.Run("user and group with colliding numeric IDs stay separate holders", func(t *testing.T) {
		// Create users or groups until we have one user and one group sharing the exact same ID.
		u := newNamedUser(t, "Collide", "User", true)
		g := newNamedGroup(t, "collide_group", "Collide group")
		for step := 1; u.ID != g.ID; step++ {
			if u.ID < g.ID {
				u = newNamedUser(t, "Collide", "User", true)
			} else {
				g = newNamedGroup(t, "collide_group_"+strconv.Itoa(step), "Collide group")
			}
		}
		require.Equal(t, u.ID, g.ID)

		collideRole := createTestRole(t)
		giveRoleToUser(t, database, u.ID, collideRole.ID)
		giveRoleToGroup(t, database, g.ID, collideRole.ID)

		got, total, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, collideRole.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, total)
		require.Len(t, got, 2)
		assert.Equal(t, record.HolderKindUser, got[0].Kind)
		assert.Equal(t, u.ID, got[0].ID)
		assert.Equal(t, record.HolderKindGroup, got[1].Kind)
		assert.Equal(t, g.ID, got[1].ID)
	})

	t.Run("role with no holders returns empty slices and zero totals", func(t *testing.T) {
		bareRole := createTestRole(t)

		ug, ugTotal, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, bareRole.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 0, ugTotal)
		assert.Empty(t, ug)

		cl, clTotal, err := database.GetRoleClientHoldersPaginated(ctx, nil, bareRole.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 0, clTotal)
		assert.Empty(t, cl)
	})

	t.Run("on a transaction, sees uncommitted removals", func(t *testing.T) {
		tx := beginTx(t)
		ur, err := database.GetUserRoleByUserIDAndRoleID(ctx, tx, userCora.ID, role.ID)
		require.NoError(t, err)
		require.NotNil(t, ur)
		require.NoError(t, database.DeleteUserRole(ctx, tx, ur.ID))

		cr, err := database.GetClientRoleByClientIDAndRoleID(ctx, tx, clientDisabledPublic.ID, role.ID)
		require.NoError(t, err)
		require.NotNil(t, cr)
		require.NoError(t, database.DeleteClientRole(ctx, tx, cr.ID))

		ug, ugTotal, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, tx, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 5, ugTotal)
		for _, h := range ug {
			assert.False(t, h.Kind == record.HolderKindUser && h.ID == userCora.ID)
		}

		cl, clTotal, err := database.GetRoleClientHoldersPaginated(ctx, tx, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, clTotal)
		for _, h := range cl {
			assert.NotEqual(t, clientDisabledPublic.ID, h.ID)
		}

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid role ID and cancelled context are refused", func(t *testing.T) {
		_, _, err := database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetRoleUserAndGroupHoldersPaginated(ctx, nil, -1, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetRoleUserAndGroupHoldersPaginated(cancelled(), nil, role.ID, 1, 10)
		require.ErrorIs(t, err, context.Canceled)

		_, _, err = database.GetRoleClientHoldersPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetRoleClientHoldersPaginated(ctx, nil, -1, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetRoleClientHoldersPaginated(cancelled(), nil, role.ID, 1, 10)
		require.ErrorIs(t, err, context.Canceled)
	})
}
