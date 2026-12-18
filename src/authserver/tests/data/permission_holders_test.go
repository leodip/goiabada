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

func TestGetPermissionHoldersPaginated(t *testing.T) {
	ctx := context.Background()
	prefix := "ph_" + strings.ToLower(fake.LetterN(5))

	ordersRes := &record.Resource{ResourceIdentifier: prefix + "_orders", Description: "Orders API"}
	require.NoError(t, database.CreateResource(ctx, nil, ordersRes))
	otherRes := &record.Resource{ResourceIdentifier: prefix + "_billing", Description: "Billing API"}
	require.NoError(t, database.CreateResource(ctx, nil, otherRes))

	// Target permission and a same-named permission on another resource (must never leak).
	targetPerm := &record.Permission{
		PermissionIdentifier: "refund",
		Description:          "Refund orders",
		ResourceID:           ordersRes.ID,
	}
	require.NoError(t, database.CreatePermission(ctx, nil, targetPerm))

	sameNameOtherResPerm := &record.Permission{
		PermissionIdentifier: "refund",
		Description:          "Refund invoices",
		ResourceID:           otherRes.ID,
	}
	require.NoError(t, database.CreatePermission(ctx, nil, sameNameOtherResPerm))

	barePerm := &record.Permission{
		PermissionIdentifier: "unused",
		Description:          "Unused permission",
		ResourceID:           ordersRes.ID,
	}
	require.NoError(t, database.CreatePermission(ctx, nil, barePerm))

	newNamedRole := func(ident, desc string) *record.Role {
		r := &record.Role{
			RoleIdentifier:       prefix + "_" + ident,
			Description:          desc,
			IncludeInIDToken:     true,
			IncludeInAccessToken: true,
			VisibleToAllClients:  true,
		}
		require.NoError(t, database.CreateRole(ctx, nil, r))
		return r
	}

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

	newNamedGroup := func(t *testing.T, ident, desc string) *record.Group {
		t.Helper()
		g := &record.Group{
			GroupIdentifier: prefix + "_" + ident,
			Description:     desc,
		}
		require.NoError(t, database.CreateGroup(ctx, nil, g))
		return g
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

	roleAlpha := newNamedRole("a_order_mgr", "Order manager")
	roleBeta := newNamedRole("b_auditor", "Auditor")
	roleOther := newNamedRole("z_other", "Other role")

	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{RoleID: roleAlpha.ID, PermissionID: targetPerm.ID}))
	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{RoleID: roleBeta.ID, PermissionID: targetPerm.ID}))
	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{RoleID: roleOther.ID, PermissionID: sameNameOtherResPerm.ID}))

	// Users (sorted by given_name ASC, id ASC):
	// 1. Ana: holds targetPerm via ALL 4 route kinds AND multiple routes of same kind:
	//    - direct
	//    - roleAlpha (direct) AND roleBeta (direct)
	//    - groupAlpha (group's own permission)
	//    - roleAlpha via groupAlpha AND roleAlpha via groupBeta AND roleBeta via groupAlpha
	// 2. Bo: disabled, holds targetPerm ONLY via groupAlpha (group's own + roleAlpha + roleBeta)
	// 3. Cora: holds targetPerm directly only
	userAna := newNamedUser(t, "Ana", "Silva", true)
	userBo := newNamedUser(t, "Bo", "Lee", false)
	userCora := newNamedUser(t, "Cora", "Diaz", true)
	userOther := newNamedUser(t, "Zed", "Other", true)

	// Groups (sorted by group_identifier ASC, id ASC):
	// 1. a_alpha: holds targetPerm directly AND through roleAlpha AND roleBeta
	// 2. b_beta: holds targetPerm through roleAlpha only
	// 3. c_empty: has NO members at all, holds targetPerm directly AND through roleBeta
	groupAlpha := newNamedGroup(t, "a_alpha", "Alpha team")
	groupBeta := newNamedGroup(t, "b_beta", "Beta team")
	groupEmpty := newNamedGroup(t, "c_empty", "Empty team")
	groupOther := newNamedGroup(t, "z_other", "Unrelated group")

	// Clients (sorted by client_identifier ASC, id ASC):
	// 1. a_disabled_public: disabled + public (direct)
	// 2. b_flow_off: enabled confidential with client_credentials_enabled=false (via groupBeta -> roleAlpha)
	// 3. c_sync: enabled confidential with client_credentials_enabled=true (all 4 route kinds + same role via two groups)
	clientDisabledPublic := newNamedClient("a_disabled_public", "Disabled SPA", false, true, false)
	clientFlowOff := newNamedClient("b_flow_off", "Flow off worker", true, false, false)
	clientSync := newNamedClient("c_sync", "Warehouse sync", true, false, true)
	clientOther := newNamedClient("z_other", "Unrelated client", true, false, true)

	// Direct permission grants.
	grantToUser(t, database, userAna.ID, targetPerm.ID)
	grantToUser(t, database, userCora.ID, targetPerm.ID)
	grantToGroup(t, database, groupAlpha.ID, targetPerm.ID)
	grantToGroup(t, database, groupEmpty.ID, targetPerm.ID)
	require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{ClientID: clientDisabledPublic.ID, PermissionID: targetPerm.ID}))
	require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{ClientID: clientSync.ID, PermissionID: targetPerm.ID}))

	// Role assignments.
	giveRoleToUser(t, database, userAna.ID, roleAlpha.ID)
	giveRoleToUser(t, database, userAna.ID, roleBeta.ID)
	giveRoleToGroup(t, database, groupAlpha.ID, roleAlpha.ID)
	giveRoleToGroup(t, database, groupAlpha.ID, roleBeta.ID)
	giveRoleToGroup(t, database, groupBeta.ID, roleAlpha.ID)
	giveRoleToGroup(t, database, groupEmpty.ID, roleBeta.ID)
	giveRoleToClient(t, database, clientSync.ID, roleAlpha.ID)

	// Group memberships.
	joinGroup(t, database, userAna.ID, groupAlpha.ID)
	joinGroup(t, database, userAna.ID, groupBeta.ID)
	joinGroup(t, database, userBo.ID, groupAlpha.ID)
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientFlowOff.ID, GroupID: groupBeta.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientSync.ID, GroupID: groupAlpha.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientSync.ID, GroupID: groupBeta.ID}))

	// Unrelated permission holders (same identifier "refund" on otherRes) must never leak.
	grantToUser(t, database, userOther.ID, sameNameOtherResPerm.ID)
	grantToGroup(t, database, groupOther.ID, sameNameOtherResPerm.ID)
	require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{ClientID: clientOther.ID, PermissionID: sameNameOtherResPerm.ID}))
	giveRoleToUser(t, database, userOther.ID, roleOther.ID)
	giveRoleToGroup(t, database, groupOther.ID, roleOther.ID)
	giveRoleToClient(t, database, clientOther.ID, roleOther.ID)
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
				{Kind: record.PermissionRouteKindRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier},
				{Kind: record.PermissionRouteKindRole, RoleID: roleBeta.ID, RoleIdentifier: roleBeta.RoleIdentifier},
				{Kind: record.PermissionRouteKindGroup, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier, GroupID: groupBeta.ID, GroupIdentifier: groupBeta.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleBeta.ID, RoleIdentifier: roleBeta.RoleIdentifier, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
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
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleBeta.ID, RoleIdentifier: roleBeta.RoleIdentifier, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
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
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier},
				{Kind: record.PermissionRouteKindRole, RoleID: roleBeta.ID, RoleIdentifier: roleBeta.RoleIdentifier},
			},
		},
		{
			Kind:            record.HolderKindGroup,
			ID:              groupBeta.ID,
			GroupIdentifier: groupBeta.GroupIdentifier,
			Description:     groupBeta.Description,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier},
			},
		},
		{
			Kind:            record.HolderKindGroup,
			ID:              groupEmpty.ID,
			GroupIdentifier: groupEmpty.GroupIdentifier,
			Description:     groupEmpty.Description,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindRole, RoleID: roleBeta.ID, RoleIdentifier: roleBeta.RoleIdentifier},
			},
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
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier, GroupID: groupBeta.ID, GroupIdentifier: groupBeta.GroupIdentifier},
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
				{Kind: record.PermissionRouteKindRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier},
				{Kind: record.PermissionRouteKindGroup, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleAlpha.ID, RoleIdentifier: roleAlpha.RoleIdentifier, GroupID: groupBeta.ID, GroupIdentifier: groupBeta.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleBeta.ID, RoleIdentifier: roleBeta.RoleIdentifier, GroupID: groupAlpha.ID, GroupIdentifier: groupAlpha.GroupIdentifier},
			},
		},
	}

	t.Run("users and groups return all four user routes, direct and role group routes, disabled users, and empty groups", func(t *testing.T) {
		got, total, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, targetPerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 6, total)
		assert.Equal(t, wantUsersAndGroups, got)
	})

	t.Run("users and groups page cuts by holder across multi-route entries without slicing routes", func(t *testing.T) {
		p1, total1, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, targetPerm.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, total1)
		assert.Equal(t, wantUsersAndGroups[0:2], p1)

		p2, total2, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, targetPerm.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, total2)
		assert.Equal(t, wantUsersAndGroups[2:4], p2)

		p3, total3, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, targetPerm.ID, 3, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, total3)
		assert.Equal(t, wantUsersAndGroups[4:6], p3)

		pastEnd, totalPast, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, targetPerm.ID, 4, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, totalPast)
		assert.Empty(t, pastEnd)

		hugePage, totalHuge, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, targetPerm.ID, math.MaxInt, 2)
		require.NoError(t, err)
		assert.Equal(t, 6, totalHuge)
		assert.Empty(t, hugePage)
	})

	t.Run("clients return all four routes, inactive flags, and independent paging", func(t *testing.T) {
		got, total, err := database.GetPermissionClientHoldersPaginated(ctx, nil, targetPerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		assert.Equal(t, wantClients, got)

		p1, total1, err := database.GetPermissionClientHoldersPaginated(ctx, nil, targetPerm.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total1)
		assert.Equal(t, wantClients[0:2], p1)

		p2, total2, err := database.GetPermissionClientHoldersPaginated(ctx, nil, targetPerm.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total2)
		assert.Equal(t, wantClients[2:3], p2)

		pastEnd, totalPast, err := database.GetPermissionClientHoldersPaginated(ctx, nil, targetPerm.ID, 3, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, totalPast)
		assert.Empty(t, pastEnd)

		hugePage, totalHuge, err := database.GetPermissionClientHoldersPaginated(ctx, nil, targetPerm.ID, math.MaxInt, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, totalHuge)
		assert.Empty(t, hugePage)
	})

	t.Run("user and group with colliding numeric IDs stay separate holders with separate routes", func(t *testing.T) {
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

		collidePerm := &record.Permission{
			PermissionIdentifier: "collide_" + strings.ToLower(fake.LetterN(4)),
			Description:          "Collide perm",
			ResourceID:           ordersRes.ID,
		}
		require.NoError(t, database.CreatePermission(ctx, nil, collidePerm))
		collideRole := createTestRole(t)
		require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{RoleID: collideRole.ID, PermissionID: collidePerm.ID}))

		grantToUser(t, database, u.ID, collidePerm.ID)
		giveRoleToGroup(t, database, g.ID, collideRole.ID)

		got, total, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, collidePerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, total)
		require.Len(t, got, 2)
		assert.Equal(t, record.HolderKindUser, got[0].Kind)
		assert.Equal(t, u.ID, got[0].ID)
		assert.Equal(t, []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}}, got[0].Routes)
		assert.Equal(t, record.HolderKindGroup, got[1].Kind)
		assert.Equal(t, g.ID, got[1].ID)
		assert.Equal(t, []record.PermissionRoute{{Kind: record.PermissionRouteKindRole, RoleID: collideRole.ID, RoleIdentifier: collideRole.RoleIdentifier}}, got[1].Routes)
	})

	t.Run("permission with no holders returns empty slices and zero totals", func(t *testing.T) {
		ug, ugTotal, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, barePerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 0, ugTotal)
		assert.Empty(t, ug)

		cl, clTotal, err := database.GetPermissionClientHoldersPaginated(ctx, nil, barePerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 0, clTotal)
		assert.Empty(t, cl)
	})

	t.Run("on a transaction, sees uncommitted removals", func(t *testing.T) {
		tx := beginTx(t)
		up, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, tx, userCora.ID, targetPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, up)
		require.NoError(t, database.DeleteUserPermission(ctx, tx, up.ID))

		cp, err := database.GetClientPermissionByClientIDAndPermissionID(ctx, tx, clientDisabledPublic.ID, targetPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, cp)
		require.NoError(t, database.DeleteClientPermission(ctx, tx, cp.ID))

		ug, ugTotal, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, tx, targetPerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 5, ugTotal)
		for _, h := range ug {
			assert.False(t, h.Kind == record.HolderKindUser && h.ID == userCora.ID)
		}

		cl, clTotal, err := database.GetPermissionClientHoldersPaginated(ctx, tx, targetPerm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 2, clTotal)
		for _, h := range cl {
			assert.NotEqual(t, clientDisabledPublic.ID, h.ID)
		}

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid permission ID and cancelled context are refused", func(t *testing.T) {
		_, _, err := database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetPermissionUserAndGroupHoldersPaginated(ctx, nil, -1, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetPermissionUserAndGroupHoldersPaginated(cancelled(), nil, targetPerm.ID, 1, 10)
		require.ErrorIs(t, err, context.Canceled)

		_, _, err = database.GetPermissionClientHoldersPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetPermissionClientHoldersPaginated(ctx, nil, -1, 1, 10)
		require.Error(t, err)
		_, _, err = database.GetPermissionClientHoldersPaginated(cancelled(), nil, targetPerm.ID, 1, 10)
		require.ErrorIs(t, err, context.Canceled)
	})
}
