package datatests

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Seam of #676 decision 1 and #968 decision 1: the query that says whether a grant is live and,
// when live, which flow issued it, against the real engines. An access token carrying grant_id
// lives only while its refresh token family has no revocation record and still has a member that is
// not revoked, and that same read tells a password grant (whose members carry no code_id) from an
// authorization code grant (whose members carry one). Every revocation path either writes the
// record or revokes every member, so the one rule covers them all, and a rotation keeps the grant
// live because it revokes the parent and inserts the child in one transaction.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>

// familyLiveness asks the query under test, through the pool.
func familyLiveness(t *testing.T, family string) record.RefreshTokenFamilyLiveness {
	t.Helper()
	got, err := database.GetRefreshTokenFamilyLiveness(context.Background(), nil, family)
	require.NoError(t, err, "GetRefreshTokenFamilyLiveness")
	return got
}

// familyIsLive reports whether the family is live, through the pool.
func familyIsLive(t *testing.T, family string) bool {
	t.Helper()
	return familyLiveness(t, family).Live
}

// seedAuthCodeFamilyMembers writes one refresh token per entry of revoked, all in the family,
// linked to a freshly created authorization code (the authorization code grant shape).
func seedAuthCodeFamilyMembers(t *testing.T, family string, revoked ...bool) []*record.RefreshToken {
	t.Helper()
	client := createTestClient(t)
	user := createTestUser(t)
	code := createTestCode(t, client.ID, user.ID)

	members := make([]*record.RefreshToken, 0, len(revoked))
	for _, isRevoked := range revoked {
		members = append(members, seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: family, CodeID: code.ID, Revoked: isRevoked,
		}))
	}
	return members
}

// Each case varies one family's shape, members and record, and nothing else.
func TestGetRefreshTokenFamilyLiveness(t *testing.T) {
	shapes := []struct {
		name   string
		isROPC bool
		seed   func(t *testing.T, family string, revoked ...bool) []*record.RefreshToken
	}{
		{name: "password grant", isROPC: true, seed: seedFamilyMembers},
		{name: "authorization code grant", isROPC: false, seed: seedAuthCodeFamilyMembers},
	}

	cases := []struct {
		name string
		// members lists each member's revoked flag, in the order they are written.
		members  []bool
		recorded bool
		wantLive bool
	}{
		{name: "one live member and no record", members: []bool{false}, wantLive: true},
		{name: "a rotated family: a revoked parent and a live child", members: []bool{true, false}, wantLive: true},
		{name: "a forked family with two live children", members: []bool{true, false, false}, wantLive: true},
		{name: "every member revoked and no record", members: []bool{true, true}, wantLive: false},
		{name: "a live member under a record", members: []bool{false}, recorded: true, wantLive: false},
		{name: "a rotated family under a record", members: []bool{true, false}, recorded: true, wantLive: false},
		{name: "every member revoked under a record", members: []bool{true}, recorded: true, wantLive: false},
	}

	for _, shape := range shapes {
		for _, tc := range cases {
			t.Run(shape.name+"/"+tc.name, func(t *testing.T) {
				family := newFamilyJTI()
				shape.seed(t, family, tc.members...)
				if tc.recorded {
					recordFamily(t, family)
				}

				want := record.RefreshTokenFamilyLiveness{
					Live:   tc.wantLive,
					IsROPC: tc.wantLive && shape.isROPC,
				}
				assert.Equal(t, want, familyLiveness(t, family))
			})
		}
	}

	for _, tc := range []struct {
		name     string
		recorded bool
	}{
		{name: "a record and no member", recorded: true},
		{name: "no member and no record", recorded: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			family := newFamilyJTI()
			if tc.recorded {
				recordFamily(t, family)
			}

			assert.Equal(t, record.RefreshTokenFamilyLiveness{}, familyLiveness(t, family))
		})
	}
}

// A family is judged by its own members and record, and no other family's.
func TestGetRefreshTokenFamilyLiveness_OneFamilyDoesNotAnswerForAnother(t *testing.T) {
	t.Run("another family's live member", func(t *testing.T) {
		family := newFamilyJTI()
		bystander := newFamilyJTI()
		seedFamilyMembers(t, family, true)
		seedFamilyMembers(t, bystander, false)

		assert.Equal(t, record.RefreshTokenFamilyLiveness{}, familyLiveness(t, family), "this family's only member is revoked")
		assert.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: true}, familyLiveness(t, bystander))
	})

	t.Run("another family's record", func(t *testing.T) {
		family := newFamilyJTI()
		recorded := newFamilyJTI()
		seedAuthCodeFamilyMembers(t, family, false)
		seedFamilyMembers(t, recorded, false)
		recordFamily(t, recorded)

		assert.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, familyLiveness(t, family), "the record names another family")
		assert.Equal(t, record.RefreshTokenFamilyLiveness{}, familyLiveness(t, recorded))
	})

	t.Run("authorization code family and password grant family keep their own flows", func(t *testing.T) {
		authCodeFamily := newFamilyJTI()
		passwordFamily := newFamilyJTI()
		seedAuthCodeFamilyMembers(t, authCodeFamily, false)
		seedFamilyMembers(t, passwordFamily, false)

		assert.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, familyLiveness(t, authCodeFamily))
		assert.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: true}, familyLiveness(t, passwordFamily))
	})
}

// The query compares the identifier as exactly what it is, for the reason
// TestRefreshTokenFamilyRevocation_TheLookupComparesTheJTIExactly states: SQL Server pads for `=`
// under every collation, so a trailing space would otherwise find the live member of the family
// without one. The control is the exact identifier.
func TestGetRefreshTokenFamilyLiveness_ComparesTheIdentifierExactly(t *testing.T) {
	family := newFamilyJTI()
	seedFamilyMembers(t, family, false)
	require.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: true}, familyLiveness(t, family),
		"control: the exact identifier finds the live member")

	for name, asked := range map[string]string{
		"upper case":     strings.ToUpper(family),
		"trailing space": family + " ",
		"leading space":  " " + family,
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, family, asked)

			got, err := database.GetRefreshTokenFamilyLiveness(context.Background(), nil, asked)

			require.NoError(t, err, "a different spelling is a family with no member, not a fault")
			assert.Equal(t, record.RefreshTokenFamilyLiveness{}, got, "and it must not read as the live one")
		})
	}
}

// An empty identifier is an error, never an answer: false would refuse the token as a dead grant
// when the fault is the caller's, and the two must not be confused.
func TestGetRefreshTokenFamilyLiveness_RefusesAnEmptyIdentifier(t *testing.T) {
	got, err := database.GetRefreshTokenFamilyLiveness(context.Background(), nil, "")

	require.Error(t, err)
	assert.Equal(t, record.RefreshTokenFamilyLiveness{}, got)
}

// The query runs on the transaction it is handed, so it sees what that transaction wrote, and a
// revocation that rolls back leaves the grant live. Everything inside a body goes through its
// transaction: SQLite has one connection.
func TestGetRefreshTokenFamilyLiveness_EnlistsInTheCallersTransaction(t *testing.T) {
	ctx := context.Background()

	t.Run("a revocation in the same transaction ends the grant there", func(t *testing.T) {
		family := newFamilyJTI()
		seedAuthCodeFamilyMembers(t, family, false)

		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			before, err := database.GetRefreshTokenFamilyLiveness(ctx, tx, family)
			require.NoError(t, err)
			require.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, before, "control: live before the revocation")

			_, err = database.RevokeRefreshTokenFamily(ctx, tx, family)
			require.NoError(t, err)

			after, err := database.GetRefreshTokenFamilyLiveness(ctx, tx, family)
			require.NoError(t, err)
			assert.Equal(t, record.RefreshTokenFamilyLiveness{}, after, "the transaction sees its own revocation")
			return nil
		})

		require.NoError(t, err)
		assert.Equal(t, record.RefreshTokenFamilyLiveness{}, familyLiveness(t, family), "and the committed revocation ends the grant")
	})

	t.Run("a revocation that rolls back leaves the grant live", func(t *testing.T) {
		family := newFamilyJTI()
		seedFamilyMembers(t, family, false)
		refused := errors.New("the revocation decided against it")

		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			_, err := database.RevokeRefreshTokenFamily(ctx, tx, family)
			require.NoError(t, err)
			_, err = database.RecordRefreshTokenFamilyRevoked(ctx, tx, family, familyRevocationReason)
			require.NoError(t, err)
			return refused
		})

		require.ErrorIs(t, err, refused)
		assert.Equal(t, record.RefreshTokenFamilyLiveness{Live: true, IsROPC: true}, familyLiveness(t, family),
			"nothing the rolled back transaction wrote is seen")
	})
}
