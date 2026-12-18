package usercreation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// These tests own Creator.CreateUser and CreateUserInTransaction at the unit tier: the shared
// administrators' lock opens every transaction attempt before writes (and before activation's
// account-permission reads), the user row, its account permission and live default grants land in
// one transaction with the assigned user ID, empty defaults add no links, failures propagate and
// roll back, deadlock retries discard prior attempt results, and a missing account permission is
// refused before any transaction opens in CreateUser. What reaches the tables on real engines is
// the data and activation SQLite tests' to show.

// txSentinel is the transaction the shared stub hands the body. It is non-nil and the mock
// database never dereferences it, which is the whole of what it has to be: an expectation
// written against txSentinel matches a call the body made and no call made before or after the
// transaction, where the creator passes nil.
var txSentinel = &sql.Tx{}

const (
	accountPermissionID = int64(31)
	managePermissionID  = int64(32)
)

// expectAccountPermissionLookup registers the two reads that precede the transaction in CreateUser:
// the authserver resource and its permissions.
func expectAccountPermissionLookup(db *datamocks.Database, permissions []record.Permission) {
	db.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AuthServerResourceIdentifier).
		Return(&record.Resource{ID: 3}, nil).Once()
	db.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(3)).Return(permissions, nil).Once()
}

func accountPermissions() []record.Permission {
	return []record.Permission{
		{ID: 30, PermissionIdentifier: builtin.ManageAccountPermissionIdentifier + "-lookalike"},
		{ID: accountPermissionID, PermissionIdentifier: builtin.ManageAccountPermissionIdentifier},
	}
}

func TestCreator_CreateUser_WritesTheUserAndItsAccountPermissionInOneTransaction(t *testing.T) {
	t.Run("applies configured default roles and groups under the shared lock", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		expectAccountPermissionLookup(db, accountPermissions())

		wantDefaults := record.NewUserDefaults{
			Roles:  []record.NewUserDefaultRoleItem{{ID: 11, RoleIdentifier: "customer"}},
			Groups: []record.NewUserDefaultGroupItem{{ID: 21, GroupIdentifier: "everyone"}},
		}

		var calls []string
		stub := datamocks.ExpectRunInTransaction(db, txSentinel)
		db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).
			Run(func(mock.Arguments) { calls = append(calls, "shared lock") }).
			Return(managePermissionID, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{}, nil).Once()
		db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Run(func(args mock.Arguments) {
			created := args.Get(2).(*record.User)
			created.ID = 77 // stand in for the generated primary key
			calls = append(calls, "user row")
		}).Return(nil).Once()
		db.On("CreateUserPermission", mock.Anything, txSentinel, mock.MatchedBy(func(up *record.UserPermission) bool {
			return up.UserID == 77 && up.PermissionID == accountPermissionID
		})).Run(func(mock.Arguments) { calls = append(calls, "permission row") }).Return(nil).Once()
		db.On("ApplyNewUserDefaults", mock.Anything, txSentinel, int64(77)).
			Run(func(mock.Arguments) { calls = append(calls, "apply defaults") }).
			Return(wantDefaults, nil).Once()

		result, err := New(db).CreateUser(context.Background(), &Input{
			Email:         "ada@example.com",
			EmailVerified: true,
			PasswordHash:  "hash",
			GivenName:     "Ada",
			FamilyName:    "Lovelace",
		})
		require.NoError(t, err)
		require.NotNil(t, result)
		require.NotNil(t, result.User)

		assert.Equal(t, []string{"shared lock", "user row", "permission row", "apply defaults"}, calls,
			"shared lock runs first, followed by user, account permission, and live defaults on the same transaction")
		require.NoError(t, stub.BodyErr, "the body asked the helper to commit")
		assert.Equal(t, int64(77), result.User.ID)
		assert.True(t, result.User.Enabled)
		assert.Equal(t, "ada@example.com", result.User.Email)
		assert.True(t, result.User.EmailVerified)
		assert.Equal(t, "hash", result.User.PasswordHash)
		assert.Equal(t, "Ada", result.User.GivenName)
		assert.Equal(t, "Lovelace", result.User.FamilyName)
		assert.NotEmpty(t, result.User.Subject)
		require.Len(t, result.User.Permissions, 1)
		assert.Equal(t, accountPermissionID, result.User.Permissions[0].ID)
		assert.Equal(t, wantDefaults, result.Defaults)

		sum := sha256.Sum256([]byte("ada@example.com"))
		assert.Equal(t, map[string]interface{}{
			"user_id":      int64(77),
			"email_digest": hex.EncodeToString(sum[:]),
			"default_roles": []map[string]interface{}{
				{"id": int64(11), "role_identifier": "customer"},
			},
			"default_groups": []map[string]interface{}{
				{"id": int64(21), "group_identifier": "everyone"},
			},
		}, result.AuditDetails())
	})

	t.Run("empty defaults still hold the shared lock and yield empty slices", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		expectAccountPermissionLookup(db, accountPermissions())

		emptyDefaults := record.NewUserDefaults{
			Roles:  []record.NewUserDefaultRoleItem{},
			Groups: []record.NewUserDefaultGroupItem{},
		}
		var calls []string
		datamocks.ExpectRunInTransaction(db, txSentinel)
		db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).
			Run(func(mock.Arguments) { calls = append(calls, "shared lock") }).
			Return(managePermissionID, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{}, nil).Once()
		db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Run(func(args mock.Arguments) {
			args.Get(2).(*record.User).ID = 79
			calls = append(calls, "user row")
		}).Return(nil).Once()
		db.On("CreateUserPermission", mock.Anything, txSentinel, mock.Anything).
			Run(func(mock.Arguments) { calls = append(calls, "permission row") }).Return(nil).Once()
		db.On("ApplyNewUserDefaults", mock.Anything, txSentinel, int64(79)).
			Run(func(mock.Arguments) { calls = append(calls, "apply defaults") }).
			Return(emptyDefaults, nil).Once()

		result, err := New(db).CreateUser(context.Background(), &Input{Email: "grace@example.com"})
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Equal(t, []string{"shared lock", "user row", "permission row", "apply defaults"}, calls)
		assert.Empty(t, result.Defaults.Roles)
		assert.Empty(t, result.Defaults.Groups)

		details := result.AuditDetails()
		assert.Equal(t, []map[string]interface{}{}, details["default_roles"])
		assert.Equal(t, []map[string]interface{}{}, details["default_groups"])
	})
}

func TestCreator_CreateUser_AFailedLockStopsBeforeAnyWrite(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())

	boom := errors.New("manage permission missing")
	stub := datamocks.ExpectRunInTransaction(db, txSentinel)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(int64(0), boom).Once()

	result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})

	require.ErrorIs(t, err, boom)
	assert.Nil(t, result)
	require.ErrorIs(t, stub.BodyErr, boom)
	db.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "CreateUserPermission", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "ApplyNewUserDefaults", mock.Anything, mock.Anything, mock.Anything)
}

func TestCreator_CreateUser_AFailedUserInsertReachesTheHelperAndWritesNoPermission(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())

	boom := errors.New("the engine refused the insert")
	stub := datamocks.ExpectRunInTransaction(db, txSentinel)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(managePermissionID, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{}, nil).Once()
	db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Return(boom).Once()

	result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})

	require.ErrorIs(t, err, boom)
	assert.Nil(t, result, "no result is returned alongside an error")
	require.ErrorIs(t, stub.BodyErr, boom, "the body handed the failure to the helper, which rolls back")
	db.AssertNotCalled(t, "CreateUserPermission", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "ApplyNewUserDefaults", mock.Anything, mock.Anything, mock.Anything)
}

func TestCreator_CreateUser_AFailedDefaultsApplyRollsBack(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())

	boom := errors.New("defaults apply failed")
	stub := datamocks.ExpectRunInTransaction(db, txSentinel)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(managePermissionID, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{}, nil).Once()
	db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Run(func(args mock.Arguments) {
		args.Get(2).(*record.User).ID = 77
	}).Return(nil).Once()
	db.On("CreateUserPermission", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()
	db.On("ApplyNewUserDefaults", mock.Anything, txSentinel, int64(77)).Return(record.NewUserDefaults{}, boom).Once()

	result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})

	require.ErrorIs(t, err, boom)
	assert.Nil(t, result)
	require.ErrorIs(t, stub.BodyErr, boom)
}

func TestCreator_CreateUser_ATransactionThatCannotOpenIsReported(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())

	boom := errors.New("cannot begin")
	datamocks.ExpectRunInTransactionRefused(db, boom)

	result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})

	require.ErrorIs(t, err, boom)
	assert.Nil(t, result)
	db.AssertNotCalled(t, "AcquireManagePermissionRowForShare", mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything, mock.Anything)
}

func TestCreator_CreateUser_RefusesWithoutTheAccountPermissionBeforeAnyTransaction(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, []record.Permission{
		{ID: 30, PermissionIdentifier: "something-else"},
	})

	result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to find the account permission")
	assert.Nil(t, result)
	db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// A lookup answers (nil, nil) for a row that is not there. The creator used to read the id off
// that nil and panic; it refuses instead, naming the resource, before any other read and before
// any transaction opens (#425).
func TestCreator_CreateUser_RefusesWhenTheAuthServerResourceIsMissing(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, builtin.AuthServerResourceIdentifier).
		Return(nil, nil).Once()

	result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to find the "+builtin.AuthServerResourceIdentifier+" resource")
	assert.Nil(t, result)
	db.AssertNotCalled(t, "GetPermissionsByResourceID", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// TestCreator_CreateUser_TheBodyIsSafeToRerun is the property RunInTransaction relies on: a
// second run of the body, as after a deadlock, takes the shared lock first again, inserts the user
// again, names the id THAT insert assigned on both permission and default writes, and discards the
// prior attempt's default results (#1122 decision 5).
func TestCreator_CreateUser_TheBodyIsSafeToRerun(t *testing.T) {
	t.Run("replaces prior attempt defaults with the winning attempt", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		expectAccountPermissionLookup(db, accountPermissions())

		tx1 := &sql.Tx{}
		tx2 := &sql.Tx{}
		db.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
			if err := fn(tx1); err != nil {
				return err
			}
			return fn(tx2)
		}).Once()

		var steps []string
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx1).
			Run(func(mock.Arguments) { steps = append(steps, "tx1:lock") }).Return(managePermissionID, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(&record.Settings{}, nil).Once()
		db.On("CreateUser", mock.Anything, tx1, mock.Anything).Run(func(args mock.Arguments) {
			args.Get(2).(*record.User).ID = 77
			steps = append(steps, "tx1:user")
		}).Return(nil).Once()
		db.On("CreateUserPermission", mock.Anything, tx1, mock.MatchedBy(func(up *record.UserPermission) bool {
			return up.UserID == 77 && up.PermissionID == accountPermissionID
		})).Run(func(mock.Arguments) { steps = append(steps, "tx1:perm") }).Return(nil).Once()
		db.On("ApplyNewUserDefaults", mock.Anything, tx1, int64(77)).
			Run(func(mock.Arguments) { steps = append(steps, "tx1:defaults") }).
			Return(record.NewUserDefaults{
				Roles:  []record.NewUserDefaultRoleItem{{ID: 1, RoleIdentifier: "stale-role"}},
				Groups: []record.NewUserDefaultGroupItem{{ID: 2, GroupIdentifier: "stale-group"}},
			}, nil).Once()

		freshDefaults := record.NewUserDefaults{
			Roles:  []record.NewUserDefaultRoleItem{{ID: 3, RoleIdentifier: "fresh-role"}},
			Groups: []record.NewUserDefaultGroupItem{{ID: 4, GroupIdentifier: "fresh-group"}},
		}
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx2).
			Run(func(mock.Arguments) { steps = append(steps, "tx2:lock") }).Return(managePermissionID, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(&record.Settings{}, nil).Once()
		db.On("CreateUser", mock.Anything, tx2, mock.Anything).Run(func(args mock.Arguments) {
			args.Get(2).(*record.User).ID = 78
			steps = append(steps, "tx2:user")
		}).Return(nil).Once()
		db.On("CreateUserPermission", mock.Anything, tx2, mock.MatchedBy(func(up *record.UserPermission) bool {
			return up.UserID == 78 && up.PermissionID == accountPermissionID
		})).Run(func(mock.Arguments) { steps = append(steps, "tx2:perm") }).Return(nil).Once()
		db.On("ApplyNewUserDefaults", mock.Anything, tx2, int64(78)).
			Run(func(mock.Arguments) { steps = append(steps, "tx2:defaults") }).
			Return(freshDefaults, nil).Once()

		result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})
		require.NoError(t, err)
		require.NotNil(t, result)

		assert.Equal(t, []string{
			"tx1:lock", "tx1:user", "tx1:perm", "tx1:defaults",
			"tx2:lock", "tx2:user", "tx2:perm", "tx2:defaults",
		}, steps)
		assert.Equal(t, int64(78), result.User.ID, "the caller sees the id of the attempt that committed")
		assert.Equal(t, freshDefaults, result.Defaults, "the caller sees only the winning attempt's defaults")
	})

	t.Run("discards prior attempt defaults when retry commits with empty defaults", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		expectAccountPermissionLookup(db, accountPermissions())

		tx1 := &sql.Tx{}
		tx2 := &sql.Tx{}
		db.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
			if err := fn(tx1); err != nil {
				return err
			}
			return fn(tx2)
		}).Once()

		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx1).Return(managePermissionID, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(&record.Settings{}, nil).Once()
		db.On("CreateUser", mock.Anything, tx1, mock.Anything).Run(func(args mock.Arguments) {
			args.Get(2).(*record.User).ID = 77
		}).Return(nil).Once()
		db.On("CreateUserPermission", mock.Anything, tx1, mock.Anything).Return(nil).Once()
		db.On("ApplyNewUserDefaults", mock.Anything, tx1, int64(77)).Return(record.NewUserDefaults{
			Roles: []record.NewUserDefaultRoleItem{{ID: 1, RoleIdentifier: "stale-role"}},
		}, nil).Once()

		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx2).Return(managePermissionID, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(&record.Settings{}, nil).Once()
		db.On("CreateUser", mock.Anything, tx2, mock.Anything).Run(func(args mock.Arguments) {
			args.Get(2).(*record.User).ID = 78
		}).Return(nil).Once()
		db.On("CreateUserPermission", mock.Anything, tx2, mock.Anything).Return(nil).Once()
		db.On("ApplyNewUserDefaults", mock.Anything, tx2, int64(78)).Return(record.NewUserDefaults{
			Roles:  []record.NewUserDefaultRoleItem{},
			Groups: []record.NewUserDefaultGroupItem{},
		}, nil).Once()

		result, err := New(db).CreateUser(context.Background(), &Input{Email: "ada@example.com"})
		require.NoError(t, err)
		assert.Equal(t, int64(78), result.User.ID)
		assert.Empty(t, result.Defaults.Roles)
		assert.Empty(t, result.Defaults.Groups)
	})
}

// CreateUserInTransaction is for a caller that writes other rows beside the account and must
// commit them together (activation, #207): the shared lock runs as the very first statement on
// the caller's transaction, before account-permission reads can fix a MySQL snapshot, and every
// read and write runs on tx with no nested transaction (#1122 decision 5).
func TestCreator_CreateUserInTransaction_RunsEverythingOnTheCallersTransaction(t *testing.T) {
	db := datamocks.NewDatabase(t)

	wantDefaults := record.NewUserDefaults{
		Roles:  []record.NewUserDefaultRoleItem{{ID: 11, RoleIdentifier: "customer"}},
		Groups: []record.NewUserDefaultGroupItem{{ID: 21, GroupIdentifier: "everyone"}},
	}

	var calls []string
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).
		Run(func(mock.Arguments) { calls = append(calls, "shared lock") }).
		Return(managePermissionID, nil).Once()
	// The link was issued before signup switched to optional email.
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{
		SelfRegistrationEnabled: true, SMTPEnabled: true, SignInIdentifier: "email_or_username", EmailCollection: "optional",
	}, nil).Once()
	db.On("GetResourceByResourceIdentifier", mock.Anything, txSentinel, builtin.AuthServerResourceIdentifier).
		Run(func(mock.Arguments) { calls = append(calls, "resource lookup") }).
		Return(&record.Resource{ID: 3}, nil).Once()
	db.On("GetPermissionsByResourceID", mock.Anything, txSentinel, int64(3)).
		Run(func(mock.Arguments) { calls = append(calls, "permissions lookup") }).
		Return(accountPermissions(), nil).Once()
	db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Run(func(args mock.Arguments) {
		args.Get(2).(*record.User).ID = 77
		calls = append(calls, "user row")
	}).Return(nil).Once()
	db.On("CreateUserPermission", mock.Anything, txSentinel, mock.MatchedBy(func(up *record.UserPermission) bool {
		return up.UserID == 77 && up.PermissionID == accountPermissionID
	})).Run(func(mock.Arguments) { calls = append(calls, "permission row") }).Return(nil).Once()
	db.On("ApplyNewUserDefaults", mock.Anything, txSentinel, int64(77)).
		Run(func(mock.Arguments) { calls = append(calls, "apply defaults") }).
		Return(wantDefaults, nil).Once()

	result, err := New(db).CreateUserInTransaction(context.Background(), txSentinel, &Input{
		Email:            "ada@example.com",
		SelfRegistration: true,
		EmailVerified:    true,
		PasswordHash:     "hash",
	})
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.User)

	assert.Equal(t, []string{
		"shared lock",
		"resource lookup",
		"permissions lookup",
		"user row",
		"permission row",
		"apply defaults",
	}, calls, "shared lock must precede account-permission reads on the caller's transaction")
	assert.Equal(t, int64(77), result.User.ID)
	assert.True(t, result.User.Enabled)
	assert.True(t, result.User.EmailVerified)
	assert.Equal(t, "hash", result.User.PasswordHash)
	require.Len(t, result.User.Permissions, 1)
	assert.Equal(t, accountPermissionID, result.User.Permissions[0].ID)
	assert.Equal(t, wantDefaults, result.Defaults)
	db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// A failed insert is the caller's to roll back, so it is returned as it is and nothing after it
// is written.
func TestCreator_CreateUserInTransaction_AFailedUserInsertIsReturnedAndWritesNoPermission(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(managePermissionID, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{}, nil).Once()
	db.On("GetResourceByResourceIdentifier", mock.Anything, txSentinel, builtin.AuthServerResourceIdentifier).
		Return(&record.Resource{ID: 3}, nil).Once()
	db.On("GetPermissionsByResourceID", mock.Anything, txSentinel, int64(3)).Return(accountPermissions(), nil).Once()

	boom := errors.New("the engine refused the insert")
	db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Return(boom).Once()

	result, err := New(db).CreateUserInTransaction(context.Background(), txSentinel, &Input{Email: "ada@example.com"})

	require.ErrorIs(t, err, boom)
	assert.Nil(t, result)
	db.AssertNotCalled(t, "CreateUserPermission", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "ApplyNewUserDefaults", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

func TestCreator_CreateUserInTransaction_AFailedLockStopsBeforeResourceLookup(t *testing.T) {
	db := datamocks.NewDatabase(t)
	boom := errors.New("manage permission missing")
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(int64(0), boom).Once()

	result, err := New(db).CreateUserInTransaction(context.Background(), txSentinel, &Input{Email: "ada@example.com"})

	require.ErrorIs(t, err, boom)
	assert.Nil(t, result)
	db.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "ApplyNewUserDefaults", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// A nil transaction would make every write commit on its own, which is the one thing a caller
// choosing this method is avoiding, so it is refused before anything is read or written.
func TestCreator_CreateUserInTransaction_RefusesANilTransaction(t *testing.T) {
	db := datamocks.NewDatabase(t)

	result, err := New(db).CreateUserInTransaction(context.Background(), nil, &Input{Email: "ada@example.com"})

	require.Error(t, err)
	assert.Nil(t, result)
	db.AssertNotCalled(t, "AcquireManagePermissionRowForShare", mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "CreateUser", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "ApplyNewUserDefaults", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// A user the administrator creates with a set-password email is inserted already holding the code
// that answers the emailed link, so no write after the insert stores it (#471 decision 4).
func TestCreator_CreateUser_InsertsTheResetCodeTheInputCarries(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())

	issuedAt := time.Date(2026, 10, 6, 12, 30, 0, 0, time.UTC)
	var inserted record.User
	datamocks.ExpectRunInTransaction(db, txSentinel)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(managePermissionID, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{}, nil).Once()
	db.On("CreateUser", mock.Anything, txSentinel, mock.Anything).Run(func(args mock.Arguments) {
		u := args.Get(2).(*record.User)
		u.ID = 88
		inserted = *u
	}).Return(nil).Once()
	db.On("CreateUserPermission", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()
	db.On("ApplyNewUserDefaults", mock.Anything, txSentinel, int64(88)).Return(record.NewUserDefaults{
		Roles:  []record.NewUserDefaultRoleItem{},
		Groups: []record.NewUserDefaultGroupItem{},
	}, nil).Once()

	result, err := New(db).CreateUser(context.Background(), &Input{
		Email:                       "ada@example.com",
		ForgotPasswordCodeEncrypted: []byte("ciphertext"),
		ForgotPasswordCodeHash:      "the-code-hash",
		ForgotPasswordCodeIssuedAt:  sql.NullTime{Time: issuedAt, Valid: true},
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, []byte("ciphertext"), inserted.ForgotPasswordCodeEncrypted)
	assert.Equal(t, "the-code-hash", inserted.ForgotPasswordCodeHash)
	assert.Equal(t, sql.NullTime{Time: issuedAt, Valid: true}, inserted.ForgotPasswordCodeIssuedAt)
	assert.Equal(t, "the-code-hash", result.User.ForgotPasswordCodeHash, "the returned user is the row inserted")
}

// A form accepted when verification was optional must not create an unverified
// account after an administrator requires verification while the form is in flight.
func TestCreator_DirectSignupRechecksVerificationUnderLock(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())
	datamocks.ExpectRunInTransaction(db, txSentinel)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(managePermissionID, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{
		SelfRegistrationEnabled: true, SMTPEnabled: true, SelfRegistrationRequiresEmailVerification: true,
	}, nil).Once()

	_, err := New(db).CreateUser(context.Background(), &Input{Email: "ana@example.org", SelfRegistration: true})
	require.ErrorIs(t, err, ErrIdentifierPolicy)
}

func TestCreator_IdentifierPolicyErrorCarriesCommittedPolicy(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectAccountPermissionLookup(db, accountPermissions())
	datamocks.ExpectRunInTransaction(db, txSentinel)
	db.On("AcquireManagePermissionRowForShare", mock.Anything, txSentinel).Return(managePermissionID, nil).Once()
	db.On("GetSettingsByIDForShare", mock.Anything, txSentinel, int64(1)).Return(&record.Settings{
		SignInIdentifier: identity.Username, EmailCollection: identity.None,
	}, nil).Once()

	_, err := New(db).CreateUser(context.Background(), &Input{Email: "ana@example.org", Username: "Ana23"})
	require.ErrorIs(t, err, ErrIdentifierPolicy)
	var policyErr *IdentifierPolicyError
	require.ErrorAs(t, err, &policyErr)
	assert.Equal(t, identity.Resolve(identity.Username, identity.None), policyErr.Policy)
}
