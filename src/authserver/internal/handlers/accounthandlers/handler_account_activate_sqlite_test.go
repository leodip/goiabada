package accounthandlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	accounthandlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
)

// The activation handlers over a real SQLite database migrated to head, for the two properties
// the Database mock can only show were asked for: that an expired link's delete leaves a row a
// registration replaced meanwhile, and that a failed activation leaves no account behind (#207).
// The mock shows which transaction a call named; only an engine shows what a rollback undid.

func newActivationSQLiteDB(t *testing.T) *sqlitedb.Database {
	t.Helper()
	return sqlitedbtest.NewMigrated(t)
}

// replacingDB is the real database with one interleaving forced into it: the first lookup of a
// pending registration by code hash returns the row it read, but only after a registration has
// replaced that row's code, which is the window between the expired link's lookup and its delete.
type replacingDB struct {
	*sqlitedb.Database
	afterLookup func(read *record.PreRegistration)
}

func (d *replacingDB) GetPreRegistrationByVerificationCodeHash(ctx context.Context, tx *sql.Tx,
	codeHash string) (*record.PreRegistration, error) {

	read, err := d.Database.GetPreRegistrationByVerificationCodeHash(ctx, tx, codeHash)
	if err == nil && read != nil && d.afterLookup != nil {
		run := d.afterLookup
		d.afterLookup = nil
		run(read)
	}
	return read, err
}

func TestHandleActivateGet_ExpiredLink_OnSQLite(t *testing.T) {
	const expiredCode = "the-expired-activation-code"
	const freshCode = "the-fresh-activation-code"

	// The agreed behavior the fence must keep: an expired code nobody replaced is deleted, so the
	// refusal page's "register again" works at once.
	t.Run("an unchanged expired code is deleted", func(t *testing.T) {
		db := newActivationSQLiteDB(t)
		ctx := context.Background()

		row, codeHash := preRegistrationWithCode(t, 0, activateTestEmail, expiredCode, time.Now().UTC().Add(-11*time.Minute))
		require.NoError(t, db.CreatePreRegistration(ctx, nil, row))

		pageRenderer := handlersmocks.NewPageRenderer(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRenderedLinkExpired(pageRenderer)
		expectAuditFailedActivationCode(auditLogger, "code_expired", row.ID)

		HandleActivateGet(pageRenderer, newMarkerTestStore(), db, auditLogger, testDataCipher).
			ServeHTTP(httptest.NewRecorder(), activationLinkFollowedRequest(expiredCode))

		gone, err := db.GetPreRegistrationByVerificationCodeHash(ctx, nil, codeHash)
		require.NoError(t, err)
		assert.Nil(t, gone, "the expired pending registration is deleted")
		pageRenderer.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// A registration for the address replaces the dead row's code, keeping its id, between the
	// expired link's lookup and its delete. The fresh link must survive: it was just mailed, and
	// its code and form windows have only started (#207 decision 6).
	t.Run("a code replaced after the lookup survives the expired link's delete", func(t *testing.T) {
		db := newActivationSQLiteDB(t)
		ctx := context.Background()

		row, _ := preRegistrationWithCode(t, 0, activateTestEmail, expiredCode, time.Now().UTC().Add(-11*time.Minute))
		require.NoError(t, db.CreatePreRegistration(ctx, nil, row))

		freshEncrypted, err := testDataCipher.Encrypt(freshCode)
		require.NoError(t, err)
		freshHash := hashutil.HashString(freshCode)

		raced := &replacingDB{Database: db, afterLookup: func(read *record.PreRegistration) {
			replaced, replaceErr := db.TryReplacePreRegistrationCode(ctx, nil, read.ID, read.VerificationCodeHash,
				freshEncrypted, freshHash, time.Now().UTC())
			require.NoError(t, replaceErr)
			require.True(t, replaced, "the registration's replacement takes effect between the lookup and the delete")
		}}

		pageRenderer := handlersmocks.NewPageRenderer(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRenderedLinkExpired(pageRenderer)
		expectAuditFailedActivationCode(auditLogger, "code_expired", row.ID)

		rr := httptest.NewRecorder()
		HandleActivateGet(pageRenderer, newMarkerTestStore(), raced, auditLogger, testDataCipher).
			ServeHTTP(rr, activationLinkFollowedRequest(expiredCode))

		assert.Equal(t, http.StatusOK, rr.Code, "the expired link is refused as any expired link is")
		fresh, err := db.GetPreRegistrationByVerificationCodeHash(ctx, nil, freshHash)
		require.NoError(t, err)
		require.NotNil(t, fresh, "an expired link must not delete the fresh link that replaced it")
		assert.Equal(t, row.ID, fresh.ID)
		pageRenderer.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// consumptionFailingDB is the real database whose consumption of the pending registration fails,
// the last write of an activation, after the user row and its permission.
type consumptionFailingDB struct {
	*sqlitedb.Database
}

func (d *consumptionFailingDB) DeletePreRegistrationHoldingCode(context.Context, *sql.Tx, int64, string) (bool, error) {
	return false, errs.New("the engine refused the pending registration's delete")
}

func TestHandleActivatePost_OnSQLite(t *testing.T) {
	const code = "the-outstanding-activation-code"
	const chosenPassword = "Chosen-At-Activation-1!"

	// arrange writes what a seeded server and one registration leave: the singleton settings row,
	// the auth server resource with its account and manage permissions, and the pending
	// registration the link was mailed for.
	arrange := func(t *testing.T, db *sqlitedb.Database) (*record.PreRegistration, string, int64) {
		t.Helper()
		ctx := context.Background()
		settings := &record.Settings{
			// Delivery was turned off after the link was mailed (#526).
			AppName: "TestApp", SelfRegistrationEnabled: true, SelfRegistrationRequiresEmailVerification: true,
			Issuer:                 "https://auth.example.com",
			AESEncryptionKeyLegacy: []byte{},
		}
		require.NoError(t, db.CreateSettings(ctx, nil, settings))
		resource := &record.Resource{ResourceIdentifier: builtin.AuthServerResourceIdentifier}
		require.NoError(t, db.CreateResource(ctx, nil, resource))
		require.NoError(t, db.CreatePermission(ctx, nil, &record.Permission{
			PermissionIdentifier: builtin.ManageAccountPermissionIdentifier,
			ResourceID:           resource.ID,
		}))
		require.NoError(t, db.CreatePermission(ctx, nil, &record.Permission{
			PermissionIdentifier: builtin.ManagePermissionIdentifier,
			ResourceID:           resource.ID,
		}))
		row, codeHash := preRegistrationWithCode(t, 0, activateTestEmail, code, time.Now().UTC())
		require.NoError(t, db.CreatePreRegistration(ctx, nil, row))
		return row, codeHash, settings.ID
	}

	t.Run("a completed activation commits the account, applies defaults chosen after pre-registration, and consumes the registration", func(t *testing.T) {
		db := newActivationSQLiteDB(t)
		ctx := context.Background()
		row, codeHash, settingsID := arrange(t, db)

		// Configure defaults AFTER the pre-registration already exists: activation must apply
		// the choices in effect at activation time, recording only direct grants (not roles
		// inherited through a default group) (#1122 decisions 4 and 6).
		directRole := &record.Role{RoleIdentifier: "customer", Description: "Customer", VisibleToAllClients: true}
		require.NoError(t, db.CreateRole(ctx, nil, directRole))
		inheritedRole := &record.Role{RoleIdentifier: "group-inherited", Description: "Inherited", VisibleToAllClients: true}
		require.NoError(t, db.CreateRole(ctx, nil, inheritedRole))
		defaultGroup := &record.Group{GroupIdentifier: "everyone", Description: "Everyone"}
		require.NoError(t, db.CreateGroup(ctx, nil, defaultGroup))
		require.NoError(t, db.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: defaultGroup.ID, RoleID: inheritedRole.ID}))
		require.NoError(t, db.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: directRole.ID}))
		require.NoError(t, db.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: defaultGroup.ID}))

		pageRenderer := handlersmocks.NewPageRenderer(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		passwordValidator.On("ValidatePassword", record.PasswordPolicyMedium, chosenPassword, mock.Anything).Return(nil).Once()

		var events []string
		var createdDetails, activatedDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventCreatedUser, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, audit.EventCreatedUser)
			createdDetails = args.Get(2).(map[string]interface{})
		}).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventActivatedAccount, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, audit.EventActivatedAccount)
			activatedDetails = args.Get(2).(map[string]interface{})
		}).Return().Once()
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/account_register_activation_result.html", mock.Anything).Return(nil).Once()

		store := newMarkerTestStore()
		HandleActivatePost(pageRenderer, store, heldCeremonies{}, db, usercreation.New(db), passwordValidator, auditLogger, testBaseURL, testAdminConsoleBaseURL).
			ServeHTTP(httptest.NewRecorder(), postActivationWithMarker(t, store, chosenPassword, chosenPassword, row.ID, codeHash))

		user, err := db.GetUserByEmail(ctx, nil, activateTestEmail)
		require.NoError(t, err)
		require.NotNil(t, user, "the account is committed")
		assert.True(t, user.EmailVerified)
		permissions, err := db.GetUserPermissionsByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Len(t, permissions, 1, "with its account permission")
		userRoles, err := db.GetUserRolesByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.Len(t, userRoles, 1, "only the direct default role is stored on users_roles")
		assert.Equal(t, directRole.ID, userRoles[0].RoleID)
		userGroups, err := db.GetUserGroupsByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.Len(t, userGroups, 1, "the default group membership is stored on users_groups")
		assert.Equal(t, defaultGroup.ID, userGroups[0].GroupID)
		pending, err := db.GetPreRegistrationByID(ctx, nil, row.ID)
		require.NoError(t, err)
		assert.Nil(t, pending, "and the pending registration is consumed with it")

		assert.Equal(t, []string{audit.EventCreatedUser, audit.EventActivatedAccount}, events)
		assert.Equal(t, map[string]interface{}{
			"user_id":      user.ID,
			"email_digest": lowercaseAddressDigest("user+tag@example.com"),
			"default_roles": []map[string]interface{}{
				{"id": directRole.ID, "role_identifier": "customer"},
			},
			"default_groups": []map[string]interface{}{
				{"id": defaultGroup.ID, "group_identifier": "everyone"},
			},
		}, createdDetails)
		assert.Equal(t, map[string]interface{}{
			"user_id":      user.ID,
			"email_digest": lowercaseAddressDigest("user+tag@example.com"),
		}, activatedDetails)
		auditLogger.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)
	})

	// The account used to commit in its own transaction before the consumption, so a failure
	// after it answered the 500 page over a verified, enabled account (docs/development/data.md, Multi-row writes and list saves).
	t.Run("a consumption that fails after the account insert commits no account or default links", func(t *testing.T) {
		db := newActivationSQLiteDB(t)
		ctx := context.Background()
		row, codeHash, settingsID := arrange(t, db)

		directRole := &record.Role{RoleIdentifier: "customer", Description: "Customer", VisibleToAllClients: true}
		require.NoError(t, db.CreateRole(ctx, nil, directRole))
		defaultGroup := &record.Group{GroupIdentifier: "everyone", Description: "Everyone"}
		require.NoError(t, db.CreateGroup(ctx, nil, defaultGroup))
		require.NoError(t, db.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: directRole.ID}))
		require.NoError(t, db.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: defaultGroup.ID}))

		pageRenderer := handlersmocks.NewPageRenderer(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		passwordValidator.On("ValidatePassword", record.PasswordPolicyMedium, chosenPassword, mock.Anything).Return(nil).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

		store := newMarkerTestStore()
		HandleActivatePost(pageRenderer, store, heldCeremonies{}, &consumptionFailingDB{Database: db}, usercreation.New(db), passwordValidator,
			auditLogger, testBaseURL, testAdminConsoleBaseURL).
			ServeHTTP(httptest.NewRecorder(), postActivationWithMarker(t, store, chosenPassword, chosenPassword, row.ID, codeHash))

		user, err := db.GetUserByEmail(ctx, nil, activateTestEmail)
		require.NoError(t, err)
		assert.Nil(t, user, "a failed activation must leave no account")
		var permissionRows int
		require.NoError(t, db.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users_permissions").Scan(&permissionRows))
		assert.Zero(t, permissionRows, "and no account permission")
		var roleRows int
		require.NoError(t, db.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users_roles").Scan(&roleRows))
		assert.Zero(t, roleRows, "and no default role links")
		var groupRows int
		require.NoError(t, db.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users_groups").Scan(&groupRows))
		assert.Zero(t, groupRows, "and no default group links")
		pending, err := db.GetPreRegistrationByID(ctx, nil, row.ID)
		require.NoError(t, err)
		require.NotNil(t, pending, "a failed activation must leave the pending registration")
		assert.Equal(t, codeHash, pending.VerificationCodeHash)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})
}
