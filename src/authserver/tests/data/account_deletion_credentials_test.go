package datatests

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type uncountedFailures struct{}

func (uncountedFailures) RecordCredentialFailure(*http.Request) {}

type noAccountOpsNotices struct{}

func (noAccountOpsNotices) Send(accountnotice.Notice, accountnotice.Recipient) {}

// changeBeforeDeletion runs change, a real committed credential change, right before
// accountops.DeleteAccount opens its deletion transaction.
type changeBeforeDeletion struct {
	data.Database
	transactions int
	change       func()
}

func (d *changeBeforeDeletion) RunInTransaction(ctx context.Context, body func(*sql.Tx) error) error {
	d.transactions++
	if d.transactions == 1 {
		d.change()
	}
	return d.Database.RunInTransaction(ctx, body)
}

type recordedAuditEvent struct {
	eventType string
	details   map[string]interface{}
}

type recordingAuditLogger struct {
	mu     sync.Mutex
	events []recordedAuditEvent
}

func (a *recordingAuditLogger) Log(_ context.Context, eventType string, details map[string]interface{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	copied := make(map[string]interface{}, len(details))
	for k, v := range details {
		copied[k] = v
	}
	a.events = append(a.events, recordedAuditEvent{eventType: eventType, details: copied})
}

func (a *recordingAuditLogger) ofType(eventType string) []recordedAuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []recordedAuditEvent
	for _, ev := range a.events {
		if ev.eventType == eventType {
			out = append(out, ev)
		}
	}
	return out
}

func seedDataRememberedBrowser(t *testing.T, db data.Database, user *record.User, browserName, browserOS string, createdAt, expiresAt time.Time, authStateGen, level2Gen int64) *record.RememberedBrowser {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	secret, ok := rememberedbrowser.ParseSecret(hex.EncodeToString(b))
	require.True(t, ok)

	entry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        newTestManagementID(),
		BrowserName:         browserName,
		BrowserOS:           browserOS,
		CreatedAt:           createdAt,
		ExpiresAt:           expiresAt,
		AuthStateGeneration: authStateGen,
		Level2Generation:    level2Gen,
	}
	require.NoError(t, db.CreateRememberedBrowser(context.Background(), nil, entry, secret.Digest()))
	return entry
}

// A deletion whose password, authenticator, auth-state generation, or newly enrolled second factor
// was replaced and committed between the card's edge read and accountops.DeleteAccount's
// transaction is refused under lock, and the account is kept (#783 decision 1, #1278).
//
// Takes ~2-4 s on MySQL and SQL Server because migratedIsolatedDB creates and migrates one
// isolated database shared across the subtests.
func TestAccountDeletion_RefusesCredentialsReplacedBeforeTheDeletion(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := migratedIsolatedDB(t)
	resource := &record.Resource{ResourceIdentifier: builtin.AuthServerResourceIdentifier}
	require.NoError(t, h.DB.CreateResource(ctx, nil, resource))
	manage := &record.Permission{ResourceID: resource.ID, PermissionIdentifier: builtin.ManagePermissionIdentifier}
	require.NoError(t, h.DB.CreatePermission(ctx, nil, manage))

	const password = "D3letion-test-password!"
	hash, err := passwordhash.Hash(password)
	require.NoError(t, err)

	for _, tc := range []struct {
		name        string
		enrollFirst bool
		change      func(t *testing.T, user *record.User)
		wantErr     error
	}{
		{
			name: "password replaced",
			change: func(t *testing.T, user *record.User) {
				replacement, hashErr := passwordhash.Hash("A-new-current-password-123!")
				require.NoError(t, hashErr)
				require.NoError(t, h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
					if setErr := h.DB.SetUserPasswordHash(ctx, tx, user.ID, replacement); setErr != nil {
						return setErr
					}
					_, incrementErr := h.DB.IncrementUserAuthStateGeneration(ctx, tx, user.ID)
					return incrementErr
				}))
			},
			wantErr: accountops.ErrPasswordReplaced,
		},
		{
			name: "auth state generation incremented",
			change: func(t *testing.T, user *record.User) {
				require.NoError(t, h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
					_, incrementErr := h.DB.IncrementUserAuthStateGeneration(ctx, tx, user.ID)
					return incrementErr
				}))
			},
			wantErr: accountops.ErrConcurrentUpdate,
		},
		{
			name:        "authenticator replaced",
			enrollFirst: true,
			change: func(t *testing.T, user *record.User) {
				current, readErr := h.DB.GetUserByID(ctx, nil, user.ID)
				require.NoError(t, readErr)
				removed, removeErr := otpcredential.Remove(ctx, h.DB, current)
				require.NoError(t, removeErr)
				require.True(t, removed.Removed)
				reenrolled, reenrollErr := otpcredential.Establish(ctx, h.DB, dataCipher, removed.Current, otptest.NewSecret(t))
				require.NoError(t, reenrollErr)
				require.True(t, reenrolled.Established)
			},
			wantErr: accountops.ErrAuthenticatorReplaced,
		},
		{
			name: "second factor newly enabled",
			change: func(t *testing.T, user *record.User) {
				current, readErr := h.DB.GetUserByID(ctx, nil, user.ID)
				require.NoError(t, readErr)
				established, establishErr := otpcredential.Establish(ctx, h.DB, dataCipher, current, otptest.NewSecret(t))
				require.NoError(t, establishErr)
				require.True(t, established.Established)
			},
			wantErr: accountops.ErrSecondFactorRequired,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := newHolder(t, h.DB, true)
			require.NoError(t, h.DB.SetUserPasswordHash(ctx, nil, user.ID, hash))
			user, err = h.DB.GetUserByID(ctx, nil, user.ID)
			require.NoError(t, err)
			if tc.enrollFirst {
				established, establishErr := otpcredential.Establish(ctx, h.DB, dataCipher, user, otptest.NewSecret(t))
				require.NoError(t, establishErr)
				require.True(t, established.Established)
				user, err = h.DB.GetUserByID(ctx, nil, user.ID)
				require.NoError(t, err)
			}

			db := &changeBeforeDeletion{Database: h.DB, change: func() { tc.change(t, user) }}
			delErr := accountops.DeleteAccount(ctx, db, &countingAuditLogger{}, noAccountOpsNotices{}, noLogoutTokens{}, accountops.DeleteAccountInput{
				Subject:  user.Subject,
				Settings: &record.Settings{ID: 1, AccountDeletionEnabled: true},
				User:     user,
			})

			require.Equal(t, 1, db.transactions, "the change ran right before the deletion's transaction")
			require.ErrorIs(t, delErr, tc.wantErr)
			kept, err := h.DB.GetUserByID(ctx, nil, user.ID)
			require.NoError(t, err)
			assert.NotNil(t, kept, "the account is kept")
		})
	}
}

// Self-service account deletion via accountops.DeleteAccount enforces AccountDeletionEnabled,
// last-administrator protection across direct/role/group-role grants without purging remembered
// browsers on refusal, and purges only the deleted user's remembered browsers on commit (#783, #1278).
func TestAccountDeletion_LastAdministratorAndRememberedBrowsers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := migratedIsolatedDB(t)
	resource := &record.Resource{ResourceIdentifier: builtin.AuthServerResourceIdentifier}
	require.NoError(t, h.DB.CreateResource(ctx, nil, resource))
	manage := &record.Permission{ResourceID: resource.ID, PermissionIdentifier: builtin.ManagePermissionIdentifier}
	require.NoError(t, h.DB.CreatePermission(ctx, nil, manage))

	t.Run("refused while setting is off", func(t *testing.T) {
		user := newHolder(t, h.DB, true)
		err := accountops.DeleteAccount(ctx, h.DB, &countingAuditLogger{}, noAccountOpsNotices{}, noLogoutTokens{}, accountops.DeleteAccountInput{
			Subject:  user.Subject,
			Settings: &record.Settings{ID: 1, AccountDeletionEnabled: false},
			User:     user,
		})
		require.ErrorIs(t, err, accountops.ErrAccountDeletionDisabled)
		kept, readErr := h.DB.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, readErr)
		assert.NotNil(t, kept)
	})

	t.Run("purges all remembered browsers of deleted user and keeps bystander's", func(t *testing.T) {
		user := newHolder(t, h.DB, true)
		bystander := newHolder(t, h.DB, true)
		now := time.Now().UTC().Truncate(time.Second)

		seedDataRememberedBrowser(t, h.DB, user, "Chrome 131", "Linux", now.Add(-2*time.Hour), now.Add(14*24*time.Hour), user.AuthStateGeneration, user.Level2Generation)
		seedDataRememberedBrowser(t, h.DB, user, "Firefox 132", "macOS", now.Add(-48*time.Hour), now.Add(-time.Hour), user.AuthStateGeneration, user.Level2Generation)
		seedDataRememberedBrowser(t, h.DB, user, "Safari 18", "iOS", now.Add(-3*time.Hour), now.Add(14*24*time.Hour), user.AuthStateGeneration-1, user.Level2Generation)
		bystanderBrowser := seedDataRememberedBrowser(t, h.DB, bystander, "Edge 130", "Windows", now.Add(-time.Hour), now.Add(14*24*time.Hour), bystander.AuthStateGeneration, bystander.Level2Generation)

		auditor := &recordingAuditLogger{}
		err := accountops.DeleteAccount(ctx, h.DB, auditor, noAccountOpsNotices{}, noLogoutTokens{}, accountops.DeleteAccountInput{
			Subject:  user.Subject,
			Settings: &record.Settings{ID: 1, AccountDeletionEnabled: true},
			User:     user,
		})
		require.NoError(t, err)

		gone, err := h.DB.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
		browsers, err := h.DB.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, browsers)
		bystanderBrowsers, err := h.DB.GetRememberedBrowsersByUserID(ctx, nil, bystander.ID)
		require.NoError(t, err)
		require.Len(t, bystanderBrowsers, 1)
		assert.Equal(t, bystanderBrowser.ManagementID, bystanderBrowsers[0].ManagementID)

		forgottenEvents := auditor.ofType(audit.EventRememberedBrowserForgotten)
		require.Len(t, forgottenEvents, 1)
		assert.Equal(t, user.ID, forgottenEvents[0].details["user_id"])
		assert.Equal(t, audit.RememberedBrowserReasonAccountDeleted, forgottenEvents[0].details["reason"])
		assert.Equal(t, int64(3), forgottenEvents[0].details["affected_count"])
		assert.Equal(t, audit.RememberedBrowserActorSourceSelf, forgottenEvents[0].details["actor_source"])
	})

	routes := []struct {
		name  string
		grant func(t *testing.T, db data.Database, userID int64)
		other func(t *testing.T, db data.Database) *record.User
	}{
		{
			name: "directly",
			grant: func(t *testing.T, db data.Database, userID int64) {
				grantToUser(t, db, userID, manage.ID)
			},
			other: func(t *testing.T, db data.Database) *record.User {
				role := &record.Role{RoleIdentifier: "del-other-role-" + newTestManagementID()[:8]}
				require.NoError(t, db.CreateRole(ctx, nil, role))
				grantToRole(t, db, role.ID, manage.ID)
				u := newHolder(t, db, true)
				giveRoleToUser(t, db, u.ID, role.ID)
				return u
			},
		},
		{
			name: "through a role",
			grant: func(t *testing.T, db data.Database, userID int64) {
				role := &record.Role{RoleIdentifier: "del-role-" + newTestManagementID()[:8]}
				require.NoError(t, db.CreateRole(ctx, nil, role))
				grantToRole(t, db, role.ID, manage.ID)
				giveRoleToUser(t, db, userID, role.ID)
			},
			other: func(t *testing.T, db data.Database) *record.User {
				u := newHolder(t, db, true)
				grantToUser(t, db, u.ID, manage.ID)
				return u
			},
		},
		{
			name: "through a group's role",
			grant: func(t *testing.T, db data.Database, userID int64) {
				group := &record.Group{GroupIdentifier: "del-group-" + newTestManagementID()[:8]}
				require.NoError(t, db.CreateGroup(ctx, nil, group))
				role := &record.Role{RoleIdentifier: "del-grole-" + newTestManagementID()[:8]}
				require.NoError(t, db.CreateRole(ctx, nil, role))
				grantToRole(t, db, role.ID, manage.ID)
				giveRoleToGroup(t, db, group.ID, role.ID)
				joinGroup(t, db, userID, group.ID)
			},
			other: func(t *testing.T, db data.Database) *record.User {
				u := newHolder(t, db, true)
				grantToUser(t, db, u.ID, manage.ID)
				return u
			},
		},
	}

	for _, route := range routes {
		t.Run("last administrator "+route.name, func(t *testing.T) {
			user := newHolder(t, h.DB, true)
			route.grant(t, h.DB, user.ID)
			now := time.Now().UTC().Truncate(time.Second)
			adminBrowser := seedDataRememberedBrowser(t, h.DB, user, "Chrome 131", "Linux", now.Add(-time.Hour), now.Add(14*24*time.Hour), user.AuthStateGeneration, user.Level2Generation)

			sole, soleErr := accountops.CheckSoleAdministrator(ctx, h.DB, user)
			require.NoError(t, soleErr)
			assert.True(t, sole)

			refusedAudit := &recordingAuditLogger{}
			err := accountops.DeleteAccount(ctx, h.DB, refusedAudit, noAccountOpsNotices{}, noLogoutTokens{}, accountops.DeleteAccountInput{
				Subject:  user.Subject,
				Settings: &record.Settings{ID: 1, AccountDeletionEnabled: true},
				User:     user,
			})
			require.ErrorIs(t, err, permissions.ErrLastAdministrator)
			assert.Empty(t, refusedAudit.ofType(audit.EventRememberedBrowserForgotten))

			kept, err := h.DB.GetUserByID(ctx, nil, user.ID)
			require.NoError(t, err)
			require.NotNil(t, kept)
			survivingBrowsers, err := h.DB.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
			require.NoError(t, err)
			require.Len(t, survivingBrowsers, 1, "last-administrator refusal must preserve remembered browsers")
			assert.Equal(t, adminBrowser.ManagementID, survivingBrowsers[0].ManagementID)

			other := route.other(t, h.DB)
			deletedAudit := &recordingAuditLogger{}
			err = accountops.DeleteAccount(ctx, h.DB, deletedAudit, noAccountOpsNotices{}, noLogoutTokens{}, accountops.DeleteAccountInput{
				Subject:  user.Subject,
				Settings: &record.Settings{ID: 1, AccountDeletionEnabled: true},
				User:     user,
			})
			require.NoError(t, err)

			gone, err := h.DB.GetUserByID(ctx, nil, user.ID)
			require.NoError(t, err)
			assert.Nil(t, gone)
			forgottenEvents := deletedAudit.ofType(audit.EventRememberedBrowserForgotten)
			require.Len(t, forgottenEvents, 1)
			assert.Equal(t, int64(1), forgottenEvents[0].details["affected_count"])

			// Clean up the added administrator so the next subtest starts with zero administrators.
			require.NoError(t, h.DB.DeleteUser(ctx, nil, other.ID))
		})
	}
}
