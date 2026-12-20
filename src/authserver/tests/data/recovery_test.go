package datatests

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The `recover` subcommand's operation, recovery.Run, on every engine: whatever it is asked, the
// user's authentication generation advances by one and their sessions and refresh tokens end, and
// each action changes what it names and nothing else (#498, its Done-when: "the data tier shows it
// on all four engines"), and a call failing inside its transaction commits none of the writes
// before it. The forced interleavings at the end show the user, the authenticator, the sessions and
// the refresh tokens are read under the user's row, and the held grant under the manage
// permission's, so a credential change, a sign-in, a refresh rotation or a grant holding that row
// when the recovery starts is what the recovery decides on and sweeps, a grant asked for beside a
// credential change included.

// recoveryPassword passes every password policy, so the test does not depend on which policy the
// shared database's settings row holds.
const recoveryPassword = "Recovery-Passw0rd!2026"

// recoveryAuditRecorder records the events recovery.Run writes.
type recoveryAuditRecorder struct {
	events  []string
	details []map[string]interface{}
}

func (r *recoveryAuditRecorder) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	r.events = append(r.events, auditEvent)
	r.details = append(r.details, details)
}

// recoveryFixture is a user as a recovery finds one: enabled, with an authenticator, a generation
// past zero, a permission of their own, a session, a refresh token bound to that session and an
// offline one, beside another user's session and token the recovery must leave alone.
type recoveryFixture struct {
	user                       *record.User
	bystander                  *record.User
	manage                     *record.Permission
	otherPermission            *record.Permission
	session                    *record.UserSession
	sessionToken, offlineToken *record.RefreshToken
	bystanderSession           *record.UserSession
	bystanderToken             *record.RefreshToken
	bystanderBrowser           *record.RememberedBrowser
}

func seedRecoveryFixture(t *testing.T) recoveryFixture {
	t.Helper()
	ctx := context.Background()
	ensureSettingsRowOne(t)

	f := recoveryFixture{manage: managePermissionRow(t)}

	user := createTestUser(t)
	user.Email = strings.ToLower(user.Email)
	user.Enabled = true
	user.OTPEnabled = true
	user.OTPSecretEncrypted = []byte("the authenticator's seed")
	require.NoError(t, database.UpdateUser(ctx, nil, user))
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		for range 2 {
			if _, err := database.IncrementUserAuthStateGeneration(ctx, tx, user.ID); err != nil {
				return err
			}
		}
		return nil
	}))
	var err error
	f.user, err = database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(2), f.user.AuthStateGeneration)
	// OTP is this account’s only primary Level-2 method.
	replaceRecoveryCodes(t, f.user.ID, recoveryCodeHashes(10))

	f.otherPermission = createTestPermission(t, createTestResource(t))
	require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{
		UserID: f.user.ID, PermissionID: f.otherPermission.ID,
	}))

	client := createTestClient(t)
	f.session = createTestUserSession(t, f.user.ID)
	code := createTestCodeInSession(t, client.ID, f.user.ID, f.session.SessionIdentifier)
	f.sessionToken = createRecoveryTokenOfCode(t, client.ID, code.ID, f.session.SessionIdentifier)
	f.offlineToken = createRecoveryTokenOfCode(t, client.ID, code.ID, "")

	bystander := createTestUser(t)
	f.bystander = bystander
	f.bystanderSession = createTestUserSession(t, bystander.ID)
	bystanderCode := createTestCodeInSession(t, client.ID, bystander.ID, f.bystanderSession.SessionIdentifier)
	f.bystanderToken = createRecoveryTokenOfCode(t, client.ID, bystanderCode.ID, f.bystanderSession.SessionIdentifier)

	// Seed one active and one expired remembered browser on the target user (both must be purged
	// and counted) plus one active remembered browser on the bystander (must survive).
	now := time.Now().UTC().Truncate(time.Microsecond)
	_, _ = seedRememberedBrowserOn(t, database, f.user, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
	_, _ = seedRememberedBrowserOn(t, database, f.user, now.Add(-48*time.Hour), now.Add(-time.Hour), sql.NullTime{}, "Firefox", "macOS")
	f.bystanderBrowser, _ = seedRememberedBrowserOn(t, database, bystander, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Safari", "macOS")
	return f
}

// createRecoveryTokenOfCode is createTokenOfCode in the shape issuance writes a code's token in:
// the user is reached through the code alone, user_id left null. The sweep's read unions the two
// shapes, so a token carrying both would be read, and reported, twice.
func createRecoveryTokenOfCode(t *testing.T, clientID, codeID int64, sessionIdentifier string) *record.RefreshToken {
	t.Helper()
	tokenType := "Refresh"
	if sessionIdentifier == "" {
		tokenType = "Offline"
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	token := &record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: codeID, Valid: true},
		ClientID:          sql.NullInt64{Int64: clientID, Valid: true},
		RefreshTokenJTI:   fake.UUID(),
		SessionIdentifier: sessionIdentifier,
		RefreshTokenType:  tokenType,
		Scope:             "openid profile offline_access",
		IssuedAt:          sql.NullTime{Time: now, Valid: true},
		ExpiresAt:         sql.NullTime{Time: now.Add(time.Hour), Valid: true},
		MaxLifetime:       sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true},
	}
	require.NoError(t, database.CreateRefreshToken(context.Background(), nil, token))
	return token
}

// ensureSettingsRowOne writes the settings row the password policy is read from when the shared
// database holds none yet: the tier's database is migrated but not seeded, and which test writes
// settings first depends on the order the files run in.
func ensureSettingsRowOne(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	settings, err := database.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	if settings != nil {
		return
	}
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return database.CreateInitialSettings(ctx, tx, &record.Settings{
			AppName:                "recovery",
			Issuer:                 "https://localhost:8080",
			PasswordPolicy:         record.PasswordPolicyLow,
			AESEncryptionKeyLegacy: []byte{},
		})
	}))
}

// heldPermissionIDs answers the permission ids the user holds, one entry per row.
func heldPermissionIDs(t *testing.T, userID int64) []int64 {
	t.Helper()
	grants, err := database.GetUserPermissionsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	ids := make([]int64, 0, len(grants))
	for _, grant := range grants {
		ids = append(ids, grant.PermissionID)
	}
	return ids
}

// assertRevokedEverything holds what every recovery does, whatever it was asked: the generation
// moved by exactly one, the user's session is gone, both of their refresh tokens are revoked, and
// another user's session and token are untouched.
func assertRevokedEverything(t *testing.T, f recoveryFixture, outcome recovery.Outcome) {
	t.Helper()
	ctx := context.Background()

	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Equal(t, f.user.AuthStateGeneration+1, after.AuthStateGeneration, "the generation moved by exactly one")
	assert.Equal(t, f.user.AuthStateGeneration, outcome.Revocation.OldGeneration)
	assert.Equal(t, f.user.AuthStateGeneration+1, outcome.Revocation.NewGeneration)

	session, err := database.GetUserSessionByID(ctx, nil, f.session.ID)
	require.NoError(t, err)
	assert.Nil(t, session, "the user's session ended")
	assert.Equal(t, []string{f.session.SessionIdentifier}, outcome.Revocation.TerminatedSessionIdentifiers)
	assertTokenRevoked(t, f.sessionToken.ID, true, "the session-bound refresh token")
	assertTokenRevoked(t, f.offlineToken.ID, true, "the offline refresh token")
	assert.ElementsMatch(t, []string{f.sessionToken.RefreshTokenJTI, f.offlineToken.RefreshTokenJTI},
		outcome.Revocation.RevokedRefreshTokenJTIs)

	bystander, err := database.GetUserSessionByID(ctx, nil, f.bystanderSession.ID)
	require.NoError(t, err)
	assert.NotNil(t, bystander, "another user's session is untouched")
	assertTokenRevoked(t, f.bystanderToken.ID, false, "another user's refresh token")

	ownerBrowsers, err := database.GetRememberedBrowsersByUserID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Empty(t, ownerBrowsers, "the user's active and stale remembered browsers are purged")
	bystanderBrowsers, err := database.GetRememberedBrowsersByUserID(ctx, nil, f.bystander.ID)
	require.NoError(t, err)
	require.Len(t, bystanderBrowsers, 1, "another user's remembered browsers are untouched")
	assert.Equal(t, f.bystanderBrowser.ManagementID, bystanderBrowsers[0].ManagementID)
}

func TestRecovery_EachActionAloneAndAllTogether(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		request func(email string) recovery.Request
	}{
		{"grant manage", func(email string) recovery.Request {
			return recovery.Request{Email: email, GrantManage: true}
		}},
		{"set a password", func(email string) recovery.Request {
			return recovery.Request{Email: email, Password: recoveryPassword}
		}},
		{"remove the authenticator", func(email string) recovery.Request {
			return recovery.Request{Email: email, RemoveOTP: true}
		}},
		{"remove only recovery codes", func(email string) recovery.Request {
			return recovery.Request{Email: email, RemoveRecoveryCodes: true}
		}},
		{"all four", func(email string) recovery.Request {
			return recovery.Request{Email: email, Password: recoveryPassword, GrantManage: true, RemoveOTP: true, RemoveRecoveryCodes: true}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := seedRecoveryFixture(t)
			req := tc.request(f.user.Email)
			if req.RemoveRecoveryCodes {
				require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
					_, err := database.IncrementUserRecoveryCodeConsecutiveFailures(ctx, tx, f.user.ID)
					return err
				}))
			}
			recorder := &recoveryAuditRecorder{}

			outcome, err := recovery.Run(ctx, database, recorder, req)
			require.NoError(t, err)

			assertRevokedEverything(t, f, outcome)
			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)

			// Each action changed what it names, and nothing it does not.
			if req.Password != "" {
				assert.True(t, outcome.PasswordSet)
				assert.True(t, passwordhash.Verify(after.PasswordHash, recoveryPassword), "the new password verifies")
			} else {
				assert.False(t, outcome.PasswordSet)
				assert.Equal(t, f.user.PasswordHash, after.PasswordHash, "the password is untouched")
			}
			if req.RemoveOTP {
				assert.True(t, outcome.OTPRemoved)
				assert.False(t, after.OTPEnabled, "the authenticator is removed")
				assert.Equal(t, f.user.Level2Generation+1, after.Level2Generation)
			} else {
				assert.False(t, outcome.OTPRemoved)
				assert.True(t, after.OTPEnabled, "the authenticator is untouched")
				assert.Equal(t, f.user.OTPSecretEncrypted, after.OTPSecretEncrypted)
				assert.Equal(t, f.user.Level2Generation, after.Level2Generation)
			}
			if req.RemoveOTP || req.RemoveRecoveryCodes {
				assert.True(t, outcome.RecoveryCodesRemoved)
				assert.Zero(t, unusedRecoveryCodes(t, f.user.ID))
				assert.Zero(t, after.RecoveryCodeConsecutiveFailures)
			} else {
				assert.False(t, outcome.RecoveryCodesRemoved)
				assert.Equal(t, 10, unusedRecoveryCodes(t, f.user.ID))
			}
			if req.GrantManage {
				assert.True(t, outcome.ManageGranted)
				assert.ElementsMatch(t, []int64{f.otherPermission.ID, f.manage.ID}, heldPermissionIDs(t, f.user.ID),
					"manage is granted beside the permission the user held")
			} else {
				assert.False(t, outcome.ManageGranted)
				assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID), "the permissions are untouched")
			}
			assert.True(t, after.Enabled)
			assert.Equal(t, f.user.Email, after.Email)

			// What was done is recorded, and only that, the revocation last.
			var want []string
			if req.Password != "" {
				want = append(want, audit.EventUpdatedUserAuthentication)
			}
			if req.RemoveOTP {
				want = append(want, audit.EventDisabledOTP)
			}
			if req.RemoveOTP || req.RemoveRecoveryCodes {
				require.Greater(t, len(recorder.details), len(want))
				assert.Equal(t, map[string]any{"user_id": f.user.ID, "command": "goiabada-authserver recover"}, recorder.details[len(want)])
				want = append(want, audit.EventRecoveryCodesDeleted)
			}
			if req.GrantManage {
				want = append(want, audit.EventAddedUserPermission, audit.EventAdministrativePermissionChanged)
			}
			want = append(want, audit.EventRevokedUserAuthState, audit.EventRememberedBrowserForgotten)
			assert.Equal(t, want, recorder.events)
			revoked := recorder.details[len(recorder.details)-2]
			assert.Equal(t, revocation.ReasonRecoveryCommand, revoked["reason"])
			assert.Equal(t, recovery.Actor, revoked["command"])
			forgotten := recorder.details[len(recorder.details)-1]
			assert.Equal(t, map[string]interface{}{
				"user_id":        f.user.ID,
				"reason":         audit.RememberedBrowserReasonRecoveryCommand,
				"affected_count": int64(2),
				"actor_source":   audit.RememberedBrowserActorSourceRecoveryCommand,
				"command":        recovery.Actor,
			}, forgotten)
			if req.RemoveRecoveryCodes && !req.RemoveOTP {
				again := &recoveryAuditRecorder{}
				second, err := recovery.Run(ctx, database, again, req)
				require.NoError(t, err)
				assert.False(t, second.RecoveryCodesRemoved)
				assert.NotContains(t, again.events, audit.EventRecoveryCodesDeleted)
			}
		})
	}
}

// A second grant-only run finds manage held, writes no second row and records no grant, and still
// ends what was signed in since the first (#498 decision D2).
func TestRecovery_ASecondGrantWritesNoSecondRow(t *testing.T) {
	ctx := context.Background()
	f := seedRecoveryFixture(t)
	req := recovery.Request{Email: f.user.Email, GrantManage: true}

	_, err := recovery.Run(ctx, database, &recoveryAuditRecorder{}, req)
	require.NoError(t, err)

	afterFirst, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	session := createTestUserSession(t, f.user.ID)
	recorder := &recoveryAuditRecorder{}

	// The same account is recoverable by either stored identifier, even in email mode.
	req = recovery.Request{Username: strings.ToUpper(f.user.Username), GrantManage: true}
	outcome, err := recovery.Run(ctx, database, recorder, req)
	require.NoError(t, err)

	assert.False(t, outcome.ManageGranted)
	assert.ElementsMatch(t, []int64{f.otherPermission.ID, f.manage.ID}, heldPermissionIDs(t, f.user.ID),
		"one manage row, not two")
	assert.Equal(t, []string{audit.EventRevokedUserAuthState}, recorder.events)
	afterSecond, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Equal(t, afterFirst.AuthStateGeneration+1, afterSecond.AuthStateGeneration)
	ended, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	assert.Nil(t, ended, "the session started after the first run ended with the second")
}

// A refusal writes nothing: a password the policy refuses leaves the generation, the sessions, the
// tokens and every credential as they were.
func TestRecovery_ARefusalWritesNothing(t *testing.T) {
	ctx := context.Background()
	f := seedRecoveryFixture(t)
	recorder := &recoveryAuditRecorder{}

	_, err := recovery.Run(ctx, database, recorder, recovery.Request{
		Email: f.user.Email, Password: "x", GrantManage: true, RemoveOTP: true,
	})

	var refusal *recovery.RefusedError
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Reason, "the password is refused by the stored password policy")
	assert.Empty(t, recorder.events)
	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
	assert.True(t, after.OTPEnabled)
	assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID))
	session, err := database.GetUserSessionByID(ctx, nil, f.session.ID)
	require.NoError(t, err)
	assert.NotNil(t, session)
	assertTokenRevoked(t, f.sessionToken.ID, false, "the session-bound refresh token")
	ownerBrowsers, err := database.GetRememberedBrowsersByUserID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Len(t, ownerBrowsers, 2, "a refusal leaves remembered browsers untouched")
}

// recoveryWriteRefuser passes every call through to the real database but the one failAt names,
// which it refuses inside the transaction, after recording that the recovery reached it.
type recoveryWriteRefuser struct {
	data.Database
	failAt  string
	failure error
	reached bool
}

func (d *recoveryWriteRefuser) refuse(method string, tx *sql.Tx) bool {
	if method != d.failAt || tx == nil {
		return false
	}
	d.reached = true
	return true
}

func (d *recoveryWriteRefuser) SetUserPasswordHash(ctx context.Context, tx *sql.Tx, userID int64, passwordHash string) error {
	if d.refuse("SetUserPasswordHash", tx) {
		return d.failure
	}
	return d.Database.SetUserPasswordHash(ctx, tx, userID, passwordHash)
}

func (d *recoveryWriteRefuser) GetUserPermissionsByUserID(ctx context.Context, tx *sql.Tx,
	userID int64) ([]record.UserPermission, error) {

	if d.refuse("GetUserPermissionsByUserID", tx) {
		return nil, d.failure
	}
	return d.Database.GetUserPermissionsByUserID(ctx, tx, userID)
}

func (d *recoveryWriteRefuser) CreateUserPermission(ctx context.Context, tx *sql.Tx,
	userPermission *record.UserPermission) error {

	if d.refuse("CreateUserPermission", tx) {
		return d.failure
	}
	return d.Database.CreateUserPermission(ctx, tx, userPermission)
}

func (d *recoveryWriteRefuser) UpdateSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error {
	if d.refuse("UpdateSettings", tx) {
		return d.failure
	}
	return d.Database.UpdateSettings(ctx, tx, settings)
}

func (d *recoveryWriteRefuser) CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error {
	if d.refuse("CreateRedirectURI", tx) {
		return d.failure
	}
	return d.Database.CreateRedirectURI(ctx, tx, redirectURI)
}

func (d *recoveryWriteRefuser) CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error {
	if d.refuse("CreateAccountReturnURI", tx) {
		return d.failure
	}
	return d.Database.CreateAccountReturnURI(ctx, tx, accountReturnURI)
}

func (d *recoveryWriteRefuser) CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error {
	if d.refuse("CreatePostLogoutRedirectURI", tx) {
		return d.failure
	}
	return d.Database.CreatePostLogoutRedirectURI(ctx, tx, postLogoutRedirectURI)
}

func (d *recoveryWriteRefuser) DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error) {
	if d.refuse("DeleteRememberedBrowsersByUserID", tx) {
		return 0, d.failure
	}
	return d.Database.DeleteRememberedBrowsersByUserID(ctx, tx, userID)
}

// A call failing inside the transaction rolls back everything the recovery wrote before it, the
// sweep included, and records nothing: asked for all three actions, a grant whose read or write
// fails leaves the password set and the authenticator removed before it uncommitted, and a password
// write that fails leaves the generation, the sessions and the tokens as they were. Run answers the
// failure rather than a recovery.
func TestRecovery_AFailedGrantRollsBackEarlierActions(t *testing.T) {
	ctx := context.Background()

	for _, failAt := range []string{"SetUserPasswordHash", "DeleteRememberedBrowsersByUserID", "GetUserPermissionsByUserID", "CreateUserPermission"} {
		t.Run(failAt, func(t *testing.T) {
			f := seedRecoveryFixture(t)
			db := &recoveryWriteRefuser{Database: database, failAt: failAt,
				failure: errs.New("the engine refused the call")}
			recorder := &recoveryAuditRecorder{}

			outcome, err := recovery.Run(ctx, db, recorder, recovery.Request{
				Email: f.user.Email, Password: recoveryPassword, GrantManage: true, RemoveOTP: true,
			})

			require.ErrorIs(t, err, db.failure)
			require.True(t, db.reached, "the recovery reached the refused call")
			var refusal *recovery.RefusedError
			assert.NotErrorAs(t, err, &refusal, "a failure is not a refusal")
			assert.Equal(t, recovery.Outcome{}, outcome)
			assert.Empty(t, recorder.events, "nothing is recorded for a rollback")

			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.Equal(t, f.user.PasswordHash, after.PasswordHash, "the password is as it was")
			assert.True(t, after.OTPEnabled, "the authenticator is still enrolled")
			assert.Equal(t, f.user.OTPSecretEncrypted, after.OTPSecretEncrypted)
			assert.Equal(t, f.user.Level2Generation, after.Level2Generation)
			assert.Equal(t, 10, unusedRecoveryCodes(t, f.user.ID), "and so are its recovery codes")
			assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "the generation did not move")
			assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID), "manage is not granted")
			session, err := database.GetUserSessionByID(ctx, nil, f.session.ID)
			require.NoError(t, err)
			assert.NotNil(t, session, "the user's session still stands")
			assertTokenRevoked(t, f.sessionToken.ID, false, "the session-bound refresh token")
			assertTokenRevoked(t, f.offlineToken.ID, false, "the offline refresh token")
			ownerBrowsers, err := database.GetRememberedBrowsersByUserID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.Len(t, ownerBrowsers, 2, "the remembered browsers survived rollback")
		})
	}
}

// A removal and a new enrolment of the authenticator hold the user's row when the recovery starts.
// The recovery waits for the row and removes the authenticator the change left. Read before the
// transaction, it compared against the generation the change moved past, removed nothing, and said
// none had been enrolled, leaving the new authenticator in place (#498 review F5).
//
// With a grant asked for as well, the recovery read the manage permission before it waited for the
// user's row until #498 round 8 F1, which on MySQL fixed the snapshot every plain read answers from.
// Whatever the order, it finds the authenticator the change left rather than the one the change
// removed, and the removal neither loses its compare-and-set nor is refused.
func TestRecovery_RemovesTheAuthenticatorAChangeHoldingTheRowLeft(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)

	for _, grantManage := range []bool{false, true} {
		name := "removal alone"
		if grantManage {
			name = "removal and a grant"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			other := secondDatabase(t)
			f := seedRecoveryFixture(t)

			holder := beginTx(t)
			require.NoError(t, database.AcquireUserRow(ctx, holder, f.user.ID))
			removed, err := otpcredential.RemoveTx(ctx, database, holder, f.user)
			require.NoError(t, err)
			require.True(t, removed.Removed)
			assert.Equal(t, int64(2), removed.ForgottenRememberedBrowserCount)
			established, err := database.TryEstablishUserOTP(ctx, holder, f.user.ID, f.user.Level2Generation+1,
				[]byte("the new authenticator's seed"))
			require.NoError(t, err)
			require.True(t, established)
			_, err = database.IncrementUserLevel2Generation(ctx, holder, f.user.ID)
			require.NoError(t, err)

			recorder := &recoveryAuditRecorder{}
			recovering := goBlocked(t, "the recovery", holder, func(reached func()) error {
				reached()
				_, runErr := recovery.Run(ctx, other, recorder, recovery.Request{
					Email: f.user.Email, RemoveOTP: true, GrantManage: grantManage,
				})
				return runErr
			})
			recovering.requireBlocked(t)
			recovering.requireStillWaiting(t)
			require.NoError(t, database.CommitTransaction(ctx, holder))
			require.NoError(t, recovering.await(t))

			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.False(t, after.OTPEnabled, "the authenticator enrolled while the recovery waited is removed")
			assert.Equal(t, f.user.Level2Generation+3, after.Level2Generation)
			want := []string{audit.EventDisabledOTP}
			if grantManage {
				want = append(want, audit.EventAddedUserPermission, audit.EventAdministrativePermissionChanged)
			}
			// holder's otpcredential.RemoveTx already purged the fixture's remembered browsers, so
			// recovery.Run sees zero remaining rows and emits no remembered_browser_forgotten.
			assert.Equal(t, append(want, audit.EventRevokedUserAuthState), recorder.events)
		})
	}
}

// A user with no authenticator enrols one while a recovery asking for a grant and the removal waits
// for the user's row. When the grant's read of the manage permission came first, a plain read of the
// user under the row answered MySQL's snapshot from before the wait, with nothing enrolled: the
// removal's compare-and-set then lost, the recovery took that for a removal with nothing to remove,
// and the new authenticator stayed while the operator was told none had been enrolled (#498 round 5
// F1). Read under the row, the user is as the enrolment left it, and the authenticator is removed.
func TestRecovery_AGrantAndARemovalRemoveAnEnrolmentHoldingTheRow(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	f := seedRecoveryFixture(t)
	removed, err := otpcredential.Remove(ctx, database, f.user)
	require.NoError(t, err)
	require.True(t, removed.Removed)
	assert.Equal(t, int64(2), removed.ForgottenRememberedBrowserCount)
	f.user, err = database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	require.False(t, f.user.OTPEnabled)

	holder := beginTx(t)
	require.NoError(t, database.AcquireUserRow(ctx, holder, f.user.ID))
	established, err := database.TryEstablishUserOTP(ctx, holder, f.user.ID, f.user.Level2Generation,
		[]byte("the newly enrolled authenticator's seed"))
	require.NoError(t, err)
	require.True(t, established)
	_, err = database.IncrementUserLevel2Generation(ctx, holder, f.user.ID)
	require.NoError(t, err)

	recorder := &recoveryAuditRecorder{}
	type result struct {
		outcome recovery.Outcome
		err     error
	}
	recovering := goBlocked(t, "the recovery", holder, func(reached func()) result {
		reached()
		outcome, runErr := recovery.Run(ctx, other, recorder, recovery.Request{
			Email: f.user.Email, GrantManage: true, RemoveOTP: true,
		})
		return result{outcome, runErr}
	})
	recovering.requireBlocked(t)
	recovering.requireStillWaiting(t)
	require.NoError(t, database.CommitTransaction(ctx, holder))
	got := recovering.await(t)
	require.NoError(t, got.err)

	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.False(t, after.OTPEnabled, "the authenticator enrolled while the recovery waited is removed")
	assert.Equal(t, f.user.Level2Generation+2, after.Level2Generation)
	assert.True(t, got.outcome.OTPRemoved, "the operator is told an authenticator was removed")
	assert.True(t, got.outcome.ManageGranted)
	// The fixture's remembered browsers were already purged by otpcredential.Remove above, so
	// recovery.Run sees zero remaining rows and emits no remembered_browser_forgotten.
	assert.Equal(t, []string{audit.EventDisabledOTP, audit.EventAddedUserPermission,
		audit.EventAdministrativePermissionChanged, audit.EventRevokedUserAuthState}, recorder.events)
}

// The user is disabled while a recovery asking for a password and a grant waits for the user's row.
// When the grant's read of the manage permission came first, a plain read of the user under the row
// answered MySQL's snapshot from before the wait, with the user enabled, and the password and the
// grant committed for a disabled user, with their audit events (#498 round 5 F1). Read under the
// row, the user is disabled, and the recovery is refused with nothing written and nothing recorded.
func TestRecovery_AGrantAndAPasswordRefuseAUserDisabledHoldingTheRow(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	f := seedRecoveryFixture(t)

	holder := beginTx(t)
	require.NoError(t, database.AcquireUserRow(ctx, holder, f.user.ID))
	changed, err := database.TrySetUserEnabled(ctx, holder, f.user.ID, true, false)
	require.NoError(t, err)
	require.True(t, changed)

	recorder := &recoveryAuditRecorder{}
	recovering := goBlocked(t, "the recovery", holder, func(reached func()) error {
		reached()
		_, runErr := recovery.Run(ctx, other, recorder, recovery.Request{
			Email: f.user.Email, Password: recoveryPassword, GrantManage: true,
		})
		return runErr
	})
	recovering.requireBlocked(t)
	recovering.requireStillWaiting(t)
	require.NoError(t, database.CommitTransaction(ctx, holder))
	runErr := recovering.await(t)

	// Refused under the row on MySQL and PostgreSQL. On SQL Server the read before the transaction
	// already waits for the disabling write, which holds the row, so the refusal is that read's.
	var refusal *recovery.RefusedError
	require.ErrorAs(t, runErr, &refusal)
	assert.Contains(t, refusal.Reason, "disabled")
	assert.Empty(t, recorder.events, "a refusal writes no audit event")
	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.False(t, after.Enabled)
	assert.Equal(t, f.user.PasswordHash, after.PasswordHash, "the password is as it was")
	assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "the generation did not move")
	assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID), "manage is not granted")
}

// A sign-in starts a session, or a refresh rotation writes an offline token's child, holding the
// user's row while a recovery asking for a grant alone waits for it. The recovery took the manage
// permission's row first, whose read fixed MySQL's snapshot before the wait, so the sweep's plain
// reads answered the sessions and tokens as they stood before it: the new session and the child
// stayed, unrevoked and missing from the outcome and its audit record, while the generation
// advanced past them (#498 round 8 F1). Taking the user's row first, the recovery sweeps both.
func TestRecovery_AGrantSweepsStateCommittedHoldingTheUsersRow(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)

	for _, state := range []string{"a new session", "a rotated offline refresh token"} {
		t.Run(state, func(t *testing.T) {
			ctx := context.Background()
			other := secondDatabase(t)
			f := seedRecoveryFixture(t)
			if state == "a rotated offline refresh token" {
				// The fixture's tokens carry generation zero, which no rotation accepts; this
				// rotation's parent carries the user's current generation, as a usable one does.
				parent := *f.offlineToken
				parent.ID = 0
				parent.RefreshTokenJTI = fake.UUID()
				parent.FirstRefreshTokenJTI = parent.RefreshTokenJTI
				parent.AuthStateGeneration = f.user.AuthStateGeneration
				require.NoError(t, database.CreateRefreshToken(ctx, nil, &parent))
				f.offlineToken = &parent
			}

			// The holder makes the writes its production operation makes under the user's row.
			holder := beginTx(t)
			require.NoError(t, database.AcquireUserRow(ctx, holder, f.user.ID))
			session := *f.session
			token := *f.offlineToken
			if state == "a new session" {
				session.ID = 0
				session.SessionIdentifier = fake.UUID()
				session.AuthStateGeneration = f.user.AuthStateGeneration
				require.NoError(t, database.CreateUserSession(ctx, holder, &session))
			} else {
				retired, err := database.MarkRefreshTokenAsRevoked(ctx, holder, token.ID)
				require.NoError(t, err)
				require.True(t, retired)
				token.ID = 0
				token.PreviousRefreshTokenJTI = token.RefreshTokenJTI
				token.FirstRefreshTokenJTI = token.RefreshTokenJTI
				token.RefreshTokenJTI = fake.UUID()
				token.AuthStateGeneration = f.user.AuthStateGeneration
				require.NoError(t, database.CreateRefreshToken(ctx, holder, &token))
			}

			recorder := &recoveryAuditRecorder{}
			type result struct {
				outcome recovery.Outcome
				err     error
			}
			recovering := goBlocked(t, "the recovery", holder, func(reached func()) result {
				reached()
				outcome, runErr := recovery.Run(ctx, other, recorder, recovery.Request{
					Email: f.user.Email, GrantManage: true,
				})
				return result{outcome, runErr}
			})
			recovering.requireBlocked(t)
			recovering.requireStillWaiting(t)
			require.NoError(t, database.CommitTransaction(ctx, holder))
			got := recovering.await(t)
			require.NoError(t, got.err)

			if state == "a new session" {
				left, err := database.GetUserSessionByID(ctx, nil, session.ID)
				require.NoError(t, err)
				assert.Nil(t, left, "the session started while the recovery waited is ended")
				assert.Contains(t, got.outcome.Revocation.TerminatedSessionIdentifiers, session.SessionIdentifier)
			} else {
				assertTokenRevoked(t, token.ID, true, "the child written while the recovery waited")
				assert.Contains(t, got.outcome.Revocation.RevokedRefreshTokenJTIs, token.RefreshTokenJTI)
			}
			assert.Equal(t, f.user.AuthStateGeneration+1, got.outcome.Revocation.NewGeneration)
			assert.True(t, got.outcome.ManageGranted)
			assert.Equal(t, []string{audit.EventAddedUserPermission, audit.EventAdministrativePermissionChanged,
				audit.EventRevokedUserAuthState, audit.EventRememberedBrowserForgotten}, recorder.events)
		})
	}
}

// A grant of manage is in flight when the recovery starts, holding what the Admin API's save of a
// user's permissions holds and in its order (handler_api_user_permissions.go): the manage
// permission's row (lockAdministrators), and never the user's, then the held grants read under it,
// with the insert still to come. The recovery takes the user's row, waits for the manage
// permission's, finds manage held once the save commits, and writes no second row. Read before the
// transaction, it found none and wrote a second, since users_permissions has no unique key on the
// pair (#498 review F5); read under the user's row alone, it does the same, because nothing of the
// save is on that row until its insert, and the recovery's read comes first (#498 round 2 F2, round
// 8 F2). The insert is left until the recovery waits so that its foreign-key lock on the user's row
// cannot stand in for the manage permission's row this measures. On MySQL that check waits for the
// user's row the recovery holds, so the two deadlock and InnoDB rolls back the recovery, which has
// written nothing; RunInTransaction reruns it, and the rerun finds the save's grant. On MySQL and
// SQL Server the recovery's own insert also waits for the manage permission's row, through its
// foreign-key check, so the test holds the lock itself on PostgreSQL, where that check does not
// wait: without the lock there, the recovery reads no grant and writes a second manage row.
func TestRecovery_FindsAGrantHoldingTheRowAndWritesNoSecond(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	f := seedRecoveryFixture(t)

	holder := beginTx(t)
	_, err := database.AcquireManagePermissionRow(ctx, holder)
	require.NoError(t, err)
	held, err := database.GetUserPermissionsByUserID(ctx, holder, f.user.ID)
	require.NoError(t, err)
	for _, grant := range held {
		require.NotEqual(t, f.manage.ID, grant.PermissionID, "the save finds manage not yet held")
	}

	recorder := &recoveryAuditRecorder{}
	recovering := goBlocked(t, "the recovery", holder, func(reached func()) error {
		reached()
		_, runErr := recovery.Run(ctx, other, recorder, recovery.Request{Email: f.user.Email, GrantManage: true})
		return runErr
	})
	// Asserted rather than required, so a recovery that does not wait also shows the second row.
	blockedErr := recovering.awaitBlocked()
	assert.NoError(t, blockedErr, "the recovery waits for the manage permission's row the save holds")
	if blockedErr == nil {
		recovering.requireStillWaiting(t)
	}
	require.NoError(t, database.CreateUserPermission(ctx, holder, &record.UserPermission{
		UserID: f.user.ID, PermissionID: f.manage.ID,
	}))
	require.NoError(t, database.CommitTransaction(ctx, holder))
	require.NoError(t, recovering.await(t))

	assert.ElementsMatch(t, []int64{f.otherPermission.ID, f.manage.ID}, heldPermissionIDs(t, f.user.ID),
		"one manage row, the one granted while the recovery waited")
	assert.Equal(t, []string{audit.EventRevokedUserAuthState, audit.EventRememberedBrowserForgotten}, recorder.events)
}

// turnTurnstileOnInRowOne stores the challenge on in the settings row a recovery reads, with a
// site key and a sealed secret key, and puts the row back as it was when the test ends: the tier
// shares the row between tests.
func turnTurnstileOnInRowOne(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	ensureSettingsRowOne(t)
	settings, err := database.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	original := *settings
	t.Cleanup(func() {
		require.NoError(t, database.UpdateSettings(context.Background(), nil, &original))
	})
	settings.TurnstileEnabled = true
	settings.TurnstileSiteKey = "1x00000000000000000000AA"
	settings.TurnstileSecretKeyEncrypted = []byte("the sealed secret key")
	require.NoError(t, database.UpdateSettings(ctx, nil, settings))
}

// assertTurnstile holds what the settings row says of the challenge: on or off, with the keys
// turnTurnstileOnInRowOne stored kept either way.
func assertTurnstile(t *testing.T, enabled bool, msg string) {
	t.Helper()
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, enabled, settings.TurnstileEnabled, msg)
	assert.Equal(t, "1x00000000000000000000AA", settings.TurnstileSiteKey, "the site key is kept")
	assert.Equal(t, []byte("the sealed secret key"), settings.TurnstileSecretKeyEncrypted, "the secret key is kept")
}

// A recovery asked only to turn the challenge off names no user: it turns the challenge off, keeps
// both keys, records it with the command as the actor, and touches no user, so no generation
// advances and no session or refresh token ends (#642 decision 11).
func TestRecovery_DisableTurnstileAloneTouchesNoUser(t *testing.T) {
	ctx := context.Background()
	f := seedRecoveryFixture(t)
	turnTurnstileOnInRowOne(t)
	recorder := &recoveryAuditRecorder{}

	outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{DisableTurnstile: true})
	require.NoError(t, err)

	assert.True(t, outcome.TurnstileDisabled)
	assert.Zero(t, outcome.UserID, "no user was recovered")
	assertTurnstile(t, false, "the challenge is off")

	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "the generation did not move")
	assert.True(t, after.OTPEnabled)
	session, err := database.GetUserSessionByID(ctx, nil, f.session.ID)
	require.NoError(t, err)
	assert.NotNil(t, session, "the user's session still stands")
	assertTokenRevoked(t, f.sessionToken.ID, false, "the session-bound refresh token")

	assert.Equal(t, []string{audit.EventUpdatedTurnstileSettings}, recorder.events)
	assert.Equal(t, map[string]interface{}{
		"command": recovery.Actor,
		"old": map[string]interface{}{
			"turnstile_enabled": true, "turnstile_site_key": "1x00000000000000000000AA", "has_turnstile_secret_key": true,
		},
		"new": map[string]interface{}{
			"turnstile_enabled": false, "turnstile_site_key": "1x00000000000000000000AA", "has_turnstile_secret_key": true,
		},
	}, recorder.details[0])

	// A second run finds it off, writes nothing and records nothing.
	recorder = &recoveryAuditRecorder{}
	outcome, err = recovery.Run(ctx, database, recorder, recovery.Request{DisableTurnstile: true})
	require.NoError(t, err)
	assert.False(t, outcome.TurnstileDisabled)
	assert.Empty(t, recorder.events)
}

// Beside a user action, the challenge is turned off in the recovery's one transaction, and the
// user is recovered as without it.
func TestRecovery_DisableTurnstileWithAUserAction(t *testing.T) {
	ctx := context.Background()
	f := seedRecoveryFixture(t)
	turnTurnstileOnInRowOne(t)
	recorder := &recoveryAuditRecorder{}

	outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
		Email: f.user.Email, GrantManage: true, DisableTurnstile: true,
	})
	require.NoError(t, err)

	assert.True(t, outcome.TurnstileDisabled)
	assert.True(t, outcome.ManageGranted)
	assertTurnstile(t, false, "the challenge is off")
	assertRevokedEverything(t, f, outcome)
	assert.Equal(t, []string{
		audit.EventAddedUserPermission,
		audit.EventAdministrativePermissionChanged,
		audit.EventUpdatedTurnstileSettings,
		audit.EventRevokedUserAuthState,
		audit.EventRememberedBrowserForgotten,
	}, recorder.events)
	assert.Equal(t, recovery.Actor, recorder.details[2]["command"])
}

// The challenge's write and the user's are one transaction: a user action failing inside it
// leaves the challenge on, and the settings write failing leaves the user as they were.
func TestRecovery_DisableTurnstileRollsBackWithTheUserActions(t *testing.T) {
	ctx := context.Background()

	for _, failAt := range []string{"CreateUserPermission", "UpdateSettings"} {
		t.Run(failAt, func(t *testing.T) {
			f := seedRecoveryFixture(t)
			turnTurnstileOnInRowOne(t)
			db := &recoveryWriteRefuser{Database: database, failAt: failAt,
				failure: errs.New("the engine refused the call")}
			recorder := &recoveryAuditRecorder{}

			_, err := recovery.Run(ctx, db, recorder, recovery.Request{
				Email: f.user.Email, Password: recoveryPassword, GrantManage: true, DisableTurnstile: true,
			})

			require.ErrorIs(t, err, db.failure)
			require.True(t, db.reached, "the recovery reached the refused call")
			assert.Empty(t, recorder.events, "nothing is recorded for a rollback")
			assertTurnstile(t, true, "the challenge is still on")
			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.Equal(t, f.user.PasswordHash, after.PasswordHash, "the password is as it was")
			assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "the generation did not move")
			assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID), "manage is not granted")
		})
	}
}

// setSignInMethodsInRowOne writes raw level-1 and level-2 strings onto settings row 1 and restores
// the original row on cleanup, because the data tier shares settings row 1 between tests.
func setSignInMethodsInRowOne(t *testing.T, level1, level2 string) {
	t.Helper()
	ctx := context.Background()
	ensureSettingsRowOne(t)
	settings, err := database.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	original := *settings
	t.Cleanup(func() {
		require.NoError(t, database.UpdateSettings(context.Background(), nil, &original))
	})
	settings.SignInMethodsLevel1 = level1
	settings.SignInMethodsLevel2 = level2
	require.NoError(t, database.UpdateSettings(ctx, nil, settings))
}

func assertSignInMethodsInRowOne(t *testing.T, wantL1, wantL2, msg string) {
	t.Helper()
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, wantL1, settings.SignInMethodsLevel1, msg)
	assert.Equal(t, wantL2, settings.SignInMethodsLevel2, msg)
}

// A recovery asked only to restore sign-in methods repairs corrupt storage, preserves all unrelated
// settings, touches no user/session/remembered browser/token, emits one
// updated_sign_in_methods_settings event with old.invalid_levels on repair, and is a silent no-op
// once at defaults (including formatting-only variants) (#1110 decisions 7 and 14).
func TestRecovery_ResetSignInMethodsAloneTouchesNoUser(t *testing.T) {
	ctx := context.Background()
	f := seedRecoveryFixture(t)
	turnTurnstileOnInRowOne(t)
	setSignInMethodsInRowOne(t, `not-json`, `["otp","bogus"]`)
	recorder := &recoveryAuditRecorder{}

	outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{ResetSignInMethods: true})
	require.NoError(t, err)

	assert.True(t, outcome.SignInMethodsReset)
	assert.Zero(t, outcome.UserID, "no user was recovered")
	assertSignInMethodsInRowOne(t, `["pwd"]`, `["otp"]`, "both levels restored to defaults")
	assertTurnstile(t, true, "unrelated Turnstile setting is preserved")

	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "the generation did not move")
	assert.True(t, after.OTPEnabled)
	session, err := database.GetUserSessionByID(ctx, nil, f.session.ID)
	require.NoError(t, err)
	assert.NotNil(t, session, "the user's session still stands")
	assertTokenRevoked(t, f.sessionToken.ID, false, "the session-bound refresh token")
	browsers, err := database.GetRememberedBrowsersByUserID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Len(t, browsers, 2, "the user's remembered browsers still stand")

	require.Equal(t, []string{audit.EventUpdatedSignInMethodsSettings}, recorder.events)
	assert.Equal(t, map[string]interface{}{
		"actor_source": audit.SignInMethodsActorSourceRecoveryCommand,
		"command":      recovery.Actor,
		"old": map[string]interface{}{
			"level1":         []string{},
			"level2":         []string{"otp"},
			"invalid_levels": []int{1, 2},
		},
		"new": map[string]interface{}{
			"level1": []string{"pwd"},
			"level2": []string{"otp"},
		},
	}, recorder.details[0])

	// A second run finds defaults already stored, writes nothing and records nothing.
	recorder = &recoveryAuditRecorder{}
	outcome, err = recovery.Run(ctx, database, recorder, recovery.Request{ResetSignInMethods: true})
	require.NoError(t, err)
	assert.False(t, outcome.SignInMethodsReset)
	assert.Empty(t, recorder.events)

	// Formatting-only differences from canonical defaults are also a silent no-op.
	setSignInMethodsInRowOne(t, " [ \"pwd\" ]\n", "  [ \"otp\" ] ")
	recorder = &recoveryAuditRecorder{}
	outcome, err = recovery.Run(ctx, database, recorder, recovery.Request{ResetSignInMethods: true})
	require.NoError(t, err)
	assert.False(t, outcome.SignInMethodsReset)
	assert.Empty(t, recorder.events)
	assertSignInMethodsInRowOne(t, " [ \"pwd\" ]\n", "  [ \"otp\" ] ", "formatting-only defaults are left untouched")
}

// Restoring a valid but non-default stored policy (such as an empty array) omits old.invalid_levels.
func TestRecovery_ResetSignInMethodsValidEmptyOmitsInvalidLevels(t *testing.T) {
	ctx := context.Background()
	ensureSettingsRowOne(t)
	setSignInMethodsInRowOne(t, `[]`, `["otp"]`)
	recorder := &recoveryAuditRecorder{}

	outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{ResetSignInMethods: true})
	require.NoError(t, err)

	assert.True(t, outcome.SignInMethodsReset)
	assertSignInMethodsInRowOne(t, `["pwd"]`, `["otp"]`, "empty level 1 restored to defaults")
	require.Equal(t, []string{audit.EventUpdatedSignInMethodsSettings}, recorder.events)
	assert.Equal(t, map[string]interface{}{
		"actor_source": audit.SignInMethodsActorSourceRecoveryCommand,
		"command":      recovery.Actor,
		"old": map[string]interface{}{
			"level1": []string{},
			"level2": []string{"otp"},
		},
		"new": map[string]interface{}{
			"level1": []string{"pwd"},
			"level2": []string{"otp"},
		},
	}, recorder.details[0])
	assert.NotContains(t, recorder.details[0]["old"].(map[string]interface{}), "invalid_levels")
}

// ResetSignInMethods combines atomically with the other userless actions and with user actions.
func TestRecovery_ResetSignInMethodsCombinesAtomically(t *testing.T) {
	ctx := context.Background()

	t.Run("with Turnstile and admin console URIs without a user", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		turnTurnstileOnInRowOne(t)
		setSignInMethodsInRowOne(t, `["pwd","bogus"]`, `["otp"]`)
		console := seedAdminConsoleClient(t, nil, nil, nil)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			DisableTurnstile:         true,
			ResetSignInMethods:       true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.True(t, outcome.TurnstileDisabled)
		assert.True(t, outcome.SignInMethodsReset)
		assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assertTurnstile(t, false, "the challenge is off")
		assertSignInMethodsInRowOne(t, `["pwd"]`, `["otp"]`, "sign-in methods restored")
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, redirects)
		assert.Equal(t, []string{"https://admin.example.com"}, postLogouts)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)

		after, err := database.GetUserByID(ctx, nil, f.user.ID)
		require.NoError(t, err)
		assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "no user's generation moved")
		assert.Equal(t, []string{
			audit.EventUpdatedTurnstileSettings,
			audit.EventUpdatedSignInMethodsSettings,
			audit.EventUpdatedRedirectURIs,
			audit.EventUpdatedPostLogoutRedirectURIs,
			audit.EventUpdatedAccountReturnURIs,
		}, recorder.events)
	})

	t.Run("with Turnstile and a user action", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		turnTurnstileOnInRowOne(t)
		setSignInMethodsInRowOne(t, `not-json`, `["otp"]`)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			Email:              f.user.Email,
			GrantManage:        true,
			DisableTurnstile:   true,
			ResetSignInMethods: true,
		})
		require.NoError(t, err)

		assert.True(t, outcome.TurnstileDisabled)
		assert.True(t, outcome.SignInMethodsReset)
		assert.True(t, outcome.ManageGranted)
		assertTurnstile(t, false, "the challenge is off")
		assertSignInMethodsInRowOne(t, `["pwd"]`, `["otp"]`, "sign-in methods restored")
		assertRevokedEverything(t, f, outcome)
		assert.Equal(t, []string{
			audit.EventAddedUserPermission,
			audit.EventAdministrativePermissionChanged,
			audit.EventUpdatedTurnstileSettings,
			audit.EventUpdatedSignInMethodsSettings,
			audit.EventRevokedUserAuthState,
			audit.EventRememberedBrowserForgotten,
		}, recorder.events)
		assert.Equal(t, audit.SignInMethodsActorSourceRecoveryCommand, recorder.details[3]["actor_source"])
		assert.Equal(t, recovery.Actor, recorder.details[3]["command"])
	})
}

// Forced failure anywhere in the transaction rolls back the sign-in method reset and every paired
// action with zero audit events (#1110 decision 7).
func TestRecovery_ResetSignInMethodsRollsBackAtomically(t *testing.T) {
	ctx := context.Background()

	for _, failAt := range []string{"CreateUserPermission", "UpdateSettings"} {
		t.Run("with user action failing at "+failAt, func(t *testing.T) {
			f := seedRecoveryFixture(t)
			turnTurnstileOnInRowOne(t)
			setSignInMethodsInRowOne(t, `corrupt-l1`, `["otp"]`)
			db := &recoveryWriteRefuser{Database: database, failAt: failAt,
				failure: errs.New("the engine refused the call")}
			recorder := &recoveryAuditRecorder{}

			_, err := recovery.Run(ctx, db, recorder, recovery.Request{
				Email: f.user.Email, Password: recoveryPassword, GrantManage: true,
				DisableTurnstile: true, ResetSignInMethods: true,
			})

			require.ErrorIs(t, err, db.failure)
			require.True(t, db.reached, "the recovery reached the refused call")
			assert.Empty(t, recorder.events, "nothing is recorded for a rollback")
			assertTurnstile(t, true, "the challenge is still on")
			assertSignInMethodsInRowOne(t, `corrupt-l1`, `["otp"]`, "sign-in methods rolled back")
			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.Equal(t, f.user.PasswordHash, after.PasswordHash)
			assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
			assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID))
		})
	}

	t.Run("with admin console URIs failing at CreateRedirectURI", func(t *testing.T) {
		turnTurnstileOnInRowOne(t)
		setSignInMethodsInRowOne(t, `corrupt-l1`, `["otp"]`)
		console := seedAdminConsoleClient(t, nil, nil, nil)
		db := &recoveryWriteRefuser{Database: database, failAt: "CreateRedirectURI",
			failure: errs.New("the engine refused the redirect URI write")}
		recorder := &recoveryAuditRecorder{}

		_, err := recovery.Run(ctx, db, recorder, recovery.Request{
			DisableTurnstile:         true,
			ResetSignInMethods:       true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})

		require.ErrorIs(t, err, db.failure)
		require.True(t, db.reached)
		assert.Empty(t, recorder.events, "nothing is recorded for a rollback")
		assertTurnstile(t, true, "the challenge is still on")
		assertSignInMethodsInRowOne(t, `corrupt-l1`, `["otp"]`, "sign-in methods rolled back")
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Empty(t, redirects)
		assert.Empty(t, postLogouts)
		assert.Empty(t, accountReturns)
	})
}
