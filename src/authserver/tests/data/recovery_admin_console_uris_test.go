package datatests

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

// seedAdminConsoleClient creates a fresh admin-console-client with the given redirect, sign-out
// redirect and account return URIs, deleting any prior one and removing it when the test ends so
// tests stay isolated on the shared database.
func seedAdminConsoleClient(t *testing.T, redirectURIs, postLogoutURIs, accountReturnURIs []string) *record.Client {
	t.Helper()
	ctx := context.Background()
	managePermissionRow(t)

	existing, err := database.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	if existing != nil {
		require.NoError(t, database.DeleteClient(ctx, nil, existing.ID))
	}

	client := &record.Client{
		ClientIdentifier:                        builtin.AdminConsoleClientIdentifier,
		Description:                             "Admin console client (recovery test)",
		DisplayName:                             "Admin console",
		Enabled:                                 true,
		AuthorizationCodeEnabled:                true,
		ClientCredentialsEnabled:                true,
		AdministrativeScopesAllowed:             true,
		RememberConsent:                         true,
		DefaultACRLevel:                         record.ACRLevel2Optional,
		IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
		IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	t.Cleanup(func() {
		require.NoError(t, database.DeleteClient(context.Background(), nil, client.ID))
	})

	for _, uri := range redirectURIs {
		require.NoError(t, database.CreateRedirectURI(ctx, nil, &record.RedirectURI{
			ClientID: client.ID,
			URI:      uri,
		}))
	}
	for _, uri := range postLogoutURIs {
		require.NoError(t, database.CreatePostLogoutRedirectURI(ctx, nil, &record.PostLogoutRedirectURI{
			ClientID: client.ID,
			URI:      uri,
		}))
	}
	for _, uri := range accountReturnURIs {
		require.NoError(t, database.CreateAccountReturnURI(ctx, nil, &record.AccountReturnURI{
			ClientID: client.ID,
			URI:      uri,
		}))
	}
	return client
}

func deleteAdminConsoleClientIfPresent(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	managePermissionRow(t)
	existing, err := database.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	if existing != nil {
		require.NoError(t, database.DeleteClient(ctx, nil, existing.ID))
	}
}

func storedAdminConsoleURIs(t *testing.T, clientID int64) (redirects, postLogouts, accountReturns []string) {
	t.Helper()
	ctx := context.Background()
	client := &record.Client{ID: clientID}
	require.NoError(t, database.ClientLoadRedirectURIs(ctx, nil, client))
	require.NoError(t, database.ClientLoadPostLogoutRedirectURIs(ctx, nil, client))
	require.NoError(t, database.ClientLoadAccountReturnURIs(ctx, nil, client))
	for _, ru := range client.RedirectURIs {
		redirects = append(redirects, ru.URI)
	}
	for _, pl := range client.PostLogoutRedirectURIs {
		postLogouts = append(postLogouts, pl.URI)
	}
	for _, ar := range client.AccountReturnURIs {
		accountReturns = append(accountReturns, ar.URI)
	}
	return redirects, postLogouts, accountReturns
}

// All three addresses added to a client that has none, touching no user, ending no sessions, and
// recording updated_redirect_uris, updated_post_logout_redirect_uris and
// updated_account_return_uris with the command as actor.
func TestRecovery_RegisterAdminConsoleURIs_AddsAllThreeWhenNonePresent(t *testing.T) {
	ctx := context.Background()
	f := seedRecoveryFixture(t)
	console := seedAdminConsoleClient(t, nil, nil, nil)
	recorder := &recoveryAuditRecorder{}

	outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
		RegisterAdminConsoleURIs: true,
		AdminConsoleBaseURL:      "https://admin.example.com",
	})
	require.NoError(t, err)

	assert.Zero(t, outcome.UserID, "no user was recovered")
	assert.Equal(t, recovery.AdminConsoleURIsOutcome{
		ClientID:                   console.ID,
		BaseURL:                    "https://admin.example.com",
		RedirectURI:                "https://admin.example.com/auth/callback",
		PostLogoutRedirectURI:      "https://admin.example.com",
		AccountReturnURI:           "https://admin.example.com",
		RedirectURIAdded:           true,
		PostLogoutRedirectURIAdded: true,
		AccountReturnURIAdded:      true,
		OtherRedirectURICount:      0,
		OtherPostLogoutURICount:    0,
		OtherAccountReturnURICount: 0,
		TotalRedirectURICount:      1,
		TotalPostLogoutURICount:    1,
		TotalAccountReturnURICount: 1,
	}, outcome.AdminConsoleURIs)

	redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
	assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, redirects)
	assert.Equal(t, []string{"https://admin.example.com"}, postLogouts)
	assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)

	// No user's sessions or generation changed.
	after, err := database.GetUserByID(ctx, nil, f.user.ID)
	require.NoError(t, err)
	assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
	session, err := database.GetUserSessionByID(ctx, nil, f.session.ID)
	require.NoError(t, err)
	assert.NotNil(t, session)
	assertTokenRevoked(t, f.sessionToken.ID, false, "the session-bound refresh token")

	assert.Equal(t, []string{
		audit.EventUpdatedRedirectURIs,
		audit.EventUpdatedPostLogoutRedirectURIs,
		audit.EventUpdatedAccountReturnURIs,
	}, recorder.events)
	assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[0])
	assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[1])
	assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[2])
}

// When two addresses are already stored, only the missing one is added and only that list's event
// is recorded; when all three are already stored, nothing is written and no list event is recorded.
func TestRecovery_RegisterAdminConsoleURIs_AddsOnlyMissingAndIdempotentWhenAllPresent(t *testing.T) {
	ctx := context.Background()

	t.Run("only sign-out redirect URI missing", func(t *testing.T) {
		console := seedAdminConsoleClient(t,
			[]string{"https://old.example.com/auth/callback", "https://admin.example.com/auth/callback"},
			[]string{"https://old.example.com"},
			[]string{"https://old.example.com", "https://admin.example.com"},
		)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.False(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherRedirectURICount)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherPostLogoutURICount)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherAccountReturnURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalRedirectURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalPostLogoutURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalAccountReturnURICount)

		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.ElementsMatch(t, []string{"https://old.example.com/auth/callback", "https://admin.example.com/auth/callback"}, redirects)
		assert.ElementsMatch(t, []string{"https://old.example.com", "https://admin.example.com"}, postLogouts)
		assert.ElementsMatch(t, []string{"https://old.example.com", "https://admin.example.com"}, accountReturns)

		assert.Equal(t, []string{audit.EventUpdatedPostLogoutRedirectURIs}, recorder.events)
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[0])
	})

	t.Run("only redirect URI missing", func(t *testing.T) {
		console := seedAdminConsoleClient(t,
			[]string{"https://old.example.com/auth/callback"},
			[]string{"https://old.example.com", "https://admin.example.com"},
			[]string{"https://old.example.com", "https://admin.example.com"},
		)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherRedirectURICount)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherPostLogoutURICount)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherAccountReturnURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalRedirectURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalPostLogoutURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalAccountReturnURICount)

		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.ElementsMatch(t, []string{"https://old.example.com/auth/callback", "https://admin.example.com/auth/callback"}, redirects)
		assert.ElementsMatch(t, []string{"https://old.example.com", "https://admin.example.com"}, postLogouts)
		assert.ElementsMatch(t, []string{"https://old.example.com", "https://admin.example.com"}, accountReturns)

		assert.Equal(t, []string{audit.EventUpdatedRedirectURIs}, recorder.events)
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[0])
	})

	t.Run("only account return URI missing", func(t *testing.T) {
		console := seedAdminConsoleClient(t,
			[]string{"https://old.example.com/auth/callback", "https://admin.example.com/auth/callback"},
			[]string{"https://old.example.com", "https://admin.example.com"},
			[]string{"https://old.example.com"},
		)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.False(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherAccountReturnURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalAccountReturnURICount)

		_, _, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.ElementsMatch(t, []string{"https://old.example.com", "https://admin.example.com"}, accountReturns)
		assert.Equal(t, []string{audit.EventUpdatedAccountReturnURIs}, recorder.events)
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[0])
	})

	t.Run("all three already present leaves every other address in place and records nothing", func(t *testing.T) {
		console := seedAdminConsoleClient(t,
			[]string{"https://a.example.com/auth/callback", "https://b.example.com/auth/callback", "https://admin.example.com/auth/callback"},
			[]string{"https://a.example.com", "https://admin.example.com"},
			[]string{"https://a.example.com", "https://admin.example.com"},
		)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.False(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.OtherRedirectURICount)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherPostLogoutURICount)
		assert.Equal(t, 1, outcome.AdminConsoleURIs.OtherAccountReturnURICount)
		assert.Equal(t, 3, outcome.AdminConsoleURIs.TotalRedirectURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalPostLogoutURICount)
		assert.Equal(t, 2, outcome.AdminConsoleURIs.TotalAccountReturnURICount)

		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Len(t, redirects, 3)
		assert.Len(t, postLogouts, 2)
		assert.Len(t, accountReturns, 2)
		assert.Empty(t, recorder.events)
	})
}

// Decision 5: a list already holding 60 addresses still gets the missing address, leaving 61 stored.
func TestRecovery_RegisterAdminConsoleURIs_AddsPastSixtyBound(t *testing.T) {
	ctx := context.Background()
	existingRedirects := make([]string, record.RedirectURIsMaxPerClient)
	existingPostLogouts := make([]string, record.RedirectURIsMaxPerClient)
	existingAccountReturns := make([]string, record.RedirectURIsMaxPerClient)
	for i := range record.RedirectURIsMaxPerClient {
		existingRedirects[i] = fmt.Sprintf("https://old-%02d.example.com/auth/callback", i)
		existingPostLogouts[i] = fmt.Sprintf("https://old-%02d.example.com", i)
		existingAccountReturns[i] = fmt.Sprintf("https://old-%02d.example.com", i)
	}
	console := seedAdminConsoleClient(t, existingRedirects, existingPostLogouts, existingAccountReturns)
	recorder := &recoveryAuditRecorder{}

	outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
		RegisterAdminConsoleURIs: true,
		AdminConsoleBaseURL:      "https://admin.example.com",
	})
	require.NoError(t, err)

	assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
	assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
	assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
	assert.Equal(t, 60, outcome.AdminConsoleURIs.OtherRedirectURICount)
	assert.Equal(t, 60, outcome.AdminConsoleURIs.OtherPostLogoutURICount)
	assert.Equal(t, 60, outcome.AdminConsoleURIs.OtherAccountReturnURICount)
	assert.Equal(t, 61, outcome.AdminConsoleURIs.TotalRedirectURICount)
	assert.Equal(t, 61, outcome.AdminConsoleURIs.TotalPostLogoutURICount)
	assert.Equal(t, 61, outcome.AdminConsoleURIs.TotalAccountReturnURICount)

	redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
	assert.Len(t, redirects, 61)
	assert.Len(t, postLogouts, 61)
	assert.Len(t, accountReturns, 61)
	assert.Contains(t, redirects, "https://admin.example.com/auth/callback")
	assert.Contains(t, postLogouts, "https://admin.example.com")
	assert.Contains(t, accountReturns, "https://admin.example.com")
	assert.Equal(t, []string{
		audit.EventUpdatedRedirectURIs,
		audit.EventUpdatedPostLogoutRedirectURIs,
		audit.EventUpdatedAccountReturnURIs,
	}, recorder.events)
}

// Combining --register-admin-console-uris with --disable-turnstile (no user) and with a user action
// commits together in one transaction. When all three addresses are already stored, a user action
// beside it still commits and records its own events; and when manage is already held, missing
// console URIs are still added.
func TestRecovery_RegisterAdminConsoleURIs_CombinesWithOtherActions(t *testing.T) {
	ctx := context.Background()

	t.Run("beside --disable-turnstile with no user", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		turnTurnstileOnInRowOne(t)
		console := seedAdminConsoleClient(t, nil, nil, nil)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			DisableTurnstile:         true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.True(t, outcome.TurnstileDisabled)
		assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assertTurnstile(t, false, "the challenge is off")
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, redirects)
		assert.Equal(t, []string{"https://admin.example.com"}, postLogouts)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)

		after, err := database.GetUserByID(ctx, nil, f.user.ID)
		require.NoError(t, err)
		assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration, "no user's generation moved")
		assert.Equal(t, []string{
			audit.EventUpdatedTurnstileSettings,
			audit.EventUpdatedRedirectURIs,
			audit.EventUpdatedPostLogoutRedirectURIs,
			audit.EventUpdatedAccountReturnURIs,
		}, recorder.events)
	})

	t.Run("beside a user action", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		console := seedAdminConsoleClient(t, nil, nil, nil)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			Email:                    f.user.Email,
			GrantManage:              true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.True(t, outcome.ManageGranted)
		assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assertRevokedEverything(t, f, outcome)
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, redirects)
		assert.Equal(t, []string{"https://admin.example.com"}, postLogouts)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)

		assert.Equal(t, []string{
			audit.EventAddedUserPermission,
			audit.EventAdministrativePermissionChanged,
			audit.EventUpdatedRedirectURIs,
			audit.EventUpdatedPostLogoutRedirectURIs,
			audit.EventUpdatedAccountReturnURIs,
			audit.EventRevokedUserAuthState,
			audit.EventRememberedBrowserForgotten,
		}, recorder.events)
	})

	t.Run("all three addresses already stored beside a user action still commits user action", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		console := seedAdminConsoleClient(t,
			[]string{"https://admin.example.com/auth/callback"},
			[]string{"https://admin.example.com"},
			[]string{"https://admin.example.com"},
		)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			Email:                    f.user.Email,
			GrantManage:              true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.True(t, outcome.ManageGranted)
		assert.False(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.False(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		assertRevokedEverything(t, f, outcome)
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, redirects)
		assert.Equal(t, []string{"https://admin.example.com"}, postLogouts)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)

		assert.Equal(t, []string{
			audit.EventAddedUserPermission,
			audit.EventAdministrativePermissionChanged,
			audit.EventRevokedUserAuthState,
			audit.EventRememberedBrowserForgotten,
		}, recorder.events)
	})

	t.Run("manage already held beside missing console URIs still adds console URIs", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{
			UserID: f.user.ID, PermissionID: f.manage.ID,
		}))
		console := seedAdminConsoleClient(t, nil, nil, nil)
		recorder := &recoveryAuditRecorder{}

		outcome, err := recovery.Run(ctx, database, recorder, recovery.Request{
			Email:                    f.user.Email,
			GrantManage:              true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})
		require.NoError(t, err)

		assert.False(t, outcome.ManageGranted)
		assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
		assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, redirects)
		assert.Equal(t, []string{"https://admin.example.com"}, postLogouts)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)
		assert.Equal(t, []string{
			audit.EventUpdatedRedirectURIs,
			audit.EventUpdatedPostLogoutRedirectURIs,
			audit.EventUpdatedAccountReturnURIs,
			audit.EventRevokedUserAuthState,
			audit.EventRememberedBrowserForgotten,
		}, recorder.events)
	})
}

// A forced failure of a later write rolls back every earlier write in the transaction, recording
// nothing: both within the console-URI writes themselves and beside Turnstile and user actions.
func TestRecovery_RegisterAdminConsoleURIs_ForcedFailureRollsBackEverything(t *testing.T) {
	ctx := context.Background()

	t.Run("account-return write failure rolls back redirect, post-logout and Turnstile", func(t *testing.T) {
		turnTurnstileOnInRowOne(t)
		console := seedAdminConsoleClient(t, nil, nil, nil)
		db := &recoveryWriteRefuser{
			Database: database,
			failAt:   "CreateAccountReturnURI",
			failure:  errs.New("the engine refused account-return insert"),
		}
		recorder := &recoveryAuditRecorder{}

		_, err := recovery.Run(ctx, db, recorder, recovery.Request{
			DisableTurnstile:         true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})

		require.ErrorIs(t, err, db.failure)
		require.True(t, db.reached)
		assert.Empty(t, recorder.events)
		assertTurnstile(t, true, "turnstile rolled back")
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Empty(t, redirects, "redirect URI rolled back")
		assert.Empty(t, postLogouts, "post-logout URI rolled back")
		assert.Empty(t, accountReturns)
	})

	for _, failAt := range []string{"CreateRedirectURI", "CreatePostLogoutRedirectURI", "CreateAccountReturnURI", "CreateUserPermission"} {
		t.Run("with user action failing at "+failAt, func(t *testing.T) {
			f := seedRecoveryFixture(t)
			turnTurnstileOnInRowOne(t)
			console := seedAdminConsoleClient(t, nil, nil, nil)
			db := &recoveryWriteRefuser{
				Database: database,
				failAt:   failAt,
				failure:  errs.New("the engine refused the call"),
			}
			recorder := &recoveryAuditRecorder{}

			_, err := recovery.Run(ctx, db, recorder, recovery.Request{
				Email:                    f.user.Email,
				Password:                 recoveryPassword,
				GrantManage:              true,
				DisableTurnstile:         true,
				RegisterAdminConsoleURIs: true,
				AdminConsoleBaseURL:      "https://admin.example.com",
			})

			require.ErrorIs(t, err, db.failure)
			require.True(t, db.reached)
			assert.Empty(t, recorder.events)
			assertTurnstile(t, true, "turnstile rolled back")
			redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
			assert.Empty(t, redirects, "redirect URI rolled back")
			assert.Empty(t, postLogouts, "post-logout redirect URI rolled back")
			assert.Empty(t, accountReturns, "account return URI rolled back")
			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.Equal(t, f.user.PasswordHash, after.PasswordHash)
			assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
			assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID))
		})
	}
}

// Decision 12 & every rule refusal: an invalid console URL is refused with *recovery.RefusedError
// and writes nothing — also when both addresses are already stored, and also for a user action
// beside it.
func TestRecovery_RegisterAdminConsoleURIs_RefusedURLWritesNothing(t *testing.T) {
	ctx := context.Background()
	// 2040 bytes: bare URL fits in 2048 bytes, but + "/auth/callback" is 2054 bytes.
	callbackTooLong := "https://admin.example.com/" + strings.Repeat("a", record.RedirectURIMaxBytes-len("https://admin.example.com/")-8)
	// 2049 bytes: bare URL itself exceeds 2048 bytes.
	bareTooLong := "https://admin.example.com/" + strings.Repeat("a", record.RedirectURIMaxBytes-len("https://admin.example.com/")+1)

	badURLs := []struct {
		name string
		url  string
	}{
		{"empty", ""},
		{"leading whitespace", " https://admin.example.com"},
		{"trailing whitespace", "https://admin.example.com "},
		{"bare past 2048 bytes", bareTooLong},
		{"callback past 2048 bytes", callbackTooLong},
		{"cannot be parsed", "://bad-url"},
		{"fragment", "https://admin.example.com#frag"},
		{"userinfo", "https://alice:secret@admin.example.com"},
		{"plain http off loopback", "http://admin.example.com"},
		{"non-RFC 3986 syntax", "https://admin.example.com/["},
		{"reserved query parameter", "https://admin.example.com?code=1"},
	}

	for _, tc := range badURLs {
		t.Run(tc.name+" with user action", func(t *testing.T) {
			f := seedRecoveryFixture(t)
			console := seedAdminConsoleClient(t, nil, nil, nil)
			recorder := &recoveryAuditRecorder{}

			_, err := recovery.Run(ctx, database, recorder, recovery.Request{
				Email:                    f.user.Email,
				GrantManage:              true,
				RegisterAdminConsoleURIs: true,
				AdminConsoleBaseURL:      tc.url,
			})

			var refusal *recovery.RefusedError
			require.ErrorAs(t, err, &refusal)
			assert.Contains(t, refusal.Reason, "GOIABADA_ADMINCONSOLE_BASEURL")
			assert.Empty(t, recorder.events)
			redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
			assert.Empty(t, redirects)
			assert.Empty(t, postLogouts)
			assert.Empty(t, accountReturns)
			after, err := database.GetUserByID(ctx, nil, f.user.ID)
			require.NoError(t, err)
			assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
			assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID))
		})
	}

	// Decision 12: also refused when all three addresses are already stored on admin-console-client.
	t.Run("refused even when all three rule-breaking addresses are already stored", func(t *testing.T) {
		const storedBad = "http://admin.example.com"
		f := seedRecoveryFixture(t)
		console := seedAdminConsoleClient(t,
			[]string{storedBad + "/auth/callback"},
			[]string{storedBad},
			[]string{storedBad},
		)
		recorder := &recoveryAuditRecorder{}

		_, err := recovery.Run(ctx, database, recorder, recovery.Request{
			Email:                    f.user.Email,
			GrantManage:              true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      storedBad,
		})

		var refusal *recovery.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "GOIABADA_ADMINCONSOLE_BASEURL")
		assert.Empty(t, recorder.events)
		redirects, postLogouts, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"http://admin.example.com/auth/callback"}, redirects)
		assert.Equal(t, []string{"http://admin.example.com"}, postLogouts)
		assert.Equal(t, []string{"http://admin.example.com"}, accountReturns)
		after, err := database.GetUserByID(ctx, nil, f.user.ID)
		require.NoError(t, err)
		assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
		assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID))
	})
}

// Startup seeding on upgrades: inserts admin-console-client's Account return URI when the client
// has zero entries, emits updated_account_return_uris with StartupActor, is a no-op on rerun,
// preserves custom operator-configured entries, and skips invalid URLs without writing (#1277).
func TestEnsureAdminConsoleAccountReturnURI_SeedsOnlyWhenEmpty(t *testing.T) {
	ctx := context.Background()

	t.Run("empty list seeds once, audits, and rerun is a no-op", func(t *testing.T) {
		console := seedAdminConsoleClient(t,
			[]string{"https://admin.example.com/auth/callback"},
			[]string{"https://admin.example.com"},
			nil,
		)
		recorder := &recoveryAuditRecorder{}

		seeded, err := recovery.EnsureAdminConsoleAccountReturnURI(ctx, database, recorder, "https://admin.example.com")
		require.NoError(t, err)
		assert.True(t, seeded)
		_, _, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)
		require.Equal(t, []string{audit.EventUpdatedAccountReturnURIs}, recorder.events)
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.StartupActor}, recorder.details[0])

		// Second start sees the seeded row and writes nothing.
		seededAgain, err := recovery.EnsureAdminConsoleAccountReturnURI(ctx, database, recorder, "https://admin.example.com")
		require.NoError(t, err)
		assert.False(t, seededAgain)
		_, _, accountReturns = storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://admin.example.com"}, accountReturns)
		assert.Len(t, recorder.events, 1)
	})

	t.Run("custom non-empty list is left untouched", func(t *testing.T) {
		console := seedAdminConsoleClient(t,
			[]string{"https://admin.example.com/auth/callback"},
			[]string{"https://admin.example.com"},
			[]string{"https://custom.example.com"},
		)
		recorder := &recoveryAuditRecorder{}

		seeded, err := recovery.EnsureAdminConsoleAccountReturnURI(ctx, database, recorder, "https://admin.example.com")
		require.NoError(t, err)
		assert.False(t, seeded)
		_, _, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Equal(t, []string{"https://custom.example.com"}, accountReturns)
		assert.Empty(t, recorder.events)
	})

	t.Run("invalid console URL skips without writing", func(t *testing.T) {
		console := seedAdminConsoleClient(t, nil, nil, nil)
		recorder := &recoveryAuditRecorder{}

		seeded, err := recovery.EnsureAdminConsoleAccountReturnURI(ctx, database, recorder, "http://admin.example.com")
		require.NoError(t, err)
		assert.False(t, seeded)
		_, _, accountReturns := storedAdminConsoleURIs(t, console.ID)
		assert.Empty(t, accountReturns)
		assert.Empty(t, recorder.events)
	})
}

// A database with no admin-console-client is refused with *recovery.RefusedError and writes
// nothing, any other action beside it included.
func TestRecovery_RegisterAdminConsoleURIs_RefusesAbsentClient(t *testing.T) {
	ctx := context.Background()

	t.Run("alone", func(t *testing.T) {
		deleteAdminConsoleClientIfPresent(t)
		recorder := &recoveryAuditRecorder{}

		_, err := recovery.Run(ctx, database, recorder, recovery.Request{
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})

		var refusal *recovery.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, builtin.AdminConsoleClientIdentifier)
		assert.Empty(t, recorder.events)
	})

	t.Run("beside --disable-turnstile and a user action writes nothing", func(t *testing.T) {
		f := seedRecoveryFixture(t)
		turnTurnstileOnInRowOne(t)
		deleteAdminConsoleClientIfPresent(t)
		recorder := &recoveryAuditRecorder{}

		_, err := recovery.Run(ctx, database, recorder, recovery.Request{
			Email:                    f.user.Email,
			GrantManage:              true,
			DisableTurnstile:         true,
			RegisterAdminConsoleURIs: true,
			AdminConsoleBaseURL:      "https://admin.example.com",
		})

		var refusal *recovery.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, builtin.AdminConsoleClientIdentifier)
		assert.Empty(t, recorder.events)
		assertTurnstile(t, true, "turnstile rolled back")
		after, err := database.GetUserByID(ctx, nil, f.user.ID)
		require.NoError(t, err)
		assert.Equal(t, f.user.AuthStateGeneration, after.AuthStateGeneration)
		assert.Equal(t, []int64{f.otherPermission.ID}, heldPermissionIDs(t, f.user.ID))
	})
}
