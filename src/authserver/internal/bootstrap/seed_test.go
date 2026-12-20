package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The seed over a real SQLite file database, migrated to head, opened the way the migrate
// command's tests open one. The Database mock can show that a transaction was handed over; only an
// engine can show the writes used it and that a rollback left nothing, and on SQLite's single
// connection a write made outside the transaction waits for the connection the transaction holds,
// so it hangs this tier rather than passing it. The same proof on the three server engines is the
// data tier's (tests/data/database_seeder_test.go).

// seededTables are the tables the seed's 41 writes land in.
var seededTables = []string{
	"clients", "redirect_uris", "post_logout_redirect_uris", "client_account_return_uris", "users", "resources", "permissions",
	"clients_permissions", "users_permissions", "roles", "roles_permissions", "users_roles",
	"key_pairs", "brands", "settings",
}

// seedWrites is how many writes a seed makes, each through one of the port's fifteen creates.
const seedWrites = 41

type seedDB struct {
	*sqlitedb.Database
}

func newSeedDB(t *testing.T) *seedDB {
	t.Helper()
	return &seedDB{sqlitedbtest.NewMigrated(t)}
}

// counts answers the row count of every seeded table, which a failed seed must leave where it
// found them.
func (d *seedDB) counts(t *testing.T) map[string]int {
	t.Helper()
	counts := make(map[string]int, len(seededTables))
	for _, table := range seededTables {
		var n int
		require.NoError(t, d.DB.QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n))
		counts[table] = n
	}
	return counts
}

// testRunner is newRunner at the key size the rotator's tests use: 4096-bit keys cost about 300ms
// each, and nothing here depends on the size.
func testRunner(db runDatabase, cfg Config) *runner {
	r := newRunner(db, testDataCipher, cfg)
	r.keySizeBits = 1024
	return r
}

func twoStepConfig(t *testing.T) Config {
	return Config{
		AdminEmail:          "Admin@Example.com",
		AdminPassword:       "SeedTest_p4ssword!",
		AppName:             "Goiabada",
		AuthServerBaseURL:   "https://auth.example.com",
		AdminConsoleBaseURL: "https://admin.example.com",
		BootstrapEnvOutFile: filepath.Join(t.TempDir(), "bootstrap", "bootstrap.env"),
	}
}

func singleStepConfig() Config {
	return Config{
		AdminEmail:          "Admin@Example.com",
		AdminPassword:       "SeedTest_p4ssword!",
		AppName:             "Goiabada",
		AuthServerBaseURL:   "https://auth.example.com",
		AdminConsoleBaseURL: "https://admin.example.com",
		OAuthClientSecret:   "the-configured-client-secret-abcdefghijklmnopqrstuvwxyz0123456789",
	}
}

// assertSeeded checks what a seed leaves, and answers the stored client secret, decrypted.
func assertSeeded(t *testing.T, db *seedDB, cfg Config) string {
	t.Helper()
	ctx := context.Background()

	isEmpty, err := db.IsEmpty(ctx)
	require.NoError(t, err)
	assert.False(t, isEmpty, "the database reads as seeded")

	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings, "the settings row is at id 1, the id every reader asks for")
	assert.Equal(t, cfg.AppName, settings.AppName)
	assert.Equal(t, cfg.AuthServerBaseURL, settings.Issuer)
	assert.Equal(t, 300, settings.TokenExpirationInSeconds)
	assert.Equal(t, 2592000, settings.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, 31536000, settings.RefreshTokenOfflineMaxLifetimeInSeconds)
	assert.Equal(t, 7200, settings.UserSessionIdleTimeoutInSeconds)
	assert.Equal(t, 86400, settings.UserSessionMaxLifetimeInSeconds)
	assert.False(t, settings.SelfRegistrationEnabled)
	assert.True(t, settings.SelfRegistrationRequiresEmailVerification)
	assert.True(t, settings.IncludeOpenIDConnectClaimsInIDToken)
	assert.False(t, settings.IncludeOpenIDConnectClaimsInAccessToken)
	assert.Equal(t, 20, settings.MaxUserSessionsPerUser,
		"a new installation caps a user at 20 sessions, as migration 000063 gives an existing one (#564)")
	assert.Equal(t, record.KeepSignedIn("ask"), settings.KeepSignedIn,
		"a new installation lets each user choose whether to stay signed in, as migration 000081 gives an existing one (#743)")
	assert.Equal(t, 604800, settings.KeepSignedInIdleTimeoutInSeconds,
		"a new installation starts kept sessions at a 7-day idle timeout (#1107 decision 4)")
	assert.Equal(t, 2592000, settings.KeepSignedInMaxLifetimeInSeconds,
		"a new installation starts kept sessions at a 30-day maximum lifetime (#1107 decision 4)")
	assert.True(t, settings.RememberBrowserEnabled,
		"a new installation enables remembered browser by default (#1168 decision 2)")
	assert.Equal(t, 30, settings.RememberBrowserLifetimeDays,
		"a new installation defaults remembered browser lifetime to 30 days (#1168 decision 2)")
	assert.Equal(t, `["pwd"]`, settings.SignInMethodsLevel1,
		"a new installation seeds password at level 1 (#1110 decision 2)")
	assert.Equal(t, `["otp"]`, settings.SignInMethodsLevel2,
		"a new installation seeds authenticator app at level 2 (#1110 decision 2)")
	assert.True(t, settings.AccountDeletionEnabled,
		"a new installation lets users delete their own account, as migration 000083 gives an existing one (#783)")
	assert.True(t, settings.AccountHubEnabled,
		"a new installation enables the Account Hub by default, as migration 000119 gives an existing one (#1276)")
	assert.Equal(t, record.PasswordPolicyNist, settings.PasswordPolicy,
		"a new installation holds every password to NIST SP 800-63B (#550)")

	user, err := db.GetUserByEmail(ctx, nil, strings.ToLower(cfg.AdminEmail))
	require.NoError(t, err)
	require.NotNil(t, user, "the admin is found by the lowercased address")
	assert.True(t, passwordhash.Verify(user.PasswordHash, cfg.AdminPassword), "and the configured password verifies")

	keys, err := db.GetAllSigningKeys(ctx, nil)
	require.NoError(t, err)
	states := []string{}
	for _, key := range keys {
		states = append(states, key.State)
		// Sealed under the cipher Run was given, so that cipher opens it (#434).
		_, parseErr := signingkeys.ParsePrivateKey(testDataCipher, &key)
		require.NoError(t, parseErr, "the %s key does not open under the seed's cipher", key.State)
	}
	assert.ElementsMatch(t, []string{record.KeyStateCurrent.String(), record.KeyStateNext.String()}, states,
		"one current key and one next key")

	client, err := db.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, client)
	assert.True(t, client.AdministrativeScopesAllowed,
		"the admin console's client is seeded allowed to request the administrative scopes, so what the API answers agrees with what the server does (#499)")
	assert.True(t, client.RememberConsent,
		"the admin console's client is confidential, and a confidential client is seeded remembering consent, as migration 000080 sets it on an upgraded installation (#711)")
	assert.True(t, client.AllowRememberedBrowser,
		"a freshly seeded admin console client allows remembered browsers by default (#1168 decision 2)")
	secret, err := testDataCipher.Decrypt(client.ClientSecretEncrypted)
	require.NoError(t, err)

	// The console signs in at its callback and signs out to its bare base URL, and each address is
	// on the one list that use reads: the bare URL is no place an authorization code can be sent
	// (#147 decision 8).
	redirectURIs, err := db.GetRedirectURIsByClientID(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://admin.example.com/auth/callback"}, storedURIs(redirectURIs, func(u record.RedirectURI) string { return u.URI }),
		"the console's one redirect URI is its callback")
	signOutURIs, err := db.GetPostLogoutRedirectURIsByClientID(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://admin.example.com"}, storedURIs(signOutURIs, func(u record.PostLogoutRedirectURI) string { return u.URI }),
		"the console's one sign-out redirect URI is its bare base URL")
	accountReturnURIs, err := db.GetAccountReturnURIsByClientID(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"https://admin.example.com"}, storedURIs(accountReturnURIs, func(u record.AccountReturnURI) string { return u.URI }),
		"the console's one account return URI is its bare base URL")

	userPerms, err := db.GetUserPermissionsByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	directPermIDs := make([]string, 0, len(userPerms))
	for _, up := range userPerms {
		perm, permErr := db.GetPermissionByID(ctx, nil, up.PermissionID)
		require.NoError(t, permErr)
		require.NotNil(t, perm)
		directPermIDs = append(directPermIDs, perm.PermissionIdentifier)
	}
	assert.Equal(t, []string{builtin.ManageAccountPermissionIdentifier}, directPermIDs,
		"the first administrator holds manage-account directly and no direct manage")

	userRoles, err := db.GetUserRolesByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	roleIdentifiers := make([]string, 0, len(userRoles))
	for _, ur := range userRoles {
		role, roleErr := db.GetRoleByID(ctx, nil, ur.RoleID)
		require.NoError(t, roleErr)
		require.NotNil(t, role)
		roleIdentifiers = append(roleIdentifiers, role.RoleIdentifier)
	}
	assert.Equal(t, []string{"authserver-administrator"}, roleIdentifiers,
		"the first administrator holds authserver-administrator")

	allRoles, err := db.GetAllRoles(ctx, nil)
	require.NoError(t, err)
	require.Len(t, allRoles, 5)
	for _, role := range allRoles {
		assert.Falsef(t, role.IncludeInIDToken, "seeded role %s starts with include_in_id_token off", role.RoleIdentifier)
		assert.Falsef(t, role.IncludeInAccessToken, "seeded role %s starts with include_in_access_token off", role.RoleIdentifier)
		assert.Truef(t, role.VisibleToAllClients, "seeded role %s starts visible to all clients", role.RoleIdentifier)
	}

	counts := db.counts(t)
	assert.Equal(t, map[string]int{
		"clients": 1, "redirect_uris": 1, "post_logout_redirect_uris": 1, "client_account_return_uris": 1,
		"users": 1, "resources": 1, "permissions": 18,
		"clients_permissions": 1, "users_permissions": 1, "roles": 5, "roles_permissions": 5, "users_roles": 1,
		"key_pairs": 2, "brands": 1, "settings": 1,
	}, counts, "forty-one rows, one per write")
	return secret
}

// storedURIs answers the uri of each stored row, in the order read.
func storedURIs[T any](rows []T, uri func(T) string) []string {
	uris := []string{}
	for _, row := range rows {
		uris = append(uris, uri(row))
	}
	return uris
}

// envFileValue reads one variable out of the bootstrap file's content.
func envFileValue(t *testing.T, content, name string) string {
	t.Helper()
	for _, line := range strings.Split(content, "\n") {
		if value, ok := strings.CutPrefix(line, name+"="); ok {
			return value
		}
	}
	t.Fatalf("%s is not in the bootstrap file", name)
	return ""
}

func TestRun_SingleStep_SeedsAndContinues(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	cfg := singleStepConfig()

	outcome, err := testRunner(db, cfg).run(context.Background())

	require.NoError(t, err)
	assert.Equal(t, Continue, outcome)
	secret := assertSeeded(t, db, cfg)
	assert.Equal(t, cfg.OAuthClientSecret, secret, "the configured secret is the one stored")
}

func TestRun_TwoStep_PublishesTheFileAndExits(t *testing.T) {
	db := newSeedDB(t)
	cfg := twoStepConfig(t)
	logs := logtest.CaptureSlog(t)

	outcome, err := testRunner(db, cfg).run(context.Background())

	require.NoError(t, err)
	assert.Equal(t, Exit, outcome)
	secret := assertSeeded(t, db, cfg)

	info, err := os.Stat(cfg.BootstrapEnvOutFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	dirInfo, err := os.Stat(filepath.Dir(cfg.BootstrapEnvOutFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(), "the directory is created owner-only")

	content, err := os.ReadFile(cfg.BootstrapEnvOutFile)
	require.NoError(t, err)
	assert.Equal(t, secret, envFileValue(t, string(content), "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET"),
		"the file carries the secret the committed client was written with")

	entries, err := os.ReadDir(filepath.Dir(cfg.BootstrapEnvOutFile))
	require.NoError(t, err)
	require.Len(t, entries, 1, "the staged file became the target; nothing else is left beside it")

	messages := recordMessages(logs)
	assert.Contains(t, messages, "bootstrap credentials generated: open the file and copy the OAuth client secret and the session keys into the deployment configuration")
	assert.Contains(t, messages, "bootstrap complete, so the auth server is exiting: copy every credential from the bootstrap file into the two services' configuration, then restart them")
}

// Both configured: the secret selects single-step, as it did in main, and no file is generated for
// credentials the operator already has.
func TestRun_BothModesConfigured_SingleStepWins(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	cfg := twoStepConfig(t)
	cfg.OAuthClientSecret = "the-configured-client-secret-abcdefghijklmnopqrstuvwxyz0123456789"

	outcome, err := testRunner(db, cfg).run(context.Background())

	require.NoError(t, err)
	assert.Equal(t, Continue, outcome)
	assertSeeded(t, db, cfg)
	assert.NoDirExists(t, filepath.Dir(cfg.BootstrapEnvOutFile))
}

func TestRun_NeitherModeConfigured_LeavesTheDatabaseEmpty(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	before := db.counts(t)

	outcome, err := testRunner(db, Config{AdminEmail: "admin@example.com"}).run(context.Background())

	require.NoError(t, err)
	assert.Equal(t, Refused, outcome)
	assert.Equal(t, before, db.counts(t))
}

// The seed's bound on both sides, through a real database: 72 bytes seeds and verifies, 73 leaves
// the database empty, so the next start with the variable fixed seeds it (#409).
func TestRun_AdminPasswordAtAndPastTheBound(t *testing.T) {
	t.Parallel()
	t.Run("72 bytes seeds", func(t *testing.T) {
		t.Parallel()
		db := newSeedDB(t)
		cfg := singleStepConfig()
		cfg.AdminPassword = strings.Repeat("a", passwordhash.MaxPasswordBytes)

		outcome, err := testRunner(db, cfg).run(context.Background())

		require.NoError(t, err)
		assert.Equal(t, Continue, outcome)
		assertSeeded(t, db, cfg)
	})

	t.Run("73 bytes leaves the database empty", func(t *testing.T) {
		t.Parallel()
		db := newSeedDB(t)
		cfg := singleStepConfig()
		cfg.AdminPassword = strings.Repeat("a", passwordhash.MaxPasswordBytes+1)
		before := db.counts(t)

		outcome, err := testRunner(db, cfg).run(context.Background())

		require.Error(t, err)
		assert.Contains(t, err.Error(), "GOIABADA_ADMIN_PASSWORD")
		assert.Equal(t, Refused, outcome)
		isEmpty, err := db.IsEmpty(context.Background())
		require.NoError(t, err)
		assert.True(t, isEmpty)
		assert.Equal(t, before, db.counts(t))
	})
}

// A first run refuses an admin password that is empty, the published changeme, under 15
// characters, a commonly used password, or the admin email or the app name or a derivative of them,
// in both bootstrap modes alike: before any write and before the bootstrap file is staged, naming
// the variable, with the database left empty; and the next start, with the variable fixed, seeds
// that same database (#500 decisions 1 and 2, #550 decision 7). Unset reaches the seed as empty,
// since the configuration no longer supplies a default.
func TestRun_RefusesAnUnusableAdminPasswordInBothModes(t *testing.T) {
	passwords := []struct {
		name     string
		password string
		reason   string
	}{
		{"unset or empty", "", "empty"},
		{"the published changeme", "changeme", "published"},
		{"14 characters", strings.Repeat("a", 14), "at least 15 characters"},
		{"14 two-byte characters, 28 bytes", strings.Repeat("é", 14), "at least 15 characters"},
		{"a commonly used password", "PasswordPassword", "commonly used passwords"},
		// The configurations' admin email is Admin@Example.com, which the seed lowercases.
		{"the admin email", "admin@example.com", "too close to the admin email"},
		{"the admin email's local part padded", "Admin2026!!!!!!!!!!", "too close to the admin email"},
		{"the app name repeated", "GoiabadaGoiabada", "too close to the admin email"},
	}
	modes := []struct {
		name    string
		config  func(t *testing.T) Config
		outcome Outcome
	}{
		{"single-step", func(*testing.T) Config { return singleStepConfig() }, Continue},
		{"two-step", twoStepConfig, Exit},
	}
	for _, mode := range modes {
		for _, pw := range passwords {
			t.Run(mode.name+", "+pw.name, func(t *testing.T) {
				db := newSeedDB(t)
				cfg := mode.config(t)
				cfg.AdminPassword = pw.password
				before := db.counts(t)
				faults := &faultDB{runDatabase: db}
				logs := logtest.CaptureSlog(t)

				outcome, err := testRunner(faults, cfg).run(context.Background())

				require.Error(t, err)
				assert.Equal(t, Refused, outcome)
				assert.Contains(t, err.Error(), "GOIABADA_ADMIN_PASSWORD")
				assert.Contains(t, err.Error(), pw.reason)
				assert.Zero(t, faults.writes, "no write was attempted")
				isEmpty, err := db.IsEmpty(context.Background())
				require.NoError(t, err)
				assert.True(t, isEmpty, "the next start sees an empty database")
				assert.Equal(t, before, db.counts(t))
				if cfg.BootstrapEnvOutFile != "" {
					assert.NoDirExists(t, filepath.Dir(cfg.BootstrapEnvOutFile),
						"refused before the bootstrap file is staged, so not even its directory exists")
				}
				for _, logRecord := range logs.Records() {
					assert.NotContains(t, logRecord.Message, "defaulting it",
						"no password is supplied in place of the operator's")
					for _, value := range logRecord.Attrs {
						assert.NotEqual(t, "changeme", value, "%s carries changeme", logRecord.Message)
					}
				}

				cfg.AdminPassword = "a-valid-password-at-last"
				outcome, err = testRunner(db, cfg).run(context.Background())

				require.NoError(t, err, "the next start, with the variable fixed, seeds")
				assert.Equal(t, mode.outcome, outcome)
				assertSeeded(t, db, cfg)
			})
		}
	}
}

// 15 characters is the floor, counted in characters: 15 two-byte characters seed, as 15 ASCII ones
// do, though 14 of either do not (above).
func TestRun_AdminPasswordOfFifteenCharactersSeeds(t *testing.T) {
	t.Parallel()
	for name, password := range map[string]string{
		"15 ASCII characters":              "tqvmzrkwplxhbnd",
		"15 two-byte characters, 30 bytes": strings.Repeat("é", 15),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := singleStepConfig()
			cfg.AdminPassword = password

			outcome, err := testRunner(db, cfg).run(context.Background())

			require.NoError(t, err)
			assert.Equal(t, Continue, outcome)
			assertSeeded(t, db, cfg)
		})
	}
}

// The words the seed compares the password with are the ones it seeds: the configured app name, or
// Goiabada when none is, and the configured admin email, or admin@example.com when none is (#550
// decision 7).
func TestRun_RefusesTheAppNameAndAdminEmailItSeeds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		appName  string
		email    string
		password string
	}{
		{"a configured app name", "Orchard Keeper", "Admin@Example.com", "Orchard Keeper 2026!"},
		{"the app name defaulted", "", "Admin@Example.com", "goiabadagoiabada"},
		{"a configured admin email", "Goiabada", "Jane.Doe@Example.org", "jane.doe2026!!!!!!"},
		{"the admin email defaulted", "Goiabada", "", "admin@example.com2026"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := singleStepConfig()
			cfg.AppName, cfg.AdminEmail, cfg.AdminPassword = tc.appName, tc.email, tc.password

			outcome, err := testRunner(db, cfg).run(context.Background())

			require.Error(t, err)
			assert.Equal(t, Refused, outcome)
			assert.Contains(t, err.Error(), "GOIABADA_ADMIN_PASSWORD")
			assert.Contains(t, err.Error(), "too close to the admin email")
			isEmpty, err := db.IsEmpty(context.Background())
			require.NoError(t, err)
			assert.True(t, isEmpty)
		})
	}

	// The same password seeds under another app name: the name compared is the configured one.
	db := newSeedDB(t)
	cfg := singleStepConfig()
	cfg.AppName, cfg.AdminPassword = "Goiabada", "Orchard Keeper 2026!"
	outcome, err := testRunner(db, cfg).run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, Continue, outcome)
	assertSeeded(t, db, cfg)
}

// adminAddressOfLength is an address of exactly n characters, n at least 70: a local part of 64 and
// a domain of labels of 61 characters or fewer ending in .com.
func adminAddressOfLength(n int) string {
	remaining := n - 64 - len("@.com")
	var labels []string
	for remaining > 63 {
		labels = append(labels, strings.Repeat("d", 61))
		remaining -= 62
	}
	labels = append(labels, strings.Repeat("d", remaining), "com")
	return strings.Repeat("a", 64) + "@" + strings.Join(labels, ".")
}

// GOIABADA_ADMIN_EMAIL may be up to 254 characters, the longest address an account holds, counted
// after the seed trims it, and must satisfy the shared email rule (#632 decision 4, #713 decision 5).
func TestRun_AdminEmailOfUpTo254CharactersSeeds(t *testing.T) {
	t.Parallel()
	address254 := adminAddressOfLength(254)
	require.Len(t, address254, 254)
	cases := []struct {
		name   string
		email  string
		stored string
	}{
		{"254 characters", address254, address254},
		{"254 characters inside surrounding space, in capitals", "  " + strings.ToUpper(address254) + "\t", address254},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := singleStepConfig()
			cfg.AdminEmail = c.email

			outcome, err := testRunner(db, cfg).run(context.Background())

			require.NoError(t, err)
			assert.Equal(t, Continue, outcome)
			user, err := db.GetUserByEmail(context.Background(), nil, c.stored)
			require.NoError(t, err)
			require.NotNil(t, user, "the first administrator is stored under the trimmed address")
			assert.Equal(t, c.stored, user.Email)
		})
	}
}

// A first start refuses a GOIABADA_ADMIN_EMAIL past 254 characters in both bootstrap modes, as it
// refuses an unusable password: before any write and before the bootstrap file is staged, naming
// the variable and the limit, with the database left empty for the next start, which, with the
// variable fixed, seeds it. Without it such an address failed the first start with a database
// error on MySQL, PostgreSQL and SQL Server, and seeded on SQLite (#632 decision 4).
func TestRun_RefusesAnAdminEmailPast254CharactersInBothModes(t *testing.T) {
	t.Parallel()
	modes := []struct {
		name    string
		config  func(t *testing.T) Config
		outcome Outcome
	}{
		{"single-step", func(*testing.T) Config { return singleStepConfig() }, Continue},
		{"two-step", twoStepConfig, Exit},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := mode.config(t)
			cfg.AdminEmail = adminAddressOfLength(255)
			before := db.counts(t)
			faults := &faultDB{runDatabase: db}

			outcome, err := testRunner(faults, cfg).run(context.Background())

			require.Error(t, err)
			assert.Equal(t, Refused, outcome)
			assert.Contains(t, err.Error(), "GOIABADA_ADMIN_EMAIL")
			assert.Contains(t, err.Error(), "254 characters")
			assert.Zero(t, faults.writes, "no write was attempted")
			isEmpty, err := db.IsEmpty(context.Background())
			require.NoError(t, err)
			assert.True(t, isEmpty, "the next start sees an empty database")
			assert.Equal(t, before, db.counts(t))
			if cfg.BootstrapEnvOutFile != "" {
				assert.NoDirExists(t, filepath.Dir(cfg.BootstrapEnvOutFile),
					"refused before the bootstrap file is staged, so not even its directory exists")
			}

			cfg.AdminEmail = "Admin@Example.com"
			outcome, err = testRunner(db, cfg).run(context.Background())

			require.NoError(t, err, "the next start, with the variable fixed, seeds")
			assert.Equal(t, mode.outcome, outcome)
			assertSeeded(t, db, cfg)
		})
	}
}

// A first start refuses a GOIABADA_ADMIN_EMAIL that is not a single bare address in both bootstrap
// modes, as it refuses one past 254 characters: before any write and before the bootstrap file is
// staged, naming the variable without quoting its value, which the startup log would then record
// (#779). Without it a list of two addresses seeded, and every email to the administrator failed.
func TestRun_RefusesAnAdminEmailThatIsNotASingleAddressInBothModes(t *testing.T) {
	t.Parallel()
	modes := []struct {
		name    string
		config  func(t *testing.T) Config
		outcome Outcome
	}{
		{"single-step", func(*testing.T) Config { return singleStepConfig() }, Continue},
		{"two-step", twoStepConfig, Exit},
	}
	values := []struct {
		name  string
		email string
		parts []string
	}{
		{"two addresses", "first@example.com, second@example.com", []string{"first@example.com", "second@example.com"}},
		{"an address with a display name", "Admin <admin@example.com>", []string{"admin@example.com"}},
		{"an address in angle brackets", "<admin@example.com>", []string{"admin@example.com"}},
		{"no address", "admin", []string{"admin@"}},
	}
	for _, mode := range modes {
		for _, value := range values {
			t.Run(mode.name+", "+value.name, func(t *testing.T) {
				t.Parallel()
				db := newSeedDB(t)
				cfg := mode.config(t)
				cfg.AdminEmail = value.email
				faults := &faultDB{runDatabase: db}

				outcome, err := testRunner(faults, cfg).run(context.Background())

				require.Error(t, err)
				assert.Equal(t, Refused, outcome)
				assert.Contains(t, err.Error(), "GOIABADA_ADMIN_EMAIL cannot be the first administrator's email address: it is not a single email address")
				for _, part := range value.parts {
					assert.NotContains(t, strings.ToLower(fmt.Sprintf("%+v", err)), part)
				}
				assert.Zero(t, faults.writes, "no write was attempted")
				isEmpty, err := db.IsEmpty(context.Background())
				require.NoError(t, err)
				assert.True(t, isEmpty, "the next start sees an empty database")
				if cfg.BootstrapEnvOutFile != "" {
					assert.NoDirExists(t, filepath.Dir(cfg.BootstrapEnvOutFile),
						"refused before the bootstrap file is staged, so not even its directory exists")
				}

				cfg.AdminEmail = "admin@example.com"
				outcome, err = testRunner(db, cfg).run(context.Background())

				require.NoError(t, err, "the next start, with the variable fixed, seeds")
				assert.Equal(t, mode.outcome, outcome)
				assertSeeded(t, db, cfg)
			})
		}
	}
}

// A first start holds GOIABADA_ADMIN_EMAIL to the shared email rule in both bootstrap modes,
// refusing addresses the account forms and the setup wizard refuse (such as admin@localhost or
// malformed domain labels) before any write and before the bootstrap file is staged, naming the
// variable without quoting its value (#713 decision 5).
func TestRun_RefusesAnAdminEmailTheSharedRuleRefusesInBothModes(t *testing.T) {
	t.Parallel()
	modes := []struct {
		name    string
		config  func(t *testing.T) Config
		outcome Outcome
	}{
		{"single-step", func(*testing.T) Config { return singleStepConfig() }, Continue},
		{"two-step", twoStepConfig, Exit},
	}
	label64 := strings.Repeat("a", 64)
	values := []struct {
		name  string
		email string
		parts []string
	}{
		{"single-label domain", "admin@localhost", []string{"admin@localhost", "localhost"}},
		{"leading dot in domain", "user@.example.com", []string{"user@.example.com", ".example.com"}},
		{"leading hyphen in domain label", "user@-example.com", []string{"user@-example.com", "-example.com"}},
		{"trailing hyphen in domain label", "user@example-.com", []string{"user@example-.com", "example-.com"}},
		{"64-character domain label", "user@" + label64 + ".com", []string{label64}},
		{"space in local part", "a b@example.com", []string{"a b@example.com"}},
		{"consecutive dots in local part", "a..b@example.com", []string{"a..b@example.com"}},
		{"numeric final label", "user@host.1", []string{"user@host.1", "host.1"}},
		{"non-ASCII local part", "josé@example.com", []string{"josé@example.com", "josé"}},
	}
	for _, mode := range modes {
		for _, value := range values {
			t.Run(mode.name+", "+value.name, func(t *testing.T) {
				t.Parallel()
				db := newSeedDB(t)
				cfg := mode.config(t)
				cfg.AdminEmail = value.email
				faults := &faultDB{runDatabase: db}

				outcome, err := testRunner(faults, cfg).run(context.Background())

				require.Error(t, err)
				assert.Equal(t, Refused, outcome)
				assert.Contains(t, err.Error(), "GOIABADA_ADMIN_EMAIL cannot be the first administrator's email address")
				for _, part := range value.parts {
					assert.NotContains(t, strings.ToLower(fmt.Sprintf("%+v", err)), strings.ToLower(part))
				}
				assert.Zero(t, faults.writes, "no write was attempted")
				isEmpty, err := db.IsEmpty(context.Background())
				require.NoError(t, err)
				assert.True(t, isEmpty, "the next start sees an empty database")
				if cfg.BootstrapEnvOutFile != "" {
					assert.NoDirExists(t, filepath.Dir(cfg.BootstrapEnvOutFile),
						"refused before the bootstrap file is staged, so not even its directory exists")
				}

				cfg.AdminEmail = "admin@example.com"
				outcome, err = testRunner(db, cfg).run(context.Background())

				require.NoError(t, err, "the next start, with the variable fixed, seeds")
				assert.Equal(t, mode.outcome, outcome)
				assertSeeded(t, db, cfg)
			})
		}
	}
}

// A first start holds GOIABADA_APPNAME to the rule the general settings save applies: trimmed, at
// most 30 characters, counted in characters, and no angle brackets. One that breaks it is refused in
// both bootstrap modes before any write and before the bootstrap file is staged, naming the variable
// and why, with the database left empty for the next start, which, with the variable fixed, seeds
// it. Without it a seeded name over 32 characters made every authenticator enrolment fail with a 500
// (#646 decision 3).
func TestRun_RefusesAnAppNameTheSettingsWouldRefuseInBothModes(t *testing.T) {
	t.Parallel()
	names := []struct {
		name    string
		appName string
		reason  string
	}{
		{"31 ASCII characters", strings.Repeat("a", 31), "App name is too long. The maximum length is 30 characters."},
		{"31 accented characters, 62 bytes", strings.Repeat("é", 31), "App name is too long. The maximum length is 30 characters."},
		{"31 characters inside surrounding space", "  " + strings.Repeat("a", 31) + "\t", "App name is too long. The maximum length is 30 characters."},
		{"an angle bracket", "Acme <Corp>", "The app name cannot contain the characters < or >."},
	}
	modes := []struct {
		name    string
		config  func(t *testing.T) Config
		outcome Outcome
	}{
		{"single-step", func(*testing.T) Config { return singleStepConfig() }, Continue},
		{"two-step", twoStepConfig, Exit},
	}
	for _, mode := range modes {
		for _, n := range names {
			t.Run(mode.name+", "+n.name, func(t *testing.T) {
				t.Parallel()
				db := newSeedDB(t)
				cfg := mode.config(t)
				cfg.AppName = n.appName
				before := db.counts(t)
				faults := &faultDB{runDatabase: db}

				outcome, err := testRunner(faults, cfg).run(context.Background())

				require.Error(t, err)
				assert.Equal(t, Refused, outcome)
				assert.Contains(t, err.Error(), "GOIABADA_APPNAME")
				assert.Contains(t, err.Error(), n.reason)
				assert.Zero(t, faults.writes, "no write was attempted")
				isEmpty, err := db.IsEmpty(context.Background())
				require.NoError(t, err)
				assert.True(t, isEmpty, "the next start sees an empty database")
				assert.Equal(t, before, db.counts(t))
				if cfg.BootstrapEnvOutFile != "" {
					assert.NoDirExists(t, filepath.Dir(cfg.BootstrapEnvOutFile),
						"refused before the bootstrap file is staged, so not even its directory exists")
				}

				cfg.AppName = "Goiabada"
				outcome, err = testRunner(db, cfg).run(context.Background())

				require.NoError(t, err, "the next start, with the variable fixed, seeds")
				assert.Equal(t, mode.outcome, outcome)
				assertSeeded(t, db, cfg)
			})
		}
	}
}

// What the first start seeds for a GOIABADA_APPNAME the rule accepts: the name trimmed, up to 30
// characters counted in characters, and Goiabada for one that is empty once trimmed, as for an
// empty one (#646 decision 3).
func TestRun_SeedsTheAppNameTrimmed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		appName string
		stored  string
	}{
		{"30 ASCII characters", strings.Repeat("a", 30), strings.Repeat("a", 30)},
		{"30 accented characters, 60 bytes", strings.Repeat("é", 30), strings.Repeat("é", 30)},
		{"30 characters inside surrounding space", "  " + strings.Repeat("a", 30) + "\t", strings.Repeat("a", 30)},
		{"surrounding space", "  Acme Ltd & Co ", "Acme Ltd & Co"},
		{"spaces alone", "   ", "Goiabada"},
		{"empty", "", "Goiabada"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := singleStepConfig()
			cfg.AppName = c.appName

			outcome, err := testRunner(db, cfg).run(context.Background())

			require.NoError(t, err)
			assert.Equal(t, Continue, outcome)
			settings, err := db.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			require.NotNil(t, settings)
			assert.Equal(t, c.stored, settings.AppName)
		})
	}
}

var errInjected = errors.New("injected failure")

// faultDB wraps the real database and fails one of the seed's writes, counted across the fourteen
// creates, either before the write reaches the engine or after the engine has executed it, or
// lets every write through and fails the commit. onWrite, when set, runs as each write begins,
// inside the transaction.
type faultDB struct {
	runDatabase
	failAt     int
	afterWrite bool
	failCommit bool
	// failWith is the error the failing write answers, errInjected when nil.
	failWith error
	onWrite  func()
	writes   int
}

func (f *faultDB) write(create func() error) error {
	f.writes++
	if f.onWrite != nil {
		f.onWrite()
	}
	injected := errInjected
	if f.failWith != nil {
		injected = f.failWith
	}
	if f.writes == f.failAt && !f.afterWrite {
		return injected
	}
	if err := create(); err != nil {
		return err
	}
	if f.writes == f.failAt {
		return injected
	}
	return nil
}

// RunInTransaction fails the commit, when asked, by cancelling the transaction's context once the
// body has returned: database/sql rolls the transaction back and the commit reports it, which is
// the one way to make an engine refuse a commit whose every statement succeeded.
func (f *faultDB) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if !f.failCommit {
		return f.runDatabase.RunInTransaction(ctx, fn)
	}
	txCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	return f.runDatabase.RunInTransaction(txCtx, func(tx *sql.Tx) error {
		err := fn(tx)
		cancel()
		return err
	})
}

func (f *faultDB) CreateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error {
	return f.write(func() error { return f.runDatabase.CreateClient(ctx, tx, client) })
}

func (f *faultDB) CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error {
	return f.write(func() error { return f.runDatabase.CreateRedirectURI(ctx, tx, redirectURI) })
}

func (f *faultDB) CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error {
	return f.write(func() error { return f.runDatabase.CreatePostLogoutRedirectURI(ctx, tx, postLogoutRedirectURI) })
}

func (f *faultDB) CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error {
	return f.write(func() error { return f.runDatabase.CreateAccountReturnURI(ctx, tx, accountReturnURI) })
}

func (f *faultDB) CreateUser(ctx context.Context, tx *sql.Tx, user *record.User) error {
	return f.write(func() error { return f.runDatabase.CreateUser(ctx, tx, user) })
}

func (f *faultDB) CreateResource(ctx context.Context, tx *sql.Tx, resource *record.Resource) error {
	return f.write(func() error { return f.runDatabase.CreateResource(ctx, tx, resource) })
}

func (f *faultDB) CreatePermission(ctx context.Context, tx *sql.Tx, permission *record.Permission) error {
	return f.write(func() error { return f.runDatabase.CreatePermission(ctx, tx, permission) })
}

func (f *faultDB) CreateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error {
	return f.write(func() error { return f.runDatabase.CreateClientPermission(ctx, tx, clientPermission) })
}

func (f *faultDB) CreateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error {
	return f.write(func() error { return f.runDatabase.CreateUserPermission(ctx, tx, userPermission) })
}

func (f *faultDB) CreateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error {
	return f.write(func() error { return f.runDatabase.CreateRole(ctx, tx, role) })
}

func (f *faultDB) CreateRolePermission(ctx context.Context, tx *sql.Tx, rolePermission *record.RolePermission) error {
	return f.write(func() error { return f.runDatabase.CreateRolePermission(ctx, tx, rolePermission) })
}

func (f *faultDB) CreateUserRole(ctx context.Context, tx *sql.Tx, userRole *record.UserRole) error {
	return f.write(func() error { return f.runDatabase.CreateUserRole(ctx, tx, userRole) })
}

func (f *faultDB) CreateKeyPair(ctx context.Context, tx *sql.Tx, keyPair *record.KeyPair) error {
	return f.write(func() error { return f.runDatabase.CreateKeyPair(ctx, tx, keyPair) })
}

func (f *faultDB) CreateBrand(ctx context.Context, tx *sql.Tx, brand *record.Brand) error {
	return f.write(func() error { return f.runDatabase.CreateBrand(ctx, tx, brand) })
}

func (f *faultDB) CreateInitialSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error {
	return f.write(func() error { return f.runDatabase.CreateInitialSettings(ctx, tx, settings) })
}

// Every write goes through the port's fifteen creates, and there are forty-one of them: the count the
// failure table below is written against.
func TestRun_MakesFortyWrites(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	faults := &faultDB{runDatabase: db}

	_, err := testRunner(faults, singleStepConfig()).run(context.Background())

	require.NoError(t, err)
	assert.Equal(t, seedWrites, faults.writes)
}

// A failure at any write, before or after the engine executed it, or at the commit, leaves the
// database as it was and no bootstrap file, staged or published; and the next start, with the
// fault gone, seeds cleanly. Before #424 the first write was committed on its own and the next
// start failed on it forever.
func TestRun_AFailureAnywhereLeavesNothingAndTheNextStartSeeds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		fault faultDB
	}{
		{"first write, before it runs", faultDB{failAt: 1}},
		{"first write, after it ran", faultDB{failAt: 1, afterWrite: true}},
		{"a middle write, before it runs", faultDB{failAt: 10}},
		{"a middle write, after it ran", faultDB{failAt: 10, afterWrite: true}},
		{"the settings row, before it runs", faultDB{failAt: seedWrites}},
		{"the settings row, after it ran", faultDB{failAt: seedWrites, afterWrite: true}},
		{"the commit", faultDB{failCommit: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := twoStepConfig(t)
			before := db.counts(t)
			faults := tc.fault
			faults.runDatabase = db

			outcome, err := testRunner(&faults, cfg).run(context.Background())

			require.Error(t, err)
			assert.Equal(t, Refused, outcome)
			if tc.fault.failCommit {
				assert.Equal(t, seedWrites, faults.writes, "every write ran before the commit failed")
			} else {
				require.ErrorIs(t, err, errInjected)
			}

			isEmpty, err := db.IsEmpty(context.Background())
			require.NoError(t, err)
			assert.True(t, isEmpty, "the next start sees an empty database")
			assert.Equal(t, before, db.counts(t), "and nothing the failed seed wrote survived it")
			entries, err := os.ReadDir(filepath.Dir(cfg.BootstrapEnvOutFile))
			require.NoError(t, err)
			assert.Empty(t, entries, "the staged file is removed, and none was published")

			outcome, err = testRunner(db, cfg).run(context.Background())

			require.NoError(t, err, "the next start seeds")
			assert.Equal(t, Exit, outcome)
			assertSeeded(t, db, cfg)
			assert.FileExists(t, cfg.BootstrapEnvOutFile)
		})
	}
}

// The file appears under its name only after the commit: inside the transaction, at every write,
// the target does not exist and the one file beside it is the staged copy, already owner-only.
func TestRun_BootstrapFileIsPublishedOnlyAfterTheCommit(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	cfg := twoStepConfig(t)
	dir := filepath.Dir(cfg.BootstrapEnvOutFile)
	checked := 0
	faults := &faultDB{runDatabase: db, onWrite: func() {
		checked++
		assert.NoFileExists(t, cfg.BootstrapEnvOutFile, "not published while the transaction is open")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "the staged file, and only it")
		assert.True(t, strings.HasPrefix(entries[0].Name(), ".bootstrap.env."), entries[0].Name())
		info, err := entries[0].Info()
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}}

	outcome, err := testRunner(faults, cfg).run(context.Background())

	require.NoError(t, err)
	assert.Equal(t, Exit, outcome)
	assert.Equal(t, seedWrites, checked)
	assert.FileExists(t, cfg.BootstrapEnvOutFile)
}

// A directory that cannot be created is refused before any row is written, so fixing the volume
// and restarting seeds cleanly (#424 decision 4).
func TestRun_UncreatableBootstrapDirectory_RefusedBeforeAnyWrite(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	cfg := twoStepConfig(t)
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	cfg.BootstrapEnvOutFile = filepath.Join(blocker, "bootstrap", "bootstrap.env")
	faults := &faultDB{runDatabase: db}

	outcome, err := testRunner(faults, cfg).run(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to create the bootstrap file's directory")
	assert.Equal(t, Refused, outcome)
	assert.Zero(t, faults.writes, "no write was attempted")
	isEmpty, err := db.IsEmpty(context.Background())
	require.NoError(t, err)
	assert.True(t, isEmpty)
}

// A rename that fails after the commit keeps the staged file, because it is the only copy of the
// credentials the committed rows were written with, and the error names it so the operator can
// move it by hand (#424 decision 4).
func TestRun_RenameFailsAfterTheCommit_KeepsAndNamesTheStagedFile(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	cfg := twoStepConfig(t)
	r := testRunner(db, cfg)
	r.rename = func(string, string) error { return errInjected }

	outcome, err := r.run(context.Background())

	require.Error(t, err)
	require.ErrorIs(t, err, errInjected)
	assert.Equal(t, Refused, outcome)
	assert.NoFileExists(t, cfg.BootstrapEnvOutFile)

	entries, readErr := os.ReadDir(filepath.Dir(cfg.BootstrapEnvOutFile))
	require.NoError(t, readErr)
	require.Len(t, entries, 1, "the staged file survives")
	staged := filepath.Join(filepath.Dir(cfg.BootstrapEnvOutFile), entries[0].Name())
	assert.Contains(t, err.Error(), staged, "the error names the file holding the credentials")
	assert.Contains(t, err.Error(), cfg.BootstrapEnvOutFile, "and where it belongs")
	info, statErr := os.Stat(staged)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	secret := assertSeeded(t, db, cfg)
	content, readErr := os.ReadFile(staged)
	require.NoError(t, readErr)
	assert.Equal(t, secret, envFileValue(t, string(content), "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET"),
		"its secret is the one the committed client carries")
	for _, name := range bootstrapCredentialVars[1:] {
		assert.NotEmpty(t, envFileValue(t, string(content), name))
	}
}

// One record for the whole seed, after the commit, where there was one per row; the default
// warnings and the client secret's source stay.
func TestRun_WritesOneSeededRecord(t *testing.T) {
	db := newSeedDB(t)
	cfg := singleStepConfig()
	cfg.AppName = ""
	logs := logtest.CaptureSlog(t)

	_, err := testRunner(db, cfg).run(context.Background())
	require.NoError(t, err)

	var seeded []logtest.CapturedRecord
	for _, logRecord := range logs.Records() {
		assert.False(t, strings.HasSuffix(logRecord.Message, " created"), "no per-row record: %s", logRecord.Message)
		if logRecord.Message == "database seeded" {
			seeded = append(seeded, logRecord)
		}
	}
	require.Len(t, seeded, 1)

	keys, err := db.GetAllSigningKeys(context.Background(), nil)
	require.NoError(t, err)
	byState := map[string]string{}
	for _, key := range keys {
		byState[key.State] = key.KeyIdentifier
	}
	// The whole attribute set, so an address added back under any key fails (#779 decision 3).
	assert.Equal(t, map[string]any{
		"client_identifier":      builtin.AdminConsoleClientIdentifier,
		"current_key_identifier": byState[record.KeyStateCurrent.String()],
		"next_key_identifier":    byState[record.KeyStateNext.String()],
	}, seeded[0].Attrs)
	for _, logRecord := range logs.Records() {
		assert.NotContains(t, strings.ToLower(logRecord.Message), "admin@example.com",
			"no record names the first administrator's address: %s", logRecord.Message)
		for key, value := range logRecord.Attrs {
			assert.NotContains(t, strings.ToLower(fmt.Sprint(value)), "admin@example.com",
				"%s carries the address under %s", logRecord.Message, key)
		}
	}

	messages := recordMessages(logs)
	assert.Contains(t, messages, "app name is not set, defaulting it")
	assert.Contains(t, messages, "using pre-generated OAuth client secret from environment")
}

// An unset GOIABADA_ADMIN_EMAIL is named in the warning's message, the operator's own
// configuration, with no attribute holding it (#779 decision 3).
func TestRun_DefaultAdminEmailWarningCarriesNoAttribute(t *testing.T) {
	db := newSeedDB(t)
	cfg := singleStepConfig()
	cfg.AdminEmail = ""
	logs := logtest.CaptureSlog(t)

	_, err := testRunner(db, cfg).run(context.Background())
	require.NoError(t, err)

	var warnings []logtest.CapturedRecord
	for _, logRecord := range logs.Records() {
		if strings.HasPrefix(logRecord.Message, "admin email is not set") {
			warnings = append(warnings, logRecord)
		}
	}
	require.Len(t, warnings, 1)
	assert.Equal(t, slog.LevelWarn, warnings[0].Level)
	assert.Equal(t, "admin email is not set, defaulting it to admin@example.com", warnings[0].Message)
	assert.Empty(t, warnings[0].Attrs)

	for _, logRecord := range logs.Records() {
		if logRecord.Message == "database seeded" {
			for key, value := range logRecord.Attrs {
				assert.NotContains(t, strings.ToLower(fmt.Sprint(value)), "admin@example.com",
					"database seeded carries the default address under %s", key)
			}
		}
	}
}

// TestRun_AStopDuringTheSeedLetsItFinish and the case after it are #390 decision 9 for the seed: a
// shutdown signal arriving while the seed writes lets it commit, since it is one transaction and
// stopping it would only leave the next start to seed again, and one arriving before it begins
// keeps it from beginning.
func TestRun_AStopDuringTheSeedLetsItFinish(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	cfg := singleStepConfig()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	faults := &faultDB{runDatabase: db, onWrite: stop}

	outcome, err := testRunner(faults, cfg).run(ctx)

	require.NoError(t, err, "the seed under way when the stop arrived committed")
	assert.Equal(t, Continue, outcome)
	assert.Equal(t, seedWrites, faults.writes)
	assertSeeded(t, db, cfg)
}

func TestRun_AStopBeforeTheSeedLeavesTheDatabaseEmpty(t *testing.T) {
	t.Parallel()
	db := newSeedDB(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	stopping := &stopAfterTheEmptinessCheck{runDatabase: db, stop: stop}
	faults := &faultDB{runDatabase: stopping}

	outcome, err := testRunner(faults, singleStepConfig()).run(ctx)

	require.ErrorIs(t, err, context.Canceled, "the start was asked to stop, and answers in a way main can match")
	assert.Equal(t, Refused, outcome)
	assert.Zero(t, faults.writes, "the seed did not begin")
	isEmpty, err := db.IsEmpty(context.Background())
	require.NoError(t, err)
	assert.True(t, isEmpty, "the next start seeds")
}

// stopAfterTheEmptinessCheck answers the emptiness check and then stops the start, which is the
// last moment before the seed begins.
type stopAfterTheEmptinessCheck struct {
	runDatabase
	stop func()
}

func (s *stopAfterTheEmptinessCheck) IsEmpty(ctx context.Context) (bool, error) {
	isEmpty, err := s.runDatabase.IsEmpty(ctx)
	s.stop()
	return isEmpty, err
}

// TestRun_ASeedThatLosesTheRaceCarriesOn is several replicas starting at once on an empty database
// (#542 decision 2): this start and another both find it empty, the other's seed commits first, and
// this one's first insert loses on the admin console client's unique key. Its transaction rolls back
// whole, the database reads as seeded, and it carries on as a start a moment later would, where it
// used to exit 1 on the duplicate key and be restarted to find the database seeded.
func TestRun_ASeedThatLosesTheRaceCarriesOn(t *testing.T) {
	for name, loserConfig := range map[string]func(t *testing.T) Config{
		"single-step": func(*testing.T) Config { return singleStepConfig() },
		"two-step":    twoStepConfig,
	} {
		t.Run(name, func(t *testing.T) {
			db := newSeedDB(t)
			winner := singleStepConfig()
			racing := &seedAfterTheEmptinessCheck{runDatabase: db, other: func() {
				outcome, err := testRunner(db, winner).run(context.Background())
				require.NoError(t, err, "the other instance seeds")
				require.Equal(t, Continue, outcome)
			}}
			faults := &faultDB{runDatabase: racing}
			cfg := loserConfig(t)
			logs := logtest.CaptureSlog(t)

			outcome, err := testRunner(faults, cfg).run(context.Background())

			require.NoError(t, err, "a seed lost to another instance is not a failed start")
			assert.Equal(t, Continue, outcome, "it carries on with the database the other instance seeded")
			assert.Equal(t, 1, faults.writes, "it lost at its first write")
			assertSeeded(t, db, winner)
			assert.Contains(t, recordMessages(logs),
				"another instance seeded the database while this one was seeding it, proceeding with normal startup")
			if cfg.BootstrapEnvOutFile != "" {
				entries, err := os.ReadDir(filepath.Dir(cfg.BootstrapEnvOutFile))
				require.NoError(t, err)
				assert.Empty(t, entries, "the loser publishes no file and leaves no staged one")
			}
		})
	}
}

// A unique violation is a lost race only when the database now reads as seeded. On one that still
// reads as empty it is a fault, refused with the seed's own error, as is a re-check that fails.
func TestRun_AUniqueViolationOnADatabaseStillEmptyIsRefused(t *testing.T) {
	t.Parallel()
	t.Run("database still empty", func(t *testing.T) {
		t.Parallel()
		db := newSeedDB(t)
		faults := &faultDB{runDatabase: db, failAt: 1,
			failWith: errs.Wrap(data.ErrUniqueViolation, "a unique key nobody else holds")}

		outcome, err := testRunner(faults, singleStepConfig()).run(context.Background())

		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Contains(t, err.Error(), "unable to seed the database")
		assert.Equal(t, Refused, outcome)
		isEmpty, err := db.IsEmpty(context.Background())
		require.NoError(t, err)
		assert.True(t, isEmpty)
	})

	t.Run("re-check fails", func(t *testing.T) {
		t.Parallel()
		db := newSeedDB(t)
		recheckFails := &failSecondIsEmpty{runDatabase: db, err: errs.New("connection lost during re-check")}
		faults := &faultDB{runDatabase: recheckFails, failAt: 1,
			failWith: errs.Wrap(data.ErrUniqueViolation, "duplicate key")}

		outcome, err := testRunner(faults, singleStepConfig()).run(context.Background())

		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Contains(t, err.Error(), "unable to seed the database")
		assert.Equal(t, Refused, outcome)
		assert.Equal(t, 2, recheckFails.calls, "initial emptiness check plus post-violation re-check")
	})
}

// failSecondIsEmpty succeeds on the first IsEmpty call and fails the re-check with err (returning
// isEmpty=false beside the error so a bug that ignores err treats the database as seeded).
type failSecondIsEmpty struct {
	runDatabase
	err   error
	calls int
}

func (f *failSecondIsEmpty) IsEmpty(ctx context.Context) (bool, error) {
	f.calls++
	if f.calls == 2 {
		return false, f.err
	}
	return f.runDatabase.IsEmpty(ctx)
}

// seedAfterTheEmptinessCheck answers the first emptiness check and then has another instance seed
// the database, which is the moment two starts racing on an empty database both pass: the other
// commits while this one is about to begin its own seed.
type seedAfterTheEmptinessCheck struct {
	runDatabase
	other   func()
	checked bool
}

func (s *seedAfterTheEmptinessCheck) IsEmpty(ctx context.Context) (bool, error) {
	isEmpty, err := s.runDatabase.IsEmpty(ctx)
	if !s.checked {
		s.checked = true
		s.other()
	}
	return isEmpty, err
}

func TestRun_UsernameSeedHasNoSyntheticMailbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := newSeedDB(t)
	cfg := singleStepConfig()
	cfg.AdminEmail = ""
	cfg.AdminUsername = "Ana23"
	cfg.SignInIdentifier = "username"
	cfg.EmailCollection = "none"
	_, err := testRunner(db, cfg).run(ctx)
	require.NoError(t, err)
	user, err := db.GetUserByUsername(ctx, nil, "ana23")
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.Empty(t, user.Email)
	assert.False(t, user.EmailVerified)
	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	assert.Equal(t, "username", settings.SignInIdentifier)
	assert.Equal(t, "none", settings.EmailCollection)
	assert.False(t, settings.SelfRegistrationRequiresEmailVerification)
}

func TestRun_RefusesInvalidIdentityPolicyOrAdminIdentifier(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name             string
		signInIdentifier string
		emailCollection  string
		adminEmail       string
		adminUsername    string
		wantErr          string
	}{
		{
			name:             "incompatible email mode with none email collection",
			signInIdentifier: "email",
			emailCollection:  "none",
			adminEmail:       "admin@example.com",
			wantErr:          "incompatible GOIABADA_SIGN_IN_IDENTIFIER and GOIABADA_EMAIL_COLLECTION",
		},
		{
			name:             "incompatible email mode with optional email collection",
			signInIdentifier: "email",
			emailCollection:  "optional",
			adminEmail:       "admin@example.com",
			wantErr:          "incompatible GOIABADA_SIGN_IN_IDENTIFIER and GOIABADA_EMAIL_COLLECTION",
		},
		{
			name:             "incompatible mixed mode with none email collection",
			signInIdentifier: "email_or_username",
			emailCollection:  "none",
			adminUsername:    "admin1",
			wantErr:          "incompatible GOIABADA_SIGN_IN_IDENTIFIER and GOIABADA_EMAIL_COLLECTION",
		},
		{
			name:             "incompatible mixed mode with required email collection",
			signInIdentifier: "email_or_username",
			emailCollection:  "required",
			adminEmail:       "admin@example.com",
			wantErr:          "incompatible GOIABADA_SIGN_IN_IDENTIFIER and GOIABADA_EMAIL_COLLECTION",
		},
		{
			name:             "unknown sign-in identifier mode",
			signInIdentifier: "phone",
			emailCollection:  "required",
			adminEmail:       "admin@example.com",
			wantErr:          "incompatible GOIABADA_SIGN_IN_IDENTIFIER and GOIABADA_EMAIL_COLLECTION",
		},
		{
			name:             "admin username starting with a digit",
			signInIdentifier: "username",
			emailCollection:  "none",
			adminUsername:    "1admin",
			wantErr:          "invalid GOIABADA_ADMIN_USERNAME",
		},
		{
			name:             "admin username shorter than two characters",
			signInIdentifier: "username",
			emailCollection:  "none",
			adminUsername:    "a",
			wantErr:          "invalid GOIABADA_ADMIN_USERNAME",
		},
		{
			name:             "admin username with disallowed hyphen",
			signInIdentifier: "username",
			emailCollection:  "none",
			adminUsername:    "admin-user",
			wantErr:          "invalid GOIABADA_ADMIN_USERNAME",
		},
		{
			name:             "admin username longer than 24 characters",
			signInIdentifier: "username",
			emailCollection:  "none",
			adminUsername:    strings.Repeat("a", 25),
			wantErr:          "invalid GOIABADA_ADMIN_USERNAME",
		},
		{
			name:             "admin email supplied when email collection is none",
			signInIdentifier: "username",
			emailCollection:  "none",
			adminEmail:       "admin@example.com",
			adminUsername:    "admin1",
			wantErr:          "GOIABADA_ADMIN_USERNAME and GOIABADA_ADMIN_EMAIL do not meet the initial sign-in and email requirements",
		},
		{
			name:             "username mode without admin username",
			signInIdentifier: "username",
			emailCollection:  "none",
			wantErr:          "GOIABADA_ADMIN_USERNAME and GOIABADA_ADMIN_EMAIL do not meet the initial sign-in and email requirements",
		},
		{
			name:             "username mode with required email collection missing admin email",
			signInIdentifier: "username",
			emailCollection:  "required",
			adminUsername:    "admin1",
			wantErr:          "GOIABADA_ADMIN_USERNAME and GOIABADA_ADMIN_EMAIL do not meet the initial sign-in and email requirements",
		},
		{
			name:             "mixed mode with neither admin email nor admin username",
			signInIdentifier: "email_or_username",
			emailCollection:  "optional",
			wantErr:          "GOIABADA_ADMIN_USERNAME and GOIABADA_ADMIN_EMAIL do not meet the initial sign-in and email requirements",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := newSeedDB(t)
			cfg := singleStepConfig()
			cfg.SignInIdentifier = tc.signInIdentifier
			cfg.EmailCollection = tc.emailCollection
			cfg.AdminEmail = tc.adminEmail
			cfg.AdminUsername = tc.adminUsername
			faults := &faultDB{runDatabase: db}

			outcome, err := testRunner(faults, cfg).run(context.Background())

			require.Error(t, err)
			assert.Equal(t, Refused, outcome)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Zero(t, faults.writes, "no write was attempted")
			isEmpty, err := db.IsEmpty(context.Background())
			require.NoError(t, err)
			assert.True(t, isEmpty, "the next start sees an empty database")
		})
	}
}
