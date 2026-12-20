package datatests

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/bootstrap"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedConfig is a single-step first run: the seed stores the given client secret and startup
// continues, so no bootstrap file is involved.
func seedConfig(adminEmail string) bootstrap.Config {
	return bootstrap.Config{
		AdminEmail:          adminEmail,
		AdminPassword:       "SeedTest_p4ssword!",
		AppName:             "Goiabada",
		AuthServerBaseURL:   "https://localhost:8080",
		AdminConsoleBaseURL: "https://localhost:8081",
		OAuthClientSecret:   "seed-test-client-secret-abcdefghijklmnopqrstuvwxyz0123456789",
	}
}

func migratedIsolatedDB(t *testing.T) *isolatedDB {
	t.Helper()
	h := newIsolatedDB(t)
	if err := h.Migrator.Up(context.Background()); err != nil && !migrator.IsNoChange(err) {
		require.NoError(t, err, "migrate to head before seeding")
	}
	return h
}

// authServerPermissionDescriptions is the full set of eighteen built-in permissions on the
// authserver resource and their seeded descriptions: the boundary descriptions from #402
// (migration 000058), the eleven narrower administrative permissions from #1126, the updated
// manage-settings wording from #1122 (migration 000109), the updated read-users wording from
// #1170 (migration 000112), and the updated support-users wording from #1272 (migration 000121).
// Both the seed test and the #1126 migration-to-head tests read this table so fresh installations
// and upgrades cannot drift; boundaryDescriptions000058 stays as the historical record of what
// 000058 wrote.
var authServerPermissionDescriptions = map[string]string{
	"manage-account":         "View and update user account data for the current user",
	"manage":                 "Full administration, including administrators and administrative permissions",
	"admin-read":             "Read-only access to all admin API endpoints",
	"manage-users":           "Manage users and groups that are not administrators, and their non-administrative permissions",
	"manage-clients":         "Manage OAuth2 clients that are not administrators",
	"manage-settings":        "Manage system settings and signing keys, except email, audit logging and new-user defaults",
	"browser-sessions":       "Read and write admin console browser sessions",
	"read-users":             "Read users, groups, memberships, attributes, sessions, remembered browsers and consents",
	"read-clients":           "Read clients, without their secrets",
	"read-settings":          "Read settings, brands, legal documents, resources and permissions, and signing keys' public parts",
	"read-audit-log":         "Read the audit log",
	"support-users":          "Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers",
	"grant-permissions":      "Give and take away non-administrative permissions and roles of users and groups, and users in groups",
	"manage-branding":        "Manage brands, their themes and assets, except the fields only authserver:manage changes",
	"manage-legal-documents": "Manage legal documents",
	"manage-resources":       "Manage resources and their permissions, except what is protected on the authserver resource",
	"manage-keys":            "Rotate and delete signing keys",
	"manage-roles":           "Create, change and delete non-administrative roles: a wide right, reaching every holder, clients too",
}

// expectedStandardRole is one of the five standard administrator roles written by both the seed
// and migration 000106 (#1126 decision 7). Both tests read standardAdministratorRoles so the two
// cannot drift.
type expectedStandardRole struct {
	description string
	permission  string
}

var standardAdministratorRoles = map[string]expectedStandardRole{
	"authserver-administrator": {
		description: "Holds authserver:manage",
		permission:  "manage",
	},
	"authserver-read-only-administrator": {
		description: "Holds authserver:admin-read",
		permission:  "admin-read",
	},
	"authserver-user-administrator": {
		description: "Holds authserver:manage-users",
		permission:  "manage-users",
	},
	"authserver-client-administrator": {
		description: "Holds authserver:manage-clients",
		permission:  "manage-clients",
	},
	"authserver-settings-administrator": {
		description: "Holds authserver:manage-settings",
		permission:  "manage-settings",
	},
}

// TestSeed_FreshInstallation holds a freshly seeded deployment's read-only invariants on every
// engine over one isolated database:
//   - GOIABADA_ADMIN_EMAIL is stored lowercased (#221), asserted on the stored column as well as
//     the lookup so case-folding collations cannot hide a verbatim write;
//   - the authserver resource carries exactly the 18 built-in permissions (#449, #1126);
//   - each built-in permission carries its expected description (fitting the API's 100-character
//     limit);
//   - the five standard administrator roles exist with both token switches off, visible to all
//     clients, their descriptions and one wide permission each (#1126 decision 7, #1119 decision 10);
//   - the first administrator holds manage-account directly, authserver-administrator through a
//     role, and no direct manage (#1126 decision 8);
//   - a default brand named Default (auto, Blueberry, pre-kit defaults) is written and linked from
//     settings row 1 (#810 decision 1, #813);
//   - settings.ui_theme is empty (automatic) and stays empty after a subsequent Up() (#617).
//
// Takes ~2-5 s because migratedIsolatedDB creates and migrates a fresh isolated database and
// bootstrap.Run generates two 4096-bit RSA signing keys and hashes the admin password.
func TestSeed_FreshInstallation(t *testing.T) {
	t.Parallel()

	h := migratedIsolatedDB(t)
	ctx := context.Background()

	const givenEmail = "Admin@Example.com"
	const wantEmail = "admin@example.com"

	outcome, err := bootstrap.Run(ctx, h.DB, dataCipher, seedConfig(givenEmail))
	require.NoError(t, err, "seed a fresh deployment with a mixed-case admin address")
	require.Equal(t, bootstrap.Continue, outcome)

	t.Run("lowercases admin email", func(t *testing.T) {
		user, err := h.DB.GetUserByEmail(ctx, nil, wantEmail)
		require.NoError(t, err, "look the admin up the way both credential paths do")
		require.NotNilf(t, user,
			"the seeded admin must be reachable by the lowercased address: that is the only spelling the password form and the ROPC grant ever ask for")

		assert.Equalf(t, wantEmail, user.Email,
			"the seeder must store %q lowercased. Storing %q verbatim is what locks the admin out on the two engines that compare exactly, and it is invisible on the two that fold",
			givenEmail, givenEmail)
	})

	t.Run("admin-console-client URIs are seeded", func(t *testing.T) {
		consoleClient, err := h.DB.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
		require.NoError(t, err)
		require.NotNil(t, consoleClient)

		cfg := seedConfig(givenEmail)
		require.NoError(t, h.DB.ClientLoadRedirectURIs(ctx, nil, consoleClient))
		require.NoError(t, h.DB.ClientLoadPostLogoutRedirectURIs(ctx, nil, consoleClient))
		require.NoError(t, h.DB.ClientLoadAccountReturnURIs(ctx, nil, consoleClient))

		require.Lenf(t, consoleClient.RedirectURIs, 1, "expected one redirect URI on %s", dbType())
		assert.Equal(t, cfg.AdminConsoleBaseURL+"/auth/callback", consoleClient.RedirectURIs[0].URI)
		require.Lenf(t, consoleClient.PostLogoutRedirectURIs, 1, "expected one sign-out redirect URI on %s", dbType())
		assert.Equal(t, cfg.AdminConsoleBaseURL, consoleClient.PostLogoutRedirectURIs[0].URI)
		require.Lenf(t, consoleClient.AccountReturnURIs, 1, "expected one account return URI on %s", dbType())
		assert.Equal(t, cfg.AdminConsoleBaseURL, consoleClient.AccountReturnURIs[0].URI)
	})

	t.Run("authserver permissions are the built-ins", func(t *testing.T) {
		resource, err := h.DB.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
		require.NoError(t, err)
		require.NotNil(t, resource)
		permissions, err := h.DB.GetPermissionsByResourceID(ctx, nil, resource.ID)
		require.NoError(t, err)
		identifiers := make([]string, 0, len(permissions))
		for _, p := range permissions {
			identifiers = append(identifiers, p.PermissionIdentifier)
		}
		assert.ElementsMatchf(t, builtin.AuthServerPermissionIdentifiers(), identifiers,
			"the seed must write the built-in permissions and no other on %s", dbType())
		assert.Len(t, identifiers, 18)
	})

	t.Run("administrative descriptions state the boundary", func(t *testing.T) {
		resource, err := h.DB.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
		require.NoError(t, err)
		require.NotNil(t, resource)
		permissions, err := h.DB.GetPermissionsByResourceID(ctx, nil, resource.ID)
		require.NoError(t, err)
		descriptions := map[string]string{}
		for _, p := range permissions {
			descriptions[p.PermissionIdentifier] = p.Description
		}
		assert.Equalf(t, authServerPermissionDescriptions, descriptions,
			"the seed must write the built-in permissions with the expected descriptions on %s", dbType())
		for identifier, description := range descriptions {
			assert.LessOrEqualf(t, len(description), 100,
				"%s's description must fit the API's 100-character limit, so the console can save it back unchanged", identifier)
		}
	})

	t.Run("standard administrator roles", func(t *testing.T) {
		resource, err := h.DB.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
		require.NoError(t, err)
		require.NotNil(t, resource)
		permissions, err := h.DB.GetPermissionsByResourceID(ctx, nil, resource.ID)
		require.NoError(t, err)
		permByID := make(map[int64]record.Permission, len(permissions))
		for _, p := range permissions {
			permByID[p.ID] = p
		}

		roles, err := h.DB.GetAllRoles(ctx, nil)
		require.NoError(t, err)
		require.Lenf(t, roles, len(standardAdministratorRoles),
			"the seed must write the five standard administrator roles on %s", dbType())

		seen := make(map[string]bool, len(roles))
		for _, role := range roles {
			expected, ok := standardAdministratorRoles[role.RoleIdentifier]
			require.Truef(t, ok, "unexpected seeded role %q on %s", role.RoleIdentifier, dbType())
			seen[role.RoleIdentifier] = true
			assert.Equalf(t, expected.description, role.Description, "description of %s on %s", role.RoleIdentifier, dbType())
			assert.LessOrEqualf(t, len(role.Description), 100, "%s description fits the API limit", role.RoleIdentifier)
			assert.Falsef(t, role.IncludeInIDToken, "%s must not be included in ID tokens on %s", role.RoleIdentifier, dbType())
			assert.Falsef(t, role.IncludeInAccessToken, "%s must not be included in access tokens on %s", role.RoleIdentifier, dbType())
			assert.Truef(t, role.VisibleToAllClients, "%s must start visible to all clients on %s", role.RoleIdentifier, dbType())
			visLinks, visErr := h.DB.GetRoleVisibleClientsByRoleID(ctx, nil, role.ID)
			require.NoError(t, visErr)
			assert.Emptyf(t, visLinks, "%s must have no selected visible clients on %s", role.RoleIdentifier, dbType())

			rolePerms, rpErr := h.DB.GetRolePermissionsByRoleID(ctx, nil, role.ID)
			require.NoError(t, rpErr)
			require.Lenf(t, rolePerms, 1, "%s must hold exactly one permission on %s", role.RoleIdentifier, dbType())
			perm, found := permByID[rolePerms[0].PermissionID]
			require.Truef(t, found, "%s permission must belong to authserver on %s", role.RoleIdentifier, dbType())
			assert.Equalf(t, expected.permission, perm.PermissionIdentifier, "permission of %s on %s", role.RoleIdentifier, dbType())
		}
		assert.Len(t, seen, len(standardAdministratorRoles))
	})

	t.Run("first administrator holds authserver-administrator and no direct manage", func(t *testing.T) {
		user, err := h.DB.GetUserByEmail(ctx, nil, wantEmail)
		require.NoError(t, err)
		require.NotNil(t, user)

		userPerms, err := h.DB.GetUserPermissionsByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		directIdentifiers := make([]string, 0, len(userPerms))
		for _, up := range userPerms {
			perm, permErr := h.DB.GetPermissionByID(ctx, nil, up.PermissionID)
			require.NoError(t, permErr)
			require.NotNil(t, perm)
			directIdentifiers = append(directIdentifiers, perm.PermissionIdentifier)
		}
		assert.Equalf(t, []string{"manage-account"}, directIdentifiers,
			"the first administrator must hold manage-account directly and no direct manage on %s", dbType())

		userRoles, err := h.DB.GetUserRolesByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		roleIdentifiers := make([]string, 0, len(userRoles))
		for _, ur := range userRoles {
			role, roleErr := h.DB.GetRoleByID(ctx, nil, ur.RoleID)
			require.NoError(t, roleErr)
			require.NotNil(t, role)
			roleIdentifiers = append(roleIdentifiers, role.RoleIdentifier)
		}
		assert.Equalf(t, []string{"authserver-administrator"}, roleIdentifiers,
			"the first administrator must hold authserver-administrator on %s", dbType())
	})

	t.Run("default brand", func(t *testing.T) {
		brands, err := h.DB.GetAllBrands(ctx, nil)
		require.NoError(t, err)
		require.Lenf(t, brands, 1, "the seed writes one brand on %s", dbType())
		assert.Equal(t, "Default", brands[0].Name)
		assert.Equal(t, record.BrandAppearance("auto"), brands[0].Appearance)
		assert.Equal(t, "blueberry", brands[0].Theme)
		assertBrandKit(t, &record.Brand{Corners: "rounded", Font: "system-ui", BackgroundFit: "cover"}, &brands[0],
			"the seeded brand is drawn as before the kit (#813)")

		assert.Equal(t, sql.NullInt64{Int64: brands[0].ID, Valid: true}, defaultBrandIDOf(t, h),
			"the settings row points at the seeded brand")
		def, err := h.DB.GetDefaultBrand(ctx, nil)
		require.NoError(t, err)
		require.NotNil(t, def)
		assert.Equal(t, brands[0].ID, def.ID)
	})

	t.Run("follows the device", func(t *testing.T) {
		assert.Emptyf(t, uiThemeOf000065(t, h, 1), "a new installation stores the automatic theme on %s", dbType())

		migrateToHead000065(t, h)
		assert.Emptyf(t, uiThemeOf000065(t, h, 1), "and keeps it on the next start on %s", dbType())
	})

	t.Run("new-user defaults start empty", func(t *testing.T) {
		defaults, err := h.DB.GetNewUserDefaults(ctx, nil, 1)
		require.NoError(t, err)
		assert.Emptyf(t, defaults.Roles, "fresh installation must have no default roles on %s", dbType())
		assert.Emptyf(t, defaults.Groups, "fresh installation must have no default groups on %s", dbType())

		roleLinks, err := h.DB.GetNewUserDefaultRolesBySettingsID(ctx, nil, 1)
		require.NoError(t, err)
		assert.Empty(t, roleLinks)

		groupLinks, err := h.DB.GetNewUserDefaultGroupsBySettingsID(ctx, nil, 1)
		require.NoError(t, err)
		assert.Empty(t, groupLinks)
	})

	t.Run("remember-browser defaults and subsequent bootstrap preservation", func(t *testing.T) {
		settings, err := h.DB.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		require.NotNil(t, settings)
		assert.Truef(t, settings.RememberBrowserEnabled,
			"fresh installation must enable remembered browser by default on %s", dbType())
		assert.Equalf(t, 30, settings.RememberBrowserLifetimeDays,
			"fresh installation must default remembered browser lifetime to 30 days on %s", dbType())

		consoleClient, err := h.DB.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
		require.NoError(t, err)
		require.NotNil(t, consoleClient)
		assert.Truef(t, consoleClient.AllowRememberedBrowser,
			"freshly seeded admin console client must default allow_remembered_browser to true on %s", dbType())

		// Operator changes both deployment policy and console participation; rerunning bootstrap
		// on a seeded database must preserve every change.
		settings.RememberBrowserEnabled = false
		settings.RememberBrowserLifetimeDays = 14
		require.NoError(t, h.DB.UpdateSettings(ctx, nil, settings))

		consoleClient.AllowRememberedBrowser = false
		require.NoError(t, h.DB.UpdateClient(ctx, nil, consoleClient))

		rerunOutcome, err := bootstrap.Run(ctx, h.DB, dataCipher, seedConfig(givenEmail))
		require.NoError(t, err, "rerunning bootstrap on an already-seeded deployment must succeed")
		require.Equal(t, bootstrap.Continue, rerunOutcome)

		settingsAfter, err := h.DB.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		require.NotNil(t, settingsAfter)
		assert.Falsef(t, settingsAfter.RememberBrowserEnabled,
			"rerunning bootstrap must preserve remember_browser_enabled on %s", dbType())
		assert.Equalf(t, 14, settingsAfter.RememberBrowserLifetimeDays,
			"rerunning bootstrap must preserve remember_browser_lifetime_days on %s", dbType())

		consoleAfter, err := h.DB.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
		require.NoError(t, err)
		require.NotNil(t, consoleAfter)
		assert.Falsef(t, consoleAfter.AllowRememberedBrowser,
			"rerunning bootstrap must preserve admin console allow_remembered_browser on %s", dbType())
	})

	t.Run("sign-in methods defaults and subsequent bootstrap preservation", func(t *testing.T) {
		settings, err := h.DB.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		require.NotNil(t, settings)
		assert.Equalf(t, `["pwd"]`, settings.SignInMethodsLevel1,
			"fresh installation must seed password at level 1 on %s", dbType())
		assert.Equalf(t, `["otp"]`, settings.SignInMethodsLevel2,
			"fresh installation must seed authenticator app at level 2 on %s", dbType())

		settings.SignInMethodsLevel1 = `["passkey","pwd"]`
		settings.SignInMethodsLevel2 = `["webauthn","otp"]`
		require.NoError(t, h.DB.UpdateSettings(ctx, nil, settings))

		rerunOutcome, err := bootstrap.Run(ctx, h.DB, dataCipher, seedConfig(givenEmail))
		require.NoError(t, err, "rerunning bootstrap on an already-seeded deployment must succeed")
		require.Equal(t, bootstrap.Continue, rerunOutcome)

		settingsAfter, err := h.DB.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		require.NotNil(t, settingsAfter)
		assert.Equalf(t, `["passkey","pwd"]`, settingsAfter.SignInMethodsLevel1,
			"rerunning bootstrap must preserve sign_in_methods_level_1 on %s", dbType())
		assert.Equalf(t, `["webauthn","otp"]`, settingsAfter.SignInMethodsLevel2,
			"rerunning bootstrap must preserve sign_in_methods_level_2 on %s", dbType())
	})
}

var errSeedFault = errors.New("injected seed failure")

// seedFaultDB fails the seed on a real engine at the two points that matter to #424 decision 14:
// after the settings insert has executed, which draws the settings row's id from the engine's
// counter, and at the commit, after all forty writes have run. The commit is failed by
// cancelling the transaction's context once the body has returned, which database/sql answers by
// rolling back.
type seedFaultDB struct {
	data.Database
	failAfterSettings bool
	failCommit        bool
}

func (f *seedFaultDB) CreateInitialSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error {
	if err := f.Database.CreateInitialSettings(ctx, tx, settings); err != nil {
		return err
	}
	if f.failAfterSettings {
		return errSeedFault
	}
	return nil
}

func (f *seedFaultDB) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if !f.failCommit {
		return f.Database.RunInTransaction(ctx, fn)
	}
	txCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	return f.Database.RunInTransaction(txCtx, func(tx *sql.Tx) error {
		err := fn(tx)
		cancel()
		return err
	})
}

// seededRowCounts answers the row count of every table the seed writes.
func seededRowCounts(t *testing.T, h *isolatedDB) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for _, table := range []string{"clients", "redirect_uris", "post_logout_redirect_uris", "client_account_return_uris", "users", "resources", "permissions",
		"clients_permissions", "users_permissions", "roles", "roles_permissions", "users_roles", "key_pairs", "brands", "settings"} {
		var n int
		require.NoError(t, h.SQL.QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n), table)
		counts[table] = n
	}
	return counts
}

// TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds is #424's atomicity on every engine. The
// unit tier proves it on SQLite, where a write made outside the transaction hangs; here, a write
// that escaped the transaction would survive the rollback and be counted, and the reseed would
// fail on it. And on PostgreSQL, MySQL and SQL Server the failed attempts consume the settings
// row's id, which the engines do not give back: the reseed's row is asserted at id 1 and IsEmpty
// false, which held only on SQLite before the seed named the id (decision 14).
//
// Both fault points (after CreateInitialSettings executes and at commit) run in order on the same
// isolated database before the clean seed: each failed attempt must leave every table empty, so the
// second fault exercises a second CreateInitialSettings after the first rollback, and the clean
// seed exercises seeding at id 1 after both rollbacks.
//
// Takes ~4-8 s because it creates and migrates one isolated database and runs bootstrap.Run three
// times (each generating two 4096-bit RSA keys and hashing the admin password).
func TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds(t *testing.T) {
	t.Parallel()

	h := migratedIsolatedDB(t)
	ctx := context.Background()
	before := seededRowCounts(t, h)

	for _, tc := range []struct {
		name  string
		fault seedFaultDB
	}{
		{"after the settings insert executed", seedFaultDB{failAfterSettings: true}},
		{"at the commit", seedFaultDB{failCommit: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faults := tc.fault
			faults.Database = h.DB

			outcome, err := bootstrap.Run(ctx, &faults, dataCipher, seedConfig("admin@example.com"))

			require.Error(t, err)
			assert.Equal(t, bootstrap.Refused, outcome)
			isEmpty, err := h.DB.IsEmpty(ctx)
			require.NoError(t, err)
			assert.True(t, isEmpty, "the failed seed left the database empty")
			assert.Equal(t, before, seededRowCounts(t, h), "and every one of its writes was rolled back")
		})
	}

	t.Run("the next start seeds", func(t *testing.T) {
		outcome, err := bootstrap.Run(ctx, h.DB, dataCipher, seedConfig("admin@example.com"))

		require.NoError(t, err, "the next start seeds")
		assert.Equal(t, bootstrap.Continue, outcome)
		settings, err := h.DB.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		require.NotNil(t, settings, "the reseed's settings row is at id 1, whatever the failed attempts drew")
		isEmpty, err := h.DB.IsEmpty(ctx)
		require.NoError(t, err)
		assert.False(t, isEmpty)
		client, err := h.DB.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
		require.NoError(t, err)
		assert.NotNil(t, client)
	})
}

// checkEmptinessTogether holds each start after its first emptiness check until every start has
// made one, which is the moment several replicas starting together all pass.
type checkEmptinessTogether struct {
	data.Database
	together *sync.WaitGroup
	once     sync.Once
}

func (c *checkEmptinessTogether) IsEmpty(ctx context.Context) (bool, error) {
	isEmpty, err := c.Database.IsEmpty(ctx)
	c.once.Do(func() {
		c.together.Done()
		c.together.Wait()
	})
	return isEmpty, err
}

// TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp is a whole first start as main makes
// it up to the listener, NewDatabase and then the seed, made by three replicas at once on one empty
// database (#542 decision 2). Every one comes up: one migrates while the others wait for the
// migration lock and then find nothing to migrate, the email case pre-flight runs under that lock
// and never reads a schema part way up, and all three are held together after their emptiness
// checks so every one of them seeds: one commits, and every other loses its first insert on the
// admin console client's unique key (reported as ErrUniqueViolation), rolls back whole, and carries
// on with the database the winner seeded.
//
// The migration half is not forced the way the seed is: whether a waiting start would have read the
// schema mid-chain before the pre-flight moved under the lock depends on timing, and the migrator's
// own tests are where that is proved deterministically. On SQLite, a single-process engine with no
// replicas, TestRun_ASeedThatLosesTheRaceCarriesOn in internal/bootstrap holds the seed-race path.
//
// Takes ~4-7 s on PostgreSQL, MySQL and SQL Server because it creates an empty isolated database,
// runs NewDatabase (migrating to head) across three concurrent replicas, and runs three concurrent
// bootstrap.Run calls (each generating two 4096-bit RSA signing keys).
func TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp(t *testing.T) {
	t.Parallel()

	if dbType() == data.SQLite {
		t.Skip("a SQLite database belongs to one process; replicas need a server engine")
	}
	h := newIsolatedDB(t)
	cfg := appConfig.Database
	cfg.Name = h.Name
	const starts = 3

	var together sync.WaitGroup
	together.Add(starts)
	outcomes := make([]bootstrap.Outcome, starts)
	failures := make([]error, starts)
	var done sync.WaitGroup
	for i := range starts {
		done.Go(func() {
			opened, err := datafactory.NewDatabase(context.Background(), &cfg, dataKey, nil, false)
			if err != nil {
				failures[i] = err
				together.Done()
				return
			}
			defer func() { _ = opened.Close() }()
			db := &checkEmptinessTogether{Database: opened, together: &together}
			outcomes[i], failures[i] = bootstrap.Run(context.Background(), db, dataCipher, seedConfig("admin@example.com"))
		})
	}
	done.Wait()

	for i := range starts {
		require.NoErrorf(t, failures[i], "replica %d comes up", i)
		assert.Equalf(t, bootstrap.Continue, outcomes[i], "replica %d", i)
	}
	version, dirty, err := h.Migrator.Version(context.Background())
	require.NoError(t, err)
	assert.Equal(t, h.Migrator.Head(), version, "the schema is at head")
	assert.False(t, dirty)
	counts := seededRowCounts(t, h)
	assert.Equal(t, 1, counts["clients"], "one seed committed, and only one")
	assert.Equal(t, 1, counts["users"])
	assert.Equal(t, 5, counts["roles"])
	assert.Equal(t, 5, counts["roles_permissions"])
	assert.Equal(t, 1, counts["users_roles"])
	assert.Equal(t, 1, counts["users_permissions"])
	assert.Equal(t, 1, counts["settings"])
	assert.Equal(t, 2, counts["key_pairs"])
}
