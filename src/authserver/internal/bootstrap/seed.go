package bootstrap

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"path/filepath"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/adminpassword"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/clientsecret"
	"github.com/leodip/goiabada/core/emailaddress"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/securerandom"
)

// seedDatabase is the seed's port: the transaction and the fifteen creates its 41 writes call.
type seedDatabase interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	CreateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error
	CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error
	CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error
	CreateUser(ctx context.Context, tx *sql.Tx, user *record.User) error
	CreateResource(ctx context.Context, tx *sql.Tx, resource *record.Resource) error
	CreatePermission(ctx context.Context, tx *sql.Tx, permission *record.Permission) error
	CreateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error
	CreateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error
	CreateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error
	CreateRolePermission(ctx context.Context, tx *sql.Tx, rolePermission *record.RolePermission) error
	CreateUserRole(ctx context.Context, tx *sql.Tx, userRole *record.UserRole) error
	CreateKeyPair(ctx context.Context, tx *sql.Tx, keyPair *record.KeyPair) error
	CreateBrand(ctx context.Context, tx *sql.Tx, brand *record.Brand) error
	CreateInitialSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error
}

// seedValues is everything the seed generates before it writes: each can fail, and a failure
// here has to leave the database untouched.
type seedValues struct {
	adminUsername         string
	policy                identity.Policy
	adminEmail            string
	passwordHash          string
	appName               string
	clientSecretEncrypted []byte
	currentKey            *record.KeyPair
	nextKey               *record.KeyPair
}

// seed writes a deployment's first state: the admin console's client, the admin, the auth
// server's resource and permissions, the five standard administrator roles, both signing keys and
// the settings row.
//
// WHY IT IS ORDERED THIS WAY. Every step that can fail without the database's help runs first --
// the password check, the random keys, the encryption, both RSA keys, the hash and the bootstrap
// file's staging -- and then the seed's writes run in one transaction, so a failure anywhere up to the
// commit leaves an empty database that the next start seeds from the beginning. The one step after
// it, publishing the file, cannot be undone that way, and its failure keeps the staged file and
// names it instead (below). They used to run one statement at a time with no transaction, the
// file written after the first of them: a failure part-way left a database IsEmpty still called
// empty, whose next seed then failed on the client it had already written, and no restart
// recovered it (#424). The file appears under its name only after the commit, by a rename in its
// own directory, so an operator never copies credentials the database does not hold.
// bootstrapFile is empty in single-step mode, which writes no file even when one is configured
// beside the secret.
func (r *runner) seed(ctx context.Context, bootstrapFile string) error {

	// The data-encryption key comes from the environment (GOIABADA_AES_ENCRYPTION_KEY,
	// issue #83) via the cipher Run was given; the seed does not generate or store it.

	policy := identity.Resolve(r.cfg.SignInIdentifier, r.cfg.EmailCollection)
	if !policy.Valid() {
		return errs.New("incompatible GOIABADA_SIGN_IN_IDENTIFIER and GOIABADA_EMAIL_COLLECTION")
	}
	username := strings.TrimSpace(r.cfg.AdminUsername)
	if username != "" && !identity.ValidUsername(username) {
		return errs.New("invalid GOIABADA_ADMIN_USERNAME (use 2–24 ASCII letters, digits or underscores, starting with a letter)")
	}
	adminEmail := r.cfg.AdminEmail
	if len(adminEmail) == 0 && policy.Mode == identity.Email {
		const defaultAdminEmail = "admin@example.com"
		// The default is named in the message rather than in an attribute: it is the built-in value,
		// and no record carries an address (#779 decision 3).
		slog.WarnContext(ctx, "admin email is not set, defaulting it to admin@example.com")
		adminEmail = defaultAdminEmail
	}
	// Lowercased at the write, exactly as every other path that stores an email does.
	// Without it GOIABADA_ADMIN_EMAIL reaches the column verbatim, and an operator who
	// sets Admin@Example.com gets an admin who cannot sign in at all on SQLite or
	// PostgreSQL, on first run: both compare "=" exactly, and the password handler and
	// the ROPC grant each look the account up by the lowercased address (#221, #283).
	adminEmail = strings.ToLower(strings.TrimSpace(adminEmail))
	if adminEmail != "" || policy.Mode == identity.Email {
		if err := checkAdminEmail(adminEmail); err != nil {
			return err
		}
	}
	if !policy.Accepts(adminEmail, username) {
		return errs.New("GOIABADA_ADMIN_USERNAME and GOIABADA_ADMIN_EMAIL do not meet the initial sign-in and email requirements")
	}

	appName := strings.TrimSpace(r.cfg.AppName)
	if len(appName) == 0 {
		appName = "Goiabada"
		slog.WarnContext(ctx, "app name is not set, defaulting it", "app_name", appName)
	}
	if err := checkAppName(appName); err != nil {
		return err
	}

	// Checked before anything is generated or written, so a refused password costs no key
	// generation and leaves the database empty for the next start, with the variable fixed (#409).
	// There is no default: an unset or empty password is refused like the published changeme the
	// configuration and this seed used to supply, which made whoever reached the sign-in page a
	// full administrator (#500). It is compared with the admin email and app name seeded beside it
	// (#550 decision 7).
	adminPassword := r.cfg.AdminPassword
	if err := checkAdminPassword(adminPassword, adminEmail, appName, username); err != nil {
		return err
	}

	// The configured admin console client secret is held to the permitted length and alphabet rule
	// shared with ordinary client authentication saves in the Admin API and staged rotation
	// (`rotate-admin-console-secret prepare`) (#952, #1033). The two-step setup generates its own
	// 60-character secret, so the check applies only to a configured value. Checked here, before
	// any key is generated or row written, as the password is, so a refused secret leaves the
	// database empty for the next start with the setting fixed.
	if r.cfg.OAuthClientSecret != "" {
		if err := checkAdminConsoleClientSecret(r.cfg.OAuthClientSecret); err != nil {
			return err
		}
	}

	// Generate session keys for both auth server and admin console
	// These are only used if the bootstrap file is configured (legacy two-step bootstrap)
	//
	// A CSPRNG failure fails the seed. The library call these replaced answered one with
	// a nil slice, which the hex encoding below turned into an empty string, so a failed
	// read produced a bootstrap env file naming a session key of no bytes at all and a
	// deployment that came up and ran on it (#269).
	authServerSessionAuthKey, err := encryption.RandomKey(64)
	if err != nil {
		return errs.Wrap(err, "unable to generate the auth server session authentication key")
	}
	authServerSessionEncKey, err := encryption.RandomKey(32)
	if err != nil {
		return errs.Wrap(err, "unable to generate the auth server session encryption key")
	}
	adminConsoleSessionAuthKey, err := encryption.RandomKey(64)
	if err != nil {
		return errs.Wrap(err, "unable to generate the admin console session authentication key")
	}
	adminConsoleSessionEncKey, err := encryption.RandomKey(32)
	if err != nil {
		return errs.Wrap(err, "unable to generate the admin console session encryption key")
	}

	// Use provided OAuth client secret if available, otherwise generate one
	var clientSecret string
	if r.cfg.OAuthClientSecret != "" {
		clientSecret = r.cfg.OAuthClientSecret
		slog.InfoContext(ctx, "using pre-generated OAuth client secret from environment")
	} else {
		clientSecret = securerandom.String(60)
		slog.InfoContext(ctx, "generated new OAuth client secret")
	}
	clientSecretEncrypted, err := r.dataCipher.Encrypt(clientSecret)
	if err != nil {
		return errs.Wrap(err, "unable to encrypt admin console client secret")
	}

	currentKey, err := signingkeys.NewKeyPair(r.dataCipher, record.KeyStateCurrent, r.keySizeBits)
	if err != nil {
		return err
	}
	nextKey, err := signingkeys.NewKeyPair(r.dataCipher, record.KeyStateNext, r.keySizeBits)
	if err != nil {
		return err
	}

	passwordHash, err := passwordhash.Hash(adminPassword)
	if err != nil {
		return errs.Wrap(err, "unable to hash the admin password")
	}

	// Staged before the transaction and published after it (#424 decision 4). An unwritable or
	// unmounted volume is refused here, before any row exists, so fixing the mount and restarting
	// seeds cleanly; writing the file only after the commit would instead leave a seeded database
	// whose generated credentials exist nowhere.
	var staged string
	if bootstrapFile != "" {
		staged, err = stageBootstrapEnvFile(bootstrapFile, bootstrapEnvContent(
			clientSecret,
			hex.EncodeToString(authServerSessionAuthKey),
			hex.EncodeToString(authServerSessionEncKey),
			hex.EncodeToString(adminConsoleSessionAuthKey),
			hex.EncodeToString(adminConsoleSessionEncKey),
		))
		if err != nil {
			return err
		}
	}

	values := seedValues{
		adminEmail: adminEmail, adminUsername: username, policy: policy,
		passwordHash:          passwordHash,
		appName:               appName,
		clientSecretEncrypted: clientSecretEncrypted,
		currentKey:            currentKey,
		nextKey:               nextKey,
	}
	err = r.db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return r.writeSeedRows(ctx, tx, values)
	})
	if err != nil {
		if staged != "" {
			_ = os.Remove(staged)
		}
		return err
	}

	// After the commit the staged file is the only copy of the credentials the rows were written
	// with: the client secret is stored encrypted and the session keys are not stored at all, and
	// the database is no longer empty, so no later start regenerates them. A failed rename
	// therefore keeps the file and names it rather than removing it (#424 decision 4).
	if staged != "" {
		if err := r.rename(staged, bootstrapFile); err != nil {
			return errs.Wrapf(err, "the database is seeded, but the bootstrap file could not be moved into place: "+
				"its credentials are in %s and nowhere else, so move that file to %s rather than deleting it",
				staged, bootstrapFile)
		}
		logBootstrapCredentialsGenerated(ctx, bootstrapFile)
	}

	// One record after the commit where there was one per row: written inside the transaction,
	// those announced rows a rollback then removed, and would repeat on a deadlock rerun.
	slog.InfoContext(ctx, "database seeded",
		"client_identifier", builtin.AdminConsoleClientIdentifier,
		"current_key_identifier", currentKey.KeyIdentifier,
		"next_key_identifier", nextKey.KeyIdentifier)

	return nil
}

// writeSeedRows is the seed transaction's body. It builds every row itself, so a rerun after a
// deadlock starts from fresh structs rather than ones carrying the aborted attempt's ids, and
// every write takes tx: one made outside it would survive a rollback, which on SQLite's single
// connection hangs instead.
func (r *runner) writeSeedRows(ctx context.Context, tx *sql.Tx, values seedValues) error {
	client := &record.Client{
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Description:              "Admin console client (system-level)",
		DisplayName:              "Admin console",
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 false,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		// The admin console obtains a bearer token through client_credentials to reach
		// its own browser sessions on the auth server, so this grant is on from the
		// start. It carries the single browser-sessions permission granted below and
		// nothing wider (#266).
		ClientCredentialsEnabled:                true,
		ClientSecretEncrypted:                   values.clientSecretEncrypted,
		IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
		IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
		ShowDisplayName:                         true,
		// Allowed to request the administrative scopes, as migration 000060 sets it on an
		// upgraded installation. The server allows this client whatever the row says, so this is
		// what keeps the API's answer and the console's switch agreeing with it (#499).
		AdministrativeScopesAllowed: true,
		// A confidential client always remembers consent, and its row says so, as migration
		// 000080 sets it on an upgraded installation (#711 decision 4).
		RememberConsent: true,
		// A freshly seeded admin console defaults to allowing remembered browsers; upgraded
		// deployments stay strict (false) through migration 000110 until an administrator opts in
		// (#1168 decision 2).
		AllowRememberedBrowser: true,
	}
	if err := r.db.CreateClient(ctx, tx, client); err != nil {
		return err
	}

	// The console signs in at its callback, signs out to its bare base URL, and returns from
	// authserver's self-service account cards to its bare base URL, and each address goes on the
	// one list that use reads: the bare URL is no place an authorization code can be sent (#147
	// decision 8, #1277). Migration 000072 moves an upgraded installation's redirect/sign-out rows
	// into the same shape, and authserver startup seeds the Account return URI on upgrades when
	// the client has none.
	if err := r.db.CreateRedirectURI(ctx, tx, &record.RedirectURI{
		URI: r.cfg.AdminConsoleBaseURL + "/auth/callback", ClientID: client.ID,
	}); err != nil {
		return err
	}
	if err := r.db.CreatePostLogoutRedirectURI(ctx, tx, &record.PostLogoutRedirectURI{
		URI: r.cfg.AdminConsoleBaseURL, ClientID: client.ID,
	}); err != nil {
		return err
	}
	if err := r.db.CreateAccountReturnURI(ctx, tx, &record.AccountReturnURI{
		URI: r.cfg.AdminConsoleBaseURL, ClientID: client.ID,
	}); err != nil {
		return err
	}

	user := &record.User{
		Subject:       uuid.New(),
		Email:         values.adminEmail,
		EmailVerified: values.adminEmail != "", Username: values.adminUsername,
		PasswordHash: values.passwordHash,
		Enabled:      true,
	}
	if err := r.db.CreateUser(ctx, tx, user); err != nil {
		return err
	}

	resource := &record.Resource{
		ResourceIdentifier: builtin.AuthServerResourceIdentifier,
		Description:        "Authorization server (system-level)",
	}
	if err := r.db.CreateResource(ctx, tx, resource); err != nil {
		return err
	}

	permissions := make(map[string]*record.Permission)
	for _, p := range []struct{ identifier, description string }{
		{builtin.ManageAccountPermissionIdentifier, "View and update user account data for the current user"},
		{builtin.ManagePermissionIdentifier, "Full administration, including administrators and administrative permissions"},
		// Granular admin API scopes. Each description states what the scope cannot reach, since
		// the console shows it where an operator picks a permission to grant; migration 000058
		// (and 000109 for manage-settings) writes the same wording on an installation seeded
		// before it (#402, #1122).
		{builtin.AdminReadPermissionIdentifier, "Read-only access to all admin API endpoints"},
		{builtin.ManageUsersPermissionIdentifier, "Manage users and groups that are not administrators, and their non-administrative permissions"},
		{builtin.ManageClientsPermissionIdentifier, "Manage OAuth2 clients that are not administrators"},
		{builtin.ManageSettingsPermissionIdentifier, "Manage system settings and signing keys, except email, audit logging and new-user defaults"},
		{builtin.BrowserSessionsPermissionIdentifier, "Read and write admin console browser sessions"},
		// Narrower administrative permissions (#1126 decisions 2 and 6), each description at most
		// 100 characters so saving the authserver resource's permissions back unchanged passes;
		// migrations 000112 (#1170 decision 14) and 000121 (#1272) write the same read-users and
		// support-users wording on upgraded installations.
		{builtin.ReadUsersPermissionIdentifier, "Read users, groups, memberships, attributes, sessions, remembered browsers and consents"},
		{builtin.ReadClientsPermissionIdentifier, "Read clients, without their secrets"},
		{builtin.ReadSettingsPermissionIdentifier, "Read settings, brands, legal documents, resources and permissions, and signing keys' public parts"},
		{builtin.ReadAuditLogPermissionIdentifier, "Read the audit log"},
		{builtin.SupportUsersPermissionIdentifier, "Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers"},
		{builtin.GrantPermissionsPermissionIdentifier, "Give and take away non-administrative permissions and roles of users and groups, and users in groups"},
		{builtin.ManageBrandingPermissionIdentifier, "Manage brands, their themes and assets, except the fields only authserver:manage changes"},
		{builtin.ManageLegalDocumentsPermissionIdentifier, "Manage legal documents"},
		{builtin.ManageResourcesPermissionIdentifier, "Manage resources and their permissions, except what is protected on the authserver resource"},
		{builtin.ManageKeysPermissionIdentifier, "Rotate and delete signing keys"},
		{builtin.ManageRolesPermissionIdentifier, "Create, change and delete non-administrative roles: a wide right, reaching every holder, clients too"},
	} {
		permission := &record.Permission{
			PermissionIdentifier: p.identifier,
			Description:          p.description,
			ResourceID:           resource.ID,
		}
		if err := r.db.CreatePermission(ctx, tx, permission); err != nil {
			return err
		}
		permissions[p.identifier] = permission
	}

	// Migration 000035 produces this same end state for an installation that already
	// existed, and the two must not drift: the permission on the authserver resource,
	// the grant to the admin console client, and client_credentials_enabled on it.
	if err := r.db.CreateClientPermission(ctx, tx, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permissions[builtin.BrowserSessionsPermissionIdentifier].ID,
	}); err != nil {
		return err
	}

	if err := r.db.CreateUserPermission(ctx, tx, &record.UserPermission{
		UserID:       user.ID,
		PermissionID: permissions[builtin.ManageAccountPermissionIdentifier].ID,
	}); err != nil {
		return err
	}

	// Five standard administrator roles (#1126 decision 7, #1119 decision 10), read from
	// core/builtin's setup defaults.
	// Created with both token switches off and visible to all clients, matching an upgraded
	// installation (migrations 000106 and 000107), so they are not named in tokens until an
	// administrator turns a switch on. Each holds one of the five wide administrative permissions,
	// and the first administrator receives authserver-administrator in place of a direct
	// authserver:manage grant (#1126 decision 8). Migration 000106 creates the same roles on an
	// upgraded installation where each identifier is free.
	var adminRole *record.Role
	for _, sr := range builtin.StandardAdministratorRoles() {
		role := &record.Role{
			RoleIdentifier:       sr.RoleIdentifier,
			Description:          sr.Description,
			IncludeInIDToken:     false,
			IncludeInAccessToken: false,
			VisibleToAllClients:  true,
		}
		if err := r.db.CreateRole(ctx, tx, role); err != nil {
			return err
		}
		if err := r.db.CreateRolePermission(ctx, tx, &record.RolePermission{
			RoleID:       role.ID,
			PermissionID: permissions[sr.PermissionIdentifier].ID,
		}); err != nil {
			return err
		}
		if sr.RoleIdentifier == "authserver-administrator" {
			adminRole = role
		}
	}
	if err := r.db.CreateUserRole(ctx, tx, &record.UserRole{
		UserID: user.ID,
		RoleID: adminRole.ID,
	}); err != nil {
		return err
	}

	// Copies, because CreateKeyPair sets the id on the struct it is given and these two were
	// built before the transaction, once for every attempt.
	for _, prebuilt := range []*record.KeyPair{values.currentKey, values.nextKey} {
		keyPair := *prebuilt
		if err := r.db.CreateKeyPair(ctx, tx, &keyPair); err != nil {
			return err
		}
	}

	// The default brand, which the settings row points at: automatic, on the built-in Blueberry
	// theme, as migration 000089 gives an upgraded installation one on the theme it had (#810
	// decision 1), with the kit migration 000091 gives every existing brand (#813).
	brand := record.NewBrand(record.SeededBrandName, record.BrandAppearanceAuto, record.BrandThemeBlueberry)
	if err := r.db.CreateBrand(ctx, tx, &brand); err != nil {
		return err
	}

	signInMethodsLevel1, signInMethodsLevel2, err := signinmethods.EncodePolicy(signinmethods.Default().DefaultPolicy())
	if err != nil {
		return err
	}

	// Last, and at the id IsEmpty reads, so the database reads as seeded exactly when the
	// transaction holding this row commits (#424 decision 14).
	return r.db.CreateInitialSettings(ctx, tx, &record.Settings{
		AppName: values.appName,
		Issuer:  r.cfg.AuthServerBaseURL,
		// Nobody registers until an administrator opens it, and then through the verified flow
		// unless they turn verification off on purpose (#526).
		SelfRegistrationEnabled:                   false,
		SelfRegistrationRequiresEmailVerification: values.policy.Collection == identity.Required,
		// NIST SP 800-63B-4 section 3.1.1.2, which every password set from the first start is held
		// to; an upgrade keeps the policy it had, since no migration runs (#550).
		PasswordPolicy: record.PasswordPolicyNist,
		// The data key is supplied from the environment (issue #83); the legacy
		// aes_encryption_key column is left empty on fresh installs. It is NOT NULL,
		// so store an empty (non-nil) blob rather than nil.
		AESEncryptionKeyLegacy:                  []byte{},
		TokenExpirationInSeconds:                300,      // 5 minutes
		RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,  // 30 days
		RefreshTokenOfflineMaxLifetimeInSeconds: 31536000, // 1 year
		UserSessionIdleTimeoutInSeconds:         7200,     // 2 hours
		UserSessionMaxLifetimeInSeconds:         86400,    // 24 hours
		MaxUserSessionsPerUser:                  20,       // Migration 000063 gives an existing installation the same
		// Let each user choose; migration 000081 gives an existing installation the same (#743).
		KeepSignedIn: record.KeepSignedInAsk,
		// Kept-session lifetimes: 7 days idle, 30 days max; migration 000102 sets an existing
		// installation equal to its regular lifetimes (#1107 decision 4).
		KeepSignedInIdleTimeoutInSeconds: 604800,  // 7 days
		KeepSignedInMaxLifetimeInSeconds: 2592000, // 30 days
		// Remembered-browser policy: enabled with a 30-day lifetime; migration 000110 backfills
		// existing deployments to the same values (#1168 decision 2).
		RememberBrowserEnabled:      true,
		RememberBrowserLifetimeDays: 30,
		AdminVerification:           record.AdminTrust,
		// Sign-in methods policy: password at level 1 and authenticator app at level 2;
		// migration 000114 backfills existing deployments to the same defaults (#1110 decision 2).
		SignInMethodsLevel1: signInMethodsLevel1,
		SignInMethodsLevel2: signInMethodsLevel2,
		SignInIdentifier:    values.policy.Mode, EmailCollection: values.policy.Collection,
		// Users may delete their own account; migration 000083 gives an existing installation the
		// same (#783 decision 5).
		AccountDeletionEnabled: true,
		// Authserver's Account Hub (/account) is enabled by default; migration 000119 gives an
		// existing installation the same (#1276).
		AccountHubEnabled:                       true,
		IncludeOpenIDConnectClaimsInAccessToken: false,
		IncludeOpenIDConnectClaimsInIDToken:     true,  // Enabled by default (OIDC Core 1.0 §5.4 permits scope claims in ID tokens)
		PKCERequired:                            true,  // OAuth 2.1 recommendation
		ImplicitFlowEnabled:                     false, // Disabled by default (deprecated in OAuth 2.1)
		AuditLogsInConsoleEnabled:               true,  // Enabled by default for observability
		AuditLogsInDatabaseEnabled:              true,  // Enabled by default for compliance
		AuditLogRetentionDays:                   180,   // 180 days default retention
		DefaultBrandID:                          sql.NullInt64{Int64: brand.ID, Valid: true},
	})
}

// stageBootstrapEnvFile writes content to a new file beside target and answers its path: in the
// target's own directory, so the rename that publishes it is atomic, and at 0600, which
// os.CreateTemp gives every file it creates, so the credentials are never readable by anyone but
// the owner even for a moment. The directory is created 0700 if absent. Nothing is left behind on
// a failure.
func stageBootstrapEnvFile(target, content string) (string, error) {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", errs.Wrap(err, "unable to create the bootstrap file's directory")
	}

	f, err := os.CreateTemp(dir, "."+filepath.Base(target)+".*")
	if err != nil {
		return "", errs.Wrap(err, "unable to create the bootstrap file")
	}
	staged := f.Name()

	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(staged)
		return "", errs.Wrap(err, "unable to write the bootstrap file")
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(staged)
		return "", errs.Wrap(err, "unable to write the bootstrap file")
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(staged)
		return "", errs.Wrap(err, "unable to write the bootstrap file")
	}
	return staged, nil
}

// logBootstrapCredentialsGenerated reports the legacy two-step bootstrap file the seed has just
// published, which is the one place the generated credentials are ever readable.
//
// One record where a 12-line banner used to be, and a named function rather than a block inside
// seed so the record it writes can be asserted: the ruled box, the blank lines and the inventory
// of what the file contains were unparseable in a JSON stream and said less than the message and
// the two attributes do (#320 decision 6).
func logBootstrapCredentialsGenerated(ctx context.Context, bootstrapEnvOutFile string) {
	slog.InfoContext(ctx, "bootstrap credentials generated: open the file and copy the OAuth client secret and the session keys into the deployment configuration",
		"bootstrap_file", bootstrapEnvOutFile,
		"file_mode", "0600")
}

// bootstrapEnvContent renders the legacy two-step bootstrap file. It carries no client id: the
// admin console always authenticates as builtin.AdminConsoleClientIdentifier, which the seed
// writes and the migrations grant against, so there is nothing for an operator to copy across
// (#285). Kept a pure function so the file's contents can be tested without a database.
func bootstrapEnvContent(clientSecret, authServerAuthKey, authServerEncKey,
	adminConsoleAuthKey, adminConsoleEncKey string) string {
	return fmt.Sprintf(`# Admin Console OAuth Client Secret
GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=%s

# Auth Server Session Keys
GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY=%s
GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY=%s

# Admin Console Session Keys
GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY=%s
GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY=%s
`,
		clientSecret,
		authServerAuthKey,
		authServerEncKey,
		adminConsoleAuthKey,
		adminConsoleEncKey,
	)
}

// checkAdminEmail refuses an admin email longer than an account's address may be, counted after the
// seed's trimming as every other path counts one, one that is not a single bare address, or one
// the shared email rule (core/emailaddress) refuses, naming the variable it came from. Without the
// length check such an address failed the first start with a database error on MySQL, PostgreSQL
// and SQL Server, and seeded on SQLite (#632). Without the single-address check a list such as
// "first@example.com, second@example.com" seeded, and every email to the administrator then failed.
// Applying core/emailaddress.CheckFormat keeps the first start in step with the setup wizard and
// the account forms, so addresses such as admin@localhost or ones with invalid domain labels are
// refused (#713 decision 5). The refusal does not quote the value, since the startup log records
// it (#779). Checked before anything is generated or written, so the database stays empty for the
// next start, with the variable fixed.
func checkAdminEmail(email string) error {
	if inputvalidation.TextLength(email) > accountvalidation.MaxEmailLength {
		return errs.Errorf("GOIABADA_ADMIN_EMAIL cannot be the first administrator's email address: it is longer than %d characters",
			accountvalidation.MaxEmailLength)
	}
	if parsed, err := mail.ParseAddress(email); err != nil || parsed.Name != "" || parsed.Address != email {
		return errs.New("GOIABADA_ADMIN_EMAIL cannot be the first administrator's email address: it is not a single email address")
	}
	if err := emailaddress.CheckFormat(email); err != nil {
		return errs.Wrap(err, "GOIABADA_ADMIN_EMAIL cannot be the first administrator's email address")
	}
	return nil
}

// checkAppName refuses an app name the general settings save would refuse, under the one rule both
// apply, naming the variable it came from. Checked before anything is generated or written, so the
// database stays empty for the next start, with the variable fixed; without it a name over 32
// characters, or of spaces alone, seeded, and every authenticator enrolment then failed with a 500
// until an administrator shortened it (#646 decision 3). appName is already trimmed and never
// blank: an unset variable means the default.
func checkAppName(appName string) error {
	if _, err := accountvalidation.ValidateAppName(appName); err != nil {
		return errs.Wrap(err, "GOIABADA_APPNAME cannot be the app name")
	}
	return nil
}

// checkAdminPassword refuses an admin password the first administrator may not have, under the
// one rule core defines for it, naming the variable it came from: an operator reading the
// refusal has only the startup log to go on. The seed is the one path that hashes a password no
// validator has seen, so without this a password bcrypt cannot hash surfaced as a hashing failure,
// and before #409 not at all, and any weak one, changeme included, seeded (#500).
func checkAdminPassword(password, adminEmail, appName, username string) error {
	if err := adminpassword.Check(password, adminEmail, appName, username); err != nil {
		return errs.Wrap(err, "GOIABADA_ADMIN_PASSWORD cannot be the first administrator's password")
	}
	return nil
}

// checkAdminConsoleClientSecret refuses a GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET that fails
// clientsecret.ValidateSecret's permitted length and alphabet check, naming the variable for an
// operator reading the startup log. Ordinary client authentication saves in the Admin API and
// staged rotation (`rotate-admin-console-secret prepare`) apply the same format rule (#952,
// #1033).
func checkAdminConsoleClientSecret(secret string) error {
	if err := clientsecret.ValidateSecret(secret); err != nil {
		return errs.Wrap(err, "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET cannot be the admin console's client secret")
	}
	return nil
}
