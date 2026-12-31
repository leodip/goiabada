package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// settingsSaveTx is the transaction the stubbed settings saves run in, so an expectation on it
// tells a write inside the save's transaction from one made outside any.
var settingsSaveTx = &sql.Tx{}

// settingsRowAsTheRequestLoadedIt answers the save's read under its lock with a copy of the
// settings on the request's context: the row as stored when nothing saved since the request
// loaded it.
func settingsRowAsTheRequestLoadedIt(ctx context.Context, _ *sql.Tx, _ int64) (*record.Settings, error) {
	loaded, ok := reqctx.SettingsFrom(ctx)
	if !ok {
		return nil, errors.New("no settings on the request's context")
	}
	stored := *loaded
	stored.SMTPPasswordEncrypted = bytes.Clone(loaded.SMTPPasswordEncrypted)
	stored.TurnstileSecretKeyEncrypted = bytes.Clone(loaded.TurnstileSecretKeyEncrypted)
	return &stored, nil
}

// expectSettingsSave stubs the transaction of one settings save: the row lock and the read under
// it, on settingsSaveTx, the read answering the row the request loaded. The test stubs the
// UpdateSettings it expects on settingsSaveTx itself.
func expectSettingsSave(database *datamocks.Database) {
	datamocks.ExpectRunInTransaction(database, settingsSaveTx)
	database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, mock.Anything).Return(nil).Once()
	database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, mock.Anything).
		RunAndReturn(settingsRowAsTheRequestLoadedIt).Once()
}

// allowSettingsSave is expectSettingsSave for a helper whose cases answer before the save as often
// as they reach it, so none of the three is required.
func allowSettingsSave(database *datamocks.Database) {
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error { return fn(settingsSaveTx) }).Maybe()
	database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, mock.Anything).Return(nil).Maybe()
	database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, mock.Anything).
		RunAndReturn(settingsRowAsTheRequestLoadedIt).Maybe()
}

// settingsSectionSaveDatabase combines every settings section handler's narrow database port so
// settings_save_test.go can run all sections through one table.
type settingsSectionSaveDatabase interface {
	settingsRememberBrowserDatabase
	settingsSignInMethodsDatabase
}

// settingsSectionSave is one of the nine settings writes, with a body its handler accepts and the
// columns that section owns.
type settingsSectionSave struct {
	name    string
	path    string
	body    func(t *testing.T) string
	handler func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler
	owns    []string
}

func settingsSectionSaves() []settingsSectionSave {
	return []settingsSectionSave{
		{
			name: "general",
			path: "/api/v1/admin/settings/general",
			body: func(*testing.T) string {
				return `{"appName":"Mine","issuer":"https://before.example","passwordPolicy":"medium",` +
					`"selfRegistrationEnabled":false,"selfRegistrationRequiresEmailVerification":false,` +
					`"dynamicClientRegistrationEnabled":false,"pkceRequired":false,"implicitFlowEnabled":false,` +
					`"resourceOwnerPasswordCredentialsEnabled":false,"accountDeletionEnabled":false,"accountHubEnabled":false}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsGeneralPut(database, auditLogger, "http://localhost:9090")
			},
			owns: []string{"AppName", "Issuer", "SelfRegistrationEnabled", "SelfRegistrationRequiresEmailVerification",
				"DynamicClientRegistrationEnabled", "PasswordPolicy", "PKCERequired", "ImplicitFlowEnabled",
				"ResourceOwnerPasswordCredentialsEnabled", "AccountDeletionEnabled", "AccountHubEnabled"},
		},
		{
			name: "email, enabled",
			path: "/api/v1/admin/settings/email",
			body: func(t *testing.T) string { return emailSettingsBody(t, true, listeningSMTPPort(t)) },
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsEmailPut(database, accountvalidation.NewEmailValidator(nil), auditLogger, testDataCipher)
			},
			owns: emailSectionColumns,
		},
		{
			name: "email, disabled",
			path: "/api/v1/admin/settings/email",
			body: func(t *testing.T) string { return emailSettingsBody(t, false, 0) },
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsEmailPut(database, accountvalidation.NewEmailValidator(nil), auditLogger, testDataCipher)
			},
			owns: emailSectionColumns,
		},
		{
			name: "sessions",
			path: "/api/v1/admin/settings/sessions",
			body: func(*testing.T) string {
				return `{"userSessionIdleTimeoutInSeconds":3000,"userSessionMaxLifetimeInSeconds":86000,"maxUserSessionsPerUser":7,"keepSignedIn":"always","keepSignedInIdleTimeoutInSeconds":604800,"keepSignedInMaxLifetimeInSeconds":2592000}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsSessionsPut(database, auditLogger)
			},
			owns: []string{"UserSessionIdleTimeoutInSeconds", "UserSessionMaxLifetimeInSeconds", "MaxUserSessionsPerUser",
				"KeepSignedIn", "KeepSignedInIdleTimeoutInSeconds", "KeepSignedInMaxLifetimeInSeconds"},
		},
		{
			name: "remember browser",
			path: "/api/v1/admin/settings/remember-browser",
			body: func(*testing.T) string {
				return `{"enabled":true,"lifetimeDays":60,"adminVerification":"selective"}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsRememberBrowserPut(database, auditLogger)
			},
			owns: []string{"RememberBrowserEnabled", "RememberBrowserLifetimeDays", "AdminVerification"},
		},
		{
			name: "sign-in methods",
			path: "/api/v1/admin/settings/sign-in-methods",
			body: func(*testing.T) string {
				return `{"level1":["pwd"],"level2":["otp"]}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsSignInMethodsPut(database, auditLogger)
			},
			owns: []string{"SignInMethodsLevel1", "SignInMethodsLevel2"},
		},
		{
			name: "tokens",
			path: "/api/v1/admin/settings/tokens",
			body: func(*testing.T) string {
				return `{"tokenExpirationInSeconds":900,"refreshTokenOfflineIdleTimeoutInSeconds":4000,` +
					`"refreshTokenOfflineMaxLifetimeInSeconds":9000,"includeOpenIDConnectClaimsInAccessToken":false,` +
					`"includeOpenIDConnectClaimsInIdToken":false}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsTokensPut(database, auditLogger)
			},
			owns: []string{"TokenExpirationInSeconds", "RefreshTokenOfflineIdleTimeoutInSeconds",
				"RefreshTokenOfflineMaxLifetimeInSeconds", "IncludeOpenIDConnectClaimsInAccessToken",
				"IncludeOpenIDConnectClaimsInIDToken"},
		},
		{
			name: "audit logs",
			path: "/api/v1/admin/settings/audit-logs",
			body: func(*testing.T) string {
				return `{"auditLogsInConsoleEnabled":false,"auditLogsInDatabaseEnabled":false,"auditLogRetentionDays":12}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsAuditLogsPut(database, auditLogger)
			},
			owns: []string{"AuditLogsInConsoleEnabled", "AuditLogsInDatabaseEnabled", "AuditLogRetentionDays"},
		},
		{
			name: "turnstile",
			path: "/api/v1/admin/settings/turnstile",
			body: func(*testing.T) string {
				return `{"turnstileEnabled":true,"turnstileSiteKey":"saved-site-key","turnstileSecretKey":"saved-secret-key"}`
			},
			handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
				return HandleSettingsTurnstilePut(database, auditLogger, testDataCipher, acceptingSecretKeyChecker())
			},
			owns: []string{"TurnstileEnabled", "TurnstileSiteKey", "TurnstileSecretKeyEncrypted"},
		},
	}
}

var emailSectionColumns = []string{"SMTPEnabled", "SMTPHost", "SMTPPort", "SMTPEncryption", "SMTPUsername",
	"SMTPPasswordEncrypted", "SMTPFromName", "SMTPFromEmail"}

// settingsAsTheRequestLoadedThem is the row each save's request started with.
func settingsAsTheRequestLoadedThem() record.Settings {
	before := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return record.Settings{
		ID:                                      1,
		CreatedAt:                               sql.NullTime{Time: before, Valid: true},
		UpdatedAt:                               sql.NullTime{Time: before, Valid: true},
		AppName:                                 "Before",
		Issuer:                                  "https://before.example",
		PasswordPolicy:                          record.PasswordPolicyLow,
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
		UserSessionIdleTimeoutInSeconds:         600,
		UserSessionMaxLifetimeInSeconds:         3600,
		MaxUserSessionsPerUser:                  20,
		KeepSignedIn:                            record.KeepSignedInAsk,
		KeepSignedInIdleTimeoutInSeconds:        7200,
		KeepSignedInMaxLifetimeInSeconds:        86400,
		RememberBrowserEnabled:                  false,
		RememberBrowserLifetimeDays:             14,
		AdminVerification:                       record.AdminTrust,
		SignInMethodsLevel1:                     `["pwd","before"]`,
		SignInMethodsLevel2:                     `["otp","before"]`,
		SMTPHost:                                "before.example.test",
		SMTPPort:                                25,
		SMTPUsername:                            "before",
		SMTPFromName:                            "Before",
		SMTPFromEmail:                           "before@example.test",
		SMTPEncryption:                          "none",
		TurnstileSiteKey:                        "before-site-key",
		AuditLogRetentionDays:                   30,
		DefaultBrandID:                          sql.NullInt64{Int64: 1, Valid: true},
	}
}

// settingsSavedMeanwhile is the same row after saves of every section committed since the request
// loaded it: every column but the id differs from settingsAsTheRequestLoadedThem.
func settingsSavedMeanwhile() record.Settings {
	meanwhile := time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)
	return record.Settings{
		ID:               1,
		CreatedAt:        sql.NullTime{Time: meanwhile, Valid: true},
		UpdatedAt:        sql.NullTime{Time: meanwhile, Valid: true},
		AppName:          "Meanwhile",
		Issuer:           "https://meanwhile.example",
		PasswordPolicy:   record.PasswordPolicyHigh,
		SignInIdentifier: "email", EmailCollection: "required", SelfRegistrationEnabled: true,
		SelfRegistrationRequiresEmailVerification: true,
		TokenExpirationInSeconds:                  301,
		RefreshTokenOfflineIdleTimeoutInSeconds:   1801,
		RefreshTokenOfflineMaxLifetimeInSeconds:   7201,
		UserSessionIdleTimeoutInSeconds:           601,
		UserSessionMaxLifetimeInSeconds:           3601,
		IncludeOpenIDConnectClaimsInAccessToken:   true,
		IncludeOpenIDConnectClaimsInIDToken:       true,
		MaxUserSessionsPerUser:                    21,
		KeepSignedIn:                              record.KeepSignedInNever,
		KeepSignedInIdleTimeoutInSeconds:          7201,
		KeepSignedInMaxLifetimeInSeconds:          86401,
		RememberBrowserEnabled:                    true,
		RememberBrowserLifetimeDays:               45,
		AdminVerification:                         record.AdminVerifyAtEntry,
		SignInMethodsLevel1:                       `["pwd","meanwhile"]`,
		SignInMethodsLevel2:                       `["otp","meanwhile"]`,
		AESEncryptionKeyLegacy:                    []byte("legacy"),
		SMTPHost:                                  "meanwhile.example.test",
		SMTPPort:                                  2525,
		SMTPUsername:                              "meanwhile",
		SMTPPasswordEncrypted:                     []byte("meanwhile-ciphertext"),
		SMTPFromName:                              "Meanwhile",
		SMTPFromEmail:                             "meanwhile@example.test",
		SMTPEncryption:                            "starttls",
		SMTPEnabled:                               true,
		TurnstileEnabled:                          true,
		TurnstileSiteKey:                          "meanwhile-site-key",
		TurnstileSecretKeyEncrypted:               []byte("meanwhile-turnstile-ciphertext"),
		DynamicClientRegistrationEnabled:          true,
		PKCERequired:                              true,
		ImplicitFlowEnabled:                       true,
		ResourceOwnerPasswordCredentialsEnabled:   true,
		AccountDeletionEnabled:                    true,
		AccountHubEnabled:                         true,
		AuditLogsInConsoleEnabled:                 true,
		AuditLogsInDatabaseEnabled:                true,
		AuditLogRetentionDays:                     31,
		LastCleanupAt:                             sql.NullTime{Time: meanwhile, Valid: true},
		DefaultBrandID:                            sql.NullInt64{Int64: 2, Valid: true},
	}
}

// serveSectionSave runs one section's save as an authserver:manage caller whose request loaded
// loaded.
func serveSectionSave(save settingsSectionSave, database settingsSectionSaveDatabase, auditLogger AuditLogger,
	body string, loaded record.Settings) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, save.path, strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &loaded))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
	rr := httptest.NewRecorder()
	save.handler(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

// The two rows the next test runs between differ in every column but the id, or a column the test
// says survives could be one the save wrote back unchanged.
func TestSettingsSectionSaves_TheTwoRowsDifferInEveryColumn(t *testing.T) {
	loaded, meanwhile := settingsAsTheRequestLoadedThem(), settingsSavedMeanwhile()
	lv, mv := reflect.ValueOf(loaded), reflect.ValueOf(meanwhile)
	for i := 0; i < lv.NumField(); i++ {
		name := lv.Type().Field(i).Name
		if name == "ID" {
			continue
		}
		assert.False(t, reflect.DeepEqual(lv.Field(i).Interface(), mv.Field(i).Interface()),
			"%s is the same in both rows", name)
	}
}

// Each section's save writes its own columns onto the row as stored when it runs, read under the
// row's lock inside its transaction, so a save of another section committed since its request
// loaded the settings is kept rather than written back over from that copy (#407).
func TestSettingsSectionSaves_EverySaveKeepsWhatOtherSectionsSavedMeanwhile(t *testing.T) {
	for _, save := range settingsSectionSaves() {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

			datamocks.ExpectRunInTransaction(database, settingsSaveTx)
			var steps []string
			database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).
				Run(func(context.Context, *sql.Tx, int64) { steps = append(steps, "acquire") }).Return(nil).Once()
			database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
				RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
					steps = append(steps, "read")
					stored := settingsSavedMeanwhile()
					return &stored, nil
				}).Once()
			if save.name == "sign-in methods" {
				database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Once()
			}
			var saved record.Settings
			database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).
				Run(func(_ context.Context, _ *sql.Tx, settings *record.Settings) {
					steps = append(steps, "write")
					saved = *settings
				}).Return(nil).Once()

			rr := serveSectionSave(save, database, auditLogger, save.body(t), settingsAsTheRequestLoadedThem())

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, []string{"acquire", "read", "write"}, steps)
			owns := map[string]bool{}
			for _, column := range save.owns {
				owns[column] = true
			}
			meanwhile := settingsSavedMeanwhile()
			sv, mv := reflect.ValueOf(saved), reflect.ValueOf(meanwhile)
			for i := 0; i < sv.NumField(); i++ {
				name := sv.Type().Field(i).Name
				if owns[name] {
					continue
				}
				assert.Equal(t, mv.Field(i).Interface(), sv.Field(i).Interface(),
					"the %s save wrote %s back from the copy its request loaded", save.name, name)
			}
		})
	}
}

// A save whose transaction fails answers 500 and records nothing.
func TestSettingsSectionSaves_AFailedTransactionRecordsNothing(t *testing.T) {
	for _, save := range settingsSectionSaves() {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			datamocks.ExpectRunInTransaction(database, settingsSaveTx)
			database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).
				Return(errors.New("lock wait timeout")).Once()

			rr := serveSectionSave(save, database, auditLogger, save.body(t), settingsAsTheRequestLoadedThem())

			assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			database.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A kept SMTP password is the one the request's host check read, not the one the save reads under
// its lock: a save of another host and its password committed meanwhile must not have that
// password sent to this save's host (#410 decision 2). It is that password sealed anew under the
// data key (#492 decision 10).
func TestSettingsEmailPut_AKeptPasswordIsTheOneTheHostCheckRead(t *testing.T) {
	forElsewhere, err := testDataCipher.Encrypt("the-password-for-elsewhere")
	require.NoError(t, err)
	forThisHost, err := testDataCipher.Encrypt("the-password-for-this-host")
	require.NoError(t, err)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
	datamocks.ExpectRunInTransaction(database, settingsSaveTx)
	database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Once()
	database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
		RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
			stored := settingsAsTheRequestLoadedThem()
			stored.SMTPHost = "elsewhere.example.test"
			stored.SMTPPasswordEncrypted = forElsewhere
			return &stored, nil
		}).Once()
	var saved record.Settings
	database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).
		Run(func(_ context.Context, _ *sql.Tx, settings *record.Settings) { saved = *settings }).Return(nil).Once()

	loaded := settingsAsTheRequestLoadedThem()
	loaded.SMTPHost = "127.0.0.1"
	loaded.SMTPPasswordEncrypted = forThisHost
	save := settingsSectionSaves()[1]
	rr := serveSectionSave(save, database, auditLogger, save.body(t), loaded)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, "127.0.0.1", saved.SMTPHost)
	password, err := testDataCipher.Decrypt(saved.SMTPPasswordEncrypted)
	require.NoError(t, err)
	assert.Equal(t, "the-password-for-this-host", password)
}

// A kept Turnstile secret key is the one the request's site key check read, not the one the save
// reads under its lock: a save of another site key and its secret key, the challenge left on,
// committed meanwhile must not leave this save's site key paired with that widget's secret key (#642
// decision 11). It is that secret key sealed anew under the data key (#492 decision 10).
func TestSettingsTurnstilePut_AKeptSecretKeyIsTheOneTheSiteKeyCheckRead(t *testing.T) {
	anotherWidgets, err := testDataCipher.Encrypt("another-widget-secret-key")
	require.NoError(t, err)
	thisWidgets, err := testDataCipher.Encrypt("this-widget-secret-key")
	require.NoError(t, err)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
	datamocks.ExpectRunInTransaction(database, settingsSaveTx)
	database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Once()
	database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
		RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
			stored := settingsAsTheRequestLoadedThem()
			stored.TurnstileEnabled = true
			stored.TurnstileSiteKey = "another-widget-site-key"
			stored.TurnstileSecretKeyEncrypted = anotherWidgets
			return &stored, nil
		}).Once()
	var saved record.Settings
	database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).
		Run(func(_ context.Context, _ *sql.Tx, settings *record.Settings) { saved = *settings }).Return(nil).Once()

	loaded := settingsAsTheRequestLoadedThem()
	loaded.TurnstileEnabled = true
	loaded.TurnstileSiteKey = "this-widget-site-key"
	loaded.TurnstileSecretKeyEncrypted = thisWidgets
	save := settingsSectionSave{
		name: "turnstile, keeping the secret key",
		path: "/api/v1/admin/settings/turnstile",
		handler: func(database settingsSectionSaveDatabase, auditLogger AuditLogger) http.Handler {
			return HandleSettingsTurnstilePut(database, auditLogger, testDataCipher, acceptingSecretKeyChecker())
		},
	}
	rr := serveSectionSave(save, database, auditLogger,
		`{"turnstileEnabled":true,"turnstileSiteKey":"this-widget-site-key"}`, loaded)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, "this-widget-site-key", saved.TurnstileSiteKey)
	secretKey, err := testDataCipher.Decrypt(saved.TurnstileSecretKeyEncrypted)
	require.NoError(t, err)
	assert.Equal(t, "this-widget-secret-key", secretKey)
}

// lockingSettingsStore is one settings row behind a row lock, as an engine holds it: taken by
// AcquireSettingsRow and released when the transaction that took it ends.
type lockingSettingsStore struct {
	rowLock sync.Mutex

	mu      sync.Mutex
	row     record.Settings
	holders map[*sql.Tx]bool
}

func (s *lockingSettingsStore) RunInTransaction(_ context.Context, fn func(tx *sql.Tx) error) error {
	tx := &sql.Tx{}
	err := fn(tx)
	s.mu.Lock()
	held := s.holders[tx]
	delete(s.holders, tx)
	s.mu.Unlock()
	if held {
		s.rowLock.Unlock()
	}
	return err
}

func (s *lockingSettingsStore) AcquireSettingsRow(_ context.Context, tx *sql.Tx, _ int64) error {
	s.rowLock.Lock()
	s.mu.Lock()
	s.holders[tx] = true
	s.mu.Unlock()
	return nil
}

func (s *lockingSettingsStore) GetSettingsByID(_ context.Context, _ *sql.Tx, _ int64) (*record.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := s.row
	return &stored, nil
}

func (s *lockingSettingsStore) UpdateSettings(_ context.Context, _ *sql.Tx, settings *record.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.row = *settings
	return nil
}

func (s *lockingSettingsStore) DeleteAllRememberedBrowsers(context.Context, *sql.Tx) (int64, error) {
	return 0, nil
}

func (s *lockingSettingsStore) CapRememberedBrowserExpiries(context.Context, *sql.Tx, int) (int64, error) {
	return 0, nil
}

func (s *lockingSettingsStore) GetAllClients(context.Context, *sql.Tx) ([]record.Client, error) {
	return nil, nil
}

func (s *lockingSettingsStore) GetUserByIDForUpdate(context.Context, *sql.Tx, int64) (*record.User, error) {
	return nil, nil
}

func (s *lockingSettingsStore) GetClientByClientIdentifier(context.Context, *sql.Tx, string) (*record.Client, error) {
	return nil, nil
}

func (s *lockingSettingsStore) GetClientByIDForPolicyShare(context.Context, *sql.Tx, int64) (*record.Client, error) {
	return nil, nil
}

// Saves of different sections whose requests all loaded the row before any of them wrote, run at
// once, each keep their change: none is written back over from a copy loaded before it. Run under
// the race tier (./run-tests.sh --type modules --race), which is what checks the saves share
// nothing but the row's lock (#407).
func TestSettingsSectionSaves_ConcurrentSavesOfDifferentSectionsAllSurvive(t *testing.T) {
	saves := settingsSectionSaves()
	concurrent := []settingsSectionSave{saves[0], saves[3], saves[4], saves[5], saves[6], saves[7], saves[8]}

	for round := 0; round < 10; round++ {
		store := &lockingSettingsStore{row: settingsAsTheRequestLoadedThem(), holders: map[*sql.Tx]bool{}}
		auditLogger := handlersmocks.NewAuditLogger(t)
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

		start := make(chan struct{})
		codes := make([]int, len(concurrent))
		var wg sync.WaitGroup
		for i, save := range concurrent {
			body := save.body(t)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				codes[i] = serveSectionSave(save, store, auditLogger, body, settingsAsTheRequestLoadedThem()).Code
			}()
		}
		close(start)
		wg.Wait()

		for i, code := range codes {
			require.Equal(t, http.StatusOK, code, "round %d: the %s save", round, concurrent[i].name)
		}
		row := store.row
		assert.Equal(t, "Mine", row.AppName, "round %d: the general save was lost", round)
		assert.Equal(t, record.PasswordPolicyMedium, row.PasswordPolicy, "round %d: the general save was lost", round)
		assert.Equal(t, 7, row.MaxUserSessionsPerUser, "round %d: the sessions save was lost", round)
		assert.Equal(t, record.KeepSignedInAlways, row.KeepSignedIn, "round %d: the sessions save was lost", round)
		assert.Equal(t, 3000, row.UserSessionIdleTimeoutInSeconds, "round %d: the sessions save was lost", round)
		assert.True(t, row.RememberBrowserEnabled, "round %d: the remember browser save was lost", round)
		assert.Equal(t, 60, row.RememberBrowserLifetimeDays, "round %d: the remember browser save was lost", round)
		assert.Equal(t, `["pwd"]`, row.SignInMethodsLevel1, "round %d: the sign-in methods save was lost", round)
		assert.Equal(t, `["otp"]`, row.SignInMethodsLevel2, "round %d: the sign-in methods save was lost", round)
		assert.Equal(t, 900, row.TokenExpirationInSeconds, "round %d: the tokens save was lost", round)
		assert.Equal(t, 12, row.AuditLogRetentionDays, "round %d: the audit log save was lost", round)
		assert.Equal(t, "saved-site-key", row.TurnstileSiteKey, "round %d: the turnstile save was lost", round)
	}
}

// settingsSectionReplaced is what each section that records the values it replaced logs of them,
// computed from the row the save wrote onto. The other sections log only their new values.
var settingsSectionReplaced = map[string]func(stored record.Settings) map[string]interface{}{
	"sessions": func(stored record.Settings) map[string]interface{} {
		return map[string]interface{}{"old": sessionsSettingsAuditValues(&stored)}
	},
	"remember browser": func(stored record.Settings) map[string]interface{} {
		return map[string]interface{}{"old": map[string]interface{}{
			"enabled":            stored.RememberBrowserEnabled,
			"lifetime_days":      stored.RememberBrowserLifetimeDays,
			"admin_verification": stored.AdminVerification,
		}}
	},
	"sign-in methods": func(_ record.Settings) map[string]interface{} {
		return map[string]interface{}{"old": map[string]interface{}{
			"level1":         []string{"pwd"},
			"level2":         []string{"otp"},
			"invalid_levels": []int{1, 2},
		}}
	},
	"tokens": func(stored record.Settings) map[string]interface{} {
		return map[string]interface{}{"old": map[string]interface{}{
			"token_expiration_in_seconds":                    stored.TokenExpirationInSeconds,
			"refresh_token_offline_idle_timeout_in_seconds":  stored.RefreshTokenOfflineIdleTimeoutInSeconds,
			"refresh_token_offline_max_lifetime_in_seconds":  stored.RefreshTokenOfflineMaxLifetimeInSeconds,
			"include_open_id_connect_claims_in_access_token": stored.IncludeOpenIDConnectClaimsInAccessToken,
			"include_open_id_connect_claims_in_id_token":     stored.IncludeOpenIDConnectClaimsInIDToken,
		}}
	},
	"turnstile": func(stored record.Settings) map[string]interface{} {
		return map[string]interface{}{"old": map[string]interface{}{
			"turnstile_enabled":        stored.TurnstileEnabled,
			"turnstile_site_key":       stored.TurnstileSiteKey,
			"has_turnstile_secret_key": len(stored.TurnstileSecretKeyEncrypted) > 0,
		}}
	},
}

// The values a save records as replaced are the row's as read under its lock, which is what it
// wrote over, not the copy its request loaded: a save of the same section committed meanwhile
// changed them, and recording the request's copy would name values the row no longer held (#407).
func TestSettingsSectionSaves_TheAuditRecordsTheValuesTheSaveReplaced(t *testing.T) {
	for _, save := range settingsSectionSaves() {
		replaced, records := settingsSectionReplaced[save.name]
		if !records {
			continue
		}
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logged := recordLoggedEvents(auditLogger)
			datamocks.ExpectRunInTransaction(database, settingsSaveTx)
			database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Once()
			database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
				RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
					stored := settingsSavedMeanwhile()
					return &stored, nil
				}).Once()
			if save.name == "sign-in methods" {
				database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Once()
			}
			database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).Return(nil).Once()

			rr := serveSectionSave(save, database, auditLogger, save.body(t), settingsAsTheRequestLoadedThem())

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.Len(t, *logged, 1)
			details := (*logged)[0].details
			for key, want := range replaced(settingsSavedMeanwhile()) {
				assert.Equal(t, want, details[key], "the %s save recorded %s from the copy its request loaded", save.name, key)
			}
		})
	}
}

// The engine reruns a transaction's body when it aborts it as a deadlock victim, so a save's apply
// runs once per attempt, each on that attempt's own read. What the save writes and what it records
// is the committed attempt's: its write carries the other sections as that attempt read them, and
// the values it records as replaced are that attempt's, not the aborted one's (#407).
func TestSettingsSectionSaves_ARerunBodyWritesAndRecordsTheCommittedAttempt(t *testing.T) {
	for _, save := range settingsSectionSaves() {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logged := recordLoggedEvents(auditLogger)
			datamocks.ExpectRunInTransactionRerun(database, settingsSaveTx)
			database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Times(2)
			// The aborted attempt reads the row as the request loaded it; the committed one reads it
			// after saves of every section committed between the two.
			reads := 0
			database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
				RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
					reads++
					stored := settingsAsTheRequestLoadedThem()
					if reads > 1 {
						stored = settingsSavedMeanwhile()
					}
					return &stored, nil
				}).Times(2)
			if save.name == "sign-in methods" {
				database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Twice()
			}
			var writes []record.Settings
			database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).
				Run(func(_ context.Context, _ *sql.Tx, settings *record.Settings) { writes = append(writes, *settings) }).
				Return(nil).Times(2)

			rr := serveSectionSave(save, database, auditLogger, save.body(t), settingsAsTheRequestLoadedThem())

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.Len(t, writes, 2)
			owns := map[string]bool{}
			for _, column := range save.owns {
				owns[column] = true
			}
			meanwhile := settingsSavedMeanwhile()
			cv, mv := reflect.ValueOf(writes[1]), reflect.ValueOf(meanwhile)
			for i := 0; i < cv.NumField(); i++ {
				name := cv.Type().Field(i).Name
				if owns[name] {
					continue
				}
				assert.Equal(t, mv.Field(i).Interface(), cv.Field(i).Interface(),
					"the committed attempt of the %s save wrote %s from the aborted attempt's read", save.name, name)
			}
			require.Len(t, *logged, 1, "one record, for the committed attempt")
			if replaced, records := settingsSectionReplaced[save.name]; records {
				details := (*logged)[0].details
				for key, want := range replaced(meanwhile) {
					assert.Equal(t, want, details[key], "the %s save recorded %s from the aborted attempt", save.name, key)
				}
			}
		})
	}
}

// settingsSaveStore is a settingsSaveDatabase whose read answers row, nil for a row that is not
// there, and which counts the writes it is asked for.
type settingsSaveStore struct {
	row    *record.Settings
	writes int
}

func (s *settingsSaveStore) RunInTransaction(_ context.Context, fn func(tx *sql.Tx) error) error {
	return fn(settingsSaveTx)
}

func (s *settingsSaveStore) AcquireSettingsRow(context.Context, *sql.Tx, int64) error { return nil }

func (s *settingsSaveStore) GetSettingsByID(context.Context, *sql.Tx, int64) (*record.Settings, error) {
	if s.row == nil {
		return nil, nil
	}
	stored := *s.row
	return &stored, nil
}

func (s *settingsSaveStore) UpdateSettings(context.Context, *sql.Tx, *record.Settings) error {
	s.writes++
	return nil
}

// A settings row that is gone by the time the save reads it under its lock is an error, and
// nothing is applied or written: the lock holds no row, and writing would update none.
func TestSaveSettingsSection_ARowThatIsGoneWritesNothing(t *testing.T) {
	store := &settingsSaveStore{}
	applied := false

	saved, err := saveSettingsSection(context.Background(), store, 1, func(*record.Settings) { applied = true })

	require.Error(t, err)
	assert.Nil(t, saved)
	assert.False(t, applied, "the section was applied to a row that is not there")
	assert.Zero(t, store.writes, "a save wrote a row that is not there")
}
