package datatests

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
)

func TestCreateSettings(t *testing.T) {
	settings := &record.Settings{
		AppName:                 "TestApp",
		Issuer:                  "https://test.com",
		PasswordPolicy:          record.PasswordPolicyMedium,
		SelfRegistrationEnabled: true,
		SelfRegistrationRequiresEmailVerification: true,
		TokenExpirationInSeconds:                  3600,
		RefreshTokenOfflineIdleTimeoutInSeconds:   86400,
		RefreshTokenOfflineMaxLifetimeInSeconds:   604800,
		UserSessionIdleTimeoutInSeconds:           1800,
		UserSessionMaxLifetimeInSeconds:           43200,
		MaxUserSessionsPerUser:                    35,
		KeepSignedIn:                              record.KeepSignedInNever,
		KeepSignedInIdleTimeoutInSeconds:          86400,
		KeepSignedInMaxLifetimeInSeconds:          604800,
		// Off and 14 days, against the columns' defaults of on and 30, so reading back shows the
		// insert wrote both columns.
		RememberBrowserEnabled:      false,
		RememberBrowserLifetimeDays: 14,
		// Non-default against the column's default of "trust".
		AdminVerification:   record.AdminSelective,
		SignInMethodsLevel1: `["passkey","pwd"]`,
		SignInMethodsLevel2: `["webauthn","otp"]`,
		// Off, against the columns' defaults of on, so reading them back shows the insert wrote them.
		AccountDeletionEnabled:                  false,
		AccountHubEnabled:                       false,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		IncludeOpenIDConnectClaimsInIDToken:     true,
		AESEncryptionKeyLegacy:                  []byte("testaes"),
		SMTPHost:                                "smtp.test.com",
		SMTPPort:                                587,
		SMTPUsername:                            "testuser",
		SMTPPasswordEncrypted:                   []byte("testpassword"),
		SMTPFromName:                            "Test Sender",
		SMTPFromEmail:                           "sender@test.com",
		SMTPEncryption:                          "starttls",
		SMTPEnabled:                             true,
		TurnstileEnabled:                        true,
		TurnstileSiteKey:                        "1x00000000000000000000AA",
		TurnstileSecretKeyEncrypted:             []byte("testturnstilesecret"),
		DynamicClientRegistrationEnabled:        true,
		PKCERequired:                            true,
		ImplicitFlowEnabled:                     true,
		ResourceOwnerPasswordCredentialsEnabled: true,
	}

	err := database.CreateSettings(context.Background(), nil, settings)
	if err != nil {
		t.Fatalf("Failed to create settings: %v", err)
	}

	if settings.ID == 0 {
		t.Error("Expected non-zero ID after creation")
	}
	if !settings.CreatedAt.Valid || settings.CreatedAt.Time.IsZero() {
		t.Error("Expected CreatedAt to be set")
	}
	if !settings.UpdatedAt.Valid || settings.UpdatedAt.Time.IsZero() {
		t.Error("Expected UpdatedAt to be set")
	}

	retrievedSettings, err := database.GetSettingsByID(context.Background(), nil, settings.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve created settings: %v", err)
	}

	compareSettings(t, settings, retrievedSettings)
}

func TestUpdateSettings(t *testing.T) {
	settings := createTestSettings(t)

	settings.AppName = "UpdatedApp"
	settings.Issuer = "https://updated.com"
	settings.PasswordPolicy = record.PasswordPolicyHigh
	settings.SelfRegistrationEnabled = false
	settings.SelfRegistrationRequiresEmailVerification = false
	settings.TokenExpirationInSeconds = 7200
	settings.RefreshTokenOfflineIdleTimeoutInSeconds = 172800
	settings.RefreshTokenOfflineMaxLifetimeInSeconds = 1209600
	settings.UserSessionIdleTimeoutInSeconds = 3600
	settings.UserSessionMaxLifetimeInSeconds = 86400
	// 0 is no limit, a value of its own: it must be stored as 0, not replaced by the column's
	// default of 20 (#564).
	settings.MaxUserSessionsPerUser = 0
	settings.KeepSignedIn = record.KeepSignedInAlways
	settings.KeepSignedInIdleTimeoutInSeconds = 172800
	settings.KeepSignedInMaxLifetimeInSeconds = 1209600
	// Flip from off/14 to on/60: reading back shows both the update and the read carry both columns.
	settings.RememberBrowserEnabled = true
	settings.RememberBrowserLifetimeDays = 60
	settings.AdminVerification = record.AdminVerifyAtEntry
	settings.SignInMethodsLevel1 = `["pwd","passkey"]`
	settings.SignInMethodsLevel2 = `["otp","webauthn"]`
	// From off to on: read back as on, it shows both the update and the read carry the columns.
	settings.AccountDeletionEnabled = true
	settings.AccountHubEnabled = true
	settings.IncludeOpenIDConnectClaimsInAccessToken = false
	settings.IncludeOpenIDConnectClaimsInIDToken = false
	// AESEncryptionKeyLegacy is migration-only (dont-update); UpdateSettings must
	// leave it unchanged, so we don't modify it here and the comparison below
	// verifies it still equals the created value.
	settings.SMTPHost = "smtp.updated.com"
	settings.SMTPPort = 465
	settings.SMTPUsername = "updateduser"
	settings.SMTPPasswordEncrypted = []byte("updatedpassword")
	settings.SMTPFromName = "Updated Sender"
	settings.SMTPFromEmail = "updated@test.com"
	settings.SMTPEncryption = "ssltls"
	settings.SMTPEnabled = false
	settings.TurnstileEnabled = false
	settings.TurnstileSiteKey = "2x00000000000000000000AB"
	settings.TurnstileSecretKeyEncrypted = []byte("updatedturnstilesecret")
	settings.DynamicClientRegistrationEnabled = false
	settings.PKCERequired = false
	settings.ImplicitFlowEnabled = false
	settings.ResourceOwnerPasswordCredentialsEnabled = false

	time.Sleep(timestampTick)

	err := database.UpdateSettings(context.Background(), nil, settings)
	if err != nil {
		t.Fatalf("Failed to update settings: %v", err)
	}

	updatedSettings, err := database.GetSettingsByID(context.Background(), nil, settings.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve updated settings: %v", err)
	}

	compareSettings(t, settings, updatedSettings)

	if !updatedSettings.UpdatedAt.Time.After(updatedSettings.CreatedAt.Time) {
		t.Error("Expected UpdatedAt to be after CreatedAt")
	}
}

func TestGetSettingsByID(t *testing.T) {
	settings := createTestSettings(t)

	retrievedSettings, err := database.GetSettingsByID(context.Background(), nil, settings.ID)
	if err != nil {
		t.Fatalf("Failed to get settings by ID: %v", err)
	}

	compareSettings(t, settings, retrievedSettings)

	nonExistentSettings, err := database.GetSettingsByID(context.Background(), nil, 99999)
	if err != nil {
		t.Errorf("Expected no error for non-existent settings, got: %v", err)
	}
	if nonExistentSettings != nil {
		t.Errorf("Expected nil for non-existent settings, got settings with ID: %d", nonExistentSettings.ID)
	}
}

func createTestSettings(t *testing.T) *record.Settings {
	t.Helper()
	return createTestSettingsOn(t, database)
}

func createTestSettingsOn(t *testing.T, db data.Database) *record.Settings {
	t.Helper()
	settings := &record.Settings{
		AppName:                 "TestApp",
		Issuer:                  "https://test.com",
		PasswordPolicy:          record.PasswordPolicyMedium,
		SelfRegistrationEnabled: true,
		SelfRegistrationRequiresEmailVerification: true,
		TokenExpirationInSeconds:                  3600,
		RefreshTokenOfflineIdleTimeoutInSeconds:   86400,
		RefreshTokenOfflineMaxLifetimeInSeconds:   604800,
		UserSessionIdleTimeoutInSeconds:           1800,
		UserSessionMaxLifetimeInSeconds:           43200,
		MaxUserSessionsPerUser:                    35,
		KeepSignedIn:                              record.KeepSignedInNever,
		KeepSignedInIdleTimeoutInSeconds:          86400,
		KeepSignedInMaxLifetimeInSeconds:          604800,
		RememberBrowserEnabled:                    false,
		RememberBrowserLifetimeDays:               14,
		AdminVerification:                         record.AdminSelective,
		SignInMethodsLevel1:                       `["passkey","pwd"]`,
		SignInMethodsLevel2:                       `["webauthn","otp"]`,
		AccountDeletionEnabled:                    false,
		AccountHubEnabled:                         false,
		IncludeOpenIDConnectClaimsInAccessToken:   true,
		IncludeOpenIDConnectClaimsInIDToken:       true,
		AESEncryptionKeyLegacy:                    []byte("testaes"),
		SMTPHost:                                  "smtp.test.com",
		SMTPPort:                                  587,
		SMTPUsername:                              "testuser",
		SMTPPasswordEncrypted:                     []byte("testpassword"),
		SMTPFromName:                              "Test Sender",
		SMTPFromEmail:                             "sender@test.com",
		SMTPEncryption:                            "starttls",
		SMTPEnabled:                               true,
		TurnstileEnabled:                          true,
		TurnstileSiteKey:                          "1x00000000000000000000AA",
		TurnstileSecretKeyEncrypted:               []byte("testturnstilesecret"),
		DynamicClientRegistrationEnabled:          true,
		PKCERequired:                              true,
		ImplicitFlowEnabled:                       true,
		ResourceOwnerPasswordCredentialsEnabled:   true,
	}
	err := db.CreateSettings(context.Background(), nil, settings)
	if err != nil {
		t.Fatalf("Failed to create test settings: %v", err)
	}
	return settings
}

func compareSettings(t *testing.T, expected, actual *record.Settings) {
	if actual.AppName != expected.AppName {
		t.Errorf("Expected AppName %s, got %s", expected.AppName, actual.AppName)
	}
	if actual.Issuer != expected.Issuer {
		t.Errorf("Expected Issuer %s, got %s", expected.Issuer, actual.Issuer)
	}
	if actual.PasswordPolicy != expected.PasswordPolicy {
		t.Errorf("Expected PasswordPolicy %v, got %v", expected.PasswordPolicy, actual.PasswordPolicy)
	}
	if actual.SelfRegistrationEnabled != expected.SelfRegistrationEnabled {
		t.Errorf("Expected SelfRegistrationEnabled %v, got %v", expected.SelfRegistrationEnabled, actual.SelfRegistrationEnabled)
	}
	if actual.SelfRegistrationRequiresEmailVerification != expected.SelfRegistrationRequiresEmailVerification {
		t.Errorf("Expected SelfRegistrationRequiresEmailVerification %v, got %v", expected.SelfRegistrationRequiresEmailVerification, actual.SelfRegistrationRequiresEmailVerification)
	}
	if actual.TokenExpirationInSeconds != expected.TokenExpirationInSeconds {
		t.Errorf("Expected TokenExpirationInSeconds %d, got %d", expected.TokenExpirationInSeconds, actual.TokenExpirationInSeconds)
	}
	if actual.RefreshTokenOfflineIdleTimeoutInSeconds != expected.RefreshTokenOfflineIdleTimeoutInSeconds {
		t.Errorf("Expected RefreshTokenOfflineIdleTimeoutInSeconds %d, got %d", expected.RefreshTokenOfflineIdleTimeoutInSeconds, actual.RefreshTokenOfflineIdleTimeoutInSeconds)
	}
	if actual.RefreshTokenOfflineMaxLifetimeInSeconds != expected.RefreshTokenOfflineMaxLifetimeInSeconds {
		t.Errorf("Expected RefreshTokenOfflineMaxLifetimeInSeconds %d, got %d", expected.RefreshTokenOfflineMaxLifetimeInSeconds, actual.RefreshTokenOfflineMaxLifetimeInSeconds)
	}
	if actual.UserSessionIdleTimeoutInSeconds != expected.UserSessionIdleTimeoutInSeconds {
		t.Errorf("Expected UserSessionIdleTimeoutInSeconds %d, got %d", expected.UserSessionIdleTimeoutInSeconds, actual.UserSessionIdleTimeoutInSeconds)
	}
	if actual.UserSessionMaxLifetimeInSeconds != expected.UserSessionMaxLifetimeInSeconds {
		t.Errorf("Expected UserSessionMaxLifetimeInSeconds %d, got %d", expected.UserSessionMaxLifetimeInSeconds, actual.UserSessionMaxLifetimeInSeconds)
	}
	if actual.MaxUserSessionsPerUser != expected.MaxUserSessionsPerUser {
		t.Errorf("Expected MaxUserSessionsPerUser %d, got %d", expected.MaxUserSessionsPerUser, actual.MaxUserSessionsPerUser)
	}
	if actual.KeepSignedIn != expected.KeepSignedIn {
		t.Errorf("Expected KeepSignedIn %q, got %q", expected.KeepSignedIn, actual.KeepSignedIn)
	}
	if actual.KeepSignedInIdleTimeoutInSeconds != expected.KeepSignedInIdleTimeoutInSeconds {
		t.Errorf("Expected KeepSignedInIdleTimeoutInSeconds %d, got %d", expected.KeepSignedInIdleTimeoutInSeconds, actual.KeepSignedInIdleTimeoutInSeconds)
	}
	if actual.KeepSignedInMaxLifetimeInSeconds != expected.KeepSignedInMaxLifetimeInSeconds {
		t.Errorf("Expected KeepSignedInMaxLifetimeInSeconds %d, got %d", expected.KeepSignedInMaxLifetimeInSeconds, actual.KeepSignedInMaxLifetimeInSeconds)
	}
	if actual.RememberBrowserEnabled != expected.RememberBrowserEnabled {
		t.Errorf("Expected RememberBrowserEnabled %v, got %v", expected.RememberBrowserEnabled, actual.RememberBrowserEnabled)
	}
	if actual.RememberBrowserLifetimeDays != expected.RememberBrowserLifetimeDays {
		t.Errorf("Expected RememberBrowserLifetimeDays %d, got %d", expected.RememberBrowserLifetimeDays, actual.RememberBrowserLifetimeDays)
	}
	if actual.AdminVerification != expected.AdminVerification {
		t.Errorf("Expected AdminVerification %q, got %q", expected.AdminVerification, actual.AdminVerification)
	}
	if actual.SignInMethodsLevel1 != expected.SignInMethodsLevel1 {
		t.Errorf("Expected SignInMethodsLevel1 %q, got %q", expected.SignInMethodsLevel1, actual.SignInMethodsLevel1)
	}
	if actual.SignInMethodsLevel2 != expected.SignInMethodsLevel2 {
		t.Errorf("Expected SignInMethodsLevel2 %q, got %q", expected.SignInMethodsLevel2, actual.SignInMethodsLevel2)
	}
	if actual.AccountDeletionEnabled != expected.AccountDeletionEnabled {
		t.Errorf("Expected AccountDeletionEnabled %v, got %v", expected.AccountDeletionEnabled, actual.AccountDeletionEnabled)
	}
	if actual.AccountHubEnabled != expected.AccountHubEnabled {
		t.Errorf("Expected AccountHubEnabled %v, got %v", expected.AccountHubEnabled, actual.AccountHubEnabled)
	}
	if actual.IncludeOpenIDConnectClaimsInAccessToken != expected.IncludeOpenIDConnectClaimsInAccessToken {
		t.Errorf("Expected IncludeOpenIDConnectClaimsInAccessToken %v, got %v", expected.IncludeOpenIDConnectClaimsInAccessToken, actual.IncludeOpenIDConnectClaimsInAccessToken)
	}
	if actual.IncludeOpenIDConnectClaimsInIDToken != expected.IncludeOpenIDConnectClaimsInIDToken {
		t.Errorf("Expected IncludeOpenIDConnectClaimsInIDToken %v, got %v", expected.IncludeOpenIDConnectClaimsInIDToken, actual.IncludeOpenIDConnectClaimsInIDToken)
	}
	if string(actual.AESEncryptionKeyLegacy) != string(expected.AESEncryptionKeyLegacy) {
		t.Errorf("Expected AESEncryptionKeyLegacy %s, got %s", string(expected.AESEncryptionKeyLegacy), string(actual.AESEncryptionKeyLegacy))
	}
	if actual.SMTPHost != expected.SMTPHost {
		t.Errorf("Expected SMTPHost %s, got %s", expected.SMTPHost, actual.SMTPHost)
	}
	if actual.SMTPPort != expected.SMTPPort {
		t.Errorf("Expected SMTPPort %d, got %d", expected.SMTPPort, actual.SMTPPort)
	}
	if actual.SMTPUsername != expected.SMTPUsername {
		t.Errorf("Expected SMTPUsername %s, got %s", expected.SMTPUsername, actual.SMTPUsername)
	}
	if string(actual.SMTPPasswordEncrypted) != string(expected.SMTPPasswordEncrypted) {
		t.Errorf("Expected SMTPPasswordEncrypted %s, got %s", string(expected.SMTPPasswordEncrypted), string(actual.SMTPPasswordEncrypted))
	}
	if actual.SMTPFromName != expected.SMTPFromName {
		t.Errorf("Expected SMTPFromName %s, got %s", expected.SMTPFromName, actual.SMTPFromName)
	}
	if actual.SMTPFromEmail != expected.SMTPFromEmail {
		t.Errorf("Expected SMTPFromEmail %s, got %s", expected.SMTPFromEmail, actual.SMTPFromEmail)
	}
	if actual.SMTPEncryption != expected.SMTPEncryption {
		t.Errorf("Expected SMTPEncryption %s, got %s", expected.SMTPEncryption, actual.SMTPEncryption)
	}
	if actual.SMTPEnabled != expected.SMTPEnabled {
		t.Errorf("Expected SMTPEnabled %v, got %v", expected.SMTPEnabled, actual.SMTPEnabled)
	}
	if actual.TurnstileEnabled != expected.TurnstileEnabled {
		t.Errorf("Expected TurnstileEnabled %v, got %v", expected.TurnstileEnabled, actual.TurnstileEnabled)
	}
	if actual.TurnstileSiteKey != expected.TurnstileSiteKey {
		t.Errorf("Expected TurnstileSiteKey %s, got %s", expected.TurnstileSiteKey, actual.TurnstileSiteKey)
	}
	if string(actual.TurnstileSecretKeyEncrypted) != string(expected.TurnstileSecretKeyEncrypted) {
		t.Errorf("Expected TurnstileSecretKeyEncrypted %s, got %s", string(expected.TurnstileSecretKeyEncrypted), string(actual.TurnstileSecretKeyEncrypted))
	}
	if actual.DynamicClientRegistrationEnabled != expected.DynamicClientRegistrationEnabled {
		t.Errorf("Expected DynamicClientRegistrationEnabled %v, got %v", expected.DynamicClientRegistrationEnabled, actual.DynamicClientRegistrationEnabled)
	}
	if actual.PKCERequired != expected.PKCERequired {
		t.Errorf("Expected PKCERequired %v, got %v", expected.PKCERequired, actual.PKCERequired)
	}
	if actual.ImplicitFlowEnabled != expected.ImplicitFlowEnabled {
		t.Errorf("Expected ImplicitFlowEnabled %v, got %v", expected.ImplicitFlowEnabled, actual.ImplicitFlowEnabled)
	}
	if actual.ResourceOwnerPasswordCredentialsEnabled != expected.ResourceOwnerPasswordCredentialsEnabled {
		t.Errorf("Expected ResourceOwnerPasswordCredentialsEnabled %v, got %v", expected.ResourceOwnerPasswordCredentialsEnabled, actual.ResourceOwnerPasswordCredentialsEnabled)
	}
}
