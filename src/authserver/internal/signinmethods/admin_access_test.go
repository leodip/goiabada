package signinmethods

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testConsoleClient(defaultACR record.ACRLevel) *record.Client {
	return &record.Client{
		ID:                       1,
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          defaultACR,
	}
}

func testAdminAccessRegistry(t *testing.T, holdsPasskey, holdsWebAuthn, holdsEmailCode, holdsPhoneL2 *bool) *Registry {
	t.Helper()
	reg, err := NewRegistryWithDefaults(
		LevelPolicy{Level1: []string{IDPassword}, Level2: []string{IDOTP}},
		Method{
			Protocol: Protocol{
				ID:          IDPassword,
				FactorKinds: FactorKnowledge,
				AMRValues:   []string{oidc.AuthMethodPassword.String()},
			},
			Flow: Flow{
				AllowedLevels:      Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
				Step:               Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:                    "passkey",
				FactorKinds:           FactorPossession | FactorInherence,
				StandaloneMultiFactor: true,
				AMRValues:             []string{"hwk"},
			},
			Flow: Flow{
				AllowedLevels:      Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && holdsPasskey != nil && *holdsPasskey },
				Needs:              Needs{JavaScript: true},
				Step:               Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          "email_code",
				FactorKinds: FactorPossession,
				AMRValues:   []string{"email_code"},
			},
			Flow: Flow{
				AllowedLevels:      Level1,
				RequiresEnrollment: false,
				Held:               func(u *record.User) bool { return u != nil && holdsEmailCode != nil && *holdsEmailCode },
				Needs:              Needs{EmailDelivery: true, EmailAddress: true},
				Step:               Step{State: "level1_email_code", Path: "/auth/email-code"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          IDOTP,
				FactorKinds: FactorPossession,
				AMRValues:   []string{oidc.AuthMethodOTP.String()},
			},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:          Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          IDRecoveryCode,
				FactorKinds: FactorPossession,
				AMRValues:   []string{oidc.AuthMethodRecoveryCode.String()},
			},
			Flow: Flow{
				AccountFallback: true, AllowedLevels: Level2,
			},
		},
		Method{
			Protocol: Protocol{
				ID:          "webauthn",
				FactorKinds: FactorPossession,
				AMRValues:   []string{"hwk"},
			},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && holdsWebAuthn != nil && *holdsWebAuthn },
				Needs:              Needs{JavaScript: true},
				Step:               Step{State: "level2_webauthn", Path: "/auth/webauthn"},
				SetupStep:          Step{State: "level2_webauthn_setup", Path: "/auth/webauthn-setup"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          "sms_code",
				FactorKinds: FactorPossession,
				AMRValues:   []string{"sms"},
			},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && holdsPhoneL2 != nil && *holdsPhoneL2 },
				Needs:              Needs{VerifiedPhone: true},
				Step:               Step{State: "level2_sms", Path: "/auth/sms"},
				SetupStep:          Step{State: "level2_sms_setup", Path: "/auth/sms-setup"},
			},
		},
	)
	require.NoError(t, err)
	return reg
}

func requireAdminAccessError(t *testing.T, err error, wantLevel int, wantReason AdminAccessReason) {
	t.Helper()
	require.Error(t, err)
	var accessErr *AdminAccessError
	require.ErrorAs(t, err, &accessErr, "expected *AdminAccessError, got %T: %v", err, err)
	assert.Equal(t, wantLevel, accessErr.Level)
	assert.Equal(t, wantReason, accessErr.Reason)
}

func TestRegistry_ValidateAdminSignInAccess_ConsoleClientAndUserFailures(t *testing.T) {
	policy := LevelPolicy{Level1: []string{IDPassword}, Level2: []string{IDOTP}}
	settings := &record.Settings{AdminVerification: record.AdminTrust}
	validUser := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: true}

	t.Run("missing user fails closed at level 1", func(t *testing.T) {
		err := Default().ValidateAdminSignInAccess(policy, settings, nil, testConsoleClient(record.ACRLevel2Optional))
		requireAdminAccessError(t, err, 1, AdminAccessReasonUserUnavailable)
	})

	t.Run("disabled user fails closed at level 1", func(t *testing.T) {
		disabled := &record.User{ID: 7, Enabled: false, PasswordHash: "hash", OTPEnabled: true}
		err := Default().ValidateAdminSignInAccess(policy, settings, disabled, testConsoleClient(record.ACRLevel2Optional))
		requireAdminAccessError(t, err, 1, AdminAccessReasonUserUnavailable)
	})

	t.Run("missing console client points to level 1", func(t *testing.T) {
		err := Default().ValidateAdminSignInAccess(policy, settings, validUser, nil)
		requireAdminAccessError(t, err, 1, AdminAccessReasonConsoleClientUnavailable)
	})

	t.Run("disabled console client points to level 1", func(t *testing.T) {
		c := testConsoleClient(record.ACRLevel2Optional)
		c.Enabled = false
		err := Default().ValidateAdminSignInAccess(policy, settings, validUser, c)
		requireAdminAccessError(t, err, 1, AdminAccessReasonConsoleClientUnavailable)
	})

	t.Run("console client without authorization code flow points to level 1", func(t *testing.T) {
		c := testConsoleClient(record.ACRLevel2Optional)
		c.AuthorizationCodeEnabled = false
		err := Default().ValidateAdminSignInAccess(policy, settings, validUser, c)
		requireAdminAccessError(t, err, 1, AdminAccessReasonConsoleClientUnavailable)
	})

	t.Run("console client with unrecognized default ACR points to level 1", func(t *testing.T) {
		c := testConsoleClient(record.ACRLevel("urn:goiabada:unknown"))
		err := Default().ValidateAdminSignInAccess(policy, settings, validUser, c)
		requireAdminAccessError(t, err, 1, AdminAccessReasonConsoleClientUnavailable)
	})

	t.Run("non-console client is refused at level 1", func(t *testing.T) {
		c := testConsoleClient(record.ACRLevel2Optional)
		c.ClientIdentifier = "some-other-client"
		err := Default().ValidateAdminSignInAccess(policy, settings, validUser, c)
		requireAdminAccessError(t, err, 1, AdminAccessReasonConsoleClientUnavailable)
	})

	t.Run("admin without password hash is refused at level 1 even for default policy", func(t *testing.T) {
		noPwd := &record.User{ID: 7, Enabled: true, PasswordHash: "", OTPEnabled: true}
		err := Default().ValidateAdminSignInAccess(policy, settings, noPwd, testConsoleClient(record.ACRLevel2Optional))
		requireAdminAccessError(t, err, 1, AdminAccessReasonLevel1Unusable)
	})

	t.Run("temporary lockout status does not block valid admin", func(t *testing.T) {
		lockedOut := &record.User{
			ID:                     7,
			Enabled:                true,
			PasswordHash:           "hash",
			OTPEnabled:             true,
			OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
		}
		err := Default().ValidateAdminSignInAccess(policy, &record.Settings{AdminVerification: record.AdminSelective},
			lockedOut, testConsoleClient(record.ACRLevel2Optional))
		assert.NoError(t, err)
	})
}

func TestRegistry_ValidateAdminSignInAccess_VerificationModesAndSyntheticMethods(t *testing.T) {
	t.Run("either order offers a held password", func(t *testing.T) {
		holdsPasskey := false
		reg := testAdminAccessRegistry(t, &holdsPasskey, nil, nil, nil)
		user := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: true}
		settings := &record.Settings{AdminVerification: record.AdminTrust}
		client := testConsoleClient(record.ACRLevel2Optional)

		// An unheld passkey does not hide the password.
		err := reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"passkey", IDPassword}, Level2: []string{IDOTP}},
			settings, user, client,
		)
		require.NoError(t, err)

		// pwd first succeeds.
		err = reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{IDPassword, "passkey"}, Level2: []string{IDOTP}},
			settings, user, client,
		)
		assert.NoError(t, err)
	})

	t.Run("unenrolled level 1 method uses account prerequisites", func(t *testing.T) {
		reg := testAdminAccessRegistry(t, nil, nil, nil, nil)
		settings := &record.Settings{AdminVerification: record.AdminTrust, SMTPEnabled: true}
		client := testConsoleClient(record.ACRLevel1)

		noEmail := &record.User{ID: 7, Enabled: true, Email: ""}
		err := reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"email_code"}, Level2: []string{IDOTP}},
			settings, noEmail, client,
		)
		requireAdminAccessError(t, err, 1, AdminAccessReasonLevel1Unusable)

		withEmail := &record.User{ID: 7, Enabled: true, Email: "admin@example.test"}
		err = reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"email_code"}, Level2: []string{IDOTP}},
			settings, withEmail, client,
		)
		assert.NoError(t, err)
	})

	t.Run("selective verification requires password at level 1 even with held standalone passkey", func(t *testing.T) {
		holdsPasskey := true
		reg := testAdminAccessRegistry(t, &holdsPasskey, nil, nil, nil)
		user := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: false}
		client := testConsoleClient(record.ACRLevel2Optional)

		// Trust allows standalone passkey.
		assert.NoError(t, reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"passkey"}, Level2: []string{IDOTP}},
			&record.Settings{AdminVerification: record.AdminTrust}, user, client,
		))

		// Entry allows standalone passkey when user does not have OTP.
		assert.NoError(t, reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"passkey"}, Level2: []string{IDOTP}},
			&record.Settings{AdminVerification: record.AdminVerifyAtEntry}, user, client,
		))

		// Selective refuses at level 1 because passkey does not produce fresh pwd proof.
		err := reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"passkey"}, Level2: []string{IDOTP}},
			&record.Settings{AdminVerification: record.AdminSelective}, user, client,
		)
		requireAdminAccessError(t, err, 1, AdminAccessReasonSelectiveRequiresPwd)
	})

	t.Run("standalone MFA passkey under entry still fails at level 2 for OTP holder", func(t *testing.T) {
		holdsPasskey := true
		reg := testAdminAccessRegistry(t, &holdsPasskey, nil, nil, nil)
		otpUser := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: true}
		client := testConsoleClient(record.ACRLevel2Optional)

		// Trust allows standalone MFA passkey without OTP proof.
		require.NoError(t, reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"passkey"}, Level2: []string{IDOTP}},
			&record.Settings{AdminVerification: record.AdminTrust}, otpUser, client,
		))

		// Entry requires genuine otp or recovery_code proof for an OTP holder; standalone passkey skips level 2.
		err := reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{"passkey"}, Level2: []string{IDOTP}},
			&record.Settings{AdminVerification: record.AdminVerifyAtEntry}, otpUser, client,
		)
		requireAdminAccessError(t, err, 2, AdminAccessReasonVerificationRequiresOTP)
	})

	t.Run("entry and selective require reachable OTP proof at level 2 for OTP holder", func(t *testing.T) {
		holdsWebAuthn := true
		reg := testAdminAccessRegistry(t, nil, &holdsWebAuthn, nil, nil)
		otpUser := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: true}
		noOTPUser := &record.User{ID: 8, Enabled: true, PasswordHash: "hash", OTPEnabled: false}

		for _, mode := range []string{record.AdminVerifyAtEntry, record.AdminSelective} {
			settings := &record.Settings{AdminVerification: mode}
			// Even on a level1 console client, entry floor / selective challenge reaches level2_optional.
			client := testConsoleClient(record.ACRLevel1)

			// A held WebAuthn primary also permits recovery-code verification.
			err := reg.ValidateAdminSignInAccess(
				LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"webauthn"}},
				settings, otpUser, client,
			)
			require.NoError(t, err)
			holdsWebAuthn = false
			err = reg.ValidateAdminSignInAccess(LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"webauthn"}}, settings, otpUser, client)
			requireAdminAccessError(t, err, 2, AdminAccessReasonVerificationRequiresOTP)
			holdsWebAuthn = true

			// OTP can be selected even when another held method comes first.
			err = reg.ValidateAdminSignInAccess(
				LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"webauthn", IDOTP}},
				settings, otpUser, client,
			)
			require.NoError(t, err)

			// otp before webauthn -> SelectLevel2 chooses otp first -> allowed!
			assert.NoError(t, reg.ValidateAdminSignInAccess(
				LevelPolicy{Level1: []string{IDPassword}, Level2: []string{IDOTP, "webauthn"}},
				settings, otpUser, client,
			))

			// Non-OTP admin is allowed with webauthn only (optional skip or webauthn verify).
			assert.NoError(t, reg.ValidateAdminSignInAccess(
				LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"webauthn"}},
				settings, noOTPUser, client,
			))
		}
	})

	t.Run("trust allows replacing OTP with enrollable webauthn under optional or mandatory", func(t *testing.T) {
		holdsWebAuthn := false
		reg := testAdminAccessRegistry(t, nil, &holdsWebAuthn, nil, nil)
		otpUser := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: true}
		settings := &record.Settings{AdminVerification: record.AdminTrust}

		for _, acr := range []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Optional, record.ACRLevel2Mandatory} {
			assert.NoError(t, reg.ValidateAdminSignInAccess(
				LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"webauthn"}},
				settings, otpUser, testConsoleClient(acr),
			))
		}
	})

	t.Run("mandatory level 2 skips unheld phone-prereq method and uses reachable setup method", func(t *testing.T) {
		holdsPhone := false
		reg := testAdminAccessRegistry(t, nil, nil, nil, &holdsPhone)
		userNoPhone := &record.User{ID: 7, Enabled: true, PasswordHash: "hash", OTPEnabled: false, PhoneNumberVerified: false}
		settings := &record.Settings{AdminVerification: record.AdminSelective}
		client := testConsoleClient(record.ACRLevel2Mandatory)

		// sms_code requires VerifiedPhone (unmet), falls through to otp setup -> allowed.
		require.NoError(t, reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"sms_code", IDOTP}},
			settings, userNoPhone, client,
		))

		// If policy only had sms_code (direct unit call bypassing ValidatePolicy), mandatory setup fails at level 2.
		err := reg.ValidateAdminSignInAccess(
			LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"sms_code"}},
			settings, userNoPhone, client,
		)
		requireAdminAccessError(t, err, 2, AdminAccessReasonLevel2Unusable)
	})
}

func TestClientPolicyNarrowingAndConsoleAccess(t *testing.T) {
	held := true
	reg := testAdminAccessRegistry(t, &held, &held, nil, nil)
	settings := &record.Settings{AdminVerification: record.AdminSelective, SignInMethodsLevel1: `["pwd","passkey"]`, SignInMethodsLevel2: `["otp","webauthn"]`}
	client := testConsoleClient(record.ACRLevel2Optional)
	client.DisabledSignInMethods = `["pwd","otp"]`
	deployment := reg.ParsePolicy(settings)
	narrowed := deployment.ForClient(client)
	assert.Equal(t, LevelPolicy{Level1: []string{"passkey"}, Level2: []string{"webauthn"}}, narrowed.Usable)
	assert.Equal(t, []string{"pwd", "passkey"}, deployment.Usable.Level1)
	assert.True(t, reg.AcceptsProofAtLevelWithPolicy(narrowed.Usable, Level2, IDRecoveryCode))
	selected, err := reg.SelectLevel1WithPolicy(narrowed.Usable)
	require.NoError(t, err)
	assert.Equal(t, "passkey", selected.Method.ID())
	second, err := reg.SelectLevel2WithPolicy(narrowed.Usable, record.ACRLevel2Mandatory, &record.User{OTPEnabled: true})
	require.NoError(t, err)
	assert.Equal(t, "webauthn", second.Method.ID())
	err = reg.ValidateAdminSignInAccess(deployment.Usable, settings, &record.User{Enabled: true, PasswordHash: "hash"}, client)
	var refusal *AdminAccessError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, AdminAccessReasonSelectiveRequiresPwd, refusal.Reason)
	for _, ids := range [][]string{{"pwd", "pwd"}, {"recovery_code"}, {"remembered_browser"}, {"unknown"}} {
		assert.False(t, reg.ValidExclusions(ids))
	}
	assert.True(t, reg.ValidExclusions([]string{"pwd", "otp"}))

	for _, raw := range []string{"not-json", "null", `[""]`} {
		t.Run("malformed exclusions fail closed/"+raw, func(t *testing.T) {
			badClient := testConsoleClient(record.ACRLevel2Optional)
			badClient.DisabledSignInMethods = raw

			disabled, ok := DisabledMethods(badClient)
			assert.False(t, ok)
			assert.Empty(t, disabled)
			assert.Equal(t, LevelPolicy{}, deployment.Usable.ForClient(badClient))
			assert.Equal(t, LevelPolicy{}, deployment.ForClient(badClient).Usable)

			_, err := reg.ResolveClientPolicy(context.Background(), settings, badClient)
			require.ErrorIs(t, err, ErrUnusablePolicy)
		})
	}
}
