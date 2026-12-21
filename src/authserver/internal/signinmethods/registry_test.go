package signinmethods

import (
	"context"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/core/hashutil"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultRegistry_RegistrationsAndDefaults(t *testing.T) {
	reg := Default()
	require.NotNil(t, reg)

	methods := reg.Methods()
	require.Len(t, methods, 3)
	assert.Equal(t, []string{IDPassword, IDOTP, IDRecoveryCode}, []string{
		methods[0].ID(),
		methods[1].ID(),
		methods[2].ID(),
	})

	// Stable IDs match the OIDC AMR vocabulary.
	assert.Equal(t, IDPassword, oidc.AuthMethodPassword.String())
	assert.Equal(t, IDOTP, oidc.AuthMethodOTP.String())
	assert.Equal(t, IDRecoveryCode, oidc.AuthMethodRecoveryCode.String())

	pwd, ok := reg.Method(IDPassword)
	require.True(t, ok)
	assert.Equal(t, FactorKnowledge, pwd.Protocol.FactorKinds)
	assert.Equal(t, 1, pwd.Protocol.FactorKinds.Count())
	assert.False(t, pwd.Protocol.StandaloneMultiFactor)
	assert.False(t, pwd.Protocol.PhishingResistant)
	assert.Equal(t, []string{"pwd"}, pwd.Protocol.AMRValues)
	assert.Equal(t, Level1, pwd.Flow.AllowedLevels)
	assert.True(t, pwd.AllowsLevel(Level1))
	assert.False(t, pwd.AllowsLevel(Level2))
	assert.True(t, pwd.Flow.RequiresEnrollment)
	assert.True(t, pwd.Flow.Needs.IsZero())
	assert.Empty(t, pwd.Flow.FallbackOf)
	assert.True(t, pwd.IsSelectable())
	assert.Equal(t, Step{State: "level1_password", Path: "/auth/pwd"}, pwd.Flow.Step)

	otp, ok := reg.Method(IDOTP)
	require.True(t, ok)
	assert.Equal(t, FactorPossession, otp.Protocol.FactorKinds)
	assert.Equal(t, 1, otp.Protocol.FactorKinds.Count())
	assert.False(t, otp.Protocol.StandaloneMultiFactor)
	assert.False(t, otp.Protocol.PhishingResistant)
	assert.Equal(t, []string{"otp"}, otp.Protocol.AMRValues)
	assert.Equal(t, Level2, otp.Flow.AllowedLevels)
	assert.False(t, otp.AllowsLevel(Level1))
	assert.True(t, otp.AllowsLevel(Level2))
	assert.True(t, otp.Flow.RequiresEnrollment)
	assert.True(t, otp.Flow.Needs.IsZero())
	assert.Empty(t, otp.Flow.FallbackOf)
	assert.True(t, otp.IsSelectable())
	assert.Equal(t, Step{State: "level2_otp", Path: "/auth/otp"}, otp.Flow.Step)
	assert.Equal(t, Step{State: "level2_otp", Path: "/auth/otp"}, otp.Flow.SetupStep)

	rc, ok := reg.Method(IDRecoveryCode)
	require.True(t, ok)
	assert.Equal(t, FactorPossession, rc.Protocol.FactorKinds)
	assert.Equal(t, 1, rc.Protocol.FactorKinds.Count())
	assert.False(t, rc.Protocol.StandaloneMultiFactor)
	assert.False(t, rc.Protocol.PhishingResistant)
	assert.Equal(t, []string{"recovery_code"}, rc.Protocol.AMRValues)
	assert.Equal(t, Level2, rc.Flow.AllowedLevels)
	assert.False(t, rc.AllowsLevel(Level1))
	assert.True(t, rc.AllowsLevel(Level2))
	assert.True(t, rc.Flow.RequiresEnrollment)
	assert.True(t, rc.Flow.Needs.IsZero())
	assert.Empty(t, rc.Flow.FallbackOf)
	assert.Equal(t, FailureTier{"recovery_code", 5, 15 * time.Minute}, rc.Flow.Credential.Failure)
	assert.Equal(t, 100, rc.Flow.Credential.Consecutive)
	assert.True(t, rc.IsFallback())
	assert.False(t, rc.IsSelectable())
	assert.Equal(t, Step{State: "level2_recovery_code", Path: "/auth/recovery-code"}, rc.Flow.Step)

	_, ok = reg.Method("unknown")
	assert.False(t, ok)

	defaults := reg.DefaultPolicy()
	assert.Equal(t, LevelPolicy{
		Level1: []string{IDPassword},
		Level2: []string{IDOTP},
	}, defaults)
	assert.True(t, reg.AcceptsAtLevel(Level1, IDPassword))
	assert.False(t, reg.AcceptsAtLevel(Level1, IDOTP))
	assert.True(t, reg.AcceptsAtLevel(Level2, IDOTP))
	assert.False(t, reg.AcceptsAtLevel(Level2, IDRecoveryCode))
	assert.False(t, reg.AcceptsAtLevel(Level2, IDPassword))

	// Defensive copies prevent callers from mutating the registry's state.
	pwd.Protocol.AMRValues[0] = "tampered"
	defaults.Level1[0] = "tampered"
	defaults.Level2[0] = "tampered"
	methods[0].Protocol.AMRValues[0] = "tampered"

	pwdAgain, ok := reg.Method(IDPassword)
	require.True(t, ok)
	assert.Equal(t, []string{"pwd"}, pwdAgain.Protocol.AMRValues)
	assert.Equal(t, LevelPolicy{
		Level1: []string{IDPassword},
		Level2: []string{IDOTP},
	}, reg.DefaultPolicy())
}

func TestDefaultRegistry_Holdings(t *testing.T) {
	reg := Default()

	passwordless := &record.User{ID: 1, PasswordHash: "", OTPEnabled: false}
	passwordOnly := &record.User{ID: 2, PasswordHash: "$2a$10$hash", OTPEnabled: false}
	withOTP := &record.User{ID: 3, PasswordHash: "$2a$10$hash", OTPEnabled: true}
	lockedOutOTP := &record.User{
		ID:                     4,
		PasswordHash:           "$2a$10$hash",
		OTPEnabled:             true,
		OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
	}

	assert.False(t, reg.IsHeld(IDPassword, nil))
	assert.False(t, reg.IsHeld(IDPassword, passwordless))
	assert.True(t, reg.IsHeld(IDPassword, passwordOnly))
	assert.True(t, reg.IsHeld(IDPassword, withOTP))

	assert.False(t, reg.IsHeld(IDOTP, nil))
	assert.False(t, reg.IsHeld(IDOTP, passwordOnly))
	assert.True(t, reg.IsHeld(IDOTP, withOTP))
	assert.True(t, reg.IsHeld(IDOTP, lockedOutOTP), "OTP remains held even during consecutive-failure lockout")

	assert.False(t, reg.IsHeld(IDRecoveryCode, nil))
	assert.False(t, reg.IsHeld(IDRecoveryCode, passwordOnly))
	assert.True(t, reg.IsHeld(IDRecoveryCode, withOTP))
	assert.True(t, reg.IsHeld(IDRecoveryCode, lockedOutOTP), "recovery_code follows OTP enrollment even during lockout")

	assert.False(t, reg.IsHeld("unknown", withOTP))
	assert.False(t, reg.IsHeld(oidc.AMRRememberedBrowser, withOTP))

	assert.False(t, reg.HoldsAnyAtLevel(Level1, passwordless))
	assert.True(t, reg.HoldsAnyAtLevel(Level1, passwordOnly))
	assert.False(t, reg.HoldsAnyAtLevel(Level2, passwordOnly))
	assert.True(t, reg.HoldsAnyAtLevel(Level2, withOTP))
	assert.True(t, reg.HoldsAnyAtLevel(Level2, lockedOutOTP))
	assert.False(t, reg.HoldsAnyAtLevel(Level2, nil))

	assert.False(t, reg.HoldsAnyRegisteredAtLevel(Level1, passwordless))
	assert.True(t, reg.HoldsAnyRegisteredAtLevel(Level1, passwordOnly))
	assert.False(t, reg.HoldsAnyRegisteredAtLevel(Level2, passwordOnly))
	assert.True(t, reg.HoldsAnyRegisteredAtLevel(Level2, withOTP))
	assert.True(t, reg.HoldsAnyRegisteredAtLevel(Level2, lockedOutOTP),
		"registered level-2 holding stays true during consecutive-failure lockout")
	assert.False(t, reg.HoldsAnyRegisteredAtLevel(Level2, nil))

	var nilReg *Registry
	assert.False(t, nilReg.HoldsAnyRegisteredAtLevel(Level2, withOTP))
}

func TestRegistry_HoldsAnyRegisteredAtLevel_IndependentOfSelection(t *testing.T) {
	// Register a level-2 method that is intentionally omitted from defaultPolicy.Level2, plus a
	// standalone multi-factor level-1 method, so we prove HoldsAnyRegisteredAtLevel(Level2, u)
	// checks all registered level-2 primary methods regardless of selection policy (#1109 decision 7).
	reg, err := NewRegistryWithDefaults(
		LevelPolicy{
			Level1: []string{IDPassword},
			Level2: []string{IDOTP},
		},
		Method{
			Protocol: Protocol{ID: IDPassword, FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
			Flow: Flow{
				AllowedLevels:      Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
				Step:               Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:                    "passkey_l1",
				FactorKinds:           FactorPossession | FactorInherence,
				StandaloneMultiFactor: true,
				AMRValues:             []string{"hwk", "user"},
			},
			Flow: Flow{
				AllowedLevels:      Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.Username == "l1-passkey" },
				Step:               Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		},
		Method{
			Protocol: Protocol{ID: IDOTP, FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		Method{
			Protocol: Protocol{ID: "security_key", FactorKinds: FactorPossession, AMRValues: []string{"hwk"}},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
				Step:               Step{State: "level2_key", Path: "/auth/key"},
			},
		},
	)
	require.NoError(t, err)

	unselectedKeyHolder := &record.User{
		PasswordHash:        "$2a$10$hash",
		OTPEnabled:          false,
		PhoneNumberVerified: true,
	}
	assert.False(t, reg.HoldsAnyAtLevel(Level2, unselectedKeyHolder),
		"HoldsAnyAtLevel follows defaultPolicy.Level2")
	assert.True(t, reg.HoldsAnyRegisteredAtLevel(Level2, unselectedKeyHolder),
		"HoldsAnyRegisteredAtLevel ignores selection policy and detects held registered level-2 methods")

	level1OnlyPasskeyHolder := &record.User{
		PasswordHash: "$2a$10$hash",
		Username:     "l1-passkey",
		OTPEnabled:   false,
	}
	assert.False(t, reg.HoldsAnyRegisteredAtLevel(Level2, level1OnlyPasskeyHolder),
		"a method placed only at level 1 is not counted as a level-2 holding")
	assert.True(t, reg.HoldsAnyRegisteredAtLevel(Level1, level1OnlyPasskeyHolder))
}

func TestDefaultRegistry_SelectLevel1AndLevel2(t *testing.T) {
	reg := Default()

	l1, err := reg.SelectLevel1()
	require.NoError(t, err)
	assert.Equal(t, IDPassword, l1.Method.ID())
	assert.Equal(t, Step{State: "level1_password", Path: "/auth/pwd"}, l1.Step)

	enrolled := &record.User{ID: 1, OTPEnabled: true}
	lockedOut := &record.User{ID: 2, OTPEnabled: true, OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit}
	unenrolled := &record.User{ID: 3, OTPEnabled: false}

	tests := []struct {
		name        string
		target      record.ACRLevel
		user        *record.User
		wantOutcome Level2Outcome
		wantMethod  string
		wantStep    Step
		wantErr     string
	}{
		{
			name:        "optional with enrolled OTP selects verify",
			target:      record.ACRLevel2Optional,
			user:        enrolled,
			wantOutcome: Level2Verify,
			wantMethod:  IDOTP,
			wantStep:    Step{State: "level2_otp", Path: "/auth/otp"},
		},
		{
			name:        "optional with locked-out OTP still selects verify",
			target:      record.ACRLevel2Optional,
			user:        lockedOut,
			wantOutcome: Level2Verify,
			wantMethod:  IDOTP,
			wantStep:    Step{State: "level2_otp", Path: "/auth/otp"},
		},
		{
			name:        "optional without OTP skips",
			target:      record.ACRLevel2Optional,
			user:        unenrolled,
			wantOutcome: Level2Skip,
		},
		{
			name:        "mandatory with enrolled OTP selects verify",
			target:      record.ACRLevel2Mandatory,
			user:        enrolled,
			wantOutcome: Level2Verify,
			wantMethod:  IDOTP,
			wantStep:    Step{State: "level2_otp", Path: "/auth/otp"},
		},
		{
			name:        "mandatory without OTP offers setup",
			target:      record.ACRLevel2Mandatory,
			user:        unenrolled,
			wantOutcome: Level2Setup,
			wantMethod:  IDOTP,
			wantStep:    Step{State: "level2_otp", Path: "/auth/otp"},
		},
		{
			name:    "level1 target is invalid at level2",
			target:  record.ACRLevel1,
			user:    enrolled,
			wantErr: "invalid targetAcrLevel: urn:goiabada:level1",
		},
		{
			name:    "unknown target is invalid at level2",
			target:  record.ACRLevel("urn:goiabada:level3"),
			user:    unenrolled,
			wantErr: "invalid targetAcrLevel: urn:goiabada:level3",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := reg.SelectLevel2(tc.target, tc.user)
			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantOutcome, got.Outcome)
			assert.Equal(t, tc.wantMethod, got.Method.ID())
			assert.Equal(t, tc.wantStep, got.Step)
		})
	}

	t.Run("parsed default settings preserve selection and universal setup route", func(t *testing.T) {
		defaultSettings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}
		parsed := reg.ParsePolicy(defaultSettings)
		require.True(t, parsed.IsUsable())
		assert.True(t, reg.HasUniversalLevel2SetupRoute(IDOTP, defaultSettings))

		gotL1, selErr := reg.SelectLevel1WithPolicy(parsed.Usable)
		require.NoError(t, selErr)
		assert.Equal(t, IDPassword, gotL1.Method.ID())

		gotL2, selErr := reg.SelectLevel2WithPolicy(parsed.Usable, record.ACRLevel2Mandatory, unenrolled)
		require.NoError(t, selErr)
		assert.Equal(t, Level2Setup, gotL2.Outcome)
		assert.Equal(t, IDOTP, gotL2.Method.ID())

		_, emptyL1Err := reg.SelectLevel1WithPolicy(LevelPolicy{})
		require.Error(t, emptyL1Err)
	})
}

// Carried over from ceremony.TestClaimsOTP: stale-claim recognition splits on any whitespace and
// matches whole registered level-2 method names (including fallbacks), case-sensitively.
func TestClaimsOTP(t *testing.T) {
	reg := Default()
	testCases := []struct {
		methods string
		want    bool
	}{
		{"", false},
		{"pwd", false},
		{"pwd otp", true},
		{"otp", true},
		{"otp pwd", true},
		{"xotp", false},
		{"pwd otpx", false},
		{"pwd OTP", false},
		{"pwd Recovery_Code", false},
		{"pwd recovery_code", true},
		{"recovery_code", true},
		{"pwd recovery_codex", false},
		// Any whitespace separates here, so stale-claim checks still fire on a list naming a code
		// across a tab, which LevelClaimsUnnamedFactor reads as one name (#199).
		{"pwd\totp", true},
		{"pwd\trecovery_code", true},
		// The private remembered-browser marker carries zero factor credit and is not a level-2
		// proof method (#1168 decision 8).
		{oidc.AMRRememberedBrowser, false},
		{"pwd " + oidc.AMRRememberedBrowser, false},
		// Unknown names earn nothing.
		{"pwd unknown", false},
	}

	for _, tc := range testCases {
		t.Run(tc.methods, func(t *testing.T) {
			assert.Equal(t, tc.want, reg.ClaimsLevel2Method(tc.methods))
		})
	}
}

// Carried over from ceremony.TestLevelClaimsUnnamedFactor: mandatory issuance reads the list on
// migration 000097's boundaries — split on literal single spaces, whole names, case included — so
// issuance accepts no list the migration lowers (#199 decisions 3 and 6).
func TestLevelClaimsUnnamedFactor(t *testing.T) {
	reg := Default()
	testCases := []struct {
		level   record.ACRLevel
		methods string
		want    bool
	}{
		{record.ACRLevel2Mandatory, "pwd", true},
		{record.ACRLevel2Mandatory, "", true},
		{record.ACRLevel2Mandatory, "pwd otp", false},
		{record.ACRLevel2Mandatory, "pwd recovery_code", false},
		{record.ACRLevel2Mandatory, "otp pwd", false},
		{record.ACRLevel2Mandatory, "recovery_code pwd", false},
		{record.ACRLevel2Mandatory, "otp", false},
		{record.ACRLevel2Mandatory, "recovery_code", false},
		{record.ACRLevel2Mandatory, "pwd xotp", true},
		{record.ACRLevel2Mandatory, "pwd otpx", true},
		{record.ACRLevel2Mandatory, "pwd recoveryXcode", true},
		{record.ACRLevel2Mandatory, "pwd recovery_codes", true},
		{record.ACRLevel2Mandatory, "pwd OTP", true},
		{record.ACRLevel2Mandatory, "pwd Recovery_Code", true},
		{record.ACRLevel2Mandatory, "pwd\totp", true},
		{record.ACRLevel2Mandatory, "pwd\trecovery_code", true},
		{record.ACRLevel2Mandatory, "otp\tpwd", true},
		{record.ACRLevel2Mandatory, "pwd\notp", true},
		{record.ACRLevel2Mandatory, "pwd  otp", false},
		{record.ACRLevel2Mandatory, " otp ", false},
		{record.ACRLevel1, "pwd", false},
		{record.ACRLevel2Optional, "pwd", false},
		{record.ACRLevel2Optional, "pwd\totp", false},
		// remembered_browser contributes zero factor credit: optional may have one factor, while
		// mandatory still requires a named genuine second factor (#1168 decision 8).
		{record.ACRLevel2Mandatory, oidc.AMRRememberedBrowser, true},
		{record.ACRLevel2Mandatory, "pwd " + oidc.AMRRememberedBrowser, true},
		{record.ACRLevel2Optional, "pwd " + oidc.AMRRememberedBrowser, false},
		{record.ACRLevel1, "pwd " + oidc.AMRRememberedBrowser, false},
		// Unknown names earn nothing.
		{record.ACRLevel2Mandatory, "pwd unknown", true},
	}

	for _, tc := range testCases {
		t.Run(string(tc.level)+"/"+tc.methods, func(t *testing.T) {
			assert.Equal(t, tc.want, reg.LevelClaimsUnnamedFactor(tc.level, tc.methods))
		})
	}
}

func TestSyntheticRegistry_StandaloneMultiFactorAndPlacement(t *testing.T) {
	passkey := Method{
		Protocol: Protocol{
			ID:                    "passkey",
			FactorKinds:           FactorPossession | FactorInherence,
			StandaloneMultiFactor: true,
			PhishingResistant:     true,
			AMRValues:             []string{"hwk", "user"},
		},
		Flow: Flow{
			AllowedLevels:      Level1,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil && u.Username == "has-passkey" },
			Needs:              Needs{JavaScript: true},
			Step:               Step{State: "level1_passkey", Path: "/auth/passkey"},
		},
	}
	emailCode := Method{
		Protocol: Protocol{
			ID:          "email_code",
			FactorKinds: FactorPossession,
			AMRValues:   []string{"email_code"},
		},
		Flow: Flow{
			AllowedLevels:      Level2,
			RequiresEnrollment: false,
			Held:               func(u *record.User) bool { return u != nil && u.Email != "" },
			Needs:              Needs{EmailDelivery: true, EmailAddress: true},
			Step:               Step{State: "level2_email", Path: "/auth/email-code"},
		},
	}
	totp := Method{
		Protocol: Protocol{
			ID:          IDOTP,
			FactorKinds: FactorPossession,
			AMRValues:   []string{"otp"},
		},
		Flow: Flow{
			AllowedLevels:      Level2,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
			Step:               Step{State: "level2_otp", Path: "/auth/otp"},
			SetupStep:          Step{State: "level2_otp_setup", Path: "/auth/otp/setup"},
		},
	}
	backup := Method{
		Protocol: Protocol{
			ID:          "backup_code",
			FactorKinds: FactorPossession,
			AMRValues:   []string{"backup_code"},
		},
		Flow: Flow{
			FallbackOf: IDOTP,
		},
	}

	reg, err := NewRegistry(passkey, emailCode, totp, backup)
	require.NoError(t, err)

	// Combined factor kinds on one method.
	gotPasskey, ok := reg.Method("passkey")
	require.True(t, ok)
	assert.True(t, gotPasskey.Protocol.FactorKinds.Has(FactorPossession))
	assert.True(t, gotPasskey.Protocol.FactorKinds.Has(FactorInherence))
	assert.False(t, gotPasskey.Protocol.FactorKinds.Has(FactorKnowledge))
	assert.Equal(t, 2, gotPasskey.Protocol.FactorKinds.Count())
	assert.True(t, gotPasskey.Protocol.PhishingResistant)
	assert.False(t, gotPasskey.Flow.Needs.IsZero())

	// Standalone multi-factor level-1 method completes level 2 and earns level2_mandatory,
	// without being mistaken for a level-2-placed method in ClaimsLevel2Method.
	assert.True(t, reg.MethodCompletesLevel2("passkey"))
	assert.True(t, reg.ProofCompletesLevel2("passkey"))
	assert.False(t, reg.LevelClaimsUnnamedFactor(record.ACRLevel2Mandatory, "passkey"))
	assert.False(t, reg.ClaimsLevel2Method("passkey"))

	// Fallback inherits placement, enrollment and holding from its primary, and is never selectable.
	gotBackup, ok := reg.Method("backup_code")
	require.True(t, ok)
	assert.Equal(t, Level2, gotBackup.Flow.AllowedLevels)
	assert.True(t, gotBackup.Flow.RequiresEnrollment)
	assert.False(t, gotBackup.IsSelectable())
	assert.True(t, reg.ClaimsLevel2Method("passkey\tbackup_code"))
	assert.False(t, reg.LevelClaimsUnnamedFactor(record.ACRLevel2Mandatory, "backup_code"))
	assert.True(t, reg.IsHeld("backup_code", &record.User{OTPEnabled: true}))
	assert.False(t, reg.IsHeld("backup_code", &record.User{OTPEnabled: false}))

	// Level 1 selects first accepted primary without checking holdings.
	l1, err := reg.SelectLevel1()
	require.NoError(t, err)
	assert.Equal(t, "passkey", l1.Method.ID())
	assert.Equal(t, Step{State: "level1_passkey", Path: "/auth/passkey"}, l1.Step)

	// Level 2 selects first held accepted primary in policy order.
	userBoth := &record.User{Email: "a@example.com", OTPEnabled: true}
	sel, err := reg.SelectLevel2(record.ACRLevel2Optional, userBoth)
	require.NoError(t, err)
	assert.Equal(t, Level2Verify, sel.Outcome)
	assert.Equal(t, "email_code", sel.Method.ID())

	// Reordering policy changes which held primary wins.
	sel, err = reg.SelectLevel2WithPolicy(LevelPolicy{Level2: []string{IDOTP, "email_code"}}, record.ACRLevel2Optional, userBoth)
	require.NoError(t, err)
	assert.Equal(t, Level2Verify, sel.Outcome)
	assert.Equal(t, IDOTP, sel.Method.ID())

	// A fallback named in policy is never independently selected.
	sel, err = reg.SelectLevel2WithPolicy(LevelPolicy{Level2: []string{"backup_code"}}, record.ACRLevel2Optional, userBoth)
	require.NoError(t, err)
	assert.Equal(t, Level2Skip, sel.Outcome)

	// Mandatory setup skips methods that do not require enrollment and uses SetupStep when set.
	userNoEmailNoOTP := &record.User{}
	sel, err = reg.SelectLevel2(record.ACRLevel2Mandatory, userNoEmailNoOTP)
	require.NoError(t, err)
	assert.Equal(t, Level2Setup, sel.Outcome)
	assert.Equal(t, IDOTP, sel.Method.ID())
	assert.Equal(t, Step{State: "level2_otp_setup", Path: "/auth/otp/setup"}, sel.Step)

	// Mandatory setup fails when no accepted level-2 primary supports enrollment.
	_, err = reg.SelectLevel2WithPolicy(LevelPolicy{Level2: []string{"email_code"}}, record.ACRLevel2Mandatory, userNoEmailNoOTP)
	require.Error(t, err)

	// Verify account needs are applied when the account is known: a user holding a method whose
	// verified-phone or email-address need is unmet cannot verify or set up with that method.
	regAccountNeeds, err := NewRegistry(
		Method{
			Protocol: Protocol{ID: "sms_l2", FactorKinds: FactorPossession, AMRValues: []string{"sms"}},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.Username == "has-sms" },
				Needs:              Needs{VerifiedPhone: true},
				Step:               Step{State: "level2_sms", Path: "/auth/sms"},
			},
		},
		Method{
			Protocol: Protocol{ID: "shared_l2", FactorKinds: FactorPossession, AMRValues: []string{"shared"}},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return false },
				Step:               Step{State: "level2_shared", Path: "/auth/shared"},
			},
		},
	)
	require.NoError(t, err)

	// Holds sms_l2 flag but lacks verified phone: skips sms_l2 on verify and falls through to
	// shared_l2's ordinary Step for mandatory setup.
	unverifiedSMSUser := &record.User{Username: "has-sms", PhoneNumber: "+15551234567", PhoneNumberVerified: false}
	sel, err = regAccountNeeds.SelectLevel2(record.ACRLevel2Optional, unverifiedSMSUser)
	require.NoError(t, err)
	assert.Equal(t, Level2Skip, sel.Outcome)

	sel, err = regAccountNeeds.SelectLevel2(record.ACRLevel2Mandatory, unverifiedSMSUser)
	require.NoError(t, err)
	assert.Equal(t, Level2Setup, sel.Outcome)
	assert.Equal(t, "shared_l2", sel.Method.ID())
	assert.Equal(t, Step{State: "level2_shared", Path: "/auth/shared"}, sel.Step)

	// Verified phone satisfies account need: selects sms_l2 for verification and setup.
	verifiedSMSUser := &record.User{Username: "has-sms", PhoneNumber: "+15551234567", PhoneNumberVerified: true}
	sel, err = regAccountNeeds.SelectLevel2(record.ACRLevel2Optional, verifiedSMSUser)
	require.NoError(t, err)
	assert.Equal(t, Level2Verify, sel.Outcome)
	assert.Equal(t, "sms_l2", sel.Method.ID())

	newcomerWithVerifiedPhone := &record.User{PhoneNumber: "+15551234567", PhoneNumberVerified: true}
	sel, err = regAccountNeeds.SelectLevel2(record.ACRLevel2Mandatory, newcomerWithVerifiedPhone)
	require.NoError(t, err)
	assert.Equal(t, Level2Setup, sel.Outcome)
	assert.Equal(t, "sms_l2", sel.Method.ID())
	assert.Equal(t, Step{State: "level2_sms", Path: "/auth/sms"}, sel.Step)
}

func TestNewRegistry_ValidationErrors(t *testing.T) {
	validPwd := Method{
		Protocol: Protocol{ID: IDPassword, FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
		Flow: Flow{
			AllowedLevels: Level1,
			Held:          func(*record.User) bool { return true },
			Step:          Step{State: "level1_password", Path: "/auth/pwd"},
		},
	}
	validOTP := Method{
		Protocol: Protocol{ID: IDOTP, FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
		Flow: Flow{
			AllowedLevels:      Level2,
			RequiresEnrollment: true,
			Held:               func(*record.User) bool { return true },
			Step:               Step{State: "level2_otp", Path: "/auth/otp"},
		},
	}

	tests := []struct {
		name    string
		methods []Method
	}{
		{
			name: "empty ID",
			methods: []Method{{
				Protocol: Protocol{ID: "", FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "whitespace in ID",
			methods: []Method{{
				Protocol: Protocol{ID: "my method", FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "reserved remembered_browser ID",
			methods: []Method{{
				Protocol: Protocol{ID: oidc.AMRRememberedBrowser, FactorKinds: FactorPossession, AMRValues: []string{oidc.AMRRememberedBrowser}},
				Flow:     Flow{AllowedLevels: Level2, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "reserved mfa ID",
			methods: []Method{{
				Protocol: Protocol{ID: "mfa", FactorKinds: FactorPossession, AMRValues: []string{"mfa"}},
				Flow:     Flow{AllowedLevels: Level2, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name:    "duplicate ID",
			methods: []Method{validPwd, validPwd},
		},
		{
			name: "missing factor kinds",
			methods: []Method{{
				Protocol: Protocol{ID: "pwd", FactorKinds: 0, AMRValues: []string{"pwd"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "unknown factor kind bit",
			methods: []Method{{
				Protocol: Protocol{ID: "pwd", FactorKinds: FactorKind(1 << 7), AMRValues: []string{"pwd"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "empty AMRValues",
			methods: []Method{{
				Protocol: Protocol{ID: "pwd", FactorKinds: FactorKnowledge},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "whitespace in AMR value",
			methods: []Method{{
				Protocol: Protocol{ID: "pwd", FactorKinds: FactorKnowledge, AMRValues: []string{"bad value"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "primary without allowed level",
			methods: []Method{{
				Protocol: Protocol{ID: "pwd", FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     Flow{Step: Step{State: "s", Path: "/p"}},
			}},
		},
		{
			name: "primary without step",
			methods: []Method{{
				Protocol: Protocol{ID: "pwd", FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     Flow{AllowedLevels: Level1},
			}},
		},
		{
			name: "fallback referencing missing primary",
			methods: []Method{{
				Protocol: Protocol{ID: "rc", FactorKinds: FactorPossession, AMRValues: []string{"rc"}},
				Flow:     Flow{FallbackOf: IDOTP},
			}},
		},
		{
			name: "fallback with own step",
			methods: []Method{
				validOTP,
				{
					Protocol: Protocol{ID: "rc", FactorKinds: FactorPossession, AMRValues: []string{"rc"}},
					Flow:     Flow{FallbackOf: IDOTP, Step: Step{State: "s", Path: "/p"}},
				},
			},
		},
		{
			name: "chained fallback",
			methods: []Method{
				validOTP,
				{
					Protocol: Protocol{ID: "rc1", FactorKinds: FactorPossession, AMRValues: []string{"rc1"}},
					Flow:     Flow{FallbackOf: IDOTP},
				},
				{
					Protocol: Protocol{ID: "rc2", FactorKinds: FactorPossession, AMRValues: []string{"rc2"}},
					Flow:     Flow{FallbackOf: "rc1"},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRegistry(tc.methods...)
			require.Error(t, err)
		})
	}
}

// Atomic one-statement session lowering assumes every session starts with the single registered
// independent level-1 method (#1109 decision 6). This test flags any second independent level-1
// registration in Default() until per-session filtering exists.
func TestDefaultRegistry_SingleFirstMethodForLowering(t *testing.T) {
	reg := Default()
	var independentLevel1 []string
	for _, m := range reg.Methods() {
		if m.IsSelectable() && m.AllowsLevel(Level1) {
			independentLevel1 = append(independentLevel1, m.ID())
		}
	}
	require.Equal(t, []string{IDPassword}, independentLevel1,
		"atomic one-statement session lowering assumes exactly one independent level-1 method")

	target, err := reg.Level2RemovalLoweringTarget()
	require.NoError(t, err)
	assert.Equal(t, Level2RemovalLoweringTarget{
		RemainingAuthMethods: "pwd",
		ReachableACRLevel:    record.ACRLevel2Optional,
	}, target)
}

func TestLevel2RemovalLoweringTarget(t *testing.T) {
	t.Run("nil registry fails", func(t *testing.T) {
		var nilReg *Registry
		_, err := nilReg.Level2RemovalLoweringTarget()
		require.Error(t, err)
	})

	t.Run("single custom independent level-1 method with level-2 primary and fallback", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{ID: "pin", FactorKinds: FactorKnowledge, AMRValues: []string{"pin"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s1", Path: "/p1"}},
			},
			Method{
				Protocol: Protocol{ID: "totp", FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
				Flow:     Flow{AllowedLevels: Level2, Step: Step{State: "s2", Path: "/p2"}},
			},
			Method{
				Protocol: Protocol{ID: "backup", FactorKinds: FactorPossession, AMRValues: []string{"backup"}},
				Flow:     Flow{FallbackOf: "totp"},
			},
		)
		require.NoError(t, err)

		target, err := reg.Level2RemovalLoweringTarget()
		require.NoError(t, err)
		assert.Equal(t, Level2RemovalLoweringTarget{
			RemainingAuthMethods: "pin",
			ReachableACRLevel:    record.ACRLevel2Optional,
		}, target)
	})

	t.Run("two independent level-1 methods fail until per-session filtering exists", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{ID: IDPassword, FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s1", Path: "/p1"}},
			},
			Method{
				Protocol: Protocol{ID: "magic_link", FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
				Flow:     Flow{AllowedLevels: Level1, Step: Step{State: "s2", Path: "/p2"}},
			},
		)
		require.NoError(t, err)

		_, err = reg.Level2RemovalLoweringTarget()
		require.Error(t, err)
	})

	t.Run("zero independent level-1 methods fail", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{ID: IDOTP, FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
				Flow:     Flow{AllowedLevels: Level2, Step: Step{State: "s2", Path: "/p2"}},
			},
		)
		require.NoError(t, err)

		_, err = reg.Level2RemovalLoweringTarget()
		require.Error(t, err)
	})

	t.Run("standalone multi-factor first method fails lowering target", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{
					ID:                    "passkey",
					FactorKinds:           FactorPossession | FactorInherence,
					StandaloneMultiFactor: true,
					AMRValues:             []string{"hwk"},
				},
				Flow: Flow{AllowedLevels: Level1, Step: Step{State: "s1", Path: "/p1"}},
			},
		)
		require.NoError(t, err)

		_, err = reg.Level2RemovalLoweringTarget()
		require.Error(t, err)
	})
}

func TestRegistry_ProjectAMR(t *testing.T) {
	t.Run("default registry projection matrix", func(t *testing.T) {
		reg := Default()

		tests := []struct {
			name        string
			authMethods string
			wantSlice   []string
			wantString  string
		}{
			{name: "empty string", authMethods: "", wantSlice: nil, wantString: ""},
			{name: "whitespace only", authMethods: " \t\n ", wantSlice: nil, wantString: ""},
			{name: "supplied mfa alone is discarded leaving empty", authMethods: "mfa", wantSlice: nil, wantString: ""},
			{name: "password alone", authMethods: "pwd", wantSlice: []string{"pwd"}, wantString: "pwd"},
			{name: "repeated password kind keeps multiplicity without mfa", authMethods: "pwd pwd", wantSlice: []string{"pwd", "pwd"}, wantString: "pwd pwd"},
			{name: "otp alone", authMethods: "otp", wantSlice: []string{"otp"}, wantString: "otp"},
			{name: "recovery code alone", authMethods: "recovery_code", wantSlice: []string{"recovery_code"}, wantString: "recovery_code"},
			{name: "otp plus recovery code share possession kind without mfa", authMethods: "otp recovery_code", wantSlice: []string{"otp", "recovery_code"}, wantString: "otp recovery_code"},
			{name: "password plus otp appends mfa", authMethods: "pwd otp", wantSlice: []string{"pwd", "otp", "mfa"}, wantString: "pwd otp mfa"},
			{name: "password plus recovery code appends mfa", authMethods: "pwd recovery_code", wantSlice: []string{"pwd", "recovery_code", "mfa"}, wantString: "pwd recovery_code mfa"},
			{name: "password plus otp and recovery code appends mfa once", authMethods: "pwd otp recovery_code", wantSlice: []string{"pwd", "otp", "recovery_code", "mfa"}, wantString: "pwd otp recovery_code mfa"},
			{name: "reversed order preserves input order with mfa last", authMethods: "otp pwd", wantSlice: []string{"otp", "pwd", "mfa"}, wantString: "otp pwd mfa"},
			{name: "repeated specifics preserved with single mfa", authMethods: "pwd otp otp", wantSlice: []string{"pwd", "otp", "otp", "mfa"}, wantString: "pwd otp otp mfa"},
			{name: "mixed whitespace normalized on string output", authMethods: "\t pwd \n  otp ", wantSlice: []string{"pwd", "otp", "mfa"}, wantString: "pwd otp mfa"},
			{name: "remembered browser skip earns zero credit", authMethods: "pwd remembered_browser", wantSlice: []string{"pwd", "remembered_browser"}, wantString: "pwd remembered_browser"},
			{name: "remembered browser alone passes through", authMethods: "remembered_browser", wantSlice: []string{"remembered_browser"}, wantString: "remembered_browser"},
			{name: "remembered browser with real second factor preserves order and adds mfa", authMethods: "pwd remembered_browser otp", wantSlice: []string{"pwd", "remembered_browser", "otp", "mfa"}, wantString: "pwd remembered_browser otp mfa"},
			{name: "unknown word alone passes through", authMethods: "custom_method", wantSlice: []string{"custom_method"}, wantString: "custom_method"},
			{name: "password plus unknown word earns zero extra credit", authMethods: "pwd custom_method", wantSlice: []string{"pwd", "custom_method"}, wantString: "pwd custom_method"},
			{name: "two unknown words earn zero credit", authMethods: "custom_a custom_b", wantSlice: []string{"custom_a", "custom_b"}, wantString: "custom_a custom_b"},
			{name: "password plus unknown plus otp passes through unknown and appends mfa", authMethods: "pwd custom_method otp", wantSlice: []string{"pwd", "custom_method", "otp", "mfa"}, wantString: "pwd custom_method otp mfa"},
			{name: "supplied mfa with password alone is discarded", authMethods: "pwd mfa", wantSlice: []string{"pwd"}, wantString: "pwd"},
			{name: "supplied mfa with remembered skip is discarded", authMethods: "pwd remembered_browser mfa", wantSlice: []string{"pwd", "remembered_browser"}, wantString: "pwd remembered_browser"},
			{name: "supplied mfa around multi-factor methods is discarded and derived once at end", authMethods: "mfa pwd mfa otp mfa", wantSlice: []string{"pwd", "otp", "mfa"}, wantString: "pwd otp mfa"},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				gotSlice := reg.ProjectAMR(tc.authMethods)
				gotString := reg.ProjectAMRString(tc.authMethods)
				assert.Equal(t, tc.wantSlice, gotSlice)
				assert.Equal(t, tc.wantString, gotString)
				assert.LessOrEqual(t, len(gotString), 64, "projected auth_methods fits the 64-char DB bound without truncation")
			})
		}
	})

	t.Run("synthetic descriptors: ordered expansion, standalone multi-factor and multiple kinds on one method", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{
					ID:          IDPassword,
					FactorKinds: FactorKnowledge,
					AMRValues:   []string{"pwd"},
				},
				Flow: Flow{AllowedLevels: Level1, Step: Step{State: "s_pwd", Path: "/auth/pwd"}},
			},
			Method{
				Protocol: Protocol{
					ID:          "hardware_token",
					FactorKinds: FactorPossession,
					AMRValues:   []string{"hwk", "otp"},
				},
				Flow: Flow{AllowedLevels: Level2, Step: Step{State: "s_hw", Path: "/auth/hw"}},
			},
			Method{
				Protocol: Protocol{
					ID:                    "passkey_uv",
					FactorKinds:           FactorPossession,
					StandaloneMultiFactor: true,
					AMRValues:             []string{"hwk", "user"},
				},
				Flow: Flow{AllowedLevels: Level1 | Level2, Step: Step{State: "s_pk", Path: "/auth/pk"}},
			},
			Method{
				Protocol: Protocol{
					ID:                    "smartcard_pin",
					FactorKinds:           FactorPossession | FactorKnowledge,
					StandaloneMultiFactor: false,
					AMRValues:             []string{"sc", "pin"},
				},
				Flow: Flow{AllowedLevels: Level1, Step: Step{State: "s_sc", Path: "/auth/sc"}},
			},
		)
		require.NoError(t, err)

		tests := []struct {
			name        string
			authMethods string
			want        []string
		}{
			{
				name:        "single-kind method expands to ordered AMR values without mfa",
				authMethods: "hardware_token",
				want:        []string{"hwk", "otp"},
			},
			{
				name:        "two distinct kinds expand in order and append mfa",
				authMethods: "pwd hardware_token",
				want:        []string{"pwd", "hwk", "otp", "mfa"},
			},
			{
				name:        "standalone multi-factor method appends mfa with one declared kind",
				authMethods: "passkey_uv",
				want:        []string{"hwk", "user", "mfa"},
			},
			{
				name:        "standalone multi-factor plus password appends mfa once",
				authMethods: "pwd passkey_uv",
				want:        []string{"pwd", "hwk", "user", "mfa"},
			},
			{
				name:        "single method carrying two factor kinds appends mfa without StandaloneMultiFactor",
				authMethods: "smartcard_pin",
				want:        []string{"sc", "pin", "mfa"},
			},
			{
				name:        "repeated multi-value method preserves order and multiplicity",
				authMethods: "hardware_token hardware_token",
				want:        []string{"hwk", "otp", "hwk", "otp"},
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				assert.Equal(t, tc.want, reg.ProjectAMR(tc.authMethods))
			})
		}
	})

	t.Run("nil registry passes through non-mfa words without credit", func(t *testing.T) {
		var reg *Registry
		assert.Equal(t, []string{"pwd", "otp"}, reg.ProjectAMR("pwd mfa otp"))
		assert.Nil(t, reg.ProjectAMR("mfa"))
		assert.Empty(t, reg.ProjectAMRString(""))
	})
}

type attemptLog struct {
	event   string
	details map[string]any
}

func (l *attemptLog) Log(_ context.Context, event string, details map[string]any) {
	l.event, l.details = event, details
}

func TestCredentialMethodLimitsAndAudit(t *testing.T) {
	for _, m := range Default().Methods() {
		require.NotNil(t, m.Flow.Credential)
		for _, prefix := range []string{"auth_failed_", "auth_success_"} {
			assert.Contains(t, audit.EventTypes(), prefix+m.ID())
		}
	}
	t.Run("a fallback cannot share only the password account tier", func(t *testing.T) {
		pwd, _ := Default().Method(IDPassword)
		fallback, _ := Default().Method(IDRecoveryCode)
		fallback.Flow.AccountFallback = false
		fallback.Flow.Step = Step{}
		fallback.Flow.FallbackOf = IDPassword
		fallback.Flow.AllowedLevels = 0 // inherit the new primary's placement
		fallback.Flow.Credential.Failure = pwd.Flow.Credential.Failure
		_, err := NewRegistry(pwd, fallback)
		require.ErrorContains(t, err, "composite password budget")
	})

	t.Run("a linked fallback of otp must share its failure tier", func(t *testing.T) {
		otp, _ := Default().Method(IDOTP)
		fallback, _ := Default().Method(IDRecoveryCode)
		fallback.Flow.AccountFallback = false
		fallback.Flow.Step = Step{}
		fallback.Flow.FallbackOf = IDOTP
		fallback.Flow.AllowedLevels = 0
		fallback.Flow.Credential.Failure = FailureTier{Name: "other_otp", Limit: 5, Window: 15 * time.Minute}
		_, err := NewRegistry(otp, fallback)
		require.ErrorContains(t, err, "must share the failure tier")
	})

	m, _ := Default().Method(IDPassword)
	m.Protocol.ID = "example"
	validTier := FailureTier{Name: "example", Limit: 10, Window: time.Minute}
	for _, tc := range []struct {
		name   string
		limits CredentialLimits
	}{
		{"empty failure tier", CredentialLimits{}},
		{"limit above 100", CredentialLimits{Failure: FailureTier{Name: "example", Limit: 101, Window: time.Minute}}},
		{"zero failure window", CredentialLimits{Failure: FailureTier{Name: "example", Limit: 10, Window: 0}}},
		{"consecutive above 100", CredentialLimits{Failure: validTier, Consecutive: 101}},
		{"negative consecutive", CredentialLimits{Failure: validTier, Consecutive: -1}},
		{"non-password network tier", CredentialLimits{Failure: validTier, Network: FailureTier{Name: "example_net", Limit: 10, Window: time.Minute}}},
		{"non-password IP tier", CredentialLimits{Failure: validTier, IP: FailureTier{Name: "example_ip", Limit: 10, Window: time.Minute}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := m
			limits := tc.limits
			bad.Flow.Credential = &limits
			_, err := NewRegistry(bad)
			require.Error(t, err)
		})
	}
	m.Flow.Credential = &CredentialLimits{Failure: FailureTier{Name: "example", Limit: 100, Window: time.Minute}}
	r, err := NewRegistry(m)
	require.NoError(t, err)
	log := &attemptLog{}
	r.LogAttempt(context.Background(), log, "example", false, 0, " Ana ", nil)
	assert.Equal(t, "auth_failed_example", log.event)
	assert.Equal(t, map[string]any{"identifier_digest": hashutil.HashString("ana")}, log.details)
	r.LogAttempt(context.Background(), log, "example", true, 7, "", nil)
	assert.Equal(t, "auth_success_example", log.event)
	assert.Equal(t, map[string]any{"user_id": int64(7)}, log.details)
}
