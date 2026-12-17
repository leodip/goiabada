package signinmethods

import (
	"testing"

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
	assert.Equal(t, IDOTP, rc.Flow.FallbackOf)
	assert.True(t, rc.IsFallback())
	assert.False(t, rc.IsSelectable())
	assert.True(t, rc.Flow.Step.IsZero())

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
