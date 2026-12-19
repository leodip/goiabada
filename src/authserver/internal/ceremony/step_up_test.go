package ceremony

import (
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The whole table for the step-up rule. /auth/level1completed's and prompt=none's handler cases each
// drive one answer through to its redirect; which answer a session gets is decided here (#437 seam 1).

func TestTargetRequiresSecondFactor(t *testing.T) {
	testCases := []struct {
		target record.ACRLevel
		want   bool
	}{
		{record.ACRLevel1, false},
		{record.ACRLevel2Optional, true},
		{record.ACRLevel2Mandatory, true},
		// A level outside the three ranks below level 1, so it asks nothing.
		{"", false},
		{"urn:goiabada:level3", false},
	}

	for _, tc := range testCases {
		t.Run(string(tc.target), func(t *testing.T) {
			assert.Equal(t, tc.want, TargetRequiresSecondFactor(tc.target))
		})
	}
}

func TestStepUpOwed_NoSession(t *testing.T) {
	testCases := []struct {
		target record.ACRLevel
		want   StepUp
	}{
		{record.ACRLevel1, StepUpNone},
		{record.ACRLevel2Optional, StepUpLevel},
		{record.ACRLevel2Mandatory, StepUpLevel},
		{"", StepUpNone},
	}

	for _, tc := range testCases {
		t.Run(string(tc.target), func(t *testing.T) {
			got, err := StepUpOwed(tc.target, nil, false)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestStepUpOwed_Session(t *testing.T) {
	const (
		level1    = record.ACRLevel1
		optional  = record.ACRLevel2Optional
		mandatory = record.ACRLevel2Mandatory
	)

	testCases := []struct {
		name          string
		target        record.ACRLevel
		sessionACR    record.ACRLevel
		sessionOTPGen int64
		userOTPGen    int64
		want          StepUp
	}{
		// Generations equal: only the levels decide.
		{"level1 target, level1 session", level1, level1, 2, 2, StepUpNone},
		{"level1 target, optional session", level1, optional, 2, 2, StepUpNone},
		{"level1 target, mandatory session", level1, mandatory, 2, 2, StepUpNone},
		{"optional target, level1 session", optional, level1, 2, 2, StepUpLevel},
		{"optional target, optional session", optional, optional, 2, 2, StepUpNone},
		{"optional target, mandatory session", optional, mandatory, 2, 2, StepUpNone},
		{"mandatory target, level1 session", mandatory, level1, 2, 2, StepUpLevel},
		{"mandatory target, optional session", mandatory, optional, 2, 2, StepUpLevel},
		{"mandatory target, mandatory session", mandatory, mandatory, 2, 2, StepUpNone},

		// Generations differ: the authenticator changed since the session answered level 2.
		{"changed, level1 target, level1 session", level1, level1, 2, 3, StepUpNone},
		{"changed, level1 target, mandatory session", level1, mandatory, 2, 3, StepUpNone},
		{"changed, optional target, level1 session", optional, level1, 2, 3, StepUpLevel},
		{"changed, optional target, optional session", optional, optional, 2, 3, StepUpLevel2GenerationChanged},
		{"changed, optional target, mandatory session", optional, mandatory, 2, 3, StepUpLevel2GenerationChanged},
		{"changed, mandatory target, optional session", mandatory, optional, 2, 3, StepUpLevel},
		{"changed, mandatory target, mandatory session", mandatory, mandatory, 2, 3, StepUpLevel2GenerationChanged},

		// != rather than <: a snapshot ahead of the counter asks again too, and migration 000031's
		// -1 seed asks with no special case (#242).
		{"snapshot ahead of the counter", optional, optional, 4, 3, StepUpLevel2GenerationChanged},
		{"the -1 seed", mandatory, mandatory, -1, 0, StepUpLevel2GenerationChanged},

		// A target outside the three asks nothing of any session.
		{"unknown target, level1 session, changed", "", level1, 2, 3, StepUpNone},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Every row's user has an authenticator. TestStepUpOwed_UserWithNoAuthenticator is the
			// table for a user without one.
			session := &record.UserSession{
				ACRLevel:         tc.sessionACR,
				AuthMethods:      "pwd otp",
				Level2Generation: tc.sessionOTPGen,
				User:             record.User{OTPEnabled: true, Level2Generation: tc.userOTPGen},
			}

			got, err := StepUpOwed(tc.target, session, false)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// A session at level 3 whose user has no authenticator now, because they or an administrator
// removed it. Level 3 asks them to set one up whether or not a level 2 optional sign-in has
// answered the changed generation since: that sign-in skips the code for a user with no
// authenticator and promotes the generation, and keyed on the generation alone the session went on
// answering level 3 with nothing to answer it, while prompt=none refused the same request.
func TestStepUpOwed_UserWithNoAuthenticator(t *testing.T) {
	const (
		level1    = record.ACRLevel1
		optional  = record.ACRLevel2Optional
		mandatory = record.ACRLevel2Mandatory
	)

	testCases := []struct {
		name          string
		target        record.ACRLevel
		sessionACR    record.ACRLevel
		sessionOTPGen int64
		userOTPGen    int64
		want          StepUp
	}{
		{"mandatory target, mandatory session, generation answered", mandatory, mandatory, 3, 3, StepUpLevel2MethodMissing},
		{"mandatory target, mandatory session, generation moved", mandatory, mandatory, 2, 3, StepUpLevel2MethodMissing},
		// A level the session has not reached is the level answer, as for any user.
		{"mandatory target, optional session", mandatory, optional, 3, 3, StepUpLevel},
		// Level 2 optional needs no authenticator: a moved generation is answered by the skip.
		{"optional target, mandatory session, generation answered", optional, mandatory, 3, 3, StepUpNone},
		{"optional target, mandatory session, generation moved", optional, mandatory, 2, 3, StepUpLevel2GenerationChanged},
		{"level1 target, mandatory session", level1, mandatory, 2, 3, StepUpNone},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := &record.UserSession{
				ACRLevel:         tc.sessionACR,
				AuthMethods:      "pwd otp",
				Level2Generation: tc.sessionOTPGen,
				User:             record.User{OTPEnabled: false, Level2Generation: tc.userOTPGen},
			}

			got, err := StepUpOwed(tc.target, session, false)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestStepUpOwed_UnparsableSessionACR(t *testing.T) {
	for _, target := range []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Mandatory} {
		t.Run(string(target), func(t *testing.T) {
			session := &record.UserSession{ACRLevel: "urn:goiabada:unknown"}

			_, err := StepUpOwed(target, session, false)

			require.Error(t, err, "each caller decides what an unknown session level answers")
			assert.Contains(t, err.Error(), "invalid ACR level urn:goiabada:unknown")
		})
	}
}

func TestStepUpOwed_RememberedBrowserSession(t *testing.T) {
	const (
		level1    = record.ACRLevel1
		optional  = record.ACRLevel2Optional
		mandatory = record.ACRLevel2Mandatory
	)

	testCases := []struct {
		name           string
		target         record.ACRLevel
		sessionACR     record.ACRLevel
		authMethods    string
		sessionOTPGen  int64
		userOTPGen     int64
		userOTPEnabled bool
		reuseAllowed   bool
		want           StepUp
		wantNeedsCheck bool
	}{
		{
			name:           "canonical marked optional session permitted for optional target",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpNone,
			wantNeedsCheck: true,
		},
		{
			name:           "canonical marked optional session denied for strict optional target",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   false,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: true,
		},
		{
			name:           "canonical marked optional session satisfies level 1 target without entry",
			target:         level1,
			sessionACR:     optional,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   false,
			want:           StepUpNone,
			wantNeedsCheck: false,
		},
		{
			name:           "canonical marked optional session owes level step-up for mandatory target",
			target:         mandatory,
			sessionACR:     optional,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpLevel,
			wantNeedsCheck: false,
		},
		{
			name:           "canonical marked optional session with moved OTP generation owes config change before reuse",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     3,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpLevel2GenerationChanged,
			wantNeedsCheck: false,
		},
		{
			name:           "reversed marker earns no credit even when reuse allowed",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "remembered_browser pwd",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "repeated marker earns no credit even when reuse allowed",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd remembered_browser remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "mixed otp and marker earns no credit even when reuse allowed",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd otp remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "mixed recovery_code and marker earns no credit even when reuse allowed",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd recovery_code remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "double-space malformed marker earns no credit even when reuse allowed",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd  remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "tab-delimited malformed marker earns no credit even when reuse allowed",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd\tremembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:          "marker without pwd earns no credit even when reuse allowed",
			target:        optional,
			sessionACR:    optional,
			authMethods:   "remembered_browser",
			sessionOTPGen: 2, userOTPGen: 2, userOTPEnabled: true, reuseAllowed: true,
			want:           StepUpLevel1Method,
			wantNeedsCheck: false,
		},
		{
			name:           "corrupted mandatory session carrying marker earns no credit for mandatory target",
			target:         mandatory,
			sessionACR:     mandatory,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "corrupted mandatory session carrying marker earns no credit for optional target",
			target:         optional,
			sessionACR:     mandatory,
			authMethods:    "pwd remembered_browser",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   true,
			want:           StepUpRememberedBrowser,
			wantNeedsCheck: false,
		},
		{
			name:           "genuine stronger mandatory otp session satisfies optional target without reuse",
			target:         optional,
			sessionACR:     mandatory,
			authMethods:    "pwd otp",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   false,
			want:           StepUpNone,
			wantNeedsCheck: false,
		},
		{
			name:           "genuine optional recovery_code session satisfies optional target without reuse",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd recovery_code",
			sessionOTPGen:  2,
			userOTPGen:     2,
			userOTPEnabled: true,
			reuseAllowed:   false,
			want:           StepUpNone,
			wantNeedsCheck: false,
		},
		{
			name:           "unenrolled optional pwd session satisfies optional target without reuse",
			target:         optional,
			sessionACR:     optional,
			authMethods:    "pwd",
			sessionOTPGen:  0,
			userOTPGen:     0,
			userOTPEnabled: false,
			reuseAllowed:   false,
			want:           StepUpNone,
			wantNeedsCheck: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := &record.UserSession{
				ACRLevel:         tc.sessionACR,
				AuthMethods:      tc.authMethods,
				Level2Generation: tc.sessionOTPGen,
				User: record.User{
					OTPEnabled:       tc.userOTPEnabled,
					Level2Generation: tc.userOTPGen,
				},
			}

			assert.Equal(t, tc.wantNeedsCheck, NeedsRememberedBrowserReuseCheck(tc.target, session))
			got, err := StepUpOwed(tc.target, session, tc.reuseAllowed)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("StepUpOwedWithRegistry checks registry level-2 holding while still rejecting marked sessions", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDPassword,
					FactorKinds: signinmethods.FactorKnowledge,
					AMRValues:   []string{"pwd"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level1,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
					Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "webauthn",
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.EmailVerified },
					Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
				},
			},
		)
		require.NoError(t, err)

		// User holds the synthetic level-2 method (EmailVerified=true) even without OTPEnabled.
		heldMandatory := &record.UserSession{
			ACRLevel:         mandatory,
			AuthMethods:      "pwd webauthn",
			Level2Generation: 2,
			User:             record.User{OTPEnabled: false, EmailVerified: true, Level2Generation: 2},
		}
		got, err := StepUpOwedWithRegistry(reg, mandatory, heldMandatory, false)
		require.NoError(t, err)
		assert.Equal(t, StepUpNone, got)

		// Without holding the synthetic level-2 method, mandatory still owes setup.
		missingMandatory := *heldMandatory
		missingMandatory.User.EmailVerified = false
		got, err = StepUpOwedWithRegistry(reg, mandatory, &missingMandatory, false)
		require.NoError(t, err)
		assert.Equal(t, StepUpLevel2MethodMissing, got)

		// Even when holding the synthetic method, a marked session earns no credit at mandatory.
		markedMandatory := *heldMandatory
		markedMandatory.AuthMethods = CanonicalRememberedBrowserMethods
		got, err = StepUpOwedWithRegistry(reg, mandatory, &markedMandatory, true)
		require.NoError(t, err)
		assert.Equal(t, StepUpRememberedBrowser, got)
	})

	t.Run("StepUpOwedWithPolicy checks active level-2 policy and account needs", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDPassword,
					FactorKinds: signinmethods.FactorKnowledge,
					AMRValues:   []string{"pwd"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Step:          signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDOTP,
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"otp"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:               signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "sms_code",
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"sms"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level2,
					Needs:         signinmethods.Needs{VerifiedPhone: true},
					Held:          func(u *record.User) bool { return u != nil && u.PhoneNumber != "" },
					Step:          signinmethods.Step{State: "level2_sms", Path: "/auth/sms"},
				},
			},
		)
		require.NoError(t, err)

		smsPolicy := signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{"sms_code"}}

		// User holds OTP, but active level-2 policy only accepts sms_code -> owes setup.
		otpHolderSession := &record.UserSession{
			ACRLevel:         mandatory,
			AuthMethods:      "pwd otp",
			Level2Generation: 2,
			User:             record.User{OTPEnabled: true, Level2Generation: 2},
		}
		got, err := StepUpOwedWithPolicy(reg, smsPolicy, mandatory, otpHolderSession, false)
		require.NoError(t, err)
		assert.Equal(t, StepUpLevel2MethodMissing, got)

		// User holds sms_code without verified phone -> account need unmet -> owes setup.
		unverifiedPhoneSession := &record.UserSession{
			ACRLevel:         mandatory,
			AuthMethods:      "pwd sms_code",
			Level2Generation: 2,
			User:             record.User{PhoneNumber: "+15551234", PhoneNumberVerified: false, Level2Generation: 2},
		}
		got, err = StepUpOwedWithPolicy(reg, smsPolicy, mandatory, unverifiedPhoneSession, false)
		require.NoError(t, err)
		assert.Equal(t, StepUpLevel2MethodMissing, got)

		// User holds sms_code with verified phone -> satisfies active policy.
		verifiedPhoneSession := *unverifiedPhoneSession
		verifiedPhoneSession.User.PhoneNumberVerified = true
		got, err = StepUpOwedWithPolicy(reg, smsPolicy, mandatory, &verifiedPhoneSession, false)
		require.NoError(t, err)
		assert.Equal(t, StepUpNone, got)
	})
}

func TestSessionMethodFit(t *testing.T) {
	for _, tc := range []struct {
		methods string
		target  record.ACRLevel
		want    StepUp
	}{
		{"retired otp", record.ACRLevel1, StepUpLevel1Method},
		{"retired otp", record.ACRLevel2Mandatory, StepUpLevel1Method},
		{"pwd retired", record.ACRLevel1, StepUpNone},
		{"pwd retired", record.ACRLevel2Optional, StepUpLevel2Method},
		{"pwd retired", record.ACRLevel2Mandatory, StepUpLevel2Method},
		{"pwd retired recovery_code", record.ACRLevel2Mandatory, StepUpNone},
		{"pwd retired otp", record.ACRLevel2Mandatory, StepUpNone},
	} {
		session := &record.UserSession{ACRLevel: record.ACRLevel2Mandatory, AuthMethods: tc.methods, User: record.User{OTPEnabled: true}}
		got, err := StepUpOwed(tc.target, session, false)
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, "%s at %s", tc.methods, tc.target)
		assert.Equal(t, tc.methods, session.AuthMethods)
	}
}

func TestSessionMethodFitMultiFactorAndDualLevel(t *testing.T) {
	reg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "passkey", FactorKinds: signinmethods.FactorPossession | signinmethods.FactorInherence, StandaloneMultiFactor: true, AMRValues: []string{"hwk"}},
			Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, Step: signinmethods.Step{State: "passkey", Path: "/auth/passkey"}},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "email_code", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"email_code"}},
			Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1 | signinmethods.Level2, Step: signinmethods.Step{State: "email_code", Path: "/auth/email-code"}, Held: func(u *record.User) bool { return u.EmailVerified }},
		})
	require.NoError(t, err)
	session := &record.UserSession{ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "passkey"}
	got, err := StepUpOwedWithRegistry(reg, record.ACRLevel2Mandatory, session, false)
	require.NoError(t, err)
	assert.Equal(t, StepUpNone, got)
	session.AuthMethods = "email_code"
	session.User.EmailVerified = true
	got, err = StepUpOwedWithRegistry(reg, record.ACRLevel2Mandatory, session, false)
	require.NoError(t, err)
	assert.Equal(t, StepUpLevel2Method, got)
}

// A client cannot exclude TOTP in the built-in registry. Give both clients a
// usable enrollment route. An account fallback can stand in for the held passkey.
func TestClientSecondMethodFitAndClaims(t *testing.T) {
	methods := append(signinmethods.Default().Methods(), signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "passkey", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
		Flow: signinmethods.Flow{
			AllowedLevels: signinmethods.Level2, RequiresEnrollment: true,
			Held:      func(user *record.User) bool { return user != nil && user.PhoneNumberVerified },
			Step:      signinmethods.Step{State: "level2_passkey", Path: "/auth/passkey"},
			SetupStep: signinmethods.Step{State: "setup_passkey", Path: "/auth/setup-passkey"},
		},
	})
	reg, err := signinmethods.NewRegistry(methods...)
	require.NoError(t, err)
	settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp","passkey"]`}
	deployment := reg.ParsePolicy(settings).Usable
	require.NoError(t, reg.ValidatePolicy(deployment, settings))
	noOTP := deployment.ForClient(&record.Client{DisabledSignInMethods: `["otp"]`})
	require.Zero(t, reg.BlockedLevel(noOTP, settings))
	require.Equal(t, []string{"passkey"}, noOTP.Level2)
	first := time.Unix(1700000000, 0).UTC()
	last := first.Add(10 * time.Minute)
	for _, tc := range []struct {
		proof    string
		acr      record.ACRLevel
		amr      string
		authTime time.Time
		step     StepUp
	}{
		{"otp", record.ACRLevel1, "pwd", first, StepUpLevel2Method},
		{"recovery_code", record.ACRLevel2Mandatory, "pwd recovery_code mfa", last, StepUpNone},
		{"otp recovery_code", record.ACRLevel2Mandatory, "pwd recovery_code mfa", first, StepUpNone},
	} {
		proof := tc.proof
		t.Run(proof, func(t *testing.T) {
			session := &record.UserSession{
				ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "pwd " + proof,
				Level1AuthTime: first, AuthTime: last,
				User: record.User{ID: 1, OTPEnabled: true, PhoneNumberVerified: true},
			}
			original := *session
			owed, err := StepUpOwedWithPolicy(reg, noOTP, record.ACRLevel1, session, false)
			require.NoError(t, err)
			assert.Equal(t, StepUpNone, owed)
			grant := SessionForGrant(reg, noOTP, session)
			assert.Equal(t, tc.acr, grant.ACRLevel)
			assert.Equal(t, tc.amr, reg.ProjectAMRString(grant.AuthMethods))
			assert.Equal(t, tc.authTime, grant.AuthTime)
			for _, target := range []record.ACRLevel{record.ACRLevel2Optional, record.ACRLevel2Mandatory} {
				owed, err = StepUpOwedWithPolicy(reg, noOTP, target, session, false)
				require.NoError(t, err)
				assert.Equal(t, tc.step, owed)
			}
			owed, err = StepUpOwedWithPolicy(reg, deployment, record.ACRLevel2Mandatory, session, false)
			require.NoError(t, err)
			assert.Equal(t, StepUpNone, owed)
			full := SessionForGrant(reg, deployment, session)
			assert.Equal(t, "pwd "+proof+" mfa", reg.ProjectAMRString(full.AuthMethods))
			assert.Equal(t, last, full.AuthTime)
			assert.Equal(t, original, *session)
		})
	}

	// A policy that accepts only passkeys cannot use recovery proof from
	// someone whose only enrollment is the excluded authenticator.
	otpOnly := &record.UserSession{
		ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "pwd recovery_code",
		User: record.User{ID: 1, OTPEnabled: true}, Level1AuthTime: first, AuthTime: last,
	}
	lowered := SessionForGrant(reg, noOTP, otpOnly)
	assert.Equal(t, "pwd", lowered.AuthMethods)
	assert.Equal(t, record.ACRLevel1, lowered.ACRLevel)
	assert.Equal(t, first, lowered.AuthTime)

	// The passkey could have been repeated after TOTP without moving in the list.
	for _, proofs := range []string{"pwd otp passkey", "pwd passkey otp"} {
		t.Run(proofs, func(t *testing.T) {
			noPasskey := deployment.ForClient(&record.Client{DisabledSignInMethods: `["passkey"]`})
			require.Zero(t, reg.BlockedLevel(noPasskey, settings))
			session := &record.UserSession{
				ACRLevel: record.ACRLevel2Mandatory, AuthMethods: proofs, User: record.User{OTPEnabled: true},
				Started: first, LastAccessed: last, Level1AuthTime: first, AuthTime: last,
			}
			original := *session
			owed, err := StepUpOwedWithPolicy(reg, noPasskey, record.ACRLevel2Mandatory, session, false)
			require.NoError(t, err)
			assert.Equal(t, StepUpNone, owed)
			grant := SessionForGrant(reg, noPasskey, session)
			assert.Equal(t, record.ACRLevel2Mandatory, grant.ACRLevel)
			assert.Equal(t, []string{"pwd", "otp", "mfa"}, reg.ProjectAMR(grant.AuthMethods))
			// There is no separate TOTP timestamp on this row.
			assert.Equal(t, first, grant.AuthTime)
			maxAge := int64(60)
			assert.False(t, grant.IsValid(last, 3600, 3600, &maxAge))
			assert.True(t, session.IsValid(last, 3600, 3600, &maxAge))
			assert.Equal(t, original, *session)
		})
	}
}

func TestSessionForGrant_DualLevelMethodNowOnlyAcceptedAtLevel1(t *testing.T) {
	methods := append(signinmethods.Default().Methods(), signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "sms", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"sms"}},
		Flow: signinmethods.Flow{
			AllowedLevels: signinmethods.Level1 | signinmethods.Level2,
			Step:          signinmethods.Step{State: "sms", Path: "/auth/sms"},
			Held:          func(u *record.User) bool { return u.PhoneNumberVerified },
		},
	})
	reg, err := signinmethods.NewRegistry(methods...)
	require.NoError(t, err)
	settings := &record.Settings{SignInMethodsLevel1: `["pwd","sms"]`, SignInMethodsLevel2: `["otp","sms"]`}
	first := time.Unix(1700000000, 0).UTC()
	last := first.Add(10 * time.Minute)
	session := &record.UserSession{
		ACRLevel: record.ACRLevel2Mandatory, AuthMethods: "pwd sms",
		User:    record.User{OTPEnabled: true, PhoneNumberVerified: true},
		Started: first, LastAccessed: last, Level1AuthTime: first, AuthTime: last,
	}
	original := *session
	assert.Equal(t, record.ACRLevel2Mandatory, SessionForGrant(reg, reg.ParsePolicy(settings).Usable, session).ACRLevel)

	settings.SignInMethodsLevel2 = `["otp"]`
	policy := reg.ParsePolicy(settings).Usable
	require.NoError(t, reg.ValidatePolicy(policy, settings))
	owed, err := StepUpOwedWithPolicy(reg, policy, record.ACRLevel2Mandatory, session, false)
	require.NoError(t, err)
	assert.Equal(t, StepUpLevel2Method, owed)

	// Both proofs still count at level 1. The authentication time stays current
	// even though the grant cannot inherit the session's stronger level.
	grant := SessionForGrant(reg, policy, session)
	assert.Equal(t, record.ACRLevel1, grant.ACRLevel)
	assert.Equal(t, "pwd sms", grant.AuthMethods)
	assert.Equal(t, last, grant.AuthTime)
	maxAge := int64(60)
	assert.True(t, grant.IsValid(last, 3600, 3600, &maxAge))
	assert.Equal(t, original, *session)
}
