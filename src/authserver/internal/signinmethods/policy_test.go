package signinmethods

import (
	"context"
	"log/slog"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/signinmethodadvice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func syntheticPolicyTestRegistry(t *testing.T) *Registry {
	t.Helper()

	reg, err := NewRegistryWithDefaults(
		LevelPolicy{
			Level1: []string{IDPassword},
			Level2: []string{IDOTP},
		},
		Method{
			Protocol: Protocol{
				ID:          IDPassword,
				FactorKinds: FactorKnowledge,
				AMRValues:   []string{"pwd"},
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
				PhishingResistant:     true,
				AMRValues:             []string{"hwk", "user"},
			},
			Flow: Flow{
				AllowedLevels:      Level1 | Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.Username == "has-passkey" },
				Needs:              Needs{JavaScript: true},
				Step:               Step{State: "auth_passkey", Path: "/auth/passkey"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          "email_code",
				FactorKinds: FactorPossession,
				AMRValues:   []string{"email_code"},
			},
			Flow: Flow{
				AllowedLevels:      Level1 | Level2,
				RequiresEnrollment: false,
				Held:               func(u *record.User) bool { return u != nil && u.Email != "" },
				Needs:              Needs{EmailDelivery: true, EmailAddress: true},
				Step:               Step{State: "auth_email_code", Path: "/auth/email-code"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          "sms_enroll",
				FactorKinds: FactorPossession,
				AMRValues:   []string{"sms"},
			},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.Username == "has-sms" },
				Needs:              Needs{VerifiedPhone: true},
				Step:               Step{State: "level2_sms", Path: "/auth/sms"},
				SetupStep:          Step{State: "level2_sms_setup", Path: "/auth/sms/setup"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          "open_ticket",
				FactorKinds: FactorInherence,
				AMRValues:   []string{"ticket"},
			},
			Flow: Flow{
				AllowedLevels:      Level1,
				RequiresEnrollment: false,
				Held:               func(u *record.User) bool { return u != nil },
				Step:               Step{State: "level1_ticket", Path: "/auth/ticket"},
			},
		},
		Method{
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
				SetupStep:          Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          IDRecoveryCode,
				FactorKinds: FactorPossession,
				AMRValues:   []string{"recovery_code"},
			},
			Flow: Flow{
				FallbackOf: IDOTP,
			},
		},
	)
	require.NoError(t, err)
	return reg
}

func TestEncodePolicyAndMetadataHelpers(t *testing.T) {
	l1, l2, err := EncodePolicy(Default().DefaultPolicy())
	require.NoError(t, err)
	assert.Equal(t, `["pwd"]`, l1)
	assert.Equal(t, `["otp"]`, l2)

	emptyEncoded, err := EncodeLevelMethods(nil)
	require.NoError(t, err)
	assert.Equal(t, `[]`, emptyEncoded)

	orderedEncoded, err := EncodeLevelMethods([]string{"passkey", "pwd"})
	require.NoError(t, err)
	assert.Equal(t, `["passkey","pwd"]`, orderedEncoded)

	assert.Equal(t, []string{signinmethodadvice.KindKnowledge, signinmethodadvice.KindPossession, signinmethodadvice.KindInherence},
		(FactorInherence | FactorKnowledge | FactorPossession).Names())
	assert.Equal(t, []int{1, 2}, (Level1 | Level2).Numbers())

	allNeeds := Needs{EmailDelivery: true, EmailAddress: true, VerifiedPhone: true, JavaScript: true}
	assert.Equal(t, []string{
		signinmethodadvice.NeedEmailDelivery,
		signinmethodadvice.NeedEmailAddress,
		signinmethodadvice.NeedVerifiedPhone,
		signinmethodadvice.NeedJavaScript,
	}, allNeeds.Names())

	assert.Equal(t, []string{signinmethodadvice.NeedEmailDelivery}, allNeeds.MissingDeploymentNeeds(&record.Settings{SMTPEnabled: false}))
	assert.False(t, allNeeds.DeploymentNeedsMet(&record.Settings{SMTPEnabled: false}))
	assert.False(t, allNeeds.DeploymentNeedsMet(nil))
	assert.Empty(t, allNeeds.MissingDeploymentNeeds(&record.Settings{SMTPEnabled: true}))
	assert.True(t, allNeeds.DeploymentNeedsMet(&record.Settings{SMTPEnabled: true}))

	assert.False(t, Needs{EmailAddress: true}.AccountNeedsMet(nil))
	assert.False(t, Needs{EmailAddress: true}.AccountNeedsMet(&record.User{Email: "  "}))
	assert.True(t, Needs{EmailAddress: true}.AccountNeedsMet(&record.User{Email: "user@example.com"}))
	assert.False(t, Needs{VerifiedPhone: true}.AccountNeedsMet(nil))
	assert.False(t, Needs{VerifiedPhone: true}.AccountNeedsMet(&record.User{PhoneNumber: "+15551234567", PhoneNumberVerified: false}))
	assert.False(t, Needs{VerifiedPhone: true}.AccountNeedsMet(&record.User{PhoneNumber: "", PhoneNumberVerified: true}))
	assert.True(t, Needs{VerifiedPhone: true}.AccountNeedsMet(&record.User{PhoneNumber: "+15551234567", PhoneNumberVerified: true}))
	assert.True(t, Needs{JavaScript: true, EmailDelivery: true}.AccountNeedsMet(nil))
}

func TestRegistry_ParseAndResolvePolicy(t *testing.T) {
	reg := syntheticPolicyTestRegistry(t)

	t.Run("default stored values parse cleanly without warnings or diagnostics", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}

		policy := reg.ResolvePolicy(context.Background(), settings)
		assert.True(t, policy.IsUsable())
		assert.Equal(t, []string{"pwd"}, policy.Configured.Level1)
		assert.Equal(t, []string{"otp"}, policy.Configured.Level2)
		assert.Equal(t, []string{"pwd"}, policy.Usable.Level1)
		assert.Equal(t, []string{"otp"}, policy.Usable.Level2)
		assert.Empty(t, policy.InvalidLevels)
		assert.Empty(t, policy.Diagnostics)
		assert.Empty(t, logs.Records())
		assert.Equal(t, `["pwd"]`, settings.SignInMethodsLevel1)
		assert.Equal(t, `["otp"]`, settings.SignInMethodsLevel2)
	})

	t.Run("formatting whitespace is ignored without invalid flag or warning", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		settings := &record.Settings{
			SignInMethodsLevel1: " [ \"pwd\" ] ",
			SignInMethodsLevel2: "\n[\t\"otp\"\n]\n",
		}

		policy := reg.ResolvePolicy(context.Background(), settings)
		assert.True(t, policy.IsUsable())
		assert.Equal(t, []string{"pwd"}, policy.Configured.Level1)
		assert.Equal(t, []string{"otp"}, policy.Configured.Level2)
		assert.Empty(t, policy.InvalidLevels)
		assert.Empty(t, policy.Diagnostics)
		assert.Empty(t, logs.Records())
		// Never rewrites on read.
		assert.Equal(t, " [ \"pwd\" ] ", settings.SignInMethodsLevel1)
		assert.Equal(t, "\n[\t\"otp\"\n]\n", settings.SignInMethodsLevel2)
	})

	t.Run("retains first legal occurrence and warns with bounded attributes only", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		secretToken := "secret-raw-id-never-log"
		settings := &record.Settings{
			SignInMethodsLevel1: `["` + secretToken + `","mfa","remembered_browser","recovery_code","otp","passkey","pwd","passkey"]`,
			SignInMethodsLevel2: `["pwd","otp","recovery_code","otp"]`,
		}

		policy := reg.ResolvePolicy(context.Background(), settings)
		assert.True(t, policy.IsUsable())
		assert.Equal(t, []string{"passkey", "pwd"}, policy.Configured.Level1)
		assert.Equal(t, []string{"otp"}, policy.Configured.Level2)
		assert.Equal(t, []int{1, 2}, policy.InvalidLevels)
		assert.True(t, policy.LevelIsInvalid(1))
		assert.True(t, policy.LevelIsInvalid(2))
		assert.Equal(t, []Diagnostic{
			{Code: signinmethodadvice.DiagnosticInvalidStoredMethods, Level: 1},
			{Code: signinmethodadvice.DiagnosticInvalidStoredMethods, Level: 2},
		}, policy.Diagnostics)

		recs := logs.Records()
		require.NotEmpty(t, recs)
		for _, rec := range recs {
			assert.Equal(t, slog.LevelWarn, rec.Level)
			assert.NotContains(t, rec.Message, secretToken)
			// Only bounded attributes: level (int64) and reason (string).
			assert.Len(t, rec.Attrs, 2)
			_, hasLevel := rec.Attrs["level"]
			reasonVal, hasReason := rec.Attrs["reason"]
			assert.True(t, hasLevel)
			assert.True(t, hasReason)
			assert.NotContains(t, reasonVal, secretToken)
		}
		assert.Equal(t, []PolicyParseIssue{
			{Level: 1, Reason: ParseReasonUnknownMethod},
			{Level: 1, Reason: ParseReasonReservedMethod},
			{Level: 1, Reason: ParseReasonFallbackMethod},
			{Level: 1, Reason: ParseReasonWrongLevel},
			{Level: 1, Reason: ParseReasonDuplicateMethod},
			{Level: 2, Reason: ParseReasonWrongLevel},
			{Level: 2, Reason: ParseReasonFallbackMethod},
			{Level: 2, Reason: ParseReasonDuplicateMethod},
		}, policy.Issues)
	})

	t.Run("malformed, null, wrong shape and non-string items yield empty affected list", func(t *testing.T) {
		badCases := []struct {
			name       string
			raw        string
			wantReason ParseReason
		}{
			{"empty string", "", ParseReasonMalformedJSON},
			{"malformed json", `["pwd"`, ParseReasonMalformedJSON},
			{"trailing json", `["pwd"] []`, ParseReasonMalformedJSON},
			{"null literal", `null`, ParseReasonInvalidShape},
			{"object shape", `{"level1":["pwd"]}`, ParseReasonInvalidShape},
			{"string scalar", `"pwd"`, ParseReasonInvalidShape},
			{"number scalar", `42`, ParseReasonInvalidShape},
			{"non-string number item drops whole level", `["pwd", 123]`, ParseReasonNonStringItem},
			{"non-string null item drops whole level", `["pwd", null]`, ParseReasonNonStringItem},
			{"non-string object item drops whole level", `["pwd", {}]`, ParseReasonNonStringItem},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				settings := &record.Settings{
					SignInMethodsLevel1: tc.raw,
					SignInMethodsLevel2: `["otp"]`,
				}
				policy := reg.ResolvePolicy(context.Background(), settings)
				assert.False(t, policy.IsUsable())
				assert.Empty(t, policy.Configured.Level1)
				assert.Empty(t, policy.Usable.Level1)
				assert.Equal(t, []string{"otp"}, policy.Usable.Level2)
				assert.Equal(t, []int{1}, policy.InvalidLevels)
				assert.Equal(t, []Diagnostic{
					{Code: signinmethodadvice.DiagnosticInvalidStoredMethods, Level: 1},
					{Code: signinmethodadvice.DiagnosticNoUsableMethod, Level: 1},
				}, policy.Diagnostics)
				assert.Equal(t, []PolicyParseIssue{{Level: 1, Reason: tc.wantReason}}, policy.Issues)
				require.Len(t, logs.Records(), 1)
				assert.Equal(t, int64(1), logs.Records()[0].Attrs["level"])
				assert.Equal(t, string(tc.wantReason), logs.Records()[0].Attrs["reason"])
			})
		}
	})

	t.Run("empty valid array yields no_usable_method without invalid_stored_methods", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `[]`,
		}
		policy := reg.ResolvePolicy(context.Background(), settings)
		assert.False(t, policy.IsUsable())
		assert.Empty(t, policy.InvalidLevels)
		assert.Equal(t, []Diagnostic{
			{Code: signinmethodadvice.DiagnosticNoUsableMethod, Level: 2},
		}, policy.Diagnostics)
		assert.Empty(t, logs.Records())
	})

	t.Run("configured vs usable reacts to SMTP changes", func(t *testing.T) {
		settings := &record.Settings{
			SignInMethodsLevel1: `["email_code","pwd"]`,
			SignInMethodsLevel2: `["email_code"]`,
			SMTPEnabled:         false,
		}
		policyOff := reg.ParsePolicy(settings)
		assert.Equal(t, []string{"email_code", "pwd"}, policyOff.Configured.Level1)
		assert.Equal(t, []string{"pwd"}, policyOff.Usable.Level1)
		assert.Equal(t, []string{"email_code"}, policyOff.Configured.Level2)
		assert.Empty(t, policyOff.Usable.Level2)
		assert.False(t, policyOff.IsUsable(), "empty usable level 2 makes policy unusable even for optional level 2")
		assert.Empty(t, policyOff.InvalidLevels)
		assert.Equal(t, []Diagnostic{
			{Code: signinmethodadvice.DiagnosticNoUsableMethod, Level: 2},
		}, policyOff.Diagnostics)

		settings.SMTPEnabled = true
		policyOn := reg.ParsePolicy(settings)
		assert.Equal(t, []string{"email_code", "pwd"}, policyOn.Usable.Level1)
		assert.Equal(t, []string{"email_code"}, policyOn.Usable.Level2)
		assert.True(t, policyOn.IsUsable())
		assert.Empty(t, policyOn.Diagnostics)
	})

	t.Run("nil settings fails closed", func(t *testing.T) {
		policy := reg.ParsePolicy(nil)
		assert.False(t, policy.IsUsable())
		assert.Equal(t, []int{1, 2}, policy.InvalidLevels)
		assert.Equal(t, []Diagnostic{
			{Code: signinmethodadvice.DiagnosticInvalidStoredMethods, Level: 1},
			{Code: signinmethodadvice.DiagnosticNoUsableMethod, Level: 1},
			{Code: signinmethodadvice.DiagnosticInvalidStoredMethods, Level: 2},
			{Code: signinmethodadvice.DiagnosticNoUsableMethod, Level: 2},
		}, policy.Diagnostics)
	})
}

func TestRegistry_ValidatePolicy(t *testing.T) {
	reg := syntheticPolicyTestRegistry(t)
	smtpOff := &record.Settings{SMTPEnabled: false}
	smtpOn := &record.Settings{SMTPEnabled: true}

	t.Run("accepts default and valid multi-method ordered policies", func(t *testing.T) {
		require.NoError(t, reg.ValidatePolicy(LevelPolicy{
			Level1: []string{IDPassword},
			Level2: []string{IDOTP},
		}, smtpOff))

		// Both-level primary allowed once at each level; shared ordinary Step gives setup route.
		require.NoError(t, reg.ValidatePolicy(LevelPolicy{
			Level1: []string{"passkey", IDPassword},
			Level2: []string{"passkey"},
		}, smtpOff))

		// Email delivery available when SMTP enabled, paired with universal setup route.
		require.NoError(t, reg.ValidatePolicy(LevelPolicy{
			Level1: []string{"email_code", "open_ticket"},
			Level2: []string{"email_code", "sms_enroll", IDOTP},
		}, smtpOn))
	})

	refusalCases := []struct {
		name             string
		policy           LevelPolicy
		settings         *record.Settings
		wantLevel        int
		wantIndex        int
		wantReason       ValidationReason
		wantMissingNeeds []string
		forbidInError    string
	}{
		{
			name:       "empty level 1",
			policy:     LevelPolicy{Level1: nil, Level2: []string{IDOTP}},
			settings:   smtpOff,
			wantLevel:  1,
			wantIndex:  -1,
			wantReason: ValidationReasonEmpty,
		},
		{
			name:       "empty level 2",
			policy:     LevelPolicy{Level1: []string{IDPassword}, Level2: []string{}},
			settings:   smtpOff,
			wantLevel:  2,
			wantIndex:  -1,
			wantReason: ValidationReasonEmpty,
		},
		{
			name:          "unknown ID never echoed",
			policy:        LevelPolicy{Level1: []string{"bogus-secret-token"}, Level2: []string{IDOTP}},
			settings:      smtpOff,
			wantLevel:     1,
			wantIndex:     0,
			wantReason:    ValidationReasonUnknownMethod,
			forbidInError: "bogus-secret-token",
		},
		{
			name:          "exact case required",
			policy:        LevelPolicy{Level1: []string{"PWD"}, Level2: []string{IDOTP}},
			settings:      smtpOff,
			wantLevel:     1,
			wantIndex:     0,
			wantReason:    ValidationReasonUnknownMethod,
			forbidInError: "PWD",
		},
		{
			name:       "whitespace around ID refused",
			policy:     LevelPolicy{Level1: []string{" pwd "}, Level2: []string{IDOTP}},
			settings:   smtpOff,
			wantLevel:  1,
			wantIndex:  0,
			wantReason: ValidationReasonUnknownMethod,
		},
		{
			name:          "reserved mfa refused",
			policy:        LevelPolicy{Level1: []string{"mfa"}, Level2: []string{IDOTP}},
			settings:      smtpOff,
			wantLevel:     1,
			wantIndex:     0,
			wantReason:    ValidationReasonReservedMethod,
			forbidInError: "mfa",
		},
		{
			name:          "reserved remembered_browser refused",
			policy:        LevelPolicy{Level1: []string{IDPassword}, Level2: []string{oidc.AMRRememberedBrowser}},
			settings:      smtpOff,
			wantLevel:     2,
			wantIndex:     0,
			wantReason:    ValidationReasonReservedMethod,
			forbidInError: oidc.AMRRememberedBrowser,
		},
		{
			name:       "direct fallback refused",
			policy:     LevelPolicy{Level1: []string{IDPassword}, Level2: []string{IDOTP, IDRecoveryCode}},
			settings:   smtpOff,
			wantLevel:  2,
			wantIndex:  1,
			wantReason: ValidationReasonFallbackMethod,
		},
		{
			name:       "wrong level refused at level 1",
			policy:     LevelPolicy{Level1: []string{IDOTP}, Level2: []string{IDOTP}},
			settings:   smtpOff,
			wantLevel:  1,
			wantIndex:  0,
			wantReason: ValidationReasonWrongLevel,
		},
		{
			name:       "wrong level refused at level 2",
			policy:     LevelPolicy{Level1: []string{IDPassword}, Level2: []string{IDPassword}},
			settings:   smtpOff,
			wantLevel:  2,
			wantIndex:  0,
			wantReason: ValidationReasonWrongLevel,
		},
		{
			name:             "unmet emailDelivery refused when SMTP off",
			policy:           LevelPolicy{Level1: []string{IDPassword, "email_code"}, Level2: []string{IDOTP}},
			settings:         smtpOff,
			wantLevel:        1,
			wantIndex:        1,
			wantReason:       ValidationReasonUnavailableMethod,
			wantMissingNeeds: []string{signinmethodadvice.NeedEmailDelivery},
		},
		{
			name:       "duplicate within level 1 refused",
			policy:     LevelPolicy{Level1: []string{IDPassword, "passkey", IDPassword}, Level2: []string{IDOTP}},
			settings:   smtpOff,
			wantLevel:  1,
			wantIndex:  2,
			wantReason: ValidationReasonDuplicateMethod,
		},
		{
			name:       "level 1 error precedes level 2 error",
			policy:     LevelPolicy{Level1: []string{"unknown"}, Level2: []string{}},
			settings:   smtpOff,
			wantLevel:  1,
			wantIndex:  0,
			wantReason: ValidationReasonUnknownMethod,
		},
		{
			name:       "level 2 without enrollable primary refused",
			policy:     LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"email_code"}},
			settings:   smtpOn,
			wantLevel:  2,
			wantIndex:  -1,
			wantReason: ValidationReasonNoLevel2SetupRoute,
		},
		{
			name:       "level 2 enrollable primary needing verified phone alone refused",
			policy:     LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"sms_enroll"}},
			settings:   smtpOn,
			wantLevel:  2,
			wantIndex:  -1,
			wantReason: ValidationReasonNoLevel2SetupRoute,
		},
	}

	for _, tc := range refusalCases {
		t.Run(tc.name, func(t *testing.T) {
			err := reg.ValidatePolicy(tc.policy, tc.settings)
			require.Error(t, err)
			var verr *ValidationError
			require.ErrorAs(t, err, &verr)
			assert.Equal(t, tc.wantLevel, verr.Level)
			assert.Equal(t, tc.wantIndex, verr.Index)
			assert.Equal(t, tc.wantReason, verr.Reason)
			if tc.wantMissingNeeds != nil {
				assert.Equal(t, tc.wantMissingNeeds, verr.MissingNeeds)
			}
			if tc.forbidInError != "" {
				assert.NotContains(t, verr.Error(), tc.forbidInError)
			}
		})
	}
}

func TestRegistry_IncompleteSetupStepGivesNoRoute(t *testing.T) {
	// Construct a registry directly to verify both ValidatePolicy and SelectLevel2WithPolicy share
	// the exact same rule: an incomplete SetupStep never falls back to Step and gives no route.
	pwd := Method{
		Protocol: Protocol{ID: IDPassword, FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
		Flow: Flow{
			AllowedLevels:      Level1,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
			Step:               Step{State: "level1_password", Path: "/auth/pwd"},
		},
	}
	brokenSetup := Method{
		Protocol: Protocol{ID: "broken_l2", FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
		Flow: Flow{
			AllowedLevels:      Level2,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return false },
			Step:               Step{State: "level2_broken", Path: "/auth/broken"},
			SetupStep:          Step{State: "level2_broken_setup", Path: ""},
		},
	}
	reg := &Registry{
		ordered: []Method{pwd, brokenSetup},
		byID:    map[string]int{IDPassword: 0, "broken_l2": 1},
		defaultPolicy: LevelPolicy{
			Level1: []string{IDPassword},
			Level2: []string{"broken_l2"},
		},
	}

	assert.False(t, reg.HasUniversalLevel2SetupRoute("broken_l2", &record.Settings{}))

	err := reg.ValidatePolicy(LevelPolicy{
		Level1: []string{IDPassword},
		Level2: []string{"broken_l2"},
	}, &record.Settings{})
	require.Error(t, err)
	var verr *ValidationError
	require.ErrorAs(t, err, &verr)
	assert.Equal(t, 2, verr.Level)
	assert.Equal(t, -1, verr.Index)
	assert.Equal(t, ValidationReasonNoLevel2SetupRoute, verr.Reason)

	_, selErr := reg.SelectLevel2(record.ACRLevel2Mandatory, &record.User{})
	require.Error(t, selErr)
}

func TestRegistry_MethodDescriptorsAndAdvice(t *testing.T) {
	reg := syntheticPolicyTestRegistry(t)

	descsOff := reg.MethodDescriptors(&record.Settings{SMTPEnabled: false})
	require.Len(t, descsOff, 7)
	assert.Equal(t, []string{IDPassword, "passkey", "email_code", "sms_enroll", "open_ticket", IDOTP, IDRecoveryCode},
		[]string{descsOff[0].ID, descsOff[1].ID, descsOff[2].ID, descsOff[3].ID, descsOff[4].ID, descsOff[5].ID, descsOff[6].ID})

	// passkey descriptor
	assert.Equal(t, MethodDescriptor{
		ID:                 "passkey",
		Kinds:              []string{signinmethodadvice.KindPossession, signinmethodadvice.KindInherence},
		AllowedLevels:      []int{1, 2},
		RequiresEnrollment: true,
		FallbackOf:         "",
		Needs:              []string{signinmethodadvice.NeedJavaScript},
		MissingNeeds:       []string{},
		Available:          true,
	}, descsOff[1])

	// email_code unavailable when SMTP off; only emailDelivery counts as missingNeed
	assert.Equal(t, MethodDescriptor{
		ID:                 "email_code",
		Kinds:              []string{signinmethodadvice.KindPossession},
		AllowedLevels:      []int{1, 2},
		RequiresEnrollment: false,
		FallbackOf:         "",
		Needs:              []string{signinmethodadvice.NeedEmailDelivery, signinmethodadvice.NeedEmailAddress},
		MissingNeeds:       []string{signinmethodadvice.NeedEmailDelivery},
		Available:          false,
	}, descsOff[2])

	// recovery_code inherits allowedLevels and requiresEnrollment from otp
	assert.Equal(t, MethodDescriptor{
		ID:                 IDRecoveryCode,
		Kinds:              []string{signinmethodadvice.KindPossession},
		AllowedLevels:      []int{2},
		RequiresEnrollment: true,
		Fallback:           true,
		FallbackOf:         IDOTP,
		Needs:              []string{},
		MissingNeeds:       []string{},
		Available:          true,
	}, descsOff[6])

	// SMTP on makes email_code available with empty missingNeeds.
	descsOn := reg.MethodDescriptors(&record.Settings{SMTPEnabled: true})
	assert.Empty(t, descsOn[2].MissingNeeds)
	assert.True(t, descsOn[2].Available)

	// Default policy advice matches password-only hint.
	defaultAdvice := reg.AdviceForPolicy(reg.DefaultPolicy(), &record.Settings{})
	assert.Equal(t, signinmethodadvice.Result{
		Hints: []signinmethodadvice.Advice{
			{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		},
		Warnings: []signinmethodadvice.Advice{},
	}, defaultAdvice)

	// Shared kind + mixed restriction advice matches core evaluator.
	overlapAdvice := reg.AdviceForPolicy(LevelPolicy{
		Level1: []string{"passkey", IDPassword},
		Level2: []string{IDOTP},
	}, &record.Settings{})
	assert.Empty(t, overlapAdvice.Hints)
	assert.Equal(t, []signinmethodadvice.Advice{
		{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		{Code: signinmethodadvice.CodeSharedFactorKind, Level: 2, Kinds: []string{signinmethodadvice.KindPossession}},
	}, overlapAdvice.Warnings)
}
