package signinmethods

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordedAuditEvent struct {
	event   string
	details map[string]interface{}
}

type auditCapture struct {
	entries []recordedAuditEvent
}

func (c *auditCapture) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	c.entries = append(c.entries, recordedAuditEvent{event: auditEvent, details: details})
}

func multiMethodAuditRegistry(t *testing.T) *Registry {
	t.Helper()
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
			Protocol: Protocol{ID: "passkey", FactorKinds: FactorPossession | FactorInherence, StandaloneMultiFactor: true, AMRValues: []string{"hwk"}},
			Flow: Flow{
				AllowedLevels:      Level1 | Level2,
				RequiresEnrollment: true,
				Held:               func(*record.User) bool { return false },
				Needs:              Needs{JavaScript: true},
				Step:               Step{State: "step_passkey", Path: "/auth/passkey"},
			},
		},
		Method{
			Protocol: Protocol{ID: "email_otp", FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
			Flow: Flow{
				AllowedLevels: Level1 | Level2,
				Needs:         Needs{EmailDelivery: true, EmailAddress: true},
				Step:          Step{State: "step_email_otp", Path: "/auth/email-otp"},
			},
		},
		Method{
			Protocol: Protocol{ID: IDOTP, FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
			Flow: Flow{
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:          Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		Method{
			Protocol: Protocol{ID: IDRecoveryCode, FactorKinds: FactorPossession, AMRValues: []string{"recovery_code"}},
			Flow:     Flow{FallbackOf: IDOTP},
		},
	)
	require.NoError(t, err)
	return reg
}

func TestDetectPolicyChange(t *testing.T) {
	reg := multiMethodAuditRegistry(t)
	defaults := reg.DefaultPolicy()

	t.Run("exact defaults are a no-op", func(t *testing.T) {
		got := reg.DetectPolicyChange(&record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}, defaults)

		assert.False(t, got.Changed)
		assert.Equal(t, LevelPolicy{Level1: []string{"pwd"}, Level2: []string{"otp"}}, got.Old)
		assert.Empty(t, got.OldInvalid)
		assert.Equal(t, defaults, got.New)
	})

	t.Run("formatting-only differences are ignored as a no-op", func(t *testing.T) {
		got := reg.DetectPolicyChange(&record.Settings{
			SignInMethodsLevel1: "  [ \n \"pwd\" \t ] ",
			SignInMethodsLevel2: "\n[ \"otp\" ]\n",
		}, defaults)

		assert.False(t, got.Changed)
		assert.Empty(t, got.OldInvalid)
		assert.Equal(t, LevelPolicy{Level1: []string{"pwd"}, Level2: []string{"otp"}}, got.Old)
		assert.Equal(t, defaults, got.New)
	})

	t.Run("reorder counts as a change without invalid_levels", func(t *testing.T) {
		got := reg.DetectPolicyChange(&record.Settings{
			SignInMethodsLevel1: `["passkey","pwd"]`,
			SignInMethodsLevel2: `["otp","passkey"]`,
		}, LevelPolicy{
			Level1: []string{"pwd", "passkey"},
			Level2: []string{"otp", "passkey"},
		})

		assert.True(t, got.Changed)
		assert.Empty(t, got.OldInvalid)
		assert.Equal(t, []string{"passkey", "pwd"}, got.Old.Level1)
		assert.Equal(t, []string{"otp", "passkey"}, got.Old.Level2)
		assert.Equal(t, []string{"pwd", "passkey"}, got.New.Level1)
		assert.Equal(t, []string{"otp", "passkey"}, got.New.Level2)
	})

	t.Run("removing a configured unavailable method counts as a change", func(t *testing.T) {
		// SMTP is off so email_otp is unavailable, yet removing it from stored config is a real cleanup change.
		got := reg.DetectPolicyChange(&record.Settings{
			SMTPEnabled:         false,
			SignInMethodsLevel1: `["pwd","email_otp"]`,
			SignInMethodsLevel2: `["otp"]`,
		}, defaults)

		assert.True(t, got.Changed)
		assert.Empty(t, got.OldInvalid)
		assert.Equal(t, []string{"pwd", "email_otp"}, got.Old.Level1)
		assert.Equal(t, []string{"pwd"}, got.New.Level1)
	})

	t.Run("valid empty array is a change without invalid_levels and keeps non-nil slice", func(t *testing.T) {
		got := reg.DetectPolicyChange(&record.Settings{
			SignInMethodsLevel1: `[]`,
			SignInMethodsLevel2: `["otp"]`,
		}, defaults)

		assert.True(t, got.Changed)
		assert.Empty(t, got.OldInvalid)
		require.NotNil(t, got.Old.Level1)
		assert.Empty(t, got.Old.Level1)
		assert.Equal(t, []string{"otp"}, got.Old.Level2)
	})

	t.Run("repair with invalid items beside valid default IDs still counts as a change", func(t *testing.T) {
		// Even though the valid IDs after parsing already equal defaults, cleaning up bogus/duplicate/fallback/reserved entries is an explicit repair.
		got := reg.DetectPolicyChange(&record.Settings{
			SignInMethodsLevel1: `["pwd","unknown_raw_secret","pwd","mfa"]`,
			SignInMethodsLevel2: `["otp","recovery_code","remembered_browser"]`,
		}, defaults)

		assert.True(t, got.Changed)
		assert.Equal(t, []int{1, 2}, got.OldInvalid)
		assert.Equal(t, []string{"pwd"}, got.Old.Level1)
		assert.Equal(t, []string{"otp"}, got.Old.Level2)
		assert.Equal(t, defaults, got.New)
	})

	t.Run("repair of malformed, null, object, or non-string storage yields empty valid slices and affected levels", func(t *testing.T) {
		cases := []struct {
			name        string
			rawL1       string
			rawL2       string
			wantOldL1   []string
			wantOldL2   []string
			wantInvalid []int
		}{
			{
				name:        "level 1 malformed json only",
				rawL1:       `not-json-raw-value`,
				rawL2:       `["otp"]`,
				wantOldL1:   []string{},
				wantOldL2:   []string{"otp"},
				wantInvalid: []int{1},
			},
			{
				name:        "level 2 non-string item only",
				rawL1:       `["pwd"]`,
				rawL2:       `["otp", 42]`,
				wantOldL1:   []string{"pwd"},
				wantOldL2:   []string{},
				wantInvalid: []int{2},
			},
			{
				name:        "both levels invalid shape and null",
				rawL1:       `{"pwd":true}`,
				rawL2:       `null`,
				wantOldL1:   []string{},
				wantOldL2:   []string{},
				wantInvalid: []int{1, 2},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := reg.DetectPolicyChange(&record.Settings{
					SignInMethodsLevel1: tc.rawL1,
					SignInMethodsLevel2: tc.rawL2,
				}, defaults)

				assert.True(t, got.Changed)
				assert.Equal(t, tc.wantInvalid, got.OldInvalid)
				require.NotNil(t, got.Old.Level1)
				require.NotNil(t, got.Old.Level2)
				assert.Equal(t, tc.wantOldL1, got.Old.Level1)
				assert.Equal(t, tc.wantOldL2, got.Old.Level2)
			})
		}
	})
}

func TestLogPolicyChange(t *testing.T) {
	ctx := context.Background()

	t.Run("no-op, nil logger, unknown actor_source, or empty recovery command emit nothing", func(t *testing.T) {
		capture := &auditCapture{}
		LogPolicyChange(ctx, nil, PolicyChangeAudit{
			Change:      PolicyChange{Changed: true, Old: LevelPolicy{Level1: []string{}, Level2: []string{"otp"}}, New: LevelPolicy{Level1: []string{"pwd"}, Level2: []string{"otp"}}},
			ActorSource: audit.SignInMethodsActorSourceAdministrator,
		})
		LogPolicyChange(ctx, capture, PolicyChangeAudit{
			Change:       PolicyChange{Changed: false},
			ActorSource:  audit.SignInMethodsActorSourceAdministrator,
			LoggedInUser: "admin-sub",
		})
		LogPolicyChange(ctx, capture, PolicyChangeAudit{
			Change:       PolicyChange{Changed: true},
			ActorSource:  "self",
			LoggedInUser: "user-sub",
		})
		LogPolicyChange(ctx, capture, PolicyChangeAudit{
			Change:      PolicyChange{Changed: true},
			ActorSource: audit.SignInMethodsActorSourceRecoveryCommand,
			Command:     "",
		})
		assert.Empty(t, capture.entries)
	})

	t.Run("normal change omits old.invalid_levels and matches actor contract", func(t *testing.T) {
		change := PolicyChange{
			Changed: true,
			Old:     LevelPolicy{Level1: []string{"passkey", "pwd"}, Level2: []string{"otp"}},
			New:     LevelPolicy{Level1: []string{"pwd", "passkey"}, Level2: []string{"otp"}},
		}

		for _, tc := range []struct {
			name        string
			actorSource string
			loggedIn    string
			command     string
			wantExtra   map[string]interface{}
			absentKey   string
		}{
			{
				name:        "administrator API save",
				actorSource: audit.SignInMethodsActorSourceAdministrator,
				loggedIn:    "admin-subject-123",
				wantExtra:   map[string]interface{}{"logged_in_user": "admin-subject-123"},
				absentKey:   "command",
			},
			{
				name:        "client credentials API save",
				actorSource: audit.SignInMethodsActorSourceClient,
				loggedIn:    "automation-client",
				wantExtra:   map[string]interface{}{"logged_in_user": "automation-client"},
				absentKey:   "command",
			},
			{
				name:        "recovery command",
				actorSource: audit.SignInMethodsActorSourceRecoveryCommand,
				command:     "goiabada-authserver recover",
				wantExtra:   map[string]interface{}{"command": "goiabada-authserver recover"},
				absentKey:   "logged_in_user",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				capture := &auditCapture{}
				LogPolicyChange(ctx, capture, PolicyChangeAudit{
					Change:       change,
					ActorSource:  tc.actorSource,
					LoggedInUser: tc.loggedIn,
					Command:      tc.command,
				})

				require.Len(t, capture.entries, 1)
				assert.Equal(t, audit.EventUpdatedSignInMethodsSettings, capture.entries[0].event)

				want := map[string]interface{}{
					"actor_source": tc.actorSource,
					"old": map[string]interface{}{
						"level1": []string{"passkey", "pwd"},
						"level2": []string{"otp"},
					},
					"new": map[string]interface{}{
						"level1": []string{"pwd", "passkey"},
						"level2": []string{"otp"},
					},
				}
				for k, v := range tc.wantExtra {
					want[k] = v
				}
				assert.Equal(t, want, capture.entries[0].details)
				assert.NotContains(t, capture.entries[0].details, tc.absentKey)
				assert.NotContains(t, capture.entries[0].details, "user_id")
				oldMap := capture.entries[0].details["old"].(map[string]interface{})
				assert.NotContains(t, oldMap, "invalid_levels")
			})
		}
	})

	t.Run("repair includes old.invalid_levels identically across API and recovery without raw text", func(t *testing.T) {
		reg := multiMethodAuditRegistry(t)
		change := reg.DetectPolicyChange(&record.Settings{
			SignInMethodsLevel1: `not-valid-secret-payload`,
			SignInMethodsLevel2: `["otp","secret-bogus-value"]`,
		}, reg.DefaultPolicy())
		require.True(t, change.Changed)

		actors := []PolicyChangeAudit{
			{Change: change, ActorSource: audit.SignInMethodsActorSourceAdministrator, LoggedInUser: "admin-sub"},
			{Change: change, ActorSource: audit.SignInMethodsActorSourceClient, LoggedInUser: "machine-client"},
			{Change: change, ActorSource: audit.SignInMethodsActorSourceRecoveryCommand, Command: "goiabada-authserver recover"},
		}

		wantOld := map[string]interface{}{
			"level1":         []string{},
			"level2":         []string{"otp"},
			"invalid_levels": []int{1, 2},
		}
		wantNew := map[string]interface{}{
			"level1": []string{"pwd"},
			"level2": []string{"otp"},
		}

		for _, actor := range actors {
			capture := &auditCapture{}
			LogPolicyChange(ctx, capture, actor)

			require.Len(t, capture.entries, 1)
			details := capture.entries[0].details
			assert.Equal(t, wantOld, details["old"])
			assert.Equal(t, wantNew, details["new"])
			assert.NotContains(t, details["new"].(map[string]interface{}), "invalid_levels")

			rawJSON, err := json.Marshal(details)
			require.NoError(t, err)
			assert.NotContains(t, string(rawJSON), "not-valid-secret-payload")
			assert.NotContains(t, string(rawJSON), "secret-bogus-value")
			assert.Contains(t, string(rawJSON), `"level1":[]`)
			assert.Contains(t, string(rawJSON), `"invalid_levels":[1,2]`)
		}
	})
}
