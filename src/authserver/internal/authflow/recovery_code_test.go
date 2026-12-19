package authflow

import (
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A non-OTP primary can back recovery. Losing it under the user lock
// cannot turn the client's excluded OTP into an eligible primary.
func TestRecoveryCodeSubmission(t *testing.T) {
	reg := activePolicyMultiMethodRegistry(t)
	settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp","security_key"]`}
	client := &record.Client{DefaultACRLevel: record.ACRLevel2Optional, DisabledSignInMethods: `["otp"]`}
	for _, tc := range []struct {
		name     string
		failures int64
		code     string
	}{
		{"blank", 0, " - "},
		{"last", 3, "last"},
		{"replay disables", 99, "spent"},
		{"locked", 100, "last"},
		{"primary removed", 0, "last"},
		{"client excludes only holding", 0, "last"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			log := &fakeAuditLogger{}
			user := &record.User{ID: 7, Enabled: true, OTPEnabled: true, EmailVerified: tc.name != "client excludes only holding", Level2Generation: 4}
			ac := ceremony.NewAuthContext(ceremony.Request{ClientID: "app", CeremonyID: "c"})
			ac.RecordLevel1Verified(signinmethods.IDPassword, user, time.Now().UTC())
			ac.AuthState = ceremony.AuthStateLevel2RecoveryCode
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(client, nil).Once()
			locked := *user
			locked.RecoveryCodeConsecutiveFailures = tc.failures
			locked.EmailVerified = user.EmailVerified && tc.name != "primary removed"
			if user.EmailVerified && tc.name != "blank" {
				tx := new(sql.Tx)
				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(&locked, nil).Once()
				switch tc.name {
				case "last":
					db.EXPECT().TryUseUserRecoveryCode(mock.Anything, tx, user.ID, mock.Anything).Return(true, nil).Once()
					db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(mock.Anything, tx, user.ID).Return(nil).Once()
					db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, tx, user.ID).Return(0, nil).Once()
				case "replay disables":
					db.EXPECT().TryUseUserRecoveryCode(mock.Anything, tx, user.ID, mock.Anything).Return(false, nil).Once()
					db.EXPECT().UserRecoveryCodeExists(mock.Anything, tx, user.ID, mock.Anything).Return(true, nil).Once()
					db.EXPECT().IncrementUserRecoveryCodeConsecutiveFailures(mock.Anything, tx, user.ID).Return(true, nil).Once()
				}
			}
			prompt := NewRecoveryCodePrompt(db, fakeSessionValidity{}, log).WithRegistry(reg)
			browser := &fakeOTPSubmissionBrowser{}
			result, err := NewRecoveryCodeSubmission(db, prompt).Run(t.Context(), browser, settings, ac, "", func() string {
				require.True(t, user.EmailVerified, "policy must be checked before reading a code")
				return tc.code
			})
			require.NoError(t, err)
			require.NoError(t, result.SaveErr)
			assert.Equal(t, tc.name == "last", browser.rotated)
			assert.Equal(t, tc.name == "replay disables", result.Disabled)
			if tc.name == "last" || result.Disabled {
				assert.Same(t, &locked, result.NoticeTo)
			} else {
				assert.Nil(t, result.NoticeTo)
			}
			switch tc.name {
			case "client excludes only holding":
				assert.Equal(t, "/auth/level1", result.NextStep)
				assert.Empty(t, log.entries)
			case "last":
				assert.Equal(t, "/auth/completed", result.NextStep)
				assert.Equal(t, "pwd recovery_code", ac.AuthMethods)
				assert.Equal(t, 0, result.Remaining)
			case "blank":
				assert.True(t, result.Missing)
				assert.Zero(t, browser.failureRecords)
				assert.Empty(t, log.entries)
			default:
				assert.True(t, result.Refused)
				assert.Equal(t, 1, browser.failureRecords)
				want := []string{audit.EventAuthFailedRecoveryCode}
				if tc.name == "replay disables" {
					want = []string{audit.EventRecoveryCodeReplayDetected, audit.EventAuthFailedRecoveryCode, audit.EventRecoveryCodesDisabled}
				}
				var events []string
				for _, entry := range log.entries {
					events = append(events, entry.event)
				}
				assert.Equal(t, want, events)
			}
			if result.Refused || result.Missing {
				require.Len(t, result.Choices, 1)
				assert.Equal(t, "security_key", result.Choices[0].Method.ID())
			}
		})
	}
}

func TestRecoveryCodePrompt_OffersAllHeldPrimariesDuringLockout(t *testing.T) {
	db := datamocks.NewDatabase(t)
	user := &record.User{ID: 7, Enabled: true, OTPEnabled: true, EmailVerified: true, OTPConsecutiveFailures: 100, RecoveryCodeConsecutiveFailures: 100}
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app").Return(&record.Client{DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
	ac := ceremony.NewAuthContext(ceremony.Request{ClientID: "app", CeremonyID: "c"})
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, time.Now().UTC())
	ac.AuthState = ceremony.AuthStateLevel2RecoveryCode
	settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["security_key","otp"]`}
	prompt := NewRecoveryCodePrompt(db, fakeSessionValidity{}, &fakeAuditLogger{}).WithRegistry(activePolicyMultiMethodRegistry(t))
	result, err := prompt.Run(t.Context(), &fakeOTPSubmissionBrowser{}, settings, ac, "")
	require.NoError(t, err)
	require.Len(t, result.Choices, 2)
	assert.Equal(t, "security_key", result.Choices[0].Method.ID())
	assert.Equal(t, "otp", result.Choices[1].Method.ID())
}
