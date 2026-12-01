package authflow

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type fakeOTPSubmissionBrowser struct {
	rotated        bool
	failureRecords int
}

func (b *fakeOTPSubmissionBrowser) SaveAuthContext(*ceremony.AuthContext) error {
	return nil
}

func (b *fakeOTPSubmissionBrowser) ClearAuthContext(string) error {
	return nil
}

func (b *fakeOTPSubmissionBrowser) RegenerateSession(string, int64) error {
	b.rotated = true
	return nil
}

func (b *fakeOTPSubmissionBrowser) RecordCredentialFailure() {
	b.failureRecords++
}

type fakeSessionValidity struct {
	valid bool
}

func (s fakeSessionValidity) HasValidUserSession(*record.UserSession, int, int, *int64) bool {
	return s.valid
}

// OTPSubmission.Run checks level 1 proof once before calling readSubmission, so submitted
// credential fields are never read or dispatched when proof fails, the account is disabled, or the
// user lookup fails (#945 decision 1).
func TestOTPSubmission_ChecksProofBeforeReadingSubmission(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	recentPwd := now.Add(-5 * time.Minute)
	expiredPwd := now.Add(-ceremony.PasswordProofMaxAge - time.Second)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}

	cases := []struct {
		name                string
		level1AuthCompleted bool
		passwordVerifiedAt  *time.Time
		sessionID           string
		sessionValid        bool
		setupDB             func(db *datamocks.Database)
		wantAnswer          OTPAnswer
		wantErr             bool
	}{
		{
			name:                "session-backed, session identifier absent",
			level1AuthCompleted: false,
			sessionID:           "",
			setupDB:             func(*datamocks.Database) {},
			wantAnswer:          OTPRestarted,
		},
		{
			name:                "session-backed, session row gone",
			level1AuthCompleted: false,
			sessionID:           "sid-1",
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(nil, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "session-backed, session foreign",
			level1AuthCompleted: false,
			sessionID:           "sid-1",
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(&record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 999}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "session-backed, session expired",
			level1AuthCompleted: false,
			sessionID:           "sid-1",
			sessionValid:        false,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(&record.UserSession{ID: 1, SessionIdentifier: "sid-1", UserID: 7}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, generation moved",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &recentPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: true, AuthStateGeneration: 4}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, password cap expired",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &expiredPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: true, AuthStateGeneration: 3}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, password time missing",
			level1AuthCompleted: true,
			passwordVerifiedAt:  nil,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: true, AuthStateGeneration: 3}, nil).Once()
			},
			wantAnswer: OTPRestarted,
		},
		{
			name:                "password-backed, account disabled",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &recentPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(&record.User{ID: 7, Enabled: false, AuthStateGeneration: 3}, nil).Once()
				db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()
			},
			wantAnswer: OTPClientError,
		},
		{
			name:                "password-backed, user missing",
			level1AuthCompleted: true,
			passwordVerifiedAt:  &recentPwd,
			setupDB: func(db *datamocks.Database) {
				db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
					Return(nil, nil).Once()
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			tc.setupDB(db)
			browser := &fakeOTPSubmissionBrowser{}
			auditLogger := &fakeAuditLogger{}
			ac := &ceremony.AuthContext{
				AuthState:           ceremony.AuthStateLevel2OTP,
				CeremonyID:          "ceremony-1",
				UserID:              7,
				ClientID:            "app-client",
				Level1AuthCompleted: tc.level1AuthCompleted,
				PasswordVerifiedAt:  tc.passwordVerifiedAt,
				AuthStateGeneration: 3,
			}

			readCalls := 0
			readSubmission := func() OTPFormSubmission {
				readCalls++
				return OTPFormSubmission{Kind: OTPFormCode, Code: "123456"}
			}

			op := NewOTPSubmission(db, fakeSessionValidity{valid: tc.sessionValid}, auditLogger, nil).
				WithNow(func() time.Time { return now })
			res, err := op.Run(context.Background(), browser, settings, ac, tc.sessionID, readSubmission)

			assert.Zero(t, readCalls, "readSubmission must not be called when proof does not stand")
			assert.False(t, browser.rotated)
			assert.Zero(t, browser.failureRecords)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.wantAnswer, res.Answer)
			}
			db.AssertExpectations(t)
		})
	}
}

// When proof stands, OTPSubmission.Run calls readSubmission once and dispatches to the selected
// form arm.
func TestOTPSubmission_ReadsSubmissionOnceWhenProofStands(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	recentPwd := now.Add(-5 * time.Minute)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}

	for _, tc := range []struct {
		name       string
		submission OTPFormSubmission
		wantAnswer OTPAnswer
	}{
		{
			name:       "code form",
			submission: OTPFormSubmission{Kind: OTPFormCode, Code: ""},
			wantAnswer: OTPCodeMissing,
		},
		{
			name:       "recovery-code form",
			submission: OTPFormSubmission{Kind: OTPFormRecoveryCode, Code: ""},
			wantAnswer: OTPRecoveryCodeMissing,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
				Return(&record.User{ID: 7, Enabled: true, OTPEnabled: true, AuthStateGeneration: 3}, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "app-client", Enabled: true}, nil).Once()

			ac := &ceremony.AuthContext{
				AuthState:           ceremony.AuthStateLevel2OTP,
				CeremonyID:          "ceremony-1",
				UserID:              7,
				ClientID:            "app-client",
				Level1AuthCompleted: true,
				PasswordVerifiedAt:  &recentPwd,
				AuthStateGeneration: 3,
			}

			readCalls := 0
			readSubmission := func() OTPFormSubmission {
				readCalls++
				return tc.submission
			}

			op := NewOTPSubmission(db, fakeSessionValidity{valid: true}, &fakeAuditLogger{}, nil).
				WithNow(func() time.Time { return now })
			res, err := op.Run(context.Background(), &fakeOTPSubmissionBrowser{}, settings, ac, "", readSubmission)

			require.NoError(t, err)
			assert.Equal(t, 1, readCalls, "readSubmission must be called exactly once when proof stands")
			assert.Equal(t, tc.wantAnswer, res.Answer)
			db.AssertExpectations(t)
		})
	}
}
