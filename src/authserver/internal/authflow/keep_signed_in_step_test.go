package authflow

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func keepSignedInQuestionCeremony(pwdAt time.Time) *ceremony.AuthContext {
	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:     "cer-ksi-1",
		ClientID:       "my-app",
		RequestedScope: "openid",
	})
	ac.AuthState = ceremony.AuthStateRequiresKeepSignedIn
	ac.UserID = 10
	ac.Scope = "openid"
	ac.AuthMethods = "pwd"
	ac.Level1AuthCompleted = true
	ac.AuthStateGeneration = 4
	ac.AuthenticatedAt = &pwdAt
	ac.PasswordVerifiedAt = &pwdAt
	return ac
}

func TestKeepSignedInPrompt_ValidProofLoadsClientDisplayWithoutSaving(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-30 * time.Minute) // exactly 30 minutes still qualifies (#1167 decision 4)
	ac := keepSignedInQuestionCeremony(pwdAt)

	db := datamocks.NewDatabase(t)
	db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
		ID:                  10,
		Enabled:             true,
		AuthStateGeneration: 4,
	}, nil).Once()
	db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "my-app").Return(&record.Client{
		ID:               1,
		ClientIdentifier: "my-app",
		DisplayName:      "My App",
		ShowDisplayName:  true,
		ShowDescription:  true,
		Description:      "App description",
	}, nil).Once()

	browser := &spyCompletionBrowser{}
	op := NewKeepSignedInPrompt(db, &spyCompletionSessions{}, noopAuditLogger{}).WithNow(func() time.Time { return now })
	result, err := op.Run(context.Background(), browser, &record.Settings{}, ac, "")

	require.NoError(t, err)
	assert.Empty(t, result.NextStep)
	assert.Nil(t, result.ClientError)
	require.NotNil(t, result.Display)
	assert.Equal(t, "My App", result.Display.ClientName)
	assert.Nil(t, browser.saved, "GET prompt writes nothing")
}

func TestKeepSignedInSubmission_AcceptsSingleYesOrNoAndReturnsToCompletion(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-5 * time.Minute)

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"yes", true},
		{"no", false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			ac := keepSignedInQuestionCeremony(pwdAt)
			db := datamocks.NewDatabase(t)
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
				ID:                  10,
				Enabled:             true,
				AuthStateGeneration: 4,
			}, nil).Once()

			browser := &spyCompletionBrowser{}
			op := NewKeepSignedInSubmission(db, &spyCompletionSessions{}, noopAuditLogger{}).WithNow(func() time.Time { return now })
			result, err := op.Run(context.Background(), browser, &record.Settings{}, ac, "", []string{tc.raw})

			require.NoError(t, err)
			assert.False(t, result.InvalidAnswer)
			assert.Equal(t, "/auth/completed", result.NextStep)
			require.NoError(t, result.SaveErr)
			require.NotNil(t, browser.saved)
			assert.Equal(t, ceremony.AuthStateAuthenticationCompleted, browser.saved.AuthState)
			require.NotNil(t, browser.saved.KeepSignedIn)
			assert.Equal(t, tc.want, *browser.saved.KeepSignedIn)
			assert.True(t, pwdAt.Equal(*browser.saved.PasswordVerifiedAt), "the question never extends PasswordVerifiedAt")
		})
	}
}

func TestKeepSignedInSubmission_RejectsInvalidAnswersWithoutMutatingOrSavingCeremony(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-5 * time.Minute)

	for _, tc := range []struct {
		name    string
		answers []string
	}{
		{"absent", nil},
		{"blank", []string{""}},
		{"unknown", []string{"maybe"}},
		{"uppercase", []string{"YES"}},
		{"boolean literal", []string{"true"}},
		{"duplicate yes", []string{"yes", "yes"}},
		{"duplicate no", []string{"no", "no"}},
		{"conflicting yes then no", []string{"yes", "no"}},
		{"conflicting no then yes", []string{"no", "yes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := keepSignedInQuestionCeremony(pwdAt)
			db := datamocks.NewDatabase(t)
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
				ID:                  10,
				Enabled:             true,
				AuthStateGeneration: 4,
			}, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "my-app").Return(&record.Client{
				ID:               1,
				ClientIdentifier: "my-app",
			}, nil).Once()

			browser := &spyCompletionBrowser{}
			op := NewKeepSignedInSubmission(db, &spyCompletionSessions{}, noopAuditLogger{}).WithNow(func() time.Time { return now })
			result, err := op.Run(context.Background(), browser, &record.Settings{}, ac, "", tc.answers)

			require.NoError(t, err)
			assert.True(t, result.InvalidAnswer)
			assert.NotNil(t, result.Display)
			assert.Empty(t, result.NextStep)
			assert.Nil(t, result.ClientError)
			assert.Nil(t, browser.saved, "invalid answer must not save the ceremony")
			assert.Equal(t, ceremony.AuthStateRequiresKeepSignedIn, ac.AuthState)
			assert.Nil(t, ac.KeepSignedIn)
		})
	}
}

func TestKeepSignedInSubmission_ExpiredProofWithMalformedAnswerRestartsAheadOfInputCheck(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 30, 1, 0, time.UTC)
	expiredAt := now.Add(-30*time.Minute - time.Second)
	ac := keepSignedInQuestionCeremony(expiredAt)

	db := datamocks.NewDatabase(t)
	db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
		ID:                  10,
		Enabled:             true,
		AuthStateGeneration: 4,
	}, nil).Once()

	browser := &spyCompletionBrowser{}
	op := NewKeepSignedInSubmission(db, &spyCompletionSessions{}, noopAuditLogger{}).WithNow(func() time.Time { return now })
	result, err := op.Run(context.Background(), browser, &record.Settings{}, ac, "", []string{"bogus", "yes"})

	require.NoError(t, err)
	assert.False(t, result.InvalidAnswer)
	assert.Equal(t, "/auth/level1", result.NextStep)
	require.NotNil(t, browser.saved)
	assert.Equal(t, ceremony.AuthStateRequiresLevel1, browser.saved.AuthState)
	assert.Nil(t, browser.saved.KeepSignedIn)
	db.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
}
