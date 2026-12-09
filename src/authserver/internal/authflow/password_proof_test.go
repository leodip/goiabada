package authflow

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The one operation that records "a password was proven" on a sign-in, for the password page and
// for registration and activation carrying on the sign-in that started them (#622 decision 9). The
// rotation and the state change live in it alone, so each caller gets them in the same order.

// proofBrowser records the browser-session writes in the order they were made, and fails the one a
// test names.
type proofBrowser struct {
	steps     []string
	rotatedID string
	rotatedTo int64
	saved     *ceremony.AuthContext
	rotateErr error
	saveErr   error
}

func (b *proofBrowser) RegenerateSession(ceremonyID string, userID int64) error {
	b.steps = append(b.steps, "rotate")
	b.rotatedID, b.rotatedTo = ceremonyID, userID
	return b.rotateErr
}

func (b *proofBrowser) SaveAuthContext(authContext *ceremony.AuthContext) error {
	b.steps = append(b.steps, "save")
	saved := *authContext
	b.saved = &saved
	return b.saveErr
}

func TestPasswordProof_RecordsThePasswordRotatesAndThenSaves(t *testing.T) {
	auditLogger := &fakeAuditLogger{}
	browser := &proofBrowser{}
	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: "the-sign-in",
		ClientID:   "shop",
	})
	authContext.AuthState = ceremony.AuthStateLevel1Password
	user := &record.User{ID: 57, Email: "new@example.com", Enabled: true, AuthStateGeneration: 3, OTPConfigGeneration: 2}

	fixedNow := time.Date(2026, 10, 15, 14, 30, 0, 0, time.FixedZone("UTC-3", -3*60*60))
	wantUTC := time.Date(2026, 10, 15, 17, 30, 0, 0, time.UTC)
	proof := NewPasswordProof(auditLogger)
	proof.now = func() time.Time { return fixedNow }
	result := proof.Record(context.Background(), browser, authContext, user, nil)

	assert.Equal(t, PasswordProofResult{NextStep: "/auth/level1completed"}, result)
	assert.Equal(t, []string{"rotate", "save"}, browser.steps, "the identifier is rotated before the save")
	assert.Equal(t, "the-sign-in", browser.rotatedID)
	assert.Equal(t, int64(57), browser.rotatedTo, "the rotation keeps the ceremonies of the user who proved it")

	require.NotNil(t, browser.saved)
	assert.Equal(t, ceremony.AuthStateLevel1PasswordCompleted, browser.saved.AuthState)
	assert.Equal(t, int64(57), browser.saved.UserID)
	assert.True(t, browser.saved.Level1AuthCompleted)
	assert.Equal(t, int64(3), browser.saved.AuthStateGeneration)
	require.NotNil(t, browser.saved.OTPConfigGeneration)
	assert.Equal(t, int64(2), *browser.saved.OTPConfigGeneration)
	assert.Equal(t, "pwd", browser.saved.AuthMethods)
	require.NotNil(t, browser.saved.AuthenticatedAt)
	assert.Equal(t, wantUTC, *browser.saved.AuthenticatedAt)
	require.NotNil(t, browser.saved.PasswordVerifiedAt)
	assert.Equal(t, wantUTC, *browser.saved.PasswordVerifiedAt)

	require.Len(t, auditLogger.entries, 1)
	assert.Equal(t, audit.EventAuthSuccessPwd, auditLogger.entries[0].event)
	assert.Equal(t, map[string]interface{}{"user_id": int64(57)}, auditLogger.entries[0].details)
}

func TestPasswordProof_AFailedRotationIsNeverFollowedByTheSave(t *testing.T) {
	browser := &proofBrowser{rotateErr: errs.WithStack(ceremony.ErrCeremonyReplaced)}
	authContext := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "the-sign-in"})
	authContext.AuthState = ceremony.AuthStateLevel1Password

	result := NewPasswordProof(&fakeAuditLogger{}).Record(context.Background(), browser, authContext,
		&record.User{ID: 57, Enabled: true}, nil)

	require.ErrorIs(t, result.SaveErr, ceremony.ErrCeremonyReplaced)
	assert.Equal(t, []string{"rotate"}, browser.steps)
}

func TestPasswordProof_AFailedSaveIsAnswered(t *testing.T) {
	browser := &proofBrowser{saveErr: errs.WithStack(ceremony.ErrCeremonyReplaced)}
	authContext := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "the-sign-in"})
	authContext.AuthState = ceremony.AuthStateLevel1Password

	result := NewPasswordProof(&fakeAuditLogger{}).Record(context.Background(), browser, authContext,
		&record.User{ID: 57, Enabled: true}, nil)

	require.ErrorIs(t, result.SaveErr, ceremony.ErrCeremonyReplaced)
	assert.Equal(t, []string{"rotate", "save"}, browser.steps)
}

// The answer the password page's Keep me signed in box was given is recorded with the password, on
// the ceremony saved, and carried to /auth/completed; no box records no answer (#743 decision 2).
func TestPasswordProof_RecordsTheKeepMeSignedInAnswer(t *testing.T) {
	ticked, unticked := true, false
	for name, answer := range map[string]*bool{"ticked": &ticked, "unticked": &unticked, "no box": nil} {
		t.Run(name, func(t *testing.T) {
			browser := &proofBrowser{}
			authContext := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "the-sign-in"})
			authContext.AuthState = ceremony.AuthStateLevel1Password

			result := NewPasswordProof(&fakeAuditLogger{}).Record(context.Background(), browser, authContext,
				&record.User{ID: 57, Enabled: true}, answer)

			require.NoError(t, result.SaveErr)
			require.NotNil(t, browser.saved)
			assert.Equal(t, answer, browser.saved.KeepSignedIn)
		})
	}
}
