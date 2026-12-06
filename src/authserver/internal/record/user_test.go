package record

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestUser_ActivePendingEmail holds the one lapse comparison every reader and the cleanup sweep
// share (#947 decision 4): a change whose latest code is exactly 24 hours old is still pending;
// once older, or when it has no date at all, it reads as absent.
func TestUser_ActivePendingEmail(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	saoPaulo := time.FixedZone("BRT", -3*60*60)

	assert.Equal(t, 24*time.Hour, PendingEmailChangeLifetime)
	assert.Equal(t, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), PendingEmailChangeLapsedBefore(now))

	for _, tc := range []struct {
		name         string
		pendingEmail sql.NullString
		issuedAt     sql.NullTime
		want         string
	}{
		{
			name:         "no pending email",
			pendingEmail: sql.NullString{},
			issuedAt:     sql.NullTime{Time: now.Add(-time.Minute), Valid: true},
			want:         "",
		},
		{
			name:         "empty pending email",
			pendingEmail: sql.NullString{String: "", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-time.Minute), Valid: true},
			want:         "",
		},
		{
			name:         "pending email with no issued-at date is lapsed",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{},
			want:         "",
		},
		{
			name:         "fresh pending email",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
			want:         "new@example.com",
		},
		{
			name:         "exactly 24 hours old is still pending",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24 * time.Hour), Valid: true},
			want:         "new@example.com",
		},
		{
			name:         "1 nanosecond past 24 hours is lapsed",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24*time.Hour - time.Nanosecond), Valid: true},
			want:         "",
		},
		{
			name:         "1 second past 24 hours is lapsed",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24*time.Hour - time.Second), Valid: true},
			want:         "",
		},
		{
			name:         "non-UTC timestamp exactly 24 hours ago is still pending",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24 * time.Hour).In(saoPaulo), Valid: true},
			want:         "new@example.com",
		},
		{
			name:         "pending email equal to current email is absent",
			pendingEmail: sql.NullString{String: "same@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-time.Minute), Valid: true},
			want:         "",
		},
		{
			name:         "non-UTC timestamp 1 second past 24 hours is lapsed",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24*time.Hour - time.Second).In(saoPaulo), Valid: true},
			want:         "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := &User{
				Email:                         "same@example.com",
				PendingEmail:                  tc.pendingEmail,
				EmailVerificationCodeIssuedAt: tc.issuedAt,
			}
			assert.Equal(t, tc.want, u.ActivePendingEmail(now))
		})
	}
}

// TestUser_OTPAuthenticatorDisabled pins the NIST SP 800-63B 100-failure disable threshold and
// requires an enrolled authenticator (#489): a residual count left after OTP removal disables
// nothing.
func TestUser_OTPAuthenticatorDisabled(t *testing.T) {
	assert.Equal(t, 100, OTPConsecutiveFailureLimit)

	for _, tc := range []struct {
		name     string
		enabled  bool
		failures int64
		want     bool
	}{
		{"disabled with zero failures", false, 0, false},
		{"disabled at limit", false, 100, false},
		{"disabled above limit", false, 101, false},
		{"enabled with zero failures", true, 0, false},
		{"enabled one below limit", true, 99, false},
		{"enabled at limit", true, 100, true},
		{"enabled above limit", true, 101, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := &User{
				OTPEnabled:             tc.enabled,
				OTPConsecutiveFailures: tc.failures,
			}
			assert.Equal(t, tc.want, u.OTPAuthenticatorDisabled())
		})
	}
}
