package rememberedbrowser

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testEligibleUser(id int64) *record.User {
	return &record.User{
		ID:                     id,
		Enabled:                true,
		OTPEnabled:             true,
		OTPSecretEncrypted:     []byte("encrypted-seed"),
		OTPConsecutiveFailures: 0,
		AuthStateGeneration:    4,
		OTPConfigGeneration:    2,
	}
}

func testCanonicalManagementID(hexChar byte) string {
	return strings.Repeat(string(hexChar), record.RememberedBrowserManagementIDHexLen)
}

func TestPolicyValidate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		policy Policy
		valid  bool
	}{
		{"enabled min boundary 1 day", Policy{Enabled: true, LifetimeDays: 1}, true},
		{"enabled 30 days", Policy{Enabled: true, LifetimeDays: 30}, true},
		{"enabled max boundary 90 days", Policy{Enabled: true, LifetimeDays: 90}, true},
		{"disabled with valid lifetime", Policy{Enabled: false, LifetimeDays: 30}, true},
		{"disabled min boundary 1 day", Policy{Enabled: false, LifetimeDays: 1}, true},
		{"disabled max boundary 90 days", Policy{Enabled: false, LifetimeDays: 90}, true},
		{"enabled zero days", Policy{Enabled: true, LifetimeDays: 0}, false},
		{"enabled negative days", Policy{Enabled: true, LifetimeDays: -5}, false},
		{"enabled 91 days", Policy{Enabled: true, LifetimeDays: 91}, false},
		{"zero value policy refused fail-closed", Policy{}, false},
		{"disabled negative days", Policy{Enabled: false, LifetimeDays: -1}, false},
		{"disabled 91 days", Policy{Enabled: false, LifetimeDays: 91}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.policy.Validate()
			if tc.valid {
				require.NoError(t, err)
				assert.Equal(t, time.Duration(tc.policy.LifetimeDays)*24*time.Hour, tc.policy.Lifetime())
			} else {
				require.ErrorIs(t, err, ErrInvalidPolicy)
			}
		})
	}
}

func TestIsUserEligible(t *testing.T) {
	t.Parallel()

	t.Run("eligible enrolled user", func(t *testing.T) {
		t.Parallel()
		assert.True(t, IsUserEligible(testEligibleUser(1)))
	})

	t.Run("just below lockout threshold stays eligible", func(t *testing.T) {
		t.Parallel()
		u := testEligibleUser(1)
		u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit - 1
		assert.True(t, IsUserEligible(u))
	})

	for _, tc := range []struct {
		name string
		user *record.User
	}{
		{"nil user", nil},
		{"disabled user", func() *record.User { u := testEligibleUser(1); u.Enabled = false; return u }()},
		{"otp not enrolled", func() *record.User { u := testEligibleUser(1); u.OTPEnabled = false; return u }()},
		{"otp enabled with nil secret", func() *record.User { u := testEligibleUser(1); u.OTPSecretEncrypted = nil; return u }()},
		{"otp enabled with empty secret", func() *record.User { u := testEligibleUser(1); u.OTPSecretEncrypted = []byte{}; return u }()},
		{"locked out at limit while OTPEnabled remains true", func() *record.User {
			u := testEligibleUser(1)
			u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
			return u
		}()},
		{"locked out above limit while OTPEnabled remains true", func() *record.User {
			u := testEligibleUser(1)
			u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit + 5
			return u
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, IsUserEligible(tc.user))
		})
	}
}

func TestEvaluateEntryActive(t *testing.T) {
	t.Parallel()

	// Cross-DST UTC instant (2026 US spring-forward falls on 2026-03-08) to pin elapsed 24-hour days.
	createdAt := time.Date(2026, 3, 7, 12, 0, 0, 123_456_000, time.UTC)
	lastUsedAt := createdAt.Add(3 * time.Hour)
	storedExpiresAt := createdAt.Add(30 * 24 * time.Hour)
	policy30 := Policy{Enabled: true, LifetimeDays: 30}

	baseEntry := func() *record.RememberedBrowser {
		return &record.RememberedBrowser{
			ID:                  42,
			UserID:              10,
			ManagementID:        testCanonicalManagementID('a'),
			BrowserName:         "Firefox 132",
			BrowserOS:           "Linux",
			CreatedAt:           createdAt,
			LastUsedAt:          sql.NullTime{Time: lastUsedAt, Valid: true},
			ExpiresAt:           storedExpiresAt,
			AuthStateGeneration: 4,
			OTPConfigGeneration: 2,
		}
	}

	t.Run("active entry returns safe owner-scoped metadata", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		entry := baseEntry()
		now := storedExpiresAt.Add(-time.Microsecond)

		active, ok := EvaluateEntryActive(entry, user, policy30, now)
		require.True(t, ok)
		assert.Equal(t, entry.ManagementID, active.ManagementID)
		assert.Equal(t, "Firefox 132", active.BrowserName)
		assert.Equal(t, "Linux", active.BrowserOS)
		assert.True(t, createdAt.Equal(active.CreatedAt))
		assert.Equal(t, time.UTC, active.CreatedAt.Location())
		require.NotNil(t, active.LastUsedAt)
		assert.True(t, lastUsedAt.Equal(*active.LastUsedAt))
		assert.Equal(t, time.UTC, active.LastUsedAt.Location())
		assert.True(t, storedExpiresAt.Equal(active.ExpiresAt))
		assert.Equal(t, time.UTC, active.ExpiresAt.Location())
	})

	t.Run("never-used entry returns nil LastUsedAt", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		entry := baseEntry()
		entry.LastUsedAt = sql.NullTime{}

		active, ok := EvaluateEntryActive(entry, user, policy30, createdAt.Add(time.Minute))
		require.True(t, ok)
		assert.Nil(t, active.LastUsedAt)
	})

	t.Run("equality with stored deadline is expired at UTC microsecond precision", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		entry := baseEntry()

		_, beforeOK := EvaluateEntryActive(entry, user, policy30, storedExpiresAt.Add(-time.Microsecond))
		assert.True(t, beforeOK, "one microsecond before stored deadline is still active")

		_, equalOK := EvaluateEntryActive(entry, user, policy30, storedExpiresAt)
		assert.False(t, equalOK, "equality with stored deadline is expired")

		_, afterOK := EvaluateEntryActive(entry, user, policy30, storedExpiresAt.Add(time.Microsecond))
		assert.False(t, afterOK, "after stored deadline is expired")
	})

	t.Run("current policy cap overrides later stored expiry using elapsed 24-hour days", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		entry := baseEntry() // storedExpiresAt is +30 days
		policy7 := Policy{Enabled: true, LifetimeDays: 7}
		wantCap := createdAt.Add(7 * 24 * time.Hour)

		active, ok := EvaluateEntryActive(entry, user, policy7, wantCap.Add(-time.Microsecond))
		require.True(t, ok)
		assert.True(t, wantCap.Equal(active.ExpiresAt), "effective expiry must be capped at created_at + 7*24h: got %v want %v", active.ExpiresAt, wantCap)

		_, equalCapOK := EvaluateEntryActive(entry, user, policy7, wantCap)
		assert.False(t, equalCapOK, "equality with current policy cap is expired even when stored expires_at is later")
	})

	t.Run("earlier stored expiry is never extended by longer policy", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		entry := baseEntry()
		entry.ExpiresAt = createdAt.Add(5 * 24 * time.Hour)
		policy90 := Policy{Enabled: true, LifetimeDays: 90}

		active, ok := EvaluateEntryActive(entry, user, policy90, createdAt.Add(time.Hour))
		require.True(t, ok)
		assert.True(t, entry.ExpiresAt.Equal(active.ExpiresAt))

		_, equalOK := EvaluateEntryActive(entry, user, policy90, entry.ExpiresAt)
		assert.False(t, equalOK)
	})

	for _, tc := range []struct {
		name   string
		mutate func(e *record.RememberedBrowser, u *record.User, p *Policy, now *time.Time)
	}{
		{"disabled policy", func(_ *record.RememberedBrowser, _ *record.User, p *Policy, _ *time.Time) {
			p.Enabled = false
		}},
		{"invalid policy", func(_ *record.RememberedBrowser, _ *record.User, p *Policy, _ *time.Time) {
			p.LifetimeDays = 0
		}},
		{"zero evaluation instant", func(_ *record.RememberedBrowser, _ *record.User, _ *Policy, now *time.Time) {
			*now = time.Time{}
		}},
		{"zero created_at", func(e *record.RememberedBrowser, _ *record.User, _ *Policy, _ *time.Time) {
			e.CreatedAt = time.Time{}
		}},
		{"zero expires_at", func(e *record.RememberedBrowser, _ *record.User, _ *Policy, _ *time.Time) {
			e.ExpiresAt = time.Time{}
		}},
		{"wrong owner", func(e *record.RememberedBrowser, _ *record.User, _ *Policy, _ *time.Time) {
			e.UserID = 99
		}},
		{"noncanonical management id", func(e *record.RememberedBrowser, _ *record.User, _ *Policy, _ *time.Time) {
			e.ManagementID = strings.ToUpper(e.ManagementID)
		}},
		{"auth_state_generation mismatch", func(e *record.RememberedBrowser, _ *record.User, _ *Policy, _ *time.Time) {
			e.AuthStateGeneration = 3
		}},
		{"otp_config_generation mismatch", func(e *record.RememberedBrowser, _ *record.User, _ *Policy, _ *time.Time) {
			e.OTPConfigGeneration = 1
		}},
		{"disabled user", func(_ *record.RememberedBrowser, u *record.User, _ *Policy, _ *time.Time) {
			u.Enabled = false
		}},
		{"missing otp enrollment", func(_ *record.RememberedBrowser, u *record.User, _ *Policy, _ *time.Time) {
			u.OTPEnabled = false
		}},
		{"missing otp secret", func(_ *record.RememberedBrowser, u *record.User, _ *Policy, _ *time.Time) {
			u.OTPSecretEncrypted = nil
		}},
		{"locked out authenticator", func(_ *record.RememberedBrowser, u *record.User, _ *Policy, _ *time.Time) {
			u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
		}},
	} {
		t.Run("inactive/"+tc.name, func(t *testing.T) {
			t.Parallel()
			e := baseEntry()
			u := testEligibleUser(10)
			p := policy30
			now := createdAt.Add(time.Hour)
			tc.mutate(e, u, &p, &now)

			_, ok := EvaluateEntryActive(e, u, p, now)
			assert.False(t, ok)
		})
	}

	t.Run("nil entry or nil user is inactive", func(t *testing.T) {
		t.Parallel()
		_, okNilEntry := EvaluateEntryActive(nil, testEligibleUser(10), policy30, createdAt.Add(time.Hour))
		assert.False(t, okNilEntry)
		_, okNilUser := EvaluateEntryActive(baseEntry(), nil, policy30, createdAt.Add(time.Hour))
		assert.False(t, okNilUser)
	})
}
