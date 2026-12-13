package rememberedbrowser

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func testInt64Ptr(v int64) *int64 { return &v }

func testValidOptInProof(user *record.User, now time.Time) CreationProof {
	return CreationProof{
		ExplicitOptIn:       true,
		Kind:                ProofKindPasswordAndExistingTOTP,
		Ceremony:            CeremonyActive,
		PasswordVerifiedAt:  now.Add(-2 * time.Minute),
		OTPVerifiedAt:       now.Add(-1 * time.Minute),
		OTPSetupRequired:    false,
		AuthStateGeneration: testInt64Ptr(user.AuthStateGeneration),
		OTPConfigGeneration: testInt64Ptr(user.OTPConfigGeneration),
	}
}

func testAcquiredLocksForUsers(users ...*record.User) AcquiredLocks {
	order := make([]int64, 0, len(users))
	byID := make(map[int64]*record.User, len(users))
	for _, u := range users {
		order = append(order, u.ID)
		byID[u.ID] = u
	}
	return AcquiredLocks{
		Users:     byID,
		UserOrder: order,
		Settings: &record.Settings{
			ID:                          1,
			RememberBrowserEnabled:      true,
			RememberBrowserLifetimeDays: 30,
		},
		Client: &record.Client{
			ID:                     10,
			AllowRememberedBrowser: true,
		},
	}
}

func TestPredecessorHint_PrivacyAndLockUserIDs(t *testing.T) {
	// Serial: logtest.CaptureSlog replaces the process-wide slog logger.
	secret := MintSecret()
	hint := PredecessorHint{
		recognized:   true,
		ownerUserID:  77,
		managementID: testCanonicalManagementID('a'),
		secret:       secret,
	}

	rawSecret := secret.raw()
	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, hint)
		if rendered != "[redacted]" {
			t.Errorf("verb %s must redact PredecessorHint", verb)
		}
		if strings.Contains(rendered, rawSecret) {
			t.Errorf("verb %s must not leak secret", verb)
		}
		if strings.Contains(rendered, hint.managementID) {
			t.Errorf("verb %s must not leak management_id", verb)
		}
		if strings.Contains(rendered, "77") {
			t.Errorf("verb %s must not leak owner id", verb)
		}
	}

	logs := logtest.CaptureSlog(t)
	slog.InfoContext(context.Background(), "predecessor hint", "hint", hint)
	records := logs.Records()
	if len(records) != 1 {
		t.Fatalf("expected 1 log record, got %d", len(records))
	}
	if fmt.Sprint(records[0].Attrs["hint"]) != "[redacted]" {
		t.Error("slog must redact PredecessorHint")
	}

	_, err := hint.MarshalText()
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	_, err = json.Marshal(hint)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	var buf bytes.Buffer
	err = gob.NewEncoder(&buf).Encode(hint)
	require.ErrorIs(t, err, ErrSecretNotSerializable)

	// LockedOptInEntries must also redact and refuse serialization.
	locked := LockedOptInEntries{
		acquired:                true,
		userID:                  42,
		predecessorRecognized:   true,
		predecessorOwnerUserID:  77,
		predecessorManagementID: hint.managementID,
		predecessorSecret:       secret,
		predecessorRow:          &record.RememberedBrowser{ID: 1, UserID: 77, ManagementID: hint.managementID},
	}
	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, locked)
		if rendered != "[redacted]" {
			t.Errorf("verb %s must redact LockedOptInEntries", verb)
		}
		if strings.Contains(rendered, rawSecret) {
			t.Errorf("verb %s must not leak secret", verb)
		}
		if strings.Contains(rendered, hint.managementID) {
			t.Errorf("verb %s must not leak management_id", verb)
		}
	}
	_, err = locked.MarshalText()
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	_, err = json.Marshal(locked)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	buf.Reset()
	err = gob.NewEncoder(&buf).Encode(locked)
	require.ErrorIs(t, err, ErrSecretNotSerializable)

	assert.Equal(t, []int64{42, 77}, hint.LockUserIDs(42))
	assert.Equal(t, []int64{42, 77}, PredecessorHint{recognized: true, ownerUserID: 42}.LockUserIDs(77))
	assert.Equal(t, []int64{77}, hint.LockUserIDs(77), "same owner deduplicated")
	assert.Equal(t, []int64{42}, (PredecessorHint{}).LockUserIDs(42), "unrecognized hint locks signing-in user only")
}

func TestDiscoverPredecessorHint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	policy := Policy{Enabled: true, LifetimeDays: 30}
	secret := MintSecret()

	t.Run("validation rejects invalid policy and zero now without touching db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		_, err := DiscoverPredecessorHint(ctx, db, secret, Policy{Enabled: true, LifetimeDays: 0}, now)
		require.ErrorIs(t, err, ErrInvalidPolicy)

		_, err = DiscoverPredecessorHint(ctx, db, secret, Policy{Enabled: true, LifetimeDays: 91}, now)
		require.ErrorIs(t, err, ErrInvalidPolicy)

		_, err = DiscoverPredecessorHint(ctx, db, secret, policy, time.Time{})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("disabled policy or zero secret returns unrecognized without touching db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		h1, err := DiscoverPredecessorHint(ctx, db, secret, Policy{Enabled: false, LifetimeDays: 30}, now)
		require.NoError(t, err)
		assert.False(t, h1.IsRecognized())

		h2, err := DiscoverPredecessorHint(ctx, db, Secret{}, policy, now)
		require.NoError(t, err)
		assert.False(t, h2.IsRecognized())
	})

	t.Run("unknown, expired, or stale entry returns unrecognized", func(t *testing.T) {
		t.Parallel()
		owner := testEligibleUser(19)
		digest := secret.Digest()

		t.Run("unknown secret", func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), digest).Return(nil, nil).Once()

			h, err := DiscoverPredecessorHint(ctx, db, secret, policy, now)
			require.NoError(t, err)
			assert.False(t, h.IsRecognized())
		})

		t.Run("expired at equality", func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			row := &record.RememberedBrowser{
				ID:                  5,
				UserID:              owner.ID,
				ManagementID:        testCanonicalManagementID('1'),
				CreatedAt:           now.Add(-time.Hour),
				ExpiresAt:           now,
				AuthStateGeneration: owner.AuthStateGeneration,
				OTPConfigGeneration: owner.OTPConfigGeneration,
			}
			db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), digest).Return(row, nil).Once()
			db.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), owner.ID).Return(owner, nil).Once()

			h, err := DiscoverPredecessorHint(ctx, db, secret, policy, now)
			require.NoError(t, err)
			assert.False(t, h.IsRecognized())
		})

		t.Run("stale generation", func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			row := &record.RememberedBrowser{
				ID:                  6,
				UserID:              owner.ID,
				ManagementID:        testCanonicalManagementID('2'),
				CreatedAt:           now.Add(-time.Hour),
				ExpiresAt:           now.Add(24 * time.Hour),
				AuthStateGeneration: owner.AuthStateGeneration - 1,
				OTPConfigGeneration: owner.OTPConfigGeneration,
			}
			db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), digest).Return(row, nil).Once()
			db.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), owner.ID).Return(owner, nil).Once()

			h, err := DiscoverPredecessorHint(ctx, db, secret, policy, now)
			require.NoError(t, err)
			assert.False(t, h.IsRecognized())
		})
	})

	t.Run("active entry returns recognized opaque hint locking both owners", func(t *testing.T) {
		t.Parallel()
		owner := testEligibleUser(19)
		digest := secret.Digest()
		row := &record.RememberedBrowser{
			ID:                  7,
			UserID:              owner.ID,
			ManagementID:        testCanonicalManagementID('3'),
			CreatedAt:           now.Add(-time.Hour),
			ExpiresAt:           now.Add(24 * time.Hour),
			AuthStateGeneration: owner.AuthStateGeneration,
			OTPConfigGeneration: owner.OTPConfigGeneration,
		}
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), digest).Return(row, nil).Once()
		db.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), owner.ID).Return(owner, nil).Once()

		h, err := DiscoverPredecessorHint(ctx, db, secret, policy, now)
		require.NoError(t, err)
		assert.True(t, h.IsRecognized())
		assert.Equal(t, []int64{19, 30}, h.LockUserIDs(30))
	})
}

func testLockedOptInEntries(userID int64, predecessor PredecessorHint, predRow *record.RememberedBrowser, ownerRows []record.RememberedBrowser) LockedOptInEntries {
	return LockedOptInEntries{
		acquired:                true,
		userID:                  userID,
		predecessorRecognized:   predecessor.recognized,
		predecessorOwnerUserID:  predecessor.ownerUserID,
		predecessorManagementID: predecessor.managementID,
		predecessorSecret:       predecessor.secret,
		predecessorRow:          predRow,
		ownerRows:               ownerRows,
	}
}

func TestAcquireOptInEntriesTx_ValidationAndLockOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	user := testEligibleUser(10)
	other := testEligibleUser(20)
	predSecret := MintSecret()
	predHint := PredecessorHint{
		recognized:   true,
		ownerUserID:  other.ID,
		managementID: testCanonicalManagementID('a'),
		secret:       predSecret,
	}

	t.Run("refuses missing facts before touching database", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := AcquireOptInEntriesTx(ctx, db, nil, testAcquiredLocksForUsers(user), user.ID, PredecessorHint{})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = AcquireOptInEntriesTx(ctx, db, tx, testAcquiredLocksForUsers(user), 0, PredecessorHint{})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = AcquireOptInEntriesTx(ctx, db, tx, testAcquiredLocksForUsers(other), user.ID, PredecessorHint{})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = AcquireOptInEntriesTx(ctx, db, tx, testAcquiredLocksForUsers(user), user.ID, predHint)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("locks recognized predecessor then owner set in order", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		var order []string
		predRow := &record.RememberedBrowser{ID: 5, UserID: other.ID, ManagementID: predHint.managementID}
		ownerRow := record.RememberedBrowser{ID: 6, UserID: user.ID, ManagementID: testCanonicalManagementID('b')}

		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(ctx, tx, predSecret.Digest()).
			Run(func(context.Context, *sql.Tx, record.RememberedBrowserSecretHash) { order = append(order, "pred") }).
			Return(predRow, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).
			Run(func(context.Context, *sql.Tx, int64) { order = append(order, "owner") }).
			Return([]record.RememberedBrowser{ownerRow}, nil).Once()

		locked, err := AcquireOptInEntriesTx(ctx, db, tx, testAcquiredLocksForUsers(user, other), user.ID, predHint)
		require.NoError(t, err)
		assert.Equal(t, []string{"pred", "owner"}, order)
		assert.True(t, locked.acquired)
		assert.Same(t, predRow, locked.predecessorRow)
		assert.Len(t, locked.ownerRows, 1)
	})

	t.Run("unrecognized predecessor locks only owner set", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).Return(nil, nil).Once()

		locked, err := AcquireOptInEntriesTx(ctx, db, tx, testAcquiredLocksForUsers(user), user.ID, PredecessorHint{})
		require.NoError(t, err)
		assert.True(t, locked.acquired)
		assert.Nil(t, locked.predecessorRow)
	})
}

func TestConfirmOptInTx_ContractValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	user := testEligibleUser(10)
	other := testEligibleUser(20)
	baseReq := OptInRequest{
		UserID:               user.ID,
		Policy:               Policy{Enabled: true, LifetimeDays: 30},
		ClientAllowed:        true,
		FrozenLifetimeDays:   30,
		AcceptedLifetimeDays: 30,
		Proof:                testValidOptInProof(user, now),
		BrowserName:          "Chrome 131",
		BrowserOS:            "macOS",
		Now:                  now,
	}
	baseLocked := testLockedOptInEntries(user.ID, PredecessorHint{}, nil, nil)

	t.Run("nil tx refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := ConfirmOptInTx(ctx, db, nil, testAcquiredLocksForUsers(user), baseLocked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("non-positive user id refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := baseReq
		req.UserID = 0
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), baseLocked, req)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("zero now refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := baseReq
		req.Now = time.Time{}
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), baseLocked, req)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("invalid policy refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := baseReq
		req.Policy = Policy{Enabled: true, LifetimeDays: 91}
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), baseLocked, req)
		require.ErrorIs(t, err, ErrInvalidPolicy)
	})

	t.Run("missing locked settings, missing locked client, or invalid locked settings policy refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		noSettings := testAcquiredLocksForUsers(user)
		noSettings.Settings = nil
		_, err := ConfirmOptInTx(ctx, db, tx, noSettings, baseLocked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		noClient := testAcquiredLocksForUsers(user)
		noClient.Client = nil
		_, err = ConfirmOptInTx(ctx, db, tx, noClient, baseLocked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		badLocked := testAcquiredLocksForUsers(user)
		badLocked.Settings.RememberBrowserLifetimeDays = 0
		_, err = ConfirmOptInTx(ctx, db, tx, badLocked, baseLocked, baseReq)
		require.ErrorIs(t, err, ErrInvalidPolicy)
	})

	t.Run("signing-in user missing from AcquiredLocks refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(other), baseLocked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("recognized predecessor owner missing from AcquiredLocks refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := baseReq
		req.Predecessor = PredecessorHint{
			recognized:   true,
			ownerUserID:  other.ID,
			managementID: testCanonicalManagementID('a'),
			secret:       MintSecret(),
		}
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), testLockedOptInEntries(user.ID, req.Predecessor, nil, nil), req)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("missing or mismatched LockedOptInEntries refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), LockedOptInEntries{}, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		wrongUserLocked := testLockedOptInEntries(other.ID, PredecessorHint{}, nil, nil)
		_, err = ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), wrongUserLocked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		reqWithPred := baseReq
		reqWithPred.Predecessor = PredecessorHint{
			recognized:   true,
			ownerUserID:  other.ID,
			managementID: testCanonicalManagementID('a'),
			secret:       MintSecret(),
		}
		_, err = ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user, other), baseLocked, reqWithPred)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		diffSecretHint := reqWithPred.Predecessor
		diffSecretHint.secret = MintSecret()
		_, err = ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user, other), testLockedOptInEntries(user.ID, diffSecretHint, nil, nil), reqWithPred)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("oversized browser display metadata refused before any mutation", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		reqName := baseReq
		reqName.BrowserName = strings.Repeat("a", record.RememberedBrowserNameMaxLen+1)
		_, err := ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), baseLocked, reqName)
		require.Error(t, err)

		reqOS := baseReq
		reqOS.BrowserOS = strings.Repeat("b", record.RememberedBrowserOSMaxLen+1)
		_, err = ConfirmOptInTx(ctx, db, tx, testAcquiredLocksForUsers(user), baseLocked, reqOS)
		require.Error(t, err)
	})
}

func TestConfirmOptInTx_ProofChoiceAndEligibilityRefusals(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)

	// Attach a recognized predecessor belonging to another user so every refusal also proves no
	// database call or predecessor mutation occurs on a refused opt-in.
	foreignOwner := testEligibleUser(99)
	foreignHint := PredecessorHint{
		recognized:   true,
		ownerUserID:  foreignOwner.ID,
		managementID: testCanonicalManagementID('f'),
		secret:       MintSecret(),
	}

	cases := []struct {
		name   string
		mutate func(user *record.User, locks *AcquiredLocks, req *OptInRequest)
	}{
		{"explicit opt-in false (ordinary sign-in)", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.ExplicitOptIn = false }},
		{"missing proof kind", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Kind = "" }},
		{"recovery proof refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Kind = ProofKindRecovery }},
		{"enrollment proof refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Kind = ProofKindEnrollment }},
		{"prior skip proof refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Kind = ProofKindPriorSkip }},
		{"session-only proof refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Kind = ProofKindSessionOnly }},
		{"unknown proof kind refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Kind = ProofKind("custom") }},
		{"missing ceremony status refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Ceremony = "" }},
		{"abandoned ceremony refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Ceremony = CeremonyAbandoned }},
		{"stale ceremony refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Ceremony = CeremonyStale }},
		{"superseded ceremony refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.Ceremony = CeremonySuperseded }},
		{"otp setup required refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.OTPSetupRequired = true }},
		{"missing password instant refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.PasswordVerifiedAt = time.Time{} }},
		{"password proof expired by 1 microsecond refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) {
			r.Proof.PasswordVerifiedAt = r.Now.Add(-ceremony.PasswordProofMaxAge - time.Microsecond)
		}},
		{"missing otp instant refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.OTPVerifiedAt = time.Time{} }},
		{"otp before password refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) {
			r.Proof.OTPVerifiedAt = r.Proof.PasswordVerifiedAt.Add(-time.Second)
		}},
		{"nil auth_state_generation refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.AuthStateGeneration = nil }},
		{"nil otp_config_generation refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Proof.OTPConfigGeneration = nil }},
		{"mismatched auth_state_generation refused", func(u *record.User, _ *AcquiredLocks, r *OptInRequest) {
			r.Proof.AuthStateGeneration = testInt64Ptr(u.AuthStateGeneration - 1)
		}},
		{"mismatched otp_config_generation refused", func(u *record.User, _ *AcquiredLocks, r *OptInRequest) {
			r.Proof.OTPConfigGeneration = testInt64Ptr(u.OTPConfigGeneration - 1)
		}},
		{"frozen lifetime zero refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.FrozenLifetimeDays = 0 }},
		{"frozen lifetime above 90 refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.FrozenLifetimeDays = 91 }},
		{"accepted lifetime zero refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.AcceptedLifetimeDays = 0 }},
		{"accepted lifetime above 90 refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.AcceptedLifetimeDays = 91 }},
		{"policy disabled refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.Policy.Enabled = false }},
		{"locked settings disabled while request enabled refused", func(_ *record.User, locks *AcquiredLocks, _ *OptInRequest) {
			locks.Settings.RememberBrowserEnabled = false
		}},
		{"client refused", func(_ *record.User, _ *AcquiredLocks, r *OptInRequest) { r.ClientAllowed = false }},
		{"locked client disallows while request allows refused", func(_ *record.User, locks *AcquiredLocks, _ *OptInRequest) {
			locks.Client.AllowRememberedBrowser = false
		}},
		{"user disabled refused", func(u *record.User, _ *AcquiredLocks, _ *OptInRequest) { u.Enabled = false }},
		{"user otp not enabled refused", func(u *record.User, _ *AcquiredLocks, _ *OptInRequest) { u.OTPEnabled = false }},
		{"user otp secret missing refused", func(u *record.User, _ *AcquiredLocks, _ *OptInRequest) { u.OTPSecretEncrypted = nil }},
		{"user otp locked out refused", func(u *record.User, _ *AcquiredLocks, _ *OptInRequest) {
			u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			user := testEligibleUser(10)
			locks := testAcquiredLocksForUsers(user, foreignOwner)
			req := OptInRequest{
				UserID:               user.ID,
				Policy:               Policy{Enabled: true, LifetimeDays: 30},
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                testValidOptInProof(user, now),
				Predecessor:          foreignHint,
				BrowserName:          "Chrome 131",
				BrowserOS:            "macOS",
				Now:                  now,
			}
			tc.mutate(user, &locks, &req)

			// Strict mock with zero expectations: refused opt-ins must touch nothing in the DB.
			db := datamocks.NewDatabase(t)
			lockedEntries := testLockedOptInEntries(user.ID, foreignHint, &record.RememberedBrowser{
				ID:                  9,
				UserID:              foreignOwner.ID,
				ManagementID:        foreignHint.managementID,
				CreatedAt:           now.Add(-time.Hour),
				ExpiresAt:           now.Add(10 * 24 * time.Hour),
				AuthStateGeneration: foreignOwner.AuthStateGeneration,
				OTPConfigGeneration: foreignOwner.OTPConfigGeneration,
			}, nil)
			res, err := ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, req)
			require.NoError(t, err)
			assert.False(t, res.Created)
			assert.Nil(t, res.Entry)
			assert.True(t, res.Issued.IsZero())
			assert.Empty(t, res.AuditRemovals)
		})
	}

	t.Run("deleted signing-in user in locks declines without touching database", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		req := OptInRequest{
			UserID:               user.ID,
			Policy:               Policy{Enabled: true, LifetimeDays: 30},
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                testValidOptInProof(user, now),
			BrowserName:          "Chrome 131",
			BrowserOS:            "macOS",
			Now:                  now,
		}
		locks := AcquiredLocks{
			Users:     map[int64]*record.User{user.ID: nil},
			UserOrder: []int64{user.ID},
			Settings: &record.Settings{
				ID:                          1,
				RememberBrowserEnabled:      true,
				RememberBrowserLifetimeDays: 30,
			},
			Client: &record.Client{
				ID:                     10,
				AllowRememberedBrowser: true,
			},
		}
		db := datamocks.NewDatabase(t)
		res, err := ConfirmOptInTx(ctx, db, tx, locks, testLockedOptInEntries(user.ID, PredecessorHint{}, nil, nil), req)
		require.NoError(t, err)
		assert.False(t, res.Created)
		assert.True(t, res.Issued.IsZero())
	})
}

func TestConfirmOptInTx_PredecessorRevalidationDeclinesWithoutLeakingOwner(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	now := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	policy := Policy{Enabled: true, LifetimeDays: 30}
	predSecret := MintSecret()
	predDigest := predSecret.Digest()
	predMgmtID := testCanonicalManagementID('d')

	for _, tc := range []struct {
		name      string
		prevUser  func() *record.User
		storedRow func(prevUser *record.User) *record.RememberedBrowser
	}{
		{
			name:     "predecessor disappeared before lock",
			prevUser: func() *record.User { return testEligibleUser(20) },
			storedRow: func(*record.User) *record.RememberedBrowser {
				return nil
			},
		},
		{
			name:     "predecessor management id changed",
			prevUser: func() *record.User { return testEligibleUser(20) },
			storedRow: func(u *record.User) *record.RememberedBrowser {
				return &record.RememberedBrowser{
					ID:                  5,
					UserID:              u.ID,
					ManagementID:        testCanonicalManagementID('e'),
					CreatedAt:           now.Add(-time.Hour),
					ExpiresAt:           now.Add(20 * 24 * time.Hour),
					AuthStateGeneration: u.AuthStateGeneration,
					OTPConfigGeneration: u.OTPConfigGeneration,
				}
			},
		},
		{
			name:     "predecessor owner changed",
			prevUser: func() *record.User { return testEligibleUser(20) },
			storedRow: func(u *record.User) *record.RememberedBrowser {
				return &record.RememberedBrowser{
					ID:                  5,
					UserID:              u.ID + 1,
					ManagementID:        predMgmtID,
					CreatedAt:           now.Add(-time.Hour),
					ExpiresAt:           now.Add(20 * 24 * time.Hour),
					AuthStateGeneration: u.AuthStateGeneration,
					OTPConfigGeneration: u.OTPConfigGeneration,
				}
			},
		},
		{
			name:     "predecessor owner deleted before lock",
			prevUser: func() *record.User { return nil },
			storedRow: func(*record.User) *record.RememberedBrowser {
				return &record.RememberedBrowser{
					ID:                  5,
					UserID:              20,
					ManagementID:        predMgmtID,
					CreatedAt:           now.Add(-time.Hour),
					ExpiresAt:           now.Add(20 * 24 * time.Hour),
					AuthStateGeneration: 3,
					OTPConfigGeneration: 2,
				}
			},
		},
		{
			name: "predecessor expired across lock wait (equality is expired)",
			prevUser: func() *record.User {
				return testEligibleUser(20)
			},
			storedRow: func(u *record.User) *record.RememberedBrowser {
				return &record.RememberedBrowser{
					ID:                  5,
					UserID:              u.ID,
					ManagementID:        predMgmtID,
					CreatedAt:           now.Add(-time.Hour),
					ExpiresAt:           now,
					AuthStateGeneration: u.AuthStateGeneration,
					OTPConfigGeneration: u.OTPConfigGeneration,
				}
			},
		},
		{
			name: "predecessor ceased to qualify via generation increment",
			prevUser: func() *record.User {
				return testEligibleUser(20)
			},
			storedRow: func(u *record.User) *record.RememberedBrowser {
				return &record.RememberedBrowser{
					ID:                  5,
					UserID:              u.ID,
					ManagementID:        predMgmtID,
					CreatedAt:           now.Add(-time.Hour),
					ExpiresAt:           now.Add(20 * 24 * time.Hour),
					AuthStateGeneration: u.AuthStateGeneration - 1,
					OTPConfigGeneration: u.OTPConfigGeneration,
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signingIn := testEligibleUser(10)
			prev := tc.prevUser()
			locks := AcquiredLocks{
				Users:     map[int64]*record.User{10: signingIn, 20: prev},
				UserOrder: []int64{10, 20},
				Settings: &record.Settings{
					ID:                          1,
					RememberBrowserEnabled:      true,
					RememberBrowserLifetimeDays: 30,
				},
				Client: &record.Client{
					ID:                     10,
					AllowRememberedBrowser: true,
				},
			}
			hint := PredecessorHint{
				recognized:   true,
				ownerUserID:  20,
				managementID: predMgmtID,
				secret:       predSecret,
			}

			db := datamocks.NewDatabase(t)
			db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(ctx, tx, predDigest).Return(tc.storedRow(prev), nil).Once()
			db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, signingIn.ID).Return(nil, nil).Once()

			lockedEntries, lockErr := AcquireOptInEntriesTx(ctx, db, tx, locks, signingIn.ID, hint)
			require.NoError(t, lockErr)

			res, err := ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, OptInRequest{
				UserID:               signingIn.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                testValidOptInProof(signingIn, now),
				Predecessor:          hint,
				BrowserName:          "Chrome 131",
				BrowserOS:            "macOS",
				Now:                  now,
			})
			require.NoError(t, err, "declining a lost predecessor must leave genuine OTP sign-in intact")
			assert.False(t, res.Created)
			assert.Nil(t, res.Entry)
			assert.True(t, res.Issued.IsZero())
			assert.Empty(t, res.AuditRemovals)
		})
	}
}

func TestConfirmOptInTx_LifetimeCeilingsIndependentSecretAndRetryIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 7, 10, 12, 0, 0, 123_456_789, time.UTC)
	wantCreated := now.Truncate(time.Microsecond)

	t.Run("takes minimum of frozen, accepted, and current policy days and mints independent secret", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			frozen      int
			accepted    int
			lockedDays  int
			requestDays int
			wantDays    int
		}{
			{"frozen is minimum", 5, 14, 30, 30, 5},
			{"accepted is minimum", 30, 7, 14, 14, 7},
			{"current is minimum", 30, 14, 3, 3, 3},
			{"locked settings shorter than request policy", 30, 30, 4, 30, 4},
			{"all equal at 1 day", 1, 1, 1, 1, 1},
			{"all equal at 90 days", 90, 90, 90, 90, 90},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				tx := new(sql.Tx)
				user := testEligibleUser(10)
				locks := testAcquiredLocksForUsers(user)
				locks.Settings.RememberBrowserLifetimeDays = tc.lockedDays
				db := datamocks.NewDatabase(t)
				db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).Return(nil, nil).Once()

				var storedHash record.RememberedBrowserSecretHash
				var storedEntry record.RememberedBrowser
				db.EXPECT().CreateRememberedBrowser(ctx, tx, mock.AnythingOfType("*record.RememberedBrowser"), mock.AnythingOfType("record.RememberedBrowserSecretHash")).
					Run(func(_ context.Context, _ *sql.Tx, entry *record.RememberedBrowser, h record.RememberedBrowserSecretHash) {
						entry.ID = 101
						storedEntry = *entry
						storedHash = h
					}).Return(nil).Once()

				lockedEntries, lockErr := AcquireOptInEntriesTx(ctx, db, tx, locks, user.ID, PredecessorHint{})
				require.NoError(t, lockErr)

				res, err := ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, OptInRequest{
					UserID:               user.ID,
					Policy:               Policy{Enabled: true, LifetimeDays: tc.requestDays},
					ClientAllowed:        true,
					FrozenLifetimeDays:   tc.frozen,
					AcceptedLifetimeDays: tc.accepted,
					Proof:                testValidOptInProof(user, now),
					BrowserName:          "Firefox 132",
					BrowserOS:            "Linux",
					Now:                  now,
				})
				require.NoError(t, err)
				require.True(t, res.Created)
				require.NotNil(t, res.Entry)
				assert.Empty(t, res.AuditRemovals)

				wantExpires := wantCreated.Add(time.Duration(tc.wantDays) * 24 * time.Hour)
				assert.True(t, wantCreated.Equal(res.Entry.CreatedAt))
				assert.True(t, wantExpires.Equal(res.Entry.ExpiresAt))
				assert.Nil(t, res.Entry.LastUsedAt)
				assert.Equal(t, "Firefox 132", res.Entry.BrowserName)
				assert.Equal(t, "Linux", res.Entry.BrowserOS)
				assert.True(t, record.IsCanonicalRememberedBrowserManagementID(res.Entry.ManagementID))
				assert.Equal(t, user.AuthStateGeneration, storedEntry.AuthStateGeneration)
				assert.Equal(t, user.OTPConfigGeneration, storedEntry.OTPConfigGeneration)

				wireVal, wireExp, ok := res.Issued.TakeForHeader()
				require.True(t, ok)
				assert.True(t, wantExpires.Equal(wireExp))
				parsed, valid := ParseSecret(wireVal)
				require.True(t, valid)
				assert.True(t, parsed.Digest().Equal(storedHash), "emitted cookie secret must hash to stored digest")
			})
		}
	})

	t.Run("confirms opt-in when password proof is exactly 30 minutes old at post-wait Now", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		user := testEligibleUser(10)
		locks := testAcquiredLocksForUsers(user)
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).Return(nil, nil).Once()
		db.EXPECT().CreateRememberedBrowser(ctx, tx, mock.AnythingOfType("*record.RememberedBrowser"), mock.AnythingOfType("record.RememberedBrowserSecretHash")).Return(nil).Once()

		lockedEntries, lockErr := AcquireOptInEntriesTx(ctx, db, tx, locks, user.ID, PredecessorHint{})
		require.NoError(t, lockErr)

		proof := testValidOptInProof(user, now)
		proof.PasswordVerifiedAt = now.Add(-ceremony.PasswordProofMaxAge)
		res, err := ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, OptInRequest{
			UserID:               user.ID,
			Policy:               Policy{Enabled: true, LifetimeDays: 30},
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                proof,
			BrowserName:          "Firefox 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		assert.True(t, res.Created)
		res.Discard()
	})

	t.Run("retried transaction discards aborted attempt candidate and keeps only committing attempt outcome", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		attemptErr := errors.New("simulated deadlock on attempt 1")

		datamocks.ExpectRunInTransactionRerun(db, tx)

		evictedA := testCanonicalManagementID('a')
		// Attempt 1 sees 10 active rows and evicts evictedA, then aborts before commit.
		attempt1Rows := make([]record.RememberedBrowser, 10)
		for i := range 10 {
			mgmt := testCanonicalManagementID(byte('0' + i))
			if i == 0 {
				mgmt = evictedA
			}
			attempt1Rows[i] = record.RememberedBrowser{
				ID:                  int64(i + 1),
				UserID:              user.ID,
				ManagementID:        mgmt,
				CreatedAt:           wantCreated.Add(time.Duration(i-20) * time.Hour),
				ExpiresAt:           wantCreated.Add(10 * 24 * time.Hour),
				AuthStateGeneration: user.AuthStateGeneration,
				OTPConfigGeneration: user.OTPConfigGeneration,
			}
		}
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).Return(attempt1Rows, nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, user.ID, evictedA).Return(true, nil).Once()
		var attempt1Hash record.RememberedBrowserSecretHash
		db.EXPECT().CreateRememberedBrowser(ctx, tx, mock.AnythingOfType("*record.RememberedBrowser"), mock.AnythingOfType("record.RememberedBrowserSecretHash")).
			Run(func(_ context.Context, _ *sql.Tx, entry *record.RememberedBrowser, h record.RememberedBrowserSecretHash) {
				entry.ID = 201
				attempt1Hash = h
			}).Return(nil).Once()

		// Attempt 2 sees only 2 active rows (no eviction needed) and commits.
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).Return(attempt1Rows[8:], nil).Once()
		var attempt2Hash record.RememberedBrowserSecretHash
		db.EXPECT().CreateRememberedBrowser(ctx, tx, mock.AnythingOfType("*record.RememberedBrowser"), mock.AnythingOfType("record.RememberedBrowserSecretHash")).
			Run(func(_ context.Context, _ *sql.Tx, entry *record.RememberedBrowser, h record.RememberedBrowserSecretHash) {
				entry.ID = 202
				attempt2Hash = h
			}).Return(nil).Once()

		var attempt1Candidate IssuedCookie
		var committed OptInResult
		attempt := 0
		err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
			attempt++
			committed.Discard()
			committed = OptInResult{}

			locks := testAcquiredLocksForUsers(user)
			lockedEntries, lockErr := AcquireOptInEntriesTx(ctx, db, tx, locks, user.ID, PredecessorHint{})
			if lockErr != nil {
				return lockErr
			}
			res, optErr := ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, OptInRequest{
				UserID:               user.ID,
				Policy:               Policy{Enabled: true, LifetimeDays: 30},
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                testValidOptInProof(user, now),
				BrowserName:          "Chrome 131",
				BrowserOS:            "macOS",
				Now:                  now,
			})
			if optErr != nil {
				return optErr
			}
			if attempt == 1 {
				attempt1Candidate = res.Issued
				res.Discard()
				return attemptErr
			}
			committed = res
			return nil
		})
		require.NoError(t, err)
		assert.True(t, attempt1Candidate.IsZero(), "aborted attempt 1 candidate must be discarded")
		require.True(t, committed.Created)
		assert.Empty(t, committed.AuditRemovals, "aborted attempt 1 eviction must not leak into committed result")

		wireVal, _, ok := committed.Issued.TakeForHeader()
		require.True(t, ok)
		parsed, valid := ParseSecret(wireVal)
		require.True(t, valid)
		assert.True(t, parsed.Digest().Equal(attempt2Hash), "emitted secret must match committing attempt 2")
		assert.False(t, parsed.Digest().Equal(attempt1Hash), "emitted secret must not match aborted attempt 1")
	})

	t.Run("failed or uncertain commit discards candidate and produces no success result", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(10)
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		uncertainCommitErr := errors.New("connection reset during COMMIT")

		datamocks.ExpectRunInTransactionThenFail(db, tx, uncertainCommitErr)
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, user.ID).Return(nil, nil).Once()
		db.EXPECT().CreateRememberedBrowser(ctx, tx, mock.AnythingOfType("*record.RememberedBrowser"), mock.AnythingOfType("record.RememberedBrowserSecretHash")).Return(nil).Once()

		var captured OptInResult
		err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
			captured.Discard()
			captured = OptInResult{}
			locks := testAcquiredLocksForUsers(user)
			lockedEntries, lockErr := AcquireOptInEntriesTx(ctx, db, tx, locks, user.ID, PredecessorHint{})
			if lockErr != nil {
				return lockErr
			}
			res, optErr := ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, OptInRequest{
				UserID:               user.ID,
				Policy:               Policy{Enabled: true, LifetimeDays: 30},
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                testValidOptInProof(user, now),
				BrowserName:          "Chrome 131",
				BrowserOS:            "macOS",
				Now:                  now,
			})
			if optErr != nil {
				return optErr
			}
			captured = res
			return nil
		})
		require.ErrorIs(t, err, uncertainCommitErr)
		captured.Discard()
		assert.True(t, captured.Issued.IsZero(), "uncertain commit must discard transient candidate")
	})
}

func TestCleanupUnissuedEntry(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	validMgmtID := testCanonicalManagementID('9')

	t.Run("invalid user id refused without touching database", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		deleted, err := CleanupUnissuedEntry(ctx, db, 0, validMgmtID)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		assert.False(t, deleted)
	})

	t.Run("noncanonical management id returns false without touching database", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		deleted, err := CleanupUnissuedEntry(ctx, db, 10, "not-canonical")
		require.NoError(t, err)
		assert.False(t, deleted)
	})

	t.Run("locks owner and deletes only the exact unissued row", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)

		var order []string
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(10)).
			Run(func(context.Context, *sql.Tx, int64) { order = append(order, "lock_user") }).
			Return(testEligibleUser(10), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(10), validMgmtID).
			Run(func(context.Context, *sql.Tx, int64, string) { order = append(order, "delete_exact") }).
			Return(true, nil).Once()

		deleted, err := CleanupUnissuedEntry(ctx, db, 10, validMgmtID)
		require.NoError(t, err)
		assert.True(t, deleted)
		assert.Equal(t, []string{"lock_user", "delete_exact"}, order)
	})

	t.Run("missing user returns false without issuing delete", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(10)).Return(nil, nil).Once()

		deleted, err := CleanupUnissuedEntry(ctx, db, 10, validMgmtID)
		require.NoError(t, err)
		assert.False(t, deleted)
	})
}
