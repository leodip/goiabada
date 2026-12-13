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
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testSkipUser(id, authGen, otpGen int64) *record.User {
	u := testEligibleUser(id)
	u.AuthStateGeneration = authGen
	u.OTPConfigGeneration = otpGen
	return u
}

func testValidSkipProof(user *record.User, now time.Time) SkipProof {
	return SkipProof{
		Purpose:             SkipPurposeOptionalTOTPSignIn,
		Ceremony:            CeremonyActive,
		PasswordVerifiedAt:  now.Add(-time.Minute),
		OTPSetupRequired:    false,
		AuthStateGeneration: testInt64Ptr(user.AuthStateGeneration),
		OTPConfigGeneration: testInt64Ptr(user.OTPConfigGeneration),
	}
}

func testSessionSettings() *record.Settings {
	return &record.Settings{
		ID:                               1,
		UserSessionIdleTimeoutInSeconds:  1800,
		UserSessionMaxLifetimeInSeconds:  43200,
		KeepSignedIn:                     record.KeepSignedInNever,
		KeepSignedInIdleTimeoutInSeconds: 86400,
		KeepSignedInMaxLifetimeInSeconds: 604800,
		RememberBrowserEnabled:           true,
		RememberBrowserLifetimeDays:      30,
	}
}

func testLocksWithSettings(users ...*record.User) AcquiredLocks {
	locks := testAcquiredLocksForUsers(users...)
	locks.Settings = testSessionSettings()
	return locks
}

func testLiveMarkedSession(user *record.User, mgmtID string, now time.Time) *record.UserSession {
	return &record.UserSession{
		ID:                            55,
		SessionIdentifier:             "sess-55",
		UserID:                        user.ID,
		Started:                       now.Add(-10 * time.Minute),
		LastAccessed:                  now.Add(-1 * time.Minute),
		AuthTime:                      now.Add(-10 * time.Minute),
		PasswordAuthTime:              now.Add(-10 * time.Minute),
		AuthStateGeneration:           user.AuthStateGeneration,
		OTPConfigGeneration:           user.OTPConfigGeneration,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: mgmtID != ""},
	}
}

func TestSkipReferenceAndLockedEntry_PrivacyAndSerialization(t *testing.T) {
	// Serial: logtest.CaptureSlog replaces the process-wide slog logger.
	secret := MintSecret()
	mgmtID := testCanonicalManagementID('b')
	ref := SkipReference{
		selected:            true,
		userID:              42,
		managementID:        mgmtID,
		authStateGeneration: 3,
		otpConfigGeneration: 2,
	}

	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, ref)
		if rendered != "[redacted]" {
			t.Errorf("verb %s must redact SkipReference", verb)
		}
		if strings.Contains(rendered, mgmtID) {
			t.Errorf("verb %s must not leak management_id", verb)
		}
	}

	logs := logtest.CaptureSlog(t)
	slog.InfoContext(context.Background(), "skip ref", "ref", ref)
	records := logs.Records()
	if len(records) != 1 {
		t.Fatalf("expected 1 log record, got %d", len(records))
	}
	if fmt.Sprint(records[0].Attrs["ref"]) != "[redacted]" {
		t.Error("slog must redact SkipReference")
	}

	rawJSON, err := json.Marshal(ref)
	require.NoError(t, err)
	if strings.Contains(string(rawJSON), secret.raw()) {
		t.Error("SkipReference JSON must not contain secret")
	}
	var decoded SkipReference
	require.NoError(t, json.Unmarshal(rawJSON, &decoded))
	assert.True(t, decoded.IsSelected())
	assert.Equal(t, ref, decoded)

	zeroGenRef := SkipReference{
		selected:            true,
		userID:              42,
		managementID:        mgmtID,
		authStateGeneration: 0,
		otpConfigGeneration: 0,
	}
	zeroGenJSON, err := json.Marshal(zeroGenRef)
	require.NoError(t, err)
	var decodedZeroGen SkipReference
	require.NoError(t, json.Unmarshal(zeroGenJSON, &decodedZeroGen))
	assert.True(t, decodedZeroGen.IsSelected(), "explicit zero generations must remain selected")
	assert.Equal(t, zeroGenRef, decodedZeroGen)

	for _, badJSON := range []string{
		`null`,
		`{}`,
		`{"user_id":0,"management_id":"` + mgmtID + `","auth_state_generation":3,"otp_config_generation":2}`,
		`{"user_id":42,"management_id":"BAD","auth_state_generation":3,"otp_config_generation":2}`,
		`{"user_id":42,"management_id":"` + mgmtID + `"}`,
		`{"user_id":42,"management_id":"` + mgmtID + `","auth_state_generation":3}`,
		`{"user_id":42,"management_id":"` + mgmtID + `","otp_config_generation":2}`,
		`{"user_id":42,"management_id":"` + mgmtID + `","auth_state_generation":null,"otp_config_generation":2}`,
		`{"user_id":42,"management_id":"` + mgmtID + `","auth_state_generation":3,"otp_config_generation":null}`,
		`{"user_id":42,"management_id":"` + mgmtID + `","auth_state_generation":-1,"otp_config_generation":2}`,
		`{"user_id":42,"management_id":"` + mgmtID + `","auth_state_generation":3,"otp_config_generation":-1}`,
	} {
		var bad SkipReference
		require.NoError(t, json.Unmarshal([]byte(badJSON), &bad))
		assert.False(t, bad.IsSelected(), "malformed or incomplete JSON %s must fail closed", badJSON)
	}

	locked := LockedEntry{
		acquired: true,
		userID:   42,
		secret:   secret,
		row:      &record.RememberedBrowser{ID: 1, UserID: 42, ManagementID: mgmtID},
	}
	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, locked)
		if rendered != "[redacted]" {
			t.Errorf("verb %s must redact LockedEntry", verb)
		}
		if strings.Contains(rendered, secret.raw()) {
			t.Errorf("verb %s must not leak secret", verb)
		}
		if strings.Contains(rendered, mgmtID) {
			t.Errorf("verb %s must not leak management_id", verb)
		}
	}
	_, err = locked.MarshalText()
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	_, err = json.Marshal(locked)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	var buf bytes.Buffer
	err = gob.NewEncoder(&buf).Encode(locked)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
}

func TestSkipReference_RoundTripsThroughCeremonyOpaqueCarrierWithoutSecrets(t *testing.T) {
	// Serial: logtest.CaptureSlog replaces the process-wide slog logger.
	secret := MintSecret()
	mgmtID := testCanonicalManagementID('d')
	for _, tc := range []struct {
		name string
		ref  SkipReference
	}{
		{
			name: "positive generations",
			ref: SkipReference{
				selected:            true,
				userID:              42,
				managementID:        mgmtID,
				authStateGeneration: 5,
				otpConfigGeneration: 3,
			},
		},
		{
			name: "explicit zero generations",
			ref: SkipReference{
				selected:            true,
				userID:              42,
				managementID:        mgmtID,
				authStateGeneration: 0,
				otpConfigGeneration: 0,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opaque, err := ceremony.NewOpaqueSkipReference(tc.ref)
			require.NoError(t, err)
			require.True(t, opaque.IsPresent())

			skip, ok := ceremony.NewRememberBrowserSkip(opaque)
			require.True(t, ok)
			require.NotNil(t, skip)
			assert.NotEmpty(t, skip.AttemptID)

			wireBytes, err := json.Marshal(skip)
			require.NoError(t, err)
			assert.NotContains(t, string(wireBytes), secret.raw(), "serialized skip must contain no cookie secret")
			assert.NotContains(t, string(wireBytes), secret.Digest(), "serialized skip must contain no cookie digest")

			var restored ceremony.RememberBrowserSkip
			require.NoError(t, json.Unmarshal(wireBytes, &restored))
			assert.Equal(t, skip.AttemptID, restored.AttemptID)
			assert.True(t, restored.Reference.IsPresent())

			var decoded SkipReference
			require.NoError(t, restored.Reference.Decode(&decoded))
			assert.True(t, decoded.IsSelected())
			assert.Equal(t, tc.ref, decoded)

			for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
				assert.Equal(t, "[redacted]", fmt.Sprintf(verb, restored.Reference))
				assert.Equal(t, "[redacted]", fmt.Sprintf(verb, restored))
			}
			logs := logtest.CaptureSlog(t)
			slog.InfoContext(context.Background(), "provisional skip", "skip", restored, "ref", restored.Reference)
			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, "[redacted]", fmt.Sprint(records[0].Attrs["skip"]))
			assert.Equal(t, "[redacted]", fmt.Sprint(records[0].Attrs["ref"]))
		})
	}

	t.Run("unselected SkipReference produces empty opaque carrier", func(t *testing.T) {
		opaque, err := ceremony.NewOpaqueSkipReference(SkipReference{})
		require.NoError(t, err)
		assert.False(t, opaque.IsPresent())
		_, ok := ceremony.NewRememberBrowserSkip(opaque)
		assert.False(t, ok)

		var decoded SkipReference
		require.NoError(t, opaque.Decode(&decoded))
		assert.False(t, decoded.IsSelected())
	})
}

func TestSelectSkipCandidate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	policy := Policy{Enabled: true, LifetimeDays: 30}
	user := testSkipUser(42, 3, 2)
	secret := MintSecret()
	mgmtID := testCanonicalManagementID('1')
	validRow := &record.RememberedBrowser{
		ID:                  100,
		UserID:              42,
		ManagementID:        mgmtID,
		BrowserName:         "Firefox",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-24 * time.Hour),
		ExpiresAt:           now.Add(29 * 24 * time.Hour),
		AuthStateGeneration: 3,
		OTPConfigGeneration: 2,
	}

	t.Run("validation refuses missing userID, zero now, and invalid policy without touching db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		_, err := SelectSkipCandidate(ctx, db, SkipSelectionRequest{
			UserID: 0, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: now,
		})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = SelectSkipCandidate(ctx, db, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: time.Time{},
		})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = SelectSkipCandidate(ctx, db, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: Policy{Enabled: true, LifetimeDays: 91}, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: now,
		})
		require.ErrorIs(t, err, ErrInvalidPolicy)
	})

	t.Run("non-qualifying inputs fail closed without touching db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		cases := []struct {
			name string
			edit func(r *SkipSelectionRequest)
		}{
			{"policy disabled", func(r *SkipSelectionRequest) { r.Policy.Enabled = false }},
			{"client disallowed", func(r *SkipSelectionRequest) { r.ClientAllowed = false }},
			{"missing cookie", func(r *SkipSelectionRequest) { r.PresentedSecret = Secret{} }},
			{"zero purpose", func(r *SkipSelectionRequest) { r.Proof.Purpose = "" }},
			{"mandatory TOTP purpose", func(r *SkipSelectionRequest) { r.Proof.Purpose = SkipPurposeMandatoryTOTP }},
			{"sensitive action purpose", func(r *SkipSelectionRequest) { r.Proof.Purpose = SkipPurposeSensitiveAction }},
			{"abandoned ceremony", func(r *SkipSelectionRequest) { r.Proof.Ceremony = CeremonyAbandoned }},
			{"stale ceremony", func(r *SkipSelectionRequest) { r.Proof.Ceremony = CeremonyStale }},
			{"superseded ceremony", func(r *SkipSelectionRequest) { r.Proof.Ceremony = CeremonySuperseded }},
			{"OTP setup required", func(r *SkipSelectionRequest) { r.Proof.OTPSetupRequired = true }},
			{"missing password instant", func(r *SkipSelectionRequest) { r.Proof.PasswordVerifiedAt = time.Time{} }},
			{"password proof expired by 1 microsecond", func(r *SkipSelectionRequest) {
				r.Proof.PasswordVerifiedAt = now.Add(-ceremony.PasswordProofMaxAge - time.Microsecond)
			}},
			{"nil auth state generation", func(r *SkipSelectionRequest) { r.Proof.AuthStateGeneration = nil }},
			{"nil OTP config generation", func(r *SkipSelectionRequest) { r.Proof.OTPConfigGeneration = nil }},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := SkipSelectionRequest{
					UserID:          42,
					PresentedSecret: secret,
					Policy:          policy,
					ClientAllowed:   true,
					Proof:           testValidSkipProof(user, now),
					Now:             now,
				}
				tc.edit(&req)
				ref, err := SelectSkipCandidate(ctx, db, req)
				require.NoError(t, err)
				assert.False(t, ref.IsSelected())
			})
		}
	})

	t.Run("lookup storage errors propagate and never select a skip", func(t *testing.T) {
		t.Parallel()
		lookupErr := errors.New("db unavailable")

		db1 := datamocks.NewDatabase(t)
		db1.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), secret.Digest()).
			Return(nil, lookupErr).Once()
		ref, err := SelectSkipCandidate(ctx, db1, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: now,
		})
		require.ErrorIs(t, err, lookupErr)
		assert.False(t, ref.IsSelected())

		db2 := datamocks.NewDatabase(t)
		db2.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), secret.Digest()).
			Return(validRow, nil).Once()
		db2.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), int64(42)).
			Return(nil, lookupErr).Once()
		ref, err = SelectSkipCandidate(ctx, db2, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: now,
		})
		require.ErrorIs(t, err, lookupErr)
		assert.False(t, ref.IsSelected())
	})

	t.Run("foreign row does not even load owner and returns unselected", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		foreignRow := *validRow
		foreignRow.UserID = 99
		db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), secret.Digest()).
			Return(&foreignRow, nil).Once()

		ref, err := SelectSkipCandidate(ctx, db, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: now,
		})
		require.NoError(t, err)
		assert.False(t, ref.IsSelected())
	})

	t.Run("selects active owned entry read-only", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), secret.Digest()).
			Return(validRow, nil).Once()
		db.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), int64(42)).
			Return(user, nil).Once()

		ref, err := SelectSkipCandidate(ctx, db, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Now: now,
		})
		require.NoError(t, err)
		assert.True(t, ref.IsSelected())
	})

	t.Run("selects active owned entry when password proof is exactly 30 minutes old", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetRememberedBrowserBySecretHash(ctx, (*sql.Tx)(nil), secret.Digest()).
			Return(validRow, nil).Once()
		db.EXPECT().GetUserByID(ctx, (*sql.Tx)(nil), int64(42)).
			Return(user, nil).Once()

		proof := testValidSkipProof(user, now)
		proof.PasswordVerifiedAt = now.Add(-ceremony.PasswordProofMaxAge)
		ref, err := SelectSkipCandidate(ctx, db, SkipSelectionRequest{
			UserID: 42, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: proof, Now: now,
		})
		require.NoError(t, err)
		assert.True(t, ref.IsSelected())
	})
}

func TestAcquireEntryLockTx(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := &sql.Tx{}
	user := testSkipUser(42, 3, 2)
	locks := testLocksWithSettings(user)
	secret := MintSecret()

	t.Run("validation refuses nil tx, invalid userID, and unlocked user", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		_, err := AcquireEntryLockTx(ctx, db, nil, locks, 42, secret)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = AcquireEntryLockTx(ctx, db, tx, locks, 0, secret)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = AcquireEntryLockTx(ctx, db, tx, locks, 99, secret)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("zero secret returns acquired empty entry without hitting db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		locked, err := AcquireEntryLockTx(ctx, db, tx, locks, 42, Secret{})
		require.NoError(t, err)
		assert.True(t, locked.acquired)
		assert.Nil(t, locked.row)
	})

	t.Run("preserves tx identity and propagates locking read failure", func(t *testing.T) {
		t.Parallel()
		lockErr := errors.New("lock read failed")
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(ctx, tx, secret.Digest()).
			Return(nil, lockErr).Once()

		locked, err := AcquireEntryLockTx(ctx, db, tx, locks, 42, secret)
		require.ErrorIs(t, err, lockErr)
		assert.False(t, locked.acquired)
	})
}

func TestConfirmNewSkipTx(t *testing.T) {
	t.Parallel()

	tx := &sql.Tx{}
	now := time.Date(2026, 8, 10, 12, 0, 0, 123_456_789, time.UTC)
	policy := Policy{Enabled: true, LifetimeDays: 30}
	user := testSkipUser(42, 3, 2)
	locks := testLocksWithSettings(user)
	secret := MintSecret()
	otherSecret := MintSecret()
	mgmtID := testCanonicalManagementID('a')
	row := &record.RememberedBrowser{
		ID:                  10,
		UserID:              42,
		ManagementID:        mgmtID,
		BrowserName:         "Chrome",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-48 * time.Hour),
		ExpiresAt:           now.Add(28 * 24 * time.Hour),
		AuthStateGeneration: 3,
		OTPConfigGeneration: 2,
	}
	locked := LockedEntry{acquired: true, userID: 42, secret: secret, row: row}
	ref := SkipReference{
		selected:            true,
		userID:              42,
		managementID:        mgmtID,
		authStateGeneration: 3,
		otpConfigGeneration: 2,
	}

	t.Run("contract errors refuse missing tx, unlocked user, unacquired entry, invalid policy, and zero now", func(t *testing.T) {
		t.Parallel()
		baseReq := NewSkipRequest{
			UserID: 42, Policy: policy, ClientAllowed: true, Proof: testValidSkipProof(user, now),
			Reference: ref, PresentedSecret: secret, Now: now,
		}

		_, err := ConfirmNewSkipTx(nil, locks, locked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = ConfirmNewSkipTx(tx, AcquiredLocks{}, locked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = ConfirmNewSkipTx(tx, locks, LockedEntry{}, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		_, err = ConfirmNewSkipTx(tx, locks, LockedEntry{acquired: true, userID: 99}, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		badPol := baseReq
		badPol.Policy.LifetimeDays = 0
		_, err = ConfirmNewSkipTx(tx, locks, locked, badPol)
		require.ErrorIs(t, err, ErrInvalidPolicy)

		zeroNow := baseReq
		zeroNow.Now = time.Time{}
		_, err = ConfirmNewSkipTx(tx, locks, locked, zeroNow)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		noSettings := locks
		noSettings.Settings = nil
		_, err = ConfirmNewSkipTx(tx, noSettings, locked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		noClient := locks
		noClient.Client = nil
		_, err = ConfirmNewSkipTx(tx, noClient, locked, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		badLockedSettings := locks
		sCopy := *locks.Settings
		sCopy.RememberBrowserLifetimeDays = 0
		badLockedSettings.Settings = &sCopy
		_, err = ConfirmNewSkipTx(tx, badLockedSettings, locked, baseReq)
		require.ErrorIs(t, err, ErrInvalidPolicy)
	})

	t.Run("refuses mismatched, substituted, stale, missing, expired, or ineligible inputs without authorizing skip", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			mod  func(u *record.User, locks *AcquiredLocks, l *LockedEntry, r *NewSkipRequest)
		}{
			{"policy disabled", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) { r.Policy.Enabled = false }},
			{"locked settings policy disabled while request enabled", func(_ *record.User, locks *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) {
				locks.Settings.RememberBrowserEnabled = false
			}},
			{"client disallowed", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) { r.ClientAllowed = false }},
			{"locked client disallows while request allows", func(_ *record.User, locks *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) {
				locks.Client.AllowRememberedBrowser = false
			}},
			{"missing reference", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Reference = SkipReference{}
			}},
			{"reference for another user", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) { r.Reference.userID = 99 }},
			{"substituted management id", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Reference.managementID = testCanonicalManagementID('f')
			}},
			{"stale reference auth generation", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Reference.authStateGeneration = 2
			}},
			{"stale reference otp generation", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Reference.otpConfigGeneration = 1
			}},
			{"missing presented cookie", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.PresentedSecret = Secret{}
			}},
			{"different cookie than locked", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.PresentedSecret = otherSecret
			}},
			{"deleted row under lock", func(_ *record.User, _ *AcquiredLocks, l *LockedEntry, _ *NewSkipRequest) { l.row = nil }},
			{"foreign row owner", func(_ *record.User, _ *AcquiredLocks, l *LockedEntry, _ *NewSkipRequest) {
				cp := *l.row
				cp.UserID = 99
				l.row = &cp
			}},
			{"abandoned ceremony", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Proof.Ceremony = CeremonyAbandoned
			}},
			{"mandatory TOTP purpose", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Proof.Purpose = SkipPurposeMandatoryTOTP
			}},
			{"OTP setup required", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Proof.OTPSetupRequired = true
			}},
			{"password proof expired by 1 microsecond", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) {
				r.Proof.PasswordVerifiedAt = r.Now.Add(-ceremony.PasswordProofMaxAge - time.Microsecond)
			}},
			{"disabled user", func(u *record.User, _ *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) { u.Enabled = false }},
			{"locked out authenticator", func(u *record.User, _ *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) {
				u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
			}},
			{"user auth generation advanced", func(u *record.User, _ *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) { u.AuthStateGeneration = 4 }},
			{"user otp generation advanced", func(u *record.User, _ *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) { u.OTPConfigGeneration = 3 }},
			{"expired at exact deadline", func(_ *record.User, _ *AcquiredLocks, l *LockedEntry, r *NewSkipRequest) {
				r.Now = l.row.ExpiresAt
				r.Proof.PasswordVerifiedAt = r.Now.Add(-time.Minute)
			}},
			{"shortened policy cap expired", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *NewSkipRequest) { r.Policy.LifetimeDays = 1 }},
			{"locked settings shortened lifetime cap expired while request longer", func(_ *record.User, locks *AcquiredLocks, _ *LockedEntry, _ *NewSkipRequest) {
				locks.Settings.RememberBrowserLifetimeDays = 1
			}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				u := testSkipUser(42, 3, 2)
				caseLocks := testLocksWithSettings(u)
				l := LockedEntry{acquired: true, userID: 42, secret: secret, row: row}
				r := NewSkipRequest{
					UserID: 42, Policy: policy, ClientAllowed: true,
					Proof: testValidSkipProof(u, now), Reference: ref, PresentedSecret: secret, Now: now,
				}
				tc.mod(u, &caseLocks, &l, &r)

				res, err := ConfirmNewSkipTx(tx, caseLocks, l, r)
				require.NoError(t, err)
				assert.False(t, res.Confirmed)
				assert.Nil(t, res.Entry)
				assert.True(t, res.LastUse.IsZero())
				assert.False(t, res.SessionManagementID().Valid)
			})
		}
	})

	t.Run("confirms valid new skip and Discard clears pending last use", func(t *testing.T) {
		t.Parallel()
		res, err := ConfirmNewSkipTx(tx, locks, locked, NewSkipRequest{
			UserID: 42, Policy: policy, ClientAllowed: true,
			Proof: testValidSkipProof(user, now), Reference: ref, PresentedSecret: secret, Now: now,
		})
		require.NoError(t, err)
		require.True(t, res.Confirmed)
		require.NotNil(t, res.Entry)
		assert.Equal(t, mgmtID, res.Entry.ManagementID)
		assert.True(t, res.SessionManagementID().Valid)
		assert.Equal(t, mgmtID, res.SessionManagementID().String)
		assert.False(t, res.LastUse.IsZero())
		assert.True(t, now.UTC().Truncate(time.Microsecond).Equal(res.LastUse.UsedAt()))

		res.Discard()
		assert.False(t, res.Confirmed)
		assert.Nil(t, res.Entry)
		assert.True(t, res.LastUse.IsZero())
		assert.False(t, res.SessionManagementID().Valid)
	})

	t.Run("confirms when password proof is exactly 30 minutes old at post-wait Now", func(t *testing.T) {
		t.Parallel()
		proof := testValidSkipProof(user, now)
		proof.PasswordVerifiedAt = now.Add(-ceremony.PasswordProofMaxAge)
		res, err := ConfirmNewSkipTx(tx, locks, locked, NewSkipRequest{
			UserID: 42, Policy: policy, ClientAllowed: true,
			Proof: proof, Reference: ref, PresentedSecret: secret, Now: now,
		})
		require.NoError(t, err)
		assert.True(t, res.Confirmed)
	})

	t.Run("confirms 1 microsecond before deadline and declines at exact deadline", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			at   time.Time
			want bool
		}{
			{"1us before deadline", row.ExpiresAt.Add(-time.Microsecond), true},
			{"exact deadline", row.ExpiresAt, false},
		} {
			res, err := ConfirmNewSkipTx(tx, locks, locked, NewSkipRequest{
				UserID: 42, Policy: policy, ClientAllowed: true,
				Proof: testValidSkipProof(user, tc.at), Reference: ref, PresentedSecret: secret, Now: tc.at,
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, res.Confirmed, tc.name)
		}
	})
}

func TestBindAndClearSessionAssociationTx(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := &sql.Tx{}
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	user := testSkipUser(42, 3, 2)
	locks := testLocksWithSettings(user)
	mgmtID := testCanonicalManagementID('c')

	t.Run("refuses stale, foreign, expired, nil, or noncanonical session bindings without touching db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		cases := []struct {
			name string
			mod  func(u *record.User, req *SessionBindingRequest)
		}{
			{"nil session", func(_ *record.User, req *SessionBindingRequest) { req.Session = nil }},
			{"zero session id", func(_ *record.User, req *SessionBindingRequest) { req.Session.ID = 0 }},
			{"stale authentication flag", func(_ *record.User, req *SessionBindingRequest) { req.SessionStale = true }},
			{"foreign session owner", func(_ *record.User, req *SessionBindingRequest) { req.Session.UserID = 99 }},
			{"disabled owner", func(u *record.User, _ *SessionBindingRequest) { u.Enabled = false }},
			{"stale session auth generation", func(_ *record.User, req *SessionBindingRequest) { req.Session.AuthStateGeneration = 2 }},
			{"idle expired session", func(_ *record.User, req *SessionBindingRequest) { req.Session.LastAccessed = now.Add(-2 * time.Hour) }},
			{"max lifetime expired session", func(_ *record.User, req *SessionBindingRequest) { req.Session.Started = now.Add(-24 * time.Hour) }},
			{"noncanonical management id", func(_ *record.User, req *SessionBindingRequest) { req.ManagementID = "not-canonical" }},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				u := testSkipUser(42, 3, 2)
				req := SessionBindingRequest{
					UserID:       42,
					Session:      testLiveMarkedSession(u, "", now),
					ManagementID: mgmtID,
					Now:          now,
				}
				tc.mod(u, &req)
				bound, err := BindSessionAssociationTx(ctx, db, tx, testLocksWithSettings(u), req)
				require.NoError(t, err)
				assert.False(t, bound)
			})
		}
	})

	t.Run("propagates bind write failure and preserves tx identity on success", func(t *testing.T) {
		t.Parallel()
		sess := testLiveMarkedSession(user, "", now)
		bindErr := errors.New("bind write failed")

		dbErr := datamocks.NewDatabase(t)
		dbErr.EXPECT().SetUserSessionRememberedBrowserManagementID(ctx, tx, sess.ID, int64(42), mgmtID).
			Return(false, bindErr).Once()
		bound, err := BindSessionAssociationTx(ctx, dbErr, tx, locks, SessionBindingRequest{
			UserID: 42, Session: sess, ManagementID: mgmtID, Now: now,
		})
		require.ErrorIs(t, err, bindErr)
		assert.False(t, bound)

		dbOK := datamocks.NewDatabase(t)
		dbOK.EXPECT().SetUserSessionRememberedBrowserManagementID(ctx, tx, sess.ID, int64(42), mgmtID).
			Return(true, nil).Once()
		bound, err = BindSessionAssociationTx(ctx, dbOK, tx, locks, SessionBindingRequest{
			UserID: 42, Session: sess, ManagementID: mgmtID, Now: now,
		})
		require.NoError(t, err)
		assert.True(t, bound)
	})

	t.Run("ClearSessionAssociationTx refuses foreign or stale session and clears owned session", func(t *testing.T) {
		t.Parallel()
		dbNoop := datamocks.NewDatabase(t)
		foreign := testLiveMarkedSession(user, mgmtID, now)
		foreign.UserID = 99
		cleared, err := ClearSessionAssociationTx(ctx, dbNoop, tx, locks, 42, foreign, false)
		require.NoError(t, err)
		assert.False(t, cleared)

		owned := testLiveMarkedSession(user, mgmtID, now)
		cleared, err = ClearSessionAssociationTx(ctx, dbNoop, tx, locks, 42, owned, true)
		require.NoError(t, err)
		assert.False(t, cleared)

		dbOK := datamocks.NewDatabase(t)
		dbOK.EXPECT().ClearUserSessionRememberedBrowserManagementID(ctx, tx, owned.ID, int64(42)).
			Return(true, nil).Once()
		cleared, err = ClearSessionAssociationTx(ctx, dbOK, tx, locks, 42, owned, false)
		require.NoError(t, err)
		assert.True(t, cleared)
	})
}

func TestConfirmSkipReuseTx(t *testing.T) {
	t.Parallel()

	tx := &sql.Tx{}
	now := time.Date(2026, 8, 10, 12, 0, 0, 123_456_789, time.UTC)
	policy := Policy{Enabled: true, LifetimeDays: 30}
	user := testSkipUser(42, 3, 2)
	secret := MintSecret()
	otherSecret := MintSecret()
	mgmtID := testCanonicalManagementID('d')
	row := &record.RememberedBrowser{
		ID:                  20,
		UserID:              42,
		ManagementID:        mgmtID,
		BrowserName:         "Safari",
		BrowserOS:           "macOS",
		CreatedAt:           now.Add(-48 * time.Hour),
		ExpiresAt:           now.Add(28 * 24 * time.Hour),
		AuthStateGeneration: 3,
		OTPConfigGeneration: 2,
	}

	t.Run("contract errors refuse missing locked settings, missing locked client, and invalid locked policy", func(t *testing.T) {
		t.Parallel()
		l := LockedEntry{acquired: true, userID: 42, secret: secret, row: row}
		baseReq := SkipReuseRequest{
			UserID:          42,
			Policy:          policy,
			ClientAllowed:   true,
			ReuseAllowed:    true,
			Purpose:         SkipPurposeOptionalTOTPSignIn,
			Ceremony:        CeremonyActive,
			Session:         testLiveMarkedSession(user, mgmtID, now),
			PresentedSecret: secret,
			Now:             now,
		}

		noSettings := testLocksWithSettings(user)
		noSettings.Settings = nil
		_, err := ConfirmSkipReuseTx(tx, noSettings, l, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		noClient := testLocksWithSettings(user)
		noClient.Client = nil
		_, err = ConfirmSkipReuseTx(tx, noClient, l, baseReq)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		badLockedPolicy := testLocksWithSettings(user)
		badLockedPolicy.Settings.RememberBrowserLifetimeDays = 91
		_, err = ConfirmSkipReuseTx(tx, badLockedPolicy, l, baseReq)
		require.ErrorIs(t, err, ErrInvalidPolicy)
	})

	t.Run("refuses unmarked, foreign, stale, expired, dangling, mismatched, or disallowed reuse", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			mod  func(u *record.User, locks *AcquiredLocks, l *LockedEntry, r *SkipReuseRequest)
		}{
			{"policy disabled", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.Policy.Enabled = false }},
			{"locked settings policy disabled while request enabled", func(_ *record.User, locks *AcquiredLocks, _ *LockedEntry, _ *SkipReuseRequest) {
				locks.Settings.RememberBrowserEnabled = false
			}},
			{"client disallowed", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.ClientAllowed = false }},
			{"locked client disallows while request allows", func(_ *record.User, locks *AcquiredLocks, _ *LockedEntry, _ *SkipReuseRequest) {
				locks.Client.AllowRememberedBrowser = false
			}},
			{"locked settings shortened lifetime cap expired while request longer", func(_ *record.User, locks *AcquiredLocks, _ *LockedEntry, _ *SkipReuseRequest) {
				locks.Settings.RememberBrowserLifetimeDays = 1
			}},
			{"reuse disallowed", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.ReuseAllowed = false }},
			{"mandatory TOTP purpose", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.Purpose = SkipPurposeMandatoryTOTP
			}},
			{"abandoned ceremony", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.Ceremony = CeremonyAbandoned
			}},
			{"OTP setup required", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.OTPSetupRequired = true }},
			{"missing cookie", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.PresentedSecret = Secret{}
			}},
			{"wrong cookie", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.PresentedSecret = otherSecret
			}},
			{"nil session", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.Session = nil }},
			{"stale session flag", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.SessionStale = true }},
			{"foreign session", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) { r.Session.UserID = 99 }},
			{"unmarked earlier session", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.Session.RememberedBrowserManagementID = sql.NullString{}
			}},
			{"session auth generation mismatch", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.Session.AuthStateGeneration = 2
			}},
			{"session otp generation mismatch", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.Session.OTPConfigGeneration = 1
			}},
			{"idle expired session", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.Session.LastAccessed = now.Add(-2 * time.Hour)
			}},
			{"max_age exceeded", func(_ *record.User, _ *AcquiredLocks, _ *LockedEntry, r *SkipReuseRequest) {
				r.RequestedMaxAge = testInt64Ptr(60)
			}},
			{"dangling association (entry forgotten)", func(_ *record.User, _ *AcquiredLocks, l *LockedEntry, _ *SkipReuseRequest) { l.row = nil }},
			{"mismatched association (different entry)", func(_ *record.User, _ *AcquiredLocks, l *LockedEntry, _ *SkipReuseRequest) {
				cp := *l.row
				cp.ManagementID = testCanonicalManagementID('e')
				l.row = &cp
			}},
			{"foreign entry owner", func(_ *record.User, _ *AcquiredLocks, l *LockedEntry, _ *SkipReuseRequest) {
				cp := *l.row
				cp.UserID = 99
				l.row = &cp
			}},
			{"entry expired at exact deadline", func(u *record.User, _ *AcquiredLocks, l *LockedEntry, r *SkipReuseRequest) {
				r.Now = l.row.ExpiresAt
				r.Session = testLiveMarkedSession(u, mgmtID, r.Now)
			}},
			{"disabled user", func(u *record.User, _ *AcquiredLocks, _ *LockedEntry, _ *SkipReuseRequest) { u.Enabled = false }},
			{"locked out authenticator", func(u *record.User, _ *AcquiredLocks, _ *LockedEntry, _ *SkipReuseRequest) {
				u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
			}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				u := testSkipUser(42, 3, 2)
				caseLocks := testLocksWithSettings(u)
				l := LockedEntry{acquired: true, userID: 42, secret: secret, row: row}
				r := SkipReuseRequest{
					UserID:          42,
					Policy:          policy,
					ClientAllowed:   true,
					ReuseAllowed:    true,
					Purpose:         SkipPurposeOptionalTOTPSignIn,
					Ceremony:        CeremonyActive,
					Session:         testLiveMarkedSession(u, mgmtID, now),
					PresentedSecret: secret,
					Now:             now,
				}
				tc.mod(u, &caseLocks, &l, &r)

				res, err := ConfirmSkipReuseTx(tx, caseLocks, l, r)
				require.NoError(t, err)
				assert.False(t, res.Confirmed)
				assert.Nil(t, res.Entry)
			})
		}
	})

	t.Run("confirms valid live owned marked session reuse", func(t *testing.T) {
		t.Parallel()
		l := LockedEntry{acquired: true, userID: 42, secret: secret, row: row}
		res, err := ConfirmSkipReuseTx(tx, testLocksWithSettings(user), l, SkipReuseRequest{
			UserID:          42,
			Policy:          policy,
			ClientAllowed:   true,
			ReuseAllowed:    true,
			Purpose:         SkipPurposeOptionalTOTPSignIn,
			Ceremony:        CeremonyActive,
			Session:         testLiveMarkedSession(user, mgmtID, now),
			PresentedSecret: secret,
			Now:             now,
		})
		require.NoError(t, err)
		require.True(t, res.Confirmed)
		require.NotNil(t, res.Entry)
		assert.Equal(t, mgmtID, res.Entry.ManagementID)
	})

	t.Run("confirms 1 microsecond before deadline and declines at exact deadline", func(t *testing.T) {
		t.Parallel()
		l := LockedEntry{acquired: true, userID: 42, secret: secret, row: row}
		for _, tc := range []struct {
			name string
			at   time.Time
			want bool
		}{
			{"1us before deadline", row.ExpiresAt.Add(-time.Microsecond), true},
			{"exact deadline", row.ExpiresAt, false},
		} {
			res, err := ConfirmSkipReuseTx(tx, testLocksWithSettings(user), l, SkipReuseRequest{
				UserID: 42, Policy: policy, ClientAllowed: true, ReuseAllowed: true,
				Purpose: SkipPurposeOptionalTOTPSignIn, Ceremony: CeremonyActive,
				Session: testLiveMarkedSession(user, mgmtID, tc.at), PresentedSecret: secret, Now: tc.at,
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, res.Confirmed, tc.name)
		}
	})
}

func TestPublishSkipLastUse_SaveBookkeepingAndRetryIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 8, 10, 12, 30, 0, 500_000_000, time.UTC)
	mgmtID := testCanonicalManagementID('9')
	confirmed := NewSkipResult{
		Confirmed: true,
		Entry:     &ActiveEntry{ManagementID: mgmtID},
		LastUse: PendingLastUse{
			valid:        true,
			userID:       42,
			managementID: mgmtID,
			usedAt:       now,
		},
	}

	t.Run("abandoned attempt, unconfirmed skip, failed browser save, and discarded result never touch db", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)

		out, err := PublishSkipLastUse(ctx, db, NewSkipResult{}, true, nil)
		require.NoError(t, err)
		assert.False(t, out.Updated)

		out, err = PublishSkipLastUse(ctx, db, confirmed, false, nil)
		require.NoError(t, err)
		assert.False(t, out.Updated)

		out, err = PublishSkipLastUse(ctx, db, confirmed, true, errors.New("browser save failed"))
		require.NoError(t, err)
		assert.False(t, out.Updated)

		discarded := confirmed
		discarded.Discard()
		out, err = PublishSkipLastUse(ctx, db, discarded, true, nil)
		require.NoError(t, err)
		assert.False(t, out.Updated)
	})

	t.Run("records last use after successful browser save and reports bookkeeping failure", func(t *testing.T) {
		t.Parallel()
		dbOK := datamocks.NewDatabase(t)
		txOK := &sql.Tx{}
		datamocks.ExpectRunInTransaction(dbOK, txOK)
		dbOK.EXPECT().RecordRememberedBrowserLastUsedAt(ctx, txOK, int64(42), mgmtID, now).
			Return(true, nil).Once()

		out, err := PublishSkipLastUse(ctx, dbOK, confirmed, true, nil)
		require.NoError(t, err)
		assert.True(t, out.Updated)

		bookErr := errors.New("bookkeeping write failed")
		dbFail := datamocks.NewDatabase(t)
		txFail := &sql.Tx{}
		datamocks.ExpectRunInTransaction(dbFail, txFail)
		dbFail.EXPECT().RecordRememberedBrowserLastUsedAt(ctx, txFail, int64(42), mgmtID, now).
			Return(false, bookErr).Once()

		out, err = PublishSkipLastUse(ctx, dbFail, confirmed, true, nil)
		require.ErrorIs(t, err, bookErr)
		assert.False(t, out.Updated)
	})

	t.Run("retry isolation returns only the committing attempts result and nothing on uncertain commit", func(t *testing.T) {
		t.Parallel()
		dbRetry := datamocks.NewDatabase(t)
		txRetry := &sql.Tx{}
		datamocks.ExpectRunInTransactionRerun(dbRetry, txRetry)
		dbRetry.EXPECT().RecordRememberedBrowserLastUsedAt(ctx, txRetry, int64(42), mgmtID, now).
			Return(true, nil).Once()
		dbRetry.EXPECT().RecordRememberedBrowserLastUsedAt(ctx, txRetry, int64(42), mgmtID, now).
			Return(false, nil).Once()

		out, err := PublishSkipLastUse(ctx, dbRetry, confirmed, true, nil)
		require.NoError(t, err)
		assert.False(t, out.Updated, "committed second attempt must replace first attempt state")

		dbUncertain := datamocks.NewDatabase(t)
		txU := &sql.Tx{}
		datamocks.ExpectRunInTransactionThenFail(dbUncertain, txU, data.ErrCommitOutcomeUnknown)
		dbUncertain.EXPECT().RecordRememberedBrowserLastUsedAt(ctx, txU, int64(42), mgmtID, now).
			Return(true, nil).Once()

		out, err = PublishSkipLastUse(ctx, dbUncertain, confirmed, true, nil)
		require.ErrorIs(t, err, data.ErrCommitOutcomeUnknown)
		assert.False(t, out.Updated)
	})
}
