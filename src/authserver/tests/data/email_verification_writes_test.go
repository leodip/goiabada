package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// The three conditional writes behind the self-service email change, the verification send and
// the verification check (#404). Each replaced a read of the user row, a decision in Go, and a
// write that did not repeat the decision, so concurrent requests from one read all acted on it:
// every send passed the cooldown and mailed a code, and every email change notified the previous
// address. The sequential cases pin each predicate one condition at a time; the concurrent ones
// are what a read-then-unconditional-write cannot pass.

// seedEmailState puts a fresh user in the verification state a case starts from, and returns the
// row as stored.
func seedEmailState(t *testing.T, verified bool, code []byte, issuedAt sql.NullTime) *record.User {
	t.Helper()
	user := createTestUser(t)
	user.EmailVerified = verified
	user.EmailVerificationCodeEncrypted = code
	user.EmailVerificationCodeIssuedAt = issuedAt
	if err := database.UpdateUser(context.Background(), nil, user); err != nil {
		t.Fatalf("Failed to seed the user's verification state: %v", err)
	}
	stored, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatalf("Failed to reload the seeded user: %v", err)
	}
	return stored
}

func issuedAgo(d time.Duration) sql.NullTime {
	return sql.NullTime{Time: time.Now().UTC().Add(-d).Truncate(time.Microsecond), Valid: true}
}

// raceOnce starts callers goroutines on one barrier, so they reach the row together, and returns
// how many reported a win. A caller that errored is reported through t and counts as no win: a
// lock-wait timeout is a 500 in production, and the request does nothing.
//
// Overlap can be made likely but not forced, as TestTryConsumeForgotPasswordCode_ConcurrentCallers
// ProduceOneWinner says of itself, so a green run detects a broken predicate probabilistically.
func raceOnce(t *testing.T, callers int, call func(i int) (bool, error)) int {
	t.Helper()
	start := make(chan struct{})
	wins := make([]bool, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			wins[i], errs[i] = call(i)
		}(i)
	}
	close(start)
	wg.Wait()

	won := 0
	for i := range wins {
		if errs[i] != nil {
			t.Logf("caller %d errored, counted as no win: %v", i, errs[i])
			continue
		}
		if wins[i] {
			won++
		}
	}
	return won
}

func skipOnSQLite(t *testing.T) {
	t.Helper()
	if dbType() == data.SQLite {
		t.Skip("sqlite is limited to one connection (SetMaxOpenConns(1)), so callers queue " +
			"rather than contend; the test would pass without ever creating overlap")
	}
}

const (
	raceCallers = 8
	raceRounds  = 5
)

// TestTryStoreEmailVerificationCode pins the send's claim: it stores the code and its issued-at
// only on an unverified account still holding the address, with no code issued inside the
// cooldown, and writes nothing else.
func TestTryStoreEmailVerificationCode(t *testing.T) {
	const cooldown = 5 * time.Minute

	for _, tc := range []struct {
		name      string
		verified  bool
		issuedAt  sql.NullTime
		moveEmail bool
		want      bool
	}{
		{"no code ever issued", false, sql.NullTime{}, false, true},
		{"the last code issued before the cooldown", false, issuedAgo(cooldown + time.Minute), false, true},
		{"the last code issued inside the cooldown", false, issuedAgo(time.Minute), false, false},
		{"the address already verified", true, sql.NullTime{}, false, false},
		{"the address moved since it was read", false, sql.NullTime{}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := seedEmailState(t, tc.verified, nil, tc.issuedAt)
			email := user.Email
			if tc.moveEmail {
				email = "elsewhere_" + fake.Email()
			}

			now := time.Now().UTC().Truncate(time.Microsecond)
			code := []byte("fresh-ciphertext-" + fake.LetterN(16))
			stored, err := database.TryStoreEmailVerificationCode(context.Background(), nil, user.ID, email, code,
				now, now.Add(-cooldown))
			if err != nil {
				t.Fatalf("TryStoreEmailVerificationCode failed: %v", err)
			}
			if stored != tc.want {
				t.Fatalf("stored = %v, want %v", stored, tc.want)
			}

			after, err := database.GetUserByID(context.Background(), nil, user.ID)
			if err != nil {
				t.Fatalf("Failed to reload user: %v", err)
			}
			expected := *user
			if tc.want {
				expected.EmailVerificationCodeEncrypted = code
				expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
			}
			// Every other column is as it was, and a refused claim moved nothing.
			compareUsers(t, &expected, after)
		})
	}

	t.Run("lapsed pending change is cleared in the same write and live pending change is left alone", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Microsecond)
		seedPending := func(t *testing.T, issuedAt sql.NullTime) *record.User {
			t.Helper()
			u := seedEmailState(t, false, nil, sql.NullTime{})
			stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, false,
				u.PasswordHash, sql.NullString{}, nil, "pending_"+fake.Email(), []byte("pending-cipher"), now)
			if err != nil || !stored {
				t.Fatalf("seed pending: stored=%v err=%v", stored, err)
			}
			// Set the exact issued-at (or NULL) via UpdateUser (pending_email is tagged dont-update,
			// so it stays in place).
			reloaded, err := database.GetUserByID(ctx, nil, u.ID)
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			reloaded.EmailVerificationCodeIssuedAt = issuedAt
			if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
				t.Fatalf("UpdateUser issuedAt: %v", err)
			}
			final, err := database.GetUserByID(ctx, nil, u.ID)
			if err != nil {
				t.Fatalf("reload after issuedAt: %v", err)
			}
			return final
		}

		for _, tc := range []struct {
			name     string
			issuedAt sql.NullTime
			want     bool
		}{
			{"lapsed pending change older than 24h", sql.NullTime{Time: now.Add(-record.PendingEmailChangeLifetime - time.Second), Valid: true}, true},
			{"pending change with no issued-at date", sql.NullTime{}, true},
			{"pending change at exact 24h boundary is still live", sql.NullTime{Time: now.Add(-record.PendingEmailChangeLifetime), Valid: true}, false},
			{"active pending change past 5-minute cooldown", sql.NullTime{Time: now.Add(-10 * time.Minute), Valid: true}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				u := seedPending(t, tc.issuedAt)
				code := []byte("fresh-current-cipher-" + fake.LetterN(12))
				stored, err := database.TryStoreEmailVerificationCode(ctx, nil, u.ID, u.Email, code,
					now, now.Add(-cooldown))
				if err != nil {
					t.Fatalf("TryStoreEmailVerificationCode failed: %v", err)
				}
				if stored != tc.want {
					t.Fatalf("stored = %v, want %v", stored, tc.want)
				}
				after, err := database.GetUserByID(ctx, nil, u.ID)
				if err != nil {
					t.Fatalf("reload after: %v", err)
				}
				expected := *u
				if tc.want {
					expected.PendingEmail = sql.NullString{}
					expected.EmailVerificationCodeEncrypted = code
					expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
				}
				compareUsers(t, &expected, after)
			})
		}
	})

	t.Run("redundant pending_email equal to current email is retired past cooldown and respects cooldown", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Microsecond)
		seedEqualPending := func(t *testing.T, issuedAt sql.NullTime) *record.User {
			t.Helper()
			u := seedEmailState(t, true, nil, sql.NullTime{})
			moved := "rolling_" + fake.Email()
			stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
				u.PasswordHash, sql.NullString{}, nil, moved, []byte("sealed-cipher"), now)
			if err != nil || !stored {
				t.Fatalf("seed pending: stored=%v err=%v", stored, err)
			}
			// Simulate an older pod moving email to pending_email and clearing the code while
			// leaving pending_email and email_verification_code_issued_at in place.
			reloaded, err := database.GetUserByID(ctx, nil, u.ID)
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			reloaded.Email = moved
			reloaded.EmailVerified = false
			reloaded.EmailVerificationCodeEncrypted = nil
			reloaded.EmailVerificationCodeIssuedAt = issuedAt
			if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			final, err := database.GetUserByID(ctx, nil, u.ID)
			if err != nil {
				t.Fatalf("reload after UpdateUser: %v", err)
			}
			return final
		}

		inside := seedEqualPending(t, sql.NullTime{Time: now.Add(-time.Minute), Valid: true})
		storedInside, err := database.TryStoreEmailVerificationCode(ctx, nil, inside.ID, inside.Email,
			[]byte("inside-cooldown"), now, now.Add(-cooldown))
		if err != nil {
			t.Fatalf("TryStoreEmailVerificationCode inside cooldown: %v", err)
		}
		if storedInside {
			t.Error("TryStoreEmailVerificationCode bypassed the resend cooldown when pending_email == email")
		}

		past := seedEqualPending(t, sql.NullTime{Time: now.Add(-cooldown - time.Minute), Valid: true})
		freshCode := []byte("fresh-current-cipher-" + fake.LetterN(12))
		storedPast, err := database.TryStoreEmailVerificationCode(ctx, nil, past.ID, past.Email,
			freshCode, now, now.Add(-cooldown))
		if err != nil || !storedPast {
			t.Fatalf("TryStoreEmailVerificationCode past cooldown: stored=%v err=%v, want true", storedPast, err)
		}
		after, err := database.GetUserByID(ctx, nil, past.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		expected := *past
		expected.PendingEmail = sql.NullString{}
		expected.EmailVerificationCodeEncrypted = freshCode
		expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
		compareUsers(t, &expected, after)
	})

	t.Run("refuses user id 0 and an empty code", func(t *testing.T) {
		now := time.Now().UTC()
		if _, err := database.TryStoreEmailVerificationCode(context.Background(), nil, 0, "a@example.com",
			[]byte("x"), now, now); err == nil {
			t.Error("expected an error storing a code for user id 0")
		}
		if _, err := database.TryStoreEmailVerificationCode(context.Background(), nil, 1, "a@example.com",
			nil, now, now); err == nil {
			t.Error("expected an error storing an empty code")
		}
	})
}

// TestTryStoreEmailVerificationCode_ConcurrentSendsProduceOneWinner is the cooldown's bound under
// concurrency: of concurrent sends on one account, exactly one stores a code, so exactly one
// mails one. The send it replaced let all of them through, at whatever address the account held.
func TestTryStoreEmailVerificationCode_ConcurrentSendsProduceOneWinner(t *testing.T) {
	skipOnSQLite(t)

	for round := 0; round < raceRounds; round++ {
		user := seedEmailState(t, false, nil, sql.NullTime{})

		won := raceOnce(t, raceCallers, func(i int) (bool, error) {
			now := time.Now().UTC()
			return database.TryStoreEmailVerificationCode(context.Background(), nil, user.ID, user.Email,
				[]byte(fmt.Sprintf("ciphertext-%d-%d", round, i)), now, now.Add(-5*time.Minute))
		})
		if won != 1 {
			t.Fatalf("round %d: %d of %d concurrent sends stored a code, want exactly 1", round, won, raceCallers)
		}
	}
}

// TestTryVerifyUserEmail pins the verification's write: it verifies only an unverified account
// still holding the address with the compared ciphertext still pending, clears the code, keeps
// the issued-at for the resend cooldown, and writes nothing else.
func TestTryVerifyUserEmail(t *testing.T) {
	pending := []byte("the-pending-ciphertext")

	t.Run("the code compared is still pending", func(t *testing.T) {
		user := seedEmailState(t, false, pending, issuedAgo(time.Minute))

		verified, updatedAt, err := database.TryVerifyUserEmail(context.Background(), nil, user.ID, user.Email, pending)
		if err != nil || !verified {
			t.Fatalf("TryVerifyUserEmail: verified=%v err=%v, want true and no error", verified, err)
		}

		after, err := database.GetUserByID(context.Background(), nil, user.ID)
		if err != nil {
			t.Fatalf("Failed to reload user: %v", err)
		}
		if !after.UpdatedAt.Valid || !after.UpdatedAt.Time.Equal(updatedAt) {
			t.Errorf("TryVerifyUserEmail returned updatedAt=%v, row holds %v", updatedAt, after.UpdatedAt)
		}
		expected := *user
		expected.EmailVerified = true
		expected.EmailVerificationCodeEncrypted = nil
		// The issued-at stays: compareUsers holds it to the seeded value.
		compareUsers(t, &expected, after)
	})

	t.Run("retires redundant pending_email equal to current email on verification", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Microsecond)
		u := seedEmailState(t, true, nil, sql.NullTime{})
		moved := "verify_rolling_" + fake.Email()
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, moved, []byte("sealed-cipher"), now)
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}
		reloaded, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		reloaded.Email = moved
		reloaded.EmailVerified = false
		reloaded.EmailVerificationCodeEncrypted = pending
		if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		before, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload before: %v", err)
		}

		verified, updatedAt, err := database.TryVerifyUserEmail(ctx, nil, before.ID, before.Email, pending)
		if err != nil || !verified {
			t.Fatalf("TryVerifyUserEmail: verified=%v err=%v, want true", verified, err)
		}
		after, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("reload after: %v", err)
		}
		if !after.UpdatedAt.Valid || !after.UpdatedAt.Time.Equal(updatedAt) {
			t.Errorf("TryVerifyUserEmail returned updatedAt=%v, row holds %v", updatedAt, after.UpdatedAt)
		}
		expected := *before
		expected.EmailVerified = true
		expected.PendingEmail = sql.NullString{}
		expected.EmailVerificationCodeEncrypted = nil
		compareUsers(t, &expected, after)
	})

	for _, tc := range []struct {
		name      string
		verified  bool
		stored    []byte
		compared  []byte
		moveEmail bool
	}{
		{"a new send replaced the code", false, []byte("a-newer-ciphertext"), pending, false},
		{"an email change cleared the code", false, nil, pending, false},
		{"the address moved since it was read", false, pending, pending, true},
		{"the address is already verified", true, pending, pending, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := seedEmailState(t, tc.verified, tc.stored, issuedAgo(time.Minute))
			email := user.Email
			if tc.moveEmail {
				email = "elsewhere_" + fake.Email()
			}

			verified, _, err := database.TryVerifyUserEmail(context.Background(), nil, user.ID, email, tc.compared)
			if err != nil {
				t.Fatalf("TryVerifyUserEmail failed: %v", err)
			}
			if verified {
				t.Error("TryVerifyUserEmail verified a row whose pending code is not the one compared")
			}

			after, err := database.GetUserByID(context.Background(), nil, user.ID)
			if err != nil {
				t.Fatalf("Failed to reload user: %v", err)
			}
			compareUsers(t, user, after)
		})
	}

	t.Run("refuses user id 0 and an empty code", func(t *testing.T) {
		if _, _, err := database.TryVerifyUserEmail(context.Background(), nil, 0, "a@example.com", []byte("x")); err == nil {
			t.Error("expected an error verifying user id 0")
		}
		if _, _, err := database.TryVerifyUserEmail(context.Background(), nil, 1, "a@example.com", nil); err == nil {
			t.Error("expected an error verifying against an empty code")
		}
	})
}

// TestTryVerifyUserEmail_AConcurrentDisableSurvives is the hazard the narrow write exists for: the
// verification read the user while it was enabled, an administrator disabled it, and the
// full-row UpdateUser of that read re-enabled it. The conditional write writes neither column.
func TestTryVerifyUserEmail_AConcurrentDisableSurvives(t *testing.T) {
	pending := []byte("the-pending-ciphertext")
	user := seedEmailState(t, false, pending, issuedAgo(time.Minute))
	if !user.Enabled {
		enabled, err := database.TrySetUserEnabled(context.Background(), nil, user.ID, false, true)
		if err != nil || !enabled {
			t.Fatalf("the fixture must start enabled: enabled=%v err=%v", enabled, err)
		}
	}

	disabled, err := database.TrySetUserEnabled(context.Background(), nil, user.ID, true, false)
	if err != nil || !disabled {
		t.Fatalf("the concurrent disable must take effect: disabled=%v err=%v", disabled, err)
	}

	verified, _, err := database.TryVerifyUserEmail(context.Background(), nil, user.ID, user.Email, pending)
	if err != nil || !verified {
		t.Fatalf("TryVerifyUserEmail: verified=%v err=%v, want true and no error", verified, err)
	}

	after, err := database.GetUserByID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatalf("Failed to reload user: %v", err)
	}
	if after.Enabled {
		t.Error("the verification re-enabled an account an administrator disabled under it")
	}
	if !after.EmailVerified {
		t.Error("the address must be verified")
	}
}

// TestTryVerifyUserEmail_ConcurrentSubmissionsProduceOneWinner: of concurrent submissions of one
// code, exactly one verifies the address and spends the code.
func TestTryVerifyUserEmail_ConcurrentSubmissionsProduceOneWinner(t *testing.T) {
	skipOnSQLite(t)

	pending := []byte("the-pending-ciphertext")
	for round := 0; round < raceRounds; round++ {
		user := seedEmailState(t, false, pending, issuedAgo(time.Minute))

		won := raceOnce(t, raceCallers, func(int) (bool, error) {
			ok, _, err := database.TryVerifyUserEmail(context.Background(), nil, user.ID, user.Email, pending)
			return ok, err
		})
		if won != 1 {
			t.Fatalf("round %d: %d of %d concurrent submissions of one code verified, want exactly 1",
				round, won, raceCallers)
		}
	}
}

// TestTryStorePendingEmailChange pins the pending email change's narrow conditional write: it
// writes pending_email, email_verification_code_encrypted, email_verification_code_issued_at and
// updated_at, leaves email, email_verified, enabled, password_hash and any outstanding reset code
// untouched, works regardless of the resend cooldown, allows duplicate pending addresses across
// users, and refuses when any part of the predicate moved underneath (#947 decisions 3, 6, 7).
func TestTryStorePendingEmailChange(t *testing.T) {
	t.Run("stores pending address and code while preserving current address, verified flag and reset code", func(t *testing.T) {
		ctx := context.Background()
		user := seedEmailState(t, true, []byte("prior-code"), issuedAgo(10*time.Second))
		if !user.Enabled {
			if _, err := database.TrySetUserEnabled(ctx, nil, user.ID, false, true); err != nil {
				t.Fatalf("enable user: %v", err)
			}
		}
		// Seed a reset code too: asking for an email change must leave it working.
		resetEncrypted := []byte("reset-cipher")
		resetHash := "reset-hash-" + fake.LetterN(16)
		resetStored, err := database.TryStoreForgotPasswordCode(ctx, nil, user.ID, user.Email,
			resetEncrypted, resetHash, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !resetStored {
			t.Fatalf("TryStoreForgotPasswordCode: stored=%v err=%v", resetStored, err)
		}
		before, err := database.GetUserByID(ctx, nil, user.ID)
		if err != nil {
			t.Fatalf("GetUserByID: %v", err)
		}

		pendingEmail := "pending_" + fake.Email()
		newCode := []byte("sealed-pending-code-" + fake.LetterN(16))
		now := time.Now().UTC().Truncate(time.Microsecond)
		stored, updatedAt, err := database.TryStorePendingEmailChange(ctx, nil, before.ID,
			before.Email, before.EmailVerified, before.PasswordHash, before.PendingEmail, before.EmailVerificationCodeEncrypted,
			pendingEmail, newCode, now)
		if err != nil || !stored {
			t.Fatalf("TryStorePendingEmailChange: stored=%v err=%v, want true and no error", stored, err)
		}

		after, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("GetUserByID after store: %v", err)
		}
		if !after.UpdatedAt.Valid || !after.UpdatedAt.Time.Equal(updatedAt) {
			t.Errorf("TryStorePendingEmailChange returned updatedAt=%v, row holds %v", updatedAt, after.UpdatedAt)
		}
		expected := *before
		expected.PendingEmail = sql.NullString{String: pendingEmail, Valid: true}
		expected.EmailVerificationCodeEncrypted = newCode
		expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
		compareUsers(t, &expected, after)

		// Replacing an already-pending change succeeds immediately even inside the cooldown.
		secondPending := "second_" + fake.Email()
		secondCode := []byte("sealed-second-code-" + fake.LetterN(16))
		secondNow := now.Add(time.Second)
		stored2, updatedAt2, err := database.TryStorePendingEmailChange(ctx, nil, after.ID,
			after.Email, after.EmailVerified, after.PasswordHash, after.PendingEmail, after.EmailVerificationCodeEncrypted,
			secondPending, secondCode, secondNow)
		if err != nil || !stored2 {
			t.Fatalf("replacing pending email: stored=%v err=%v, want true and no error", stored2, err)
		}
		after2, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("GetUserByID after second store: %v", err)
		}
		if !after2.UpdatedAt.Valid || !after2.UpdatedAt.Time.Equal(updatedAt2) {
			t.Errorf("replacing TryStorePendingEmailChange returned updatedAt=%v, row holds %v", updatedAt2, after2.UpdatedAt)
		}
		expected2 := *after
		expected2.PendingEmail = sql.NullString{String: secondPending, Valid: true}
		expected2.EmailVerificationCodeEncrypted = secondCode
		expected2.EmailVerificationCodeIssuedAt = sql.NullTime{Time: secondNow, Valid: true}
		compareUsers(t, &expected2, after2)
	})

	t.Run("allows storing another user's current email or the same pending email on two accounts", func(t *testing.T) {
		ctx := context.Background()
		holder := seedEmailState(t, true, nil, sql.NullTime{})
		first := seedEmailState(t, true, nil, sql.NullTime{})
		second := seedEmailState(t, true, nil, sql.NullTime{})
		now := time.Now().UTC().Truncate(time.Microsecond)

		for _, u := range []*record.User{first, second} {
			stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID,
				u.Email, u.EmailVerified, u.PasswordHash, u.PendingEmail, u.EmailVerificationCodeEncrypted,
				holder.Email, []byte("code-"+fake.LetterN(12)), now)
			if err != nil || !stored {
				t.Fatalf("TryStorePendingEmailChange for user %d: stored=%v err=%v", u.ID, stored, err)
			}
		}
	})

	t.Run("refuses a pre-reset snapshot on a verified account with an empty verification slot", func(t *testing.T) {
		ctx := context.Background()
		u := seedEmailState(t, true, nil, sql.NullTime{})
		if !u.Enabled {
			if _, err := database.TrySetUserEnabled(ctx, nil, u.ID, false, true); err != nil {
				t.Fatalf("enable: %v", err)
			}
		}
		resetHash := "pre-reset-hash-" + fake.LetterN(16)
		resetStored, err := database.TryStoreForgotPasswordCode(ctx, nil, u.ID, u.Email,
			[]byte("reset-cipher"), resetHash, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !resetStored {
			t.Fatalf("TryStoreForgotPasswordCode: stored=%v err=%v", resetStored, err)
		}
		// Snapshot taken before the password reset completes.
		snapshot, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload snapshot: %v", err)
		}
		// Password reset completes: changes password_hash and leaves email verified with an empty
		// verification slot (matching snapshot's email, verified flag, pending_email and code).
		consumed, err := database.TryConsumeForgotPasswordCode(ctx, nil, u.ID, resetHash, "post-reset-password-hash")
		if err != nil || !consumed {
			t.Fatalf("TryConsumeForgotPasswordCode: consumed=%v err=%v", consumed, err)
		}
		afterReset, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload after reset: %v", err)
		}

		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, snapshot.ID,
			snapshot.Email, snapshot.EmailVerified, snapshot.PasswordHash,
			snapshot.PendingEmail, snapshot.EmailVerificationCodeEncrypted,
			"stale_after_reset_"+fake.Email(), []byte("stale-cipher"), time.Now().UTC().Truncate(time.Microsecond))
		if err != nil {
			t.Fatalf("TryStorePendingEmailChange failed: %v", err)
		}
		if stored {
			t.Error("TryStorePendingEmailChange accepted a pre-reset snapshot after password recovery completed")
		}
		final, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload final: %v", err)
		}
		compareUsers(t, afterReset, final)
	})

	t.Run("refuses when any condition in the predicate moved underneath", func(t *testing.T) {
		ctx := context.Background()
		priorCode := []byte("existing-cipher")
		seedWithPending := func(t *testing.T) *record.User {
			t.Helper()
			u := seedEmailState(t, true, nil, sql.NullTime{})
			stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
				u.PasswordHash, sql.NullString{}, nil, "existing_pending_"+fake.Email(), priorCode, time.Now().UTC().Truncate(time.Microsecond))
			if err != nil || !stored {
				t.Fatalf("seed pending: stored=%v err=%v", stored, err)
			}
			reloaded, err := database.GetUserByID(ctx, nil, u.ID)
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			return reloaded
		}

		for _, tc := range []struct {
			name   string
			seed   func(t *testing.T) *record.User
			mutate func(u *record.User) (string, bool, string, sql.NullString, []byte)
		}{
			{
				name: "email moved",
				seed: func(t *testing.T) *record.User { return seedEmailState(t, true, nil, sql.NullTime{}) },
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return "elsewhere_" + fake.Email(), u.EmailVerified, u.PasswordHash, u.PendingEmail, u.EmailVerificationCodeEncrypted
				},
			},
			{
				name: "verified flag moved",
				seed: func(t *testing.T) *record.User { return seedEmailState(t, true, nil, sql.NullTime{}) },
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, false, u.PasswordHash, u.PendingEmail, u.EmailVerificationCodeEncrypted
				},
			},
			{
				name: "password hash changed",
				seed: func(t *testing.T) *record.User { return seedEmailState(t, true, nil, sql.NullTime{}) },
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, "stale-password-hash", u.PendingEmail, u.EmailVerificationCodeEncrypted
				},
			},
			{
				name: "expected nil pending but row has one",
				seed: seedWithPending,
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, u.PasswordHash, sql.NullString{}, u.EmailVerificationCodeEncrypted
				},
			},
			{
				name: "expected set pending but row has none",
				seed: func(t *testing.T) *record.User { return seedEmailState(t, true, nil, sql.NullTime{}) },
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, u.PasswordHash, sql.NullString{String: "stale@example.com", Valid: true}, nil
				},
			},
			{
				name: "pending email changed",
				seed: seedWithPending,
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, u.PasswordHash, sql.NullString{String: "other_" + fake.Email(), Valid: true}, u.EmailVerificationCodeEncrypted
				},
			},
			{
				name: "expected nil code but row has one",
				seed: seedWithPending,
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, u.PasswordHash, u.PendingEmail, nil
				},
			},
			{
				name: "expected set code but row has none",
				seed: func(t *testing.T) *record.User { return seedEmailState(t, true, nil, sql.NullTime{}) },
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, u.PasswordHash, u.PendingEmail, []byte("stale-cipher")
				},
			},
			{
				name: "code ciphertext changed",
				seed: seedWithPending,
				mutate: func(u *record.User) (string, bool, string, sql.NullString, []byte) {
					return u.Email, u.EmailVerified, u.PasswordHash, u.PendingEmail, []byte("different-cipher")
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				u := tc.seed(t)
				fromEmail, fromVerified, fromPasswordHash, fromPending, fromCode := tc.mutate(u)

				stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID,
					fromEmail, fromVerified, fromPasswordHash, fromPending, fromCode,
					"next_"+fake.Email(), []byte("next-cipher"), time.Now().UTC().Truncate(time.Microsecond))
				if err != nil {
					t.Fatalf("TryStorePendingEmailChange failed: %v", err)
				}
				if stored {
					t.Error("TryStorePendingEmailChange wrote to a row that no longer matched what the caller read")
				}
				after, err := database.GetUserByID(ctx, nil, u.ID)
				if err != nil {
					t.Fatalf("reload: %v", err)
				}
				compareUsers(t, u, after)
			})
		}
	})

	t.Run("refuses invalid inputs", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC()
		if _, _, err := database.TryStorePendingEmailChange(ctx, nil, 0, "a@example.com", true,
			"hash", sql.NullString{}, nil, "b@example.com", []byte("x"), now); err == nil {
			t.Error("expected error for user id 0")
		}
		if _, _, err := database.TryStorePendingEmailChange(ctx, nil, 1, "a@example.com", true,
			"", sql.NullString{}, nil, "b@example.com", []byte("x"), now); err == nil {
			t.Error("expected error for empty password hash")
		}
		if _, _, err := database.TryStorePendingEmailChange(ctx, nil, 1, "a@example.com", true,
			"hash", sql.NullString{}, nil, "", []byte("x"), now); err == nil {
			t.Error("expected error for empty pending email")
		}
		if _, _, err := database.TryStorePendingEmailChange(ctx, nil, 1, "a@example.com", true,
			"hash", sql.NullString{}, nil, "a@example.com", []byte("x"), now); err == nil {
			t.Error("expected error for pending email equal to current email")
		}
		if _, _, err := database.TryStorePendingEmailChange(ctx, nil, 1, "a@example.com", true,
			"hash", sql.NullString{}, nil, "b@example.com", nil, now); err == nil {
			t.Error("expected error for empty code ciphertext")
		}
	})
}

// TestTryStorePendingEmailChange_ConcurrentChangesFromOneReadProduceOneWinner: of concurrent
// requests from one read of a user row, exactly one stores its pending change and code.
func TestTryStorePendingEmailChange_ConcurrentChangesFromOneReadProduceOneWinner(t *testing.T) {
	skipOnSQLite(t)

	for round := 0; round < raceRounds; round++ {
		user := seedEmailState(t, true, nil, sql.NullTime{})

		won := raceOnce(t, raceCallers, func(i int) (bool, error) {
			ok, _, err := database.TryStorePendingEmailChange(context.Background(), nil, user.ID,
				user.Email, true, user.PasswordHash, sql.NullString{}, nil,
				fmt.Sprintf("race_%d_%d_%s", round, i, fake.Email()),
				[]byte(fmt.Sprintf("cipher-%d-%d", round, i)),
				time.Now().UTC().Truncate(time.Microsecond))
			return ok, err
		})
		if won != 1 {
			t.Fatalf("round %d: %d of %d concurrent pending email changes from one read succeeded, want exactly 1",
				round, won, raceCallers)
		}
	}
}

// TestTryStorePendingEmailVerificationCode pins resending a verification code for an active
// pending email change: it updates the ciphertext and issued-at only while email and pending_email
// still match, the pending change has not lapsed (exact 24h boundary is still live), and no code
// was issued inside the 5-minute cooldown (#947 decisions 3, 4 and 5).
func TestTryStorePendingEmailVerificationCode(t *testing.T) {
	const cooldown = 5 * time.Minute
	ctx := context.Background()

	seedPending := func(t *testing.T, verified bool, issuedAt sql.NullTime) *record.User {
		t.Helper()
		u := seedEmailState(t, verified, nil, sql.NullTime{})
		pending := "pending_" + fake.Email()
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, verified,
			u.PasswordHash, sql.NullString{}, nil, pending, []byte("initial-cipher"), time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}
		reloaded, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		reloaded.EmailVerificationCodeIssuedAt = issuedAt
		if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
			t.Fatalf("UpdateUser issuedAt: %v", err)
		}
		final, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload after issuedAt: %v", err)
		}
		return final
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, tc := range []struct {
		name        string
		verified    bool
		issuedAt    sql.NullTime
		moveEmail   bool
		movePending bool
		want        bool
	}{
		{"active pending past cooldown on verified account", true, sql.NullTime{Time: now.Add(-cooldown - time.Minute), Valid: true}, false, false, true},
		{"active pending past cooldown on unverified account", false, sql.NullTime{Time: now.Add(-cooldown - time.Minute), Valid: true}, false, false, true},
		{"pending at exact 24h boundary is still live", true, sql.NullTime{Time: now.Add(-record.PendingEmailChangeLifetime), Valid: true}, false, false, true},
		{"lapsed pending older than 24h is refused", true, sql.NullTime{Time: now.Add(-record.PendingEmailChangeLifetime - time.Second), Valid: true}, false, false, false},
		{"pending with NULL issued-at is treated as lapsed", true, sql.NullTime{}, false, false, false},
		{"pending inside 5-minute cooldown is refused", true, sql.NullTime{Time: now.Add(-time.Minute), Valid: true}, false, false, false},
		{"current email moved underneath", true, sql.NullTime{Time: now.Add(-10 * time.Minute), Valid: true}, true, false, false},
		{"pending email moved underneath", true, sql.NullTime{Time: now.Add(-10 * time.Minute), Valid: true}, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := seedPending(t, tc.verified, tc.issuedAt)
			email := u.Email
			if tc.moveEmail {
				email = "elsewhere_" + fake.Email()
			}
			pending := u.PendingEmail.String
			if tc.movePending {
				pending = "other_pending_" + fake.Email()
			}

			code := []byte("resent-cipher-" + fake.LetterN(12))
			stored, err := database.TryStorePendingEmailVerificationCode(ctx, nil, u.ID, email, pending,
				code, now, now.Add(-cooldown))
			if err != nil {
				t.Fatalf("TryStorePendingEmailVerificationCode failed: %v", err)
			}
			if stored != tc.want {
				t.Fatalf("stored = %v, want %v", stored, tc.want)
			}
			after, err := database.GetUserByID(ctx, nil, u.ID)
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			expected := *u
			if tc.want {
				expected.EmailVerificationCodeEncrypted = code
				expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
			}
			compareUsers(t, &expected, after)
		})
	}

	t.Run("refuses invalid inputs", func(t *testing.T) {
		if _, err := database.TryStorePendingEmailVerificationCode(ctx, nil, 0, "a@example.com", "b@example.com",
			[]byte("x"), now, now); err == nil {
			t.Error("expected error for user id 0")
		}
		if _, err := database.TryStorePendingEmailVerificationCode(ctx, nil, 1, "a@example.com", "",
			[]byte("x"), now, now); err == nil {
			t.Error("expected error for empty pending email")
		}
		if _, err := database.TryStorePendingEmailVerificationCode(ctx, nil, 1, "a@example.com", "a@example.com",
			[]byte("x"), now, now); err == nil {
			t.Error("expected error for pending email equal to current email")
		}
		if _, err := database.TryStorePendingEmailVerificationCode(ctx, nil, 1, "a@example.com", "b@example.com",
			nil, now, now); err == nil {
			t.Error("expected error for empty code ciphertext")
		}
	})
}

// TestTryStorePendingEmailVerificationCode_ConcurrentSendsProduceOneWinner: of concurrent resends
// to a pending address past the cooldown, exactly one stores a fresh code.
func TestTryStorePendingEmailVerificationCode_ConcurrentSendsProduceOneWinner(t *testing.T) {
	skipOnSQLite(t)
	ctx := context.Background()

	for round := 0; round < raceRounds; round++ {
		u := seedEmailState(t, true, nil, sql.NullTime{})
		pending := fmt.Sprintf("race_pend_%d_%s", round, fake.Email())
		oldIssued := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, pending, []byte("initial"), oldIssued)
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}

		won := raceOnce(t, raceCallers, func(i int) (bool, error) {
			now := time.Now().UTC().Truncate(time.Microsecond)
			return database.TryStorePendingEmailVerificationCode(ctx, nil, u.ID, u.Email, pending,
				[]byte(fmt.Sprintf("resent-%d-%d", round, i)), now, now.Add(-5*time.Minute))
		})
		if won != 1 {
			t.Fatalf("round %d: %d of %d concurrent pending resends stored a code, want exactly 1",
				round, won, raceCallers)
		}
	}
}

// TestTryConfirmPendingEmailChange pins confirming a pending email change: moves email to
// pendingEmail verified, clears pending_email, the verification code and any outstanding reset
// code, keeps issued-at for the resend cooldown, preserves concurrent admin disable, and refuses
// when any predicate column moved underneath (#947 decisions 1, 3, 6, 8 and 13).
func TestTryConfirmPendingEmailChange(t *testing.T) {
	ctx := context.Background()

	seedPendingWithReset := func(t *testing.T, verified bool) (*record.User, string, []byte) {
		t.Helper()
		u := seedEmailState(t, verified, nil, sql.NullTime{})
		if !u.Enabled {
			if _, err := database.TrySetUserEnabled(ctx, nil, u.ID, false, true); err != nil {
				t.Fatalf("enable: %v", err)
			}
		}
		if verified {
			resetStored, err := database.TryStoreForgotPasswordCode(ctx, nil, u.ID, u.Email,
				[]byte("reset-cipher"), "reset-hash-"+fake.LetterN(16), time.Now().UTC().Truncate(time.Microsecond))
			if err != nil || !resetStored {
				t.Fatalf("TryStoreForgotPasswordCode: stored=%v err=%v", resetStored, err)
			}
		}
		pending := "confirm_" + fake.Email()
		code := []byte("confirm-cipher-" + fake.LetterN(12))
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, verified,
			u.PasswordHash, sql.NullString{}, nil, pending, code, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !stored {
			t.Fatalf("TryStorePendingEmailChange: stored=%v err=%v", stored, err)
		}
		reloaded, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		return reloaded, pending, code
	}

	t.Run("moves to pending email verified, clears pending, code and reset link, keeps issued-at and concurrent disable", func(t *testing.T) {
		before, pending, code := seedPendingWithReset(t, true)
		// Concurrent admin disable and password change must survive the narrow write.
		disabled, err := database.TrySetUserEnabled(ctx, nil, before.ID, true, false)
		if err != nil || !disabled {
			t.Fatalf("TrySetUserEnabled: disabled=%v err=%v", disabled, err)
		}
		if err = database.SetUserPasswordHash(ctx, nil, before.ID, "concurrent-password-hash"); err != nil {
			t.Fatalf("SetUserPasswordHash: %v", err)
		}

		confirmed, updatedAt, err := database.TryConfirmPendingEmailChange(ctx, nil, before.ID,
			before.Email, true, pending, code)
		if err != nil || !confirmed {
			t.Fatalf("TryConfirmPendingEmailChange: confirmed=%v err=%v, want true and no error", confirmed, err)
		}

		after, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		if !after.UpdatedAt.Valid || !after.UpdatedAt.Time.Equal(updatedAt) {
			t.Errorf("TryConfirmPendingEmailChange returned updatedAt=%v, row holds %v", updatedAt, after.UpdatedAt)
		}
		expected := *before
		expected.Enabled = false
		expected.PasswordHash = "concurrent-password-hash"
		expected.Email = pending
		expected.EmailVerified = true
		expected.PendingEmail = sql.NullString{}
		expected.EmailVerificationCodeEncrypted = nil
		expected.ForgotPasswordCodeEncrypted = nil
		expected.ForgotPasswordCodeIssuedAt = sql.NullTime{}
		compareUsers(t, &expected, after)
		if after.ForgotPasswordCodeHash != "" {
			t.Errorf("ForgotPasswordCodeHash = %q, want empty", after.ForgotPasswordCodeHash)
		}
	})

	t.Run("refuses when any predicate column moved underneath", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			fromEmail    func(u *record.User) string
			fromVerified bool
			pending      func(u *record.User) string
			code         func(code []byte) []byte
		}{
			{
				name:         "current email moved",
				fromEmail:    func(*record.User) string { return "other_" + fake.Email() },
				fromVerified: true,
				pending:      func(u *record.User) string { return u.PendingEmail.String },
				code:         func(c []byte) []byte { return c },
			},
			{
				name:         "verified flag moved",
				fromEmail:    func(u *record.User) string { return u.Email },
				fromVerified: false,
				pending:      func(u *record.User) string { return u.PendingEmail.String },
				code:         func(c []byte) []byte { return c },
			},
			{
				name:         "pending email moved",
				fromEmail:    func(u *record.User) string { return u.Email },
				fromVerified: true,
				pending:      func(*record.User) string { return "other_pending_" + fake.Email() },
				code:         func(c []byte) []byte { return c },
			},
			{
				name:         "code ciphertext replaced",
				fromEmail:    func(u *record.User) string { return u.Email },
				fromVerified: true,
				pending:      func(u *record.User) string { return u.PendingEmail.String },
				code:         func([]byte) []byte { return []byte("different-cipher") },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				u, _, code := seedPendingWithReset(t, true)
				confirmed, _, err := database.TryConfirmPendingEmailChange(ctx, nil, u.ID,
					tc.fromEmail(u), tc.fromVerified, tc.pending(u), tc.code(code))
				if err != nil {
					t.Fatalf("TryConfirmPendingEmailChange failed: %v", err)
				}
				if confirmed {
					t.Error("TryConfirmPendingEmailChange confirmed a row that no longer matched the predicate")
				}
				after, err := database.GetUserByID(ctx, nil, u.ID)
				if err != nil {
					t.Fatalf("reload: %v", err)
				}
				compareUsers(t, u, after)
			})
		}
	})

	t.Run("refuses invalid inputs", func(t *testing.T) {
		if _, _, err := database.TryConfirmPendingEmailChange(ctx, nil, 0, "a@example.com", true, "b@example.com", []byte("x")); err == nil {
			t.Error("expected error for user id 0")
		}
		if _, _, err := database.TryConfirmPendingEmailChange(ctx, nil, 1, "a@example.com", true, "", []byte("x")); err == nil {
			t.Error("expected error for empty pending email")
		}
		if _, _, err := database.TryConfirmPendingEmailChange(ctx, nil, 1, "a@example.com", true, "a@example.com", []byte("x")); err == nil {
			t.Error("expected error for pending email equal to current email")
		}
		if _, _, err := database.TryConfirmPendingEmailChange(ctx, nil, 1, "a@example.com", true, "b@example.com", nil); err == nil {
			t.Error("expected error for empty code ciphertext")
		}
	})
}

// TestTryConfirmPendingEmailChange_ConcurrentSubmissionsProduceOneWinner: of twin submissions of
// one pending-change code, exactly one moves the account.
func TestTryConfirmPendingEmailChange_ConcurrentSubmissionsProduceOneWinner(t *testing.T) {
	skipOnSQLite(t)
	ctx := context.Background()

	for round := 0; round < raceRounds; round++ {
		u := seedEmailState(t, true, nil, sql.NullTime{})
		pending := fmt.Sprintf("race_confirm_%d_%s", round, fake.Email())
		code := []byte(fmt.Sprintf("confirm-cipher-%d", round))
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, pending, code, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}

		won := raceOnce(t, raceCallers, func(int) (bool, error) {
			ok, _, err := database.TryConfirmPendingEmailChange(ctx, nil, u.ID, u.Email, true, pending, code)
			return ok, err
		})
		if won != 1 {
			t.Fatalf("round %d: %d of %d concurrent confirmations succeeded, want exactly 1",
				round, won, raceCallers)
		}
	}
}

// TestTryDropPendingEmailChange pins dropping a pending change whose confirmation lost to
// ErrUniqueViolation: removes pending_email and the code only while both still match, keeps
// issued-at and any outstanding reset link, and leaves a change asked for in between untouched
// (#947 decision 6).
func TestTryDropPendingEmailChange(t *testing.T) {
	ctx := context.Background()

	t.Run("drops matching pending change while keeping current address, issued-at and reset link", func(t *testing.T) {
		u := seedEmailState(t, true, nil, sql.NullTime{})
		if !u.Enabled {
			if _, err := database.TrySetUserEnabled(ctx, nil, u.ID, false, true); err != nil {
				t.Fatalf("enable: %v", err)
			}
		}
		resetHash := "drop-reset-hash-" + fake.LetterN(16)
		resetStored, err := database.TryStoreForgotPasswordCode(ctx, nil, u.ID, u.Email,
			[]byte("reset-cipher"), resetHash, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !resetStored {
			t.Fatalf("TryStoreForgotPasswordCode: stored=%v err=%v", resetStored, err)
		}
		pending := "drop_" + fake.Email()
		code := []byte("drop-cipher-" + fake.LetterN(12))
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, pending, code, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}
		before, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}

		dropped, err := database.TryDropPendingEmailChange(ctx, nil, before.ID, pending, code)
		if err != nil || !dropped {
			t.Fatalf("TryDropPendingEmailChange: dropped=%v err=%v, want true and no error", dropped, err)
		}

		after, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("reload after drop: %v", err)
		}
		expected := *before
		expected.PendingEmail = sql.NullString{}
		expected.EmailVerificationCodeEncrypted = nil
		compareUsers(t, &expected, after)
		if after.ForgotPasswordCodeHash != resetHash {
			t.Errorf("ForgotPasswordCodeHash = %q, want %q (reset link must stay)", after.ForgotPasswordCodeHash, resetHash)
		}
	})

	t.Run("leaves a pending change asked for in between untouched", func(t *testing.T) {
		u := seedEmailState(t, true, nil, sql.NullTime{})
		firstPending := "first_" + fake.Email()
		firstCode := []byte("first-cipher")
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, firstPending, firstCode, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !stored {
			t.Fatalf("seed first pending: stored=%v err=%v", stored, err)
		}

		// User asked for a new pending address before the losing confirmation ran its drop.
		secondPending := "second_" + fake.Email()
		secondCode := []byte("second-cipher")
		stored2, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{String: firstPending, Valid: true}, firstCode,
			secondPending, secondCode, time.Now().UTC().Add(time.Second).Truncate(time.Microsecond))
		if err != nil || !stored2 {
			t.Fatalf("seed second pending: stored=%v err=%v", stored2, err)
		}
		beforeDrop, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}

		// Dropping the first change must match nothing and leave the second change untouched.
		dropped, err := database.TryDropPendingEmailChange(ctx, nil, u.ID, firstPending, firstCode)
		if err != nil {
			t.Fatalf("TryDropPendingEmailChange failed: %v", err)
		}
		if dropped {
			t.Error("TryDropPendingEmailChange dropped a newer pending change asked for in between")
		}
		// Dropping with the newer pending address but the old code also matches nothing.
		dropped2, err := database.TryDropPendingEmailChange(ctx, nil, u.ID, secondPending, firstCode)
		if err != nil {
			t.Fatalf("TryDropPendingEmailChange with stale code failed: %v", err)
		}
		if dropped2 {
			t.Error("TryDropPendingEmailChange matched a row whose code changed")
		}

		after, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload after: %v", err)
		}
		compareUsers(t, beforeDrop, after)
	})

	t.Run("refuses invalid inputs", func(t *testing.T) {
		if _, err := database.TryDropPendingEmailChange(ctx, nil, 0, "b@example.com", []byte("x")); err == nil {
			t.Error("expected error for user id 0")
		}
		if _, err := database.TryDropPendingEmailChange(ctx, nil, 1, "", []byte("x")); err == nil {
			t.Error("expected error for empty pending email")
		}
		if _, err := database.TryDropPendingEmailChange(ctx, nil, 1, "b@example.com", nil); err == nil {
			t.Error("expected error for empty code ciphertext")
		}
	})
}

// TestTryCancelPendingEmailChange pins cancelling a pending self-service email change: clears
// pending_email and the code only while email, pending_email, code ciphertext and the 24-hour
// liveness window still match, keeping issued-at and any reset link untouched, and never touching
// a code waiting for the current address (#947 decisions 3, 4, 5 and 9).
func TestTryCancelPendingEmailChange(t *testing.T) {
	ctx := context.Background()

	seedPendingAt := func(t *testing.T, verified bool, issuedAt sql.NullTime, clearCode bool) (*record.User, string, []byte) {
		t.Helper()
		u := seedEmailState(t, verified, nil, sql.NullTime{})
		pending := "cancel_" + fake.Email()
		code := []byte("cancel-cipher-" + fake.LetterN(12))
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, verified,
			u.PasswordHash, sql.NullString{}, nil, pending, code, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}
		reloaded, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		reloaded.EmailVerificationCodeIssuedAt = issuedAt
		if clearCode {
			reloaded.EmailVerificationCodeEncrypted = nil
			code = nil
		}
		if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
			t.Fatalf("UpdateUser issuedAt: %v", err)
		}
		final, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload after UpdateUser: %v", err)
		}
		return final, pending, code
	}

	t.Run("cancels live pending change while keeping current address, issued-at and reset link", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		u, pending, code := seedPendingAt(t, true, sql.NullTime{Time: now.Add(-time.Hour), Valid: true}, false)
		if !u.Enabled {
			if _, err := database.TrySetUserEnabled(ctx, nil, u.ID, false, true); err != nil {
				t.Fatalf("enable: %v", err)
			}
		}
		resetHash := "cancel-reset-hash-" + fake.LetterN(16)
		resetStored, err := database.TryStoreForgotPasswordCode(ctx, nil, u.ID, u.Email,
			[]byte("reset-cipher"), resetHash, now)
		if err != nil || !resetStored {
			t.Fatalf("TryStoreForgotPasswordCode: stored=%v err=%v", resetStored, err)
		}
		before, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload before cancel: %v", err)
		}

		cancelled, updatedAt, err := database.TryCancelPendingEmailChange(ctx, nil, before.ID, before.Email,
			pending, code, record.PendingEmailChangeLapsedBefore(now))
		if err != nil || !cancelled {
			t.Fatalf("TryCancelPendingEmailChange: cancelled=%v err=%v, want true and no error", cancelled, err)
		}

		after, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("reload after cancel: %v", err)
		}
		if !after.UpdatedAt.Valid || !after.UpdatedAt.Time.Equal(updatedAt) {
			t.Errorf("TryCancelPendingEmailChange returned updatedAt=%v, row holds %v", updatedAt, after.UpdatedAt)
		}
		expected := *before
		expected.PendingEmail = sql.NullString{}
		expected.EmailVerificationCodeEncrypted = nil
		compareUsers(t, &expected, after)
		if after.ForgotPasswordCodeHash != resetHash {
			t.Errorf("ForgotPasswordCodeHash = %q, want %q", after.ForgotPasswordCodeHash, resetHash)
		}
	})

	t.Run("liveness boundary at 24 hours matches ActivePendingEmail", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		lapsedBefore := record.PendingEmailChangeLapsedBefore(now)
		for _, tc := range []struct {
			name     string
			issuedAt sql.NullTime
			want     bool
		}{
			{"issued exactly 24h ago is still live", sql.NullTime{Time: lapsedBefore, Valid: true}, true},
			{"issued 24h and 1s ago has lapsed", sql.NullTime{Time: lapsedBefore.Add(-time.Second), Valid: true}, false},
			{"undated pending change has lapsed", sql.NullTime{}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				u, pending, code := seedPendingAt(t, true, tc.issuedAt, false)
				cancelled, _, err := database.TryCancelPendingEmailChange(ctx, nil, u.ID, u.Email, pending, code, lapsedBefore)
				if err != nil {
					t.Fatalf("TryCancelPendingEmailChange failed: %v", err)
				}
				if cancelled != tc.want {
					t.Fatalf("cancelled = %v, want %v", cancelled, tc.want)
				}
				after, err := database.GetUserByID(ctx, nil, u.ID)
				if err != nil {
					t.Fatalf("reload: %v", err)
				}
				expected := *u
				if tc.want {
					expected.PendingEmail = sql.NullString{}
					expected.EmailVerificationCodeEncrypted = nil
				}
				compareUsers(t, &expected, after)
			})
		}
	})

	t.Run("cancels live pending change whose code column is NULL", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		u, pending, _ := seedPendingAt(t, true, sql.NullTime{Time: now.Add(-time.Hour), Valid: true}, true)

		cancelled, updatedAt, err := database.TryCancelPendingEmailChange(ctx, nil, u.ID, u.Email,
			pending, nil, record.PendingEmailChangeLapsedBefore(now))
		if err != nil || !cancelled {
			t.Fatalf("TryCancelPendingEmailChange without code: cancelled=%v err=%v, want true", cancelled, err)
		}
		after, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		if !after.UpdatedAt.Valid || !after.UpdatedAt.Time.Equal(updatedAt) {
			t.Errorf("TryCancelPendingEmailChange without code returned updatedAt=%v, row holds %v", updatedAt, after.UpdatedAt)
		}
		expected := *u
		expected.PendingEmail = sql.NullString{}
		compareUsers(t, &expected, after)
	})

	t.Run("refuses when row changed underneath or has no pending change", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		lapsedBefore := record.PendingEmailChangeLapsedBefore(now)

		// Current address has an unverified code and no pending change: must not touch the code.
		currentOnly := seedEmailState(t, false, []byte("current-code"), sql.NullTime{Time: now, Valid: true})
		cancelled, _, err := database.TryCancelPendingEmailChange(ctx, nil, currentOnly.ID, currentOnly.Email,
			"other@example.com", currentOnly.EmailVerificationCodeEncrypted, lapsedBefore)
		if err != nil {
			t.Fatalf("TryCancelPendingEmailChange on non-pending row failed: %v", err)
		}
		if cancelled {
			t.Error("cancelled a row that has no pending change")
		}
		afterCurrentOnly, err := database.GetUserByID(ctx, nil, currentOnly.ID)
		if err != nil {
			t.Fatalf("reload currentOnly: %v", err)
		}
		compareUsers(t, currentOnly, afterCurrentOnly)

		// Active pending change with mismatched email, pending_email, or code ciphertext.
		u, pending, code := seedPendingAt(t, true, sql.NullTime{Time: now, Valid: true}, false)
		for _, tc := range []struct {
			name        string
			email       string
			pendingAddr string
			cipher      []byte
		}{
			{"email moved", "other_" + fake.Email(), pending, code},
			{"pending address replaced", u.Email, "other_" + fake.Email(), code},
			{"code replaced", u.Email, pending, []byte("different-cipher")},
			{"expected nil code when row has one", u.Email, pending, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, _, callErr := database.TryCancelPendingEmailChange(ctx, nil, u.ID, tc.email, tc.pendingAddr, tc.cipher, lapsedBefore)
				if callErr != nil {
					t.Fatalf("TryCancelPendingEmailChange failed: %v", callErr)
				}
				if got {
					t.Errorf("TryCancelPendingEmailChange returned true when %s", tc.name)
				}
				after, reloadErr := database.GetUserByID(ctx, nil, u.ID)
				if reloadErr != nil {
					t.Fatalf("reload: %v", reloadErr)
				}
				compareUsers(t, u, after)
			})
		}
	})

	t.Run("refuses invalid inputs", func(t *testing.T) {
		now := time.Now().UTC()
		if _, _, err := database.TryCancelPendingEmailChange(ctx, nil, 0, "a@example.com", "b@example.com", []byte("x"), now); err == nil {
			t.Error("expected error for user id 0")
		}
		if _, _, err := database.TryCancelPendingEmailChange(ctx, nil, 1, "a@example.com", "", []byte("x"), now); err == nil {
			t.Error("expected error for empty pending email")
		}
	})
}

func TestTryCancelPendingEmailChange_ConcurrentCallersProduceOneWinner(t *testing.T) {
	skipOnSQLite(t)
	ctx := context.Background()

	for round := 0; round < raceRounds; round++ {
		now := time.Now().UTC().Truncate(time.Microsecond)
		u := seedEmailState(t, true, nil, sql.NullTime{})
		pending := fmt.Sprintf("race_cancel_%d_%s", round, fake.Email())
		code := []byte(fmt.Sprintf("cancel-cipher-%d", round))
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, pending, code, now)
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}

		lapsedBefore := record.PendingEmailChangeLapsedBefore(now)
		won := raceOnce(t, raceCallers, func(int) (bool, error) {
			ok, _, err := database.TryCancelPendingEmailChange(ctx, nil, u.ID, u.Email, pending, code, lapsedBefore)
			return ok, err
		})
		if won != 1 {
			t.Fatalf("round %d: %d of %d concurrent cancels succeeded, want exactly 1",
				round, won, raceCallers)
		}
	}
}

// TestClearLapsedPendingEmailChanges pins the cleanup worker's sweep of lapsed pending email
// changes (#947 decisions 3 and 4): clears pending_email and email_verification_code_encrypted on
// every row whose latest code is older than 24 hours or undated, keeps a change issued at the
// exact 24-hour boundary, agrees with record.User.ActivePendingEmail on every case, leaves users
// with no pending change (including an unverified current address with an old or undated code)
// untouched, and leaves updated_at untouched.
func TestClearLapsedPendingEmailChanges(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	lapsedBefore := record.PendingEmailChangeLapsedBefore(now)

	seedPending := func(t *testing.T, issuedAt sql.NullTime) *record.User {
		t.Helper()
		u := seedEmailState(t, true, nil, sql.NullTime{})
		stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
			u.PasswordHash, sql.NullString{}, nil, "sweep_"+fake.Email(), []byte("pending-cipher-"+fake.LetterN(8)), now)
		if err != nil || !stored {
			t.Fatalf("seed pending: stored=%v err=%v", stored, err)
		}
		reloaded, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		reloaded.EmailVerificationCodeIssuedAt = issuedAt
		if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
			t.Fatalf("UpdateUser issuedAt: %v", err)
		}
		final, err := database.GetUserByID(ctx, nil, u.ID)
		if err != nil {
			t.Fatalf("reload after UpdateUser: %v", err)
		}
		return final
	}

	longLapsed := seedPending(t, sql.NullTime{Time: now.Add(-48 * time.Hour), Valid: true})
	justLapsed := seedPending(t, sql.NullTime{Time: lapsedBefore.Add(-time.Second), Valid: true})
	undated := seedPending(t, sql.NullTime{})
	atBoundary := seedPending(t, sql.NullTime{Time: lapsedBefore, Valid: true})
	stillLive := seedPending(t, sql.NullTime{Time: now.Add(-23 * time.Hour), Valid: true})
	fresh := seedPending(t, sql.NullTime{Time: now, Valid: true})

	// Unverified current address with an old verification code and no pending change: must stay untouched.
	currentOldCode := seedEmailState(t, false, []byte("current-old-code"), sql.NullTime{Time: now.Add(-48 * time.Hour), Valid: true})
	currentUndatedCode := seedEmailState(t, false, []byte("current-undated-code"), sql.NullTime{})

	time.Sleep(timestampTick)

	if err := database.ClearLapsedPendingEmailChanges(ctx, nil, lapsedBefore); err != nil {
		t.Fatalf("ClearLapsedPendingEmailChanges failed: %v", err)
	}

	pendingCases := []struct {
		name    string
		before  *record.User
		cleared bool
		because string
	}{
		{"issued 48 hours ago", longLapsed, true, "long past the 24-hour window"},
		{"issued 24 hours and 1 second ago", justLapsed, true, "strictly older than 24 hours"},
		{"with no issued-at date", undated, true, "undated pending changes are treated as lapsed"},
		{"issued exactly 24 hours ago", atBoundary, false, "exactly 24 hours old is still live"},
		{"issued 23 hours ago", stillLive, false, "within the 24-hour window"},
		{"issued now", fresh, false, "freshly requested"},
	}

	for _, tc := range pendingCases {
		after, err := database.GetUserByID(ctx, nil, tc.before.ID)
		if err != nil {
			t.Fatalf("reload %s: %v", tc.name, err)
		}
		// Agreement with record.User.ActivePendingEmail on every boundary case.
		readerSaysLapsed := tc.before.ActivePendingEmail(now) == ""
		if readerSaysLapsed != tc.cleared {
			t.Errorf("%s: ActivePendingEmail lapsed=%v, sweep expected cleared=%v", tc.name, readerSaysLapsed, tc.cleared)
		}

		expected := *tc.before
		if tc.cleared {
			expected.PendingEmail = sql.NullString{}
			expected.EmailVerificationCodeEncrypted = nil
		}
		compareUsers(t, &expected, after)
		if !after.UpdatedAt.Time.Equal(tc.before.UpdatedAt.Time) {
			t.Errorf("%s: updated_at moved from %v to %v on background housekeeping sweep",
				tc.name, tc.before.UpdatedAt, after.UpdatedAt)
		}
	}

	for _, untouched := range []*record.User{currentOldCode, currentUndatedCode} {
		after, err := database.GetUserByID(ctx, nil, untouched.ID)
		if err != nil {
			t.Fatalf("reload untouched user %d: %v", untouched.ID, err)
		}
		compareUsers(t, untouched, after)
	}

	// Sweeping again with nothing lapsed is a no-op and keeps live rows.
	if err := database.ClearLapsedPendingEmailChanges(ctx, nil, lapsedBefore); err != nil {
		t.Fatalf("second ClearLapsedPendingEmailChanges failed: %v", err)
	}
	afterSecond, err := database.GetUserByID(ctx, nil, atBoundary.ID)
	if err != nil {
		t.Fatalf("reload atBoundary: %v", err)
	}
	compareUsers(t, atBoundary, afterSecond)
}

func TestClearLapsedPendingEmailChanges_Transaction(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	u := seedEmailState(t, true, nil, sql.NullTime{})
	stored, _, err := database.TryStorePendingEmailChange(ctx, nil, u.ID, u.Email, true,
		u.PasswordHash, sql.NullString{}, nil, "tx_sweep_"+fake.Email(), []byte("tx-cipher"), now)
	if err != nil || !stored {
		t.Fatalf("seed pending: stored=%v err=%v", stored, err)
	}
	reloaded, err := database.GetUserByID(ctx, nil, u.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	reloaded.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now.Add(-25 * time.Hour), Valid: true}
	if err = database.UpdateUser(ctx, nil, reloaded); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}

	tx := beginTx(t)
	if err = database.ClearLapsedPendingEmailChanges(ctx, tx, record.PendingEmailChangeLapsedBefore(now)); err != nil {
		t.Fatalf("ClearLapsedPendingEmailChanges in tx failed: %v", err)
	}
	inTx, err := database.GetUserByID(ctx, tx, u.ID)
	if err != nil {
		t.Fatalf("reload in tx: %v", err)
	}
	if inTx.PendingEmail.Valid || len(inTx.EmailVerificationCodeEncrypted) != 0 {
		t.Fatalf("sweep must be visible through its transaction: pending=%v codeLen=%d",
			inTx.PendingEmail, len(inTx.EmailVerificationCodeEncrypted))
	}
	if rollbackErr := database.RollbackTransaction(ctx, tx); rollbackErr != nil {
		t.Fatalf("RollbackTransaction failed: %v", rollbackErr)
	}

	afterRollback, err := database.GetUserByID(ctx, nil, u.ID)
	if err != nil {
		t.Fatalf("reload after rollback: %v", err)
	}
	if !afterRollback.PendingEmail.Valid || len(afterRollback.EmailVerificationCodeEncrypted) == 0 {
		t.Error("a rolled-back sweep must leave pending_email and its code in place")
	}
}
