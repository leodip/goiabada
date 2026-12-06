package datatests

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// The administrator's two email writes, and the reset code both email changes clear (#471).
//
// The administrator's email change and verification code generation each wrote back, through
// UpdateUser, the whole row the request read at its start, so a disable, a password change or an
// OTP change made in between was undone. SetUserEmail now writes the address group alone; the code
// generation stores only while the account still holds the address the request read, since it
// reports that address. Both email changes, the administrator's and the account's own, also clear
// any outstanding reset code: a code belongs to the address it was mailed to, and a link mailed to
// the previous address, an administrator's setup email to a mistyped address included, must stop
// setting the account's password.

// stressedRead is a user read as a request would read it at its start, then moved under it: an
// administrator's disable, a password change and an OTP change, each through a write of its own.
// It returns the read and the row as the concurrent changes left it.
func stressedRead(t *testing.T, seed func(user *record.User)) (read *record.User, moved *record.User, newHash string) {
	t.Helper()
	ctx := context.Background()
	seeded := enabledTestUser(t, seed)

	read, err := database.GetUserByID(ctx, nil, seeded.ID)
	if err != nil || read == nil {
		t.Fatalf("Failed to read the user: user=%v err=%v", read, err)
	}

	disabled, err := database.TrySetUserEnabled(ctx, nil, read.ID, true, false)
	if err != nil || !disabled {
		t.Fatalf("the concurrent disable must take effect: disabled=%v err=%v", disabled, err)
	}
	newHash = "changed-under-the-save-" + fake.Password(32)
	if err = database.SetUserPasswordHash(ctx, nil, read.ID, newHash); err != nil {
		t.Fatalf("the concurrent password change must take effect: %v", err)
	}
	changeOTPUnder(t, read.ID)

	moved, err = database.GetUserByID(ctx, nil, read.ID)
	if err != nil || moved == nil {
		t.Fatalf("Failed to reload the user: user=%v err=%v", moved, err)
	}
	if moved.Enabled || moved.PasswordHash != newHash || moved.OTPEnabled == read.OTPEnabled ||
		moved.OTPConfigGeneration == read.OTPConfigGeneration {
		t.Fatal("the concurrent changes did not land, so the case would prove nothing")
	}
	return read, moved, newHash
}

// assertConcurrentChangesSurvived holds the three columns groups no email write may touch to what
// the concurrent changes left in them.
func assertConcurrentChangesSurvived(t *testing.T, moved, after *record.User, newHash string) {
	t.Helper()
	if after.Enabled {
		t.Error("the write re-enabled an account an administrator disabled under it")
	}
	if after.PasswordHash != newHash {
		t.Error("the write put back a password hash replaced under it")
	}
	if after.OTPEnabled != moved.OTPEnabled || string(after.OTPSecretEncrypted) != string(moved.OTPSecretEncrypted) {
		t.Error("the write reversed an OTP change made under it")
	}
	if after.OTPConfigGeneration != moved.OTPConfigGeneration {
		t.Errorf("OTPConfigGeneration = %d, want %d", after.OTPConfigGeneration, moved.OTPConfigGeneration)
	}
	if after.AuthStateGeneration != moved.AuthStateGeneration {
		t.Errorf("AuthStateGeneration = %d, want %d", after.AuthStateGeneration, moved.AuthStateGeneration)
	}
}

func TestSetUserEmail_ConcurrentDisablePasswordAndOTPChangesSurvive(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verified bool
	}{
		// The fixture's flag starts opposite to what the save writes, so a skipped column shows.
		{"saved verified", true},
		{"saved unverified", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			read, moved, newHash := stressedRead(t, func(user *record.User) { user.EmailVerified = !tc.verified })
			if len(moved.EmailVerificationCodeEncrypted) == 0 || !moved.EmailVerificationCodeIssuedAt.Valid {
				t.Fatal("the fixture must hold a pending verification code, or its clear proves nothing")
			}

			newEmail := "admin_set_" + fake.Email()
			read.Email = newEmail
			read.EmailVerified = tc.verified
			beforeSave := time.Now().UTC()
			if err := database.SetUserEmail(ctx, nil, read); err != nil {
				t.Fatalf("SetUserEmail failed: %v", err)
			}
			afterSave := time.Now().UTC()

			after, err := database.GetUserByID(ctx, nil, read.ID)
			if err != nil || after == nil {
				t.Fatalf("Failed to reload the saved user: user=%v err=%v", after, err)
			}

			// Its own columns landed, the pending verification code with its issued-at is gone, and
			// every other column holds what the concurrent changes left.
			expected := *moved
			expected.Email = newEmail
			expected.EmailVerified = tc.verified
			expected.EmailVerificationCodeEncrypted = nil
			expected.EmailVerificationCodeIssuedAt = sql.NullTime{}
			compareUsers(t, &expected, after)
			if after.EmailVerificationCodeIssuedAt.Valid {
				t.Error("the verification code's issued-at must be cleared with the code")
			}
			assertConcurrentChangesSurvived(t, moved, after, newHash)

			if !after.UpdatedAt.Valid ||
				after.UpdatedAt.Time.Before(beforeSave.Add(-time.Minute)) ||
				after.UpdatedAt.Time.After(afterSave.Add(time.Minute)) {
				t.Errorf("updated_at = %v, want within 1 minute of [%v, %v]", after.UpdatedAt, beforeSave, afterSave)
			}
			if diff := read.UpdatedAt.Time.Sub(after.UpdatedAt.Time).Abs(); !read.UpdatedAt.Valid || diff > time.Microsecond {
				t.Errorf("the saved user's UpdatedAt = %v, want the stored %v", read.UpdatedAt, after.UpdatedAt)
			}
		})
	}
}

// emailChange is one of the two email changes, each from the user as its request read it.
type emailChange struct {
	name   string
	change func(t *testing.T, read *record.User, toEmail string)
}

var emailChanges = []emailChange{
	{
		name: "the administrator's",
		change: func(t *testing.T, read *record.User, toEmail string) {
			t.Helper()
			read.Email = toEmail
			read.EmailVerified = true
			if err := database.SetUserEmail(context.Background(), nil, read); err != nil {
				t.Fatalf("SetUserEmail failed: %v", err)
			}
		},
	},
	{
		name: "the account's own",
		change: func(t *testing.T, read *record.User, toEmail string) {
			t.Helper()
			ctx := context.Background()
			code := []byte("confirm-reset-clear-cipher")
			stored, _, err := database.TryStorePendingEmailChange(ctx, nil, read.ID, read.Email, read.EmailVerified,
				read.PasswordHash, read.PendingEmail, read.EmailVerificationCodeEncrypted,
				toEmail, code, time.Now().UTC().Truncate(time.Microsecond))
			if err != nil || !stored {
				t.Fatalf("TryStorePendingEmailChange: stored=%v err=%v, want true and no error", stored, err)
			}
			confirmed, _, err := database.TryConfirmPendingEmailChange(ctx, nil, read.ID, read.Email, read.EmailVerified,
				toEmail, code)
			if err != nil || !confirmed {
				t.Fatalf("TryConfirmPendingEmailChange: confirmed=%v err=%v, want true and no error", confirmed, err)
			}
		},
	},
}

// TestEmailChanges_ClearAnOutstandingResetCode is decision 6 of #471 at the row: after either
// email change the reset code, its hash and its issued-at are gone, so the link mailed to the
// previous address finds no account.
func TestEmailChanges_ClearAnOutstandingResetCode(t *testing.T) {
	for _, c := range emailChanges {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			user, hash := createUserWithResetCode(t)
			read, err := database.GetUserByID(ctx, nil, user.ID)
			if err != nil || read == nil {
				t.Fatalf("Failed to read the user: user=%v err=%v", read, err)
			}
			if found, findErr := database.GetUserByForgotPasswordCodeHash(ctx, nil, hash); findErr != nil || found == nil {
				t.Fatalf("the fixture's code must be findable before the change: found=%v err=%v", found, findErr)
			}

			c.change(t, read, "moved_"+fake.Email())

			after, err := database.GetUserByID(ctx, nil, user.ID)
			if err != nil || after == nil {
				t.Fatalf("Failed to reload the user: user=%v err=%v", after, err)
			}
			if len(after.ForgotPasswordCodeEncrypted) != 0 {
				t.Error("the reset code must be cleared: it was mailed to the previous address")
			}
			if after.ForgotPasswordCodeIssuedAt.Valid {
				t.Error("the reset code's issued-at must be cleared with it")
			}
			if after.ForgotPasswordCodeHash != "" {
				t.Errorf("ForgotPasswordCodeHash = %q, want the dormant ''", after.ForgotPasswordCodeHash)
			}
			found, err := database.GetUserByForgotPasswordCodeHash(ctx, nil, hash)
			if err != nil {
				t.Fatalf("lookup by the cleared hash failed: %v", err)
			}
			if found != nil {
				t.Error("the link mailed to the previous address still finds the account")
			}
		})
	}
}

// TestSetUserEmail_KeepsTheResetCodeOfAnUnchangedAddress is the other half of decision 6: the code
// goes only when the address changes. The console's email page sends the address with the
// verified flag, so an administrator marking the address a setup email was just mailed to verified,
// or saving the form unchanged, must leave that link working. The statement compares the address
// against the one the row holds; that it reads the address from before the assignment, which on
// MySQL depends on the assignments' order, is TestEmailChanges_ClearAnOutstandingResetCode's to show.
func TestSetUserEmail_KeepsTheResetCodeOfAnUnchangedAddress(t *testing.T) {
	for _, tc := range []struct {
		name         string
		flipVerified bool
	}{
		{"an unchanged form", false},
		{"the verified flag alone", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			user, hash := createUserWithResetCode(t)
			defer func() { _ = database.DeleteUser(ctx, nil, user.ID) }()
			read, err := database.GetUserByID(ctx, nil, user.ID)
			if err != nil || read == nil {
				t.Fatalf("Failed to read the user: user=%v err=%v", read, err)
			}
			if tc.flipVerified {
				read.EmailVerified = !read.EmailVerified
			}
			if err = database.SetUserEmail(ctx, nil, read); err != nil {
				t.Fatalf("SetUserEmail failed: %v", err)
			}

			after, err := database.GetUserByID(ctx, nil, user.ID)
			if err != nil || after == nil {
				t.Fatalf("Failed to reload the user: user=%v err=%v", after, err)
			}
			if after.Email != user.Email || after.EmailVerified != read.EmailVerified {
				t.Fatalf("the save must land: email=%q verified=%v, want %q %v",
					after.Email, after.EmailVerified, user.Email, read.EmailVerified)
			}
			if string(after.ForgotPasswordCodeEncrypted) != string(user.ForgotPasswordCodeEncrypted) {
				t.Errorf("the reset code of an unchanged address was cleared: ciphertext length %d", len(after.ForgotPasswordCodeEncrypted))
			}
			if !after.ForgotPasswordCodeIssuedAt.Valid ||
				!after.ForgotPasswordCodeIssuedAt.Time.Equal(user.ForgotPasswordCodeIssuedAt.Time) {
				t.Errorf("ForgotPasswordCodeIssuedAt = %v, want %v", after.ForgotPasswordCodeIssuedAt, user.ForgotPasswordCodeIssuedAt)
			}
			if after.ForgotPasswordCodeHash != hash {
				t.Errorf("ForgotPasswordCodeHash = %q, want %q", after.ForgotPasswordCodeHash, hash)
			}
			found, err := database.GetUserByForgotPasswordCodeHash(ctx, nil, hash)
			if err != nil {
				t.Fatalf("lookup by the mailed link's hash failed: %v", err)
			}
			if found == nil || found.ID != user.ID {
				t.Error("the link mailed to the unchanged address no longer finds its account")
			}
		})
	}
}

func TestSetUserEmail_Refusals(t *testing.T) {
	t.Run("user id 0", func(t *testing.T) {
		if err := database.SetUserEmail(context.Background(), nil, &record.User{Email: fake.Email()}); err == nil {
			t.Error("expected an error setting the email of user id 0")
		}
	})

	t.Run("a taken address is ErrUniqueViolation", func(t *testing.T) {
		first := createTestUser(t)
		defer func() { _ = database.DeleteUser(context.Background(), nil, first.ID) }()
		second := createTestUser(t)
		defer func() { _ = database.DeleteUser(context.Background(), nil, second.ID) }()

		second.Email = first.Email
		err := database.SetUserEmail(context.Background(), nil, second)
		if err == nil {
			t.Fatal("a user was moved onto a taken email; users.email is supposed to be unique")
		}
		if !errors.Is(err, data.ErrUniqueViolation) {
			t.Errorf("errors.Is(err, data.ErrUniqueViolation) = false for SetUserEmail on this engine, "+
				"so the administrator's email PUT cannot answer 409 here; err = %v", err)
		}
	})
}

// TestTryIssueEmailVerificationCode pins the administrator's code generation: it stores the code
// and its issued-at and unverifies the address, only while the account holds the address the
// request read, and writes nothing else.
func TestTryIssueEmailVerificationCode(t *testing.T) {
	ctx := context.Background()

	t.Run("the account still holds the address read", func(t *testing.T) {
		user := seedEmailState(t, true, []byte("an-older-ciphertext"), issuedAgo(time.Minute))

		now := time.Now().UTC().Truncate(time.Microsecond)
		code := []byte("fresh-ciphertext-" + fake.LetterN(16))
		stored, err := database.TryIssueEmailVerificationCode(ctx, nil, user.ID, user.Email, code, now)
		if err != nil || !stored {
			t.Fatalf("TryIssueEmailVerificationCode: stored=%v err=%v, want true and no error", stored, err)
		}

		after, err := database.GetUserByID(ctx, nil, user.ID)
		if err != nil {
			t.Fatalf("Failed to reload user: %v", err)
		}
		expected := *user
		expected.EmailVerified = false
		expected.EmailVerificationCodeEncrypted = code
		expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
		compareUsers(t, &expected, after)
	})

	t.Run("the address moved since it was read", func(t *testing.T) {
		user := seedEmailState(t, true, []byte("the-pending-ciphertext"), issuedAgo(time.Minute))
		readEmail := user.Email

		// Another request moves the address while this one is issuing.
		readdressed := *user
		readdressed.Email = "moved_" + fake.Email()
		readdressed.EmailVerified = false
		if err := database.SetUserEmail(ctx, nil, &readdressed); err != nil {
			t.Fatalf("the concurrent email change must take effect: %v", err)
		}
		moved, err := database.GetUserByID(ctx, nil, user.ID)
		if err != nil {
			t.Fatalf("Failed to reload user: %v", err)
		}

		now := time.Now().UTC()
		stored, err := database.TryIssueEmailVerificationCode(ctx, nil, user.ID, readEmail,
			[]byte("fresh-ciphertext-"+fake.LetterN(16)), now)
		if err != nil {
			t.Fatalf("TryIssueEmailVerificationCode failed: %v", err)
		}
		if stored {
			t.Error("a code was stored for an address the account no longer holds")
		}

		after, err := database.GetUserByID(ctx, nil, user.ID)
		if err != nil {
			t.Fatalf("Failed to reload user: %v", err)
		}
		compareUsers(t, moved, after)
	})

	t.Run("a concurrent disable, password change and OTP change survive", func(t *testing.T) {
		read, moved, newHash := stressedRead(t, func(user *record.User) { user.EmailVerified = true })

		now := time.Now().UTC().Truncate(time.Microsecond)
		code := []byte("fresh-ciphertext-" + fake.LetterN(16))
		stored, err := database.TryIssueEmailVerificationCode(ctx, nil, read.ID, read.Email, code, now)
		if err != nil || !stored {
			t.Fatalf("TryIssueEmailVerificationCode: stored=%v err=%v, want true and no error", stored, err)
		}

		after, err := database.GetUserByID(ctx, nil, read.ID)
		if err != nil || after == nil {
			t.Fatalf("Failed to reload the user: user=%v err=%v", after, err)
		}
		expected := *moved
		expected.EmailVerified = false
		expected.EmailVerificationCodeEncrypted = code
		expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
		compareUsers(t, &expected, after)
		assertConcurrentChangesSurvived(t, moved, after, newHash)
	})

	t.Run("refuses user id 0 and an empty code", func(t *testing.T) {
		now := time.Now().UTC()
		if _, err := database.TryIssueEmailVerificationCode(ctx, nil, 0, "a@example.com", []byte("x"), now); err == nil {
			t.Error("expected an error issuing a code for user id 0")
		}
		if _, err := database.TryIssueEmailVerificationCode(ctx, nil, 1, "a@example.com", nil, now); err == nil {
			t.Error("expected an error issuing an empty code")
		}
	})

	t.Run("clears a pending email change when issuing a code for the current address", func(t *testing.T) {
		user := seedEmailState(t, true, nil, sql.NullTime{})
		storedPending, _, err := database.TryStorePendingEmailChange(ctx, nil, user.ID, user.Email, true,
			user.PasswordHash, sql.NullString{}, nil, "pending_"+fake.Email(), []byte("pending-sealed-code"),
			time.Now().UTC().Truncate(time.Microsecond))
		if err != nil || !storedPending {
			t.Fatalf("seed pending: stored=%v err=%v", storedPending, err)
		}
		before, err := database.GetUserByID(ctx, nil, user.ID)
		if err != nil {
			t.Fatalf("reload before: %v", err)
		}

		now := time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)
		code := []byte("admin-current-code-" + fake.LetterN(12))
		issued, err := database.TryIssueEmailVerificationCode(ctx, nil, before.ID, before.Email, code, now)
		if err != nil || !issued {
			t.Fatalf("TryIssueEmailVerificationCode: issued=%v err=%v, want true", issued, err)
		}

		after, err := database.GetUserByID(ctx, nil, before.ID)
		if err != nil {
			t.Fatalf("reload after: %v", err)
		}
		expected := *before
		expected.EmailVerified = false
		expected.PendingEmail = sql.NullString{}
		expected.EmailVerificationCodeEncrypted = code
		expected.EmailVerificationCodeIssuedAt = sql.NullTime{Time: now, Valid: true}
		compareUsers(t, &expected, after)
	})
}

// TestSetUserEmail_ClearsPendingEmailChange pins #947 decision 3: an administrator's save of a
// user's address or verified flag clears both the verification code and any pending email change
// in the same write.
func TestSetUserEmail_ClearsPendingEmailChange(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name        string
		changeEmail bool
		verified    bool
	}{
		{"changing address", true, true},
		{"toggling verified flag on the same address", false, false},
		{"saving the same address and verified flag", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, resetHash := createUserWithResetCode(t)
			defer func() { _ = database.DeleteUser(ctx, nil, user.ID) }()
			user.EmailVerified = true
			if err := database.UpdateUser(ctx, nil, user); err != nil {
				t.Fatalf("seed verified: %v", err)
			}
			stored, _, err := database.TryStorePendingEmailChange(ctx, nil, user.ID, user.Email, true,
				user.PasswordHash, user.PendingEmail, user.EmailVerificationCodeEncrypted, "pending_"+fake.Email(), []byte("pending-code"),
				time.Now().UTC().Truncate(time.Microsecond))
			if err != nil || !stored {
				t.Fatalf("seed pending: stored=%v err=%v", stored, err)
			}
			before, err := database.GetUserByID(ctx, nil, user.ID)
			if err != nil {
				t.Fatalf("reload before: %v", err)
			}
			if !before.PendingEmail.Valid {
				t.Fatal("fixture must have a pending email change")
			}

			save := *before
			if tc.changeEmail {
				save.Email = "admin_new_" + fake.Email()
			}
			save.EmailVerified = tc.verified
			if err = database.SetUserEmail(ctx, nil, &save); err != nil {
				t.Fatalf("SetUserEmail failed: %v", err)
			}

			after, err := database.GetUserByID(ctx, nil, user.ID)
			if err != nil {
				t.Fatalf("reload after: %v", err)
			}
			if after.PendingEmail.Valid {
				t.Errorf("PendingEmail = %v, want NULL", after.PendingEmail)
			}
			if len(after.EmailVerificationCodeEncrypted) != 0 {
				t.Error("EmailVerificationCodeEncrypted must be cleared")
			}
			if after.EmailVerificationCodeIssuedAt.Valid {
				t.Error("EmailVerificationCodeIssuedAt must be cleared")
			}
			if after.Email != save.Email || after.EmailVerified != tc.verified {
				t.Errorf("email=%q verified=%v, want %q %v", after.Email, after.EmailVerified, save.Email, tc.verified)
			}
			if tc.changeEmail {
				if after.ForgotPasswordCodeHash != "" {
					t.Errorf("ForgotPasswordCodeHash = %q, want empty when address changed", after.ForgotPasswordCodeHash)
				}
			} else {
				if after.ForgotPasswordCodeHash != resetHash {
					t.Errorf("ForgotPasswordCodeHash = %q, want %q when address unchanged", after.ForgotPasswordCodeHash, resetHash)
				}
			}
		})
	}
}
