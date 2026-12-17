package otpcredential

import (
	"context"
	"crypto/rand"
	"database/sql"
	"strings"
	"unicode"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/typedcode"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
)

// Recovery codes (#257 decisions 1 and 2) come with the authenticator: Establish creates a set in
// the transaction that installs one, and RemoveTx deletes it in the transaction that removes one.
// They live here rather than in a package of their own because they share the authenticator's
// lifecycle and its transactions, which is what this package owns.
//
// A code is 24 characters of the Crockford base32 alphabet in lower case, which leaves out i, l, o
// and u, drawn from crypto/rand: 120 bits. It is shown in six groups of four,
// 7kq2-m9xh-4trw-b3np-j6vd-egac, and stored as the SHA-256 of its 24 characters, in hex. At 120
// bits NIST SP 800-63B-4 section 3.1.2.2 asks only that a look-up secret be stored hashed with an
// approved function, so checking one is one indexed lookup, with no salt and no password hash.

const (
	// RecoveryCodeSetSize is how many codes a set holds.
	RecoveryCodeSetSize = 10

	// recoveryCodeAlphabet is Crockford's base32 alphabet, lower case: 32 symbols, so each is
	// exactly 5 bits of a random byte.
	recoveryCodeAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	recoveryCodeLength   = 24
	recoveryCodeGroup    = 4
)

// HashRecoveryCode is the stored form of a code as a person typed it: the SHA-256, in lowercase
// hex, of the code with spaces and hyphens taken out and letters lowered, so entry ignores case,
// spaces and hyphens (#257 decision 2), and with its digits in any script and its full-width Latin
// letters read as ASCII ones, so a code typed in full-width is the code it spells (#662 decision
// 9). Anything else typed, a mistyped letter included, hashes to a value no set holds.
func HashRecoveryCode(code string) string {
	return hashutil.HashString(normalizeRecoveryCode(code))
}

// normalizeRecoveryCode drops every hyphen, as isRecoveryCodeHyphen reads one, and every kind of
// space, a pasted tab or line break included, reads digits and full-width Latin letters as ASCII
// ones, and lowers the rest.
func normalizeRecoveryCode(code string) string {
	return strings.Map(func(r rune) rune {
		if isRecoveryCodeHyphen(r) || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, strings.ToLower(typedcode.DigitsAndLatin(code)))
}

// isRecoveryCodeHyphen reports whether r is a hyphen as a person may type one between a code's
// groups: the hyphen itself; what a Japanese input method types for the hyphen key, the full-width
// hyphen-minus in full-width mode and the long-vowel mark, full or half width, in kana mode; and the
// dashes and minus sign other keyboards and autocorrect put in its place. No code holds any of them,
// so taking one out only ever reads a code as the code it would be without it.
func isRecoveryCodeHyphen(r rune) bool {
	switch r {
	case '-', '\uFF0D', '\u30FC', '\uFF70', '\u2212':
		return true
	}
	return r >= '\u2010' && r <= '\u2015'
}

// newRecoveryCodes draws a set of codes, as shown, and their hashes, as stored, index for index.
func newRecoveryCodes() (codes []string, hashes []string, err error) {
	codes = make([]string, 0, RecoveryCodeSetSize)
	hashes = make([]string, 0, RecoveryCodeSetSize)
	seen := make(map[string]bool, RecoveryCodeSetSize)
	for len(codes) < RecoveryCodeSetSize {
		code, err := newRecoveryCode()
		if err != nil {
			return nil, nil, err
		}
		// A repeat at 120 bits is as good as impossible; drawing again keeps the set's ten codes
		// distinct, which the table's key on the pair requires, rather than leaving that to chance.
		if seen[code] {
			continue
		}
		seen[code] = true
		codes = append(codes, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return codes, hashes, nil
}

// newRecoveryCode draws one code from crypto/rand and formats it in groups.
func newRecoveryCode() (string, error) {
	random := make([]byte, recoveryCodeLength)
	if _, err := rand.Read(random); err != nil {
		return "", errs.Wrap(err, "unable to draw a recovery code")
	}

	var b strings.Builder
	b.Grow(recoveryCodeLength + recoveryCodeLength/recoveryCodeGroup - 1)
	for i, r := range random {
		if i > 0 && i%recoveryCodeGroup == 0 {
			b.WriteByte('-')
		}
		// 256 is a multiple of 32, so the low five bits of a uniform byte are uniform.
		b.WriteByte(recoveryCodeAlphabet[r&0x1f])
	}
	return b.String(), nil
}

// RecoveryCodeOutcome is what checking a recovery code at sign-in concluded.
type RecoveryCodeOutcome int

const (
	// RecoveryCodeWrong is the zero value on purpose, as OutcomeWrong is: a result nobody filled
	// in refuses. A code no set of the user's holds, one of a replaced set included.
	RecoveryCodeWrong RecoveryCodeOutcome = iota
	// RecoveryCodeAccepted is a code of the user's set, unused until this call claimed it. It is
	// the only outcome a caller may treat as a verified second factor.
	RecoveryCodeAccepted
	// RecoveryCodeReplayed is a code of the user's current set that was already used. The
	// submitter is told what a wrong code gets; the caller audits it as a replay (#257 decisions 6
	// and 10).
	RecoveryCodeReplayed
)

// RecoveryCodeResult is the outcome and, on RecoveryCodeAccepted, how many of the set's codes are
// left unused after it, which the caller audits, and the user's row as the claim's transaction
// read it under the row's lock, which the recovery-code notice addresses (#737).
type RecoveryCodeResult struct {
	Outcome   RecoveryCodeOutcome
	Remaining int
	Current   *record.User
}

// RecoveryCodeDatabase is what UseRecoveryCode reads and writes. data.Database satisfies it.
type RecoveryCodeDatabase interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	TryUseUserRecoveryCode(ctx context.Context, tx *sql.Tx, userID int64, codeHash string) (bool, error)
	UserRecoveryCodeExists(ctx context.Context, tx *sql.Tx, userID int64, codeHash string) (bool, error)
	CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
}

// UseRecoveryCode checks a recovery code, as the user typed it, against user's set and claims it:
// one conditional write, so of two submissions of one code exactly one is accepted (#257 decision
// 3). A user with no authenticator has no codes, so their code is wrong before anything is read.
//
// It leaves the authenticator as it is, whatever the outcome (#257 decisions 4 and 6): the
// consecutive-failure count is not read, not advanced by a refusal and not cleared by an
// acceptance, so a recovery code still signs in while the authenticator is disabled, which is the
// self-service way out of the disable, and the authenticator stays disabled until it is rebound.
// At 120 bits a code needs no failure count of its own; the caller charges a refusal to the otp
// rate tier, the budget an authenticator code spends.
//
// A refused claim is looked up once more, to tell a used code of the current set, which the caller
// audits as a replay, from a wrong one. The submitter is told the same for both.
//
// The claim and the count of codes left run in one transaction that takes the user's row first,
// the order a removal and a new set take the row and the codes in, so an accepted code answers the
// account as it stood when the claim committed: the address its notice goes to is that row's, not
// one user read before (#737).
//
// The caller records the claim against the generation of the authenticator user was read with: the
// codes are deleted in the removal's transaction and the generation moves with it, so a code
// accepted from a set whose authenticator is removed meanwhile stands for nothing at
// /auth/completed (signinmethods.Level2Evidence).
func UseRecoveryCode(ctx context.Context, db RecoveryCodeDatabase, user *record.User, code string) (RecoveryCodeResult, error) {
	if !user.OTPEnabled {
		return RecoveryCodeResult{Outcome: RecoveryCodeWrong}, nil
	}

	codeHash := HashRecoveryCode(code)
	// Safe to rerun: used, remaining and current are the committing attempt's.
	var used bool
	var remaining int
	var current *record.User
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		used, remaining, current = false, 0, nil
		var txErr error
		if current, txErr = db.GetUserByIDForUpdate(ctx, tx, user.ID); txErr != nil {
			return txErr
		}
		if used, txErr = db.TryUseUserRecoveryCode(ctx, tx, user.ID, codeHash); txErr != nil || !used {
			return txErr
		}
		remaining, txErr = db.CountUnusedUserRecoveryCodes(ctx, tx, user.ID)
		return txErr
	})
	if err != nil {
		return RecoveryCodeResult{}, err
	}
	if !used {
		exists, lookupErr := db.UserRecoveryCodeExists(ctx, nil, user.ID, codeHash)
		if lookupErr != nil {
			return RecoveryCodeResult{}, lookupErr
		}
		if exists {
			return RecoveryCodeResult{Outcome: RecoveryCodeReplayed}, nil
		}
		return RecoveryCodeResult{Outcome: RecoveryCodeWrong}, nil
	}
	return RecoveryCodeResult{Outcome: RecoveryCodeAccepted, Remaining: remaining, Current: current}, nil
}

// IsBlankRecoveryCode reports whether code holds nothing once spaces and hyphens are taken out: a
// form submitted with no code, which is asked for one rather than refused.
func IsBlankRecoveryCode(code string) bool {
	return normalizeRecoveryCode(code) == ""
}

// ReplaceRecoveryCodesDatabase is what ReplaceRecoveryCodes reads and writes. data.Database
// satisfies it.
type ReplaceRecoveryCodesDatabase interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	ReplaceUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, codeHashes []string) error
}

// ReplaceRecoveryCodes gives the user a new set of recovery codes, which replaces the set they had,
// used and unused codes alike, and answers it as shown, with the user's row as read under the lock
// the replacement held, which the notice of the new set addresses (#737); replaced is false, with
// nothing written, when the user has no authenticator by the time the write lands (#257 decision 8).
//
// The user's row is taken first and read again under the lock, the order a removal takes it in
// (RemoveTx's first write is to that row), so a removal committed meanwhile is seen and no set is
// stored for a user whose codes it deleted, and one arriving later deletes the new set.
//
// Only the set changes. The authenticator, the OTP configuration generation and the user's
// sessions are left as they are, since the second factor itself did not change. A sign-in that
// accepted a code of the old set spent it before the replacement, so it stands whether it has
// reached /auth/completed yet or not; refusing it in flight alone would end nothing, since one that
// went straight on keeps its session. Changing the password advances auth_state_generation, which
// ends both.
func ReplaceRecoveryCodes(ctx context.Context, db ReplaceRecoveryCodesDatabase, user *record.User) (codes []string, current *record.User, replaced bool, err error) {
	// Drawn before the transaction opens, so a deadlocked attempt's rerun stores the same set it
	// returns rather than a set nobody was shown.
	codes, codeHashes, err := newRecoveryCodes()
	if err != nil {
		return nil, nil, false, err
	}

	err = db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		replaced = false
		var readErr error
		current, readErr = db.GetUserByIDForUpdate(ctx, tx, user.ID)
		if readErr != nil {
			return readErr
		}
		if current == nil || !current.OTPEnabled {
			return nil
		}
		if writeErr := db.ReplaceUserRecoveryCodes(ctx, tx, user.ID, codeHashes); writeErr != nil {
			return writeErr
		}
		replaced = true
		return nil
	})
	if err != nil {
		return nil, nil, false, err
	}
	if !replaced {
		return nil, nil, false, nil
	}
	return codes, current, true, nil
}
