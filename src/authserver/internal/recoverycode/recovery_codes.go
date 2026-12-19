// Package recoverycode manages single-use Level 2 fallback codes for an account.
package recoverycode

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"unicode"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/typedcode"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
)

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

// RecoveryCodeOutcome is what checking a recovery code concluded.
type RecoveryCodeOutcome int

const (
	// RecoveryCodeWrong is the zero value on purpose, so a result nobody filled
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
	Disabled  bool // true only on the refusal that disabled this set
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
	IncrementUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	ClearUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error
}

// UseRecoveryCode serializes verification with changes of set by taking the user row first.
// Recheck the caller’s effective policy against the locked holdings.
// A replay and a wrong code count equally. Only the audit distinguishes them.
func UseRecoveryCode(ctx context.Context, db RecoveryCodeDatabase, user *record.User, code string,
	registry *signinmethods.Registry, policy signinmethods.LevelPolicy) (RecoveryCodeResult, error) {
	var result RecoveryCodeResult
	if !registry.HoldsAnyAtLevelWithPolicy(policy, signinmethods.Level2, user) {
		return result, nil
	}

	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		current, err := db.GetUserByIDForUpdate(ctx, tx, user.ID)
		if err != nil {
			return err
		}
		if !registry.HoldsAnyAtLevelWithPolicy(policy, signinmethods.Level2, current) {
			result = RecoveryCodeResult{}
			return nil
		}
		result, err = verifyLocked(ctx, db, tx, current, code)
		return err
	})
	if err != nil {
		return RecoveryCodeResult{}, err
	}
	return result, nil
}

// UseRecoveryCodeTx verifies a code for account deletion under the caller's user row lock.
// Any registered second factor qualifies here, independent of sign-in policy.
// Commit a refusal to record its failure. A successful claim rolls back with the caller's write.
func UseRecoveryCodeTx(ctx context.Context, db RecoveryCodeDatabase, tx *sql.Tx, current *record.User, code string) (RecoveryCodeResult, error) {
	if !signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, current) {
		return RecoveryCodeResult{}, nil
	}
	return verifyLocked(ctx, db, tx, current, code)
}

// verifyLocked applies the shared counter and claim after the caller checks the locked holdings.
func verifyLocked(ctx context.Context, db RecoveryCodeDatabase, tx *sql.Tx, current *record.User, code string) (RecoveryCodeResult, error) {
	var result RecoveryCodeResult
	if current.RecoveryCodeConsecutiveFailures >= record.RecoveryCodeConsecutiveFailureLimit {
		return result, nil
	}
	result.Current = current
	hash := HashRecoveryCode(code)
	used, err := db.TryUseUserRecoveryCode(ctx, tx, current.ID, hash)
	if err != nil {
		return result, err
	}
	if !used {
		replay, lookupErr := db.UserRecoveryCodeExists(ctx, tx, current.ID, hash)
		if lookupErr != nil {
			return RecoveryCodeResult{}, lookupErr
		}
		if replay {
			result.Outcome = RecoveryCodeReplayed
		}
		result.Disabled, err = db.IncrementUserRecoveryCodeConsecutiveFailures(ctx, tx, current.ID)
		return result, err
	}
	if current.RecoveryCodeConsecutiveFailures != 0 {
		if err = db.ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, current.ID); err != nil {
			return result, err
		}
	}
	result.Outcome = RecoveryCodeAccepted
	result.Remaining, err = db.CountUnusedUserRecoveryCodes(ctx, tx, current.ID)
	return result, err
}

// IsBlankRecoveryCode reports whether stripping spaces and hyphens leaves no code.
func IsBlankRecoveryCode(code string) bool { return normalizeRecoveryCode(code) == "" }

type SetWriter interface {
	ReplaceUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, hashes []string) error
	ClearUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error
}

type SetDeleter interface {
	DeleteUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	ClearUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error
}

// Set is drawn before a retryable transaction so every attempt installs the same hashes.
type Set struct{ codes, hashes []string }

func NewSet() (*Set, error) {
	codes, hashes, err := newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	return &Set{codes: codes, hashes: hashes}, nil
}

func (set *Set) install(ctx context.Context, db SetWriter, tx *sql.Tx, userID int64) error {
	if err := db.ReplaceUserRecoveryCodes(ctx, tx, userID, set.hashes); err != nil {
		return err
	}
	return db.ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, userID)
}

// EnsureOnFirstLevel2Tx takes the pre-enrollment snapshot guarded by the caller's
// generation check. Adding another primary leaves even a deliberately absent set alone.
func EnsureOnFirstLevel2Tx(ctx context.Context, db SetWriter, tx *sql.Tx, registry *signinmethods.Registry, before *record.User, set *Set) ([]string, error) {
	if registry.HoldsAnyRegisteredAtLevel(signinmethods.Level2, before) {
		return nil, nil
	}
	if err := set.install(ctx, db, tx, before.ID); err != nil {
		return nil, err
	}
	return set.codes, nil
}

// DeleteIfNoLevel2RemainsTx checks the post-removal holdings under the same user lock.
func DeleteIfNoLevel2RemainsTx(ctx context.Context, db SetDeleter, tx *sql.Tx, registry *signinmethods.Registry, after *record.User) (bool, error) {
	if registry.HoldsAnyRegisteredAtLevel(signinmethods.Level2, after) {
		return false, nil
	}
	return DeleteTx(ctx, db, tx, after.ID)
}

type lockingDatabase interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// ErrPasswordChanged means the password verified before the transaction is no longer current.
var ErrPasswordChanged = errors.New("the password changed before the recovery code update")

// Compare under the lock on every attempt, keeping password verification outside the transaction.
func lockOwner(ctx context.Context, db lockingDatabase, tx *sql.Tx, verified *record.User) (*record.User, error) {
	current, err := db.GetUserByIDForUpdate(ctx, tx, verified.ID)
	if err != nil || current == nil {
		return nil, err
	}
	if current.PasswordHash != verified.PasswordHash {
		return nil, ErrPasswordChanged
	}
	return current, nil
}

type CreateDatabase interface {
	lockingDatabase
	SetWriter
	CountUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
}

// CreateOrReplace returns no codes if the locked user no longer holds a primary.
// A fully spent set still counts as a replacement.
func CreateOrReplace(ctx context.Context, db CreateDatabase, user *record.User) (codes []string, current *record.User, replaced bool, err error) {
	set, err := NewSet()
	if err != nil {
		return nil, nil, false, err
	}
	err = db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		codes, current, replaced = nil, nil, false
		row, readErr := lockOwner(ctx, db, tx, user)
		if readErr != nil {
			return readErr
		}
		if !signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, row) {
			return nil
		}
		total, countErr := db.CountUserRecoveryCodes(ctx, tx, user.ID)
		if countErr != nil {
			return countErr
		}
		if writeErr := set.install(ctx, db, tx, user.ID); writeErr != nil {
			return writeErr
		}
		codes, current, replaced = set.codes, row, total > 0
		return nil
	})
	if err != nil {
		return nil, nil, false, err
	}
	return codes, current, replaced, nil
}

type DeleteDatabase interface {
	lockingDatabase
	SetDeleter
}

// Delete removes the current set without changing sessions or Level2Generation.
func Delete(ctx context.Context, db DeleteDatabase, user *record.User) (current *record.User, deleted bool, err error) {
	err = db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		deleted = false
		var txErr error
		current, txErr = lockOwner(ctx, db, tx, user)
		if txErr != nil || current == nil {
			return txErr
		}
		// A stale explicit delete leaves even a nonzero failure count alone.
		deleted, txErr = db.DeleteUserRecoveryCodes(ctx, tx, user.ID)
		if txErr == nil && deleted {
			txErr = db.ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID)
		}
		return txErr
	})
	if err != nil {
		return nil, false, err
	}
	return current, deleted, nil
}

// DeleteTx requires the caller to hold the user's row. Only an actual deletion earns an audit.
func DeleteTx(ctx context.Context, db SetDeleter, tx *sql.Tx, userID int64) (bool, error) {
	deleted, err := db.DeleteUserRecoveryCodes(ctx, tx, userID)
	if err != nil {
		return false, err
	}
	if err = db.ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, userID); err != nil {
		return false, err
	}
	return deleted, nil
}
