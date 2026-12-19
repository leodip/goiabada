package recoverycode

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestLevel2Transitions(t *testing.T) {
	ctx, tx, db := t.Context(), &sql.Tx{}, datamocks.NewDatabase(t)
	methods := signinmethods.Default().Methods()
	registry, err := signinmethods.NewRegistry(append(methods, signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "key", AMRValues: []string{"hwk"}, FactorKinds: signinmethods.FactorPossession},
		Flow: signinmethods.Flow{AllowedLevels: signinmethods.Level2, Step: signinmethods.Step{State: "verify_key", Path: "/verify-key"},
			Held: func(u *record.User) bool { return u.PhoneNumberVerified }},
	})...)
	require.NoError(t, err)
	user := &record.User{ID: 7}
	set, err := NewSet()
	require.NoError(t, err)
	db.EXPECT().ReplaceUserRecoveryCodes(ctx, tx, user.ID, set.hashes).Return(nil).Once()
	db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID).Return(nil).Once()
	codes, err := EnsureOnFirstLevel2Tx(ctx, db, tx, registry, user, set)
	require.NoError(t, err)
	require.Len(t, codes, 10)

	// The other primary alone suffices both before adding OTP and after removing it.
	user.PhoneNumberVerified = true
	addOTP := func() {
		got, hookErr := EnsureOnFirstLevel2Tx(ctx, db, tx, registry, user, set)
		require.NoError(t, hookErr)
		assert.Empty(t, got)
	}
	addOTP()
	deleted, err := DeleteIfNoLevel2RemainsTx(ctx, db, tx, registry, user)
	require.NoError(t, err)
	assert.False(t, deleted)

	datamocks.ExpectRunInTransaction(db, tx)
	db.EXPECT().GetUserByIDForUpdate(ctx, tx, user.ID).Return(user, nil).Once()
	db.EXPECT().DeleteUserRecoveryCodes(ctx, tx, user.ID).Return(true, nil).Once()
	db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID).Return(nil).Once()
	_, deleted, err = Delete(ctx, db, user.ID)
	require.NoError(t, err)
	assert.True(t, deleted)
	addOTP() // Explicit deletion survives adding another method.

	user.PhoneNumberVerified = false
	db.EXPECT().DeleteUserRecoveryCodes(ctx, tx, user.ID).Return(false, nil).Once()
	db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID).Return(nil).Once()
	deleted, err = DeleteIfNoLevel2RemainsTx(ctx, db, tx, registry, user)
	require.NoError(t, err)
	assert.False(t, deleted, "nothing left to audit")
}

func TestLockoutAndRecreation(t *testing.T) {
	registry := signinmethods.Default()
	ctx, tx, db := t.Context(), &sql.Tx{}, datamocks.NewDatabase(t)
	user := &record.User{ID: 7, OTPEnabled: true, OTPConsecutiveFailures: 100}
	locked := *user
	locked.RecoveryCodeConsecutiveFailures = 99
	attempt := func(code string) RecoveryCodeResult {
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, user.ID).Return(&locked, nil).Once()
		result, err := UseRecoveryCode(ctx, db, user, code, registry, registry.DefaultPolicy())
		require.NoError(t, err)
		return result
	}
	hash := HashRecoveryCode("spent")
	db.EXPECT().TryUseUserRecoveryCode(ctx, tx, user.ID, hash).Return(false, nil).Once()
	db.EXPECT().UserRecoveryCodeExists(ctx, tx, user.ID, hash).Return(true, nil).Once()
	db.EXPECT().IncrementUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID).Return(true, nil).Once()
	result := attempt("spent")
	assert.True(t, result.Disabled)
	assert.Equal(t, RecoveryCodeReplayed, result.Outcome)
	locked.RecoveryCodeConsecutiveFailures = 100
	result = attempt("unused")
	assert.False(t, result.Disabled)
	assert.Equal(t, RecoveryCodeWrong, result.Outcome)

	datamocks.ExpectRunInTransaction(db, tx)
	db.EXPECT().GetUserByIDForUpdate(ctx, tx, user.ID).Return(&locked, nil).Once()
	db.EXPECT().CountUserRecoveryCodes(ctx, tx, user.ID).Return(0, nil).Once()
	db.On("ReplaceUserRecoveryCodes", ctx, tx, user.ID, mock.Anything).Return(nil).Once()
	db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID).Return(nil).Once()
	codes, _, replaced, err := CreateOrReplace(ctx, db, user)
	require.NoError(t, err)
	assert.False(t, replaced)
	require.Len(t, codes, 10)

	locked.RecoveryCodeConsecutiveFailures = 1
	db.EXPECT().TryUseUserRecoveryCode(ctx, tx, user.ID, HashRecoveryCode(codes[0])).Return(true, nil).Once()
	db.EXPECT().CountUnusedUserRecoveryCodes(ctx, tx, user.ID).Return(0, nil).Once()
	db.EXPECT().ClearUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID).Return(nil).Once()
	result = attempt(codes[0])
	assert.Equal(t, RecoveryCodeAccepted, result.Outcome)
	assert.Zero(t, result.Remaining)
}

// A code is looked up by its hash, and entry ignores case, spaces and hyphens, so every way a person
// may type or paste the code hashes to the same value (#257 decision 2). The expected value is the
// SHA-256 of the example code's 24 characters, worked out with sha256sum.
func TestHashRecoveryCode_IgnoresCaseSpacesAndHyphens(t *testing.T) {
	const want = "c6fc89366c85e65574ae4e7611c099de58437a2d479455bb7d15876a606c0472"

	for _, typed := range []string{
		"7kq2-m9xh-4trw-b3np-j6vd-egac",
		"7KQ2-M9XH-4TRW-B3NP-J6VD-EGAC",
		"7kq2m9xh4trwb3npj6vdegac",
		" 7kq2 m9xh 4trw b3np j6vd egac ",
		"7Kq2 - m9xH - 4trw-b3np-j6vd-egac\t",
	} {
		assert.Equal(t, want, HashRecoveryCode(typed), "%q", typed)
	}
	assert.NotEqual(t, want, HashRecoveryCode("7kq2-m9xh-4trw-b3np-j6vd-egab"), "another code is another hash")
}

// A recovery code typed in full-width, or with the digits of another script, is the code it spells
// (#662 decision 9): every decimal digit reads as its ASCII digit and a full-width Latin letter as
// its ordinary letter, before the hyphens and spaces are taken out as they always were. The
// expected value is the example code's hash above.
func TestHashRecoveryCode_ReadsFullWidthLettersAndTheDigitsOfAnyScript(t *testing.T) {
	const want = "c6fc89366c85e65574ae4e7611c099de58437a2d479455bb7d15876a606c0472"

	for _, typed := range []string{
		"7kq2-ｍ9xh-4trw-b3np-j6vd-egac",
		"７ｋｑ２-ｍ９ｘｈ-４ｔｒｗ-ｂ３ｎｐ-ｊ６ｖｄ-ｅｇａｃ",
		"７ＫＱ２-Ｍ９ＸＨ-４ＴＲＷ-Ｂ３ＮＰ-Ｊ６ＶＤ-ＥＧＡＣ",
		"٧kq٢-m٩xh-٤trw-b٣np-j٦vd-egac",
		"७kq२-m९xh-४trw-b३np-j६vd-egac",
		"　７ｋｑ２ ｍ９ｘｈ ４ｔｒｗ　ｂ３ｎｐ ｊ６ｖｄ ｅｇａｃ　",
	} {
		assert.Equal(t, want, HashRecoveryCode(typed), "%q", typed)
	}

	assert.NotEqual(t, want, HashRecoveryCode("７ｋｑ２-ｍ９ｘｈ-４ｔｒｗ-ｂ３ｎｐ-ｊ６ｖｄ-ｅｇａｂ"),
		"a wrong letter in full-width is another code")
}

// A hyphen between a code's groups may be typed as what a Japanese input method writes for the
// hyphen key, the full-width hyphen-minus in full-width mode and the long-vowel mark, full or half
// width, in kana mode, or as a dash or minus sign another keyboard or autocorrect writes; each is
// taken out as the hyphen is. The expected value is the example code's hash above.
func TestHashRecoveryCode_TakesOutEveryHyphenAPersonMayType(t *testing.T) {
	const want = "c6fc89366c85e65574ae4e7611c099de58437a2d479455bb7d15876a606c0472"

	for _, hyphen := range []string{
		"\uFF0D", // full-width hyphen-minus
		"\u30FC", // katakana-hiragana prolonged sound mark
		"\uFF70", // half-width katakana-hiragana prolonged sound mark
		"\u2010", // hyphen
		"\u2011", // non-breaking hyphen
		"\u2012", // figure dash
		"\u2013", // en dash
		"\u2014", // em dash
		"\u2015", // horizontal bar
		"\u2212", // minus sign
	} {
		typed := strings.Join([]string{"7kq2", "m9xh", "4trw", "b3np", "j6vd", "egac"}, hyphen)
		assert.Equal(t, want, HashRecoveryCode(typed), "%q", typed)
		assert.True(t, IsBlankRecoveryCode(hyphen+" "+hyphen), "%q alone is no code", hyphen)
	}
	assert.Equal(t, want, HashRecoveryCode("７ｋｑ２－ｍ９ｘｈ－４ｔｒｗ－ｂ３ｎｐ－ｊ６ｖｄ－ｅｇａｃ"),
		"a code typed wholly in full-width mode")
	assert.Equal(t, want, HashRecoveryCode("７ｋｑ２ーｍ９ｘｈー４ｔｒｗーｂ３ｎｐーｊ６ｖｄーｅｇａｃ"),
		"a code in full-width letters with its hyphens typed in kana mode")

	// Only hyphens are taken out: another mark between the groups, or a wrong letter beside a
	// full-width hyphen, is another code.
	assert.NotEqual(t, want, HashRecoveryCode("7kq2_m9xh_4trw_b3np_j6vd_egac"))
	assert.NotEqual(t, want, HashRecoveryCode("7kq2〜m9xh〜4trw〜b3np〜j6vd〜egac"), "the wave dash is not a hyphen")
	assert.NotEqual(t, want, HashRecoveryCode("７ｋｑ２－ｍ９ｘｈ－４ｔｒｗ－ｂ３ｎｐ－ｊ６ｖｄ－ｅｇａｂ"),
		"a wrong letter beside full-width hyphens is another code")
}
