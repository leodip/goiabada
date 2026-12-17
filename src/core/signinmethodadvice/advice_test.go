package signinmethodadvice

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanonicalKinds(t *testing.T) {
	got := CanonicalKinds()
	require.Equal(t, []string{KindKnowledge, KindPossession, KindInherence}, got)

	// Defensive copy.
	got[0] = "tampered"
	assert.Equal(t, []string{KindKnowledge, KindPossession, KindInherence}, CanonicalKinds())
}

func TestEvaluate(t *testing.T) {
	pwd := Method{
		ID:                 MethodIDPassword,
		Kinds:              []string{KindKnowledge},
		AllowedLevels:      []int{1},
		RequiresEnrollment: true,
		Needs:              []string{},
		Available:          true,
	}
	otp := Method{
		ID:                 "otp",
		Kinds:              []string{KindPossession},
		AllowedLevels:      []int{2},
		RequiresEnrollment: true,
		Needs:              []string{},
		Available:          true,
	}
	recovery := Method{
		ID:                 "recovery_code",
		Kinds:              []string{KindPossession},
		AllowedLevels:      []int{2},
		RequiresEnrollment: true,
		FallbackOf:         "otp",
		Needs:              []string{},
		Available:          true,
	}
	passkey := Method{
		ID:                 "passkey",
		Kinds:              []string{KindPossession, KindInherence},
		AllowedLevels:      []int{1, 2},
		RequiresEnrollment: true,
		Needs:              []string{NeedJavaScript},
		Available:          true,
	}
	emailCode := Method{
		ID:                 "email_code",
		Kinds:              []string{KindPossession},
		AllowedLevels:      []int{1, 2},
		RequiresEnrollment: false,
		Needs:              []string{NeedEmailDelivery, NeedEmailAddress},
		Available:          true,
	}
	emailCodeUnavailable := Method{
		ID:                 "email_code",
		Kinds:              []string{KindPossession},
		AllowedLevels:      []int{1, 2},
		RequiresEnrollment: false,
		Needs:              []string{NeedEmailDelivery, NeedEmailAddress},
		Available:          false,
	}
	smsCode := Method{
		ID:                 "sms_code",
		Kinds:              []string{KindPossession},
		AllowedLevels:      []int{1, 2},
		RequiresEnrollment: false,
		Needs:              []string{NeedVerifiedPhone},
		Available:          true,
	}
	jsOnly := Method{
		ID:                 "js_only",
		Kinds:              []string{KindInherence},
		AllowedLevels:      []int{1},
		RequiresEnrollment: false,
		Needs:              []string{NeedJavaScript},
		Available:          true,
	}
	unrestricted := Method{
		ID:                 "open_ticket",
		Kinds:              []string{KindInherence},
		AllowedLevels:      []int{1},
		RequiresEnrollment: false,
		Needs:              []string{NeedEmailDelivery},
		Available:          true,
	}
	l2Knowledge := Method{
		ID:                 "pin_l2",
		Kinds:              []string{KindKnowledge},
		AllowedLevels:      []int{2},
		RequiresEnrollment: true,
		Needs:              []string{},
		Available:          true,
	}
	l2Multi := Method{
		ID:                 "smartcard_l2",
		Kinds:              []string{KindInherence, KindKnowledge, KindPossession},
		AllowedLevels:      []int{2},
		RequiresEnrollment: true,
		Needs:              []string{},
		Available:          true,
	}

	t.Run("default password and otp produces only password-only hint", func(t *testing.T) {
		res := Evaluate([]Method{pwd, otp, recovery}, []string{"pwd"}, []string{"otp"})
		require.NotNil(t, res.Hints)
		require.NotNil(t, res.Warnings)
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		}, res.Hints)
		assert.Empty(t, res.Warnings)
	})

	t.Run("unrestricted level-1 alternative clears restricted_level1 hint and warning", func(t *testing.T) {
		res := Evaluate([]Method{pwd, unrestricted, otp}, []string{"pwd", "open_ticket"}, []string{"otp"})
		assert.Empty(t, res.Hints)
		assert.Empty(t, res.Warnings)
	})

	t.Run("non-password restricted level-1 produces warning instead of hint", func(t *testing.T) {
		cases := []struct {
			name   string
			method Method
		}{
			{"enrollment and javascript", passkey},
			{"email address account prerequisite", emailCode},
			{"verified phone account prerequisite", smsCode},
			{"javascript browser need alone", jsOnly},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := Evaluate([]Method{tc.method, l2Knowledge}, []string{tc.method.ID}, []string{"pin_l2"})
				assert.Empty(t, res.Hints)
				assert.Equal(t, []Advice{
					{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
				}, res.Warnings)
			})
		}
	})

	t.Run("mixed restrictions at level 1 produce single warning and no hint", func(t *testing.T) {
		res := Evaluate([]Method{pwd, emailCode, smsCode, jsOnly, otp}, []string{"pwd", "email_code", "js_only"}, []string{"otp"})
		assert.Empty(t, res.Hints)
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
			{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindPossession}},
		}, res.Warnings)
	})

	t.Run("unavailable level-1 choice excluded leaving password-only hint", func(t *testing.T) {
		res := Evaluate([]Method{pwd, emailCodeUnavailable, otp}, []string{"email_code", "pwd"}, []string{"otp"})
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		}, res.Hints)
		assert.Empty(t, res.Warnings)
	})

	t.Run("empty or all-unavailable level 1 emits no restricted_level1 advice", func(t *testing.T) {
		res := Evaluate([]Method{emailCodeUnavailable, otp}, []string{"email_code"}, []string{"otp"})
		require.NotNil(t, res.Hints)
		require.NotNil(t, res.Warnings)
		assert.Empty(t, res.Hints)
		assert.Empty(t, res.Warnings)
	})

	t.Run("shared factor kinds emitted once at level 2 in canonical order", func(t *testing.T) {
		res := Evaluate(
			[]Method{pwd, passkey, l2Multi},
			[]string{"passkey", "pwd"},
			[]string{"smartcard_l2"},
		)
		assert.Empty(t, res.Hints)
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
			{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindKnowledge, KindPossession, KindInherence}},
		}, res.Warnings)
	})

	t.Run("multi-kind standalone method overlaps with single-kind level-2 method", func(t *testing.T) {
		res := Evaluate([]Method{passkey, otp}, []string{"passkey"}, []string{"otp"})
		assert.Empty(t, res.Hints)
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
			{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindPossession}},
		}, res.Warnings)
	})

	t.Run("both-level placement of same method produces overlap warning", func(t *testing.T) {
		res := Evaluate([]Method{pwd, passkey}, []string{"passkey"}, []string{"passkey"})
		assert.Empty(t, res.Hints)
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
			{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindPossession, KindInherence}},
		}, res.Warnings)
	})

	t.Run("unrestricted level 1 with overlapping level 2 produces only shared_factor_kind warning", func(t *testing.T) {
		res := Evaluate([]Method{unrestricted, passkey}, []string{"open_ticket"}, []string{"passkey"})
		assert.Empty(t, res.Hints)
		assert.Equal(t, []Advice{
			{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindInherence}},
		}, res.Warnings)
	})

	t.Run("fallback IDs passed directly are ignored", func(t *testing.T) {
		res := Evaluate([]Method{pwd, otp, recovery}, []string{"pwd"}, []string{"recovery_code"})
		assert.Equal(t, []Advice{
			{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		}, res.Hints)
		assert.Empty(t, res.Warnings)
	})
}

func TestNewWarningsAndConfirmation(t *testing.T) {
	restrictedL1 := Advice{Code: CodeRestrictedLevel1, Level: 1, Kinds: []string{}}
	sharedKnowledge := Advice{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindKnowledge}}
	sharedPossession := Advice{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindPossession}}
	sharedBoth := Advice{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindKnowledge, KindPossession}}

	tests := []struct {
		name        string
		saved       []Advice
		proposed    []Advice
		wantNew     []Advice
		wantConfirm bool
	}{
		{
			name:        "no warnings either side",
			saved:       []Advice{},
			proposed:    []Advice{},
			wantNew:     []Advice{},
			wantConfirm: false,
		},
		{
			name:        "new restricted_level1 warning requires confirmation",
			saved:       []Advice{},
			proposed:    []Advice{restrictedL1},
			wantNew:     []Advice{restrictedL1},
			wantConfirm: true,
		},
		{
			name:        "existing restricted_level1 warning requires no confirmation",
			saved:       []Advice{restrictedL1},
			proposed:    []Advice{restrictedL1},
			wantNew:     []Advice{},
			wantConfirm: false,
		},
		{
			name:        "new shared_factor_kind requires confirmation",
			saved:       []Advice{},
			proposed:    []Advice{sharedPossession},
			wantNew:     []Advice{sharedPossession},
			wantConfirm: true,
		},
		{
			name:        "newly added shared kind requires confirmation with only added kind",
			saved:       []Advice{sharedKnowledge},
			proposed:    []Advice{sharedBoth},
			wantNew:     []Advice{sharedPossession},
			wantConfirm: true,
		},
		{
			name:        "removing a shared kind requires no confirmation",
			saved:       []Advice{sharedBoth},
			proposed:    []Advice{sharedPossession},
			wantNew:     []Advice{},
			wantConfirm: false,
		},
		{
			name:        "same shared kinds after reorder requires no confirmation",
			saved:       []Advice{sharedBoth},
			proposed:    []Advice{{Code: CodeSharedFactorKind, Level: 2, Kinds: []string{KindPossession, KindKnowledge}}},
			wantNew:     []Advice{},
			wantConfirm: false,
		},
		{
			name:        "restoring defaults clears warnings and requires no confirmation",
			saved:       []Advice{restrictedL1, sharedBoth},
			proposed:    []Advice{},
			wantNew:     []Advice{},
			wantConfirm: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NewWarnings(tc.saved, tc.proposed)
			require.NotNil(t, got)
			assert.Equal(t, tc.wantNew, got)
			assert.Equal(t, tc.wantConfirm, RequiresConfirmation(tc.saved, tc.proposed))
		})
	}
}

func TestLevelFieldPointer_AndLevelFromFieldPointer(t *testing.T) {
	assert.Equal(t, "/level1", LevelFieldPointer(1))
	assert.Equal(t, "/level2", LevelFieldPointer(2))
	assert.Empty(t, LevelFieldPointer(0))
	assert.Empty(t, LevelFieldPointer(3))

	for _, tc := range []struct {
		pointer   string
		wantLevel int
		wantOK    bool
	}{
		{pointer: "/level1", wantLevel: 1, wantOK: true},
		{pointer: "/level1/0", wantLevel: 1, wantOK: true},
		{pointer: "/level1/12", wantLevel: 1, wantOK: true},
		{pointer: "/level2", wantLevel: 2, wantOK: true},
		{pointer: "/level2/0", wantLevel: 2, wantOK: true},
		{pointer: "/level2/3", wantLevel: 2, wantOK: true},
		{pointer: "", wantLevel: 0, wantOK: false},
		{pointer: "/level3", wantLevel: 0, wantOK: false},
		{pointer: "/level10", wantLevel: 0, wantOK: false},
		{pointer: "level1", wantLevel: 0, wantOK: false},
	} {
		t.Run(tc.pointer, func(t *testing.T) {
			got, ok := LevelFromFieldPointer(tc.pointer)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantLevel, got)
		})
	}
}
