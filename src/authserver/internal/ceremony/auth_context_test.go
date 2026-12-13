package ceremony

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHasPromptValue_EmptyPrompt(t *testing.T) {
	ac := NewAuthContext(Request{Prompt: ""})

	assert.False(t, ac.HasPromptValue("login"))
	assert.False(t, ac.HasPromptValue("none"))
	assert.False(t, ac.HasPromptValue("consent"))
}

func TestHasPromptValue_SingleValue_Match(t *testing.T) {
	ac := NewAuthContext(Request{Prompt: "login"})

	assert.True(t, ac.HasPromptValue("login"))
	assert.False(t, ac.HasPromptValue("none"))
	assert.False(t, ac.HasPromptValue("consent"))
}

func TestHasPromptValue_PartialMatch_ShouldNotMatch(t *testing.T) {
	ac := NewAuthContext(Request{Prompt: "login"})

	// "log" is a substring of "login" but shouldn't match
	assert.False(t, ac.HasPromptValue("log"))
	assert.False(t, ac.HasPromptValue("ogin"))
}

func TestHasPromptValue_CaseSensitive(t *testing.T) {
	ac := NewAuthContext(Request{Prompt: "login"})

	assert.True(t, ac.HasPromptValue("login"))
	assert.False(t, ac.HasPromptValue("LOGIN"))
	assert.False(t, ac.HasPromptValue("Login"))
}

func TestHasPromptValue_WhitespaceHandling(t *testing.T) {
	// The shared splitter handles multiple spaces correctly
	ac := NewAuthContext(Request{Prompt: "login  consent"})

	assert.True(t, ac.HasPromptValue("login"))
	assert.True(t, ac.HasPromptValue("consent"))
}

// / HasPromptValue reads the stored prompt with the splitter every space-delimited parameter is read
// with (#244), so it agrees with ValidatePrompt, which normalized what it reads, and with the
// handler's silence test. Only a space separates: a tab, a newline or a no-break space joins two
// words into one value that is neither, and nothing is trimmed off a value's edges.
func TestHasPromptValue_SharedSeparators(t *testing.T) {
	testCases := []struct {
		name   string
		prompt string
		value  string
		want   bool
	}{
		{"a space separates, the first word", "login consent", "login", true},
		{"a space separates, the second word", "login consent", "consent", true},
		{"a tab does not separate", "login\tconsent", "consent", false},
		{"a newline does not separate", "login\nconsent", "login", false},
		{"a form feed does not separate", "login\fconsent", "consent", false},
		{"a carriage return does not separate", "login\rconsent", "login", false},
		{"a no-break space does not separate, the first word", "login\u00a0consent", "login", false},
		{"a no-break space does not separate, the second word", "login\u00a0consent", "consent", false},
		{"a vertical tab does not separate", "login\vconsent", "login", false},
		{"a next-line character does not separate", "login\u0085consent", "consent", false},
		{"a value padded with a no-break space is not that value", "login\u00a0", "login", false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := NewAuthContext(Request{Prompt: tc.prompt})

			assert.Equal(t, tc.want, ac.HasPromptValue(tc.value))
		})
	}
}

// =============================================================================
// Tests for GetTargetACRLevel / parseACRValuesFromAuthorizeRequest
//
// The target ACR level is what decides whether OTP is required for a request:
// authflow's Level1Completion and Level2Selection and handler_auth_completed.go
// all branch on it. Per OIDC, acr_values is a space-separated list in order of
// preference, so the FIRST recognized value wins. A regression that picked a
// different element, or that failed to ignore unknown values, would silently
// change whether two-factor authentication is enforced.
// =============================================================================

// The nine (requested, client default) pairs. A request can raise the authentication level and
// never lower it, so the target is the higher of the first recognized acr_values entry and the
// client's configured level.
//
// The grid is explicit rather than derived, because the two halves fail in opposite directions and
// a derived expectation would hide one of them: see the "keep this" notes on the step-up rows.
func TestGetTargetACRLevel_SingleValue(t *testing.T) {
	testCases := []struct {
		name          string
		acrValues     string
		clientDefault record.ACRLevel
		want          record.ACRLevel
		note          string
	}{
		{
			name:          "level1 requested at a level1 client",
			acrValues:     "urn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
			note:          "at the floor",
		},
		{
			name:          "level1 requested at a level2_optional client is raised",
			acrValues:     "urn:goiabada:level1",
			clientDefault: record.ACRLevel2Optional,
			want:          record.ACRLevel2Optional,
			note:          "clamped",
		},
		{
			name:          "level1 requested at a level2_mandatory client is raised",
			acrValues:     "urn:goiabada:level1",
			clientDefault: record.ACRLevel2Mandatory,
			want:          record.ACRLevel2Mandatory,
			// This row is the defect itself: before the floor existed, appending
			// &acr_values=urn:goiabada:level1 to the authorization URL turned off the second
			// factor of a client configured to demand one (#240).
			note: "clamped, the bypass",
		},
		{
			name:          "level2_optional requested at a level1 client is honoured",
			acrValues:     "urn:goiabada:level2_optional",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel2Optional,
			// KEEP THIS ROW. It, and the two below it, are the regression guard against
			// implementing the floor as "the client default always wins". That mistake leaves
			// step-up broken while every clamped row above still passes, so nothing else here
			// would notice it.
			note: "step-up preserved",
		},
		{
			name:          "level2_optional requested at a level2_optional client",
			acrValues:     "urn:goiabada:level2_optional",
			clientDefault: record.ACRLevel2Optional,
			want:          record.ACRLevel2Optional,
			note:          "at the floor",
		},
		{
			name:          "level2_optional requested at a level2_mandatory client is raised",
			acrValues:     "urn:goiabada:level2_optional",
			clientDefault: record.ACRLevel2Mandatory,
			want:          record.ACRLevel2Mandatory,
			note:          "clamped",
		},
		{
			name:          "level2_mandatory requested at a level1 client is honoured",
			acrValues:     "urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel2Mandatory,
			note:          "step-up preserved, see the KEEP note above",
		},
		{
			name:          "level2_mandatory requested at a level2_optional client is honoured",
			acrValues:     "urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel2Optional,
			want:          record.ACRLevel2Mandatory,
			note:          "step-up preserved, see the KEEP note above",
		},
		{
			name:          "level2_mandatory requested at a level2_mandatory client",
			acrValues:     "urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel2Mandatory,
			want:          record.ACRLevel2Mandatory,
			note:          "at the floor",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := NewAuthContext(Request{ACRValuesFromAuthorizeRequest: tc.acrValues})

			assert.Equal(t, tc.want, ac.GetTargetACRLevel(tc.clientDefault), tc.note)
		})
	}
}

// The first recognized acr_values entry still decides which level the request asked for. It is
// then raised to the client's configured level, so a later entry in the list is never reached
// even when it is higher.
func TestGetTargetACRLevel_FirstRecognizedValueWins(t *testing.T) {
	testCases := []struct {
		name          string
		acrValues     string
		clientDefault record.ACRLevel
		want          record.ACRLevel
	}{
		{
			name:          "level1 listed first",
			acrValues:     "urn:goiabada:level1 urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			name:          "level2_mandatory listed first",
			acrValues:     "urn:goiabada:level2_mandatory urn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel2Mandatory,
		},
		{
			name:          "level2_optional listed first",
			acrValues:     "urn:goiabada:level2_optional urn:goiabada:level1 urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel2Optional,
		},
		{
			name:          "unrecognized value ahead of a valid one is skipped",
			acrValues:     "urn:example:unknown urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel2Mandatory,
		},
		{
			// KEEP THIS EXPECTATION. level2_mandatory is listed and is NOT the answer: the first
			// recognized entry is level1, which the client's level2_optional floor raises to
			// level2_optional, and the list is not walked for a better match. Walking it would
			// push a user with no authenticator into enrolment on the strength of the ordering
			// of a list in a URL they never saw, which is why this is the expected value rather
			// than a mistake (#240).
			name:          "the floor answers, not a higher value listed later",
			acrValues:     "urn:goiabada:level1 urn:goiabada:level2_mandatory",
			clientDefault: record.ACRLevel2Optional,
			want:          record.ACRLevel2Optional,
		},
		{
			name:          "unrecognized value skipped, then the survivor is raised",
			acrValues:     "urn:example:unknown urn:goiabada:level1",
			clientDefault: record.ACRLevel2Optional,
			want:          record.ACRLevel2Optional,
		},
		{
			name:          "duplicate entries collapse, then the survivor is raised",
			acrValues:     "urn:goiabada:level1 urn:goiabada:level1",
			clientDefault: record.ACRLevel2Optional,
			want:          record.ACRLevel2Optional,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := NewAuthContext(Request{ACRValuesFromAuthorizeRequest: tc.acrValues})

			assert.Equal(t, tc.want, ac.GetTargetACRLevel(tc.clientDefault),
				"the first recognized acr_values entry wins, raised to the client's configured level")
		})
	}
}

// When acr_values is absent, unparseable, or contains nothing recognized, the
// client's configured DefaultACRLevel applies.
//
// Nothing parses on any of these inputs, so the floor never fires and this path is unchanged by
// it. That is why the cases here pass a bare client default and the two functions above own the
// (requested, client default) grid instead: a third table asserting the same rule would be
// duplication rather than coverage.
func TestGetTargetACRLevel_FallsBackToClientDefault(t *testing.T) {
	testCases := []struct {
		name      string
		acrValues string
	}{
		{"empty", ""},
		{"whitespace only", "   "},
		{"single unrecognized value", "urn:example:unknown"},
		{"several unrecognized values", "foo bar baz"},
		{"wrong case", "URN:GOIABADA:LEVEL1"},
		{"almost right", "urn:goiabada:level3"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := NewAuthContext(Request{ACRValuesFromAuthorizeRequest: tc.acrValues})

			assert.Equal(t, record.ACRLevel2Mandatory, ac.GetTargetACRLevel(record.ACRLevel2Mandatory))
			assert.Equal(t, record.ACRLevel1, ac.GetTargetACRLevel(record.ACRLevel1))
		})
	}
}

// The target is snapshotted when the authorization request is accepted, so a client row edited
// while the ceremony is in flight cannot change what that ceremony was required to do (#240).
func TestGetTargetACRLevel_SnapshotWinsOverTheLiveClientDefault(t *testing.T) {
	t.Run("a client default raised mid-ceremony does not raise the target", func(t *testing.T) {
		req := Request{}
		req.SetTargetACRLevel(record.ACRLevel1)
		ac := NewAuthContext(req)

		// The administrator raises the row after the ceremony started. Reading it here is what
		// would stamp an acr naming a second factor the user never performed.
		assert.Equal(t, record.ACRLevel1, ac.GetTargetACRLevel(record.ACRLevel2Mandatory))
	})

	t.Run("a client default lowered mid-ceremony does not lower the target", func(t *testing.T) {
		req := Request{}
		req.SetTargetACRLevel(record.ACRLevel2Mandatory)
		ac := NewAuthContext(req)

		// Reading the lowered row here is what takes /auth/level2's switch to its default branch
		// and answers 500.
		assert.Equal(t, record.ACRLevel2Mandatory, ac.GetTargetACRLevel(record.ACRLevel1))
	})

	t.Run("the snapshot carries the floor, not the raw request", func(t *testing.T) {
		req := Request{ACRValuesFromAuthorizeRequest: "urn:goiabada:level1"}
		req.SetTargetACRLevel(record.ACRLevel2Mandatory)
		ac := NewAuthContext(req)

		assert.Equal(t, record.ACRLevel2Mandatory.String(), ac.Request().TargetACRLevel)
		assert.Equal(t, record.ACRLevel2Mandatory, ac.GetTargetACRLevel(record.ACRLevel1))
	})
}

// A context written before this field existed carries no snapshot, and a later release could in
// principle drop a level and leave one unreadable. Both fall back to computing the target from the
// client's current row, which is the behaviour every handler had before the snapshot and is never
// below what the request asked for.
func TestGetTargetACRLevel_UnusableSnapshotFallsBackToTheClientDefault(t *testing.T) {
	testCases := []struct {
		name     string
		snapshot string
	}{
		{"absent, as an older cookie unmarshals it", ""},
		{"unparsable, as a dropped level would leave it", "urn:goiabada:level4"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := NewAuthContext(Request{
				ACRValuesFromAuthorizeRequest: "urn:goiabada:level1",
				TargetACRLevel:                tc.snapshot,
			})

			// The floor still applies on the fallback arm, so the answer is the client's level
			// and not the level1 the request asked for.
			assert.Equal(t, record.ACRLevel2Optional, ac.GetTargetACRLevel(record.ACRLevel2Optional))
		})
	}
}

// Request.SetTargetACRLevel and AuthContext.GetTargetACRLevel are pinned to each other rather than
// each only to itself: whatever the request snapshots, the reader must give back unchanged for
// every level.
func TestRequest_SetTargetACRLevel_RoundTripsEveryLevel(t *testing.T) {
	for _, clientDefault := range []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Optional, record.ACRLevel2Mandatory} {
		t.Run(clientDefault.String(), func(t *testing.T) {
			req := Request{}
			req.SetTargetACRLevel(clientDefault)
			ac := NewAuthContext(req)

			assert.Equal(t, clientDefault.String(), ac.Request().TargetACRLevel)
			// Read back against a client default that differs from the snapshot wherever it can,
			// so a reader ignoring the snapshot answers something else.
			other := record.ACRLevel1
			if clientDefault == record.ACRLevel1 {
				other = record.ACRLevel2Mandatory
			}
			assert.Equal(t, clientDefault, ac.GetTargetACRLevel(other))
		})
	}
}

// / acr_values is read with the grammar the space-delimited parameters share (#244): one space between
// each two levels and none at either end. A value that breaks it is read as no acr_values at all,
// never refused, since OIDC Core makes acr_values a request the server may decline; the client's
// level is the floor either way, so declining can never lower the target. Only a space separates,
// and nothing is trimmed: a tab, a newline, a no-break space, U+0085 or a vertical tab joins two
// levels into one value that names none. Until #244 a tab or a newline separated and a padded level
// was trimmed and recognized.
func TestRequest_SetTargetACRLevel_SplitsACRValuesAsTheSharedSplitterDoes(t *testing.T) {
	testCases := []struct {
		name          string
		acrValues     string
		clientDefault record.ACRLevel
		want          record.ACRLevel
	}{
		{
			name:          "one space separates values, the first recognized wins",
			acrValues:     "urn:example:unknown urn:goiabada:level2_optional urn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel2Optional,
		},
		{
			name:          "a tab and a newline do not separate values",
			acrValues:     "urn:example:unknown\turn:goiabada:level2_optional\nurn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			name:          "a value padded with spaces is malformed and read as no acr_values",
			acrValues:     " urn:goiabada:level2_mandatory ",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			name:          "a run of spaces is malformed and read as no acr_values",
			acrValues:     "urn:goiabada:level2_mandatory  urn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			name:          "a malformed value still leaves the client's level in place",
			acrValues:     " urn:goiabada:level1 ",
			clientDefault: record.ACRLevel2Mandatory,
			want:          record.ACRLevel2Mandatory,
		},
		{
			name:          "a value padded with a no-break space names no level",
			acrValues:     "urn:goiabada:level2_mandatory\u00a0",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			// Spelled as escapes so that no editor can turn them into plain spaces: each joins the
			// two levels into one value.
			name:          "a no-break space between two values does not separate them",
			acrValues:     "urn:goiabada:level2_mandatory\u00a0urn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			name:          "a next-line character between two values does not separate them",
			acrValues:     "urn:goiabada:level2_mandatory\u0085urn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
		{
			name:          "a vertical tab between two values does not separate them",
			acrValues:     "urn:goiabada:level2_mandatory\vurn:goiabada:level1",
			clientDefault: record.ACRLevel1,
			want:          record.ACRLevel1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{ACRValuesFromAuthorizeRequest: tc.acrValues}
			req.SetTargetACRLevel(tc.clientDefault)
			ac := NewAuthContext(req)

			assert.Equal(t, tc.want.String(), req.TargetACRLevel)
			assert.Equal(t, tc.want, ac.GetTargetACRLevel(tc.clientDefault))
		})
	}
}

func TestParseACRValuesFromAuthorizeRequest(t *testing.T) {
	t.Run("one space between two levels", func(t *testing.T) {
		req := Request{
			ACRValuesFromAuthorizeRequest: "urn:goiabada:level1 urn:goiabada:level2_mandatory",
		}

		result := req.parseACRValuesFromAuthorizeRequest()

		assert.Equal(t, []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Mandatory}, result)
	})

	// The grammar allows one space, and a value that breaks it is read as none (#244). Repeated
	// whitespace used to be collapsed.
	for _, malformed := range []string{
		"urn:goiabada:level1     urn:goiabada:level2_mandatory",
		" urn:goiabada:level1",
		"urn:goiabada:level1 ",
		" ",
	} {
		t.Run("a malformed value yields an empty slice: "+malformed, func(t *testing.T) {
			req := Request{ACRValuesFromAuthorizeRequest: malformed}

			assert.Empty(t, req.parseACRValuesFromAuthorizeRequest())
		})
	}

	t.Run("deduplicates repeated values preserving first position", func(t *testing.T) {
		req := Request{
			ACRValuesFromAuthorizeRequest: "urn:goiabada:level2_optional urn:goiabada:level1 urn:goiabada:level2_optional",
		}

		result := req.parseACRValuesFromAuthorizeRequest()

		assert.Equal(t, []record.ACRLevel{record.ACRLevel2Optional, record.ACRLevel1}, result)
	})

	t.Run("drops unrecognized values", func(t *testing.T) {
		req := Request{
			ACRValuesFromAuthorizeRequest: "nonsense urn:goiabada:level1 more-nonsense",
		}

		result := req.parseACRValuesFromAuthorizeRequest()

		assert.Equal(t, []record.ACRLevel{record.ACRLevel1}, result)
	})

	t.Run("empty input yields an empty slice", func(t *testing.T) {
		req := Request{ACRValuesFromAuthorizeRequest: ""}

		result := req.parseACRValuesFromAuthorizeRequest()

		assert.Empty(t, result)
	})

	t.Run("all values unrecognized yields an empty slice", func(t *testing.T) {
		req := Request{ACRValuesFromAuthorizeRequest: "a b c"}

		result := req.parseACRValuesFromAuthorizeRequest()

		assert.Empty(t, result)
	})
}

// =============================================================================
// Tests for SetACRLevel
//
// The ACR written into the token is max(target, session), so an authenticated
// session is never downgraded partway through.
// =============================================================================

func TestSetACRLevel_NoSessionUsesTarget(t *testing.T) {
	for _, target := range []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Optional, record.ACRLevel2Mandatory} {
		t.Run(target.String(), func(t *testing.T) {
			ac := &AuthContext{}

			err := ac.SetACRLevel(target, nil)

			require.NoError(t, err)
			assert.Equal(t, target, ac.ACRLevel)
		})
	}
}

func TestSetACRLevel_UsesHigherOfTargetAndSession(t *testing.T) {
	testCases := []struct {
		name        string
		target      record.ACRLevel
		sessionACR  record.ACRLevel
		wantACR     record.ACRLevel
		description string
	}{
		{
			name:        "session higher than target is kept",
			target:      record.ACRLevel1,
			sessionACR:  record.ACRLevel2Mandatory,
			wantACR:     record.ACRLevel2Mandatory,
			description: "a level2 session must not be downgraded by a level1 request",
		},
		{
			name:        "target higher than session wins",
			target:      record.ACRLevel2Mandatory,
			sessionACR:  record.ACRLevel1,
			wantACR:     record.ACRLevel2Mandatory,
			description: "a step-up request must raise the ACR",
		},
		{
			name:        "equal levels",
			target:      record.ACRLevel2Optional,
			sessionACR:  record.ACRLevel2Optional,
			wantACR:     record.ACRLevel2Optional,
			description: "matching levels stay put",
		},
		{
			name:        "optional session with mandatory target",
			target:      record.ACRLevel2Mandatory,
			sessionACR:  record.ACRLevel2Optional,
			wantACR:     record.ACRLevel2Mandatory,
			description: "mandatory outranks optional",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{}
			session := &record.UserSession{ACRLevel: tc.sessionACR}

			err := ac.SetACRLevel(tc.target, session)

			require.NoError(t, err)
			assert.Equal(t, tc.wantACR, ac.ACRLevel, tc.description)
		})
	}
}

// A session row carrying an unrecognized ACR string must surface an error rather
// than silently defaulting to some level.
func TestSetACRLevel_InvalidSessionACRReturnsError(t *testing.T) {
	ac := &AuthContext{}
	session := &record.UserSession{ACRLevel: "urn:goiabada:bogus"}

	err := ac.SetACRLevel(record.ACRLevel1, session)

	require.Error(t, err)
	assert.Empty(t, ac.ACRLevel, "the ACR must not be set when the session level cannot be parsed")
}

// TestSetACRLevel_Level1TargetProjectsLevel1ForMarkedSession pins #1172 decision 6: a level 1
// target reusing a valid remembered-browser marked session projects urn:goiabada:level1 onto the
// ceremony without altering the session proof or stripping remembered_browser from AuthMethods,
// while genuine optional and mandatory sessions continue to take ACRMax.
func TestSetACRLevel_Level1TargetProjectsLevel1ForMarkedSession(t *testing.T) {
	t.Run("level 1 target with marked optional session projects level 1 and keeps session untouched", func(t *testing.T) {
		session := &record.UserSession{
			ACRLevel:    record.ACRLevel2Optional,
			AuthMethods: oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		}
		ac := &AuthContext{
			AuthMethods: session.AuthMethods,
		}

		err := ac.SetACRLevel(record.ACRLevel1, session)

		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, ac.ACRLevel,
			"level 1 target on a marked session must project urn:goiabada:level1 rather than lending optional assurance")
		assert.Equal(t, "pwd remembered_browser", ac.AuthMethods,
			"projection must preserve the remembered_browser marker on AuthMethods")
		assert.Equal(t, record.ACRLevel2Optional, session.ACRLevel,
			"projection must not downgrade the session row")
		assert.Equal(t, "pwd remembered_browser", session.AuthMethods,
			"projection must not mutate session AuthMethods")
	})

	t.Run("level 1 target with genuine pwd+otp optional session still takes ACRMax", func(t *testing.T) {
		session := &record.UserSession{
			ACRLevel:    record.ACRLevel2Optional,
			AuthMethods: "pwd otp",
		}
		ac := &AuthContext{AuthMethods: session.AuthMethods}

		err := ac.SetACRLevel(record.ACRLevel1, session)

		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Optional, ac.ACRLevel)
	})

	t.Run("level 2 optional target with marked optional session keeps level 2 optional", func(t *testing.T) {
		session := &record.UserSession{
			ACRLevel:    record.ACRLevel2Optional,
			AuthMethods: oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		}
		ac := &AuthContext{AuthMethods: session.AuthMethods}

		err := ac.SetACRLevel(record.ACRLevel2Optional, session)

		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Optional, ac.ACRLevel)
	})
}

// =============================================================================
// Tests for OwnsSession
//
// The predicate every ambient-session read consults: a ceremony may reuse the
// browser's session only when that session belongs to the user the ceremony
// authenticated. Both zero cases are false, so this table is exhaustive over
// the two inputs and no caller re-tests the combinations.
// =============================================================================

func TestOwnsSession(t *testing.T) {
	testCases := []struct {
		name          string
		contextUserID int64
		session       *record.UserSession
		want          bool
		description   string
	}{
		{
			name:          "nil session with a known user",
			contextUserID: 1,
			session:       nil,
			want:          false,
			description:   "there is no session to own",
		},
		{
			name:          "nil session with no user",
			contextUserID: 0,
			session:       nil,
			want:          false,
			description:   "neither side is known",
		},
		{
			name:          "both zero",
			contextUserID: 0,
			session:       &record.UserSession{UserID: 0},
			want:          false,
			description:   "two zeros are not a match: an unidentified ceremony must not match an unsaved session",
		},
		{
			name:          "no user with a real session",
			contextUserID: 0,
			session:       &record.UserSession{UserID: 1},
			want:          false,
			description:   "a ceremony that has not authenticated anyone owns nothing",
		},
		{
			name:          "same user",
			contextUserID: 1,
			session:       &record.UserSession{UserID: 1},
			want:          true,
			description:   "the ordinary SSO path, the only true row",
		},
		{
			name:          "different user",
			contextUserID: 2,
			session:       &record.UserSession{UserID: 1},
			want:          false,
			description:   "B's ceremony must not reuse A's session",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{UserID: tc.contextUserID}

			assert.Equal(t, tc.want, ac.OwnsSession(tc.session), tc.description)
		})
	}
}

// =============================================================================
// Tests for RequestedMaxAge
//
// max_age is carried on the context as the raw parameter and read by every hop after
// /auth/authorize through RequestedMaxAge. The parse itself is oidc.ParseMaxAge's table; these
// cases pin what this reader adds: nil for absent, and 0 for a value that does not parse, which
// forces re-authentication rather than ignoring the constraint (#243).
// =============================================================================

func TestRequestedMaxAge(t *testing.T) {
	accepted := []struct {
		name   string
		maxAge string
		want   int64
	}{
		{"typical value", "3600", 3600},
		{"zero means reauthenticate now", "0", 0},
		{"beyond int64 is held as the largest", "99999999999999999999", math.MaxInt64},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			got := NewAuthContext(Request{MaxAge: tc.maxAge}).RequestedMaxAge()
			require.NotNil(t, got)
			assert.Equal(t, tc.want, *got)
		})
	}

	t.Run("absent is nil", func(t *testing.T) {
		assert.Nil(t, NewAuthContext(Request{MaxAge: ""}).RequestedMaxAge())
	})

	for _, unparseable := range []string{"abc", "10s", "3600.5", " 3600 ", "-1", "+5"} {
		t.Run("unparseable "+unparseable+" is read as 0", func(t *testing.T) {
			got := NewAuthContext(Request{MaxAge: unparseable}).RequestedMaxAge()
			require.NotNil(t, got, "an unparseable value must not read as absent, which would ignore it")
			assert.Equal(t, int64(0), *got)
		})
	}
}

// =============================================================================
// Tests for AddAuthMethod
//
// AuthMethods becomes the "amr" claim. It must stay free of duplicates, since
// clients read it to decide whether a second factor was used. It takes an AuthMethod, so the only
// inputs are the two constants and a value outside their range (#436).
// =============================================================================

func TestAddAuthMethod(t *testing.T) {
	testCases := []struct {
		name     string
		existing string
		add      []oidc.AuthMethod
		want     string
	}{
		{"password on an empty list", "", []oidc.AuthMethod{oidc.AuthMethodPassword}, "pwd"},
		{"otp on an empty list", "", []oidc.AuthMethod{oidc.AuthMethodOTP}, "otp"},
		{"otp appended after password", "", []oidc.AuthMethod{oidc.AuthMethodPassword, oidc.AuthMethodOTP}, "pwd otp"},
		{"a duplicate of the only method", "pwd", []oidc.AuthMethod{oidc.AuthMethodPassword}, "pwd"},
		{"a duplicate of the first of two", "pwd otp", []oidc.AuthMethod{oidc.AuthMethodPassword}, "pwd otp"},
		{"a duplicate of the second of two", "pwd otp", []oidc.AuthMethod{oidc.AuthMethodOTP}, "pwd otp"},
		{"a method listed inside another's name is not a duplicate", "xotp", []oidc.AuthMethod{oidc.AuthMethodOTP}, "xotp otp"},
		{"repeated calls stay idempotent", "", []oidc.AuthMethod{oidc.AuthMethodPassword, oidc.AuthMethodOTP,
			oidc.AuthMethodPassword, oidc.AuthMethodOTP, oidc.AuthMethodOTP}, "pwd otp"},
		{"a recovery code appended after password", "pwd", []oidc.AuthMethod{oidc.AuthMethodRecoveryCode}, "pwd recovery_code"},
		{"an out-of-range value adds nothing to an empty list", "", []oidc.AuthMethod{oidc.AuthMethodRecoveryCode + 1}, ""},
		{"an out-of-range value adds nothing to a list", "pwd", []oidc.AuthMethod{oidc.AuthMethod(-1)}, "pwd"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{AuthMethods: tc.existing}

			for _, method := range tc.add {
				ac.AddAuthMethod(method)
			}

			assert.Equal(t, tc.want, ac.AuthMethods)
		})
	}
}

// ClaimsOTP reads the method list as AddAuthMethod writes it: whole values, so a name that merely
// contains otp is not one (#542 decision 1). A recovery code is a claim the authenticator backs as
// much as a code is, so it counts too (#257 decisions 4 and 5).
func TestClaimsOTP(t *testing.T) {
	testCases := []struct {
		methods string
		want    bool
	}{
		{"", false},
		{"pwd", false},
		{"pwd otp", true},
		{"otp", true},
		{"otp pwd", true},
		{"xotp", false},
		{"pwd otpx", false},
		{"pwd recovery_code", true},
		{"recovery_code", true},
		{"pwd recovery_codex", false},
		// Any whitespace separates here, so the authenticator checks this claim guards still fire on
		// a list naming a code across a tab, which LevelClaimsUnnamedFactor reads as one name (#199).
		{"pwd\totp", true},
		{"pwd\trecovery_code", true},
		// The private remembered-browser marker carries zero factor credit and is not a second
		// factor backed by the authenticator (#1168 decision 8).
		{oidc.AMRRememberedBrowser, false},
		{"pwd " + oidc.AMRRememberedBrowser, false},
	}

	for _, tc := range testCases {
		t.Run(tc.methods, func(t *testing.T) {
			assert.Equal(t, tc.want, (&AuthContext{AuthMethods: tc.methods}).ClaimsOTP())
		})
	}
}

// LevelClaimsUnnamedFactor reads the list on migration 000097's boundaries: split on single
// spaces, whole names, case included, so issuance accepts no list the migration lowers (#199
// decisions 3 and 6). The expected answers are written out, one for each shape the data tier's
// migration test stores.
func TestLevelClaimsUnnamedFactor(t *testing.T) {
	testCases := []struct {
		level   record.ACRLevel
		methods string
		want    bool
	}{
		{record.ACRLevel2Mandatory, "pwd", true},
		{record.ACRLevel2Mandatory, "", true},
		{record.ACRLevel2Mandatory, "pwd otp", false},
		{record.ACRLevel2Mandatory, "pwd recovery_code", false},
		{record.ACRLevel2Mandatory, "otp pwd", false},
		{record.ACRLevel2Mandatory, "recovery_code pwd", false},
		{record.ACRLevel2Mandatory, "otp", false},
		{record.ACRLevel2Mandatory, "pwd xotp", true},
		{record.ACRLevel2Mandatory, "pwd otpx", true},
		{record.ACRLevel2Mandatory, "pwd recoveryXcode", true},
		{record.ACRLevel2Mandatory, "pwd recovery_codes", true},
		{record.ACRLevel2Mandatory, "pwd OTP", true},
		{record.ACRLevel2Mandatory, "pwd Recovery_Code", true},
		{record.ACRLevel2Mandatory, "pwd\totp", true},
		{record.ACRLevel2Mandatory, "pwd\trecovery_code", true},
		{record.ACRLevel2Mandatory, "otp\tpwd", true},
		{record.ACRLevel2Mandatory, "pwd\notp", true},
		{record.ACRLevel2Mandatory, "pwd  otp", false},
		{record.ACRLevel2Mandatory, " otp ", false},
		{record.ACRLevel1, "pwd", false},
		{record.ACRLevel2Optional, "pwd", false},
		{record.ACRLevel2Optional, "pwd\totp", false},
		// remembered_browser contributes zero factor credit: optional may have one factor, while
		// mandatory still requires a named genuine second factor (#1168 decision 8).
		{record.ACRLevel2Mandatory, oidc.AMRRememberedBrowser, true},
		{record.ACRLevel2Mandatory, "pwd " + oidc.AMRRememberedBrowser, true},
		{record.ACRLevel2Optional, "pwd " + oidc.AMRRememberedBrowser, false},
		{record.ACRLevel1, "pwd " + oidc.AMRRememberedBrowser, false},
	}

	for _, tc := range testCases {
		t.Run(string(tc.level)+"/"+tc.methods, func(t *testing.T) {
			assert.Equal(t, tc.want, LevelClaimsUnnamedFactor(tc.level, tc.methods))
		})
	}
}

// =============================================================================
// Tests for SetScope / HasScope
// =============================================================================

func TestSetScope_NormalizesWhitespaceAndDuplicates(t *testing.T) {
	testCases := []struct {
		name  string
		input string
		want  string
	}{
		{"already normalized", "openid profile", "openid profile"},
		{"repeated spaces", "openid    profile", "openid profile"},
		{"leading and trailing spaces", "  openid profile  ", "openid profile"},
		{"duplicate scopes", "openid openid profile", "openid profile"},
		// SetScope stores a scope the validator found well formed. It splits on the space alone
		// (#244), so a tab or a newline is part of a value, not a separator, and is kept as it is.
		{"tabs and newlines are not separators", "openid\tprofile\nemail", "openid\tprofile\nemail"},
		{"empty", "", ""},
		{"whitespace only", "   ", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{}

			ac.SetScope(tc.input)

			assert.Equal(t, tc.want, ac.Scope)
		})
	}
}

// The whole table for the gate's predicate. Every gated route asks it, so the handler cases each
// need only one refused state and requireAuthState's own table needs no second copy of this one
// (#436 seam 1).
func TestInState(t *testing.T) {
	testCases := []struct {
		name     string
		actual   AuthState
		accepted []AuthState
		want     bool
	}{
		{
			name:     "the one accepted state",
			actual:   AuthStateRequiresLevel1,
			accepted: []AuthState{AuthStateRequiresLevel1},
			want:     true,
		},
		{
			name:     "a refused state",
			actual:   AuthStateReadyToIssueCode,
			accepted: []AuthState{AuthStateRequiresLevel1},
			want:     false,
		},
		{
			name:     "the first of several accepted states",
			actual:   AuthStateLevel1PasswordCompleted,
			accepted: []AuthState{AuthStateLevel1PasswordCompleted, AuthStateLevel1ExistingSession},
			want:     true,
		},
		{
			name:     "the last of several accepted states",
			actual:   AuthStateLevel1ExistingSession,
			accepted: []AuthState{AuthStateLevel1PasswordCompleted, AuthStateLevel1ExistingSession},
			want:     true,
		},
		{
			name:     "a state refused by several accepted states",
			actual:   AuthStateLevel1Password,
			accepted: []AuthState{AuthStateLevel1PasswordCompleted, AuthStateLevel1ExistingSession},
			want:     false,
		},
		{
			// What a context that never had a state carries: it is on no step, so no gate may
			// take it for one.
			name:     "the zero state",
			actual:   "",
			accepted: []AuthState{AuthStateRequiresLevel1},
			want:     false,
		},
		{
			name:     "no accepted state accepts nothing",
			actual:   AuthStateRequiresLevel1,
			accepted: nil,
			want:     false,
		},
		{
			name:     "no accepted state accepts nothing, the zero state included",
			actual:   "",
			accepted: nil,
			want:     false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{AuthState: tc.actual}

			assert.Equal(t, tc.want, ac.InState(tc.accepted...))
		})
	}
}

// =============================================================================
// Tests for Request.ParkDeferredError
//
// The whole table for parking. HandleAuthorizeGet's handler cases each park one error and read it
// back; what the parked description may hold is decided here (#213, #437 seam 1).
// =============================================================================

func TestRequest_ParkDeferredError(t *testing.T) {
	testCases := []struct {
		name            string
		code            string
		description     string
		wantDescription string
	}{
		{
			name:            "a conforming description is kept byte for byte",
			code:            "invalid_request",
			description:     "Invalid response_type parameter value.",
			wantDescription: "Invalid response_type parameter value.",
		},
		{
			// The double quote, the backslash and every non-ASCII rune are outside RFC 6749
			// Appendix A.8's NQSCHAR, and each becomes one '?'.
			name:            "forbidden characters are replaced before they are stored",
			code:            "invalid_scope",
			description:     "bad \"x\\y\" é",
			wantDescription: "bad ?x?y? ?",
		},
		{
			// A description interpolates request text, so the parked copy is bounded rather than
			// carried at whatever length the request chose.
			name:            "a long description is bounded before it is stored",
			code:            "invalid_scope",
			description:     strings.Repeat("a", 600),
			wantDescription: strings.Repeat("a", 509) + "...",
		},
		{
			name:            "an empty description stays empty",
			code:            "invalid_request",
			description:     "",
			wantDescription: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{
				ClientID:       "client-1",
				RequestedScope: "openid",
			}

			req.ParkDeferredError(tc.code, tc.description)

			assert.Equal(t, tc.code, req.DeferredErrorCode)
			assert.Equal(t, tc.wantDescription, req.DeferredErrorDescription)
			assert.Equal(t, "client-1", req.ClientID, "parking writes nothing else")
			assert.Equal(t, "openid", req.RequestedScope, "parking writes nothing else")
		})
	}
}

// =============================================================================
// Tests for RecordPasswordVerified and RecordOTPVerified
//
// The whole table for what a verified credential writes. The password and OTP handler cases each
// check one verified submission reaches its save; which field it writes is decided here (#437 seam 1).
// =============================================================================

func TestRecordPasswordVerified(t *testing.T) {
	// A zone other than UTC, so the test sees the conversion rather than a value already in UTC.
	now := time.Date(2026, 9, 29, 12, 30, 0, 0, time.FixedZone("UTC-3", -3*60*60))

	testCases := []struct {
		name            string
		existingMethods string
		wantMethods     string
	}{
		{"a first password", "", "pwd"},
		{"a password verified again is listed once", "pwd", "pwd"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user := &record.User{ID: 42, AuthStateGeneration: 3, OTPConfigGeneration: 5}
			ac := &AuthContext{
				AuthState:   AuthStateLevel1Password,
				AuthMethods: tc.existingMethods,
				OTPKeyURL:   "otpauth://totp/kept",
				Scope:       "openid",
			}

			ac.RecordPasswordVerified(user, now, nil)

			assert.Equal(t, int64(42), ac.UserID)
			assert.Equal(t, int64(3), ac.AuthStateGeneration, "captured from the user the password was checked against (#106)")
			require.NotNil(t, ac.OTPConfigGeneration)
			assert.Equal(t, int64(5), *ac.OTPConfigGeneration, "captured for the create arm at /auth/completed (#242)")
			assert.Equal(t, tc.wantMethods, ac.AuthMethods)
			require.NotNil(t, ac.AuthenticatedAt)
			assert.True(t, now.Equal(*ac.AuthenticatedAt), "the instant verified")
			assert.Equal(t, time.UTC, ac.AuthenticatedAt.Location(), "stored in UTC")
			assert.True(t, ac.Level1AuthCompleted, "level 1 was performed in this ceremony (#129)")
			require.NotNil(t, ac.PasswordVerifiedAt)
			assert.True(t, now.Equal(*ac.PasswordVerifiedAt), "the password's instant, kept apart from AuthenticatedAt (#542)")
			assert.Equal(t, AuthStateLevel1PasswordCompleted, ac.AuthState)
			assert.Equal(t, "otpauth://totp/kept", ac.OTPKeyURL, "a password writes no OTP field")
			assert.Equal(t, "openid", ac.Scope, "a password writes no request field")

			// The capture is a copy: a later change to the user row read here does not reach the
			// ceremony's snapshot.
			user.AuthStateGeneration = 9
			user.OTPConfigGeneration = 6
			assert.Equal(t, int64(5), *ac.OTPConfigGeneration)
			require.NotNil(t, ac.PasswordAuthStateGeneration, "password auth generation must be captured distinctly (#1172 decision 3)")
			assert.Equal(t, int64(3), *ac.PasswordAuthStateGeneration)
			require.NotNil(t, ac.PasswordOTPConfigGeneration, "password OTP config generation must be captured distinctly (#1172 decision 3)")
			assert.Equal(t, int64(5), *ac.PasswordOTPConfigGeneration)
		})
	}

	t.Run("ParticipatingAttemptGetsFreshRevisionAndRestartNeverReusesIt", func(t *testing.T) {
		user := &record.User{ID: 42, AuthStateGeneration: 3, OTPConfigGeneration: 5}
		ac := NewAuthContext(Request{CeremonyID: "ceremony-1", RememberBrowserMaxDays: 30})
		ac.AuthState = AuthStateLevel1Password
		ac.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "stale-offer", DisplayedDays: 10}
		ac.RememberBrowserSpent = true

		ac.RecordPasswordVerified(user, now, nil)
		rev1 := ac.RememberBrowserRevision
		assert.NotEmpty(t, rev1, "participating attempt must get a fresh revision before selection")
		assert.Nil(t, ac.RememberBrowserOffer, "fresh password proof clears stale remembered-browser offer")
		assert.False(t, ac.RememberBrowserSpent, "fresh password proof clears spent flag")

		// Subsequent level 2 OTPConfigGeneration capture leaves PasswordOTPConfigGeneration untouched.
		laterGen := int64(9)
		ac.OTPConfigGeneration = &laterGen
		require.NotNil(t, ac.PasswordOTPConfigGeneration)
		assert.Equal(t, int64(5), *ac.PasswordOTPConfigGeneration)

		ac.Restart()
		assert.Empty(t, ac.RememberBrowserRevision, "Restart clears revision")
		assert.Nil(t, ac.PasswordAuthStateGeneration, "Restart clears password auth generation")
		assert.Nil(t, ac.PasswordOTPConfigGeneration, "Restart clears password OTP generation")

		ac.RecordPasswordVerified(user, now.Add(time.Minute), nil)
		rev2 := ac.RememberBrowserRevision
		assert.NotEmpty(t, rev2)
		assert.NotEqual(t, rev1, rev2, "post-restart attempt must never reuse an earlier revision")
	})

	t.Run("NonParticipatingAttemptLeavesRevisionEmpty", func(t *testing.T) {
		user := &record.User{ID: 42, AuthStateGeneration: 3, OTPConfigGeneration: 5}
		ac := NewAuthContext(Request{CeremonyID: "ceremony-1", RememberBrowserMaxDays: 0})
		ac.AuthState = AuthStateLevel1Password

		ac.RecordPasswordVerified(user, now, nil)
		assert.Empty(t, ac.RememberBrowserRevision)
	})
}

func TestRememberBrowserOfferOptInAndSkipHelpers(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	user := &record.User{ID: 42, AuthStateGeneration: 3, OTPConfigGeneration: 0}

	t.Run("OfferBoundsAndMatching", func(t *testing.T) {
		offer, ok := NewRememberBrowserOffer(30, 14)
		require.True(t, ok)
		require.NotNil(t, offer)
		assert.NotEmpty(t, offer.OfferID)
		assert.Equal(t, 14, offer.DisplayedDays)
		assert.True(t, offer.Matches(offer.OfferID))
		assert.False(t, offer.Matches("wrong-offer-id"))
		assert.False(t, offer.Matches(""))

		offer2, ok := NewRememberBrowserOffer(10, 60)
		require.True(t, ok)
		assert.Equal(t, 10, offer2.DisplayedDays, "cannot exceed frozen max days")
		assert.NotEqual(t, offer.OfferID, offer2.OfferID, "each render mints a fresh random offer ID")

		for _, pair := range [][2]int{{0, 30}, {30, 0}, {91, 30}, {30, 91}, {-1, 10}} {
			_, badOK := NewRememberBrowserOffer(pair[0], pair[1])
			assert.Falsef(t, badOK, "invalid bounds %v must fail closed", pair)
		}
	})

	t.Run("OptInProofBoundsAndValidation", func(t *testing.T) {
		ac := NewAuthContext(Request{CeremonyID: "ceremony-1", RememberBrowserMaxDays: 30})
		ac.RecordPasswordVerified(user, now, nil)
		ac.AuthState = AuthStateLevel2OTP
		ac.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-1", DisplayedDays: 14}

		optIn, ok := ac.NewRememberBrowserOptIn(20, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(time.Minute))
		require.True(t, ok)
		require.NotNil(t, optIn)
		assert.Equal(t, "offer-1", optIn.OfferID)
		assert.Equal(t, 14, optIn.DisplayedDays)
		assert.Equal(t, 14, optIn.AcceptedDays, "accepted days bounded by min(frozen, displayed, accepted)")
		assert.Equal(t, RememberBrowserProofKindPasswordAndExistingTOTP, optIn.ProofKind)
		assert.Equal(t, now, optIn.PasswordVerifiedAt)
		assert.Equal(t, now.Add(time.Minute), optIn.OTPVerifiedAt)
		require.NotNil(t, optIn.AuthStateGeneration)
		require.NotNil(t, optIn.OTPConfigGeneration)
		assert.Equal(t, int64(3), *optIn.AuthStateGeneration)
		assert.Equal(t, int64(0), *optIn.OTPConfigGeneration, "explicit zero generation is valid")

		// Equal OTP and password instant is allowed (OTP at or after password).
		sameInstantOptIn, ok := ac.NewRememberBrowserOptIn(7, RememberBrowserProofKindPasswordAndExistingTOTP, now)
		require.True(t, ok)
		assert.Equal(t, 7, sameInstantOptIn.AcceptedDays)

		// BoundedLifetimeDays computes min(frozen, displayed, accepted, lockedCurrent).
		days, ok := sameInstantOptIn.BoundedLifetimeDays(30, 60)
		require.True(t, ok)
		assert.Equal(t, 7, days, "policy increase cannot outgrow accepted/displayed days")
		days, ok = sameInstantOptIn.BoundedLifetimeDays(30, 5)
		require.True(t, ok)
		assert.Equal(t, 5, days, "locked policy shortening lowers effective days")
		_, ok = sameInstantOptIn.BoundedLifetimeDays(4, 30)
		assert.False(t, ok, "displayed/accepted days exceeding immutable frozen ceiling must fail closed")

		// Refusals: OTP before password, wrong proof kind, missing offer, missing password gen, invalid days.
		_, ok = ac.NewRememberBrowserOptIn(10, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(-time.Second))
		assert.False(t, ok, "OTP before password must fail closed")
		_, ok = ac.NewRememberBrowserOptIn(10, RememberBrowserProofKind("recovery"), now.Add(time.Minute))
		assert.False(t, ok, "non-enrolled proof kind must fail closed")
		_, ok = ac.NewRememberBrowserOptIn(0, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(time.Minute))
		assert.False(t, ok, "zero accepted days must fail closed")

		acNoGen := *ac
		acNoGen.PasswordOTPConfigGeneration = nil
		_, ok = acNoGen.NewRememberBrowserOptIn(10, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(time.Minute))
		assert.False(t, ok, "missing password OTP generation must fail closed")

		acNoOffer := *ac
		acNoOffer.RememberBrowserOffer = nil
		_, ok = acNoOffer.NewRememberBrowserOptIn(10, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(time.Minute))
		assert.False(t, ok, "missing offer must fail closed")
	})

	t.Run("RecordOTPAndRecoveryCodeClearOfferAndPreservePasswordGenerations", func(t *testing.T) {
		ac := NewAuthContext(Request{CeremonyID: "ceremony-1", RememberBrowserMaxDays: 30})
		ac.RecordPasswordVerified(user, now, nil)
		ac.AuthState = AuthStateLevel2OTP
		ac.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-1", DisplayedDays: 14}

		ac.RecordOTPVerified(now.Add(time.Minute), 9, true)
		assert.Nil(t, ac.RememberBrowserOffer, "leaving OTP clears obsolete offer")
		require.NotNil(t, ac.PasswordOTPConfigGeneration)
		assert.Equal(t, int64(0), *ac.PasswordOTPConfigGeneration, "enrollment promotion does not alter password OTP generation")

		ac2 := NewAuthContext(Request{CeremonyID: "ceremony-2", RememberBrowserMaxDays: 30})
		ac2.RecordPasswordVerified(user, now, nil)
		ac2.AuthState = AuthStateLevel2OTP
		ac2.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-2", DisplayedDays: 14}

		ac2.RecordRecoveryCodeVerified(now.Add(time.Minute), 0)
		assert.Nil(t, ac2.RememberBrowserOffer, "recovery code verification clears obsolete offer")
	})

	t.Run("SkipConstructorMintsUniqueAttemptIDsAndRejectsEmptyReference", func(t *testing.T) {
		_, ok := NewRememberBrowserSkip(OpaqueSkipReference{})
		assert.False(t, ok, "empty reference must fail closed")

		ref, err := NewOpaqueSkipReference(map[string]any{
			"user_id":               42,
			"management_id":         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"auth_state_generation": 3,
			"otp_config_generation": 0,
		})
		require.NoError(t, err)
		skip1, ok := NewRememberBrowserSkip(ref)
		require.True(t, ok)
		skip2, ok := NewRememberBrowserSkip(ref)
		require.True(t, ok)
		assert.NotEmpty(t, skip1.AttemptID)
		assert.NotEqual(t, skip1.AttemptID, skip2.AttemptID, "each selection of the same entry gets a fresh attempt ID")
		assert.True(t, skip1.Valid())
	})
}

// RecordPasswordVerified replaces whatever KeepSignedIn answer an earlier attempt held:
// production callers pass nil on every fresh password proof so the post-authentication question
// decides whether to ask (#1167), while non-nil values remain assignable for callers and fixtures
// representing an older carried answer (#743 decisions 2 and 4).
func TestRecordPasswordVerified_RecordsTheKeepMeSignedInAnswer(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name   string
		answer *bool
		want   *bool
	}{
		{"carried Yes", &yes, &yes},
		{"carried No", &no, &no},
		{"fresh proof (nil)", nil, nil},
	} {
		for _, earlier := range []*bool{nil, &yes, &no} {
			t.Run(fmt.Sprintf("%s, over %s", tc.name, describeAnswer(earlier)), func(t *testing.T) {
				ac := &AuthContext{AuthState: AuthStateLevel1Password, KeepSignedIn: earlier}

				ac.RecordPasswordVerified(&record.User{ID: 42}, time.Now(), tc.answer)

				assert.Equal(t, tc.want, ac.KeepSignedIn)
			})
		}
	}
}

// RecordKeepSignedInAnswer is the sole writer of a new affirmative or negative answer on the
// ceremony and returns AuthState to authentication_completed (#1167 decision 7).
func TestRecordKeepSignedInAnswer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer bool
	}{
		{"yes", true},
		{"no", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{
				AuthState: AuthStateRequiresKeepSignedIn,
			}

			ac.RecordKeepSignedInAnswer(tc.answer)

			require.NotNil(t, ac.KeepSignedIn)
			assert.Equal(t, tc.answer, *ac.KeepSignedIn)
			assert.Equal(t, AuthStateAuthenticationCompleted, ac.AuthState)
		})
	}
}

// describeAnswer names a Keep me signed in answer for a subtest.
func describeAnswer(answer *bool) string {
	switch {
	case answer == nil:
		return "no answer"
	case *answer:
		return "Yes"
	default:
		return "No"
	}
}

// What reusing a session writes, for /auth/authorize's SSO path and prompt=none alike; each
// handler's cases check only that its path adopts the session it read (#437 seam 1).
func TestAdoptSession(t *testing.T) {
	userSession := &record.UserSession{
		UserID:              42,
		ACRLevel:            record.ACRLevel2Optional,
		AuthTime:            time.Date(2026, 10, 10, 8, 0, 0, 0, time.UTC),
		AuthMethods:         "pwd otp",
		AuthStateGeneration: 3,
		OTPConfigGeneration: 5,
		User:                record.User{ID: 42, AuthStateGeneration: 9, OTPConfigGeneration: 6},
	}
	ac := &AuthContext{
		AuthState:           AuthStateRequiresLevel1,
		Scope:               "openid",
		OTPConfigGeneration: func() *int64 { g := int64(7); return &g }(),
	}

	ac.AdoptSession(userSession)

	assert.Equal(t, int64(42), ac.UserID)
	assert.Equal(t, record.ACRLevel2Optional, ac.ACRLevel)
	assert.Equal(t, "pwd otp", ac.AuthMethods)
	assert.Equal(t, int64(3), ac.AuthStateGeneration,
		"the session's generation and never the user's, or an old session is laundered into a newer one (#106)")
	assert.Nil(t, ac.AuthenticatedAt, "adopting records no authentication performed here")
	assert.False(t, ac.Level1AuthCompleted, "level 1 was not performed in this ceremony (#129)")
	assert.Equal(t, AuthStateRequiresLevel1, ac.AuthState, "the caller decides the next state")
	assert.Equal(t, "openid", ac.Scope, "adopting writes no request field")
	require.NotNil(t, ac.OTPConfigGeneration)
	assert.Equal(t, int64(7), *ac.OTPConfigGeneration, "the OTP snapshot is not the session's to write")
	require.NotNil(t, ac.AdoptedSessionAuthTime)
	assert.Truef(t, ac.AdoptedSessionAuthTime.Equal(userSession.AuthTime),
		"the adopted auth_time is the session's, so the reuse bind can tell a session that moved from one that did not (#538): %v", ac.AdoptedSessionAuthTime)
	require.NotNil(t, ac.OTPClaimGeneration)
	assert.Equal(t, int64(5), *ac.OTPClaimGeneration,
		"the claim is the session's snapshot and never the user's, or a removed authenticator's code is laundered into the next one's (#542)")
	assert.Nil(t, ac.PasswordVerifiedAt, "adopting verifies no password")
}

func TestRecordOTPVerified(t *testing.T) {
	now := time.Date(2026, 9, 29, 12, 30, 0, 0, time.FixedZone("UTC+2", 2*60*60))
	captured := int64(4)

	testCases := []struct {
		name                string
		existingMethods     string
		existingGeneration  *int64
		adoptedClaim        *int64
		level1Completed     bool
		verifiedGeneration  int64
		enrolled            bool
		wantMethods         string
		wantOTPConfigGenNil bool
		wantOTPConfigGen    int64
	}{
		{
			name:               "an enrolled user after a password keeps what level 2 captured",
			existingMethods:    "pwd",
			existingGeneration: &captured,
			level1Completed:    true,
			verifiedGeneration: 4,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   4,
		},
		{
			// The ceremony moved the counter by enrolling, so it promotes the value the increment
			// returned rather than the one it asked the question against (#242).
			name:               "an enrolment overwrites what level 2 captured",
			existingMethods:    "pwd",
			existingGeneration: &captured,
			level1Completed:    true,
			verifiedGeneration: 5,
			enrolled:           true,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   5,
		},
		{
			name:               "an enrolment on a context with no capture sets it",
			existingMethods:    "pwd",
			verifiedGeneration: 1,
			enrolled:           true,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   1,
		},
		{
			name:                "no enrolment and no capture leaves nothing to promote",
			existingMethods:     "pwd",
			verifiedGeneration:  4,
			wantMethods:         "pwd otp",
			wantOTPConfigGenNil: true,
		},
		{
			// A session reused at level 1 and stepping up: the session's methods came across, and
			// OTP must not stand in for a level 1 this ceremony never performed (#129).
			name:               "a step-up on a reused session leaves level 1 not completed",
			existingMethods:    "pwd",
			existingGeneration: &captured,
			level1Completed:    false,
			verifiedGeneration: 4,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   4,
		},
		{
			// The adopted session's code came from generation 2; the claim is now this code's (#542).
			name:               "an otp verified again is listed once, and the claim is the new code's",
			existingMethods:    "pwd otp",
			existingGeneration: &captured,
			adoptedClaim:       func() *int64 { g := int64(2); return &g }(),
			level1Completed:    true,
			verifiedGeneration: 4,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   4,
		},
		{
			// Step-up OTP over an adopted remembered-browser session replaces the skip marker (#1172 decision 7).
			name:               "a step-up otp on a marked session removes remembered_browser",
			existingMethods:    "pwd remembered_browser",
			existingGeneration: &captured,
			level1Completed:    false,
			verifiedGeneration: 4,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   4,
		},
		{
			// Repeated or out-of-order remembered_browser markers are all stripped on real OTP proof.
			name:               "repeated remembered_browser markers are all removed on otp proof",
			existingMethods:    "remembered_browser pwd remembered_browser",
			existingGeneration: &captured,
			level1Completed:    false,
			verifiedGeneration: 4,
			wantMethods:        "pwd otp",
			wantOTPConfigGen:   4,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{
				AuthState:           AuthStateLevel2OTP,
				AuthMethods:         tc.existingMethods,
				OTPConfigGeneration: tc.existingGeneration,
				OTPClaimGeneration:  tc.adoptedClaim,
				Level1AuthCompleted: tc.level1Completed,
				OTPKeyURL:           "otpauth://totp/spent",
				UserID:              42,
				Scope:               "openid",
			}

			ac.RecordOTPVerified(now, tc.verifiedGeneration, tc.enrolled)

			assert.Equal(t, tc.wantMethods, ac.AuthMethods)
			require.NotNil(t, ac.OTPClaimGeneration)
			assert.Equal(t, tc.verifiedGeneration, *ac.OTPClaimGeneration,
				"the claim is the authenticator this code was checked against or enrolled at (#542)")
			if tc.wantOTPConfigGenNil {
				assert.Nil(t, ac.OTPConfigGeneration)
			} else {
				require.NotNil(t, ac.OTPConfigGeneration)
				assert.Equal(t, tc.wantOTPConfigGen, *ac.OTPConfigGeneration)
			}
			require.NotNil(t, ac.AuthenticatedAt)
			assert.True(t, now.Equal(*ac.AuthenticatedAt), "the instant verified")
			assert.Equal(t, time.UTC, ac.AuthenticatedAt.Location(), "stored in UTC")
			assert.Equal(t, tc.level1Completed, ac.Level1AuthCompleted, "OTP never writes level 1 (#129)")
			assert.Equal(t, AuthStateAuthenticationCompleted, ac.AuthState)
			assert.Empty(t, ac.OTPKeyURL, "the spent enrolment key is cleared (#247)")
			assert.Equal(t, int64(42), ac.UserID, "OTP writes no user")
			assert.Equal(t, "openid", ac.Scope, "OTP writes no request field")
		})
	}
}

// RecordRecoveryCodeVerified records a recovery code as RecordOTPVerified records an authenticator
// code, under its own method: the claim is tied to the generation of the authenticator the code's
// set came with, so removing that authenticator restarts the sign-in as for a code (#257 decisions
// 4 and 5, #542). It never enrols, so what /auth/level2 captured stays.
func TestRecordRecoveryCodeVerified(t *testing.T) {
	now := time.Date(2026, 10, 31, 9, 15, 0, 0, time.FixedZone("UTC-3", -3*60*60))
	captured := int64(4)
	adopted := int64(2)
	ac := &AuthContext{
		AuthState:           AuthStateLevel2OTP,
		AuthMethods:         "pwd",
		OTPConfigGeneration: &captured,
		OTPClaimGeneration:  &adopted,
		Level1AuthCompleted: true,
		OTPKeyURL:           "otpauth://totp/spent",
		UserID:              42,
	}

	ac.RecordRecoveryCodeVerified(now, 4)

	assert.Equal(t, "pwd recovery_code", ac.AuthMethods)
	assert.True(t, ac.ClaimsOTP())
	require.NotNil(t, ac.OTPClaimGeneration)
	assert.Equal(t, int64(4), *ac.OTPClaimGeneration)
	require.NotNil(t, ac.OTPConfigGeneration)
	assert.Equal(t, int64(4), *ac.OTPConfigGeneration, "what level 2 captured is kept")
	require.NotNil(t, ac.AuthenticatedAt)
	assert.True(t, now.Equal(*ac.AuthenticatedAt))
	assert.Equal(t, time.UTC, ac.AuthenticatedAt.Location())
	assert.True(t, ac.Level1AuthCompleted, "left as it was")
	assert.Equal(t, AuthStateAuthenticationCompleted, ac.AuthState)
	assert.Empty(t, ac.OTPKeyURL)
	assert.Equal(t, int64(42), ac.UserID)

	t.Run("step-up recovery code on a marked session removes remembered_browser", func(t *testing.T) {
		marked := &AuthContext{
			AuthState:           AuthStateLevel2OTP,
			AuthMethods:         "pwd remembered_browser",
			OTPConfigGeneration: &captured,
			OTPClaimGeneration:  &adopted,
			Level1AuthCompleted: false,
			UserID:              42,
		}

		marked.RecordRecoveryCodeVerified(now, 4)

		assert.Equal(t, "pwd recovery_code", marked.AuthMethods)
		assert.True(t, marked.ClaimsOTP())
		assert.False(t, marked.Level1AuthCompleted)
		require.NotNil(t, marked.OTPClaimGeneration)
		assert.Equal(t, int64(4), *marked.OTPClaimGeneration)
		require.NotNil(t, marked.AuthenticatedAt)
		assert.True(t, now.Equal(*marked.AuthenticatedAt))
		assert.Equal(t, AuthStateAuthenticationCompleted, marked.AuthState)
	})
}

func TestAuthContext_PasswordProofExpired(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	zero := time.Time{}

	cases := []struct {
		name               string
		level1Completed    bool
		passwordVerifiedAt *time.Time
		now                time.Time
		want               bool
	}{
		{
			name:               "session-backed ceremony is never capped even with nil password time",
			level1Completed:    false,
			passwordVerifiedAt: nil,
			now:                base.Add(2 * time.Hour),
			want:               false,
		},
		{
			name:               "password-backed ceremony with nil password time fails closed",
			level1Completed:    true,
			passwordVerifiedAt: nil,
			now:                base,
			want:               true,
		},
		{
			name:               "password-backed ceremony with zero password time fails closed",
			level1Completed:    true,
			passwordVerifiedAt: &zero,
			now:                base,
			want:               true,
		},
		{
			name:               "under 30 minutes stands",
			level1Completed:    true,
			passwordVerifiedAt: &base,
			now:                base.Add(29*time.Minute + 59*time.Second),
			want:               false,
		},
		{
			name:               "exactly 30 minutes stands",
			level1Completed:    true,
			passwordVerifiedAt: &base,
			now:                base.Add(30 * time.Minute),
			want:               false,
		},
		{
			name:               "a moment past 30 minutes is expired",
			level1Completed:    true,
			passwordVerifiedAt: &base,
			now:                base.Add(30*time.Minute + time.Nanosecond),
			want:               true,
		},
		{
			name:               "a non-UTC clock compares in UTC",
			level1Completed:    true,
			passwordVerifiedAt: &base,
			now:                base.Add(30 * time.Minute).In(time.FixedZone("UTC-3", -3*60*60)),
			want:               false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ac := &AuthContext{
				Level1AuthCompleted: tc.level1Completed,
				PasswordVerifiedAt:  tc.passwordVerifiedAt,
			}
			assert.Equal(t, tc.want, ac.PasswordProofExpired(tc.now))
		})
	}
}
