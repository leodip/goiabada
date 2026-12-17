package authflow

import (
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every arm /auth/completed can bind a ceremony through, and what each arm does beyond its core
// write. The handler cases show each arm reaching its act; which arm a ceremony takes is decided
// here (#437 seam 1). Each plan is read in the frozen reference's shape (frozenShapeOf), which
// TestDecideCompletion_MatchesTheFrozenReferenceForEveryCombination holds the decision to whole.
func TestDecideCompletion(t *testing.T) {
	testCases := []struct {
		name  string
		facts completionFacts
		want  frozenCompletionPlan
	}{
		// Reuse: the arrived-with session is valid and the ceremony's (#133).
		{
			name:  "a valid owned session is reused, with nothing else to do for an SSO pass",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, target: record.ACRLevel1},
			want:  frozenCompletionPlan{arm: frozenArmReuse},
		},
		{
			// Reuse asks nothing of level 1: an SSO pass never saw the password form.
			name:  "reuse does not need level 1 completed in this ceremony",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, level1Completed: false},
			want:  frozenCompletionPlan{arm: frozenArmReuse},
		},
		{
			name:  "a bump that raises a privilege rotates the identifier first",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, raisesPrivilege: true},
			want:  frozenCompletionPlan{arm: frozenArmReuse, rotateIdentifier: true},
		},
		{
			name:  "a credential entered in this ceremony refreshes AuthTime",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, credentialEntered: true},
			want:  frozenCompletionPlan{arm: frozenArmReuse, refreshAuthTime: true},
		},
		{
			name: "a captured OTP generation is promoted for level2_optional",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true,
				level2GenerationCaptured: true, target: record.ACRLevel2Optional},
			want: frozenCompletionPlan{arm: frozenArmReuse, promoteLevel2Generation: true},
		},
		{
			name: "a captured OTP generation is promoted for level2_mandatory",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true,
				level2GenerationCaptured: true, target: record.ACRLevel2Mandatory},
			want: frozenCompletionPlan{arm: frozenArmReuse, promoteLevel2Generation: true},
		},
		{
			// The password handler captures too, and a level 1 target never addressed level 2 (#242
			// decision 3).
			name: "a captured OTP generation is not promoted for a level 1 target",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true,
				level2GenerationCaptured: true, target: record.ACRLevel1},
			want: frozenCompletionPlan{arm: frozenArmReuse},
		},
		{
			name:  "nothing is promoted without a capture, whatever the target",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, target: record.ACRLevel2Mandatory},
			want:  frozenCompletionPlan{arm: frozenArmReuse},
		},
		{
			// prompt=login over the user's own valid session: a new authentication, so the session
			// takes its level and methods rather than keeping the ones an earlier authentication
			// left (#537).
			name: "level 1 completed in this ceremony replaces the reused session's authentication",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, level1Completed: true,
				credentialEntered: true, target: record.ACRLevel1},
			want: frozenCompletionPlan{arm: frozenArmReuse, refreshAuthTime: true, replaceAuthentication: true},
		},
		{
			// A step-up over an SSO pass entered a credential, the code, but verified no password,
			// so it extends the session's authentication rather than replacing it.
			name: "a code entered over a reused session refreshes AuthTime and replaces nothing",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true,
				credentialEntered: true, level2GenerationCaptured: true, target: record.ACRLevel2Mandatory},
			want: frozenCompletionPlan{arm: frozenArmReuse, refreshAuthTime: true, promoteLevel2Generation: true},
		},
		{
			name: "every reuse flag at once",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: true, raisesPrivilege: true,
				level1Completed: true, credentialEntered: true, level2GenerationCaptured: true, target: record.ACRLevel2Optional},
			want: frozenCompletionPlan{arm: frozenArmReuse, rotateIdentifier: true, refreshAuthTime: true,
				replaceAuthentication: true, promoteLevel2Generation: true},
		},

		// Restart: no reusable session and no level 1 in this ceremony (#129 decision 6).
		{
			name:  "no session and no level 1 restarts",
			facts: completionFacts{},
			want:  frozenCompletionPlan{arm: frozenArmRestart},
		},
		{
			// AuthenticatedAt has two writers, and OTP alone is not level 1 (#129 decision 15).
			name:  "a credential entered without level 1 still restarts",
			facts: completionFacts{credentialEntered: true, level2GenerationCaptured: true, target: record.ACRLevel2Optional},
			want:  frozenCompletionPlan{arm: frozenArmRestart},
		},
		{
			name:  "an expired owned session without level 1 restarts, and is not replaced",
			facts: completionFacts{sessionPresent: true, sessionValid: false, sessionOwned: true},
			want:  frozenCompletionPlan{arm: frozenArmRestart},
		},
		{
			// Destroying somebody's session must follow a real authentication in this ceremony.
			name:  "a foreign session without level 1 restarts, and is not terminated",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: false},
			want:  frozenCompletionPlan{arm: frozenArmRestart},
		},

		// Create: no reusable session, level 1 done in this ceremony.
		{
			name:  "no session with level 1 creates one, terminating and replacing nothing",
			facts: completionFacts{level1Completed: true},
			want:  frozenCompletionPlan{arm: frozenArmCreate},
		},
		{
			name:  "a valid foreign session is terminated before the new one is created",
			facts: completionFacts{sessionPresent: true, sessionValid: true, sessionOwned: false, level1Completed: true},
			want:  frozenCompletionPlan{arm: frozenArmCreate, terminateForeignSession: true},
		},
		{
			// A row that can never be resumed is still a cookie in this browser with grants behind it.
			name:  "an expired foreign session is terminated as well",
			facts: completionFacts{sessionPresent: true, sessionValid: false, sessionOwned: false, level1Completed: true},
			want:  frozenCompletionPlan{arm: frozenArmCreate, terminateForeignSession: true},
		},
		{
			name:  "an expired owned session is replaced by the new one, not terminated",
			facts: completionFacts{sessionPresent: true, sessionValid: false, sessionOwned: true, level1Completed: true},
			want:  frozenCompletionPlan{arm: frozenArmCreate, replaceOwnSession: true},
		},
		{
			name: "the reuse flags stay off on the create arm",
			facts: completionFacts{level1Completed: true, raisesPrivilege: true, credentialEntered: true,
				level2GenerationCaptured: true, target: record.ACRLevel2Mandatory},
			want: frozenCompletionPlan{arm: frozenArmCreate},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, frozenShapeOf(t, decideCompletion(tc.facts)))
		})
	}
}

// What /auth/completed does with the ceremony's user before an arm binds a session (#522 decision
// 6). The ceremony authenticated at generation 7, and names no one-time code unless claimsOTP says,
// from the authenticator at otp_config_generation claimGeneration. It carries no id_token_hint
// unless hintSubject says one.
func TestDecideBeforeBinding(t *testing.T) {
	testCases := []struct {
		name               string
		user               *record.User
		claimsOTP          bool
		claimGeneration    int64
		missingEvidenceGen bool
		hintSubject        string
		level1ProofExpired bool
		want               beforeBindingAnswer
	}{
		{name: "an enabled user at the ceremony's generation is bound",
			user: &record.User{Enabled: true, AuthStateGeneration: 7}, want: beforeBindingBind},
		{name: "a missing user", user: nil, want: beforeBindingUserMissing},
		{name: "a user with a subject is bound when the request carried no hint",
			user: &record.User{Subject: "s", Enabled: true, AuthStateGeneration: 7}, want: beforeBindingBind},
		{name: "the hint's user is bound",
			user:        &record.User{Subject: "the-hint", Enabled: true, AuthStateGeneration: 7},
			hintSubject: "the-hint", want: beforeBindingBind},
		{name: "a user who is not the hint's is refused",
			user:        &record.User{Subject: "someone-else", Enabled: true, AuthStateGeneration: 7},
			hintSubject: "the-hint", want: beforeBindingHintMismatch},
		{
			// The answer /auth/issue gives the same ceremony, and its order: the client is owed
			// login_required, not access_denied about an account the hint never named (#535).
			name:        "a hint mismatch is refused before a disabled user is answered",
			user:        &record.User{Subject: "someone-else", Enabled: false, AuthStateGeneration: 7},
			hintSubject: "the-hint", want: beforeBindingHintMismatch,
		},
		{name: "a hint mismatch is refused before the generation is compared",
			user:        &record.User{Subject: "someone-else", Enabled: true, AuthStateGeneration: 8},
			hintSubject: "the-hint", want: beforeBindingHintMismatch},
		{name: "a hint mismatch is refused before the level-1 proof cap is asked about",
			user:               &record.User{Subject: "someone-else", Enabled: true, AuthStateGeneration: 7},
			hintSubject:        "the-hint",
			level1ProofExpired: true, want: beforeBindingHintMismatch},
		{name: "a disabled user is refused",
			user: &record.User{Enabled: false, AuthStateGeneration: 7}, want: beforeBindingUserDisabled},
		{
			// A disable moves the generation on too, and the client is owed access_denied.
			name: "a disabled user is refused before the generation is compared",
			user: &record.User{Enabled: false, AuthStateGeneration: 8}, want: beforeBindingUserDisabled,
		},
		{name: "a disabled user is refused before the level-1 proof cap is asked about",
			user:               &record.User{Enabled: false, AuthStateGeneration: 7},
			level1ProofExpired: true, want: beforeBindingUserDisabled},
		{name: "a generation moved on restarts",
			user: &record.User{Enabled: true, AuthStateGeneration: 8}, want: beforeBindingGenerationMoved},
		{
			// Any difference, not only a later one: the comparison is the token endpoint's.
			name: "a generation behind the ceremony's restarts as well",
			user: &record.User{Enabled: true, AuthStateGeneration: 6}, want: beforeBindingGenerationMoved,
		},
		{name: "a moved generation is named before the password cap",
			user:               &record.User{Enabled: true, AuthStateGeneration: 8},
			level1ProofExpired: true, want: beforeBindingGenerationMoved},
		{
			// The authenticator was removed while the ceremony was in flight, after it adopted a
			// session naming it or verified a code itself (#542 decision 1).
			name:      "a ceremony naming a code for a user with no authenticator restarts",
			user:      &record.User{Enabled: true, AuthStateGeneration: 7},
			claimsOTP: true, want: beforeBindingLevel2EvidenceStale,
		},
		{name: "a ceremony naming a code for a user with the authenticator it came from is bound",
			user:      &record.User{Enabled: true, AuthStateGeneration: 7, OTPEnabled: true, Level2Generation: 2},
			claimsOTP: true, claimGeneration: 2, want: beforeBindingBind},
		{
			// Removed and another set up while the ceremony was in flight: the code came from the
			// one removed, and the new one never gave one (#542 review).
			name:      "a ceremony naming a code from an authenticator replaced since restarts",
			user:      &record.User{Enabled: true, AuthStateGeneration: 7, OTPEnabled: true, Level2Generation: 4},
			claimsOTP: true, claimGeneration: 2, want: beforeBindingLevel2EvidenceStale,
		},
		{
			name:               "a ceremony naming a level-2 proof with no recorded generation restarts",
			user:               &record.User{Enabled: true, AuthStateGeneration: 7, OTPEnabled: true, Level2Generation: 2},
			claimsOTP:          true,
			missingEvidenceGen: true,
			want:               beforeBindingLevel2EvidenceStale,
		},
		{
			name:            "a ceremony naming a level-2 proof ahead of the user's generation restarts",
			user:            &record.User{Enabled: true, AuthStateGeneration: 7, OTPEnabled: true, Level2Generation: 2},
			claimsOTP:       true,
			claimGeneration: 5,
			want:            beforeBindingLevel2EvidenceStale,
		},
		{name: "a ceremony naming no code is bound whatever the user has",
			user: &record.User{Enabled: true, AuthStateGeneration: 7}, want: beforeBindingBind},
		{name: "a disabled user is refused before the authenticator is asked about",
			user:      &record.User{Enabled: false, AuthStateGeneration: 7},
			claimsOTP: true, want: beforeBindingUserDisabled},
		{name: "a moved generation is named before a removed authenticator",
			user:      &record.User{Enabled: true, AuthStateGeneration: 8},
			claimsOTP: true, want: beforeBindingGenerationMoved},
		{name: "a removed authenticator is named before the level-1 proof cap",
			user:               &record.User{Enabled: true, AuthStateGeneration: 7},
			claimsOTP:          true,
			level1ProofExpired: true, want: beforeBindingLevel2EvidenceStale},
		{name: "a level-1 proof past the 30-minute cap restarts",
			user:               &record.User{Enabled: true, AuthStateGeneration: 7},
			level1ProofExpired: true, want: beforeBindingLevel1ProofExpired},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var gen *int64
			if !tc.missingEvidenceGen {
				g := tc.claimGeneration
				gen = &g
			}
			claim := signinmethods.Level2Evidence{Claimed: tc.claimsOTP, Generation: gen}
			assert.Equal(t, tc.want, decideBeforeBinding(tc.user, 7, claim, tc.hintSubject, tc.level1ProofExpired))
		})
	}
}

// afterBindingWorld is what Completion.Run would load after binding, answered from the row.
type afterBindingWorld struct {
	promptConsent    bool
	consentRequired  bool
	clientIdentifier string
	effectiveScope   string
	consentScope     *string // nil for no consent row
	// forgetsConsent is a public client with Remember consent off, whose stored consent never stands
	// in for the consent screen (#711).
	forgetsConsent bool
}

// driveAfterBinding runs decideAfterBinding as Completion.Run does, loading each fact it
// asks for from the world, and answers the answer and the facts in the order they were asked for.
func driveAfterBinding(t *testing.T, world afterBindingWorld) (afterBindingAnswer, []afterBindingFact) {
	t.Helper()

	facts := afterBindingFacts{
		PromptConsent:    world.promptConsent,
		ConsentRequired:  world.consentRequired,
		ClientIdentifier: world.clientIdentifier,
		RemembersConsent: !world.forgetsConsent,
	}
	var asked []afterBindingFact
	for {
		answer, need := decideAfterBinding(facts)
		if need == afterBindingFactNone {
			require.NotEqual(t, afterBindingUndecided, answer, "a decided ceremony has an answer")
			return answer, asked
		}
		require.NotContains(t, asked, need, "each fact is loaded once")
		asked = append(asked, need)

		switch need {
		case afterBindingFactEffectiveScope:
			scope := world.effectiveScope
			facts.EffectiveScope = &scope
		case afterBindingFactConsent:
			facts.ConsentLoaded = true
			if world.consentScope != nil {
				facts.Consent = &record.UserConsent{UserID: 7, Scope: *world.consentScope}
			}
		default:
			require.FailNow(t, "an unknown fact", "%v", need)
		}
	}
}

// Where a ceremony bound to a session goes, and whether the scope is filtered on the way.
func TestDecideAfterBinding(t *testing.T) {
	const (
		scope   = afterBindingFactEffectiveScope
		consent = afterBindingFactConsent
	)
	scopes := func(s string) *string { return &s }

	testCases := []struct {
		name       string
		world      afterBindingWorld
		wantAnswer afterBindingAnswer
		wantReads  []afterBindingFact
	}{
		{
			name:       "a user holding none of the scopes is refused",
			world:      afterBindingWorld{effectiveScope: ""},
			wantAnswer: afterBindingNoScope,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "no scope is refused before prompt=consent is honoured",
			world:      afterBindingWorld{promptConsent: true, effectiveScope: ""},
			wantAnswer: afterBindingNoScope,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "offline_access alone grants nothing and is refused",
			world:      afterBindingWorld{effectiveScope: "offline_access"},
			wantAnswer: afterBindingNoScope,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "repeated offline_access grants nothing and is refused",
			world:      afterBindingWorld{effectiveScope: "offline_access offline_access"},
			wantAnswer: afterBindingNoScope,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "offline_access alone is refused before prompt=consent and consent required are honoured",
			world:      afterBindingWorld{promptConsent: true, consentRequired: true, effectiveScope: "offline_access"},
			wantAnswer: afterBindingNoScope,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "prompt=consent goes to the consent screen",
			world:      afterBindingWorld{promptConsent: true, effectiveScope: "openid"},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "a client requiring consent goes to the consent screen",
			world:      afterBindingWorld{consentRequired: true, effectiveScope: "openid"},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "offline_access in the effective scope goes to the consent screen",
			world:      afterBindingWorld{effectiveScope: "openid offline_access"},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "offline_access beside a permission goes to the consent screen",
			world:      afterBindingWorld{effectiveScope: "offline_access billing:read"},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "no consent needed goes to issuance",
			world:      afterBindingWorld{effectiveScope: "openid profile"},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope},
		},
		// authserver:manage-account is owed the consent screen whatever the client's Consent
		// required says, unless the user's stored consent to the client covers it, and the admin
		// console's client skips it (#509 decisions 1 and 2).
		{
			name: "manage-account from a consent-off client with no stored consent goes to the consent screen",
			world: afterBindingWorld{clientIdentifier: "crafted-link-client",
				effectiveScope: "openid authserver:manage-account"},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope, consent},
		},
		{
			name: "manage-account with a stored consent leaving it out goes to the consent screen",
			world: afterBindingWorld{clientIdentifier: "crafted-link-client",
				effectiveScope: "openid authserver:manage-account", consentScope: scopes("openid profile")},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope, consent},
		},
		{
			// A consent-off client is asked about manage-account and nothing else, so a stored
			// consent covering it is enough even when it leaves profile out.
			name: "manage-account covered by the stored consent goes to issuance",
			world: afterBindingWorld{clientIdentifier: "crafted-link-client",
				effectiveScope: "openid profile authserver:manage-account",
				consentScope:   scopes("openid authserver:manage-account")},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope, consent},
		},
		{
			name: "the admin console's client goes to issuance with manage-account and reads no consent",
			world: afterBindingWorld{clientIdentifier: "admin-console-client",
				effectiveScope: "authserver:manage authserver:manage-account email openid profile"},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope},
		},
		{
			// The user's permissions narrowed the scope, and what is about to be granted is what
			// the rule reads.
			name:       "manage-account filtered out of the effective scope is owed nothing",
			world:      afterBindingWorld{clientIdentifier: "crafted-link-client", effectiveScope: "openid"},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope},
		},
		{
			// A client requiring consent goes to the consent step as before, which reads the
			// stored consent itself.
			name: "manage-account from a client requiring consent goes to the consent screen without a read here",
			world: afterBindingWorld{clientIdentifier: "crafted-link-client", consentRequired: true,
				effectiveScope: "openid authserver:manage-account"},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope},
		},
		// A public client with Remember consent off: a stored consent never lets manage-account
		// through, and is not read, while a sign-in owing no consent is as before (#711 decision 2).
		{
			name: "manage-account from a client forgetting consent goes to the consent screen, its consent covering it unread",
			world: afterBindingWorld{clientIdentifier: "public-app", forgetsConsent: true,
				effectiveScope: "openid authserver:manage-account",
				consentScope:   scopes("openid authserver:manage-account")},
			wantAnswer: afterBindingConsent,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name: "manage-account from a public client remembering consent goes to issuance on a covering consent",
			world: afterBindingWorld{clientIdentifier: "public-app",
				effectiveScope: "openid authserver:manage-account",
				consentScope:   scopes("openid authserver:manage-account")},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope, consent},
		},
		{
			name:       "a client forgetting consent and owing none goes to issuance",
			world:      afterBindingWorld{clientIdentifier: "public-app", forgetsConsent: true, effectiveScope: "openid profile"},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name: "a client forgetting consent with manage-account filtered out goes to issuance",
			world: afterBindingWorld{clientIdentifier: "public-app", forgetsConsent: true,
				effectiveScope: "openid"},
			wantAnswer: afterBindingIssue,
			wantReads:  []afterBindingFact{scope},
		},
		{
			name:       "no scope is refused before manage-account is asked about",
			world:      afterBindingWorld{clientIdentifier: "crafted-link-client", effectiveScope: ""},
			wantAnswer: afterBindingNoScope,
			wantReads:  []afterBindingFact{scope},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			answer, reads := driveAfterBinding(t, tc.world)
			assert.Equal(t, tc.wantAnswer, answer)
			assert.Equal(t, tc.wantReads, reads)
		})
	}
}
