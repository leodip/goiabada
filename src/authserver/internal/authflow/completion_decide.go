package authflow

import (
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/userconsent"
)

// completionFacts is what decideCompletion decides from, every one of them read before the
// decision.
type completionFacts struct {
	// sessionPresent, sessionValid and sessionOwned are about the session the browser arrived with.
	sessionPresent bool
	sessionValid   bool
	sessionOwned   bool
	// level1Completed is the ceremony's Level1AuthCompleted.
	level1Completed bool
	// credentialEntered says a credential was accepted in this ceremony: AuthenticatedAt is set.
	credentialEntered bool
	// raisesPrivilege is usersession.WillRaisePrivilege for the arrived-with session.
	raisesPrivilege bool
	// level2GenerationCaptured says the ceremony captured the user's level-2 generation.
	level2GenerationCaptured bool
	target                   record.ACRLevel
}

// completionPlan is decideCompletion's answer, one of three modes: reuseSessionPlan,
// createSessionPlan or restartPlan. Each carries only what its own arm does beyond its core write, and
// each is built through its constructor (reuseSession, createSession, restartAtLevel1) so every
// attribute Completion acts on is one a decision chose.
type completionPlan interface {
	// completionPlan seals the set to the three modes.
	completionPlan()
}

// reuseSessionPlan binds the session the browser arrived with, valid and this user's, raising it to
// this ceremony's authentication or, when the ceremony authenticated afresh, replacing it (#537).
// Its four attributes are independent of each other.
type reuseSessionPlan struct {
	// rotateIdentifier rotates the browser session's identifier before the bind (#266).
	rotateIdentifier bool
	// refreshAuthTime writes the credential's instant onto the bound session.
	refreshAuthTime bool
	// replaceAuthentication writes this ceremony's level, methods and password instant onto the bound
	// session, as the create arm would stamp them on a new one (#537), and records its answer to Keep
	// me signed in in the browser session, as the create arm records it (#743).
	replaceAuthentication bool
	// promoteLevel2Generation records the generation the session answered level 2 against (#242, #1109 decision 6).
	promoteLevel2Generation bool
}

func (reuseSessionPlan) completionPlan() {}

// reuseSession is the reuse mode with the attributes given.
func reuseSession(rotateIdentifier, refreshAuthTime, replaceAuthentication,
	promoteLevel2Generation bool) reuseSessionPlan {

	return reuseSessionPlan{
		rotateIdentifier:        rotateIdentifier,
		refreshAuthTime:         refreshAuthTime,
		replaceAuthentication:   replaceAuthentication,
		promoteLevel2Generation: promoteLevel2Generation,
	}
}

// arrivedWithSession is the session the browser arrived with, as the create arm meets it: none,
// another user's, or this user's and not reusable. The three exclude each other, so a session is
// never both terminated and replaced.
type arrivedWithSession int

const (
	// arrivedWithNoSession: the browser carried no session, and the new one replaces nothing.
	arrivedWithNoSession arrivedWithSession = iota + 1
	// arrivedWithForeignSession: another user's, valid or not, which is terminated before the new one
	// is started (#133).
	arrivedWithForeignSession
	// arrivedWithOwnSession: this user's, expired, idle or older than max_age, which the new one
	// replaces without revoking what it authorized (#133, #243).
	arrivedWithOwnSession
)

// createSessionPlan starts a new session, after ending the arrived-with session when it is another
// user's.
type createSessionPlan struct {
	arrivedWith arrivedWithSession
}

func (createSessionPlan) completionPlan() {}

// createSession is the create mode, for the session the browser arrived with.
func createSession(arrivedWith arrivedWithSession) createSessionPlan {
	return createSessionPlan{arrivedWith: arrivedWith}
}

// terminatesForeignSession reports whether the arrived-with session is another user's, which the
// create arm terminates with its codes and refresh tokens.
func (p createSessionPlan) terminatesForeignSession() bool {
	return p.arrivedWith == arrivedWithForeignSession
}

// replacesOwnSession reports whether the arrived-with session is this user's, which the new session
// replaces.
func (p createSessionPlan) replacesOwnSession() bool {
	return p.arrivedWith == arrivedWithOwnSession
}

// restartPlan sends the ceremony back to level 1 (restart route 1), binding nothing.
type restartPlan struct{}

func (restartPlan) completionPlan() {}

// restartAtLevel1 is the restart mode.
func restartAtLevel1() restartPlan {
	return restartPlan{}
}

// decideCompletion decides how the end of an authentication ceremony binds it to a session.
//
// Reuse needs the arrived-with session both valid and owned. The browser can carry user A's cookie
// while user B authenticates (prompt=login and an id_token_hint naming someone else both reach the
// password form without clearing it, and an invalid session row keeps its cookie), and reusing A's
// session for B's ceremony would bind B's code to a session B does not own and rewrite A's session
// (#133). On that arm, reuseSession:
//
//   - the identifier rotates when the bind will raise a privilege, OWASP's "regenerate on any
//     privilege level change", since this server's ACR levels are privilege levels (#266 decision 6).
//     It is no fixation defence: fixation is closed on the create arm, in bindNewSession's rotation;
//   - AuthTime is refreshed when a credential was entered in this ceremony (prompt=login, a step-up),
//     since the bind otherwise keeps the session's, which is right for SSO reuse only;
//   - the level and methods are replaced with this ceremony's when it completed level 1 itself
//     (prompt=login, an id_token_hint naming someone else, a restart). That makes it a new
//     authentication, and /auth/level1completed has already asked it for every factor its target
//     needs (#537), so the session ends up as the create arm would stamp a new one: the target level,
//     this ceremony's methods and its credential's instant, the one authentication OIDC Core 1.0
//     section 2 has acr, amr and auth_time describe. That can lower the session: prompt=login at a
//     level 1 client over a level 3 session leaves it at level 1 with amr "pwd". Do not undo this:
//     keeping level 3 beside "pwd" contradicts itself (#239 finding F4), and merging the methods back
//     to "pwd otp" beside a fresh AuthTime claims a code never entered then (PR #238 decision 9). The
//     session row is kept, so other clients' session-bound refresh tokens keep working;
//   - the OTP config generation is promoted when the ceremony captured one and the target is above
//     level 1, the level test ceremony.StepUpOwed applies, so the two agree. The password step
//     captures too, and without the level test a prompt=login ceremony at a level 1 client would
//     discharge a level 2 obligation it never addressed (#242 decision 3).
//
// With no session this ceremony may reuse, only level 1 performed in this ceremony
// (level1Completed) creates one; otherwise the ceremony restarts at level 1 (restartAtLevel1), so a
// ceremony whose session ended mid-flight never mints a session from its UserID with no proof anyone
// authenticated (#129 decision 6). It reads level1Completed, not credentialEntered, because AuthenticatedAt is also
// set by a code entered over a reused session, with no password (#129 decision 15). The second pass
// sets level1Completed at the password step, so the restart does not loop, and a session deleted
// before the user signs in afresh still succeeds (#46).
//
// On the create arm, createSession, an arrived-with session that is another user's is terminated,
// valid or not: the browser carries its cookie either way, and its offline grants would keep working
// on a row nobody can resume (#133). One that is this user's is not reusable (expired, idle, or older than
// the max_age asked for), so the new session replaces it (#133, #243).
func decideCompletion(f completionFacts) completionPlan {
	if f.sessionValid && f.sessionOwned {
		return reuseSession(
			f.raisesPrivilege,   // rotateIdentifier
			f.credentialEntered, // refreshAuthTime
			f.level1Completed,   // replaceAuthentication
			f.level2GenerationCaptured && ceremony.TargetRequiresSecondFactor(f.target), // promoteLevel2Generation
		)
	}
	if !f.level1Completed {
		return restartAtLevel1()
	}
	switch {
	case !f.sessionPresent:
		return createSession(arrivedWithNoSession)
	case f.sessionOwned:
		return createSession(arrivedWithOwnSession)
	default:
		return createSession(arrivedWithForeignSession)
	}
}

// beforeBindingAnswer is what Completion does with the ceremony's user before an arm binds a
// session.
type beforeBindingAnswer int

const (
	// beforeBindingBind lets the arm bind.
	beforeBindingBind beforeBindingAnswer = iota + 1
	// beforeBindingUserMissing answers 500: the ceremony's user no longer exists.
	beforeBindingUserMissing
	// beforeBindingHintMismatch answers login_required: the ceremony's user is not the id_token_hint's.
	beforeBindingHintMismatch
	// beforeBindingUserDisabled answers access_denied: the ceremony's user has been disabled.
	beforeBindingUserDisabled
	// beforeBindingGenerationMoved restarts the ceremony at level 1 (restart route 1).
	beforeBindingGenerationMoved
	// beforeBindingLevel2EvidenceStale restarts the ceremony at level 1 (restart route 1): it
	// names a level-2 proof from a credential the user no longer holds at that generation.
	beforeBindingLevel2EvidenceStale
	// beforeBindingLevel1ProofExpired restarts the ceremony at level 1 (restart route 1): it
	// verified level 1 itself and that first-level proof is missing, zero, or more than 30 minutes
	// old (#945 decisions 5 and 6, #1109 decision 5).
	beforeBindingLevel1ProofExpired
	// beforeBindingFreshProofDisallowed restarts the ceremony at level 1 (restart route 1): a
	// method verified freshly during this ceremony is no longer accepted under the active
	// deployment policy (#1110 decision 1).
	beforeBindingFreshProofDisallowed
)

// decideBeforeBinding decides on the ceremony's user before either arm binds a session, so a refused
// or restarted ceremony leaves no session row behind that /auth/issue would refuse to use (#522
// decision 6). ceremonyGeneration is the authentication generation the ceremony holds, captured at
// its level-1 step or inherited from the session it reused. hintSubject is the id_token_hint's
// sub, empty when the request carried none. level1ProofExpired reports whether a fresh level-1
// ceremony has passed the 30-minute cap (#945 decisions 5 and 6, #1109 decision 5). In order of
// precedence:
//
//   - a missing user is refused;
//   - a user who is not the hint's is refused, the answer /auth/issue gives the same ceremony one
//     step later (#535). It is asked before the disabled user, as /auth/issue asks it there: the
//     client is owed login_required for the user its hint named, not access_denied about an
//     account the hint never named;
//   - a disabled user is refused, as /auth/issue refuses one. It is asked before the generation,
//     which a disable moves on too: the client is owed access_denied, not a sign-in form the
//     disabled account cannot get past;
//   - a generation other than the ceremony's restarts at level 1, the restart /auth/issue would make
//     one step later, compared as the token endpoint compares it at redemption. The user's current
//     value is never read into the ceremony, which would launder a sign-in that began before a
//     credential change into the generation that change established (#106 decision 11);
//   - a ceremony whose methods name a level-2 proof restarts at level 1 unless the user still holds
//     an active level-2 method at the recorded generation (signinmethods.Level2Evidence). A removal
//     lowers the user's sessions, but a ceremony in flight adopted the session's methods before that,
//     and binding it would merge the level-2 proof back into the lowered session. A credential set up
//     since makes no difference: the proof came from the one removed. The write asks again under
//     the user's row lock, for a removal landing after this (#542 decision 1, #1109 decision 6, #1110
//     decision 1);
//   - a ceremony that verified level 1 itself restarts at level 1 once its first-level proof is
//     missing, zero, or more than 30 minutes old (ceremony.Level1ProofExpired, #945 decisions 5
//     and 6, #1109 decision 5);
//   - a ceremony carrying a fresh proof whose method is no longer accepted under the active
//     deployment policy restarts at level 1 (#1110 decision 1).
func decideBeforeBinding(user *record.User, ceremonyGeneration int64, level2Evidence signinmethods.Level2Evidence,
	hintSubject string, level1ProofExpired bool) beforeBindingAnswer {
	return decideBeforeBindingWithRegistry(signinmethods.Default(), user, ceremonyGeneration, level2Evidence,
		hintSubject, level1ProofExpired, false)
}

func decideBeforeBindingWithRegistry(registry *signinmethods.Registry, user *record.User, ceremonyGeneration int64,
	level2Evidence signinmethods.Level2Evidence, hintSubject string, level1ProofExpired bool,
	freshProofDisallowed bool) beforeBindingAnswer {
	if user == nil {
		return beforeBindingUserMissing
	}
	if hintSubject != "" && user.Subject != hintSubject {
		return beforeBindingHintMismatch
	}
	if !user.Enabled {
		return beforeBindingUserDisabled
	}
	if user.AuthStateGeneration != ceremonyGeneration {
		return beforeBindingGenerationMoved
	}
	if !level2Evidence.StandsForWithRegistry(registry, user) {
		return beforeBindingLevel2EvidenceStale
	}
	if level1ProofExpired {
		return beforeBindingLevel1ProofExpired
	}
	if freshProofDisallowed {
		return beforeBindingFreshProofDisallowed
	}
	return beforeBindingBind
}

// afterBindingFact is a fact decideAfterBinding needs and has not been given. Completion loads it
// and asks again.
type afterBindingFact int

const (
	// afterBindingFactNone means the answer is decided.
	afterBindingFactNone afterBindingFact = iota
	// afterBindingFactEffectiveScope is the ceremony's scope narrowed to what the user holds, as
	// AuthContext.SetScope stores it.
	afterBindingFactEffectiveScope
	// afterBindingFactConsent is the user's stored consent to the client, or none.
	afterBindingFactConsent
)

// afterBindingAnswer is where a ceremony bound to a session goes next.
type afterBindingAnswer int

const (
	// afterBindingUndecided is returned beside a fact still to load.
	afterBindingUndecided afterBindingAnswer = iota
	// afterBindingNoScope answers access_denied when the filtered effective scope is empty or holds
	// only offline_access.
	afterBindingNoScope
	// afterBindingConsent goes on to the consent screen.
	afterBindingConsent
	// afterBindingIssue goes on to issuance.
	afterBindingIssue
)

// afterBindingFacts is what decideAfterBinding decides from. EffectiveScope is nil until it has been
// loaded.
type afterBindingFacts struct {
	// PromptConsent is the prompt's consent token.
	PromptConsent bool
	// ConsentRequired is the client's ConsentRequired.
	ConsentRequired bool
	// ClientIdentifier is the client's ClientIdentifier.
	ClientIdentifier string
	// IsPublic is whether the client is a public client.
	IsPublic bool
	// TrustedFirstParty is whether the client is opted in as a Trusted First-Party client (#1278).
	TrustedFirstParty bool
	// RemembersConsent is the client's RemembersConsent: whether the user's stored consent may stand
	// in for the consent screen.
	RemembersConsent bool
	EffectiveScope   *string
	// ConsentLoaded is set once the consent has been looked up; Consent is nil when there is none.
	ConsentLoaded bool
	Consent       *record.UserConsent
}

// decideAfterBinding decides where a ceremony goes once it is bound to a session, or names the next
// fact it needs to decide that. The user is enabled by now, since decideBeforeBinding refused a
// disabled one, so the scope is filtered only for a user who may be issued something. In order of
// precedence:
//
//   - a scope that grants nothing (empty, or offline_access alone) is answered access_denied
//     (#903 decisions 1 and 2);
//   - prompt=consent, the client's ConsentRequired or offline_access goes to the consent screen,
//     which then skips itself for a scope already consented unless offline_access or prompt=consent
//     is there or the client does not remember consent;
//   - a scope owed a consent whatever the client says (userconsent.AlwaysOwed) goes to the consent
//     screen unless the user's stored consent covers it, the one case the stored consent is read
//     here (#509 decision 1). A client that does not remember consent, a public one with Remember
//     consent off, goes to the consent screen without the stored consent being read: nothing proves
//     the request comes from the app the user approved (#711 decision 2);
//   - otherwise the ceremony goes on to issuance.
//
// The consent table on the Clients concept page describes this together with the consent step's
// own rule.
func decideAfterBinding(f afterBindingFacts) (afterBindingAnswer, afterBindingFact) {
	if f.EffectiveScope == nil {
		return afterBindingUndecided, afterBindingFactEffectiveScope
	}
	if oidc.ScopeGrantsNothing(*f.EffectiveScope) {
		return afterBindingNoScope, afterBindingFactNone
	}
	if f.PromptConsent || f.ConsentRequired || oidc.HasOfflineAccessScope(*f.EffectiveScope) {
		return afterBindingConsent, afterBindingFactNone
	}
	if owed := userconsent.AlwaysOwed(f.ClientIdentifier, f.IsPublic, f.TrustedFirstParty, *f.EffectiveScope); len(owed) > 0 {
		if !f.RemembersConsent {
			return afterBindingConsent, afterBindingFactNone
		}
		if !f.ConsentLoaded {
			return afterBindingUndecided, afterBindingFactConsent
		}
		if !userconsent.Covers(f.Consent, owed) {
			return afterBindingConsent, afterBindingFactNone
		}
	}
	return afterBindingIssue, afterBindingFactNone
}
