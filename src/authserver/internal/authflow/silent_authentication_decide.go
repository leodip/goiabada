package authflow

import (
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/userconsent"
)

// silentFact is a fact decideSilentAuthentication needs and has not been given. SilentAuthentication
// loads it and asks again.
type silentFact int

const (
	// silentFactNone means the answer is decided.
	silentFactNone silentFact = iota
	// silentFactSession is the browser's session with its user, or none.
	silentFactSession
	// silentFactValidity is whether the session is valid with the request's max_age applied.
	silentFactValidity
	// silentFactValidityWithoutMaxAge is whether it would be valid without max_age.
	silentFactValidityWithoutMaxAge
	// silentFactRememberedBrowserReuse is whether a canonical remembered-browser marked optional
	// session satisfies current destination policy and the presented entry for optional reuse
	// (#1172 decision 6).
	silentFactRememberedBrowserReuse
	// silentFactEffectiveScope is the requested scope narrowed to what the user holds.
	silentFactEffectiveScope
	// silentFactLegalDocuments is whether the user owes the acceptance step a legal document for
	// this client.
	silentFactLegalDocuments
	// silentFactConsent is the user's consent to this client, or none.
	silentFactConsent
)

// silentAuthenticationFacts is what decideSilentAuthentication decides from. The request, policy
// and client fields (PolicyUnusable, Registry, Policy, MaxAgeRequested, HintSubject, Target,
// ConsentRequired, ClientIdentifier, IsPublic, TrustedFirstParty, RemembersConsent) are set up
// front from the ceremony and its client; every other fact is unknown until SilentAuthentication
// has loaded it, a nil pointer or a false loaded flag.
type silentAuthenticationFacts struct {
	// PolicyUnusable says the active deployment sign-in method policy has an empty usable primary
	// list at level 1 or level 2; prompt=none refuses immediately with server_error without reading
	// session state or showing any page (#1110 decision 2).
	PolicyUnusable bool
	// Registry and Policy carry the active deployment policy used by the step-up check; nil falls
	// back to signinmethods.Default() and its default policy.
	Registry *signinmethods.Registry
	Policy   *signinmethods.LevelPolicy

	MaxAgeRequested bool
	HintSubject     string
	Target          record.ACRLevel
	// ConsentRequired is the client's ConsentRequired.
	ConsentRequired bool
	// ClientIdentifier is the client's ClientIdentifier.
	ClientIdentifier string
	// IsPublic is whether the client is a public client.
	IsPublic bool
	// TrustedFirstParty is whether the client is opted in as a Trusted First-Party client (#1278).
	TrustedFirstParty bool
	// RemembersConsent is the client's RemembersConsent: whether the user's stored consent may answer
	// for them.
	RemembersConsent bool

	// SessionLoaded is set once the session has been looked up; Session is nil when there is none,
	// and otherwise carries its User.
	SessionLoaded             bool
	Session                   *record.UserSession
	SessionValid              *bool
	SessionValidWithoutMaxAge *bool
	// RememberedBrowserReuseAllowed is set once destination policy and the presented entry have
	// been evaluated for a canonical remembered-browser marked optional session (#1172 decision 6).
	RememberedBrowserReuseAllowed *bool
	EffectiveScope                *string
	// LegalDocumentsOwed is whether the user owes the acceptance step a document for this client.
	LegalDocumentsOwed *bool
	// ConsentLoaded is set once the consent has been looked up; Consent is nil when there is none.
	ConsentLoaded bool
	Consent       *record.UserConsent
}

// silentAuthenticationAnswer is decideSilentAuthentication's answer: an error for the client, or an
// empty ErrorCode to proceed.
type silentAuthenticationAnswer struct {
	ErrorCode        string
	ErrorDescription string
	// UserDisabled says the refusal is for a disabled account, which is audited.
	UserDisabled bool
}

// decideSilentAuthentication decides whether a prompt=none request can be answered silently, or
// names the next fact it needs to decide that. The checks run in a fixed order and the first that
// fails is the answer, so each fact is asked for only once every check before it has passed:
//
//  1. the active deployment sign-in method policy is usable (non-empty usable lists at both
//     levels); otherwise it refuses with server_error without loading session or user state;
//  2. a session exists;
//  3. it is valid, and when it is not only because of max_age, the answer says so;
//  4. its user is enabled;
//  5. an id_token_hint names that user (OIDC Core 1.0 section 3.1.2.1: "MUST NOT reply with an ID
//     Token for a different user");
//  6. the step-up rule asks for no higher level (an unknown session ACR is insufficient);
//  7. level2_mandatory has an authenticator to satisfy it;
//  8. the user's authenticator has not changed since the session last answered the level 2
//     question, when the target asks it. A reader only: it refuses and promotes nothing, because no
//     interaction happened, which is what makes an identical second prompt=none request get the
//     identical answer (#242 decision 1). Steps 6 to 8 cover the step-up rule's answers in order
//     (also covering remembered-browser reuse and disallowed sign-in methods);
//  9. the user holds at least one requested scope other than offline_access (#903 decisions 1, 2);
//  10. the user owes the acceptance step no legal document for this client (#622 decision 7: the
//     step cannot be shown, and OIDC Core 1.0 section 3.1.2.6 names interaction_required for a
//     request that "cannot be completed without displaying a user interface"). Asked before the
//     consent, as an interactive sign-in shows the step before the consent screen;
//  11. when a consent is owed, the client remembers consent: a public client with Remember consent
//     off is refused without its stored consent being read, so the answer does not tell an app
//     that has not proven its identity whether the user approved the real one before (#711
//     decision 3). A consent is owed when the client requires consent or offline_access is asked
//     for, or when the scope holds authserver:manage-account and the client is neither the admin
//     console's nor a confidential Trusted First-Party client;
//  12. when the client requires consent or offline_access is asked for, a consent covers every
//     scope, and otherwise it covers authserver:manage-account when the scope holds it and the
//     client is neither the admin console's nor a confidential Trusted First-Party client
//     (userconsent.AlwaysOwed, #509 decision 3, #1278).
//
// The user-facing refusals (steps 2 to 12), their order and their descriptions are documented in
// the silent checks table on the docs' prompt page.
func decideSilentAuthentication(f silentAuthenticationFacts) (silentAuthenticationAnswer, silentFact) {
	refuse := func(code, description string) (silentAuthenticationAnswer, silentFact) {
		return silentAuthenticationAnswer{ErrorCode: code, ErrorDescription: description}, silentFactNone
	}

	if f.PolicyUnusable {
		return refuse("server_error", "Internal server error")
	}

	if !f.SessionLoaded {
		return silentAuthenticationAnswer{}, silentFactSession
	}
	if f.Session == nil {
		return refuse(oidc.ErrorLoginRequired, "User authentication is required")
	}

	if f.SessionValid == nil {
		return silentAuthenticationAnswer{}, silentFactValidity
	}
	if !*f.SessionValid {
		if f.MaxAgeRequested {
			if f.SessionValidWithoutMaxAge == nil {
				return silentAuthenticationAnswer{}, silentFactValidityWithoutMaxAge
			}
			if *f.SessionValidWithoutMaxAge {
				return refuse(oidc.ErrorLoginRequired, "Session age exceeds max_age")
			}
		}
		return refuse(oidc.ErrorLoginRequired, "User session has expired")
	}

	user := &f.Session.User
	if !user.Enabled {
		return silentAuthenticationAnswer{
			ErrorCode:        "access_denied",
			ErrorDescription: "The user account is disabled",
			UserDisabled:     true,
		}, silentFactNone
	}

	if f.HintSubject != "" && user.Subject != f.HintSubject {
		return refuse(oidc.ErrorLoginRequired, "The current session user does not match the id_token_hint")
	}

	if ceremony.NeedsRememberedBrowserReuseCheck(f.Target, f.Session) && f.RememberedBrowserReuseAllowed == nil {
		return silentAuthenticationAnswer{}, silentFactRememberedBrowserReuse
	}
	reuseAllowed := f.RememberedBrowserReuseAllowed != nil && *f.RememberedBrowserReuseAllowed
	registry := f.Registry
	if registry == nil {
		registry = signinmethods.Default()
	}
	policy := registry.DefaultPolicy()
	if f.Policy != nil {
		policy = *f.Policy
	}
	if code, description, refused := silentStepUpRefusal(ceremony.StepUpOwedWithPolicy(registry, policy, f.Target, f.Session, reuseAllowed)); refused {
		return refuse(code, description)
	}

	if f.EffectiveScope == nil {
		return silentAuthenticationAnswer{}, silentFactEffectiveScope
	}
	if oidc.ScopeGrantsNothing(*f.EffectiveScope) {
		return refuse("access_denied", "The user is not authorized to access any of the requested scopes")
	}

	if f.LegalDocumentsOwed == nil {
		return silentAuthenticationAnswer{}, silentFactLegalDocuments
	}
	if *f.LegalDocumentsOwed {
		return refuse(oidc.ErrorInteractionRequired, "Acceptance of a legal document is required")
	}

	// The scopes a stored consent must cover: every one when the client requires consent or
	// offline_access is asked for, and otherwise those owed a consent whatever the client says
	// (#509 decision 3).
	mustCover := userconsent.AlwaysOwed(f.ClientIdentifier, f.IsPublic, f.TrustedFirstParty, *f.EffectiveScope)
	if f.ConsentRequired || oidc.HasOfflineAccessScope(*f.EffectiveScope) {
		mustCover = oidc.SplitScope(*f.EffectiveScope)
	}
	if len(mustCover) > 0 {
		if !f.RemembersConsent {
			return refuse(oidc.ErrorConsentRequired, "User consent is required for every request from this client")
		}
		if !f.ConsentLoaded {
			return silentAuthenticationAnswer{}, silentFactConsent
		}
		if f.Consent == nil {
			return refuse(oidc.ErrorConsentRequired, "User consent is required")
		}
		if !userconsent.Covers(f.Consent, mustCover) {
			return refuse(oidc.ErrorConsentRequired, "Additional consent is required")
		}
	}

	return silentAuthenticationAnswer{}, silentFactNone
}

// silentStepUpRefusal is decideSilentAuthentication's answer to the step-up a session still owes a
// prompt=none request: none passes, each reason ceremony.StepUp names is refused with its own
// description, and a value it does not name is refused too, so a reason added to StepUp later fails
// closed here, rather than letting the silent flow issue a code its target was not met for, until
// this switch names it (#542).
func silentStepUpRefusal(stepUp ceremony.StepUp, err error) (code, description string, refused bool) {
	if err != nil {
		return oidc.ErrorInteractionRequired, "Higher authentication level required", true
	}
	switch stepUp {
	case ceremony.StepUpNone:
		return "", "", false
	case ceremony.StepUpLevel1Method:
		return oidc.ErrorLoginRequired, "Sign-in required", true
	case ceremony.StepUpLevel2Method:
		return oidc.ErrorInteractionRequired, "Additional authentication required", true
	case ceremony.StepUpLevel2MethodMissing:
		return oidc.ErrorInteractionRequired, "Additional authentication setup required", true
	case ceremony.StepUpLevel2GenerationChanged:
		return oidc.ErrorInteractionRequired, "Authentication configuration has changed", true
	case ceremony.StepUpRememberedBrowser:
		return oidc.ErrorInteractionRequired, "Higher authentication level required", true
	default:
		// ceremony.StepUpLevel, and any value this switch does not name.
		return oidc.ErrorInteractionRequired, "Higher authentication level required", true
	}
}
