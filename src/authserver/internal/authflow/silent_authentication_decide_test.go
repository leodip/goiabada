package authflow

import (
	"testing"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// silentWorld is what SilentAuthentication would load for a prompt=none request, answered from the
// row, so a decideSilentAuthentication case needs no HTTP harness and no mocks.
type silentWorld struct {
	noSession                     bool
	valid                         bool
	maxAgeRequested               bool
	validWithoutMaxAge            bool
	disabled                      bool
	subject                       string
	hint                          string
	target                        record.ACRLevel
	sessionACR                    record.ACRLevel
	sessionAuthMethods            string
	rememberedBrowserReuseAllowed bool
	sessionOTPGen                 int64
	userOTPGen                    int64
	otpEnabled                    bool
	effectiveScope                string
	consentRequired               bool
	clientIdentifier              string
	isPublic                      bool
	trustedFirstParty             bool
	consentScope                  *string // nil for no consent row
	legalDocumentsOwed            bool
	// forgetsConsent is a public client with Remember consent off, whose stored consent never
	// answers for the user (#711).
	forgetsConsent bool
}

// driveSilentAuthentication runs decideSilentAuthentication as SilentAuthentication.Run does,
// loading each fact it asks for from the world, and answers the answer and the facts in the order
// asked for.
func driveSilentAuthentication(t *testing.T, world silentWorld) (silentAuthenticationAnswer, []silentFact) {
	t.Helper()

	facts := silentAuthenticationFacts{
		MaxAgeRequested:   world.maxAgeRequested,
		HintSubject:       world.hint,
		Target:            world.target,
		ConsentRequired:   world.consentRequired,
		ClientIdentifier:  world.clientIdentifier,
		IsPublic:          world.isPublic,
		TrustedFirstParty: world.trustedFirstParty,
		RemembersConsent:  !world.forgetsConsent,
	}
	var asked []silentFact
	for {
		answer, need := decideSilentAuthentication(facts)
		if need == silentFactNone {
			return answer, asked
		}
		require.NotContains(t, asked, need, "each fact is loaded once")
		asked = append(asked, need)

		switch need {
		case silentFactSession:
			facts.SessionLoaded = true
			if !world.noSession {
				authMethods := world.sessionAuthMethods
				if authMethods == "" {
					authMethods = "pwd"
				}
				facts.Session = &record.UserSession{
					UserID:           7,
					ACRLevel:         world.sessionACR,
					AuthMethods:      authMethods,
					Level2Generation: world.sessionOTPGen,
					User: record.User{
						ID:               7,
						Subject:          world.subject,
						Enabled:          !world.disabled,
						OTPEnabled:       world.otpEnabled,
						Level2Generation: world.userOTPGen,
					},
				}
			}
		case silentFactValidity:
			valid := world.valid
			facts.SessionValid = &valid
		case silentFactValidityWithoutMaxAge:
			valid := world.validWithoutMaxAge
			facts.SessionValidWithoutMaxAge = &valid
		case silentFactRememberedBrowserReuse:
			allowed := world.rememberedBrowserReuseAllowed
			facts.RememberedBrowserReuseAllowed = &allowed
		case silentFactEffectiveScope:
			scope := world.effectiveScope
			facts.EffectiveScope = &scope
		case silentFactLegalDocuments:
			owed := world.legalDocumentsOwed
			facts.LegalDocumentsOwed = &owed
		case silentFactConsent:
			facts.ConsentLoaded = true
			if world.consentScope != nil {
				facts.Consent = &record.UserConsent{UserID: 7, Scope: *world.consentScope}
			}
		default:
			require.FailNow(t, "an unknown fact", "%v", need)
		}
	}
}

// Every answer prompt=none can get, in the order the checks are asked, with the reads each makes:
// a refusal reads nothing past the check that refused. The handler cases of prompt=none show each
// kind of answer reaching the client; which answer, and its exact text, is decided here (#437
// seam 1).
func TestDecideSilentAuthentication(t *testing.T) {
	const (
		session       = silentFactSession
		validity      = silentFactValidity
		withoutMaxAge = silentFactValidityWithoutMaxAge
		rbReuse       = silentFactRememberedBrowserReuse
		scope         = silentFactEffectiveScope
		legal         = silentFactLegalDocuments
		consent       = silentFactConsent
	)
	scopes := func(s string) *string { return &s }

	// A session that passes every check before the scope, at level 1 for a level 1 target.
	passing := silentWorld{
		valid:          true,
		subject:        "sub-1",
		target:         record.ACRLevel1,
		sessionACR:     record.ACRLevel1,
		effectiveScope: "openid profile",
	}
	with := func(edit func(*silentWorld)) silentWorld {
		world := passing
		edit(&world)
		return world
	}

	testCases := []struct {
		name             string
		world            silentWorld
		wantCode         string
		wantDescription  string
		wantUserDisabled bool
		wantReads        []silentFact
	}{
		{
			name:            "no session",
			world:           with(func(w *silentWorld) { w.noSession = true }),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "User authentication is required",
			wantReads:       []silentFact{session},
		},
		{
			name:            "an expired session with no max_age is not asked about max_age",
			world:           with(func(w *silentWorld) { w.valid = false; w.validWithoutMaxAge = true }),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "User session has expired",
			wantReads:       []silentFact{session, validity},
		},
		{
			name: "a session valid but for max_age says so",
			world: with(func(w *silentWorld) {
				w.valid = false
				w.maxAgeRequested = true
				w.validWithoutMaxAge = true
			}),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "Session age exceeds max_age",
			wantReads:       []silentFact{session, validity, withoutMaxAge},
		},
		{
			name: "a session expired with max_age as well is expired",
			world: with(func(w *silentWorld) {
				w.valid = false
				w.maxAgeRequested = true
				w.validWithoutMaxAge = false
			}),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "User session has expired",
			wantReads:       []silentFact{session, validity, withoutMaxAge},
		},
		{
			name: "a valid session with max_age asks nothing more about it",
			world: with(func(w *silentWorld) {
				w.maxAgeRequested = true
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name:             "a disabled user, audited",
			world:            with(func(w *silentWorld) { w.disabled = true }),
			wantCode:         "access_denied",
			wantDescription:  "The user account is disabled",
			wantUserDisabled: true,
			wantReads:        []silentFact{session, validity},
		},
		{
			name:             "a disabled user is asked before the hint",
			world:            with(func(w *silentWorld) { w.disabled = true; w.hint = "sub-2" }),
			wantCode:         "access_denied",
			wantDescription:  "The user account is disabled",
			wantUserDisabled: true,
			wantReads:        []silentFact{session, validity},
		},
		{
			name:            "a hint naming another user",
			world:           with(func(w *silentWorld) { w.hint = "sub-2" }),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "The current session user does not match the id_token_hint",
			wantReads:       []silentFact{session, validity},
		},
		{
			name:      "a hint naming the session's user passes",
			world:     with(func(w *silentWorld) { w.hint = "sub-1" }),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name:            "a hint mismatch is asked before the step-up rule",
			world:           with(func(w *silentWorld) { w.hint = "sub-2"; w.target = record.ACRLevel2Mandatory }),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "The current session user does not match the id_token_hint",
			wantReads:       []silentFact{session, validity},
		},
		{
			name:            "a target above the session's level",
			world:           with(func(w *silentWorld) { w.target = record.ACRLevel2Optional; w.otpEnabled = true }),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Higher authentication level required",
			wantReads:       []silentFact{session, validity},
		},
		{
			name:            "an unknown session level is insufficient",
			world:           with(func(w *silentWorld) { w.sessionACR = "urn:goiabada:pwd" }),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Higher authentication level required",
			wantReads:       []silentFact{session, validity},
		},
		{
			name: "a mandatory target with no authenticator, before the changed configuration",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Mandatory
				w.sessionACR = record.ACRLevel2Mandatory
				w.sessionOTPGen, w.userOTPGen = 2, 3
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Additional authentication setup required",
			wantReads:       []silentFact{session, validity},
		},
		{
			name: "the authenticator changed since the session answered level 2",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.otpEnabled = true
				w.sessionOTPGen, w.userOTPGen = 2, 3
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Authentication configuration has changed",
			wantReads:       []silentFact{session, validity},
		},
		{
			// The level 2 question is not asked of a level 1 target.
			name: "a changed authenticator does not refuse a level 1 target",
			world: with(func(w *silentWorld) {
				w.sessionACR = record.ACRLevel2Optional
				w.sessionOTPGen, w.userOTPGen = 2, 3
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "a mandatory target satisfied by an enrolled session passes",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Mandatory
				w.sessionACR = record.ACRLevel2Mandatory
				w.sessionAuthMethods = "pwd otp"
				w.otpEnabled = true
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "a remembered-browser marked optional session with reuse permission proceeds",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = "pwd " + oidc.AMRRememberedBrowser
				w.rememberedBrowserReuseAllowed = true
				w.otpEnabled = true
			}),
			wantReads: []silentFact{session, validity, rbReuse, scope, legal},
		},
		{
			name: "a remembered-browser marked optional session without reuse permission is refused before scope, legal and consent",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = "pwd " + oidc.AMRRememberedBrowser
				w.rememberedBrowserReuseAllowed = false
				w.otpEnabled = true
				w.legalDocumentsOwed = true
				w.consentRequired = true
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Higher authentication level required",
			wantReads:       []silentFact{session, validity, rbReuse},
		},
		{
			name: "a malformed remembered-browser marker earns no credit and is refused without checking reuse",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = oidc.AMRRememberedBrowser + " pwd"
				w.rememberedBrowserReuseAllowed = true
				w.otpEnabled = true
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Higher authentication level required",
			wantReads:       []silentFact{session, validity},
		},
		{
			name: "a level 1 target over a marked session requires no remembered-browser check",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel1
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = "pwd " + oidc.AMRRememberedBrowser
				w.rememberedBrowserReuseAllowed = false
				w.otpEnabled = true
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "a genuine stronger mandatory session satisfies an optional target without remembered-browser check",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Mandatory
				w.sessionAuthMethods = "pwd otp"
				w.rememberedBrowserReuseAllowed = false
				w.otpEnabled = true
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "disabled user on marked session is refused access_denied before remembered-browser check",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = "pwd " + oidc.AMRRememberedBrowser
				w.disabled = true
				w.otpEnabled = true
			}),
			wantCode:         "access_denied",
			wantDescription:  "The user account is disabled",
			wantUserDisabled: true,
			wantReads:        []silentFact{session, validity},
		},
		{
			name: "hint mismatch on marked session is refused login_required before remembered-browser check",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = "pwd " + oidc.AMRRememberedBrowser
				w.hint = "sub-other"
				w.otpEnabled = true
			}),
			wantCode:        oidc.ErrorLoginRequired,
			wantDescription: "The current session user does not match the id_token_hint",
			wantReads:       []silentFact{session, validity},
		},
		{
			name: "changed OTP generation on marked session answers config changed before remembered-browser check",
			world: with(func(w *silentWorld) {
				w.target = record.ACRLevel2Optional
				w.sessionACR = record.ACRLevel2Optional
				w.sessionAuthMethods = "pwd " + oidc.AMRRememberedBrowser
				w.sessionOTPGen, w.userOTPGen = 2, 3
				w.otpEnabled = true
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Authentication configuration has changed",
			wantReads:       []silentFact{session, validity},
		},
		{
			name:            "no requested scope the user holds",
			world:           with(func(w *silentWorld) { w.effectiveScope = "  " }),
			wantCode:        "access_denied",
			wantDescription: "The user is not authorized to access any of the requested scopes",
			wantReads:       []silentFact{session, validity, scope},
		},
		{
			// offline_access alone grants nothing; refused before legal documents or a stored
			// consent (even one holding offline_access) are read (#903 decisions 1, 2, 10).
			name: "offline_access alone grants nothing and is refused before legal documents or consent",
			world: with(func(w *silentWorld) {
				w.effectiveScope = "offline_access"
				w.legalDocumentsOwed = true
				w.consentRequired = true
				w.consentScope = scopes("offline_access")
			}),
			wantCode:        "access_denied",
			wantDescription: "The user is not authorized to access any of the requested scopes",
			wantReads:       []silentFact{session, validity, scope},
		},
		{
			name:            "repeated offline_access grants nothing and is refused",
			world:           with(func(w *silentWorld) { w.effectiveScope = "offline_access offline_access" }),
			wantCode:        "access_denied",
			wantDescription: "The user is not authorized to access any of the requested scopes",
			wantReads:       []silentFact{session, validity, scope},
		},
		{
			name:            "a legal document owed for the app",
			world:           with(func(w *silentWorld) { w.legalDocumentsOwed = true }),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Acceptance of a legal document is required",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			// The acceptance step comes before the consent screen, so the silent flow asks in that
			// order: no consent is read for a request the step would stop first.
			name: "a legal document owed is answered before a consent missing",
			world: with(func(w *silentWorld) {
				w.legalDocumentsOwed = true
				w.consentRequired = true
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Acceptance of a legal document is required",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			name:      "no consent asked for when the client does not require it and offline_access is absent",
			world:     passing,
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name:            "a client requiring consent with none given",
			world:           with(func(w *silentWorld) { w.consentRequired = true }),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "a consent missing one scope",
			world: with(func(w *silentWorld) {
				w.consentRequired = true
				w.consentScope = scopes("openid")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "Additional consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "a consent covering every scope passes",
			world: with(func(w *silentWorld) {
				w.consentRequired = true
				w.consentScope = scopes("openid profile email")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "roles with consent off passes without reading consent",
			world: with(func(w *silentWorld) {
				w.effectiveScope = "openid roles"
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "roles with consent required and previous approval lacking roles",
			world: with(func(w *silentWorld) {
				w.consentRequired = true
				w.effectiveScope = "openid roles"
				w.consentScope = scopes("openid")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "Additional consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "roles with consent required and previous approval covering roles passes",
			world: with(func(w *silentWorld) {
				w.consentRequired = true
				w.effectiveScope = "openid roles"
				w.consentScope = scopes("openid roles")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "offline_access asks for consent on a client that does not require it",
			world: with(func(w *silentWorld) {
				w.effectiveScope = "openid offline_access"
				w.consentScope = scopes("openid")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "Additional consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "offline_access covered by the consent passes",
			world: with(func(w *silentWorld) {
				w.effectiveScope = "openid offline_access"
				w.consentScope = scopes("openid offline_access")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "offline_access beside an allowed permission covered by consent passes",
			world: with(func(w *silentWorld) {
				w.effectiveScope = "offline_access billing:read"
				w.consentScope = scopes("offline_access billing:read")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		{
			// The scope is read through oidc.SplitScope like every other reader of one (#244): a
			// no-break space is no separator, so this is one value, and the consent that names it
			// covers it. Read with strings.Fields it was two, neither of which the consent holds.
			name: "a value holding a no-break space is one scope, covered by the consent that names it",
			world: with(func(w *silentWorld) {
				w.consentRequired = true
				w.effectiveScope = "openid res:read all"
				w.consentScope = scopes("openid res:read all")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		// authserver:manage-account needs a stored consent covering it from every client but the
		// admin console's, whatever its Consent required says, with today's sentences (#509
		// decisions 1 to 3).
		{
			name: "manage-account from a consent-off client with no stored consent",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "crafted-link-client"
				w.effectiveScope = "openid authserver:manage-account"
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "manage-account from a consent-off client with a stored consent leaving it out",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "crafted-link-client"
				w.effectiveScope = "openid authserver:manage-account"
				w.consentScope = scopes("openid profile")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "Additional consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			// A consent-off client is asked about manage-account and nothing else.
			name: "manage-account covered by the stored consent passes, profile left out",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "crafted-link-client"
				w.effectiveScope = "openid profile authserver:manage-account"
				w.consentScope = scopes("openid authserver:manage-account")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "manage-account from the admin console's client passes with no consent read",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "admin-console-client"
				w.effectiveScope = "authserver:manage authserver:manage-account email openid profile"
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "manage-account from a confidential trusted first-party client passes with no consent read",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "trusted-first-party-app"
				w.trustedFirstParty = true
				w.effectiveScope = "openid authserver:manage-account"
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "manage-account from a public trusted first-party client with no stored consent is refused",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "public-trusted-first-party-app"
				w.isPublic = true
				w.trustedFirstParty = true
				w.effectiveScope = "openid authserver:manage-account"
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "manage-account filtered out of the effective scope is owed nothing",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "crafted-link-client"
				w.effectiveScope = "openid"
			}),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			// A client requiring consent still needs every scope covered, manage-account included.
			name: "a client requiring consent with manage-account covered and profile not",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "crafted-link-client"
				w.consentRequired = true
				w.effectiveScope = "openid profile authserver:manage-account"
				w.consentScope = scopes("openid authserver:manage-account")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "Additional consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
		// A public client with Remember consent off owing a consent is refused with a description of
		// its own, and the stored consent is not read, so the answer says nothing about whether the
		// user approved the real app before (#711 decision 3).
		{
			name: "a client forgetting consent that requires it is refused, its covering consent unread",
			world: with(func(w *silentWorld) {
				w.forgetsConsent = true
				w.consentRequired = true
				w.consentScope = scopes("openid profile")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required for every request from this client",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			name: "a client forgetting consent with none stored is refused alike",
			world: with(func(w *silentWorld) {
				w.forgetsConsent = true
				w.consentRequired = true
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required for every request from this client",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			name: "offline_access from a client forgetting consent is refused",
			world: with(func(w *silentWorld) {
				w.forgetsConsent = true
				w.effectiveScope = "openid offline_access"
				w.consentScope = scopes("openid offline_access")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required for every request from this client",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			name: "manage-account from a client forgetting consent is refused",
			world: with(func(w *silentWorld) {
				w.forgetsConsent = true
				w.clientIdentifier = "public-app"
				w.effectiveScope = "openid authserver:manage-account"
				w.consentScope = scopes("openid authserver:manage-account")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "User consent is required for every request from this client",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			name:      "a client forgetting consent and owing none passes",
			world:     with(func(w *silentWorld) { w.forgetsConsent = true; w.clientIdentifier = "public-app" }),
			wantReads: []silentFact{session, validity, scope, legal},
		},
		{
			name: "a legal document owed is answered before a client forgetting consent",
			world: with(func(w *silentWorld) {
				w.forgetsConsent = true
				w.consentRequired = true
				w.legalDocumentsOwed = true
			}),
			wantCode:        oidc.ErrorInteractionRequired,
			wantDescription: "Acceptance of a legal document is required",
			wantReads:       []silentFact{session, validity, scope, legal},
		},
		{
			name: "a public client remembering consent passes on a covering consent",
			world: with(func(w *silentWorld) {
				w.clientIdentifier = "public-app"
				w.consentRequired = true
				w.consentScope = scopes("openid profile")
			}),
			wantReads: []silentFact{session, validity, scope, legal, consent},
		},
		{
			name: "a tab still separates two scopes of an effective scope",
			world: with(func(w *silentWorld) {
				w.consentRequired = true
				w.effectiveScope = "openid\tprofile"
				w.consentScope = scopes("openid")
			}),
			wantCode:        oidc.ErrorConsentRequired,
			wantDescription: "Additional consent is required",
			wantReads:       []silentFact{session, validity, scope, legal, consent},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			answer, reads := driveSilentAuthentication(t, tc.world)

			assert.Equal(t, tc.wantCode, answer.ErrorCode)
			assert.Equal(t, tc.wantDescription, answer.ErrorDescription)
			assert.Equal(t, tc.wantUserDisabled, answer.UserDisabled)
			assert.Equal(t, tc.wantReads, reads)
		})
	}
}

// The silent flow answers every step-up a session owes with interaction_required, and anything
// StepUp does not name, as a reason added to it later would be, is refused as well: prompt=none fails
// closed rather than issuing a code its target was not met for (#542). StepUpOwed's error is
// refused the same way.
func TestSilentStepUpRefusal_FailsClosed(t *testing.T) {
	testCases := []struct {
		name            string
		stepUp          ceremony.StepUp
		err             error
		wantRefused     bool
		wantDescription string
	}{
		{"no step-up", ceremony.StepUpNone, nil, false, ""},
		{"a higher level", ceremony.StepUpLevel, nil, true, "Higher authentication level required"},
		{"no authenticator", ceremony.StepUpLevel2MethodMissing, nil, true, "Additional authentication setup required"},
		{"a changed authenticator", ceremony.StepUpLevel2GenerationChanged, nil, true, "Authentication configuration has changed"},
		{"a remembered-browser session owing a factor", ceremony.StepUpRememberedBrowser, nil, true, "Higher authentication level required"},
		{"a value StepUp does not name", ceremony.StepUp(99), nil, true, "Higher authentication level required"},
		{"StepUpOwed's error", ceremony.StepUpNone, errs.New("unknown target level"), true, "Higher authentication level required"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			code, description, refused := silentStepUpRefusal(tc.stepUp, tc.err)

			assert.Equal(t, tc.wantRefused, refused)
			assert.Equal(t, tc.wantDescription, description)
			if tc.wantRefused {
				assert.Equal(t, oidc.ErrorInteractionRequired, code)
			} else {
				assert.Empty(t, code)
			}
		})
	}

	t.Run("decideSilentAuthentication refuses unusable policy immediately with server_error and zero reads", func(t *testing.T) {
		ans, need := decideSilentAuthentication(silentAuthenticationFacts{
			PolicyUnusable: true,
			Target:         record.ACRLevel2Optional,
		})
		assert.Equal(t, silentFactNone, need)
		assert.Equal(t, "server_error", ans.ErrorCode)
		assert.Equal(t, "Internal server error", ans.ErrorDescription)
	})

	t.Run("decideSilentAuthentication applies active level-2 policy on mandatory step-up", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, Step: signinmethods.Step{State: "level1_password", Path: "/auth/pwd"}},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: signinmethods.IDOTP, FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level2,
					Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "security_key", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level2,
					Held:          func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
					Step:          signinmethods.Step{State: "level2_key", Path: "/auth/key"},
					SetupStep:     signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				},
			},
		)
		require.NoError(t, err)

		keyOnly := signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{"security_key"}}
		valid := true
		ans, need := decideSilentAuthentication(silentAuthenticationFacts{
			Registry:      reg,
			Policy:        &keyOnly,
			Target:        record.ACRLevel2Mandatory,
			SessionLoaded: true,
			Session: &record.UserSession{
				ACRLevel:         record.ACRLevel2Mandatory,
				AuthMethods:      "pwd otp",
				Level2Generation: 2,
				User:             record.User{Enabled: true, OTPEnabled: true, PhoneNumberVerified: false, Level2Generation: 2},
			},
			SessionValid: &valid,
		})
		assert.Equal(t, silentFactNone, need)
		assert.Equal(t, oidc.ErrorInteractionRequired, ans.ErrorCode)
		assert.Equal(t, "Additional authentication setup required", ans.ErrorDescription)
	})
}

func TestSilentMethodRefusals(t *testing.T) {
	valid := true
	for methods, want := range map[string]string{"retired otp": oidc.ErrorLoginRequired, "pwd retired": oidc.ErrorInteractionRequired} {
		answer, need := decideSilentAuthentication(silentAuthenticationFacts{Target: record.ACRLevel2Mandatory, SessionLoaded: true, SessionValid: &valid,
			Session: &record.UserSession{ACRLevel: record.ACRLevel2Mandatory, AuthMethods: methods, User: record.User{Enabled: true, OTPEnabled: true}},
		})
		assert.Equal(t, silentFactNone, need)
		assert.Equal(t, want, answer.ErrorCode)
	}
}
