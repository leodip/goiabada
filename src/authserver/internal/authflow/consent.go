package authflow

import (
	"context"
	"database/sql"
	"log/slog"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/userconsent"
	"github.com/leodip/goiabada/core/errs"
)

// consentPromptDatabase is what ConsentPrompt reads: the proof check's session, user and client
// provenance, the user's stored consent to the client, and whether the client has a logo for the
// screen. data.Database satisfies it.
type consentPromptDatabase interface {
	stepProofDatabase
	clientDisplayDatabase

	GetConsentByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
}

// ConsentPrompt is GET /auth/consent, reached in requires_consent: it checks first that the
// sign-in's bound session and credential still stand (#945 decisions 1 and 2), then shows the
// consent screen, or moves a ceremony whose scope is already consented on to issuance. The route
// table builds one.
type ConsentPrompt struct {
	database    consentPromptDatabase
	sessions    sessionValidity
	auditLogger auditLogger
	registry    *signinmethods.Registry
}

// NewConsentPrompt builds the operation over the database it reads, the session validity check,
// and the audit logger its proof check writes.
func NewConsentPrompt(database consentPromptDatabase, sessions sessionValidity,
	auditLogger auditLogger) *ConsentPrompt {
	return &ConsentPrompt{database: database, sessions: sessions, auditLogger: auditLogger, registry: signinmethods.Default()}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *ConsentPrompt) WithRegistry(registry *signinmethods.Registry) *ConsentPrompt {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	return o
}

func (o *ConsentPrompt) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// ConsentScreen is what the consent screen shows, for the handler to render.
type ConsentScreen struct {
	// ClientName is record.Client's NameForUsers, not ClientDisplayInfo.ClientName, which falls
	// back to the raw identifier and would show a self-registered client as dcr_<uuid>. A prompt
	// nobody can evaluate defeats the point of prompting (#108).
	ClientName string
	// ClientNameUnverified is whether ClientName is the client's own claim about itself; the screen
	// then shows the unverified notice under it.
	ClientNameUnverified bool
	// ClientDescription is empty when ClientNameUnverified: the name is then the client's
	// self-asserted description, which would otherwise be shown twice (#108).
	ClientDescription string
	ShowClientSection bool
	HasLogo           bool
	LogoURL           string
	WebsiteURL        string
	// PrivacyPolicyURL and TermsOfServiceURL are the client's own documents, empty when it has
	// none. The screen links them whenever set, whatever the client's display switches: RFC 7591
	// section 2 says the server SHOULD display them (#622 decision 12).
	PrivacyPolicyURL  string
	TermsOfServiceURL string
	// Scopes is the screen's rows, whose order names its checkboxes.
	Scopes []ScopeInfo
}

// ConsentPromptResult is what ConsentPrompt.Run did. Exactly one of Screen, NextStep and
// ClientError is set when Run returns a nil error.
type ConsentPromptResult struct {
	// Screen is the consent screen the user is owed. Nothing was saved.
	Screen *ConsentScreen

	// NextStep is /auth/level1 when the sign-in's proof no longer stands and the ceremony was
	// restarted, or /auth/issue when no screen is owed and the ceremony was saved in
	// ready_to_issue_code.
	NextStep string
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error

	// ClientError is set when the account is disabled (access_denied, "The user account is
	// disabled."). The ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// Run, in order:
//
//  1. Checks first that the sign-in's proof still stands (checkBoundStepProof): every sign-in
//     relies on a valid owned session checked without max_age, and an unchanged authentication
//     generation; otherwise it restarts at /auth/level1 without loading the client or consent. A
//     missing user is a 500; a disabled account audits user_disabled, clears the ceremony and
//     answers access_denied (#945 decisions 1 and 2).
//  2. Loads the client and the user's stored consent to the client; a failed read, or a client not
//     found, is returned as an error, and nothing is saved.
//  3. Builds the screen's rows from the ceremony's scope and the stored consent, and decides whether
//     the screen is owed (consentScreenOwed), which it always is for a client that does not
//     remember consent.
//  4. Owed: reads the client block (getClientDisplayInfo) and returns the screen. Not owed: saves
//     the ceremony in ready_to_issue_code and returns /auth/issue.
func (o *ConsentPrompt) Run(ctx context.Context, browser stepProofBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string) (ConsentPromptResult, error) {

	proof, err := checkBoundStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings,
		authContext, sessionIdentifier, o.registryOrDefault())
	if err != nil {
		return ConsentPromptResult{}, err
	}
	if proof.Restart {
		return ConsentPromptResult{NextStep: "/auth/level1", SaveErr: proof.SaveErr}, nil
	}
	if proof.ClientError != nil {
		return ConsentPromptResult{ClientError: proof.ClientError, ClearErr: proof.ClearErr}, nil
	}
	user := proof.User

	client, err := o.database.GetClientByClientIdentifier(ctx, nil, authContext.Request().ClientID)
	if err != nil {
		return ConsentPromptResult{}, err
	}
	if client == nil {
		return ConsentPromptResult{}, errs.New("client not found")
	}

	consent, err := o.database.GetConsentByUserIDAndClientID(ctx, nil, user.ID, client.ID)
	if err != nil {
		return ConsentPromptResult{}, err
	}

	scopes := buildScopeInfoArray(ctx, authContext.Scope, consent, client.IsTrustedFirstParty())

	if consentScreenOwed(scopes, authContext.Scope, authContext.HasPromptValue("consent"),
		client.RemembersConsent()) {
		displayInfo := getClientDisplayInfo(ctx, o.database, client)
		clientName, clientNameUnverified := client.NameForUsers()

		return ConsentPromptResult{Screen: &ConsentScreen{
			ClientName:           clientName,
			ClientNameUnverified: clientNameUnverified,
			ClientDescription:    client.DescriptionForUsers(),
			ShowClientSection:    displayInfo.ShowSection,
			HasLogo:              displayInfo.HasLogo,
			LogoURL:              displayInfo.LogoURL,
			WebsiteURL:           displayInfo.WebsiteURL,
			PrivacyPolicyURL:     client.PrivacyPolicyURL,
			TermsOfServiceURL:    client.TermsOfServiceURL,
			Scopes:               scopes,
		}}, nil
	}

	transition := captureRememberedBrowserTransition(authContext)
	authContext.AuthState = ceremony.AuthStateReadyToIssueCode
	return ConsentPromptResult{
		NextStep: "/auth/issue",
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}, nil
}

// consentSubmissionDatabase is what ConsentSubmission reads and writes: the proof check's session,
// user and client provenance, and the consent row userconsent.Record writes. data.Database
// satisfies it.
type consentSubmissionDatabase interface {
	stepProofDatabase
	userconsent.Database
}

// consentSubmissionBrowser is the two browser-session writes ConsentSubmission makes: the save that
// moves a granted ceremony on or restarts it, and the clear that ends a refused one.
type consentSubmissionBrowser interface {
	stepTransitionBrowser
	ceremonyClearer
}

// ConsentSubmission is POST /auth/consent, the user's answer to the consent screen, reached in
// requires_consent. It checks first that the sign-in's bound session and credential still stand
// before using the submitted form (Cancel included, #945 decisions 1 and 2). The route table
// builds one.
type ConsentSubmission struct {
	database    consentSubmissionDatabase
	sessions    sessionValidity
	scopes      scopeFilter
	auditLogger auditLogger
	registry    *signinmethods.Registry
}

// NewConsentSubmission builds the operation over the database, the session validity check, the
// scope filter and the audit log it uses.
func NewConsentSubmission(database consentSubmissionDatabase, sessions sessionValidity,
	scopes scopeFilter, auditLogger auditLogger) *ConsentSubmission {

	return &ConsentSubmission{database: database, sessions: sessions, scopes: scopes, auditLogger: auditLogger, registry: signinmethods.Default()}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *ConsentSubmission) WithRegistry(registry *signinmethods.Registry) *ConsentSubmission {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	return o
}

func (o *ConsentSubmission) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// ConsentSubmissionResult is what ConsentSubmission.Run did. Exactly one of ClientError and
// NextStep is set.
type ConsentSubmissionResult struct {
	// ClientError is the access_denied the client is owed for a disabled account (#945 decision 2)
	// or a refused submission. The ceremony ends with it: it was cleared, and nothing was recorded.
	ClientError *ClientError
	// ClearErr is the clear's failure: ceremony.ErrCeremonyReplaced, which answers the "no longer
	// active" page and nothing to the client, or any other, which answers the client server_error
	// in place of ClientError (#141).
	ClearErr error

	// NextStep is /auth/level1 when the sign-in's proof no longer stands and the ceremony was
	// restarted, or /auth/issue when the consent was recorded and the ceremony saved in
	// ready_to_issue_code.
	NextStep string
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error
}

// Run, in order:
//
//  1. Checks first that the sign-in's proof still stands (checkBoundStepProof), before reading
//     body (Cancel included): a gone, foreign or expired session (checked without max_age) or a
//     moved generation restarts at /auth/level1 without recording anything or answering the app; a
//     disabled account audits user_disabled, clears the ceremony and answers access_denied (#945
//     decisions 1 and 2).
//  2. Reads the submission from body, the submitted form body alone (consentApproved,
//     tickedScopes), and decides it (decideConsentSubmission).
//  3. Only when that asks for the held scope: loads the client and narrows the ticked selection to
//     the permissions the user holds now; a failed read, or a client not found, is returned as an
//     error, and nothing is written.
//  4. A refusal: the cancel, the nothing-ticked refusal (nothing ticked, or offline_access alone)
//     and an implicit ID token submission omitting openid read the client's provenance
//     (clientProvenance), since nothing loaded it; the nothing-held refusal (empty, or
//     offline_access alone after filtering) is logged at warn. Each clears the ceremony and
//     returns ClientError.
//  5. A grant: records the consent (userconsent.Record), sets the consented scope, audits
//     EventSavedConsent after the commit, and saves the ceremony in ready_to_issue_code.
//
// The selection is weighed against the permissions the user holds now, which need not be the ones
// they held when the screen was rendered. A consent row grants nothing on its own, since every
// reader pairs it with a live permission check, but it suppresses the consent screen on later
// ceremonies, so a row recording a permission the user did not hold would cover it if it were
// granted back later, and the user's own consents page would list a scope the application cannot
// use (#241). It is narrowed before the consent row is read, so a selection reduced to nothing or
// offline_access alone refuses without reading or writing a consent (#903).
func (o *ConsentSubmission) Run(ctx context.Context, browser consentSubmissionBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext, sessionIdentifier string,
	body url.Values) (ConsentSubmissionResult, error) {

	proof, err := checkBoundStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings,
		authContext, sessionIdentifier, o.registryOrDefault())
	if err != nil {
		return ConsentSubmissionResult{}, err
	}
	if proof.Restart {
		return ConsentSubmissionResult{NextStep: "/auth/level1", SaveErr: proof.SaveErr}, nil
	}
	if proof.ClientError != nil {
		return ConsentSubmissionResult{ClientError: proof.ClientError, ClearErr: proof.ClearErr}, nil
	}
	user := proof.User

	req := authContext.Request()
	facts := consentSubmissionFacts{
		approved:     consentApproved(body),
		responseType: req.ResponseType,
	}
	if facts.approved {
		facts.ticked = tickedScopes(body, buildScopeInfoArray(ctx, authContext.Scope, nil, false))
	}

	var client *record.Client

	answer, need := decideConsentSubmission(facts)
	for need != consentSubmissionFactNone {
		if need == consentSubmissionFactHeldScope {
			client, err = o.database.GetClientByClientIdentifier(ctx, nil, req.ClientID)
			if err != nil {
				return ConsentSubmissionResult{}, err
			}
			if client == nil {
				return ConsentSubmissionResult{}, errs.New("client not found")
			}

			heldScope, filterErr := o.scopes.FilterOutScopesWhereUserIsNotAuthorized(ctx, strings.Join(facts.ticked, " "), user)
			if filterErr != nil {
				return ConsentSubmissionResult{}, filterErr
			}
			facts.heldScope = &heldScope
		}
		answer, need = decideConsentSubmission(facts)
	}

	switch answer {
	case consentSubmissionDeclined, consentSubmissionNothingTicked, consentSubmissionMissingOpenID:
		// No request reaches both this read and the load above (#108).
		refusedClient := clientProvenance(ctx, o.database, req.ClientID)
		return ConsentSubmissionResult{
			ClientError: &ClientError{Client: refusedClient, Code: "access_denied",
				Description: "The user did not provide consent"},
			ClearErr: browser.ClearAuthContext(req.CeremonyID),
		}, nil
	case consentSubmissionNothingHeld:
		slog.WarnContext(ctx, "the consented selection holds no permission the user still has, so no consent is recorded",
			"user_id", user.ID,
			"client_identifier", req.ClientID)

		// Worded apart from the refusal above, which answers the user's own choice: an administrator
		// reduced this selection to nothing, or offline_access alone. The wording and the error
		// code are /auth/completed's for the same condition arriving later, so the same removal gets
		// one answer wherever it lands (#241 decision 3, #903 decision 2).
		return ConsentSubmissionResult{
			ClientError: &ClientError{Client: client, Code: "access_denied",
				Description: "The user is not authorized to access any of the requested scopes"},
			ClearErr: browser.ClearAuthContext(req.CeremonyID),
		}, nil
	}

	consent, err := userconsent.Record(ctx, o.database, user.ID, client.ID, *facts.heldScope)
	if err != nil {
		return ConsentSubmissionResult{}, err
	}
	transition := captureRememberedBrowserTransition(authContext)
	authContext.ConsentedScope = consent.Scope

	o.auditLogger.Log(ctx, audit.EventSavedConsent, map[string]interface{}{
		"user_id":    consent.UserID,
		"client_id":  consent.ClientID,
		"consent_id": consent.ID,
	})

	authContext.AuthState = ceremony.AuthStateReadyToIssueCode
	return ConsentSubmissionResult{
		NextStep: "/auth/issue",
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}, nil
}
