package handlers

import (
	"context"
	"database/sql"
	"io/fs"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/tokenmetrics"
)

// The builders below are the one place a test constructs a ceremony route's handler. Each takes
// the doubles a test already holds, by name, and builds the handler from them, so a change to a
// handler's constructor changes its builder and no test. A field left out is nil, as the nil a
// test passed before. The two base URLs are always testBaseURL and testAdminConsoleBaseURL, and the
// data cipher always testDataCipher. The route boundary, the client-error responder and the authflow
// operations are built from the same doubles the handler takes, as the route table builds them from
// the same ports.

// recentPasswordVerifiedAt returns a fresh password verification timestamp within the 30-minute
// cap (#945 decision 5) for fixtures constructing a password-backed AuthContext directly.
func recentPasswordVerifiedAt() *time.Time {
	t := time.Now().UTC().Add(-time.Minute)
	return &t
}

// testCeremonyBoundary is the route boundary the route table would build from these doubles.
func testCeremonyBoundary(pageRenderer PageRenderer, ceremonyStore CeremonyStore, auditLogger AuditLogger) *CeremonyBoundary {
	return NewCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger, testBaseURL, testAdminConsoleBaseURL)
}

// testClientErrorResponder is the client-error responder the route table would build from these
// doubles, with formPostFS in place of the built-in templates, so a test can render a form_post page
// that fails to parse or to execute, and with no default brand, so its page is drawn automatic and
// database owes no brand read. The tests of the page's brand build the responder itself.
func testClientErrorResponder(database *datamocks.Database, pageRenderer PageRenderer, formPostFS fs.FS) *ClientErrorResponder {
	responder := NewClientErrorResponder(database, pageRenderer)
	responder.formPost = newFormPostTemplate(formPostFS, nil)
	return responder
}

type authorizeGetDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	authorizeValidator AuthorizeValidator
	auditLogger        AuditLogger
	permissionChecker  PermissionChecker
	tokenParser        TokenParser
	// legalDocuments left out owes nothing.
	legalDocuments          legalDocumentsPort
	cookieSecure            bool
	rememberBrowser         *rememberbrowser.SignInPolicy
	rememberedBrowserCookie *RememberedBrowserCookie
	now                     func() time.Time
}

func buildAuthorizeGet(d authorizeGetDeps) http.HandlerFunc {
	responder := testClientErrorResponder(d.database, d.pageRenderer, d.templateFS)
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(d.cookieSecure))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	rbCookie := d.rememberedBrowserCookie
	if rbCookie == nil {
		rbCookie = NewRememberedBrowserCookie(rememberBrowser.TrustedInputs().CookieSecure).WithClock(d.now)
	}
	return HandleAuthorizeGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		responder, d.pageRenderer, d.ceremonyStore, rbCookie,
		authflow.NewAuthorization(d.database, d.userSessionManager, d.authorizeValidator, d.tokenParser,
			responder, d.auditLogger,
			authflow.NewSilentAuthentication(d.database, d.userSessionManager, d.permissionChecker, d.auditLogger, legalDocumentsOrNone(d.legalDocuments), rememberBrowser).WithNow(d.now),
			rememberBrowser))
}

type authorizePostDeps struct {
	pageRenderer       PageRenderer
	authorizeValidator AuthorizeValidator
	database           *datamocks.Database
}

func buildAuthorizePost(d authorizePostDeps) http.HandlerFunc {
	return HandleAuthorizePost(d.pageRenderer, authflow.NewAuthorizationParking(d.authorizeValidator, d.database), testBaseURL)
}

type defaultStepClient struct{}

func (defaultStepClient) GetClientByClientIdentifier(context.Context, *sql.Tx, string) (*record.Client, error) {
	return &record.Client{}, nil
}

type authLevel1GetDeps struct {
	pageRenderer  PageRenderer
	ceremonyStore CeremonyStore
	auditLogger   AuditLogger
	registry      *signinmethods.Registry
}

func buildAuthLevel1Get(d authLevel1GetDeps) http.HandlerFunc {
	return HandleAuthLevel1Get(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		d.pageRenderer, d.ceremonyStore, authflow.NewLevel1Selection(defaultStepClient{}, d.registry))
}

type authLevel1CompletedGetDeps struct {
	pageRenderer            PageRenderer
	ceremonyStore           CeremonyStore
	userSessionManager      UserSessionManager
	database                *datamocks.Database
	templateFS              fs.FS
	auditLogger             AuditLogger
	rememberBrowser         *rememberbrowser.SignInPolicy
	rememberedBrowserCookie *RememberedBrowserCookie
	registry                *signinmethods.Registry
	now                     func() time.Time
}

func buildAuthLevel1CompletedGet(d authLevel1CompletedGetDeps) http.HandlerFunc {
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	rbCookie := d.rememberedBrowserCookie
	if rbCookie == nil {
		rbCookie = NewRememberedBrowserCookie(rememberBrowser.TrustedInputs().CookieSecure).WithClock(d.now)
	}
	return HandleAuthLevel1CompletedGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, rbCookie,
		authflow.NewLevel1Completion(d.database, d.userSessionManager, d.auditLogger, rememberBrowser).WithRegistry(d.registry).WithNow(d.now))
}

type authPwdGetDeps struct {
	pageRenderer  PageRenderer
	ceremonyStore CeremonyStore
	database      *datamocks.Database
	auditLogger   AuditLogger
}

func buildAuthPwdGet(d authPwdGetDeps) http.HandlerFunc {
	return HandleAuthPwdGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		d.pageRenderer, authflow.NewPasswordPrompt(d.database))
}

// authPwdPostDeps.credentialFailures left out records nothing (noCredentialFailures).
type authPwdPostDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	database           *datamocks.Database
	auditLogger        AuditLogger
	credentialFailures CredentialFailureRecorder
}

func buildAuthPwdPost(d authPwdPostDeps) http.HandlerFunc {
	return HandleAuthPwdPost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		d.pageRenderer, d.ceremonyStore, credentialFailuresOrNone(d.credentialFailures),
		authflow.NewPasswordPrompt(d.database), authflow.NewPasswordSubmission(d.database, defaultStepClient{}, d.auditLogger))
}

type authLevel2GetDeps struct {
	pageRenderer            PageRenderer
	ceremonyStore           CeremonyStore
	userSessionManager      UserSessionManager
	database                *datamocks.Database
	templateFS              fs.FS
	auditLogger             AuditLogger
	rememberBrowser         *rememberbrowser.SignInPolicy
	rememberedBrowserCookie *RememberedBrowserCookie
	registry                *signinmethods.Registry
	now                     func() time.Time
}

func buildAuthLevel2Get(d authLevel2GetDeps) http.HandlerFunc {
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	rbCookie := d.rememberedBrowserCookie
	if rbCookie == nil {
		rbCookie = NewRememberedBrowserCookie(rememberBrowser.TrustedInputs().CookieSecure).WithClock(d.now)
	}
	return HandleAuthLevel2(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, rbCookie,
		authflow.NewLevel2Selection(d.database, d.userSessionManager, d.auditLogger, rememberBrowser).WithRegistry(d.registry).WithNow(d.now))
}

type authOTPGetDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	otpSecretGenerator OTPSecretGenerator
	auditLogger        AuditLogger
	rememberBrowser    *rememberbrowser.SignInPolicy
	now                func() time.Time
}

func buildAuthOTPGet(d authOTPGetDeps) http.HandlerFunc {
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	return HandleAuthOTPGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewOTPPrompt(d.database, d.userSessionManager, d.auditLogger, d.otpSecretGenerator, rememberBrowser).WithNow(d.now))
}

// authOTPPostDeps.credentialFailures left out records nothing (noCredentialFailures), and
// notifier left out sends nothing (noNotices).
type authOTPPostDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	credentialFailures CredentialFailureRecorder
	notifier           AccountNotifier
	rememberBrowser    *rememberbrowser.SignInPolicy
	now                func() time.Time
}

func buildAuthOTPPost(d authOTPPostDeps) http.HandlerFunc {
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	return HandleAuthOTPPost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, credentialFailuresOrNone(d.credentialFailures),
		authflow.NewOTPSubmission(d.database, defaultStepClient{}, d.userSessionManager, d.auditLogger, testDataCipher, rememberBrowser).WithNow(d.now),
		notifierOrNone(d.notifier))
}

type authRecoveryCodesGetDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	now                func() time.Time
}

func buildAuthRecoveryCodesGet(d authRecoveryCodesGetDeps) http.HandlerFunc {
	return HandleAuthRecoveryCodesGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewRecoveryCodesPrompt(d.database, d.userSessionManager, d.auditLogger).WithNow(d.now))
}

type authRecoveryCodesPostDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	now                func() time.Time
}

func buildAuthRecoveryCodesPost(d authRecoveryCodesPostDeps) http.HandlerFunc {
	return HandleAuthRecoveryCodesPost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewRecoveryCodesContinuation(d.database, d.userSessionManager, d.auditLogger).WithNow(d.now))
}

type authKeepSignedInDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	now                func() time.Time
}

func buildAuthKeepSignedInGet(d authKeepSignedInDeps) http.HandlerFunc {
	return HandleAuthKeepSignedInGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewKeepSignedInPrompt(d.database, d.userSessionManager, d.auditLogger).WithNow(d.now))
}

func buildAuthKeepSignedInPost(d authKeepSignedInDeps) http.HandlerFunc {
	return HandleAuthKeepSignedInPost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewKeepSignedInSubmission(d.database, d.userSessionManager, d.auditLogger).WithNow(d.now))
}

type authCompletedGetDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	permissionChecker  PermissionChecker
	// legalDocuments left out owes nothing.
	legalDocuments legalDocumentsPort
	// logoutTokens left out keeps what it is handed and sends nothing.
	logoutTokens            *recordingLogoutTokens
	rememberBrowser         *rememberbrowser.SignInPolicy
	rememberedBrowserCookie *RememberedBrowserCookie
	now                     func() time.Time
}

// recordingLogoutTokens keeps every set of logout tokens a handover hands to the sender.
type recordingLogoutTokens struct {
	sent   [][]backchannel.Delivery
	onSend func()
}

func (r *recordingLogoutTokens) Send(_ context.Context, _ string, deliveries []backchannel.Delivery) {
	if r.onSend != nil {
		r.onSend()
	}
	r.sent = append(r.sent, deliveries)
}

func buildAuthCompletedGet(d authCompletedGetDeps) http.HandlerFunc {
	if d.logoutTokens == nil {
		d.logoutTokens = &recordingLogoutTokens{}
	}
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	rbCookie := d.rememberedBrowserCookie
	if rbCookie == nil {
		rbCookie = NewRememberedBrowserCookie(rememberBrowser.TrustedInputs().CookieSecure).WithClock(d.now)
	}
	return HandleAuthCompletedGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, NewDeviceCookie(false), rbCookie, d.database,
		authflow.NewCompletion(d.database, d.userSessionManager, d.auditLogger, d.permissionChecker,
			legalDocumentsOrNone(d.legalDocuments), d.logoutTokens, rememberBrowser).WithNow(d.now),
		nil)
}

type consentGetDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
}

func buildConsentGet(d consentGetDeps) http.HandlerFunc {
	return HandleConsentGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewConsentPrompt(d.database, d.userSessionManager, d.auditLogger))
}

type consentPostDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	permissionChecker  PermissionChecker
}

func buildConsentPost(d consentPostDeps) http.HandlerFunc {
	return HandleConsentPost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore,
		authflow.NewConsentSubmission(d.database, d.userSessionManager, d.permissionChecker, d.auditLogger))
}

// issueGetDeps.tokenMetrics left out is a recorder over a registry of its own (testTokenMetrics).
type issueGetDeps struct {
	pageRenderer            PageRenderer
	ceremonyStore           CeremonyStore
	templateFS              fs.FS
	codeIssuer              CodeIssuer
	implicitTokenIssuer     ImplicitTokenIssuer
	database                *datamocks.Database
	auditLogger             AuditLogger
	userSessionManager      UserSessionManager
	permissionChecker       PermissionChecker
	tokenMetrics            *tokenmetrics.Recorder
	rememberBrowser         *rememberbrowser.SignInPolicy
	rememberedBrowserCookie *RememberedBrowserCookie
	now                     func() time.Time
}

func buildIssueGet(d issueGetDeps) http.HandlerFunc {
	tokenMetrics := d.tokenMetrics
	if tokenMetrics == nil {
		tokenMetrics = testTokenMetrics()
	}
	rememberBrowser := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	if d.rememberBrowser != nil {
		rememberBrowser = *d.rememberBrowser
	}
	rbCookie := d.rememberedBrowserCookie
	if rbCookie == nil {
		rbCookie = NewRememberedBrowserCookie(rememberBrowser.TrustedInputs().CookieSecure).WithClock(d.now)
	}
	return HandleIssueGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, rbCookie,
		authflow.NewIssuance(d.database, d.codeIssuer, d.implicitTokenIssuer, d.userSessionManager,
			d.permissionChecker, d.auditLogger, tokenMetrics, rememberBrowser).WithNow(d.now))
}

// noNotices is the notifier a test that is not about notices builds with: it sends nothing.
type noNotices struct{}

func (noNotices) Send(*http.Request, accountnotice.Notice, accountnotice.Recipient) {}

func (noNotices) SendRecoveryCodeUsed(*http.Request, accountnotice.Recipient, int) {}

func notifierOrNone(notifier AccountNotifier) AccountNotifier {
	if notifier == nil {
		return noNotices{}
	}
	return notifier
}

func credentialFailuresOrNone(credentialFailures CredentialFailureRecorder) CredentialFailureRecorder {
	if credentialFailures == nil {
		return noCredentialFailures{}
	}
	return credentialFailures
}

// legalDocumentsPort is the legal documents a step asks what a user owes.
type legalDocumentsPort interface {
	Owed(ctx context.Context, client *record.Client, userID int64) ([]legaldocuments.InEffect, error)
}

// noLegalDocumentsOwed owes nothing, for the builders whose test is about something else.
type noLegalDocumentsOwed struct{}

func (noLegalDocumentsOwed) Owed(context.Context, *record.Client, int64) ([]legaldocuments.InEffect, error) {
	return nil, nil
}

// owedRead answers the read of what a user owes with owed and err: nothing owed while both are nil.
type owedRead struct {
	owed []legaldocuments.InEffect
	err  error
}

func (o *owedRead) Owed(context.Context, *record.Client, int64) ([]legaldocuments.InEffect, error) {
	return o.owed, o.err
}

func legalDocumentsOrNone(legalDocuments legalDocumentsPort) legalDocumentsPort {
	if legalDocuments == nil {
		return noLegalDocumentsOwed{}
	}
	return legalDocuments
}

type legalAcceptanceDeps struct {
	pageRenderer       PageRenderer
	ceremonyStore      CeremonyStore
	userSessionManager UserSessionManager
	database           *datamocks.Database
	templateFS         fs.FS
	auditLogger        AuditLogger
	permissionChecker  PermissionChecker
	legalDocuments     legalDocumentsPort
}

func (d legalAcceptanceDeps) step() *authflow.LegalAcceptance {
	return authflow.NewLegalAcceptance(d.database, d.userSessionManager, d.permissionChecker, d.auditLogger,
		legalDocumentsOrNone(d.legalDocuments))
}

func buildLegalAcceptanceGet(d legalAcceptanceDeps) http.HandlerFunc {
	return HandleLegalAcceptanceGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, d.step())
}

func buildLegalAcceptancePost(d legalAcceptanceDeps) http.HandlerFunc {
	return HandleLegalAcceptancePost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger),
		testClientErrorResponder(d.database, d.pageRenderer, d.templateFS),
		d.pageRenderer, d.ceremonyStore, d.step())
}

func (defaultStepClient) ClientHasLogo(context.Context, *sql.Tx, int64) (bool, error) {
	return false, nil
}

func buildAuthRecoveryCodeGet(d authOTPGetDeps) http.HandlerFunc {
	return HandleAuthRecoveryCodeGet(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger), testClientErrorResponder(d.database, d.pageRenderer, d.templateFS), d.pageRenderer, d.ceremonyStore, authflow.NewRecoveryCodePrompt(d.database, d.userSessionManager, d.auditLogger).WithNow(d.now))
}
func buildAuthRecoveryCodePost(d authOTPPostDeps) http.HandlerFunc {
	prompt := authflow.NewRecoveryCodePrompt(d.database, d.userSessionManager, d.auditLogger).WithNow(d.now)
	return HandleAuthRecoveryCodePost(testCeremonyBoundary(d.pageRenderer, d.ceremonyStore, d.auditLogger), testClientErrorResponder(d.database, d.pageRenderer, d.templateFS), d.pageRenderer, d.ceremonyStore, credentialFailuresOrNone(d.credentialFailures), authflow.NewRecoveryCodeSubmission(d.database, prompt), notifierOrNone(d.notifier))
}
