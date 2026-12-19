package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The one table of #945 decision 4 (extended for /auth/keep-signed-in in #1167): walks sign-ins
// whose proof has ended — and the cases where a condition rightly does not apply — through all
// seventeen registered steps after level 1 is proven: the fifteen steps between (on eight addresses)
// and the two ends (/auth/completed and /auth/issue).
//
// Each step's expected answers are written out per proof (fresh level-1 proof vs session-backed)
// and per condition, never computed by a formula, so the shared rule (authflow.evaluateStepProof)
// and the two ends' own decision tables (decideCompletion/decideBeforeBinding and decideIssuance)
// cannot drift apart (#1109 decision 5).

type twelveStepOutcome int

const (
	// outcomeRestart302 redirects 302 Found to /auth/level1?ceremony=... with the ceremony
	// restarted and saved, and nothing written for the user.
	outcomeRestart302 twelveStepOutcome = iota + 1
	// outcomeRestart303 redirects 303 See Other to /auth/level1?ceremony=... with the ceremony
	// restarted and saved, and nothing written for the user.
	outcomeRestart303
	// outcomeDisabledRedirect302 audits user_disabled, clears the ceremony, and redirects
	// 302 Found to the client's redirect_uri with access_denied ("The user account is disabled.").
	outcomeDisabledRedirect302
	// outcomeDisabledRedirect303 audits user_disabled, clears the ceremony, and redirects
	// 303 See Other to the client's redirect_uri with access_denied ("The user account is disabled.").
	outcomeDisabledRedirect303
	// outcomeDisabledWithheld audits user_disabled, clears the ceremony, and renders the refusal
	// interstitial (auth_redirect_blocked.html) with no redirect (for a self-registered DCR client).
	outcomeDisabledWithheld
	// outcomeInternalError500 answers 500 via PageRenderer.InternalServerError and writes nothing.
	outcomeInternalError500
	// outcomeProceeds means the condition rightly does not apply to this step/proof/phase, so the
	// step runs past the proof check to its own expected status and target.
	outcomeProceeds
)

type twelveStepCondition int

const (
	condSessionGone twelveStepCondition = iota
	condSessionForeign
	condSessionExpired
	condUserMissing
	condUserDisabled
	condUserDisabledWithheld
	condGenerationMoved
	condLevel1ProofExpired
	condLevel1ProofTimeMissing
)

var allTwelveStepConditions = []struct {
	name string
	cond twelveStepCondition
}{
	{name: "session_gone", cond: condSessionGone},
	{name: "session_foreign", cond: condSessionForeign},
	{name: "session_expired", cond: condSessionExpired},
	{name: "user_missing", cond: condUserMissing},
	{name: "user_disabled", cond: condUserDisabled},
	{name: "user_disabled_withheld", cond: condUserDisabledWithheld},
	{name: "generation_moved", cond: condGenerationMoved},
	{name: "level1_proof_expired", cond: condLevel1ProofExpired},
	{name: "level1_proof_time_missing", cond: condLevel1ProofTimeMissing},
}

// twelveStepProofOutcomes holds the explicitly written-out expected outcome for every condition
// under one level-1 proof source (fresh level-1 proof or session).
type twelveStepProofOutcomes struct {
	sessionGone            twelveStepOutcome
	sessionForeign         twelveStepOutcome
	sessionExpired         twelveStepOutcome
	userMissing            twelveStepOutcome
	userDisabled           twelveStepOutcome
	userDisabledWithheld   twelveStepOutcome
	generationMoved        twelveStepOutcome
	level1ProofExpired     twelveStepOutcome
	level1ProofTimeMissing twelveStepOutcome
}

func (o twelveStepProofOutcomes) forCondition(c twelveStepCondition) twelveStepOutcome {
	switch c {
	case condSessionGone:
		return o.sessionGone
	case condSessionForeign:
		return o.sessionForeign
	case condSessionExpired:
		return o.sessionExpired
	case condUserMissing:
		return o.userMissing
	case condUserDisabled:
		return o.userDisabled
	case condUserDisabledWithheld:
		return o.userDisabledWithheld
	case condGenerationMoved:
		return o.generationMoved
	case condLevel1ProofExpired:
		return o.level1ProofExpired
	case condLevel1ProofTimeMissing:
		return o.level1ProofTimeMissing
	default:
		panic("unknown twelveStepCondition")
	}
}

type twelveStepFixture struct {
	pageRenderer       *handlersmocks.PageRenderer
	ceremonyStore      *handlersmocks.CeremonyStore
	userSessionManager *handlersmocks.UserSessionManager
	database           *datamocks.Database
	auditLogger        *handlersmocks.AuditLogger
	permissionChecker  *handlersmocks.PermissionChecker
	otpSecretGenerator *handlersmocks.OTPSecretGenerator
	codeIssuer         *handlersmocks.CodeIssuer
	implicitIssuer     *handlersmocks.ImplicitTokenIssuer
	credentialFailures *credentialFailureSpy
	legalDocuments     *owedRead
	settings           *record.Settings
	now                time.Time
	validOTPCode       string
}

type twelveStepRow struct {
	name string
	// level1ProofState and sessionState are the AuthState this step admits for each level-1 proof.
	level1ProofState ceremony.AuthState
	sessionState     ceremony.AuthState
	// usesMaxAge is true when session validity is asked with AuthContext.RequestedMaxAge()
	// (steps 1-7, before/at completion) and false when asked without max_age (steps 8-12).
	usesMaxAge bool
	// auditsExpiredSession is true only at /auth/issue, which keeps its own audit event for an
	// expired session (#945 decision 4).
	auditsExpiredSession bool
	// checksSessionWhenLevel1ProofBacked is true when even a fresh level-1 sign-in relies on a
	// browser session (steps 8-12, after completion).
	checksSessionWhenLevel1ProofBacked bool
	// readsSessionAtStart is true when the handler reads the browser session even for a fresh
	// level-1 sign-in (step 7 /auth/completed decides reuse vs create from it, and steps 8-12
	// require it).
	readsSessionAtStart bool
	// readsClientBeforeProof is true at /auth/completed and /auth/issue, which load the client
	// before checking the user/session.
	readsClientBeforeProof bool
	// level1Proof and session hold the literal expected outcome for every condition.
	level1Proof twelveStepProofOutcomes
	session     twelveStepProofOutcomes
	// proceedStatus and proceedLocation name the exact normal answer when a condition rightly
	// does not apply (outcomeProceeds).
	proceedStatus   int
	proceedLocation string
	handler         func(f *twelveStepFixture) http.HandlerFunc
	request         func(f *twelveStepFixture, sessionID string) *http.Request
	armProceed      func(t *testing.T, f *twelveStepFixture, proofIsLevel1 bool, cond twelveStepCondition, user *record.User, sess *record.UserSession)
	assertClean     func(t *testing.T, f *twelveStepFixture)
}

const (
	twelveStepSessionID      = "twelve-step-session-id"
	twelveStepGeneration     = int64(11)
	twelveStepMaxAgeSec      = int64(60)
	twelveStepLevel1ProofCap = ceremony.Level1ProofMaxAge
)

func newTwelveStepFixture(t *testing.T, row twelveStepRow, proofIsLevel1 bool, cond twelveStepCondition, want twelveStepOutcome) (*twelveStepFixture, *record.User, *record.UserSession) {
	t.Helper()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	freshAt := now.Add(-10 * time.Minute)
	expiredAt := now.Add(-twelveStepLevel1ProofCap - time.Second)

	state := row.sessionState
	if proofIsLevel1 {
		state = row.level1ProofState
	}

	// Narrow Scope in restart cases so the save-time assertion distinguishes a Scope restored
	// from RequestedScope from an unchanged Scope; keep both scopes available in proceed cases
	// where POST /auth/consent submits two checkboxes.
	workingScope := "openid profile"
	if want == outcomeRestart302 || want == outcomeRestart303 {
		workingScope = "openid"
	}

	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:     testCeremonyID,
		ClientID:       "test-client",
		RedirectURI:    otpProofRedirect,
		ResponseType:   "code",
		ResponseMode:   "query",
		State:          otpProofState,
		RequestedScope: "openid profile",
		MaxAge:         "60",
	})
	ac.AuthState = state
	ac.UserID = 1
	ac.Scope = workingScope
	ac.ACRLevel = record.ACRLevel1
	ac.AuthMethods = "pwd"
	ac.Level1AuthCompleted = proofIsLevel1
	ac.AuthStateGeneration = twelveStepGeneration
	ac.AuthenticatedAt = &freshAt
	if proofIsLevel1 {
		switch cond {
		case condLevel1ProofExpired:
			ac.Level1VerifiedAt = &expiredAt
			ac.AuthenticatedAt = &expiredAt
		case condLevel1ProofTimeMissing:
			ac.Level1VerifiedAt = nil
		default:
			ac.Level1VerifiedAt = &freshAt
		}
	} else {
		ac.AuthenticatedAt = nil
		if cond == condLevel1ProofExpired {
			ac.Level1VerifiedAt = &expiredAt
		}
	}
	if state == ceremony.AuthStateLevel2RecoveryCodes {
		ac.AuthMethods = "pwd otp"
		ac.RecoveryCodes = append([]string(nil), setupRecoveryCodes...)
	}

	keyURL, err := otp.NewKeyGenerator().GenerateKeyURL("user@example.com", "TestApp")
	require.NoError(t, err)
	rawSecret, err := otp.SecretFromKeyURL(keyURL)
	require.NoError(t, err)
	encryptedSecret, err := testDataCipher.Encrypt(rawSecret)
	require.NoError(t, err)
	validCode := otptest.Code(t, rawSecret, now)

	settings := &record.Settings{
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
		AppName:                         "TestApp",
		Issuer:                          testBaseURL,
		UserSessionIdleTimeoutInSeconds: testIdleTimeoutInSeconds,
		UserSessionMaxLifetimeInSeconds: testMaxLifetimeInSeconds,
	}

	store := handlersmocks.NewCeremonyStore(t)
	store.On("GetAuthContext", mock.Anything).Return(ac, nil)

	f := &twelveStepFixture{
		pageRenderer:       handlersmocks.NewPageRenderer(t),
		ceremonyStore:      store,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           datamocks.NewDatabase(t),
		auditLogger:        handlersmocks.NewAuditLogger(t),
		permissionChecker:  handlersmocks.NewPermissionChecker(t),
		otpSecretGenerator: handlersmocks.NewOTPSecretGenerator(t),
		codeIssuer:         handlersmocks.NewCodeIssuer(t),
		implicitIssuer:     handlersmocks.NewImplicitTokenIssuer(t),
		credentialFailures: &credentialFailureSpy{},
		legalDocuments: &owedRead{
			owed: []legaldocuments.InEffect{{
				Document: record.LegalDocument{ID: 3, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept},
				Current:  record.LegalDocumentVersion{ID: 31, LegalDocumentID: 3, VersionNumber: 1, Title: "Terms"},
			}},
		},
		settings:     settings,
		now:          now,
		validOTPCode: validCode,
	}

	var user *record.User
	if cond != condUserMissing {
		gen := twelveStepGeneration
		if cond == condGenerationMoved {
			gen = twelveStepGeneration + 1
		}
		user = &record.User{
			ID:                  1,
			Subject:             "user-sub-1",
			Email:               "user@example.com",
			Enabled:             cond != condUserDisabled && cond != condUserDisabledWithheld,
			AuthStateGeneration: gen,
			OTPEnabled:          true,
			OTPSecretEncrypted:  encryptedSecret,
			Level2Generation:    2,
		}
	}

	var sess *record.UserSession
	switch cond {
	case condSessionGone:
		sess = nil
	case condSessionForeign:
		sess = &record.UserSession{
			ID:                99,
			SessionIdentifier: twelveStepSessionID,
			UserID:            999,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			AuthTime:          freshAt,
		}
	default:
		sess = &record.UserSession{
			ID:                42,
			SessionIdentifier: twelveStepSessionID,
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			AuthTime:          freshAt,
		}
	}

	return f, user, sess
}

func (f *twelveStepFixture) nowFunc() func() time.Time {
	return func() time.Time { return f.now }
}

func (f *twelveStepFixture) getRequest(path, sessionID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path+"?ceremony="+testCeremonyID, nil)
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *twelveStepFixture) postRequest(path string, form url.Values, sessionID string) *http.Request {
	form.Set(ceremony.IDField, testCeremonyID)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func twelveSignInSteps() []twelveStepRow {
	return []twelveStepRow{
		// 1. GET /auth/level1completed (before session)
		{
			name:             "1. GET /auth/level1completed",
			level1ProofState: ceremony.AuthStateLevel1Completed,
			sessionState:     ceremony.AuthStateLevel1ExistingSession,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusFound,
			proceedLocation: testBaseURL + "/auth/completed?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/level1completed", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, DefaultACRLevel: record.ACRLevel1}, nil).Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.database.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
			},
		},

		// 2. GET /auth/level2 (before session)
		{
			name:             "2. GET /auth/level2",
			level1ProofState: ceremony.AuthStateRequiresLevel2,
			sessionState:     ceremony.AuthStateRequiresLevel2,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusFound,
			proceedLocation: testBaseURL + "/auth/otp?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthLevel2Get(authLevel2GetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/level2", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateLevel2OTP
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
			},
		},

		// 2b. POST /auth/level2 (before session)
		{
			name:             "2b. POST /auth/level2",
			level1ProofState: ceremony.AuthStateRequiresLevel2,
			sessionState:     ceremony.AuthStateRequiresLevel2,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeRestart303,
				level1ProofTimeMissing: outcomeRestart303,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/otp?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthLevel2Get(authLevel2GetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/level2", url.Values{"method": {"otp"}}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateLevel2OTP
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
			},
		},

		// 3. GET /auth/otp (before session)
		{
			name:             "3. GET /auth/otp",
			level1ProofState: ceremony.AuthStateLevel2OTP,
			sessionState:     ceremony.AuthStateLevel2OTP,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus: http.StatusOK,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthOTPGet(authOTPGetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					otpSecretGenerator: f.otpSecretGenerator,
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/otp", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateLevel2OTP
				})).Return(nil).Once()
				f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_otp.html", mock.Anything).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.otpSecretGenerator.AssertNotCalled(t, "GenerateKeyURL", mock.Anything, mock.Anything)
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_otp.html", mock.Anything)
			},
		},

		// 4. POST /auth/otp (before session)
		{
			name:             "4. POST /auth/otp",
			level1ProofState: ceremony.AuthStateLevel2OTP,
			sessionState:     ceremony.AuthStateLevel2OTP,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeRestart303,
				level1ProofTimeMissing: outcomeRestart303,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/completed?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthOTPPost(authOTPPostDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					credentialFailures: f.credentialFailures,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/otp", url.Values{"otp": {f.validOTPCode}}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.AnythingOfType("int64"), int64(2)).
					Return(true, nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, map[string]interface{}{"user_id": int64(1)}).Return().Once()
				f.ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				assert.Empty(t, f.credentialFailures.requests)
				f.database.AssertNotCalled(t, "TryConsumeUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "TryUseUserRecoveryCode", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			},
		},

		// 4a. GET /auth/recovery-code (before session)
		{
			name:             "4a. GET /auth/recovery-code",
			level1ProofState: ceremony.AuthStateLevel2RecoveryCode,
			sessionState:     ceremony.AuthStateLevel2RecoveryCode,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus: http.StatusOK,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthRecoveryCodeGet(authOTPGetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/recovery-code", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, user *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
				f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_recovery_code.html", mock.Anything).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_recovery_code.html", mock.Anything)
			},
		},

		// 4b. POST /auth/recovery-code (before session)
		{
			name:             "4b. POST /auth/recovery-code",
			level1ProofState: ceremony.AuthStateLevel2RecoveryCode,
			sessionState:     ceremony.AuthStateLevel2RecoveryCode,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeRestart303,
				level1ProofTimeMissing: outcomeRestart303,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/completed?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthRecoveryCodePost(authOTPPostDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					credentialFailures: f.credentialFailures,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/recovery-code", url.Values{"recoveryCode": {recoveryCodeTyped}}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, user *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{ID: 10, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
				expectOTPWriteTransactions(f.database)
				expectUserRowLocked(f.database, user)
				f.database.On("TryUseUserRecoveryCode", mock.Anything, otpWriteTx, int64(1), recoveryCodeHashForTest(recoveryCodeNormalized)).Return(true, nil).Once()
				f.database.On("CountUnusedUserRecoveryCodes", mock.Anything, otpWriteTx, int64(1)).Return(0, nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessRecoveryCode, map[string]any{"user_id": int64(1), "remaining": 0}).Return().Once()
				f.ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				assert.Empty(t, f.credentialFailures.requests)
				f.database.AssertNotCalled(t, "TryUseUserRecoveryCode", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			},
		},

		// 5. GET /auth/recovery-codes (before session)
		{
			name:             "5. GET /auth/recovery-codes",
			level1ProofState: ceremony.AuthStateLevel2RecoveryCodes,
			sessionState:     ceremony.AuthStateLevel2RecoveryCodes,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus: http.StatusOK,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthRecoveryCodesGet(authRecoveryCodesGetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/recovery-codes", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
				f.ceremonyStore.On("TakeRecoveryCodes", mock.Anything, mock.Anything, testCeremonyID).
					Return(setupRecoveryCodes, nil).Once()
				f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_recovery_codes.html", mock.Anything).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.ceremonyStore.AssertNotCalled(t, "TakeRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_recovery_codes.html", mock.Anything)
			},
		},

		// 6. POST /auth/recovery-codes (before session)
		{
			name:             "6. POST /auth/recovery-codes",
			level1ProofState: ceremony.AuthStateLevel2RecoveryCodes,
			sessionState:     ceremony.AuthStateLevel2RecoveryCodes,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeRestart303,
				level1ProofTimeMissing: outcomeRestart303,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/completed?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthRecoveryCodesPost(authRecoveryCodesPostDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/recovery-codes", url.Values{}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_recovery_codes.html", mock.Anything)
			},
		},

		// 6b. GET /auth/keep-signed-in (before session, #1167)
		{
			name:             "6b. GET /auth/keep-signed-in",
			level1ProofState: ceremony.AuthStateRequiresKeepSignedIn,
			sessionState:     ceremony.AuthStateRequiresKeepSignedIn,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus: http.StatusOK,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthKeepSignedInGet(authKeepSignedInDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/keep-signed-in", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
				f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_keep_signed_in.html", mock.Anything).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_keep_signed_in.html", mock.Anything)
			},
		},

		// 6c. POST /auth/keep-signed-in (before session, #1167)
		{
			name:             "6c. POST /auth/keep-signed-in",
			level1ProofState: ceremony.AuthStateRequiresKeepSignedIn,
			sessionState:     ceremony.AuthStateRequiresKeepSignedIn,
			usesMaxAge:       true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeRestart303,
				level1ProofTimeMissing: outcomeRestart303,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/completed?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthKeepSignedInPost(authKeepSignedInDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/keep-signed-in", url.Values{"answer": {"yes"}}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateAuthenticationCompleted &&
						ac.KeepSignedIn != nil && *ac.KeepSignedIn
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_keep_signed_in.html", mock.Anything)
			},
		},

		// 7. GET /auth/completed (End 1 — records the sign-in in a session)
		{
			name:                   "7. GET /auth/completed",
			level1ProofState:       ceremony.AuthStateAuthenticationCompleted,
			sessionState:           ceremony.AuthStateAuthenticationCompleted,
			usesMaxAge:             true,
			readsSessionAtStart:    true,
			readsClientBeforeProof: true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeProceeds,
				sessionForeign:         outcomeProceeds,
				sessionExpired:         outcomeProceeds,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeRestart302,
				level1ProofTimeMissing: outcomeRestart302,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusFound,
			proceedLocation: testBaseURL + "/auth/issue?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildAuthCompletedGet(authCompletedGetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					permissionChecker:  f.permissionChecker,
					now:                f.nowFunc(),
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/completed", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, proofIsPassword bool, cond twelveStepCondition, _ *record.User, sess *record.UserSession) {
				boundTime := f.now.Add(-5 * time.Minute)
				boundSession := &record.UserSession{
					ID:                50,
					SessionIdentifier: "bound-session-id",
					UserID:            1,
					ACRLevel:          record.ACRLevel1,
					AuthTime:          boundTime,
				}
				if proofIsPassword {
					f.ceremonyStore.On("ConfirmCeremony", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
					f.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
					if cond == condSessionForeign {
						terminateTx := &sql.Tx{}
						f.userSessionManager.On("HasValidUserSession", sess,
							testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(true).Once()
						datamocks.ExpectRunInTransaction(f.database, terminateTx)
						expectForeignSessionApps(f.database, terminateTx, sess)
						f.database.On("RevokeCodesBySessionIdentifier", mock.Anything, terminateTx, sess.SessionIdentifier).
							Return(int64(0), nil).Once()
						f.database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, terminateTx, sess.SessionIdentifier).
							Return([]*record.RefreshToken(nil), nil).Once()
						f.database.On("DeleteUserSession", mock.Anything, terminateTx, sess.ID).Return(nil).Once()
						f.auditLogger.On("Log", mock.Anything, audit.EventCrossUserSessionReplaced, mock.Anything).Return().Once()
						f.auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Return().Once()
						f.auditLogger.On("Log", mock.Anything, audit.EventTerminatedUserSession, mock.Anything).Return().Once()
					}
					f.userSessionManager.On("StartNewUserSession", mock.Anything, int64(10), mock.Anything,
						twelveStepGeneration, (*int64)(nil), mock.Anything, mock.Anything, mock.Anything, mock.Anything).
						Return(boundSession, nil, nil).Once()
					f.ceremonyStore.On("RegenerateSessionAndBind", mock.Anything, mock.Anything,
						testCeremonyID, int64(1), "bound-session-id", ceremony.KeepSignedIn{}).Return(nil).Once()
					f.auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
				} else {
					f.userSessionManager.On("BindUserSession", mock.Anything, twelveStepSessionID, int64(10),
						mock.Anything, false, (*int64)(nil), mock.Anything).Return(boundSession, nil).Once()
					f.auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return().Once()
				}
				stubUserHoldsEveryScope(f.permissionChecker)
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateReadyToIssueCode
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.userSessionManager.AssertNotCalled(t, "StartNewUserSession",
					mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.userSessionManager.AssertNotCalled(t, "BindUserSession",
					mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
			},
		},

		// 8. GET /auth/legal-acceptance (after session)
		{
			name:                               "8. GET /auth/legal-acceptance",
			level1ProofState:                   ceremony.AuthStateRequiresLegalAcceptance,
			sessionState:                       ceremony.AuthStateRequiresLegalAcceptance,
			usesMaxAge:                         false,
			checksSessionWhenLevel1ProofBacked: true,
			readsSessionAtStart:                true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus: http.StatusOK,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildLegalAcceptanceGet(legalAcceptanceDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					permissionChecker:  f.permissionChecker,
					legalDocuments:     f.legalDocuments,
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/legal-acceptance", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
				f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/legal_acceptance.html", mock.Anything).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/legal_acceptance.html", mock.Anything)
			},
		},

		// 9. POST /auth/legal-acceptance (after session)
		{
			name:                               "9. POST /auth/legal-acceptance",
			level1ProofState:                   ceremony.AuthStateRequiresLegalAcceptance,
			sessionState:                       ceremony.AuthStateRequiresLegalAcceptance,
			usesMaxAge:                         false,
			checksSessionWhenLevel1ProofBacked: true,
			readsSessionAtStart:                true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/issue?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildLegalAcceptancePost(legalAcceptanceDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					permissionChecker:  f.permissionChecker,
					legalDocuments:     f.legalDocuments,
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/legal-acceptance", url.Values{
					"btnAccept":     {"accept"},
					"shownVersion":  {"31"},
					"legalDocument": {"31"},
				}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
				datamocks.ExpectRunInTransaction(f.database, legalAcceptanceTx)
				f.database.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, legalAcceptanceTx, int64(1)).
					Return([]record.LegalDocumentAcceptance{}, nil).Once()
				f.database.On("CreateLegalDocumentAcceptance", mock.Anything, legalAcceptanceTx, mock.Anything).
					Return(nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventAcceptedLegalDocument, mock.Anything).Return().Once()
				stubUserHoldsEveryScope(f.permissionChecker)
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateReadyToIssueCode
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.database.AssertNotCalled(t, "CreateLegalDocumentAcceptance", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			},
		},

		// 10. GET /auth/consent (after session)
		{
			name:                               "10. GET /auth/consent",
			level1ProofState:                   ceremony.AuthStateRequiresConsent,
			sessionState:                       ceremony.AuthStateRequiresConsent,
			usesMaxAge:                         false,
			checksSessionWhenLevel1ProofBacked: true,
			readsSessionAtStart:                true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus: http.StatusOK,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildConsentGet(consentGetDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/consent", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, ConsentRequired: true}, nil).Once()
				f.database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(10)).
					Return(nil, nil).Once()
				f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/consent.html", mock.Anything).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/consent.html", mock.Anything)
			},
		},

		// 11. POST /auth/consent (after session)
		{
			name:                               "11. POST /auth/consent",
			level1ProofState:                   ceremony.AuthStateRequiresConsent,
			sessionState:                       ceremony.AuthStateRequiresConsent,
			usesMaxAge:                         false,
			checksSessionWhenLevel1ProofBacked: true,
			readsSessionAtStart:                true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart303,
				sessionForeign:         outcomeRestart303,
				sessionExpired:         outcomeRestart303,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect303,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart303,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusSeeOther,
			proceedLocation: testBaseURL + "/auth/issue?ceremony=" + testCeremonyID,
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildConsentPost(consentPostDeps{
					pageRenderer:       f.pageRenderer,
					ceremonyStore:      f.ceremonyStore,
					userSessionManager: f.userSessionManager,
					database:           f.database,
					templateFS:         fstest.MapFS{},
					auditLogger:        f.auditLogger,
					permissionChecker:  f.permissionChecker,
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/consent", url.Values{
					"btnSubmit": {"submit"},
					"consent0":  {"on"},
					"consent1":  {"on"},
				}, sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, ConsentRequired: true}, nil).Once()
				stubUserHoldsEveryScope(f.permissionChecker)
				consentTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(f.database, consentTx)
				f.database.On("GetConsentByUserIDAndClientID", mock.Anything, consentTx, int64(1), int64(10)).
					Return(nil, nil).Once()
				f.database.On("CreateUserConsent", mock.Anything, consentTx, mock.Anything).Return(nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return().Once()
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateReadyToIssueCode
				})).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.database.AssertNotCalled(t, "CreateUserConsent", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "UpdateUserConsent", mock.Anything, mock.Anything, mock.Anything)
				f.permissionChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized",
					mock.Anything, mock.Anything, mock.Anything)
			},
		},

		// 12. GET /auth/issue (End 2 — issues the authorization code)
		{
			name:                               "12. GET /auth/issue",
			level1ProofState:                   ceremony.AuthStateReadyToIssueCode,
			sessionState:                       ceremony.AuthStateReadyToIssueCode,
			usesMaxAge:                         false,
			auditsExpiredSession:               true,
			checksSessionWhenLevel1ProofBacked: true,
			readsSessionAtStart:                true,
			readsClientBeforeProof:             true,
			level1Proof: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			session: twelveStepProofOutcomes{
				sessionGone:            outcomeRestart302,
				sessionForeign:         outcomeRestart302,
				sessionExpired:         outcomeRestart302,
				userMissing:            outcomeInternalError500,
				userDisabled:           outcomeDisabledRedirect302,
				userDisabledWithheld:   outcomeDisabledWithheld,
				generationMoved:        outcomeRestart302,
				level1ProofExpired:     outcomeProceeds,
				level1ProofTimeMissing: outcomeProceeds,
			},
			proceedStatus:   http.StatusFound,
			proceedLocation: otpProofRedirect + "?code=issued-code-123&state=" + otpProofState + "&iss=" + url.QueryEscape(testBaseURL),
			handler: func(f *twelveStepFixture) http.HandlerFunc {
				return buildIssueGet(issueGetDeps{
					pageRenderer:        f.pageRenderer,
					ceremonyStore:       f.ceremonyStore,
					templateFS:          fstest.MapFS{},
					codeIssuer:          f.codeIssuer,
					implicitTokenIssuer: f.implicitIssuer,
					database:            f.database,
					auditLogger:         f.auditLogger,
					userSessionManager:  f.userSessionManager,
					permissionChecker:   f.permissionChecker,
				})
			},
			request: func(f *twelveStepFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/issue", sessionID)
			},
			armProceed: func(_ *testing.T, f *twelveStepFixture, _ bool, _ twelveStepCondition, _ *record.User, _ *record.UserSession) {
				stubUserHoldsEveryScope(f.permissionChecker)
				f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).
					Return(&record.Code{Code: "issued-code-123", RedirectURI: otpProofRedirect, State: otpProofState}, nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventCreatedAuthCode, mock.Anything).Return().Once()
				f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
			},
			assertClean: func(t *testing.T, f *twelveStepFixture) {
				f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
				f.implicitIssuer.AssertNotCalled(t, "IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			},
		},
	}
}

// TestTwelveSteps_ProofTable walks all seventeen registered steps after level 1 (the fifteen between
// and the two ends, /auth/completed and /auth/issue) across both level-1 proof sources (fresh
// level-1 proof and session) and every proof-ending condition, holding each step to the literal
// answer in the table of #945 decision 4 (extended in #1167, generalized in #1109 decision 5).
func TestTwelveSteps_ProofTable(t *testing.T) {
	steps := twelveSignInSteps()
	require.Len(t, steps, 17, "all seventeen registered steps after level 1 must be in the table")

	covered := map[string]bool{}
	for _, row := range steps {
		fields := strings.Fields(row.name)
		covered[fields[1]+" "+fields[2]] = true
	}
	require.True(t, covered["POST /auth/level2"])
	for _, m := range signinmethods.Default().Methods() {
		if m.AllowsLevel(signinmethods.Level2) {
			for _, step := range []signinmethods.Step{m.Flow.Step, m.Flow.SetupStep} {
				if step.Path != "" {
					for _, verb := range []string{"GET", "POST"} {
						require.True(t, covered[verb+" "+step.Path], "missing proof case for %s %s", verb, step.Path)
					}
				}
			}
		}
	}
	proofs := []struct {
		name     string
		isLevel1 bool
	}{
		{name: "level1_proof", isLevel1: true},
		{name: "session", isLevel1: false},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			for _, proof := range proofs {
				t.Run(proof.name, func(t *testing.T) {
					outcomes := step.session
					if proof.isLevel1 {
						outcomes = step.level1Proof
					}

					for _, c := range allTwelveStepConditions {
						t.Run(c.name, func(t *testing.T) {
							want := outcomes.forCondition(c.cond)
							runTwelveStepCase(t, step, proof.isLevel1, c.cond, want)
						})
					}
				})
			}
		})
	}
}

func runTwelveStepCase(t *testing.T, step twelveStepRow, proofIsLevel1 bool, cond twelveStepCondition, want twelveStepOutcome) {
	t.Helper()

	f, user, sess := newTwelveStepFixture(t, step, proofIsLevel1, cond, want)

	sessionID := twelveStepSessionID
	if cond == condSessionGone {
		sessionID = ""
	}

	// Arm the session read and validity check when this step reads the session.
	expectedMaxAge := (*int64)(nil)
	if step.usesMaxAge {
		maxAge := twelveStepMaxAgeSec
		expectedMaxAge = &maxAge
	}

	readsSession := step.readsSessionAtStart || !proofIsLevel1
	if readsSession {
		switch {
		case step.name == "7. GET /auth/completed":
			f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionID).
				Return(sess, nil).Once()
			f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, sess).Return(nil).Once()
			valid := sess != nil && cond != condSessionExpired
			f.userSessionManager.On("HasValidUserSession", sess,
				testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, expectedMaxAge).Return(valid).Once()
		case step.name == "12. GET /auth/issue":
			if sessionID != "" {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sessionID).
					Return(sess, nil).Once()
			}
			valid := sess != nil && cond != condSessionExpired
			f.userSessionManager.On("HasValidUserSession", sess,
				testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(valid).Once()
		case sessionID != "":
			f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionID).
				Return(sess, nil).Once()
			if cond != condSessionForeign {
				valid := cond != condSessionExpired
				f.userSessionManager.On("HasValidUserSession", sess,
					testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, expectedMaxAge).Return(valid).Once()
			}
		}
	}

	// Arm client registration when /auth/completed or /auth/issue loads the client up front,
	// or when ClientErrorResponder checks provenance on a disabled account.
	dcrClient := cond == condUserDisabledWithheld
	client := &record.Client{
		ID:                       10,
		ClientIdentifier:         "test-client",
		Enabled:                  true,
		CreatedViaDCR:            dcrClient,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel1,
	}
	if step.readsClientBeforeProof {
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(client, nil).Once()
		if step.name == "12. GET /auth/issue" {
			f.database.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					args.Get(2).(*record.Client).RedirectURIs = []record.RedirectURI{{URI: otpProofRedirect}}
				}).Return(nil).Once()
		}
	}

	// Arm user read when execution reaches the user check (i.e. did not already stop on session).
	sessionStopsStep := (cond == condSessionGone || cond == condSessionForeign || cond == condSessionExpired) &&
		(!proofIsLevel1 || step.checksSessionWhenLevel1ProofBacked)
	if !sessionStopsStep {
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil).Once()
	}

	switch want {
	case outcomeRestart302, outcomeRestart303:
		expectSaveRestartedAuthContext(t, f.ceremonyStore)
		if step.auditsExpiredSession && cond == condSessionExpired {
			f.auditLogger.On("Log", mock.Anything, audit.EventIssuanceRefusedSessionInvalid, mock.Anything).Return().Once()
		}

	case outcomeDisabledRedirect302, outcomeDisabledRedirect303:
		f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return().Once()
		if !step.readsClientBeforeProof {
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(client, nil).Once()
		}
		f.database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, int64(10)).
			Return([]record.RedirectURI{{URI: otpProofRedirect}}, nil).Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

	case outcomeDisabledWithheld:
		f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return().Once()
		if !step.readsClientBeforeProof {
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(client, nil).Once()
		}
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
		f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything,
			"/layouts/no_menu_layout.html", "/auth_redirect_blocked.html", mock.Anything).Return(nil).Once()

	case outcomeInternalError500:
		f.pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

	case outcomeProceeds:
		step.armProceed(t, f, proofIsLevel1, cond, user, sess)
	}

	req := step.request(f, sessionID)
	rr := httptest.NewRecorder()
	step.handler(f).ServeHTTP(rr, req)

	switch want {
	case outcomeRestart302:
		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		step.assertClean(t, f)
		if !step.auditsExpiredSession || cond != condSessionExpired {
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		}

	case outcomeRestart303:
		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		step.assertClean(t, f)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)

	case outcomeDisabledRedirect302:
		assertAccessDeniedDisabledRedirect(t, rr, http.StatusFound)
		step.assertClean(t, f)
		f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)

	case outcomeDisabledRedirect303:
		assertAccessDeniedDisabledRedirect(t, rr, http.StatusSeeOther)
		step.assertClean(t, f)
		f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)

	case outcomeDisabledWithheld:
		assert.Empty(t, rr.Header().Get("Location"), "withheld disabled refusal must not redirect")
		step.assertClean(t, f)
		f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)

	case outcomeInternalError500:
		step.assertClean(t, f)
		f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)

	case outcomeProceeds:
		require.Equal(t, step.proceedStatus, rr.Code)
		if step.proceedLocation != "" {
			assert.Equal(t, step.proceedLocation, rr.Header().Get("Location"))
		} else {
			assert.Empty(t, rr.Header().Get("Location"))
		}
		assert.NotEqual(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	}

	f.pageRenderer.AssertExpectations(t)
	f.ceremonyStore.AssertExpectations(t)
	f.userSessionManager.AssertExpectations(t)
	f.database.AssertExpectations(t)
	f.auditLogger.AssertExpectations(t)
	f.codeIssuer.AssertExpectations(t)
	f.implicitIssuer.AssertExpectations(t)
}
