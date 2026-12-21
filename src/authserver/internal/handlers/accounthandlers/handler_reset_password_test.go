package accounthandlers

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
)

// The address httptest.NewRequest gives every request, which is what the audit entry now
// records in place of the email address.
const testClientIP = "192.0.2.1"

// expectRenderedCodeInvalid matches the one response that every link-attributable
// failure must produce: the reset form in its invalid-or-expired state, with a
// 400. Using a single matcher everywhere is deliberate — if any of these paths
// starts answering differently, it becomes an oracle for whether an email address
// has an account, and these tests fail.
// wantStatus is the expected _httpStatus; pass 0 to require that no status is set,
// which is how the GET keeps its long-standing implicit 200.
func expectRenderedCodeInvalid(pageRenderer *handlersmocks.PageRenderer, wantStatus int) {
	pageRenderer.On("RenderTemplate",
		mock.Anything,
		mock.Anything,
		"/layouts/auth_layout.html",
		"/reset_password.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			flag, ok := data["codeInvalidOrExpired"].(bool)
			if !ok || !flag {
				return false
			}
			status, present := data["_httpStatus"]
			if wantStatus == 0 {
				return !present
			}
			return present && status == wantStatus
		}),
	).Return(nil).Once()
}

// expectAuditFailedCode requires exactly one audit entry for a refused request,
// carrying the given reason. The reason is the only place the cause is recorded,
// since every refusal returns the same response.
//
// It also pins the payload's shape, which changed with #112: the client IP is always
// present, no address appears anywhere, and userId appears only on the branches where the
// lookup actually resolved a user. Pass wantUserID 0 to require the key is ABSENT rather
// than zero, since a payload naming user 0 asserts a row that does not exist.
func expectAuditFailedCode(auditLogger *handlersmocks.AuditLogger, wantReason string, wantUserID int64) {
	auditLogger.On("Log", mock.Anything, audit.EventFailedResetPasswordCode,
		mock.MatchedBy(func(details map[string]interface{}) bool {
			if details["reason"] != wantReason || details["ip"] != testClientIP {
				return false
			}
			// The address left the request entirely; putting one back would undo half of
			// what this change removed.
			if _, present := details["email"]; present {
				return false
			}
			userID, present := details["user_id"]
			if wantUserID == 0 {
				return !present
			}
			return present && userID == wantUserID
		}),
	).Return().Once()
}

// resetLinkFollowedRequest is the emailed link being followed: the code, and nothing else.
func resetLinkFollowedRequest(code string) *http.Request {
	target := emaillinks.ResetPasswordPath
	if code != "" {
		target += "?" + url.Values{"code": {code}}.Encode()
	}
	return httptest.NewRequest("GET", target, nil)
}

// resetCleanGetRequest is where the first hop's 303 lands: the same path, no query at all.
func resetCleanGetRequest() *http.Request {
	return httptest.NewRequest("GET", emaillinks.ResetPasswordPath, nil)
}

// resetPasswordSettings is what middleware.Settings puts on every request of the application
// branch. The handler reads the password policy off it and passes it to the validator, which the
// stubs below pin by matching the policy rather than anything.
var resetPasswordSettings = &record.Settings{
	AppName:             "Goiabada",
	PasswordPolicy:      record.PasswordPolicyMedium,
	SignInMethodsLevel1: `["pwd"]`,
	SignInMethodsLevel2: `["otp"]`,
}

// newResetPost is httptest.NewRequest for a reset submission, carrying resetPasswordSettings.
func newResetPost(target string, body io.Reader) *http.Request {
	req := httptest.NewRequest("POST", target, body)
	return req.WithContext(reqctx.WithSettings(req.Context(), resetPasswordSettings))
}

// postResetRequest builds the form submission. It carries no query either: the template's
// empty action re-submits to whatever URL the GET was served from, which after the redirect
// is the clean one.
// continuationId is the hidden field the rendered form carries; pass "" for the states
// that never reach the check, and a wrong value for the retarget cases.
func postResetRequest(password, passwordConfirmation, continuationID string) *http.Request {
	form := url.Values{}
	form.Set("password", password)
	form.Set("passwordConfirmation", passwordConfirmation)
	if continuationID != "" {
		form.Set(continuationIDField, continuationID)
	}

	req := newResetPost(emaillinks.ResetPasswordPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// postWithMarker is the ordinary submission: the cookies a first hop of flow set, and the
// continuation id the form rendered from that marker would have carried. Built together
// because the id only exists once the marker does, which is exactly the coupling the check
// enforces at runtime.
func postWithMarker(t *testing.T, store *sessionstore.ConditionalStore, password, passwordConfirmation string,
	flow emaillinks.LinkMarkerFlow, id int64, codeHash string) *http.Request {
	t.Helper()

	rr := httptest.NewRecorder()
	rejection, err := emaillinks.SaveLinkMarker(store, rr, resetCleanGetRequest(), flow, id, codeHash)
	require.NoError(t, err)
	require.Empty(t, rejection)

	// Read the id back the way the clean GET does, so the test cannot invent one the
	// handler would never have rendered.
	carrying := resetCleanGetRequest()
	for _, c := range rr.Result().Cookies() {
		carrying.AddCookie(c)
	}
	marker, rejection, err := emaillinks.GetLinkMarker(store, carrying, flow)
	require.NoError(t, err)
	require.Empty(t, rejection)
	require.NotNil(t, marker)

	req := postResetRequest(password, passwordConfirmation, marker.ContinuationID)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

// postResetWithCredentialsInQuery is postResetRequest with the two credential fields moved
// into the request target. The continuation id stays in the body, so the submission is a
// legitimate one in every respect but where the password came from, and the handler's answer
// is the whole assertion: r.FormValue merges the query behind the body, so it would set a
// password taken from a URL, where it reaches history, Referer and every proxy log in front
// of the deployment (#202).
func postResetWithCredentialsInQuery(password, passwordConfirmation, continuationID string) *http.Request {
	form := url.Values{}
	if continuationID != "" {
		form.Set(continuationIDField, continuationID)
	}

	query := url.Values{}
	query.Set("password", password)
	query.Set("passwordConfirmation", passwordConfirmation)

	req := newResetPost(emaillinks.ResetPasswordPath+"?"+query.Encode(),
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// postWithMarkerContinuationInQuery is postWithMarker with the continuation id moved into the
// request target and left out of the body. The id is the marker's own live one, read back
// through emaillinks.GetLinkMarker exactly as postWithMarker does so the test cannot invent one the
// handler would never have rendered: the gate must still refuse it, because a marker supplied
// by a URL is not a submission and reading one from a URL reintroduces the shape #201 removed
// from the reset link, one indirection later (#202, decision 3).
func postWithMarkerContinuationInQuery(t *testing.T, store *sessionstore.ConditionalStore,
	password, passwordConfirmation string, flow emaillinks.LinkMarkerFlow, id int64, codeHash string) *http.Request {
	t.Helper()

	rr := httptest.NewRecorder()
	rejection, err := emaillinks.SaveLinkMarker(store, rr, resetCleanGetRequest(), flow, id, codeHash)
	require.NoError(t, err)
	require.Empty(t, rejection)

	carrying := resetCleanGetRequest()
	for _, c := range rr.Result().Cookies() {
		carrying.AddCookie(c)
	}
	marker, rejection, err := emaillinks.GetLinkMarker(store, carrying, flow)
	require.NoError(t, err)
	require.Empty(t, rejection)
	require.NotNil(t, marker)
	require.NotEmpty(t, marker.ContinuationID)

	form := url.Values{}
	form.Set("password", password)
	form.Set("passwordConfirmation", passwordConfirmation)

	query := url.Values{continuationIDField: {marker.ContinuationID}}
	req := newResetPost(emaillinks.ResetPasswordPath+"?"+query.Encode(),
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

// postResetWithConfirmationInQuery moves the confirmation alone into the request target and
// leaves the password in the body. The credentials-in-the-query case cannot reach this read:
// a submission whose password is in the query is refused as absent before the two are ever
// compared, so nothing about its answer depends on how the confirmation was read. With the
// password present the handler gets that far, and body-only the confirmation is empty and
// cannot match (#202).
func postResetWithConfirmationInQuery(password, passwordConfirmation, continuationID string) *http.Request {
	form := url.Values{}
	form.Set("password", password)
	if continuationID != "" {
		form.Set(continuationIDField, continuationID)
	}

	query := url.Values{}
	query.Set("passwordConfirmation", passwordConfirmation)

	req := newResetPost(emaillinks.ResetPasswordPath+"?"+query.Encode(),
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// postResetWithContinuationInQuery moves the continuation id alone into the request target and
// leaves it out of the body, for the rerender rather than the gate: the form the handler draws
// after a rejection echoes the id back, and it has to echo nothing here. The id is what the
// next submission is checked against, so echoing one a URL supplied would let a link decide
// the continuation the user's next post carries (#202, decision 3).
func postResetWithContinuationInQuery(password, passwordConfirmation, continuationID string) *http.Request {
	form := url.Values{}
	form.Set("password", password)
	form.Set("passwordConfirmation", passwordConfirmation)

	query := url.Values{continuationIDField: {continuationID}}
	req := newResetPost(emaillinks.ResetPasswordPath+"?"+query.Encode(),
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// requestCarrying builds a request holding the cookies a previous response set, which
// is what a browser does on the next hop.
func requestCarrying(t *testing.T, rr *httptest.ResponseRecorder) *http.Request {
	t.Helper()
	req := httptest.NewRequest("GET", "/reset-password", nil)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

// userWithCode builds a user holding an outstanding reset code, along with the code and the
// hash the link would carry.
func userWithCode(t *testing.T, id int64, code string, issuedAt time.Time) (*record.User, string) {
	t.Helper()

	encrypted, err := testDataCipher.Encrypt(code)
	require.NoError(t, err)
	codeHash := hashutil.HashString(code)

	return &record.User{
		ID:      id,
		Enabled: true,
		Email:   "test@example.com",
		// A password, so the code is a reset's, with forgotPasswordCodeLifetime; an account with none
		// holds a setup link, which TestIsForgotPasswordCodeExpired_ASetupLinkLastsADay covers.
		PasswordHash:                "$2a$10$an.existing.password.hash",
		ForgotPasswordCodeEncrypted: encrypted,
		ForgotPasswordCodeHash:      codeHash,
		ForgotPasswordCodeIssuedAt:  sql.NullTime{Time: issuedAt, Valid: true},
	}, codeHash
}

// =============================================================================
// The first hop: the emailed link, carrying the code and nothing else.
// =============================================================================

func TestHandleResetPasswordGet_LinkFollowed(t *testing.T) {
	const code = "the-emitted-code"

	t.Run("a valid code marks the session and redirects to a clean URL", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user, codeHash := userWithCode(t, 1, code, time.Now().UTC().Add(-time.Minute))
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

		// 303 rather than 302: the browser must follow with a GET, and the code is gone
		// from the request target from here on.
		require.Equal(t, http.StatusSeeOther, rr.Code)
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, emaillinks.ResetPasswordPath, location.Path)
		assert.Empty(t, location.RawQuery, "the redirect target must carry no query at all")

		// The marker names the code hash, which is what the clean steps re-resolve.
		marker, rejection, err := emaillinks.GetLinkMarker(store, requestCarrying(t, rr), emaillinks.LinkMarkerFlowResetPassword)
		require.NoError(t, err)
		require.Empty(t, rejection)
		require.NotNil(t, marker)
		assert.Equal(t, codeHash, marker.CodeHash)
		assert.Equal(t, int64(1), marker.ID)

		database.AssertExpectations(t)
	})

	// Every rejection below leaves no marker behind and does not redirect, so nothing
	// downstream can be reached with a code that did not validate.
	rejections := []struct {
		name       string
		arrange    func(t *testing.T, database *datamocks.Database)
		wantReason string
		wantUserID int64
	}{
		{
			name: "a code matching no outstanding reset",
			arrange: func(t *testing.T, database *datamocks.Database) {
				codeHash := hashutil.HashString(code)
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(nil, nil).Once()
			},
			wantReason: auditReasonUnknownCode,
		},
		{
			// A SHA-256 collision is not reachable in practice; what this pins is that the
			// index only nominates a candidate and the constant-time compare decides. Without
			// it the lookup alone would be the authority.
			name: "a row found by hash whose stored code does not match",
			arrange: func(t *testing.T, database *datamocks.Database) {
				other, _ := userWithCode(t, 1, "a-completely-different-code", time.Now().UTC())
				codeHash := hashutil.HashString(code)
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(other, nil).Once()
			},
			wantReason: auditReasonUnknownCode,
		},
		{
			name: "a row carrying a hash but no encrypted code",
			arrange: func(t *testing.T, database *datamocks.Database) {
				codeHash := hashutil.HashString(code)
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, ForgotPasswordCodeHash: codeHash}, nil).Once()
			},
			wantReason: auditReasonUnknownCode,
		},
		{
			// The lookup succeeded here, so the entry names the user: that is what lets an
			// administrator see whose link is being replayed late.
			name: "an expired code",
			arrange: func(t *testing.T, database *datamocks.Database) {
				user, codeHash := userWithCode(t, 42, code, time.Now().UTC().Add(-6*time.Minute))
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(user, nil).Once()
			},
			wantReason: auditReasonCodeExpired,
			wantUserID: 42,
		},
	}

	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			store := newMarkerTestStore()

			tc.arrange(t, database)
			expectAuditFailedCode(auditLogger, tc.wantReason, tc.wantUserID)
			expectRenderedCodeInvalid(pageRenderer, 0)

			handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

			assert.NotEqual(t, http.StatusSeeOther, rr.Code, "a refused code must not redirect")

			_, rejection, err := emaillinks.GetLinkMarker(store, requestCarrying(t, rr), emaillinks.LinkMarkerFlowResetPassword)
			require.NoError(t, err)
			assert.Equal(t, emaillinks.LinkMarkerMissing, rejection, "a refused code must leave no marker")

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	}
}

// The wrong-account credential write, closed at its source. One session holds one marker and
// the form names nothing about the marker that rendered it, so a second link followed while
// one is live is refused rather than allowed to retarget a form already on screen. Without
// this the password typed for the first account is written into the second (#112 decision 13).
func TestHandleResetPasswordGet_SecondLinkWhileOneIsInFlight(t *testing.T) {
	const secondCode = "the-second-links-code"

	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	// The second link is entirely valid on its own: it is refused for the marker it would
	// have replaced, not for anything wrong with it.
	secondUser, secondHash := userWithCode(t, 99, secondCode, time.Now().UTC().Add(-time.Minute))
	database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), secondHash).Return(secondUser, nil).Once()

	// The entry names the link that was refused, which did resolve. The account holding the
	// live marker is not in the payload.
	expectAuditFailedCode(auditLogger, string(emaillinks.LinkMarkerContinuationInFlight), 99)
	expectRenderedCodeInvalid(pageRenderer, 0)

	req := withMarker(t, store, resetLinkFollowedRequest(secondCode), emaillinks.LinkMarkerFlowResetPassword, 42, "the-first-hash")

	handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.NotEqual(t, http.StatusSeeOther, rr.Code, "a refused second link must not redirect")

	// The first continuation survives untouched, so the form on screen still writes into the
	// account whose link produced it.
	marker, rejection, err := emaillinks.GetLinkMarker(store, nextBrowserRequest(t, req, rr, resetCleanGetRequest), emaillinks.LinkMarkerFlowResetPassword)
	require.NoError(t, err)
	require.Empty(t, rejection)
	require.NotNil(t, marker)
	assert.Equal(t, "the-first-hash", marker.CodeHash)
	assert.Equal(t, int64(42), marker.ID)

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

// The same refusal against a live marker of the OTHER flow. Scoping the rule to one flow
// left a bridge: a wrong-flow marker is refused by every consuming step, so one
// replacement is harmless, but replacing an activation marker over a live reset one and
// then a reset marker over that puts the slot back into the reset flow naming an account
// the rendered form knows nothing about (#112 decision 14).
func TestHandleResetPasswordGet_SecondLinkWhileAnActivationIsInFlight(t *testing.T) {
	const secondCode = "the-second-links-code"

	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	secondUser, secondHash := userWithCode(t, 99, secondCode, time.Now().UTC().Add(-time.Minute))
	database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), secondHash).Return(secondUser, nil).Once()

	expectAuditFailedCode(auditLogger, string(emaillinks.LinkMarkerContinuationInFlight), 99)
	expectRenderedCodeInvalid(pageRenderer, 0)

	req := withMarker(t, store, resetLinkFollowedRequest(secondCode), emaillinks.LinkMarkerFlowAccountActivate, 7, "the-activation-hash")

	handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.NotEqual(t, http.StatusSeeOther, rr.Code, "a refused second link must not redirect")

	marker, rejection, err := emaillinks.GetLinkMarker(store, nextBrowserRequest(t, req, rr, resetCleanGetRequest), emaillinks.LinkMarkerFlowAccountActivate)
	require.NoError(t, err)
	require.Empty(t, rejection)
	require.NotNil(t, marker)
	assert.Equal(t, "the-activation-hash", marker.CodeHash,
		"the activation continuation must still own the session")

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

// The code's own lifetime is enforced on the first hop and nowhere else, so the boundary
// belongs here. The two steps after the redirect are bounded by the marker's fresh window
// instead (#112 decision 7).
func TestHandleResetPasswordGet_LifetimeBoundary(t *testing.T) {
	const code = "the-emitted-code"

	t.Run("just inside the lifetime is accepted", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user, codeHash := userWithCode(t, 1, code,
			time.Now().UTC().Add(-forgotPasswordCodeLifetime+30*time.Second))
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

		assert.Equal(t, http.StatusSeeOther, rr.Code)
	})

	t.Run("just outside the lifetime is refused", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user, codeHash := userWithCode(t, 1, code,
			time.Now().UTC().Add(-forgotPasswordCodeLifetime-30*time.Second))
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		expectAuditFailedCode(auditLogger, auditReasonCodeExpired, 1)
		expectRenderedCodeInvalid(pageRenderer, 0)

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

		assert.NotEqual(t, http.StatusSeeOther, rr.Code)
		pageRenderer.AssertExpectations(t)
	})
}

// =============================================================================
// The clean GET: where the 303 lands. No credential in the URL, only the marker,
// and the marker is not trusted on its own.
// =============================================================================

func TestHandleResetPasswordGet_Clean(t *testing.T) {
	const codeHash = "the-code-hash"

	t.Run("a live marker whose hash still resolves renders the form", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
			Return(&record.User{ID: 1, Enabled: true}, nil).Once()
		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		req := withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)

		// The id the marker actually holds, so the assertion below cannot pass against a
		// handler binding some other value.
		marker, rejection, err := emaillinks.GetLinkMarker(store, req, emaillinks.LinkMarkerFlowResetPassword)
		require.NoError(t, err)
		require.Empty(t, rejection)
		require.NotEmpty(t, marker.ContinuationID)

		pageRenderer.On("RenderTemplate",
			mock.Anything, mock.Anything,
			"/layouts/auth_layout.html", "/reset_password.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				invalid, ok := data["codeInvalidOrExpired"].(bool)
				if ok && invalid {
					return false
				}
				// The form must carry the continuation back, or every submission of it is
				// refused by the check the POST applies.
				return data["continuationId"] == marker.ContinuationID
			}),
		).Return(nil).Once()

		handler.ServeHTTP(httptest.NewRecorder(), req)

		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// Each of these is audited under the reason emaillinks.GetLinkMarker itself reported, so the audit
	// vocabulary and the control flow cannot drift apart.
	t.Run("no marker at all", func(t *testing.T) {
		assertCleanGetRefused(t, string(emaillinks.LinkMarkerMissing), func(t *testing.T, store *sessionstore.ConditionalStore,
			database *datamocks.Database) *http.Request {
			return resetCleanGetRequest()
		})
	})

	t.Run("a marker left by the activation flow", func(t *testing.T) {
		assertCleanGetRefused(t, string(emaillinks.LinkMarkerWrongFlow), func(t *testing.T, store *sessionstore.ConditionalStore,
			database *datamocks.Database) *http.Request {
			return withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowAccountActivate, 7, codeHash)
		})
	})

	t.Run("a marker past its window", func(t *testing.T) {
		assertCleanGetRefused(t, string(emaillinks.LinkMarkerExpired), func(t *testing.T, store *sessionstore.ConditionalStore,
			database *datamocks.Database) *http.Request {
			return withRawMarker(t, store, resetCleanGetRequest(),
				expiredMarkerJSON(t, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash))
		})
	})

	// The replay case, at the unit tier: a marker that is still live but whose code hash is
	// no longer outstanding. That is what a captured cookie looks like after the reset
	// completed, after a newer code was issued, or after any other password change.
	t.Run("a live marker whose hash no longer resolves", func(t *testing.T) {
		assertCleanGetRefused(t, auditReasonCodeNoLongerOutstanding, func(t *testing.T, store *sessionstore.ConditionalStore,
			database *datamocks.Database) *http.Request {
			database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
				Return(nil, nil).Once()
			return withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
		})
	})
}

func assertCleanGetRefused(t *testing.T, wantReason string,
	arrange func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request) {
	t.Helper()

	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	req := arrange(t, store, database)
	expectAuditFailedCode(auditLogger, wantReason, 0)
	expectRenderedCodeInvalid(pageRenderer, 0)

	handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

// =============================================================================
// Tests for HandleResetPasswordPost
//
// This is the handler that actually changes the password. The cases below cover
// the rejection paths first, because each one is what stands between a stale,
// replayed or forged marker and an account takeover.
// =============================================================================

// expectRenderedFormError matches a re-render of the form carrying a non-empty
// error message, without coupling the test to the localized text.
//
// It also requires the continuation id to come back, which is not incidental: a mistyped
// confirmation re-renders the form, and a re-render that dropped the hidden field would
// make the user's next submission refused with no way to recover but the emailed link.
func expectRenderedFormError(pageRenderer *handlersmocks.PageRenderer, wantContinuationID string) {
	pageRenderer.On("RenderTemplate",
		mock.Anything,
		mock.Anything,
		"/layouts/auth_layout.html",
		"/reset_password.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			msg, ok := data["error"].(string)
			return ok && msg != "" && data["continuationId"] == wantContinuationID
		}),
	).Return(nil).Once()
}

func TestHandleResetPasswordPost_PasswordFieldRejections(t *testing.T) {
	// Each submission carries a live marker for an enabled account, since the marker is
	// resolved before the password is read (#404 decision 2), and nothing past the lookup
	// reaches the database, which NewDatabase(t) enforces. The continuation id the form
	// carried is not the marker's: the field checks answer before it is compared.
	const continuationID = "the-continuation-the-form-carried"
	const codeHash = "the-code-hash"

	testCases := []struct {
		name                 string
		password             string
		passwordConfirmation string
		// build assembles the submission. nil is postResetRequest, the ordinary body-only
		// post; each variant moves one field into the request target, which has to be
		// answered exactly as though that field had been left out (#202).
		build func(password, passwordConfirmation, continuationID string) *http.Request
		// wantEchoedContinuationID is the hidden value the rerendered form has to carry
		// back, which is whatever the body submitted. Empty only where the body submitted
		// none.
		wantEchoedContinuationID string
		arrange                  func(passwordValidator *accounthandlersmocks.PasswordValidator)
	}{
		{
			name:     "empty password",
			password: "", passwordConfirmation: "",
			wantEchoedContinuationID: continuationID,
			arrange:                  func(passwordValidator *accounthandlersmocks.PasswordValidator) {},
		},
		{
			name:     "confirmation mismatch",
			password: "Str0ngP4ss!", passwordConfirmation: "Different1!",
			wantEchoedContinuationID: continuationID,
			arrange:                  func(passwordValidator *accounthandlersmocks.PasswordValidator) {},
		},
		{
			name:     "the validator refuses the password",
			password: "weak", passwordConfirmation: "weak",
			wantEchoedContinuationID: continuationID,
			arrange: func(passwordValidator *accounthandlersmocks.PasswordValidator) {
				passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, "weak", mock.Anything).
					Return(errors.New("too weak")).Once()
			},
		},
		{
			// A password strong enough to pass the validator, submitted in the query
			// alone. It must be refused as absent, and the validator is given no
			// expectation, so reaching it fails the test on an unexpected call: nothing
			// downstream of the read ran, and no password was set (#202).
			name:     "the credentials are in the query alone",
			password: "Str0ngP4ss!", passwordConfirmation: "Str0ngP4ss!",
			build:                    postResetWithCredentialsInQuery,
			wantEchoedContinuationID: continuationID,
			arrange:                  func(passwordValidator *accounthandlersmocks.PasswordValidator) {},
		},
		{
			// The confirmation alone in the query, matching the password in the body,
			// which is the only input that reaches the confirmation read at all: the
			// case above returns at the password check, so it says nothing about how
			// this second field is read. Body-only the confirmation is empty and the
			// mismatch answer follows. Merged, the two would agree and the validator
			// would run, which no expectation permits (#202).
			name:     "the confirmation is in the query alone",
			password: "Str0ngP4ss!", passwordConfirmation: "Str0ngP4ss!",
			build:                    postResetWithConfirmationInQuery,
			wantEchoedContinuationID: continuationID,
			arrange:                  func(passwordValidator *accounthandlersmocks.PasswordValidator) {},
		},
		{
			// The continuation id alone in the query, none in the body, pinning the
			// rerender rather than the gate the marker cases cover. The form has to come
			// back carrying nothing, because the id it carries is what the next
			// submission is checked against (#202, decision 3).
			name:     "the continuation id is in the query alone",
			password: "", passwordConfirmation: "",
			build:                    postResetWithContinuationInQuery,
			wantEchoedContinuationID: "",
			arrange:                  func(passwordValidator *accounthandlersmocks.PasswordValidator) {},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			store := newMarkerTestStore()

			tc.arrange(passwordValidator)
			database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
				Return(&record.User{ID: 1, Enabled: true}, nil).Once()
			expectRenderedFormError(pageRenderer, tc.wantEchoedContinuationID)

			build := tc.build
			if build == nil {
				build = postResetRequest
			}

			handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
			handler.ServeHTTP(httptest.NewRecorder(),
				withMarker(t, store, build(tc.password, tc.passwordConfirmation, continuationID),
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash))

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// Every rejection below must leave the password untouched. NewDatabase(t) fails
// the test on an unexpected call, so the absence of a write expectation is the
// assertion that nothing was written.
func TestHandleResetPasswordPost_MarkerRejectionsDoNotChangeThePassword(t *testing.T) {
	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	testCases := []struct {
		name string
		// wantReason is the cause recorded in the audit entry. The response is the
		// same either way, so this is the only place the difference shows.
		wantReason string
		// wantUserID is 0 where nothing about the request established an account, and the
		// resolved id where the marker did resolve one before the rejection.
		wantUserID int64
		// validated is a rejection that comes after the password checks: the continuation id
		// is compared once the submission is known to be a password worth setting, while the
		// marker itself is resolved before the password is read.
		validated bool
		arrange   func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request
	}{
		{
			name:       "no marker at all",
			wantReason: string(emaillinks.LinkMarkerMissing),
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				return postResetRequest(newPassword, newPassword, "")
			},
		},
		{
			name:       "a marker left by the activation flow",
			wantReason: string(emaillinks.LinkMarkerWrongFlow),
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				return postWithMarker(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowAccountActivate, 7, codeHash)
			},
		},
		{
			name:       "a marker past its window",
			wantReason: string(emaillinks.LinkMarkerExpired),
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				return withRawMarker(t, store, postResetRequest(newPassword, newPassword, ""),
					expiredMarkerJSON(t, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash))
			},
		},
		{
			name:       "a live marker whose hash no longer resolves",
			wantReason: auditReasonCodeNoLongerOutstanding,
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(nil, nil).Once()
				return postWithMarker(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
			},
		},
		// The retarget the continuation id exists for, and the reason no rule about
		// WRITING the marker can close it: the session legitimately holds a live marker
		// naming a different account, because the one that rendered this form expired,
		// completed, or lost a race, and the form is still on screen posting to the
		// identical clean URL (#112).
		{
			name:       "the form names a continuation the session has moved on from",
			wantReason: auditReasonContinuationMismatch,
			wantUserID: 1,
			validated:  true,
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				return withMarker(t, store,
					postResetRequest(newPassword, newPassword, "a-continuation-that-is-gone"),
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
			},
		},
		{
			name:       "the form names no continuation at all",
			wantReason: auditReasonContinuationMismatch,
			wantUserID: 1,
			validated:  true,
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				return withMarker(t, store, postResetRequest(newPassword, newPassword, ""),
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
			},
		},
		// The live id, correct in every respect but its source: in the request target
		// rather than the body, with the body carrying none. r.FormValue would merge the
		// query behind the body and pass the gate on it, so a link's continuation could be
		// driven from a URL again (#202, decision 3).
		{
			name:       "the form names the live continuation in the query alone",
			wantReason: auditReasonContinuationMismatch,
			wantUserID: 1,
			validated:  true,
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				return postWithMarkerContinuationInQuery(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
			},
		},
		// A marker carrying no id is what a cookie written by an older binary looks like.
		// Two empty strings compare equal, so this is the case that would fail OPEN if the
		// check were a bare comparison.
		{
			name:       "the marker itself carries no continuation id",
			wantReason: auditReasonContinuationMismatch,
			wantUserID: 1,
			validated:  true,
			arrange: func(t *testing.T, store *sessionstore.ConditionalStore, database *datamocks.Database) *http.Request {
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				return withRawMarker(t, store, postResetRequest(newPassword, newPassword, ""),
					marshalMarker(t, &emaillinks.LinkMarker{
						Flow:     emaillinks.LinkMarkerFlowResetPassword,
						ID:       1,
						CodeHash: codeHash,
						// A minute rather than emaillinks's own lifetime, which stays
						// unexported: all this case needs is a marker that is still
						// live, and the window it was written with is not its subject.
						ExpiresAt: time.Now().UTC().Add(time.Minute),
					}))
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			store := newMarkerTestStore()

			if tc.validated {
				passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
			}
			req := tc.arrange(t, store, database)
			expectAuditFailedCode(auditLogger, tc.wantReason, tc.wantUserID)
			expectRenderedCodeInvalid(pageRenderer, http.StatusBadRequest)

			handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
			handler.ServeHTTP(httptest.NewRecorder(), req)

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		})
	}
}

func TestHandleResetPasswordPost_HappyPath(t *testing.T) {
	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	for _, tc := range []struct {
		name              string
		accountHubEnabled bool
		wantAccountHubURL string
	}{
		{"account hub disabled", false, ""},
		{"account hub enabled", true, testBaseURL + "/account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			store := newMarkerTestStore()

			// Verified, as every address a forgot-password link goes to is, so the reset writes no
			// verified_email entry: the strict audit mock refuses one.
			user := &record.User{ID: 1, Enabled: true, Email: "test@example.com", Username: "janedoe", EmailVerified: true, PasswordHash: "the-previous-hash"}

			// The words the password is held to are the user the link names and the request's app name
			// (#550 decision 6).
			passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword,
				accountvalidation.AccountWords{Email: "test@example.com", Username: "janedoe", AppName: "Goiabada"}).Return(nil).Once()
			database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()

			var savedHash string
			// The claim's predicate is the marker's own hash, which is what refuses a replay: a
			// second call with the same hash matches no row once the first cleared it.
			stubResetRowRead(database, 1, true)
			database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
				Run(func(args mock.Arguments) {
					savedHash = args.Get(4).(string)
				}).Return(true, nil).Once()
			stubRevocationSweepTx(database, 1, 4)

			auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()

			pageRenderer.On("RenderTemplate",
				mock.Anything,
				mock.Anything,
				"/layouts/auth_layout.html",
				"/reset_password.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					done, ok := data["passwordReset"].(bool)
					return ok && done && data["accountHubUrl"] == tc.wantAccountHubURL
				}),
			).Return(nil).Once()

			handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
			rr := httptest.NewRecorder()
			req := postWithMarker(t, store, newPassword, newPassword,
				emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
			settings := *resetPasswordSettings
			settings.AccountHubEnabled = tc.accountHubEnabled
			req = req.WithContext(reqctx.WithSettings(req.Context(), &settings))
			handler.ServeHTTP(rr, req)

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)

			assert.NotEmpty(t, savedHash)
			assert.NotEqual(t, "the-previous-hash", savedHash, "the password hash must be replaced")
			assert.True(t, passwordhash.Verify(savedHash, newPassword),
				"the stored hash must verify against the new password")

			// The browser's own copy of the marker is dropped. Hygiene rather than the boundary:
			// what refuses a captured copy is the claim above, which the integration tier observes
			// with a real cookie jar. Read through nextBrowserRequest so this cannot pass against a
			// handler that simply never touched the session.
			_, rejection, err := emaillinks.GetLinkMarker(store, nextBrowserRequest(t, req, rr, resetCleanGetRequest), emaillinks.LinkMarkerFlowResetPassword)
			require.NoError(t, err)
			assert.Equal(t, emaillinks.LinkMarkerMissing, rejection)

			// The narrow conditional write is the only one: a full-row update would undo a
			// concurrent admin disable (#106 decision 14).
			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The link an administrator emails a new user goes to an address nobody has verified yet.
// Setting a password through it proves the user reads that mailbox, so the claim marks the
// address verified, and the reset records it as verified_email beside revoked_user_auth_state.
// Until the review of the email flows before 1.7.0 such a user stayed unverified, and so could
// never recover a password on their own.
func TestHandleResetPasswordPost_TheAdministratorsLinkVerifiesTheAddress(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	// The row the handler loaded before the transaction says verified, stale: an administrator
	// unverified the address since, which the transaction's own read, under the user's row, sees.
	user := &record.User{ID: 1, Enabled: true, Email: "new@example.com", EmailVerified: true}

	passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
	database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
	stubResetRowRead(database, 1, false)
	database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
		Return(true, nil).Once()
	stubRevocationSweepTx(database, 1, 4)

	var events []string
	auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).
		Run(func(mock.Arguments) { events = append(events, audit.EventRevokedUserAuthState) }).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, map[string]interface{}{"user_id": int64(1)}).
		Run(func(mock.Arguments) { events = append(events, audit.EventVerifiedEmail) }).Return().Once()

	pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/reset_password.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			done, ok := data["passwordReset"].(bool)
			return ok && done
		})).Return(nil).Once()

	handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
	rr := httptest.NewRecorder()
	req := postWithMarker(t, store, newPassword, newPassword, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
	handler.ServeHTTP(rr, req)

	assert.Equal(t, []string{audit.EventRevokedUserAuthState, audit.EventVerifiedEmail}, events,
		"both are recorded after the commit, the verification once the reset is")
}

// The reverse of the case above: the row the handler loaded says unverified, but an administrator
// verified the address before the transaction read it, so the reset verifies nothing and writes no
// verified_email, where a decision from the stale read wrote a second one.
func TestHandleResetPasswordPost_AnAddressVerifiedMeanwhileIsNotAuditedTwice(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	user := &record.User{ID: 1, Enabled: true, Email: "new@example.com", EmailVerified: false}
	passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
	database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
	stubResetRowRead(database, 1, true)
	database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
		Return(true, nil).Once()
	stubRevocationSweepTx(database, 1, 4)
	auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
	pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/reset_password.html",
		mock.Anything).Return(nil).Once()

	handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
	rr := httptest.NewRecorder()
	req := postWithMarker(t, store, newPassword, newPassword, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
	handler.ServeHTTP(rr, req)

	auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything)
}

// A disabled account is refused at every step of recovery, with the response that step gives
// every other refused link and the audit entry naming account_disabled (#404 decision 2). The
// code is not consulted for whether the address is verified: the administrator's setup link is
// issued to an address nobody has verified yet, and it must keep working.
func TestResetPassword_ADisabledAccountIsRefusedAtEveryStep(t *testing.T) {
	const code = "the-emitted-code"
	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	t.Run("following the emailed link leaves no marker and does not redirect", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user, hash := userWithCode(t, 42, code, time.Now().UTC().Add(-time.Minute))
		user.Enabled = false
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), hash).Return(user, nil).Once()
		expectAuditFailedCode(auditLogger, auditReasonAccountDisabled, 42)
		expectRenderedCodeInvalid(pageRenderer, 0)

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

		assert.NotEqual(t, http.StatusSeeOther, rr.Code, "a disabled account's link must not redirect")
		_, rejection, err := emaillinks.GetLinkMarker(store, requestCarrying(t, rr), emaillinks.LinkMarkerFlowResetPassword)
		require.NoError(t, err)
		assert.Equal(t, emaillinks.LinkMarkerMissing, rejection, "a disabled account's link must leave no marker")

		pageRenderer.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("an unverified address on an enabled account still follows the link", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user, hash := userWithCode(t, 42, code, time.Now().UTC().Add(-time.Minute))
		user.EmailVerified = false
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), hash).Return(user, nil).Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

		assert.Equal(t, http.StatusSeeOther, rr.Code)
	})

	t.Run("rendering the form", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
			Return(&record.User{ID: 42, Enabled: false}, nil).Once()
		expectAuditFailedCode(auditLogger, auditReasonAccountDisabled, 42)
		expectRenderedCodeInvalid(pageRenderer, 0)

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		handler.ServeHTTP(httptest.NewRecorder(),
			withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowResetPassword, 42, codeHash))

		pageRenderer.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// Whatever the form holds: a submission the password checks would refuse is refused as the
	// link it came from, not answered with another form to fill in for an account that cannot
	// be recovered. The validator is given no expectation, so reaching it fails the test.
	for _, submission := range []struct {
		name                 string
		password             string
		passwordConfirmation string
	}{
		{name: "a valid password", password: newPassword, passwordConfirmation: newPassword},
		{name: "a blank password", password: "", passwordConfirmation: ""},
		{name: "a confirmation that does not match", password: newPassword, passwordConfirmation: "Different1!"},
		{name: "a password the policy refuses", password: "weak", passwordConfirmation: "weak"},
	} {
		t.Run("submitting the form with "+submission.name+" sets no password and revokes nothing", func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			store := newMarkerTestStore()

			database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
				Return(&record.User{ID: 42, Enabled: false}, nil).Once()
			expectAuditFailedCode(auditLogger, auditReasonAccountDisabled, 42)
			expectRenderedCodeInvalid(pageRenderer, http.StatusBadRequest)

			handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
			handler.ServeHTTP(httptest.NewRecorder(),
				postWithMarker(t, store, submission.password, submission.passwordConfirmation,
					emaillinks.LinkMarkerFlowResetPassword, 42, codeHash))

			pageRenderer.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			database.AssertExpectations(t)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "TryConsumeForgotPasswordCode", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The claim matching no row is the replay and double-submit case, and it is NOT a server
// fault: the whole transaction rolls back, including the revocation sweep, and the caller
// gets the same indistinguishable rejection every other bad link gets.
func TestHandleResetPasswordPost_ClaimLost(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
	database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
		Return(&record.User{ID: 1, Enabled: true}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, revokeTx)
	stubResetRowRead(database, 1, true)
	database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
		Return(false, nil).Once()

	// The lookup succeeded, so the entry names the user.
	expectAuditFailedCode(auditLogger, auditReasonClaimLost, 1)
	expectRenderedCodeInvalid(pageRenderer, http.StatusBadRequest)

	handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
	handler.ServeHTTP(httptest.NewRecorder(),
		postWithMarker(t, store, newPassword, newPassword,
			emaillinks.LinkMarkerFlowResetPassword, 1, codeHash))

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)

	// Nothing committed, and no sweep started: a reset that wrote no password must not
	// terminate the user's sessions either. The body leaves the helper on the lost-claim
	// sentinel, which is how it asks for a rollback rather than a commit.
	require.ErrorIs(t, stub.BodyErr, errResetPasswordClaimLost)
	database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
	// And it is not a 500: a lost claim is an ordinary outcome, not a fault.
	pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleResetPasswordPost_ClaimFails: the credential write itself errors inside the
// transaction. The sweep must never start, the transaction must roll back rather than commit,
// and no audit event may be emitted (#106 finding 26).
func TestHandleResetPasswordPost_ClaimFails(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	const codeHash = "the-code-hash"

	passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, "Str0ngP4ss!", mock.Anything).Return(nil).Once()
	database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
		Return(&record.User{ID: 1, Enabled: true}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, revokeTx)
	stubResetRowRead(database, 1, true)
	database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
		Return(false, errors.New("update failed")).Once()
	pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

	handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
	handler.ServeHTTP(httptest.NewRecorder(),
		postWithMarker(t, store, "Str0ngP4ss!", "Str0ngP4ss!",
			emaillinks.LinkMarkerFlowResetPassword, 1, codeHash))

	pageRenderer.AssertExpectations(t)
	database.AssertExpectations(t)

	// Rolled back, not committed. The strict mock already fails on an unstubbed call, so these
	// restate the two that matter most explicitly, because a passing test here with a silently
	// committed transaction would be the worst outcome: a changed password with the old
	// sessions intact.
	require.EqualError(t, stub.BodyErr, "update failed", "the body hands its error to the helper, which rolls back")
	database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleResetPasswordPost_TransactionFailureHandling: the credential write succeeds and
// something after it fails, which is the case finding 26 singles out because it is the one where a
// partially applied change is possible. Two variants failing at each of the sweep's two phases,
// and a third where the commit itself fails.
//
// Named for transaction FAILURE HANDLING rather than for rolling back, deliberately: only the first
// two variants roll back, and a name promising rollback for all three would contradict finding 36
// from inside the file it applies to.
//
// WHAT THE FIRST TWO PROVE: nothing is left half applied, because the deferred rollback discards
// the transaction, and no audit event claims a revocation that did not survive.
//
// WHAT THE THIRD PROVES, AND WHAT IT CANNOT. The commit-failure row asserts the HANDLER's
// behaviour: a 500 to the caller and no audit event. It does NOT establish that the transaction
// did not durably commit, and no mock could. `database/sql` gives no such guarantee: a Commit
// returning an error may mean the server committed and the client never found out, and the
// rollback this test stubs as succeeding cannot undo that. The mock models
// "Commit fails, Rollback succeeds" because that is the shape the code takes, not because the
// pair implies the write was undone. See the contract note on revocation.RevokeUserAuthStateTx.
func TestHandleResetPasswordPost_TransactionFailureHandling(t *testing.T) {
	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	for _, tc := range []struct {
		label string
		// arrange registers the sweep calls up to and including the failure.
		arrange func(database *datamocks.Database)
		// commitFails makes the helper report a failed commit after a nil body.
		commitFails bool
	}{
		{
			// Discovery phase: nothing has been swept yet, but the generation HAS been
			// advanced, so a commit here would lock the user out of every session while
			// leaving refresh tokens unrevoked. The session query runs first and finds
			// nothing, which is what keeps "nothing has been swept yet" true now that the
			// session block precedes the token sweep (#139).
			label: "sweep fails during discovery",
			arrange: func(database *datamocks.Database) {
				database.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, int64(1)).
					Return(int64(4), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, int64(1)).
					Return(int64(0), nil).Once()
				database.On("GetUserSessionsByUserID", mock.Anything, revokeTx, int64(1)).
					Return([]record.UserSession{}, nil).Once()
				database.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, int64(1)).
					Return(nil, errors.New("discovery failed")).Once()
			},
		},
		{
			// Revocation phase: one token is already written revoked. A commit here would
			// revoke a subset, which is the half-applied state decision 5 exists to prevent.
			label: "sweep fails midway through revocation",
			arrange: func(database *datamocks.Database) {
				first := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1"}
				second := &record.RefreshToken{ID: 2, RefreshTokenJTI: "rt-2"}
				database.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, int64(1)).
					Return(int64(4), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, int64(1)).
					Return(int64(0), nil).Once()
				database.On("GetUserSessionsByUserID", mock.Anything, revokeTx, int64(1)).
					Return([]record.UserSession{}, nil).Once()
				database.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, int64(1)).
					Return([]*record.RefreshToken{first, second}, nil).Once()
				database.On("UpdateRefreshToken", mock.Anything, revokeTx, first).Return(nil).Once()
				database.On("UpdateRefreshToken", mock.Anything, revokeTx, second).
					Return(errors.New("revoke failed")).Once()
			},
		},
		{
			// The commit itself fails. Everything succeeded up to that point, so this is the
			// variant most likely to emit a false audit record. The durable outcome here is
			// indeterminate by nature; what is asserted is the handler's response and the
			// absence of an audit event, not that the write was undone.
			label: "commit fails after a complete sweep",
			arrange: func(database *datamocks.Database) {
				database.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, int64(1)).
					Return(int64(4), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, int64(1)).
					Return(int64(2), nil).Once()
				database.On("GetUserSessionsByUserID", mock.Anything, revokeTx, int64(1)).
					Return([]record.UserSession{}, nil).Once()
				database.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, int64(1)).
					Return([]*record.RefreshToken{}, nil).Once()
				database.On("PromoteRefreshTokenGenerations", mock.Anything, revokeTx, []int64{}, int64(4)).
					Return(nil).Once()
			},
			commitFails: true,
		},
	} {
		t.Run(tc.label, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			store := newMarkerTestStore()

			passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
			database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
				Return(&record.User{ID: 1, Enabled: true}, nil).Once()
			if tc.commitFails {
				datamocks.ExpectRunInTransactionThenFail(database, revokeTx, errors.New("commit failed"))
			} else {
				datamocks.ExpectRunInTransaction(database, revokeTx)
			}
			stubResetRowRead(database, 1, true)
			database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
				Return(true, nil).Once()
			tc.arrange(database)
			pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
				Return().Once()

			handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
			handler.ServeHTTP(httptest.NewRecorder(),
				postWithMarker(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash))

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)

			// No audit event at all, on any of the three. This is the assertion that matters:
			// AuditLogger.Log takes no transaction, so an event emitted here would be a
			// permanent record of a revocation the caller was told had failed (decision 5).
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			// And the success template is never rendered, so the caller is not told the
			// operation succeeded. This says nothing about the durable outcome: on the
			// commit-failure variant the write may in fact have applied (finding 36).
			pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
				mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// isForgotPasswordCodeExpired is the rule the first hop consults, so it is
// worth pinning directly as well as through the handler.
func TestIsForgotPasswordCodeExpired(t *testing.T) {
	testCases := []struct {
		name      string
		issuedAt  sql.NullTime
		wantExpir bool
	}{
		{"just issued", sql.NullTime{Time: time.Now().UTC(), Valid: true}, false},
		{"one minute old", sql.NullTime{Time: time.Now().UTC().Add(-time.Minute), Valid: true}, false},
		{"just inside the lifetime", sql.NullTime{Time: time.Now().UTC().Add(-forgotPasswordCodeLifetime + 30*time.Second), Valid: true}, false},
		{"just outside the lifetime", sql.NullTime{Time: time.Now().UTC().Add(-forgotPasswordCodeLifetime - time.Second), Valid: true}, true},
		{"an hour old", sql.NullTime{Time: time.Now().UTC().Add(-time.Hour), Valid: true}, true},
		{"never issued", sql.NullTime{Valid: false}, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user := &record.User{PasswordHash: "$2a$10$an.existing.password.hash", ForgotPasswordCodeIssuedAt: tc.issuedAt}

			assert.Equal(t, tc.wantExpir, isForgotPasswordCodeExpired(user))
		})
	}
}

// An account with no password holds the setup link an administrator's "send an email to set the
// password" sent, which lasts a day rather than five minutes; the same code on an account with a
// password is a reset's, and keeps its five (#542).
func TestIsForgotPasswordCodeExpired_ASetupLinkLastsADay(t *testing.T) {
	testCases := []struct {
		name      string
		issuedAt  sql.NullTime
		wantExpir bool
	}{
		{"an hour old", sql.NullTime{Time: time.Now().UTC().Add(-time.Hour), Valid: true}, false},
		{"just inside a day", sql.NullTime{Time: time.Now().UTC().Add(-setupLinkLifetime + 30*time.Second), Valid: true}, false},
		{"just outside a day", sql.NullTime{Time: time.Now().UTC().Add(-setupLinkLifetime - time.Second), Valid: true}, true},
		{"never issued", sql.NullTime{Valid: false}, true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantExpir, isForgotPasswordCodeExpired(&record.User{ForgotPasswordCodeIssuedAt: tc.issuedAt}))
		})
	}

	assert.Equal(t, 24*time.Hour, codeLifetime(&record.User{}))
	assert.Equal(t, 5*time.Minute, codeLifetime(&record.User{PasswordHash: "$2a$10$an.existing.password.hash"}))
}

// =============================================================================
// Response indistinguishability
//
// The reset endpoints must not reveal whether an email address has an account.
// An attacker can trigger POST /forgot-password for a target address (which
// correctly reveals nothing) and then probe /reset-password with a guessed code:
// if a known address answered differently from an unknown one, that difference is
// an account-existence oracle. Previously it was, because an unknown address and
// a user with no pending code both produced a 500 error page while a known
// address with a pending code produced the form.
//
// These tests capture the response for each condition and assert they are the
// same, so the oracle cannot reappear.
// =============================================================================

// captureResetRender records the bind map passed to RenderTemplate, along with
// which template was used.
func captureResetRender(t *testing.T, pageRenderer *handlersmocks.PageRenderer) *map[string]interface{} {
	t.Helper()
	captured := new(map[string]interface{})
	pageRenderer.On("RenderTemplate",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything,
	).Run(func(args mock.Arguments) {
		*captured = args.Get(4).(map[string]interface{})
	}).Return(nil).Once()
	return captured
}

func TestResetPassword_LinkFailuresAreIndistinguishable(t *testing.T) {
	const requestCode = "the-emitted-code"
	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	hashOfRequestCode := hashutil.HashString(requestCode)

	// Every scenario below is a condition attributable to the link, across both
	// handlers and across all three hops. All must yield byte-identical responses.
	scenarios := []struct {
		name string
		// handler groups the scenario, because the two handlers deliberately use
		// different statuses: what must match is every branch WITHIN a handler.
		handler    string
		wantStatus interface{} // nil when no _httpStatus is set
		setup      func(t *testing.T) (*map[string]interface{}, func())
	}{
		{
			name:    "GET, a code matching no outstanding reset",
			handler: "GET",
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), hashOfRequestCode).
					Return(nil, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonUnknownCode, 0)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
				req := resetLinkFollowedRequest(requestCode)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:    "GET, an expired code",
			handler: "GET",
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				user, hash := userWithCode(t, 1, requestCode, time.Now().UTC().Add(-time.Hour))
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), hash).
					Return(user, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonCodeExpired, 1)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
				req := resetLinkFollowedRequest(requestCode)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:    "GET, no marker on the clean URL",
			handler: "GET",
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				expectAuditFailedCode(auditLogger, string(emaillinks.LinkMarkerMissing), 0)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
				req := resetCleanGetRequest()
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:    "GET, a marker whose hash no longer resolves",
			handler: "GET",
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(nil, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonCodeNoLongerOutstanding, 0)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
				req := withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:       "POST, no marker",
			handler:    "POST",
			wantStatus: http.StatusBadRequest,
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				expectAuditFailedCode(auditLogger, string(emaillinks.LinkMarkerMissing), 0)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
				req := postResetRequest(newPassword, newPassword, "")
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:       "POST, a marker whose hash no longer resolves",
			handler:    "POST",
			wantStatus: http.StatusBadRequest,
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(nil, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonCodeNoLongerOutstanding, 0)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
				req := postWithMarker(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:       "POST, the form names another continuation",
			handler:    "POST",
			wantStatus: http.StatusBadRequest,
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonContinuationMismatch, 1)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
				req := withMarker(t, store,
					postResetRequest(newPassword, newPassword, "a-continuation-that-is-gone"),
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:       "POST, the claim was lost",
			handler:    "POST",
			wantStatus: http.StatusBadRequest,
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				datamocks.ExpectRunInTransaction(database, revokeTx)
				stubResetRowRead(database, 1, true)
				database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).
					Return(false, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonClaimLost, 1)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
				req := postWithMarker(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:    "GET, a valid code for a disabled account",
			handler: "GET",
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				user, hash := userWithCode(t, 1, requestCode, time.Now().UTC().Add(-time.Minute))
				user.Enabled = false
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), hash).
					Return(user, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonAccountDisabled, 1)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
				req := resetLinkFollowedRequest(requestCode)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:    "GET, a marker resolving to a disabled account",
			handler: "GET",
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: false}, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonAccountDisabled, 1)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
				req := withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
		{
			name:       "POST, a marker resolving to a disabled account",
			handler:    "POST",
			wantStatus: http.StatusBadRequest,
			setup: func(t *testing.T) (*map[string]interface{}, func()) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				store := newMarkerTestStore()
				database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).
					Return(&record.User{ID: 1, Enabled: false}, nil).Once()
				expectAuditFailedCode(auditLogger, auditReasonAccountDisabled, 1)
				bind := captureResetRender(t, pageRenderer)
				handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
				req := postWithMarker(t, store, newPassword, newPassword,
					emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
				return bind, func() { handler.ServeHTTP(httptest.NewRecorder(), req) }
			},
		},
	}

	reference := map[string]map[string]interface{}{}
	referenceName := map[string]string{}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			bind, run := sc.setup(t)
			run()

			// Compared whole. Nothing in this bind varies between two requests any more, so
			// there is nothing to strip before the scenarios are held against each other.
			got := *bind
			assert.Equal(t, true, got["codeInvalidOrExpired"])
			assert.Equal(t, sc.wantStatus, got["_httpStatus"])

			if _, seen := reference[sc.handler]; !seen {
				reference[sc.handler], referenceName[sc.handler] = got, sc.name
				return
			}
			assert.Equal(t, reference[sc.handler], got,
				"%q must be indistinguishable from %q, otherwise it reveals whether the address has an account",
				sc.name, referenceName[sc.handler])
		})
	}
}

// A genuine server fault must stay a 500 with its stack trace, so real problems
// keep alerting instead of being hidden behind the friendly page.
func TestResetPassword_GenuineFaultsStayInternalServerErrors(t *testing.T) {
	const code = "the-emitted-code"

	t.Run("GET, stored code will not decrypt", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		codeHash := hashutil.HashString(code)
		user := &record.User{
			ID: 1, Email: "test@example.com",
			ForgotPasswordCodeEncrypted: []byte("not-valid-ciphertext"),
			ForgotPasswordCodeHash:      codeHash,
			ForgotPasswordCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything,
			mock.MatchedBy(func(err error) bool {
				return strings.Contains(err.Error(), "unable to decrypt forgot password code")
			}),
		).Return().Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		handler.ServeHTTP(httptest.NewRecorder(), resetLinkFollowedRequest(code))

		pageRenderer.AssertExpectations(t)
	})

	t.Run("GET, database failure on the first hop", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Return(nil, errors.New("database is down")).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		handler.ServeHTTP(httptest.NewRecorder(), resetLinkFollowedRequest(code))

		pageRenderer.AssertExpectations(t)
	})

	t.Run("GET, database failure on the clean hop", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), "the-code-hash").
			Return(nil, errors.New("database is down")).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		handler.ServeHTTP(httptest.NewRecorder(),
			withMarker(t, store, resetCleanGetRequest(), emaillinks.LinkMarkerFlowResetPassword, 1, "the-code-hash"))

		pageRenderer.AssertExpectations(t)
	})

	// A marker this process wrote and cannot read back is a fault in this process, not a bad
	// link: the session cookie is encrypted and signed, so nobody outside it can put one there.
	t.Run("GET, a corrupt marker", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		handler.ServeHTTP(httptest.NewRecorder(),
			withRawMarker(t, store, resetCleanGetRequest(), "not json"))

		pageRenderer.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// A session store that cannot be written is a fault too: proceeding would answer 303 to a
	// URL the marker never reached, and the user would land on an unexplained dead page.
	t.Run("GET, the marker cannot be saved", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := unreadableSessionStore{t: t, err: errors.New("session store is unavailable")}

		user, codeHash := userWithCode(t, 1, code, time.Now().UTC())
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

		handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, resetLinkFollowedRequest(code))

		assert.NotEqual(t, http.StatusSeeOther, rr.Code)
		pageRenderer.AssertExpectations(t)
	})
}

// If rendering the invalid-or-expired page itself fails, that is a real fault and
// must surface as a 500 rather than a blank response.
func TestRenderResetPasswordCodeInvalid_RenderFailureFallsBackToInternalServerError(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	store := newMarkerTestStore()

	expectAuditFailedCode(auditLogger, string(emaillinks.LinkMarkerMissing), 0)
	pageRenderer.On("RenderTemplate",
		mock.Anything, mock.Anything,
		"/layouts/auth_layout.html", "/reset_password.html", mock.Anything,
	).Return(errors.New("template blew up")).Once()
	pageRenderer.On("InternalServerError", mock.Anything, mock.Anything,
		mock.MatchedBy(func(err error) bool { return err.Error() == "template blew up" }),
	).Return().Once()

	handler := HandleResetPasswordGet(pageRenderer, store, database, auditLogger, testDataCipher)
	handler.ServeHTTP(httptest.NewRecorder(), resetCleanGetRequest())

	pageRenderer.AssertExpectations(t)
}

// A refused link's page names the sign-in its URL names, on the first hop and on the form's
// submission, for its Request a new link to carry on; an id of the wrong shape, or none, names
// nothing. Neither request is read against the browser: no marker and no sign-in is held (#812).
func TestRenderResetPasswordCodeInvalid_NamesTheSignInTheURLNames(t *testing.T) {
	const ceremonyID = "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"
	const unknownCode = "a-code-matching-nothing"
	for _, tc := range []struct {
		name   string
		query  string
		wantID string
	}{
		{name: "a sign-in named", query: "ceremony=" + ceremonyID, wantID: ceremonyID},
		{name: "an id of the wrong shape", query: "ceremony=" + ceremonyID + "x", wantID: ""},
		{name: "none", query: "", wantID: ""},
	} {
		t.Run(tc.name+", the first hop", func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), hashutil.HashString(unknownCode)).
				Return(nil, nil).Once()
			expectAuditFailedCode(auditLogger, auditReasonUnknownCode, 0)
			bind := captureResetRender(t, pageRenderer)
			req := resetLinkFollowedRequest(unknownCode)
			if tc.query != "" {
				req.URL.RawQuery += "&" + tc.query
			}

			HandleResetPasswordGet(pageRenderer, newMarkerTestStore(), database, auditLogger, testDataCipher).
				ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, true, (*bind)["codeInvalidOrExpired"])
			assert.Equal(t, tc.wantID, (*bind)["ceremonyId"])
		})

		t.Run(tc.name+", the form", func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			expectAuditFailedCode(auditLogger, string(emaillinks.LinkMarkerMissing), 0)
			bind := captureResetRender(t, pageRenderer)
			req := postResetRequest("Str0ngP4ss!", "Str0ngP4ss!", "")
			req.URL.RawQuery = tc.query

			HandleResetPasswordPost(pageRenderer, newMarkerTestStore(), heldCeremonies{}, datamocks.NewDatabase(t),
				accounthandlersmocks.NewPasswordValidator(t), auditLogger, testBaseURL,
				heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{}).ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, true, (*bind)["codeInvalidOrExpired"])
			assert.Equal(t, http.StatusBadRequest, (*bind)["_httpStatus"])
			assert.Equal(t, tc.wantID, (*bind)["ceremonyId"])
		})
	}
}

// The audit payload is what an administrator watching for probing reads, and #112 replaced
// every field in it. These pin the shape directly rather than only through the handlers.
func TestAuditFailedResetPasswordCode(t *testing.T) {
	capture := func(t *testing.T, r *http.Request, userID int64, reason string) map[string]interface{} {
		t.Helper()
		auditLogger := handlersmocks.NewAuditLogger(t)
		var captured map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventFailedResetPasswordCode, mock.Anything).
			Run(func(args mock.Arguments) {
				captured = args.Get(2).(map[string]interface{})
			}).Return().Once()

		auditFailedResetPasswordCode(auditLogger, r, userID, reason)
		return captured
	}

	t.Run("the client IP is always recorded and no address ever is", func(t *testing.T) {
		req := resetCleanGetRequest()
		req.RemoteAddr = "203.0.113.7:54321"

		details := capture(t, req, 0, auditReasonUnknownCode)

		assert.Equal(t, "203.0.113.7", details["ip"])
		assert.Equal(t, auditReasonUnknownCode, details["reason"])
		assert.NotContains(t, details, "email")
		assert.NotContains(t, details, "user_id",
			"an unresolved lookup must leave the key absent rather than naming user 0")
	})

	t.Run("a resolved userId is recorded beside it", func(t *testing.T) {
		details := capture(t, resetCleanGetRequest(), 42, auditReasonCodeExpired)

		assert.Equal(t, int64(42), details["user_id"])
		assert.NotContains(t, details, "email")
	})

	// httpmw.RealIP resolves the address from a forwarded header in a proxied deployment,
	// so this function is still a sink for a value originating outside the process.
	t.Run("an oversized address is truncated", func(t *testing.T) {
		req := resetCleanGetRequest()
		req.RemoteAddr = strings.Repeat("a", 250)

		details := capture(t, req, 0, auditReasonUnknownCode)

		assert.Len(t, details["ip"], 100)
	})
}

// emailedCodeMatches is the comparison that decides, in both emailed-link flows, whether an
// index hit is really the code that was issued, so it is pinned directly as well as through the
// handlers. The point of the constant-time comparison is not observable from the outside, so
// what these cases guard is that the matching semantics stayed correct when it was introduced,
// and again when activation took it over from its plain comparison (#207 decision 12).
func TestEmailedCodeMatches(t *testing.T) {
	testCases := []struct {
		name     string
		stored   string
		supplied string
		want     bool
	}{
		{"identical codes match", "abc123", "abc123", true},
		{"long identical codes match", strings.Repeat("a1B2", 8), strings.Repeat("a1B2", 8), true},
		{"different codes do not match", "abc123", "abc124", false},
		{"differing only in the last byte", "abc123", "abc12X", false},
		{"differing only in the first byte", "abc123", "Xbc123", false},
		{"a prefix does not match", "abc123", "abc", false},
		{"a longer supplied code does not match", "abc123", "abc1234", false},
		{"case matters", "abc123", "ABC123", false},
		{"empty supplied code does not match a stored one", "abc123", "", false},
		{"empty stored code does not match a supplied one", "", "abc123", false},
		{"two empty strings match", "", "", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, emailedCodeMatches(tc.stored, tc.supplied))
		})
	}
}

// recordingLogoutTokens keeps every set of logout tokens a completed reset hands to the sender.
type recordingLogoutTokens struct {
	sent [][]backchannel.Delivery
}

func (r *recordingLogoutTokens) Send(_ context.Context, _ string, deliveries []backchannel.Delivery) {
	r.sent = append(r.sent, deliveries)
}

func TestHandleResetPasswordPost_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const codeHash = "the-code-hash"
	const newPassword = "Str0ngP4ss!"

	t.Run("positive purged count emits one tokenless password_reset summary", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user := &record.User{ID: 1, Enabled: true, Email: "test@example.com", Username: "janedoe", EmailVerified: true, PasswordHash: "old"}
		passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, revokeTx)
		stubResetRowRead(database, 1, true)
		database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).Return(true, nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, int64(1)).Return(int64(4), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, int64(1)).Return(int64(3), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, revokeTx, int64(1)).Return([]record.UserSession{}, nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, int64(1)).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, revokeTx, []int64{}, int64(4)).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
		var forgottenDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
			Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/reset_password.html", mock.Anything).Return(nil).Once()

		handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
		rr := httptest.NewRecorder()
		req := postWithMarker(t, store, newPassword, newPassword, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
		handler.ServeHTTP(rr, req)

		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(1),
			"reason":         audit.RememberedBrowserReasonPasswordReset,
			"affected_count": int64(3),
			"actor_source":   audit.RememberedBrowserActorSourcePasswordReset,
		}, forgottenDetails)
	})

	t.Run("zero purged count emits no remembered_browser_forgotten event", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user := &record.User{ID: 1, Enabled: true, Email: "test@example.com", Username: "janedoe", EmailVerified: true, PasswordHash: "old"}
		passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, revokeTx)
		stubResetRowRead(database, 1, true)
		database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).Return(true, nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, int64(1)).Return(int64(4), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, int64(1)).Return(int64(0), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, revokeTx, int64(1)).Return([]record.UserSession{}, nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, revokeTx, int64(1)).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, revokeTx, []int64{}, int64(4)).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventRevokedUserAuthState, mock.Anything).Return().Once()
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/reset_password.html", mock.Anything).Return(nil).Once()

		handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
		rr := httptest.NewRecorder()
		req := postWithMarker(t, store, newPassword, newPassword, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
		handler.ServeHTTP(rr, req)

		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("purge failure rolls back and emits no success audit", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()
		purgeErr := errors.New("purge failed")

		user := &record.User{ID: 1, Enabled: true, Email: "test@example.com", Username: "janedoe", EmailVerified: true, PasswordHash: "old"}
		passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, revokeTx)
		stubResetRowRead(database, 1, true)
		database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).Return(true, nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, revokeTx, int64(1)).Return(int64(4), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, revokeTx, int64(1)).Return(int64(0), purgeErr).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, purgeErr)
		})).Return().Once()

		handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
		rr := httptest.NewRecorder()
		req := postWithMarker(t, store, newPassword, newPassword, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
		handler.ServeHTTP(rr, req)

		require.ErrorIs(t, stub.BodyErr, purgeErr)
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("lost claim does not purge remembered browsers", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		database := datamocks.NewDatabase(t)
		passwordValidator := accounthandlersmocks.NewPasswordValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		store := newMarkerTestStore()

		user := &record.User{ID: 1, Enabled: true, Email: "test@example.com", Username: "janedoe", EmailVerified: true, PasswordHash: "old"}
		passwordValidator.On("ValidatePassword", resetPasswordSettings.PasswordPolicy, newPassword, mock.Anything).Return(nil).Once()
		database.On("GetUserByForgotPasswordCodeHash", mock.Anything, (*sql.Tx)(nil), codeHash).Return(user, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, revokeTx)
		stubResetRowRead(database, 1, true)
		database.On("TryConsumeForgotPasswordCode", mock.Anything, revokeTx, int64(1), codeHash, mock.Anything).Return(false, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventFailedResetPasswordCode, mock.Anything).Return().Once()
		expectRenderedCodeInvalid(pageRenderer, http.StatusBadRequest)

		handler := HandleResetPasswordPost(pageRenderer, store, heldCeremonies{}, database, passwordValidator, auditLogger, testBaseURL, heldResetNotifier(t, pageRenderer), &recordingLogoutTokens{})
		rr := httptest.NewRecorder()
		req := postWithMarker(t, store, newPassword, newPassword, emaillinks.LinkMarkerFlowResetPassword, 1, codeHash)
		handler.ServeHTTP(rr, req)

		require.ErrorIs(t, stub.BodyErr, errResetPasswordClaimLost)
		database.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})
}
