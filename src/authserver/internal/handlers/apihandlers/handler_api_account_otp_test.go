package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// This file did not exist before #111 stage 4, and #111 had positively decided not to
// create it: the claim logic here was "identical to seam 5's", which owns it through a mock at the
// browser handler, and seam 4 observes this endpoint end to end. Stage 4's code review showed that
// reason had stopped being true, and it is worth recording why rather than quietly adding a file.
//
// Two branches here are specific to this handler and to no other. The response is JSON rather than a
// rerendered template, and the replay branch deliberately emits EventOTPCodeReplayDetected *without*
// the EventAuthFailedOTP that both browser sites emit beside it, because a wrong code at this endpoint
// has never audited anything and enabling OTP is not an authentication ceremony. Neither of those is
// reachable from seam 5, and no integration case can drive them either: a sequential second enable is
// intercepted by OTP_ALREADY_ENABLED before the claim is ever consulted, so making TryConsumeUserOTPStep
// return false end to end would need a coordinated concurrency hook. Regressing the replay branch to a
// distinct error code, dropping the replay event, or letting a claim error enable OTP anyway all left
// the whole four-engine suite green.
//
// For #111's step-tracking cases below, the enable branch covers from the claim onwards and the
// disable branch covers decision 13's transaction shape; that the marker is genuinely reset stays
// with TestAPIAccountOTPPut_Disable_ResetsConsumedStep, which asserts it end to end on four
// engines. Later changes added handler cases here for enrollment, recovery codes, and password
// checks on both enable and disable.

// otpTestSecret is a valid base32 TOTP secret, 32 chars of A-Z and 2-7: RFC 4226's test key. Nothing
// about the digits matters, only that otptest, the second implementation the codes come from, and
// MatchStep agree on it.
const otpTestSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

// otpTestKeyURL is what the server actually stores for a pending enrollment: the whole otpauth://
// URL, not the bare seed, so a repeat GET can render a byte-identical QR image from it. Written out
// with algorithm, digits and period explicit, exactly as otp.KeyGenerator.GenerateKeyURL writes
// them, so otp.SecretFromKeyURL reads otpTestSecret back off it.
const otpTestKeyURL = "otpauth://totp/Goiabada:otp@example.com?algorithm=SHA1&digits=6&issuer=Goiabada&period=30&secret=" + otpTestSecret

// pendingEnrollment is the encrypted-and-timestamped pair the server writes when it issues an
// enrollment. issuedAt is passed in so a case can put the pair inside or outside
// otpEnrollmentLifetime.
func pendingEnrollment(t *testing.T, keyURL string, issuedAt time.Time) ([]byte, sql.NullTime) {
	t.Helper()
	ciphertext, err := testDataCipher.Encrypt(keyURL)
	require.NoError(t, err)
	return ciphertext, sql.NullTime{Time: issuedAt, Valid: true}
}

// accountOTPEnableRequest builds an enable request carrying a code the handler will match, so every
// case below reaches the claim rather than stopping at the matcher.
//
// It sends no secretKey, and that is the contract rather than an omission: the server enrolls the
// seed it issued and refuses a request that names one (#247). accountOTPRawRequest below is what
// the cases about that refusal use.
func accountOTPEnableRequest(t *testing.T, subject, password, code string) *http.Request {
	t.Helper()
	return accountOTPRawRequest(t, subject, map[string]interface{}{
		"enabled":  true,
		"password": password,
		"otpCode":  code,
	})
}

// accountOTPRawRequest builds a PUT from an arbitrary body, so a case can send a field the request
// struct no longer models.
func accountOTPRawRequest(t *testing.T, subject string, fields map[string]interface{}) *http.Request {
	t.Helper()
	body, err := json.Marshal(fields)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/otp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return setTokenContextWithClaims(req, map[string]interface{}{"sub": subject})
}

// currentOTPCode returns a code that matches otpTestSecret right now. The step it belongs to is
// deliberately not asserted against a computed value: decision 12's walk can report a step below the
// current one when a collision chain exists, and a period boundary can fall between this call and the
// handler's own time.Now(). Every case below captures the step the handler actually claimed and asserts
// the audit payload against that, which pins the payload without pinning the clock.
func currentOTPCode(t *testing.T) string {
	t.Helper()
	return otptest.Code(t, otpTestSecret, time.Now().UTC())
}

// otpTestUser is a user part way through an enrollment: the server has issued otpTestKeyURL to them
// and recorded it, which is the only state the enable branch can now succeed from. Without the
// pending pair every case here would stop at OTP_ENROLLMENT_NOT_PENDING before reaching the claim.
func otpTestUser(t *testing.T, password string) *record.User {
	t.Helper()
	hash := hashTestPassword(t, password)
	ciphertext, issuedAt := pendingEnrollment(t, otpTestKeyURL, time.Now().UTC())
	// OTPEnabled false: the OTP_ALREADY_ENABLED check above the claim is what makes this the only
	// state the enable branch is ever reached in, which is why its claim is the enrolment claim.
	return &record.User{
		ID: 77, Enabled: true, PasswordHash: hash, OTPEnabled: false,
		OTPEnrollmentSecretEncrypted: ciphertext,
		OTPEnrollmentIssuedAt:        issuedAt,
	}
}

// TestHandleAccountOTPPut_Enable_ReplayIsRefused is the one that matters. A refused claim must draw
// the identical body a wrong code draws, must record the replay, and must not enable OTP.
func TestHandleAccountOTPPut_Enable_ReplayIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	// The step is captured rather than predicted, per currentOTPCode's note. false is the replay
	// answer: the compare-and-set matched no row because this step is already recorded.
	var claimedStep int64
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
		Run(func(args mock.Arguments) {
			claimedStep = args.Get(3).(int64)
		}).
		Return(false, nil).Once()
	// The refused claim's re-read finds the account still there, so the refusal is a replay.
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

	// Registering only this event is itself the assertion that EventAuthFailedOTP is not emitted: the
	// mock fails an unexpected Log call, so adding the browser sites' failure event here would break
	// this test. That asymmetry is deliberate and decision 5 permits it, since there is no existing
	// failure event at this endpoint for the replay event to be emitted "alongside".
	var payload map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventOTPCodeReplayDetected, mock.Anything).
		Run(func(args mock.Arguments) {
			payload = args.Get(2).(map[string]interface{})
		}).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "INVALID_OTP_CODE", errorCodeOf(t, rr))
	assert.Equal(t, wrongCodeDescription(t), descriptionOf(t, rr),
		"a replay must be indistinguishable from a wrong code to the caller")

	require.NotZero(t, claimedStep, "the handler must have matched a step before claiming it")
	// The step that was replayed, so an operator can see which code it was, and the caller, as
	// every event a signed-in user causes through the account API names them (#522 decision 7).
	assert.Equal(t, map[string]interface{}{
		"user_id":        user.ID,
		"step":           claimedStep,
		"logged_in_user": subject,
	}, payload)

	// No enable write. TryEstablishUserOTP is not registered on the mock, so reaching it would fail
	// the test as an unexpected call; asserting it explicitly says that is the point rather than an
	// accident.
	database.AssertNotCalled(t, "TryEstablishUserOTP",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	assert.False(t, user.OTPEnabled)
}

// TestHandleAccountOTPPut_Enable_AClaimOnAnAccountDeletedMeanwhile: the account is deleted after
// this request read it and before its code claims a step, so the claim matches no row, as a replay's
// does. The re-read finds no account: the request answers 404, as one arriving a moment later would,
// and audits no replay that never happened (#796 decision 3).
func TestHandleAccountOTPPut_Enable_AClaimOnAnAccountDeletedMeanwhile(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).Return(false, nil).Once()
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return((*record.User)(nil), nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
	assert.Equal(t, "NOT_FOUND", errorCodeOf(t, rr))
	assert.Equal(t, "User not found", descriptionOf(t, rr))
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "TryEstablishUserOTP", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountOTPPut_Enable_ClaimErrorIs500 pins fail-closed. A database fault must not be
// collapsed into either answer: refusing valid codes is bad and accepting replays is worse.
func TestHandleAccountOTPPut_Enable_ClaimErrorIs500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
		Return(false, errors.New("the database is unwell")).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", errorCodeOf(t, rr))

	// Nothing enabled and nothing audited. An error must not read as a successful enrollment, and it
	// must not read as a replay either: the event names an attack and a fault is not one.
	database.AssertNotCalled(t, "TryEstablishUserOTP",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	assert.False(t, user.OTPEnabled)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountOTPPut_Enable_WrongCodeDoesNotClaim is the control that makes the two cases above
// attributable. A code that does not match must stop at the matcher, so the claim is never reached and
// nothing is audited.
func TestHandleAccountOTPPut_Enable_WrongCodeDoesNotClaim(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, wrongButWellFormedCode(t)))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "INVALID_OTP_CODE", errorCodeOf(t, rr))
	database.AssertNotCalled(t, "TryConsumeUserOTPStep",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountOTPPut_Enable_ANextStepCodeIsRefusedAsAClockRunningAhead is #142 at the account
// API's enable. A code from the step after the server's current one is what an authenticator whose
// clock runs ahead shows, so it gets an error code of its own and a message to check the device's
// time, and is audited as auth_failed_otp with reason clock_ahead, where a wrong code here audits
// nothing: the event is how an operator tells a device's clock from guessing. Nothing is claimed, so
// the user's next code, from the right step, still enables.
func TestHandleAccountOTPPut_Enable_ANextStepCodeIsRefusedAsAClockRunningAhead(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": subject,
		"reason":         "clock_ahead",
	}).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, otptest.NextStepCode(t, otpTestSecret)))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "OTP_CLOCK_AHEAD", errorCodeOf(t, rr))
	assert.Equal(t, "Your device's clock seems to be ahead. Check that its date and time are set "+
		"automatically, then enter the code your app shows.", descriptionOf(t, rr))
	database.AssertNotCalled(t, "TryConsumeUserOTPStep",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "TryEstablishUserOTP",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	assert.False(t, user.OTPEnabled)
	auditLogger.AssertExpectations(t)
}

// TestHandleAccountOTPPut_Enable_CommitsBothWritesAtomically is the enable half of #242
// decision 2, and the counterpart of the disable case below. Establishing the authenticator and
// advancing the OTP configuration generation have to land as one commit.
//
// The alternative rejected there was a separate increment whose error is merely surfaced, and the
// window it leaves is the exact state the re-prompt exists to prevent: otp_enabled on with the
// counter unmoved, so every existing session's snapshot still matches and they all keep obtaining
// tokens stamped acr: urn:goiabada:level2_optional with amr: ["pwd"] for a user who now has an
// authenticator. The caller cannot recover from it either, since a retry is refused with
// OTP_ALREADY_ENABLED and the only way out is to disable and enroll again.
//
// The call shape is what distinguishes this from a sequential pair of writes, which is why it is
// asserted through a mock: end to end, a caller observes the same final row either way.
func TestHandleAccountOTPPut_Enable_CommitsBothWritesAtomically(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
		Return(true, nil).Once()

	var calls []string
	datamocks.ExpectRunInTransaction(database, otpDisableTx, func(edge string) { calls = append(calls, edge) })
	database.On("TryEstablishUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation, mock.Anything).
		Return(true, nil).Run(func(mock.Arguments) { calls = append(calls, "establish") }).Once()
	database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).
		Run(func(mock.Arguments) { calls = append(calls, "increment") }).Once()
	database.On("ClearPendingOTPEnrollment", mock.Anything, otpDisableTx, user.ID).Return(nil).
		Run(func(mock.Arguments) { calls = append(calls, "clear") }).Once()
	// The rebind's clear, in the enable's own transaction (#489).
	database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	// Password-grant refresh tokens revoked in the same transaction (#949 decision 5).
	database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpDisableTx, user.ID).
		Return([]*record.RefreshToken(nil), nil).Run(func(mock.Arguments) { calls = append(calls, "revoke-password-grants") }).Once()
	// And the authenticator's recovery codes (#257 decision 1).
	database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("ReplaceUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID, mock.Anything).Return(nil).
		Run(func(mock.Arguments) { calls = append(calls, "recovery-codes") }).Once()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": subject,
	}).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"begin", "establish", "increment", "clear", "recovery-codes", "revoke-password-grants", "commit"}, calls,
		"the enable write, the counter advance and the pending-enrolment clear belong inside one "+
			"transaction, commit last. The clear is handed otpDisableTx rather than nil: committed "+
			"on its own it would discard the pending seed even when the enable rolls back, and the "+
			"caller would be left with a QR code the server no longer recognises (#247)")
	assert.True(t, user.OTPEnabled)

	// Part 1.3. The handler used to read the caller's own sid claim and flag that one session,
	// so a token with no sid, which this request carries, reached no session at all. The counter
	// above covers every session of this user, and it fires whether or not a sid is present.
	database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountOTPPut_Enable_CounterFailureRollsBack is the other half: the enable write
// lands and the counter advance fails. Committing here is exactly the state above, so the whole
// enrollment goes back and the caller retries cleanly. The TOTP code is spent either way, which is
// not new: #111 claims the step before the enable write precisely so a failed enable cannot leave
// OTP switched on, and the user types the next code.
func TestHandleAccountOTPPut_Enable_CounterFailureRollsBack(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
		Return(true, nil).Once()

	stub := datamocks.ExpectRunInTransaction(database, otpDisableTx)
	database.On("TryEstablishUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation, mock.Anything).
		Return(true, nil).Once()
	database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).
		Return(int64(0), errors.New("the database is unwell")).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", errorCodeOf(t, rr))
	// The body handed its error to the helper, which is when the helper rolls back, and an
	// enable that did not happen is not audited as one.
	require.EqualError(t, stub.BodyErr, "the database is unwell")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// otpDisableTx is an opaque non-nil transaction, the counterpart of this package's apiRevokeTx. The
// two disable cases below register every write against this exact handle, so a write that slipped
// back to the pool would arrive carrying a nil tx and fail as an unexpected call. That is the
// assertion; nothing about *sql.Tx itself is exercised.
var otpDisableTx = &sql.Tx{}

// accountOTPDisableRequest carries no sid claim. That used to matter, because the handler read the
// claim to flag one session; it no longer does, and the counter advance below fires for every
// caller whether or not a sid is present, which is part 1.3 of #242 pinned at this tier.
func accountOTPDisableRequest(t *testing.T, subject, password string) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{
		"enabled":  false,
		"password": password,
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/otp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return setTokenContextWithClaims(req, map[string]interface{}{"sub": subject})
}

// TestHandleAccountOTPPut_Disable_CommitsBothWritesAtomically pins #111 decision 13. Clearing
// otp_enabled and resetting the consumed-step marker have to land as one commit: committed separately,
// the row spends a moment reading otp_enabled = false with the old marker standing, and an enrollment
// landing in that moment claims a step that this reset then erases, leaving a consumed code claimable
// again. The hazard is the gap between two commits, not an uncommitted read, which no supported engine
// permits.
//
// The four-engine integration cases (TestAPIAccountOTPPut_Disable_ResetsConsumedStep and its admin
// sibling) prove the reset happens; they cannot see whether it shares a transaction with the write
// above it, because a sequential caller observes the same end state either way. Only the call shape
// distinguishes them, which is why this is asserted through a mock and why the order is asserted too:
// both writes inside, commit last.
func TestHandleAccountOTPPut_Disable_CommitsBothWritesAtomically(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	user.OTPEnabled = true

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	var calls []string
	datamocks.ExpectRunInTransaction(database, otpDisableTx, func(edge string) { calls = append(calls, edge) })
	database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).
		Return(true, nil).Run(func(mock.Arguments) { calls = append(calls, "remove") }).Once()
	database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).
		Run(func(mock.Arguments) { calls = append(calls, "reset") }).Once()
	// The authenticator's recovery codes go with it (#257 decision 3).
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).
		Run(func(mock.Arguments) { calls = append(calls, "delete-codes") }).Once()
	// The counter that tells every session of this user they owe a second factor again, inside the
	// same transaction for the reason #242 decision 2 gives: a removal that commits without the
	// counter moving leaves every live session asserting amr ["pwd","otp"] for an authenticator
	// that is gone.
	database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).
		Run(func(mock.Arguments) { calls = append(calls, "increment") }).Once()
	// Remembered browsers are purged inside the same transaction before lowering sessions (#1170 decision 4).
	database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), nil).
		Run(func(mock.Arguments) { calls = append(calls, "purge-browsers") }).Once()
	// And the user's sessions are lowered to what a password alone earns, in the same transaction,
	// so none goes on naming the authenticator once it is gone (#542 decision 1).
	database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
	database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).
		Run(func(mock.Arguments) { calls = append(calls, "lower") }).Once()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": subject,
	}).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"begin", "remove", "reset", "delete-codes", "increment", "purge-browsers", "lower", "commit"}, calls,
		"every write belongs inside one transaction, otp_enabled first per #111 decision 10, "+
			"the counter advance per #242 decision 2, remembered browsers purged per #1170 decision 4 "+
			"and the sessions lowered per #542 decision 1")
	assert.False(t, user.OTPEnabled)
	assert.Empty(t, user.OTPSecretEncrypted, "the authenticator's secret goes with it")
}

// TestHandleAccountOTPPut_Disable_ResetFailureRollsBack is the other half of the transaction: a
// failing reset must take the otp_enabled write down with it rather than leaving the authenticator
// half-removed. Committing here would strand the row at otp_enabled = false with a live marker, which
// is a lockout on re-enrollment until the marker's step passes.
func TestHandleAccountOTPPut_Disable_ResetFailureRollsBack(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	user.OTPEnabled = true

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, otpDisableTx)
	database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).
		Return(true, nil).Once()
	database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).
		Return(errors.New("the database is unwell")).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", errorCodeOf(t, rr))
	// The body handed its error to the helper, which is when the helper rolls back, and a
	// disable that did not happen is not audited as one.
	require.EqualError(t, stub.BodyErr, "the database is unwell")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// wrongButWellFormedCode is six digits that pass the handler's shape checks and do not match the secret,
// so the matcher is what refuses them. Derived by walking away from the real code rather than hardcoded,
// because a fixed literal is the real code roughly once in a million runs.
func wrongButWellFormedCode(t *testing.T) string {
	t.Helper()
	current := currentOTPCode(t)
	for _, candidate := range []string{"000000", "111111", "222222"} {
		if candidate != current {
			if _, match := otp.MatchStep(candidate, otpTestSecret, time.Now().UTC()); match == otp.NoMatch {
				return candidate
			}
		}
	}
	t.Fatal("could not find a six-digit code that the secret refuses")
	return ""
}

// wrongCodeDescription is the description the handler writes for a code that did not match, read out of
// the handler itself by driving that branch. The replay branch has to write this same string, and
// comparing against a copy of the literal would pass with both copies wrong.
func wrongCodeDescription(t *testing.T) string {
	t.Helper()
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "oracle-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, wrongButWellFormedCode(t)))
	require.Equal(t, http.StatusBadRequest, rr.Code)
	return descriptionOf(t, rr)
}

// decodeErrorBody reads writeJSONError's envelope, which is flat: error_code and error_description.
func decodeErrorBody(t *testing.T, rr *httptest.ResponseRecorder) api.ErrorResponse {
	t.Helper()
	var body api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body),
		"expected an error envelope, got %s", rr.Body.String())
	return body
}

func errorCodeOf(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	return decodeErrorBody(t, rr).ErrorCode
}

func descriptionOf(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	return decodeErrorBody(t, rr).ErrorDescription
}

// -----------------------------------------------------------------------------
// The enrollment contract (#247)
//
// Everything below is about one property: the server enrolls the seed it issued and no other, and
// it can only do that if the issuing step is a write and the confirming step reads it back. The
// cases come in two halves, the GET that issues and the PUT that consumes.
//
// Handler unit tests are where the compare-and-set losing, the pending value expiring and a
// caller-supplied secretKey can each be driven exactly. Seam G covers the same contract end to end
// over HTTP, where those three states are hard to arrange and easy to arrange wrongly.

// enrollmentGetRequest builds a GET carrying a validated token for the given subject, with the
// settings the handler reads out of the request context.
func enrollmentGetRequest(subject string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/otp/enrollment", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Goiabada"}))
	return setTokenContextWithClaims(req, map[string]interface{}{"sub": subject})
}

func decodeEnrollment(t *testing.T, rr *httptest.ResponseRecorder) api.AccountOTPEnrollmentResponse {
	t.Helper()
	var resp api.AccountOTPEnrollmentResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp),
		"expected an enrollment response, got %s", rr.Body.String())
	return resp
}

// A live pending enrollment is answered as it stands, and nothing is minted. This is goal 7: a
// reload of the enrollment page must not replace the seed behind a QR code the user has already
// scanned, which is what every call did before (#242 part 3, still live on this surface).
//
// The generator mock is constructed and never given an expectation, so calling it fails the test.
// That is the assertion: mockery's NewOTPSecretGenerator(t) registers a cleanup that refuses an
// unexpected call.
func TestHandleAccountOTPEnrollmentGet_LivePendingIsReturnedUnchanged(t *testing.T) {
	database := datamocks.NewDatabase(t)
	generator := handlersmocks.NewOTPSecretGenerator(t)

	const subject = "enrolling-subject"
	user := otpTestUser(t, "P4ss!word")
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPEnrollmentGet(database, generator, testDataCipher).ServeHTTP(rr, enrollmentGetRequest(subject))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	resp := decodeEnrollment(t, rr)
	assert.Equal(t, otpTestSecret, resp.SecretKey,
		"a second call must answer with the seed already issued, not a new one")

	expectedImage, err := otp.RenderQRCodeImage(otpTestKeyURL)
	require.NoError(t, err)
	assert.Equal(t, expectedImage, resp.Base64Image,
		"and with the same QR image, since it is rendered from the same stored URL")

	database.AssertNotCalled(t, "TryInstallPendingOTPEnrollment",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// A pending enrollment older than otpEnrollmentLifetime is not honoured: it is replaced. Without
// decision 12's expiry an abandoned seed would sit on the user row with nothing to sweep it.
func TestHandleAccountOTPEnrollmentGet_ExpiredPendingIsReplaced(t *testing.T) {
	database := datamocks.NewDatabase(t)
	generator := handlersmocks.NewOTPSecretGenerator(t)

	const subject = "enrolling-subject"
	user := otpTestUser(t, "P4ss!word")
	user.OTPEnrollmentSecretEncrypted, user.OTPEnrollmentIssuedAt =
		pendingEnrollment(t, otpTestKeyURL, time.Now().UTC().Add(-otpEnrollmentLifetime-time.Minute))
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	freshKeyURL, err := (&otp.KeyGenerator{}).GenerateKeyURL("otp@example.com", "Goiabada")
	require.NoError(t, err)
	generator.On("GenerateKeyURL", user.Email, "Goiabada").Return(freshKeyURL, nil).Once()

	// The staleBefore the handler passes must be far enough back to leave the expired value
	// replaceable and no further, so it is captured and checked rather than waved through.
	var staleBefore time.Time
	database.On("TryInstallPendingOTPEnrollment", mock.Anything, (*sql.Tx)(nil), user.ID,
		mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			staleBefore = args.Get(5).(time.Time)
		}).
		Return(true, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPEnrollmentGet(database, generator, testDataCipher).ServeHTTP(rr, enrollmentGetRequest(subject))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	freshSecret, err := otp.SecretFromKeyURL(freshKeyURL)
	require.NoError(t, err)
	assert.Equal(t, freshSecret, decodeEnrollment(t, rr).SecretKey)
	assert.NotEqual(t, otpTestSecret, decodeEnrollment(t, rr).SecretKey)

	assert.WithinDuration(t, time.Now().UTC().Add(-otpEnrollmentLifetime), staleBefore, time.Minute,
		"the expiry line the writer is given must be the lifetime behind now")
}

// Losing the compare-and-set answers with the winner's seed rather than the one this call minted.
// Two concurrent enrollment calls must agree on one QR code: handing out the unstored one would
// give the user a code the PUT can never accept.
func TestHandleAccountOTPEnrollmentGet_LostRaceAnswersWithTheStoredSeed(t *testing.T) {
	database := datamocks.NewDatabase(t)
	generator := handlersmocks.NewOTPSecretGenerator(t)

	const subject = "enrolling-subject"
	loser := otpTestUser(t, "P4ss!word")
	loser.OTPEnrollmentSecretEncrypted, loser.OTPEnrollmentIssuedAt = nil, sql.NullTime{}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(loser, nil).Once()

	mintedKeyURL, err := (&otp.KeyGenerator{}).GenerateKeyURL("otp@example.com", "Goiabada")
	require.NoError(t, err)
	generator.On("GenerateKeyURL", loser.Email, "Goiabada").Return(mintedKeyURL, nil).Once()

	database.On("TryInstallPendingOTPEnrollment", mock.Anything, (*sql.Tx)(nil), loser.ID,
		mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Once()

	// The row as the winner left it.
	winner := otpTestUser(t, "P4ss!word")
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), loser.ID).Return(winner, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPEnrollmentGet(database, generator, testDataCipher).ServeHTTP(rr, enrollmentGetRequest(subject))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	mintedSecret, err := otp.SecretFromKeyURL(mintedKeyURL)
	require.NoError(t, err)
	resp := decodeEnrollment(t, rr)
	assert.Equal(t, otpTestSecret, resp.SecretKey, "the stored seed is the one the caller must get")
	assert.NotEqual(t, mintedSecret, resp.SecretKey, "never the seed this call failed to store")
}

// A caller that lost the race to a user who has finished enrolling gets the ordinary refusal, not a
// 500 and not a seed. Enrollment is over for them.
func TestHandleAccountOTPEnrollmentGet_LostRaceToACompletedEnrollment(t *testing.T) {
	database := datamocks.NewDatabase(t)
	generator := handlersmocks.NewOTPSecretGenerator(t)

	const subject = "enrolling-subject"
	user := otpTestUser(t, "P4ss!word")
	user.OTPEnrollmentSecretEncrypted, user.OTPEnrollmentIssuedAt = nil, sql.NullTime{}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	keyURL, err := (&otp.KeyGenerator{}).GenerateKeyURL("otp@example.com", "Goiabada")
	require.NoError(t, err)
	generator.On("GenerateKeyURL", user.Email, "Goiabada").Return(keyURL, nil).Once()
	database.On("TryInstallPendingOTPEnrollment", mock.Anything, (*sql.Tx)(nil), user.ID,
		mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Once()

	enrolled := otpTestUser(t, "P4ss!word")
	enrolled.OTPEnabled = true
	enrolled.OTPEnrollmentSecretEncrypted, enrolled.OTPEnrollmentIssuedAt = nil, sql.NullTime{}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(enrolled, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPEnrollmentGet(database, generator, testDataCipher).ServeHTTP(rr, enrollmentGetRequest(subject))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "OTP_ALREADY_ENABLED", errorCodeOf(t, rr))
}

// A request still carrying secretKey is refused, and refused loudly. Decision 13 chose the break:
// nothing sets DisallowUnknownFields, so dropping the field alone would have changed which secret
// was enrolled without telling the integrator anything.
//
// The table is the point. The refusal is on the field's presence, so a null and a number must
// refuse exactly as a string does, and it runs before the password check so an upgrading caller
// sees the reason rather than an authentication failure.
func TestHandleAccountOTPPut_SecretKeyIsRefused(t *testing.T) {
	testCases := []struct {
		name  string
		value interface{}
	}{
		{name: "a secret", value: otpTestSecret},
		{name: "an empty string", value: ""},
		{name: "null", value: nil},
		{name: "a number", value: 12345},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// No expectations on either mock: the refusal must land before the user is
			// loaded, so any database call fails this test.
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			req := accountOTPRawRequest(t, "the-subject", map[string]interface{}{
				"enabled":   true,
				"password":  "P4ss!word",
				"otpCode":   currentOTPCode(t),
				"secretKey": tc.value,
			})

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "SECRET_KEY_NOT_ACCEPTED", errorCodeOf(t, rr))
			assert.Contains(t, descriptionOf(t, rr), "/api/v1/account/otp/enrollment",
				"the refusal must say where the enrollment now comes from")
		})
	}
}

// A disable request carrying secretKey is refused too. The rule is about the shape of the request,
// not about the branch it would have taken.
func TestHandleAccountOTPPut_SecretKeyIsRefusedOnDisableToo(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	req := accountOTPRawRequest(t, "the-subject", map[string]interface{}{
		"enabled":   false,
		"password":  "P4ss!word",
		"secretKey": otpTestSecret,
	})

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "SECRET_KEY_NOT_ACCEPTED", errorCodeOf(t, rr))
}

// countingCredentials is unlimitedCredentials that remembers. The stub above answers silently,
// which is right for the cases that only need the limiter not to refuse; this one is for the case
// that has to assert the budget was never spent at all.
type countingCredentials struct{ failures int }

func (c *countingCredentials) RecordCredentialFailure(*http.Request) { c.failures++ }

// TestHandleAccountOTPPut_OversizedBodyIsRefused pins maxOTPRequestBodyBytes.
//
// This handler is the one API JSON endpoint that reads its request body WHOLE, with io.ReadAll,
// because the body is parsed twice: once as a raw object to see whether the caller sent a
// secretKey field at all, and once into the request struct. Every other JSON handler streams
// through a decoder, and the three upload handlers already cap their reads. Buffering is what
// makes the cap load-bearing, so the cap needs a test that fails without it (#247).
//
// THE PADDING IS VALID JSON, AND THAT IS THE WHOLE DESIGN OF THIS CASE. A malformed oversized body
// answers 400 INVALID_REQUEST_BODY whether the cap is there or not, from the json.Unmarshal below
// it, so it would pass with MaxBytesReader deleted and pin nothing. With well-formed JSON the two
// outcomes separate: capped, io.ReadAll fails and the handler answers 400 having touched nothing;
// uncapped, it parses cleanly and runs on to load the user, which the expectation-free mocks turn
// into a failure. Verified by mutation, replacing the read with a bare io.ReadAll(r.Body).
//
// No secretKey either, for the same reason: that refusal also answers 400 and would mask this one.
func TestHandleAccountOTPPut_OversizedBodyIsRefused(t *testing.T) {
	// Expectation-free: an oversized body must be refused before the user is loaded, so any
	// database or audit call is a failure, and the limiter is asked afterwards.
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	limiter := &countingCredentials{}

	req := accountOTPRawRequest(t, "the-subject", map[string]interface{}{
		"enabled":  true,
		"password": "P4ss!word",
		"otpCode":  currentOTPCode(t),
		// An unknown field, so it is ignored rather than rejected on its name: nothing here
		// sets DisallowUnknownFields. Its only job is to put the body over the cap.
		"padding": strings.Repeat("A", maxOTPRequestBodyBytes),
	})
	assert.Greater(t, req.ContentLength, int64(maxOTPRequestBodyBytes),
		"the body must actually exceed the cap, or this case proves nothing")

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, limiter, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))

	// The shared credential budget is not spent by a request that never reached a password
	// check. An oversized body would otherwise be a way to exhaust the account's own limiter.
	assert.Zero(t, limiter.failures,
		"refusing an oversized body must not spend the credential budget")
}

// No live pending enrollment refuses the enable, and refuses it before any code is checked. Both
// rows are the same refusal deliberately: an expired enrollment is no enrollment.
//
// This is also what makes a partially migrated or rolled back deployment fail closed. With nothing
// to read back, enrolling stops working rather than falling back to trusting the wire again.
func TestHandleAccountOTPPut_Enable_RefusedWithoutALivePendingEnrollment(t *testing.T) {
	testCases := []struct {
		name    string
		prepare func(*testing.T, *record.User)
	}{
		{
			name: "none was ever issued",
			prepare: func(t *testing.T, u *record.User) {
				u.OTPEnrollmentSecretEncrypted, u.OTPEnrollmentIssuedAt = nil, sql.NullTime{}
			},
		},
		{
			name: "the one issued has expired",
			prepare: func(t *testing.T, u *record.User) {
				u.OTPEnrollmentSecretEncrypted, u.OTPEnrollmentIssuedAt = pendingEnrollment(
					t, otpTestKeyURL, time.Now().UTC().Add(-otpEnrollmentLifetime-time.Second))
			},
		},
		{
			name: "ciphertext with no issue time, which no writer produces",
			prepare: func(t *testing.T, u *record.User) {
				u.OTPEnrollmentIssuedAt = sql.NullTime{}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			const subject = "the-subject"
			const password = "P4ss!word"
			user := otpTestUser(t, password)
			tc.prepare(t, user)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
				ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "OTP_ENROLLMENT_NOT_PENDING", errorCodeOf(t, rr))

			// Nothing was claimed and nothing was written. A refusal that still spent the
			// user's time step would burn a code they could otherwise retry with.
			database.AssertNotCalled(t, "TryConsumeUserOTPStep",
				mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			assert.False(t, user.OTPEnabled)
		})
	}
}

// The seed that gets stored is the one the server issued. This is the defect in one assertion: the
// handler used to match the code against the secret the request carried and then store that same
// value, so it enrolled whatever it was handed.
//
// The code submitted here is generated from otpTestSecret, which is the pending seed, so a handler
// still reading a caller-supplied secret would find none and could not reach the claim at all.
// What the case pins is the other half: the value that reaches the row.
func TestHandleAccountOTPPut_Enable_StoresTheIssuedSeed(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
		Return(true, nil).Once()

	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(database, tx)
	database.On("TryEstablishUserOTP", mock.Anything, tx, user.ID, user.Level2Generation, mock.Anything).
		Return(true, nil).Once()
	database.On("IncrementUserLevel2Generation", mock.Anything, tx, user.ID).Return(int64(4), nil).Once()
	// The clear rides in the enable's own transaction, so no committed state has OTP on with a
	// live seed still installed behind it.
	database.On("ClearPendingOTPEnrollment", mock.Anything, tx, user.ID).Return(nil).Once()
	// The rebind's clear, in the enable's own transaction (#489).
	database.On("ClearUserOTPConsecutiveFailures", mock.Anything, tx, user.ID).Return(nil).Once()
	database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, user.ID).Return([]*record.RefreshToken(nil), nil).Once()
	database.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Return(user, nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, tx, user.ID).Return(nil).Once()
	database.On("ReplaceUserRecoveryCodes", mock.Anything, tx, user.ID, mock.Anything).Return(nil).Once()
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.True(t, user.OTPEnabled)

	stored, err := testDataCipher.Decrypt(user.OTPSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, otpTestSecret, stored,
		"the enrolled authenticator must be the one the server issued and recorded")
}

// A blank code is refused by name. OTP_CODE_AND_SECRET_REQUIRED became OTP_CODE_REQUIRED when the
// secret left the request, and a renamed error code is a published contract change that nothing
// else in the suite observes.
func TestHandleAccountOTPPut_Enable_BlankCodeIsRefusedByName(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, "   "))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "OTP_CODE_REQUIRED", errorCodeOf(t, rr))
}

// A lost compare-and-set is answered from what the row shows now (#471 decision 2). The establish
// matched nothing because the account's authenticator is no longer as this request read it, so the
// handler reads the row again: OTP now on means the request wanted what is already there, and gets
// the 400 a request arriving a moment later would have got; OTP still off means an enable and a
// disable landed in between, and the request is told the account changed under it, with nothing
// stored; the account gone is the 404 a request arriving a moment later would have got too (#796
// decision 3). Either way nothing is audited as an enable, the generation does not advance and the
// pending enrolment is not cleared.
func TestHandleAccountOTPPut_Enable_ALostCompareAndSetIsAnsweredFromARead(t *testing.T) {
	testCases := []struct {
		name       string
		reread     *record.User
		wantStatus int
		wantCode   string
	}{
		{
			name:       "another enrolment landed",
			reread:     &record.User{ID: 77, Enabled: true, OTPEnabled: true, Level2Generation: 3},
			wantStatus: http.StatusBadRequest,
			wantCode:   "OTP_ALREADY_ENABLED",
		},
		{
			name:       "an enable and a disable landed",
			reread:     &record.User{ID: 77, Enabled: true, OTPEnabled: false, Level2Generation: 4},
			wantStatus: http.StatusConflict,
			wantCode:   "CONCURRENT_UPDATE",
		},
		{
			name:       "the account is gone",
			reread:     nil,
			wantStatus: http.StatusNotFound,
			wantCode:   "NOT_FOUND",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			const subject = "the-subject"
			const password = "P4ss!word"
			user := otpTestUser(t, password)
			user.Level2Generation = 2

			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
			database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
				Return(true, nil).Once()
			datamocks.ExpectRunInTransaction(database, otpDisableTx)
			database.On("TryEstablishUserOTP", mock.Anything, otpDisableTx, user.ID, int64(2), mock.Anything).
				Return(false, nil).Once()
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(tc.reread, nil).Once()

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
				ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

			assert.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			assert.Equal(t, tc.wantCode, errorCodeOf(t, rr))
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "IncrementUserLevel2Generation", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "ClearPendingOTPEnrollment", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The disable's twin: OTP now off is the 400 a request a moment later would have got, and the
// account gone its 404; OTP still on at another generation means the authenticator was replaced
// under the request, and the replacement is not removed.
func TestHandleAccountOTPPut_Disable_ALostCompareAndSetIsAnsweredFromARead(t *testing.T) {
	testCases := []struct {
		name       string
		reread     *record.User
		wantStatus int
		wantCode   string
	}{
		{
			name:       "another removal landed",
			reread:     &record.User{ID: 77, Enabled: true, OTPEnabled: false, Level2Generation: 3},
			wantStatus: http.StatusBadRequest,
			wantCode:   "OTP_NOT_ENABLED",
		},
		{
			name:       "the authenticator was replaced",
			reread:     &record.User{ID: 77, Enabled: true, OTPEnabled: true, Level2Generation: 4},
			wantStatus: http.StatusConflict,
			wantCode:   "CONCURRENT_UPDATE",
		},
		{
			name:       "the account is gone",
			reread:     nil,
			wantStatus: http.StatusNotFound,
			wantCode:   "NOT_FOUND",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			const subject = "the-subject"
			const password = "P4ss!word"
			user := otpTestUser(t, password)
			user.OTPEnabled = true
			user.Level2Generation = 2

			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
			datamocks.ExpectRunInTransaction(database, otpDisableTx)
			database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, int64(2)).Return(false, nil).Once()
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(tc.reread, nil).Once()

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
				ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

			assert.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			assert.Equal(t, tc.wantCode, errorCodeOf(t, rr))
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "ResetUserOTPStep", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "IncrementUserLevel2Generation", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestHandleAccountOTPPut_AnAccountDeletedAfterTheChangeCommitted: the account is deleted, by an
// administrator or from another of its own sessions, after this request's enable or disable
// committed and before the read its response is built from. The request answers 404, as one
// arriving a moment later would, and what the committed change did stands: its audit events and
// its notice (#796 decision 3). SMTP is on and the address verified, so a notice could have gone.
func TestHandleAccountOTPPut_AnAccountDeletedAfterTheChangeCommitted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		arrange func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, user *record.User)
		request func(t *testing.T) *http.Request
	}{
		{
			name: "an enable",
			arrange: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, user *record.User) {
				stubOTPEnableAnswering(database, auditLogger, user, nil)
			},
			request: func(t *testing.T) *http.Request {
				return accountOTPEnableRequest(t, otpNoticeSubject, otpNoticePassword, currentOTPCode(t))
			},
		},
		{
			name: "a disable",
			arrange: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, user *record.User) {
				user.OTPEnabled = true
				stubOTPRemoveAnswering(database, auditLogger, user, "GetUserBySubject", otpNoticeSubject, nil)
			},
			request: func(t *testing.T) *http.Request {
				return accountOTPDisableRequest(t, otpNoticeSubject, otpNoticePassword)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			jobs := &heldJobs{}
			user := otpNoticeUser(t)
			tc.arrange(database, auditLogger, user)

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, jobs), admitEveryClient, admitEveryClient).
				ServeHTTP(rr, withNoticeContext(tc.request(t), passwordNoticeSettings()))

			require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "NOT_FOUND", code)
			assert.Equal(t, "User not found", description)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			assert.Len(t, jobs.jobs, 1, "the committed change's notice stands")
		})
	}
}

// The enable answers with the set of recovery codes created with the authenticator, beside the user,
// for the console to show once (#257 decisions 1 and 8); the set is audited after the enable,
// naming the user and the caller and nothing of the codes (decision 10).
func TestHandleAccountOTPPut_Enable_AnswersWithTheSetOfRecoveryCodes(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
		Return(true, nil).Once()

	datamocks.ExpectRunInTransaction(database, otpDisableTx)
	database.On("TryEstablishUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation, mock.Anything).
		Return(true, nil).Once()
	database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
	database.On("ClearPendingOTPEnrollment", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpDisableTx, user.ID).Return([]*record.RefreshToken(nil), nil).Once()
	var stored []string
	database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("ReplaceUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID, mock.Anything).Return(nil).
		Run(func(args mock.Arguments) { stored = args.Get(3).([]string) }).Once()
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

	var events []string
	auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return().
		Run(func(mock.Arguments) { events = append(events, audit.EventEnabledOTP) }).Once()
	auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": subject,
	}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventRecoveryCodesCreated) }).Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body api.UpdateAccountOTPResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, user.ID, body.User.ID, "the user is answered as before")
	require.Len(t, body.RecoveryCodes, 10, "the set is ten codes")
	require.Len(t, stored, 10)
	for i, code := range body.RecoveryCodes {
		assert.Regexp(t, `^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){5}$`, code)
		assert.Equal(t, hashutil.HashString(strings.ReplaceAll(code, "-", "")), stored[i],
			"the codes answered are the ones stored")
	}
	assert.Equal(t, []string{audit.EventEnabledOTP, audit.EventRecoveryCodesCreated}, events,
		"the set is recorded beside the enable that created it")
}

// A disable answers with the user alone: there is no set to show, and the key is left out rather
// than sent empty.
func TestHandleAccountOTPPut_Disable_AnswersWithNoRecoveryCodes(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	const subject = "the-subject"
	const password = "P4ss!word"
	user := otpTestUser(t, password)
	user.OTPEnabled = true

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
	datamocks.ExpectRunInTransaction(database, otpDisableTx)
	database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
	database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
	database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
	database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
	database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), nil).Once()
	database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
	database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
		ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Contains(t, body, "user")
	assert.NotContains(t, body, "recoveryCodes")
}

// An empty or omitted password is refused AUTHENTICATION_FAILED without comparing anything and
// without recording a credential failure, on both enable and disable (#219, #719).
func TestHandleAccountOTPPut_EmptyPasswordIsRefusedUncharged(t *testing.T) {
	const subject = "the-subject"

	for _, tc := range []struct {
		name string
		body map[string]interface{}
	}{
		{"enable, absent password", map[string]interface{}{"enabled": true, "otpCode": "123456"}},
		{"enable, empty password", map[string]interface{}{"enabled": true, "password": "", "otpCode": "123456"}},
		{"disable, absent password", map[string]interface{}{"enabled": false}},
		{"disable, empty password", map[string]interface{}{"enabled": false, "password": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			credentials := &countingCredentials{}
			user := otpTestUser(t, "P4ss!word")
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, credentials, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
				ServeHTTP(rr, accountOTPRawRequest(t, subject, tc.body))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
			assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
			assert.Zero(t, credentials.failures)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A wrong password on either enable or disable is answered AUTHENTICATION_FAILED, recorded as one
// credential failure, and audited once as auth_failed_pwd with exactly user_id and
// logged_in_user (#719).
func TestHandleAccountOTPPut_WrongPasswordIsAudited(t *testing.T) {
	const subject = "the-subject"

	for _, tc := range []struct {
		name    string
		enabled bool
	}{
		{"enable", true},
		{"disable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			credentials := &countingCredentials{}
			user := otpTestUser(t, "P4ss!word")
			user.OTPEnabled = !tc.enabled
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			}).Return().Once()

			var req *http.Request
			if tc.enabled {
				req = accountOTPEnableRequest(t, subject, "Wr0ng!pass", currentOTPCode(t))
			} else {
				req = accountOTPDisableRequest(t, subject, "Wr0ng!pass")
			}
			rr := httptest.NewRecorder()
			HandleAccountOTPPut(database, auditLogger, credentials, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
				ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
			assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
			assert.Equal(t, 1, credentials.failures)
		})
	}
}

// A whitespace-only password is compared against the stored hash on both enable and disable: the
// right one is accepted and spends nothing; a wrong one is answered AUTHENTICATION_FAILED,
// recorded as one credential failure, and audited once as auth_failed_pwd with user_id and
// logged_in_user (#719).
func TestHandleAccountOTPPut_WhitespacePasswordIsCompared(t *testing.T) {
	const subject = "the-subject"
	const fifteenSpaces = "               "
	const fourteenSpaces = "              "

	t.Run("enable with right whitespace-only password", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			password string
		}{
			{"15 spaces", fifteenSpaces},
			{"tab", "\t"},
			{"carriage return and line feed", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}
				user := otpTestUser(t, tc.password)

				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
				database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).Return(true, nil).Once()
				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("TryEstablishUserOTP", mock.Anything, tx, user.ID, user.Level2Generation, mock.Anything).Return(true, nil).Once()
				database.On("IncrementUserLevel2Generation", mock.Anything, tx, user.ID).Return(int64(4), nil).Once()
				database.On("ClearPendingOTPEnrollment", mock.Anything, tx, user.ID).Return(nil).Once()
				database.On("ClearUserOTPConsecutiveFailures", mock.Anything, tx, user.ID).Return(nil).Once()
				database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, user.ID).Return([]*record.RefreshToken(nil), nil).Once()
				database.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Return(user, nil).Once()
				database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, tx, user.ID).Return(nil).Once()
				database.On("ReplaceUserRecoveryCodes", mock.Anything, tx, user.ID, mock.Anything).Return(nil).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()

				rr := httptest.NewRecorder()
				HandleAccountOTPPut(database, auditLogger, credentials, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
					ServeHTTP(rr, accountOTPEnableRequest(t, subject, tc.password, currentOTPCode(t)))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Zero(t, credentials.failures)
			})
		}
	})

	t.Run("disable with right whitespace-only password", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			password string
		}{
			{"15 spaces", fifteenSpaces},
			{"tab", "\t"},
			{"carriage return and line feed", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}
				user := otpTestUser(t, tc.password)
				user.OTPEnabled = true

				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
				datamocks.ExpectRunInTransaction(database, otpDisableTx)
				database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
				database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
				database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
				database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
				database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
				database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), nil).Once()
				database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
				database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()

				rr := httptest.NewRecorder()
				HandleAccountOTPPut(database, auditLogger, credentials, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
					ServeHTTP(rr, accountOTPDisableRequest(t, subject, tc.password))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Zero(t, credentials.failures)
			})
		}
	})

	t.Run("wrong whitespace-only password is refused and charged", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			enabled   bool
			stored    string
			submitted string
		}{
			{"enable, spaces against a non-whitespace password", true, "P4ss!word", "   "},
			{"enable, 14 spaces against 15 spaces", true, fifteenSpaces, fourteenSpaces},
			{"enable, tab against 15 spaces", true, fifteenSpaces, "\t"},
			{"disable, CRLF against 15 spaces", false, fifteenSpaces, "\r\n"},
			{"disable, spaces against a non-whitespace password", false, "P4ss!word", "  "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}
				user := otpTestUser(t, tc.stored)
				user.OTPEnabled = !tc.enabled
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"user_id":        user.ID,
					"logged_in_user": subject,
				}).Return().Once()

				var req *http.Request
				if tc.enabled {
					req = accountOTPEnableRequest(t, subject, tc.submitted, currentOTPCode(t))
				} else {
					req = accountOTPDisableRequest(t, subject, tc.submitted)
				}
				rr := httptest.NewRecorder()
				HandleAccountOTPPut(database, auditLogger, credentials, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
					ServeHTTP(rr, req)

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
				assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
				assert.Equal(t, 1, credentials.failures)
			})
		}
	})
}

// Turning two-factor authentication on through the account API audits revoked_password_grants
// beside enabled_otp only when this call moved at least one password-grant refresh token from
// live to revoked (#949 decision 5).
func TestHandleAccountOTPPut_Enable_AuditsRevokedPasswordGrantsOnlyWhenTokensRevoked(t *testing.T) {
	t.Run("tokens moved from live to revoked", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		const subject = "the-subject"
		const password = "P4ss!word"
		user := otpTestUser(t, password)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
			Return(true, nil).Once()

		datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryEstablishUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation, mock.Anything).
			Return(true, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("ClearPendingOTPEnrollment", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpDisableTx, user.ID).
			Return([]*record.RefreshToken{
				{ID: 10, RefreshTokenJTI: "jti-1", FirstRefreshTokenJTI: "fam-1", Revoked: false},
			}, nil).Once()
		database.On("MarkRefreshTokenAsRevoked", mock.Anything, otpDisableTx, int64(10)).Return(true, nil).Once()
		database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, otpDisableTx, "fam-1", "two_factor_enabled").
			Return(true, nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ReplaceUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID, mock.Anything).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		var events []string
		auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventEnabledOTP) }).Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedPasswordGrants, map[string]interface{}{
			"user_id":                    user.ID,
			"reason":                     "two_factor_enabled",
			"logged_in_user":             subject,
			"revoked_refresh_token_jtis": []string{"jti-1"},
		}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventRevokedPasswordGrants) }).Once()
		auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventRecoveryCodesCreated) }).Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{audit.EventEnabledOTP, audit.EventRecoveryCodesCreated, audit.EventRevokedPasswordGrants}, events)
		auditLogger.AssertExpectations(t)
	})

	t.Run("no live password-grant tokens moved", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		const subject = "the-subject"
		const password = "P4ss!word"
		user := otpTestUser(t, password)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).
			Return(true, nil).Once()

		datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryEstablishUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation, mock.Anything).
			Return(true, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("ClearPendingOTPEnrollment", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpDisableTx, user.ID).
			Return([]*record.RefreshToken{
				{ID: 11, RefreshTokenJTI: "jti-already-revoked", FirstRefreshTokenJTI: "fam-2", Revoked: true},
			}, nil).Once()
		database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, otpDisableTx, "fam-2", "two_factor_enabled").
			Return(false, nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ReplaceUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID, mock.Anything).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRevokedPasswordGrants, mock.Anything)
		auditLogger.AssertExpectations(t)
	})
}

func TestHandleAccountOTPPut_RememberedBrowserPurgeAndAudit(t *testing.T) {
	const subject = "the-subject"
	const password = "P4ss!word"

	t.Run("disable purges remembered browsers before lowering sessions and emits authenticator_removed summary", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := otpTestUser(t, password)
		user.OTPEnabled = true

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()

		var calls []string
		datamocks.ExpectRunInTransaction(database, otpDisableTx, func(edge string) { calls = append(calls, edge) })
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).
			Return(true, nil).Run(func(mock.Arguments) { calls = append(calls, "remove") }).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).
			Return(nil).Run(func(mock.Arguments) { calls = append(calls, "reset") }).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).
			Return(false, nil).Run(func(mock.Arguments) { calls = append(calls, "delete-codes") }).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).
			Return(int64(1), nil).Run(func(mock.Arguments) { calls = append(calls, "increment") }).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).
			Return(int64(2), nil).Run(func(mock.Arguments) { calls = append(calls, "purge-browsers") }).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).
			Return(nil).Run(func(mock.Arguments) { calls = append(calls, "lower") }).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		}).Return().Once()
		var forgottenDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
			Run(func(args mock.Arguments) { forgottenDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"begin", "remove", "reset", "delete-codes", "increment", "purge-browsers", "lower", "commit"}, calls)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		assert.Equal(t, map[string]interface{}{
			"user_id":        user.ID,
			"reason":         audit.RememberedBrowserReasonAuthenticatorRemoved,
			"affected_count": int64(2),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": subject,
		}, forgottenDetails)
	})

	t.Run("disable with zero remembered browsers emits no browser audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := otpTestUser(t, password)
		user.OTPEnabled = true

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("disable purge failure rolls back without lowering sessions, emitting audit events, or sending notice", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		purgeErr := errors.New("purge failed")

		user := otpTestUser(t, password)
		user.OTPEnabled = true

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), purgeErr).Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, jobs), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		require.ErrorIs(t, stub.BodyErr, purgeErr)
		assert.True(t, user.OTPEnabled)
		database.AssertNotCalled(t, "LowerUserSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, jobs.jobs)
	})

	t.Run("disable deadlock rerun resets remembered-browser count from aborted attempt", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := otpTestUser(t, password)
		user.OTPEnabled = true

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		datamocks.ExpectRunInTransactionRerun(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Twice()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Twice()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Twice()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Twice()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Twice()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(3), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(0), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Twice()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Twice()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("disable commit failure emits no audit events and no notice", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		commitErr := errors.New("commit failed")

		user := otpTestUser(t, password)
		user.OTPEnabled = true

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		datamocks.ExpectRunInTransactionThenFail(database, otpDisableTx, commitErr)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(2), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()

		rr := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, jobs), admitEveryClient, admitEveryClient).
			ServeHTTP(rr, accountOTPDisableRequest(t, subject, password))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, jobs.jobs)
	})

	t.Run("replacement purges on removal with authenticator_removed and leaves enrollment independent of purge", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := otpTestUser(t, password)
		user.OTPEnabled = true

		// Step 1: Remove existing authenticator -> purges browsers and emits authenticator_removed.
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(database, otpDisableTx)
		database.On("TryRemoveUserOTP", mock.Anything, otpDisableTx, user.ID, user.Level2Generation).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpDisableTx, user.ID).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, otpDisableTx, user.ID).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, otpDisableTx, user.ID).Return(int64(2), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, otpDisableTx, user.ID).Return(int64(1), nil).Once()
		database.On("LowerUserSessions", mock.Anything, otpDisableTx, user.ID, "pwd", record.ACRLevel2Optional).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpDisableTx, user.ID).Return(user, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(&record.User{ID: user.ID, Enabled: true}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDisabledOTP, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, map[string]interface{}{
			"user_id":        user.ID,
			"reason":         audit.RememberedBrowserReasonAuthenticatorRemoved,
			"affected_count": int64(1),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": subject,
		}).Return().Once()

		rrDisable := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rrDisable, accountOTPDisableRequest(t, subject, password))
		require.Equal(t, http.StatusOK, rrDisable.Code, rrDisable.Body.String())

		// Step 2: Re-enroll replacement authenticator -> must NOT call DeleteRememberedBrowsersByUserID or emit another browser event.
		reenrollUser := otpTestUser(t, password)
		reenrollUser.Level2Generation = 2
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(reenrollUser, nil).Once()
		database.On("TryConsumeUserOTPStep", mock.Anything, (*sql.Tx)(nil), reenrollUser.ID, mock.Anything).Return(true, nil).Once()
		enableTx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, enableTx)
		database.On("TryEstablishUserOTP", mock.Anything, enableTx, reenrollUser.ID, int64(2), mock.Anything).Return(true, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, enableTx, reenrollUser.ID).Return(int64(3), nil).Once()
		database.On("ClearPendingOTPEnrollment", mock.Anything, enableTx, reenrollUser.ID).Return(nil).Once()
		database.On("ClearUserOTPConsecutiveFailures", mock.Anything, enableTx, reenrollUser.ID).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, enableTx, reenrollUser.ID).Return(nil).Once()
		database.On("ReplaceUserRecoveryCodes", mock.Anything, enableTx, reenrollUser.ID, mock.Anything).Return(nil).Once()
		database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, enableTx, reenrollUser.ID).Return([]*record.RefreshToken(nil), nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, enableTx, reenrollUser.ID).Return(reenrollUser, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), reenrollUser.ID).Return(reenrollUser, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()

		rrEnable := httptest.NewRecorder()
		HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient).
			ServeHTTP(rrEnable, accountOTPEnableRequest(t, subject, password, currentOTPCode(t)))
		require.Equal(t, http.StatusOK, rrEnable.Code, rrEnable.Body.String())

		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		database.AssertNumberOfCalls(t, "DeleteRememberedBrowsersByUserID", 1)
		auditLogger.AssertNumberOfCalls(t, "Log", 4)
	})
}
