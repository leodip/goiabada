package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/typedcode"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// otpEnrollmentLifetime is how long an enrollment the server has issued stays usable: the window
// in which GET /api/v1/account/otp/enrollment keeps answering with the same seed, and in which PUT
// /api/v1/account/otp will still accept a passcode generated from it.
//
// Fifteen minutes, against the five that the three other pending-credential pairs on the users
// table use. Those time a code that arrives by email or SMS and is typed straight in, about a
// minute's work. This times installing an authenticator app, scanning a QR code and reading a
// passcode off it, which a first-time enroller can plausibly exceed, and the refusal would land
// after they had already scanned (#247).
const otpEnrollmentLifetime = 15 * time.Minute

// maxOTPRequestBodyBytes bounds the PUT's body, which is read whole because it is parsed twice:
// once into the request and once as a raw object, to see whether the caller sent a secretKey at
// all. A legitimate body here is a few hundred bytes.
const maxOTPRequestBodyBytes = 64 * 1024

// livePendingEnrollmentKeyURL returns the otpauth:// URL of the enrollment this server last issued
// the user, or "" when there is none to honour: no ciphertext, no issue time, or an issue time
// before staleBefore.
//
// The stored ciphertext is the whole key URL rather than the bare base32 seed, so a repeat call
// answers with a byte-identical QR image and the seed comes off the URL wherever it is needed.
//
// staleBefore is passed in rather than computed here because the same instant has to reach
// TryInstallPendingOTPEnrollment, whose WHERE clause draws the same line with a strict "issued
// before". A reader and a compare-and-set writer disagreeing about the boundary would produce a
// value this function calls dead and the database refuses to replace, which is a wedged endpoint
// rather than a stale seed.
//
// A ciphertext that will not decrypt is an error rather than a "none". Reporting none would send
// the caller down the minting path, where that same conditional UPDATE declines to replace a value
// that is not yet stale, so the request would answer 200 with a seed that was never stored and
// that the PUT could therefore never accept (#247).
func livePendingEnrollmentKeyURL(dataCipher *encryption.DataCipher, user *record.User, staleBefore time.Time) (string, error) {
	if len(user.OTPEnrollmentSecretEncrypted) == 0 || !user.OTPEnrollmentIssuedAt.Valid {
		return "", nil
	}
	if user.OTPEnrollmentIssuedAt.Time.Before(staleBefore) {
		return "", nil
	}
	return dataCipher.Decrypt(user.OTPEnrollmentSecretEncrypted)
}

// writeLostOTPChange answers an enable or a disable whose compare-and-set matched nothing, from what
// the user's row shows now (#471 decision 2). The authenticator was no longer as the request read
// it, so nothing was written. OTP now in the state the request wanted is the 400 a request arriving
// a moment later would have got, OTP_ALREADY_ENABLED or OTP_NOT_ENABLED. The account gone is the 404
// NOT_FOUND such a request would have got too: each of the three endpoints answers it for a user
// missing when it starts (#796 decision 3). Anything else, an enable and a disable landing in
// between or an authenticator replaced under a disable, is 409 CONCURRENT_UPDATE. Nothing is
// audited: no enable or disable happened.
//
// Shared by the account API's two branches and the administrator's disable, which is why it takes
// the narrow reader rather than either handler's port.
func writeLostOTPChange(w http.ResponseWriter, r *http.Request, database userByIDReader, userID int64,
	wantEnabled bool) {

	current, err := database.GetUserByID(r.Context(), nil, userID)
	if err != nil {
		writeInternalServerError(w, r, err)
		return
	}
	if current == nil {
		writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
		return
	}
	if current.OTPEnabled == wantEnabled {
		if wantEnabled {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
		} else {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil), "OTP_NOT_ENABLED", http.StatusBadRequest)
		}
		return
	}
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
}

// userByIDReader is the one read writeLostOTPChange makes.
type userByIDReader interface {
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// accountOTPDatabase is what the account OTP endpoints need: the caller's user row, the pending
// enrolment this file issues and installs, and the OTP credential lifecycle it hands them to.
//
// It embeds otpcredential.Database because enabling, disabling and verifying all run through that
// package rather than through writes of this file's own; the three methods named here are the ones
// these two endpoints call themselves (#387).
type accountOTPDatabase interface {
	otpcredential.Database

	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryInstallPendingOTPEnrollment(ctx context.Context, tx *sql.Tx, userID int64, secretEncrypted []byte,
		issuedAt time.Time, staleBefore time.Time) (bool, error)
}

// HandleAccountOTPEnrollmentGet - GET /api/v1/account/otp/enrollment
func HandleAccountOTPEnrollmentGet(
	database accountOTPDatabase,
	otpSecretGenerator OTPSecretGenerator,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// Load user
		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// If already enabled, cannot enroll
		if user.OTPEnabled {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
			return
		}

		// Answer with the enrollment this user already has pending, and mint one only when
		// there is none. That single rule is what makes the endpoint idempotent, and
		// idempotence is the whole of it: minting on every call replaced the seed behind a
		// QR code the user had already scanned, so every passcode they then read off it was
		// checked against a secret they were never shown. #242 closed exactly that at the
		// browser ceremony and it was still live here, for the admin console and for every
		// third-party caller (#247).
		//
		// Minting also became a write rather than a hand-out. Before this, the server never
		// learned which authenticator it had issued: the PUT matched the submitted code
		// against the secret the same request carried and then stored that value, so a
		// caller could enroll a seed the server had never generated.
		now := time.Now().UTC()
		staleBefore := now.Add(-otpEnrollmentLifetime)

		keyURL, err := livePendingEnrollmentKeyURL(dataCipher, user, staleBefore)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if keyURL == "" {
			// The generator hands back the otpauth:// URL alone, and the QR image and the
			// base32 secret below are both derived from it, so there is one value to store
			// and no second copy that could disagree with it.
			settings, ok := reqctx.SettingsFrom(r.Context())
			if !ok {
				writeInternalServerError(w, r, reqctx.ErrNoSettings)
				return
			}
			keyURL, err = otpSecretGenerator.GenerateKeyURL(signinmethods.AccountLabel(settings, user), settings.AppName)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}

			secretEncrypted, enrollErr := dataCipher.Encrypt(keyURL)
			if enrollErr != nil {
				writeInternalServerError(w, r, enrollErr)
				return
			}

			installed, enrollErr := database.TryInstallPendingOTPEnrollment(r.Context(), nil, user.ID, secretEncrypted, now, staleBefore)
			if enrollErr != nil {
				writeInternalServerError(w, r, enrollErr)
				return
			}
			if !installed {
				// Losing the compare-and-set is an ordinary outcome, not a failure: another
				// request for this user installed an enrollment between the read above and
				// this write, or the user finished enrolling in between. Returning the seed
				// that was NOT stored would hand out a QR code the PUT can never accept, so
				// the row is read back and the winner's value answered instead. Two
				// concurrent calls then agree on one enrollment, which is the reason the
				// install is conditional at all.
				user, enrollErr = database.GetUserByID(r.Context(), nil, user.ID)
				if enrollErr != nil {
					writeInternalServerError(w, r, enrollErr)
					return
				}
				if user == nil {
					writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
					return
				}
				if user.OTPEnabled {
					writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
					return
				}

				keyURL, enrollErr = livePendingEnrollmentKeyURL(dataCipher, user, staleBefore)
				if enrollErr != nil {
					writeInternalServerError(w, r, enrollErr)
					return
				}
				if keyURL == "" {
					// Neither this call nor a winner holds one, with OTP still off. Nothing
					// the caller did produces this: the write's predicate and the read above
					// draw the expiry line at the same instant, so it means the row moved in
					// a way this handler cannot account for. Answering 200 with an
					// unstored seed is the one thing that must not happen here.
					writeInternalServerError(w, r, errs.New("no live pending OTP enrollment after the upsert, with OTP still disabled"))
					return
				}
			}
		}

		base64Image, err := otp.RenderQRCodeImage(keyURL)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		secretKey, err := otp.SecretFromKeyURL(keyURL)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		resp := api.AccountOTPEnrollmentResponse{Base64Image: base64Image, SecretKey: secretKey}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// admittedBy runs guard over the request and reports whether it let the request through. When it
// does not, the guard has written its own refusal, which the caller answers unchanged.
func admittedBy(guard func(http.Handler) http.Handler, w http.ResponseWriter, r *http.Request) bool {
	admitted := false
	guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { admitted = true })).ServeHTTP(w, r)
	return admitted
}

// HandleAccountOTPPut - PUT /api/v1/account/otp
//
// requireConsoleClient is the route guard of the console-only Account API operations,
// RequireAdminConsoleClient. The handler runs it over an enable alone, once the body parses,
// because the route also answers a disable, which any client may send with the password (#943
// decision 2). requireNoRememberedBrowser is RequireNoRememberedBrowser, run immediately after
// requireConsoleClient on every parsed request (enable or disable) so ineligible clients still
// receive 403 CLIENT_NOT_ALLOWED first while remembered-browser or malformed-amr grants are
// challenged before secretKey, user lookup, password verification or failure charges (#1171
// decision 3).
func HandleAccountOTPPut(
	database accountOTPDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	requireConsoleClient func(http.Handler) http.Handler,
	requireNoRememberedBrowser func(http.Handler) http.Handler,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// Decode request body twice: once as a raw object, to see which field names the
		// caller actually sent, and once into the request itself.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOTPRequestBodyBytes))
		if err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		var rawFields map[string]json.RawMessage
		if unmarshalErr := json.Unmarshal(body, &rawFields); unmarshalErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		var req api.UpdateAccountOTPRequest
		reqErr := json.Unmarshal(body, &req)

		// Turning two-factor authentication on is the admin console's alone, as handing out the
		// setup key is: another client's enable is answered by the console-client guard itself, its
		// 403 CLIENT_NOT_ALLOWED and insufficient_scope challenge, so no other application finishes
		// an enrolment the user began on the Account page and is answered its recovery codes (#943
		// decision 2). Immediately behind it on any parsed body (enable or disable),
		// RequireNoRememberedBrowser challenges remembered-browser or malformed-amr grants with
		// 401 INSUFFICIENT_USER_AUTHENTICATION ahead of secretKey, user lookup and password
		// verification (#1171 decision 3). A body that does not parse says nothing of what it asked
		// for, and is refused below as before.
		if reqErr == nil {
			if req.Enabled && !admittedBy(requireConsoleClient, w, r) {
				return
			}
			if !admittedBy(requireNoRememberedBrowser, w, r) {
				return
			}
		}

		// This endpoint no longer accepts a secret from its caller, and a request still
		// carrying one is refused rather than quietly ignored. The server now issues the
		// enrollment at GET /api/v1/account/otp/enrollment, records it, and enrolls that
		// value and no other, so a secretKey in this body can only mean the caller believes
		// it is choosing which authenticator is installed. It is not, and silence would
		// leave it believing it had (#247).
		//
		// The refusal is on the field's presence, not on its value: nothing here sets
		// DisallowUnknownFields, so dropping the field from the struct alone would have been
		// silently backward compatible, which is the outcome this exists to avoid. Testing
		// the raw object is also what makes "secretKey": null and a non-string secretKey
		// refuse the same way a string does.
		//
		// It runs ahead of the user load and the password check because it is a statement
		// about the shape of the request rather than about who sent it, and an integrator
		// upgrading needs to see the reason rather than a password failure. Only the
		// console-client refusal of an enable above comes before it: that call is not another
		// client's to make, however it is shaped.
		if _, sent := rawFields["secretKey"]; sent {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPSecretKeyNotAccepted, nil), "SECRET_KEY_NOT_ACCEPTED", http.StatusBadRequest)
			return
		}

		if reqErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Load user
		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Verify password for both enable and disable operations
		if req.Password == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}
		if !passwordhash.Verify(user.PasswordHash, req.Password) {
			// The one branch here that is a guess at the password, and so the only one that
			// spends the budget shared with PUT /api/v1/account/password and writes
			// auth_failed_pwd (#719 decision 6). The empty check above compares nothing, and the
			// enable branch's wrong code and replay below are deliberately unbounded: only the
			// admin console's own client reaches the enable, and its token is the one handed the
			// seed that code is checked against, at GET /api/v1/account/otp/enrollment, so
			// guessing the code gains nothing that asking for it would not (#247, #943 decision
			// 2). This check is what guards disabling OTP, which takes no code at all and which
			// any client may send (#113, #219).
			credentialFailures.RecordCredentialFailure(r)
			auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})

			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}

		// The set of recovery codes an enable created, answered once; a disable answers none.
		var recoveryCodes []string

		// The account's address is told of a change that committed, so a user whose authenticator
		// someone else set up or removed learns of it (#724). Each branch defers the notice as soon
		// as its change has committed, so it is handed off after the response, the success or the
		// error a failed read for it answers. It goes to the user's row as the change's own
		// transaction read it under its lock, not as read before the password was checked. The
		// set-up notice mentions the recovery codes and carries none of them. The notifier sends
		// only with SMTP on and to a verified address. A change refused, lost to a concurrent one or
		// rolled back returns before its branch defers anything, and tells nobody.

		// Branch by operation
		if req.Enabled {
			// Enable OTP
			if user.OTPEnabled {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
				return
			}
			if strings.TrimSpace(req.OTPCode) == "" {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeRequired, nil), "OTP_CODE_REQUIRED", http.StatusBadRequest)
				return
			}

			// OTP code must be 6 digits, read in any script as ASCII ones (#662 decision 9), and
			// untrimmed, so a space around it is refused here as it always was.
			otpCode := typedcode.Digits(req.OTPCode)
			if len(otpCode) != 6 {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeInvalid, nil), "INVALID_OTP_CODE", http.StatusBadRequest)
				return
			}
			for i := 0; i < 6; i++ {
				if otpCode[i] < '0' || otpCode[i] > '9' {
					writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeInvalid, nil), "INVALID_OTP_CODE", http.StatusBadRequest)
					return
				}
			}

			// The seed this code is checked against is the one the server issued at GET
			// /api/v1/account/otp/enrollment and recorded on the user row, never one the
			// caller names. That is the whole of the fix: before it, the code was matched
			// against the secret the request carried and that same value was then stored, so
			// the server enrolled whatever it was handed and never learned what it had
			// issued (#247).
			//
			// No live enrollment refuses the request rather than falling back to anything.
			// A partially migrated or rolled back deployment therefore fails closed:
			// enrolling stops working, which is the safe direction, instead of accepting a
			// secret from the wire again.
			now := time.Now().UTC()
			keyURL, verifyErr := livePendingEnrollmentKeyURL(dataCipher, user, now.Add(-otpEnrollmentLifetime))
			if verifyErr != nil {
				writeInternalServerError(w, r, verifyErr)
				return
			}
			if keyURL == "" {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPEnrollmentNotPending, nil), "OTP_ENROLLMENT_NOT_PENDING", http.StatusBadRequest)
				return
			}

			pendingSecret, verifyErr := otp.SecretFromKeyURL(keyURL)
			if verifyErr != nil {
				writeInternalServerError(w, r, verifyErr)
				return
			}

			// A replayed code must be indistinguishable from a wrong one to the caller, so
			// both branches below write this same body (#111).
			incorrectOTPCode := i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil)

			// VerifySupplied rather than VerifyStored, because this code is checked against
			// the seed the server issued and recorded and not against an enrolled
			// authenticator: its claim names no authenticator state, and OTP can only be off
			// here, since the OTP_ALREADY_ENABLED check above refuses an enable when it is
			// on (#111 decision 10).
			verified, verifyErr := otpcredential.VerifySupplied(r.Context(), database, user, pendingSecret,
				otpCode, now)
			if verifyErr != nil {
				writeInternalServerError(w, r, verifyErr)
				return
			}
			switch verified.Outcome {
			case otpcredential.OutcomeReplayed:
				// The claim matches no row for an account deleted after this request read it, too.
				// That is no replay: the account gone is the 404 a request arriving a moment later
				// would get, with nothing audited (#796 decision 3). A replay on an account still
				// there is answered as a wrong code, as below.
				current, readErr := database.GetUserByID(r.Context(), nil, user.ID)
				if readErr != nil {
					writeInternalServerError(w, r, readErr)
					return
				}
				if current == nil {
					writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
					return
				}
				// No EventAuthFailedOTP beside it, unlike the browser sites: this endpoint
				// emits nothing when a code is simply wrong, and enabling OTP is not an
				// authentication ceremony. Decision 5 puts the replay event alongside the
				// existing failure event, and here there is none. That is why the verification
				// reports an outcome and leaves the audit set to each caller (#387 decision 4).
				auditLogger.Log(r.Context(), audit.EventOTPCodeReplayDetected, map[string]interface{}{
					"user_id":        user.ID,
					"step":           verified.Step,
					"logged_in_user": subject,
				})
				writeLocalizedError(w, r, incorrectOTPCode, "INVALID_OTP_CODE", http.StatusBadRequest)
				return
			case otpcredential.OutcomeWrong:
				writeLocalizedError(w, r, incorrectOTPCode, "INVALID_OTP_CODE", http.StatusBadRequest)
				return
			case otpcredential.OutcomeClockAhead:
				// A code from the next step, which a fast device clock produces and one guess in a
				// million lands on: during setup (where the user holds the key) it is answered with
				// a code of its own and a message to check the device's time, and audited with
				// reason clock_ahead, unlike an ordinary wrong code here. Nothing was claimed, so
				// the user's next code still enables (#142, #950).
				auditLogger.Log(r.Context(), audit.EventAuthFailedOTP, map[string]interface{}{
					"user_id":        user.ID,
					"logged_in_user": subject,
					"reason":         audit.AuthFailedOTPClockAhead,
				})
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.OTPClockAhead, nil),
					"OTP_CLOCK_AHEAD", http.StatusBadRequest)
				return
			}

			// The seed's encryption at rest, the authenticator's write and the OTP configuration
			// generation's advance commit together, so there is no state in which the
			// authenticator is on and no session knows (#242 decision 2). The returned
			// generation is discarded here: only the browser ceremony, which captured the
			// pre-enrollment value earlier in the same ceremony, has a use for it. The recovery
			// codes created with the authenticator are answered below and nowhere else: this
			// response is the one time they are shown (#257 decisions 1 and 8).
			established, establishErr := otpcredential.Establish(r.Context(), database, dataCipher, user, pendingSecret)
			if establishErr != nil {
				writeInternalServerError(w, r, establishErr)
				return
			}
			if !established.Established {
				// The authenticator is no longer as this request read it, so nothing was
				// stored; the passcode's step stays spent, as for a failed enable (#111).
				writeLostOTPChange(w, r, database, user.ID, true)
				return
			}
			defer notifier.Send(r, accountnotice.OTPEnabled, accountnotice.To(established.Current))

			auditLogger.Log(r.Context(), audit.EventEnabledOTP, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})
			// Beside the enable, after the commit, and naming nothing of the codes (#257 decision 10).
			if len(established.RecoveryCodes) > 0 {
				auditLogger.Log(r.Context(), audit.EventRecoveryCodesCreated, map[string]interface{}{
					"user_id":        user.ID,
					"logged_in_user": subject,
				})
			}
			// Beside the enable, after the commit, only when this call moved a password-grant
			// refresh token from live to revoked (#949 decision 5).
			if len(established.RevokedPasswordGrants.RevokedRefreshTokenJTIs) > 0 {
				revocation.LogRevokedPasswordGrants(r.Context(), auditLogger, user.ID,
					revocation.ReasonTwoFactorEnabled, subject, established.RevokedPasswordGrants)
			}
			recoveryCodes = established.RecoveryCodes
		} else {
			// Disable OTP
			if !user.OTPEnabled {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil), "OTP_NOT_ENABLED", http.StatusBadRequest)
				return
			}

			removed, removeErr := otpcredential.Remove(r.Context(), database, user)
			if removeErr != nil {
				writeInternalServerError(w, r, removeErr)
				return
			}
			if !removed.Removed {
				writeLostOTPChange(w, r, database, user.ID, false)
				return
			}
			defer notifier.Send(r, accountnotice.OTPDisabled, accountnotice.To(removed.Current))

			auditLogger.Log(r.Context(), audit.EventDisabledOTP, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})
			if removed.RecoveryCodesDeleted {
				auditLogger.Log(r.Context(), audit.EventRecoveryCodesDeleted, map[string]interface{}{
					"user_id":        user.ID,
					"logged_in_user": subject,
				})
			}
			rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
				UserID:        user.ID,
				Reason:        audit.RememberedBrowserReasonAuthenticatorRemoved,
				AffectedCount: removed.ForgottenRememberedBrowserCount,
				ActorSource:   audit.RememberedBrowserActorSourceSelf,
				LoggedInUser:  subject,
			})
		}

		// Nothing to flag on the caller's own session. Both branches above advanced
		// users.otp_config_generation inside the transaction that changed the authenticator,
		// which covers EVERY session of this user in one statement.
		//
		// What stood here read the caller's own sid claim, looked that one session up, set a
		// boolean on it and discarded both the read error and the write error. It therefore
		// reached at most one session, and none at all for a token with no sid claim, so a
		// user who enabled OTP through this endpoint left their other live sessions asserting
		// acr: urn:goiabada:level2_optional with amr: ["pwd"] for an authenticator they now
		// had (#242, parts 1.2 and 1.3).

		// Get updated user and respond
		updated, err := database.GetUserByID(r.Context(), nil, user.ID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if updated == nil {
			// Deleted after the change committed: what the change did stands, its events and
			// notice above, and there is no account left to answer with (#796 decision 3).
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		resp := api.UpdateAccountOTPResponse{User: *apimapping.ToUserResponse(updated), RecoveryCodes: recoveryCodes}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
