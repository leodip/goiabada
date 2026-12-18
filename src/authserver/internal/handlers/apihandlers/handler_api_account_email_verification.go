package apihandlers

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/typedcode"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/personname"
)

// accountEmailVerificationDatabase is what the account email verification endpoints need: the
// caller's own user row.
type accountEmailVerificationDatabase interface {
	identifierLocks
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	TryStoreEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		issuedAt time.Time, issuedNotAfter time.Time) (bool, error)
	TryStorePendingEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string,
		pendingEmail string, codeEncrypted []byte, issuedAt time.Time, issuedNotAfter time.Time) (bool, error)
	TryVerifyUserEmail(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte) (bool, time.Time, error)
	TryConfirmPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string,
		fromVerified bool, pendingEmail string, codeEncrypted []byte) (bool, time.Time, error)
	TryDropPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, pendingEmail string,
		codeEncrypted []byte) (bool, error)
}

// emailVerificationCodeLifetime is how long an email verification code verifies, and also the
// resend cooldown for POST /api/v1/account/email/verification/send: resends are limited to one per
// lifetime, beside the rate limiter's per-account tier, which applies whatever its switch says
// (#542). Initial self-service email change requests (PUT /api/v1/account/email) mail a fresh code
// immediately regardless of the cooldown, restart the cooldown from that mail, and are bounded by
// their own 5-per-hour per-account budget (#404, #947 decision 7).
const emailVerificationCodeLifetime = 5 * time.Minute

// HandleAccountEmailVerificationSendPost - POST /api/v1/account/email/verification/send
func HandleAccountEmailVerificationSendPost(
	pageRenderer PageRenderer,
	database accountEmailVerificationDatabase,
	emailSender EmailSender,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	adminConsoleBaseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if refusal := accountEmailRefusal(settings); refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to get user by subject in email verification send (first call)"), "subject", subject)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		now := time.Now().UTC()
		if writeSendNotNeeded(w, r, user, now) {
			return
		}

		pendingEmail := user.ActivePendingEmail(now)
		if pendingEmail == "" && user.Email == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeEmailNotSet, nil))
			return
		}

		// Generate code and seal it for the address awaiting verification: sealed together with the
		// pending address when a change is pending, or bare for the current address (#947
		// decisions 3, 5, 13 and 15).
		verificationCode := generateEmailVerificationCode()
		targetEmail := user.Email
		recipientName := emailtemplate.RecipientName(personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), user.Email)
		payload := verificationCode
		if pendingEmail != "" {
			targetEmail = pendingEmail
			recipientName = pendingEmail
			payload = sealPendingEmailVerificationCode(verificationCode, pendingEmail)
		}
		encrypted, err := dataCipher.Encrypt(payload)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to encrypt verification code"))
			return
		}

		// The check above answers the common case; this write is the one that decides. It
		// stores the code only while the account still holds the address awaiting verification
		// with no code issued inside the cooldown, so of concurrent sends exactly one claims the
		// code and mails it. For the current address it also removes any lapsed pending_email in
		// the same write so the fresh date never revives it (#404, #947 decisions 3 and 4).
		issuedAt := time.Now().UTC()
		var claimed bool
		if pendingEmail != "" {
			claimed, err = database.TryStorePendingEmailVerificationCode(r.Context(), nil, user.ID, user.Email,
				pendingEmail, encrypted, issuedAt, issuedAt.Add(-emailVerificationCodeLifetime))
		} else {
			claimed, err = database.TryStoreEmailVerificationCode(r.Context(), nil, user.ID, user.Email, encrypted,
				issuedAt, issuedAt.Add(-emailVerificationCodeLifetime))
		}
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to store the verification code"), "user_id", user.ID)
			return
		}
		if !claimed {
			// Another request got there first: a send that claimed the code, a verification, or an
			// email change. Read the row again and answer what it now says.
			current, rereadErr := database.GetUserBySubject(r.Context(), nil, subject)
			if rereadErr != nil {
				writeInternalServerError(w, r, errs.Wrap(rereadErr, "Failed to get user by subject in email verification send (after a lost claim)"), "subject", subject)
				return
			}
			if current != nil && writeSendNotNeeded(w, r, current, time.Now().UTC()) {
				return
			}
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationAccountChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if pendingEmail == "" {
			user.PendingEmail = sql.NullString{}
		}
		user.EmailVerificationCodeEncrypted = encrypted
		user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: issuedAt, Valid: true}

		// A code to the current address greets the user by name (or address when unnamed); a code
		// to a pending address greets the pending address itself so an unproven mailbox learns
		// nothing about the account (#818 decisions 4 and 15, #947 decision 15).
		values := emailtemplate.Values{
			Name:   recipientName,
			Link:   adminConsoleBaseURL + "/account/email-verification",
			Code:   verificationCode,
			Expiry: emailVerificationCodeLifetime,
		}
		emailReq := r.WithContext(i18n.WithRecipientLanguage(r.Context(), user.PageLanguage, user.Locale))
		message, err := pageRenderer.RenderEmail(emailReq, emailtemplate.VerificationCode, values)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to render the verification email"), "user_id", user.ID)
			return
		}

		input := &emaildelivery.SendEmailInput{
			To:       targetEmail,
			Subject:  message.Subject,
			HTMLBody: message.HTML,
		}
		if _, err := emailSender.SendEmail(r.Context(), emaildelivery.SMTPConfigFromSettings(settings), input); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "Failed to send verification email"), "user_id", user.ID)
			return
		}

		// Audit
		auditLogger.Log(r.Context(), audit.EventSentEmailVerificationMessage, map[string]interface{}{
			"user_id":        user.ID,
			"email_digest":   hashutil.HashString(targetEmail),
			"logged_in_user": subject,
		})

		// Response
		resp := api.AccountEmailVerificationSendResponse{
			EmailVerificationSent: true,
			EmailDestination:      targetEmail,
		}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// writeSendNotNeeded answers a send the account does not need, and reports whether it did: no
// pending change with the current address already verified, or a code issued inside the cooldown.
//
// The resend cooldown is the account's, not the address's: it reads when a code was last issued
// whether or not that code is still pending. Confirming a change and verifying the current address
// both clear the code and keep this, so neither reopens a send inside the cooldown (#404, #947).
func writeSendNotNeeded(w http.ResponseWriter, r *http.Request, user *record.User, now time.Time) bool {
	if user.ActivePendingEmail(now) == "" && user.EmailVerified {
		writeJSON(w, r, http.StatusOK, api.AccountEmailVerificationSendResponse{EmailVerified: true})
		return true
	}
	if user.EmailVerificationCodeIssuedAt.Valid {
		// Rounded up, so the last partial second still answers the wait rather than reaching a
		// write whose cutoff refuses it.
		remaining := int(math.Ceil(user.EmailVerificationCodeIssuedAt.Time.Add(emailVerificationCodeLifetime).Sub(now).Seconds()))
		if remaining > 0 {
			writeJSON(w, r, http.StatusOK, api.AccountEmailVerificationSendResponse{TooManyRequests: true, WaitInSeconds: remaining})
			return true
		}
	}
	return false
}

// HandleAccountEmailVerificationPost - POST /api/v1/account/email/verification
func HandleAccountEmailVerificationPost(
	database accountEmailVerificationDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if refusal := accountEmailRefusal(settings); refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}

		var req api.VerifyAccountEmailRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		// Trimmed as before, with its digits in any script and its full-width letters read as
		// ASCII ones, so ＡＢＣＤ１２３４ is the code ABCD1234 (#662 decision 9).
		code := typedcode.DigitsAndLatin(strings.TrimSpace(req.VerificationCode))

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		now := time.Now().UTC()
		pendingEmail := user.ActivePendingEmail(now)
		if pendingEmail == "" && user.Email == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeEmailNotSet, nil))
			return
		}
		if pendingEmail == "" && user.EmailVerified {
			// Already verified and no pending email change; return current state.
			resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
			writeJSON(w, r, http.StatusOK, resp)
			return
		}

		storedPlaintext, err := dataCipher.Decrypt(user.EmailVerificationCodeEncrypted)
		if err != nil {
			// Treat as mismatch
			storedPlaintext = ""
		}

		// Constant-time, and unlike its siblings this comparison is reached on every guess:
		// the reset-password code, client secrets and HOTP all compare with
		// subtle.ConstantTimeCompare already. Uppercasing the submission keeps the
		// case-insensitive input the single-case alphabet relies on, and drops only exotic
		// Unicode foldings that no generated code can contain.
		//
		// A code proves only the address sealed with it: a pending change's sealed code is
		// accepted only while pending_email is that address, and a bare code only ever verifies
		// the current address (#947 decision 13). An empty or malformed payload opens with
		// opened=false, so it never matches an empty submission (#219).
		storedCode, sealedEmail, forPending, opened := openEmailVerificationCode(storedPlaintext)
		targetMatches := (pendingEmail != "" && forPending && sealedEmail == pendingEmail) ||
			(pendingEmail == "" && !forPending)
		codeMatches := opened && targetMatches && len(code) > 0 &&
			subtle.ConstantTimeCompare([]byte(storedCode), []byte(strings.ToUpper(code))) == 1

		if !codeMatches || !user.EmailVerificationCodeIssuedAt.Valid ||
			user.EmailVerificationCodeIssuedAt.Time.Add(emailVerificationCodeLifetime).Before(now) {

			// The only branch that is a guess against the code. A missing token, a blank
			// subject, disabled SMTP and an unknown user are refused before anything is
			// compared, so charging them would let a caller spend a budget without ever
			// attempting the credential.
			credentialFailures.RecordCredentialFailure(r)

			auditLogger.Log(r.Context(), audit.EventFailedEmailVerificationCode, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})

			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationCodeInvalid, nil), "INVALID_OR_EXPIRED_VERIFICATION_CODE", http.StatusBadRequest)
			return
		}

		codeEncrypted := user.EmailVerificationCodeEncrypted
		if pendingEmail != "" {
			// Confirm the pending email change by a narrow conditional write that moves the account
			// to pendingEmail, marks it verified, and clears pending_email, the code and any
			// outstanding reset link, keeping issued-at for the resend cooldown (#947 decisions 1,
			// 3, 6, 8 and 13).
			var updatedAt time.Time
			for attempt := 1; ; attempt++ {
				var confirmed bool
				err = withLockedIdentifiers(r.Context(), database, user.ID, func(tx *sql.Tx, _ *record.User, current *record.Settings) error {
					if refusal := accountEmailRefusal(current); refusal != nil {
						return refusal
					}
					var writeErr error
					confirmed, updatedAt, writeErr = database.TryConfirmPendingEmailChange(r.Context(), tx, user.ID,
						user.Email, user.EmailVerified, pendingEmail, codeEncrypted)

					return writeErr
				})
				var refusal *codedRefusal
				if errors.As(err, &refusal) {
					writeValidationError(w, r, refusal)
					return
				}
				if err != nil {
					if errors.Is(err, data.ErrUniqueViolation) {
						// Another account holds the pending address: retire exactly the pending
						// change whose confirmation lost, retrying once if key rotation resealed
						// the same issuance in between, and leaving any newer request and any
						// outstanding reset link untouched (#947 decision 6).
						if dropErr := dropConflictingPendingEmailChange(r.Context(), database, dataCipher,
							subject, user.ID, pendingEmail, codeEncrypted, storedPlaintext,
							user.EmailVerificationCodeIssuedAt.Time); dropErr != nil {
							writeInternalServerError(w, r, dropErr, "user_id", user.ID)
							return
						}
						writeEmailTakenOrInternalServerError(w, r, err)
						return
					}
					writeInternalServerError(w, r, err)
					return
				}
				if confirmed {
					break
				}
				// The code was right when compared and the write missed. Either a twin submission
				// already moved the account to pendingEmail (verified), which this request answers
				// without spending the failure budget or sending a second notice; or a
				// re-encryption sealed the code again mid-request, which is written once more; or
				// another request replaced or cancelled the change, which leaves the code invalid.
				current, readErr := database.GetUserBySubject(r.Context(), nil, subject)
				if readErr != nil {
					writeInternalServerError(w, r, readErr)
					return
				}
				if current != nil && current.Email == pendingEmail && current.EmailVerified {
					writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(current)})
					return
				}
				if attempt == 1 && pendingChangeCodeSealedAgain(dataCipher, current, user.Email, user.EmailVerified,
					pendingEmail, storedPlaintext, time.Now().UTC()) {
					codeEncrypted = current.EmailVerificationCodeEncrypted
					continue
				}
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationCodeInvalid, nil), "INVALID_OR_EXPIRED_VERIFICATION_CODE", http.StatusBadRequest)
				return
			}

			// What the write matched, so the notice below is decided on what the row held when
			// this request moved it.
			previousEmail := user.Email
			previousEmailVerified := user.EmailVerified
			user.Email = pendingEmail
			user.EmailVerified = true
			user.PendingEmail = sql.NullString{}
			user.EmailVerificationCodeEncrypted = nil
			user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

			auditLogger.Log(r.Context(), audit.EventUpdatedOwnEmail, map[string]interface{}{
				"user_id":        user.ID,
				"email_digest":   hashutil.HashString(pendingEmail),
				"logged_in_user": subject,
			})
			auditLogger.Log(r.Context(), audit.EventVerifiedEmail, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})

			resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
			writeJSON(w, r, http.StatusOK, resp)

			// Tell the previous address once the address has actually changed, only when that
			// address was verified and email is on, never naming the new address (#404, #947
			// decision 8).
			notifier.Send(r, accountnotice.EmailAddressChanged, accountnotice.Recipient{
				UserID:        user.ID,
				Email:         previousEmail,
				EmailVerified: previousEmailVerified,
				Name:          personname.FullName(user.GivenName, user.MiddleName, user.FamilyName),
				PageLanguage:  user.PageLanguage,
				Locale:        user.Locale,
			})
			return
		}

		// The code is spent; its issued-at stays for the resend cooldown, which would otherwise
		// let a send to an address the caller controls be followed at once by one to an address
		// they do not, once they changed to it. A narrow, conditional write: it verifies only
		// while the account holds the address it read with the ciphertext it compared still
		// pending, and writes back nothing else of the row it loaded, which could re-enable an
		// account an administrator disabled meanwhile, or put back an address a concurrent change
		// replaced (#404).
		//
		// A re-encryption that sealed the pending code again between the comparison and the write
		// makes the write miss although the code is the one compared, so a missed write is made
		// once more, with the bytes the row now holds, when the row still has the address and a
		// pending code that opens to the code just compared (#492 decision 11).
		var updatedAt time.Time
		for attempt := 1; ; attempt++ {
			var verified bool
			verified, updatedAt, err = database.TryVerifyUserEmail(r.Context(), nil, user.ID, user.Email, codeEncrypted)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
			if verified {
				break
			}
			// The code was right when compared and the write missed. Either a twin submission of
			// it verified the address first, which this request answers as that one did; or a
			// re-encryption sealed it again, which is written once more; or a new send or an email
			// change replaced it, which leaves it invalid. None was a guess, so none spends the
			// failure budget or writes a failed-code entry.
			current, err := database.GetUserBySubject(r.Context(), nil, subject)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
			if current != nil && current.EmailVerified && current.Email == user.Email {
				writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(current)})
				return
			}
			if attempt == 1 && pendingCodeSealedAgain(dataCipher, current, user.Email, storedPlaintext, time.Now().UTC()) {
				codeEncrypted = current.EmailVerificationCodeEncrypted
				continue
			}
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationCodeInvalid, nil), "INVALID_OR_EXPIRED_VERIFICATION_CODE", http.StatusBadRequest)
			return
		}
		user.EmailVerified = true
		user.EmailVerificationCodeEncrypted = nil
		if user.PendingEmail.Valid && user.PendingEmail.String == user.Email {
			user.PendingEmail = sql.NullString{}
		}
		user.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}

		auditLogger.Log(r.Context(), audit.EventVerifiedEmail, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})

		resp := api.UpdateUserResponse{User: *apimapping.ToUserResponse(user)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// pendingCodeSealedAgain reports whether current, the row read again after a verification's write
// missed, still holds email unverified with no active pending change and a pending code that opens
// to compared, the plaintext the handler just compared: the same code, sealed again by a
// re-encryption (#492 decision 11). A code a new send replaced opens to another code, and one no
// data key opens is none.
func pendingCodeSealedAgain(dataCipher *encryption.DataCipher, current *record.User, email string,
	compared string, now time.Time) bool {
	if current == nil || current.EmailVerified || current.Email != email ||
		current.ActivePendingEmail(now) != "" || len(current.EmailVerificationCodeEncrypted) == 0 {
		return false
	}
	pending, err := dataCipher.Decrypt(current.EmailVerificationCodeEncrypted)
	if err != nil || len(pending) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pending), []byte(compared)) == 1
}

// pendingChangeCodeSealedAgain reports whether current, the row read again after a pending email
// change confirmation missed, still holds email with fromVerified and active pendingEmail, and a
// sealed code that opens to compared, the exact sealed payload just compared (#492 decision 11,
// #947 decision 3).
func pendingChangeCodeSealedAgain(dataCipher *encryption.DataCipher, current *record.User, email string,
	fromVerified bool, pendingEmail string, compared string, now time.Time) bool {
	if current == nil || current.Email != email || current.EmailVerified != fromVerified ||
		current.ActivePendingEmail(now) != pendingEmail || len(current.EmailVerificationCodeEncrypted) == 0 {
		return false
	}
	pending, err := dataCipher.Decrypt(current.EmailVerificationCodeEncrypted)
	if err != nil || len(pending) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pending), []byte(compared)) == 1
}

// dropConflictingPendingEmailChange retires the specific pending email change issuance whose
// confirmation lost to ErrUniqueViolation (#947 decision 6). When the first narrow drop misses, it
// re-reads the row to tell a key-rotation reseal of the same issuance apart from a replacement (or
// an already-completed drop/cancel): a reseal keeps the same pending address, decrypted sealed
// payload and issued-at timestamp and is dropped once more, while any newer request (including one
// for the same address) is preserved untouched.
func dropConflictingPendingEmailChange(ctx context.Context, database accountEmailVerificationDatabase,
	dataCipher *encryption.DataCipher, subject string, userID int64, pendingEmail string,
	codeEncrypted []byte, comparedPlaintext string, issuedAt time.Time) error {

	for attempt := 1; ; attempt++ {
		dropped, err := database.TryDropPendingEmailChange(ctx, nil, userID, pendingEmail, codeEncrypted)
		if err != nil {
			return errs.Wrap(err, "Failed to drop pending email change after unique violation")
		}
		if dropped {
			return nil
		}
		current, err := database.GetUserBySubject(ctx, nil, subject)
		if err != nil {
			return errs.Wrap(err, "Failed to re-read user after missed pending email drop")
		}
		if !samePendingIssuanceResealed(dataCipher, current, pendingEmail, comparedPlaintext, issuedAt) {
			return nil
		}
		if attempt >= 2 {
			return errs.New("Failed to drop resealed pending email change after unique violation")
		}
		codeEncrypted = current.EmailVerificationCodeEncrypted
	}
}

// samePendingIssuanceResealed reports whether current still holds the exact pending email change
// issuance whose confirmation failed — same pending address, same issued-at timestamp, and a
// verification code ciphertext that opens to compared — differing only by ciphertext because a key
// rotation sweep resealed it in between.
func samePendingIssuanceResealed(dataCipher *encryption.DataCipher, current *record.User,
	pendingEmail string, compared string, issuedAt time.Time) bool {
	if current == nil || !current.PendingEmail.Valid || current.PendingEmail.String != pendingEmail ||
		!current.EmailVerificationCodeIssuedAt.Valid || !current.EmailVerificationCodeIssuedAt.Time.Equal(issuedAt) ||
		len(current.EmailVerificationCodeEncrypted) == 0 {
		return false
	}
	pending, err := dataCipher.Decrypt(current.EmailVerificationCodeEncrypted)
	if err != nil || len(pending) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pending), []byte(compared)) == 1
}
