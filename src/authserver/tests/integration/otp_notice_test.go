package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SMTP delivery order is independent of the order the changes were committed.
const (
	otpEnabledSubjectEn           = "An authenticator app was set up"
	otpDisabledSubjectEn          = "Your authenticator app was removed"
	otpDisabledByAdminSubjectEn   = "An administrator removed your authenticator app"
	recoveryCodesCreatedSubjectEn = "Your recovery codes were created"
)

func checkNoticeMail(t *testing.T, address string, codes []string, subjects ...string) {
	t.Helper()
	for _, subject := range subjects {
		messages := awaitMailWithSubject(t, address, subject, 1)
		require.Len(t, messages, 1, subject)
		assertCarriesNoLink(t, messages[0].HTML)
		assertNoCodeIn(t, messages[0].HTML, messages[0].Text, codes)
	}
}

// setUpAuthenticatorOnTheAccountPages enables two-factor authentication through the Account API, as
// the console does, requires the 200 and returns the recovery codes it answered.
func setUpAuthenticatorOnTheAccountPages(t *testing.T, accessToken string) []string {
	t.Helper()
	secret := getOTPEnrollment(t, accessToken).SecretKey
	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: passwordNoticeCurrent, OTPCode: otptest.Code(t, secret, time.Now()),
	})
	require.Equal(t, http.StatusOK, status, body)
	var enabled api.UpdateAccountOTPResponse
	require.NoError(t, json.Unmarshal([]byte(body), &enabled))
	require.Len(t, enabled.RecoveryCodes, 10)
	return enabled.RecoveryCodes
}

func TestAPIAccountOTPPut_TellsTheUserAboutTheAuthenticatorAndRecoveryCodes(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale    string
		setUp     string
		codes     string
		turnedOff string
		removed   string
	}{
		{"en", otpEnabledSubjectEn, recoveryCodesCreatedSubjectEn, otpDisabledSubjectEn, "Your recovery codes were removed"},
		{"pt-BR", "Um aplicativo autenticador foi configurado", "Seus códigos de recuperação foram criados", "Seu aplicativo autenticador foi removido", "Seus códigos de recuperação foram removidos"},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			_, u := passwordNoticeUser(t, tc.locale, true)
			accessToken := consoleAccessToken(t, u, passwordNoticeCurrent)

			codes := setUpAuthenticatorOnTheAccountPages(t, accessToken)

			checkNoticeMail(t, u.Email, codes, tc.setUp, tc.codes)

			status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
				Enabled: false, Password: passwordNoticeCurrent})
			require.Equal(t, http.StatusOK, status, body)

			checkNoticeMail(t, u.Email, codes, tc.turnedOff, tc.removed)
			assert.Len(t, sentTo(t, u.Email), 4, "one notice for each change")
		})
	}
}

// An address the account never verified is told nothing. The notice is sent after the response,
// so its absence is read once a verified user's set-up, made after it, has been told: that shows
// mail was on. The proof ordered on completion is the handler's
// TestHandleAccountOTPPut_SendsNoNoticeWhereNoneMayGo.
func TestAPIAccountOTPPut_SendsNoNoticeToAnUnverifiedAddress(t *testing.T) {
	useMailpitSMTP(t)

	_, unverified := passwordNoticeUser(t, "en", false)
	unverifiedToken := consoleAccessToken(t, unverified, passwordNoticeCurrent)
	_, verified := passwordNoticeUser(t, "en", true)
	verifiedToken := consoleAccessToken(t, verified, passwordNoticeCurrent)

	setUpAuthenticatorOnTheAccountPages(t, unverifiedToken)
	setUpAuthenticatorOnTheAccountPages(t, verifiedToken)

	require.Len(t, awaitMailWithSubject(t, verified.Email, otpEnabledSubjectEn, 1), 1,
		"the verified user is told, so mail was on")
	assert.Empty(t, sentTo(t, unverified.Email), "an unverified address is sent nothing")
}

func TestAPIUserOTPPut_TellsTheUserWhatAnAdministratorRemoved(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale       string
		subject      string
		advice       string
		codesRemoved string
	}{
		{"en", otpDisabledByAdminSubjectEn, "If you weren't expecting it, contact your administrator.", "An administrator removed your recovery codes"},
		{"fr", "Un administrateur a supprimé votre application d’authentification",
			"Si vous ne vous y attendiez pas, contactez votre administrateur.", ""},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			user := adminNoticeUser(t, tc.locale, "the-hash")
			user.OTPEnabled = true
			user.OTPSecretEncrypted = encryptOTPSecretForTest(t, newOTPSecretForTest(t, user.Email))
			require.NoError(t, database.UpdateUser(context.Background(), nil, user))

			var codes []string
			if tc.codesRemoved != "" {
				codes = giveRecoveryCodes(t, user.ID)
			}
			removeAuthenticatorAsAdministrator(t, user.ID)

			messages := awaitMailWithSubject(t, user.Email, tc.subject, 1)
			require.Len(t, messages, 1, "the account's address is told exactly once")
			assert.Equal(t, tc.subject, messages[0].Subject)
			assert.Contains(t, messages[0].HTML, tc.advice)
			assertCarriesNoLink(t, messages[0].HTML)
			assertNoCodeIn(t, messages[0].HTML, messages[0].Text, codes)
			if tc.codesRemoved != "" {
				checkNoticeMail(t, user.Email, codes, tc.codesRemoved)
				assert.Len(t, sentTo(t, user.Email), 2)
			} else {
				assert.Len(t, sentTo(t, user.Email), 1, "no set was deleted")
			}
		})
	}
}

// signInSettingUpAnAuthenticator signs user in at a level 3 client, setting up an authenticator on
// the code step, and returns the recovery codes the next page shows.
func signInSettingUpAnAuthenticator(t *testing.T, client *record.Client, redirectURI *record.RedirectURI,
	user *record.User, password string) []string {
	t.Helper()
	httpClient, setupPage, otpURL := startOTPCeremony(t, client, redirectURI, user, password, "")
	secret := getOTPSecretFromEnrollmentPage(t, setupPage)
	accepted := authenticateWithOTP(t, httpClient, otpURL, setupPage, otptest.Code(t, secret, time.Now()))
	_ = setupPage.Body.Close()
	location := assertRedirect(t, accepted, "/auth/recovery-codes")
	_ = accepted.Body.Close()
	page := loadPage(t, httpClient, location)
	defer func() { _ = page.Body.Close() }()
	require.Equal(t, http.StatusOK, page.StatusCode)
	codes := recoveryCodesOnPage(t, page)
	require.Len(t, codes, 10)
	return codes
}

// level3NoticeUser is a user with no authenticator, signing in at a level 3 client, with the
// address verified or not and the locale given.
func level3NoticeUser(t *testing.T, locale string, verified bool) (*record.Client, *record.RedirectURI, *record.User, string) {
	t.Helper()
	client, redirectURI, user, password, _ := createLevel2MandatoryUser(t, false)
	user.Email = plusAddress()
	user.EmailVerified = verified
	user.Locale = locale
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))
	return client, redirectURI, user, password
}

func TestOTPCeremony_SettingUpAnAuthenticatorDuringTheSignInTellsTheUser(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale  string
		subject string
		codes   string
	}{
		{"en", otpEnabledSubjectEn, recoveryCodesCreatedSubjectEn},
		{"de", "Eine Authenticator-App wurde eingerichtet", "Ihre Wiederherstellungscodes wurden erstellt"},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			client, redirectURI, user, password := level3NoticeUser(t, tc.locale, true)

			codes := signInSettingUpAnAuthenticator(t, client, redirectURI, user, password)

			checkNoticeMail(t, user.Email, codes, tc.subject, tc.codes)
			assert.Len(t, sentTo(t, user.Email), 2)
		})
	}
}

// A sign-in that sets up an authenticator for an unverified address tells it nothing, read once a
// verified user's set-up, made after it, has been told.
func TestOTPCeremony_SettingUpAnAuthenticatorSendsNothingToAnUnverifiedAddress(t *testing.T) {
	useMailpitSMTP(t)

	client, redirectURI, unverified, unverifiedPassword := level3NoticeUser(t, "en", false)
	verifiedClient, verifiedRedirectURI, verified, verifiedPassword := level3NoticeUser(t, "en", true)

	signInSettingUpAnAuthenticator(t, client, redirectURI, unverified, unverifiedPassword)
	signInSettingUpAnAuthenticator(t, verifiedClient, verifiedRedirectURI, verified, verifiedPassword)

	require.Len(t, awaitMailWithSubject(t, verified.Email, otpEnabledSubjectEn, 1), 1,
		"the verified user is told, so mail was on")
	assert.Empty(t, sentTo(t, unverified.Email), "an unverified address is sent nothing")
}
