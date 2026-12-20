package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The recovery-code and lockout notices over real SMTP (#724, #737). A sign-in with a recovery code
// tells the account's verified address how many unused codes are left, as a number in one wording
// for every count, from the notice's built-in definition (#818 decision 4). A new set of recovery codes
// made on the Account pages tells it. The wrong code that disables the authenticator, after 100 in
// a row, tells it, once per lockout. Each arrives once, in the user's language, with no link and no
// code. An address the account never verified is told nothing.

const (
	recoveryCodeUsedSubjectEn      = "A recovery code was used to sign in"
	recoveryCodesReplacedSubjectEn = "Your recovery codes were replaced"
	otpLockoutSubjectEn            = "Your authenticator was disabled after too many wrong codes"
)

// enrolledNoticeUser is a user with an authenticator and a set of recovery codes, signing in at a
// level 3 client, with a plus address, verified or not, and the locale given. It returns the codes.
func enrolledNoticeUser(t *testing.T, locale string, verified bool) (*record.Client, *record.RedirectURI,
	*record.User, string, string, []string) {
	t.Helper()
	client, redirectURI, user, password, secret := createLevel2MandatoryUser(t, true)
	user.Email = plusAddress()
	user.EmailVerified = verified
	user.Locale = locale
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))
	return client, redirectURI, user, password, secret, giveRecoveryCodes(t, user.ID)
}

// assertNoCodeIn asserts that none of codes appears in the message.
func assertNoCodeIn(t *testing.T, html, text string, codes []string) {
	t.Helper()
	for _, code := range codes {
		assert.NotContains(t, html+text, code, "the notice carries no recovery code")
	}
}

func TestRecoveryCode_SigningInTellsTheUserHowManyCodesAreLeft(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale   string
		subject  string
		lang     string
		left     string
		advice   string
		fallback string
	}{
		{"en", recoveryCodeUsedSubjectEn, "en", "Unused recovery codes left: 9.",
			"If it was you, check your sign-in methods and get a new set of recovery codes in your account settings if needed.", "in place of your second sign-in method"},
		{"es-MX", "Se ha usado un código de recuperación para iniciar sesión", "es", "Códigos de recuperación sin usar restantes: 9.",
			"Si has sido tú, revisa tus métodos de inicio de sesión y obtén un nuevo conjunto de códigos de recuperación en la configuración de tu cuenta si lo necesitas.", "en lugar de tu segundo método de inicio de sesión"},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			client, redirectURI, user, password, _, codes := enrolledNoticeUser(t, tc.locale, true)

			_, resp, _ := recoveryCodeSignInTo(t, client, redirectURI, user, password, codes[0])
			assertRedirect(t, resp, "/auth/completed")
			_ = resp.Body.Close()

			messages := awaitMailTo(t, user.Email)
			require.Len(t, messages, 1, "the account's address is told exactly once")
			assert.Equal(t, tc.subject, messages[0].Subject)
			title, lang, text := readEmail(t, messages[0])
			assert.Equal(t, tc.subject, title, "the title is the subject")
			assert.Equal(t, tc.lang, lang)
			assert.Contains(t, text, tc.fallback)
			assert.Contains(t, text, tc.left, "the notice says how many unused codes are left")
			assert.Contains(t, text, tc.advice, "the advice holds for any count")
			assertCarriesNoLink(t, messages[0].HTML)
			assertNoCodeIn(t, messages[0].HTML, messages[0].Text, codes)
		})
	}
}

// The last code gives the codes left as 0, in the same wording, and a user with no name is greeted
// by their address (#818 decision 15) where the notice read "Hello ," before.
func TestRecoveryCode_SigningInWithTheLastCodeSaysNoneAreLeft(t *testing.T) {
	useMailpitSMTP(t)

	client, redirectURI, user, password, _, codes := enrolledNoticeUser(t, "en", true)
	user.GivenName, user.MiddleName, user.FamilyName = "", "", ""
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))
	for _, code := range codes[1:] {
		require.True(t, claimRecoveryCodeForTest(t, user.ID, code))
	}

	_, resp, _ := recoveryCodeSignInTo(t, client, redirectURI, user, password, codes[0])
	assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()

	messages := awaitMailTo(t, user.Email)
	require.Len(t, messages, 1)
	_, _, text := readEmail(t, messages[0])
	assert.True(t, strings.HasPrefix(text, "Hello "+user.Email+",\n"), "greeted by the address: %q", text)
	assert.Contains(t, text, "Unused recovery codes left: 0.")
	assert.Contains(t, text, "If it was you, check your sign-in methods and get a new set of recovery codes in your account settings if needed.")
	assert.NotContains(t, text, "no unused recovery codes left", "the wording does not change with the count")
}

// A refused recovery code, and a sign-in for an unverified address, tell nothing. Their absence is
// read once a verified user's sign-in, made after them, has been told: that shows mail was on.
func TestRecoveryCode_SendsNothingWhereNoneMayGo(t *testing.T) {
	useMailpitSMTP(t)

	client, redirectURI, refusedUser, refusedPassword, _, _ := enrolledNoticeUser(t, "en", true)
	_, resp, _ := recoveryCodeSignInTo(t, client, redirectURI, refusedUser, refusedPassword, "0000-0000-0000-0000-0000-0000")
	assertRecoveryCodeRefused(t, resp)

	unverifiedClient, unverifiedRedirect, unverified, unverifiedPassword, _, unverifiedCodes := enrolledNoticeUser(t, "en", false)
	_, resp, _ = recoveryCodeSignInTo(t, unverifiedClient, unverifiedRedirect, unverified, unverifiedPassword, unverifiedCodes[0])
	assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()

	verifiedClient, verifiedRedirect, verified, verifiedPassword, _, verifiedCodes := enrolledNoticeUser(t, "en", true)
	_, resp, _ = recoveryCodeSignInTo(t, verifiedClient, verifiedRedirect, verified, verifiedPassword, verifiedCodes[0])
	assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()

	require.Len(t, awaitMailWithSubject(t, verified.Email, recoveryCodeUsedSubjectEn, 1), 1,
		"the verified user is told, so mail was on")
	assert.Empty(t, sentTo(t, refusedUser.Email), "a refused code tells nothing")
	assert.Empty(t, sentTo(t, unverified.Email), "an unverified address is sent nothing")
}

// consoleNoticeUser creates a user with passwordNoticeCurrent, the given locale and verified flag,
// and signs them into the admin console once for an account-scoped console token (avoiding
// passwordNoticeUser's extra thrown-away sign-in ceremony on a second client).
func consoleNoticeUser(t *testing.T, locale string, verified bool) (string, *record.User) {
	t.Helper()
	ctx := context.Background()
	u := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         plusAddress(),
		EmailVerified: verified,
		GivenName:     fake.FirstName(),
		FamilyName:    fake.LastName(),
		Locale:        locale,
		PasswordHash:  hashTestPassword(t, passwordNoticeCurrent),
	}
	require.NoError(t, database.CreateUser(ctx, nil, u))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, u.ID) })
	assignPermissionToUser(t, u.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
	return trustedFirstPartyAccountToken(t, u, passwordNoticeCurrent), u
}

func TestAPIAccountRecoveryCodesPost_TellsTheUserANewSetWasMade(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale     string
		subject    string
		sentence   string
		app, codes string
	}{
		{"en", recoveryCodesReplacedSubjectEn, "Your previous recovery codes no longer work, used or not.", otpEnabledSubjectEn, recoveryCodesCreatedSubjectEn},
		{"it", "I tuoi codici di recupero sono stati sostituiti", "I codici di recupero precedenti non funzionano più, usati o no.", "È stata configurata un'app di autenticazione", "I tuoi codici di recupero sono stati creati"},
		{"id-ID", "Kode pemulihan Anda telah diganti", "Kode pemulihan Anda sebelumnya tidak lagi berlaku, baik yang sudah digunakan maupun belum.", "Aplikasi autentikator telah disiapkan", "Kode pemulihan Anda telah dibuat"},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			accessToken, u := consoleNoticeUser(t, tc.locale, true)
			oldCodes := setUpAuthenticatorOnTheAccountPages(t, accessToken)

			status, body := postRecoveryCodes(t, accessToken)
			require.Equal(t, http.StatusOK, status, string(body))
			var created api.CreateAccountRecoveryCodesResponse
			require.NoError(t, json.Unmarshal(body, &created))
			require.Len(t, created.RecoveryCodes, 10)

			replaced := awaitMailWithSubject(t, u.Email, tc.subject, 1)
			require.Len(t, replaced, 1, "the account's address is told exactly once")
			assert.Contains(t, replaced[0].HTML, tc.sentence)
			assertCarriesNoLink(t, replaced[0].HTML)
			assertNoCodeIn(t, replaced[0].HTML, replaced[0].Text, append(oldCodes, created.RecoveryCodes...))
			checkNoticeMail(t, u.Email, oldCodes, tc.app, tc.codes)
			assert.Len(t, sentTo(t, u.Email), 3, "both setup notices and the replacement")
		})
	}
}

// A new set refused (sending a password field), and one for an unverified address, tell nothing, read
// once a verified user's new set, made after them, has been told.
func TestAPIAccountRecoveryCodesPost_SendsNothingWhereNoneMayGo(t *testing.T) {
	useMailpitSMTP(t)

	refusedToken, refused := consoleNoticeUser(t, "en", true)
	setUpAuthenticatorOnTheAccountPages(t, refusedToken)
	resp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+recoveryCodesURL, refusedToken, map[string]any{"password": passwordNoticeCurrent})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	unverifiedToken, unverified := consoleNoticeUser(t, "en", false)
	setUpAuthenticatorOnTheAccountPages(t, unverifiedToken)
	status, body := postRecoveryCodes(t, unverifiedToken)
	require.Equal(t, http.StatusOK, status, string(body))

	verifiedToken, verified := consoleNoticeUser(t, "en", true)
	setUpAuthenticatorOnTheAccountPages(t, verifiedToken)
	status, body = postRecoveryCodes(t, verifiedToken)
	require.Equal(t, http.StatusOK, status, string(body))

	require.Len(t, awaitMailWithSubject(t, verified.Email, recoveryCodesReplacedSubjectEn, 1), 1,
		"the verified user is told, so mail was on")
	for _, message := range messagesTo(t, refused.Email) {
		assert.NotEqual(t, recoveryCodesReplacedSubjectEn, message.Subject, "a refused new set tells nothing")
	}
	assert.Empty(t, sentTo(t, unverified.Email), "an unverified address is sent nothing")
}

// The wrong code that disables the authenticator tells the user, once: the right code refused
// after it, against an authenticator already disabled, tells nothing more. The recovery-code
// sign-in the notice points to comes after, and its own notice shows the mail that went before it
// has arrived.
func TestAuthOTP_TheRefusalThatDisablesTheAuthenticatorTellsTheUserOnce(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale         string
		subject        string
		recoverySignIn string
		advice         string
	}{
		{"en", otpLockoutSubjectEn, recoveryCodeUsedSubjectEn, "Sign in with another of your sign-in methods, if you have one, or a recovery code."},
		{"fr", "Votre application d’authentification a été bloquée après trop de codes erronés",
			"Un code de récupération a été utilisé pour vous connecter", "Connectez-vous avec une autre méthode de connexion si vous en avez une, ou avec un code de récupération."},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			client, redirectURI, user, password, secret, codes := enrolledNoticeUser(t, tc.locale, true)
			// Seeded one short of the limit through the count's own statement, since reaching it
			// through the form would take 99 refusals behind the otp rate tier.
			for i := 0; i < record.OTPConsecutiveFailureLimit-1; i++ {
				disabled, err := database.IncrementUserOTPConsecutiveFailures(context.Background(), nil, user.ID,
					user.Level2Generation)
				require.NoError(t, err)
				require.False(t, disabled)
			}

			httpClient, otpPage, otpURL := startOTPCeremony(t, client, redirectURI, user, password, "")
			right := otptest.Code(t, secret, time.Now())
			refused := authenticateWithOTP(t, httpClient, otpURL, otpPage, wrongCodeBeside(right))
			_ = otpPage.Body.Close()
			assertOTPRefused(t, refused)
			refusedAgain := authenticateWithOTP(t, httpClient, otpURL, refused, right)
			_ = refused.Body.Close()
			assertOTPRefused(t, refusedAgain)
			_ = refusedAgain.Body.Close()

			_, resp, _ := recoveryCodeSignInTo(t, client, redirectURI, user, password, codes[0])
			assertRedirect(t, resp, "/auth/completed")
			_ = resp.Body.Close()
			require.Len(t, awaitMailWithSubject(t, user.Email, tc.recoverySignIn, 1), 1,
				"the recovery-code sign-in after the lockout is told")

			lockout := awaitMailWithSubject(t, user.Email, tc.subject, 1)
			require.Len(t, lockout, 1, "the lockout is told exactly once")
			assert.Contains(t, lockout[0].HTML, tc.advice, "the notice says to sign in with a recovery code")
			assertCarriesNoLink(t, lockout[0].HTML)
			assert.Len(t, messagesTo(t, user.Email), 2, "the lockout and the recovery-code sign-in, nothing more")
		})
	}
}

func TestRecoveryCode_LockoutTellsTheUserOnce(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	client, redirect, user, password, _, codes := enrolledNoticeUser(t, "en", true)
	// Start one failure short without waiting for the 15-minute windows.
	require.NoError(t, database.RunInTransaction(t.Context(), func(tx *sql.Tx) error {
		if _, err := database.GetUserByIDForUpdate(t.Context(), tx, user.ID); err != nil {
			return err
		}
		for range 99 {
			disabled, err := database.IncrementUserRecoveryCodeConsecutiveFailures(t.Context(), tx, user.ID)
			if err != nil {
				return err
			}
			assert.False(t, disabled)
		}
		return nil
	}))
	for _, code := range []string{"wrong", codes[0]} {
		_, resp, _ := recoveryCodeSignInTo(t, client, redirect, user, password, code)
		assertRecoveryCodeRefused(t, resp)
	}
	assert.Equal(t, 10, unusedRecoveryCodesForTest(t, user.ID))
	assert.Len(t, recoveryCodeEventsFor(t, audit.EventRecoveryCodesDisabled, user.ID), 1)
	assert.Len(t, recoveryCodeEventsFor(t, audit.EventAuthFailedRecoveryCode, user.ID), 2)
	require.Len(t, awaitMailWithSubject(t, user.Email, "Your recovery codes were disabled", 1), 1)
}
