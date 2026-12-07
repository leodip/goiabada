package integration

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The account-wide failure budget is shared by the password grant and the sign-in form: 100 failed
// sign-ins an hour for one account, the one budget that applies with the rate limiter switch off, as
// this tier runs. Only a wrong guess spends it. A right password refused at the grant, here because
// the user has two-factor authentication, spends nothing however often an app retries it, and the
// user's browser sign-in stays open; wrong passwords at the grant are refused once the budget is
// spent, at the grant and at the form alike (#908 decisions 1 and 3). Each half has a user of its
// own, so neither spends a budget another test reads.

// accountWideFailureBudget is the account-wide tier's size, 100 failures an hour, written out from
// the environment variables reference rather than read from the server.
const accountWideFailureBudget = 100

// pastTheBudget is how many attempts past accountWideFailureBudget a half sends. The budget is a
// rate that decays with its window, so an hour boundary crossed mid-run can admit an attempt or two
// more than the budget; a few more than that still shows the budget spent, or not.
const pastTheBudget = 5

// tooManyAttemptsMessage is the page the sign-in form shows when the account's budget is spent.
const tooManyAttemptsMessage = "Too many requests have come from this browser, or for this account, in a short " +
	"time. Please wait a few minutes and try again."

// passwordGrantAttempt sends one password grant for username and password through client, over
// httpClient, and returns the status and the JSON body.
func passwordGrantAttempt(t *testing.T, httpClient *http.Client, client *record.Client, username, password string) (
	int, map[string]interface{}) {
	t.Helper()

	status, body, err := concurrentTokenPost(httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type": {"password"},
		"client_id":  {client.ClientIdentifier},
		"username":   {username},
		"password":   {password},
		"scope":      {"openid"},
	})
	require.NoError(t, err, "password grant failed at the transport level")
	return status, body
}

// submitPasswordForm posts email and password to the sign-in form f reached, and returns the
// response for the caller to read and close.
func submitPasswordForm(t *testing.T, f *passwordFormSubmission, email, password string) *http.Response {
	t.Helper()

	form := url.Values{"email": {email}, "password": {password}, "ceremonyId": {f.ceremonyID}}
	req, err := http.NewRequest(http.MethodPost, f.pwdURL, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", f.pwdURL)
	req.Header.Set("Origin", appConfig.AuthServer.BaseURL)

	resp, err := f.httpClient.Do(req)
	require.NoError(t, err)
	return resp
}

// Takes >1 s on server engines (~2.3 s on SQL Server; ~0.3 s on SQLite) because it sends 210
// sequential /auth/token/ requests to verify the server's fixed 100/hour account-wide failure
// budget without weakening the boundary check or changing server code (#1056).
func TestROPC_AccountWideLimit_SpentOnlyByAWrongPassword(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ResourceOwnerPasswordCredentialsEnabled = true })

	client := createROPCClient(t, "", true)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	t.Run("a two-factor user's right password, refused at the grant past the budget, leaves the sign-in form open", func(t *testing.T) {
		password := fake.Password(12)
		passwordHashed := hashTestPassword(t, password)
		user := &record.User{
			Subject:            fake.UUID(),
			Enabled:            true,
			Email:              strings.ToLower(fake.Email()),
			PasswordHash:       passwordHashed,
			OTPEnabled:         true,
			OTPSecretEncrypted: encryptOTPSecretForTest(t, "JBSWY3DPEHPK3PXP"),
		}
		require.NoError(t, database.CreateUser(context.Background(), nil, user))
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

		httpClient := createHTTPClient(t)
		for attempt := 1; attempt <= accountWideFailureBudget+pastTheBudget; attempt++ {
			status, body := passwordGrantAttempt(t, httpClient, client, user.Email, password)
			require.Equal(t, http.StatusBadRequest, status,
				"attempt %d: a right password refused for two-factor authentication spends no budget, so it is "+
					"never answered 429: %v", attempt, body)
			require.Equal(t, "invalid_grant", body["error"], "attempt %d", attempt)
			require.Equal(t, "Resource owner password credentials grant is not available for accounts with "+
				"two-factor authentication enabled. Please use the authorization code flow instead.",
				body["error_description"], "attempt %d", attempt)
		}

		resp := submitPasswordForm(t, reachPasswordForm(t), user.Email, password)
		defer func() { _ = resp.Body.Close() }()
		assertRedirect(t, resp, "/auth/level1completed")
	})

	t.Run("a user's wrong passwords at the grant spend the budget, and then the sign-in form refuses the account", func(t *testing.T) {
		password := fake.Password(12)
		user := createROPCUser(t, password)
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
		wrongPassword := "not-" + password

		httpClient := createHTTPClient(t)
		for attempt := 1; attempt <= accountWideFailureBudget; attempt++ {
			status, body := passwordGrantAttempt(t, httpClient, client, user.Email, wrongPassword)
			require.Equal(t, http.StatusBadRequest, status, "attempt %d is inside the budget: %v", attempt, body)
			require.Equal(t, "invalid_grant", body["error"], "attempt %d", attempt)
			require.Equal(t, "Invalid resource owner credentials.", body["error_description"], "attempt %d", attempt)
		}

		refusedAt := 0
		var refusal map[string]interface{}
		for attempt := accountWideFailureBudget + 1; attempt <= accountWideFailureBudget+pastTheBudget; attempt++ {
			status, body := passwordGrantAttempt(t, httpClient, client, user.Email, wrongPassword)
			if status == http.StatusTooManyRequests {
				refusedAt, refusal = attempt, body
				break
			}
			require.Equal(t, http.StatusBadRequest, status, "attempt %d: %v", attempt, body)
		}
		require.NotZero(t, refusedAt, "a wrong password past the account's budget is answered 429 at the grant")
		assert.Equal(t, map[string]interface{}{
			"error":             "invalid_request",
			"error_description": "Too many requests. Please wait and try again later.",
		}, refusal)

		// The right password, at the sign-in form: the budget the grant spent is the form's too.
		resp := submitPasswordForm(t, reachPasswordForm(t), user.Email, password)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "the sign-in form refuses the account")
		doc, err := goquery.NewDocumentFromReader(resp.Body)
		require.NoError(t, err)
		assert.Contains(t, doc.Text(), tooManyAttemptsMessage)
	})
}
