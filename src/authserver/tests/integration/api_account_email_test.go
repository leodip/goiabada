package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/testutil/mailpit"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getUserAccessTokenWithAccountScopeEmail(t *testing.T) (string, *record.User) {
	scope := "openid profile email " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	return createUserAccessTokenWithScope(t, scope)
}

// accountEmailPassword is the password every user in this file is given, since the email change
// requires it (#404).
const accountEmailPassword = "Corr3ct!Pass"

// givePassword sets a user's password through the narrow write, so nothing else the fixture
// stored is written back.
func givePassword(t *testing.T, user *record.User, password string) {
	t.Helper()
	hash, err := passwordhash.Hash(password)
	require.NoError(t, err)
	require.NoError(t, database.SetUserPasswordHash(context.Background(), nil, user.ID, hash))
}

// accountEmailUserWithPassword is a user holding an account-scoped token and a known password.
func accountEmailUserWithPassword(t *testing.T) (string, *record.User) {
	t.Helper()
	accessToken, user := getUserAccessTokenWithAccountScopeEmail(t)
	givePassword(t, user, accountEmailPassword)
	return accessToken, user
}

func TestAPIAccountEmailPut_Success(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	// New random email (<= 60 chars total)
	local := strings.ToLower(fake.LetterN(8))
	newEmail := local + "@example.com"

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"
	resp := makeAPIRequest(t, "PUT", url, accessToken,
		api.UpdateAccountEmailRequest{Email: newEmail, CurrentPassword: accountEmailPassword})
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updateResp api.UpdateUserResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)
	assert.Equal(t, u.ID, updateResp.User.ID)
	assert.Equal(t, u.Email, updateResp.User.Email, "current address stays unchanged until confirmed")
	assert.Equal(t, u.EmailVerified, updateResp.User.EmailVerified)
	assert.Equal(t, newEmail, updateResp.User.PendingEmail)

	// Verify persisted changes
	updatedUser, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	require.NotNil(t, updatedUser)
	assert.Equal(t, u.Email, updatedUser.Email)
	assert.Equal(t, u.EmailVerified, updatedUser.EmailVerified)
	assert.True(t, updatedUser.PendingEmail.Valid)
	assert.Equal(t, newEmail, updatedUser.PendingEmail.String)
	assert.NotEmpty(t, updatedUser.EmailVerificationCodeEncrypted)
	assert.True(t, updatedUser.EmailVerificationCodeIssuedAt.Valid)

	// Verify the verification code was mailed to the pending address, and nothing to the current one.
	sent := awaitMailTo(t, newEmail)
	require.Len(t, sent, 1)
	assert.Contains(t, sent[0].Subject, "Email verification")
	assert.Contains(t, sent[0].HTML, "Hello "+newEmail+",")
	assert.Empty(t, sentTo(t, u.Email), "asking sends nothing to the current address")
}

func TestAPIAccountEmailPut_SMTPNotEnabled(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.SMTPEnabled = false
	})

	accessToken, u := accountEmailUserWithPassword(t)
	newEmail := strings.ToLower(fake.LetterN(8)) + "@example.com"

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"
	resp := makeAPIRequest(t, "PUT", url, accessToken,
		api.UpdateAccountEmailRequest{Email: newEmail, CurrentPassword: accountEmailPassword})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	assert.Equal(t, "SMTP_NOT_ENABLED", errResp.ErrorCode)
	assert.Equal(t, "SMTP is not enabled", errResp.ErrorDescription)

	persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, u.Email, persisted.Email)
	assert.False(t, persisted.PendingEmail.Valid)
}

func TestAPIAccountEmailPut_ValidationErrors(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, _ := accountEmailUserWithPassword(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"

	// Empty email
	resp1 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountEmailRequest{Email: "", CurrentPassword: accountEmailPassword})
	defer func() { _ = resp1.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp1.StatusCode)
	var err1 api.ErrorResponse
	_ = json.NewDecoder(resp1.Body).Decode(&err1)
	assert.Equal(t, "Please enter an email address.", err1.ErrorDescription)

	// Invalid format
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountEmailRequest{Email: "invalid-email", CurrentPassword: accountEmailPassword})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var err2 api.ErrorResponse
	_ = json.NewDecoder(resp2.Body).Decode(&err2)
	assert.Equal(t, "Please enter a valid email address.", err2.ErrorDescription)

	// Too long: over 254 characters, the longest SMTP carries (#632)
	resp3 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountEmailRequest{Email: uniqueAddressOfLength(255), CurrentPassword: accountEmailPassword})
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp3.StatusCode)
	var err3 api.ErrorResponse
	_ = json.NewDecoder(resp3.Body).Decode(&err3)
	assert.Equal(t, "The email address cannot exceed a maximum length of 254 characters.", err3.ErrorDescription)

	// A local part over 64 characters, which RFC 5321 section 4.5.3.1.1 refuses (#632)
	resp4 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountEmailRequest{Email: uniqueLocalPartOfLength(65) + "@example.com", CurrentPassword: accountEmailPassword})
	defer func() { _ = resp4.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp4.StatusCode)
	var err4 api.ErrorResponse
	_ = json.NewDecoder(resp4.Body).Decode(&err4)
	assert.Equal(t, "Please enter a valid email address.", err4.ErrorDescription)
}

// TestAPIAccountEmailPut_AnAddressAtTheLimits is the boundary beside the refusals above: the
// person's own change stores a pending address of 254 characters, and one with 64 before the @ (#632).
func TestAPIAccountEmailPut_AnAddressAtTheLimits(t *testing.T) {
	useMailpitSMTP(t)
	for _, tc := range []struct{ name, email string }{
		{"254 characters", uniqueAddressOfLength(254)},
		{"a local part of 64 characters", uniqueLocalPartOfLength(64) + "@example.com"},
	} {
		newEmail := tc.email
		t.Run(""+tc.name, func(t *testing.T) {
			accessToken, u := accountEmailUserWithPassword(t)

			url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"
			resp := makeAPIRequest(t, "PUT", url, accessToken,
				api.UpdateAccountEmailRequest{Email: newEmail, CurrentPassword: accountEmailPassword})
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

			updatedUser, err := database.GetUserByID(context.Background(), nil, u.ID)
			require.NoError(t, err)
			require.NotNil(t, updatedUser)
			assert.Equal(t, u.Email, updatedUser.Email)
			assert.True(t, updatedUser.PendingEmail.Valid)
			assert.Equal(t, newEmail, updatedUser.PendingEmail.String)
		})
	}
}

// TestAPIAccountEmailPut_TakenAddressIsAcceptedAsPending pins decision 6 over real HTTP: asking
// for an address another account holds answers 200 with pendingEmail set and mails the code,
// without revealing that the address is already registered and without moving either account.
func TestAPIAccountEmailPut_TakenAddressIsAcceptedAsPending(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	// Create another user with a known email
	otherEmail := "existing_" + strings.ToLower(fake.LetterN(6)) + "@example.com"
	otherUser := &record.User{Email: otherEmail, Enabled: true, Subject: fake.UUID()}
	err := database.CreateUser(context.Background(), nil, otherUser)
	require.NoError(t, err)
	defer func() { _ = database.DeleteUser(context.Background(), nil, otherUser.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"
	resp := makeAPIRequest(t, "PUT", url, accessToken,
		api.UpdateAccountEmailRequest{Email: otherEmail, CurrentPassword: accountEmailPassword})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var updateResp api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&updateResp))
	assert.Equal(t, u.Email, updateResp.User.Email)
	assert.Equal(t, otherEmail, updateResp.User.PendingEmail)

	sent := awaitMailTo(t, otherEmail)
	require.Len(t, sent, 1)
}

func TestAPIAccountEmailPut_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"

	// No token
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	body1, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, string(body1), "Access token required.")

	// Insufficient scope (a client-credentials token whose scope no route grants)
	tok := createClientCredentialsTokenWithoutRouteScope(t)
	resp2 := makeAPIRequest(t, "PUT", url, tok, api.UpdateAccountEmailRequest{Email: "a@example.com"})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp2.StatusCode)
	body2, _ := io.ReadAll(resp2.Body)
	assert.Contains(t, string(body2), "Insufficient scope.")
}

func TestAPIAccountEmailPut_InvalidRequestBody(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, _ := getUserAccessTokenWithAccountScopeEmail(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"

	// Invalid JSON (no body)
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Invalid request body", errResp.ErrorDescription)
}

// TestAPIAccountEmailPut_AWrongPasswordIsRefusedAndChangesNothing is #404 decision 3, over real
// HTTP: a wrong password is refused 400 AUTHENTICATION_FAILED before the address is looked at,
// and the row is unchanged.
func TestAPIAccountEmailPut_AWrongPasswordIsRefusedAndChangesNothing(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"

	otherEmail := "existing_" + strings.ToLower(fake.LetterN(6)) + "@example.com"
	otherUser := &record.User{Email: otherEmail, Enabled: true, Subject: fake.UUID()}
	require.NoError(t, database.CreateUser(context.Background(), nil, otherUser))
	defer func() { _ = database.DeleteUser(context.Background(), nil, otherUser.ID) }()

	for _, address := range []string{strings.ToLower(fake.LetterN(8)) + "@example.com", otherEmail, "invalid-email"} {
		resp := makeAPIRequest(t, "PUT", url, accessToken,
			api.UpdateAccountEmailRequest{Email: address, CurrentPassword: "Wr0ng!Pass"})
		var errResp api.ErrorResponse
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		_ = resp.Body.Close()

		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, address)
		assert.Equal(t, "AUTHENTICATION_FAILED", errResp.ErrorCode, address)
		assert.Equal(t, "That password isn't right. Try again.", errResp.ErrorDescription, address)
	}

	persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, u.Email, persisted.Email, "a refused change writes nothing")
	assert.False(t, persisted.PendingEmail.Valid)
}

// TestAPIAccountEmailPut_AnEmptyPasswordIsAValidationError is #404 decision 3 and #719: a
// request that carries an omitted or empty password is refused 400 VALIDATION_ERROR, whereas a
// whitespace-only password is compared and refused 400 AUTHENTICATION_FAILED when it does not
// match the stored password.
func TestAPIAccountEmailPut_AnEmptyPasswordIsAValidationError(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"

	for _, body := range []interface{}{
		map[string]string{"email": strings.ToLower(fake.LetterN(8)) + "@example.com"},
		api.UpdateAccountEmailRequest{Email: strings.ToLower(fake.LetterN(8)) + "@example.com", CurrentPassword: ""},
	} {
		resp := makeAPIRequest(t, "PUT", url, accessToken, body)
		var errResp api.ErrorResponse
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		_ = resp.Body.Close()

		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "Current password is required.", errResp.ErrorDescription)
	}

	wsResp := makeAPIRequest(t, "PUT", url, accessToken,
		api.UpdateAccountEmailRequest{Email: strings.ToLower(fake.LetterN(8)) + "@example.com", CurrentPassword: "  "})
	var wsErr api.ErrorResponse
	_ = json.NewDecoder(wsResp.Body).Decode(&wsErr)
	_ = wsResp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, wsResp.StatusCode)
	assert.Equal(t, "AUTHENTICATION_FAILED", wsErr.ErrorCode)
	assert.Equal(t, "That password isn't right. Try again.", wsErr.ErrorDescription)

	persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, u.Email, persisted.Email, "a refused change writes nothing")
	assert.False(t, persisted.PendingEmail.Valid)
}

// TestAPIAccountEmailPut_ResubmittingTheCurrentAddressKeepsItVerified is #404 decision 10 and #947:
// the address the account already has, in any case and with surrounding spaces, answers 200 with
// the user as stored and writes nothing, keeping both the verified flag and any pending change.
func TestAPIAccountEmailPut_ResubmittingTheCurrentAddressKeepsItVerified(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)
	verified, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	verified.EmailVerified = true
	require.NoError(t, database.UpdateUser(context.Background(), nil, verified))

	// Put a pending change in place first, then re-submit the current address.
	pending := strings.ToLower(fake.LetterN(10)) + "@example.com"
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"
	askResp := makeAPIRequest(t, "PUT", url, accessToken,
		api.UpdateAccountEmailRequest{Email: pending, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	before, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	require.True(t, before.EmailVerified)
	require.True(t, before.PendingEmail.Valid)

	resp := makeAPIRequest(t, "PUT", url, accessToken,
		api.UpdateAccountEmailRequest{Email: "  " + strings.ToUpper(before.Email) + " ", CurrentPassword: accountEmailPassword})
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	var updateResp api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&updateResp))
	assert.Equal(t, before.Email, updateResp.User.Email)
	assert.True(t, updateResp.User.EmailVerified)
	assert.Equal(t, pending, updateResp.User.PendingEmail)

	after, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, before.Email, after.Email)
	assert.True(t, after.EmailVerified, "re-saving the address must not clear its verified flag")
	assert.Equal(t, pending, after.PendingEmail.String, "submitting the current address leaves a pending change pending")
	assert.Equal(t, before.UpdatedAt, after.UpdatedAt, "nothing was written")
}

// awaitMailTo returns every message Goiabada has sent to an address, once at least one has
// arrived or afterResponseWait has run out, for the caller to refuse an empty result.
func awaitMailTo(t *testing.T, to string) []mailpit.Message {
	t.Helper()

	client := mailpit.New(mailpitURL)
	deadline := time.Now().Add(afterResponseWait)
	for {
		summaries, err := client.List()
		require.NoError(t, err)
		messages := []mailpit.Message{}
		for _, summary := range summaries {
			for _, addr := range summary.To {
				if strings.EqualFold(addr.Address, to) {
					message, err := client.Message(summary.ID)
					require.NoError(t, err)
					messages = append(messages, message)
					break
				}
			}
		}
		if len(messages) > 0 || time.Now().After(deadline) {
			return messages
		}
		time.Sleep(afterResponsePoll)
	}
}

// TestAPIAccountEmailPut_MailsVerificationCodeGreetingThePendingAddress pins decisions 7, 8 and 15
// over real SMTP: asking mails a verification code in the user's locale to the pending address,
// greeting that address rather than the account's name or current address, sends nothing to the
// previous address, and asking again for a corrected address mails it immediately despite the
// resend cooldown.
func TestAPIAccountEmailPut_MailsVerificationCodeGreetingThePendingAddress(t *testing.T) {
	useMailpitSMTP(t)

	for _, tc := range []struct {
		locale   string
		subject  string
		greeting string
	}{
		{"en", "Email verification - code ", "Hello "},
		{"pt-BR", "Verificação de e-mail - código ", "Olá "},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			accessToken, u := accountEmailUserWithPassword(t)
			stored, err := database.GetUserByID(context.Background(), nil, u.ID)
			require.NoError(t, err)
			stored.GivenName = "Ana"
			stored.FamilyName = "Silva"
			stored.Locale = tc.locale
			stored.EmailVerified = true
			require.NoError(t, database.UpdateUser(context.Background(), nil, stored))
			previous := stored.Email
			firstPending := strings.ToLower(fake.LetterN(12)) + "@example.com"
			secondPending := strings.ToLower(fake.LetterN(12)) + "@example.com"

			url := appConfig.AuthServer.BaseURL + "/api/v1/account/email"
			resp := makeAPIRequest(t, "PUT", url, accessToken,
				api.UpdateAccountEmailRequest{Email: firstPending, CurrentPassword: accountEmailPassword})
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			messages := awaitMailTo(t, firstPending)
			require.Len(t, messages, 1)
			mail := messages[0]
			assert.True(t, strings.HasPrefix(mail.Subject, tc.subject), "subject = %q", mail.Subject)
			assert.Contains(t, mail.HTML, tc.greeting+firstPending+",")
			assert.NotContains(t, mail.HTML+mail.Text+mail.Subject, "Ana")
			assert.NotContains(t, mail.HTML+mail.Text+mail.Subject, "Silva")
			assert.NotContains(t, strings.ToLower(mail.HTML+mail.Text+mail.Subject), previous)
			assert.Empty(t, sentTo(t, previous), "asking sends no notice to the previous address")

			// Asking again inside the 5-minute cooldown mails the replacement pending address at once.
			resp2 := makeAPIRequest(t, "PUT", url, accessToken,
				api.UpdateAccountEmailRequest{Email: secondPending, CurrentPassword: accountEmailPassword})
			_ = resp2.Body.Close()
			require.Equal(t, http.StatusOK, resp2.StatusCode)

			messages2 := awaitMailTo(t, secondPending)
			require.Len(t, messages2, 1)
			assert.Contains(t, messages2[0].HTML, tc.greeting+secondPending+",")
			assert.Empty(t, sentTo(t, previous))
		})
	}
}

// sentTo returns what Mailpit holds for an address now, without waiting.
func sentTo(t *testing.T, to string) []mailpit.Summary {
	t.Helper()

	summaries, err := mailpit.New(mailpitURL).List()
	require.NoError(t, err)
	matched := []mailpit.Summary{}
	for _, summary := range summaries {
		for _, addr := range summary.To {
			if strings.EqualFold(addr.Address, to) {
				matched = append(matched, summary)
			}
		}
	}
	return matched
}
