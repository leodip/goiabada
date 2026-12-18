package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/require"
)

func TestSignInIdentifierSwitchAndPasswordRoutes(t *testing.T) {
	ctx := context.Background()
	changeSettings(t, func(s *record.Settings) {
		s.ResourceOwnerPasswordCredentialsEnabled = true
		s.SelfRegistrationEnabled = false
	})
	token, _ := createAdminClientWithToken(t)
	put := func(path string, body any, want int) string {
		t.Helper()
		resp, _ := sendAdmin(t, token, http.MethodPut, "/api/v1/admin/"+path, body)
		defer func() { _ = resp.Body.Close() }()
		text := readBody(t, resp)
		require.Equal(t, want, resp.StatusCode, text)
		return text
	}
	password := fake.Password(15)
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: strings.ToLower(fake.Email()), PasswordHash: hashTestPassword(t, password)}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(ctx, nil, user.ID) })
	const path = "settings/sign-in-identifier"
	userPath := fmt.Sprintf("users/%d/", user.ID)
	require.Contains(t, put(path, api.UpdateSettingsSignInIdentifierRequest{SignInIdentifier: "username", EmailCollection: "optional"}, 400), "handler.identifier.missing")
	require.Contains(t, put(path, api.UpdateSettingsSignInIdentifierRequest{SignInIdentifier: "username", EmailCollection: "none"}, 400), "handler.identifier.emails_remain")
	put(path, api.UpdateSettingsSignInIdentifierRequest{SignInIdentifier: "email_or_username", EmailCollection: "optional"}, 200)
	require.Contains(t, put(userPath+"email", api.UpdateUserEmailRequest{Remove: true}, 400), "handler.identifier.email_removal_requires_username")
	name := "Ana" + fake.LetterN(12)
	put(userPath+"profile", api.UpdateUserProfileRequest{Username: name}, 200)
	client := createROPCClient(t, "", true)
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, client.ID) })
	browser := createHTTPClient(t)
	check := func(input string) {
		t.Helper()
		status, body := passwordGrantAttempt(t, browser, client, input, password)
		require.Equal(t, http.StatusOK, status, body["error"])
		resp := submitPasswordForm(t, reachPasswordForm(t), input, password)
		defer func() { _ = resp.Body.Close() }()
		assertRedirect(t, resp, "/auth/level1completed")
	}
	check(user.Email)
	check(strings.ToLower(name))
	// Other tests can leave email-only users on the shared server. Set the policy
	// directly to isolate the username-only routes from those unrelated fixtures.
	changeSettings(t, func(s *record.Settings) { s.SignInIdentifier = "username"; s.EmailCollection = "optional" })
	status, body := passwordGrantAttempt(t, browser, client, user.Email, password)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
	put(userPath+"email", api.UpdateUserEmailRequest{Remove: true}, 200)
	check(strings.ToUpper(name))
	stored, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.Equal(t, user.Subject, stored.Subject)
	require.Equal(t, name, stored.Username)
	require.Empty(t, stored.Email)
}

func TestSignInIdentifierDisabledAccount(t *testing.T) {
	ctx := context.Background()
	token, _ := createAdminClientWithToken(t)
	changeSettings(t, func(s *record.Settings) {
		s.SignInIdentifier = "username"
		s.EmailCollection = "optional"
		s.SelfRegistrationEnabled = false
	})
	user := &record.User{Subject: fake.UUID(), Email: strings.ToLower(fake.Email()), GivenName: "Ana"}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(ctx, nil, user.ID) })
	put := func(part string, body any, want int) {
		t.Helper()
		resp, _ := sendAdmin(t, token, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/%s", user.ID, part), body)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, want, resp.StatusCode, readBody(t, resp))
	}
	// Neither ordering of these two administrative actions may leave Ana
	// enabled without a username, even if the email has already gone.
	path := fmt.Sprintf("/api/v1/admin/users/%d/", user.ID)
	results := sendSettingsSavesAtOnce(t, token, []settingsSectionPut{
		{"remove contact address", path + "email", api.UpdateUserEmailRequest{Remove: true}},
		{"enable account", path + "enabled", api.UpdateUserEnabledRequest{Enabled: true}},
	})
	require.Equal(t, http.StatusOK, results[0].status, string(results[0].body))
	require.Equal(t, http.StatusBadRequest, results[1].status, string(results[1].body))
	require.Contains(t, string(results[1].body), "handler.identifier.enable_username_required")
	stored, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.False(t, stored.Enabled)
	require.Empty(t, stored.Email)
	require.Empty(t, stored.Username)
	require.Equal(t, user.Subject, stored.Subject)
	require.Equal(t, "Ana", stored.GivenName)
	put("profile", api.UpdateUserProfileRequest{Username: "Ana" + fake.LetterN(12)}, 200)
	put("enabled", api.UpdateUserEnabledRequest{Enabled: true}, 200)
}
