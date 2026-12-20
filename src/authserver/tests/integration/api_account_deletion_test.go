package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// POST /api/v1/account/deletion was retired in #1278 in favor of the Delete Account card on the
// authserver. This file keeps the shared user/OTP helpers used by sibling tests, asserts the
// retired route returns 404, and exercises the end-to-end Delete Account card notice language and
// token revocation.

const accountDeletionPath = "/api/v1/account/deletion"

// deletionUserPassword is the password every user here signs in with.
const deletionUserPassword = "Del3te!My-Account"

// consoleSignInUser creates an enabled user with a verified address, deletionUserPassword and the
// manage-account permission, as every user created through the server holds it. The user is deleted
// when the test ends, unless the test deleted them first.
func consoleSignInUser(t *testing.T, locale string) *record.User {
	t.Helper()
	hash := hashTestPassword(t, deletionUserPassword)
	user := &record.User{
		Subject: fake.UUID(), Enabled: true, Email: uniqueEmail("deleting@account.test"), EmailVerified: true,
		GivenName: "Dana", FamilyName: "Deleting", PasswordHash: hash, Locale: locale,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
	return user
}

// userExists reports whether the user's row is still there.
func userExists(t *testing.T, userID int64) bool {
	t.Helper()
	user, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	return user != nil
}

// assertTokenRefused checks that accessToken no longer reaches the Account API.
func assertTokenRefused(t *testing.T, accessToken string) {
	t.Helper()
	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/profile", accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the deleted user's token is refused right after")
	var refusal api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal))
	assert.Equal(t, "INVALID_TOKEN", refusal.ErrorCode)
}

// deleteOwnAccountViaCard runs the full Hub Delete Account card journey (sign in -> GET
// /account/delete -> flow-scoped fresh authentication -> confirming POST /account/delete?flow=...)
// to delete user's own account end to end.
func deleteOwnAccountViaCard(t *testing.T, user *record.User, password string) {
	t.Helper()
	browser := createHTTPClient(t)

	hubStart := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account")
	hubLevel1 := assertRedirect(t, hubStart, "/auth/level1")
	_ = hubStart.Body.Close()
	hubBack := completeAccountCeremony(t, browser, hubLevel1, user.Email, password)
	hubPage := loadPage(t, browser, absURL(hubBack))
	require.Equal(t, http.StatusOK, hubPage.StatusCode)
	_ = hubPage.Body.Close()

	mintResp := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account/delete")
	require.Equal(t, http.StatusFound, mintResp.StatusCode)
	mintLoc := mintResp.Header.Get("Location")
	_ = mintResp.Body.Close()
	parsedMint, err := url.Parse(mintLoc)
	require.NoError(t, err)
	require.Equal(t, "/account/delete", parsedMint.Path)
	flowID := parsedMint.Query().Get("flow")
	require.NotEmpty(t, flowID)

	stepResp := loadPage(t, browser, absURL(mintLoc))
	level1Loc := assertRedirect(t, stepResp, "/auth/level1")
	_ = stepResp.Body.Close()

	returnedLoc := completeAccountCeremony(t, browser, level1Loc, user.Email, password)
	confirmPage := loadPage(t, browser, absURL(returnedLoc))
	require.Equal(t, http.StatusOK, confirmPage.StatusCode)
	_ = confirmPage.Body.Close()

	postDel := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/delete?flow="+url.QueryEscape(flowID), url.Values{
		"confirmIdentifier": {user.Email},
	}, "")
	require.Equal(t, http.StatusSeeOther, postDel.StatusCode)
	assert.Equal(t, "/account/deleted", postDel.Header.Get("Location"))
	_ = postDel.Body.Close()
}

func TestAPIAccountDeletion_RetiredRouteReturns404(t *testing.T) {
	user := consoleSignInUser(t, "en")
	accessToken := trustedFirstPartyAccountToken(t, user, deletionUserPassword)

	resp, _ := sendAdmin(t, accessToken, http.MethodPost, accountDeletionPath, map[string]any{})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.True(t, userExists(t, user.ID))
}

func TestAccountDeleteCard_TellsTheUserInTheirLanguageAndRevokesTokens(t *testing.T) {
	restoreAccountCardSettings(t)
	useMailpitSMTP(t)
	user := consoleSignInUser(t, "pt-BR")
	accessToken := trustedFirstPartyAccountToken(t, user, deletionUserPassword)

	deleteOwnAccountViaCard(t, user, deletionUserPassword)

	assert.False(t, userExists(t, user.ID))
	assertTokenRefused(t, accessToken)
	messages := awaitMailTo(t, user.Email)
	require.Len(t, messages, 1)
	assert.Equal(t, "Sua conta foi excluída", messages[0].Subject)
	assertCarriesNoLink(t, messages[0].HTML)
}
