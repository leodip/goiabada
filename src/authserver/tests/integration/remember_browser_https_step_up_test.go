package integration

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRememberBrowser_HTTPSLiveGrantStepUpAndLastCodeRecovery verifies live genuinely skipped
// remembered-browser grants across protected Admin settings writes, sensitive Account operations,
// abandoned step-up, renewed proof with deliberate retry, and last-recovery-code authenticator
// replacement with rejection of the old entry over the real HTTPS stack while normal builds remain
// gated closed (#1173 decision 1, slice 5).
func TestRememberBrowser_HTTPSLiveGrantStepUpAndLastCodeRecovery(t *testing.T) {
	holdOffCleanupSweep(t)
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	t.Run("protected Admin settings write challenged on live skipped grant, preserved on abandoned step-up, and succeeds on deliberate retry", func(t *testing.T) {
		changeSettings(t, func(settings *record.Settings) {
			settings.RememberBrowserEnabled = true
			settings.RememberBrowserLifetimeDays = 30
			settings.KeepSignedIn = record.KeepSignedInNever
		})

		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())
		consoleClient, consoleSecret, consoleRedirect := fx.consoleClient()

		adminUser, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		grantAuthServerPermissions(t, adminUser.ID,
			builtin.ReadSettingsPermissionIdentifier,
			builtin.ManageSettingsPermissionIdentifier,
		)
		settingsScope := "openid " +
			builtin.AuthServerResourceIdentifier + ":" + builtin.ReadSettingsPermissionIdentifier + " " +
			builtin.AuthServerResourceIdentifier + ":" + builtin.ManageSettingsPermissionIdentifier

		browser := fx.newBrowser()

		// 1. Opt in on admin-console-client over real HTTPS, sign out retaining cookie, then return
		//    with password only to obtain a genuinely skipped live grant (no synthetic code edit).
		idTokenOptIn, rememberedCookie := fx.optInRememberedBrowserOverHTTPSWithScope(
			browser, consoleClient, consoleSecret, consoleRedirect, settingsScope,
			adminUser, password, otpSecret, "no")

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
		_ = logoutResp.Body.Close()
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)
		require.Len(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"), 1)

		markedTokens, markedSession := fx.signInAfterSignOutWithSkip(
			browser, consoleClient, consoleSecret, consoleRedirect, settingsScope, adminUser, password)
		markedAccess, ok := markedTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, markedAccess)

		pwdTimeUnix := markedSession.PasswordAuthTime.UTC().Unix()
		for _, raw := range []string{markedTokens["id_token"].(string), markedAccess} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsed.Claims["amr"])
			assert.EqualValues(t, pwdTimeUnix, parsed.Claims["auth_time"])
		}

		entriesBefore, err := database.GetRememberedBrowsersByUserID(ctx, nil, adminUser.ID)
		require.NoError(t, err)
		require.Len(t, entriesBefore, 1)
		origEntry := entriesBefore[0]

		// 2. Ordinary settings read stays open on the live skipped grant.
		getResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/admin/settings/remember-browser", markedAccess, nil)
		require.Equal(t, http.StatusOK, getResp.StatusCode)
		var initialSettings api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(getResp.Body).Decode(&initialSettings))
		_ = getResp.Body.Close()
		assert.True(t, initialSettings.Enabled)
		assert.Equal(t, 30, initialSettings.LifetimeDays)

		// 3. Protected settings write is challenged with RFC 9470 401 before mutating settings,
		//    capping remembered-browser deadlines, or auditing.
		shortenReq := api.UpdateSettingsRememberBrowserRequest{
			Enabled:      boolPtr(true),
			LifetimeDays: intPtr(14),
		}
		refusedPut, refusedReqID := fx.apiRequest(browser, http.MethodPut, "/api/v1/admin/settings/remember-browser",
			markedAccess, shortenReq)
		assertAPIStepUpRefusal(t, refusedPut)

		storedAfterRefusal := settingsRow(t)
		assert.True(t, storedAfterRefusal.RememberBrowserEnabled)
		assert.Equal(t, 30, storedAfterRefusal.RememberBrowserLifetimeDays)

		entriesAfterRefusal, err := database.GetRememberedBrowsersByUserID(ctx, nil, adminUser.ID)
		require.NoError(t, err)
		require.Len(t, entriesAfterRefusal, 1)
		assert.True(t, origEntry.ExpiresAt.Equal(entriesAfterRefusal[0].ExpiresAt),
			"challenged settings write must not cap remembered-browser expiries")
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventUpdatedRememberBrowserSettings, refusedReqID))
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventRememberedBrowserExpiryShortened, refusedReqID))

		// 4. Abandoned step-up (prompt=login abandoned on /auth/otp) changes nothing, leaves the
		//    session marked, and keeps the live skipped grant challenged.
		abandonedOTPPage, _, _, _ := fx.startStepUpToOTP(browser, consoleClient, consoleRedirect, settingsScope, adminUser, password)
		_, _, _, hasCheckboxOnStepUp := parseRememberBrowserOfferFromHTML(t, readBodyString(t, abandonedOTPPage))
		assert.False(t, hasCheckboxOnStepUp, "prompt=login step-up must never offer rememberBrowser")

		storedAfterAbandon := settingsRow(t)
		assert.True(t, storedAfterAbandon.RememberBrowserEnabled)
		assert.Equal(t, 30, storedAfterAbandon.RememberBrowserLifetimeDays)

		sessAfterAbandon, err := database.GetUserSessionByID(ctx, nil, markedSession.ID)
		require.NoError(t, err)
		require.NotNil(t, sessAfterAbandon)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, sessAfterAbandon.AuthMethods)
		assert.True(t, sessAfterAbandon.RememberedBrowserManagementID.Valid)
		assert.Equal(t, origEntry.ManagementID, sessAfterAbandon.RememberedBrowserManagementID.String)

		stillRefusedPut, _ := fx.apiRequest(browser, http.MethodPut, "/api/v1/admin/settings/remember-browser",
			markedAccess, shortenReq)
		assertAPIStepUpRefusal(t, stillRefusedPut)

		// 5. Complete step-up with password + real TOTP on the same browser -> fresh unmarked
		//    grant, without mutating settings until the caller deliberately retries.
		otpPage, otpLoc, stepUpVerifier, stepUpState := fx.startStepUpToOTP(
			browser, consoleClient, consoleRedirect, settingsScope, adminUser, password)
		otpBody := readBodyString(t, otpPage)
		ceremonyID, _, _, hasCheckbox := parseRememberBrowserOfferFromHTML(t, otpBody)
		assert.False(t, hasCheckbox, "prompt=login step-up must never offer rememberBrowser")
		require.NotEmpty(t, ceremonyID)

		otpPostResp := fx.postForm(browser, otpLoc, url.Values{
			"otp":        {otptest.Code(t, otpSecret, time.Now())},
			"ceremonyId": {ceremonyID},
		})
		freshTokens := fx.finishCeremonyFromOTPPost(
			browser, consoleClient, consoleSecret, consoleRedirect, otpPostResp, stepUpVerifier, stepUpState)
		freshAccess, ok := freshTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, freshAccess)

		parsedFresh := fx.verifyToken(freshAccess)
		assert.Equal(t, record.ACRLevel2Optional.String(), parsedFresh.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", "otp"}, parsedFresh.Claims["amr"])

		// Completing step-up alone never auto-applies the previously refused write.
		storedBeforeRetry := settingsRow(t)
		assert.True(t, storedBeforeRetry.RememberBrowserEnabled)
		assert.Equal(t, 30, storedBeforeRetry.RememberBrowserLifetimeDays)

		// 6. Deliberate retry with the fresh unmarked grant succeeds, caps the surviving entry's
		//    deadline to CreatedAt + 14 days, and writes both audit records.
		retryPut, retryReqID := fx.apiRequest(browser, http.MethodPut, "/api/v1/admin/settings/remember-browser",
			freshAccess, shortenReq)
		require.Equal(t, http.StatusOK, retryPut.StatusCode)
		var updatedSettings api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(retryPut.Body).Decode(&updatedSettings))
		_ = retryPut.Body.Close()
		assert.True(t, updatedSettings.Enabled)
		assert.Equal(t, 14, updatedSettings.LifetimeDays)

		storedAfterRetry := settingsRow(t)
		assert.True(t, storedAfterRetry.RememberBrowserEnabled)
		assert.Equal(t, 14, storedAfterRetry.RememberBrowserLifetimeDays)

		entriesAfterRetry, err := database.GetRememberedBrowsersByUserID(ctx, nil, adminUser.ID)
		require.NoError(t, err)
		require.Len(t, entriesAfterRetry, 1)
		expectedCappedExpiry := origEntry.CreatedAt.UTC().Add(14 * 24 * time.Hour).Truncate(time.Microsecond)
		assert.Equal(t, expectedCappedExpiry, entriesAfterRetry[0].ExpiresAt.UTC().Truncate(time.Microsecond),
			"shortening policy on deliberate retry must cap surviving entry expiry to CreatedAt + 14 days")

		assert.Equal(t, []map[string]any{{
			"logged_in_user": adminUser.Subject,
			"old":            map[string]any{"enabled": true, "lifetime_days": float64(30)},
			"new":            map[string]any{"enabled": true, "lifetime_days": float64(14)},
		}}, auditDetailsByRequestID(t, audit.EventUpdatedRememberBrowserSettings, retryReqID))

		shortenedAudits := auditDetailsByRequestID(t, audit.EventRememberedBrowserExpiryShortened, retryReqID)
		require.Len(t, shortenedAudits, 1)
		assert.Equal(t, audit.RememberedBrowserReasonPolicyShortened, shortenedAudits[0]["reason"])
		assert.Equal(t, audit.RememberedBrowserActorSourceAdministrator, shortenedAudits[0]["actor_source"])
		assert.Equal(t, adminUser.Subject, shortenedAudits[0]["logged_in_user"])
		assert.NotContains(t, shortenedAudits[0], "user_id")
		assert.GreaterOrEqual(t, shortenedAudits[0]["affected_count"], float64(1))

		// The old marked access token remains challenged even after the browser stepped up.
		stalePut, _ := fx.apiRequest(browser, http.MethodPut, "/api/v1/admin/settings/remember-browser",
			markedAccess, api.UpdateSettingsRememberBrowserRequest{Enabled: boolPtr(true), LifetimeDays: intPtr(7)})
		assertAPIStepUpRefusal(t, stalePut)

		retained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retained, 1)
		assert.Equal(t, rememberedCookie.Value, retained[0].Value)
	})

	t.Run("sensitive Account actions challenged on live skipped grant, preserved on abandoned step-up, and succeed on deliberate retry", func(t *testing.T) {
		changeSettings(t, func(settings *record.Settings) {
			settings.RememberBrowserEnabled = true
			settings.RememberBrowserLifetimeDays = 30
			settings.KeepSignedIn = record.KeepSignedInNever
		})

		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())
		consoleClient, consoleSecret, consoleRedirect := fx.consoleClient()

		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		grantAuthServerPermissions(t, user.ID, builtin.ManageAccountPermissionIdentifier)
		origCodes := giveRecoveryCodes(t, user.ID)
		origPasswordHash := user.PasswordHash
		origAuthGen := user.AuthStateGeneration
		accountScope := "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

		browser := fx.newBrowser()

		// 1. Opt in on admin-console-client over HTTPS, sign out, and sign back in skipping OTP.
		idTokenOptIn, rememberedCookie := fx.optInRememberedBrowserOverHTTPSWithScope(
			browser, consoleClient, consoleSecret, consoleRedirect, accountScope,
			user, password, otpSecret, "no")

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
		_ = logoutResp.Body.Close()
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)

		markedTokens, markedSession := fx.signInAfterSignOutWithSkip(
			browser, consoleClient, consoleSecret, consoleRedirect, accountScope, user, password)
		markedAccess, ok := markedTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, markedAccess)
		parsedMarked := fx.verifyToken(markedAccess)
		assert.Equal(t, record.ACRLevel2Optional.String(), parsedMarked.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedMarked.Claims["amr"])

		entriesBefore, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entriesBefore, 1)
		origEntry := entriesBefore[0]

		// 2. Non-sensitive Account reads remain accessible on the live skipped grant.
		remResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/otp/recovery-codes", markedAccess, nil)
		require.Equal(t, http.StatusOK, remResp.StatusCode)
		var remBody api.AccountRecoveryCodesResponse
		require.NoError(t, json.NewDecoder(remResp.Body).Decode(&remBody))
		_ = remResp.Body.Close()
		assert.Equal(t, 10, remBody.Remaining)

		listResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/remembered-browsers", markedAccess, nil)
		require.Equal(t, http.StatusOK, listResp.StatusCode)
		listed := decodeRememberedBrowsersWire(t, listResp)
		_ = listResp.Body.Close()
		require.Len(t, listed, 1)
		assert.Equal(t, origEntry.ManagementID, listed[0]["managementId"])

		// 3. Sensitive Account operations are challenged with RFC 9470 401 before any side effects:
		//    recovery-code regeneration, personal-data export (RequireRecentAuthentication), and
		//    password change.
		newPassword := fake.Password(20)

		refusedCodesResp, refusedCodesReqID := fx.apiRequest(browser, http.MethodPost, "/api/v1/account/otp/recovery-codes",
			markedAccess, api.CreateAccountRecoveryCodesRequest{Password: password})
		assertAPIStepUpRefusal(t, refusedCodesResp)

		refusedExportResp, refusedExportReqID := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/export",
			markedAccess, nil)
		assertAPIStepUpRefusal(t, refusedExportResp)

		refusedPwdResp, refusedPwdReqID := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/password",
			markedAccess, api.UpdateAccountPasswordRequest{
				CurrentPassword: password,
				NewPassword:     newPassword,
			})
		assertAPIStepUpRefusal(t, refusedPwdResp)

		storedAfterRefusals, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, origPasswordHash, storedAfterRefusals.PasswordHash)
		assert.Equal(t, origAuthGen, storedAfterRefusals.AuthStateGeneration)
		assert.Equal(t, 10, unusedRecoveryCodesForTest(t, user.ID))
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventRecoveryCodesCreated, refusedCodesReqID))
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventExportedOwnUserData, refusedExportReqID))
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventChangedPassword, refusedPwdReqID))

		// 4. Abandoned step-up changes nothing, leaves the session marked, and keeps the skipped
		//    grant challenged.
		abandonedOTPPage, _, _, _ := fx.startStepUpToOTP(browser, consoleClient, consoleRedirect, accountScope, user, password)
		_, _, _, hasCheckboxOnStepUp := parseRememberBrowserOfferFromHTML(t, readBodyString(t, abandonedOTPPage))
		assert.False(t, hasCheckboxOnStepUp)

		sessAfterAbandon, err := database.GetUserSessionByID(ctx, nil, markedSession.ID)
		require.NoError(t, err)
		require.NotNil(t, sessAfterAbandon)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, sessAfterAbandon.AuthMethods)
		assert.True(t, sessAfterAbandon.RememberedBrowserManagementID.Valid)
		assert.Equal(t, origEntry.ManagementID, sessAfterAbandon.RememberedBrowserManagementID.String)

		stillRefusedCodes, _ := fx.apiRequest(browser, http.MethodPost, "/api/v1/account/otp/recovery-codes",
			markedAccess, api.CreateAccountRecoveryCodesRequest{Password: password})
		assertAPIStepUpRefusal(t, stillRefusedCodes)

		// 5. Complete step-up with password + real TOTP -> fresh unmarked console grant, without
		//    automatic mutation until deliberate retry.
		otpPage, otpLoc, stepUpVerifier, stepUpState := fx.startStepUpToOTP(
			browser, consoleClient, consoleRedirect, accountScope, user, password)
		ceremonyID, _, _, hasCheckbox := parseRememberBrowserOfferFromHTML(t, readBodyString(t, otpPage))
		assert.False(t, hasCheckbox)
		require.NotEmpty(t, ceremonyID)

		otpPostResp := fx.postForm(browser, otpLoc, url.Values{
			"otp":        {otptest.Code(t, otpSecret, time.Now())},
			"ceremonyId": {ceremonyID},
		})
		freshTokens := fx.finishCeremonyFromOTPPost(
			browser, consoleClient, consoleSecret, consoleRedirect, otpPostResp, stepUpVerifier, stepUpState)
		freshAccess, ok := freshTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, freshAccess)
		parsedFresh := fx.verifyToken(freshAccess)
		assert.Equal(t, record.ACRLevel2Optional.String(), parsedFresh.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", "otp"}, parsedFresh.Claims["amr"])

		storedBeforeRetry, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, origPasswordHash, storedBeforeRetry.PasswordHash)
		assert.Equal(t, 10, unusedRecoveryCodesForTest(t, user.ID))

		// 6a. Deliberate retry: GET /api/v1/account/export succeeds and exposes the five display
		//     fields in rememberedBrowsers without leaking managementId or cookie material.
		exportResp, exportReqID := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/export", freshAccess, nil)
		exportBytes, err := io.ReadAll(exportResp.Body)
		_ = exportResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, exportResp.StatusCode, string(exportBytes))
		var exportDoc struct {
			RememberedBrowsers []map[string]any `json:"rememberedBrowsers"`
		}
		require.NoError(t, json.Unmarshal(exportBytes, &exportDoc))
		require.Len(t, exportDoc.RememberedBrowsers, 1)
		assert.ElementsMatch(t, []string{"browserName", "browserOS", "createdAt", "lastUsedAt", "expiresAt"},
			slices.Collect(maps.Keys(exportDoc.RememberedBrowsers[0])))
		assert.Equal(t, origEntry.BrowserName, exportDoc.RememberedBrowsers[0]["browserName"])
		assert.NotContains(t, string(exportBytes), origEntry.ManagementID)
		assert.NotContains(t, string(exportBytes), rememberedCookie.Value)
		assert.Len(t, auditDetailsByRequestID(t, audit.EventExportedOwnUserData, exportReqID), 1)

		// 6b. Deliberate retry: POST /api/v1/account/otp/recovery-codes replaces the code set.
		codesResp, codesReqID := fx.apiRequest(browser, http.MethodPost, "/api/v1/account/otp/recovery-codes",
			freshAccess, api.CreateAccountRecoveryCodesRequest{Password: password})
		codesBytes, err := io.ReadAll(codesResp.Body)
		_ = codesResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, codesResp.StatusCode, string(codesBytes))
		var regenerated api.CreateAccountRecoveryCodesResponse
		require.NoError(t, json.Unmarshal(codesBytes, &regenerated))
		require.Len(t, regenerated.RecoveryCodes, 10)
		assert.NotContains(t, regenerated.RecoveryCodes, origCodes[0])
		assert.False(t, claimRecoveryCodeForTest(t, user.ID, origCodes[0]), "old recovery codes must be invalidated")
		assert.Len(t, auditDetailsByRequestID(t, audit.EventRecoveryCodesCreated, codesReqID), 1)

		// 6c. Deliberate retry: PUT /api/v1/account/password updates the password, advances
		//     AuthStateGeneration, purges remembered browsers, and audits both events.
		pwdResp, pwdReqID := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/password",
			freshAccess, api.UpdateAccountPasswordRequest{
				CurrentPassword: password,
				NewPassword:     newPassword,
			})
		pwdBytes, err := io.ReadAll(pwdResp.Body)
		_ = pwdResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, pwdResp.StatusCode, string(pwdBytes))

		storedAfterPwd, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, passwordhash.Verify(storedAfterPwd.PasswordHash, newPassword))
		assert.Equal(t, origAuthGen+1, storedAfterPwd.AuthStateGeneration)

		entriesAfterPwd, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, entriesAfterPwd, "password change must purge remembered browsers")
		assert.Len(t, auditDetailsByRequestID(t, audit.EventChangedPassword, pwdReqID), 1)
		assert.Equal(t, []map[string]any{{
			"user_id":        float64(user.ID),
			"reason":         audit.RememberedBrowserReasonPasswordChange,
			"affected_count": float64(1),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": user.Subject,
		}}, auditDetailsByRequestID(t, audit.EventRememberedBrowserForgotten, pwdReqID))

		// The stale marked access token remains rejected on protected Account routes.
		staleResp, _ := fx.apiRequest(browser, http.MethodPost, "/api/v1/account/otp/recovery-codes",
			markedAccess, api.CreateAccountRecoveryCodesRequest{Password: newPassword})
		assert.Equal(t, http.StatusUnauthorized, staleResp.StatusCode)
		_ = staleResp.Body.Close()
	})

	t.Run("last unused recovery code recovers from live skipped grant through authenticator removal and replacement and rejects old entry", func(t *testing.T) {
		changeSettings(t, func(settings *record.Settings) {
			settings.RememberBrowserEnabled = true
			settings.RememberBrowserLifetimeDays = 30
			settings.KeepSignedIn = record.KeepSignedInNever
		})

		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())
		consoleClient, consoleSecret, consoleRedirect := fx.consoleClient()

		user, password, oldOTPSecret := createIsolatedOTPEnrolledUser(t)
		grantAuthServerPermissions(t, user.ID, builtin.ManageAccountPermissionIdentifier)
		codes := giveRecoveryCodes(t, user.ID)
		for i := 0; i < 9; i++ {
			require.True(t, claimRecoveryCodeForTest(t, user.ID, codes[i]))
		}
		lastCode := codes[9]
		require.Equal(t, 1, unusedRecoveryCodesForTest(t, user.ID))

		before, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		initialGen := before.OTPConfigGeneration

		accountScope := "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
		browser := fx.newBrowser()

		// 1. Opt in on admin-console-client over HTTPS, sign out retaining cookie, and sign back in
		//    with password only to obtain a genuinely skipped live grant.
		idTokenOptIn, rememberedCookie := fx.optInRememberedBrowserOverHTTPSWithScope(
			browser, consoleClient, consoleSecret, consoleRedirect, accountScope,
			user, password, oldOTPSecret, "no")

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
		_ = logoutResp.Body.Close()
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)

		markedTokens, markedSession := fx.signInAfterSignOutWithSkip(
			browser, consoleClient, consoleSecret, consoleRedirect, accountScope, user, password)
		markedAccess, ok := markedTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, markedAccess)
		parsedMarked := fx.verifyToken(markedAccess)
		assert.Equal(t, record.ACRLevel2Optional.String(), parsedMarked.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedMarked.Claims["amr"])

		entriesBeforeLock, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entriesBeforeLock, 1)
		origEntry := entriesBeforeLock[0]

		// 2. Lock out the user's TOTP authenticator (100 consecutive failures).
		for i := 0; i < record.OTPConsecutiveFailureLimit; i++ {
			_, incErr := database.IncrementUserOTPConsecutiveFailures(ctx, nil, user.ID, initialGen)
			require.NoError(t, incErr)
		}
		lockedUser, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.True(t, lockedUser.OTPAuthenticatorDisabled())

		// 3. On the live skipped grant: remaining count (1) is readable, but disabling OTP or
		//    requesting enrollment is challenged with RFC 9470 401 before side effects.
		remResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/otp/recovery-codes", markedAccess, nil)
		require.Equal(t, http.StatusOK, remResp.StatusCode)
		var remBefore api.AccountRecoveryCodesResponse
		require.NoError(t, json.NewDecoder(remResp.Body).Decode(&remBefore))
		_ = remResp.Body.Close()
		assert.Equal(t, 1, remBefore.Remaining)

		refusedDisable, refusedDisableReqID := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/otp",
			markedAccess, api.UpdateAccountOTPRequest{Enabled: false, Password: password})
		assertAPIStepUpRefusal(t, refusedDisable)

		refusedEnroll, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/otp/enrollment", markedAccess, nil)
		assertAPIStepUpRefusal(t, refusedEnroll)

		afterRefusal, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, afterRefusal.OTPEnabled)
		assert.Equal(t, initialGen, afterRefusal.OTPConfigGeneration)
		assert.Equal(t, 1, unusedRecoveryCodesForTest(t, user.ID))
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventDisabledOTP, refusedDisableReqID))

		// 4. Abandon step-up on the recovery-code form before submitting lastCode: spends no code,
		//    changes no authenticator state, and keeps the skipped grant challenged.
		abandonedOTPPage, _, _, _ := fx.startStepUpToOTP(browser, consoleClient, consoleRedirect, accountScope, user, password)
		abandonedRecForm := fx.openRecoveryCodeForm(browser, abandonedOTPPage)
		_ = abandonedRecForm.Body.Close()

		afterAbandon, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, afterAbandon.OTPEnabled)
		assert.Equal(t, initialGen, afterAbandon.OTPConfigGeneration)
		assert.Equal(t, 1, unusedRecoveryCodesForTest(t, user.ID), "abandoning before proof must not spend lastCode")

		sessAfterAbandon, err := database.GetUserSessionByID(ctx, nil, markedSession.ID)
		require.NoError(t, err)
		require.NotNil(t, sessAfterAbandon)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, sessAfterAbandon.AuthMethods)
		assert.True(t, sessAfterAbandon.RememberedBrowserManagementID.Valid)
		assert.Equal(t, origEntry.ManagementID, sessAfterAbandon.RememberedBrowserManagementID.String)

		stillRefusedDisable, _ := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/otp",
			markedAccess, api.UpdateAccountOTPRequest{Enabled: false, Password: password})
		assertAPIStepUpRefusal(t, stillRefusedDisable)

		// 5. Real step-up with the single last unused recovery code over HTTPS succeeds while TOTP
		//    is locked, issuing an unmarked ["pwd", "recovery_code"] console grant.
		otpPage, otpLoc, recVerifier, recState := fx.startStepUpToOTP(
			browser, consoleClient, consoleRedirect, accountScope, user, password)
		recForm := fx.openRecoveryCodeForm(browser, otpPage)
		recPostResp := fx.submitRecoveryCode(browser, otpLoc, recForm, lastCode)
		recoveryTokens := fx.finishCeremonyFromOTPPost(
			browser, consoleClient, consoleSecret, consoleRedirect, recPostResp, recVerifier, recState)

		recoveryAccess, ok := recoveryTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, recoveryAccess)
		recoveryIDToken, ok := recoveryTokens["id_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, recoveryIDToken)

		for _, raw := range []string{recoveryIDToken, recoveryAccess} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "recovery_code"}, parsed.Claims["amr"])
		}

		// The last recovery code is now spent (remaining == 0), while OTP stays enabled until the
		// caller deliberately submits password-confirmed removal.
		remAfterStepUpResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/otp/recovery-codes", recoveryAccess, nil)
		require.Equal(t, http.StatusOK, remAfterStepUpResp.StatusCode)
		var remAfterStepUp api.AccountRecoveryCodesResponse
		require.NoError(t, json.NewDecoder(remAfterStepUpResp.Body).Decode(&remAfterStepUp))
		_ = remAfterStepUpResp.Body.Close()
		assert.Equal(t, 0, remAfterStepUp.Remaining)

		beforeDisable, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, beforeDisable.OTPEnabled, "step-up alone must not remove the authenticator")

		// 6. Password confirmation is still enforced on the unmarked recovery grant.
		wrongPwdResp, _ := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/otp",
			recoveryAccess, api.UpdateAccountOTPRequest{Enabled: false, Password: "WrongPassword123!"})
		wrongPwdBody, err := io.ReadAll(wrongPwdResp.Body)
		_ = wrongPwdResp.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, wrongPwdResp.StatusCode, string(wrongPwdBody))
		assert.Contains(t, string(wrongPwdBody), "AUTHENTICATION_FAILED")

		// 7. Deliberate password-confirmed removal of the locked authenticator advances
		//    otp_config_generation, purges the old remembered-browser entry, and audits both.
		disableResp, disableReqID := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/otp",
			recoveryAccess, api.UpdateAccountOTPRequest{Enabled: false, Password: password})
		disableBytes, err := io.ReadAll(disableResp.Body)
		_ = disableResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, disableResp.StatusCode, string(disableBytes))

		afterDisable, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.False(t, afterDisable.OTPEnabled)
		assert.Equal(t, initialGen+1, afterDisable.OTPConfigGeneration)
		assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))

		entriesAfterDisable, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, entriesAfterDisable, "authenticator removal must purge remembered-browser entries")

		assert.Len(t, auditDetailsByRequestID(t, audit.EventDisabledOTP, disableReqID), 1)
		assert.Equal(t, []map[string]any{{
			"user_id":        float64(user.ID),
			"reason":         audit.RememberedBrowserReasonAuthenticatorRemoved,
			"affected_count": float64(1),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": user.Subject,
		}}, auditDetailsByRequestID(t, audit.EventRememberedBrowserForgotten, disableReqID))

		listAfterDisable, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/remembered-browsers", recoveryAccess, nil)
		require.Equal(t, http.StatusOK, listAfterDisable.StatusCode)
		assert.Empty(t, decodeRememberedBrowsersWire(t, listAfterDisable))
		_ = listAfterDisable.Body.Close()

		// 8. Enroll a replacement authenticator on the SAME unmarked recovery grant (no second old
		//    code, no extra step-up), receiving 10 fresh recovery codes and unlocking TOTP.
		enrollResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/otp/enrollment", recoveryAccess, nil)
		enrollBytes, err := io.ReadAll(enrollResp.Body)
		_ = enrollResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, enrollResp.StatusCode, string(enrollBytes))
		var enrollment api.AccountOTPEnrollmentResponse
		require.NoError(t, json.Unmarshal(enrollBytes, &enrollment))
		require.NotEmpty(t, enrollment.SecretKey)
		require.NotEmpty(t, enrollment.Base64Image)

		enableResp, _ := fx.apiRequest(browser, http.MethodPut, "/api/v1/account/otp",
			recoveryAccess, api.UpdateAccountOTPRequest{
				Enabled:  true,
				Password: password,
				OTPCode:  otptest.PreviousStepCode(t, enrollment.SecretKey),
			})
		enableBytes, err := io.ReadAll(enableResp.Body)
		_ = enableResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, enableResp.StatusCode, string(enableBytes))

		var enabled api.UpdateAccountOTPResponse
		require.NoError(t, json.Unmarshal(enableBytes, &enabled))
		require.Len(t, enabled.RecoveryCodes, 10)
		assert.NotContains(t, enabled.RecoveryCodes, lastCode)

		afterEnable, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, afterEnable.OTPEnabled)
		assert.Equal(t, initialGen+2, afterEnable.OTPConfigGeneration)
		assert.EqualValues(t, 0, afterEnable.OTPConsecutiveFailures)

		remAfterEnableResp, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/otp/recovery-codes", recoveryAccess, nil)
		require.Equal(t, http.StatusOK, remAfterEnableResp.StatusCode)
		var remAfterEnable api.AccountRecoveryCodesResponse
		require.NoError(t, json.NewDecoder(remAfterEnableResp.Body).Decode(&remAfterEnable))
		_ = remAfterEnableResp.Body.Close()
		assert.Equal(t, 10, remAfterEnable.Remaining)

		listAfterEnable, _ := fx.apiRequest(browser, http.MethodGet, "/api/v1/account/remembered-browsers", recoveryAccess, nil)
		require.Equal(t, http.StatusOK, listAfterEnable.StatusCode)
		assert.Empty(t, decodeRememberedBrowsersWire(t, listAfterEnable),
			"enrolling a replacement authenticator must never revive the old remembered-browser entry")
		_ = listAfterEnable.Body.Close()

		// 9. Sign out retaining the old __Host-authserver_remembered cookie and prove that a fresh
		//    password return REJECTS the old entry (demands OTP without clearing the cookie),
		//    offers a fresh opt-in on the unlocked replacement authenticator, and succeeds with
		//    the replacement authenticator's code.
		logout2 := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(recoveryIDToken))
		_ = logout2.Body.Close()
		require.Equal(t, http.StatusOK, logout2.StatusCode)

		retainedBeforeReturn := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retainedBeforeReturn, 1)
		assert.Equal(t, rememberedCookie.Value, retainedBeforeReturn[0].Value)

		returnVerifier := testCodeVerifier + "-rec-ret-" + fake.LetterN(8)
		returnState := fake.LetterN(8)
		resp := fx.loadPageRaw(browser, fx.authorizeURL(
			consoleClient, consoleRedirect, accountScope,
			oauth.GeneratePKCECodeChallenge(returnVerifier), returnState, fake.LetterN(8)))
		l1Loc := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, l1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := fx.loadPage(browser, pwdLoc)
		resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()
		l1Done := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, l1Done)
		l2Loc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2Loc)
		otpAfterReplaceLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		retainedAfterRefusal := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retainedAfterRefusal, 1, "refusal of old entry after replacement must not clear the cookie")
		assert.Equal(t, rememberedCookie.Value, retainedAfterRefusal[0].Value)

		otpAfterReplacePage := fx.loadPageRaw(browser, otpAfterReplaceLoc)
		require.Equal(t, http.StatusOK, otpAfterReplacePage.StatusCode)
		replaceCeremonyID, freshOfferID, freshLabel, hasFreshCheckbox := parseRememberBrowserOfferFromHTML(
			t, readBodyString(t, otpAfterReplacePage))
		assert.True(t, hasFreshCheckbox, "unlocked replacement authenticator must offer a fresh rememberBrowser opt-in")
		assert.NotEmpty(t, freshOfferID)
		assert.Equal(t, "Remember this browser for 30 days", freshLabel)

		// Finish sign-in with the replacement authenticator's current TOTP code.
		replacePost := fx.postForm(browser, otpAfterReplaceLoc, url.Values{
			"otp":        {otptest.Code(t, enrollment.SecretKey, time.Now())},
			"ceremonyId": {replaceCeremonyID},
		})
		replacementTokens := fx.finishCeremonyFromOTPPost(
			browser, consoleClient, consoleSecret, consoleRedirect, replacePost, returnVerifier, returnState)
		parsedReplacement := fx.verifyToken(replacementTokens["access_token"].(string))
		assert.Equal(t, record.ACRLevel2Optional.String(), parsedReplacement.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", "otp"}, parsedReplacement.Claims["amr"])
	})
}
