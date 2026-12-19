// System-wide Account Hub toggle tests (#1276). Runs serially because it changes Settings → General
// and always restores the setting via withSettingsRestored.
import { addAccountReturnUri } from "../../../lib/admin-console";
import { signInThroughClient, testRedirectUri } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { codeToken } from "../../../lib/oauth";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { browserSignInClient } from "../../../lib/test-clients";

test("disabling Account Hub shows the lockout warning, returns 404 on direct visits, and keeps client launches and /account/deleted working", async ({
  page,
  browser,
  request,
  clients,
  users,
}) => {
  const user = await users.create();
  const returnUri = `${env.webtest1Url}/account-hub-off-return`;
  const { client, secret } = await browserSignInClient(page, clients, { consentRequired: false });
  await addAccountReturnUri(page, client.id, returnUri);

  await withSettingsRestored(page, "/admin/settings/general", async () => {
    await page.goto(`${env.adminUrl}/admin/settings/general`);
    const warning = page.locator("#accountHubWarning");
    await expect(warning).toBeHidden();

    await fillSettingsForm(page, { accountHubEnabled: false });
    await expect(warning).toBeVisible();
    await saveSettings(page);

    const signedIn = await signInThroughClient(browser, {
      clientId: client.identifier,
      scope: "openid email",
      email: user.email,
      password: user.password,
    });
    try {
      const tokens = await codeToken(request, client.identifier, secret, signedIn.code, signedIn.codeVerifier, testRedirectUri);
      expect(tokens.status).toBe(200);
      const idToken = String(tokens.body.id_token);

      const tab = await signedIn.context.newPage();

      // Direct Hub and direct card visits answer 404 when Account Hub is off.
      const hubResp = await tab.goto(`${env.authUrl}/account`);
      expect(hubResp?.status()).toBe(404);
      const profileResp = await tab.goto(`${env.authUrl}/account/profile`);
      expect(profileResp?.status()).toBe(404);

      // Static /account/deleted remains reachable.
      const deletedResp = await tab.goto(`${env.authUrl}/account/deleted`);
      expect(deletedResp?.status()).toBe(200);
      await expect(tab.locator('body[data-page="account-deleted"]')).toBeVisible();

      // Client-launched cards remain reachable with Hub off.
      await tab.goto(
        `${env.authUrl}/account/launch/profile?${new URLSearchParams({
          client_id: client.identifier,
          id_token_hint: idToken,
          return_to: returnUri,
          state: "hub-off",
        })}`,
      );
      await expect(tab.locator('body[data-page="account-profile"]')).toBeVisible();
    } finally {
      await signedIn.context.close();
    }
  });
});
