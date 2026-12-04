// Recovering from a missing admin console redirect URI (#738 decision 16): removing the admin
// console's callback address on admin-console-client's Redirect URIs tab stops a fresh browser's
// console sign-in on "Invalid redirect_uri parameter". Running `recover
// --register-admin-console-uris` in the deployment (e2e/infra/register-admin-console-uris.sh, the
// Docker Compose command from the lockout guide) restores the callback address without ending
// existing sessions, and the fresh browser can sign in to the admin console again.
//
// Removing the console's callback address locks out every new console sign-in, so this runs alone
// in the system project and always restores the address, pass or fail; e2e/test.sh and
// e2e/test-rate-limits.sh run the same command before each run too, in case a run was killed while
// the address was removed.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { Page } from "@playwright/test";
import { clientIdFromList, clientUrl, confirmDialog, signOutOfConsole } from "../../../lib/admin-console";
import { submitPassword } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { registerAdminConsoleUrisScript } from "../../../lib/paths";

const run = promisify(execFile);

// How long running the recovery command over SSH in the deployment may take.
const scriptTimeout = 180_000;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

test("removing the console's callback address stops sign-in, and recover --register-admin-console-uris restores it", async ({
  page,
  browser,
}) => {
  // Allow for the recovery run and restoring through the console in finally if a step fails.
  test.setTimeout(scriptTimeout + 90_000);

  const consoleClient = await clientIdFromList(page, "admin-console-client");
  const callbackUri = `${env.adminUrl}/auth/callback`;
  const table = page.locator("#redirectURIsTable");

  await page.goto(clientUrl(consoleClient, "redirect-uris"));
  await expect(table.locator(`tr[data-value="${callbackUri}"]`)).toHaveCount(1);

  await table.getByRole("button", { name: `Remove ${callbackUri}`, exact: true }).click();
  await expect(table.locator(`tr[data-value="${callbackUri}"]`)).toHaveCount(0);

  let verifiedRestored = false;
  try {
    await page.locator("#btnSave").click();
    await confirmDialog(page, "This is the admin console's own client: a wrong change can stop administrators");
    await expect(page.getByText("Redirect URIs saved.")).toBeVisible();
    await expect(table.locator(`tr[data-value="${callbackUri}"]`)).toHaveCount(0);

    const fresh = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    let freshPage: Page | undefined;
    let signedIn = false;
    try {
      freshPage = await fresh.newPage();

      // A fresh browser trying to sign in to the console stops on the authorization refusal page.
      await freshPage.goto(`${env.adminUrl}/admin/clients`);
      await expect(freshPage).toHaveURL(new RegExp(`^${escapeRegExp(env.authUrl)}/auth/authorize\\?`));
      await expect(freshPage.getByRole("heading", { level: 1, name: "Unable to authorize", exact: true })).toBeVisible();
      await expect(freshPage.locator("#errorMsg")).toHaveText(
        "Invalid redirect_uri parameter. The application does not have this redirect URI registered.",
      );

      // Run `recover --register-admin-console-uris` in the deployment.
      const { stdout } = await run(registerAdminConsoleUrisScript, [], { timeout: scriptTimeout });
      expect(stdout).toContain(`registered admin console addresses for ${env.adminUrl} on admin-console-client`);
      expect(stdout).toContain(`redirect URIs: added ${callbackUri}`);
      expect(stdout).toContain(`sign-out redirect URIs: ${env.adminUrl} was already registered`);

      // The fresh browser signs in to the console again, and signs out afterwards so the session
      // does not count against the administrator's cap of sessions.
      await freshPage.goto(`${env.adminUrl}/admin/clients`);
      await expect(freshPage).toHaveURL(new RegExp(`^${escapeRegExp(env.authUrl)}/auth/pwd\\?`));
      await submitPassword(freshPage, env.adminEmail, env.adminPassword);
      await expect(freshPage).toHaveURL(`${env.adminUrl}/admin/clients`);
      signedIn = true;
      await expect(freshPage.locator("[data-user-menu-button]")).toContainText(env.adminEmail);
    } finally {
      if (signedIn && freshPage) await signOutOfConsole(freshPage).catch(() => undefined);
      await fresh.close();
    }

    // The existing console session survived the recovery, and the Redirect URIs tab lists the
    // restored callback address again.
    await page.goto(clientUrl(consoleClient, "redirect-uris"));
    await expect(page).toHaveURL(clientUrl(consoleClient, "redirect-uris"));
    await expect(table.locator(`tr[data-value="${callbackUri}"]`)).toHaveCount(1);
    verifiedRestored = true;
  } finally {
    if (!verifiedRestored) {
      await page.goto(clientUrl(consoleClient, "redirect-uris"));
      await expect(page).toHaveURL(clientUrl(consoleClient, "redirect-uris"));
      if ((await table.locator(`tr[data-value="${callbackUri}"]`).count()) === 0) {
        await page.locator("#redirectURI").fill(callbackUri);
        await page.locator("#addURIBtn").click();
        await page.locator("#btnSave").click();
        await confirmDialog(page, "This is the admin console's own client: a wrong change can stop administrators");
        await expect(page.getByText("Redirect URIs saved.")).toBeVisible();
        await page.reload();
      }
      await expect(table.locator(`tr[data-value="${callbackUri}"]`)).toHaveCount(1);
    }
  }
});
