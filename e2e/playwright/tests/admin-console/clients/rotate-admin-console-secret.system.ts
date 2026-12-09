// Staged rotation of the admin console's own client secret (#1033):
// - Verifies direct secret replacement is blocked on admin-console-client's Authentication tab
//   and links to the Rotate secrets guide, while ordinary clients still allow direct replacement.
// - Stages a replacement secret, verifies the pending banner appears in the UI, verifies retry
//   resumes the same rotation, and confirms `complete` is refused before a fresh admin sign-in.
// - Switches the admin console container to the staged secret and restarts it, verifies `complete`
//   is still refused before a fresh admin sign-in, completes a fresh browser admin sign-in, runs
//   `complete`, verifies the old secret is rejected (401 invalid_client), and verifies another
//   fresh browser admin sign-in succeeds after completion.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { Page } from "@playwright/test";
import { clientIdFromList, clientUrl, signOutOfConsole } from "../../../lib/admin-console";
import { submitPassword } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { rotateAdminConsoleSecretScript } from "../../../lib/paths";

const run = promisify(execFile);
const scriptTimeout = 180_000;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

async function runRotation(action: string): Promise<{ stdout: string; stderr: string }> {
  return run(rotateAdminConsoleSecretScript, [action], { timeout: scriptTimeout });
}

async function runRotationExpectFailure(action: string): Promise<string> {
  try {
    await runRotation(action);
  } catch (err: unknown) {
    const e = err as { stderr?: string; stdout?: string };
    return `${e.stdout ?? ""}\n${e.stderr ?? ""}`;
  }
  throw new Error(`expected rotate-admin-console-secret ${action} to fail, but it succeeded`);
}

async function freshAdminSignIn(browser: import("@playwright/test").Browser): Promise<void> {
  const fresh = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  let freshPage: Page | undefined;
  let signedIn = false;
  try {
    freshPage = await fresh.newPage();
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
}

test("admin-console-client blocks direct secret replacement and supports safe staged rotation", async ({
  page,
  browser,
}) => {
  test.setTimeout(scriptTimeout * 2 + 120_000);

  const consoleClientId = await clientIdFromList(page, "admin-console-client");
  const authTabUrl = clientUrl(consoleClientId, "authentication");

  // 1. Direct secret replacement is blocked on admin-console-client's Authentication tab.
  await page.goto(authTabUrl);
  await expect(page.locator("#publicClientRadio")).toBeDisabled();
  await expect(page.locator("#confidentialClientRadio")).toBeDisabled();
  await expect(page.locator("#generateSecretBtn")).toHaveCount(0);
  await expect(page.locator("#btnSave")).toHaveCount(0);
  await expect(page.locator("#admin-console-secret-rotation-guide")).toBeVisible();
  await expect(page.locator("#admin-console-secret-rotation-guide a")).toHaveAttribute(
    "href",
    "https://goiabada.dev/deploy/rotate-secrets/#the-admin-consoles-client-secret",
  );
  await expect(page.locator("#admin-console-secret-rotation-pending")).toHaveCount(0);

  let switchedConsole = false;
  let completed = false;
  try {
    // 2. Stage a replacement secret and verify the pending banner appears in the UI.
    const staged = await runRotation("stage-new");
    expect(staged.stdout).toContain("staged replacement client secret for admin-console-client");

    await page.goto(authTabUrl);
    await expect(page.locator("#admin-console-secret-rotation-pending")).toBeVisible();

    // 3. Resuming prepare with the same secret continues the pending rotation.
    const resumed = await runRotation("resume-staged");
    expect(resumed.stdout).toContain("already pending for this replacement secret");

    // 3b. The old secret still works for fresh browser sign-in during the transition.
    await freshAdminSignIn(browser);

    // 4. Complete is refused before switching instances and verifying a fresh admin sign-in.
    const refusedBeforeSwitch = await runRotationExpectFailure("complete");
    expect(refusedBeforeSwitch).toContain("no fresh admin sign-in has succeeded with the staged secret");

    // 5. Switch the admin console container to the staged secret and restart it.
    // Record the possible switch before awaiting Compose so a partial failure after
    // rewriting docker-compose.override.yml still restores the original secret.
    switchedConsole = true;
    await runRotation("switch-console-to-staged");

    // Startup client_credentials auth alone is still insufficient proof for complete.
    const refusedBeforeSignIn = await runRotationExpectFailure("complete");
    expect(refusedBeforeSignIn).toContain("no fresh admin sign-in has succeeded with the staged secret");

    // 6. Verify a fresh administrator sign-in in a clean browser context.
    await freshAdminSignIn(browser);

    const status = await runRotation("status");
    expect(status.stdout).toContain("ready to complete: yes");

    // 7. Complete the rotation to retire the old secret.
    const done = await runRotation("complete");
    expect(done.stdout).toContain("completed admin-console-client secret rotation");
    completed = true;

    // 8. Old secret is now rejected by the auth server.
    const oldCheck = await runRotation("check-original-rejected");
    expect(oldCheck.stdout.trim()).toBe("401 invalid_client");

    // 9. A fresh browser admin sign-in succeeds after rotation, and the pending banner is gone.
    await freshAdminSignIn(browser);

    await page.goto(authTabUrl);
    await expect(page.locator("#admin-console-secret-rotation-pending")).toHaveCount(0);
  } finally {
    let cleanedUpState = completed;
    let recoveryError: unknown;
    if (!completed) {
      if (switchedConsole) {
        try {
          await runRotation("switch-console-to-original");
          await freshAdminSignIn(browser);
        } catch (err) {
          recoveryError = err;
        }
      }
      if (!recoveryError) {
        try {
          await runRotation("cancel");
          cleanedUpState = true;
        } catch (err) {
          recoveryError = err;
        }
      }
      if (recoveryError) {
        // Keep the secret files on disk so an operator can resume or cancel the pending rotation.
        console.error("Failed to roll back pending admin-console-client secret rotation:", recoveryError);
      }
    }
    if (cleanedUpState && !recoveryError) {
      await runRotation("cleanup").catch(() => undefined);
    }
  }
});
