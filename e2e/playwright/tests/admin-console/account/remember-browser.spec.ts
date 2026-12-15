// Remembered-browser isolation and Account -> Sessions -> Forget journeys in Chromium (#1173).
//
// Exercises:
// - a separate clean profile still prompts for OTP;
// - a different enrolled account signing in on the remembered profile without opting in still
//   prompts for OTP and leaves the first account's remembered browser intact;
// - clearing the remembered cookie in isolation restores the OTP prompt;
// - forgetting the remembered browser under Account -> Sessions invalidates the server entry so
//   signing out and returning prompts for OTP again, completed with a recovery code.
import { confirmDialog, signOutOfConsole } from "../../../lib/admin-console";
import { declineKeepSignedInIfShown, submitPassword } from "../../../lib/browser-sign-in";
import { enterRecoveryCode, turnOnTwoFactor } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { emptyBrowser } from "../../../lib/rfc6749";
import { freshTotp } from "../../../lib/totp";

const rememberedCookieName = "__Host-authserver_remembered";

async function optInAndSignOut(
  browser: import("@playwright/test").Browser,
  user: { email: string; password: string },
  secret: string,
) {
  const context = await emptyBrowser(browser);
  const page = await context.newPage();
  await page.goto(`${env.adminUrl}/account/profile`);
  await submitPassword(page, user.email, user.password);
  await expect(page).toHaveURL(/\/auth\/otp/);

  const checkbox = page.getByRole("checkbox", { name: "Remember this browser for 30 days", exact: true });
  await expect(checkbox).not.toBeChecked();
  await checkbox.check();
  await page.locator('input[name="otp"]').fill(await freshTotp(secret));
  await page.getByRole("button", { name: "Verify" }).click();

  await page.waitForURL((url) => url.origin === env.adminUrl || url.pathname === "/auth/keep-signed-in");
  await declineKeepSignedInIfShown(page);
  await page.waitForURL(`${env.adminUrl}/account/profile`);

  const cookie = (await context.cookies(env.authUrl)).find((c) => c.name === rememberedCookieName);
  expect(cookie, `${rememberedCookieName} must be present after opt-in`).toBeDefined();

  await signOutOfConsole(page);
  return { context, page };
}

test("profile isolation, second account without opt-in, isolated cookie clear, and Account -> Sessions -> Forget with recovery code", async ({
  browser,
  users,
}) => {
  const userA = await users.create();
  const totpA = await turnOnTwoFactor(browser, userA);

  const userB = await users.create();
  const totpB = await turnOnTwoFactor(browser, userB);

  const userC = await users.create();
  const totpC = await turnOnTwoFactor(browser, userC);

  // Opt user A in on profile 1 and sign out so no live session exists during isolation checks.
  const rememberedA = await optInAndSignOut(browser, userA, totpA.secret);
  try {
    // 1. Separate clean profile has no remembered cookie and prompts user A for OTP.
    const cleanProfile = await emptyBrowser(browser);
    try {
      const cleanTab = await cleanProfile.newPage();
      await cleanTab.goto(`${env.adminUrl}/account/profile`);
      await submitPassword(cleanTab, userA.email, userA.password);
      await expect(cleanTab).toHaveURL(/\/auth\/otp/);
      await expect(cleanTab.getByRole("checkbox", { name: "Remember this browser for 30 days", exact: true })).not.toBeChecked();
    } finally {
      await cleanProfile.close();
    }

    // 2. Different enrolled account (user B) on user A's remembered profile without opting in:
    //    must still be asked for OTP, and signing out must leave user A's remembered entry intact.
    await rememberedA.page.goto(`${env.adminUrl}/account/profile`);
    await submitPassword(rememberedA.page, userB.email, userB.password);
    await expect(rememberedA.page).toHaveURL(/\/auth\/otp/);
    const userBCheckbox = rememberedA.page.getByRole("checkbox", { name: "Remember this browser for 30 days", exact: true });
    await expect(userBCheckbox).not.toBeChecked();
    await rememberedA.page.locator('input[name="otp"]').fill(await freshTotp(totpB.secret));
    await rememberedA.page.getByRole("button", { name: "Verify" }).click();
    await rememberedA.page.waitForURL((url) => url.origin === env.adminUrl || url.pathname === "/auth/keep-signed-in");
    await declineKeepSignedInIfShown(rememberedA.page);
    await rememberedA.page.waitForURL(`${env.adminUrl}/account/profile`);
    await signOutOfConsole(rememberedA.page);

    // 3. Clearing the remembered cookie in isolation restores the normal OTP prompt even though
    //    the server entry was not forgotten.
    const clearedProfile = await optInAndSignOut(browser, userC, totpC.secret);
    try {
      await clearedProfile.context.clearCookies({ name: rememberedCookieName });
      expect((await clearedProfile.context.cookies(env.authUrl)).find((c) => c.name === rememberedCookieName)).toBeUndefined();

      await clearedProfile.page.goto(`${env.adminUrl}/account/profile`);
      await submitPassword(clearedProfile.page, userC.email, userC.password);
      await expect(clearedProfile.page).toHaveURL(/\/auth\/otp/);
    } finally {
      await clearedProfile.context.close();
    }

    // 4. Back on user A's original remembered profile: password sign-in still skips OTP (confirming
    //    user B's unchecked sign-in did not replace user A's entry). Then forget it in Account -> Sessions.
    await rememberedA.page.goto(`${env.adminUrl}/account/sessions`);
    await submitPassword(rememberedA.page, userA.email, userA.password);
    await rememberedA.page.waitForURL((url) => url.origin === env.adminUrl || url.pathname === "/auth/keep-signed-in");
    await declineKeepSignedInIfShown(rememberedA.page);
    await rememberedA.page.waitForURL(`${env.adminUrl}/account/sessions`);

    const rememberedSection = rememberedA.page.locator("#remembered-browsers");
    const rows = rememberedSection.locator("#rememberedBrowsersTable tbody tr");
    await expect(rows).toHaveCount(1);

    await rows.first().getByRole("button", { name: /^Forget/ }).click();
    await confirmDialog(rememberedA.page, "Future sign-ins won't rely on this entry to skip a one-time code");
    await expect(rememberedSection.locator("#remembered-browsers-status")).toHaveText("Remembered browser forgotten.");
    await expect(rememberedSection.locator("#remembered-browsers-empty")).toBeVisible();
    await expect(rememberedSection.locator("#remembered-browsers-empty-text")).toBeFocused();

    // Sign out, return in the same profile (which still holds the now-invalidated cookie),
    // observe the OTP prompt return, and finish with a recovery code.
    await signOutOfConsole(rememberedA.page);
    await rememberedA.page.goto(`${env.adminUrl}/account/profile`);
    await submitPassword(rememberedA.page, userA.email, userA.password);
    await expect(rememberedA.page).toHaveURL(/\/auth\/otp/);

    await enterRecoveryCode(rememberedA.page, totpA.recoveryCodes[0]);
    await rememberedA.page.waitForURL((url) => url.origin === env.adminUrl || url.pathname === "/auth/keep-signed-in");
    await declineKeepSignedInIfShown(rememberedA.page);
    await rememberedA.page.waitForURL(`${env.adminUrl}/account/profile`);
    await expect(rememberedA.page.getByRole("heading", { level: 1, name: "Profile" })).toBeVisible();
  } finally {
    await rememberedA.context.close();
  }
});
