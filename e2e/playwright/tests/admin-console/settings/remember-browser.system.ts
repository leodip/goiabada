// Settings - Remembered browsers. Runs alone, and every test puts the settings back.
import { expect, test } from "../../../lib/fixtures";
import { clientUrl, expectFieldRefusal, expectGroupRefusal, grantUserPermission, signOutOfConsole } from "../../../lib/admin-console";
import { submitPassword } from "../../../lib/browser-sign-in";
import { turnOnTwoFactor } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { emptyBrowser } from "../../../lib/rfc6749";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { freshTotp } from "../../../lib/totp";

const rememberBrowserPath = "/admin/settings/remember-browser";

test("sidebar navigation, validation, review cancellation, and shortening confirmation work end to end", async ({ page }) => {
  await withSettingsRestored(page, rememberBrowserPath, async () => {
    await page.goto(`${env.adminUrl}/admin/settings/general`);
    const settingsNav = page.locator('#app-sidebar ul[aria-labelledby="nav-section-settings"] a');
    await expect(settingsNav.nth(0)).toHaveText("General");
    await expect(settingsNav.nth(1)).toHaveText("Sign-in methods");
    await expect(settingsNav.nth(2)).toHaveText("Remembered browsers");

    await settingsNav.nth(1).click();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/settings/sign-in-methods`);
    await expect(page.getByRole("heading", { level: 1, name: "Sign-in methods" })).toBeVisible();
    await page.waitForLoadState();

    // Unchecking the only level 1 method is refused with focus on the level 1 checkbox, and re-checking saves.
    await page.locator("#level1-pwd").uncheck();
    await page.locator("#btnSave").click();
    await expectGroupRefusal(page, "level1-error", "level1-pwd", "Choose at least one sign-in method for level 1.");
    await page.locator("#level1-pwd").check();
    await page.locator("#btnSave").click();
    await expect(page.locator("#formSignInMethods").getByText("Sign-in methods saved.", { exact: true })).toBeVisible();

    await settingsNav.nth(2).click();
    await expect(page).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);
    await expect(page.getByRole("heading", { level: 1, name: "Remembered browsers" })).toBeVisible();
    await expect(page.locator("#rememberBrowserStaySignedInNote").getByRole("link", { name: "Sessions", exact: true })).toHaveAttribute(
      "href",
      "/admin/settings/sessions",
    );

    // Out-of-range lifetime is refused even when Disabled is selected, keeping the selected radio.
    await page.getByRole("radio", { name: "Disabled", exact: true }).check();
    await page.getByLabel("Remembered-browser lifetime, in days").fill("91");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "lifetimeDays", "The remembered-browser lifetime must be between 1 and 90 days.");
    await expect(page.getByRole("radio", { name: "Disabled", exact: true })).toBeChecked();

    // Increasing while enabled saves directly with no confirmation step.
    await fillSettingsForm(page, { rememberBrowserEnabled: "true", lifetimeDays: "45" });
    await page.locator("#btnSave").click();
    await expect(page.getByText("Settings saved.", { exact: true })).toBeVisible();
    expect(await readSettingsForm(page, rememberBrowserPath)).toMatchObject({
      rememberBrowserEnabled: "true",
      lifetimeDays: "45",
    });

    // Shortening while enabled renders the review directly on Save POST with no draft ID in the URL.
    await fillSettingsForm(page, { rememberBrowserEnabled: "true", lifetimeDays: "14" });
    await page.locator("#btnSave").click();
    await expect(page.getByRole("heading", { level: 1, name: "Confirm remembered-browser change" })).toBeVisible();
    expect(new URL(page.url()).pathname).toBe(rememberBrowserPath);
    expect(new URL(page.url()).search).toBe("");
    await expect(page.locator('form input[type="hidden"][name="draft"]')).toHaveValue(/.+/);
    await expect(page.locator("dl.detail-list")).toContainText("45 days");
    await expect(page.locator("dl.detail-list")).toContainText("14 days");
    await expect(page.locator("#btnConfirm")).toHaveClass(/button-danger/);
    await expect(page.locator("#btnConfirm")).toHaveText("Confirm and shorten");

    // Review fits at phone width with no horizontal overflow.
    const desktopViewport = page.viewportSize()!;
    await page.setViewportSize({ width: 375, height: 812 });
    try {
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
      for (const control of [page.locator("#btnConfirm"), page.getByRole("link", { name: "Cancel", exact: true })]) {
        const box = (await control.boundingBox())!;
        expect(box.x).toBeGreaterThanOrEqual(-1);
        expect(box.x + box.width).toBeLessThanOrEqual(376);
      }
    } finally {
      await page.setViewportSize(desktopViewport);
    }

    // Cancel returns quietly without changing stored settings.
    await page.getByRole("link", { name: "Cancel", exact: true }).click();
    await expect(page).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);
    expect(await readSettingsForm(page, rememberBrowserPath)).toMatchObject({
      rememberBrowserEnabled: "true",
      lifetimeDays: "45",
    });

    // Confirming applies the shortened lifetime once.
    await fillSettingsForm(page, { rememberBrowserEnabled: "true", lifetimeDays: "14" });
    await saveSettings(page);
    expect(await readSettingsForm(page, rememberBrowserPath)).toMatchObject({
      rememberBrowserEnabled: "true",
      lifetimeDays: "14",
    });
  });
});

test("disabling and re-enabling remembered browsers works with scripts disabled", async ({ page, browser }) => {
  await withSettingsRestored(page, rememberBrowserPath, async () => {
    const storageState = await page.context().storageState();
    const noJsContext = await browser.newContext({ javaScriptEnabled: false, storageState });
    try {
      const noJsPage = await noJsContext.newPage();
      await noJsPage.goto(`${env.adminUrl}${rememberBrowserPath}`);
      await expect(noJsPage.getByRole("radio", { name: "Enabled", exact: true })).toBeChecked();

      // Disabling opens the server-rendered review directly with no scripts and no draft in the URL.
      await noJsPage.getByRole("radio", { name: "Disabled", exact: true }).check();
      await noJsPage.locator("#btnSave").click();
      await expect(noJsPage.getByRole("heading", { level: 1, name: "Confirm remembered-browser change" })).toBeVisible();
      expect(new URL(noJsPage.url()).pathname).toBe(rememberBrowserPath);
      expect(new URL(noJsPage.url()).search).toBe("");
      await expect(noJsPage.locator('form input[type="hidden"][name="draft"]')).toHaveValue(/.+/);
      await expect(noJsPage.locator("#btnConfirm")).toHaveText("Confirm and disable");

      // Confirm POST applies the disable and redirects back with the saved notice.
      await noJsPage.locator("#btnConfirm").click();
      await expect(noJsPage).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);
      await expect(noJsPage.getByText("Settings saved.", { exact: true })).toBeVisible();
      await expect(noJsPage.getByRole("radio", { name: "Disabled", exact: true })).toBeChecked();

      // Re-enabling while off needs no confirmation even with scripts disabled.
      await noJsPage.getByRole("radio", { name: "Enabled", exact: true }).check();
      await noJsPage.getByLabel("Remembered-browser lifetime, in days").fill("30");
      await noJsPage.locator("#btnSave").click();
      await expect(noJsPage).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);
      await expect(noJsPage.getByText("Settings saved.", { exact: true })).toBeVisible();
      await expect(noJsPage.getByRole("radio", { name: "Enabled", exact: true })).toBeChecked();
      await expect(noJsPage.getByLabel("Remembered-browser lifetime, in days")).toHaveValue("30");
    } finally {
      await noJsContext.close();
    }
  });
});

test("administrator verification follows the policy across secret reads, settings saves and console entry", async ({
  page,
  browser,
  users,
  clients,
}) => {
  test.setTimeout(180_000);
  await withSettingsRestored(page, rememberBrowserPath, async () => {
    const client = await clients.create();
    const adminUser = await users.create();
    await grantUserPermission(page, adminUser.id, "authserver", "manage-clients");
    await grantUserPermission(page, adminUser.id, "authserver", "read-settings");
    await grantUserPermission(page, adminUser.id, "authserver", "manage-settings");
    const { secret } = await turnOnTwoFactor(browser, adminUser);

    const adminCtx = await emptyBrowser(browser);
    try {
      const adminTab = await adminCtx.newPage();

      // 1. Opt in as the disposable administrator on the console over HTTPS, then sign out.
      await adminTab.goto(`${env.adminUrl}${rememberBrowserPath}`);
      await submitPassword(adminTab, adminUser.email, adminUser.password);
      await expect(adminTab).toHaveURL(/\/auth\/otp/);
      await adminTab.getByRole("checkbox", { name: "Remember this browser for 30 days", exact: true }).check();
      await adminTab.locator('input[name="otp"]').fill(await freshTotp(secret));
      await adminTab.getByRole("button", { name: "Verify" }).click();
      await expect(adminTab).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);
      await signOutOfConsole(adminTab);

      // 2. Return with password only: OTP is skipped, giving the console a live remembered-browser grant.
      await adminTab.goto(`${env.adminUrl}${rememberBrowserPath}`);
      await expect(adminTab).toHaveURL(/\/auth\/pwd/);
      await submitPassword(adminTab, adminUser.email, adminUser.password);
      await expect(adminTab).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);

      // The default trusts this sign-in. The initial tab does not request a secret.
      const reads: string[] = [];
      adminTab.on("request", (request) => {
        if (new URL(request.url()).pathname.endsWith("/authentication/secret")) reads.push(request.method());
      });
      await adminTab.goto(clientUrl(client.id, "authentication"));
      await expect(adminTab.locator("#clientSecret")).toHaveValue("");
      expect(reads).toEqual([]);
      await adminTab.locator("#showSecretBtn").click();
      await expect(adminTab.locator("#clientSecret")).not.toHaveValue("");
      expect(reads).toEqual(["POST"]);

      // Switching to selective makes the same read ask first. Cancel stays here.
      await page.goto(`${env.adminUrl}${rememberBrowserPath}`);
      await fillSettingsForm(page, { adminVerification: "selective" });
      await saveSettings(page);
      await adminTab.reload();
      await adminTab.locator("#copySecretBtn").click();
      const challenge = adminTab.getByRole("dialog");
      await expect(challenge).toContainText("Verify your identity to view or replace the client secret.");
      await challenge.getByRole("button", { name: "Cancel" }).click();
      await expect(adminTab).toHaveURL(clientUrl(client.id, "authentication"));
      await expect(adminTab.locator("#clientSecret")).toHaveValue("");
      expect(reads).toEqual(["POST", "POST"]);
      await expect(adminTab.locator("#copySecretBtn")).toBeEnabled();
      await expect(adminTab.locator("#secret-copied")).toBeEmpty();

      await adminTab.goto(clientUrl(client.id, "settings"));
      await adminTab.locator('textarea[name="description"]').fill("Presentation only");
      await adminTab.locator("#btnSave").click();
      await expect(adminTab.getByText("Settings saved.", { exact: true })).toBeVisible();

      await adminTab.goto(`${env.adminUrl}/account/otp`);
      await adminTab.locator('form[action="/auth/verify"]').getByRole("button", { name: "Dismiss" }).click();
      await expect(adminTab.getByText(/Lost your phone\?/).filter({ visible: true })).toBeVisible();
      await expect(adminTab.getByRole("link", { name: /Help for the last administrator/ })).toBeVisible();

      await adminTab.goto(`${env.adminUrl}${rememberBrowserPath}`);

      // The warning is visible before editing. Declining it leaves the page usable.
      const offer = adminTab.locator('form[action="/auth/verify"]');
      await expect(offer).toContainText("You skipped the code on this browser. You can verify your identity now or when prompted.");
      await offer.getByRole("button", { name: "Dismiss" }).click();
      await expect(offer).toBeHidden();
      await fillSettingsForm(adminTab, { rememberBrowserEnabled: "true", lifetimeDays: "45" });
      await adminTab.locator("#btnSave").click();
      await expect(adminTab.locator("#verify-continue")).toBeVisible();
      await adminTab.getByRole("link", { name: "Cancel", exact: true }).click();
      await expect(adminTab.getByLabel("Remembered-browser lifetime, in days")).toHaveValue("30");

      // A recent password needs only the missing code. Return without replaying the save.
      await offer.getByRole("button", { name: "Verify now" }).click();
      await expect(adminTab).toHaveURL(/\/auth\/otp/);
      await expect(adminTab.locator('input[name="rememberBrowser"]')).toHaveCount(0);
      await adminTab.locator('input[name="otp"]').fill(await freshTotp(secret));
      await adminTab.getByRole("button", { name: "Verify" }).click();

      await expect(adminTab).toHaveURL(`${env.adminUrl}${rememberBrowserPath}?signed_in_again=1`);
      await expect(
        adminTab.getByText("You've signed in again. If you had unsaved changes, re-enter them and save.", {
          exact: true,
        }),
      ).toBeVisible();
      await expect(adminTab.getByText("Settings saved.", { exact: true })).toHaveCount(0);
      await expect(adminTab.getByLabel("Remembered-browser lifetime, in days")).toHaveValue("30");
      expect(await readSettingsForm(page, rememberBrowserPath)).toMatchObject({
        rememberBrowserEnabled: "true",
        lifetimeDays: "30",
      });

      // 5. Deliberate retry after fresh proof succeeds and persists the updated lifetime.
      await fillSettingsForm(adminTab, { rememberBrowserEnabled: "true", lifetimeDays: "45" });
      await adminTab.locator("#btnSave").click();
      await expect(adminTab.getByText("Settings saved.", { exact: true })).toBeVisible();
      expect(await readSettingsForm(page, rememberBrowserPath)).toMatchObject({
        rememberBrowserEnabled: "true",
        lifetimeDays: "45",
      });

      // The same proof works for a different operation. On the next sign-in,
      // entry policy insists on a code despite the still-remembered browser.
      await adminTab.goto(clientUrl(client.id, "authentication"));
      await adminTab.locator("#showSecretBtn").click();
      await expect(adminTab.locator("#clientSecret")).not.toHaveValue("");
      await signOutOfConsole(adminTab);
      await fillSettingsForm(page, { adminVerification: "entry" });
      await saveSettings(page);
      await adminTab.goto(`${env.adminUrl}${rememberBrowserPath}`);
      await submitPassword(adminTab, adminUser.email, adminUser.password);
      await expect(adminTab).toHaveURL(/\/auth\/otp/);
      await expect(adminTab.locator('input[name="rememberBrowser"]')).toHaveCount(0);
      await adminTab.locator('input[name="otp"]').fill(await freshTotp(secret));
      await adminTab.getByRole("button", { name: "Verify" }).click();
      await expect(adminTab).toHaveURL(`${env.adminUrl}${rememberBrowserPath}`);
      await expect(offer).toHaveCount(0);
    } finally {
      await adminCtx.close();
    }
  });
});
