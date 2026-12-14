// Settings - Remembered browsers. Runs alone, and every test puts the settings back.
import { expect, test } from "../../../lib/fixtures";
import { expectFieldRefusal, grantUserPermission, signOutOfConsole } from "../../../lib/admin-console";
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
    await expect(settingsNav.nth(1)).toHaveText("Remembered browsers");

    await settingsNav.nth(1).click();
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

test("skipped administrator session triggers step-up on settings save, discards unsaved changes on return, and succeeds on explicit retry", async ({
  page,
  browser,
  users,
}) => {
  test.setTimeout(120_000);
  await withSettingsRestored(page, rememberBrowserPath, async () => {
    const adminUser = await users.create();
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

      // 3. Attempt a protected settings save (increasing lifetime to 45 -> direct PUT) and cancel step-up:
      //    redirected to /auth/pwd; leaving without signing in mutates nothing.
      await fillSettingsForm(adminTab, { rememberBrowserEnabled: "true", lifetimeDays: "45" });
      await adminTab.locator("#btnSave").click();
      await expect(adminTab).toHaveURL(/\/auth\/pwd/);

      await adminTab.goto(`${env.adminUrl}${rememberBrowserPath}`);
      await expect(adminTab.getByLabel("Remembered-browser lifetime, in days")).toHaveValue("30");

      // 4. Attempt again and complete fresh same-account password + OTP proof (prompt=login excludes skip):
      //    returns to the canonical GET with unsaved changes discarded and no automatic write.
      await fillSettingsForm(adminTab, { rememberBrowserEnabled: "true", lifetimeDays: "45" });
      await adminTab.locator("#btnSave").click();
      await expect(adminTab).toHaveURL(/\/auth\/pwd/);
      await submitPassword(adminTab, adminUser.email, adminUser.password);
      await expect(adminTab).toHaveURL(/\/auth\/otp/);
      await expect(adminTab.locator('input[name="rememberBrowser"]')).toHaveCount(0);
      await adminTab.locator('input[name="otp"]').fill(await freshTotp(secret));
      await adminTab.getByRole("button", { name: "Verify" }).click();

      await expect(adminTab).toHaveURL(`${env.adminUrl}${rememberBrowserPath}?signed_in_again=1`);
      await expect(
        adminTab.getByText("You've signed in again. Review the current details, re-enter any changes, and submit the action again.", {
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
    } finally {
      await adminCtx.close();
    }
  });
});
