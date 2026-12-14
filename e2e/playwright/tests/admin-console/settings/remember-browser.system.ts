// Settings - Remembered browsers. Runs alone, and every test puts the settings back.
import { expect, test } from "../../../lib/fixtures";
import { expectFieldRefusal } from "../../../lib/admin-console";
import { env } from "../../../lib/environment";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";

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

    // Non-integer lifetime is refused at its own field.
    await page.getByRole("radio", { name: "Enabled", exact: true }).check();
    await page.getByLabel("Remembered-browser lifetime, in days").fill("14.5");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "lifetimeDays", "Enter the remembered-browser lifetime as a whole number of days, from 1 to 90.");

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
