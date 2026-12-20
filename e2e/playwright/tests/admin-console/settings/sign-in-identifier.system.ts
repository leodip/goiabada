import { expect, test } from "../../../lib/fixtures";
import { env } from "../../../lib/environment";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";

// The system project runs serially after the user fixtures have been removed.
// Leave the administrator's address in place so email sign-in can always be restored.
test("sign-in and signup use the active name for native validation, focus and autofill", async ({ page, browser }) => {
  const profile = env.authUrl + "/account/profile";
  const settings = env.adminUrl + "/admin/settings/sign-in-methods";
  await page.goto(profile);
  const original = await page.locator("#username").inputValue();
  const changeName = async (name: string) => {
    await page.goto(profile);
    await page.locator("#username").fill(name);
    await page.locator('form[action="/account/profile"] button[type="submit"]').click();
    await expect(page.locator(".notice-positive")).toBeVisible();
  };
  const select = async (choice: string) => {
    await page.goto(settings);
    await page.locator("#identifier").selectOption(choice);
    await page.locator("#btnSaveSignInIdentifier").click();
    await expect(page.locator("#formSignInIdentifier").getByText("Sign-in name saved.", { exact: true })).toBeVisible();
    await expect(page.locator("#formSignInMethods .notice-positive")).toHaveCount(0);
    await expect(page.locator("#identifier")).toHaveValue(choice);
  };
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const visitor = await context.newPage();
  try {
    if (!original) await changeName("SuiteAdmin");
    await withSettingsRestored(page, "/admin/settings/general", async () => {
      await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: false });
      await saveSettings(page);
      try {
        for (const choice of ["email:required", "username:optional", "email_or_username:optional"]) {
          if (choice !== "email:required") await select(choice);
          await visitor.goto(env.authUrl + "/account");
          const login = visitor.locator("#email");
          await expect(login).toBeFocused();
          await expect(login).toHaveAttribute("autocomplete", "username");
          await expect(login).toHaveAttribute("type", choice === "email:required" ? "email" : "text");
          await visitor.goto(env.authUrl + "/account/register");
          const name = visitor.locator('input[autocomplete="username"]');
          await expect(name).toBeFocused();
          await expect(name).toHaveAttribute("type", choice === "email:required" ? "email" : "text");
          await expect(visitor.locator("#email")).toHaveCount(choice === "username:optional" ? 0 : 1);
        }
      } finally {
        await select("email:required");
      }
    });
  } finally {
    await context.close();
    if (!original) await changeName(original);
  }
});
