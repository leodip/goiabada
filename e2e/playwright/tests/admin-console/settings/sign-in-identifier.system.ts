import { type Page } from "@playwright/test";
import { sweepUsers } from "../../../lib/admin-console";
import { expect, test as base } from "../../../lib/fixtures";
import { env } from "../../../lib/environment";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";

const suiteAdmin = "SuiteAdmin";

// Changes the sign-in name, and puts it, self-registration and the administrator's username back after
// the test. Fixtures rather than a finally: while users sign in by username the administrator's email
// is refused, and a test cut off at its time limit there would lock every later test out of the
// console. The two are apart, so that a failure to change or restore the settings still leaves the
// username to be put back.
const test = base.extend<{
  namedAdmin: Page;
  selectIdentifier: (choice: string) => Promise<void>;
  visitor: Page;
}>({
  // A page signed in as the administrator, who has a username until the test ends. One an interrupted
  // run left is taken for none, which is what it was before that run.
  namedAdmin: async ({ context }, use) => {
    const page = await context.newPage();
    const profile = env.authUrl + "/account/profile";
    const changeName = async (name: string) => {
      await page.goto(profile);
      await page.locator("#username").fill(name);
      await page.locator('form[action="/account/profile"] button[type="submit"]').click();
      await expect(page.locator(".notice-positive")).toBeVisible();
    };
    await page.goto(profile);
    const original = await page.locator("#username").inputValue();
    const named = original !== "" && original !== suiteAdmin;
    if (!named) await changeName(suiteAdmin);
    await use(page);
    if (!named) await changeName("");
    await page.close();
  },
  selectIdentifier: async ({ namedAdmin: page }, use) => {
    const select = async (choice: string) => {
      await page.goto(env.adminUrl + "/admin/settings/sign-in-methods");
      await page.locator("#identifier").selectOption(choice);
      await page.locator("#btnSaveSignInIdentifier").click();
      await expect(page.locator("#formSignInIdentifier").getByText("Sign-in name saved.", { exact: true })).toBeVisible();
      await expect(page.locator("#formSignInMethods .notice-positive")).toHaveCount(0);
      await expect(page.locator("#identifier")).toHaveValue(choice);
    };
    // The console refuses a sign-in name that a user lacks, and a test that failed while cleaning up
    // may have left users with no username: they are deleted first. The system project runs serially
    // after every other test, so none of them is in use.
    await sweepUsers(page);
    await withSettingsRestored(page, "/admin/settings/general", async () => {
      await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: false });
      await saveSettings(page);
      await use(select);
      // First of all that is put back: until it is, the administrator cannot sign in by email, nor do
      // without the username.
      await select("email:required");
    });
  },
  visitor: async ({ browser }, use) => {
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    await use(await context.newPage());
    await context.close();
  },
});

test("sign-in and signup use the active name for native validation, focus and autofill", async ({ visitor, selectIdentifier }) => {
  for (const choice of ["email:required", "username:optional", "email_or_username:optional"]) {
    if (choice !== "email:required") await selectIdentifier(choice);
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
});
