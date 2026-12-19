// A user deleting their own account from Account, Delete account (#783): with the password alone,
// with a one-time code and with a recovery code, each asked first in a confirmation dialog,
// landing on /account/deleted, sending "Your account was deleted", and leaving nothing to sign in
// with. A wrong password is refused on the form, with nothing deleted.
import type { APIRequestContext, Browser, Page } from "@playwright/test";
import { cancelDialog, confirmDialog, expectFieldRefusal } from "../../../lib/admin-console";
import { submitPassword } from "../../../lib/browser-sign-in";
import { signInToConsole, turnOnTwoFactor, type ConsoleUser } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { mailTo, waitForSubject } from "../../../lib/mailpit";
import { freshTotp } from "../../../lib/totp";

// Presses Delete my account and answers the dialog, which asks first.
async function deleteMyAccount(page: Page) {
  await page.getByRole("button", { name: "Delete my account" }).click();
  await confirmDialog(page, "This can't be undone.");
}

// The page the deletion lands on, the same for anyone, with no menu.
async function expectDeleted(page: Page) {
  await expect(page).toHaveURL(`${env.adminUrl}/account/deleted`);
  await expect(page.getByRole("heading", { name: "Your account is deleted" })).toBeVisible();
  await expect(page.getByText("account is gone, and you're signed out everywhere.")).toBeVisible();
  await expect(page.locator("nav.sidebar")).toHaveCount(0);
  // A reload resubmits nothing and draws the same page.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Your account is deleted" })).toBeVisible();
}

// The deletion notice, in Mailpit, sent after the response.
async function expectDeletionNotice(request: APIRequestContext, address: string) {
  await waitForSubject(request, address, "Your account was deleted");
}

// Nothing is left to sign in with: the password page refuses the address and password.
async function expectSignInRefused(browser: Browser, user: ConsoleUser) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  await page.goto(`${env.adminUrl}/account/profile`);
  await submitPassword(page, user.email, user.password);
  await expect(page).toHaveURL(new RegExp(`^${env.authUrl}/auth/pwd\\?`));
  await expect(page.locator("#pwd-error")).toBeVisible();
  await context.close();
}

test("a deletion with the password checks Cancel and a wrong password first, then lands on /account/deleted, mails the user and ends the account", async ({
  browser,
  request,
  users,
}) => {
  const user = await users.create({ emailVerified: true });
  const own = await signInToConsole(browser, user, "/account/delete");
  const page = own.page;

  await expect(page).toHaveTitle(/^Delete your account – /);
  await expect(page.getByRole("heading", { name: "Delete your account", level: 1 })).toBeVisible();
  await expect(page.getByText("account is deleted at once. This can't be undone.")).toBeVisible();
  await expect(page.getByText("What's deleted:")).toBeVisible();
  await expect(page.getByText("What isn't:")).toBeVisible();
  // Without two-factor authentication the page asks for the password alone.
  await expect(page.locator('input[name="otp"]')).toHaveCount(0);

  // Cancel deletes nothing.
  await page.getByLabel("Password", { exact: true }).fill(user.password);
  await page.getByRole("button", { name: "Delete my account" }).click();
  await cancelDialog(page, "Delete your account?");
  await expect(page).toHaveURL(`${env.adminUrl}/account/delete`);

  // A wrong password is refused on the form, with nothing deleted.
  await page.getByLabel("Password", { exact: true }).fill("not-the-password");
  await deleteMyAccount(page);
  await expect(page).toHaveURL(`${env.adminUrl}/account/delete`);
  await expectFieldRefusal(page, "password", "That password isn't right. Try again.");
  await expect(page.locator("#password")).toHaveValue("");

  await page.getByLabel("Password", { exact: true }).fill(user.password);
  await deleteMyAccount(page);
  user.markDeleted();
  await expectDeleted(page);

  // The console's session is gone: an account page sends the browser to sign in.
  await page.goto(`${env.adminUrl}/account/profile`);
  await expect(page).toHaveURL(new RegExp(`^${env.authUrl}/auth/`));
  await own.context.close();

  await expectDeletionNotice(request, user.email);
  await expectSignInRefused(browser, user);
});

test("with two-factor authentication on, a deletion with the one-time code", async ({ browser, request, users }) => {
  const user = await users.create({ emailVerified: true });
  // Stay in the session that enrolled two-factor authentication so only two codes are needed
  // (enrolment on the previous step, deletion on the current one) instead of a third step's wait.
  const own = await signInToConsole(browser, user, "/account/otp");
  const secret = (await own.page.locator("#otp-secret").innerText()).trim();
  await own.page.locator("#password").fill(user.password);
  await own.page.locator("#otp").fill(await freshTotp(secret));
  await own.page.getByRole("button", { name: "Turn on two-factor authentication" }).click();
  await expect(own.page.getByText("Two-factor authentication is on.")).toBeVisible();

  await own.page.goto(`${env.adminUrl}/account/delete`);
  await own.page.getByLabel("Password", { exact: true }).fill(user.password);
  await own.page.getByLabel("One-time code").fill(await freshTotp(secret));
  await deleteMyAccount(own.page);
  user.markDeleted();
  await expectDeleted(own.page);
  await own.context.close();

  await expectDeletionNotice(request, user.email);
  await expectSignInRefused(browser, user);
});

test("delete and recreate recovery codes, then confirm account deletion with a new code", async ({ browser, request, users }) => {
  const user = await users.create({ emailVerified: true });
  const { secret } = await turnOnTwoFactor(browser, user);
  const own = await signInToConsole(browser, { ...user, otpSecret: secret }, "/account/recovery-codes");
  const page = own.page;
  const remove = page.getByRole("button", { name: "Delete recovery codes", exact: true });
  await page.locator("#delete-codes-password").fill(user.password);
  await remove.click();
  await cancelDialog(page, "Deleting these codes leaves you without a backup");
  await page.reload();
  await expect(page.getByText("10 of your 10 recovery codes are unused.")).toBeVisible();
  await page.locator("#delete-codes-password").fill(user.password);
  await remove.click();
  await confirmDialog(page, "Delete recovery codes");
  await expect(page.getByText("You have no recovery codes.")).toBeVisible();

  // A fresh sign-in still asks for the app's code, with no recovery choice.
  const other = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const tab = await other.newPage();
  await tab.goto(`${env.adminUrl}/account/profile`);
  await submitPassword(tab, user.email, user.password);
  await expect(tab.locator("#otp")).toBeVisible();
  await expect(tab.getByRole("button", { name: "Use a recovery code instead" })).toHaveCount(0);
  await other.close();

  // With no set to replace, generation goes straight to the one-time display.
  await page.locator("#recovery-codes-password").fill(user.password);
  await page.getByRole("button", { name: "Generate recovery codes" }).click();
  const code = await page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").first().innerText();
  await page.goto(`${env.adminUrl}/account/delete`);

  // The choice swaps the one-time code for the recovery code, and back.
  await page.getByRole("button", { name: "Use a recovery code instead" }).click();
  await expect(page.getByLabel("One-time code")).toBeHidden();
  await page.getByRole("button", { name: "Use your authenticator app instead" }).click();
  await expect(page.getByLabel("Recovery code")).toBeHidden();
  await page.getByRole("button", { name: "Use a recovery code instead" }).click();

  // A wrong code is refused on its field, and the recovery code stays the one asked for.
  await page.getByLabel("Password", { exact: true }).fill(user.password);
  await page.getByLabel("Recovery code").fill("0000-0000-0000-0000-0000-0000");
  await deleteMyAccount(page);
  await expectFieldRefusal(page, "recoveryCode", "That recovery code isn't right, or it was already used.");
  await page.waitForLoadState();
  await expect(page.locator("#password")).toHaveValue("");

  await page.getByLabel("Password", { exact: true }).fill(user.password);
  await page.getByLabel("Recovery code").fill(code.trim());
  await deleteMyAccount(page);
  user.markDeleted();
  await expectDeleted(page);
  await own.context.close();

  await expectDeletionNotice(request, user.email);
  // One notice: the deletion's, with no "recovery code used" notice beside it (#783 decision 2).
  const subjects = (await mailTo(request, user.email)).map((message) => message.Subject);
  expect(subjects).not.toContain("A recovery code was used to sign in");
  await expectSignInRefused(browser, user);
});
