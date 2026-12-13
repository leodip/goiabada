// Registration carries on the sign-in that started it (#622): someone who registers from an app's
// sign-in page, through its Create an account link, is signed straight in with the new account and
// taken on into the app, through the acceptance step, without typing the password again. With email
// verification, the mailed link does the same when it is opened in the same browser; opened in
// another, it activates the account and the page sends the person back to the app. The app has a
// brand of its own (#812): the registration and activation pages reached from its sign-in, and the
// activation email (#817), are drawn in it, and the activation pages opened in another browser, which
// holds no sign-in, in the default.
//
// Registration is a setting, so this runs alone, as a system test, and puts the settings back. The
// app is a client of the test's own, with a must-accept document for it alone, which the fixture
// retires, and a brand of the test's own, deleted when the test ends; so are the accounts registered.
import type { Browser, Page } from "@playwright/test";
import { deleteUser, idFromListLink, publishLegalDocument, setClientBrand, setLegalDocumentApps } from "../../../lib/admin-console";
import { defaultBrand, expectDrawnInPlumDark, expectDrawnInSeededDefault, mailLook, plumDarkMail, withBrand } from "../../../lib/brands";
import { declineKeepSignedInIfShown, openSignIn, redirectParams, testRedirectUri } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, type TestClient, test } from "../../../lib/fixtures";
import { linksIn, waitForMail } from "../../../lib/mailpit";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { browserSignInClient } from "../../../lib/test-clients";
import { uniqueIdentifier } from "../../../lib/unique";

const general = "/admin/settings/general";
const password = "a-registered-password";

// Opens the client's sign-in in a browser of its own and follows the password page's Create an
// account link.
async function createAnAccountFrom(browser: Browser, client: TestClient) {
  const { context, page } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
  await expect(page).toHaveURL(/\/auth\/pwd/);
  await page.getByRole("link", { name: "Create an account" }).click();
  await expect(page).toHaveTitle(/^Create an account – /);
  return { context, page };
}

// Chooses the password on the form in front of the user, the registration form or the mailed link's.
async function choosePassword(page: Page) {
  await page.locator("#password").fill(password);
  await page.locator("#passwordConfirmation").fill(password);
  await page.getByRole("button", { name: "Create account", exact: true }).click();
}

// Accepts the app's terms on the step, the one document it lists, and expects the app to get its code.
async function acceptAndReachTheApp(page: Page, terms: string) {
  await expect(page).toHaveURL(/\/auth\/legal-acceptance/);
  await expect(page.locator("form").getByRole("link", { name: terms })).toBeVisible();
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Accept", exact: true }).click();
  await page.waitForURL((url) => url.href.startsWith(testRedirectUri));
  expect(redirectParams(new URL(page.url())).get("code"), "the app gets its code").toBeTruthy();
}

async function deleteRegistered(page: Page, email: string) {
  await deleteUser(page, await idFromListLink(page, `${env.adminUrl}/admin/users?query=${email.split("@")[0]}`, email));
}

test("registering from an app's sign-in signs the new user in, and on through the acceptance step into the app", async ({
  page,
  browser,
  clients,
  legalDocuments,
}) => {
  const { client } = await browserSignInClient(page, clients);
  const terms = await legalDocuments.create({ kind: "must_accept", markdown: "Be nice to each other." });
  await setLegalDocumentApps(page, terms.id, [client.identifier]);
  await publishLegalDocument(page, terms.id);
  const email = `${uniqueIdentifier("u")}@example.com`;

  await withBrand(page, { appearance: "dark", theme: "plum" }, async (brand) => {
    await setClientBrand(page, client.id, brand);
    await withSettingsRestored(page, general, async () => {
      await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: false });
      await saveSettings(page);

      const { context, page: user } = await createAnAccountFrom(browser, client);
      await expectDrawnInPlumDark(user, brand.id);
      await user.locator("#email").fill(email);
      await choosePassword(user);
      // No "Account created" page and no password typed again: straight on through the
      // stay-signed-in question to the app's terms, in the app's brand.
      await expect(user).toHaveURL(/\/auth\/keep-signed-in/);
      await expectDrawnInPlumDark(user, brand.id);
      await declineKeepSignedInIfShown(user);
      await expect(user).toHaveURL(/\/auth\/legal-acceptance/);
      await expectDrawnInPlumDark(user, brand.id);
      await acceptAndReachTheApp(user, terms.title);
      await context.close();
    });
  });
  await deleteRegistered(page, email);
});

test("with email verification, the mailed link carries on the sign-in in the same browser, and anywhere else sends the person back", async ({
  page,
  browser,
  request,
  clients,
  legalDocuments,
}) => {
  const { client } = await browserSignInClient(page, clients);
  const terms = await legalDocuments.create({ kind: "must_accept", markdown: "Be nice to each other." });
  await setLegalDocumentApps(page, terms.id, [client.identifier]);
  await publishLegalDocument(page, terms.id);
  const sameBrowser = `${uniqueIdentifier("u")}@example.com`;
  const otherBrowser = `${uniqueIdentifier("u")}@example.com`;
  const seeded = await defaultBrand(page);

  await withBrand(page, { appearance: "dark", theme: "plum" }, async (brand) => {
    await setClientBrand(page, client.id, brand);
    await withSettingsRestored(page, general, async () => {
      await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: true });
      await saveSettings(page);

      // Opened in the browser that started the sign-in: on into the app, every page in its brand.
      const own = await createAnAccountFrom(browser, client);
      await expectDrawnInPlumDark(own.page, brand.id);
      await own.page.locator("#email").fill(sameBrowser);
      await own.page.getByRole("button", { name: "Create account", exact: true }).click();
      await expect(own.page.getByRole("heading", { name: "Check your email" })).toBeVisible();
      await expectDrawnInPlumDark(own.page, brand.id);
      // The activation email is drawn in the app's brand too, a Dark brand's in its dark palette (#817).
      const activation = await waitForMail(request, sameBrowser);
      expect(activation.subject).toBe("Activate your account");
      expect(mailLook(activation.html)).toMatchObject({ canvas: plumDarkMail.canvas, colorScheme: "dark" });
      const link = linksIn(activation).find((l) => l.includes("/account/activate"))!;
      await own.page.goto(link);
      await expect(own.page.getByRole("heading", { name: "Choose your password" })).toBeVisible();
      await expectDrawnInPlumDark(own.page, brand.id);
      await choosePassword(own.page);
      await expect(own.page).toHaveURL(/\/auth\/keep-signed-in/);
      await expectDrawnInPlumDark(own.page, brand.id);
      await declineKeepSignedInIfShown(own.page);
      await acceptAndReachTheApp(own.page, terms.title);
      await own.context.close();

      // Opened in another browser: the account is activated, and the page sends the person back.
      // That browser holds no sign-in, so its pages are drawn in the default brand.
      const started = await createAnAccountFrom(browser, client);
      await started.page.locator("#email").fill(otherBrowser);
      await started.page.getByRole("button", { name: "Create account", exact: true }).click();
      await expect(started.page.getByRole("heading", { name: "Check your email" })).toBeVisible();
      const otherLink = linksIn(await waitForMail(request, otherBrowser)).find((l) => l.includes("/account/activate"))!;
      const elsewhere = await browser.newContext({ storageState: { cookies: [], origins: [] } });
      const other = await elsewhere.newPage();
      await other.goto(otherLink);
      await expect(other.getByRole("heading", { name: "Choose your password" })).toBeVisible();
      await expectDrawnInSeededDefault(other, seeded.id);
      await choosePassword(other);
      await expect(other.getByRole("heading", { name: "Account activated" })).toBeVisible();
      await expectDrawnInSeededDefault(other, seeded.id);
      await expect(other.getByText("Go back to the application you were signing in to")).toBeVisible();
      await expect(other.locator("code.auth-address")).toHaveText(otherBrowser);
      await expect(other.getByRole("link", { name: "Sign in to your account" })).toHaveAttribute("href", `${env.adminUrl}/account/profile`);
      await elsewhere.close();
      await started.context.close();
    });
  });
  await deleteRegistered(page, sameBrowser);
  await deleteRegistered(page, otherBrowser);
});
