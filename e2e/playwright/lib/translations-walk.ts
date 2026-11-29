// The phone-width walk of a translation: every page the console and the auth server draw in it,
// at the smallest supported phone width in the light and the dark scheme, including tabs, tables,
// dialogs and refusals, each held to fitsIn. The walk of each row of the table in lib/translations.ts
// (tests/accessibility/translations.spec.ts and translations.system.ts) reads the pages as its
// language's readers see them. The right-to-left walk (right-to-left.spec.ts and
// right-to-left.system.ts) reads the same pages in English, each drawn right to left by
// lib/right-to-left.ts (#936 decision 10), so a page that overflows only right to left is found
// before a right-to-left language ships.
import type { Browser, Page } from "@playwright/test";
import { addGroupAttribute, addRedirectUri, choose, clientUrl, confirmDialog, deleteUser, groupUrl, idInRowLink, legalDocumentUrl, resourceUrl, userUrl } from "./admin-console";
import { brandUrl, defaultBrand } from "./brands";
import { openSignIn } from "./browser-sign-in";
import { signInToConsole } from "./console-user";
import { env } from "./environment";
import { expect, test } from "./fixtures";
import { solidPng } from "./images";
import { linksIn, waitForMail } from "./mailpit";
import { rewriteRightToLeft } from "./right-to-left";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "./settings";
import { browserSignInClient } from "./test-clients";
import { freshTotp } from "./totp";
import { fitsIn, type Translation } from "./translations";
import { uniqueIdentifier } from "./unique";

// The tab a walk reads the console's pages in: the test's own, signed in as the administrator, or,
// for a right-to-left walk, a tab of the same session in a browser drawing them right to left. The
// fixtures keep to the test's own tab, so what they create and remove is not drawn right to left.
async function readingTab(page: Page, browser: Browser, dir: "ltr" | "rtl"): Promise<Page> {
  if (dir === "ltr") return page;
  // Inside a test, browser.newContext() starts from the test's options, which carry the
  // administrator's signed-in state.
  const context = await browser.newContext();
  await rewriteRightToLeft(context);
  return context.newPage();
}

// The walk of the pages a test reaches without changing a global setting.
export function walkPagesIn(translation: Translation, dir: "ltr" | "rtl" = "ltr") {
  const { name, tag, regionalTag } = translation;
  // What readies each browser the walk opens for the pages it reads: for a right-to-left walk, the
  // rewrite that draws them right to left.
  const prepare = dir === "rtl" ? rewriteRightToLeft : undefined;
  // Named by the tag, which, unlike "Portuguese (Brazil)", is safe in a path.
  const missingPage = `missing-${tag.toLowerCase()}-page`;

  for (const theme of ["light", "dark"] as const) {
    test(`${name} console pages fit a phone in ${theme}`, async ({ page, browser, clients, groups, resources, users }) => {
      const wording = translation.console;
      test.setTimeout(180_000);
      // Fixture helpers run on English tabs; only the tab under inspection speaks the row's language.
      const client = await clients.create();
      const group = await groups.create();
      const resource = await resources.create({ permissions: ["read"] });
      const user = await users.create();
      await addGroupAttribute(page, group.id, { key: "department", value: wording.attributeValue });
      const groupEdit = await page.locator('a[href*="/attributes/edit/"]').first().getAttribute("href");
      await page.goto(`${userUrl(user.id, "attributes")}/add`);
      await page.locator("#attributeKey").fill("department");
      await page.locator('[name="attributeValue"]').fill(wording.attributeValue);
      await page.locator("#btnSave").click();
      await expect(page).toHaveURL(new RegExp(`/admin/users/${user.id}/attributes(?:\\?|$)`));
      const userEdit = await page.locator('a[href*="/attributes/edit/"]').first().getAttribute("href");
      await page.goto(resourceUrl(resource.id, "users-with-permission"));
      const grant = await page.locator('a[href*="/users-with-permission/add/"]').getAttribute("href");
      const seededBrand = await defaultBrand(page);

      const own = await readingTab(page, browser, dir);
      await own.setViewportSize({ width: 320, height: 740 });
      own.setDefaultTimeout(10_000);
      await own.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
      await own.setExtraHTTPHeaders({ "Accept-Language": regionalTag });
      const urls = [
        `${env.adminUrl}/`,
        ...["clients", "groups", "resources", "users"].flatMap((kind) => [`${env.adminUrl}/admin/${kind}`, `${env.adminUrl}/admin/${kind}/new`]),
        ...(["settings", "logo", "tokens", "authentication", "oauth2-flows", "redirect-uris", "sign-out-redirect-uris", "backchannel-logout", "web-origins", "user-sessions", "permissions", "introspection", "legal-documents", "delete"] as const).map((tab) => clientUrl(client.id, tab)),
        ...(["settings", "attributes", "members", "permissions", "delete"] as const).map((tab) => groupUrl(group.id, tab)),
        `${groupUrl(group.id, "attributes")}/add`, `${groupUrl(group.id, "members")}/add`, new URL(groupEdit!, env.adminUrl).href,
        ...(["details", "profile", "picture", "email", "phone", "address", "authentication", "connected-clients", "legal-documents", "sessions", "attributes", "permissions", "groups", "delete"] as const).map((tab) => userUrl(user.id, tab)),
        `${userUrl(user.id, "attributes")}/add`, new URL(userEdit!, env.adminUrl).href,
        ...(["settings", "permissions", "users-with-permission", "groups-with-permission", "delete"] as const).map((tab) => resourceUrl(resource.id, tab)),
        new URL(grant!, env.adminUrl).href,
        ...["general", "branding", "branding/new", "sessions", "tokens", "keys", "email", "email/send-test-email", "email/templates", `email/templates/password_reset_link/${tag}`, "turnstile", "audit-logs", "audit-log-viewer"].map((tab) => `${env.adminUrl}/admin/settings/${tab}`),
        brandUrl(seededBrand.id, "edit"), brandUrl(seededBrand.id, "delete"),
        ...["profile", "picture", "email", "email-verification", "phone", "address", "change-password", "otp", "applications", "legal-documents", "sessions", "data", "delete", "deleted"].map((tab) => `${env.adminUrl}/account/${tab}`),
        `${env.adminUrl}/${missingPage}`, `${env.adminUrl}/auth/callback`, `${env.adminUrl}/auth/logout`,
      ];
      for (const url of urls) {
        await test.step(url, async () => {
          const response = await own.goto(`${url}${url.includes("?") ? "&" : "?"}ui_locales=${tag}`);
          expect(response?.status()).toBe(url.includes(missingPage) ? 404 : url.endsWith("/auth/callback") ? 405 : 200);
          await fitsIn(own, translation, dir);
          if (url === `${env.adminUrl}/`) {
            expect((await own.locator(".identity-row-who").boundingBox())!.width).toBeGreaterThanOrEqual(128);
          }
          if (url === `${env.adminUrl}/admin/settings/branding`) {
            await expect(own.locator(".tag-note").first()).toHaveText(wording.defaultBrandTag);
          }
          if (url === `${env.adminUrl}/admin/settings/turnstile`) {
            await expect(own.locator('label[for="turnstileSiteKey"]')).toHaveText(wording.siteKey);
            await expect(own.locator('label[for="turnstileSecretKey"]')).toContainText(wording.secretKey);
          }
          if (url === `${env.adminUrl}/admin/settings/audit-log-viewer`) {
            await expect(own.locator('button[type="submit"]').filter({ hasText: wording.filter })).toBeVisible();
          }
        });
      }

      await own.goto(`${clientUrl(client.id, "settings")}?ui_locales=${tag}`);
      await own.locator("#clientIdentifier").fill(`${client.identifier}-${wording.renamedSuffix}`);
      await own.locator("#btnSave").click();
      await expect(own.locator("dialog[open]")).toBeVisible();
      await fitsIn(own, translation, dir);
      await own.getByRole("button", { name: wording.cancel, exact: true }).click();

      await own.goto(`${env.adminUrl}/admin/settings/keys?ui_locales=${tag}`);
      await own.locator('button[data-format="pem"]').first().click();
      await expect(own.locator("#publicKeyDialog")).toBeVisible();
      await fitsIn(own, translation, dir);
      await own.keyboard.press("Escape");

      await own.goto(`${clientUrl(client.id, "logo")}?ui_locales=${tag}`);
      await own.locator("#imageUploadInput").setInputFiles({ name: "logo.png", mimeType: "image/png", buffer: solidPng(600, 600, [50, 120, 180]) });
      await expect(own.locator("#confirmCropBtn")).toBeEnabled();
      await fitsIn(own, translation, dir);
      await own.locator("#cancelCropBtn").click();

      await own.goto(`${clientUrl(client.id, "tokens")}?ui_locales=${tag}`);
      const lifetime = own.locator('[data-duration-for="tokenExpirationInSeconds"]');
      await own.locator("#tokenExpirationInSeconds").fill("5400");
      await expect(lifetime).toHaveText(wording.tokenLifetime);
      await own.locator("#tokenExpirationInSeconds").fill("x");
      await expect(lifetime).toHaveText(wording.wholeSecondsRefusal);
      await fitsIn(own, translation, dir);

      await own.goto(`${resourceUrl(resource.id, "delete")}?ui_locales=${tag}`);
      await own.locator('[name="resourceIdentifier"]').fill("incorrect");
      await own.getByRole("button", { name: wording.deleteResource, exact: true }).click();
      await expect(own.getByRole("alert")).toContainText(wording.wrongResourceIdentifier);
      await fitsIn(own, translation, dir);
      // Keep fixture cleanup in its original language.
      await own.setExtraHTTPHeaders({});
      if (own !== page) await own.context().close();
    });

    // The documents are the test's own: a draft the fixture deletes, and a notice published to a
    // client of the test's own, so no other test's sign-in shows it, which the fixture retires.
    test(`${name} legal documents pages fit a phone in ${theme}`, async ({ page, browser, clients, legalDocuments }) => {
      test.setTimeout(90_000);
      const client = await clients.create();
      const draft = await legalDocuments.create({ markdown: "# Draft\n\nNot published yet." });
      const published = await legalDocuments.create({ markdown: "# Notice\n\n| Data | Kept for |\n|---|---|\n| Email | A year |", apps: [client.identifier], publish: true });

      const own = await readingTab(page, browser, dir);
      await own.setViewportSize({ width: 320, height: 740 });
      own.setDefaultTimeout(10_000);
      await own.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
      await own.setExtraHTTPHeaders({ "Accept-Language": regionalTag });
      const list = `${env.adminUrl}/admin/legal-documents`;
      for (const url of [
        list,
        `${list}/new`,
        legalDocumentUrl(draft.id, "draft"),
        legalDocumentUrl(draft.id, "apps"),
        legalDocumentUrl(published.id, "versions"),
        `${legalDocumentUrl(published.id, "versions")}/1`,
        legalDocumentUrl(draft.id, "delete"),
      ]) {
        await test.step(url, async () => {
          const response = await own.goto(`${url}?ui_locales=${tag}`);
          expect(response?.status()).toBe(200);
          await fitsIn(own, translation, dir);
        });
      }
      // Keep fixture cleanup in its original language.
      await own.setExtraHTTPHeaders({});
      if (own !== page) await own.context().close();
    });

    test(`${name} sign-in, two-factor, consent and public pages fit a phone in ${theme}`, async ({ page, browser, clients, users }) => {
      const wording = translation.signIn;
      test.setTimeout(120_000);
      const { client } = await browserSignInClient(page, clients, { consentRequired: true });
      const user = await users.create();
      const signIn = await openSignIn(browser, { clientId: client.identifier, scope: "openid profile email", params: { ui_locales: tag, acr_values: "urn:goiabada:level2_mandatory" }, prepare });
      const own = signIn.page;
      await own.setViewportSize({ width: 320, height: 740 });
      await own.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
      await own.setExtraHTTPHeaders({ "Accept-Language": regionalTag });
      await fitsIn(own, translation, dir);
      await own.getByRole("button", { name: wording.signIn, exact: true }).click();
      await expect(own.getByRole("alert")).toContainText(wording.emailRequired);
      await fitsIn(own, translation, dir);
      await own.locator("#email").fill(user.email);
      await own.locator("#password").fill(user.password);
      await own.getByRole("button", { name: wording.signIn, exact: true }).click();
      await expect(own.locator("#otp-secret")).toBeVisible();
      await fitsIn(own, translation, dir);
      await own.locator("#otp").fill("incorrect");
      await own.getByRole("button", { name: wording.verifyOtp, exact: true }).click();
      await fitsIn(own, translation, dir);
      await own.locator("#otp").fill(await freshTotp((await own.locator("#otp-secret").innerText()).trim()));
      await own.getByRole("button", { name: wording.verifyOtp, exact: true }).click();
      // The new authenticator's recovery codes, shown once, then the page a reload draws.
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.saveRecoveryCodes);
      await fitsIn(own, translation, dir);
      await own.reload();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.recoveryCodesShown);
      await fitsIn(own, translation, dir);
      await own.getByRole("button", { name: wording.continue, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.consentTitle);
      await fitsIn(own, translation, dir);
      await page.goto(clientUrl(client.id, "redirect-uris"));
      await page.getByRole("button", { name: `Remove ${env.webtest1Url}/callback`, exact: true }).click();
      await page.locator("#btnSave").click();
      await expect(page.getByText("Redirect URIs saved.", { exact: true })).toBeVisible();
      await own.getByRole("button", { name: wording.allow, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.notRedirected);
      await fitsIn(own, translation, dir);
      await addRedirectUri(page, client.id, `${env.webtest1Url}/callback`);
      // No code is redeemed. Keep the form-post page on screen for its fallback button.
      await own.route("**/static/form-post.js*", (route) => route.abort());
      await own.goto(`${env.authUrl}/auth/authorize?${new URLSearchParams({ client_id: client.identifier, response_type: "code", response_mode: "form_post", redirect_uri: `${env.webtest1Url}/callback`, scope: "openid", ui_locales: tag, code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256" })}`);
      // The consent screen, when it shows, or the form-post page itself.
      const allow = own.getByRole("button", { name: wording.allow, exact: true });
      const backToApplication = own.getByRole("heading", { level: 1, name: wording.backToApplication, exact: true });
      await expect(allow.or(backToApplication)).toBeVisible();
      if (await allow.isVisible()) await allow.click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.backToApplication);
      await fitsIn(own, translation, dir);
      const repeat = new URLSearchParams({ client_id: client.identifier, response_type: "code", redirect_uri: `${env.webtest1Url}/callback`, scope: "openid", prompt: "login", ui_locales: tag, code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256" });
      await own.goto(`${env.authUrl}/auth/authorize?${repeat}`);
      await own.locator("#email").fill(user.email);
      await own.locator("#password").fill(user.password);
      await own.getByRole("button", { name: wording.signIn, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.twoFactor);
      await fitsIn(own, translation, dir);
      // The recovery-code form, and its refusal of a wrong code.
      await own.getByRole("link", { name: wording.useRecoveryCodeLink, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.useRecoveryCodeTitle);
      await fitsIn(own, translation, dir);
      await own.locator("#recoveryCode").fill("0000-0000-0000-0000-0000-0000");
      await own.getByRole("button", { name: wording.verifyRecoveryCode, exact: true }).click();
      await expect(own.locator("#recovery-code-error")).toHaveText(wording.wrongRecoveryCode);
      await fitsIn(own, translation, dir);
      for (const path of ["/forgot-password", "/reset-password?code=invalid", "/account/activate?code=invalid", `/${missingPage}`, "/auth/logout", "/auth/logout/declined"]) {
        await own.goto(`${env.authUrl}${path}`);
        await fitsIn(own, translation, dir);
      }
      await own.goto(`${env.authUrl}/auth/logout`);
      await own.getByRole("button", { name: wording.signOut, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.signedOut);
      await fitsIn(own, translation, dir);
      await own.goto(`${env.authUrl}/auth/authorize?client_id=missing&ui_locales=${tag}`);
      await fitsIn(own, translation, dir);
      await signIn.context.close();
    });
  }

  for (const theme of ["light", "dark"] as const) {
    test(`${name} account recovery codes fit a phone in ${theme}`, async ({ browser, users }) => {
      const wording = translation.accountRecoveryCodes;
      test.setTimeout(90_000);
      const user = await users.create();
      // The account page's forms post to an address without ui_locales, so the user chooses the page
      // language in My Account, which every console page they open from then on is drawn in.
      const { context, page: own } = await signInToConsole(browser, user, undefined, prepare);
      await own.locator("#pageLanguage").selectOption(tag);
      await own.getByRole("button", { name: "Save", exact: true }).click();
      await expect(own.getByText(wording.profileSaved, { exact: true })).toBeVisible();
      await own.setViewportSize({ width: 320, height: 740 });
      await own.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
      await own.goto(`${env.adminUrl}/account/otp`);
      // Turning on two-factor authentication shows the new authenticator's set once.
      const secret = (await own.locator("#otp-secret").innerText()).trim();
      await own.locator("#password").fill(user.password);
      await own.locator("#otp").fill(await freshTotp(secret));
      await own.locator('button[name="otpAction"]').click();
      await expect(own.getByRole("heading", { name: wording.saveRecoveryCodes, exact: true })).toBeVisible();
      await fitsIn(own, translation, dir);
      // The count, and a new set behind the password and the confirmation.
      await own.goto(`${env.adminUrl}/account/otp`);
      await expect(own.getByRole("heading", { name: wording.recoveryCodes, exact: true })).toBeVisible();
      await expect(own.getByText(wording.tenOfTenUnused, { exact: true })).toBeVisible();
      await fitsIn(own, translation, dir);
      await own.locator("#recovery-codes-password").fill(user.password);
      await own.locator('button[name="otpAction"][value="recovery-codes"]').click();
      await expect(own.locator("dialog[open]")).toContainText(wording.newRecoveryCodesQuestion);
      await fitsIn(own, translation, dir);
      await confirmDialog(own);
      await expect(own.locator("#recovery-codes")).toBeVisible();
      await expect(own.getByRole("heading", { name: wording.saveRecoveryCodes, exact: true })).toBeVisible();
      await fitsIn(own, translation, dir);
      await context.close();
    });
  }

  for (const theme of ["light", "dark"] as const) {
    test(`${name} regional emails, reset form and verification wait in ${theme}`, async ({ page, browser, request, users }) => {
      const wording = translation.passwordReset;
      test.setTimeout(90_000);
      const user = await users.create({ emailVerified: true });
      await page.goto(userUrl(user.id, "profile"));
      await choose(page, "locale", translation.region.typed, translation.region.option);
      await page.locator("#btnSave").click();
      await expect(page.getByText("Profile saved.", { exact: true })).toBeVisible();
      const context = await browser.newContext({ storageState: { cookies: [], origins: [] }, locale: regionalTag, viewport: { width: 320, height: 740 }, colorScheme: theme });
      await prepare?.(context);
      const own = await context.newPage();
      await own.goto(`${env.authUrl}/forgot-password`);
      await fitsIn(own, translation, dir);
      await own.locator("#email").fill(user.email);
      await own.getByRole("button", { name: wording.sendLink, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.checkEmail);
      await fitsIn(own, translation, dir);
      const mail = await waitForMail(request, user.email);
      expect(mail.subject).toContain(wording.subject);
      expect(mail.html).toContain(`<html lang="${tag}" dir="ltr">`);
      expect(mail.text).toContain(wording.sentence);
      await own.goto(linksIn(mail).find((link) => link.includes("/reset-password"))!);
      await expect(own.locator("#password")).toBeVisible();
      await fitsIn(own, translation, dir);
      await own.locator("#password").fill(user.password);
      await own.locator("#passwordConfirmation").fill(user.password);
      await own.getByRole("button", { name: wording.setPassword, exact: true }).click();
      await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.passwordSet);
      await fitsIn(own, translation, dir);
      await context.close();

      // An unverified account reaches the real verification page. Only the reply is held
      // at a fixed wait, so the assertion cannot drift with the machine's clock.
      const unverified = await users.create();
      const signedIn = await signInToConsole(browser, unverified, "/account/email-verification", prepare);
      await signedIn.page.setViewportSize({ width: 320, height: 740 });
      await signedIn.page.emulateMedia({ colorScheme: theme });
      await signedIn.page.setExtraHTTPHeaders({ "Accept-Language": regionalTag });
      await signedIn.page.goto(`${env.adminUrl}/account/email-verification?ui_locales=${tag}`);
      await signedIn.page.route("**/account/email-send-verification*", (route) => route.fulfill({ json: { TooManyRequests: true, WaitInSeconds: 90 } }));
      await signedIn.page.getByRole("button", { name: wording.sendCode, exact: true }).click();
      // The script fills the wait with the duration and isolates it by its own letters on a
      // right-to-left page, a Latin one in U+2066 LEFT-TO-RIGHT ISOLATE closed by U+2069 POP
      // DIRECTIONAL ISOLATE (#667 decision 17), so English drawn right to left holds the two around it.
      const status = signedIn.page.locator("#verification-status");
      if (dir === "rtl") {
        await expect(status).toHaveText(/\u2066[^\u2069]+\u2069/);
        expect((await status.textContent())?.replace(/[\u2066\u2069]/g, "")).toBe(wording.verificationWait);
      } else {
        await expect(status).toHaveText(wording.verificationWait);
      }
      await fitsIn(signedIn.page, translation, dir);
      await signedIn.page.goto(`${env.adminUrl}/unauthorized?ui_locales=${tag}`);
      await expect(signedIn.page.getByRole("heading", { level: 1 })).toHaveText(wording.adminOnly);
      await fitsIn(signedIn.page, translation, dir);
      await signedIn.context.close();
    });
  }
}

// The id of the user the users list shows with exactly this email, or none when there is no such
// user. Only the users list itself, rendered with its table or its empty state, answers none: a
// refused or failed lookup, or one that lands on another page, throws, so the test fails rather than
// leave a user it could not look for. A row is found by the email it shows rather than by its link's
// name, so a listed user whose link is named otherwise fails idInRowLink instead of being skipped.
// The id is read from the row already found, without loading the list again.
async function listedUserId(page: Page, email: string): Promise<number | undefined> {
  const listUrl = `${env.adminUrl}/admin/users?query=${encodeURIComponent(email)}`;
  const response = await page.goto(listUrl);
  if (response?.status() !== 200 || !new RegExp(`^${env.adminUrl}/admin/users/?(\\?|$)`).test(page.url())) {
    throw new Error(`the users list at ${listUrl} answered ${response?.status() ?? "nothing"} at ${page.url()}`);
  }
  await expect(page.locator("#usersTable, .empty-state").first(), `the users list at ${listUrl}`).toBeVisible();
  const rows = page.locator("#usersTable tbody tr").filter({ has: page.getByText(email, { exact: true }) });
  if ((await rows.count()) === 0) return undefined;
  return idInRowLink(rows.getByRole("link", { name: email, exact: true }), `${email} on ${listUrl}`);
}

// The walk of the registration and activation pages. Registration is a global setting, so it is
// walked in the serial system project, which restores it.
export function walkRegistrationIn(translation: Translation, dir: "ltr" | "rtl" = "ltr") {
  const wording = translation.registration;
  for (const theme of ["light", "dark"] as const) {
    test(`${translation.name} registration and activation pages fit a phone in ${theme}`, async ({ page, browser, request }) => {
      test.setTimeout(120_000);
      const context = await browser.newContext({ storageState: { cookies: [], origins: [] }, locale: translation.regionalTag, viewport: { width: 320, height: 740 }, colorScheme: theme });
      if (dir === "rtl") await rewriteRightToLeft(context);
      const own = await context.newPage();
      const password = `${uniqueIdentifier("password")}-Aa1`;
      // Each address is recorded before the submission that can create its user, so a check failing
      // after the user exists still leaves it to the cleanup; one never created is skipped there.
      const submitted: string[] = [];
      try {
        await withSettingsRestored(page, "/admin/settings/general", async () => {
          await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: true });
          await saveSettings(page);
          const email = `${uniqueIdentifier("u")}@example.com`;
          submitted.push(email);
          await own.goto(`${env.authUrl}/account/register`);
          await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.title);
          await fitsIn(own, translation, dir);
          await own.locator("#email").fill(email);
          await own.getByRole("button", { name: wording.register, exact: true }).click();
          await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.checkEmail);
          await fitsIn(own, translation, dir);
          const mail = await waitForMail(request, email);
          expect(mail.subject).toContain(wording.activationSubject);
          expect(mail.html).toContain(`<html lang="${translation.tag}" dir="ltr">`);
          await own.goto(linksIn(mail).find((link) => link.includes("/account/activate"))!);
          await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.choosePassword);
          await fitsIn(own, translation, dir);
          await own.locator("#password").fill(password);
          await own.locator("#passwordConfirmation").fill(password);
          await own.getByRole("button", { name: wording.activate, exact: true }).click();
          await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.accountActivated);
          await fitsIn(own, translation, dir);

          await page.goto(`${env.adminUrl}/admin/settings/general`);
          await fillSettingsForm(page, { selfRegistrationRequiresEmailVerification: false });
          await saveSettings(page);
          const secondEmail = `${uniqueIdentifier("u")}@example.com`;
          submitted.push(secondEmail);
          await own.goto(`${env.authUrl}/account/register`);
          await own.locator("#email").fill(secondEmail);
          await own.locator("#password").fill(password);
          await own.locator("#passwordConfirmation").fill(password);
          await own.getByRole("button", { name: wording.register, exact: true }).click();
          await expect(own.getByRole("heading", { level: 1 })).toHaveText(wording.accountCreated);
          await fitsIn(own, translation, dir);
        });
      } finally {
        await context.close();
        for (const email of submitted) {
          const id = await listedUserId(page, email);
          if (id !== undefined) await deleteUser(page, id);
        }
      }
    });
  }
}
