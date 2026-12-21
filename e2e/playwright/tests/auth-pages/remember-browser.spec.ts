// Remembered-browser opt-in, persistent cookie survival across real browser-profile restarts
// without JavaScript, manual form_post Continue handoff, and the independent Stay signed in
// question for ordinary users and administrators over HTTPS (#1173 decision 7).
//
// The two persistent-profile restart journeys run in Chromium, Firefox, and WebKit (inEveryEngine
// in playwright.config.ts). Unchecked sign-in and setup/recovery omission checks stay @chromium-only.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { clientUrl, grantUserPermission } from "../../lib/admin-console";
import { continuePastRecoveryCodes, declineKeepSignedInIfShown, expectCheckRowsAtDoubleTextSize, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { turnOnTwoFactor } from "../../lib/console-user";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { authorizeEndpoint, codeRequest, emptyBrowser } from "../../lib/rfc6749";
import { browserSignInClient } from "../../lib/test-clients";
import { freshTotp } from "../../lib/totp";

const rememberedCookieName = "__Host-authserver_remembered";
const expectedEnLabel = "Remember this browser for 30 days";
const expectedEnHint =
  "Don't use this on shared browsers. A cookie may let you skip the code even after you sign out.";
const expectedPtBRLabel = "Lembrar este navegador por 30 dias";
const expectedPtBRHint =
  "Não use em navegadores compartilhados. Um cookie pode pular o código mesmo após sair.";

async function withPersistentNoJsProfile<T>(
  browserType: Parameters<typeof test>[0] extends never ? never : import("@playwright/test").BrowserType,
  userDataDir: string,
  fn: (context: BrowserContext, page: Page) => Promise<T>,
): Promise<T> {
  const context = await browserType.launchPersistentContext(userDataDir, {
    javaScriptEnabled: false,
    locale: "en-US",
  });
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    return await fn(context, page);
  } finally {
    await context.close();
  }
}

async function submitFormPostContinue(page: Page, targetOrigin: string, targetPath: string) {
  await expect(page.getByRole("heading", { name: "Returning you to the application" })).toBeVisible();
  await expect(page.getByText("If nothing happens, select Continue.")).toBeVisible();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.waitForURL((url) => url.origin === targetOrigin && url.pathname === targetPath);
}

async function signOutAtAuthServerNoJs(page: Page) {
  await page.goto(`${env.authUrl}/auth/logout`);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
}

async function signOutOfConsoleNoJs(page: Page) {
  await page.goto(`${env.adminUrl}/auth/logout`);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signing you out" })).toBeVisible();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.waitForURL((url) => url.origin === env.adminUrl && url.pathname === "/");
}

async function expectRememberedCookie(context: BrowserContext) {
  const cookie = (await context.cookies(env.authUrl)).find((c) => c.name === rememberedCookieName);
  expect(cookie, `${rememberedCookieName} must be set on ${env.authUrl}`).toBeDefined();
  expect(cookie!.httpOnly).toBe(true);
  expect(cookie!.secure).toBe(true);
  expect(cookie!.sameSite).toBe("Lax");
  expect(cookie!.path).toBe("/");
  expect(cookie!.expires * 1000).toBeGreaterThan(Date.now() + 29 * 24 * 60 * 60 * 1000);
  expect(cookie!.expires * 1000).toBeLessThan(Date.now() + 31 * 24 * 60 * 60 * 1000);
}

async function expectRememberBrowserPhoneFit(page: Page) {
  for (const id of ["rememberBrowser", "rememberBrowserLabel", "rememberBrowserHint"]) {
    const control = page.locator("#" + id);
    await expect(control).toBeVisible();
    const box = await control.boundingBox();
    expect(box!.x, id).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width, id).toBeLessThanOrEqual(320);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
  await expectCheckRowsAtDoubleTextSize(page);
}

async function expectOptInControlAndToggleByKeyboard(page: Page) {
  const checkbox = page.getByRole("checkbox", { name: expectedEnLabel, exact: true });
  await expect(checkbox).toBeVisible();
  await expect(checkbox).not.toBeChecked();
  await expect(checkbox).toHaveAttribute("aria-labelledby", "rememberBrowserLabel");
  await expect(checkbox).toHaveAttribute("aria-describedby", "rememberBrowserHint");
  await expect(page.locator("#rememberBrowserLabel")).toBeVisible();
  await expect(page.locator("#rememberBrowserLabel")).toHaveText(expectedEnLabel);
  await expect(page.locator("#rememberBrowserHint")).toBeVisible();
  await expect(page.locator("#rememberBrowserHint")).toHaveText(expectedEnHint);
  await expect(checkbox).toHaveAccessibleName(expectedEnLabel);
  await expect(checkbox).toHaveAccessibleDescription(expectedEnHint);

  await checkbox.focus();
  await page.keyboard.press("Space");
  await expect(checkbox).toBeChecked();
}

test("ordinary user opts in without scripts, restarts persistent profile, skips OTP, and still sees Stay signed in", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const { client } = await browserSignInClient(page, clients, { consentRequired: false });
  const user = await users.create();
  const { secret } = await turnOnTwoFactor(browser, user);
  const profileDir = await mkdtemp(join(tmpdir(), "goiabada-rb-user-"));
  const browserType = browser.browserType();

  try {
    // First launch (scripts off): opt in with a real TOTP code, answer Stay signed in, and sign out.
    await withPersistentNoJsProfile(browserType, profileDir, async (context, tab) => {
      await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier).params)}`);
      await submitPassword(tab, user.email, user.password);
      await expect(tab).toHaveURL(/\/auth\/otp/);

      const originalSize = tab.viewportSize();
      await tab.setViewportSize({ width: 320, height: 640 });
      await expectOptInControlAndToggleByKeyboard(tab);
      await expectRememberBrowserPhoneFit(tab);
      if (originalSize) await tab.setViewportSize(originalSize);
      await tab.locator('input[name="otp"]').fill(await freshTotp(secret));
      await tab.getByRole("button", { name: "Verify" }).click();

      // Ordinary users still receive the independent Stay signed in question.
      await expect(tab).toHaveURL(/\/auth\/keep-signed-in/);
      await tab.locator('button[name="answer"][value="no"]').click();

      await tab.waitForURL((url) => url.href.startsWith(testRedirectUri));
      expect(new URL(tab.url()).searchParams.get("code")).toBeTruthy();
      await expectRememberedCookie(context);

      await signOutAtAuthServerNoJs(tab);
      await expectRememberedCookie(context);
    });

    // Second launch from the same on-disk profile after closing the browser (scripts off):
    // password is still required, OTP is skipped, and Stay signed in still appears.
    await withPersistentNoJsProfile(browserType, profileDir, async (context, tab) => {
      await expectRememberedCookie(context);

      await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier).params)}`);
      await expect(tab).toHaveURL(/\/auth\/pwd/);
      await submitPassword(tab, user.email, user.password);

      // Skips /auth/otp straight to /auth/keep-signed-in.
      await expect(tab).toHaveURL(/\/auth\/keep-signed-in/);
      await tab.locator('button[name="answer"][value="no"]').click();

      await tab.waitForURL((url) => url.href.startsWith(testRedirectUri));
      expect(new URL(tab.url()).searchParams.get("code")).toBeTruthy();
    });
  } finally {
    await rm(profileDir, { recursive: true, force: true });
  }
});

test("administrator opts in without scripts, restarts persistent profile, skips OTP, and never sees Stay signed in", async ({
  page,
  browser,
  users,
}) => {
  const adminUser = await users.create();
  await grantUserPermission(page, adminUser.id, "authserver", "read-settings");
  const { secret } = await turnOnTwoFactor(browser, adminUser);
  const profileDir = await mkdtemp(join(tmpdir(), "goiabada-rb-admin-"));
  const browserType = browser.browserType();

  try {
    // First launch (scripts off): opt in as administrator, confirm Stay signed in is skipped, manual Continue, sign out.
    await withPersistentNoJsProfile(browserType, profileDir, async (context, tab) => {
      await tab.goto(`${env.adminUrl}/admin/settings/remember-browser`);
      await submitPassword(tab, adminUser.email, adminUser.password);
      await expect(tab).toHaveURL(/\/auth\/otp/);

      await expectOptInControlAndToggleByKeyboard(tab);
      await tab.locator('input[name="otp"]').fill(await freshTotp(secret));
      await tab.getByRole("button", { name: "Verify" }).click();

      // Administrators bypass Stay signed in and go directly to the manual form_post card.
      await submitFormPostContinue(tab, env.adminUrl, "/admin/settings/remember-browser");
      await expectRememberedCookie(context);

      await signOutOfConsoleNoJs(tab);
      await expectRememberedCookie(context);
    });

    // Second launch from the same on-disk profile after closing the browser (scripts off):
    // password is still required, OTP is skipped, and Stay signed in is still excluded for administrators.
    await withPersistentNoJsProfile(browserType, profileDir, async (context, tab) => {
      await expectRememberedCookie(context);

      await tab.goto(`${env.adminUrl}/admin/settings/remember-browser`);
      await expect(tab).toHaveURL(/\/auth\/pwd/);
      await submitPassword(tab, adminUser.email, adminUser.password);

      // Goes straight from password to manual form_post Continue without /auth/otp or /auth/keep-signed-in.
      await submitFormPostContinue(tab, env.adminUrl, "/admin/settings/remember-browser");
      await expect(tab.getByRole("heading", { level: 1, name: "Remembered browsers" })).toBeVisible();
    });
  } finally {
    await rm(profileDir, { recursive: true, force: true });
  }
});

test("unchecked opt-in sets no cookie for either role, and setup and recovery forms show no offer @chromium-only", async ({
  page,
  browser,
  clients,
  users,
}) => {
  // 1. Setup form (mandatory-2FA client enrollment) shows no remember-browser control.
  const enrollingUser = await users.create();
  const { client: mandatoryClient } = await browserSignInClient(page, clients);
  await page.goto(clientUrl(mandatoryClient.id, "settings"));
  await page.locator('select[name="defaultAcrLevel"]').selectOption("urn:goiabada:level2_mandatory");
  await page.locator("#btnSave").click();
  await expect(page.getByText("Settings saved.")).toBeVisible();

  const setupCtx = await emptyBrowser(browser);
  try {
    const setupTab = await setupCtx.newPage();
    await setupTab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(mandatoryClient.identifier).params)}`);
    await submitPassword(setupTab, enrollingUser.email, enrollingUser.password);
    await expect(setupTab).toHaveURL(/\/auth\/otp/);
    await expect(setupTab.locator("#otp-secret")).toBeVisible();
    await expect(setupTab.locator('input[name="rememberBrowser"]')).toHaveCount(0);
    await expect(setupTab.locator('input[name="rememberBrowserOffer"]')).toHaveCount(0);

    const enrolledSecret = (await setupTab.locator("#otp-secret").innerText()).trim();
    await setupTab.locator('input[name="otp"]').fill(await freshTotp(enrolledSecret));
    await setupTab.getByRole("button", { name: "Verify" }).click();
    await continuePastRecoveryCodes(setupTab);
    await setupTab.waitForURL((url) => url.href.startsWith(testRedirectUri) || url.pathname === "/auth/keep-signed-in");
    await declineKeepSignedInIfShown(setupTab);
    await setupTab.waitForURL((url) => url.href.startsWith(testRedirectUri));
    expect((await setupCtx.cookies(env.authUrl)).find((c) => c.name === rememberedCookieName)).toBeUndefined();
  } finally {
    await setupCtx.close();
  }

  // 2. Unchecked opt-in for an ordinary user and a disposable administrator leaves no remembered cookie,
  //    and the recovery-code form shows no offer.
  const { client: regularClient } = await browserSignInClient(page, clients, { consentRequired: false });
  const regularUser = await users.create();
  const regularTotp = await turnOnTwoFactor(browser, regularUser);

  const adminUser = await users.create();
  await grantUserPermission(page, adminUser.id, "authserver", "read-settings");
  const adminTotp = await turnOnTwoFactor(browser, adminUser);

  for (const actor of [
    {
      user: regularUser,
      secret: regularTotp.secret,
      url: `${authorizeEndpoint}?${new URLSearchParams(codeRequest(regularClient.identifier).params)}`,
      landed: (url: URL) => url.href.startsWith(testRedirectUri),
      isAdmin: false,
      locale: "en-US",
      signInButton: "Sign in",
      verifyButton: "Verify",
      expectedLabel: expectedEnLabel,
      expectedHint: expectedEnHint,
      useRecoveryCode: "Use a recovery code instead",
      recoveryHeading: "Use a recovery code",
      useAuthenticator: "Authenticator app",
    },
    {
      user: adminUser,
      secret: adminTotp.secret,
      url: `${env.adminUrl}/admin/settings/remember-browser`,
      landed: (url: URL) => url.href === `${env.adminUrl}/admin/settings/remember-browser`,
      isAdmin: true,
      locale: "pt-BR",
      signInButton: "Entrar",
      verifyButton: "Verificar",
      expectedLabel: expectedPtBRLabel,
      expectedHint: expectedPtBRHint,
      useRecoveryCode: "Usar um código de recuperação",
      recoveryHeading: "Use um código de recuperação",
      useAuthenticator: "Aplicativo autenticador",
    },
  ]) {
    const ctx = await browser.newContext({
      storageState: { cookies: [], origins: [] },
      locale: actor.locale,
    });
    try {
      const tab = await ctx.newPage();
      await tab.goto(actor.url);
      await tab.locator('input[name="email"]').fill(actor.user.email);
      await tab.locator('input[name="password"]').fill(actor.user.password);
      await tab.getByRole("button", { name: actor.signInButton }).click();
      await tab.waitForLoadState();
      await expect(tab).toHaveURL(/\/auth\/otp/);

      const checkbox = tab.getByRole("checkbox", { name: actor.expectedLabel, exact: true });
      await expect(checkbox).toBeVisible();
      await expect(checkbox).not.toBeChecked();
      await expect(tab.locator("#rememberBrowserLabel")).toBeVisible();
      await expect(tab.locator("#rememberBrowserLabel")).toHaveText(actor.expectedLabel);
      await expect(tab.locator("#rememberBrowserHint")).toBeVisible();
      await expect(tab.locator("#rememberBrowserHint")).toHaveText(actor.expectedHint);
      await expect(checkbox).toHaveAccessibleName(actor.expectedLabel);
      await expect(checkbox).toHaveAccessibleDescription(actor.expectedHint);

      const originalSize = tab.viewportSize();
      await tab.setViewportSize({ width: 320, height: 640 });
      await expectRememberBrowserPhoneFit(tab);
      if (originalSize) await tab.setViewportSize(originalSize);

      // Recovery-code form omits the remember-browser offer and checkbox.
      await tab.getByRole("button", { name: actor.useRecoveryCode }).click();
      await expect(tab.getByRole("heading", { name: actor.recoveryHeading })).toBeVisible();
      await expect(tab.locator('input[name="rememberBrowser"]')).toHaveCount(0);
      await expect(tab.locator('input[name="rememberBrowserOffer"]')).toHaveCount(0);

      // Return to the authenticator form and submit unchecked.
      await tab.getByRole("button", { name: actor.useAuthenticator }).click();
      await expect(checkbox).not.toBeChecked();
      await tab.locator('input[name="otp"]').fill(await freshTotp(actor.secret));
      await tab.getByRole("button", { name: actor.verifyButton }).click();

      if (!actor.isAdmin) {
        await tab.waitForURL((url) => actor.landed(url) || url.pathname === "/auth/keep-signed-in");
        await declineKeepSignedInIfShown(tab);
      }
      await tab.waitForURL(actor.landed);
      expect((await ctx.cookies(env.authUrl)).find((c) => c.name === rememberedCookieName)).toBeUndefined();
    } finally {
      await ctx.close();
    }
  }
});
