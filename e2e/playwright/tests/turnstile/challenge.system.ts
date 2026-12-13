// The Turnstile challenge on the auth server's forms, with the real widget and Cloudflare's public
// test keys, which work on any host name (#642 decision 6): the always-pass site key's widget
// solves itself and the form goes on, the always-block one's leaves no token and the form is
// refused with the address typed kept. The fixtures' watcher fails a test on any
// Content-Security-Policy violation, so the widget's script and frame load under the policy the
// forms are sent. The sign-in, forgot-password and registration forms each carry it. Runs alone,
// since on the challenge refuses every other test's sign-in, and every test starts and ends with
// it off and no keys stored, as the baseline has it (lib/settings.ts). The challenge-off checks
// live in tests/auth-pages/browser-protections.spec.ts and security_headers_test.go.
import type { Browser, BrowserContext, Page } from "@playwright/test";
import { declineKeepSignedInIfShown, openSignIn, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../lib/settings";
import { browserSignInClient } from "../../lib/test-clients";
import { uniqueIdentifier } from "../../lib/unique";

const turnstile = "/admin/settings/turnstile";
const general = "/admin/settings/general";
const forgotPasswordUrl = `${env.authUrl}/forgot-password`;
const registerUrl = `${env.authUrl}/account/register`;
const alwaysPassSiteKey = "1x00000000000000000000AA";
const alwaysBlockSiteKey = "2x00000000000000000000AB";
const alwaysPassSecretKey = "1x0000000000000000000000000000000AA";

const refusal = "Complete the security check, then try again. The check needs JavaScript.";

type Viewport = { width: number; height: number };

// Turns the challenge on, with siteKey and the always-pass secret key. The administrator's console
// session is already signed in, so the challenge does not stand in its way.
async function turnOn(page: Page, siteKey: string) {
  await page.goto(`${env.adminUrl}${turnstile}`);
  await fillSettingsForm(page, { turnstileEnabled: true, turnstileSiteKey: siteKey, turnstileSecretKey: alwaysPassSecretKey });
  await saveSettings(page);
}

// Turns the challenge off and removes both keys, which a save does only with the removal ticked.
async function turnOff(page: Page) {
  await page.goto(`${env.adminUrl}${turnstile}`);
  const hasSecretKey = (await page.locator("#clearTurnstileSecretKey").count()) > 0;
  const enabled = await page.locator("#turnstileEnabled").isChecked();
  const storedSiteKey = await page.locator("#turnstileSiteKey").inputValue();
  if (!hasSecretKey && !enabled && storedSiteKey === "") return;
  await fillSettingsForm(page, {
    turnstileEnabled: false,
    turnstileSiteKey: "",
    ...(hasSecretKey ? { clearTurnstileSecretKey: true } : {}),
  });
  await saveSettings(page);
}

// Opens url in a browser of its own, signed in nowhere, as a visitor would, on a screen of viewport
// when given.
async function openAsVisitor(browser: Browser, url: string, viewport?: Viewport) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] }, ...(viewport ? { viewport } : {}) });
  const visitor = await context.newPage();
  await visitor.goto(url);
  return { context, visitor };
}

// The widget, inside the form so its token is submitted with it, and the hidden field it writes
// the token into once it has run.
function widget(page: Page, action: string) {
  return page.locator(`form .cf-turnstile[data-action="${action}"]`);
}
function token(page: Page) {
  return page.locator('form input[name="cf-turnstile-response"]');
}

// Checks that the solved widget stays inside the screen, reserves enough height not to shift the
// button below it, and fills the form width when drawn in flexible size.
async function expectWidgetFits(visitor: Page, action: string, size: "compact" | "flexible", where: string) {
  await expect(widget(visitor, action)).toHaveAttribute("data-sitekey", alwaysPassSiteKey);
  await expect(widget(visitor, action), where).toHaveAttribute("data-size", size);
  // The widget has run, so what it draws is in the page.
  await expect(token(visitor)).toHaveValue(/.+/);

  const layout = await widget(visitor, action).evaluate((element) => {
    const box = element.getBoundingClientRect();
    return {
      sidewaysScroll: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      left: box.left,
      right: box.right,
      width: box.width,
      formWidth: element.closest("form")!.clientWidth,
      overflow: element.scrollWidth - element.clientWidth,
      screen: document.documentElement.clientWidth,
      drawnHeight: box.height,
      reservedHeight: parseFloat(getComputedStyle(element).minHeight),
    };
  });
  expect(layout.sidewaysScroll, `${where}: the page scrolls sideways`).toBeLessThanOrEqual(0);
  expect(layout.left, `${where}: the widget's left edge`).toBeGreaterThanOrEqual(-1);
  expect(layout.right, `${where}: the widget's right edge`).toBeLessThanOrEqual(layout.screen + 1);
  expect(layout.overflow, `${where}: what the widget draws reaches past its box`).toBeLessThanOrEqual(1);
  expect(layout.drawnHeight, `${where}: the widget is taller than the space held for it`).toBeLessThanOrEqual(layout.reservedHeight + 1);
  if (size === "flexible") {
    expect(Math.abs(layout.width - layout.formWidth), `${where}: the widget is as wide as the form`).toBeLessThanOrEqual(1);
  }
}

test.beforeEach(async ({ page }) => {
  await turnOff(page);
});

test.afterEach(async ({ page }) => {
  await turnOff(page);
});

// Each form draws the widget at the size that fits it — flexible on a wide screen, compact at
// 320 CSS pixels so the page does not scroll sideways — solves itself under the always-pass site
// key, and lets the submission go on.
test("always-pass: each form draws the widget at the size that fits it and proceeds once solved", async ({ page, browser, clients, users }) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  await withSettingsRestored(page, general, async () => {
    // Self-registration on, with email verification as seeded: the address alone is asked for.
    await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: true });
    await saveSettings(page);
    await turnOn(page, alwaysPassSiteKey);

    const wide: Viewport = { width: 1280, height: 800 };
    const narrow: Viewport = { width: 320, height: 640 };

    await test.step("sign-in at 1280px proceeds once solved", async () => {
      const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid", viewport: wide });
      try {
        await expectWidgetFits(signIn, "login", "flexible", "login at 1280 pixels");
        await submitPassword(signIn, user.email, user.password);
        await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri) || url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
        await declineKeepSignedInIfShown(signIn);
        await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri) || url.pathname === "/auth/consent");
      } finally {
        await context.close();
      }
    });

    await test.step("forgot-password at 1280px proceeds once solved", async () => {
      const address = `${uniqueIdentifier("t")}@example.com`;
      const { context, visitor } = await openAsVisitor(browser, forgotPasswordUrl, wide);
      try {
        await expectWidgetFits(visitor, "forgot-password", "flexible", "forgot-password at 1280 pixels");
        await visitor.locator("#email").fill(address);
        await visitor.getByRole("button", { name: "Send reset link", exact: true }).click();
        await expect(visitor.getByRole("heading", { name: "Check your email" })).toBeVisible();
        await expect(visitor.locator("code.auth-address")).toHaveText(address);
      } finally {
        await context.close();
      }
    });

    await test.step("registration at 1280px proceeds once solved", async () => {
      const address = `${uniqueIdentifier("t")}@example.com`;
      const { context, visitor } = await openAsVisitor(browser, registerUrl, wide);
      try {
        await expectWidgetFits(visitor, "register", "flexible", "register at 1280 pixels");
        await visitor.locator("#email").fill(address);
        await visitor.getByRole("button", { name: "Create account", exact: true }).click();
        await expect(visitor.getByRole("heading", { name: "Check your email" })).toBeVisible();
        await expect(visitor.locator("code.auth-address")).toHaveText(address);
      } finally {
        await context.close();
      }
    });

    const compactForms: { action: string; open: () => Promise<{ context: BrowserContext; page: Page }> }[] = [
      { action: "login", open: () => openSignIn(browser, { clientId: client.identifier, scope: "openid", viewport: narrow }) },
      {
        action: "forgot-password",
        open: async () => {
          const { context, visitor } = await openAsVisitor(browser, forgotPasswordUrl, narrow);
          return { context, page: visitor };
        },
      },
      {
        action: "register",
        open: async () => {
          const { context, visitor } = await openAsVisitor(browser, registerUrl, narrow);
          return { context, page: visitor };
        },
      },
    ];
    for (const form of compactForms) {
      await test.step(`${form.action} at 320px draws compact`, async () => {
        const { context, page: visitor } = await form.open();
        try {
          await expectWidgetFits(visitor, form.action, "compact", `${form.action} at 320 pixels`);
        } finally {
          await context.close();
        }
      });
    }
  });
});

test("always-block: each form leaves no token, refuses the submission and keeps the address typed", async ({ page, browser, clients, users }) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: true });
    await saveSettings(page);
    await turnOn(page, alwaysBlockSiteKey);

    await test.step("sign-in refuses without a token and keeps the address", async () => {
      const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
      try {
        await expect(widget(signIn, "login")).toHaveAttribute("data-sitekey", alwaysBlockSiteKey);
        await expect(token(signIn)).toBeAttached();

        await submitPassword(signIn, user.email, user.password);
        await expect(signIn.getByRole("alert")).toHaveText(refusal);
        expect(new URL(signIn.url()).pathname).toBe("/auth/pwd");
        await expect(signIn.locator('input[name="email"]')).toHaveValue(user.email.toLowerCase());
        // The form is drawn again with a fresh widget.
        await expect(widget(signIn, "login")).toHaveAttribute("data-sitekey", alwaysBlockSiteKey);
      } finally {
        await context.close();
      }
    });

    await test.step("forgot-password refuses without a token and keeps the address", async () => {
      const address = `${uniqueIdentifier("t")}@example.com`;
      const { context, visitor } = await openAsVisitor(browser, forgotPasswordUrl);
      try {
        await expect(widget(visitor, "forgot-password")).toHaveAttribute("data-sitekey", alwaysBlockSiteKey);
        await expect(token(visitor)).toBeAttached();

        await visitor.locator("#email").fill(address);
        await visitor.getByRole("button", { name: "Send reset link", exact: true }).click();
        await expect(visitor.getByRole("alert")).toHaveText(refusal);
        expect(new URL(visitor.url()).pathname).toBe("/forgot-password");
        await expect(visitor.locator("#email")).toHaveValue(address);
        await expect(widget(visitor, "forgot-password")).toHaveAttribute("data-sitekey", alwaysBlockSiteKey);
      } finally {
        await context.close();
      }
    });

    await test.step("registration refuses without a token and keeps the address", async () => {
      const address = `${uniqueIdentifier("t")}@example.com`;
      const { context, visitor } = await openAsVisitor(browser, registerUrl);
      try {
        await expect(widget(visitor, "register")).toHaveAttribute("data-sitekey", alwaysBlockSiteKey);
        await expect(token(visitor)).toBeAttached();

        await visitor.locator("#email").fill(address);
        await visitor.getByRole("button", { name: "Create account", exact: true }).click();
        await expect(visitor.getByRole("alert")).toHaveText(refusal);
        expect(new URL(visitor.url()).pathname).toBe("/account/register");
        await expect(visitor.locator("#email")).toHaveValue(address);
        await expect(widget(visitor, "register")).toHaveAttribute("data-sitekey", alwaysBlockSiteKey);
      } finally {
        await context.close();
      }
    });
  });
});
