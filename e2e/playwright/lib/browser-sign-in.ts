// A user signing in to a client application through the browser: the authorization code flow, the
// way a real application starts it. The tests use it where only a browser sign-in leaves a trace, a
// session or a consent, which the password grant does not.
import { createHash, randomBytes } from "node:crypto";
import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { env } from "./environment";
import { waitForAutofocus } from "./focus";

// The redirect URI the tests register on their clients. Nothing answers there (nginx says 404), which
// is all a test needs: the code arrives in the address.
export const testRedirectUri = `${env.webtest1Url}/callback`;

// Every scope with its own translated description on the consent screen.
export const consentScopes = [
  "openid", "profile", "email", "address", "phone", "groups", "attributes", "roles",
  "offline_access", "authserver:manage-account",
];

export interface BrowserSignIn {
  // The browser the user signed in with, holding the auth server's session cookie.
  context: BrowserContext;
  code: string;
  codeVerifier: string;
}

// Starts a sign-in through the client in a browser of its own, and leaves the page at the auth
// server's password form. Any other authorization parameters, such as ui_locales, are added to the
// request. The caller closes the context.
export async function openSignIn(
  browser: Browser,
  options: { clientId: string; scope: string; params?: Record<string, string>; viewport?: { width: number; height: number }; locale?: string },
) {
  // An explicit empty state: inside a test, browser.newContext() starts from the test's options, which
  // here carry the administrator's signed-in state, and the sign-in would be the administrator's.
  const context = await browser.newContext({
    storageState: { cookies: [], origins: [] },
    ...(options.locale ? { locale: options.locale } : {}),
    ...(options.viewport ? { viewport: options.viewport } : {}),
  });
  const page = await context.newPage();
  const codeVerifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    client_id: options.clientId,
    redirect_uri: testRedirectUri,
    response_type: "code",
    scope: options.scope,
    state: randomBytes(8).toString("hex"),
    code_challenge: createHash("sha256").update(codeVerifier).digest("base64url"),
    code_challenge_method: "S256",
    ...options.params,
  });
  await page.goto(`${env.authUrl}/auth/authorize?${query}`);
  return { context, page, codeVerifier };
}

// Fills and submits the auth server's password form.
export async function submitPassword(page: Page, email: string, password: string) {
  await expect(page.locator('input[name="email"]')).toBeVisible();
  await waitForAutofocus(page);
  await page.locator('input[name="email"]').fill(email);
  await page.locator('input[name="password"]').fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForLoadState();
}

// A page that fits a phone can still break ordinary words across lines (#1213).
// Keep the text column at its rendered width while checking whether each
// language's normal line breaks suffice without overflow-wrap: anywhere.
export async function expectCheckRowsAtDoubleTextSize(page: Page) {
  await expect(page.locator(".check-row").first()).toBeVisible();
  const problems = await page.evaluate(() => {
    const root = document.documentElement;
    root.style.fontSize = "200%";
    const problems: string[] = [];
    if (root.scrollWidth > root.clientWidth) problems.push("page scrolls horizontally");
    for (const text of document.querySelectorAll<HTMLElement>(".check-row .choice-label, .check-row .field-hint")) {
      text.style.width = text.getBoundingClientRect().width + "px";
      text.style.overflowWrap = "normal";
      if (text.scrollWidth > text.clientWidth) problems.push(text.innerText);
      text.style.removeProperty("overflow-wrap");
      text.style.removeProperty("width");
    }
    root.style.removeProperty("font-size");
    return problems;
  });
  expect(problems).toEqual([]);
}

// Answers No on the post-sign-in "Stay signed in on this browser?" page when it is shown.
// Uses the submit button's fixed name and value so it works regardless of the page language.
export async function declineKeepSignedInIfShown(page: Page) {
  if (new URL(page.url()).pathname !== "/auth/keep-signed-in") return;
  await page.locator('button[name="answer"][value="no"]').click();
  await page.waitForLoadState();
}

// First enrollment shows the account's ten recovery codes once. Return the displayed codes
// and continue the sign-in.
export async function continuePastRecoveryCodes(page: Page): Promise<string[]> {
  await page.waitForURL((url) => url.pathname === "/auth/recovery-codes");
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  const recoveryCodes = (await page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem").allInnerTexts())
    .map((code) => code.trim());
  expect(recoveryCodes).toHaveLength(10);
  await page.getByRole("button", { name: "Continue" }).click();
  return recoveryCodes;
}

// Signs the user in through the client in a browser of their own, declining the keep-signed-in
// question and approving the consent screen when either shows, and returns once the browser is back
// at the redirect URI with a code. Any other authorization parameters, such as dpop_jkt, are added
// to the request. The caller closes the context.
export async function signInThroughClient(
  browser: Browser,
  options: { clientId: string; email: string; password: string; scope: string; params?: Record<string, string> },
): Promise<BrowserSignIn> {
  const { context, page, codeVerifier } = await openSignIn(browser, options);
  await submitPassword(page, options.email, options.password);

  await page.waitForURL((url) => url.href.startsWith(testRedirectUri) || url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
  await declineKeepSignedInIfShown(page);

  await page.waitForURL((url) => url.href.startsWith(testRedirectUri) || url.pathname === "/auth/consent");
  if (new URL(page.url()).pathname === "/auth/consent") await page.getByRole("button", { name: "Allow", exact: true }).click();
  await page.waitForURL((url) => url.href.startsWith(testRedirectUri));

  const code = new URL(page.url()).searchParams.get("code");
  if (!code) throw new Error(`no code in ${page.url()}`);
  await page.close();
  return { context, code, codeVerifier };
}

// The parameters of a redirect back to the client, from the query or, for the implicit flow, the
// fragment.
export function redirectParams(url: URL): URLSearchParams {
  return url.hash.length > 1 ? new URLSearchParams(url.hash.slice(1)) : url.searchParams;
}

// Leave the console open with a sign-in the auth server has stopped honouring.
export async function signOutAtAuthServer(page: Page) {
  await page.goto(`${env.authUrl}/auth/logout`);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed out" })).toBeVisible();
}
