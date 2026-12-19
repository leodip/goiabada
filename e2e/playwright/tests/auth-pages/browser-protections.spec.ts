// Auth server pages in a real browser (RFC 9700 sections 4.16 and 4.2.4): every sign-in page, its
// error pages included, refuses framing, sends the full CSP and Referrer-Policy, and loads no
// subresource from another site; and with JavaScript disabled, the form_post page holds its card,
// says it is returning the user, and posts the response to the redirect URI when Continue is pressed.
import type { Request, Response } from "@playwright/test";
import { clientUrl } from "../../lib/admin-console";
import { expectCardHeldBack } from "../../lib/auto-submit";
import { continuePastRecoveryCodes, declineKeepSignedInIfShown, signInThroughClient, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { authorizeEndpoint, codeRequest, emptyBrowser } from "../../lib/rfc6749";
import { browserSignInClient } from "../../lib/test-clients";
import { freshTotp } from "../../lib/totp";

const authOrigin = new URL(env.authUrl).origin;

// The whole policy, not only its frame-ancestors: the auth server runs only its own script files,
// loads styles, images and fonts only from itself, images from data: URLs too, refuses plugins and a
// <base>, and refuses framing (#518, #816).
const contentSecurityPolicy =
  "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

test("every page of the sign-in, its error pages included, refuses framing and loads nothing from another site (RFC 9700 sections 4.16, 4.2.4)", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients, { consentRequired: true });
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('select[name="defaultAcrLevel"]').selectOption("urn:goiabada:level2_mandatory");
  await page.locator("#btnSave").click();
  await expect(page.getByText("Settings saved.")).toBeVisible();

  // Every page the auth server renders in this browser, and every request those pages make elsewhere.
  const context = await emptyBrowser(browser);
  const pages = new Map<string, Record<string, string>>();
  const elsewhere: string[] = [];
  context.on("response", (response: Response) => {
    const url = new URL(response.url());
    const rendered = response.status() < 300 || response.status() >= 400;
    if (response.request().resourceType() === "document" && url.origin === authOrigin && rendered) pages.set(url.pathname, response.headers());
  });
  context.on("request", (request: Request) => {
    const url = new URL(request.url());
    const from = request.frame().url();
    if (request.resourceType() !== "document" && url.protocol.startsWith("http") && from.startsWith(authOrigin) && url.origin !== authOrigin) {
      elsewhere.push(`${request.url()} from ${from}`);
    }
  });
  const tab = await context.newPage();

  // The refusal page, at the authorization endpoint itself.
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier, { redirect_uri: "https://attacker.example/cb" }).params)}`);
  // Password, enrolment of a one-time code, the page showing the account's recovery codes, consent, and the
  // form_post page.
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier, { response_mode: "form_post" }).params)}`);
  await submitPassword(tab, user.email, user.password);
  await expect(tab).toHaveURL(/\/auth\/otp/);
  await tab.locator('input[name="otp"]').fill(await freshTotp((await tab.locator("#otp-secret").innerText()).trim()));
  await tab.getByRole("button", { name: "Verify" }).click();
  await continuePastRecoveryCodes(tab);
  await expect(tab).toHaveURL(/\/auth\/keep-signed-in/);
  await declineKeepSignedInIfShown(tab);
  await expect(tab).toHaveURL(/\/auth\/consent/);
  await tab.getByRole("button", { name: "Allow", exact: true }).click();
  await tab.waitForURL((url) => url.href.startsWith(testRedirectUri));
  // A fresh sign-in offers recovery code entry after the password.
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier, { prompt: "login" }).params)}`);
  await expect(tab).toHaveURL(/\/auth\/pwd/);
  await submitPassword(tab, user.email, user.password);
  await tab.getByRole("button", { name: "Use a recovery code instead" }).click();
  await expect(tab.locator("#recoveryCode")).toBeVisible();
  // The "no longer active" page: a step named with another sign-in's ceremony.
  await tab.goto(`${env.authUrl}/auth/level1completed?ceremony=another-sign-in`);
  // Signing out, asked first, and the page after.
  await tab.goto(`${env.authUrl}/auth/logout`);
  await tab.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(tab.getByRole("heading", { name: "Signed out" })).toBeVisible();
  // Forgot password, and the not found page.
  await tab.goto(`${env.authUrl}/forgot-password`);
  await tab.goto(`${env.authUrl}/no-such-page`);
  await context.close();

  expect([...pages.keys()].sort()).toEqual(
    ["/auth/authorize", "/auth/pwd", "/auth/otp", "/auth/recovery-code", "/auth/recovery-codes", "/auth/keep-signed-in", "/auth/consent", "/auth/issue", "/auth/level1completed", "/auth/logout", "/forgot-password", "/no-such-page"].sort(),
  );
  for (const [path, headers] of pages) {
    await test.step(path, async () => {
      expect(headers["x-frame-options"]).toBe("DENY");
      expect(headers["content-security-policy"]).toBe(contentSecurityPolicy);
      // Either keeps the page's address from every other site.
      expect(["same-origin", "no-referrer"]).toContain(headers["referrer-policy"]);
    });
  }
  expect(elsewhere, "requests to other sites").toEqual([]);
});

// With no script to submit it, the form_post page says what it is doing and offers the button that
// sends the response on, once its card's 2-second hold has passed.
test("without JavaScript, the form_post page says it is returning the user, and Continue posts the response to the redirect URI (RFC 9700 section 4.2.4)", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  const signIn = await signInThroughClient(browser, { clientId: client.identifier, email: user.email, password: user.password, scope: "openid" });
  // The same browser's session, in a context that runs no script.
  const noScript = await browser.newContext({ storageState: await signIn.context.storageState(), javaScriptEnabled: false });
  await signIn.context.close();
  const tab = await noScript.newPage();

  const { params } = codeRequest(client.identifier, { response_mode: "form_post" });
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(params)}`);
  await expect(tab.getByRole("heading", { name: "Returning you to the application" })).toBeVisible();
  await expect(tab.getByText("If nothing happens, select Continue.")).toBeVisible();
  await expectCardHeldBack(tab);
  const [posted] = await Promise.all([
    tab.waitForRequest((r) => r.url() === testRedirectUri && r.method() === "POST"),
    tab.getByRole("button", { name: "Continue" }).click(),
  ]);
  const fields = new URLSearchParams(posted.postData() ?? "");
  expect(fields.get("code")).toBeTruthy();
  expect(fields.get("state")).toBe(params.state);
  await noScript.close();
});
