// RFC 9700 browser and HTTPS edge protections that require a real browser or the deployment's
// HTTPS reverse proxy. 4.16: every page of the sign-in refuses framing with X-Frame-Options and
// CSP frame-ancestors. 4.2.4: those pages load nothing from another site, send a Referrer-Policy,
// and render the form_post fallback when JavaScript is disabled. RFC 6797 section 7.1 (#715): a
// CORS preflight over HTTPS carries Strict-Transport-Security and the baseline security headers.
import type { Request, Response } from "@playwright/test";
import { clientUrl } from "../../lib/admin-console";
import { expectCardHeldBack } from "../../lib/auto-submit";
import { continuePastRecoveryCodes, signInThroughClient, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { authorizeEndpoint, codeRequest, emptyBrowser, tokenEndpoint } from "../../lib/rfc6749";
import { browserSignInClient } from "../../lib/test-clients";
import { freshTotp } from "../../lib/totp";

const authOrigin = new URL(env.authUrl).origin;

// The whole policy, not only its frame-ancestors: the auth server runs only its own script files,
// loads styles, images and fonts only from itself, images from data: URLs too, refuses plugins and a
// <base>, and refuses framing (#518, #816).
const contentSecurityPolicy =
  "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

test("every page of the sign-in, its error pages included, refuses framing and loads nothing from another site (sections 4.16, 4.2.4)", async ({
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
  // Password, enrolment of a one-time code, the page showing its recovery codes, consent, and the
  // form_post page.
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier, { response_mode: "form_post" }).params)}`);
  await submitPassword(tab, user.email, user.password);
  await expect(tab).toHaveURL(/\/auth\/otp/);
  await tab.locator('input[name="otp"]').fill(await freshTotp((await tab.locator("#otp-secret").innerText()).trim()));
  await tab.getByRole("button", { name: "Verify" }).click();
  await continuePastRecoveryCodes(tab);
  await expect(tab).toHaveURL(/\/auth\/consent/);
  await tab.getByRole("button", { name: "Allow", exact: true }).click();
  await tab.waitForURL((url) => url.href.startsWith(testRedirectUri));
  // The "no longer active" page: a step named with another sign-in's ceremony.
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(client.identifier, { prompt: "login" }).params)}`);
  await expect(tab).toHaveURL(/\/auth\/pwd/);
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
    ["/auth/authorize", "/auth/pwd", "/auth/otp", "/auth/recovery-codes", "/auth/consent", "/auth/issue", "/auth/level1completed", "/auth/logout", "/forgot-password", "/no-such-page"].sort(),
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

test("a CORS preflight to the token endpoint carries Strict-Transport-Security and the baseline security headers over HTTPS, granted or refused (RFC 6797 section 7.1, #715)", async ({
  page,
  clients,
  request,
}) => {
  const client = await clients.create();
  const registered = `https://${client.identifier}.example.com`;
  await page.goto(clientUrl(client.id, "web-origins"));
  await page.locator("#webOrigin").fill(registered);
  await page.locator("#addOriginBtn").click();
  await page.locator("#btnSave").click();
  await expect(page.getByText("Web origins saved.")).toBeVisible();
  expect(new URL(tokenEndpoint).protocol, "the preflight crosses the deployment's HTTPS edge").toBe("https:");

  for (const [origin, allowed] of [
    [registered, registered],
    ["https://elsewhere.example", undefined],
  ] as const) {
    await test.step(origin, async () => {
      const response = await request.fetch(tokenEndpoint, {
        method: "OPTIONS",
        headers: { Origin: origin, "Access-Control-Request-Method": "POST" },
        failOnStatusCode: false,
        maxRedirects: 0,
      });
      expect(response.status()).toBe(200);
      const headers = response.headers();
      expect(headers["access-control-allow-origin"]).toBe(allowed);
      expect(headers["strict-transport-security"]).toBe("max-age=31536000; includeSubDomains");
      expect(headers["x-frame-options"]).toBe("DENY");
      expect(headers["content-security-policy"]).toBe(contentSecurityPolicy);
      expect(headers["x-content-type-options"]).toBe("nosniff");
      expect(headers["referrer-policy"]).toBe("same-origin");
    });
  }
});

// With no script to submit it, the form_post page says what it is doing and offers the button that
// sends the response on, once its card's 2-second hold has passed.
test("without JavaScript, the form_post page says it is returning the user, and Continue posts the response to the redirect URI (section 4.2.4)", async ({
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
