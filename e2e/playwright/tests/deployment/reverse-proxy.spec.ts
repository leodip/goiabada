// Deployment reverse proxy (nginx): forwarded-address headers a client forges are ignored in favor
// of the hop nginx appends (RFC 9700 section 4.13), Basic client authentication crosses the proxy
// to the token endpoint, and cache directives on an admin API refusal survive to the caller.
import type { Browser, Page } from "@playwright/test";
import { grantClientPermission, readClientSecret, userUrl } from "../../lib/admin-console";
import { declineKeepSignedInIfShown, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { authorizeEndpoint, basicAuth, codeRequest, expectNoStore, expectTokenResponse, postToken, readAnswer } from "../../lib/rfc6749";
import { browserSignInClient } from "../../lib/test-clients";

const forged = { "X-Forwarded-For": "203.0.113.7", "X-Real-IP": "203.0.113.8", "True-Client-IP": "203.0.113.9", Forwarded: "for=203.0.113.10" };

// Signs the user in through the client in a browser sending these headers on every request.
async function signIn(browser: Browser, clientId: string, user: { email: string; password: string }, extraHTTPHeaders: Record<string, string> = {}) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] }, extraHTTPHeaders });
  const tab = await context.newPage();
  await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(clientId).params)}`);
  await submitPassword(tab, user.email, user.password);
  await tab.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.href.startsWith(testRedirectUri));
  await declineKeepSignedInIfShown(tab);
  await tab.waitForURL((url) => url.href.startsWith(testRedirectUri));
  await context.close();
}

// The address of the user's one session, from the IP address column of Users -> Sessions.
async function sessionAddress(page: Page, userId: number): Promise<string> {
  await page.goto(userUrl(userId, "sessions"));
  const column = (await page.locator("table thead th").allInnerTexts()).findIndex((text) => text.trim() === "IP address");
  const rows = page.locator("table tbody tr");
  await expect(rows).toHaveCount(1);
  return (await rows.first().locator("td").nth(column).innerText()).trim();
}

test("an address the client writes in a forwarding header is not taken as its own (RFC 9700 section 4.13)", async ({ page, browser, clients, users }) => {
  const plain = await users.create();
  const forging = await users.create();
  const { client } = await browserSignInClient(page, clients);

  await signIn(browser, client.identifier, plain);
  await signIn(browser, client.identifier, forging, forged);

  const real = await sessionAddress(page, plain.id);
  expect(real, "the plain sign-in's address").toMatch(/^[0-9a-f.:]+$/i);
  expect(await sessionAddress(page, forging.id)).toBe(real);
});

test("through the proxy, Basic client authentication reaches the token endpoint and an admin API refusal carries no-store", async ({
  page,
  clients,
  request,
}) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, client.id, "authserver", "manage-account");
  const secret = await readClientSecret(page, client.id);

  expectTokenResponse(
    await postToken(
      request,
      { grant_type: "client_credentials", scope: "authserver:manage-account" },
      { headers: { Authorization: basicAuth(client.identifier, secret) } },
    ),
  );

  const refused = await readAnswer(await request.get(`${env.authUrl}/api/v1/admin/clients/1/secret`, { failOnStatusCode: false }));
  expect(refused.status).toBe(401);
  expectNoStore(refused);
});
