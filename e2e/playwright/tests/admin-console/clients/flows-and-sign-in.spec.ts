// A client's settings followed into real sign-ins: what the consent screen shows of it, and the
// administrative scopes allowance.
import type { Page } from "@playwright/test";
import { clientUrl, confirmDialog, enablePasswordGrant, readClientSecret, saveAndExpectSaved } from "../../../lib/admin-console";
import { declineKeepSignedInIfShown, openSignIn, submitPassword } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { solidPng } from "../../../lib/images";
import { errorCodeOr, jwtClaims, passwordToken } from "../../../lib/oauth";
import { browserSignInClient } from "../../../lib/test-clients";

// Saves the client's settings after edit, whose changes the page saves without asking first.
async function saveClientSettings(page: Page, clientId: number, edit: () => Promise<void>) {
  await page.goto(clientUrl(clientId, "settings"));
  await edit();
  await saveAndExpectSaved(page, "Settings saved.");
}

test("the consent screen shows the client's logo, name, description and website only where told to", async ({ page, browser, clients, users }) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients, { consentRequired: true });
  const consentPage = async () => {
    const attempt = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
    await submitPassword(attempt.page, user.email, user.password);
    await attempt.page.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
    await declineKeepSignedInIfShown(attempt.page);
    await expect(attempt.page).toHaveURL(/\/auth\/consent/);
    return attempt;
  };
  const shown = ["showLogo", "showDisplayName", "showDescription", "showWebsiteUrl"];

  // A logo to show, uploaded on the Logo tab.
  await page.goto(clientUrl(client.id, "logo"));
  await page.locator("#imageUploadInput").setInputFiles({ name: "logo.png", mimeType: "image/png", buffer: solidPng(64, 64, [30, 120, 200]) });
  await page.getByRole("button", { name: "Save logo" }).click();
  await expect(page.locator("#imageUploadStatus")).toContainText("Logo saved.");

  await saveClientSettings(page, client.id, async () => {
    await page.locator('input[name="displayName"]').fill("Acme Reports");
    await page.locator('textarea[name="description"]').fill("Monthly sales reports");
    await page.locator('input[name="websiteUrl"]').fill("https://reports.example.com");
    for (const name of shown) await page.locator(`input[name="${name}"]`).check();
  });
  let attempt = await consentPage();
  await expect(attempt.page.locator("img.auth-client-logo")).toBeVisible();
  await expect(attempt.page.getByText("Acme Reports")).toBeVisible();
  await expect(attempt.page.getByText("Monthly sales reports")).toBeVisible();
  await expect(attempt.page.getByRole("link", { name: "https://reports.example.com (opens in a new tab)", exact: true })).toBeVisible();
  await attempt.context.close();

  await saveClientSettings(page, client.id, async () => {
    for (const name of shown) await page.locator(`input[name="${name}"]`).uncheck();
  });
  attempt = await consentPage();
  await expect(attempt.page.locator("img.auth-client-logo")).toHaveCount(0);
  await expect(attempt.page.getByText("Acme Reports")).toHaveCount(0);
  await expect(attempt.page.getByText("Monthly sales reports")).toHaveCount(0);
  await expect(attempt.page.getByRole("link", { name: /^https:\/\/reports\.example\.com/ })).toHaveCount(0);
  await attempt.context.close();
});

test("allowing the administrative scopes asks first, and lets the client take them for an administrator", async ({
  page,
  request,
  clients,
}) => {
  const client = await clients.create();
  await enablePasswordGrant(page, client.id);
  const secret = await readClientSecret(page, client.id);
  const adminGrant = () => passwordToken(request, client.identifier, secret, env.adminEmail, env.adminPassword, "openid authserver:manage");

  let answer = await adminGrant();
  expect(answer.body.error, errorCodeOr(answer.body, "administrative scope refusal")).toBe("invalid_scope");

  await page.goto(clientUrl(client.id, "settings"));
  await page.locator("#administrativeScopesAllowed").check();
  await page.locator("#btnSave").click();
  await confirmDialog(page, "You're allowing the client to request the administrative scopes");
  await expect(page.getByText("Settings saved.")).toBeVisible();
  await expect(page.locator("#administrativeScopesAllowed")).toBeChecked();

  answer = await adminGrant();
  expect(answer.status, errorCodeOr(answer.body, "administrative scope token response")).toBe(200);
  expect(String(jwtClaims(answer.body.access_token as string).scope).split(" ")).toContain("authserver:manage");
});
