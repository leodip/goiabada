import type { Page } from "@playwright/test";
import {
  cancelDialog,
  clientRow,
  clientUrl,
  confirmDialog,
  detail,
  expectFieldRefusal,
  grantClientPermission,
  grantUserPermission,
  readClientSecret,
  saveAndExpectSaved,
} from "../../../lib/admin-console";
import { declineKeepSignedInIfShown, openSignIn, submitPassword } from "../../../lib/browser-sign-in";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { expectFocused } from "../../../lib/focus";
import { clientCredentialsToken } from "../../../lib/oauth";
import { browserSignInClient, publicSignInClient } from "../../../lib/test-clients";
import { uniqueIdentifier } from "../../../lib/unique";

const saved = "Settings saved.";
const clientSettingsChanged =
  "This client's settings changed after they were loaded. Nothing was saved: read the client again, review it and try again.";
const staleSettingsForm =
  "This page is out of date or incomplete. Nothing was saved: review the current settings and reapply your changes.";

test("description, website and display name are saved and shown again", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  const description = page.locator('textarea[name="description"]');
  await description.fill("Made by the e2e suite");
  await page.locator('input[name="websiteUrl"]').fill("https://example.com/app");
  await expect(page.locator('textarea[name="displayName"]')).toHaveCount(0);
  await page.locator('input[name="displayName"]').fill("E2E app");
  // Pressing Enter in a one-line field still submits the form.
  await page.locator('input[name="displayName"]').press("Enter");
  await expect(page.getByText(saved)).toBeVisible();

  await page.reload();
  await expect(description).toHaveValue("Made by the e2e suite");
  await expect(page.locator('input[name="websiteUrl"]')).toHaveValue("https://example.com/app");
  await expect(page.locator('input[name="displayName"]')).toHaveValue("E2E app");

  // The list shows the description beneath the identifier.
  await page.goto(`${env.adminUrl}/admin/clients`);
  await expect(clientRow(page, client.identifier).getByText("Made by the e2e suite", { exact: true })).toBeVisible();

  // Enter in the description textarea inserts a line break without submitting, and Save stores it.
  await page.goto(clientUrl(client.id, "settings"));
  await description.click();
  await page.keyboard.press("End");
  await page.keyboard.press("Enter");
  await page.keyboard.type("Second line");
  await expect(page.getByText(saved)).toHaveCount(0);
  await expect(description).toHaveValue("Made by the e2e suite\nSecond line");
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(description).toHaveValue("Made by the e2e suite\nSecond line");
});

test("a website URL that is not http or https is refused at its field, and nothing changes", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="websiteUrl"]').fill("ftp://files.example.com");
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "websiteUrl", "Website URL must use http or https scheme.");

  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator('input[name="websiteUrl"]')).toHaveValue("");
});

// A client's own privacy policy and terms of service are linked from its consent screen whenever
// they're set, with no switch to turn on, and each link goes once it's emptied.
test("the privacy policy and terms of service URLs are saved, and linked from the consent screen", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients, { consentRequired: true });
  const privacyLink = (consent: Page) => consent.getByRole("link", { name: "This application's privacy policy (opens in a new tab)", exact: true });
  const termsLink = (consent: Page) => consent.getByRole("link", { name: "This application's terms of service (opens in a new tab)", exact: true });
  const consentPage = async () => {
    const attempt = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
    await submitPassword(attempt.page, user.email, user.password);
    await attempt.page.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
    await declineKeepSignedInIfShown(attempt.page);
    await expect(attempt.page).toHaveURL(/\/auth\/consent/);
    return attempt;
  };

  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="privacyPolicyUrl"]').fill("https://legal.example.com/privacy");
  await page.locator('input[name="termsOfServiceUrl"]').fill("https://legal.example.com/terms");
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(page.locator('input[name="privacyPolicyUrl"]')).toHaveValue("https://legal.example.com/privacy");
  await expect(page.locator('input[name="termsOfServiceUrl"]')).toHaveValue("https://legal.example.com/terms");

  const attempt = await consentPage();
  await expect(privacyLink(attempt.page)).toBeVisible();
  await expect(privacyLink(attempt.page)).toHaveAttribute("href", "https://legal.example.com/privacy");
  await expect(termsLink(attempt.page)).toBeVisible();
  await expect(termsLink(attempt.page)).toHaveAttribute("href", "https://legal.example.com/terms");
  await attempt.context.close();

  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="termsOfServiceUrl"]').fill("");
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(page.locator('input[name="privacyPolicyUrl"]')).toHaveValue("https://legal.example.com/privacy");
  await expect(page.locator('input[name="termsOfServiceUrl"]')).toHaveValue("");
});

test("a disabled client shows as disabled in the list, and can be enabled again", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="enabled"]').uncheck();
  // Disabling asks first.
  await page.locator("#btnSave").click();
  await confirmDialog(page, "You're disabling the client");
  await expect(page.getByText(saved)).toBeVisible();

  await page.goto(`${env.adminUrl}/admin/clients`);
  await expect(clientRow(page, client.identifier).getByText("Disabled", { exact: true })).toBeVisible();

  // Enabling asks nothing.
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="enabled"]').check();
  await saveAndExpectSaved(page, saved);
  await page.goto(`${env.adminUrl}/admin/clients`);
  await expect(clientRow(page, client.identifier).getByText("Disabled", { exact: true })).toHaveCount(0);
});

test("the default ACR level and consent are saved", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator('select[name="defaultAcrLevel"] option:checked')).toHaveText("Level 2: password and, when required, a one-time code");
  await page.locator('select[name="defaultAcrLevel"]').selectOption({ label: "Level 3: password and a one-time code, always" });
  await page.getByRole("checkbox", { name: /^Ask users for consent/ }).check();
  await saveAndExpectSaved(page, saved);

  await page.reload();
  await expect(page.locator('select[name="defaultAcrLevel"] option:checked')).toHaveText("Level 3: password and a one-time code, always");
  await expect(page.locator('input[name="consentRequired"]')).toBeChecked();
});

test("renaming a client asks first, says its refresh tokens stop working, and updates the list", async ({ page, clients }) => {
  const client = await clients.create();
  const renamed = `${client.identifier}-r`;
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="clientIdentifier"]').fill(renamed);
  await page.locator("#btnSave").click();
  await expect(page.locator("dialog[open]")).toContainText("Its refresh tokens will stop working, so its users will have to sign in again.");
  await confirmDialog(page, "You're changing the client identifier");
  await expect(page.getByText(saved)).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: renamed })).toBeVisible();

  await page.goto(`${env.adminUrl}/admin/clients`);
  await expect(clientRow(page, renamed)).toHaveCount(1);
  await expect(clientRow(page, client.identifier)).toHaveCount(0);
});

// Every consequence of one save is asked in one question, one sentence each.
test("renaming and allowing administrative scopes in one save asks about both at once, then saves both", async ({ page, clients }) => {
  const client = await clients.create();
  const renamed = `${client.identifier}-r`;
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="clientIdentifier"]').fill(renamed);
  await page.locator("#administrativeScopesAllowed").check();
  await page.locator("#btnSave").click();
  const dialog = page.locator("dialog[open]");
  await expect(dialog.getByRole("heading", { name: "Save these changes?" })).toBeVisible();
  await expect(dialog.getByRole("listitem")).toHaveCount(2);
  await expect(dialog).toContainText("You're changing the client identifier");
  await confirmDialog(page, "You're allowing the client to request the administrative scopes");
  await expect(page.getByText(saved)).toBeVisible();
  await expect(page.locator('input[name="clientIdentifier"]')).toHaveValue(renamed);
  await expect(page.locator("#administrativeScopesAllowed")).toBeChecked();
});

test("an invalid identifier is refused on save, and nothing changes", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('input[name="clientIdentifier"]').fill("not valid!");
  await page.locator("#btnSave").click();
  await confirmDialog(page, "You're changing the client identifier");
  await expectFieldRefusal(page, "clientIdentifier", /Invalid identifier format\./);
  // The heading still names the client as stored.
  await expect(page.getByRole("heading", { level: 1, name: client.identifier })).toBeVisible();

  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator('input[name="clientIdentifier"]')).toHaveValue(client.identifier);
});

test("the system client warns that it is the admin console's own, and keeps its identifier, enabled state and allowance", async ({ page }) => {
  await page.goto(`${env.adminUrl}/admin/clients`);
  await clientRow(page, "admin-console-client").getByRole("link", { name: "admin-console-client", exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/clients\/\d+\/settings$/);
  await page.waitForLoadState();
  await expect(
    page.getByText("This is the admin console's own client. A wrong change here can stop administrators from signing in to the admin console."),
  ).toBeVisible();
  await expect(page.locator("#clientIdentifier")).not.toBeEditable();
  await expect(page.locator("#enabledDisabled")).toBeChecked();
  await expect(page.locator("#enabledDisabled")).toBeDisabled();
  await expect(page.getByText("The admin console's client must stay enabled.")).toBeVisible();
  await expect(page.locator("#administrativeScopesAllowed")).toBeDisabled();
  await expect(page.getByText("The admin console's client may always request the administrative scopes.")).toBeVisible();
  await expect(page.locator("#trustedFirstParty")).not.toBeChecked();
  await expect(page.locator("#trustedFirstParty")).toBeDisabled();
  await expect(page.getByText("The admin console's client cannot be marked as a trusted first-party client.")).toBeVisible();
  // Saving it asks first. Cancel is pressed: the suite never changes the system client.
  await page.locator("#btnSave").click();
  await cancelDialog(page, "This is the admin console's own client: a wrong change can stop administrators");
  await expect(page.getByText(saved)).toHaveCount(0);
});

// Remember consent is offered for a public client only, under Ask users for consent; a confidential
// client, which proves itself with its secret, always remembers consent and is not offered it.
test("Remember consent is shown, unticked, for a public client and not for a confidential one", async ({ page, clients }) => {
  const confidential = await clients.create();
  await page.goto(clientUrl(confidential.id, "settings"));
  await expect(page.locator('input[name="consentRequired"]')).toBeVisible();
  await expect(page.locator("#rememberConsent")).toHaveCount(0);
  await expect(page.getByText("Remember consent", { exact: true })).toHaveCount(0);

  const client = await publicSignInClient(page, clients);
  await page.goto(clientUrl(client.id, "settings"));
  const remember = page.getByRole("checkbox", { name: /^Remember consent/ });
  await expect(remember).toBeVisible();
  await expect(remember).not.toBeChecked();
  await expect(page.locator("#rememberConsentHint")).toHaveText(
    "Lets a user's earlier approval skip the consent screen. It starts off for a public client: with no secret, nothing proves a request comes from this app rather than another app using its client identifier, so users are asked whenever the screen is owed, even if they approved before. Turn it on only when every redirect URI is an https address that only this app receives.",
  );
});

test("Remember consent asks first, Cancel saves nothing, confirming saves it, and unticking asks nothing", async ({
  page,
  clients,
}) => {
  const client = await publicSignInClient(page, clients);
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator("#rememberConsent").check();
  await page.locator("#btnSave").click();
  await cancelDialog(
    page,
    "You're letting an earlier approval skip the consent screen for this public client. Another app that uses its client identifier and receives its redirects would get tokens for any user who approved this app before, without asking them.",
  );
  await expect(page.getByText(saved)).toHaveCount(0);

  // A fresh navigation, not a reload, which could restore the ticked box from the page.
  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator("#rememberConsent")).not.toBeChecked();

  await page.locator("#rememberConsent").check();
  await page.locator("#btnSave").click();
  await confirmDialog(page, "You're letting an earlier approval skip the consent screen for this public client.");
  await expect(page.getByText(saved)).toBeVisible();
  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator("#rememberConsent")).toBeChecked();

  await page.locator("#rememberConsent").uncheck();
  await saveAndExpectSaved(page, saved);
  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator("#rememberConsent")).not.toBeChecked();
});

test("Trusted First-Party asks first when turning on, saves, unticks without asking, and enforces the manage-clients target ceiling", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const client = await clients.create();
  const editorUser = await users.create();
  await grantUserPermission(page, editorUser.id, "authserver", "manage-clients");

  await page.goto(clientUrl(client.id, "settings"));
  const tfpBox = page.locator("#trustedFirstParty");
  await expect(tfpBox).not.toBeChecked();
  await tfpBox.check();
  await page.locator("#btnSave").click();
  await cancelDialog(page, "You're marking this client as a trusted first-party client.");
  await expect(page.getByText(saved)).toHaveCount(0);

  await page.goto(clientUrl(client.id, "settings"));
  await expect(tfpBox).not.toBeChecked();

  await tfpBox.check();
  await page.locator("#btnSave").click();
  await confirmDialog(page, "You're marking this client as a trusted first-party client.");
  await expect(page.getByText(saved)).toBeVisible();
  await page.goto(clientUrl(client.id, "settings"));
  await expect(tfpBox).toBeChecked();

  // While Trusted First-Party is on, a manage-clients editor sees the client read-only.
  const editor = await signInToConsole(browser, editorUser, `/admin/clients/${client.id}/settings`);
  try {
    await expect(editor.page.locator("#btnSave")).toHaveCount(0);
    await expect(detail(editor.page, "Trusted first-party client")).toHaveText("Yes");
  } finally {
    await editor.context.close();
  }

  // Unticking asks nothing.
  await tfpBox.uncheck();
  await saveAndExpectSaved(page, saved);
  await page.goto(clientUrl(client.id, "settings"));
  await expect(tfpBox).not.toBeChecked();
});

test("remembered-browser participation can be changed by keyboard and saved under Level 3 and non-code overrides", async ({
  page,
  clients,
}) => {
  // Client without authorization code flow keeps the preference editable and reports the flow blocker.
  const m2m = await clients.create({ authorizationCode: false, clientCredentials: true });
  await page.goto(clientUrl(m2m.id, "settings"));
  const m2mBox = page.getByRole("checkbox", { name: "Allow remembering a browser", exact: true });
  await expect(m2mBox).toBeChecked();
  await expect(m2mBox).toHaveAccessibleDescription(/copied cookie/);
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText("The authorization code flow is off for this client.");

  await m2mBox.focus();
  await expectFocused(m2mBox);
  await page.keyboard.press("Space");
  await expect(m2mBox).not.toBeChecked();
  await saveAndExpectSaved(page, saved);

  await page.goto(clientUrl(m2m.id, "settings"));
  await expect(m2mBox).not.toBeChecked();
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText("Allow remembering a browser is off for this client.");
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText("The authorization code flow is off for this client.");

  // Authorization-code client under Level 3 still saves its participation choice, and returning to Level 2 clears the blockers.
  const web = await clients.create();
  await page.goto(clientUrl(web.id, "settings"));
  const webBox = page.getByRole("checkbox", { name: "Allow remembering a browser", exact: true });
  await expect(webBox).toBeChecked();
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText(
    "Based on saved settings, this client can offer to remember a browser when sign-in conditions are met",
  );
  await expect(page.locator("#rememberBrowserGlobalState").getByRole("link", { name: "Global remembered-browser settings", exact: true })).toHaveAttribute(
    "href",
    "/admin/settings/remember-browser",
  );

  await page.locator('select[name="defaultAcrLevel"]').selectOption({ label: "Level 3: password and a one-time code, always" });
  await webBox.focus();
  await expectFocused(webBox);
  await page.keyboard.press("Space");
  await expect(webBox).not.toBeChecked();
  await saveAndExpectSaved(page, saved);

  await page.goto(clientUrl(web.id, "settings"));
  await expect(webBox).not.toBeChecked();
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText("Allow remembering a browser is off for this client.");
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText("Default ACR level is Level 3, which always requires a one-time code.");

  await page.locator('select[name="defaultAcrLevel"]').selectOption({ label: "Level 2: password and, when required, a one-time code" });
  await webBox.check();
  await saveAndExpectSaved(page, saved);
  await page.goto(clientUrl(web.id, "settings"));
  await expect(webBox).toBeChecked();
  await expect(page.locator("#rememberBrowserSavedSummary")).toContainText(
    "Based on saved settings, this client can offer to remember a browser when sign-in conditions are met",
  );
});

test("a read-only client viewer sees the saved remembered-browser summary and warning without the settings link", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const client = await clients.create({ allowRememberedBrowser: false });
  const reader = await users.create();
  await grantUserPermission(page, reader.id, "authserver", "read-clients");

  const session = await signInToConsole(browser, reader, `/admin/clients/${client.id}/settings`);
  try {
    const readerPage = session.page;
    await expect(readerPage.locator("#btnSave")).toHaveCount(0);
    await expect(readerPage.locator("#allowRememberedBrowser")).toHaveCount(0);
    await expect(detail(readerPage, "Allow remembering a browser")).toHaveText("No");
    await expect(readerPage.locator("#rememberBrowserSavedSummary")).toContainText("Allow remembering a browser is off for this client.");
    await expect(readerPage.locator("#rememberBrowserGlobalState").getByRole("link")).toHaveCount(0);
    await expect(readerPage.locator("#allowRememberedBrowserSecurityWarning")).toContainText("copied cookie");
  } finally {
    await session.context.close();
  }
});

test("API-created mixed-ending and empty descriptions round-trip verbatim, two tabs refuse stale saves and malformed forms, and partial brand failure refreshes expectedSettings", async ({
  page,
  context,
  request,
  clients,
}) => {
  const caller = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, caller.id, "authserver", "manage");
  const tokenResp = await clientCredentialsToken(
    request,
    caller.identifier,
    await readClientSecret(page, caller.id),
    "authserver:manage",
  );
  expect(tokenResp.status).toBe(200);
  const token = String(tokenResp.body.access_token);
  const authHeaders = { Authorization: `Bearer ${token}` };

  const createdClientIds: number[] = [];
  const createdBrandIds: number[] = [];
  const createClientViaAPI = async (payload: {
    clientIdentifier: string;
    description: string;
    authorizationCodeEnabled: boolean;
    clientCredentialsEnabled?: boolean;
  }): Promise<number> => {
    const resp = await request.post(`${env.authUrl}/api/v1/admin/clients`, {
      headers: authHeaders,
      data: payload,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(201);
    const body = await resp.json();
    createdClientIds.push(body.client.id);
    return body.client.id as number;
  };
  const readClientViaAPI = async (id: number) => {
    const resp = await request.get(`${env.authUrl}/api/v1/admin/clients/${id}`, {
      headers: authHeaders,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(200);
    return (await resp.json()).client as {
      id: number;
      clientIdentifier: string;
      description: string;
      consentRequired: boolean;
      enabled: boolean;
      brandId: number | null;
    };
  };

  try {
    // Empty description created via API round-trips verbatim through the console form and API.
    const emptyId = await createClientViaAPI({
      clientIdentifier: uniqueIdentifier("ce"),
      description: "",
      authorizationCodeEnabled: true,
    });
    await page.goto(clientUrl(emptyId, "settings"));
    await expect(page.locator('textarea[name="description"]')).toHaveValue("");
    await page.locator('input[name="consentRequired"]').check();
    await saveAndExpectSaved(page, saved);
    const emptyAfter = await readClientViaAPI(emptyId);
    expect(emptyAfter.description).toBe("");
    expect(emptyAfter.consentRequired).toBe(true);

    // Mixed CRLF and lone CR endings created through the API survive an unrelated switch save.
    const mixedDesc = "Sales\r\nSupport\rOps";
    const mixedId = await createClientViaAPI({
      clientIdentifier: uniqueIdentifier("cm"),
      description: mixedDesc,
      authorizationCodeEnabled: true,
    });

    await page.goto(clientUrl(mixedId, "settings"));
    const staleTab = await context.newPage();
    try {
      await staleTab.goto(clientUrl(mixedId, "settings"));
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport\nOps");

      // Tab 1 toggles consentRequired without touching description.
      await page.locator('input[name="consentRequired"]').check();
      await saveAndExpectSaved(page, saved);
      const afterTab1 = await readClientViaAPI(mixedId);
      expect(afterTab1.description).toBe(mixedDesc);
      expect(afterTab1.consentRequired).toBe(true);

      // Tab 2 submits a stale draft: refused with 409 alert and refreshed to Tab 1's current values.
      await staleTab.locator('textarea[name="description"]').fill("Stale draft");
      await staleTab.locator('input[name="displayName"]').fill("Stale display name");
      await staleTab.locator("#btnSave").click();
      await expect(staleTab.locator('#client-error[role="alert"]')).toHaveText(clientSettingsChanged);
      await expect(staleTab.locator('.notice-positive[role="status"]')).toHaveCount(0);
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport\nOps");
      await expect(staleTab.locator('input[name="displayName"]')).toHaveValue("");
      await expect(staleTab.locator('input[name="consentRequired"]')).toBeChecked();

      // Clicking Save again without editing uses the fresh baseline and does not reapply discarded changes.
      await saveAndExpectSaved(staleTab, saved);
      const afterSecondSave = await readClientViaAPI(mixedId);
      expect(afterSecondSave.description).toBe(mixedDesc);
      expect(afterSecondSave.consentRequired).toBe(true);

      // Tampered or incomplete form baselines refuse locally without writing.
      const tamperCases: Array<{ name: string; mutate: () => void }> = [
        {
          name: "missing expectedSettings",
          mutate: () => {
            document.querySelector('input[name="expectedSettings"]')?.remove();
          },
        },
        {
          name: "malformed expectedSettings",
          mutate: () => {
            const el = document.querySelector<HTMLInputElement>('input[name="expectedSettings"]');
            if (el) el.value = "not!valid=base64";
          },
        },
        {
          name: "repeated expectedSettings",
          mutate: () => {
            const form = document.querySelector("#formClientSettings");
            const existing = document.querySelector<HTMLInputElement>('input[name="expectedSettings"]');
            if (form && existing) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "expectedSettings";
              dup.value = existing.value;
              form.appendChild(dup);
            }
          },
        },
        {
          name: "missing description",
          mutate: () => {
            document.querySelector('textarea[name="description"]')?.remove();
          },
        },
        {
          name: "repeated description",
          mutate: () => {
            const form = document.querySelector("#formClientSettings");
            if (form) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "description";
              dup.value = "Duplicate";
              form.appendChild(dup);
            }
          },
        },
      ];

      for (const tc of tamperCases) {
        await staleTab.goto(clientUrl(mixedId, "settings"));
        await staleTab.locator('textarea[name="description"]').fill(`Tampered ${tc.name}`);
        await staleTab.evaluate(tc.mutate);
        await staleTab.locator("#btnSave").click();
        await expect(staleTab.locator('#client-error[role="alert"]'), tc.name).toHaveText(staleSettingsForm);
        await expect(staleTab.locator('.notice-positive[role="status"]'), tc.name).toHaveCount(0);
        await expect(staleTab.locator('textarea[name="description"]'), tc.name).toHaveValue("Sales\nSupport\nOps");
        const untouched = await readClientViaAPI(mixedId);
        expect(untouched.description, tc.name).toBe(mixedDesc);
      }

      // Partial success: main settings succeed, brand sub-operation fails (deleted brand), and
      // expectedSettings refreshes so a follow-up save succeeds without a false 409 conflict.
      const brandResp = await request.post(`${env.authUrl}/api/v1/admin/brands`, {
        headers: authHeaders,
        data: {
          name: uniqueIdentifier("br"),
          appearance: "light",
          theme: "guava",
          corners: "rounded",
          font: "system-ui",
          backgroundFit: "cover",
        },
        failOnStatusCode: false,
      });
      expect(brandResp.status(), await brandResp.text()).toBe(201);
      const brandId = (await brandResp.json()).brand.id as number;
      createdBrandIds.push(brandId);

      await staleTab.goto(clientUrl(mixedId, "settings"));
      await staleTab.locator('textarea[name="description"]').fill("Reviewed\nUpdate");
      await staleTab.locator("#brandId").selectOption(String(brandId));

      // Delete the brand before submitting so the main update succeeds and the brand update fails.
      const delBrand = await request.delete(`${env.authUrl}/api/v1/admin/brands/${brandId}`, {
        headers: authHeaders,
        failOnStatusCode: false,
      });
      expect(delBrand.status(), await delBrand.text()).toBe(200);

      await staleTab.locator("#btnSave").click();
      await expect(staleTab.locator('.notice-positive[role="status"]')).toContainText(saved);
      await expect(staleTab.locator("#brandId-error")).toBeVisible();
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Reviewed\nUpdate");

      // Follow-up save uses the refreshed expectedSettings from the partial success (no false 409).
      await staleTab.locator("#brandId").selectOption("");
      await staleTab.locator('input[name="displayName"]').fill("After partial recovery");
      await saveAndExpectSaved(staleTab, saved);
      const finalClient = await readClientViaAPI(mixedId);
      expect(finalClient.description).toBe("Reviewed\nUpdate");
      expect(finalClient.brandId).toBeNull();
    } finally {
      await staleTab.close();
    }
  } finally {
    for (const id of createdClientIds) {
      await request.delete(`${env.authUrl}/api/v1/admin/clients/${id}`, {
        headers: authHeaders,
        failOnStatusCode: false,
      });
    }
    for (const id of createdBrandIds) {
      await request.delete(`${env.authUrl}/api/v1/admin/brands/${id}`, {
        headers: authHeaders,
        failOnStatusCode: false,
      });
    }
  }
});

test("loss of edit permission while Client Settings is open refuses save and shows read-only current values", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  await grantUserPermission(page, user.id, "authserver", "manage-clients");
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('textarea[name="description"]').fill("Before promotion");
  await saveAndExpectSaved(page, saved);

  const editor = await signInToConsole(browser, user, `/admin/clients/${client.id}/settings`);
  try {
    await expect(editor.page.locator("#btnSave")).toBeVisible();
    await expect(editor.page.locator('textarea[name="description"]')).toHaveValue("Before promotion");

    // Full administrator grants administrative scopes allowance to the client, removing manage-clients' edit rights.
    await page.goto(clientUrl(client.id, "settings"));
    await page.locator("#administrativeScopesAllowed").check();
    await page.locator("#btnSave").click();
    await confirmDialog(page, "You're allowing the client to request the administrative scopes");
    await expect(page.getByText(saved)).toBeVisible();

    await editor.page.locator('textarea[name="description"]').fill("Unauthorized edit");
    await editor.page.locator("#btnSave").click();

    await expect(editor.page.locator('#client-error[role="alert"]')).toContainText("authserver:manage");
    await expect(editor.page.locator("#btnSave")).toHaveCount(0);
    await expect(editor.page.locator('input[name="expectedSettings"]')).toHaveCount(0);
    await expect(editor.page.getByText("Before promotion", { exact: true })).toBeVisible();
    await expect(editor.page.getByText("Unauthorized edit")).toHaveCount(0);
  } finally {
    await editor.context.close();
  }
});

test("API-set multiline display name survives description-only saves, keeps refused drafts, enforces 100 units, and supports join and clear", async ({
  page,
  request,
  clients,
}) => {
  const caller = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, caller.id, "authserver", "manage");
  const tokenResp = await clientCredentialsToken(
    request,
    caller.identifier,
    await readClientSecret(page, caller.id),
    "authserver:manage",
  );
  expect(tokenResp.status).toBe(200);
  const authHeaders = { Authorization: `Bearer ${String(tokenResp.body.access_token)}` };

  const createdClientIds: number[] = [];
  const createClientViaAPI = async (payload: {
    clientIdentifier: string;
    description: string;
    displayName: string;
    authorizationCodeEnabled: boolean;
  }): Promise<number> => {
    const resp = await request.post(`${env.authUrl}/api/v1/admin/clients`, {
      headers: authHeaders,
      data: payload,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(201);
    const body = await resp.json();
    createdClientIds.push(body.client.id);
    return body.client.id as number;
  };
  const readClientViaAPI = async (id: number) => {
    const resp = await request.get(`${env.authUrl}/api/v1/admin/clients/${id}`, {
      headers: authHeaders,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(200);
    return (await resp.json()).client as {
      id: number;
      description: string;
      displayName: string;
    };
  };

  try {
    const mixedName = "Acme\r\nPortal\rApp";
    const clientId = await createClientViaAPI({
      clientIdentifier: uniqueIdentifier("dn"),
      description: "Initial description",
      displayName: mixedName,
      authorizationCodeEnabled: true,
    });

    await page.goto(clientUrl(clientId, "settings"));
    const displayNameArea = page.locator('textarea[name="displayName"]');
    await expect(displayNameArea).toHaveValue("Acme\nPortal\nApp");
    await expect(page.locator('input[name="displayName"]')).toHaveCount(0);

    // Description-only save preserves the exact mixed-ending display name verbatim.
    await page.locator('textarea[name="description"]').fill("Updated description");
    await saveAndExpectSaved(page, saved);
    const afterDescOnly = await readClientViaAPI(clientId);
    expect(afterDescOnly.displayName).toBe(mixedName);
    expect(afterDescOnly.description).toBe("Updated description");

    // Over-limit refused edit keeps the textarea and untrimmed draft.
    const overLimit = `${"a".repeat(99)}\nb`;
    await displayNameArea.fill(overLimit);
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "displayName", /cannot exceed a maximum length of 100/);
    await expect(displayNameArea).toHaveValue(overLimit);
    await expect(page.locator('input[name="displayName"]')).toHaveCount(0);

    // Angle-bracket refusal with leading blank line keeps the untrimmed draft in the textarea.
    await displayNameArea.fill("\n  <b>Bad name</b>  ");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "displayName", /cannot contain the characters < or >/);
    await expect(displayNameArea).toHaveValue("\n  <b>Bad name</b>  ");
    await expect(page.locator('input[name="displayName"]')).toHaveCount(0);

    // Reducing to one line during an unrelated refusal still keeps the textarea.
    await displayNameArea.fill("Acme Portal App");
    await page.locator('input[name="websiteUrl"]').fill("ftp://bad.example");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "websiteUrl", "Website URL must use http or https scheme.");
    await expect(displayNameArea).toHaveValue("Acme Portal App");
    await expect(page.locator('input[name="displayName"]')).toHaveCount(0);

    // 100 UTF-16 unit LF edit (101 units as browser CRLF) saves as 100-unit LF and survives another save.
    const hundredLF = `${"a".repeat(98)}\nb`;
    await page.locator('input[name="websiteUrl"]').fill("");
    await displayNameArea.fill(hundredLF);
    await saveAndExpectSaved(page, saved);
    const after100 = await readClientViaAPI(clientId);
    expect(after100.displayName).toBe(hundredLF);

    await page.locator('textarea[name="description"]').fill("After 100-unit check");
    await saveAndExpectSaved(page, saved);
    const after100Unrelated = await readClientViaAPI(clientId);
    expect(after100Unrelated.displayName).toBe(hundredLF);

    // Explicit join saves single-line name and switches the control back to a one-line text input.
    await displayNameArea.fill("Acme Portal App");
    await saveAndExpectSaved(page, saved);
    const afterJoin = await readClientViaAPI(clientId);
    expect(afterJoin.displayName).toBe("Acme Portal App");
    const displayNameInput = page.locator('input[type="text"][name="displayName"]');
    await expect(displayNameInput).toHaveValue("Acme Portal App");
    await expect(page.locator('textarea[name="displayName"]')).toHaveCount(0);

    // Pressing Enter in the restored one-line displayName input submits the form.
    await displayNameInput.fill("Acme Portal Enter");
    await displayNameInput.press("Enter");
    await expect(page.getByText(saved)).toBeVisible();
    const afterEnter = await readClientViaAPI(clientId);
    expect(afterEnter.displayName).toBe("Acme Portal Enter");

    // Explicit clear of a multiline display name stores empty string and returns to a text input.
    const clearClientId = await createClientViaAPI({
      clientIdentifier: uniqueIdentifier("dc"),
      description: "Clear test",
      displayName: "Line 1\r\nLine 2",
      authorizationCodeEnabled: true,
    });
    await page.goto(clientUrl(clearClientId, "settings"));
    await expect(page.locator('textarea[name="displayName"]')).toHaveValue("Line 1\nLine 2");
    await page.locator('textarea[name="displayName"]').fill("");
    await saveAndExpectSaved(page, saved);
    const afterClear = await readClientViaAPI(clearClientId);
    expect(afterClear.displayName).toBe("");
    await expect(page.locator('input[type="text"][name="displayName"]')).toHaveValue("");
    await expect(page.locator('textarea[name="displayName"]')).toHaveCount(0);
  } finally {
    for (const id of createdClientIds) {
      await request.delete(`${env.authUrl}/api/v1/admin/clients/${id}`, {
        headers: authHeaders,
        failOnStatusCode: false,
      });
    }
  }
});
