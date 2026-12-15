// A self-registered client whose client_name contains outer blank lines and mixed line endings
// preserves that value verbatim across registration, Clients list disclosure and unrelated console
// saves, keeps its unverified self-asserted name compact with warnings on consent and account
// applications without duplicating it as a description, and respects administrator display-name
// precedence (#1202 decisions 1, 8 and 10). A system test because registering a client needs
// dynamic client registration on, a global switch, put back afterwards.
import {
  clientIdFromList,
  clientUrl,
  deleteClient,
  grantClientPermission,
  readClientSecret,
  rowWithCell,
  saveAndExpectSaved,
} from "../../../lib/admin-console";
import { declineKeepSignedInIfShown, openSignIn, submitPassword, testRedirectUri } from "../../../lib/browser-sign-in";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken, errorCodeOr } from "../../../lib/oauth";
import { readAnswer } from "../../../lib/rfc6749";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";

test("a self-registered client with outer blank lines and mixed breaks preserves its description, shows a compact unverified name on consent and account applications, and follows admin name precedence", async ({
  page,
  browser,
  request,
  clients,
  users,
}) => {
  const registered: string[] = [];
  const rawClientName = "\n\nSelf\r\nRegistered\rLine 4\n\n";

  // Dedicated API caller so we can verify exact stored line endings through the Admin API.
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
      displayName: string;
      showDisplayName: boolean;
      showDescription: boolean;
    };
  };

  try {
    await withSettingsRestored(page, "/admin/settings/general", async () => {
      await fillSettingsForm(page, { dynamicClientRegistrationEnabled: true });
      await saveSettings(page);

      const user = await users.create();

      const answer = await readAnswer(
        await request.post(`${env.authUrl}/connect/register`, {
          data: {
            client_name: rawClientName,
            grant_types: ["authorization_code"],
            redirect_uris: [testRedirectUri],
            token_endpoint_auth_method: "client_secret_basic",
          },
          failOnStatusCode: false,
        }),
      );
      expect(answer.status, errorCodeOr(answer.body, "client registration response")).toBe(201);
      expect(answer.body.client_name, "RFC 7591 registration echoes client_name unchanged").toBe(rawClientName);

      const identifier = answer.body.client_id as string;
      registered.push(identifier);
      const clientId = await clientIdFromList(page, identifier);

      await test.step("Clients list bounds the multiline self-registered description with disclosure", async () => {
        await page.goto(`${env.adminUrl}/admin/clients`);
        const row = rowWithCell(page, identifier);
        const preview = row.locator(".row-description-preview > bdi");
        await expect(preview).toBeVisible();
        expect(await preview.evaluate((el) => getComputedStyle(el).whiteSpace)).toBe("pre-line");
        expect(await preview.evaluate((el) => el.textContent)).toBe("\n\nSelf");

        const details = row.locator(".row-description-details");
        await expect(details).toHaveCount(1);
        await expect(details).not.toHaveAttribute("open", "");
        await details.locator("summary").click();
        await expect(details).toHaveAttribute("open", "");
        expect(await details.locator(".row-description-rest > bdi").evaluate((el) => el.textContent)).toBe("Registered\nLine 4\n\n");
      });

      await test.step("before admin review, sign-in hides description and consent shows compact unverified name with caution warning", async () => {
        const attempt = await openSignIn(browser, { clientId: identifier, scope: "openid" });
        try {
          await expect(attempt.page.locator("p.auth-client-name > bdi")).toHaveText(identifier);
          await expect(attempt.page.locator("p.auth-client-description")).toHaveCount(0);

          await submitPassword(attempt.page, user.email, user.password);
          await attempt.page.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
          await declineKeepSignedInIfShown(attempt.page);
          await expect(attempt.page).toHaveURL(/\/auth\/consent/);

          const nameBdi = attempt.page.locator("p.auth-client-name > bdi");
          expect(await nameBdi.evaluate((el) => getComputedStyle(el).whiteSpace)).not.toBe("pre-line");
          expect(await nameBdi.innerText()).toBe("Self Registered Line 4");
          await expect(attempt.page.locator(".notice.notice-caution")).toBeVisible();
          await expect(attempt.page.locator("p.auth-client-description")).toHaveCount(0);
        } finally {
          await attempt.context.close();
        }
      });

      await test.step("unrelated save in Client Settings preserves exact outer blank lines and mixed breaks", async () => {
        await page.goto(clientUrl(clientId, "settings"));
        await page.locator('input[name="showDescription"]').check();
        await saveAndExpectSaved(page, "Settings saved.");

        const stored = await readClientViaAPI(clientId);
        expect(stored.description).toBe(rawClientName);
        expect(stored.showDescription).toBe(true);
      });

      await test.step("with Show description on and no admin display name, consent and account applications still show compact unverified name once with warning", async () => {
        const attempt = await openSignIn(browser, { clientId: identifier, scope: "openid" });
        try {
          // Sign-in shows the client identifier as name and the admin-enabled description below it.
          await expect(attempt.page.locator("p.auth-client-name > bdi")).toHaveText(identifier);
          const signInDesc = attempt.page.locator("p.auth-client-description > bdi");
          await expect(signInDesc).toBeVisible();
          expect(await signInDesc.evaluate((el) => getComputedStyle(el).whiteSpace)).toBe("pre-line");

          await submitPassword(attempt.page, user.email, user.password);
          await attempt.page.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
          await declineKeepSignedInIfShown(attempt.page);
          await expect(attempt.page).toHaveURL(/\/auth\/consent/);

          const nameBdi = attempt.page.locator("p.auth-client-name > bdi");
          expect(await nameBdi.evaluate((el) => getComputedStyle(el).whiteSpace)).not.toBe("pre-line");
          expect(await nameBdi.innerText()).toBe("Self Registered Line 4");
          await expect(attempt.page.locator(".notice.notice-caution")).toBeVisible();
          await expect(attempt.page.locator("p.auth-client-description")).toHaveCount(0);

          await attempt.page.getByRole("button", { name: "Allow", exact: true }).click();
          await attempt.page.waitForURL(/\/callback/);
        } finally {
          await attempt.context.close();
        }

        const own = await signInToConsole(browser, user, "/account/applications");
        try {
          const row = own.page.locator("table tbody tr").filter({ hasText: "Self Registered Line 4" });
          await expect(row).toHaveCount(1);
          const nameBdi = row.locator("span.font-semibold > bdi");
          expect(await nameBdi.evaluate((el) => getComputedStyle(el).whiteSpace)).not.toBe("pre-line");
          const renderedName = await nameBdi.innerText();
          expect(renderedName).not.toContain("\n");
          expect(renderedName.trim()).toBe("Self Registered Line 4");
          await expect(row.locator(".tag.tag-caution")).toHaveText("Unverified");
          await expect(row).toContainText("This application registered itself and has not been verified.");
          await expect(row.locator(".row-description")).toHaveCount(0);
        } finally {
          await own.context.close();
        }
      });

      await test.step("setting an admin display name drops the unverified warning and shows the full multiline description on consent and account applications", async () => {
        await page.goto(clientUrl(clientId, "settings"));
        await page.locator('input[name="displayName"]').fill("Reviewed Payroll");
        await page.locator('input[name="showDisplayName"]').check();
        await saveAndExpectSaved(page, "Settings saved.");

        const stored = await readClientViaAPI(clientId);
        expect(stored.description).toBe(rawClientName);
        expect(stored.displayName).toBe("Reviewed Payroll");

        const attempt = await openSignIn(browser, {
          clientId: identifier,
          scope: "openid",
          params: { prompt: "consent" },
        });
        try {
          await expect(attempt.page.locator("p.auth-client-name > bdi")).toHaveText("Reviewed Payroll");
          await expect(attempt.page.locator("p.auth-client-description > bdi")).toBeVisible();

          await submitPassword(attempt.page, user.email, user.password);
          await attempt.page.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/consent");
          await declineKeepSignedInIfShown(attempt.page);
          await expect(attempt.page).toHaveURL(/\/auth\/consent/);

          const nameBdi = attempt.page.locator("p.auth-client-name > bdi");
          await expect(nameBdi).toHaveText("Reviewed Payroll");
          expect(await nameBdi.evaluate((el) => getComputedStyle(el).whiteSpace)).not.toBe("pre-line");
          await expect(attempt.page.locator(".notice.notice-caution")).toHaveCount(0);

          const descBdi = attempt.page.locator("p.auth-client-description > bdi");
          await expect(descBdi).toBeVisible();
          expect(await descBdi.evaluate((el) => getComputedStyle(el).whiteSpace)).toBe("pre-line");
          expect(await descBdi.evaluate((el) => el.textContent)).toBe("\n\nSelf\nRegistered\nLine 4\n\n");
        } finally {
          await attempt.context.close();
        }

        const own = await signInToConsole(browser, user, "/account/applications");
        try {
          const row = rowWithCell(own.page, "Reviewed Payroll");
          await expect(row.locator(".tag.tag-caution")).toHaveCount(0);
          await expect(row).not.toContainText("This application registered itself and has not been verified.");
          const descWrap = row.locator(".row-description.row-description-secondary");
          await expect(descWrap).toHaveCount(1);
          await expect(descWrap.locator("details")).toHaveCount(0);
          const descBdi = descWrap.locator("bdi");
          expect(await descBdi.evaluate((el) => getComputedStyle(el).whiteSpace)).toBe("pre-line");
          expect(await descBdi.evaluate((el) => el.textContent)).toBe("\n\nSelf\nRegistered\nLine 4\n\n");
        } finally {
          await own.context.close();
        }
      });
    });
  } finally {
    for (const identifier of registered) await deleteClient(page, await clientIdFromList(page, identifier));
  }
});
