// Sets up the test app's clients and API through the admin console, each the way its guide tells a
// person to (see e2e/testapp/README.md), and writes their secrets to e2e/.state/testapp.env for
// e2e/infra/testapp.sh. Whatever an earlier run set up is removed first, so the result is always the
// same.
import { writeFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import {
  addIntrospectionResource,
  addRedirectUri,
  addResourcePermission,
  addSignOutRedirectUri,
  clientIdFromList,
  clientRow,
  clientUrl,
  confirmDialog,
  deleteClient,
  deleteResource,
  grantClientPermission,
  idFromListLink,
  readClientSecret,
  resourceUrl,
  rowWithCell,
  saveAndExpectSaved,
  saveResourcePermissions,
  setBackchannelLogoutUri,
  signInAsAdmin,
  submitNewClient,
  submitNewResource,
  type NewClient,
} from "../lib/admin-console";
import { env } from "../lib/environment";
import { testappEnvFile } from "../lib/paths";
import { testapp } from "../lib/testapp";

const clientsList = `${env.adminUrl}/admin/clients`;
const resourcesList = `${env.adminUrl}/admin/resources`;

async function createClient(page: Page, client: NewClient): Promise<number> {
  await submitNewClient(page, client);
  await expect(page).toHaveURL(clientsList);
  return clientIdFromList(page, client.identifier);
}

test("set up the test app's clients and API", async ({ page }) => {
  await signInAsAdmin(page);

  const clientIds = [testapp.web, testapp.web2, testapp.web3, testapp.spa, testapp.spaDpop, testapp.service, testapp.api].map((c) => c.clientId);
  await page.goto(clientsList);
  for (const identifier of clientIds) {
    if ((await clientRow(page, identifier).count()) > 0) {
      await deleteClient(page, await clientIdFromList(page, identifier));
      await page.goto(clientsList);
    }
  }
  await page.goto(resourcesList);
  if ((await rowWithCell(page, testapp.api.resource).count()) > 0) {
    await deleteResource(page, await idFromListLink(page, resourcesList, testapp.api.resource));
  }

  // Protect an API, steps 1 and 2: the API's resource and its permissions.
  await submitNewResource(page, testapp.api.resource, "The test app's API");
  await expect(page).toHaveURL(resourcesList);
  const resourceId = await idFromListLink(page, resourcesList, testapp.api.resource);
  await page.goto(resourceUrl(resourceId, "permissions"));
  for (const permission of testapp.api.permissions) await addResourcePermission(page, permission);
  await saveResourcePermissions(page);

  // Add sign-in to a web app, steps 1 and 2, Sign users out, step 2, and its "Get told when a session
  // ends", step 1: a confidential client with the authorization code flow, its callback as a redirect
  // URI, its signed-out page as a sign-out redirect URI, and its back-channel logout route as its
  // back-channel logout URI. The third web app skips that last step.
  const secrets: Record<string, string> = {};
  for (const [key, app] of [["WEB", testapp.web], ["WEB2", testapp.web2], ["WEB3", testapp.web3]] as const) {
    const id = await createClient(page, { identifier: app.clientId });
    await addRedirectUri(page, id, `${app.url}/callback`);
    await addSignOutRedirectUri(page, id, `${app.url}/signed-out`);
    if (app !== testapp.web3) await setBackchannelLogoutUri(page, id, `${app.url}/backchannel-logout`);
    secrets[`${key}_CLIENT_ID`] = app.clientId;
    secrets[`${key}_CLIENT_SECRET`] = await readClientSecret(page, id);
  }

  // Add sign-in to a SPA or mobile app, steps 1 to 4: a public client, the page as its redirect URI
  // and, since it signs out back to itself, as its sign-out redirect URI, and its origin. The SPA with
  // DPoP is the same on its own page, and "Bind the tokens to a key with DPoP", step 6, turns on
  // Require DPoP for token requests on its Tokens tab.
  for (const spa of [testapp.spa, testapp.spaDpop]) {
    const spaId = await createClient(page, { identifier: spa.clientId });
    await page.goto(clientUrl(spaId, "authentication"));
    await page.getByRole("radio", { name: "Public", exact: true }).check();
    await page.locator("#btnSave").click();
    await confirmDialog(page, "You're making the client public");
    await expect(page.getByText("Authentication saved.")).toBeVisible();
    await addRedirectUri(page, spaId, spa.url);
    await addSignOutRedirectUri(page, spaId, spa.url);
    await page.goto(clientUrl(spaId, "web-origins"));
    await page.locator("#webOrigin").fill(spa.origin);
    await page.locator("#addOriginBtn").click();
    await page.locator("#btnSave").click();
    await expect(page.getByText("Web origins saved.")).toBeVisible();
    if (spa === testapp.spaDpop) {
      await page.goto(clientUrl(spaId, "tokens"));
      await page.getByRole("checkbox", { name: "Require DPoP for token requests" }).check();
      await saveAndExpectSaved(page, "Token settings saved.");
    }
  }
  secrets.SPA_CLIENT_ID = testapp.spa.clientId;
  secrets.SPA_DPOP_CLIENT_ID = testapp.spaDpop.clientId;

  // Protect an API, "Let a service call your API", steps 1 and 2: the client credentials flow alone,
  // and the API's read permission.
  const serviceId = await createClient(page, {
    identifier: testapp.service.clientId,
    authorizationCode: false,
    clientCredentials: true,
  });
  const [resource, permission] = testapp.api.scope.split(":");
  await grantClientPermission(page, serviceId, resource, permission);
  secrets.SERVICE_CLIENT_ID = testapp.service.clientId;
  secrets.SERVICE_CLIENT_SECRET = await readClientSecret(page, serviceId);

  // Protect an API, "Ask the auth server about a token", steps 1 and 2: the API's own client, with
  // Authorization code with PKCE off and listed for the API's resource, with which it introspects.
  const apiId = await createClient(page, {
    identifier: testapp.api.clientId,
    authorizationCode: false,
  });
  await page.goto(clientUrl(apiId, "introspection"));
  await addIntrospectionResource(page, testapp.api.resource);
  await page.locator("#btnSave").click();
  await expect(page.getByText("Introspection resources saved.")).toBeVisible();
  secrets.API_CLIENT_ID = testapp.api.clientId;
  secrets.API_CLIENT_SECRET = await readClientSecret(page, apiId);

  secrets.API_RESOURCE = testapp.api.resource;
  secrets.API_SCOPE = testapp.api.scope;
  const lines = Object.entries(secrets).map(([name, value]) => `${name}=${value}`);
  writeFileSync(testappEnvFile, `${lines.join("\n")}\n`, { mode: 0o600 });
});
