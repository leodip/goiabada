import { clientRow, clientUrl, expectFieldRefusal, submitNewClient } from "../../../lib/admin-console";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("the list shows the seeded admin console client as the system's, and its identifier opens it", async ({ page }) => {
  await page.goto(`${env.adminUrl}/admin/clients`);
  await expect(page.getByRole("heading", { level: 1, name: "Clients" })).toBeVisible();
  const row = clientRow(page, "admin-console-client");
  await expect(row.getByText("System", { exact: true })).toBeVisible();
  await expect(row.getByRole("cell", { name: "Confidential", exact: true })).toBeVisible();

  await row.getByRole("link", { name: "admin-console-client", exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/clients\/\d+\/settings$/);
  await expect(page.getByRole("heading", { level: 1, name: "admin-console-client" })).toBeVisible();
  await expect(page).toHaveTitle(/^Settings – admin-console-client – /);
  const tabs = page.getByRole("navigation", { name: "Sections" });
  await expect(tabs.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("aria-current", "page");
});

test("New client opens the form with the authorization code flow ticked, and Cancel goes back to the list", async ({ page }) => {
  await page.goto(`${env.adminUrl}/admin/clients`);
  await page.getByRole("link", { name: "New client" }).click();
  await expect(page).toHaveURL(`${env.adminUrl}/admin/clients/new`);
  await expect(page.getByRole("heading", { level: 1, name: "New client" })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: /^Authorization code with PKCE/ })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: /^Client credentials/ })).not.toBeChecked();

  await page.getByRole("link", { name: "Cancel", exact: true }).click();
  await expect(page).toHaveURL(`${env.adminUrl}/admin/clients`);
});

test("a new client with the defaults lands in the list, confidential, with the authorization code flow", async ({
  page,
  clients,
}) => {
  const client = await clients.create();
  await page.goto(`${env.adminUrl}/admin/clients`);
  const row = clientRow(page, client.identifier);
  await expect(row.getByRole("cell", { name: "Confidential", exact: true })).toBeVisible();
  // Only a disabled client carries a tag saying so.
  await expect(row.getByText("Disabled", { exact: true })).toHaveCount(0);

  await page.goto(clientUrl(client.id, "oauth2-flows"));
  await expect(page.locator('input[name="authCodeEnabled"]')).toBeChecked();
  await expect(page.locator('input[name="clientCredentialsEnabled"]')).not.toBeChecked();
});

test("a new client can have the client credentials flow alone and keep its display name", async ({ page, clients }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true, displayName: "E2E display name" });
  await page.goto(clientUrl(client.id, "oauth2-flows"));
  await expect(page.locator('input[name="authCodeEnabled"]')).not.toBeChecked();
  await expect(page.locator('input[name="clientCredentialsEnabled"]')).toBeChecked();
  await page.goto(clientUrl(client.id, "settings"));
  await expect(page.locator('input[name="displayName"]')).toHaveValue("E2E display name");
});

test("creating a client with an invalid identifier is refused, and the form keeps what was typed", async ({ page }) => {
  await submitNewClient(page, { identifier: "has space" });
  await expect(page).toHaveURL(`${env.adminUrl}/admin/clients/new`);
  await expectFieldRefusal(page, "clientIdentifier", /Invalid identifier format\./);
  // The form keeps what was typed, so it can be corrected.
  await expect(page.locator('input[name="clientIdentifier"]')).toHaveValue("has space");
});

test("creating a client is refused when the identifier is taken", async ({ page, clients }) => {
  const existing = await clients.create();
  await submitNewClient(page, { identifier: existing.identifier });
  await expect(page).toHaveURL(`${env.adminUrl}/admin/clients/new`);
  await expectFieldRefusal(page, "clientIdentifier", "The client identifier is already in use.");
  // Still exactly one client by that name.
  await page.goto(`${env.adminUrl}/admin/clients`);
  await expect(clientRow(page, existing.identifier)).toHaveCount(1);
});
