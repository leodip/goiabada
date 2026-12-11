import { clientRow, grantUserPermission } from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("a person with authserver:read-clients sees clients read-only and never sees a confidential client's secret", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const client = await clients.create();
  const reader = await users.create();
  await grantUserPermission(page, reader.id, "authserver", "read-clients");

  const readerSession = await signInToConsole(browser, reader, "/admin");
  try {
    const readerPage = readerSession.page;

    // Administration lands on Clients, with no New client or per-row Delete.
    await expect(readerPage).toHaveURL(`${env.adminUrl}/admin/clients`);
    await expect(readerPage.getByRole("link", { name: "New client" })).toHaveCount(0);
    await expect(readerPage.locator("#app-sidebar").getByRole("link", { name: "Clients" })).toBeVisible();
    await expect(readerPage.locator("#app-sidebar").getByRole("link", { name: "Users" })).toHaveCount(0);
    await expect(readerPage.locator("#app-sidebar").getByRole("link", { name: "Groups" })).toHaveCount(0);

    const row = clientRow(readerPage, client.identifier);
    await expect(row).toHaveCount(1);
    await expect(row.getByRole("link", { name: "Delete" })).toHaveCount(0);

    // Open the client's Settings tab: read-only, no Save or form inputs.
    await row.getByRole("link", { name: client.identifier, exact: true }).click();
    await expect(readerPage).toHaveURL(new RegExp(`/admin/clients/${client.id}/settings`));
    await expect(readerPage.locator("#btnSave")).toHaveCount(0);
    await expect(readerPage.locator("#clientIdentifier")).toHaveCount(0);

    // Open Authentication: read-only, Confidential shown, no secret value or secret controls.
    await readerPage.locator("nav.tab-bar").getByRole("link", { name: "Authentication", exact: true }).click();
    await expect(readerPage).toHaveURL(new RegExp(`/admin/clients/${client.id}/authentication`));
    await expect(readerPage.locator("main")).toContainText("Confidential");
    await expect(readerPage.locator("#clientSecret")).toHaveCount(0);
    await expect(readerPage.locator("#showSecretBtn")).toHaveCount(0);
    await expect(readerPage.locator("#copySecretBtn")).toHaveCount(0);
    await expect(readerPage.locator("#generateSecretBtn")).toHaveCount(0);
    await expect(readerPage.locator("#btnSave")).toHaveCount(0);

    // Direct navigation to New client answers Access denied.
    await readerPage.goto(`${env.adminUrl}/admin/clients/new`);
    await expect(readerPage).toHaveURL(new RegExp(`/unauthorized`));
    await expect(readerPage.getByRole("heading", { level: 1 })).toHaveText("Access denied");
  } finally {
    await readerSession.context.close();
  }
});
