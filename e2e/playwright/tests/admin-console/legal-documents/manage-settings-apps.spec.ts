import { grantUserPermission, legalDocumentUrl, rowWithCell } from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("a person with authserver:manage-settings chooses the apps a legal document applies to", async ({
  page,
  browser,
  clients,
  legalDocuments,
  users,
}) => {
  const shop = await clients.create();
  const blog = await clients.create();
  const doc = await legalDocuments.create({ kind: "for_information", markdown: "Privacy notice." });
  const manager = await users.create();
  await grantUserPermission(page, manager.id, "authserver", "manage-settings");

  const session = await signInToConsole(browser, manager, "/admin");
  try {
    const managerPage = session.page;

    // authserver:manage-settings opens Resources and Legal documents, not Clients.
    await expect(managerPage.locator("#app-sidebar").getByRole("link", { name: "Legal documents" })).toBeVisible();
    await expect(managerPage.locator("#app-sidebar").getByRole("link", { name: "Clients" })).toHaveCount(0);

    await managerPage.locator("#app-sidebar").getByRole("link", { name: "Legal documents", exact: true }).click();
    await expect(managerPage).toHaveURL(`${env.adminUrl}/admin/legal-documents`);
    await rowWithCell(managerPage, doc.title).getByRole("link", { name: doc.title, exact: true }).click();
    await expect(managerPage).toHaveURL(legalDocumentUrl(doc.id, "draft"));

    // Open Applies to: reads the clients lookup without clients.read and omits the console client.
    await managerPage.locator("nav.tab-bar").getByRole("link", { name: "Applies to", exact: true }).click();
    await expect(managerPage).toHaveURL(legalDocumentUrl(doc.id, "apps"));
    await managerPage.locator("#appliesToSelectedApps").check();

    const apps = managerPage.locator("#appsList");
    await expect(apps.getByText(shop.identifier, { exact: true })).toBeVisible();
    await expect(apps.getByText(blog.identifier, { exact: true })).toBeVisible();
    await expect(apps.getByText("admin-console-client", { exact: true })).toHaveCount(0);

    await apps.locator("label.check-row").filter({ hasText: shop.identifier }).locator("input").check();
    await managerPage.locator("#btnSaveApps").click();
    await expect(managerPage.getByText("Applies to saved.", { exact: true })).toBeVisible();
    await expect(managerPage.locator("#appliesToSelectedApps")).toBeChecked();
    await expect(apps.locator("label.check-row").filter({ hasText: shop.identifier }).locator("input")).toBeChecked();
    await expect(apps.locator("label.check-row").filter({ hasText: blog.identifier }).locator("input")).not.toBeChecked();

    await managerPage.goto(`${env.adminUrl}/admin/legal-documents`);
    await expect(rowWithCell(managerPage, doc.title).locator('td[data-label="Applies to"]')).toHaveText("Selected apps");
  } finally {
    await session.context.close();
  }
});
