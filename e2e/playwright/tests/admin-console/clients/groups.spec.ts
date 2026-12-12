import {
  clientUrl,
  giveRoleToGroup,
  grantGroupPermission,
  grantUserPermission,
} from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("a person with authserver:manage-clients alone previews holdings, blocks administrative groups, adds, saves, reloads and removes", async ({
  page,
  browser,
  clients,
  groups,
  resources,
  roles,
  users,
}) => {
  const resource = await resources.create({ permissions: ["read"] });
  const role = await roles.create({ description: "Warehouse role" });
  const ordinaryGroup = await groups.create({ description: "Warehouse services" });
  const adminGroup = await groups.create({ description: "Directory readers" });
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  const manager = await users.create();

  await grantGroupPermission(page, ordinaryGroup.id, resource.identifier, "read");
  await giveRoleToGroup(page, role.id, ordinaryGroup.identifier);
  await grantGroupPermission(page, adminGroup.id, "authserver", "read-users");
  await grantUserPermission(page, manager.id, "authserver", "manage-clients");

  const managerSession = await signInToConsole(browser, manager, "/admin");
  try {
    const managerPage = managerSession.page;

    await expect(managerPage).toHaveURL(`${env.adminUrl}/admin/clients`);
    await expect(managerPage.locator("#app-sidebar").getByRole("link", { name: "Groups" })).toHaveCount(0);

    await managerPage.goto(clientUrl(client.id, "groups"));
    const none = managerPage.getByText("Not in any group yet.");
    const select = managerPage.locator("#groupsSelect");
    const addBtn = managerPage.locator("#addGroupBtn");
    const preview = managerPage.locator("#groupPreview");
    const table = managerPage.locator("#groupsTable");

    await expect(none).toBeVisible();

    // Choosing an administrative group previews its holdings and keeps Add disabled with the manage-only notice.
    const adminPreviewLoaded = managerPage.waitForResponse(
      (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${adminGroup.id}/holdings`,
    );
    await select.selectOption(String(adminGroup.id));
    await adminPreviewLoaded;
    await expect(preview).toBeVisible();
    await expect(preview).toContainText("authserver:read-users");
    await expect(managerPage.locator("#groupPreviewBlockedNotice")).toBeVisible();
    await expect(addBtn).toBeDisabled();

    // Choosing an ordinary group previews its direct permission and role, then enables Add.
    const ordinaryPreviewLoaded = managerPage.waitForResponse(
      (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${ordinaryGroup.id}/holdings`,
    );
    await select.selectOption(String(ordinaryGroup.id));
    await ordinaryPreviewLoaded;
    await expect(preview).toContainText(`${resource.identifier}:read`);
    await expect(preview).toContainText(role.identifier);
    await expect(managerPage.locator("#groupPreviewBlockedNotice")).toBeHidden();
    await expect(addBtn).toBeEnabled();

    await addBtn.click();
    await expect(preview).toBeHidden();
    await expect(table).toContainText(ordinaryGroup.identifier);
    await expect(table).toContainText(`${resource.identifier}:read`);
    await expect(table).toContainText(role.identifier);
    await expect(table.locator('a[href*="/admin/groups/"]')).toHaveCount(0);

    await managerPage.locator("#btnSave").click();
    await expect(managerPage.getByText("Groups saved.")).toBeVisible();

    // Reloading shows the saved membership and its holdings without inaccessible group links.
    await managerPage.reload();
    await expect(table).toContainText(ordinaryGroup.identifier);
    await expect(table).toContainText(`${resource.identifier}:read`);
    await expect(table).toContainText(role.identifier);
    await expect(table.locator('a[href*="/admin/groups/"]')).toHaveCount(0);

    // Removing the group and saving restores the empty state.
    await table.getByRole("button", { name: `Remove ${ordinaryGroup.identifier}`, exact: true }).click();
    await managerPage.locator("#btnSave").click();
    await expect(managerPage.getByText("Groups saved.")).toBeVisible();
    await managerPage.reload();
    await expect(none).toBeVisible();
  } finally {
    await managerSession.context.close();
  }
});
