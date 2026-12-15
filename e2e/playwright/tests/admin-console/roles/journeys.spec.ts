import {
  addGroupClientMember,
  addGroupMember,
  addPermissionRow,
  cancelDialog,
  clientUrl,
  confirmDialog,
  deleteRole,
  detail,
  expectFieldRefusal,
  giveRoleToGroup,
  giveRoleToUser,
  grantClientPermission,
  grantGroupPermission,
  grantUserPermission,
  groupUrl,
  readClientSecret,
  resourceUrl,
  roleIdFrom,
  roleUrl,
  rowWithCell,
  saveAndExpectSaved,
  userUrl,
} from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken, passwordToken, userinfo, userTokens } from "../../../lib/oauth";
import { passwordGrantClient } from "../../../lib/test-clients";
import { uniqueIdentifier } from "../../../lib/unique";

test("a role's permissions reach a group member's tokens, and taking the role away ends them", async ({
  page,
  request,
  clients,
  resources,
  groups,
  users,
}) => {
  const resource = await resources.create({ permissions: ["read", "write"] });
  const group = await groups.create({ description: "Billing team" });
  const directUser = await users.create();
  const groupMember = await users.create();
  await addGroupMember(page, group.id, groupMember.email);
  const { client, secret } = await passwordGrantClient(page, clients);

  const roleIdentifier = uniqueIdentifier("ro");
  const readScope = `${resource.identifier}:read`;
  const writeScope = `${resource.identifier}:write`;
  const scope = `openid ${readScope} ${writeScope}`;
  let roleId: number | undefined;

  try {
    // Create the role through the Roles list and New role form; creating opens its Permissions tab.
    await page.goto(`${env.adminUrl}/admin/roles`);
    await page.getByRole("link", { name: "New role", exact: true }).click();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles/new`);
    await page.locator("#roleIdentifier").fill(roleIdentifier);
    await page.locator("#description").fill("Billing readers and writers");
    await page.locator("#btnCreate").click();
    await expect(page).toHaveURL(/\/admin\/roles\/\d+\/permissions$/);
    await page.waitForLoadState();
    roleId = roleIdFrom(page.url());
    await expect(page.getByText("Role created.", { exact: true })).toBeVisible();
    await expect(page.getByText("No permissions in this role yet.", { exact: true })).toBeVisible();

    // Add two permissions and confirm on the server-drawn confirmation page.
    await addPermissionRow(page, resource.identifier, "read");
    await addPermissionRow(page, resource.identifier, "write");
    await page.locator("#btnSave").click();
    await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${roleId}/permissions/confirm\\?draft=`));
    await page.locator("#btnConfirm").click();
    await expect(page).toHaveURL(roleUrl(roleId, "permissions"));
    await expect(page.getByText("Permissions saved.", { exact: true })).toBeVisible();
    await page.reload();
    await expect(page.locator("#permissionsTable")).toContainText(readScope);
    await expect(page.locator("#permissionsTable")).toContainText(writeScope);

    // Give the role to a user directly and check both sides.
    await page.goto(roleUrl(roleId, "users"));
    await expect(page.getByText("No users hold this role directly yet.", { exact: true })).toBeVisible();
    await page.getByRole("link", { name: "Add users", exact: true }).click();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles/${roleId}/users/add`);
    await page.waitForLoadState();
    await page.locator("#search").pressSequentially(directUser.email.split("@")[0]);
    const foundUser = rowWithCell(page, directUser.email);
    await foundUser.getByRole("button", { name: `Give role ${directUser.email}`, exact: true }).click();
    await expect(foundUser.getByText("Holds role", { exact: true })).toBeVisible();
    await expect(page.locator("#row-actions-status")).toHaveText("Role given.");
    await page.getByRole("link", { name: "Back to users", exact: true }).click();
    await expect(page).toHaveURL(roleUrl(roleId, "users"));
    await expect(rowWithCell(page, directUser.email)).toHaveCount(1);
    await page.goto(userUrl(directUser.id, "roles"));
    await expect(page.locator("#rolesTable")).toContainText(roleIdentifier);

    // Give the role to the group and check both sides.
    await page.goto(roleUrl(roleId, "groups"));
    await expect(page.getByText("No groups hold this role directly yet.", { exact: true })).toBeVisible();
    await page.getByRole("link", { name: "Add groups", exact: true }).click();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles/${roleId}/groups/add`);
    await page.waitForLoadState();
    await page.locator("#search").pressSequentially(group.identifier);
    const foundGroup = rowWithCell(page, group.identifier);
    await foundGroup.getByRole("button", { name: `Give role ${group.identifier}`, exact: true }).click();
    await expect(foundGroup.getByText("Holds role", { exact: true })).toBeVisible();
    await expect(page.locator("#row-actions-status")).toHaveText("Role given.");
    await page.getByRole("link", { name: "Back to groups", exact: true }).click();
    await expect(page).toHaveURL(roleUrl(roleId, "groups"));
    await expect(rowWithCell(page, group.identifier)).toHaveCount(1);
    await page.goto(groupUrl(group.id, "roles"));
    await expect(page.locator("#rolesTable")).toContainText(roleIdentifier);

    // The group member signs in and gets both scopes from the group's role.
    const tokens = await userTokens(request, client.identifier, secret, groupMember, scope);
    expect(String(tokens.access.scope).split(" ")).toEqual(expect.arrayContaining([readScope, writeScope]));
    expect(tokens.access.aud).toContain(resource.identifier);
    const accessToken = String(tokens.body.access_token);
    const beforeRemoval = await userinfo(request, accessToken);
    expect(beforeRemoval.status).toBe(200);
    expect(beforeRemoval.body.sub).toBe(tokens.access.sub);

    // Take the role away from the group: the member's held token is refused and a new sign-in loses the scope.
    await page.goto(roleUrl(roleId, "groups"));
    const groupRow = rowWithCell(page, group.identifier);
    await groupRow.getByRole("button", { name: `Remove ${group.identifier}`, exact: true }).click();
    await confirmDialog(page, `Remove this role from ${group.identifier}?`);
    await expect(groupRow.getByText("Removed", { exact: true })).toBeVisible();
    await expect(page.locator("#row-actions-status")).toHaveText("Group removed from this role.");
    await page.reload();
    await expect(page.getByText("No groups hold this role directly yet.", { exact: true })).toBeVisible();
    await page.goto(groupUrl(group.id, "roles"));
    await expect(page.getByText("No roles held yet.", { exact: true })).toBeVisible();

    const afterRemoval = await userinfo(request, accessToken);
    expect(afterRemoval.status).toBe(401);
    expect(afterRemoval.body.error).toBe("invalid_token");
    const answer = await passwordToken(request, client.identifier, secret, groupMember.email, groupMember.password, scope);
    expect(answer.body.error).toBe("invalid_scope");
  } finally {
    if (roleId !== undefined) await deleteRole(page, roleId);
  }
});

test("adding an administrative permission names the user who becomes an administrator", async ({
  page,
  roles,
  users,
}) => {
  const role = await roles.create();
  const user = await users.create();
  const alreadyAdmin = await users.create();
  await grantUserPermission(page, alreadyAdmin.id, "authserver", "manage");
  await giveRoleToUser(page, role.id, user.email);
  await giveRoleToUser(page, role.id, alreadyAdmin.email);

  await page.goto(roleUrl(role.id, "permissions"));
  await addPermissionRow(page, "authserver", "admin-read");
  await page.locator("#btnSave").click();
  await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${role.id}/permissions/confirm\\?draft=`));
  await expect(rowWithCell(page, user.email)).toHaveCount(1);
  await expect(page.locator("#newAdminsTable")).not.toContainText(alreadyAdmin.email);

  await page.locator("#btnConfirm").click();
  await expect(page).toHaveURL(roleUrl(role.id, "permissions"));
  await expect(page.getByText("Permissions saved.", { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.locator("#permissionsTable")).toContainText("authserver:admin-read");
});

test("a confirmation opened before a group gets the role is stopped with the new counts, then saves on confirm", async ({
  page,
  context,
  resources,
  roles,
  groups,
}) => {
  const resource = await resources.create({ permissions: ["read"] });
  const role = await roles.create();
  const group = await groups.create();
  const scope = `${resource.identifier}:read`;

  await page.goto(roleUrl(role.id, "permissions"));
  await addPermissionRow(page, resource.identifier, "read");
  await page.locator("#btnSave").click();
  await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${role.id}/permissions/confirm\\?draft=`));

  // Meanwhile, someone else gives the role to a group.
  const other = await context.newPage();
  await giveRoleToGroup(other, role.id, group.identifier);
  await other.close();

  await page.locator("#btnConfirm").click();
  await expect(page.locator("#confirm-error")).toHaveText(
    "This role changed while you were editing. It is now held by 0 users, 1 group and 0 clients. Check and save again.",
  );
  await expect(detail(page, "Direct groups")).toHaveText("1");

  // Confirming again sends the updated counts and saves.
  await page.locator("#btnConfirm").click();
  await expect(page).toHaveURL(roleUrl(role.id, "permissions"));
  await expect(page.getByText("Permissions saved.", { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.locator("#permissionsTable")).toContainText(scope);
});

test("a person given an Access manager role can grant an application permission and add a user to a group", async ({
  page,
  browser,
  resources,
  groups,
  users,
}) => {
  const resource = await resources.create({ permissions: ["read"] });
  const group = await groups.create({ description: "App access team" });
  const accessManager = await users.create();
  const targetUser = await users.create();

  const roleIdentifier = uniqueIdentifier("ro");
  const appScope = `${resource.identifier}:read`;
  let roleId: number | undefined;
  let managerSession: Awaited<ReturnType<typeof signInToConsole>> | undefined;

  try {
    // Create the Access manager role from Start from on New role, editing both suggested fields
    // and verifying a Roles link + Back round trip preserves selection, permissions and edits.
    await page.goto(`${env.adminUrl}/admin/roles/new`);
    const roleDescription = page.locator('textarea[name="description"]');
    await page.locator('input[name="preset"][value="access-manager"]').check();
    await expect(page.locator("#roleIdentifier")).toHaveValue("access-manager");
    await expect(roleDescription).not.toHaveValue("");
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:grant-permissions");
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:read-users");
    const customDescription = "App access managers\nEMEA team";
    await page.locator("#roleIdentifier").fill(roleIdentifier);
    await roleDescription.fill("App access managers");
    await roleDescription.click();
    await page.keyboard.press("End");
    await page.keyboard.press("Enter");
    await page.keyboard.type("EMEA team");
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles/new`);
    await expect(roleDescription).toHaveValue(customDescription);
    await page.locator(".page-eyebrow").getByRole("link", { name: "Roles", exact: true }).click();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles`);
    await page.goBack();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles/new`);
    await expect(page.locator('input[name="preset"][value="access-manager"]')).toBeChecked();
    await expect(page.locator("#roleIdentifier")).toHaveValue(roleIdentifier);
    await expect(roleDescription).toHaveValue(customDescription);
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:grant-permissions");
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:read-users");
    await page.locator("#btnCreate").click();
    await expect(page).toHaveURL(/\/admin\/roles\/\d+\/permissions$/);
    roleId = roleIdFrom(page.url());
    await expect(page.getByText("Role created.", { exact: true })).toBeVisible();
    await expect(page.locator("#permissionsTable")).toContainText("authserver:grant-permissions");
    await expect(page.locator("#permissionsTable")).toContainText("authserver:read-users");

    await giveRoleToUser(page, roleId, accessManager.email);

    managerSession = await signInToConsole(browser, accessManager, "/admin");
    const managerPage = managerSession.page;

    // Grant the application permission to an ordinary user and verify it persists.
    await managerPage.goto(userUrl(targetUser.id, "permissions"));
    await addPermissionRow(managerPage, resource.identifier, "read");
    await managerPage.locator("#btnSave").click();
    await expect(managerPage.getByText("Permissions saved.", { exact: true })).toBeVisible();
    await managerPage.reload();
    await expect(managerPage.locator("#permissionsTable")).toContainText(appScope);

    // Add the ordinary user to a group and verify the saved membership.
    await addGroupMember(managerPage, group.id, targetUser.email);
    await managerPage.goto(groupUrl(group.id, "members"));
    await expect(rowWithCell(managerPage, targetUser.email)).toHaveCount(1);
  } finally {
    await managerSession?.context.close();
    if (roleId !== undefined) await deleteRole(page, roleId);
  }
});

test("renaming a role on Details asks to confirm, keeps drafts on cancel and retries after refusal, while ordinary edits save directly", async ({
  page,
  context,
  roles,
  clients,
}) => {
  const role = await roles.create({ description: "Initial role description" });
  const payroll = await clients.create();
  const blog = await clients.create();
  const renamed = uniqueIdentifier("ro");
  const renameWarning =
    "You're changing the role identifier. Clients that rely on the old name in the roles claim may not recognize the new one in new tokens or UserInfo responses. Tokens already issued may still contain the old name.";

  await page.goto(roleUrl(role.id, "details"));
  await expect(page.locator("#roleIdentifier")).toHaveValue(role.identifier);
  await expect(page.locator('textarea[name="description"]')).toHaveValue("Initial role description");
  await expect(page.locator("#includeInAccessToken")).toBeChecked();
  await expect(page.locator("#includeInIdToken")).toBeChecked();
  await expect(page.locator("#visibilityAllClients")).toBeChecked();
  await expect(page.locator("#visibleClientsSection")).toBeHidden();

  // Combine a rename with a changed description, both switches off and selected clients, then cancel.
  await page.locator("#roleIdentifier").fill(renamed);
  await page.locator("#description").fill("Updated role description");
  await page.locator("#includeInAccessToken").uncheck();
  await page.locator("#includeInIdToken").uncheck();
  await page.locator("#visibilitySelectedClients").check();
  await expect(page.locator("#visibleClientsSection")).toBeVisible();
  await page.locator(`#visible-client-${payroll.id}`).check();
  await expect(page.locator(`#visible-client-${blog.id}`)).not.toBeChecked();
  await page.locator("#btnSave").click();
  await cancelDialog(page, renameWarning);

  // Cancel keeps the live draft in place without saving.
  await expect(page.locator("#roleIdentifier")).toHaveValue(renamed);
  await expect(page.locator("#description")).toHaveValue("Updated role description");
  await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
  await expect(page.locator("#includeInIdToken")).not.toBeChecked();
  await expect(page.locator("#visibilitySelectedClients")).toBeChecked();
  await expect(page.locator("#visibleClientsSection")).toBeVisible();
  await expect(page.locator(`#visible-client-${payroll.id}`)).toBeChecked();
  await expect(page.locator(`#visible-client-${blog.id}`)).not.toBeChecked();

  // Open a second tab before the rename confirms to verify the live draft wasn't saved yet,
  // and leave it open across the confirmed rename to exercise stale-tab recovery.
  const staleTab = await context.newPage();
  try {
    await staleTab.goto(roleUrl(role.id, "details"));
    await expect(staleTab.getByRole("heading", { level: 1, name: role.identifier, exact: true })).toBeVisible();
    await expect(staleTab.locator("#roleIdentifier")).toHaveValue(role.identifier);
    await expect(staleTab.locator("#description")).toHaveValue("Initial role description");
    await expect(staleTab.locator("#includeInAccessToken")).toBeChecked();
    await expect(staleTab.locator("#includeInIdToken")).toBeChecked();
    await expect(staleTab.locator("#visibilityAllClients")).toBeChecked();

    // Trigger a refused save with an invalid description; confirming submits and the refusal keeps the draft.
    await page.locator("#description").fill("Invalid <description>");
    await page.locator("#btnSave").click();
    await confirmDialog(page, renameWarning);
    await expectFieldRefusal(page, "description", "The description cannot contain the characters < or >.");
    await page.waitForLoadState();
    await expect(page.getByRole("heading", { level: 1, name: role.identifier, exact: true })).toBeVisible();
    await expect(page.locator("#roleIdentifier")).toHaveValue(renamed);
    await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
    await expect(page.locator("#includeInIdToken")).not.toBeChecked();
    await expect(page.locator("#visibilitySelectedClients")).toBeChecked();
    await expect(page.locator(`#visible-client-${payroll.id}`)).toBeChecked();

    // Correct only the description and retry: the same rename asks again, then saves everything together.
    await page.locator("#description").fill("Updated role description");
    await page.locator("#btnSave").click();
    await confirmDialog(page, renameWarning);

    await expect(page).toHaveURL(roleUrl(role.id, "details"));
    await expect(page.locator('.notice-positive[role="status"]')).toBeVisible();

    // Reopen Details and verify the combined saved values.
    await page.goto(roleUrl(role.id, "details"));
    await expect(page.getByRole("heading", { level: 1, name: renamed, exact: true })).toBeVisible();
    await expect(page.locator("#roleIdentifier")).toHaveValue(renamed);
    await expect(page.locator("#description")).toHaveValue("Updated role description");
    await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
    await expect(page.locator("#includeInIdToken")).not.toBeChecked();
    await expect(page.locator("#visibilitySelectedClients")).toBeChecked();
    await expect(page.locator("#visibleClientsSection")).toBeVisible();
    await expect(page.locator(`#visible-client-${payroll.id}`)).toBeChecked();
    await expect(page.locator(`#visible-client-${blog.id}`)).not.toBeChecked();

    // From the second tab left open before the rename, edit only the description and save:
    // the stale tab refuses without reverting the name, shows the alert and current Details,
    // and reapplying the description saves directly with no rename dialog.
    await staleTab.locator("#description").fill("Second tab description");
    await staleTab.locator("#btnSave").click();
    await expect(staleTab.locator("dialog[open]")).toHaveCount(0);
    await expect(staleTab.locator('#role-error[role="alert"]')).toHaveText(
      "This role's identifier changed after this page loaded. Nothing was saved: review the current details and reapply your changes.",
    );
    await expect(staleTab.getByRole("heading", { level: 1, name: renamed, exact: true })).toBeVisible();
    await expect(staleTab.locator("#roleIdentifier")).toHaveValue(renamed);
    await expect(staleTab.locator("#description")).toHaveValue("Updated role description");
    await expect(staleTab.locator("#includeInAccessToken")).not.toBeChecked();
    await expect(staleTab.locator("#includeInIdToken")).not.toBeChecked();
    await expect(staleTab.locator("#visibilitySelectedClients")).toBeChecked();
    await expect(staleTab.locator(`#visible-client-${payroll.id}`)).toBeChecked();
    await expect(staleTab.locator(`#visible-client-${blog.id}`)).not.toBeChecked();

    await staleTab.locator("#description").fill("Second tab description");
    await staleTab.locator("#btnSave").click();
    await expect(staleTab).toHaveURL(roleUrl(role.id, "details"));
    await expect(staleTab.locator("dialog[open]")).toHaveCount(0);
    await expect(staleTab.locator('.notice-positive[role="status"]')).toBeVisible();

    await staleTab.goto(roleUrl(role.id, "details"));
    await expect(staleTab.getByRole("heading", { level: 1, name: renamed, exact: true })).toBeVisible();
    await expect(staleTab.locator("#roleIdentifier")).toHaveValue(renamed);
    await expect(staleTab.locator("#description")).toHaveValue("Second tab description");
    await expect(staleTab.locator("#includeInAccessToken")).not.toBeChecked();
    await expect(staleTab.locator("#includeInIdToken")).not.toBeChecked();
    await expect(staleTab.locator("#visibilitySelectedClients")).toBeChecked();
    await expect(staleTab.locator(`#visible-client-${payroll.id}`)).toBeChecked();
    await expect(staleTab.locator(`#visible-client-${blog.id}`)).not.toBeChecked();
  } finally {
    await staleTab.close();
  }

  // Return to all clients and turn the ID token switch back on with the saved identifier: saves directly.
  await page.goto(roleUrl(role.id, "details"));
  await page.locator("#visibilityAllClients").check();
  await expect(page.locator("#visibleClientsSection")).toBeHidden();
  await page.locator("#includeInIdToken").check();
  await page.locator("#btnSave").click();

  await expect(page).toHaveURL(roleUrl(role.id, "details"));
  await expect(page.locator("dialog[open]")).toHaveCount(0);
  await expect(page.locator('.notice-positive[role="status"]')).toBeVisible();

  await page.goto(roleUrl(role.id, "details"));
  await expect(page.locator("#roleIdentifier")).toHaveValue(renamed);
  await expect(page.locator("#description")).toHaveValue("Second tab description");
  await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
  await expect(page.locator("#includeInIdToken")).toBeChecked();
  await expect(page.locator("#visibilityAllClients")).toBeChecked();
  await expect(page.locator("#visibleClientsSection")).toBeHidden();
});

test("effective permissions and Everyone with permission trace every route for a user, group, and client", async ({
  page,
  resources,
  roles,
  groups,
  users,
  clients,
}) => {
  const ordersApi = await resources.create({ permissions: ["read", "write", "refund"] });
  const stockApi = await resources.create({ permissions: ["read"] });
  const blogApi = await resources.create({ permissions: ["write"] });
  const orderManager = await roles.create({ description: "Order manager" });
  const blogEditor = await roles.create({ description: "Blog editor" });
  const fulfilment = await groups.create({ description: "Fulfilment team" });
  const ana = await users.create();
  const bo = await users.create();
  const warehouseSync = await clients.create();

  // Give order-manager orders-api read, write, and refund; give blog-editor blog-api write.
  await page.goto(roleUrl(orderManager.id, "permissions"));
  await addPermissionRow(page, ordersApi.identifier, "read");
  await addPermissionRow(page, ordersApi.identifier, "write");
  await addPermissionRow(page, ordersApi.identifier, "refund");
  await page.locator("#btnSave").click();
  await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${orderManager.id}/permissions/confirm\\?draft=`));
  await page.locator("#btnConfirm").click();
  await expect(page).toHaveURL(roleUrl(orderManager.id, "permissions"));
  await expect(page.getByText("Permissions saved.", { exact: true })).toBeVisible();

  await page.goto(roleUrl(blogEditor.id, "permissions"));
  await addPermissionRow(page, blogApi.identifier, "write");
  await page.locator("#btnSave").click();
  await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${blogEditor.id}/permissions/confirm\\?draft=`));
  await page.locator("#btnConfirm").click();
  await expect(page).toHaveURL(roleUrl(blogEditor.id, "permissions"));
  await expect(page.getByText("Permissions saved.", { exact: true })).toBeVisible();

  // Give fulfilment the order-manager role and stock-api:read directly; add Ana, Bo and warehouse-sync.
  await giveRoleToGroup(page, orderManager.id, fulfilment.identifier);
  await grantGroupPermission(page, fulfilment.id, stockApi.identifier, "read");
  await addGroupMember(page, fulfilment.id, ana.email);
  await addGroupMember(page, fulfilment.id, bo.email);
  await addGroupClientMember(page, fulfilment.id, warehouseSync.identifier);

  // Give Ana blog-editor directly and orders-api:refund directly as well.
  await giveRoleToUser(page, blogEditor.id, ana.email);
  await grantUserPermission(page, ana.id, ordersApi.identifier, "refund");

  // Read Ana's Permissions tab: refund appears once with both direct and group-role routes,
  // while the separate direct-grants table lists only direct grants.
  await page.goto(userUrl(ana.id, "permissions"));
  const effectiveTable = page.locator("#effectivePermissionsTable");
  const anaRefundRow = effectiveTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(`${ordersApi.identifier}:refund`, { exact: true }),
  });
  await expect(anaRefundRow).toHaveCount(1);
  await expect(anaRefundRow).toContainText("Direct");
  await expect(anaRefundRow).toContainText(orderManager.identifier);
  await expect(anaRefundRow).toContainText(fulfilment.identifier);

  const anaBlogRow = effectiveTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(`${blogApi.identifier}:write`, { exact: true }),
  });
  await expect(anaBlogRow).toHaveCount(1);
  await expect(anaBlogRow).toContainText(blogEditor.identifier);

  const anaStockRow = effectiveTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(`${stockApi.identifier}:read`, { exact: true }),
  });
  await expect(anaStockRow).toHaveCount(1);
  await expect(anaStockRow).toContainText(fulfilment.identifier);

  await expect(page.locator("#permissionsTable")).toContainText(`${ordersApi.identifier}:refund`);
  await expect(page.locator("#permissionsTable")).not.toContainText(`${stockApi.identifier}:read`);
  await expect(page.locator("#permissionsTable")).not.toContainText(`${blogApi.identifier}:write`);

  // Trace the opposite direction on orders-api's Everyone with permission tab: select refund.
  await page.goto(resourceUrl(ordersApi.id, "everyone-with-permission"));
  await page.locator("#permissionSelect").selectOption({ label: "refund" });
  await page.getByRole("button", { name: "Show", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/admin/resources/${ordersApi.id}/everyone-with-permission\\?permission=\\d+`));

  const usersAndGroupsTable = page.locator("#usersAndGroupsTable");
  const anaHolderRow = usersAndGroupsTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(ana.email, { exact: true }),
  });
  await expect(anaHolderRow).toHaveCount(1);
  await expect(anaHolderRow).toContainText("Direct");
  await expect(anaHolderRow).toContainText(orderManager.identifier);
  await expect(anaHolderRow).toContainText(fulfilment.identifier);

  const boHolderRow = usersAndGroupsTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(bo.email, { exact: true }),
  });
  await expect(boHolderRow).toHaveCount(1);
  await expect(boHolderRow).not.toContainText("Direct");
  await expect(boHolderRow).toContainText(orderManager.identifier);
  await expect(boHolderRow).toContainText(fulfilment.identifier);

  const fulfilmentHolderRow = usersAndGroupsTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(fulfilment.identifier, { exact: true }),
  });
  await expect(fulfilmentHolderRow).toHaveCount(1);
  await expect(fulfilmentHolderRow).not.toContainText("Direct");
  await expect(fulfilmentHolderRow).toContainText(orderManager.identifier);

  const clientsTable = page.locator("#clientsTable");
  const syncHolderRow = clientsTable.locator("tbody tr").filter({
    has: page.locator("td:first-child").getByText(warehouseSync.identifier, { exact: true }),
  });
  await expect(syncHolderRow).toHaveCount(1);
  await expect(syncHolderRow).toContainText(orderManager.identifier);
  await expect(syncHolderRow).toContainText(fulfilment.identifier);
});

const roleDetailsSaved = "Details saved.";
const roleTokenSettingsChanged =
  "This role's token settings changed after they were loaded. Nothing was saved: read the role again, review it and try again.";
const staleRoleForm =
  "This page is out of date or incomplete. Nothing was saved: review the current details and reapply your changes.";

test("Role Details preserves exact line endings, rejects stale token switch saves and tampered baselines, and reloads fresh values", async ({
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

  const createdIds: number[] = [];
  const createRoleViaAPI = async (payload: {
    roleIdentifier: string;
    description: string;
    includeInIdToken: boolean;
    includeInAccessToken: boolean;
  }): Promise<number> => {
    const resp = await request.post(`${env.authUrl}/api/v1/admin/roles`, {
      headers: authHeaders,
      data: payload,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(201);
    const body = await resp.json();
    createdIds.push(body.role.id);
    return body.role.id as number;
  };
  const readRoleViaAPI = async (id: number) => {
    const resp = await request.get(`${env.authUrl}/api/v1/admin/roles/${id}`, {
      headers: authHeaders,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(200);
    return (await resp.json()).role as {
      id: number;
      roleIdentifier: string;
      description: string;
      includeInIdToken: boolean;
      includeInAccessToken: boolean;
    };
  };

  try {
    // Empty description and false token switches round-trip through Role Details and API.
    const emptyId = await createRoleViaAPI({
      roleIdentifier: uniqueIdentifier("re"),
      description: "",
      includeInIdToken: false,
      includeInAccessToken: false,
    });
    await page.goto(roleUrl(emptyId, "details"));
    await expect(page.locator('textarea[name="description"]')).toHaveValue("");
    await expect(page.locator("#includeInIdToken")).not.toBeChecked();
    await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
    await page.locator("#includeInAccessToken").check();
    await saveAndExpectSaved(page, roleDetailsSaved);
    const emptyAfter = await readRoleViaAPI(emptyId);
    expect(emptyAfter.description).toBe("");
    expect(emptyAfter.includeInIdToken).toBe(false);
    expect(emptyAfter.includeInAccessToken).toBe(true);

    // Mixed CRLF and lone CR endings created via the API survive an unrelated switch save.
    const mixedDesc = "Sales\r\nSupport\rOps";
    const mixedId = await createRoleViaAPI({
      roleIdentifier: uniqueIdentifier("rm"),
      description: mixedDesc,
      includeInIdToken: true,
      includeInAccessToken: false,
    });

    await page.goto(roleUrl(mixedId, "details"));
    const staleTab = await context.newPage();
    try {
      await staleTab.goto(roleUrl(mixedId, "details"));
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport\nOps");

      // Tab 1 turns includeInAccessToken on without touching description.
      await page.locator("#includeInAccessToken").check();
      await saveAndExpectSaved(page, roleDetailsSaved);
      const afterTab1 = await readRoleViaAPI(mixedId);
      expect(afterTab1.description).toBe(mixedDesc);
      expect(afterTab1.includeInIdToken).toBe(true);
      expect(afterTab1.includeInAccessToken).toBe(true);

      // Tab 2 submits a stale switch change (even to the same value) plus a description draft:
      // refused with 409 CONCURRENT_UPDATE, draft discarded, current values and fresh baselines shown.
      await staleTab.locator('textarea[name="description"]').fill("Stale draft");
      await staleTab.locator("#includeInAccessToken").check();
      await staleTab.locator("#btnSave").click();
      await expect(staleTab.locator('#role-error[role="alert"]')).toHaveText(roleTokenSettingsChanged);
      await expect(staleTab.locator('.notice-positive[role="status"]')).toHaveCount(0);
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport\nOps");
      await expect(staleTab.locator("#includeInIdToken")).toBeChecked();
      await expect(staleTab.locator("#includeInAccessToken")).toBeChecked();

      // Clicking Save again without editing uses the fresh baseline and does not reapply discarded changes.
      await saveAndExpectSaved(staleTab, roleDetailsSaved);
      const afterSecondSave = await readRoleViaAPI(mixedId);
      expect(afterSecondSave.description).toBe(mixedDesc);
      expect(afterSecondSave.includeInIdToken).toBe(true);
      expect(afterSecondSave.includeInAccessToken).toBe(true);

      // Tampered or incomplete baseline fields refuse locally without writing.
      const tamperCases: Array<{ name: string; mutate: () => void }> = [
        {
          name: "missing expectedRoleIdentifier",
          mutate: () => {
            document.querySelector('input[name="expectedRoleIdentifier"]')?.remove();
          },
        },
        {
          name: "malformed expectedRoleIdentifier",
          mutate: () => {
            const el = document.querySelector<HTMLInputElement>('input[name="expectedRoleIdentifier"]');
            if (el) el.value = "1invalid";
          },
        },
        {
          name: "repeated expectedRoleIdentifier",
          mutate: () => {
            const form = document.querySelector("form.panel");
            const existing = document.querySelector<HTMLInputElement>('input[name="expectedRoleIdentifier"]');
            if (form && existing) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "expectedRoleIdentifier";
              dup.value = existing.value;
              form.appendChild(dup);
            }
          },
        },
        {
          name: "missing expectedDescription",
          mutate: () => {
            document.querySelector('input[name="expectedDescription"]')?.remove();
          },
        },
        {
          name: "malformed expectedDescription",
          mutate: () => {
            const el = document.querySelector<HTMLInputElement>('input[name="expectedDescription"]');
            if (el) el.value = "not!valid=base64";
          },
        },
        {
          name: "repeated expectedDescription",
          mutate: () => {
            const form = document.querySelector("form.panel");
            const existing = document.querySelector<HTMLInputElement>('input[name="expectedDescription"]');
            if (form && existing) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "expectedDescription";
              dup.value = existing.value;
              form.appendChild(dup);
            }
          },
        },
        {
          name: "missing expectedIncludeInAccessToken",
          mutate: () => {
            document.querySelector('input[name="expectedIncludeInAccessToken"]')?.remove();
          },
        },
        {
          name: "malformed expectedIncludeInAccessToken",
          mutate: () => {
            const el = document.querySelector<HTMLInputElement>('input[name="expectedIncludeInAccessToken"]');
            if (el) el.value = "maybe";
          },
        },
        {
          name: "repeated expectedIncludeInAccessToken",
          mutate: () => {
            const form = document.querySelector("form.panel");
            if (form) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "expectedIncludeInAccessToken";
              dup.value = "false";
              form.appendChild(dup);
            }
          },
        },
        {
          name: "missing expectedIncludeInIdToken",
          mutate: () => {
            document.querySelector('input[name="expectedIncludeInIdToken"]')?.remove();
          },
        },
        {
          name: "malformed expectedIncludeInIdToken",
          mutate: () => {
            const el = document.querySelector<HTMLInputElement>('input[name="expectedIncludeInIdToken"]');
            if (el) el.value = "1";
          },
        },
        {
          name: "repeated expectedIncludeInIdToken",
          mutate: () => {
            const form = document.querySelector("form.panel");
            if (form) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "expectedIncludeInIdToken";
              dup.value = "true";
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
            const form = document.querySelector("form.panel");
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
        await staleTab.goto(roleUrl(mixedId, "details"));
        await staleTab.locator('textarea[name="description"]').fill(`Tampered ${tc.name}`);
        await staleTab.evaluate(tc.mutate);
        await staleTab.locator("#btnSave").click();
        await expect(staleTab.locator('#role-error[role="alert"]'), tc.name).toHaveText(staleRoleForm);
        await expect(staleTab.locator('.notice-positive[role="status"]'), tc.name).toHaveCount(0);
        await expect(staleTab.locator('textarea[name="description"]'), tc.name).toHaveValue("Sales\nSupport\nOps");
        const untouched = await readRoleViaAPI(mixedId);
        expect(untouched.description, tc.name).toBe(mixedDesc);
      }

      // After recovering from the last refusal, reapplying an edit with the fresh baseline succeeds.
      await staleTab.locator('textarea[name="description"]').fill("Reviewed\nUpdate");
      await saveAndExpectSaved(staleTab, roleDetailsSaved);
      const finalRole = await readRoleViaAPI(mixedId);
      expect(finalRole.description).toBe("Reviewed\nUpdate");
    } finally {
      await staleTab.close();
    }
  } finally {
    for (const id of createdIds) {
      await request.delete(
        `${env.authUrl}/api/v1/admin/roles/${id}?expectedUserCount=0&expectedGroupCount=0&expectedClientCount=0`,
        {
          headers: authHeaders,
          failOnStatusCode: false,
        },
      );
    }
  }
});

test("loss of edit permission while Role Details is open refuses save and shows read-only current values", async ({
  page,
  browser,
  roles,
  users,
}) => {
  const user = await users.create();
  await grantUserPermission(page, user.id, "authserver", "manage-roles");
  const role = await roles.create({ description: "Before promotion" });

  const editor = await signInToConsole(browser, user, `/admin/roles/${role.id}/details`);
  try {
    await expect(editor.page.locator("#btnSave")).toBeVisible();
    await expect(editor.page.locator('textarea[name="description"]')).toHaveValue("Before promotion");

    // Full administrator adds authserver:admin-read to the role, removing manage-roles' edit rights.
    await page.goto(roleUrl(role.id, "permissions"));
    await addPermissionRow(page, "authserver", "admin-read");
    await page.locator("#btnSave").click();
    await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${role.id}/permissions/confirm\\?draft=`));
    await page.locator("#btnConfirm").click();
    await expect(page).toHaveURL(roleUrl(role.id, "permissions"));

    await editor.page.locator('textarea[name="description"]').fill("Unauthorized edit");
    await editor.page.locator("#includeInIdToken").uncheck();
    await editor.page.locator("#btnSave").click();

    await expect(editor.page.locator('#role-error[role="alert"]')).toContainText("authserver:manage");
    await expect(editor.page.locator("#btnSave")).toHaveCount(0);
    await expect(editor.page.locator('input[name="expectedIncludeInIdToken"]')).toHaveCount(0);
    await expect(editor.page.locator('input[name="expectedIncludeInAccessToken"]')).toHaveCount(0);
    await expect(editor.page.getByText("Before promotion", { exact: true })).toBeVisible();
    await expect(editor.page.getByText("Unauthorized edit")).toHaveCount(0);
  } finally {
    await editor.context.close();
  }
});

test("holder search results and holder tabs bound descriptions to three lines with expandable disclosure", async ({
  page,
  roles,
  groups,
  clients,
}) => {
  const role = await roles.create({ description: "Holder disclosure role" });
  const shortGroup = await groups.create({ description: "One\nTwo\nThree" });
  const longGroup = await groups.create({ description: "North\nSouth\nEast\nWest detail" });
  const rtlClient = await clients.create({ authorizationCode: false, clientCredentials: true });

  // Give rtlClient a 4-line description whose first strong character is RTL after the split.
  await page.goto(clientUrl(rtlClient.id, "settings"));
  await page.locator('textarea[name="description"]').fill("123!\n456!\n789!\nمرحبا بالعالم");
  await saveAndExpectSaved(page, "Settings saved.");

  // Group holder search: 4-line result expands via keyboard; 3-line result renders without disclosure.
  await page.goto(`${env.adminUrl}/admin/roles/${role.id}/groups/add`);
  await page.waitForLoadState();
  await page.locator("#search").fill(longGroup.identifier);
  await page.locator("#search").press("Enter");
  const longGroupSearchRow = rowWithCell(page, longGroup.identifier);
  await expect(longGroupSearchRow).toHaveCount(1);
  await expect(longGroupSearchRow.locator(".cell-secondary")).toHaveCount(0);
  const longSearchDetails = longGroupSearchRow.locator("details.row-description-details");
  const longSearchSummary = longSearchDetails.locator("summary.row-description-summary");
  const longSearchRest = longSearchDetails.locator(".row-description-rest bdi");
  await expect(longSearchDetails).not.toHaveAttribute("open", "");
  await expect(longSearchRest).toBeHidden();
  await expect(longSearchSummary).toHaveAccessibleName(`Show more ${longGroup.identifier}`);
  expect(
    await longGroupSearchRow.locator(".row-description-preview bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("North\nSouth\nEast");
  await longSearchSummary.focus();
  await longSearchSummary.press("Enter");
  await expect(longSearchDetails).toHaveAttribute("open", "");
  await expect(longSearchSummary).toHaveAccessibleName(`Show less ${longGroup.identifier}`);
  await expect(longSearchRest).toBeVisible();
  expect(await longSearchRest.evaluate((el) => (el as HTMLElement).innerText)).toBe("West detail");
  await longSearchSummary.press(" ");
  await expect(longSearchDetails).not.toHaveAttribute("open", "");

  await longGroupSearchRow.getByRole("button", { name: `Give role ${longGroup.identifier}`, exact: true }).click();
  await expect(longGroupSearchRow.getByText("Holds role", { exact: true })).toBeVisible();

  await page.locator("#search").fill(shortGroup.identifier);
  await page.locator("#search").press("Enter");
  const shortGroupSearchRow = rowWithCell(page, shortGroup.identifier);
  await expect(shortGroupSearchRow).toHaveCount(1);
  await expect(shortGroupSearchRow.locator("details")).toHaveCount(0);
  expect(
    await shortGroupSearchRow.locator(".row-description bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("One\nTwo\nThree");
  await shortGroupSearchRow.getByRole("button", { name: `Give role ${shortGroup.identifier}`, exact: true }).click();
  await expect(shortGroupSearchRow.getByText("Holds role", { exact: true })).toBeVisible();

  // Client holder search: 4-line RTL-after-split result shares dir="rtl" across preview and rest.
  await page.goto(`${env.adminUrl}/admin/roles/${role.id}/clients/add`);
  await page.waitForLoadState();
  await page.locator("#search").fill(rtlClient.identifier);
  await page.locator("#search").press("Enter");
  const rtlClientSearchRow = rowWithCell(page, rtlClient.identifier);
  await expect(rtlClientSearchRow).toHaveCount(1);
  const rtlSearchPreview = rtlClientSearchRow.locator(".row-description-preview bdi");
  const rtlSearchDetails = rtlClientSearchRow.locator("details.row-description-details");
  const rtlSearchSummary = rtlSearchDetails.locator("summary.row-description-summary");
  const rtlSearchRest = rtlSearchDetails.locator(".row-description-rest bdi");
  expect(await rtlSearchPreview.getAttribute("dir")).toBe("rtl");
  await expect(rtlSearchSummary).toHaveAccessibleName(`Show more ${rtlClient.identifier}`);
  await rtlSearchSummary.click();
  await expect(rtlSearchRest).toBeVisible();
  expect(await rtlSearchRest.getAttribute("dir")).toBe("rtl");
  expect(await rtlSearchRest.evaluate((el) => (el as HTMLElement).innerText)).toBe("مرحبا بالعالم");

  await rtlClientSearchRow.getByRole("button", { name: `Give role ${rtlClient.identifier}`, exact: true }).click();
  await expect(rtlClientSearchRow.getByText("Holds role", { exact: true })).toBeVisible();

  // Verify saved server-rendered rows on Groups, Clients and Everyone with this role tabs match.
  await page.goto(roleUrl(role.id, "groups"));
  const savedShortGroupRow = rowWithCell(page, shortGroup.identifier);
  await expect(savedShortGroupRow.locator("details")).toHaveCount(0);
  expect(
    await savedShortGroupRow.locator(".row-description bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("One\nTwo\nThree");
  const savedLongGroupRow = rowWithCell(page, longGroup.identifier);
  await expect(savedLongGroupRow.locator("details.row-description-details")).not.toHaveAttribute("open", "");
  await savedLongGroupRow.locator("summary.row-description-summary").click();
  expect(
    await savedLongGroupRow.locator(".row-description-rest bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("West detail");

  await page.goto(roleUrl(role.id, "clients"));
  const savedRtlClientRow = rowWithCell(page, rtlClient.identifier);
  expect(await savedRtlClientRow.locator(".row-description-preview bdi").getAttribute("dir")).toBe("rtl");
  await savedRtlClientRow.locator("summary.row-description-summary").click();
  expect(
    await savedRtlClientRow.locator(".row-description-rest bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("مرحبا بالعالم");

  await page.goto(`${env.adminUrl}/admin/roles/${role.id}/holders`);
  const holderGroupRow = page.locator("#usersAndGroupsTable tbody tr", { hasText: longGroup.identifier });
  await expect(holderGroupRow).toHaveCount(1);
  await holderGroupRow.locator("summary.row-description-summary").click();
  expect(
    await holderGroupRow.locator(".row-description-rest bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("West detail");

  const holderClientRow = page.locator("#clientsTable tbody tr", { hasText: rtlClient.identifier });
  await expect(holderClientRow).toHaveCount(1);
  expect(await holderClientRow.locator(".row-description-preview bdi").getAttribute("dir")).toBe("rtl");
  await holderClientRow.locator("summary.row-description-summary").click();
  expect(
    await holderClientRow.locator(".row-description-rest bdi").evaluate((el) => (el as HTMLElement).innerText),
  ).toBe("مرحبا بالعالم");
});

test("role pickers, visibility hints, Delete facts and permission confirmations preserve full multiline descriptions", async ({
  page,
  roles,
  groups,
  clients,
}) => {
  const roleDesc = "Editorial team\nDraft review\nPublish schedule\nArchive approvals";
  const clientDesc = "Storefront app\nCheckout service\nReceipt worker\nSupport portal";
  const role = await roles.create({ description: roleDesc });
  const group = await groups.create({ description: "Content team" });
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });

  await page.goto(clientUrl(client.id, "settings"));
  await page.locator('textarea[name="description"]').fill(clientDesc);
  await saveAndExpectSaved(page, "Settings saved.");

  const measureMultiline = (selector: string) =>
    page.locator(selector).evaluate((el) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      const tops = Array.from(range.getClientRects())
        .filter((r) => r.width > 0 && r.height > 0)
        .map((r) => Math.round(r.top));
      return {
        innerText: (el as HTMLElement).innerText,
        whiteSpace: getComputedStyle(el).whiteSpace,
        parentWhiteSpace: getComputedStyle(el.parentElement!).whiteSpace,
        distinctLines: new Set(tops).size,
      };
    });

  // Group Roles tab: compact single-line role option label and full multiline hint under #rolesSelect.
  await page.goto(groupUrl(group.id, "roles"));
  const rolesSelect = page.locator("#rolesSelect");
  const roleOptionLabel = await rolesSelect
    .locator(`option[value="${role.id}"]`)
    .evaluate((el) => (el as HTMLOptionElement).label);
  expect(roleOptionLabel).toMatch(
    new RegExp(`^${role.identifier} – Editorial team Draft review Publish schedule .*…$`),
  );
  expect(roleOptionLabel).not.toMatch(/[\r\n]/);

  await rolesSelect.selectOption(String(role.id));
  const roleHint = await measureMultiline("#rolesSelect-description bdi");
  expect(roleHint.innerText).toBe(roleDesc);
  expect(roleHint.whiteSpace).toBe("pre-line");
  expect(roleHint.parentWhiteSpace).not.toBe("pre-line");
  expect(roleHint.distinctLines).toBe(4);
  await expect(page.locator("#rolesSelect-description details")).toHaveCount(0);

  await rolesSelect.selectOption("");
  await expect(page.locator("#rolesSelect-description")).toHaveText("");

  // Role Details visibility checkbox hint shows client's full multiline description without disclosure.
  await page.goto(roleUrl(role.id, "details"));
  await page.locator("#visibilitySelectedClients").check();
  await expect(page.locator("#visibleClientsSection")).toBeVisible();
  const visibilityHint = await measureMultiline(`#visible-client-${client.id}-hint bdi`);
  expect(visibilityHint.innerText).toBe(clientDesc);
  expect(visibilityHint.whiteSpace).toBe("pre-line");
  expect(visibilityHint.parentWhiteSpace).not.toBe("pre-line");
  expect(visibilityHint.distinctLines).toBe(4);
  await expect(page.locator(`#visible-client-${client.id}-hint details`)).toHaveCount(0);

  // Role Delete facts show role's full multiline description.
  await page.goto(roleUrl(role.id, "delete"));
  const deleteFact = await measureMultiline("dl.detail-list dd bdi.whitespace-pre-line");
  expect(deleteFact.innerText).toBe(roleDesc);
  expect(deleteFact.whiteSpace).toBe("pre-line");
  expect(deleteFact.parentWhiteSpace).not.toBe("pre-line");
  expect(deleteFact.distinctLines).toBe(4);

  // Role Permissions confirmation shows new-admin client's full multiline description without disclosure.
  await page.goto(`${env.adminUrl}/admin/roles/${role.id}/clients/add`);
  await page.waitForLoadState();
  await page.locator("#search").fill(client.identifier);
  await page.locator("#search").press("Enter");
  await rowWithCell(page, client.identifier)
    .getByRole("button", { name: `Give role ${client.identifier}`, exact: true })
    .click();
  await expect(rowWithCell(page, client.identifier).getByText("Holds role", { exact: true })).toBeVisible();

  await page.goto(roleUrl(role.id, "permissions"));
  await addPermissionRow(page, "authserver", "admin-read");
  await page.locator("#btnSave").click();
  await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${role.id}/permissions/confirm\\?draft=`));
  const confirmRow = rowWithCell(page, client.identifier);
  await expect(confirmRow.locator("details")).toHaveCount(0);
  const confirmDesc = await confirmRow.locator(".cell-secondary bdi").evaluate((el) => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const tops = Array.from(range.getClientRects())
      .filter((r) => r.width > 0 && r.height > 0)
      .map((r) => Math.round(r.top));
    return {
      innerText: (el as HTMLElement).innerText,
      whiteSpace: getComputedStyle(el).whiteSpace,
      parentWhiteSpace: getComputedStyle(el.parentElement!).whiteSpace,
      distinctLines: new Set(tops).size,
    };
  });
  expect(confirmDesc.innerText).toBe(clientDesc);
  expect(confirmDesc.whiteSpace).toBe("pre-line");
  expect(confirmDesc.parentWhiteSpace).not.toBe("pre-line");
  expect(confirmDesc.distinctLines).toBe(4);
});
