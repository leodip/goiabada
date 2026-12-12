import {
  addGroupMember,
  addPermissionRow,
  confirmDialog,
  deleteRole,
  detail,
  giveRoleToGroup,
  giveRoleToUser,
  grantUserPermission,
  groupUrl,
  roleIdFrom,
  roleUrl,
  rowWithCell,
  userUrl,
} from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { passwordToken, userinfo, userTokens } from "../../../lib/oauth";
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
    await page.locator('input[name="preset"][value="access-manager"]').check();
    await expect(page.locator("#roleIdentifier")).toHaveValue("access-manager");
    await expect(page.locator("#description")).not.toHaveValue("");
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:grant-permissions");
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:read-users");
    const customDescription = "App access managers";
    await page.locator("#roleIdentifier").fill(roleIdentifier);
    await page.locator("#description").fill(customDescription);
    await page.locator(".page-eyebrow").getByRole("link", { name: "Roles", exact: true }).click();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles`);
    await page.goBack();
    await expect(page).toHaveURL(`${env.adminUrl}/admin/roles/new`);
    await expect(page.locator('input[name="preset"][value="access-manager"]')).toBeChecked();
    await expect(page.locator("#roleIdentifier")).toHaveValue(roleIdentifier);
    await expect(page.locator("#description")).toHaveValue(customDescription);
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

test("changing a role's token switches and client visibility on Details persists across reloads and returns to all clients", async ({
  page,
  roles,
  clients,
}) => {
  const role = await roles.create();
  const payroll = await clients.create();
  const blog = await clients.create();

  await page.goto(roleUrl(role.id, "details"));
  await expect(page.locator("#includeInAccessToken")).toBeChecked();
  await expect(page.locator("#includeInIdToken")).toBeChecked();
  await expect(page.locator("#visibilityAllClients")).toBeChecked();
  await expect(page.locator("#visibleClientsSection")).toBeHidden();

  // Turn both switches off and restrict visibility to payroll alone.
  await page.locator("#includeInAccessToken").uncheck();
  await page.locator("#includeInIdToken").uncheck();
  await page.locator("#visibilitySelectedClients").check();
  await expect(page.locator("#visibleClientsSection")).toBeVisible();
  await page.locator(`#visible-client-${payroll.id}`).check();
  await expect(page.locator(`#visible-client-${blog.id}`)).not.toBeChecked();
  await page.locator("#btnSave").click();

  await expect(page).toHaveURL(roleUrl(role.id, "details"));
  await expect(page.getByText("Details saved.", { exact: true })).toBeVisible();

  // Revisit Details and verify persistence.
  await page.goto(roleUrl(role.id, "details"));
  await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
  await expect(page.locator("#includeInIdToken")).not.toBeChecked();
  await expect(page.locator("#visibilitySelectedClients")).toBeChecked();
  await expect(page.locator("#visibleClientsSection")).toBeVisible();
  await expect(page.locator(`#visible-client-${payroll.id}`)).toBeChecked();
  await expect(page.locator(`#visible-client-${blog.id}`)).not.toBeChecked();

  // Return to all clients and turn the ID token switch back on.
  await page.locator("#visibilityAllClients").check();
  await expect(page.locator("#visibleClientsSection")).toBeHidden();
  await page.locator("#includeInIdToken").check();
  await page.locator("#btnSave").click();

  await expect(page).toHaveURL(roleUrl(role.id, "details"));
  await expect(page.getByText("Details saved.", { exact: true })).toBeVisible();

  await page.goto(roleUrl(role.id, "details"));
  await expect(page.locator("#includeInAccessToken")).not.toBeChecked();
  await expect(page.locator("#includeInIdToken")).toBeChecked();
  await expect(page.locator("#visibilityAllClients")).toBeChecked();
  await expect(page.locator("#visibleClientsSection")).toBeHidden();
});
