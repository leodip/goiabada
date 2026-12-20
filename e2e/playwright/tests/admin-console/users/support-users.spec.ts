import { confirmDialog, deleteRole, giveRoleToUser, grantUserPermission, roleIdFrom, rowWithCell, userUrl } from "../../../lib/admin-console";
import { signInToAccountHub, signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { uniqueIdentifier } from "../../../lib/unique";

const manageOnlyNotice = "Only a person who holds authserver:manage can change this.";

test("a person given a User support role can support a regular user and cannot change an administrator", async ({
  page,
  browser,
  users,
}) => {
  const rui = await users.create();
  const regularUser = await users.create();
  const otherAdmin = await users.create();
  await grantUserPermission(page, otherAdmin.id, "authserver", "manage");

  const supportRoleIdentifier = uniqueIdentifier("ro");
  let supportRoleId: number | undefined;
  let regularSession: Awaited<ReturnType<typeof signInToConsole>> | undefined;
  let ruiSession: Awaited<ReturnType<typeof signInToConsole>> | undefined;

  try {
    // Create the User support role through Start from on New role, editing the suggested identifier
    // for test isolation, then give it to Rui with no direct administrative grants.
    await page.goto(`${env.adminUrl}/admin/roles/new`);
    await page.locator('input[name="preset"][value="user-support"]').check();
    await expect(page.locator("#roleIdentifier")).toHaveValue("user-support");
    await expect(page.locator("#description")).not.toHaveValue("");
    await expect(page.locator("#presetPermissionsList")).toContainText("authserver:support-users");
    await page.locator("#roleIdentifier").fill(supportRoleIdentifier);
    await page.locator("#btnCreate").click();
    await expect(page).toHaveURL(/\/admin\/roles\/\d+\/permissions$/);
    supportRoleId = roleIdFrom(page.url());
    await expect(page.getByText("Role created.", { exact: true })).toBeVisible();
    await expect(page.locator("#permissionsTable")).toContainText("authserver:support-users");

    await giveRoleToUser(page, supportRoleId, rui.email);

    ruiSession = await signInToConsole(browser, rui, "/admin");
    const ruiPage = ruiSession.page;

    // Administration lands on Users, and the list has no New user or per-row Delete.
    await expect(ruiPage).toHaveURL(`${env.adminUrl}/admin/users`);
    await expect(ruiPage.getByRole("link", { name: "New user" })).toHaveCount(0);
    await expect(ruiPage.locator("#app-sidebar").getByRole("link", { name: "Users" })).toBeVisible();
    await expect(ruiPage.locator("#app-sidebar").getByRole("link", { name: "Clients" })).toHaveCount(0);
    await expect(ruiPage.locator("#app-sidebar").getByRole("link", { name: "Groups" })).toHaveCount(0);
    await expect(ruiPage.locator("#app-sidebar").getByRole("link", { name: "Roles" })).toHaveCount(0);

    await ruiPage.locator("#search").fill(regularUser.email);
    await ruiPage.getByRole("button", { name: "Search" }).click();
    const regularRow = rowWithCell(ruiPage, regularUser.email);
    await expect(regularRow).toHaveCount(1);
    await expect(regularRow.getByRole("link", { name: "Delete" })).toHaveCount(0);

    // Open the regular user's Details page.
    await regularRow.getByRole("link", { name: regularUser.email }).click();
    await expect(ruiPage).toHaveURL(new RegExp(`/admin/users/${regularUser.id}/details`));

    // Header has neither Show audit events nor Download data.
    await expect(ruiPage.getByRole("link", { name: "Show audit events" })).toHaveCount(0);
    await expect(ruiPage.getByRole("button", { name: "Download data" })).toHaveCount(0);

    // Tabs shown match what authserver:support-users can open.
    const tabs = ruiPage.locator("nav.tab-bar");
    for (const visibleTab of ["Details", "Profile", "Picture", "Email", "Phone", "Address", "Authentication", "Sessions"]) {
      await expect(tabs.getByRole("link", { name: visibleTab, exact: true })).toBeVisible();
    }
    for (const hiddenTab of ["Connected clients", "Legal documents", "Attributes", "Permissions", "Roles", "Groups"]) {
      await expect(tabs.getByRole("link", { name: hiddenTab, exact: true })).toHaveCount(0);
    }

    // Details: disable the regular user's account, then re-enable it.
    await ruiPage.locator("#enabledDisabled").uncheck();
    await ruiPage.locator("#btnSave").click();
    await confirmDialog(ruiPage, "You're disabling the user, so they won't be able to sign in");
    await expect(ruiPage.getByText("Changes saved.")).toBeVisible();
    await expect(ruiPage.locator("#enabledDisabled")).not.toBeChecked();

    await ruiPage.locator("#enabledDisabled").check();
    await ruiPage.locator("#btnSave").click();
    await expect(ruiPage.getByText("Changes saved.")).toBeVisible();
    await expect(ruiPage.locator("#enabledDisabled")).toBeChecked();

    // Email is read-only for support-users.
    await tabs.getByRole("link", { name: "Email", exact: true }).click();
    await expect(ruiPage).toHaveURL(new RegExp(`/admin/users/${regularUser.id}/email`));
    await expect(ruiPage.locator("main")).toContainText(regularUser.email);
    await expect(ruiPage.locator("#email")).toHaveCount(0);
    await expect(ruiPage.locator("#btnSave")).toHaveCount(0);

    // Authentication: set a new password, then sign the user in with it to create a fresh session.
    const newPassword = "SupportReset!12345";
    await tabs.getByRole("link", { name: "Authentication", exact: true }).click();
    await expect(ruiPage).toHaveURL(new RegExp(`/admin/users/${regularUser.id}/authentication`));
    await ruiPage.locator("#newPassword").fill(newPassword);
    await ruiPage.locator("#btnSave").click();
    await expect(ruiPage.getByText("Changes saved.")).toBeVisible();

    regularSession = await signInToAccountHub(browser, { email: regularUser.email, password: newPassword }, "/account");

    // Sessions: end the regular user's active session.
    await tabs.getByRole("link", { name: "Sessions", exact: true }).click();
    await expect(ruiPage).toHaveURL(new RegExp(`/admin/users/${regularUser.id}/sessions`));
    const endButton = ruiPage.locator("[data-end-session]").first();
    await expect(endButton).toBeVisible();
    await endButton.click();
    await ruiPage.locator("#endSession_btnModal2").click();
    await expect(ruiPage.locator("#sessions-status")).toContainText("Session ended.");

    // Direct navigation to a tab Rui lacks abilities for answers Access denied.
    await ruiPage.goto(userUrl(regularUser.id, "permissions"));
    await expect(ruiPage).toHaveURL(new RegExp(`/unauthorized`));
    await expect(ruiPage.getByRole("heading", { level: 1 })).toHaveText("Access denied");

    // On an administrator's page nothing can be changed, and the page says why.
    await ruiPage.goto(userUrl(otherAdmin.id, "details"));
    await expect(ruiPage.locator("#enabledDisabled")).toHaveCount(0);
    await expect(ruiPage.locator("#btnSave")).toHaveCount(0);
    await expect(ruiPage.getByText(manageOnlyNotice)).toBeVisible();

    await ruiPage.goto(userUrl(otherAdmin.id, "authentication"));
    await expect(ruiPage.locator("#newPassword")).toHaveCount(0);
    await expect(ruiPage.locator("#btnSave")).toHaveCount(0);
    await expect(ruiPage.getByText(manageOnlyNotice)).toBeVisible();

    await ruiPage.goto(userUrl(otherAdmin.id, "sessions"));
    await expect(ruiPage.locator("[data-end-session]")).toHaveCount(0);
    await expect(ruiPage.getByText(manageOnlyNotice)).toBeVisible();
  } finally {
    await ruiSession?.context.close();
    await regularSession?.context.close();
    if (supportRoleId !== undefined) await deleteRole(page, supportRoleId);
  }
});
