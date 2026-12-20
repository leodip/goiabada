import {
  addPermissionRow,
  clientUrl,
  giveRoleToUser,
  grantUserPermission,
  roleUrl,
  userUrl,
} from "../../lib/admin-console";
import { signInToConsole } from "../../lib/console-user";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";

const allAdminMenuLabels = [
  "Clients",
  "Resources and permissions",
  "Groups",
  "Roles",
  "Users",
  "Legal documents",
  "Audit log",
  "General",
  "Branding",
  "Sessions",
  "Tokens",
  "Signing keys",
  "Email",
  "Turnstile",
  "Audit logging",
];

const allUserTabs = [
  "Details",
  "Profile",
  "Picture",
  "Email",
  "Phone",
  "Address",
  "Authentication",
  "Sessions",
  "Connected clients",
  "Legal documents",
  "Attributes",
  "Permissions",
  "Roles",
  "Groups",
];

test("a person with authserver:manage sees everything they saw before", async ({ page, clients, users }) => {
  const client = await clients.create();
  const user = await users.create();

  // /admin lands on Clients, with every main and Settings menu entry visible.
  await page.goto(`${env.adminUrl}/admin`);
  await expect(page).toHaveURL(`${env.adminUrl}/admin/clients`);
  await expect(page.getByRole("link", { name: "New client", exact: true })).toBeVisible();

  const sidebar = page.locator("#app-sidebar");
  for (const label of allAdminMenuLabels) {
    await expect(sidebar.getByRole("link", { name: label, exact: true })).toBeVisible();
  }

  // Client Settings offers the manage-only administrative-scopes and Trusted First-Party switches enabled beside Save.
  await page.goto(clientUrl(client.id, "settings"));
  const adminScopesSwitch = page.locator("#administrativeScopesAllowed");
  await expect(adminScopesSwitch).toBeVisible();
  await expect(adminScopesSwitch).toBeEnabled();
  const trustedFirstPartySwitch = page.locator("#trustedFirstParty");
  await expect(trustedFirstPartySwitch).toBeVisible();
  await expect(trustedFirstPartySwitch).toBeEnabled();
  await expect(page.locator("#btnSave")).toBeVisible();

  // User Details offers Show audit events, Download data, every tab, and Save.
  await page.goto(userUrl(user.id, "details"));
  await expect(page.getByRole("link", { name: "Show audit events" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download data" })).toBeVisible();
  await expect(page.locator("#btnSave")).toBeVisible();
  const tabs = page.locator("nav.tab-bar");
  for (const tab of allUserTabs) {
    await expect(tabs.getByRole("link", { name: tab, exact: true })).toBeVisible();
  }

  // Email and Audit logging settings keep their Save controls for authserver:manage.
  await page.goto(`${env.adminUrl}/admin/settings/email`);
  await expect(page.locator("#btnSave")).toBeVisible();
  await page.goto(`${env.adminUrl}/admin/settings/audit-logs`);
  await expect(page.locator("#btnSave")).toBeVisible();
});

test("a person with two scopes loses one while signed in, signs in from the home page, and lands on /admin with what remains", async ({
  page,
  browser,
  users,
}) => {
  const partialAdmin = await users.create();
  await grantUserPermission(page, partialAdmin.id, "authserver", "read-clients");
  await grantUserPermission(page, partialAdmin.id, "authserver", "support-users");

  const session = await signInToConsole(browser, partialAdmin, "/admin/clients");
  try {
    const adminPage = session.page;
    const sidebar = adminPage.locator("#app-sidebar");
    await expect(adminPage).toHaveURL(`${env.adminUrl}/admin/clients`);
    await expect(sidebar.getByRole("link", { name: "Clients", exact: true })).toBeVisible();
    await expect(sidebar.getByRole("link", { name: "Users", exact: true })).toBeVisible();

    // Revoke authserver:read-clients while the partial administrator stays signed in.
    await page.goto(userUrl(partialAdmin.id, "permissions"));
    await page.locator("#permissionsTable").getByRole("button", { name: "Remove authserver:read-clients", exact: true }).click();
    await page.locator("#btnSave").click();
    await expect(page.getByText("Permissions saved.")).toBeVisible();

    // The next request hits the Admin API with the now-refused token, ending the console session
    // and returning to the home page with Administration pointing back at the page they lost.
    await adminPage.goto(`${env.adminUrl}/admin/clients`);
    await expect(adminPage).toHaveURL(`${env.adminUrl}/`);
    await expect(adminPage.getByRole("status")).toHaveText("Your sign-in has ended. Sign in again.");
    await expect(adminPage.locator(".identity-row")).toHaveCount(0);

    const administrationCard = adminPage.getByRole("link", { name: /^Administration / });
    await expect(administrationCard).toHaveAttribute("href", "/admin/clients");

    // Signing in from the home page tries to return toward /admin/clients, sees it no longer opens,
    // and lands on /admin -> /admin/users with only what authserver:support-users opens.
    await administrationCard.click();
    await expect(adminPage).toHaveURL(`${env.adminUrl}/admin/users`);
    await expect(sidebar.getByRole("link", { name: "Users", exact: true })).toBeVisible();
    await expect(sidebar.getByRole("link", { name: "Clients", exact: true })).toHaveCount(0);
    await expect(sidebar.getByRole("link", { name: "Roles", exact: true })).toHaveCount(0);
  } finally {
    await session.context.close();
  }
});

test("a signed-in person given a role with authserver:support-users signs in again to reach a user's Authentication tab, and lands on /admin for a page still not theirs", async ({
  page,
  browser,
  roles,
  users,
}) => {
  const person = await users.create();
  const target = await users.create();
  const supportRole = await roles.create({ description: "User support role" });

  await page.goto(roleUrl(supportRole.id, "permissions"));
  await addPermissionRow(page, "authserver", "support-users");
  await page.locator("#btnSave").click();
  await expect(page).toHaveURL(new RegExp(`^${env.adminUrl}/admin/roles/${supportRole.id}/permissions/confirm\\?draft=`));
  await page.locator("#btnConfirm").click();
  await expect(page).toHaveURL(roleUrl(supportRole.id, "permissions"));
  await expect(page.getByText("Permissions saved.", { exact: true })).toBeVisible();

  const session = await signInToConsole(browser, person, "/admin/users");
  try {
    const personPage = session.page;
    await expect(personPage).toHaveURL(`${env.adminUrl}/unauthorized?return_to=%2Fadmin%2Fusers`);

    // Give the support role while the user is already signed in.
    await giveRoleToUser(page, supportRole.id, person.email);

    // Opening a direct link to the target user's Authentication tab shows Access denied with Sign in again.
    const targetAuthPath = `/admin/users/${target.id}/authentication`;
    await personPage.goto(`${env.adminUrl}${targetAuthPath}`);
    await expect(personPage).toHaveURL(`${env.adminUrl}/unauthorized?return_to=${encodeURIComponent(targetAuthPath)}`);
    await expect(personPage.getByRole("heading", { level: 1 })).toHaveText("Access denied");
    await expect(
      personPage.getByText("You don't have access to this page. If you were given access after you signed in, sign in again."),
    ).toBeVisible();

    // Sign in again picks up the newly granted role and returns to the target user's Authentication tab.
    await personPage.getByRole("button", { name: "Sign in again", exact: true }).click();
    await expect(personPage).toHaveURL(`${env.adminUrl}${targetAuthPath}`);
    await expect(personPage.locator("#newPassword")).toBeVisible();
    await expect(personPage.locator("#btnSave")).toBeVisible();

    // Opening a link to a page still not theirs and clicking Sign in again lands on /admin -> /admin/users,
    // never looping back to /unauthorized.
    await personPage.goto(`${env.adminUrl}/admin/clients`);
    await expect(personPage).toHaveURL(`${env.adminUrl}/unauthorized?return_to=%2Fadmin%2Fclients`);
    await personPage.getByRole("button", { name: "Sign in again", exact: true }).click();
    await expect(personPage).toHaveURL(`${env.adminUrl}/admin/users`);
    await expect(personPage.locator("#app-sidebar").getByRole("link", { name: "Users", exact: true })).toBeVisible();
    await expect(personPage.locator("#app-sidebar").getByRole("link", { name: "Clients", exact: true })).toHaveCount(0);
  } finally {
    await session.context.close();
  }
});
