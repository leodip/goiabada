import { addPermissionRow, grantUserPermission, userUrl } from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

const nextSignInNote = "If they are signed in, they get this the next time they sign in.";
const manageOnlyNotice = "Only a person who holds authserver:manage can change this.";

test("a person with authserver:grant-permissions can grant non-administrative permissions on a user's Permissions tab", async ({
  page,
  browser,
  resources,
  users,
}) => {
  const resource = await resources.create({ permissions: ["read", "write"] });
  const granter = await users.create();
  await grantUserPermission(page, granter.id, "authserver", "grant-permissions");

  const target = await users.create();
  const otherAdmin = await users.create();
  await grantUserPermission(page, otherAdmin.id, "authserver", "manage");

  const granterSession = await signInToConsole(browser, granter, "/admin");
  try {
    const granterPage = granterSession.page;

    await expect(granterPage).toHaveURL(`${env.adminUrl}/admin/groups`);
    await granterPage.goto(userUrl(target.id, "permissions"));

    // The Permissions tab explains when permission changes take effect.
    await expect(granterPage.getByText(nextSignInNote)).toBeVisible();

    // Administrative permissions on authserver are not offered to a non-full-administrator,
    // while non-administrative authserver permissions remain available.
    const resourcesSelect = granterPage.locator("#resourcesSelect");
    const authserverOption = resourcesSelect.locator('option[data-resource-identifier="authserver"]');
    await expect(authserverOption).toHaveCount(1);
    const authserverValue = (await authserverOption.getAttribute("value"))!;
    await granterPage.waitForLoadState("networkidle");
    const loaded = granterPage.waitForResponse((r) => r.url().includes("/admin/get-permissions"));
    await resourcesSelect.selectOption(authserverValue);
    await loaded;

    const permissionsSelect = granterPage.locator("#permissionsSelect");
    await expect(permissionsSelect.locator('option[data-permission-identifier="manage"]')).toHaveCount(0);
    await expect(permissionsSelect.locator('option[data-permission-identifier="support-users"]')).toHaveCount(0);
    await expect(permissionsSelect.locator('option[data-permission-identifier="grant-permissions"]')).toHaveCount(0);
    await expect(permissionsSelect.locator('option[data-permission-identifier="manage-account"]')).toHaveCount(1);

    // Grant a non-administrative permission on the custom resource and verify it persists.
    await addPermissionRow(granterPage, resource.identifier, "read");
    await granterPage.locator("#btnSave").click();
    await expect(granterPage.getByText("Permissions saved.")).toBeVisible();

    await granterPage.reload();
    await expect(granterPage.locator("#permissionsTable")).toContainText(`${resource.identifier}:read`);

    // An administrator's Permissions tab is read-only with the authserver:manage explanation.
    await granterPage.goto(userUrl(otherAdmin.id, "permissions"));
    await expect(granterPage.getByText(manageOnlyNotice)).toBeVisible();
    await expect(granterPage.locator("#permissionsTable")).toContainText("authserver:manage");
    await expect(granterPage.locator("#permissionsTable").getByRole("button", { name: /Remove/ })).toHaveCount(0);
    await expect(granterPage.locator("#btnSave")).toHaveCount(0);
  } finally {
    await granterSession.context.close();
  }
});
