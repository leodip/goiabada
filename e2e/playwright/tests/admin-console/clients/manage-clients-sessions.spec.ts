import { clientUrl, grantUserPermission, rowWithCell } from "../../../lib/admin-console";
import { signInThroughClient } from "../../../lib/browser-sign-in";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { browserSignInClient } from "../../../lib/test-clients";

test("a person with authserver:manage-clients sees client user sessions with plain-text owners and no End session button", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const manager = await users.create();
  await grantUserPermission(page, manager.id, "authserver", "manage-clients");

  const endUser = await users.create();
  const { client } = await browserSignInClient(page, clients);
  const endUserSession = await signInThroughClient(browser, {
    clientId: client.identifier,
    email: endUser.email,
    password: endUser.password,
    scope: "openid",
  });

  const managerSession = await signInToConsole(browser, manager, "/admin");
  try {
    const managerPage = managerSession.page;

    await expect(managerPage).toHaveURL(`${env.adminUrl}/admin/clients`);
    await managerPage.goto(clientUrl(client.id, "user-sessions"));
    await expect(managerPage).toHaveURL(new RegExp(`/admin/clients/${client.id}/user-sessions`));

    const row = rowWithCell(managerPage, endUser.email);
    await expect(row).toHaveCount(1);
    await expect(row.getByRole("link", { name: endUser.email })).toHaveCount(0);
    await expect(row.locator('a[href*="/admin/users/"]')).toHaveCount(0);
    await expect(row.getByRole("button", { name: /^End session/ })).toHaveCount(0);
    await expect(managerPage.locator("[data-end-session]")).toHaveCount(0);

    // Back-channel logout (decision 16): no URI input, checkbox still saves cleanly.
    await managerPage.locator("nav.tab-bar").getByRole("link", { name: "Back-channel logout", exact: true }).click();
    await expect(managerPage).toHaveURL(new RegExp(`/admin/clients/${client.id}/backchannel-logout`));
    await expect(managerPage.locator("#backchannelLogoutUri")).toHaveCount(0);
    await managerPage.locator("#backchannelLogoutSessionRequired").check();
    await managerPage.locator("#btnSave").click();
    await expect(managerPage.getByText("Back-channel logout settings saved.")).toBeVisible();
    await expect(managerPage.locator("#backchannelLogoutSessionRequired")).toBeChecked();
  } finally {
    await managerSession.context.close();
    await endUserSession.context.close();
  }
});
