import type { Page } from "@playwright/test";
import { addPermissionRow, expectFieldError, grantUserPermission, groupUrl, resourceUrl, rowWithCell, userUrl } from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { passwordToken, userinfo, userTokens } from "../../../lib/oauth";
import { passwordGrantClient } from "../../../lib/test-clients";

const permissionsSaved = "Permissions saved.";
const groupsSaved = "Groups saved.";
const noGroups = "Not in any group yet.";

// Chooses a group in the Group field by its identifier, which its option carries; the option's
// label adds the group's description, shortened.
async function chooseGroup(page: Page, identifier: string) {
  const select = page.locator("#groupsSelect");
  await select.selectOption((await select.locator(`option[data-group-identifier="${identifier}"]`).getAttribute("value"))!);
}

test("a permission granted to the user reaches their tokens, and is removed again", async ({
  page,
  request,
  clients,
  resources,
  users,
}) => {
  const resource = await resources.create({ permissions: ["read", "write"] });
  const user = await users.create();
  const { client, secret } = await passwordGrantClient(page, clients);
  const scope = `openid ${resource.identifier}:read`;
  const table = page.locator("#permissionsTable");

  await page.goto(userUrl(user.id, "permissions"));
  // A new user holds authserver:manage-account, which every account needs for its own pages.
  await expect(table).toContainText("authserver:manage-account");
  await expect(table).not.toContainText(resource.identifier);
  await addPermissionRow(page, resource.identifier, "read");
  await page.locator("#btnSave").click();
  await expect(page.getByText(permissionsSaved)).toBeVisible();
  await page.reload();
  await expect(table).toContainText(`${resource.identifier}:read`);

  const tokens = await userTokens(request, client.identifier, secret, user, scope);
  expect(String(tokens.access.scope).split(" ")).toContain(`${resource.identifier}:read`);
  expect(tokens.access.aud).toContain(resource.identifier);
  const accessToken = String(tokens.body.access_token);
  const beforeRemoval = await userinfo(request, accessToken);
  expect(beforeRemoval.status).toBe(200);
  expect(beforeRemoval.body.sub).toBe(tokens.access.sub);
  // The resource's Users with permission tab lists the user.
  await page.goto(resourceUrl(resource.id, "users-with-permission"));
  await expect(rowWithCell(page, user.email)).toHaveCount(1);

  await page.goto(userUrl(user.id, "permissions"));
  await table.getByRole("button", { name: `Remove ${resource.identifier}:read`, exact: true }).click();
  await page.locator("#btnSave").click();
  await expect(page.getByText(permissionsSaved)).toBeVisible();
  const afterRemoval = await userinfo(request, accessToken);
  expect(afterRemoval.status).toBe(401);
  expect(afterRemoval.body.error).toBe("invalid_token");
  const answer = await passwordToken(request, client.identifier, secret, user.email, user.password, scope);
  expect(answer.body.error).toBe("invalid_scope");
});

test("a permission already in the list is refused", async ({ page, resources, users }) => {
  const resource = await resources.create({ permissions: ["read"] });
  const user = await users.create();
  await page.goto(userUrl(user.id, "permissions"));
  await addPermissionRow(page, resource.identifier, "read");
  await addPermissionRow(page, resource.identifier, "read");
  await expectFieldError(page, "permissionsSelect", "The user already has that permission.");
  await expect(page.locator("#permissionsSelect")).toBeFocused();
});

test("Grant with no permission chosen is refused at the field", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "permissions"));
  await page.getByRole("button", { name: "Grant permission" }).click();
  await expectFieldError(page, "permissionsSelect", "Choose a permission to grant.");
  await expect(page.locator("#permissionsSelect")).toHaveAttribute(
    "aria-describedby",
    "permissionsSelect-error permissionsSelect-description",
  );
  await expect(page.locator("#resourcesSelect")).toBeFocused();
});

test("a permissions save from a page loaded before another save is refused", async ({ page, context, resources, users }) => {
  const resource = await resources.create({ permissions: ["read", "write"] });
  const user = await users.create();
  const other = await context.newPage();
  await page.goto(userUrl(user.id, "permissions"));
  await other.goto(userUrl(user.id, "permissions"));
  await addPermissionRow(other, resource.identifier, "read");
  await other.locator("#btnSave").click();
  await expect(other.getByText(permissionsSaved)).toBeVisible();
  await other.close();

  await addPermissionRow(page, resource.identifier, "write");
  await page.locator("#btnSave").click();
  await expect(page.locator("#permissionListStatus")).toContainText("The list was changed by another save after it was loaded.");
  await page.reload();
  await expect(page.locator("#permissionsTable")).not.toContainText(`${resource.identifier}:write`);
});

test("group membership is granted and removed from the user's side", async ({ page, groups, users }) => {
  const group = await groups.create({ description: "Everyone in sales" });
  const user = await users.create();
  const table = page.locator("#groupsTable");

  await page.goto(userUrl(user.id, "groups"));
  await expect(page.getByText(noGroups)).toBeVisible();
  await expect(table).toBeHidden();
  await chooseGroup(page, group.identifier);
  // The chosen group's description, whole, under the field.
  await expect(page.locator("#groupsSelect-description")).toHaveText("Everyone in sales");
  await page.getByRole("button", { name: "Add to group" }).click();
  await page.locator("#btnSave").click();
  await expect(page.getByText(groupsSaved)).toBeVisible();
  await page.reload();
  await expect(table).toContainText(group.identifier);

  await page.goto(groupUrl(group.id, "members"));
  await expect(rowWithCell(page, user.email)).toHaveCount(1);

  await page.goto(userUrl(user.id, "groups"));
  await table.getByRole("button", { name: `Remove ${group.identifier}`, exact: true }).click();
  await page.locator("#btnSave").click();
  await expect(page.getByText(groupsSaved)).toBeVisible();
  await page.reload();
  await expect(page.getByText(noGroups)).toBeVisible();
});

test("a group already in the list is refused", async ({ page, groups, users }) => {
  const group = await groups.create();
  const user = await users.create();
  await page.goto(userUrl(user.id, "groups"));
  for (let i = 0; i < 2; i++) {
    await chooseGroup(page, group.identifier);
    await page.getByRole("button", { name: "Add to group" }).click();
  }
  await expectFieldError(page, "groupsSelect", "The user is already in that group.");
  await expect(page.locator("#groupsSelect")).toBeFocused();
});

test("Add to group with no group chosen is refused at the field", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "groups"));
  await page.getByRole("button", { name: "Add to group" }).click();
  await expectFieldError(page, "groupsSelect", "Choose a group to add the user to.");
  await expect(page.locator("#groupsSelect")).toHaveAttribute(
    "aria-describedby",
    "groupsSelect-error groupsSelect-description",
  );
  await expect(page.locator("#groupsSelect")).toBeFocused();
});

test("a signed-in administrator who loses authserver:manage is signed out on opening the Users list, and signing in again answers Administrators only", async ({
  page,
  browser,
  users,
}) => {
  const secondAdmin = await users.create();
  await grantUserPermission(page, secondAdmin.id, "authserver", "manage");

  const session = await signInToConsole(browser, secondAdmin, "/admin/users");
  try {
    await expect(session.page).toHaveURL(`${env.adminUrl}/admin/users`);

    // The first administrator removes authserver:manage from the second administrator.
    await page.goto(userUrl(secondAdmin.id, "permissions"));
    await page.locator("#permissionsTable").getByRole("button", { name: "Remove authserver:manage", exact: true }).click();
    await page.locator("#btnSave").click();
    await expect(page.getByText(permissionsSaved)).toBeVisible();

    // Opening the Users list calls the Admin API with the held token, which is now refused 401 and
    // signs the second administrator out with the session-ended notice.
    await session.page.goto(`${env.adminUrl}/admin/users`);
    await expect(session.page).toHaveURL(`${env.adminUrl}/`);
    await expect(session.page.getByRole("status")).toHaveText("Your sign-in has ended. Sign in again.");
    await expect(session.page.locator(".identity-row")).toHaveCount(0);

    // Signing in again issues a token for what the user still holds (without authserver:manage), so
    // an admin page answers Administrators only.
    await session.page.goto(`${env.adminUrl}/admin/users`);
    await expect(session.page).toHaveURL(`${env.adminUrl}/unauthorized`);
    await expect(session.page).toHaveTitle(/^Administrators only – /);
    await expect(session.page.getByRole("heading", { level: 1 })).toHaveText("Administrators only");
  } finally {
    await session.context.close();
  }
});
