import { addPermissionRow, clientUrl, expectFieldError, readClientSecret } from "../../../lib/admin-console";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken, errorCodeOr, jwtClaims } from "../../../lib/oauth";

// authserver:manage-account is not one of the administrative scopes, so any client may hold it.
const permission = "authserver:manage-account";

test("a granted permission is saved, gets a token with that scope, and once removed is refused", async ({
  page,
  clients,
  request,
}) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  const secret = await readClientSecret(page, client.id);
  const table = page.locator("#permissionsTable");
  const none = page.getByText("No permissions granted yet.");

  // Not granted yet: the token endpoint refuses the scope.
  const before = await clientCredentialsToken(request, client.identifier, secret, permission);
  expect(before.status).toBe(400);
  expect(before.body.error).toBe("invalid_scope");

  await page.goto(clientUrl(client.id, "permissions"));
  await expect(none).toBeVisible();
  await addPermissionRow(page, "authserver", "manage-account");
  await page.locator("#btnSave").click();
  await expect(page.getByText("Permissions saved.")).toBeVisible();
  await page.reload();
  await expect(table).toContainText(permission);

  const granted = await clientCredentialsToken(request, client.identifier, secret, permission);
  expect(granted.status, errorCodeOr(granted.body, "granted permission token response")).toBe(200);
  expect(granted.body.token_type).toBe("Bearer");
  const claims = jwtClaims(String(granted.body.access_token));
  expect(String(claims.scope).split(" ")).toContain(permission);

  await table.getByRole("button", { name: `Remove ${permission}`, exact: true }).click();
  await page.locator("#btnSave").click();
  await expect(page.getByText("Permissions saved.")).toBeVisible();
  await page.reload();
  await expect(none).toBeVisible();

  const after = await clientCredentialsToken(request, client.identifier, secret, permission);
  expect(after.body.error).toBe("invalid_scope");
});

// The seeded authserver resource and its manage-account permission, whose description is longer than
// a choice's label holds.
test("a chosen resource's and permission's descriptions show whole beneath their fields", async ({ page, clients }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await page.goto(clientUrl(client.id, "permissions"));
  const resources = page.locator("#resourcesSelect");
  const loaded = page.waitForResponse((r) => r.url().includes("/admin/get-permissions"));
  await resources.selectOption((await resources.locator('option[data-resource-identifier="authserver"]').getAttribute("value"))!);
  await loaded;
  await expect(page.locator("#resourcesSelect-description")).toHaveText("Authorization server (system-level)");

  const permissions = page.locator("#permissionsSelect");
  const option = permissions.locator('option[data-permission-identifier="manage-account"]');
  await expect(option).toHaveText(/^manage-account – View and update user account data .*…$/);
  await permissions.selectOption((await option.getAttribute("value"))!);
  const descriptionHint = page.locator("#permissionsSelect-description");
  await expect(descriptionHint.locator("[data-choice-description]")).toHaveText(
    "View and update user account data for the current user",
  );
  await expect(descriptionHint.locator("[data-builtin-permission-help-label]")).toHaveText(
    "What this permission allows",
  );
  await expect(descriptionHint.locator("[data-builtin-permission-help-text]")).toHaveText(
    "Lets a user view and update their own account, sessions, remembered browsers and consents. It is not an administrative permission and does not open the Admin API.",
  );
  await expect(permissions).toHaveAttribute(
    "aria-describedby",
    "permissionsSelect-error permissionsSelect-description",
  );
});

test("Grant with no permission chosen is refused at the permission field", async ({ page, clients }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await page.goto(clientUrl(client.id, "permissions"));
  await page.locator("#grantPermissionBtn").click();
  await expectFieldError(page, "permissionsSelect", "Choose a permission to grant.");
  await expect(page.locator("#permissionsSelect")).toHaveAttribute(
    "aria-describedby",
    "permissionsSelect-error permissionsSelect-description",
  );
  await expect(page.locator("#resourcesSelect")).toBeFocused();
  await expect(page.getByText("No permissions granted yet.")).toBeVisible();
});

test("the same permission cannot be granted twice", async ({ page, clients }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await page.goto(clientUrl(client.id, "permissions"));
  await addPermissionRow(page, "authserver", "manage-account");
  await addPermissionRow(page, "authserver", "manage-account");
  await expectFieldError(page, "permissionsSelect", "The client already has that permission.");
  await expect(page.locator("#permissionsSelect")).toBeFocused();
  await expect(page.locator("#permissionsTable").getByRole("row").filter({ hasText: permission })).toHaveCount(1);
});

test("a client with the client credentials flow off shows the note and lets its permissions be saved", async ({
  page,
  clients,
}) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "permissions"));
  const notice = page.locator("#clientCredentialsOffNotice");
  await expect(notice).toContainText("These count only while this client's Client credentials flow is on. It is off.");
  await expect(notice.getByRole("link", { name: "OAuth2 flows" })).toHaveAttribute(
    "href",
    `/admin/clients/${client.id}/oauth2-flows`,
  );
  await addPermissionRow(page, "authserver", "manage-account");
  await page.locator("#btnSave").click();
  await expect(page.getByText("Permissions saved.")).toBeVisible();
  await page.reload();
  await expect(page.locator("#permissionsTable")).toContainText(permission);
});
