// What a resource's permissions mean outside the Resources pages: renaming, removing, or deleting
// on the Resources pages updates what clients hold and what the token endpoint issues.
import {
  clientUrl,
  deleteResource,
  grantClientPermission,
  readClientSecret,
  resourcePermissionRow,
  resourceUrl,
  saveResourcePermissions,
} from "../../../lib/admin-console";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken, errorCodeOr } from "../../../lib/oauth";

test("renaming or removing a permission, or deleting its resource, updates the clients that held it and the token endpoint", async ({
  page,
  request,
  clients,
  resources,
}) => {
  const resource = await resources.create({ permissions: ["read", "write"] });
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, client.id, resource.identifier, "read");
  await grantClientPermission(page, client.id, resource.identifier, "write");
  const secret = await readClientSecret(page, client.id);

  // Renaming carries the grant over to the new name.
  await page.goto(resourceUrl(resource.id, "permissions"));
  await page.getByRole("button", { name: "Edit read", exact: true }).click();
  await page.locator("#permissionIdentifier").fill("view");
  const validated = page.waitForResponse((r) => new URL(r.url()).pathname === "/admin/resources/validate-permission");
  await page.getByRole("button", { name: "Update permission", exact: true }).click();
  await validated;
  // The table changes once the page has read the answer, which is after the answer arrives.
  await expect(resourcePermissionRow(page, "view")).toHaveCount(1);
  await saveResourcePermissions(page);

  const renamed = await clientCredentialsToken(request, client.identifier, secret, `${resource.identifier}:view`);
  expect(renamed.status, errorCodeOr(renamed.body, "renamed permission token response")).toBe(200);
  const old = await clientCredentialsToken(request, client.identifier, secret, `${resource.identifier}:read`);
  expect(old.body.error).toBe("invalid_scope");
  await page.goto(clientUrl(client.id, "permissions"));
  await expect(page.locator("#permissionsTable")).toContainText(`${resource.identifier}:view`);

  // Removing the permission takes it from the client that held it.
  await page.goto(resourceUrl(resource.id, "permissions"));
  await page.getByRole("button", { name: "Remove view", exact: true }).click();
  await saveResourcePermissions(page);

  const removed = await clientCredentialsToken(request, client.identifier, secret, `${resource.identifier}:view`);
  expect(removed.body.error).toBe("invalid_scope");
  await page.goto(clientUrl(client.id, "permissions"));
  await expect(page.locator("#permissionsTable")).not.toContainText(`${resource.identifier}:view`);

  // Deleting the resource takes its remaining permissions from the client that held them.
  await deleteResource(page, resource.id);
  resource.markDeleted();

  const deleted = await clientCredentialsToken(request, client.identifier, secret, `${resource.identifier}:write`);
  expect(deleted.body.error).toBe("invalid_scope");
  await page.goto(clientUrl(client.id, "permissions"));
  await expect(page.locator("#permissionsTable")).not.toContainText(`${resource.identifier}:write`);
});
