import {
  addResourcePermission,
  expectFieldError,
  resourcePermissionRow,
  resourceUrl,
  saveResourcePermissions,
} from "../../../lib/admin-console";
import { expect, test } from "../../../lib/fixtures";

const permissionRows = "#permissionsTable tbody tr";
const empty = "No permissions yet.";

test("a new resource has no permissions", async ({ page, resources }) => {
  const resource = await resources.create();
  await page.goto(resourceUrl(resource.id, "permissions"));
  await expect(page.getByText(empty)).toBeVisible();
  await expect(page.locator(permissionRows)).toHaveCount(0);
});

test("permissions are created with descriptions and saved", async ({ page, resources }) => {
  const resource = await resources.create();
  await page.goto(resourceUrl(resource.id, "permissions"));
  await addResourcePermission(page, "read", "Read things");
  await addResourcePermission(page, "write", "Write things");
  await expect(page.locator(permissionRows)).toHaveCount(2);
  await expect(page.getByText(empty)).toBeHidden();
  await saveResourcePermissions(page);

  await page.reload();
  await expect(resourcePermissionRow(page, "read")).toContainText("Read things");
  await expect(resourcePermissionRow(page, "write")).toContainText("Write things");
  await expect(page.locator(permissionRows)).toHaveCount(2);
});

// Enter in Permission identifier adds the permission as Add permission does; Enter in Permission
// description inserts a newline without adding a row.
test("Enter in the identifier adds the permission, while Enter in the description inserts a newline", async ({ page, resources }) => {
  const resource = await resources.create();
  await page.goto(resourceUrl(resource.id, "permissions"));
  await page.locator("#permissionIdentifier").fill("read");
  let validationRequests = 0;
  page.on("request", (req) => {
    if (new URL(req.url()).pathname === "/admin/resources/validate-permission") {
      validationRequests++;
    }
  });
  const description = page.locator("#permissionDescription");
  await description.click();
  await description.pressSequentially("Line 1");
  await description.press("Enter");
  await description.pressSequentially("Line 2");
  await expect(description).toHaveValue("Line 1\nLine 2");
  await expect(page.locator(permissionRows)).toHaveCount(0);
  expect(validationRequests).toBe(0);

  const validated = page.waitForResponse((r) => new URL(r.url()).pathname === "/admin/resources/validate-permission");
  await page.locator("#permissionIdentifier").press("Enter");
  await validated;
  await expect(resourcePermissionRow(page, "read")).toHaveCount(1);
  await expect(page.locator("#permissionIdentifier")).toHaveValue("");
  await expect(description).toHaveValue("");
  // Still only in the page: leaving without saving drops it.
  await page.reload();
  await expect(page.getByText(empty)).toBeVisible();
});

test("a permission is edited, and Cancel leaves it as it was", async ({ page, resources }) => {
  const resource = await resources.create({ permissions: ["read"] });
  await page.goto(resourceUrl(resource.id, "permissions"));
  const row = resourcePermissionRow(page, "read");
  const editButton = page.getByRole("button", { name: "Edit read", exact: true });

  // The row being edited says so, in place of its Edit.
  await editButton.click();
  await expect(page.locator("#permissionIdentifier")).toHaveValue("read");
  await expect(row.getByText("Editing", { exact: true })).toBeVisible();
  await expect(editButton).toBeHidden();
  await expect(page.getByRole("button", { name: "Add permission", exact: true })).toBeHidden();
  await page.locator("#permissionIdentifier").fill("view");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("button", { name: "Add permission", exact: true })).toBeVisible();
  await expect(page.locator("#permissionIdentifier")).toHaveValue("");
  await expect(row).toHaveCount(1);
  await expect(row.getByText("Editing", { exact: true })).toHaveCount(0);
  await expect(editButton).toBeVisible();

  await editButton.click();
  await page.locator("#permissionIdentifier").fill("view");
  await page.locator("#permissionDescription").fill("View things");
  const validated = page.waitForResponse((r) => new URL(r.url()).pathname === "/admin/resources/validate-permission");
  await page.getByRole("button", { name: "Update permission", exact: true }).click();
  await validated;
  // The table changes once the page has read the answer, which is after the answer arrives.
  await expect(resourcePermissionRow(page, "view")).toHaveCount(1);
  await expect(resourcePermissionRow(page, "view").getByText("Editing", { exact: true })).toHaveCount(0);
  await saveResourcePermissions(page);

  await page.reload();
  await expect(resourcePermissionRow(page, "view")).toContainText("View things");
  await expect(resourcePermissionRow(page, "read")).toHaveCount(0);
});

test("renaming a permission preserves mixed line endings in its description", async ({ page, resources }) => {
  const resource = await resources.create();
  const originalDescription = "North\nSouth\r\nEast\rWest";
  const permissionsPage = resourceUrl(resource.id, "permissions");
  await page.goto(permissionsPage);

  // Seed through the console's existing JSON list save so exact mixed line endings reach storage.
  const seedStatus = await page.evaluate(
    async ({ url, resourceId, description }) => {
      const response = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=UTF-8",
          Accept: "application/json",
          "X-Requested-With": "XMLHttpRequest",
        },
        body: JSON.stringify({
          resourceId,
          permissions: [{ id: -1, permissionIdentifier: "read", description }],
          expectedPermissions: [],
        }),
      });
      return response.status;
    },
    { url: permissionsPage, resourceId: resource.id, description: originalDescription },
  );
  expect(seedStatus).toBe(200);

  const readLoadedPermissions = async () => {
    const raw = await page.locator("#resourcePermissionsLoaded").textContent();
    return JSON.parse(raw ?? "[]") as Array<{ id: number; permissionIdentifier: string; description: string }>;
  };

  await page.goto(permissionsPage);
  // Consume the seed save's flash notice so the real Save below waits for its own confirmation.
  await page.reload();
  await expect(page.getByText("Permissions saved.")).toHaveCount(0);
  const seeded = await readLoadedPermissions();
  expect(seeded).toHaveLength(1);
  expect(seeded[0].permissionIdentifier).toBe("read");
  expect(seeded[0].description).toBe(originalDescription);
  const permissionId = seeded[0].id;
  expect(permissionId).toBeGreaterThan(0);

  const expectFourRenderedLines = async (identifier: string) => {
    const cell = resourcePermissionRow(page, identifier).locator("td").nth(1);
    const bdi = cell.locator("bdi");
    const rendered = await bdi.evaluate((el) => {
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
    expect(rendered.innerText).toBe("North\nSouth\nEast\nWest");
    expect(rendered.whiteSpace).toBe("pre-line");
    expect(rendered.parentWhiteSpace).not.toBe("pre-line");
    expect(rendered.distinctLines).toBe(4);
  };

  await expectFourRenderedLines("read");

  await page.getByRole("button", { name: "Edit read", exact: true }).click();
  await expect(page.locator("#permissionIdentifier")).toHaveValue("read");
  await expect(page.locator("#permissionDescription")).toHaveValue("North\nSouth\nEast\nWest");

  await page.locator("#permissionIdentifier").fill("view");
  const validated = page.waitForResponse((r) => new URL(r.url()).pathname === "/admin/resources/validate-permission");
  await page.getByRole("button", { name: "Update permission", exact: true }).click();
  await validated;
  await expect(resourcePermissionRow(page, "view")).toHaveCount(1);
  await expect(resourcePermissionRow(page, "read")).toHaveCount(0);
  await expectFourRenderedLines("view");

  await saveResourcePermissions(page);

  await page.goto(permissionsPage);
  const reloaded = await readLoadedPermissions();
  expect(reloaded).toEqual([
    { id: permissionId, permissionIdentifier: "view", description: originalDescription },
  ]);
  await expectFourRenderedLines("view");
});

test("a permission is removed", async ({ page, resources }) => {
  const resource = await resources.create({ permissions: ["read", "write"] });
  await page.goto(resourceUrl(resource.id, "permissions"));
  await page.getByRole("button", { name: "Remove read", exact: true }).click();
  await expect(resourcePermissionRow(page, "read")).toHaveCount(0);
  await saveResourcePermissions(page);

  await page.reload();
  await expect(page.locator(permissionRows)).toHaveCount(1);
  await expect(resourcePermissionRow(page, "write")).toHaveCount(1);
});

test("an invalid permission identifier or description is refused at its field", async ({ page, resources }) => {
  const resource = await resources.create();
  await page.goto(resourceUrl(resource.id, "permissions"));

  for (const { identifier, description, field, message } of [
    { identifier: "not valid", description: "", field: "permissionIdentifier", message: "Invalid identifier format." },
    {
      identifier: "read",
      description: "<i>html</i>",
      field: "permissionDescription",
      message: "The description contains invalid characters, as we do not permit the use of HTML in the description.",
    },
  ]) {
    await addResourcePermission(page, identifier, description);
    await expectFieldError(page, field, message);
    await expect(page.locator(`#${field}`)).toHaveAttribute("aria-describedby", `${field}-error ${field}Hint`);
    await expect(page.locator(`#${field}`)).toBeFocused();
    await expect(page.getByText(empty)).toBeVisible();
  }
});

test("a permission already in the list is refused", async ({ page, resources }) => {
  const resource = await resources.create({ permissions: ["read"] });
  await page.goto(resourceUrl(resource.id, "permissions"));
  await page.locator("#permissionIdentifier").fill("read");
  await page.getByRole("button", { name: "Add permission", exact: true }).click();
  await expectFieldError(page, "permissionIdentifier", "The resource already has a permission with that identifier.");
  await expect(page.locator(permissionRows)).toHaveCount(1);
});

test("a save from a page loaded before another save is refused, and changes nothing", async ({ page, context, resources }) => {
  const resource = await resources.create({ permissions: ["read"] });
  const other = await context.newPage();
  await page.goto(resourceUrl(resource.id, "permissions"));
  await other.goto(resourceUrl(resource.id, "permissions"));

  await addResourcePermission(other, "write");
  await saveResourcePermissions(other);
  await other.close();

  // This page still shows the list as it was before that save.
  await addResourcePermission(page, "delete");
  await page.locator("#btnSave").click();
  await expect(page.locator("#resourcePermissionsStatus")).toContainText("The list was changed by another save after it was loaded.");

  await page.reload();
  await expect(resourcePermissionRow(page, "write")).toHaveCount(1);
  await expect(resourcePermissionRow(page, "delete")).toHaveCount(0);
});
