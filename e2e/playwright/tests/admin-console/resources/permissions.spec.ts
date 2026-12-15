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

  const expectBoundedFourLines = async (identifier: string) => {
    const cell = resourcePermissionRow(page, identifier).locator("td").nth(1);
    const previewBdi = cell.locator(".row-description-preview bdi");
    const details = cell.locator("details.row-description-details");
    const summary = details.locator("summary.row-description-summary");
    const restBdi = details.locator(".row-description-rest bdi");

    await expect(details).not.toHaveAttribute("open", "");
    await expect(restBdi).toBeHidden();
    await expect(summary).toHaveAccessibleName(`Show more ${identifier}`);
    const summaryBox = await summary.boundingBox();
    expect(summaryBox).not.toBeNull();
    expect(summaryBox!.width).toBeGreaterThanOrEqual(24);
    expect(summaryBox!.height).toBeGreaterThanOrEqual(24);

    const previewRendered = await previewBdi.evaluate((el) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      const tops = Array.from(range.getClientRects())
        .filter((r) => r.width > 0 && r.height > 0)
        .map((r) => Math.round(r.top));
      return {
        innerText: (el as HTMLElement).innerText,
        whiteSpace: getComputedStyle(el).whiteSpace,
        parentWhiteSpace: getComputedStyle(el.parentElement!).whiteSpace,
        dir: el.getAttribute("dir"),
        distinctLines: new Set(tops).size,
      };
    });
    expect(previewRendered.innerText).toBe("North\nSouth\nEast");
    expect(previewRendered.whiteSpace).toBe("pre-line");
    expect(previewRendered.parentWhiteSpace).not.toBe("pre-line");
    expect(previewRendered.dir).toBe("ltr");
    expect(previewRendered.distinctLines).toBe(3);

    // Open with keyboard Enter and verify the remaining line appears once below the summary.
    await summary.focus();
    await summary.press("Enter");
    await expect(details).toHaveAttribute("open", "");
    await expect(summary).toHaveAccessibleName(`Show less ${identifier}`);
    await expect(restBdi).toBeVisible();
    const restRendered = await restBdi.evaluate((el) => ({
      innerText: (el as HTMLElement).innerText,
      whiteSpace: getComputedStyle(el).whiteSpace,
      dir: el.getAttribute("dir"),
    }));
    expect(restRendered).toEqual({ innerText: "West", whiteSpace: "pre-line", dir: "ltr" });
    const fullCellText = await cell.innerText();
    expect(fullCellText.match(/North/g)).toHaveLength(1);
    expect(fullCellText.match(/West/g)).toHaveLength(1);

    // Close again with keyboard Space.
    await summary.press(" ");
    await expect(details).not.toHaveAttribute("open", "");
    await expect(restBdi).toBeHidden();
    await expect(summary).toHaveAccessibleName(`Show more ${identifier}`);
  };

  await expectBoundedFourLines("read");

  await page.getByRole("button", { name: "Edit read", exact: true }).click();
  await expect(page.locator("#permissionIdentifier")).toHaveValue("read");
  await expect(page.locator("#permissionDescription")).toHaveValue("North\nSouth\nEast\nWest");

  await page.locator("#permissionIdentifier").fill("view");
  const validated = page.waitForResponse((r) => new URL(r.url()).pathname === "/admin/resources/validate-permission");
  await page.getByRole("button", { name: "Update permission", exact: true }).click();
  await validated;
  await expect(resourcePermissionRow(page, "view")).toHaveCount(1);
  await expect(resourcePermissionRow(page, "read")).toHaveCount(0);
  await expectBoundedFourLines("view");

  await saveResourcePermissions(page);

  await page.goto(permissionsPage);
  const reloaded = await readLoadedPermissions();
  expect(reloaded).toEqual([
    { id: permissionId, permissionIdentifier: "view", description: originalDescription },
  ]);
  await expectBoundedFourLines("view");
});

test("row descriptions bound to three lines and expand with keyboard, RTL, 100 breaks and narrow widths", async ({ page, resources }) => {
  const resource = await resources.create();
  const permissionsPage = resourceUrl(resource.id, "permissions");
  await page.goto(permissionsPage);

  const threeLineMixed = "Alpha\r\nBeta\rGamma";
  const rtlAfterSplit = "123!\n456!\n789!\nمرحبا بالعالم";
  const tatweelRtlAfterSplit = "1.\n2.\n3.\n\u0640مرحبا";
  const ninetyEightBreaks = "Start" + "\n".repeat(92) + "End";
  const longWordsFourLines =
    "SupercalifragilisticexpialidociousToken\nLine2\nLine3\nAnotherLongUnbrokenWordForReflowCheck";

  // Seed server-rendered rows with mixed endings, RTL-after-split, many breaks and long words.
  const seedStatus = await page.evaluate(
    async ({ url, resourceId, perms }) => {
      const response = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=UTF-8",
          Accept: "application/json",
          "X-Requested-With": "XMLHttpRequest",
        },
        body: JSON.stringify({
          resourceId,
          permissions: perms,
          expectedPermissions: [],
        }),
      });
      return response.status;
    },
    {
      url: permissionsPage,
      resourceId: resource.id,
      perms: [
        { id: -1, permissionIdentifier: "three-srv", description: threeLineMixed },
        { id: -2, permissionIdentifier: "rtl-srv", description: rtlAfterSplit },
        { id: -3, permissionIdentifier: "breaks-srv", description: ninetyEightBreaks },
        { id: -4, permissionIdentifier: "wrap-srv", description: longWordsFourLines },
      ],
    },
  );
  expect(seedStatus).toBe(200);

  await page.goto(permissionsPage);
  // Consume the seed save's flash notice so saving staged rows below waits for its own confirmation.
  await page.reload();
  await expect(page.getByText("Permissions saved.")).toHaveCount(0);

  // Add scripted rows for 3 lines, 4-line RTL-after-split, and leading-tatweel RTL-after-split.
  await addResourcePermission(page, "three-js", "One\nTwo\nThree");
  await addResourcePermission(page, "rtl-js", rtlAfterSplit);
  await addResourcePermission(page, "tatweel-js", tatweelRtlAfterSplit);

  // 3-line rows (server and scripted) show all 3 lines directly with no disclosure.
  for (const [ident, want] of [
    ["three-srv", "Alpha\nBeta\nGamma"],
    ["three-js", "One\nTwo\nThree"],
  ] as const) {
    const cell = resourcePermissionRow(page, ident).locator("td").nth(1);
    await expect(cell.locator("details")).toHaveCount(0);
    const bdi = cell.locator(".row-description bdi");
    await expect(bdi).toBeVisible();
    expect(await bdi.evaluate((el) => (el as HTMLElement).innerText)).toBe(want);
  }

  // RTL across the split (server and scripted): both preview and rest inherit rtl direction,
  // and keyboard focus shows a visible focus ring while Enter/Space toggle the disclosure.
  const expectSplitRtl = async (ident: string, wantRest: string) => {
    const cell = resourcePermissionRow(page, ident).locator("td").nth(1);
    const previewBdi = cell.locator(".row-description-preview bdi");
    const details = cell.locator("details.row-description-details");
    const summary = details.locator("summary.row-description-summary");
    const restBdi = details.locator(".row-description-rest bdi");

    expect(await previewBdi.getAttribute("dir")).toBe("rtl");
    expect(await previewBdi.evaluate((el) => getComputedStyle(el).direction)).toBe("rtl");
    await expect(restBdi).toBeHidden();

    // Reach summary via keyboard Tab so :focus-visible engages and verify visible outline.
    await summary.focus();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Shift+Tab");
    await expect(summary).toBeFocused();
    const focusStyle = await summary.evaluate((el) => {
      const cs = getComputedStyle(el);
      return { outlineStyle: cs.outlineStyle, outlineWidth: parseFloat(cs.outlineWidth) };
    });
    expect(focusStyle.outlineStyle).not.toBe("none");
    expect(focusStyle.outlineWidth).toBeGreaterThanOrEqual(2);

    await page.keyboard.press("Enter");
    await expect(details).toHaveAttribute("open", "");
    await expect(restBdi).toBeVisible();
    expect(await restBdi.getAttribute("dir")).toBe("rtl");
    expect(await restBdi.evaluate((el) => getComputedStyle(el).direction)).toBe("rtl");
    expect(await restBdi.evaluate((el) => (el as HTMLElement).innerText)).toBe(wantRest);

    await page.keyboard.press(" ");
    await expect(details).not.toHaveAttribute("open", "");
    await expect(restBdi).toBeHidden();
  };

  for (const [ident, wantRest] of [
    ["rtl-srv", "مرحبا بالعالم"],
    ["rtl-js", "مرحبا بالعالم"],
    ["tatweel-js", "\u0640مرحبا"],
  ] as const) {
    await expectSplitRtl(ident, wantRest);
  }

  // Saving and reloading keeps rtl on both halves for the leading-tatweel row (matching staged DOM).
  await saveResourcePermissions(page);
  await page.reload();
  await expectSplitRtl("tatweel-js", "\u0640مرحبا");

  // Server-rendered many-breaks row stays compact when collapsed and expands substantially when opened.
  const breaksRow = resourcePermissionRow(page, "breaks-srv");
  const breaksSummary = breaksRow.locator("summary.row-description-summary");
  const collapsedBreaksHeight = (await breaksRow.boundingBox())!.height;
  expect(collapsedBreaksHeight).toBeLessThan(200);
  await breaksSummary.click();
  const expandedBreaksHeight = (await breaksRow.boundingBox())!.height;
  expect(expandedBreaksHeight).toBeGreaterThan(collapsedBreaksHeight + 400);
  await breaksSummary.click();

  // Pure 100 breaks (which normal writes trim) verified through a real-page rendering fixture.
  const hundredBreaksHeights = await page.evaluate(() => {
    const tbody = document.querySelector("#permissionsTable tbody")!;
    const tr = document.createElement("tr");
    tr.id = "hundred-breaks-fixture";
    const td1 = document.createElement("td");
    td1.className = "cell-mono cell-wrap";
    td1.textContent = "hundred-breaks";
    const td2 = document.createElement("td");
    td2.className = "cell-wrap";
    const fn = (window as unknown as { rowDescription: (v: string, r: string) => HTMLElement | null }).rowDescription;
    td2.appendChild(fn("\n".repeat(100), "hundred-breaks")!);
    const td3 = document.createElement("td");
    td3.className = "cell-actions";
    tr.append(td1, td2, td3);
    tbody.appendChild(tr);

    const details = tr.querySelector("details")!;
    const collapsed = tr.getBoundingClientRect().height;
    details.open = true;
    const expanded = tr.getBoundingClientRect().height;
    tr.remove();
    return { collapsed, expanded };
  });
  expect(hundredBreaksHeights.collapsed).toBeLessThan(200);
  expect(hundredBreaksHeights.expanded).toBeGreaterThan(hundredBreaksHeights.collapsed + 400);

  // Narrow phone width: long words wrap cleanly with no horizontal page overflow, both closed and open.
  await page.setViewportSize({ width: 375, height: 812 });
  const wrapCell = resourcePermissionRow(page, "wrap-srv").locator("td").nth(1);
  const wrapSummary = wrapCell.locator("summary.row-description-summary");
  const overflowClosed = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflowClosed).toBeLessThanOrEqual(0);
  await wrapSummary.click();
  await expect(wrapCell.locator(".row-description-rest bdi")).toBeVisible();
  const overflowOpen = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflowOpen).toBeLessThanOrEqual(0);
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
