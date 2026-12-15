import {
  clientUrl,
  giveRoleToGroup,
  grantGroupPermission,
  grantUserPermission,
  groupUrl,
  saveAndExpectSaved,
} from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("a person with authserver:manage-clients alone previews holdings, blocks administrative groups, adds, saves, reloads and removes", async ({
  page,
  browser,
  clients,
  groups,
  resources,
  roles,
  users,
}) => {
  const resource = await resources.create({ permissions: ["read"] });
  const role = await roles.create({ description: "Warehouse role" });
  const ordinaryGroup = await groups.create({ description: "Warehouse services" });
  const adminGroup = await groups.create({ description: "Directory readers" });
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  const manager = await users.create();

  await grantGroupPermission(page, ordinaryGroup.id, resource.identifier, "read");
  await giveRoleToGroup(page, role.id, ordinaryGroup.identifier);
  await grantGroupPermission(page, adminGroup.id, "authserver", "read-users");
  await grantUserPermission(page, manager.id, "authserver", "manage-clients");

  const managerSession = await signInToConsole(browser, manager, "/admin");
  try {
    const managerPage = managerSession.page;

    await expect(managerPage).toHaveURL(`${env.adminUrl}/admin/clients`);
    await expect(managerPage.locator("#app-sidebar").getByRole("link", { name: "Groups" })).toHaveCount(0);

    await managerPage.goto(clientUrl(client.id, "groups"));
    const none = managerPage.getByText("Not in any group yet.");
    const select = managerPage.locator("#groupsSelect");
    const addBtn = managerPage.locator("#addGroupBtn");
    const preview = managerPage.locator("#groupPreview");
    const table = managerPage.locator("#groupsTable");

    await expect(none).toBeVisible();

    // Choosing an administrative group previews its holdings and keeps Add disabled with the manage-only notice.
    const adminPreviewLoaded = managerPage.waitForResponse(
      (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${adminGroup.id}/holdings`,
    );
    await select.selectOption(String(adminGroup.id));
    await adminPreviewLoaded;
    await expect(preview).toBeVisible();
    await expect(preview).toContainText("authserver:read-users");
    await expect(managerPage.locator("#groupPreviewBlockedNotice")).toBeVisible();
    await expect(addBtn).toBeDisabled();

    // Choosing an ordinary group previews its direct permission and role, then enables Add.
    const ordinaryPreviewLoaded = managerPage.waitForResponse(
      (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${ordinaryGroup.id}/holdings`,
    );
    await select.selectOption(String(ordinaryGroup.id));
    await ordinaryPreviewLoaded;
    await expect(preview).toContainText(`${resource.identifier}:read`);
    await expect(preview).toContainText(role.identifier);
    await expect(managerPage.locator("#groupPreviewBlockedNotice")).toBeHidden();
    await expect(addBtn).toBeEnabled();

    await addBtn.click();
    await expect(preview).toBeHidden();
    await expect(table).toContainText(ordinaryGroup.identifier);
    await expect(table).toContainText(`${resource.identifier}:read`);
    await expect(table).toContainText(role.identifier);
    await expect(table.locator('a[href*="/admin/groups/"]')).toHaveCount(0);

    await managerPage.locator("#btnSave").click();
    await expect(managerPage.getByText("Groups saved.")).toBeVisible();

    // Reloading shows the saved membership and its holdings without inaccessible group links.
    await managerPage.reload();
    await expect(table).toContainText(ordinaryGroup.identifier);
    await expect(table).toContainText(`${resource.identifier}:read`);
    await expect(table).toContainText(role.identifier);
    await expect(table.locator('a[href*="/admin/groups/"]')).toHaveCount(0);

    // Removing the group and saving restores the empty state.
    await table.getByRole("button", { name: `Remove ${ordinaryGroup.identifier}`, exact: true }).click();
    await managerPage.locator("#btnSave").click();
    await expect(managerPage.getByText("Groups saved.")).toBeVisible();
    await managerPage.reload();
    await expect(none).toBeVisible();
  } finally {
    await managerSession.context.close();
  }
});

test("staged and saved group membership rows bound descriptions to three lines with expandable disclosure", async ({
  page,
  context,
  clients,
  groups,
}) => {
  const shortGroup = await groups.create({ description: "Alpha\nBeta\nGamma" });
  const initialLongDesc = "North warehouse dock\nSouth warehouse dock\nEast overflow bay\nWest extra pallets";
  const refreshedLongDesc = "North\nSouth\nEast\nWest extra";
  const longGroup = await groups.create({ description: initialLongDesc });
  const clearedGroup = await groups.create({ description: "Temporary\nStale note" });
  const rtlGroup = await groups.create({ description: "123!\n456!\n789!\nمرحبا بالعالم" });
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });

  await page.goto(clientUrl(client.id, "groups"));
  const select = page.locator("#groupsSelect");
  const addBtn = page.locator("#addGroupBtn");
  const table = page.locator("#groupsTable");

  // Long multiline group option stays compact on one logical line with ellipsis.
  const longOptionLabel = await select
    .locator(`option[value="${longGroup.id}"]`)
    .evaluate((el) => (el as HTMLOptionElement).label);
  expect(longOptionLabel).toMatch(
    new RegExp(`^${longGroup.identifier} – North warehouse dock South warehouse dock .*…$`),
  );
  expect(longOptionLabel).not.toMatch(/[\r\n]/);

  // Edit longGroup and clear clearedGroup in another tab after this page loaded to verify
  // that the holdings preview refreshes (and clears) the full multiline hint in place.
  const editor = await context.newPage();
  try {
    await editor.goto(groupUrl(longGroup.id, "settings"));
    await editor.locator('textarea[name="description"]').fill(refreshedLongDesc);
    await saveAndExpectSaved(editor, "Settings saved.");

    await editor.goto(groupUrl(clearedGroup.id, "settings"));
    await editor.locator('textarea[name="description"]').fill("");
    await saveAndExpectSaved(editor, "Settings saved.");
  } finally {
    await editor.close();
  }

  // Selecting clearedGroup clears the stale option hint once its refreshed preview arrives.
  const clearedPreviewLoaded = page.waitForResponse(
    (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${clearedGroup.id}/holdings`,
  );
  await select.selectOption(String(clearedGroup.id));
  await clearedPreviewLoaded;
  await expect(page.locator("#groupsSelect-description")).toHaveText("");

  // Selecting longGroup refreshes the live hint with all 4 lines (no disclosure) and clears it on Add.
  const longPreviewLoaded = page.waitForResponse(
    (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${longGroup.id}/holdings`,
  );
  await select.selectOption(String(longGroup.id));
  await longPreviewLoaded;
  const refreshedHint = await page.locator("#groupsSelect-description bdi").evaluate((el) => {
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
  expect(refreshedHint.innerText).toBe(refreshedLongDesc);
  expect(refreshedHint.whiteSpace).toBe("pre-line");
  expect(refreshedHint.parentWhiteSpace).not.toBe("pre-line");
  expect(refreshedHint.distinctLines).toBe(4);
  await expect(page.locator("#groupsSelect-description details")).toHaveCount(0);
  await expect(addBtn).toBeEnabled();
  await addBtn.click();
  await expect(page.locator("#groupsSelect-description")).toHaveText("");

  const stageGroup = async (groupId: number) => {
    const previewLoaded = page.waitForResponse(
      (r) => new URL(r.url()).pathname === `/admin/clients/${client.id}/groups/${groupId}/holdings`,
    );
    await select.selectOption(String(groupId));
    await previewLoaded;
    await expect(addBtn).toBeEnabled();
    await addBtn.click();
  };

  await stageGroup(shortGroup.id);
  await stageGroup(rtlGroup.id);

  const verifyRows = async () => {
    const shortRow = table.locator("tbody tr", { hasText: shortGroup.identifier });
    await expect(shortRow).toHaveCount(1);
    await expect(shortRow.locator(".cell-secondary")).toHaveCount(0);
    await expect(shortRow.locator("details")).toHaveCount(0);
    expect(
      await shortRow.locator(".row-description bdi").evaluate((el) => (el as HTMLElement).innerText),
    ).toBe("Alpha\nBeta\nGamma");

    const longRow = table.locator("tbody tr", { hasText: longGroup.identifier });
    await expect(longRow).toHaveCount(1);
    await expect(longRow.locator(".cell-secondary")).toHaveCount(0);
    const longPreview = longRow.locator(".row-description-preview bdi");
    const longDetails = longRow.locator("details.row-description-details");
    const longSummary = longDetails.locator("summary.row-description-summary");
    const longRest = longDetails.locator(".row-description-rest bdi");
    await expect(longDetails).not.toHaveAttribute("open", "");
    await expect(longRest).toBeHidden();
    await expect(longSummary).toHaveAccessibleName(`Show more ${longGroup.identifier}`);
    expect(await longPreview.evaluate((el) => (el as HTMLElement).innerText)).toBe("North\nSouth\nEast");
    expect(await longPreview.getAttribute("dir")).toBe("ltr");

    await longSummary.focus();
    await longSummary.press("Enter");
    await expect(longDetails).toHaveAttribute("open", "");
    await expect(longSummary).toHaveAccessibleName(`Show less ${longGroup.identifier}`);
    await expect(longRest).toBeVisible();
    expect(await longRest.evaluate((el) => (el as HTMLElement).innerText)).toBe("West extra");
    expect(await longRest.getAttribute("dir")).toBe("ltr");
    await longSummary.press(" ");
    await expect(longDetails).not.toHaveAttribute("open", "");
    await expect(longRest).toBeHidden();

    const rtlRow = table.locator("tbody tr", { hasText: rtlGroup.identifier });
    await expect(rtlRow).toHaveCount(1);
    const rtlPreview = rtlRow.locator(".row-description-preview bdi");
    const rtlDetails = rtlRow.locator("details.row-description-details");
    const rtlSummary = rtlDetails.locator("summary.row-description-summary");
    const rtlRest = rtlDetails.locator(".row-description-rest bdi");
    expect(await rtlPreview.getAttribute("dir")).toBe("rtl");
    expect(await rtlPreview.evaluate((el) => getComputedStyle(el).direction)).toBe("rtl");
    await rtlSummary.click();
    await expect(rtlRest).toBeVisible();
    expect(await rtlRest.getAttribute("dir")).toBe("rtl");
    expect(await rtlRest.evaluate((el) => getComputedStyle(el).direction)).toBe("rtl");
    expect(await rtlRest.evaluate((el) => (el as HTMLElement).innerText)).toBe("مرحبا بالعالم");
    await rtlSummary.click();
    await expect(rtlDetails).not.toHaveAttribute("open", "");
  };

  // Verify dynamically staged rows before saving.
  await verifyRows();

  // Save and reload, then verify the server-rendered rows match.
  await page.locator("#btnSave").click();
  await expect(page.getByText("Groups saved.")).toBeVisible();
  await page.reload();
  await verifyRows();
});
