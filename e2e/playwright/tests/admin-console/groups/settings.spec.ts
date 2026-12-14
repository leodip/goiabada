import { cancelDialog, confirmDialog, expectFieldRefusal, groupUrl, idFromListLink, rowWithCell, saveAndExpectSaved } from "../../../lib/admin-console";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { uniqueIdentifier } from "../../../lib/unique";

const list = `${env.adminUrl}/admin/groups`;
const saved = "Settings saved.";
// What the one confirmation says about a rename.
const renaming = "You're changing the group identifier";

test("the description and include switches are saved, and show on the list", async ({ page, groups }) => {
  const group = await groups.create({ description: "before" });
  await page.goto(groupUrl(group.id, "settings"));
  await expect(page).toHaveTitle(new RegExp(`^Settings – ${group.identifier} – `));
  await expect(page.locator('textarea[name="description"]')).toHaveValue("before");
  await page.locator('textarea[name="description"]').fill("after");
  await page.locator('input[name="includeInAccessToken"]').uncheck();
  await page.locator('input[name="includeInIdToken"]').uncheck();
  // Nothing renamed, so nothing to ask.
  await saveAndExpectSaved(page, saved);

  await page.reload();
  await expect(page.locator('textarea[name="description"]')).toHaveValue("after");
  await expect(page.locator('input[name="includeInAccessToken"]')).not.toBeChecked();
  await expect(page.locator('input[name="includeInIdToken"]')).not.toBeChecked();
  await expect(page.getByText(saved)).toHaveCount(0);

  await page.goto(list);
  const row = rowWithCell(page, group.identifier);
  await expect(row.getByText("after", { exact: true })).toBeVisible();
  // In neither token.
  await expect(row.getByRole("cell").nth(2)).toHaveText("Neither");
});

test("renaming asks first: Cancel keeps the old identifier, Save saves the new one", async ({ page, groups }) => {
  const group = await groups.create();
  const renamed = uniqueIdentifier("g");
  await page.goto(groupUrl(group.id, "settings"));
  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await cancelDialog(page, renaming);
  await page.goto(groupUrl(group.id, "settings"));
  await expect(page.locator("#groupIdentifier")).toHaveValue(group.identifier);

  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(page.getByRole("heading", { level: 1, name: renamed, exact: true })).toBeVisible();

  await page.goto(list);
  await expect(rowWithCell(page, group.identifier)).toHaveCount(0);
  expect(await idFromListLink(page, list, renamed)).toBe(group.id);
});

test("renaming to an invalid identifier is refused", async ({ page, groups }) => {
  const group = await groups.create();
  await page.goto(groupUrl(group.id, "settings"));
  await page.locator("#groupIdentifier").fill("not valid");
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expectFieldRefusal(page, "groupIdentifier", /^Invalid identifier format\./);
  await page.goto(groupUrl(group.id, "settings"));
  await expect(page.locator("#groupIdentifier")).toHaveValue(group.identifier);
});

test("a refused rename is drawn with the stored identifier, and the same rename asks again", async ({ page, groups }) => {
  const group = await groups.create();
  const renamed = uniqueIdentifier("g");
  await page.goto(groupUrl(group.id, "settings"));
  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator('textarea[name="description"]').fill("a <b> tag");
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expectFieldRefusal(page, "description", "The description cannot contain the characters < or >.");
  await page.waitForLoadState();
  await expect(page.getByRole("heading", { level: 1, name: group.identifier, exact: true })).toBeVisible();
  await expect(page).toHaveTitle(new RegExp(`^Settings – ${group.identifier} – `));
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(page.locator('textarea[name="description"]')).toHaveValue("a <b> tag");

  // Still a rename of the stored group, so Save asks again; fixing the description and confirming saves both.
  await page.locator('textarea[name="description"]').fill("Sales\nSupport");
  await page.locator("#btnSave").click();
  await cancelDialog(page, renaming);

  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await page.reload();
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(page.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport");
});

test("multiline group description survives switch toggles, paste, 100-unit boundary, refusal and rename", async ({ page, groups }) => {
  const group = await groups.create({ description: "Sales\nSupport" });
  const renamed = uniqueIdentifier("g");
  await page.goto(groupUrl(group.id, "settings"));

  const description = page.locator('textarea[name="description"]');
  await expect(description).toHaveValue("Sales\nSupport");

  // Toggling a switch without editing the description preserves its line breaks verbatim.
  await page.locator('input[name="includeInIdToken"]').uncheck();
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(description).toHaveValue("Sales\nSupport");
  await expect(page.locator('input[name="includeInIdToken"]')).not.toBeChecked();

  // Enter in the textarea inserts a newline without submitting; pasting a 101-unit multiline draft is refused and keeps the draft.
  await description.click();
  await page.keyboard.press("End");
  await page.keyboard.press("Enter");
  await page.keyboard.type("Ops");
  await expect(page.getByText(saved)).toHaveCount(0);
  await expect(description).toHaveValue("Sales\nSupport\nOps");

  const overLimit = `${"a".repeat(99)}\nb`;
  await description.fill(overLimit);
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "description", "The description cannot exceed a maximum length of 100 characters");
  await expect(description).toHaveValue(overLimit);

  // Correcting to exactly 100 UTF-16 code units with an internal line break saves cleanly, and survives a subsequent rename.
  const exactLimit = `${"a".repeat(98)}\nb`;
  await description.fill(exactLimit);
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(description).toHaveValue(exactLimit);

  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await page.reload();
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(description).toHaveValue(exactLimit);
});
