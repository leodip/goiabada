import { deleteGroup, expectFieldRefusal, idFromListLink, rowWithCell, submitNewGroup } from "../../../lib/admin-console";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { uniqueIdentifier } from "../../../lib/unique";

const list = `${env.adminUrl}/admin/groups`;

// A list row's cells after the first, which holds the identifier with the description beneath it,
// in the list's column order.
function cells(row: ReturnType<typeof rowWithCell>) {
  return {
    members: row.getByRole("cell").nth(1),
    inTokens: row.getByRole("cell").nth(2),
  };
}

test("a group is created with its description and include switches, and listed", async ({ page }) => {
  const identifier = uniqueIdentifier("g");
  await submitNewGroup(page, { identifier: `  ${identifier}  `, description: "  Editors  ", includeInAccessToken: false });
  await expect(page).toHaveURL(list);
  const row = rowWithCell(page, identifier);
  await expect(row.getByText("Editors", { exact: true })).toBeVisible();
  await expect(cells(row).members).toHaveText("0");
  await expect(cells(row).inTokens).toHaveText("ID token");
  await expect(row.getByRole("link", { name: `Delete ${identifier}`, exact: true })).toBeVisible();

  await deleteGroup(page, await idFromListLink(page, list, identifier));
  await expect(rowWithCell(page, identifier)).toHaveCount(0);
});

test("the new group form starts with both include switches on", async ({ page }) => {
  await page.goto(list);
  await page.getByRole("link", { name: "New group", exact: true }).click();
  await expect(page).toHaveURL(`${list}/new`);
  await expect(page.getByRole("heading", { level: 1, name: "New group", exact: true })).toBeVisible();
  await expect(page.locator('input[name="includeInAccessToken"]')).toBeChecked();
  await expect(page.locator('input[name="includeInIdToken"]')).toBeChecked();
});

// Were the switches to come back on, fixing the identifier and pressing Create group again would
// create a group the administrator had kept out of the tokens.
test("an invalid identifier is refused, and the form keeps what was typed and the include switches", async ({ page }) => {
  await submitNewGroup(page, { identifier: "1abc", description: "kept", includeInAccessToken: false, includeInIdToken: false });
  await expect(page).toHaveURL(`${list}/new`);
  await expectFieldRefusal(page, "groupIdentifier", /^Invalid identifier format\./);
  await expect(page.locator("#groupIdentifier")).toHaveValue("1abc");
  await expect(page.locator('textarea[name="description"]')).toHaveValue("kept");
  await expect(page.locator('input[name="includeInAccessToken"]')).not.toBeChecked();
  await expect(page.locator('input[name="includeInIdToken"]')).not.toBeChecked();
});

test("an identifier already in use is refused", async ({ page, groups }) => {
  const existing = await groups.create();
  await submitNewGroup(page, { identifier: existing.identifier });
  await expect(page).toHaveURL(`${list}/new`);
  await expectFieldRefusal(page, "groupIdentifier", "The group identifier is already in use");
  await page.goto(list);
  await expect(rowWithCell(page, existing.identifier)).toHaveCount(1);
});

test("a description with angle brackets is refused", async ({ page }) => {
  const identifier = uniqueIdentifier("g");
  await submitNewGroup(page, { identifier, description: "<b>bold</b>" });
  await expect(page).toHaveURL(`${list}/new`);
  await expectFieldRefusal(page, "description", "The description cannot contain the characters < or >.");
  await page.goto(list);
  await expect(rowWithCell(page, identifier)).toHaveCount(0);
});

test("Enter in the description textarea inserts a line break without submitting, while Enter in the identifier submits", async ({ page }) => {
  const identifier = uniqueIdentifier("g");
  await page.goto(`${list}/new`);
  const description = page.locator('textarea[name="description"]');
  await page.locator("#groupIdentifier").fill(identifier);
  await description.click();
  await page.keyboard.type("Sales");
  await page.keyboard.press("Enter");
  await page.keyboard.type("Support");
  await expect(page).toHaveURL(`${list}/new`);
  await expect(description).toHaveValue("Sales\nSupport");

  await page.locator("#groupIdentifier").focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(list);

  const id = await idFromListLink(page, list, identifier);
  try {
    await page.goto(`${list}/${id}/settings`);
    await expect(page.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport");
  } finally {
    await deleteGroup(page, id);
  }
});
