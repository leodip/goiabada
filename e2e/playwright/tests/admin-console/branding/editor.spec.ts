// The brand editor's lifecycle and form rules on brands of the test's own (#810, #812, #815): a
// brand created, edited and deleted with a refusal shown on its field (moved out of brands.system.ts
// because it touches neither the default brand nor the console's own client), and a custom palette
// saved over with a built-in theme dropped so Custom starts again from that theme's colors.
//
// The brands are the test's own, so no other page changes, and this is an ordinary parallel spec.
import { expectFieldRefusal } from "../../../lib/admin-console";
import {
  brandUrl,
  createBrand,
  deleteBrand,
  fillBrandForm,
  listBrands,
  paletteField,
  readBrand,
  saveBrand,
  submitNewBrand,
  warmBasicPalette,
  withCustomBrand,
} from "../../../lib/brands";
import { expect, test } from "../../../lib/fixtures";
import { uniqueIdentifier } from "../../../lib/unique";

test("a brand is created, edited and deleted, and a refusal is shown on its field", async ({ page }) => {
  const name = uniqueIdentifier("brand");
  let id: number | undefined;
  try {
    // One refusal on the new form proves field refusal, focus, and preserved choices; individual
    // name, duplicate, appearance, theme, and kit rules are held by TestAPIBrands_Refusals and
    // adminsettingshandlers unit tests.
    await submitNewBrand(page, { name: "<b>Brand</b>", appearance: "dark", theme: "plum" });
    await expectFieldRefusal(page, "name", "The name cannot contain the characters < or >.");
    await expect(page.locator("#appearance-dark")).toBeChecked();
    await expect(page.locator("#theme-plum")).toBeChecked();

    id = await createBrand(page, { name, appearance: "dark", theme: "plum" });
    const row = page.locator("#brandsTable tbody tr", { has: page.getByRole("link", { name, exact: true }) });
    await expect(row).toContainText("Dark");
    await expect(row).toContainText("Plum");
    await expect(row.locator(".tag")).toHaveCount(0);

    // Edited: the three fields saved, and the page drawn again with them.
    await saveBrand(page, id, { name: `${name}-2`, appearance: "light", theme: "avocado" });
    expect(await readBrand(page, id)).toEqual({ name: `${name}-2`, appearance: "light", theme: "avocado" });

    // Deleted by typing its name; a mismatch is refused at the field. No client uses it, and the
    // page says so.
    await page.goto(brandUrl(id, "delete"));
    await expect(page.locator(".page-lead")).toHaveText("The brand will be deleted. No client uses it, so no page will change.");
    await page.locator("#name").fill(name);
    await page.locator("#btnDelete").click();
    await expectFieldRefusal(page, "name", "That isn't this brand's name. Type it as shown above.");
    await deleteBrand(page, id);
    id = undefined;
    expect((await listBrands(page)).map((brand) => brand.name)).not.toContain(`${name}-2`);
  } finally {
    if (id !== undefined) await deleteBrand(page, id);
  }
});

test("a custom palette saved over with a built-in theme is gone, and Custom starts again from that theme's colors", async ({ page }) => {
  await withCustomBrand(page, "light", warmBasicPalette, async (brand) => {
    await page.goto(brandUrl(brand.id, "edit"));
    await fillBrandForm(page, { theme: "plum" });
    await page.locator("#btnSave").click();
    await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();

    await page.goto(brandUrl(brand.id, "edit"));
    await expect(page.locator("#theme-plum")).toBeChecked();
    await page.locator("#theme-custom").check();
    await expect(page.locator("#paletteMode-basic")).toBeChecked();
    // Plum's light canvas and brand color, not the palette saved before.
    await expect(paletteField(page, "light", "canvas")).toHaveValue("#f6f4f7");
    await expect(paletteField(page, "light", "brand")).toHaveValue("#7a3aa8");
  });
});
