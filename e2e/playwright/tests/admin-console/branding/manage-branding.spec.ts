import { grantUserPermission } from "../../../lib/admin-console";
import { brandUrl, brandingUrl, customCssField, fillBrandForm, newBrandUrl, withBrand } from "../../../lib/brands";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

const keptCustomCss = "/* Kept across manage-branding edit */\n.auth-card {\n  outline: 4px solid rgb(18, 52, 86);\n}\n";

test("a person with authserver:manage-branding edits a brand without touching its custom CSS, footer links, or support contact", async ({
  page,
  browser,
  users,
}) => {
  await withBrand(page, { appearance: "light", theme: "plum" }, async (brand) => {
    // Full administrator sets footer links, support contact, and custom CSS on the brand.
    await page.goto(brandUrl(brand.id, "edit"));
    await page.locator("#footerLinks-0-label").fill("Privacy");
    await page.locator("#footerLinks-0-url").fill("https://privacy.example.test");
    await page.locator("#supportEmail").fill("support@example.test");
    await page.locator("#supportUrl").fill("https://support.example.test");
    await page.locator("#supportPhone").fill("+15550100199");
    await customCssField(page).fill(keptCustomCss);
    await page.locator("#btnSave").click();
    await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();

    const designer = await users.create();
    await grantUserPermission(page, designer.id, "authserver", "manage-branding");

    const session = await signInToConsole(browser, designer, "/admin");
    try {
      const designerPage = session.page;

      // /admin lands directly on Branding; no other Settings section or Email templates cross-link is shown.
      await expect(designerPage).toHaveURL(brandingUrl);
      const sidebar = designerPage.locator("#app-sidebar");
      await expect(sidebar.getByRole("link", { name: "Branding", exact: true })).toBeVisible();
      await expect(sidebar.getByRole("link", { name: "General", exact: true })).toHaveCount(0);
      await expect(sidebar.getByRole("link", { name: "Email", exact: true })).toHaveCount(0);
      await expect(designerPage.getByRole("link", { name: "Go to Email templates" })).toHaveCount(0);

      // Edit the brand: visual controls are open, reserved content fields are absent.
      await designerPage.getByRole("link", { name: brand.name, exact: true }).click();
      await expect(designerPage).toHaveURL(brandUrl(brand.id, "edit"));
      await expect(customCssField(designerPage)).toHaveCount(0);
      await expect(designerPage.locator("#footerLinks-0-label")).toHaveCount(0);
      await expect(designerPage.locator("#supportEmail")).toHaveCount(0);
      await expect(designerPage.locator("#supportUrl")).toHaveCount(0);
      await expect(designerPage.locator("#supportPhone")).toHaveCount(0);

      // Change appearance and theme and save.
      await fillBrandForm(designerPage, { appearance: "dark", theme: "blueberry" });
      await designerPage.locator("#btnSave").click();
      await expect(designerPage.getByText("Brand saved.", { exact: true })).toBeVisible();
      await expect(designerPage.locator("#appearance-dark")).toBeChecked();
      await expect(designerPage.locator("#theme-blueberry")).toBeChecked();

      // New brand form also omits reserved content fields.
      await designerPage.goto(newBrandUrl);
      await expect(designerPage).toHaveURL(newBrandUrl);
      await expect(customCssField(designerPage)).toHaveCount(0);
      await expect(designerPage.locator("#footerLinks-0-label")).toHaveCount(0);
      await expect(designerPage.locator("#supportEmail")).toHaveCount(0);

      // Non-branding settings route redirects to /unauthorized.
      await designerPage.goto(`${env.adminUrl}/admin/settings/general`);
      await expect(designerPage).toHaveURL(/\/unauthorized/);
    } finally {
      await session.context.close();
    }

    // Full administrator verifies the visual change took effect and the reserved content fields are untouched.
    await page.goto(brandUrl(brand.id, "edit"));
    await expect(page.locator("#appearance-dark")).toBeChecked();
    await expect(page.locator("#theme-blueberry")).toBeChecked();
    await expect(customCssField(page)).toHaveValue(keptCustomCss);
    await expect(page.locator("#footerLinks-0-label")).toHaveValue("Privacy");
    await expect(page.locator("#footerLinks-0-url")).toHaveValue("https://privacy.example.test");
    await expect(page.locator("#supportEmail")).toHaveValue("support@example.test");
    await expect(page.locator("#supportUrl")).toHaveValue("https://support.example.test");
    await expect(page.locator("#supportPhone")).toHaveValue("+15550100199");
  });
});
