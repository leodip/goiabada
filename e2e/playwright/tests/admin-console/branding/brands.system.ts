// Settings - Branding (global/default and console-client tests): the default brand marked and not
// deletable, another brand made the default (drawing the console and sign-in pages at once and
// leaving an audit event), the default brand renamed, and the admin console's own client given a
// brand (#812), a custom palette (#815), or a background image with custom CSS (#816) drawn on
// Account and console card pages (and never custom CSS on admin pages, nor a background on Account
// pages), with the account-deleted email in the brand. Runs alone and puts back what it found;
// per-brand create/edit/delete lifecycle lives in editor.spec.ts.
import type { Browser, Page } from "@playwright/test";
import { expect, test } from "../../../lib/fixtures";
import { clientBrandChoice, clientIdFromList, confirmDialog, setClientBrand } from "../../../lib/admin-console";
import {
  brandClientCounts,
  brandUrl,
  brandingUrl,
  createBrand,
  customCssField,
  defaultBrand,
  deleteBrand,
  expectDrawnInPalette,
  expectDrawnInPlumDark,
  expectDrawnInSeededDefault,
  kitFiles,
  listBrands,
  mailLook,
  makeBrandDefault,
  pageBackgrounds as backgrounds,
  pageBrandStylesheets,
  plumCanvas,
  saveBrand,
  uploadInEditor,
  warmBasicPalette,
  withBrand,
  withCustomBrand,
  withDefaultBrandRestored,
  type Appearance,
} from "../../../lib/brands";
import { openSignIn } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { signInToConsole } from "../../../lib/console-user";
import { emailTemplateUrl } from "../../../lib/email-templates";
import { waitForMail } from "../../../lib/mailpit";
import { expectNewestAuditEvent } from "../../../lib/sessions";
import { browserSignInClient } from "../../../lib/test-clients";
import { uniqueIdentifier } from "../../../lib/unique";

// A page drawn in Plum with this appearance: Light and Dark name themselves on the root element and
// keep their colors whatever the device asks, and Automatic names none and follows the device, as the
// color-scheme meta's "light dark" says.
async function expectDrawnInPlum(page: Page, appearance: Appearance) {
  const html = page.locator("html");
  if (appearance === "auto") await expect(html).not.toHaveAttribute("data-theme");
  else await expect(html).toHaveAttribute("data-theme", appearance);
  await expect(page.locator('meta[name="color-scheme"]')).toHaveAttribute("content", appearance === "auto" ? "light dark" : appearance);

  const { onLight, onDark } = await backgrounds(page);
  if (appearance === "auto") {
    expect(onLight, "Automatic draws Plum's light canvas on a light device").toBe(plumCanvas.light);
    expect(onDark, "and its dark canvas on a dark device").toBe(plumCanvas.dark);
  } else {
    expect(onLight, `${appearance} on a light device`).toBe(plumCanvas[appearance]);
    expect(onDark, `${appearance} on a dark device`).toBe(plumCanvas[appearance]);
  }
}

// The sign-in page, as a browser that holds no session sees it.
async function expectSignInDrawnInPlum(browser: Browser, appearance: Appearance) {
  const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  try {
    const signIn = await context.newPage();
    await signIn.goto(`${env.adminUrl}/account/profile`);
    await expect(signIn.locator('input[name="password"]')).toBeVisible();
    expect(new URL(signIn.url()).origin, "the sign-in page is the auth server's").toBe(new URL(env.authUrl).origin);
    await expectDrawnInPlum(signIn, appearance);
  } finally {
    await context.close();
  }
}

test("the default brand is marked, and is not deletable", async ({ page }) => {
  const brands = await listBrands(page);
  const defaults = brands.filter((brand) => brand.isDefault);
  expect(defaults).toHaveLength(1);
  const row = page.locator("#brandsTable tbody tr", { has: page.getByRole("link", { name: defaults[0].name, exact: true }) });
  await expect(row.locator(".tag")).toHaveText("Default");
  await expect(row.getByRole("link", { name: /^Delete/ })).toHaveCount(0);

  // Its delete page says why and offers nothing to delete it with.
  await page.goto(brandUrl(defaults[0].id, "delete"));
  await expect(page.locator(".panel .notice-caution")).toContainText("The default brand cannot be deleted. Make another brand the default first.");
  await expect(page.locator("#btnDelete")).toHaveCount(0);
  await expect(page.locator("#name")).toHaveCount(0);
});

test("another brand made the default draws the console and the sign-in pages in its theme and appearance, and automatic follows the device", async ({
  page,
  browser,
}) => {
  const name = uniqueIdentifier("brand");
  let id: number | undefined;
  try {
    await withDefaultBrandRestored(page, async () => {
      const previous = await defaultBrand(page);
      id = await createBrand(page, { name, appearance: "dark", theme: "plum" });

      // Stored but drawn nowhere while no client uses it and it is not the default.
      await page.goto(brandUrl(id, "edit"));
      expect((await backgrounds(page)).onDark).not.toBe(plumCanvas.dark);

      // Cancel asks nothing more, and changes nothing.
      await page.locator("#btnMakeDefault").click();
      await page.locator("dialog[open]").getByRole("button", { name: "Cancel", exact: true }).click();
      expect((await defaultBrand(page)).id).toBe(previous.id);

      await makeBrandDefault(page, id);
      await expect(page.locator("#btnMakeDefault")).toHaveCount(0);
      await expectNewestAuditEvent(page, "updated_default_brand", {
        brand_id: String(id),
        brand_name: name,
        old_brand_id: String(previous.id),
        old_brand_name: previous.name,
      });
      const brands = await listBrands(page);
      expect(brands.filter((brand) => brand.isDefault).map((brand) => brand.id)).toEqual([id]);
      // The brand that was the default can now be deleted, and the new default cannot.
      await expect(page.locator(`a[href="${new URL(brandUrl(previous.id, "delete")).pathname}"]`)).toHaveCount(1);
      await expect(page.locator(`a[href="${new URL(brandUrl(id, "delete")).pathname}"]`)).toHaveCount(0);

      for (const appearance of ["dark", "light", "auto"] as const) {
        if (appearance !== "dark") await saveBrand(page, id, { appearance });
        await page.goto(brandingUrl);
        await expectDrawnInPlum(page, appearance);
        await expectSignInDrawnInPlum(browser, appearance);
      }
    });
    expect((await defaultBrand(page)).name, "the default brand found is the default again").not.toBe(name);
  } finally {
    if (id !== undefined) await deleteBrand(page, id);
  }
});

test("the admin console's own client given a brand draws the console and its sign-in in it, another client's sign-in keeps the default, and it is put back", async ({
  page,
  browser,
  clients,
}) => {
  const { client: other } = await browserSignInClient(page, clients);
  const consoleClient = await clientIdFromList(page, "admin-console-client");
  const seeded = await defaultBrand(page);
  const onDefault = `Default brand (${seeded.name})`;
  expect(await clientBrandChoice(page, consoleClient), "the console's client starts on the default brand").toBe(onDefault);
  const before = await brandClientCounts(page);

  await withBrand(page, { appearance: "dark", theme: "plum" }, async (brand) => {
    try {
      await setClientBrand(page, consoleClient, brand);

      // The console takes it at once, its own pages and its sign-in.
      await page.goto(brandingUrl);
      await expectDrawnInPlumDark(page, brand.id);
      const signIn = await browser.newContext({ storageState: { cookies: [], origins: [] } });
      const consoleSignIn = await signIn.newPage();
      await consoleSignIn.goto(`${env.adminUrl}/account/profile`);
      await expect(consoleSignIn.locator('input[name="password"]')).toBeVisible();
      expect(new URL(consoleSignIn.url()).origin, "the sign-in page is the auth server's").toBe(new URL(env.authUrl).origin);
      await expectDrawnInPlumDark(consoleSignIn, brand.id);
      await signIn.close();

      // Another client's sign-in keeps the default.
      const elsewhere = await openSignIn(browser, { clientId: other.identifier, scope: "openid" });
      await expect(elsewhere.page).toHaveURL(/\/auth\/pwd/);
      await expectDrawnInSeededDefault(elsewhere.page, seeded.id);
      await elsewhere.context.close();

      // The list counts the console's client under its brand, and no longer under the default.
      const counts = await brandClientCounts(page);
      expect(counts[brand.name]).toBe(1);
      expect(counts[seeded.name]).toBe(before[seeded.name] - 1);
    } finally {
      await setClientBrand(page, consoleClient, "default");
    }

    // Put back: the console is drawn in the default again, and the brand draws no client.
    expect(await clientBrandChoice(page, consoleClient)).toBe(onDefault);
    await page.goto(brandingUrl);
    await expectDrawnInSeededDefault(page, seeded.id);
    const counts = await brandClientCounts(page);
    expect(counts[brand.name]).toBe(0);
    expect(counts[seeded.name]).toBe(before[seeded.name]);
  });
});

test("the admin console's own client given a brand in a custom palette draws the console's admin and Account pages and its sign-in in the palette's colors, and it is put back", async ({
  page,
  browser,
}) => {
  const consoleClient = await clientIdFromList(page, "admin-console-client");
  const seeded = await defaultBrand(page);

  // Automatic, so each scheme a device asks for draws its mode of the palette.
  await withCustomBrand(page, "auto", warmBasicPalette, async (brand) => {
    try {
      await setClientBrand(page, consoleClient, brand);

      // An admin page links the brand's colors-only stylesheet, an Account page its full one, and
      // both are drawn in the palette.
      await page.goto(brandingUrl);
      expect(await pageBrandStylesheets(page)).toEqual([{ brandId: brand.id, kind: "colors" }]);
      await expectDrawnInPalette(page, "light", warmBasicPalette.light);
      await expectDrawnInPalette(page, "dark", warmBasicPalette.dark);
      await page.goto(`${env.adminUrl}/account/profile`);
      expect(await pageBrandStylesheets(page)).toEqual([{ brandId: brand.id, kind: "full" }]);
      await expectDrawnInPalette(page, "light", warmBasicPalette.light);
      await expectDrawnInPalette(page, "dark", warmBasicPalette.dark);

      // The console's sign-in, the auth server's page, too.
      const signIn = await browser.newContext({ storageState: { cookies: [], origins: [] } });
      const consoleSignIn = await signIn.newPage();
      await consoleSignIn.goto(`${env.adminUrl}/account/profile`);
      await expect(consoleSignIn.locator('input[name="password"]')).toBeVisible();
      await expectDrawnInPalette(consoleSignIn, "light", warmBasicPalette.light);
      await expectDrawnInPalette(consoleSignIn, "dark", warmBasicPalette.dark);
      await signIn.close();
    } finally {
      await setClientBrand(page, consoleClient, "default");
    }

    // Put back: the console is drawn in the default again.
    await page.goto(brandingUrl);
    await expectDrawnInSeededDefault(page, seeded.id);
  });
});

// The console's card pages, which link the brand's full stylesheet, as the console's own client's
// brand draws them: the page's name, the background behind the card, and the outline the brand's
// custom CSS draws on the card.
async function consoleCardLook(page: Page) {
  return page.evaluate(() => ({
    dataPage: document.body.dataset.page,
    background: getComputedStyle(document.querySelector(".auth-page")!).backgroundImage,
    outline: getComputedStyle(document.querySelector(".auth-card")!).outlineColor,
  }));
}

// The console's own client given a brand with a background image and custom CSS (#816): Account
// pages draw the CSS (full stylesheet) and no background, admin pages draw neither (colors-only
// stylesheet), and each console card page draws both, with the account-deleted email in the brand.
test("the admin console's own client given a brand with a background and custom CSS draws custom CSS on Account and card pages, not admin pages, and puts it back", async ({
  page,
  browser,
  request,
  users,
}) => {
  const consoleClient = await clientIdFromList(page, "admin-console-client");
  const seeded = await defaultBrand(page);
  const user = await users.create({ emailVerified: true });
  const outlined = "rgb(18, 52, 86)";
  const titleDecoration = () => page.locator(".page-title").first().evaluate((title) => getComputedStyle(title).textDecorationLine);

  await withBrand(page, { appearance: "light", theme: "plum" }, async (brand) => {
    await page.goto(brandUrl(brand.id, "edit"));
    const background = await uploadInEditor(page, "background", kitFiles.background);
    await customCssField(page).fill(
      `.page-title {\n  text-decoration: underline wavy ${outlined};\n}\n.auth-card {\n  outline: 5px solid ${outlined};\n}\n`,
    );
    await page.locator("#btnSave").click();
    await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();
    try {
      await setClientBrand(page, consoleClient, brand);

      // Account page links the full stylesheet and draws the custom CSS; admin page links the
      // colors-only one and never draws it.
      await page.goto(`${env.adminUrl}/account/profile`);
      await expect(page.locator("body")).toHaveAttribute("data-page", "account-profile");
      expect(await pageBrandStylesheets(page)).toEqual([{ brandId: brand.id, kind: "full" }]);
      expect(await titleDecoration(), "an Account page draws the custom CSS").toBe("underline");

      await page.goto(brandingUrl);
      expect(await pageBrandStylesheets(page)).toEqual([{ brandId: brand.id, kind: "colors" }]);
      expect(await titleDecoration(), "an admin page never draws it").toBe("none");

      const want = (dataPage: string) => ({ dataPage, background: `url("${background}")`, outline: outlined });

      // A user who is no administrator, signed in to the console in a browser of their own.
      const { context, page: own } = await signInToConsole(browser, user);
      try {
        // An Account page has no card and no background.
        await expect(own.locator("body")).toHaveAttribute("data-page", "account-profile");
        await expect(own.locator(".auth-page")).toHaveCount(0);
        expect(await own.evaluate(() => getComputedStyle(document.body).backgroundImage), "no background behind an Account page").toBe("none");

        await own.goto(`${env.adminUrl}/`);
        expect(await consoleCardLook(own), "home").toEqual(want("console-home"));
        await own.goto(`${env.adminUrl}/admin/clients`);
        await expect(own).toHaveURL(`${env.adminUrl}/unauthorized?return_to=%2Fadmin%2Fclients`);
        expect(await consoleCardLook(own), "access denied").toEqual(want("console-unauthorized"));
        const missing = await own.goto(`${env.adminUrl}/no-such-page-e2e`);
        expect(missing?.status()).toBe(404);
        expect(await consoleCardLook(own), "not found").toEqual(want("console-not-found"));
        await own.goto(`${env.adminUrl}/auth/logout`);
        await expect(own.getByRole("button", { name: "Sign out", exact: true })).toBeVisible();
        expect(await consoleCardLook(own), "sign out").toEqual(want("console-sign-out"));

        // The user deletes their account: the page saying so is a card page too, and the notice the
        // deletion sends, through the Account API, is drawn in the brand.
        await own.goto(`${env.adminUrl}/account/delete`);
        await own.getByLabel("Password", { exact: true }).fill(user.password);
        await own.getByRole("button", { name: "Delete my account" }).click();
        await confirmDialog(own, "This can't be undone.");
        user.markDeleted();
        await expect(own).toHaveURL(`${env.adminUrl}/account/deleted`);
        expect(await consoleCardLook(own), "account deleted").toEqual(want("account-deleted"));
        const notice = await waitForMail(request, user.email);
        expect(notice.subject).toBe("Your account was deleted");
        expect(mailLook(notice.html), "the console's own client's brand, Plum light").toMatchObject({ canvas: "#f6f4f7", colorScheme: "light" });
      } finally {
        await context.close();
      }
    } finally {
      await setClientBrand(page, consoleClient, "default");
    }

    // Put back: the console is drawn in the default again, its Account pages without the CSS.
    await page.goto(`${env.adminUrl}/account/profile`);
    await expectDrawnInSeededDefault(page, seeded.id);
    expect(await titleDecoration()).toBe("none");
  });
});

test("the default brand renamed is named so wherever the console offers it", async ({ page, clients }) => {
  const client = await clients.create();
  const renamed = uniqueIdentifier("brand");
  await withDefaultBrandRestored(page, async () => {
    const seeded = await defaultBrand(page);
    await saveBrand(page, seeded.id, { name: renamed });
    expect((await defaultBrand(page)).name).toBe(renamed);

    // A client's Brand select, and the email editor's preview, name it as the default brand.
    expect(await clientBrandChoice(page, client.id)).toBe(`Default brand (${renamed})`);
    await page.goto(emailTemplateUrl("password_reset_link", "en"));
    await expect(page.locator("#previewBrand option").first()).toHaveText(`Default brand (${renamed})`);

    // Another brand's delete page names it as where its clients would go.
    await withBrand(page, { appearance: "light", theme: "avocado" }, async (brand) => {
      await setClientBrand(page, client.id, brand);
      await page.goto(brandUrl(brand.id, "delete"));
      await expect(page.locator(".page-lead")).toHaveText(`The brand will be deleted. 1 client uses it. It will move to the default brand, ${renamed}.`);
    });
  });
});
