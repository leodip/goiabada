// A brand's footer links and support contact set in the brand editor (#814), then seen where they are
// drawn: a client's sign-in page in English and in German, the error page a request through the client
// is refused with, and the same over a background image, where the footer sits on a panel. A refusal
// is said at the input it is about, which takes the focus, and the form keeps what was typed. With
// JavaScript off, stored language labels can still be kept, edited and emptied by the form's Save.
//
// The brand is the test's own, given to a client of the test's own, so no other page changes, and
// this is an ordinary parallel spec. The console's own pages, which every console page shares, are
// footer.system.ts's.
import type { Browser, Page } from "@playwright/test";
import { expectFieldRefusal, setClientBrand } from "../../../lib/admin-console";
import {
  availableFooterLanguages,
  brandIdFromList,
  brandUrl,
  brandingUrl,
  type DrawnFooterLink,
  deleteBrand,
  drawnFooter,
  fillBrandFooter,
  fillBrandForm,
  footerLanguageRow,
  kitFiles,
  listBrands,
  newBrandUrl,
  readBrandFooterForm,
  savedNotice,
  shownFooterLanguages,
  uploadInEditor,
  withBrand,
} from "../../../lib/brands";
import { openSignIn } from "../../../lib/browser-sign-in";
import { expect, type TestClient, test } from "../../../lib/fixtures";
import { browserSignInClient } from "../../../lib/test-clients";
import { uniqueIdentifier } from "../../../lib/unique";

const rel = "noopener noreferrer";

// A footer link that opens a new tab, as the page draws it, saying so in the page's language.
const newTab = (text: string, href: string, notice: string): DrawnFooterLink => ({ text: `${text} ${notice}`, href, target: "_blank", rel });

// The client's sign-in in a browser of its own, params added to its authorization request.
async function openOwnSignIn(browser: Browser, client: TestClient, params: Record<string, string> = {}) {
  return openSignIn(browser, { clientId: client.identifier, scope: "openid", params });
}

// The page's footer, which must be drawn as its own landmark straight after main.
async function footerOf(page: Page) {
  await expect(page.getByRole("contentinfo")).toBeVisible();
  const footer = await drawnFooter(page);
  expect(footer, "a footer is drawn").not.toBeNull();
  expect(footer!.afterMain, "the footer is outside main, straight after it").toBe(true);
  return footer!;
}

test("each footer field set in the editor is drawn on a sign-in page in two languages and on an error page, on a panel over a background image", async ({
  page,
  browser,
  clients,
}) => {
  const { client } = await browserSignInClient(page, clients);
  const name = uniqueIdentifier("brand");

  // A new brand: three links, the first with a German and a Portuguese label, and the whole contact,
  // the phone number typed with separators.
  await page.goto(newBrandUrl);
  await fillBrandForm(page, { name, appearance: "light", theme: "plum" });
  await fillBrandFooter(page, {
    footerLinks: [
      { label: "Privacy", url: "https://example.com/privacy", labels: { de: "Datenschutz", "pt-BR": "Privacidade" } },
      { label: "Status", url: "https://status.example.com/" },
      { label: "Acme & Co", url: "https://example.com/" },
    ],
    supportEmail: "help+desk@example.com",
    supportUrl: "https://example.com/support",
    supportPhone: "+1 (415) 555-0123",
  });
  await page.locator("#btnCreate").click();
  await expect(page).toHaveURL(brandingUrl);
  const id = await brandIdFromList(page, name);

  try {
    // The brand's page holds what was saved, the number without its separators, and shows only the
    // languages each link has a label in, with no disclosure anywhere in the form (#956).
    await page.goto(brandUrl(id, "edit"));
    expect(await readBrandFooterForm(page)).toEqual({
      footerLinks: [
        { label: "Privacy", url: "https://example.com/privacy", labels: { de: "Datenschutz", "pt-BR": "Privacidade" } },
        { label: "Status", url: "https://status.example.com/", labels: {} },
        { label: "Acme & Co", url: "https://example.com/", labels: {} },
      ],
      supportEmail: "help+desk@example.com",
      supportUrl: "https://example.com/support",
      supportPhone: "+14155550123",
    });
    await expect(page.locator(".brand-editor > form details")).toHaveCount(0);
    expect(await shownFooterLanguages(page, 0), "link 1 shows only its saved languages").toEqual(["de", "pt-BR"]);
    expect(await availableFooterLanguages(page, 0), "link 1's picker offers the other languages").toEqual([
      "en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans",
    ]);
    for (const row of [1, 2]) {
      expect(await shownFooterLanguages(page, row), `link ${row + 1} shows no language rows`).toEqual([]);
      expect(await availableFooterLanguages(page, row), `link ${row + 1}'s picker offers every built-in language`).toEqual([
        "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
      ]);
    }
    await setClientBrand(page, client.id, { name });

    // English: the links in order, each label the fallback, then "Need help?" with the address, the
    // number and the support page; on the page's background, with no panel.
    const english = await openOwnSignIn(browser, client);
    await expect(english.page).toHaveURL(/\/auth\/pwd/);
    const notice = "(opens in a new tab)";
    let footer = await footerOf(english.page);
    expect(footer.links).toEqual([
      newTab("Privacy", "https://example.com/privacy", notice),
      newTab("Status", "https://status.example.com/", notice),
      newTab("Acme & Co", "https://example.com/", notice),
    ]);
    expect(footer.contact).toBe(`Need help? help+desk@example.com +14155550123 Support page ${notice}`);
    expect(footer.contactLinks).toEqual([
      { text: "help+desk@example.com", href: "mailto:help+desk@example.com", target: null, rel: null },
      { text: "+14155550123", href: "tel:+14155550123", target: null, rel: null },
      newTab("Support page", "https://example.com/support", notice),
    ]);
    expect(footer.panel, "no background image, no panel").toBe(false);
    const card = (await english.page.locator(".auth-card").boundingBox())!;
    const drawn = (await english.page.getByRole("contentinfo").boundingBox())!;
    expect(drawn.y, "the footer is under the card").toBeGreaterThanOrEqual(card.y + card.height);
    await english.context.close();

    // German: the link with a German label takes it, the others their fallback.
    const german = await openOwnSignIn(browser, client, { ui_locales: "de" });
    await expect(german.page).toHaveURL(/\/auth\/pwd/);
    await expect(german.page.locator("html")).toHaveAttribute("lang", "de");
    const deNotice = "(öffnet sich in einem neuen Tab)";
    footer = await footerOf(german.page);
    expect(footer.links.map((link) => link.text)).toEqual([`Datenschutz ${deNotice}`, `Status ${deNotice}`, `Acme & Co ${deNotice}`]);
    expect(footer.contact).toBe(`Brauchen Sie Hilfe? help+desk@example.com +14155550123 Supportseite ${deNotice}`);
    await german.context.close();

    // The error page a request through the client is refused with, its redirect URI not registered, is
    // drawn in the client's brand, its footer under the short card.
    const refused = await openOwnSignIn(browser, client, { redirect_uri: "https://unregistered.example/callback" });
    await expect(refused.page).toHaveURL(/\/auth\/authorize/);
    await expect(refused.page.getByRole("heading", { level: 1, name: "Unable to authorize", exact: true })).toBeVisible();
    footer = await footerOf(refused.page);
    expect(footer.links.map((link) => link.href)).toEqual(["https://example.com/privacy", "https://status.example.com/", "https://example.com/"]);
    expect(footer.contact).toBe(`Need help? help+desk@example.com +14155550123 Support page ${notice}`);
    expect(footer.panel).toBe(false);
    await refused.context.close();

    // A background image saved: the footer is drawn on a panel in the card's color, on the sign-in
    // and on the error page.
    await page.goto(brandUrl(id, "edit"));
    await uploadInEditor(page, "background", kitFiles.background);
    await page.locator("#btnSave").click();
    await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();
    for (const [what, params] of [
      ["the sign-in page", {}],
      ["the error page", { redirect_uri: "https://unregistered.example/callback" }],
    ] as const) {
      const own = await openOwnSignIn(browser, client, params);
      footer = await footerOf(own.page);
      expect(footer.panel, `${what}: on a panel`).toBe(true);
      expect(footer.links, what).toHaveLength(3);
      await own.context.close();
    }
  } finally {
    if ((await listBrands(page)).some((brand) => brand.id === id)) await deleteBrand(page, id);
  }
});

// Each individual footer refusal rule is held in handler_api_brand_footer_test.go,
// api_brand_footer_test.go, and handler_admin_settings_branding_footer_test.go (and a refused
// language row in footer-languages.spec.ts); the browser checks one refusal on its input, with
// focus, single aria-invalid, preserved typed values, and nothing created.
test("a footer refusal is said at its input, which takes the focus, and the form keeps what was typed", async ({ page }) => {
  const name = uniqueIdentifier("brand");
  await page.goto(newBrandUrl);
  await fillBrandForm(page, { name });
  await fillBrandFooter(page, {
    footerLinks: [
      { label: "Privacy", url: "https://example.com/privacy" },
      { label: "Status", url: "http://status.example.com/" },
    ],
    supportEmail: "help@example.com",
  });
  const typed = await readBrandFooterForm(page);
  await page.locator("#btnCreate").click();

  await expect(page).toHaveURL(newBrandUrl);
  await expectFieldRefusal(
    page,
    "footerLinks-1-url",
    "The URL of link 2 must start with https:// and name a site, with no user name or password.",
  );
  // Only the refused input is marked: the preview's samples draw an inert invalid field of
  // their own, so the count is of the form's fields alone.
  await expect(page.locator('.brand-editor > form [aria-invalid="true"]')).toHaveCount(1);
  expect(await readBrandFooterForm(page)).toEqual(typed);

  await page.goto(brandingUrl);
  await expect(page.locator("#brandsTable").getByText(name, { exact: true }), "nothing was created").toHaveCount(0);
});

// With JavaScript off, the server still draws every stored language label on view so the form's own
// Save can keep, edit and empty them (#956 decision 1).
test("with JavaScript off, a brand's stored language labels can be kept, edited and emptied by the form's own Save", async ({
  page,
  context,
  browser,
}) => {
  await withBrand(page, { appearance: "light", theme: "plum" }, async (brand) => {
    await page.goto(brandUrl(brand.id, "edit"));
    await fillBrandFooter(page, {
      footerLinks: [
        {
          label: "Privacy",
          url: "https://example.com/privacy",
          labels: { de: "Datenschutz", fr: "Confidentialité", "pt-BR": "Privacidade" },
        },
      ],
    });
    await page.locator("#btnSave").click();
    await expect(savedNotice(page)).toHaveText("Brand saved.");

    const noScript = await browser.newContext({ storageState: await context.storageState(), javaScriptEnabled: false });
    try {
      const own = await noScript.newPage();
      await own.goto(brandUrl(brand.id, "edit"));
      expect(await shownFooterLanguages(own, 0), "every stored label's row is shown without script").toEqual(["de", "fr", "pt-BR"]);
      await expect(footerLanguageRow(own, 0, "de")).toBeVisible();
      await expect(footerLanguageRow(own, 0, "fr")).toBeVisible();
      await expect(footerLanguageRow(own, 0, "pt-BR")).toBeVisible();

      // Keep de untouched, edit fr, empty pt-BR, and submit with the form's own Save.
      await own.locator("#footerLinks-0-labels-fr").fill("Vie privée");
      await own.locator("#footerLinks-0-labels-pt-BR").fill("");
      await own.locator("#btnSave").click();
      await expect(savedNotice(own)).toHaveText("Brand saved.");

      await own.goto(brandUrl(brand.id, "edit"));
      expect(await shownFooterLanguages(own, 0), "only the kept and edited labels stay shown").toEqual(["de", "fr"]);
      expect(await availableFooterLanguages(own, 0), "the emptied language returns to the picker").toEqual([
        "en", "ar", "es", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
      ]);
      expect(await readBrandFooterForm(own)).toEqual({
        footerLinks: [
          { label: "Privacy", url: "https://example.com/privacy", labels: { de: "Datenschutz", fr: "Vie privée" } },
        ],
        supportEmail: "",
        supportUrl: "",
        supportPhone: "",
      });
    } finally {
      await noScript.close();
    }
  });
});
