// A brand's footer links and support contact set in the brand editor (#814), then seen where they are
// drawn: a client's sign-in page in English, in German and in each other built-in language, the error
// page a request through the client is refused with, and the same over a background image, where the
// footer sits on a panel. Each refusal is said at the input it is about, which takes the focus, and
// the form keeps what was typed.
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
      "en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "zh-Hans",
    ]);
    for (const row of [1, 2]) {
      expect(await shownFooterLanguages(page, row), `link ${row + 1} shows no language rows`).toEqual([]);
      expect(await availableFooterLanguages(page, row), `link ${row + 1}'s picker offers every built-in language`).toEqual([
        "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "zh-Hans",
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

// Each refusal of the footer, one at a time, with the input it is said at and its sentence. The links
// are sent in the rows' order with empty rows skipped, so a link after an empty row is refused, and
// drawn again, as Link 1.
const refusals: {
  name: string;
  footer: Parameters<typeof fillBrandFooter>[1];
  input: string;
  says: string;
}[] = [
  { name: "a label with no URL", footer: { footerLinks: [{ label: "Privacy", url: "" }] }, input: "footerLinks-0-url", says: "Link 1 needs a URL." },
  { name: "a URL with no label", footer: { footerLinks: [{ label: "", url: "https://example.com/" }] }, input: "footerLinks-0-label", says: "Link 1 needs a label." },
  {
    name: "an http: URL",
    footer: { footerLinks: [{ label: "Privacy", url: "https://example.com/privacy" }, { label: "Status", url: "http://status.example.com/" }] },
    input: "footerLinks-1-url",
    says: "The URL of link 2 must start with https:// and name a site, with no user name or password.",
  },
  {
    name: "a URL with a user name",
    footer: { footerLinks: [{ label: "Privacy", url: "https://example.com@other.example/" }] },
    input: "footerLinks-0-url",
    says: "The URL of link 1 must start with https:// and name a site, with no user name or password.",
  },
  {
    name: "a label of 41 characters",
    footer: { footerLinks: [{ label: "x".repeat(41), url: "https://example.com/" }] },
    input: "footerLinks-0-label",
    says: "The label of link 1 cannot exceed 40 characters.",
  },
  {
    name: "a language label with angle brackets",
    footer: {
      footerLinks: [
        { label: "Privacy", url: "https://example.com/privacy" },
        { label: "Help", url: "https://example.com/help", labels: { "pt-BR": "<b>Ajuda</b>" } },
      ],
    },
    input: "footerLinks-1-labels-pt-BR",
    says: "The pt-BR label of link 2 cannot contain the characters < or >.",
  },
  {
    name: "a link after an empty row",
    footer: { footerLinks: [{ label: "", url: "" }, { label: "Help", url: "" }] },
    input: "footerLinks-0-url",
    says: "Link 1 needs a URL.",
  },
  { name: "the support address", footer: { supportEmail: "not an address" }, input: "supportEmail", says: "Enter a valid support email address." },
  {
    name: "the support page URL",
    footer: { supportUrl: "http://example.com/support" },
    input: "supportUrl",
    says: "The support page URL must start with https:// and name a site, with no user name or password.",
  },
  {
    name: "the support phone number",
    footer: { supportPhone: "555-0123" },
    input: "supportPhone",
    says: "Enter the support phone number in international format: + and the country code, then the number, at most 15 digits in all, such as +44 20 7946 0958.",
  },
];

test("each footer refusal is said at its input, which takes the focus, and the form keeps what was typed", async ({ page }) => {
  for (const refusal of refusals) {
    await test.step(refusal.name, async () => {
      const name = uniqueIdentifier("brand");
      await page.goto(newBrandUrl);
      await fillBrandForm(page, { name });
      await fillBrandFooter(page, refusal.footer);
      const typed = await readBrandFooterForm(page);
      await page.locator("#btnCreate").click();

      await expect(page).toHaveURL(newBrandUrl);
      await expectFieldRefusal(page, refusal.input, refusal.says);
      // Only the refused input is marked: the preview's samples draw an inert invalid field of
      // their own, so the count is of the form's fields alone.
      await expect(page.locator('.brand-editor > form [aria-invalid="true"]')).toHaveCount(1);
      // What was typed is drawn again: the links in the order they were sent, empty rows last.
      expect(await readBrandFooterForm(page)).toEqual(typed);

      const languageRow = /^footerLinks-(\d)-labels-(.+)$/.exec(refusal.input);
      if (languageRow) {
        const rowIndex = Number(languageRow[1]);
        const tag = languageRow[2];
        await expect(footerLanguageRow(page, rowIndex, tag), "the refused label's row is shown").toBeVisible();
        expect(await shownFooterLanguages(page, rowIndex), "the refused label's row is on view").toEqual([tag]);
        expect(await availableFooterLanguages(page, rowIndex), "the refused language is absent from the picker").not.toContain(tag);
      }
      await page.goto(brandingUrl);
      await expect(page.locator("#brandsTable").getByText(name, { exact: true }), "nothing was created").toHaveCount(0);
    });
  }
});

// A link's label in each built-in language, drawn on a page in that language, the new-tab notice in it
// too; a language with no label of its own takes the fallback (#814 decision 4). English and German
// are the first test's.
const otherLanguages = [
  { tag: "pt-BR", label: "Privacidade", notice: "(abre em uma nova aba)" },
  { tag: "es", label: "Privacidad", notice: "(se abre en una pestaña nueva)" },
  { tag: "fr", label: "Confidentialité", notice: "(s’ouvre dans un nouvel onglet)" },
  { tag: "it", label: "Riservatezza", notice: "(si apre in una nuova scheda)" },
  { tag: "id", label: "Privasi", notice: "(terbuka di tab baru)" },
  { tag: "pl", label: "Prywatność", notice: "(otwiera się w nowej karcie)" },
  { tag: "ru", label: "Конфиденциальность", notice: "(открывается в новой вкладке)" },
  { tag: "ja", label: "プライバシー", notice: "（新しいタブで開きます）" },
  { tag: "zh-Hans", label: "隐私", notice: "（在新标签页中打开）" },
  { tag: "ko", label: "개인정보", notice: "(새 탭에서 열림)" },
  { tag: "hi", label: "गोपनीयता", notice: "(नए टैब में खुलता है)" },
  { tag: "ar", label: "الخصوصية", notice: "(يفتح في علامة تبويب جديدة)" },
];

test("a footer link's label in each other built-in language is drawn on a page in that language, and the fallback where it has none", async ({
  page,
  browser,
  clients,
}) => {
  const { client } = await browserSignInClient(page, clients);
  const name = uniqueIdentifier("brand");
  await page.goto(newBrandUrl);
  await fillBrandForm(page, { name, appearance: "light", theme: "plum" });
  await fillBrandFooter(page, {
    footerLinks: [
      { label: "Privacy", url: "https://example.com/privacy", labels: Object.fromEntries(otherLanguages.map((language) => [language.tag, language.label])) },
      { label: "Status", url: "https://status.example.com/" },
    ],
  });
  await page.locator("#btnCreate").click();
  await expect(page).toHaveURL(brandingUrl);
  const id = await brandIdFromList(page, name);
  try {
    await setClientBrand(page, client.id, { name });
    for (const language of otherLanguages) {
      await test.step(language.tag, async () => {
        const signIn = await openOwnSignIn(browser, client, { ui_locales: language.tag });
        try {
          await expect(signIn.page).toHaveURL(/\/auth\/pwd/);
          await expect(signIn.page.locator("html")).toHaveAttribute("lang", language.tag);
          const footer = await footerOf(signIn.page);
          expect(footer.links.map((link) => link.text)).toEqual([`${language.label} ${language.notice}`, `Status ${language.notice}`]);
        } finally {
          await signIn.context.close();
        }
      });
    }
  } finally {
    if ((await listBrands(page)).some((brand) => brand.id === id)) await deleteBrand(page, id);
  }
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
        "en", "ar", "es", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "zh-Hans",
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
