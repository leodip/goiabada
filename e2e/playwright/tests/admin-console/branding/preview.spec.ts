// The brand editor's preview (#811): beside the form, a sample of a sign-in page drawn in the theme and
// appearance the form holds, before anything is saved. The appearance decides what it shows: Light and
// Dark their one sample with no switch, Automatic the sample the Light/Dark switch names, starting on
// Light. The Appearance cards' swatches follow the chosen theme too. The sample is an illustration: it
// cannot be focused, assistive technology skips it, and the page says in text what it shows. Beside
// the form, the whole preview stays on screen as the page scrolls, at 1440×900 and 1280×800.
// The sample takes the brand's corners and font family as they are picked too (#813), and a refused
// choice is marked at its field; and the kit's files as they are uploaded, the whole preview fitting
// those desktop sizes with a logo, a background and a font in it. The font is checked by the family the
// sample asks for, not by how its letters look: the headless browsers have almost none of the
// families' fonts. The sample draws the brand's footer under its card as its fields are typed (#814),
// and the whole preview still fits those desktop sizes with three links and the whole contact in it.
//
// On Custom (#815 decision 6) the sample is drawn in the Colors section's fields, each color at once as
// it is typed, the preview switching to the edited field's mode, and the colors a basic palette works
// out once the console's check route answers; a built-in theme still asks nothing. The whole preview
// fits those desktop sizes with the Colors section open, in Basic and in Advanced.
//
// The preview's second view, Messages (#815 decision 10), is picked by the switch named "Show" on the
// heading line, under every appearance and for every theme: in the sample shown it replaces the sign-in
// card, and is no taller. It draws the positive, caution and note notices, a row link hovered, a selected
// item, a focused field and the buttons at rest and hovered, each status color as it is typed on Custom,
// and between them the two views draw all 23 colors of a mode. Every fit above holds in either view.
//
// Everything here is on the New brand page and nothing is saved, or on a brand of the test's own that no
// client uses, so this is an ordinary parallel spec.
// A browser restores the form after Back without firing a change, each engine in its own way, so this
// file runs in Chromium, Firefox and WebKit (playwright.config.ts, #811 decision 5): the sample, and on
// a custom brand the list of failing pairs (#815 decisions 8 and 9), follow the form as it was restored.
// The 60 per-language Custom and full-footer fits carry @chromium-only (#1057 decision 1); the four
// all-language fits and every other test here stay in all three engines.
import type { Page } from "@playwright/test";
import { expectFieldRefusal } from "../../../lib/admin-console";
import {
  addFooterLanguage,
  appearanceSwatchFills,
  brandIdFromList,
  brandPreview,
  brandUrl,
  brandingUrl,
  deleteBrand,
  expectPreviewDrawn,
  fillBrandFooter,
  fillBrandForm,
  firstFontOf,
  footerLanguageRemoveButton,
  kitFiles,
  newBrandUrl,
  paletteField,
  paletteTokens,
  paletteWarningItems,
  paletteWarningsCount,
  pickInEditor,
  previewSample,
  previewSwitch,
  previewView,
  previewViewSwitch,
  readBrandKitChoices,
  sampleColors,
  sampleFooter,
  sampleKit,
  sampleShape,
  sampleToken,
  switchPreviewTo,
  switchPreviewViewTo,
  uploadInEditor,
  uploadKit,
  withCustomBrand,
  type Appearance,
  type BrandFooter,
  type Corners,
  type FontFamily,
  type PreviewMode,
  type PreviewView,
  type SampleColors,
} from "../../../lib/brands";
import { expect, test } from "../../../lib/fixtures";
import { expectAfter } from "../../../lib/reading-direction";
import { uniqueIdentifier } from "../../../lib/unique";

// The colors a sample in each theme and mode is drawn in, from the palettes approved for #810, as a
// browser reports a computed color: the canvas, the card's surface, the primary button and its text,
// the invalid field's border, and the danger notice's background and text.
const lightStatus = { danger: "rgb(180, 35, 24)", dangerSoft: "rgb(253, 236, 235)", dangerInk: "rgb(143, 28, 19)" };
const darkStatus = { danger: "rgb(255, 143, 133)", dangerSoft: "rgb(58, 23, 20)", dangerInk: "rgb(255, 180, 171)" };
const approved: Record<string, Record<PreviewMode, SampleColors>> = {
  blueberry: {
    light: { canvas: "rgb(244, 245, 247)", surface: "rgb(255, 255, 255)", brand: "rgb(36, 86, 196)", onBrand: "rgb(255, 255, 255)", ...lightStatus, colorScheme: "light" },
    dark: { canvas: "rgb(15, 18, 23)", surface: "rgb(23, 27, 34)", brand: "rgb(138, 180, 255)", onBrand: "rgb(11, 26, 51)", ...darkStatus, colorScheme: "dark" },
  },
  plum: {
    light: { canvas: "rgb(246, 244, 247)", surface: "rgb(255, 255, 255)", brand: "rgb(122, 58, 168)", onBrand: "rgb(255, 255, 255)", ...lightStatus, colorScheme: "light" },
    dark: { canvas: "rgb(18, 15, 21)", surface: "rgb(26, 22, 31)", brand: "rgb(205, 164, 240)", onBrand: "rgb(42, 15, 64)", ...darkStatus, colorScheme: "dark" },
  },
  guava: {
    light: { canvas: "rgb(248, 244, 246)", surface: "rgb(255, 255, 255)", brand: "rgb(176, 32, 106)", onBrand: "rgb(255, 255, 255)", ...lightStatus, colorScheme: "light" },
    dark: { canvas: "rgb(21, 16, 18)", surface: "rgb(29, 23, 26)", brand: "rgb(255, 156, 203)", onBrand: "rgb(61, 10, 36)", ...darkStatus, colorScheme: "dark" },
  },
  "high-contrast": {
    light: {
      canvas: "rgb(255, 255, 255)",
      surface: "rgb(255, 255, 255)",
      brand: "rgb(0, 55, 166)",
      onBrand: "rgb(255, 255, 255)",
      danger: "rgb(163, 0, 0)",
      dangerSoft: "rgb(255, 229, 229)",
      dangerInk: "rgb(122, 0, 0)",
      colorScheme: "light",
    },
    dark: {
      canvas: "rgb(0, 0, 0)",
      surface: "rgb(0, 0, 0)",
      brand: "rgb(158, 197, 255)",
      onBrand: "rgb(0, 0, 0)",
      danger: "rgb(255, 157, 148)",
      dangerSoft: "rgb(61, 15, 11)",
      dangerInk: "rgb(255, 192, 186)",
      colorScheme: "dark",
    },
  },
};

// The canvas and brand of the same palettes, as the swatches' shapes carry them.
const approvedFills: Record<string, Record<PreviewMode, { canvas: string; brand: string }>> = {
  blueberry: { light: { canvas: "#f4f5f7", brand: "#2456c4" }, dark: { canvas: "#0f1217", brand: "#8ab4ff" } },
  plum: { light: { canvas: "#f6f4f7", brand: "#7a3aa8" }, dark: { canvas: "#120f15", brand: "#cda4f0" } },
  "high-contrast": { light: { canvas: "#ffffff", brand: "#0037a6" }, dark: { canvas: "#000000", brand: "#9ec5ff" } },
};

// The console is drawn in its own default brand, the seeded one, automatic on Blueberry, whatever the
// sample shows: its page background and its Create button in the device's scheme.
const consoleColors = {
  light: { background: "rgb(244, 245, 247)", create: "rgb(36, 86, 196)" },
  dark: { background: "rgb(15, 18, 23)", create: "rgb(138, 180, 255)" },
};

// The radii a sample's card, fields, buttons and danger notice are drawn with under each corner shape,
// as a browser reports them: rounded is ui.css's own 0.75rem and 0.5rem; square rounds nothing; pill
// rounds a field and a button fully, the card to 1.5rem, and a box that may hold several lines, the
// notice, no further than 1rem.
const cornerShapes: Record<Corners, { card: string; control: string; button: string; notice: string }> = {
  square: { card: "0px", control: "0px", button: "0px", notice: "0px" },
  rounded: { card: "12px", control: "8px", button: "8px", notice: "8px" },
  pill: { card: "24px", control: "9999px", button: "9999px", notice: "16px" },
};

// The font each family asks for first: the first of its list, the uploaded font's own family name
// followed by System UI's list, and System UI's the console's own.
const firstFonts: Record<FontFamily, string> = {
  "system-ui": "-apple-system",
  humanist: "Seravek",
  geometric: "Avenir",
  serif: "Charter",
  "neo-grotesque": "Inter",
  rounded: "ui-rounded",
  uploaded: "brand-font",
};

const notes = {
  auto: "Visitors see it light or dark, following their device.",
  light: "This brand is always light.",
  dark: "This brand is always dark.",
};

// Opens the New brand page on a device asking for this scheme, with reduced motion, so no color
// transition is caught half way.
async function openNewBrand(page: Page, colorScheme: PreviewMode) {
  await page.emulateMedia({ colorScheme, reducedMotion: "reduce" });
  await page.goto(newBrandUrl);
  await expect(page.locator("#appearance-auto")).toBeChecked();
  await expect(page.locator("#theme-blueberry")).toBeChecked();
}

// The preview shows the one sample of this mode, drawn in the theme's approved colors.
async function expectSampleShown(page: Page, theme: string, mode: PreviewMode) {
  const other: PreviewMode = mode === "light" ? "dark" : "light";
  await expect(previewSample(page, mode)).toBeVisible();
  await expect(previewSample(page, other)).toBeHidden();
  expect(await sampleColors(previewSample(page, mode)), `the ${mode} sample in ${theme}`).toEqual(approved[theme][mode]);
}

// What the preview shows for an appearance: the switch under Automatic alone, and the one sentence
// saying which modes visitors get.
async function expectPreviewFor(page: Page, appearance: Appearance) {
  if (appearance === "auto") await expect(previewSwitch(page)).toBeVisible();
  else await expect(previewSwitch(page)).toBeHidden();
  for (const [shown, text] of Object.entries(notes)) {
    const note = brandPreview(page).getByText(text, { exact: true });
    if (shown === appearance) await expect(note).toBeVisible();
    else await expect(note).toBeHidden();
  }
}

// The sample of this mode is drawn with these corners and this family.
async function expectSampleShape(page: Page, mode: PreviewMode, corners: Corners, font: FontFamily) {
  expect(await sampleShape(previewSample(page, mode)), `the ${mode} sample, ${corners} in ${font}`).toEqual({
    ...cornerShapes[corners],
    firstFont: firstFonts[font],
  });
}

// The console around the sample keeps its own corners and font, whatever the sample shows.
async function expectConsoleShape(page: Page) {
  await expect(page.locator("#btnCreate"), "the console's Create button").toHaveCSS("border-top-left-radius", "8px");
  await expect(page.locator("#name"), "the console's Name field").toHaveCSS("border-top-left-radius", "8px");
  expect(firstFontOf(await page.locator("#name").evaluate((field) => getComputedStyle(field).fontFamily)), "the console's font").toBe("-apple-system");
}

async function expectConsoleColors(page: Page, colorScheme: PreviewMode) {
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), "the console's page background").toBe(consoleColors[colorScheme].background);
  await expect(page.locator("#btnCreate")).toHaveCSS("background-color", consoleColors[colorScheme].create);
}

for (const colorScheme of ["light", "dark"] as const) {
  test(`on a ${colorScheme} device, the sample takes the chosen theme's colors, light and under the switch dark, and the console around it keeps its own`, async ({ page }) => {
    await openNewBrand(page, colorScheme);
    // Automatic starts on Light, whatever the device asks.
    await expectPreviewFor(page, "auto");
    await expect(previewSwitch(page).getByRole("radio", { name: "Light", exact: true })).toBeChecked();
    await expectSampleShown(page, "blueberry", "light");

    for (const theme of ["plum", "high-contrast"]) {
      await fillBrandForm(page, { theme });
      await switchPreviewTo(page, "light");
      await expectSampleShown(page, theme, "light");
      await switchPreviewTo(page, "dark");
      await expectSampleShown(page, theme, "dark");
      await expectConsoleColors(page, colorScheme);
    }
  });
}

test("the appearance decides the preview: Light and Dark their one sample and no switch, Automatic the switch, operable by keyboard", async ({ page }) => {
  await openNewBrand(page, "light");
  await fillBrandForm(page, { theme: "plum" });

  await fillBrandForm(page, { appearance: "dark" });
  await expectPreviewFor(page, "dark");
  await expectSampleShown(page, "plum", "dark");

  await fillBrandForm(page, { appearance: "light" });
  await expectPreviewFor(page, "light");
  await expectSampleShown(page, "plum", "light");

  // Back on Automatic the switch is there again, and its arrow keys move it, as any radio group's do.
  await fillBrandForm(page, { appearance: "auto" });
  await expectPreviewFor(page, "auto");
  await expectSampleShown(page, "plum", "light");
  const light = previewSwitch(page).getByRole("radio", { name: "Light", exact: true });
  const dark = previewSwitch(page).getByRole("radio", { name: "Dark", exact: true });
  await light.focus();
  await page.keyboard.press("ArrowDown");
  await expect(dark).toBeFocused();
  await expect(dark).toBeChecked();
  await expectSampleShown(page, "plum", "dark");
  await page.keyboard.press("ArrowUp");
  await expect(light).toBeChecked();
  await expectSampleShown(page, "plum", "light");
});

test("the Appearance cards' swatches take the chosen theme, and each theme card keeps its own", async ({ page }) => {
  await openNewBrand(page, "light");
  const drawnIn = (theme: string) => ({
    auto: [approvedFills[theme].light, approvedFills[theme].dark],
    light: [approvedFills[theme].light],
    dark: [approvedFills[theme].dark],
  });
  expect(await appearanceSwatchFills(page), "drawn in Blueberry, the form's theme").toEqual(drawnIn("blueberry"));
  for (const theme of ["plum", "high-contrast", "blueberry"]) {
    await fillBrandForm(page, { theme });
    expect(await appearanceSwatchFills(page), `drawn in ${theme}`).toEqual(drawnIn(theme));
  }

  await fillBrandForm(page, { theme: "plum" });
  const blueberryCard = page.locator("label.option-card", { has: page.locator("#theme-blueberry") });
  const fills = await blueberryCard.locator('[data-fill="canvas"]').evaluateAll((shapes) => shapes.map((shape) => shape.getAttribute("fill")));
  expect(fills, "Blueberry's card shows Blueberry, light and dark").toEqual(["#f4f5f7", "#0f1217"]);
});

test("after leaving the page and coming Back, the sample matches the form as the browser restored it", async ({ page }) => {
  await openNewBrand(page, "light");
  await fillBrandForm(page, { theme: "guava" });
  await switchPreviewTo(page, "dark");
  await expectSampleShown(page, "guava", "dark");

  await page.locator(".page-eyebrow").getByRole("link", { name: "Branding", exact: true }).click();
  await expect(page).toHaveURL(brandingUrl);
  await page.goBack();
  await expect(page).toHaveURL(newBrandUrl);

  // Each engine restores the form its own way, or not at all: whatever it holds, the sample is drawn
  // from it.
  const restored = await page.evaluate(() => ({
    appearance: document.querySelector<HTMLInputElement>('input[name="appearance"]:checked')?.value ?? "auto",
    theme: document.querySelector<HTMLInputElement>('input[name="theme"]:checked')?.value ?? "",
    mode: document.querySelector<HTMLInputElement>('input[name="brandPreviewMode"]:checked')?.value ?? "light",
  }));
  test.info().annotations.push({ type: "restored form", description: JSON.stringify(restored) });
  expect(Object.keys(approved), "the restored theme is one this test knows the colors of").toContain(restored.theme);
  const mode = (restored.appearance === "auto" ? restored.mode : restored.appearance) as PreviewMode;
  await expectPreviewFor(page, restored.appearance as Appearance);
  await expectSampleShown(page, restored.theme, mode);
});

test("after leaving a custom brand's page and coming Back, its list of failing pairs is the restored appearance's", async ({ page }) => {
  // The probe's mid-gray brand color in light (#815), failing six light pairs, and Blueberry's own dark
  // colors, failing none.
  const palette = {
    mode: "basic" as const,
    light: { canvas: "#f4f4f4", surface: "#ffffff", ink: "#222222", brand: "#777777" },
    dark: { canvas: "#0f1217", surface: "#171b22", ink: "#e6e8ec", brand: "#8ab4ff" },
  };
  const sixLightPairs = "6 pairs are below their minimum. Text and boundaries drawn in them do not meet WCAG 2.2 level AA contrast.";
  const none = "Every pair meets its minimum.";
  await withCustomBrand(page, "auto", palette, async (brand) => {
    await page.goto(brandUrl(brand.id, "edit"));
    await expect(paletteWarningsCount(page)).toHaveText(sixLightPairs);
    await fillBrandForm(page, { appearance: "dark" });
    await expect(paletteWarningsCount(page)).toHaveText(none);

    await page.locator(".page-eyebrow").getByRole("link", { name: "Branding", exact: true }).click();
    await expect(page).toHaveURL(brandingUrl);
    await page.goBack();
    await expect(page).toHaveURL(brandUrl(brand.id, "edit"));

    // Each engine restores the form its own way, or not at all: whatever appearance it holds, the
    // list is that appearance's.
    const appearance = await page.evaluate(
      () => document.querySelector<HTMLInputElement>('input[name="appearance"]:checked')?.value ?? "auto",
    );
    test.info().annotations.push({ type: "restored appearance", description: appearance });
    if (appearance === "dark") {
      await expect(paletteWarningsCount(page)).toHaveText(none);
      await expect(paletteWarningItems(page)).toHaveCount(0);
    } else {
      await expect(paletteWarningsCount(page)).toHaveText(sixLightPairs);
      await expect(paletteWarningItems(page).filter({ hasText: /^Light:/ })).toHaveCount(6);
    }
  });
});

test("picking a theme, an appearance, a mode or a kit choice sends no request", async ({ page }) => {
  await openNewBrand(page, "light");
  await page.waitForLoadState("load");
  const sent: string[] = [];
  page.on("request", (request) => {
    if (!new URL(request.url()).pathname.startsWith("/static/favicon/")) sent.push(`${request.method()} ${request.url()}`);
  });

  await fillBrandForm(page, { theme: "plum" });
  await switchPreviewTo(page, "dark");
  await fillBrandForm(page, { appearance: "light", theme: "high-contrast" });
  await fillBrandForm(page, { appearance: "dark" });
  await fillBrandForm(page, { corners: "pill", font: "serif", backgroundFit: "tile", hideAppName: true });
  await fillBrandForm(page, { font: "uploaded" });
  await expectSampleShown(page, "high-contrast", "dark");
  await expectSampleShape(page, "dark", "pill", "uploaded");
  expect(sent, "the requests sent while the form changed").toEqual([]);
});

// The view switch (#815 decision 10): there under every appearance, on a built-in theme and on Custom,
// starting on Sign-in; Messages shows the Messages card in place of the sign-in card and its footer, in
// the sample of the mode shown; and its arrow keys move it, as any radio group's do.
test("the view switch shows the Messages card in place of the sign-in card, under every appearance and theme, operable by keyboard", async ({ page }) => {
  await openNewBrand(page, "light");
  await fillBrandFooter(page, { supportEmail: "help@example.com" });
  const signin = previewViewSwitch(page).getByRole("radio", { name: "Sign-in", exact: true });
  const messages = previewViewSwitch(page).getByRole("radio", { name: "Messages", exact: true });
  await expect(signin).toBeChecked();
  await expect(previewView(page, "light", "signin")).toBeVisible();
  await expect(previewView(page, "light", "messages")).toBeHidden();
  await expect(previewSample(page, "light").locator("[data-brand-sample-footer]")).toBeVisible();

  await signin.focus();
  await page.keyboard.press("ArrowDown");
  await expect(messages).toBeFocused();
  await expect(messages).toBeChecked();
  const sample = previewSample(page, "light");
  await expect(previewView(page, "light", "messages")).toBeVisible();
  await expect(previewView(page, "light", "signin")).toBeHidden();
  await expect(sample.locator("[data-brand-sample-footer]"), "no footer under the Messages card").toBeHidden();
  for (const text of ["Your changes were saved.", "Change it", "Read them", "Your account", "Profile, email and password", "Sessions", "alex@example.com"]) {
    await expect(previewView(page, "light", "messages").getByText(text, { exact: true }), text).toBeVisible();
  }
  // The caution and the note each end in a link, in the same line as their sentence.
  await expect(previewView(page, "light", "messages").locator(".notice-caution p")).toHaveText("Your password expires soon. Change it");
  await expect(previewView(page, "light", "messages").locator(".notice-note p")).toHaveText("The terms of service have changed. Read them");
  await expect(previewView(page, "light", "messages").getByText("Save", { exact: true })).toHaveCount(2);
  await expect(previewView(page, "light", "messages").getByText("Delete", { exact: true })).toHaveCount(2);

  for (const [values, mode] of [
    [{ appearance: "dark", theme: "plum" }, "dark"],
    [{ appearance: "light" }, "light"],
    [{ appearance: "auto", theme: "custom" }, "light"],
  ] as const) {
    await fillBrandForm(page, values);
    await expect(previewViewSwitch(page), `the view switch under ${JSON.stringify(values)}`).toBeVisible();
    await expect(previewView(page, mode, "messages")).toBeVisible();
    await expect(previewView(page, mode, "signin")).toBeHidden();
  }
  await switchPreviewTo(page, "dark");
  await expect(previewView(page, "dark", "messages"), "a mode picked keeps the view").toBeVisible();

  await messages.focus();
  await page.keyboard.press("ArrowUp");
  await expect(signin).toBeChecked();
  await expect(previewView(page, "dark", "signin")).toBeVisible();
  await expect(previewView(page, "dark", "messages")).toBeHidden();
});

// Where each status color is drawn: the Messages card's notices and danger buttons, at rest and hovered,
// and the sign-in card's danger notice, as the browser reports the property.
const statusComponents: Record<string, { view: PreviewView; selector: string; property: "background-color" | "color" }> = {
  danger: { view: "messages", selector: ".button-danger:not(.brand-sample-hover)", property: "background-color" },
  "danger-strong": { view: "messages", selector: ".button-danger.brand-sample-hover", property: "background-color" },
  "on-danger": { view: "messages", selector: ".button-danger", property: "color" },
  "danger-soft": { view: "signin", selector: ".notice-danger", property: "background-color" },
  "danger-ink": { view: "signin", selector: ".notice-danger", property: "color" },
  "positive-soft": { view: "messages", selector: ".notice-positive", property: "background-color" },
  "positive-ink": { view: "messages", selector: ".notice-positive", property: "color" },
  "caution-soft": { view: "messages", selector: ".notice-caution", property: "background-color" },
  "caution-ink": { view: "messages", selector: ".notice-caution", property: "color" },
  "note-soft": { view: "messages", selector: ".notice-note", property: "background-color" },
  "note-ink": { view: "messages", selector: ".notice-note", property: "color" },
};

// rgbOf is a #rrggbb color as a browser reports a computed one.
function rgbOf(hex: string): string {
  const [r, g, b] = [1, 3, 5].map((at) => parseInt(hex.slice(at, at + 2), 16));
  return `rgb(${r}, ${g}, ${b})`;
}

test("on Custom each status color is drawn by its component as it is typed, in the view that shows it", async ({ page }) => {
  await openNewBrand(page, "light");
  await page.locator("#theme-custom").check();
  await page.locator("#paletteMode-advanced").check();
  for (const mode of ["light", "dark"] as const) {
    for (const [index, [token, where]] of Object.entries(statusComponents).entries()) {
      const value = `#${mode === "light" ? "5a" : "6b"}${(index * 16 + 7).toString(16).padStart(2, "0")}${mode === "light" ? "3c" : "4d"}`;
      await switchPreviewViewTo(page, where.view);
      await paletteField(page, mode, token).fill(value);
      await expect(previewView(page, mode, where.view), `the ${mode} sample's ${where.view} view after ${token}`).toBeVisible();
      await expect(previewView(page, mode, where.view).locator(where.selector).first(), `${mode} ${token}`).toHaveCSS(where.property, rgbOf(value));
    }
  }
});

// Between them the two views draw every one of a mode's 23 colors on a page component (#815 decision 10):
// each token given a color no other has, every color the shown view's visible elements are drawn in is
// gathered, text in its color, a box in its background, its borders and its outline where it has one.
test("between them the sign-in and the Messages views draw all 23 colors of each mode", async ({ page }) => {
  await openNewBrand(page, "light");
  await page.locator("#theme-custom").check();
  await page.locator("#paletteMode-advanced").check();
  for (const mode of ["light", "dark"] as const) {
    const values = Object.fromEntries(paletteTokens.map((token, index) => [token, `#${mode === "light" ? "a1" : "b2"}${index.toString(16).padStart(2, "0")}3c`]));
    for (const [token, value] of Object.entries(values)) await paletteField(page, mode, token).fill(value);
    await expect.poll(() => sampleToken(previewSample(page, mode), "focus")).toBe(values.focus);
    const drawn = new Set<string>();
    for (const view of ["signin", "messages"] as const) {
      await switchPreviewViewTo(page, view);
      await expect(previewView(page, mode, view)).toBeVisible();
      for (const color of await previewSample(page, mode).evaluate((sample) => {
        const colors: string[] = [];
        for (const element of [sample, ...Array.from(sample.querySelectorAll<HTMLElement>("*"))]) {
          if (element.getClientRects().length === 0) continue;
          const style = getComputedStyle(element);
          const hasText = Array.from(element.childNodes).some((node) => node.nodeType === Node.TEXT_NODE && node.textContent!.trim() !== "");
          if (hasText || element.tagName.toLowerCase() === "svg") colors.push(style.color);
          colors.push(style.backgroundColor);
          for (const side of ["Top", "Right", "Bottom", "Left"] as const) {
            if (style.getPropertyValue(`border-${side.toLowerCase()}-style`) !== "none" && parseFloat(style.getPropertyValue(`border-${side.toLowerCase()}-width`)) > 0) {
              colors.push(style.getPropertyValue(`border-${side.toLowerCase()}-color`));
            }
          }
          if (style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0) colors.push(style.outlineColor);
        }
        return colors;
      })) {
        drawn.add(color);
      }
    }
    for (const [token, value] of Object.entries(values)) {
      expect(drawn.has(rgbOf(value)), `the ${mode} ${token}, ${value}, drawn in one of the two views`).toBe(true);
    }
    await switchPreviewViewTo(page, "signin");
  }
});

// The console's route a custom palette is checked at (#815 decision 6).
const paletteCheckPath = "/admin/settings/branding/palette-check";

test("on Custom the sample follows each color field as it is typed, in the field's mode", async ({ page }) => {
  await openNewBrand(page, "light");
  await page.locator("#theme-custom").check();
  await page.locator("#paletteMode-advanced").check();
  for (const [index, token] of paletteTokens.entries()) {
    for (const mode of ["dark", "light"] as const) {
      // A color no theme has, and a different one for each field.
      const value = `#${mode === "light" ? "a1" : "b2"}${index.toString(16).padStart(2, "0")}3c`;
      await paletteField(page, mode, token).fill(value);
      // Editing a field switches the preview to its mode, and the sample takes the color at once.
      await expect(previewSample(page, mode), `the ${mode} sample after ${token}`).toBeVisible();
      await expect.poll(() => sampleToken(previewSample(page, mode), token), `the ${mode} sample's ${token}`).toBe(value);
    }
  }
  await expect(previewSwitch(page).getByRole("radio", { name: "Light", exact: true })).toBeChecked();
});

test("on Custom a basic palette's sample takes the four colors at once, and the colors worked out from them once the console answers", async ({ page }) => {
  await openNewBrand(page, "light");
  await page.locator("#theme-custom").check();
  await expect(page.locator("#paletteMode-basic")).toBeChecked();
  // The probe's "mid-gray brand color" palette (#815), whose muted text is worked out to #605e5a.
  const four = { canvas: "#f4f4f4", surface: "#ffffff", ink: "#222222", brand: "#777777" };
  const answered = page.waitForResponse((response) => new URL(response.url()).pathname === paletteCheckPath && response.request().method() === "POST");
  for (const [token, value] of Object.entries(four)) await paletteField(page, "light", token).fill(value);
  for (const [token, value] of Object.entries(four)) expect(await sampleToken(previewSample(page, "light"), token), token).toBe(value);
  expect((await answered).ok()).toBe(true);
  await expect.poll(() => sampleToken(previewSample(page, "light"), "ink-muted")).toBe("#605e5a");
  await expect.poll(() => sampleToken(previewSample(page, "light"), "line-strong")).toBe("#7d796c");
});

test("Custom asks the console to check its colors, and a built-in theme still asks nothing", async ({ page }) => {
  await openNewBrand(page, "light");
  await page.waitForLoadState("load");
  const sent: string[] = [];
  page.on("request", (request) => {
    if (!new URL(request.url()).pathname.startsWith("/static/favicon/")) sent.push(`${request.method()} ${new URL(request.url()).pathname}`);
  });

  await fillBrandForm(page, { theme: "plum", appearance: "dark" });
  await fillBrandForm(page, { appearance: "auto", corners: "pill" });
  expect(sent, "the requests sent on a built-in theme").toEqual([]);

  const checked = page.waitForRequest((request) => new URL(request.url()).pathname === paletteCheckPath);
  await page.locator("#theme-custom").check();
  await checked;
  await expect.poll(() => sent.every((request) => request === `POST ${paletteCheckPath}`), "only the check route is asked").toBe(true);

  sent.length = 0;
  await fillBrandForm(page, { theme: "blueberry" });
  await fillBrandForm(page, { appearance: "light" });
  // Longer than the pause a typed edit waits for before the check is asked.
  await page.waitForTimeout(1000);
  expect(sent, "the requests sent once a built-in theme is picked again").toEqual([]);
});

test("the sample cannot be reached by Tab, is hidden from assistive technology, and the page says in text what it shows", async ({ page }) => {
  await openNewBrand(page, "light");
  const preview = brandPreview(page);
  await expect(preview.getByRole("heading", { level: 2, name: "Preview", exact: true })).toBeVisible();
  await expect(preview.getByText("Samples of pages in this brand, as the form stands now. The brand changes only when you save.", { exact: true })).toBeVisible();
  await expect(preview.getByText(notes.auto, { exact: true })).toBeVisible();

  for (const mode of ["light", "dark"] as const) {
    await expect(previewSample(page, mode)).toHaveAttribute("inert", "");
    await expect(previewSample(page, mode)).toHaveAttribute("aria-hidden", "true");
  }
  // On screen, as a refused sign-in reads, and absent from what assistive technology is given.
  const signinView = previewView(page, "light", "signin");
  for (const text of ["Enter your email and password to continue.", "Password is required.", "alex@example.com", "Forgot your password?"]) {
    await expect(signinView.getByText(text, { exact: true })).toBeVisible();
  }
  const tree = await preview.ariaSnapshot();
  expect(tree, "the preview as assistive technology reads it").toContain("Preview in");
  expect(tree, "the preview as assistive technology reads it").toContain("Show");
  for (const text of ["Password is required.", "alex@example.com", "Forgot your password?", "Your changes were saved.", "Your account"]) {
    expect(tree, "the preview as assistive technology reads it").not.toContain(text);
  }

  // The samples follow the switch, so Tab from the switch would land in one if anything in it took
  // the focus; and nothing in either takes it when asked to.
  const switchLight = page.locator("#brand-preview-mode-light");
  await switchLight.focus();
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => document.activeElement?.closest(".brand-sample") ?? null), "the focus after the switch").toBeNull();
  for (const [mode, view] of [["light", "signin"], ["dark", "signin"], ["dark", "messages"], ["light", "messages"]] as const) {
    await switchPreviewTo(page, mode);
    await switchPreviewViewTo(page, view);
    await expect(previewView(page, mode, view)).toBeVisible();
    expect(
      await previewSample(page, mode).evaluate((sample) => {
        for (const element of Array.from(sample.querySelectorAll<HTMLElement>("*"))) {
          element.focus();
          if (document.activeElement === element) return element.outerHTML;
        }
        return null;
      }),
      `an element of the ${mode} sample's ${view} view that takes the focus`,
    ).toBeNull();
  }
});

test("a new brand starts rounded, in System UI, covering, with the app name shown, and the sample draws it so", async ({ page }) => {
  await openNewBrand(page, "light");
  expect(await readBrandKitChoices(page)).toEqual({ corners: "rounded", font: "system-ui", backgroundFit: "cover", hideAppName: false });
  await expectSampleShape(page, "light", "rounded", "system-ui");
  await expectConsoleShape(page);
});

test("the sample takes each corner shape and each family as it is picked, in both modes, and the console around it keeps its own", async ({ page }) => {
  await openNewBrand(page, "light");
  for (const corners of ["square", "pill", "rounded"] as const) {
    await fillBrandForm(page, { corners });
    for (const mode of ["light", "dark"] as const) {
      await switchPreviewTo(page, mode);
      await expectSampleShape(page, mode, corners, "system-ui");
    }
    await expectConsoleShape(page);
  }

  await fillBrandForm(page, { corners: "pill" });
  for (const font of ["humanist", "geometric", "serif", "neo-grotesque", "rounded", "uploaded", "system-ui"] as const) {
    await fillBrandForm(page, { font });
    for (const mode of ["light", "dark"] as const) {
      await switchPreviewTo(page, mode);
      await expectSampleShape(page, mode, "pill", font);
    }
    await expectConsoleShape(page);
  }
});

test("after leaving the page and coming Back, the sample takes the corners and the family as the browser restored them", async ({ page }) => {
  await openNewBrand(page, "light");
  await fillBrandForm(page, { corners: "square", font: "serif" });
  await expectSampleShape(page, "light", "square", "serif");

  await page.locator(".page-eyebrow").getByRole("link", { name: "Branding", exact: true }).click();
  await expect(page).toHaveURL(brandingUrl);
  await page.goBack();
  await expect(page).toHaveURL(newBrandUrl);

  // Each engine restores the form its own way, or not at all: whatever it holds, the sample is drawn
  // from it.
  const restored = await readBrandKitChoices(page);
  test.info().annotations.push({ type: "restored kit choices", description: JSON.stringify(restored) });
  await expectPreviewDrawn(page);
  await expectSampleShape(page, "light", restored.corners, restored.font);
});

// Every choice the editor offers is one the admin API takes, so the one refusal a person can meet
// here is the uploaded font with no regular font file, which a new brand cannot have yet. It is shown
// at the font field and nothing is saved.
test("the uploaded font without a regular font file is refused at the font field, and the form keeps what was picked", async ({ page }) => {
  await openNewBrand(page, "light");
  const name = uniqueIdentifier("brand");
  await fillBrandForm(page, { name, corners: "pill", font: "uploaded", backgroundFit: "contain", hideAppName: true });
  await page.locator("#btnCreate").click();

  await expect(page).toHaveURL(newBrandUrl);
  await expectFieldRefusal(page, "font", "Upload a regular font file to use the uploaded font.");
  await expect(page.locator("#name")).not.toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#corners-pill")).not.toHaveAttribute("aria-invalid", "true");
  expect(await readBrandKitChoices(page)).toEqual({ corners: "pill", font: "uploaded", backgroundFit: "contain", hideAppName: true });
  await expectPreviewDrawn(page);
  await expectSampleShape(page, "light", "pill", "uploaded");

  await page.goto(brandingUrl);
  await expect(page.locator("#brandsTable").getByText(name, { exact: true })).toHaveCount(0);
});

// Beside the form, the whole preview is on screen at the two desktop sizes the editor is laid out for
// (#811 decision 1), beneath the console's header, once the page is scrolled and down to its end, in
// every built-in language: Automatic's, whose sentence and switch make it the tallest, in English and
// in the languages whose words run longer. A brand with a logo, a background and an uploaded font in
// its sample fits too (#813). The preview stands after the form along the line, which is to its
// right on a page read left to right and to its left on an Arabic page, read right to left (#667).
const locales = ["en", "pt-BR", "de", "es", "fr", "it", "id", "pl", "ru", "sw", "ja", "zh-Hans", "ko", "hi", "ar"];
const rightToLeft = new Set(["ar"]);

// Three footer links, each labelled in every built-in language, and every contact value.
const fullFooter: BrandFooter = {
  footerLinks: [
    {
      url: "https://example.com/privacy",
      label: "Privacy policy",
      labels: { en: "Privacy policy", "pt-BR": "Política de privacidade", de: "Datenschutzerklärung", es: "Política de privacidad", fr: "Politique de confidentialité", it: "Informativa sulla privacy", id: "Kebijakan privasi", pl: "Polityka prywatności", ru: "Политика конфиденциальности", sw: "Sera ya faragha", ja: "プライバシーポリシー", "zh-Hans": "隐私政策", ko: "개인정보 처리방침", hi: "गोपनीयता नीति", ar: "سياسة الخصوصية" },
    },
    {
      url: "https://example.com/terms",
      label: "Terms of service",
      labels: { en: "Terms of service", "pt-BR": "Termos de serviço", de: "Nutzungsbedingungen", es: "Términos del servicio", fr: "Conditions d'utilisation", it: "Termini di servizio", id: "Ketentuan layanan", pl: "Warunki korzystania z usługi", ru: "Условия использования", sw: "Masharti ya huduma", ja: "利用規約", "zh-Hans": "服务条款", ko: "서비스 이용약관", hi: "सेवा की शर्तें", ar: "شروط الخدمة" },
    },
    {
      url: "https://status.example.com",
      label: "System status",
      labels: { en: "System status", "pt-BR": "Status do sistema", de: "Systemstatus", es: "Estado del sistema", fr: "État du système", it: "Stato del sistema", id: "Status sistem", pl: "Stan systemu", ru: "Состояние системы", sw: "Hali ya mfumo", ja: "システムの稼働状況", "zh-Hans": "系统状态", ko: "시스템 상태", hi: "सिस्टम की स्थिति", ar: "حالة النظام" },
    },
  ],
  supportEmail: "support@example.com",
  supportUrl: "https://help.example.com",
  supportPhone: "+1 (555) 010-0199",
};
// Only the page's own language label is needed in each per-language footer fit: the sample shows
// only that language, so filling all 15 on-demand rows per link repeated 42 unused language adds in
// every test.
function fullFooterFor(locale: string): BrandFooter {
  return {
    ...fullFooter,
    footerLinks: fullFooter.footerLinks!.map((link) => ({
      url: link.url,
      label: link.label,
      labels: { [locale]: link.labels![locale] },
    })),
  };
}

const desktops = [{ width: 1440, height: 900 }, { width: 1280, height: 800 }];

async function expectWholePreviewOnScreen(page: Page, viewport: { width: number; height: number }, locale: string) {
  const preview = brandPreview(page);
  const dir = rightToLeft.has(locale) ? "rtl" : "ltr";
  await expect(page.locator("html")).toHaveAttribute("lang", locale);
  await expect(page.locator("html")).toHaveAttribute("dir", dir);
  await expect(page.locator("#appearance-auto")).toBeChecked();
  await expectPreviewDrawn(page);
  await expect(preview.locator(".brand-preview-switch")).toBeVisible();
  await expect(preview.locator(".brand-preview-views")).toBeVisible();
  const checkScrolls = async (view: PreviewView) => {
    for (const scroll of ["scrolled", "at the end"] as const) {
      await page.evaluate((toEnd) => window.scrollTo(0, toEnd ? document.documentElement.scrollHeight : 400), scroll === "at the end");
      const where = `${locale}, ${view}, ${scroll}`;
      const header = await page.locator(".app-header").boundingBox();
      const form = await page.locator(".brand-editor > form").boundingBox();
      const box = await preview.boundingBox();
      if (!header || !form || !box) throw new Error(`the header, the form or the preview is not drawn (${where})`);
      expectAfter(box, form, dir, `the preview beside the form (${where})`);
      expect(box.y, `the preview's top beneath the header (${where})`).toBeGreaterThanOrEqual(header.y + header.height);
      expect(box.y + box.height, `the preview's bottom on screen (${where})`).toBeLessThanOrEqual(viewport.height);
    }
  };
  // The preview starts on Sign-in; check its height and both scroll positions, then switch once to
  // Messages (no taller than Sign-in, #815 decision 10) and check both scroll positions, then return
  // to Sign-in so a multi-mode caller (Basic/Advanced) starts from the same view.
  await expect(previewView(page, "light", "signin")).toBeVisible();
  const signinHeight = (await previewSample(page, "light").boundingBox())!.height;
  await checkScrolls("signin");
  await switchPreviewViewTo(page, "messages");
  await expect(previewView(page, "light", "messages")).toBeVisible();
  const messagesHeight = (await previewSample(page, "light").boundingBox())!.height;
  expect(messagesHeight, `the Messages view no taller than the sign-in view (${locale})`).toBeLessThanOrEqual(signinHeight);
  await checkScrolls("messages");
  await switchPreviewViewTo(page, "signin");
}

for (const viewport of desktops) {
  test(`at ${viewport.width}×${viewport.height} the whole preview stays on screen beside the form as the page scrolls, in every language`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await page.emulateMedia({ reducedMotion: "reduce" });
    for (const locale of locales) {
      await page.goto(`${newBrandUrl}?${new URLSearchParams({ ui_locales: locale })}`);
      await expectWholePreviewOnScreen(page, viewport, locale);
    }
  });

  // The Colors section makes the form far longer, the preview staying beside it (#815). Run in
  // Chromium only (#1057 decision 1); every engine still checks all 15 languages in the two
  // "in every language" fits above and below.
  for (const locale of locales) {
    test(
      `at ${viewport.width}×${viewport.height} the whole preview stays on screen beside the form on Custom, in Basic and Advanced, in ${locale}`,
      { tag: "@chromium-only" },
      async ({ page }) => {
        await page.setViewportSize(viewport);
        await page.emulateMedia({ reducedMotion: "reduce" });
        await page.goto(`${newBrandUrl}?${new URLSearchParams({ ui_locales: locale })}`);
        await page.locator("#theme-custom").check();
        for (const mode of ["basic", "advanced"] as const) {
          await page.locator(`#paletteMode-${mode}`).check();
          await expect(page.locator("#brand-palette")).toBeVisible();
          await expectWholePreviewOnScreen(page, viewport, `${locale}`);
        }
      },
    );
  }

  // A footer of three links, each with a label in every built-in language, and the whole contact
  // (#814 decision 12): the footer is the last thing in the sample, the part that would otherwise
  // fall off the screen. Run in Chromium only (#1057 decision 1); every engine still checks all 15
  // languages in the two "in every language" fits above and below.
  for (const locale of locales) {
    test(
      `at ${viewport.width}×${viewport.height} the whole preview with three footer links and the whole support contact stays on screen beside the form, in ${locale}`,
      { tag: "@chromium-only" },
      async ({ page }) => {
        await page.setViewportSize(viewport);
        await page.emulateMedia({ reducedMotion: "reduce" });
        await page.goto(`${newBrandUrl}?${new URLSearchParams({ ui_locales: locale })}`);
        await fillBrandFooter(page, fullFooterFor(locale));
        await expect
          .poll(async () => (await sampleFooter(previewSample(page, "light"))).links, `the sample's links (${locale})`)
          .toEqual(fullFooter.footerLinks!.map((link) => link.labels![locale]));
        expect((await sampleFooter(previewSample(page, "light"))).contact, `the sample's contact (${locale})`).toHaveLength(4);
        await expectWholePreviewOnScreen(page, viewport, locale);
      },
    );
  }

  test(`at ${viewport.width}×${viewport.height} the whole preview of a brand with a logo, a background and an uploaded font stays on screen beside the form, in every language`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await page.emulateMedia({ reducedMotion: "reduce" });
    const name = uniqueIdentifier("brand");
    await page.goto(newBrandUrl);
    await fillBrandForm(page, { name, font: "uploaded", hideAppName: false });
    await uploadKit(page, ["logo", "darkLogo", "background", "regularFont"]);
    await page.locator("#btnCreate").click();
    await expect(page).toHaveURL(brandingUrl);
    const id = await brandIdFromList(page, name);
    try {
      for (const locale of locales) {
        await page.goto(`${brandUrl(id, "edit")}?${new URLSearchParams({ ui_locales: locale })}`);
        await expect(previewSample(page, "light").locator(".auth-logo img"), `the logo in the sample (${locale})`).toBeVisible();
        await expectWholePreviewOnScreen(page, viewport, locale);
      }
    } finally {
      await deleteBrand(page, id);
    }
  });
}

// The sample draws the kit's files as they are uploaded, before anything is saved (#813): the logo of
// each mode above the app name, the logo in both while there is no dark logo, the name hidden beside a
// logo while the switch hides it, the background behind the card at each fit, and the uploaded font.
// The favicon has no place on a sign-in card: its field shows it as a thumbnail.
test("the sample draws each mode's logo, the background at each fit and the uploaded font as they are uploaded, and the favicon shows beside its field", async ({
  page,
}) => {
  await openNewBrand(page, "light");
  const urls = await uploadKit(page, ["logo", "favicon", "background", "regularFont"]);
  await expectPreviewDrawn(page);

  expect(await sampleKit(previewSample(page, "light")), "the light sample").toEqual({
    logo: urls.logo,
    nameShown: true,
    backgroundImage: `url("${urls.background}")`,
    backgroundSize: "cover",
    backgroundRepeat: "no-repeat",
  });
  await switchPreviewTo(page, "dark");
  expect((await sampleKit(previewSample(page, "dark"))).logo, "the dark sample, no dark logo yet").toBe(urls.logo);
  const darkLogo = await uploadInEditor(page, "darkLogo", kitFiles.darkLogo);
  expect((await sampleKit(previewSample(page, "dark"))).logo, "the dark sample, the dark logo uploaded").toBe(darkLogo);
  await switchPreviewTo(page, "light");
  expect((await sampleKit(previewSample(page, "light"))).logo, "the light sample keeps the logo").toBe(urls.logo);

  await fillBrandForm(page, { backgroundFit: "contain" });
  expect(await sampleKit(previewSample(page, "light"))).toMatchObject({ backgroundSize: "contain", backgroundRepeat: "no-repeat" });
  await fillBrandForm(page, { backgroundFit: "tile" });
  expect(await sampleKit(previewSample(page, "light"))).toMatchObject({ backgroundRepeat: "repeat" });

  await fillBrandForm(page, { font: "uploaded" });
  await expectSampleShape(page, "light", "rounded", "uploaded");
  expect(
    await page.evaluate(() => Array.from(document.fonts, (face) => face.family.replace(/["']/g, ""))),
    "the uploaded font declared for the sample",
  ).toContain("brand-font");
  // The console draws the font from the auth server, another origin, which must grant it to the
  // console's: a request from this page in the mode a font load uses answers the file uploaded.
  expect(
    await page.evaluate(
      async (url) => Array.from(new Uint8Array(await (await fetch(url, { mode: "cors" })).arrayBuffer())),
      urls.regularFont!,
    ),
    "the uploaded font, read across origins as the console's pages load it",
  ).toEqual(Array.from(kitFiles.regularFont.buffer));
  // One file alone is declared with no weight, as the saved stylesheet declares it, so a variable font
  // draws every weight on its own axis in the sample too (#813 decision 7).
  expect(
    await page.evaluate(() =>
      Array.from(document.adoptedStyleSheets)
        .flatMap((sheet) => Array.from(sheet.cssRules))
        .filter((rule): rule is CSSFontFaceRule => rule instanceof CSSFontFaceRule)
        .map((rule) => ({ family: rule.style.getPropertyValue("font-family").replace(/["']/g, ""), weight: rule.style.getPropertyValue("font-weight") })),
    ),
    "the regular file's face, for every weight",
  ).toEqual([{ family: "brand-font", weight: "" }]);
  await expectConsoleShape(page);

  await fillBrandForm(page, { hideAppName: true });
  for (const mode of ["light", "dark"] as const) {
    expect((await sampleKit(previewSample(page, mode))).nameShown, `${mode}: the name hidden beside the logo`).toBe(false);
  }
  await page.locator("#logoRemove").click();
  await page.locator("#darkLogoRemove").click();
  expect(await sampleKit(previewSample(page, "light")), "no logo: the name is shown, whatever the switch").toMatchObject({ logo: null, nameShown: true });

  const thumbnail = page.locator('[data-brand-asset="favicon"] .brand-asset-thumb img');
  await expect(thumbnail).toBeVisible();
  await expect(thumbnail).toHaveAttribute("src", urls.favicon!);
  await expect(previewSample(page, "light").locator(`img[src="${urls.favicon}"]`)).toHaveCount(0);
});

// The sample draws the footer under its card as its fields are typed, before anything is saved and with
// no request (#814 decision 12): each row a link in order, an empty row none, each label in the console
// page's language where the row has one, else its own label; then "Need help?" with the address and the
// number as themselves, the number as the auth server stores it, and "Support page" for the URL. The
// links are plain text, since the sample is inert. The footer is on a panel in the card's color while the
// brand has a background image, whatever its fit, and gone again once nothing is left in it.
test("the sample draws the footer as its fields are typed, each label in the page's language, on a panel over a background image", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light", reducedMotion: "reduce" });
  await page.goto(`${newBrandUrl}?${new URLSearchParams({ ui_locales: "de" })}`);
  await expectPreviewDrawn(page);
  await page.waitForLoadState("load");
  const light = previewSample(page, "light");
  const dark = previewSample(page, "dark");
  const drawn = (links: string[], contact: string[], panel = false) => ({ shown: true, links, contact, panel, operable: 0 });
  expect(await sampleFooter(light), "no link and no contact: no footer").toEqual({ shown: false, links: [], contact: [], panel: false, operable: 0 });

  const sent: string[] = [];
  page.on("request", (request) => {
    if (!new URL(request.url()).pathname.startsWith("/static/favicon/")) sent.push(`${request.method()} ${request.url()}`);
  });
  const footerOf = (sample = light) => expect.poll(() => sampleFooter(sample));

  await page.locator("#footerLinks-0-label").fill("  Privacy  ");
  await footerOf().toEqual(drawn(["Privacy"], []));
  await page.locator("#footerLinks-2-label").fill("Status");
  await page.locator("#footerLinks-2-url").fill("https://status.example.com");
  await footerOf().toEqual(drawn(["Privacy", "Status"], []));
  await addFooterLanguage(page, 0, "de");
  await page.locator("#footerLinks-0-labels-de").fill("Datenschutz");
  await addFooterLanguage(page, 0, "fr");
  await page.locator("#footerLinks-0-labels-fr").fill("Confidentialité");
  await footerOf().toEqual(drawn(["Datenschutz", "Status"], []));
  // Removing the page language's label drops it from the preview at once, falling back to the
  // link's own label (#956); adding it again restores it.
  await footerLanguageRemoveButton(page, 0, "de").click();
  await footerOf().toEqual(drawn(["Privacy", "Status"], []));
  await addFooterLanguage(page, 0, "de");
  await page.locator("#footerLinks-0-labels-de").fill("Datenschutz");
  await footerOf().toEqual(drawn(["Datenschutz", "Status"], []));
  await page.locator("#footerLinks-1-label").fill("Terms");
  await footerOf().toEqual(drawn(["Datenschutz", "Terms", "Status"], []));

  await page.locator("#supportPhone").fill("+49 (30) 1234-567");
  await footerOf().toEqual(drawn(["Datenschutz", "Terms", "Status"], ["Brauchen Sie Hilfe?", "+49301234567"]));
  await page.locator("#supportEmail").fill("hilfe@example.com");
  await page.locator("#supportUrl").fill("https://help.example.com");
  const full = drawn(["Datenschutz", "Terms", "Status"], ["Brauchen Sie Hilfe?", "hilfe@example.com", "+49301234567", "Supportseite"]);
  await footerOf().toEqual(full);
  await switchPreviewTo(page, "dark");
  await footerOf(dark).toEqual(full);
  await switchPreviewTo(page, "light");
  expect(sent, "the requests sent while the footer was typed").toEqual([]);

  expect(await pickInEditor(page, "background", kitFiles.background), "the background uploaded").toBe(
    "Hochgeladen. Speichern Sie die Marke, um die Datei zu verwenden.",
  );
  await footerOf().toEqual({ ...full, panel: true });
  await fillBrandForm(page, { backgroundFit: "tile" });
  await footerOf().toEqual({ ...full, panel: true });
  await switchPreviewTo(page, "dark");
  await footerOf(dark).toEqual({ ...full, panel: true });
  await page.locator("#backgroundRemove").click();
  await footerOf(dark).toEqual(full);
  await switchPreviewTo(page, "light");

  await fillBrandFooter(page, { supportEmail: "", supportUrl: "", supportPhone: "" });
  await footerOf().toEqual({ shown: false, links: [], contact: [], panel: false, operable: 0 });
});
