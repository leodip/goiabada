// The brand editor's per-language footer link label controls (#956): each link shows only the
// languages it holds a label in (or a refused language), beside a Language to add picker offering
// only the hidden rows' languages in built-in order. Where focus lands after showing or hiding a
// control, keyboard operation of the select and buttons, and what Back restores into inputs are
// each engine's own code, so this spec runs in Chromium, Firefox and WebKit (playwright.config.ts).
//
// Nothing is saved here, so this is an ordinary parallel spec.
import { expectFieldRefusal } from "../../../lib/admin-console";
import {
  addFooterLanguage,
  availableFooterLanguages,
  brandingUrl,
  fillBrandFooter,
  fillBrandForm,
  footerLanguageAddButton,
  footerLanguagePicker,
  footerLanguageRemoveButton,
  footerLanguageRow,
  footerLanguageSelect,
  footerLanguageStatus,
  footerLanguagesGroup,
  newBrandUrl,
  openNewBrandPage,
  shownFooterLanguages,
} from "../../../lib/brands";
import { expect, test } from "../../../lib/fixtures";
import { expectFocused, expectNotObscured } from "../../../lib/focus";
import { uniqueIdentifier } from "../../../lib/unique";

test("adding from the picker shows only the chosen rows in built-in order, refuses an empty Add, and hides the picker once every language is shown", async ({
  page,
}) => {
  await openNewBrandPage(page);
  await expect(page.locator(".brand-editor > form details")).toHaveCount(0);

  const select = footerLanguageSelect(page, 0);
  const addBtn = footerLanguageAddButton(page, 0);
  const picker = footerLanguagePicker(page, 0);
  const error = page.locator("#footerLinks-0-addLanguage-error");

  expect(await shownFooterLanguages(page, 0), "a new brand starts with no language rows shown").toEqual([]);
  await expect(picker).toBeVisible();
  await expect(select.locator("option").first()).toHaveAttribute("value", "");
  await expect(select.locator("option").first()).toHaveText("Choose a language");
  expect(await availableFooterLanguages(page, 0), "the picker offers all 15 built-in languages in order").toEqual([
    "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);
  await expect(select.locator('option[value="en"]')).toHaveText("English");
  await expect(select.locator('option[value="de"]')).toHaveAttribute("lang", "de");
  await expect(select.locator('option[value="de"]')).toHaveText("Deutsch (German)");
  await expect(select.locator('option[value="ar"]')).toHaveAttribute("lang", "ar");
  await expect(select.locator('option[value="ar"]')).toHaveText("العربية (Arabic)");

  // Add with nothing chosen refuses inline at the picker until a language is chosen.
  await addBtn.click();
  await expect(select).toBeFocused();
  await expectNotObscured(select);
  await expect(select).toHaveAttribute("aria-invalid", "true");
  await expect(select).toHaveAttribute("aria-describedby", "footerLinks-0-addLanguage-error");
  await expect(error).toBeVisible();
  await expect(error).toHaveText("Choose a language to add.");

  await select.selectOption("pt-BR");
  await expect(error).toBeHidden();
  await expect(select).not.toHaveAttribute("aria-invalid");
  await expect(select).not.toHaveAttribute("aria-describedby");

  // Adding a language removes it from the picker even before anything is typed, resets the picker
  // to its placeholder, and keeps rows in built-in order regardless of the order they were added.
  await addBtn.click();
  await expect(footerLanguageRow(page, 0, "pt-BR")).toBeVisible();
  await expect(page.locator("#footerLinks-0-labels-pt-BR")).toBeFocused();
  await expect(select).toHaveValue("");
  await expect(footerLanguageStatus(page, 0)).toHaveText("");
  expect(await shownFooterLanguages(page, 0)).toEqual(["pt-BR"]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans",
  ]);

  await addFooterLanguage(page, 0, "de");
  await expect(page.locator("#footerLinks-0-labels-de")).toBeFocused();
  expect(await shownFooterLanguages(page, 0), "rows stay in built-in order").toEqual(["de", "pt-BR"]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans",
  ]);
  // Link 2's picker is independent.
  expect(await shownFooterLanguages(page, 1)).toEqual([]);
  expect(await availableFooterLanguages(page, 1)).toEqual([
    "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);

  // Adding every remaining language hides the picker and Add; removing one brings the picker back
  // with that language, and removing a second restores built-in order in the picker.
  for (const tag of ["en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"]) {
    await addFooterLanguage(page, 0, tag);
  }
  await expect(page.locator("#footerLinks-0-labels-zh-Hans")).toBeFocused();
  expect(await shownFooterLanguages(page, 0)).toEqual([
    "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);
  await expect(picker).toBeHidden();
  expect(await availableFooterLanguages(page, 0)).toEqual([]);

  await footerLanguageRemoveButton(page, 0, "fr").click();
  await expect(picker).toBeVisible();
  expect(await availableFooterLanguages(page, 0)).toEqual(["fr"]);
  await footerLanguageRemoveButton(page, 0, "ar").click();
  expect(await availableFooterLanguages(page, 0), "returned languages stay in built-in order").toEqual(["ar", "fr"]);
});

test("focus lands on the new input after Add and moves to the next, previous or picker control after Remove, announcing the removal", async ({
  page,
}) => {
  await openNewBrandPage(page);
  const status = footerLanguageStatus(page, 0);

  for (const [tag, value] of [["de", "Datenschutz"], ["fr", "Confidentialité"], ["pt-BR", "Privacidade"]] as const) {
    await addFooterLanguage(page, 0, tag);
    const input = page.locator(`#footerLinks-0-labels-${tag}`);
    await expect(input).toBeFocused();
    await expectNotObscured(input);
    await expect(status).toHaveText("");
    await input.fill(value);
  }

  // Each Remove button's accessible name names its language.
  await expect(footerLanguageRemoveButton(page, 0, "de")).toHaveAccessibleName("Remove Deutsch (German)");

  // Removing the first shown row moves focus to the next shown row's Remove button.
  await footerLanguageRemoveButton(page, 0, "de").click();
  await expect(footerLanguageRow(page, 0, "de")).toBeHidden();
  await expect(page.locator("#footerLinks-0-labels-de")).toHaveValue("");
  await expect(footerLanguageRemoveButton(page, 0, "fr")).toBeFocused();
  await expectNotObscured(footerLanguageRemoveButton(page, 0, "fr"));
  await expect(status).toHaveText("Label removed.");
  expect(await shownFooterLanguages(page, 0)).toEqual(["fr", "pt-BR"]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "de", "es", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans",
  ]);

  // Removing the last shown row moves focus to the previous shown row's Remove button.
  await footerLanguageRemoveButton(page, 0, "pt-BR").click();
  await expect(footerLanguageRow(page, 0, "pt-BR")).toBeHidden();
  await expect(page.locator("#footerLinks-0-labels-pt-BR")).toHaveValue("");
  await expect(footerLanguageRemoveButton(page, 0, "fr")).toBeFocused();
  await expectNotObscured(footerLanguageRemoveButton(page, 0, "fr"));
  await expect(status).toHaveText("Label removed.");

  // Removing the only remaining shown row moves focus to the picker.
  await footerLanguageRemoveButton(page, 0, "fr").click();
  await expect(footerLanguageRow(page, 0, "fr")).toBeHidden();
  await expect(page.locator("#footerLinks-0-labels-fr")).toHaveValue("");
  await expect(footerLanguageSelect(page, 0)).toBeFocused();
  await expectNotObscured(footerLanguageSelect(page, 0));
  await expect(status).toHaveText("Label removed.");
  expect(await shownFooterLanguages(page, 0)).toEqual([]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);
});

test("the whole per-language label control works by keyboard alone", async ({ page }) => {
  await openNewBrandPage(page);
  const select = footerLanguageSelect(page, 0);
  const addBtn = footerLanguageAddButton(page, 0);
  const error = page.locator("#footerLinks-0-addLanguage-error");
  const status = footerLanguageStatus(page, 0);

  // Tab from Link 1's URL to the picker and Add, trigger the empty-Add refusal with Enter, then
  // pick German with ArrowDown, add it with Enter, and type its label.
  const url = page.locator("#footerLinks-0-url");
  await url.focus();
  await page.keyboard.press("Tab");
  await expectFocused(select);
  await page.keyboard.press("Tab");
  await expectFocused(addBtn);
  await page.keyboard.press("Enter");
  await expectFocused(select);
  await expect(error).toBeVisible();
  await expect(select).toHaveAttribute("aria-invalid", "true");

  // Built-in order after "": en, ar, de.
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(select).toHaveValue("de");
  await expect(error).toBeHidden();
  await expect(select).not.toHaveAttribute("aria-invalid");

  await page.keyboard.press("Tab");
  await expectFocused(addBtn);
  await page.keyboard.press("Enter");
  const deInput = page.locator("#footerLinks-0-labels-de");
  await expect(footerLanguageRow(page, 0, "de")).toBeVisible();
  await expectFocused(deInput);
  await page.keyboard.type("Datenschutz");
  await expect(deInput).toHaveValue("Datenschutz");

  // Tab past German's Remove to the picker, pick French, and add it with Space.
  await page.keyboard.press("Tab");
  await expectFocused(footerLanguageRemoveButton(page, 0, "de"));
  await page.keyboard.press("Tab");
  await expectFocused(select);
  // Built-in order without de, after "": en, ar, es, fr.
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(select).toHaveValue("fr");

  await page.keyboard.press("Tab");
  await expectFocused(addBtn);
  await page.keyboard.press("Space");
  const frInput = page.locator("#footerLinks-0-labels-fr");
  await expect(footerLanguageRow(page, 0, "fr")).toBeVisible();
  await expectFocused(frInput);
  await page.keyboard.type("Confidentialité");
  await expect(frInput).toHaveValue("Confidentialité");

  // Remove French with Enter (focus moves to German's Remove), then German with Space (focus moves
  // to the picker).
  await page.keyboard.press("Tab");
  await expectFocused(footerLanguageRemoveButton(page, 0, "fr"));
  await page.keyboard.press("Enter");
  await expect(footerLanguageRow(page, 0, "fr")).toBeHidden();
  await expect(frInput).toHaveValue("");
  await expectFocused(footerLanguageRemoveButton(page, 0, "de"));
  await expect(status).toHaveText("Label removed.");

  await page.keyboard.press("Space");
  await expect(footerLanguageRow(page, 0, "de")).toBeHidden();
  await expect(deInput).toHaveValue("");
  await expectFocused(select);
  await expect(status).toHaveText("Label removed.");
  expect(await shownFooterLanguages(page, 0)).toEqual([]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);
});

test("removing a refused language row clears its refusal, keeps the hint, and lets it be added back clean", async ({ page }) => {
  const name = uniqueIdentifier("brand");
  await openNewBrandPage(page);
  await fillBrandForm(page, { name });
  await fillBrandFooter(page, {
    footerLinks: [
      {
        label: "Privacy",
        url: "https://example.com/privacy",
        labels: { de: "Datenschutz", "pt-BR": "<b>Privacidade</b>" },
      },
    ],
  });
  await page.locator("#btnCreate").click();

  await expect(page).toHaveURL(newBrandUrl);
  await expectFieldRefusal(page, "footerLinks-0-labels-pt-BR", "The pt-BR label of link 1 cannot contain the characters < or >.");
  await page.waitForLoadState();
  const ptBrInput = page.locator("#footerLinks-0-labels-pt-BR");
  await expect(ptBrInput).toHaveAttribute("aria-describedby", "footerLinks-0-labels-pt-BR-error footerLinks-0-labelsHint");
  expect(await shownFooterLanguages(page, 0)).toEqual(["de", "pt-BR"]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans",
  ]);

  // Remove the refused row: input is emptied, invalid mark and message are gone, the shared hint
  // stays in aria-describedby, focus moves to German's Remove, and pt-BR returns to the picker.
  await footerLanguageRemoveButton(page, 0, "pt-BR").click();
  await expect(footerLanguageRow(page, 0, "pt-BR")).toBeHidden();
  await expect(ptBrInput).toHaveValue("");
  await expect(ptBrInput).not.toHaveAttribute("aria-invalid");
  await expect(ptBrInput).not.toHaveAttribute("autofocus");
  await expect(page.locator("#footerLinks-0-labels-pt-BR-error")).toHaveCount(0);
  await expect(ptBrInput).toHaveAttribute("aria-describedby", "footerLinks-0-labelsHint");
  await expect(footerLanguageRemoveButton(page, 0, "de")).toBeFocused();
  await expect(footerLanguageStatus(page, 0)).toHaveText("Label removed.");
  expect(await shownFooterLanguages(page, 0)).toEqual(["de"]);
  expect(await availableFooterLanguages(page, 0)).toEqual([
    "en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);

  // Adding pt-BR again shows a clean row.
  await addFooterLanguage(page, 0, "pt-BR");
  await expect(ptBrInput).toBeFocused();
  await expect(ptBrInput).toHaveValue("");
  await expect(ptBrInput).not.toHaveAttribute("aria-invalid");
  await expect(page.locator("#footerLinks-0-labels-pt-BR-error")).toHaveCount(0);
  await expect(ptBrInput).toHaveAttribute("aria-describedby", "footerLinks-0-labelsHint");

  await page.goto(brandingUrl);
  await expect(page.locator("#brandsTable").getByText(name, { exact: true }), "nothing was created").toHaveCount(0);
});

test("after leaving the page and coming Back, each language a label was restored into is shown again and has left the picker", async ({
  page,
}) => {
  await openNewBrandPage(page);
  await addFooterLanguage(page, 0, "de");
  await page.locator("#footerLinks-0-labels-de").fill("Datenschutz");
  await addFooterLanguage(page, 0, "pt-BR");
  await page.locator("#footerLinks-0-labels-pt-BR").fill("Privacidade");
  expect(await shownFooterLanguages(page, 0)).toEqual(["de", "pt-BR"]);

  await page.locator(".page-eyebrow").getByRole("link", { name: "Branding", exact: true }).click();
  await expect(page).toHaveURL(brandingUrl);
  await page.goBack();
  await expect(page).toHaveURL(newBrandUrl);
  await page.waitForLoadState("load");

  // Each engine restores form values on Back its own way, or not at all: every language the browser
  // restored a non-blank label into (by Unicode White_Space, matching Go's strings.TrimSpace) must
  // be shown again and absent from the picker.
  const restored = await footerLanguagesGroup(page, 0).evaluate((group) =>
    Array.from(group.querySelectorAll<HTMLElement>("[data-footer-language]"))
      .filter((row) => /\P{White_Space}/u.test(row.querySelector<HTMLInputElement>("input")!.value))
      .map((row) => row.dataset.footerLanguage!),
  );
  test.info().annotations.push({ type: "restored footer languages", description: JSON.stringify(restored) });
  expect([[], ["de"], ["pt-BR"], ["de", "pt-BR"]], "the engine restored a subset of the typed labels").toContainEqual(restored);
  await expect.poll(() => shownFooterLanguages(page, 0), "every restored language's row is shown").toEqual(restored);
  const expectedValues: Record<string, string> = { de: "Datenschutz", "pt-BR": "Privacidade" };
  for (const tag of restored) {
    await expect(footerLanguageRow(page, 0, tag)).toBeVisible();
    await expect(page.locator(`#footerLinks-0-labels-${tag}`)).toHaveValue(expectedValues[tag]);
  }
  const expectedAvailableByRestored: Record<string, string[]> = {
    "": ["en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"],
    de: ["en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"],
    "pt-BR": ["en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"],
    "de,pt-BR": ["en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"],
  };
  expect(
    await availableFooterLanguages(page, 0),
    "restored languages have left the picker while the rest stay in built-in order",
  ).toEqual(expectedAvailableByRestored[restored.join(",")]);
});

test("when the browser restores a hidden language input on Back, the script shows only that row and removes it from the picker", async ({
  page,
}) => {
  // The shipped form marks its inputs autocomplete="off", so engines often restore nothing on Back.
  // Enable autocomplete for German alone in this test's HTML response so every engine restores its
  // typed label into the server-hidden input on Back while Portuguese stays unrestored.
  await page.route(newBrandUrl, async (route) => {
    if (route.request().method() !== "GET") {
      await route.continue();
      return;
    }
    const response = await route.fetch();
    const html = await response.text();
    const updated = html.replace(
      /(<input\b[^>]*\bid="footerLinks-0-labels-de"[^>]*\bautocomplete=")off(")/,
      "$1on$2",
    );
    expect(updated, 'Link 1\'s German input carries autocomplete="off" in the shipped page').not.toBe(html);
    await route.fulfill({ response, body: updated });
  });

  await openNewBrandPage(page);
  await addFooterLanguage(page, 0, "de");
  await page.locator("#footerLinks-0-labels-de").fill("Datenschutz");
  await addFooterLanguage(page, 0, "pt-BR");
  await page.locator("#footerLinks-0-labels-pt-BR").fill("Privacidade");
  expect(await shownFooterLanguages(page, 0)).toEqual(["de", "pt-BR"]);

  await page.locator(".page-eyebrow").getByRole("link", { name: "Branding", exact: true }).click();
  await expect(page).toHaveURL(brandingUrl);
  await page.goBack();
  await expect(page).toHaveURL(newBrandUrl);
  await page.waitForLoadState("load");

  await expect(page.locator("#footerLinks-0-labels-de")).toHaveValue("Datenschutz");
  await expect(footerLanguageRow(page, 0, "de")).toBeVisible();
  await expect.poll(() => shownFooterLanguages(page, 0), "only German is shown after Back").toEqual(["de"]);
  expect(
    await availableFooterLanguages(page, 0),
    "German has left the picker while the rest stay in built-in order",
  ).toEqual([
    "en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans",
  ]);
});
