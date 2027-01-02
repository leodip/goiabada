// The field Tab or Shift+Tab moves the focus to is never hidden under the console's header, which
// stays pinned to the top of the page as it scrolls (WCAG 2.2 SC 2.4.11 Focus Not Obscured
// (Minimum)). Axe cannot check this: it depends on where the page has scrolled when the focus
// arrives. ui.css reserves the header's height, and a gap for the focus ring, as the page's
// scroll-padding-top, so the browser scrolls the field out from under the header (#722 decision 1),
// and reserves scroll-padding-bottom so a refused one-line field's message under it comes back in
// view too (#845 decision 5).
//
// How a browser scrolls a focused field into view is its engine's own code, so this file runs in
// Chromium, Firefox and WebKit (playwright.config.ts), on a phone-sized window, where the header
// covers most of what a field needs. Each journey scrolls the next field under the header, wholly or
// in part, with the focus on its neighbour, then moves the focus onto it by keyboard.
import type { Locator, Page } from "@playwright/test";
import { clientUrl, userUrl } from "../../lib/admin-console";
import { openNewBrandPage } from "../../lib/brands";
import { expect, test } from "../../lib/fixtures";
import { expectFocused, expectWhollyBelowHeader, expectWhollyInView } from "../../lib/focus";
import { uniqueIdentifier } from "../../lib/unique";

test.use({ viewport: { width: 320, height: 480 } });

// Keep this file's six tests on one Chromium worker too (firefox and webkit already run on one
// worker each in playwright.config.ts, starting beside Chromium without adding administrator
// sign-ins under the seeded cap of 20 sessions per user; e2e/README.md).
test.describe.configure({ mode: "default" });

type Placement = "wholly" | "partly";

// Scrolls the page so the field lies under the header: wholly, its whole box within the header's,
// or partly, its top 20 pixels under the header and the rest below it.
async function scrollUnderHeader(field: Locator, placement: Placement) {
  const placed = await field.evaluate((field, placement) => {
    const header = document.querySelector(".app-header")!.getBoundingClientRect();
    const before = field.getBoundingClientRect();
    const top = placement === "wholly" ? header.bottom - 4 - before.height : header.bottom - 20;
    window.scrollBy(0, before.top - top);
    const box = field.getBoundingClientRect();
    return { top: box.top, bottom: box.bottom, headerTop: header.top, headerBottom: header.bottom };
  }, placement);
  // The journey starts where it says it does, so a page too short to scroll that far fails here.
  if (placement === "wholly") {
    expect(placed.top, "the field's top is under the header").toBeGreaterThanOrEqual(placed.headerTop);
    expect(placed.bottom, "the field's bottom is under the header").toBeLessThanOrEqual(placed.headerBottom);
  } else {
    expect(placed.top, "the field's top is under the header").toBeLessThan(placed.headerBottom);
    expect(placed.bottom, "the field's bottom is below the header").toBeGreaterThan(placed.headerBottom);
  }
}

// With the focus on from and to under the header, the key moves the focus onto to, which shows,
// its ring included, below the header.
async function moveFocusOnto(page: Page, { from, to, key, placement }: { from: Locator; to: Locator; key: "Tab" | "Shift+Tab"; placement: Placement }) {
  await from.focus();
  await expect(from).toBeFocused();
  await scrollUnderHeader(to, placement);
  await page.keyboard.press(key);
  await expectFocused(to);
  await expectWhollyBelowHeader(to);
}

test("on a user's profile, Shift+Tab onto a field wholly under the header brings it into view below it", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "profile"));
  await moveFocusOnto(page, {
    from: page.getByLabel("Middle name", { exact: true }),
    to: page.getByLabel("Given name", { exact: true }),
    key: "Shift+Tab",
    placement: "wholly",
  });
});

test("on a user's profile, Tab onto a field wholly under the header brings it into view below it", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "profile"));
  await moveFocusOnto(page, {
    from: page.getByLabel("Given name", { exact: true }),
    to: page.getByLabel("Middle name", { exact: true }),
    key: "Tab",
    placement: "wholly",
  });
});

test("on a user's profile, Shift+Tab and Tab onto a field partly under the header bring it whole below it", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "profile"));
  const givenName = page.getByLabel("Given name", { exact: true });
  const middleName = page.getByLabel("Middle name", { exact: true });
  await moveFocusOnto(page, { from: middleName, to: givenName, key: "Shift+Tab", placement: "partly" });
  await moveFocusOnto(page, { from: givenName, to: middleName, key: "Tab", placement: "partly" });
});

test("on a user's address, Shift+Tab and Tab onto a field under the header bring it into view below it", async ({ page, users }) => {
  const user = await users.create();
  await page.goto(userUrl(user.id, "address"));
  const line1 = page.getByLabel("Address line 1", { exact: true });
  const line2 = page.getByLabel("Address line 2", { exact: true });
  await moveFocusOnto(page, { from: line2, to: line1, key: "Shift+Tab", placement: "wholly" });
  await moveFocusOnto(page, { from: line1, to: line2, key: "Tab", placement: "wholly" });
  await moveFocusOnto(page, { from: line2, to: line1, key: "Shift+Tab", placement: "partly" });
});

test("on a client's settings, a long form, Shift+Tab and Tab onto a field under the header bring it into view below it", async ({
  page,
  clients,
}) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "settings"));
  const privacyPolicy = page.getByLabel("Privacy policy URL", { exact: true });
  const termsOfService = page.getByLabel("Terms of service URL", { exact: true });
  await moveFocusOnto(page, { from: termsOfService, to: privacyPolicy, key: "Shift+Tab", placement: "wholly" });
  await moveFocusOnto(page, { from: privacyPolicy, to: termsOfService, key: "Tab", placement: "wholly" });
  await moveFocusOnto(page, { from: privacyPolicy, to: termsOfService, key: "Tab", placement: "partly" });
});

test("on a refused long form, a one-line field and its message come back wholly in view", async ({ page }) => {
  await openNewBrandPage(page);
  await page.locator("#name").fill(uniqueIdentifier("brand"));
  await page.locator("#supportEmail").fill("not an address");
  await page.locator("#btnCreate").click();

  const field = page.locator("#supportEmail");
  const message = page.locator("#supportEmail-error");
  await expect(message).toHaveText("Enter a valid support email address.");
  await expect(field).toHaveAttribute("aria-invalid", "true");
  await expectFocused(field);
  await expectWhollyBelowHeader(field);
  await expectWhollyInView(message);
});
