// The suite's checks that follow a page's direction, against pages of their own drawn with
// setContent: the walk's fit check (fitsIn, lib/translations.ts) for the table's Arabic row, read
// right to left, and expectAfter (lib/reading-direction.ts), which the brand preview spec holds the
// preview beside the form with, over a two-column grid such as the brand editor's. A check left
// assuming left to right would fail only in the whole suite, against the environment, so these
// show the checks themselves right in either direction (#667). Needs no environment:
// npx playwright test tests/accessibility/direction-checks.spec.ts --project chromium --no-deps
import { expect, test } from "@playwright/test";
import { expectAfter } from "../../lib/reading-direction";
import { fitsIn, translations } from "../../lib/translations";

test("an Arabic page, marked ar and rtl, fits the Arabic row, its closed drawer beyond the right edge left out", async ({ page }) => {
  const arabic = translations.find((translation) => translation.tag === "ar");
  expect(arabic, "the table's Arabic row").toBeDefined();
  expect(arabic!.regionalTag).toBe("ar-EG");
  await page.setViewportSize({ width: 320, height: 740 });
  // The console's closed drawer, a button in it, waits wholly beyond the right edge, where the page
  // cannot scroll to.
  await page.setContent(
    '<!DOCTYPE html><html lang="ar" dir="rtl"><body style="margin: 0"><h1>تسجيل الدخول</h1>' +
      '<nav style="position: fixed; top: 0; left: 100%; width: 256px"><button>الإعدادات</button></nav></body></html>',
  );
  await fitsIn(page, arabic!);
});

for (const dir of ["ltr", "rtl"] as const) {
  test(`in a two-column grid read ${dir}, the second column stands after the first, and not after it read the other way`, async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.setContent(
      `<!DOCTYPE html><html lang="en" dir="${dir}"><body style="margin: 0">` +
        '<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 24px"><form id="first">Form</form><aside id="second">Preview</aside></div></body></html>',
    );
    const first = (await page.locator("#first").boundingBox())!;
    const second = (await page.locator("#second").boundingBox())!;
    expectAfter(second, first, dir, `the second column after the first (${dir})`);
    expect(() => expectAfter(second, first, dir === "ltr" ? "rtl" : "ltr", "read the other way")).toThrow();
  });
}
