// Exact duration controls on Settings - Tokens across Chromium, Firefox and WebKit (#1204
// decisions 4 and 6). Runs in parallel alongside other specs, so every native form POST to
// /admin/settings/tokens is intercepted locally before reaching the server, leaving global
// settings untouched.
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

const tokensUrl = `${env.adminUrl}/admin/settings/tokens`;

test("keyboard navigation moves from 30 days to 1 month past weeks, preserves focus, announces status, and posts a single matching unit", async ({
  page,
}) => {
  // Install the POST interceptor before navigation so any unexpected submit during unit selection
  // or keyboard navigation stays local and never writes shared global settings (#1204).
  const postedBodies: string[] = [];
  await page.route("**/admin/settings/tokens", async (route) => {
    if (route.request().method() === "POST") {
      postedBodies.push(route.request().postData() ?? "");
      await route.fulfill({ status: 200, contentType: "text/html", body: "<html><body>intercepted</body></html>" });
      return;
    }
    await route.continue();
  });

  await page.goto(tokensUrl);

  const idleAmount = page.locator("#refreshTokenOfflineIdleTimeoutAmount");
  const idleUnit = page.locator("#refreshTokenOfflineIdleTimeoutUnit");
  const idleReadout = page.locator("#refreshTokenOfflineIdleTimeoutDescription");
  const idleNote = page.locator("#refreshTokenOfflineIdleTimeoutUnitNote");
  const idleField = page.locator('[data-duration-field][data-duration-amount-id="refreshTokenOfflineIdleTimeoutAmount"]');
  const idleStatus = idleField.locator("[data-duration-live-status]");

  // Baseline seeded value (2,592,000s) opens as 30 days with fixed fallback hidden.
  await expect(idleAmount).toHaveValue("30");
  await expect(idleUnit).toBeVisible();
  await expect(idleUnit).toBeEnabled();
  await expect(idleUnit).toHaveValue("days");
  await expect(page.locator("#refreshTokenOfflineIdleTimeoutFixedUnit")).toBeHidden();
  await expect(idleReadout).toHaveText("30 days");

  // Move keyboard focus from the amount input to the unit selector via Tab, then ArrowDown past
  // incompatible weeks straight to months without moving focus or submitting.
  await idleAmount.focus();
  await page.keyboard.press("Tab");
  await expect(idleUnit).toBeFocused();

  await page.keyboard.press("ArrowDown");
  await expect(idleUnit).toBeFocused();
  await expect(idleUnit).toHaveValue("months");
  await expect(idleAmount).toHaveValue("1");
  await expect(idleReadout).toHaveText("30 days");
  await expect(idleStatus).toHaveText("Converted to 1 month.");

  // ArrowUp skips weeks back to 30 days with focus preserved.
  await page.keyboard.press("ArrowUp");
  await expect(idleUnit).toBeFocused();
  await expect(idleUnit).toHaveValue("days");
  await expect(idleAmount).toHaveValue("30");
  await expect(idleReadout).toHaveText("30 days");
  await expect(idleStatus).toHaveText("Converted to 30 days.");

  // Choosing incompatible weeks explicitly keeps 30 days and explains both units and replacement.
  await idleUnit.selectOption("weeks");
  await expect(idleUnit).toHaveValue("days");
  await expect(idleAmount).toHaveValue("30");
  await expect(idleReadout).toHaveText("30 days");
  await expect(idleNote).toHaveText("30 days can't be converted to Weeks. Clear the amount, choose Weeks, and enter a new number.");

  // Clearing the amount permits selecting weeks and entering a replacement.
  await idleAmount.fill("");
  await expect(idleNote).toHaveText("");
  await idleUnit.selectOption("weeks");
  await expect(idleUnit).toHaveValue("weeks");
  await idleAmount.fill("1");
  await expect(idleReadout).toHaveText("7 days");

  // No navigation or unit-selection step may have submitted the form before clicking Save.
  expect(postedBodies).toEqual([]);

  await page.locator("#btnSave").click();
  await expect.poll(() => postedBodies.length).toBe(1);
  expect(postedBodies).toHaveLength(1);

  const params = new URLSearchParams(postedBodies[0]);
  expect(params.getAll("tokenExpirationAmount")).toEqual(["5"]);
  expect(params.getAll("tokenExpirationUnit")).toEqual(["minutes"]);
  expect(params.getAll("refreshTokenOfflineIdleTimeoutAmount")).toEqual(["1"]);
  expect(params.getAll("refreshTokenOfflineIdleTimeoutUnit")).toEqual(["weeks"]);
  expect(params.getAll("refreshTokenOfflineMaxLifetimeAmount")).toEqual(["365"]);
  expect(params.getAll("refreshTokenOfflineMaxLifetimeUnit")).toEqual(["days"]);
  expect(params.has("tokenExpirationInSeconds")).toBe(false);
  expect(params.has("refreshTokenOfflineIdleTimeoutInSeconds")).toBe(false);
  expect(params.has("refreshTokenOfflineMaxLifetimeInSeconds")).toBe(false);
});

test("with scripts off, fixed visible units stay linked to each amount and submit exactly one matching unit per field", async ({
  page,
  browser,
}) => {
  const storageState = await page.context().storageState();
  const context = await browser.newContext({ javaScriptEnabled: false, storageState });
  try {
    const noScriptPage = await context.newPage();
    const postedBodies: string[] = [];
    await noScriptPage.route("**/admin/settings/tokens", async (route) => {
      if (route.request().method() === "POST") {
        postedBodies.push(route.request().postData() ?? "");
        await route.fulfill({ status: 200, contentType: "text/html", body: "<html><body>intercepted</body></html>" });
        return;
      }
      await route.continue();
    });

    await noScriptPage.goto(tokensUrl);

    const tokenAmount = noScriptPage.locator("#tokenExpirationAmount");
    const tokenFixedUnit = noScriptPage.locator("#tokenExpirationFixedUnit");
    const tokenSelect = noScriptPage.locator("#tokenExpirationUnit");

    await expect(tokenAmount).toHaveValue("5");
    await expect(tokenFixedUnit).toBeVisible();
    await expect(tokenFixedUnit).toHaveText("Minutes");
    await expect(tokenAmount).toHaveAttribute("aria-describedby", /\btokenExpirationFixedUnit\b/);
    await expect(tokenSelect).toBeHidden();
    await expect(tokenSelect).toBeDisabled();

    await expect(noScriptPage.locator("#refreshTokenOfflineIdleTimeoutAmount")).toHaveValue("30");
    await expect(noScriptPage.locator("#refreshTokenOfflineIdleTimeoutFixedUnit")).toHaveText("Days");
    await expect(noScriptPage.locator("#refreshTokenOfflineMaxLifetimeAmount")).toHaveValue("365");
    await expect(noScriptPage.locator("#refreshTokenOfflineMaxLifetimeFixedUnit")).toHaveText("Days");

    await tokenAmount.fill("10");
    expect(postedBodies).toEqual([]);
    await noScriptPage.locator("#btnSave").click();
    await expect.poll(() => postedBodies.length).toBe(1);
    expect(postedBodies).toHaveLength(1);

    const params = new URLSearchParams(postedBodies[0]);
    expect(params.getAll("tokenExpirationAmount")).toEqual(["10"]);
    expect(params.getAll("tokenExpirationUnit")).toEqual(["minutes"]);
    expect(params.getAll("refreshTokenOfflineIdleTimeoutAmount")).toEqual(["30"]);
    expect(params.getAll("refreshTokenOfflineIdleTimeoutUnit")).toEqual(["days"]);
    expect(params.getAll("refreshTokenOfflineMaxLifetimeAmount")).toEqual(["365"]);
    expect(params.getAll("refreshTokenOfflineMaxLifetimeUnit")).toEqual(["days"]);
    expect(params.has("tokenExpirationInSeconds")).toBe(false);
  } finally {
    await context.close();
  }
});
