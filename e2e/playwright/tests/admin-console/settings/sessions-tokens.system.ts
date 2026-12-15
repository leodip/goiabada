// Settings - Sessions and Tokens. Runs alone, and every test puts the settings back. The look of the
// pages is Settings - Branding, in admin-console/branding/brands.system.ts.
import { expect, test } from "../../../lib/fixtures";
import { env } from "../../../lib/environment";
import { expectFieldRefusal } from "../../../lib/admin-console";
import { openSignIn, signInThroughClient, submitPassword, testRedirectUri, type BrowserSignIn } from "../../../lib/browser-sign-in";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { holdScript } from "../../../lib/hold";
import { authorizeAgain, expectSessionDeleted, sessionIds } from "../../../lib/sessions";
import { browserSignInClient } from "../../../lib/test-clients";

const sessionsPath = "/admin/settings/sessions";
const tokensPath = "/admin/settings/tokens";

test("session timeouts are saved, and refused when inconsistent or not whole numbers", async ({ page }) => {
  await withSettingsRestored(page, sessionsPath, async () => {
    for (const { values, field, message } of [
      {
        values: { userSessionIdleTimeoutInSeconds: "90000", userSessionMaxLifetimeInSeconds: "86400" },
        field: "userSessionIdleTimeoutInSeconds",
        message: "The idle timeout can't be longer than the maximum lifetime.",
      },
      // Not a whole number: refused by the console itself, at its field.
      {
        values: { userSessionMaxLifetimeInSeconds: "abc" },
        field: "userSessionMaxLifetimeInSeconds",
        message: "Enter the maximum lifetime as a whole number of seconds using digits 0 to 9.",
      },
    ]) {
      await page.goto(`${env.adminUrl}${sessionsPath}`);
      await fillSettingsForm(page, values);
      await page.locator("#btnSave").click();
      await expectFieldRefusal(page, field, message);
      await page.waitForLoadState();
      if (values.userSessionMaxLifetimeInSeconds === "abc") {
        // The readout stays silent about an invalid number on the refused field until edited, when
        // the live check removes the stale server sentence and drives aria-invalid (#845 decision 14, D2).
        const maxLifetime = page.locator("#userSessionMaxLifetimeInSeconds");
        const readout = page.locator('[data-duration-for="userSessionMaxLifetimeInSeconds"]');
        await expect(readout).toHaveText("");
        await maxLifetime.fill("ab");
        await expect(readout).toHaveText("Enter a whole number of seconds using digits 0 to 9.");
        await expect(page.locator("#userSessionMaxLifetimeInSeconds-error")).toHaveCount(0);
        await expect(maxLifetime).toHaveAttribute("aria-invalid", "true");
        await maxLifetime.fill("0");
        await expect(readout).toHaveText("Enter at least 1 second.");
        await expect(maxLifetime).toHaveAttribute("aria-invalid", "true");
        await maxLifetime.fill("+90");
        await expect(readout).toHaveText("1 minute, 30 seconds");
        await expect(maxLifetime).not.toHaveAttribute("aria-invalid");
        await maxLifetime.fill("3600");
        await expect(readout).toHaveText("1 hour");
        await expect(maxLifetime).not.toHaveAttribute("aria-invalid");
      } else if (values.userSessionIdleTimeoutInSeconds === "90000") {
        await expect(page.locator('[data-duration-for="userSessionIdleTimeoutInSeconds"]')).toHaveText("1 day, 1 hour");
      }
    }

    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await expect(page.locator('[data-duration-for="keepSignedInIdleTimeoutInSeconds"]')).toHaveText("7 days");
    await expect(page.locator('[data-duration-for="keepSignedInMaxLifetimeInSeconds"]')).toHaveText("30 days");
    await fillSettingsForm(page, {
      userSessionIdleTimeoutInSeconds: "3600",
      userSessionMaxLifetimeInSeconds: "43200",
      keepSignedInIdleTimeoutInSeconds: "172800",
      keepSignedInMaxLifetimeInSeconds: "1209600",
    });
    await saveSettings(page);
    expect(await readSettingsForm(page, sessionsPath)).toMatchObject({
      userSessionIdleTimeoutInSeconds: "3600",
      userSessionMaxLifetimeInSeconds: "43200",
      keepSignedInIdleTimeoutInSeconds: "172800",
      keepSignedInMaxLifetimeInSeconds: "1209600",
    });
  });
});

// Keep users signed in after the browser closes: three radio buttons, Let each user choose as seeded,
// and under Always the sign-in cookie outlives the browser with the maximum lifetime as its expiry, while
// under Never it is a session cookie, skipping the question either way (#743, #1107, #1167).
const keepSignedInLabels = { always: "Always", ask: "Let each user choose", never: "Never" } as const;
const signInCookie = "__Host-authserver";

test("keep users signed in is saved, and under Always the sign-in cookie outlives the browser while under Never it ends with it", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  await withSettingsRestored(page, sessionsPath, async () => {
    const maxLifetime = Number((await readSettingsForm(page, sessionsPath)).userSessionMaxLifetimeInSeconds);
    expect(maxLifetime).toBeGreaterThan(0);
    const modes = page.getByRole("group", { name: "Keep users signed in after the browser closes" });
    await expect(modes.getByRole("radio")).toHaveCount(3);
    await expect(modes.getByRole("radio", { name: keepSignedInLabels.ask, exact: true })).toBeChecked();

    for (const mode of ["always", "never"] as const) {
      await page.goto(`${env.adminUrl}${sessionsPath}`);
      await page.getByRole("radio", { name: keepSignedInLabels[mode], exact: true }).check();
      await saveSettings(page);
      await expect(page.getByRole("radio", { name: keepSignedInLabels[mode], exact: true })).toBeChecked();
      expect(await readSettingsForm(page, sessionsPath)).toMatchObject({ keepSignedIn: mode });

      const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
      const visitedPaths: string[] = [];
      signIn.on("response", (response) => {
        const url = new URL(response.url());
        if (url.origin === new URL(env.authUrl).origin) visitedPaths.push(url.pathname);
      });
      try {
        await expect(signIn.locator('input[name="password"]')).toBeVisible();
        await submitPassword(signIn, user.email, user.password);
        await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri));
        expect(visitedPaths, `the keep-signed-in question must be skipped under ${mode}`).not.toContain("/auth/keep-signed-in");

        const cookie = (await context.cookies(env.authUrl)).find((c) => c.name === signInCookie);
        expect(cookie, `no ${signInCookie} cookie under ${mode}`).toBeDefined();
        if (mode === "always") {
          expect(cookie!.expires * 1000, "an expiry, the maximum lifetime from now").toBeGreaterThan(Date.now() + (maxLifetime - 600) * 1000);
          expect(cookie!.expires * 1000).toBeLessThan(Date.now() + (maxLifetime + 60) * 1000);
        } else {
          expect(cookie!.expires, "a session cookie, which ends with the browser").toBe(-1);
        }
      } finally {
        await context.close();
      }
    }
  });
});

test("the session cap is refused out of range, and past it a sign-in ends the user's least recently used session", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  await withSettingsRestored(page, sessionsPath, async () => {
    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await fillSettingsForm(page, { maxUserSessionsPerUser: "1001" });
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "maxUserSessionsPerUser", "The maximum sessions per user must be between 0 and 1000.");

    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await fillSettingsForm(page, { maxUserSessionsPerUser: "2" });
    await saveSettings(page);
    expect(await readSettingsForm(page, sessionsPath)).toMatchObject({ maxUserSessionsPerUser: "2" });

    // Three browsers, each signing the user in after the one before: the third sign-in ends the first's
    // session, and the first browser is asked for the password again.
    const signIns: BrowserSignIn[] = [];
    const signInAgain = async () =>
      signIns.push(await signInThroughClient(browser, { clientId: client.identifier, email: user.email, password: user.password, scope: "openid" }));
    try {
      await signInAgain();
      const [first] = await sessionIds(page, user.id);
      await signInAgain();
      await signInAgain();
      const left = await sessionIds(page, user.id);
      expect(left).toHaveLength(2);
      expect(left).not.toContain(first);
      expect((await authorizeAgain(signIns[0].context, client.identifier)).landed).toBe("password");
      expect((await authorizeAgain(signIns[2].context, client.identifier)).landed).toBe("client");
      await expectSessionDeleted(page, first, "session_cap");
    } finally {
      for (const signIn of signIns) await signIn.context.close();
    }
  });
});

test("token settings are saved with exact units, handle early and scriptless saves, and refuse invalid inputs in the chosen unit", async ({
  page,
  browser,
}) => {
  await withSettingsRestored(page, tokensPath, async () => {
    // An unrefused duration edited to an invalid or out-of-range value updates its live readout in
    // the chosen unit without setting aria-invalid (#845 D3, #1204 decision 7).
    await page.goto(`${env.adminUrl}${tokensPath}`);
    const tokenLifetime = page.locator("#tokenExpirationAmount");
    const tokenUnit = page.locator("#tokenExpirationUnit");
    const tokenReadout = page.locator("#tokenExpirationDescription");
    await expect(tokenLifetime).toHaveValue("5");
    await expect(tokenUnit).toHaveValue("minutes");
    await expect(tokenReadout).toHaveText("5 minutes");

    await tokenLifetime.fill("abc");
    await expect(tokenReadout).toHaveText("Enter a whole number using digits 0 to 9.");
    await expect(tokenLifetime).not.toHaveAttribute("aria-invalid");
    await tokenLifetime.fill("0");
    await expect(tokenReadout).toHaveText("Enter at least 1 minute (minimum: 1 second).");
    await expect(tokenLifetime).not.toHaveAttribute("aria-invalid");
    await tokenLifetime.fill("");
    await tokenUnit.selectOption("months");
    await tokenLifetime.fill("62");
    await expect(tokenReadout).toHaveText("Enter at most 61 months (maximum: 160,000,000 seconds).");
    await expect(tokenLifetime).not.toHaveAttribute("aria-invalid");

    // Idle > max in hours: authoritative API refusal mapped to chosen-unit guidance.
    await page.goto(`${env.adminUrl}${tokensPath}`);
    const idleAmount = page.locator("#refreshTokenOfflineIdleTimeoutAmount");
    const idleUnit = page.locator("#refreshTokenOfflineIdleTimeoutUnit");
    const maxAmount = page.locator("#refreshTokenOfflineMaxLifetimeAmount");
    const maxUnit = page.locator("#refreshTokenOfflineMaxLifetimeUnit");
    await idleAmount.fill("");
    await idleUnit.selectOption("hours");
    await idleAmount.fill("2");
    await maxAmount.fill("");
    await maxUnit.selectOption("hours");
    await maxAmount.fill("1");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(
      page,
      "refreshTokenOfflineIdleTimeoutAmount",
      "The offline idle timeout can't be longer than the offline maximum lifetime. Enter at most 1 hour.",
    );
    await expect(idleAmount).toHaveValue("2");
    await expect(idleUnit).toHaveValue("hours");

    // Malformed decimal: refused at the field, preserving amount and unit, staying silent until
    // edited, then handing over to live feedback without competing messages.
    await page.goto(`${env.adminUrl}${tokensPath}`);
    await maxAmount.fill("1.5");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "refreshTokenOfflineMaxLifetimeAmount", "Enter a whole number using digits 0 to 9.");
    await expect(maxAmount).toHaveValue("1.5");
    await expect(maxUnit).toHaveValue("days");
    const maxReadout = page.locator("#refreshTokenOfflineMaxLifetimeDescription");
    await expect(maxReadout).toHaveText("");
    await maxAmount.fill("ab");
    await expect(maxReadout).toHaveText("Enter a whole number using digits 0 to 9.");
    await expect(page.locator("#refreshTokenOfflineMaxLifetimeAmount-error")).toHaveCount(0);
    await expect(maxAmount).toHaveAttribute("aria-invalid", "true");
    await maxAmount.fill("40");
    await expect(maxReadout).toHaveText("40 days");
    await expect(maxAmount).not.toHaveAttribute("aria-invalid");

    // Real save & reopen: 90s reopens as 90 seconds, 5400s reopens as 90 minutes, 1 week reopens as 7 days.
    await page.goto(`${env.adminUrl}${tokensPath}`);
    await tokenLifetime.fill("");
    await tokenUnit.selectOption("seconds");
    await tokenLifetime.fill("90");
    await idleAmount.fill("");
    await idleUnit.selectOption("seconds");
    await idleAmount.fill("5400");
    await maxAmount.fill("");
    await maxUnit.selectOption("weeks");
    await maxAmount.fill("1");
    await saveSettings(page);
    await expect(tokenLifetime).toHaveValue("90");
    await expect(tokenUnit).toHaveValue("seconds");
    await expect(idleAmount).toHaveValue("90");
    await expect(idleUnit).toHaveValue("minutes");
    await expect(maxAmount).toHaveValue("7");
    await expect(maxUnit).toHaveValue("days");
    expect(await readSettingsForm(page, tokensPath)).toMatchObject({
      tokenExpirationInSeconds: "90",
      refreshTokenOfflineIdleTimeoutInSeconds: "5400",
      refreshTokenOfflineMaxLifetimeInSeconds: "604800",
    });

    // Save 1 month -> stores 2,592,000 seconds and reopens as 30 days.
    await page.goto(`${env.adminUrl}${tokensPath}`);
    await maxAmount.fill("");
    await maxUnit.selectOption("months");
    await maxAmount.fill("1");
    await saveSettings(page);
    await expect(maxAmount).toHaveValue("30");
    await expect(maxUnit).toHaveValue("days");
    expect(await readSettingsForm(page, tokensPath)).toMatchObject({
      refreshTokenOfflineMaxLifetimeInSeconds: "2592000",
    });

    // Restore 300s (5 minutes) first, then test an early submission before utils.js runs:
    // editing the visible "5 Minutes" to "7" and saving before enhancement stores 7 minutes (420s).
    await page.goto(`${env.adminUrl}${tokensPath}`);
    await fillSettingsForm(page, { tokenExpirationInSeconds: "300", includeOpenIDConnectClaimsInAccessToken: true });
    await saveSettings(page);

    const hold = await holdScript(page, "utils.js");
    try {
      await page.goto(`${env.adminUrl}${tokensPath}`, { waitUntil: "commit" });
      await expect(page.locator("#tokenExpirationFixedUnit")).toBeVisible();
      await expect(page.locator("#tokenExpirationFixedUnit")).toHaveText("Minutes");
      await expect(page.locator("#tokenExpirationUnit")).toBeDisabled();
      await page.locator("#tokenExpirationAmount").fill("7");
      await page.locator("#btnSave").click();
      await expect(page.getByText("Settings saved.", { exact: true })).toBeVisible();
    } finally {
      hold.release();
    }
    expect(await readSettingsForm(page, tokensPath)).toMatchObject({
      tokenExpirationInSeconds: "420",
      includeOpenIDConnectClaimsInAccessToken: true,
    });

    // Real save with scripts disabled: "7 Minutes" edited to "6" saves 6 minutes (360s).
    const storageState = await page.context().storageState();
    const noScriptContext = await browser.newContext({ javaScriptEnabled: false, storageState });
    try {
      const noScriptPage = await noScriptContext.newPage();
      await noScriptPage.goto(`${env.adminUrl}${tokensPath}`);
      await expect(noScriptPage.locator("#tokenExpirationAmount")).toHaveValue("7");
      await expect(noScriptPage.locator("#tokenExpirationFixedUnit")).toHaveText("Minutes");
      await noScriptPage.locator("#tokenExpirationAmount").fill("6");
      await noScriptPage.locator("#btnSave").click();
      await expect(noScriptPage.getByText("Settings saved.", { exact: true })).toBeVisible();
      await expect(noScriptPage.locator("#tokenExpirationAmount")).toHaveValue("6");
      await expect(noScriptPage.locator("#tokenExpirationFixedUnit")).toHaveText("Minutes");
    } finally {
      await noScriptContext.close();
    }

    expect(await readSettingsForm(page, tokensPath)).toMatchObject({
      tokenExpirationInSeconds: "360",
      includeOpenIDConnectClaimsInAccessToken: true,
    });
  });
});
