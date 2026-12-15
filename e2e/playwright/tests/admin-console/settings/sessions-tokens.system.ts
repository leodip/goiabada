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

test("session timeouts are grouped by sign-in choice, saved with exact units, and refused in the chosen unit", async ({ page }) => {
  await withSettingsRestored(page, sessionsPath, async () => {
    const regIdleAmount = page.locator("#userSessionIdleTimeoutAmount");
    const regIdleUnit = page.locator("#userSessionIdleTimeoutUnit");
    const regMaxAmount = page.locator("#userSessionMaxLifetimeAmount");
    const regMaxUnit = page.locator("#userSessionMaxLifetimeUnit");
    const keepIdleAmount = page.locator("#keepSignedInIdleTimeoutAmount");
    const keepIdleUnit = page.locator("#keepSignedInIdleTimeoutUnit");
    const keepMaxAmount = page.locator("#keepSignedInMaxLifetimeAmount");
    const keepMaxUnit = page.locator("#keepSignedInMaxLifetimeUnit");
    const inactiveBadge = page.locator("#keepSignedInInactiveBadge");
    const equalNote = page.locator("#sessionEqualLimitsNote");

    // Fresh defaults open in clean units with Let each user choose checked and no inactive/equal alerts.
    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await expect(page.getByRole("radio", { name: keepSignedInLabels.ask, exact: true })).toBeChecked();
    await expect(regIdleAmount).toHaveValue("2");
    await expect(regIdleUnit).toHaveValue("hours");
    await expect(regMaxAmount).toHaveValue("1");
    await expect(regMaxUnit).toHaveValue("days");
    await expect(keepIdleAmount).toHaveValue("7");
    await expect(keepIdleUnit).toHaveValue("days");
    await expect(keepMaxAmount).toHaveValue("30");
    await expect(keepMaxUnit).toHaveValue("days");
    await expect(page.locator('[data-duration-for="keepSignedInIdleTimeoutAmount"]')).toHaveText("7 days");
    await expect(page.locator('[data-duration-for="keepSignedInMaxLifetimeAmount"]')).toHaveText("30 days");
    await expect(inactiveBadge).toBeHidden();
    await expect(equalNote).toBeHidden();

    // Regular idle > max in hours: refused at Regular idle with group-named chosen-unit guidance.
    await regIdleAmount.fill("25");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(
      page,
      "userSessionIdleTimeoutAmount",
      "In Regular sessions, the idle timeout can't be longer than the maximum lifetime. Enter at most 24 hours.",
    );
    await expect(page.locator('[data-duration-for="userSessionIdleTimeoutAmount"]')).toHaveText("1 day, 1 hour");

    // Not a whole number: refused by the console itself, staying silent until edited, then handing
    // over to live validation in the chosen unit without competing messages (#845 D2, #1204).
    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await regMaxAmount.fill("abc");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(page, "userSessionMaxLifetimeAmount", "Regular sessions: Enter a whole number using digits 0 to 9.");
    const maxReadout = page.locator('[data-duration-for="userSessionMaxLifetimeAmount"]');
    await expect(maxReadout).toHaveText("");
    await regMaxAmount.fill("ab");
    await expect(maxReadout).toHaveText("Enter a whole number using digits 0 to 9.");
    await expect(page.locator("#userSessionMaxLifetimeAmount-error")).toHaveCount(0);
    await expect(regMaxAmount).toHaveAttribute("aria-invalid", "true");
    await regMaxAmount.fill("0");
    await expect(maxReadout).toHaveText("Enter at least 1 day (minimum: 1 second).");
    await expect(regMaxAmount).toHaveAttribute("aria-invalid", "true");
    await regMaxAmount.fill("");
    await regMaxUnit.selectOption("seconds");
    await regMaxAmount.fill("+90");
    await expect(maxReadout).toHaveText("1 minute, 30 seconds");
    await expect(regMaxAmount).not.toHaveAttribute("aria-invalid");
    await regMaxAmount.fill("3600");
    await expect(maxReadout).toHaveText("1 hour");
    await expect(regMaxAmount).not.toHaveAttribute("aria-invalid");

    // Under Always, the kept-signed-in group is marked inactive, remains enabled, and still
    // enforces its cross-group lower limit on submit while keeping Always selected.
    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await page.getByRole("radio", { name: keepSignedInLabels.always, exact: true }).check();
    await expect(inactiveBadge).toBeVisible();
    await expect(keepIdleAmount).toBeEnabled();
    await keepIdleAmount.fill("");
    await keepIdleUnit.selectOption("hours");
    await keepIdleAmount.fill("1");
    await page.locator("#btnSave").click();
    await expectFieldRefusal(
      page,
      "keepSignedInIdleTimeoutAmount",
      "In Sessions for users who choose to stay signed in on this browser, the idle timeout can't be shorter than the Regular sessions idle timeout. Enter at least 2 hours.",
    );
    await expect(page.getByRole("radio", { name: keepSignedInLabels.always, exact: true })).toBeChecked();
    await expect(inactiveBadge).toBeVisible();
    await expect(keepIdleAmount).toHaveValue("1");
    await expect(keepIdleUnit).toHaveValue("hours");

    // Migrated equal limits (1800s / 14400s in both pairs) reopen cleanly, show the equal-limits
    // note under Let each user choose, and save unchanged without altering stored seconds.
    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await fillSettingsForm(page, {
      keepSignedIn: "ask",
      userSessionIdleTimeoutInSeconds: "1800",
      userSessionMaxLifetimeInSeconds: "14400",
      keepSignedInIdleTimeoutInSeconds: "1800",
      keepSignedInMaxLifetimeInSeconds: "14400",
    });
    await saveSettings(page);
    await expect(regIdleAmount).toHaveValue("30");
    await expect(regIdleUnit).toHaveValue("minutes");
    await expect(regMaxAmount).toHaveValue("4");
    await expect(regMaxUnit).toHaveValue("hours");
    await expect(keepIdleAmount).toHaveValue("30");
    await expect(keepIdleUnit).toHaveValue("minutes");
    await expect(keepMaxAmount).toHaveValue("4");
    await expect(keepMaxUnit).toHaveValue("hours");
    await expect(equalNote).toBeVisible();
    await saveSettings(page);
    expect(await readSettingsForm(page, sessionsPath)).toMatchObject({
      keepSignedIn: "ask",
      userSessionIdleTimeoutInSeconds: "1800",
      userSessionMaxLifetimeInSeconds: "14400",
      keepSignedInIdleTimeoutInSeconds: "1800",
      keepSignedInMaxLifetimeInSeconds: "14400",
    });

    // Equal elapsed times in different units (2 hours / 1 day vs 120 minutes / 24 hours) also show
    // the equal-limits note under Let each user choose; switching to Always preserves drafts,
    // shows the inactive badge, and hides the equal-limits note until switched back.
    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await regIdleAmount.fill("");
    await regIdleUnit.selectOption("hours");
    await regIdleAmount.fill("2");
    await regMaxAmount.fill("");
    await regMaxUnit.selectOption("days");
    await regMaxAmount.fill("1");
    await keepIdleAmount.fill("");
    await keepIdleUnit.selectOption("minutes");
    await keepIdleAmount.fill("120");
    await keepMaxAmount.fill("");
    await keepMaxUnit.selectOption("hours");
    await keepMaxAmount.fill("24");
    await expect(equalNote).toBeVisible();
    await page.getByRole("radio", { name: keepSignedInLabels.always, exact: true }).check();
    await expect(inactiveBadge).toBeVisible();
    await expect(equalNote).toBeHidden();
    await expect(keepIdleAmount).toHaveValue("120");
    await expect(keepIdleUnit).toHaveValue("minutes");
    await expect(keepMaxAmount).toHaveValue("24");
    await expect(keepMaxUnit).toHaveValue("hours");
    await page.getByRole("radio", { name: keepSignedInLabels.ask, exact: true }).check();
    await expect(inactiveBadge).toBeHidden();
    await expect(equalNote).toBeVisible();

    // Editing and saving inactive values under Always persists them cleanly.
    await fillSettingsForm(page, {
      keepSignedIn: "always",
      userSessionIdleTimeoutInSeconds: "3600",
      userSessionMaxLifetimeInSeconds: "43200",
      keepSignedInIdleTimeoutInSeconds: "172800",
      keepSignedInMaxLifetimeInSeconds: "1209600",
    });
    await saveSettings(page);
    await expect(inactiveBadge).toBeVisible();
    await expect(equalNote).toBeHidden();
    expect(await readSettingsForm(page, sessionsPath)).toMatchObject({
      keepSignedIn: "always",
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
