// Settings - Sessions and Tokens. Runs alone, and every test puts the settings back. The look of the
// pages is Settings - Branding, in admin-console/branding/brands.system.ts.
import { expect, test } from "../../../lib/fixtures";
import { env } from "../../../lib/environment";
import { expectFieldRefusal } from "../../../lib/admin-console";
import { openSignIn, signInThroughClient, submitPassword, testRedirectUri, type BrowserSignIn } from "../../../lib/browser-sign-in";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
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

test("token settings are saved, and refused when inconsistent or not whole numbers", async ({ page }) => {
  await withSettingsRestored(page, tokensPath, async () => {
    // An unrefused duration edited to an invalid value updates its live readout without setting
    // aria-invalid (#845 D3).
    await page.goto(`${env.adminUrl}${tokensPath}`);
    const tokenLifetime = page.locator("#tokenExpirationInSeconds");
    await tokenLifetime.fill("abc");
    await expect(page.locator('[data-duration-for="tokenExpirationInSeconds"]')).toHaveText("Enter a whole number of seconds using digits 0 to 9.");
    await expect(tokenLifetime).not.toHaveAttribute("aria-invalid");
    await tokenLifetime.fill("0");
    await expect(page.locator('[data-duration-for="tokenExpirationInSeconds"]')).toHaveText("Enter at least 1 second.");
    await expect(tokenLifetime).not.toHaveAttribute("aria-invalid");

    for (const { values, field, message } of [
      {
        values: { refreshTokenOfflineIdleTimeoutInSeconds: "7200", refreshTokenOfflineMaxLifetimeInSeconds: "3600" },
        field: "refreshTokenOfflineIdleTimeoutInSeconds",
        message: "The offline idle timeout can't be longer than the offline maximum lifetime.",
      },
      // Not a whole number: refused by the console itself, rather than sent as 0.
      {
        values: { refreshTokenOfflineMaxLifetimeInSeconds: "1.5" },
        field: "refreshTokenOfflineMaxLifetimeInSeconds",
        message: "Enter the offline maximum lifetime as a whole number of seconds using digits 0 to 9.",
      },
    ]) {
      await page.goto(`${env.adminUrl}${tokensPath}`);
      await fillSettingsForm(page, values);
      await page.locator("#btnSave").click();
      await expectFieldRefusal(page, field, message);
      await page.waitForLoadState();
      if (values.refreshTokenOfflineMaxLifetimeInSeconds === "1.5") {
        const offlineMax = page.locator("#refreshTokenOfflineMaxLifetimeInSeconds");
        const readout = page.locator('[data-duration-for="refreshTokenOfflineMaxLifetimeInSeconds"]');
        await expect(readout).toHaveText("");
        await offlineMax.fill("ab");
        await expect(readout).toHaveText("Enter a whole number of seconds using digits 0 to 9.");
        await expect(page.locator("#refreshTokenOfflineMaxLifetimeInSeconds-error")).toHaveCount(0);
        await expect(offlineMax).toHaveAttribute("aria-invalid", "true");
        await offlineMax.fill("3600");
        await expect(readout).toHaveText("1 hour");
        await expect(offlineMax).not.toHaveAttribute("aria-invalid");
      }
    }

    await page.goto(`${env.adminUrl}${tokensPath}`);
    await fillSettingsForm(page, { tokenExpirationInSeconds: "321", includeOpenIDConnectClaimsInAccessToken: true });
    await saveSettings(page);
    expect(await readSettingsForm(page, tokensPath)).toMatchObject({
      tokenExpirationInSeconds: "321",
      includeOpenIDConnectClaimsInAccessToken: true,
    });
  });
});
