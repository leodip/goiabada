// Settings - Sessions and Tokens. Runs alone, and every test puts the settings back. The look of the
// pages is Settings - Branding, in admin-console/branding/brands.system.ts.
import { expect, test } from "../../../lib/fixtures";
import { env } from "../../../lib/environment";
import { clientUrl, expectFieldRefusal, grantClientPermission, readClientSecret } from "../../../lib/admin-console";
import { openSignIn, signInThroughClient, submitPassword, testRedirectUri, type BrowserSignIn } from "../../../lib/browser-sign-in";
import { clientCredentialsToken, userTokens } from "../../../lib/oauth";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { authorizeAgain, expectSessionDeleted, sessionIds } from "../../../lib/sessions";
import { browserSignInClient, passwordGrantClient } from "../../../lib/test-clients";

const sessionsPath = "/admin/settings/sessions";
const tokensPath = "/admin/settings/tokens";

test("session timeouts are saved, and refused when out of range or inconsistent", async ({ page }) => {
  await withSettingsRestored(page, sessionsPath, async () => {
    for (const { values, field, message } of [
      { values: { userSessionIdleTimeoutInSeconds: "0" }, field: "userSessionIdleTimeoutInSeconds", message: "The idle timeout must be greater than zero." },
      {
        values: { userSessionIdleTimeoutInSeconds: "90000", userSessionMaxLifetimeInSeconds: "86400" },
        field: "userSessionIdleTimeoutInSeconds",
        message: "The idle timeout can't be longer than the maximum lifetime.",
      },
      // Not a whole number: refused by the console itself, at its field.
      {
        values: { userSessionMaxLifetimeInSeconds: "abc" },
        field: "userSessionMaxLifetimeInSeconds",
        message: "Enter the maximum lifetime as a whole number of seconds.",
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
        await expect(readout).toHaveText("Enter a whole number of seconds.");
        await expect(page.locator("#userSessionMaxLifetimeInSeconds-error")).toHaveCount(0);
        await expect(maxLifetime).toHaveAttribute("aria-invalid", "true");
        await maxLifetime.fill("3600");
        await expect(readout).toHaveText("1 hour");
        await expect(maxLifetime).not.toHaveAttribute("aria-invalid");
      } else if (values.userSessionIdleTimeoutInSeconds === "90000") {
        await expect(page.locator('[data-duration-for="userSessionIdleTimeoutInSeconds"]')).toHaveText("1 day, 1 hour");
      }
    }

    await page.goto(`${env.adminUrl}${sessionsPath}`);
    await fillSettingsForm(page, { userSessionIdleTimeoutInSeconds: "3600", userSessionMaxLifetimeInSeconds: "43200" });
    await saveSettings(page);
    expect(await readSettingsForm(page, sessionsPath)).toMatchObject({ userSessionIdleTimeoutInSeconds: "3600", userSessionMaxLifetimeInSeconds: "43200" });
  });
});

// Keep users signed in after the browser closes: three radio buttons, Let each user choose as seeded,
// and each mode saved is the one the page shows chosen afterwards.
const keepSignedInLabels = { always: "Always", ask: "Let each user choose", never: "Never" } as const;

test("keep users signed in after the browser closes is saved as Always, Let each user choose or Never", async ({ page }) => {
  await withSettingsRestored(page, sessionsPath, async () => {
    const modes = page.getByRole("group", { name: "Keep users signed in after the browser closes" });
    await expect(modes.getByRole("radio")).toHaveCount(3);
    await expect(modes.getByRole("radio", { name: keepSignedInLabels.ask, exact: true })).toBeChecked();

    for (const mode of ["always", "never", "ask"] as const) {
      await page.goto(`${env.adminUrl}${sessionsPath}`);
      await page.getByRole("radio", { name: keepSignedInLabels[mode], exact: true }).check();
      await saveSettings(page);
      await expect(page.getByRole("radio", { name: keepSignedInLabels[mode], exact: true })).toBeChecked();
      expect(await readSettingsForm(page, sessionsPath)).toMatchObject({ keepSignedIn: mode });
    }
  });
});

// On https the auth server's session cookie carries the __Host- prefix.
const signInCookie = "__Host-authserver";

// Under Always and Never the password page asks nothing: under Always the sign-in cookie outlives
// the browser, with the idle timeout as its expiry, and under Never it is a session cookie, which the
// browser drops when it closes (#743 decisions 2 and 5).
test("under Always the sign-in cookie outlives the browser and under Never it ends with it, with no box either way", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  await withSettingsRestored(page, sessionsPath, async () => {
    const idleTimeout = Number((await readSettingsForm(page, sessionsPath)).userSessionIdleTimeoutInSeconds);
    expect(idleTimeout).toBeGreaterThan(0);

    for (const mode of ["always", "never"] as const) {
      await page.goto(`${env.adminUrl}${sessionsPath}`);
      await page.getByRole("radio", { name: keepSignedInLabels[mode], exact: true }).check();
      await saveSettings(page);

      const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
      try {
        await expect(signIn.locator('input[name="password"]')).toBeVisible();
        await expect(signIn.getByRole("checkbox", { name: /keep me signed in/i })).toHaveCount(0);
        await submitPassword(signIn, user.email, user.password);
        await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri));

        const cookie = (await context.cookies(env.authUrl)).find((c) => c.name === signInCookie);
        expect(cookie, `no ${signInCookie} cookie under ${mode}`).toBeDefined();
        if (mode === "always") {
          expect(cookie!.expires * 1000, "an expiry, the idle timeout from now").toBeGreaterThan(Date.now() + (idleTimeout - 600) * 1000);
          expect(cookie!.expires * 1000).toBeLessThan(Date.now() + (idleTimeout + 60) * 1000);
        } else {
          expect(cookie!.expires, "a session cookie, which ends with the browser").toBe(-1);
        }
      } finally {
        await context.close();
      }
    }
  });
});

test("a duration is read out in words under its field as it is typed", async ({ page }) => {
  // Nothing is saved: the readout is the page's own.
  await page.goto(`${env.adminUrl}${sessionsPath}`);
  const idleTimeout = page.locator("#userSessionIdleTimeoutInSeconds");
  const readout = page.locator('[data-duration-for="userSessionIdleTimeoutInSeconds"]');
  for (const [value, words] of [
    ["5400", "1 hour, 30 minutes"],
    ["90061", "1 day, 1 hour, 1 minute, 1 second"],
    ["abc", "Enter a whole number of seconds."],
    ["999999999", "That's too long. Enter a shorter duration."],
  ]) {
    await idleTimeout.fill(value);
    await expect(readout).toHaveText(words);
    await expect(idleTimeout).not.toHaveAttribute("aria-invalid");
  }
});

test("a duration is read out in Portuguese on a page in Portuguese", async ({ page }) => {
  // Nothing is saved: the readout is the page's own.
  await page.goto(`${env.adminUrl}${sessionsPath}?ui_locales=pt-BR`);
  await expect(page.locator("html")).toHaveAttribute("data-catalog-lang", "pt-BR");
  const idleTimeout = page.locator("#userSessionIdleTimeoutInSeconds");
  const readout = page.locator('[data-duration-for="userSessionIdleTimeoutInSeconds"]');
  for (const [value, words] of [
    ["5400", "1 hora e 30 minutos"],
    ["90061", "1 dia, 1 hora, 1 minuto e 1 segundo"],
    ["abc", "Informe um número inteiro de segundos."],
    ["999999999", "Tempo longo demais. Informe uma duração menor."],
  ]) {
    await idleTimeout.fill(value);
    await expect(readout).toHaveText(words);
  }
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
    for (const { value, message } of [
      { value: "1001", message: "The maximum sessions per user must be between 0 and 1000." },
      { value: "-1", message: "The maximum sessions per user must be between 0 and 1000." },
      // Not a whole number: refused by the console itself, rather than sent as 0, which means no limit.
      { value: "abc", message: "Enter the maximum sessions per user as a whole number, from 0 to 1000." },
    ]) {
      await page.goto(`${env.adminUrl}${sessionsPath}`);
      await fillSettingsForm(page, { maxUserSessionsPerUser: value });
      await page.locator("#btnSave").click();
      await expectFieldRefusal(page, "maxUserSessionsPerUser", message);
    }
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

test("the global token expiration is the lifetime of a client that sets none", async ({ page, request, clients }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, client.id, "authserver", "manage-account");
  const secret = await readClientSecret(page, client.id);
  await page.goto(clientUrl(client.id, "tokens"));
  await expect(page.locator("#tokenExpirationInSeconds")).toHaveValue("0");

  await withSettingsRestored(page, tokensPath, async () => {
    await fillSettingsForm(page, { tokenExpirationInSeconds: "321" });
    await saveSettings(page);
    const answer = await clientCredentialsToken(request, client.identifier, secret, "authserver:manage-account");
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    expect(answer.body.expires_in).toBe(321);
  });
});

test("the global switch for OpenID Connect claims in the access token applies to clients that follow it", async ({
  page,
  request,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client, secret } = await passwordGrantClient(page, clients);
  const accessTokenEmail = async () =>
    (await userTokens(request, client.identifier, secret, user, "openid email")).access.email;
  // Off, as seeded: the access token carries no profile or email claims.
  expect(await accessTokenEmail()).toBeUndefined();

  await withSettingsRestored(page, tokensPath, async () => {
    await fillSettingsForm(page, { includeOpenIDConnectClaimsInAccessToken: true });
    await saveSettings(page);
    expect(await accessTokenEmail()).toBe(user.email);
  });
  expect(await accessTokenEmail()).toBeUndefined();
});

test("token durations out of range, inconsistent or not whole numbers are refused", async ({ page }) => {
  await withSettingsRestored(page, tokensPath, async () => {
    // An unrefused duration edited to an invalid value updates its live readout without setting
    // aria-invalid (#845 D3).
    await page.goto(`${env.adminUrl}${tokensPath}`);
    const tokenLifetime = page.locator("#tokenExpirationInSeconds");
    await tokenLifetime.fill("abc");
    await expect(page.locator('[data-duration-for="tokenExpirationInSeconds"]')).toHaveText("Enter a whole number of seconds.");
    await expect(tokenLifetime).not.toHaveAttribute("aria-invalid");

    for (const { values, field, message } of [
      { values: { tokenExpirationInSeconds: "0" }, field: "tokenExpirationInSeconds", message: "The token lifetime must be greater than zero." },
      {
        values: { refreshTokenOfflineIdleTimeoutInSeconds: "7200", refreshTokenOfflineMaxLifetimeInSeconds: "3600" },
        field: "refreshTokenOfflineIdleTimeoutInSeconds",
        message: "The offline idle timeout can't be longer than the offline maximum lifetime.",
      },
      // Not a whole number: refused by the console itself, rather than sent as 0.
      {
        values: { refreshTokenOfflineMaxLifetimeInSeconds: "1.5" },
        field: "refreshTokenOfflineMaxLifetimeInSeconds",
        message: "Enter the offline maximum lifetime as a whole number of seconds.",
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
        await expect(readout).toHaveText("Enter a whole number of seconds.");
        await expect(page.locator("#refreshTokenOfflineMaxLifetimeInSeconds-error")).toHaveCount(0);
        await expect(offlineMax).toHaveAttribute("aria-invalid", "true");
        await offlineMax.fill("3600");
        await expect(readout).toHaveText("1 hour");
        await expect(offlineMax).not.toHaveAttribute("aria-invalid");
      }
    }
  });
});
