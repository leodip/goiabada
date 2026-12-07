// Sign users out, through the test app's web app: RP-initiated logout with and without the ID token,
// declining on the confirmation page (with history, without history, and without JavaScript), the
// difference between ending the app's session and ending the auth server's, and a real browser's
// SameSite=Lax cookie withholding on a cross-site form POST (#948). The app revokes its refresh
// token at /auth/revoke before it signs out, and answers "Sign-out failed" when the revocation is
// refused, so each "Signed out" below is a revocation that succeeded too (RFC 7009).
import { signInThroughClient, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { codeToken, errorCodeOr } from "../../lib/oauth";
import { browserSignInClient } from "../../lib/test-clients";
import { expectResult, resultBody, signInToWebApp, testapp, userBrowser } from "../../lib/testapp";

test("signing out with the ID token returns to the app with its state, and the next sign-in asks for the password", async ({ browser, users }) => {
  const user = await users.create();
  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, user);
  await expectResult(app, "Signed in");

  await app.getByRole("button", { name: "Sign out", exact: true }).click();
  await app.waitForURL(testapp.web.url);
  await expectResult(app, "Signed out");
  const body = await resultBody(app);
  expect(body.state).toBe("matches the one sent");
  await expect(app.getByText("Not signed in to this app.")).toBeVisible();

  expect((await signInToWebApp(app, testapp.web, user)).askedForPassword).toBe(true);
  await expectResult(app, "Signed in");
  await context.close();
});

test("signing out with no ID token asks first, then ends the session", async ({ browser, users }) => {
  const user = await users.create();
  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, user);
  await expectResult(app, "Signed in");

  await app.getByRole("button", { name: "Sign out with no id_token_hint" }).click();
  await expect(app.getByRole("heading", { name: "Sign out", exact: true })).toBeVisible();
  expect(new URL(app.url()).origin).toBe(env.authUrl);
  await expect(app).toHaveTitle(/^Sign out – /);
  await expect(app.getByText("Do you want to sign out?")).toBeVisible();
  await app.getByRole("button", { name: "Sign out", exact: true }).click();
  await app.waitForURL(testapp.web.url);
  await expectResult(app, "Signed out");
  expect((await resultBody(app)).state).toBe("matches the one sent");

  expect((await signInToWebApp(app, testapp.web, user)).askedForPassword).toBe(true);
  await context.close();
});

// Declining on the confirmation page (#152). Stay signed in is a link to the "still signed in" page,
// which the page's script turns into a step back when there is somewhere to go back to. Each case
// checks the session survived by signing in again without being asked for the password.
test("declining the sign-out goes back to the app, and the session survives", async ({ browser, users }) => {
  const user = await users.create();
  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, user);
  await expectResult(app, "Signed in");

  await app.getByRole("button", { name: "Sign out with no id_token_hint" }).click();
  await expect(app.getByRole("heading", { name: "Sign out", exact: true })).toBeVisible();
  await app.waitForLoadState();
  await app.getByRole("link", { name: "Stay signed in", exact: true }).click();
  await app.waitForURL(testapp.web.url);

  expect((await signInToWebApp(app, testapp.web, user)).askedForPassword).toBe(false);
  await context.close();
});

test("declining the sign-out with nowhere to go back to says the user is still signed in, in their language", async ({ browser, users }) => {
  const user = await users.create();
  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, user);
  await expectResult(app, "Signed in");

  // The app opens sign-out in a new tab, whose first entry is the confirmation page. A page opened with
  // context.newPage() would not do: it starts on about:blank, which leaves a step back.
  const [tab] = await Promise.all([
    context.waitForEvent("page"),
    app.evaluate((url) => { window.open(url); }, `${env.authUrl}/auth/logout?ui_locales=pt-BR`),
  ]);
  await tab.waitForLoadState();
  expect(await tab.evaluate(() => history.length)).toBe(1);
  await tab.getByRole("link", { name: "Continuar conectado", exact: true }).click();
  await tab.waitForURL((url) => url.pathname === "/auth/logout/declined");
  expect(new URL(tab.url()).searchParams.get("ui_locales")).toBe("pt-BR");
  await expect(tab.getByRole("heading", { name: "Sessão mantida" })).toBeVisible();
  await expect(tab.getByText("Você continua conectado. Pode fechar esta página.")).toBeVisible();
  await tab.close();

  expect((await signInToWebApp(app, testapp.web, user)).askedForPassword).toBe(false);
  await context.close();
});

test("declining the sign-out without JavaScript says the user is still signed in, and the session survives", async ({ browser, users }) => {
  const user = await users.create();
  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, user);
  await expectResult(app, "Signed in");

  // The same browser's cookies, in a context that runs no script, so the link is followed as it is.
  const noScript = await browser.newContext({ storageState: await context.storageState(), javaScriptEnabled: false });
  const page = await noScript.newPage();
  await page.goto(`${env.authUrl}/auth/logout`);
  await page.getByRole("link", { name: "Stay signed in", exact: true }).click();
  await page.waitForURL((url) => url.pathname === "/auth/logout/declined");
  await expect(page.getByRole("heading", { name: "Still signed in" })).toBeVisible();
  await expect(page.getByText("You're still signed in. You can close this page.")).toBeVisible();
  await noScript.close();

  expect((await signInToWebApp(app, testapp.web, user)).askedForPassword).toBe(false);
  await context.close();
});

test("forgetting only the app's session leaves the auth server's: signing in again asks for nothing", async ({ browser, users }) => {
  const user = await users.create();
  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, user);
  await expectResult(app, "Signed in");

  await app.getByRole("button", { name: "Forget this app's session only" }).click();
  await expectResult(app, "Forgot this app's session");
  await expect(app.getByText("Not signed in to this app.")).toBeVisible();

  expect((await signInToWebApp(app, testapp.web, user)).askedForPassword).toBe(false);
  await expectResult(app, "Signed in");
  await context.close();
});

// Cross-site POST with another session's ID token (#948): the browser withholds the SameSite=Lax
// session cookie on the cross-site form POST, so the server parks the request and answers 303 to
// GET /auth/logout?request_handle=…. The browser sends its session cookie on that GET, where the
// server sees the hint names another session, asks the visitor instead of clearing their cookie,
// and leaves them signed in.
test("a page on another site posting another session's ID token asks the visitor and leaves them signed in (#948)", async ({
  page,
  browser,
  request,
  clients,
  users,
}) => {
  const visitor = await users.create();
  const attacker = await users.create();
  const client = await browserSignInClient(page, clients);

  const attackerSignIn = await signInThroughClient(browser, {
    clientId: client.client.identifier,
    email: attacker.email,
    password: attacker.password,
    scope: "openid",
  });
  const attackerTokens = await codeToken(
    request,
    client.client.identifier,
    client.secret,
    attackerSignIn.code,
    attackerSignIn.codeVerifier,
    testRedirectUri,
  );
  expect(attackerTokens.status, errorCodeOr(attackerTokens.body, "attacker code token response")).toBe(200);
  const attackerIdToken = attackerTokens.body.id_token as string;
  await attackerSignIn.context.close();

  const { context, page: app } = await userBrowser(browser);
  await signInToWebApp(app, testapp.web, visitor);
  await expectResult(app, "Signed in");

  const elsewhere = "https://elsewhere.example/";
  await context.route(`${elsewhere}**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<form method="post" action="${env.authUrl}/auth/logout">
        <input type="hidden" name="id_token_hint" value="${attackerIdToken}">
        <button type="submit">Post</button>
      </form>`,
    }),
  );

  await app.goto(elsewhere);
  const [posted] = await Promise.all([
    app.waitForResponse((response) => response.url() === `${env.authUrl}/auth/logout` && response.request().method() === "POST"),
    app.getByRole("button", { name: "Post" }).click(),
  ]);
  expect(posted.status()).toBe(303);

  await expect(app.getByRole("heading", { name: "Sign out", exact: true })).toBeVisible();
  await expect(app.getByText("Do you want to sign out?")).toBeVisible();
  const landed = new URL(app.url());
  expect(landed.origin).toBe(env.authUrl);
  expect(landed.pathname).toBe("/auth/logout");
  expect(landed.searchParams.has("request_handle")).toBe(true);

  // The visitor's auth server session survived: forgetting the test app's own session and signing
  // in again completes by single sign-on without asking for the password.
  await app.goto(testapp.web.url);
  await app.getByRole("button", { name: "Forget this app's session only" }).click();
  await expectResult(app, "Forgot this app's session");
  expect((await signInToWebApp(app, testapp.web, visitor)).askedForPassword).toBe(false);
  await expectResult(app, "Signed in");
  await context.close();
});
