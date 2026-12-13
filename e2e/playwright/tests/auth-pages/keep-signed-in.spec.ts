// The post-authentication "Stay signed in on this browser?" page in a real browser over HTTPS,
// under the deployment's default, Let each user choose (#1167): the password page shows no box,
// choosing Yes or No posts a single answer and stores the __Host-authserver sign-in cookie with
// an expiry or as a session cookie both with and without JavaScript, and with scripts enabled a
// double click or repeated Enter while navigation is pending sends only one request. Nothing global
// changes: the setting is only read.
import { createHash, randomBytes } from "node:crypto";
import { expect, test } from "../../lib/fixtures";
import { env } from "../../lib/environment";
import { openSignIn, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { readSettingsForm } from "../../lib/settings";
import { browserSignInClient } from "../../lib/test-clients";

const sessionsPath = "/admin/settings/sessions";

// On https the auth server's session cookie carries the __Host- prefix.
const signInCookie = "__Host-authserver";

async function openSignInWithScriptSetting(
  browser: Parameters<typeof openSignIn>[0],
  clientId: string,
  javaScriptEnabled: boolean,
) {
  const context = await browser.newContext({
    storageState: { cookies: [], origins: [] },
    javaScriptEnabled,
  });
  const page = await context.newPage();
  const codeVerifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: testRedirectUri,
    response_type: "code",
    scope: "openid",
    state: randomBytes(8).toString("hex"),
    code_challenge: createHash("sha256").update(codeVerifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  await page.goto(`${env.authUrl}/auth/authorize?${query}`);
  return { context, page };
}

test("the password page shows no keep-signed-in box, and the question follows sign-in with two equal buttons", async ({
  page,
  browser,
  clients,
  users,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
  try {
    await expect(signIn.locator('input[type="checkbox"]')).toHaveCount(0);
    await submitPassword(signIn, user.email, user.password);

    await expect(signIn).toHaveURL(/\/auth\/keep-signed-in/);
    await expect(signIn.getByRole("heading", { level: 1, name: "Stay signed in on this browser?", exact: true })).toBeVisible();
    await expect(
      signIn.getByText("Choose Yes to stay signed in after you close the browser, for up to 30 days. This uses a cookie on this browser.", { exact: true }),
    ).toBeVisible();
    await expect(signIn.getByText("On a shared or public computer, choose No.", { exact: true })).toBeVisible();
    await expect(signIn.locator('button[name="answer"][value="yes"]')).toHaveText("Yes");
    await expect(signIn.locator('button[name="answer"][value="no"]')).toHaveText("No");
  } finally {
    await context.close();
  }
});

for (const javaScriptEnabled of [true, false]) {
  for (const answer of ["yes", "no"] as const) {
    test(`answering ${answer} (${javaScriptEnabled ? "JS on" : "JS off"}) posts one answer and sets ${answer === "yes" ? "a persistent" : "a session"} cookie`, async ({
      page,
      browser,
      clients,
      users,
    }) => {
      const user = await users.create();
      const { client } = await browserSignInClient(page, clients);
      const maxLifetime = answer === "yes" ? Number((await readSettingsForm(page, sessionsPath)).keepSignedInMaxLifetimeInSeconds) : 0;
      if (answer === "yes") expect(maxLifetime).toBeGreaterThan(0);

      const { context, page: signIn } = await openSignInWithScriptSetting(browser, client.identifier, javaScriptEnabled);
      try {
        await submitPassword(signIn, user.email, user.password);
        await expect(signIn).toHaveURL(/\/auth\/keep-signed-in/);

        const isKeepSignedInPost = (reqUrl: string, method: string) =>
          method === "POST" && new URL(reqUrl).pathname === "/auth/keep-signed-in";
        const [posted] = await Promise.all([
          signIn.waitForRequest((req) => isKeepSignedInPost(req.url(), req.method())),
          signIn.locator(`button[name="answer"][value="${answer}"]`).click(),
        ]);
        const fields = new URLSearchParams(posted.postData() ?? "");
        expect(fields.getAll("answer"), "one answer field in POST body").toEqual([answer]);
        await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri));

        const cookie = (await context.cookies(env.authUrl)).find((c) => c.name === signInCookie);
        expect(cookie, `no ${signInCookie} cookie`).toBeDefined();
        if (answer === "yes") {
          expect(cookie!.expires * 1000, "an expiry, the kept maximum lifetime from now").toBeGreaterThan(Date.now() + (maxLifetime - 600) * 1000);
          expect(cookie!.expires * 1000).toBeLessThan(Date.now() + (maxLifetime + 60) * 1000);
        } else {
          expect(cookie!.expires, "a session cookie, which ends with the browser").toBe(-1);
        }
      } finally {
        await context.close();
      }
    });
  }
}

for (const gesture of ["double-click", "repeated-enter"] as const) {
  test(`with scripts enabled, ${gesture} while navigation is pending sends only one POST`, async ({
    page,
    browser,
    clients,
    users,
  }) => {
    const user = await users.create();
    const { client } = await browserSignInClient(page, clients);
    const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
    const answer = gesture === "double-click" ? "yes" : "no";
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const postedBodies: string[] = [];
    try {
      await submitPassword(signIn, user.email, user.password);
      await expect(signIn).toHaveURL(/\/auth\/keep-signed-in/);

      await signIn.route(
        (url) => url.origin === new URL(env.authUrl).origin && url.pathname === "/auth/keep-signed-in",
        async (route) => {
          if (route.request().method() !== "POST") return route.continue();
          postedBodies.push(route.request().postData() ?? "");
          await held;
          return route.continue();
        },
      );

      const firstSent = signIn.waitForRequest(
        (req) => req.method() === "POST" && new URL(req.url()).pathname === "/auth/keep-signed-in",
      );
      const button = signIn.locator(`button[name="answer"][value="${answer}"]`);
      const box = await button.boundingBox();
      expect(box, "the answer button has a bounding box").not.toBeNull();
      const centerX = box!.x + box!.width / 2;
      const centerY = box!.y + box!.height / 2;
      if (gesture === "double-click") {
        await signIn.mouse.dblclick(centerX, centerY);
      } else {
        await button.focus();
        await signIn.keyboard.press("Enter");
        await signIn.keyboard.press("Enter");
      }
      await firstSent;
      // Trigger another activation while the first POST is still in flight.
      if (gesture === "double-click") {
        await signIn.mouse.click(centerX, centerY);
      } else {
        await signIn.keyboard.press("Enter");
      }
      await signIn.waitForTimeout(150);
      expect(postedBodies, "only one POST while navigation is pending").toHaveLength(1);
      expect(new URLSearchParams(postedBodies[0]).getAll("answer")).toEqual([answer]);

      release();
      await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri));
      expect(postedBodies, "still only one POST after navigation finishes").toHaveLength(1);
    } finally {
      release();
      await context.close();
    }
  });
}
