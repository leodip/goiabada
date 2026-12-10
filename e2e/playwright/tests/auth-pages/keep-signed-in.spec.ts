// The password page's Keep me signed in box in a real browser over HTTPS, under the deployment's
// default, Let each user choose (#743 decisions 2 and 4): the browser resolves the checkbox's
// accessible name and description and stores the __Host-authserver sign-in cookie with an expiry or
// as a session cookie according to the answer. Nothing global changes: the setting is only read.
import { expect, test } from "../../lib/fixtures";
import { env } from "../../lib/environment";
import { openSignIn, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { readSettingsForm } from "../../lib/settings";
import { browserSignInClient } from "../../lib/test-clients";

const sessionsPath = "/admin/settings/sessions";

// On https the auth server's session cookie carries the __Host- prefix.
const signInCookie = "__Host-authserver";

test("the password page asks Keep me signed in with an unticked box and its note", async ({ page, browser, clients }) => {
  const { client } = await browserSignInClient(page, clients);
  const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
  try {
    const box = signIn.getByRole("checkbox", { name: "Keep me signed in", exact: true });
    await expect(box).toBeVisible();
    await expect(box).not.toBeChecked();
    await expect(box).toHaveAccessibleDescription(
      "Uses a cookie to keep you signed in after you close the browser, for up to 7 days without activity and 30 days in all."
    );
  } finally {
    await context.close();
  }
});

for (const tick of [true, false]) {
  test(`${tick ? "ticked" : "unticked"}, the sign-in cookie ${tick ? "has an expiry" : "is a session cookie"}`, async ({
    page,
    browser,
    clients,
    users,
  }) => {
    const user = await users.create();
    const { client } = await browserSignInClient(page, clients);
    const maxLifetime = tick ? Number((await readSettingsForm(page, sessionsPath)).keepSignedInMaxLifetimeInSeconds) : 0;
    if (tick) expect(maxLifetime).toBeGreaterThan(0);

    const { context, page: signIn } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
    try {
      if (tick) await signIn.getByRole("checkbox", { name: "Keep me signed in", exact: true }).check();
      await submitPassword(signIn, user.email, user.password);
      await signIn.waitForURL((url) => url.href.startsWith(testRedirectUri));

      const cookie = (await context.cookies(env.authUrl)).find((c) => c.name === signInCookie);
      expect(cookie, `no ${signInCookie} cookie`).toBeDefined();
      if (tick) {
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
