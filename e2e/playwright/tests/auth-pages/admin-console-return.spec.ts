// RFC 9700 section 4.11.1, open redirection at the admin console. The admin console is a client
// itself, so after sign-in through the auth server it must return a user only to its own pages and
// never to an external URL or a scheme-relative path. Auth-server open-redirection rules (deferred
// errors, prompt=none, and logout redirect targets) are covered in the Go integration and unit tiers.
import type { BrowserContext } from "@playwright/test";
import { grantUserPermission } from "../../lib/admin-console";
import { declineKeepSignedInIfShown, submitPassword } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { emptyBrowser } from "../../lib/rfc6749";

const elsewhere = "https://evil.example/landing";

// Answers every request to evil.example in this browser, so a redirect there is seen rather than
// failing on a name that does not resolve.
async function catchElsewhere(context: BrowserContext) {
  await context.route("https://evil.example/**", (route) => route.fulfill({ status: 200, contentType: "text/html", body: "<h1>elsewhere</h1>" }));
}

test("the admin console, a client itself, returns a user only to its own pages after sign-in (RFC 9700 section 4.11.1)", async ({ page, browser, users }) => {
  const user = await users.create();
  await grantUserPermission(page, user.id, "authserver", "read-clients");
  const context = await emptyBrowser(browser);
  await catchElsewhere(context);
  const tab = await context.newPage();

  await tab.goto(`${env.adminUrl}/admin//evil.example?next=${encodeURIComponent(elsewhere)}`);
  await expect(tab).toHaveURL(/\/auth\/pwd/);
  await submitPassword(tab, user.email, user.password);
  await tab.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || (url.origin !== env.authUrl && url.pathname !== "/auth/callback"));
  await declineKeepSignedInIfShown(tab);
  await tab.waitForURL((url) => url.origin !== env.authUrl && url.pathname !== "/auth/callback");
  // An unrouted /admin path falls back to the console's own /admin landing on its own origin,
  // never to evil.example or a scheme-relative target (#1127 decision 20).
  const landed = new URL(tab.url());
  expect(landed.origin).toBe(env.adminUrl);
  expect(landed.pathname).toBe("/admin/clients");
  await context.close();
});
