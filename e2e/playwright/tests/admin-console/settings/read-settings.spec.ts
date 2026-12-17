import { grantUserPermission } from "../../../lib/admin-console";
import { brandPreview } from "../../../lib/brands";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";

test("a person with authserver:read-settings reads every Settings page without write controls", async ({
  page,
  browser,
  users,
}) => {
  const reader = await users.create();
  await grantUserPermission(page, reader.id, "authserver", "read-settings");

  const session = await signInToConsole(browser, reader, "/admin");
  try {
    const readerPage = session.page;
    const sidebar = readerPage.locator("#app-sidebar");

    // Sidebar opens Settings pages that read-settings allows, and hides Audit log viewer and Users/Clients.
    for (const label of ["General", "Sign-in methods", "Remembered browsers", "Branding", "Sessions", "Tokens", "Signing keys", "Email", "Turnstile", "Audit logging"]) {
      await expect(sidebar.getByRole("link", { name: label, exact: true })).toBeVisible();
    }
    await expect(sidebar.getByRole("link", { name: "Audit log", exact: true })).toHaveCount(0);
    await expect(sidebar.getByRole("link", { name: "Clients", exact: true })).toHaveCount(0);
    await expect(sidebar.getByRole("link", { name: "Users", exact: true })).toHaveCount(0);

    // General, Sign-in methods, Remembered browsers, Sessions, Tokens, Turnstile, Audit logging render read-only detail lists with no Save button.
    for (const path of [
      "/admin/settings/general",
      "/admin/settings/sign-in-methods",
      "/admin/settings/remember-browser",
      "/admin/settings/sessions",
      "/admin/settings/tokens",
      "/admin/settings/turnstile",
      "/admin/settings/audit-logs",
    ]) {
      await readerPage.goto(`${env.adminUrl}${path}`);
      await expect(readerPage).toHaveURL(`${env.adminUrl}${path}`);
      await expect(readerPage.locator("dl.detail-list").first()).toBeVisible();
      await expect(readerPage.locator("#btnSave")).toHaveCount(0);
    }

    // Sign-in methods reader view shows Password, Authenticator app, linked Recovery codes fallback, and password-only hint.
    await readerPage.goto(`${env.adminUrl}/admin/settings/sign-in-methods`);
    await expect(readerPage.locator("#level1-group")).toContainText("Password");
    await expect(readerPage.locator("#level1-hint-0")).toContainText("Users without a password cannot sign in.");
    await expect(readerPage.locator("#level2-group")).toContainText("Authenticator app");
    await expect(readerPage.locator("#level2-group")).toContainText("Recovery codes");

    // Remembered browsers reader view shows the shared warning and discreet Sessions link.
    await readerPage.goto(`${env.adminUrl}/admin/settings/remember-browser`);
    await expect(readerPage.locator("#rememberBrowserSecurityWarning")).toContainText("copied cookie");
    await expect(readerPage.locator("#rememberBrowserStaySignedInNote").getByRole("link", { name: "Sessions", exact: true })).toHaveAttribute(
      "href",
      "/admin/settings/sessions",
    );

    // Keys: hides Rotate and Revoke, keeps public-key PEM/JWK inspection open.
    await readerPage.goto(`${env.adminUrl}/admin/settings/keys`);
    await expect(readerPage.locator("#btnRotate")).toHaveCount(0);
    await expect(readerPage.locator('[data-action-url="/admin/settings/keys/revoke"]')).toHaveCount(0);
    await readerPage.locator('button[data-format="pem"]').first().click();
    await expect(readerPage.locator("#publicKeyDialog")).toBeVisible();
    await expect(readerPage.locator("#publicKeyContent")).toContainText("BEGIN PUBLIC KEY");
    await readerPage.locator("#publicKeyDialog").getByRole("button", { name: "Close" }).click();

    // Branding list & brand view: no New brand, Make default, Delete, or Save; live preview still draws.
    await readerPage.goto(`${env.adminUrl}/admin/settings/branding`);
    await expect(readerPage.getByRole("link", { name: "New brand" })).toHaveCount(0);
    await expect(readerPage.getByRole("button", { name: "Make default" })).toHaveCount(0);
    await expect(readerPage.getByRole("link", { name: "Delete" })).toHaveCount(0);
    await expect(readerPage.getByRole("link", { name: "Go to Email templates" })).toBeVisible();

    await readerPage.locator("#brandsTable tbody tr td:first-child a").first().click();
    await expect(readerPage).toHaveURL(/\/admin\/settings\/branding\/\d+\/edit$/);
    await expect(readerPage.locator("dl.detail-list").first()).toBeVisible();
    await expect(readerPage.locator("#btnSave")).toHaveCount(0);
    await expect(readerPage.locator("#btnMakeDefault")).toHaveCount(0);
    await expect(brandPreview(readerPage)).toBeVisible();

    // Email configuration: read-only, Send test email tab hidden, Email templates tab open.
    await readerPage.goto(`${env.adminUrl}/admin/settings/email`);
    await expect(readerPage.locator("dl.detail-list").first()).toBeVisible();
    await expect(readerPage.locator("#btnSave")).toHaveCount(0);
    await expect(readerPage.locator("nav.tab-bar").getByRole("link", { name: "Send test email" })).toHaveCount(0);
    await expect(readerPage.locator("nav.tab-bar").getByRole("link", { name: "Email templates" })).toBeVisible();

    // Email template editor: read-only saved text, no Save/Reset/Send-test, live preview works.
    await readerPage.goto(`${env.adminUrl}/admin/settings/email/templates/password_reset_link/en`);
    await expect(readerPage.locator("#btnSave")).toHaveCount(0);
    await expect(readerPage.locator("#btnReset")).toHaveCount(0);
    await expect(readerPage.locator("#sendTestForm")).toHaveCount(0);
    await expect(readerPage.locator("#subject")).toHaveCount(0);
    await expect(readerPage.locator("#body")).toHaveCount(0);
    await expect(readerPage.locator("#previewSubject")).not.toBeEmpty();
    await expect(readerPage.locator("#previewText")).not.toBeEmpty();

    // Write routes and Audit log viewer redirect to /unauthorized.
    for (const refused of [
      "/admin/settings/audit-log-viewer",
      "/admin/settings/branding/new",
      "/admin/settings/email/send-test-email",
    ]) {
      await readerPage.goto(`${env.adminUrl}${refused}`);
      await expect(readerPage).toHaveURL(/\/unauthorized/);
    }
  } finally {
    await session.context.close();
  }
});
