// Settings - Email and Audit logging. The baseline sends through the environment's Mailpit
// (lib/settings.ts); what is mailed is tested in email.spec.ts. Runs alone, and every test puts the
// settings back.
import type { Page } from "@playwright/test";
import { cancelDialog, expectFieldRefusal } from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { auditRows } from "../../../lib/sessions";
import { uniqueIdentifier } from "../../../lib/unique";

const email = "/admin/settings/email";
const auditLogs = "/admin/settings/audit-logs";

test("SMTP settings are refused when incomplete, out of range, or unreachable", async ({ page }) => {
  await withSettingsRestored(page, email, async () => {
    for (const { values, field, message } of [
      { values: { smtpEnabled: true, hostOrIP: "", port: "587", fromEmail: "noreply@example.com" }, field: "hostOrIP", message: "SMTP host is required." },
      { values: { smtpEnabled: true, hostOrIP: "smtp.example.com", port: "70000", fromEmail: "noreply@example.com" }, field: "port", message: "SMTP port must be between 1 and 65535." },
      // Not a whole number: refused by the console itself.
      { values: { smtpEnabled: true, hostOrIP: "smtp.example.com", port: "abc", fromEmail: "noreply@example.com" }, field: "port", message: "Enter the port as a whole number." },
      { values: { smtpEnabled: true, hostOrIP: "smtp.example.com", port: "587", fromEmail: "" }, field: "fromEmail", message: "Enter the sender email." },
      // Nothing listens there: the auth server tries to connect before it saves.
      { values: { smtpEnabled: true, hostOrIP: "127.0.0.1", port: "2", fromEmail: "noreply@example.com" }, field: "hostOrIP", message: /Unable to connect to the SMTP server/ },
    ]) {
      await page.goto(`${env.adminUrl}${email}`);
      await fillSettingsForm(page, values);
      await page.locator("#btnSave").click();
      await expectFieldRefusal(page, field, message);
    }
    // Nothing refused was saved: still Mailpit.
    await page.goto(`${env.adminUrl}${email}`);
    await expect(page.locator("#hostOrIP")).toHaveValue("mailpit");
  });
});

test("the sender email keeps the case of the part before the @, and its domain is lowercased", async ({ page }) => {
  await withSettingsRestored(page, email, async () => {
    await page.goto(`${env.adminUrl}${email}`);
    await fillSettingsForm(page, { fromEmail: "Notify@Example.COM" });
    await saveSettings(page);

    await page.goto(`${env.adminUrl}${email}`);
    await expect(page.locator("#fromEmail")).toHaveValue("Notify@example.com");
  });
});

test("the encryption options say what they do, strongest first, and STARTTLS if available shows its notice", async ({ page }) => {
  // The baseline's Mailpit is stored as none, which the page names STARTTLS if available.
  await page.goto(`${env.adminUrl}${email}`);
  const encryption = page.locator("#smtpEncryption");
  const options = encryption.locator("option");
  await expect(options).toHaveText(["SSL/TLS", "STARTTLS", "STARTTLS if available"]);
  expect(await options.evaluateAll((all) => all.map((o) => (o as HTMLOptionElement).value))).toEqual(["ssltls", "starttls", "none"]);
  await expect(encryption).toHaveValue("none");
  await expect(page.locator("#encryptionHint")).toHaveText(
    "SSL/TLS usually runs on port 465, and STARTTLS on 587. With STARTTLS if available, a password is sent only to a server on this machine.",
  );
  const notice = page.locator("#encryptionNoneNotice");
  await expect(notice).toHaveText(
    "Emails are encrypted only if the SMTP server offers STARTTLS with a certificate the auth server trusts. Otherwise they're sent unencrypted, password reset and verification links included, and anyone on the network can force that. Choose this only for a server on this machine or on a network you trust.",
  );
  await expect(notice).toBeVisible();

  await encryption.selectOption("starttls");
  await expect(notice).toBeHidden();
  await encryption.selectOption("ssltls");
  await expect(notice).toBeHidden();
  await encryption.selectOption("none");
  await expect(notice).toBeVisible();

  // Nothing was saved: loaded again, the stored none still reads STARTTLS if available.
  await encryption.selectOption("starttls");
  await page.goto(`${env.adminUrl}${email}`);
  await expect(encryption.locator("option:checked")).toHaveText("STARTTLS if available");
  await expect(notice).toBeVisible();
});

test("a configuration made while email is off starts from SSL/TLS on port 465", async ({ page }) => {
  await withSettingsRestored(page, email, async () => {
    await fillSettingsForm(page, { smtpEnabled: false });
    await saveSettings(page);

    await page.goto(`${env.adminUrl}${email}`);
    await page.locator("#smtpEnabled").check();
    await expect(page.locator("#smtpEncryption")).toHaveValue("ssltls");
    await expect(page.locator("#port")).toHaveValue("465");
    await expect(page.locator("#encryptionNoneNotice")).toBeHidden();
  });
});

test("turning email off hides the server's settings and asks first, and Cancel keeps email on", async ({ page }) => {
  const before = await readSettingsForm(page, email);
  expect(before.smtpEnabled).toBe(true);
  const sections = page.locator("[data-smtp-section]");
  await expect(sections.first()).toBeVisible();

  await page.locator("#smtpEnabled").uncheck();
  for (const section of await sections.all()) await expect(section).toBeHidden();
  await page.locator("#btnSave").click();
  await cancelDialog(page, "Turning email off will clear every SMTP setting");

  expect(await readSettingsForm(page, email)).toEqual(before);
});

test("with SMTP off, the features that mail are withdrawn", async ({ page, browser, users }) => {
  const user = await users.create();
  await withSettingsRestored(page, email, async () => {
    await fillSettingsForm(page, { smtpEnabled: false });
    await saveSettings(page);

    // The test email says email is off, and links to the configuration.
    await page.goto(`${env.adminUrl}${email}/send-test-email`);
    await expect(page.getByText("Email is off. Turn it on and set up the SMTP server to send a test email:")).toBeVisible();
    await expect(page.locator(".notice").getByRole("link", { name: "Configuration", exact: true })).toHaveAttribute("href", email);
    await expect(page.locator("#btnSend")).toHaveCount(0);
    // The new user form sets the password, with no emailed link to choose.
    await page.goto(`${env.adminUrl}/admin/users/new`);
    await expect(page.locator("#setPasswordTypeEmail")).toHaveCount(0);
    await expect(page.locator("#password")).toBeVisible();
    // A user's email verification page is not offered, and their Email page shows the address with
    // no form.
    const own = await signInToConsole(browser, user);
    await expect(own.page.locator('a[href="/account/email-verification"]')).toHaveCount(0);
    expect((await own.page.goto(`${env.adminUrl}/account/email-verification`))?.status()).toBe(404);
    await expect(own.page.getByRole("heading", { name: "Page not found" })).toBeVisible();
    await own.page.goto(`${env.adminUrl}/account/email`);
    await expect(own.page.locator("main").getByText(user.email, { exact: true })).toBeVisible();
    await expect(own.page.getByText("This server can't send email, so only an administrator can change your email address.", { exact: true })).toBeVisible();
    await expect(own.page.locator("#email")).toHaveCount(0);
    await expect(own.page.getByRole("button", { name: "Change email" })).toHaveCount(0);
    await expect(own.page.getByRole("button", { name: "Cancel change" })).toHaveCount(0);
    await own.context.close();
  });
});

test("with email turned off after a change was asked for, the Email page names it beside Cancel change and no link", async ({
  page,
  browser,
  users,
}) => {
  const user = await users.create({ emailVerified: true });
  const newEmail = `${uniqueIdentifier("u")}@example.com`;
  const own = await signInToConsole(browser, user, "/account/email");
  try {
    await own.page.locator("#email").fill(newEmail);
    await own.page.locator("#emailConfirmation").fill(newEmail);
    await own.page.locator("#currentPassword").fill(user.password);
    await own.page.getByRole("button", { name: "Change email", exact: true }).click();
    await expect(own.page).toHaveURL(`${env.adminUrl}/account/email-verification`);

    await withSettingsRestored(page, email, async () => {
      await fillSettingsForm(page, { smtpEnabled: false });
      await saveSettings(page);

      await own.page.goto(`${env.adminUrl}/account/email`);
      await expect(own.page.locator("main").getByText(user.email, { exact: true })).toBeVisible();
      await expect(own.page.getByText("This server can't send email, so only an administrator can change your email address.", { exact: true })).toBeVisible();
      await expect(
        own.page.getByText(`A change to ${newEmail} is pending, but it can't be confirmed while this server can't send email.`, { exact: true }),
      ).toBeVisible();
      await expect(own.page.locator('a[href="/account/email-verification"]')).toHaveCount(0);
      await expect(own.page.locator("#email")).toHaveCount(0);

      await own.page.getByRole("button", { name: "Cancel change", exact: true }).click();
      await expect(own.page).toHaveURL(`${env.adminUrl}/account/email`);
      await expect(own.page.getByText("Email change cancelled.", { exact: true })).toBeVisible();
      await expect(own.page.locator("main").getByText(newEmail, { exact: true })).toHaveCount(0);
      await expect(own.page.getByRole("button", { name: "Cancel change", exact: true })).toHaveCount(0);
    });
  } finally {
    await own.context.close();
  }
});

test("a verification code sent after SMTP is turned off is refused on the page", async ({ page, browser, users }) => {
  const user = await users.create();
  await withSettingsRestored(page, email, async () => {
    // The user opens the page while email is on, so it draws the code form.
    const own = await signInToConsole(browser, user, "/account/email-verification");
    const code = own.page.locator("#verificationCode");
    await expect(code).toBeVisible();

    await fillSettingsForm(page, { smtpEnabled: false });
    await saveSettings(page);

    // The auth server refuses it before it compares the code. The page now draws no code form, and
    // draws the refusal all the same, with the reason the address can't be verified.
    await code.fill("ABCD1234");
    await own.page.getByRole("button", { name: "Verify", exact: true }).click();
    await expect(own.page.locator("#verification-error")).toHaveText("SMTP is not enabled");
    await expect(own.page).toHaveURL(`${env.adminUrl}/account/email-verification`);
    await expect(code).toHaveCount(0);
    await expect(own.page.getByText("This server can't send email, so your address can't be verified here.")).toBeVisible();
    await own.context.close();
  });
});

test("audit log retention is saved, and refused when out of range", async ({ page }) => {
  await withSettingsRestored(page, auditLogs, async () => {
    for (const { value, message } of [
      { value: "-1", message: "The retention can't be negative. Use 0 to keep stored events forever." },
      { value: "3651", message: "The retention can't be more than 3650 days (10 years)." },
      // Not a whole number: refused by the console itself.
      { value: "abc", message: "Enter the retention as a whole number of days." },
    ]) {
      await page.goto(`${env.adminUrl}${auditLogs}`);
      await fillSettingsForm(page, { auditLogRetentionDays: value });
      await page.locator("#btnSave").click();
      await expectFieldRefusal(page, "auditLogRetentionDays", message);
    }
    await page.goto(`${env.adminUrl}${auditLogs}`);
    await fillSettingsForm(page, { auditLogRetentionDays: "30" });
    await saveSettings(page);
    await expect(page.locator("#auditLogRetentionDays")).toHaveValue("30");
  });
});

test("with database persistence off, new audit events are not listed in the viewer, which says so", async ({ page, groups }) => {
  await withSettingsRestored(page, auditLogs, async () => {
    await fillSettingsForm(page, { auditLogsInDatabaseEnabled: false });
    await saveSettings(page);
    const group = await groups.create();
    await page.goto(`${env.adminUrl}/admin/settings/audit-log-viewer?auditEvent=created_group`);
    await expect(page.getByText("The auth server isn't storing audit events in the database, so no new ones appear here.")).toBeVisible();
    await expect(page.locator(".notice").getByRole("link", { name: "Audit logging", exact: true })).toHaveAttribute("href", auditLogs);
    await expect(auditRows(page, { group_identifier: group.identifier })).toHaveCount(0);
  });
});
