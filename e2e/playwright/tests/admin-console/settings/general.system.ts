// Settings - General, each switch followed to what it changes. Runs alone, and every test puts the
// settings back (lib/settings.ts).
import { randomBytes } from "node:crypto";
import {
  cancelDialog,
  clientRow,
  clientUrl,
  confirmDialog,
  deleteClient,
  deleteRole,
  deleteUser,
  expectFieldRefusal,
  expectGroupRefusal,
  idFromListLink,
  saveAndExpectSaved,
  submitNewUser,
  userUrl,
} from "../../../lib/admin-console";
import { declineKeepSignedInIfShown } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { linksIn, waitForMail } from "../../../lib/mailpit";
import { errorCodeOr } from "../../../lib/oauth";
import { fillSettingsForm, readSettingsForm, saveSettings, withSettingsRestored } from "../../../lib/settings";
import { uniqueIdentifier } from "../../../lib/unique";

const general = "/admin/settings/general";
const registerUrl = `${env.authUrl}/account/register`;
const issuerRule = "Invalid issuer. Enter an https URL with no query, fragment or user info, or the auth server's base URL.";
const issuerChange = "You're changing the issuer";
// What the auth server's password forms say under the field while the policy is nist, as seeded.
const nistRules =
  "At least 15 characters. A few unrelated words make a long password that's easy to remember. Common passwords, and the account's email address or the app's name, are refused.";

test("the app name is saved and names the console's and the sign-in pages", async ({ page, browser }) => {
  await withSettingsRestored(page, general, async () => {
    const name = `E2E ${randomBytes(3).toString("hex")}`;
    await fillSettingsForm(page, { appName: name });
    await saveSettings(page);
    await expect(page).toHaveTitle(`General settings – ${name}`);
    await expect(page.locator("a.sidebar-brand")).toHaveText(name);

    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const signIn = await context.newPage();
    await signIn.goto(`${env.adminUrl}/admin/clients`);
    await expect(signIn.locator('input[name="password"]')).toBeVisible();
    await expect(signIn).toHaveTitle(`Sign in – ${name}`);
    await expect(signIn.locator("p.auth-brand")).toHaveText(name);
    await context.close();
  });
});

test("an http issuer other than the base URL is refused", async ({ page }) => {
  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { issuer: "http://auth.example.com" });
    await page.locator("#btnSave").click();
    // Changing the issuer asks first; the refusal comes after.
    await confirmDialog(page, issuerChange);
    await expectFieldRefusal(page, "issuer", issuerRule);
  });
});

test("changing the issuer asks first, saying refresh tokens stop working, and Cancel changes nothing", async ({ page }) => {
  await page.goto(`${env.adminUrl}${general}`);
  const issuer = await page.locator("#issuer").inputValue();
  await page.locator("#issuer").fill(`${issuer}/changed`);
  await page.locator("#btnSave").click();
  await expect(page.locator("dialog[open]")).toContainText("Save these changes?");
  // Refresh tokens issued under the earlier issuer are refused once it changes (#710).
  await expect(page.locator("dialog[open]")).toContainText(
    "Refresh tokens issued before will stop working, so users of every client will have to sign in again",
  );
  await cancelDialog(page, issuerChange);
  await expect(page.getByText("Settings saved.", { exact: true })).toHaveCount(0);
  await page.goto(`${env.adminUrl}${general}`);
  await expect(page.locator("#issuer")).toHaveValue(issuer);
});

test("a refused save keeps comparing against the stored issuer, so saving it again asks again", async ({ page }) => {
  await withSettingsRestored(page, general, async () => {
    const issuer = await page.locator("#issuer").inputValue();
    const changed = `${issuer}/changed`;
    // The app name is refused before the issuer is looked at, so nothing is saved and no one is signed out.
    await fillSettingsForm(page, { appName: "x".repeat(100), issuer: changed });
    await page.locator("#btnSave").click();
    await confirmDialog(page, issuerChange);
    await expectFieldRefusal(page, "appName", "App name is too long. The maximum length is 30 characters.");
    await page.waitForLoadState();
    // The inputs keep what was submitted; the issuer they are compared against is the stored one.
    await expect(page.locator("#issuer")).toHaveValue(changed);

    await page.locator("#btnSave").click();
    await cancelDialog(page, issuerChange);
    await expect(page.locator("dialog[open]")).toHaveCount(0);
    await page.goto(`${env.adminUrl}${general}`);
    await expect(page.locator("#issuer")).toHaveValue(issuer);
  });
});

test("the page's cautions and the email verification choice follow the boxes, and the flow switches save", async ({ page }) => {
  await withSettingsRestored(page, general, async () => {
    // Registration off, as seeded: whether it would need email verification is not asked.
    const verificationRow = page.locator("#emailVerificationRow");
    await expect(verificationRow).toBeHidden();
    await page.locator("#selfRegistrationEnabled").check();
    await expect(verificationRow).toBeVisible();
    await page.locator("#selfRegistrationEnabled").uncheck();
    await expect(verificationRow).toBeHidden();

    for (const { box, on, caution } of [
      { box: "#pkceRequired", on: false, caution: "#pkceWarning" },
      { box: "#implicitFlowEnabled", on: true, caution: "#implicitFlowWarning" },
      { box: "#ropcFlowEnabled", on: true, caution: "#ropcFlowWarning" },
    ]) {
      await expect(page.locator(caution)).toBeHidden();
      await page.locator(box).setChecked(on);
      await expect(page.locator(caution)).toBeVisible();
      await page.locator(box).setChecked(!on);
      await expect(page.locator(caution)).toBeHidden();
    }

    await fillSettingsForm(page, { pkceRequired: false, implicitFlowEnabled: true, ropcFlowEnabled: true });
    await saveSettings(page);
    expect(await readSettingsForm(page, general)).toMatchObject({
      pkceRequired: false,
      implicitFlowEnabled: true,
      ropcFlowEnabled: true,
    });
  });
});

test("the password policy applies to passwords set from then on", async ({ page }) => {
  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { passwordPolicy: "medium" });
    await saveSettings(page);
    await expect(page.getByRole("radio", { name: "Medium", exact: true })).toBeChecked();

    const email = `${uniqueIdentifier("u")}@example.com`;
    await submitNewUser(page, { email, password: "alllowercase" });
    await expectFieldRefusal(page, "password", "Add an uppercase letter to the password.");
    await submitNewUser(page, { email, password: "Medium1Pass" });
    await expect(page).toHaveURL(/\/admin\/users\/\d+\/details/);
    await deleteUser(page, Number(page.url().match(/\/admin\/users\/(\d+)\//)![1]));
  });
});

test("self-registration opens the register page; without email verification it creates the account", async ({ page, browser }) => {
  // Off, as seeded: the page is not offered.
  expect((await page.request.get(registerUrl, { maxRedirects: 0 })).status()).not.toBe(200);

  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: false });
    await saveSettings(page);

    const email = `${uniqueIdentifier("u")}@example.com`;
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const register = await context.newPage();
    await register.goto(registerUrl);
    await expect(register).toHaveTitle(/^Create an account – /);
    // The password's rules, under the seeded policy, are said under its field.
    await expect(register.locator("#password-rules")).toHaveText(nistRules);
    await register.locator("#email").fill(email);
    await register.locator("#password").fill("a-good-password");
    await register.locator("#passwordConfirmation").fill("a-good-password");
    await register.getByRole("button", { name: "Create account", exact: true }).click();
    await expect(register.getByRole("heading", { name: "Account created" })).toBeVisible();
    await expect(register.locator("code.auth-address")).toHaveText(email);
    await expect(register.getByRole("link", { name: "Sign in to your account" })).toHaveAttribute("href", `${env.authUrl}/account`);
    await context.close();

    const users = `${env.adminUrl}/admin/users?query=${email.split("@")[0]}`;
    await deleteUser(page, await idFromListLink(page, users, email));
  });
});

test("registration refuses passwords that don't match, keeping the address and creating no account", async ({ page, browser }) => {
  const email = `${uniqueIdentifier("u")}@example.com`;
  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: false });
    await saveSettings(page);

    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const register = await context.newPage();
    await register.goto(registerUrl);
    await register.locator("#email").fill(email);
    await register.locator("#password").fill("a-good-password");
    await register.locator("#passwordConfirmation").fill("another-password");
    await register.getByRole("button", { name: "Create account", exact: true }).click();
    await expect(register.locator("#register-error")).toHaveText("The passwords don't match.");
    await expect(register.locator("#passwordConfirmation")).toHaveAttribute("aria-invalid", "true");
    // The address stays in the form for the retry.
    await expect(register.locator("#email")).toHaveValue(email);
    await context.close();
  });
  await page.goto(`${env.adminUrl}/admin/users?query=${email.split("@")[0]}`);
  await expect(page.getByText("No users found.", { exact: true })).toBeVisible();
});

test("self-registration that requires email verification warns while email is not set up", async ({ page }) => {
  await withSettingsRestored(page, "/admin/settings/email", async () => {
    await fillSettingsForm(page, { smtpEnabled: false });
    await saveSettings(page);
    await withSettingsRestored(page, general, async () => {
      await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: true });
      await saveSettings(page);
      await page.waitForLoadState();
      const warning = page.locator("#selfRegistrationEmailWarning");
      await expect(warning).toBeVisible();
      await expect(warning).toContainText("Email isn't set up, so nobody can register: set it up, or stop requiring email verification.");
      await expect(warning.getByRole("link", { name: "Email settings" })).toHaveAttribute("href", "/admin/settings/email");
      // And the register page is not offered.
      expect((await page.request.get(registerUrl, { maxRedirects: 0 })).status()).toBe(404);
      // Without verification, registration needs no email, and the warning goes.
      await page.locator("#selfRegistrationRequiresEmailVerification").uncheck();
      await expect(warning).toBeHidden();
    });
  });
});

test("self-registration with email verification: the mailed link activates the account and carries on the sign-in", async ({
  page,
  browser,
  request,
}) => {
  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: true });
    await saveSettings(page);

    const email = `${uniqueIdentifier("u")}@example.com`;
    const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const register = await context.newPage();
    // The sign-in page now offers it. The password is chosen later, on the page the mailed link opens.
    await register.goto(`${env.authUrl}/account`);
    await register.getByRole("link", { name: "Create an account" }).click();
    await expect(register.getByText("We'll email you a link to choose your password.")).toBeVisible();
    await expect(register.locator("#password")).toHaveCount(0);
    await register.locator("#email").fill(email);
    await register.getByRole("button", { name: "Create account", exact: true }).click();
    await expect(register.getByRole("heading", { name: "Check your email" })).toBeVisible();
    await expect(register.locator("code.auth-address")).toHaveText(email);

    const mail = await waitForMail(request, email);
    const link = linksIn(mail).find((l) => l.startsWith(env.authUrl))!;
    // The link names the sign-in Account Hub started, which this browser still holds.
    expect(new URL(link).searchParams.get("ceremony")).toBeTruthy();
    await register.goto(link);
    await expect(register.getByRole("heading", { name: "Choose your password" })).toBeVisible();
    await expect(register.locator("code.auth-address")).toHaveText(email);
    await register.locator("#password").fill("a-registered-password");
    await register.locator("#passwordConfirmation").fill("a-registered-password");
    await register.getByRole("button", { name: "Create account", exact: true }).click();
    // Activated, and signed straight into the sign-in that led to registration: through the
    // stay-signed-in question into the Account Hub, as the new user, with no password typed again.
    await expect(register).toHaveURL(/\/auth\/keep-signed-in/);
    await declineKeepSignedInIfShown(register);
    await expect(register).toHaveURL(`${env.authUrl}/account`);
    await expect(register.locator(".auth-lead")).toContainText(email);

    // A link works once: followed again, it says so and offers to register again.
    await register.goto(link);
    await expect(register.getByRole("heading", { name: "This link can't be used" })).toBeVisible();
    await expect(register.getByRole("link", { name: "Register again" })).toHaveAttribute("href", "/account/register");
    await context.close();

    const users = `${env.adminUrl}/admin/users?query=${email.split("@")[0]}`;
    const id = await idFromListLink(page, users, email);
    await page.goto(`${env.adminUrl}/admin/users/${id}/email`);
    // Activated through the mailed link: the address is verified.
    await expect(page.locator("#emailVerified")).toBeChecked();
    await deleteUser(page, id);
  });
});

test("account deletion is on, as seeded, and is saved off and on again, the account menu and page following it", async ({ page, request }) => {
  const published = async () =>
    ((await (await request.get(`${env.authUrl}/api/public/settings`)).json()) as { accountDeletionEnabled: boolean }).accountDeletionEnabled;

  await withSettingsRestored(page, general, async () => {
    const box = page.getByRole("checkbox", { name: /^Let users delete their own account/ });
    // A new installation lets users delete their own account, and an upgraded one too (#783).
    await expect(box).toBeChecked();
    await expect(box).toHaveAccessibleDescription(
      "Users delete their account from their account pages, with their password and, when two-factor authentication is on, a code. You can delete any user either way.",
    );
    await expect(page.getByRole("heading", { name: "Account deletion", level: 2 })).toBeVisible();
    expect(await published()).toBe(true);

    const userMenuButton = page.locator("[data-user-menu-button]");
    const userMenuPanel = page.locator("#user-menu-panel");
    const deleteAccountMenuItem = userMenuPanel.getByRole("button", { name: "Delete account", exact: true });

    await fillSettingsForm(page, { accountDeletionEnabled: false });
    await saveSettings(page);
    await expect(box).not.toBeChecked();
    expect(await published()).toBe(false);
    // Off, the console user menu hides Delete account, and the authserver page returns 404 (decision 6).
    await userMenuButton.click();
    await expect(userMenuPanel.getByRole("button", { name: "Profile", exact: true })).toBeVisible();
    await expect(deleteAccountMenuItem).toHaveCount(0);
    await page.keyboard.press("Escape");
    expect((await page.goto(`${env.authUrl}/account/delete`))?.status()).toBe(404);

    await page.goto(`${env.adminUrl}${general}`);
    await fillSettingsForm(page, { accountDeletionEnabled: true });
    await saveSettings(page);
    await expect(box).toBeChecked();
    expect(await published()).toBe(true);
    await userMenuButton.click();
    await expect(deleteAccountMenuItem).toBeVisible();
    await page.keyboard.press("Escape");
    expect((await page.goto(`${env.authUrl}/account/delete`))?.status()).toBe(200);
  });
});

test("dynamic client registration opens the registration endpoint, and closes it again", async ({ page, request }) => {
  const discovery = async () => (await (await request.get(`${env.authUrl}/.well-known/openid-configuration`)).json()) as Record<string, unknown>;
  const register = () =>
    request.post(`${env.authUrl}/connect/register`, {
      // A loopback redirect, as a native or MCP client registers: a public client may not register https.
      data: { redirect_uris: ["http://127.0.0.1:8765/callback"], client_name: "e2e dcr", token_endpoint_auth_method: "none" },
      failOnStatusCode: false,
    });
  expect((await discovery()).registration_endpoint).toBeUndefined();
  expect((await register()).status()).not.toBe(201);

  await withSettingsRestored(page, general, async () => {
    await fillSettingsForm(page, { dynamicClientRegistrationEnabled: true });
    await saveSettings(page);
    expect((await discovery()).registration_endpoint).toBe(`${env.authUrl}/connect/register`);
    const response = await register();
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    expect(response.status(), errorCodeOr(body, "dynamic client registration response")).toBe(201);
    const client_id = body.client_id as string;

    // The registered client is listed as self-registered, read-only identifier and all, and removed
    // again here, pass or fail: its identifier is the server's, which the next run's sweep would not
    // know for a test's.
    const id = await idFromListLink(page, `${env.adminUrl}/admin/clients`, client_id);
    try {
      await expect(clientRow(page, client_id).getByText("Self-registered", { exact: true })).toBeVisible();
      await page.goto(clientUrl(id, "settings"));
      await expect(page.locator("#clientIdentifier")).toHaveAttribute("readonly", "");
      // Registered with the global setting for the ID token, as a client created here is, so its Tokens
      // tab has a choice checked and saves as loaded.
      await page.goto(clientUrl(id, "tokens"));
      await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="default"]')).toBeChecked();
      await saveAndExpectSaved(page, "Token settings saved.");
    } finally {
      await deleteClient(page, id);
    }
  });
  expect((await discovery()).registration_endpoint).toBeUndefined();
});

test("new-user defaults on General save separately and grant the chosen role and group to a self-registered user", async ({
  page,
  browser,
  roles,
  groups,
}) => {
  const role = await roles.create();
  const deletedRole = await roles.create();
  const group = await groups.create();
  const email = `${uniqueIdentifier("u")}@example.com`;
  let createdUserId: number | undefined;

  await withSettingsRestored(page, general, async () => {
    try {
      // Save the ordinary General form independently (its own Save button) to enable registration.
      await fillSettingsForm(page, { selfRegistrationEnabled: true, selfRegistrationRequiresEmailVerification: false });
      await saveSettings(page);

      // Open a second tab so we can delete a selected role before saving (verifying refusal focus
      // and message visibility) and then hold a stale copy for the conflict check.
      const staleTab = await page.context().newPage();
      try {
        const defaultsForm = page.locator("#formNewUserDefaults");
        await expect(defaultsForm.getByRole("heading", { name: "New users", level: 2 })).toBeVisible();
        await expect(defaultsForm).toContainText(
          "Each new user gets these when their account is created. Changing this list doesn't change the users you already have.",
        );

        // Tick a role, delete it in the background, and save: the 400 redraw must focus the first
        // remaining role checkbox and keep the field error in view.
        await defaultsForm.locator(`#default-role-${deletedRole.id}`).check();
        await deleteRole(staleTab, deletedRole.id);
        deletedRole.markDeleted();
        await defaultsForm.locator("#btnSaveNewUserDefaults").click();
        const firstRoleBoxId = (await defaultsForm.locator('#newUserDefaultRolesList input[type="checkbox"]').first().getAttribute("id"))!;
        await expectGroupRefusal(page, "newUserDefaultRoles-error", firstRoleBoxId, "One or more selected roles were not found.");
        await expect(page.locator("#newUserDefaultRoles-error")).toBeInViewport();

        await staleTab.goto(`${env.adminUrl}${general}`);
        const staleForm = staleTab.locator("#formNewUserDefaults");
        await expect(staleForm.locator(`#default-role-${role.id}`)).not.toBeChecked();

        // Select the remaining role and group in the separate New users form and save it.
        await defaultsForm.locator(`#default-role-${role.id}`).check();
        await defaultsForm.locator(`#default-group-${group.id}`).check();
        await defaultsForm.locator("#btnSaveNewUserDefaults").click();
        await expect(defaultsForm.getByText("New-user defaults saved.", { exact: true })).toBeInViewport();
        await expect(defaultsForm.locator(`#default-role-${role.id}`)).toBeChecked();
        await expect(defaultsForm.locator(`#default-group-${group.id}`)).toBeChecked();

        // Submitting the stale tab conflicts, redirects to General at #formNewUserDefaults with
        // the notice in view and the fresh stored selections loaded, and Reload stays clean.
        await staleForm.locator(`#default-role-${role.id}`).check();
        await staleForm.locator("#btnSaveNewUserDefaults").click();
        await expect(staleTab).toHaveURL(new RegExp(`${general}#formNewUserDefaults$`));
        await expect(staleTab.locator("#new-user-defaults-error")).toBeInViewport();
        await expect(staleForm.locator(`#default-role-${role.id}`)).toBeChecked();
        await expect(staleForm.locator(`#default-group-${group.id}`)).toBeChecked();
        await staleTab.reload();
        await expect(staleTab.locator("#new-user-defaults-error")).toHaveCount(0);
      } finally {
        await staleTab.close();
      }

      // Register in a fresh browser session and verify the account gets the chosen role and group.
      const context = await browser.newContext({ storageState: { cookies: [], origins: [] } });
      try {
        const register = await context.newPage();
        await register.goto(registerUrl);
        await register.locator("#email").fill(email);
        await register.locator("#password").fill("a-good-password");
        await register.locator("#passwordConfirmation").fill("a-good-password");
        await register.getByRole("button", { name: "Create account", exact: true }).click();
        await expect(register.getByRole("heading", { name: "Account created" })).toBeVisible();
      } finally {
        await context.close();
      }

      const users = `${env.adminUrl}/admin/users?query=${email.split("@")[0]}`;
      createdUserId = await idFromListLink(page, users, email);
      await page.goto(userUrl(createdUserId, "roles"));
      await expect(page.locator("#rolesTable")).toContainText(role.identifier);
      await page.goto(userUrl(createdUserId, "groups"));
      await expect(page.locator("#groupsTable")).toContainText(group.identifier);
    } finally {
      // Restore new-user defaults separately: withSettingsRestored only captures the first form.
      await page.goto(`${env.adminUrl}${general}`);
      const defaultsForm = page.locator("#formNewUserDefaults");
      const roleBox = defaultsForm.locator(`#default-role-${role.id}`);
      const groupBox = defaultsForm.locator(`#default-group-${group.id}`);
      const roleChecked = (await roleBox.count()) > 0 && (await roleBox.isChecked());
      const groupChecked = (await groupBox.count()) > 0 && (await groupBox.isChecked());
      if (roleChecked || groupChecked) {
        if (roleChecked) await roleBox.uncheck();
        if (groupChecked) await groupBox.uncheck();
        await defaultsForm.locator("#btnSaveNewUserDefaults").click();
        await expect(defaultsForm.getByText("New-user defaults saved.", { exact: true })).toBeInViewport();
      }
      if (createdUserId !== undefined) {
        await deleteUser(page, createdUserId);
      }
    }
  });
});
