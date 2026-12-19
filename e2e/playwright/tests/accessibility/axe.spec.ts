// axe-core over every page and state of both applications, in the light and the dark scheme: no
// violation of the WCAG 2.2 A and AA rules (axe-check.ts). Each test walks one area's pages through
// their states, with what the fixtures create: a field refused, a notice saying a save worked, each
// kind of confirmation open, lists empty and full. The states only a settings change reaches, the
// settings pages' own saves among them, are in axe.system.ts.
import { randomBytes } from "node:crypto";
import type { Page } from "@playwright/test";
import {
  addGroupAttribute,
  addGroupClientMember,
  addGroupMember,
  addIntrospectionResource,
  addPermissionRow,
  addRedirectUri,
  clientIdFromList,
  clientUrl,
  confirmDialog,
  expectFieldRefusal,
  expectGroupRefusal,
  expectPasswordRules,
  giveRoleToClient,
  giveRoleToGroup,
  giveRoleToUser,
  grantUserPermission,
  groupUrl,
  idFromListLink,
  legalDocumentUrl,
  openRolePermissionsConfirm,
  resourceUrl,
  retireLegalDocument,
  roleUrl,
  safeModeNotice,
  safeModeSessionNotice,
  setClientBrand,
  signInAsAdminInSafeMode,
  signOutOfConsole,
  userUrl,
  type ClientTab,
  type GroupTab,
  type ResourceTab,
  type RoleTab,
  type UserTab,
} from "../../lib/admin-console";
import {
  brandUrl,
  customCssField,
  defaultBrand,
  expectPreviewDrawn,
  fillBrandFooter,
  fillBrandForm,
  footerLanguageRow,
  newBrandUrl,
  paletteField,
  pickInEditor,
  pngFile,
  previewSample,
  previewView,
  shownFooterLanguages,
  switchPreviewTo,
  switchPreviewViewTo,
  uploadKit,
  warmBasicPalette,
  withBrand,
  withCustomBrand,
} from "../../lib/brands";
import { declineKeepSignedInIfShown, openSignIn, signInThroughClient, signOutAtAuthServer, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { signInToConsole } from "../../lib/console-user";
import { env } from "../../lib/environment";
import { expect, type TestClient, type TestLegalDocument, test } from "../../lib/fixtures";
import { solidPng } from "../../lib/images";
import { linksIn, waitForMail } from "../../lib/mailpit";
import { browserSignInClient } from "../../lib/test-clients";
import { freshTotp } from "../../lib/totp";
import { uniqueIdentifier } from "../../lib/unique";
import { asks, at, checkStates, refused, saved, says, titled, withBrandPreview, type State } from "../../lib/axe";

// Every state is checked twice, and a test walks a whole area.
test.describe.configure({ timeout: 300_000 });

// A browser with nobody signed in, for the pages reached without a session.
const signedOut = { storageState: { cookies: [], origins: [] } };

// A page that sets a password, checked with the stored policy's rule drawn under the field (#550).
function withPasswordRules(page: Page, field: string, state: State): State {
  return {
    ...state,
    reach: async () => {
      await state.reach();
      await expectPasswordRules(page, field);
    },
  };
}

// A user search (Add members, Grant to a user, Add users to a role) answered with the user, and
// with no one.
function searchFinds(page: Page, name: string, url: () => Promise<unknown>, email: string): State[] {
  return [
    {
      name: `${name}, the search finding the user`,
      reach: async () => {
        await url();
        await page.locator("#search").fill(email.split("@")[0]);
        await expect(page.locator("[data-results-rows]").getByRole("link", { name: email, exact: true })).toBeVisible();
      },
    },
    {
      name: `${name}, the search finding no one`,
      reach: async () => {
        await url();
        await page.locator("#search").fill(`e2e-nobody-${randomBytes(4).toString("hex")}`);
        const none = (await page.locator("#userSearchForm").getAttribute("data-none"))!;
        await expect(page.locator("[data-results-note]")).toHaveText(none);
      },
    },
  ];
}

// A role holder search (Add groups, Add clients) answered with the holder, and with none.
function holderSearchFinds(page: Page, name: string, url: () => Promise<unknown>, identifier: string): State[] {
  return [
    {
      name: `${name}, the search finding the holder`,
      reach: async () => {
        await url();
        await page.locator("#search").fill(identifier);
        await expect(page.locator("[data-results-rows]").getByRole("link", { name: identifier, exact: true })).toBeVisible();
      },
    },
    {
      name: `${name}, the search finding none`,
      reach: async () => {
        await url();
        await page.locator("#search").fill(`e2e-nobody-${randomBytes(4).toString("hex")}`);
        const none = (await page.locator("#holderSearchForm").getAttribute("data-none"))!;
        await expect(page.locator("[data-results-note]")).toHaveText(none);
      },
    },
  ];
}

// An authorization request through the client, as an application sends one. The code it ends in is
// never redeemed, so the challenge is RFC 7636's example.
function authorizeUrl(clientId: string, params: Record<string, string> = {}) {
  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: testRedirectUri,
    response_type: "code",
    scope: "openid",
    state: "axe",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    ...params,
  });
  return `${env.authUrl}/auth/authorize?${query}`;
}

interface LegalDocumentsFixture {
  create(options: { kind: "must_accept"; markdown: string; apps: string[]; publish: true }): Promise<TestLegalDocument>;
}

// Two documents users must accept, for this client alone, published, so no other test's sign-in owes
// them: accepted together at one sign-in, and one retired after, they fill a table of acceptances
// with a document in effect and a retired one. The fixture retires the other.
async function termsToAccept(legalDocuments: LegalDocumentsFixture, client: TestClient) {
  const terms = () => legalDocuments.create({ kind: "must_accept", markdown: "Be nice to each other.", apps: [client.identifier], publish: true });
  return { current: await terms(), retired: await terms() };
}

// Ticks every box on the acceptance step the page is going to, accepts, and waits for the app.
async function acceptEverything(page: Page) {
  await page.waitForURL((url) => url.pathname === "/auth/legal-acceptance");
  for (const box of await page.getByRole("checkbox").all()) await box.check();
  await page.getByRole("button", { name: "Accept", exact: true }).click();
  await page.waitForURL((url) => url.href.startsWith(testRedirectUri));
}

// The groups-with-permission tab lists every group, ten to a page: goes to the page holding this one.
async function groupsWithPermissionPageOf(page: Page, resourceId: number, groupId: number) {
  for (let n = 1; n <= 50; n++) {
    await page.goto(`${resourceUrl(resourceId, "groups-with-permission")}?page=${n}`);
    if ((await page.locator(`#grant-${groupId}, #remove-${groupId}`).count()) > 0) return;
    if ((await page.locator("#groupsTable tbody tr").count()) < 10) break;
  }
  throw new Error(`group ${groupId} is on no page of the groups with permission`);
}

test("the auth server's sign-in, two-factor, consent and sign-out pages", async ({ page, browser, clients, users }) => {
  const { client } = await browserSignInClient(page, clients, { consentRequired: true });
  const user = await users.create();
  const context = await browser.newContext(signedOut);
  const own = await context.newPage();
  const signIn = own.getByRole("button", { name: "Sign in", exact: true });
  const verify = own.getByRole("button", { name: "Verify", exact: true });

  await checkStates(own, [
    // Level 3, so the user, who has no authenticator, is asked to set one up.
    titled(own, "sign-in", "Sign in", () => own.goto(authorizeUrl(client.identifier, { acr_values: "urn:goiabada:level2_mandatory" }))),
    refused(own, "sign-in, the email missing", "email", async () => {
      await own.locator("#password").fill(user.password);
      await signIn.click();
    }),
    {
      name: "sign-in refused",
      reach: async () => {
        await own.locator("#email").fill(user.email);
        await own.locator("#password").fill("not-the-password");
        await signIn.click();
        // A refusal of the pair marks neither field.
        await expect(own.locator("#email")).not.toHaveAttribute("aria-invalid", "true");
        await expect(own.locator("#pwd-error")).toBeVisible();
      },
    },
    titled(own, "two-factor setup", "Set up two-factor authentication", async () => {
      await own.locator("#email").fill(user.email);
      await own.locator("#password").fill(user.password);
      await signIn.click();
    }),
    refused(own, "two-factor setup, the code refused", "otp", async () => {
      await own.locator("#otp").fill("000000");
      await verify.click();
    }),
    titled(own, "first enrollment, account recovery codes", "Save your recovery codes", async () => {
      await own.locator("#otp").fill(await freshTotp((await own.locator("#otp-secret").innerText()).trim()));
      await verify.click();
    }),
    titled(own, "first enrollment, account recovery codes already shown", "Your recovery codes were already shown", () => own.reload()),
    titled(own, "stay signed in on this browser", "Stay signed in on this browser?", () => own.getByRole("button", { name: "Continue" }).click()),
    titled(own, "consent", "Allow access", () => declineKeepSignedInIfShown(own)),
    {
      // The redirect URI removed while the user was at the consent screen: the code is sent nowhere.
      name: "a sign-in stopped, its redirect URI gone",
      reach: async () => {
        await page.goto(clientUrl(client.id, "redirect-uris"));
        await page.getByRole("button", { name: `Remove ${testRedirectUri}`, exact: true }).click();
        await page.locator("#btnSave").click();
        await expect(page.getByText("Redirect URIs saved.")).toBeVisible();
        await own.getByRole("button", { name: "Allow", exact: true }).click();
        await expect(own.getByRole("heading", { level: 1, name: "You have not been sent anywhere" })).toBeVisible();
      },
      leave: () => addRedirectUri(page, client.id, testRedirectUri),
    },
    {
      // As a browser without JavaScript shows it: its script never loads, so the page stays.
      name: "the form post back to the application",
      reach: async () => {
        await own.route("**/static/form-post.js*", (route) => route.abort());
        await own.goto(authorizeUrl(client.identifier, { response_mode: "form_post" }));
        await expect(own.getByRole("heading", { level: 1, name: "Returning you to the application" })).toBeVisible();
      },
      leave: () => own.unroute("**/static/form-post.js*"),
    },
    titled(own, "two-factor", "Two-factor authentication", async () => {
      await own.goto(authorizeUrl(client.identifier, { prompt: "login" }));
      await submitPassword(own, user.email, user.password);
    }),
    refused(own, "two-factor, the code refused", "otp", async () => {
      await own.locator("#otp").fill("000000");
      await verify.click();
    }),
    titled(own, "a recovery code", "Use a recovery code", () =>
      own.getByRole("button", { name: "Use a recovery code instead", exact: true }).click()),
    refused(own, "a recovery code, refused", "recoveryCode", async () => {
      await own.locator("#recoveryCode").fill("0000-0000-0000-0000-0000-0000");
      await verify.click();
    }),
    titled(own, "the sign-out question", "Sign out", () => own.goto(`${env.authUrl}/auth/logout`)),
    titled(own, "signed out", "Signed out", () => own.getByRole("button", { name: "Sign out", exact: true }).click()),
    titled(own, "still signed in, having declined to sign out", "Still signed in", () => own.goto(`${env.authUrl}/auth/logout/declined`)),
  ]);
  await context.close();
});

// A brand's whole footer (#814): three links, the first with its own labels in two languages, and
// the three contact values.
const fullFooter = {
  footerLinks: [
    { label: "Privacy", url: "https://example.com/privacy", labels: { de: "Datenschutz", "pt-BR": "Privacidade" } },
    { label: "Status", url: "https://status.example.com/" },
    { label: "Company", url: "https://example.com/" },
  ],
  supportEmail: "help@example.com",
  supportUrl: "https://example.com/support",
  supportPhone: "+44 20 7946 0958",
};

// A sign-in page drawn in a brand with a footer (#814 decision 6), a brand of the test's own given to
// a client of its own, so no other page changes: the footer on the page's background, then on a panel
// in the card's color once the brand has a background image.
test("the auth server's sign-in with its brand's footer, on the page's background and on a panel", async ({ page, browser, clients }) => {
  const { client } = await browserSignInClient(page, clients);
  await withBrand(page, { appearance: "auto", theme: "plum" }, async (brand) => {
    await page.goto(brandUrl(brand.id, "edit"));
    await fillBrandFooter(page, fullFooter);
    await page.locator("#btnSave").click();
    await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();
    await setClientBrand(page, client.id, brand);

    const context = await browser.newContext(signedOut);
    const own = await context.newPage();
    await checkStates(own, [
      titled(own, "sign-in with its brand's footer on the page's background", "Sign in", async () => {
        await own.goto(authorizeUrl(client.identifier));
        await expect(own.getByRole("contentinfo")).toBeVisible();
        await expect(own.locator("footer.brand-footer-panel")).toHaveCount(0);
      }),
      titled(own, "sign-in with its brand's footer on a panel over a background image", "Sign in", async () => {
        await page.goto(brandUrl(brand.id, "edit"));
        await uploadKit(page, ["background"]);
        await page.locator("#btnSave").click();
        await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();
        await own.goto(authorizeUrl(client.identifier));
        await expect(own.locator("footer.brand-footer-panel")).toBeVisible();
      }),
    ]);
    await context.close();
  });
});

// A sign-in page drawn in a brand with the kit (#813), a brand of the test's own given to a client of
// its own, so no other page changes: its logo, a dark logo for a dark device, a background, the
// uploaded font and pill corners, the app name drawn beside the logo, then hidden, when the logo
// stands in for it and its alt is the name. The brand is automatic, so each scheme draws its logo.
test("the auth server's sign-in in a brand with the kit", async ({ page, browser, clients }) => {
  const { client } = await browserSignInClient(page, clients);
  await withBrand(page, { appearance: "auto", theme: "plum" }, async (brand) => {
    await page.goto(brandUrl(brand.id, "edit"));
    await fillBrandForm(page, { corners: "pill", font: "uploaded", backgroundFit: "contain" });
    await uploadKit(page);
    await page.locator("#btnSave").click();
    await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();
    await setClientBrand(page, client.id, brand);

    const context = await browser.newContext(signedOut);
    const own = await context.newPage();
    await checkStates(own, [
      titled(own, "sign-in in a brand with the kit, the app name beside the logo", "Sign in", async () => {
        await own.goto(authorizeUrl(client.identifier));
        await expect(own.locator(".auth-logo img")).toHaveAttribute("alt", "");
        await expect(own.locator(".auth-card .auth-brand")).toBeVisible();
      }),
      titled(own, "sign-in in a brand with the kit, the app name hidden beside the logo", "Sign in", async () => {
        await page.goto(brandUrl(brand.id, "edit"));
        await fillBrandForm(page, { hideAppName: true });
        await page.locator("#btnSave").click();
        await expect(page.getByText("Brand saved.", { exact: true })).toBeVisible();
        await own.goto(authorizeUrl(client.identifier));
        await expect(own.locator(".auth-logo img")).not.toHaveAttribute("alt", "");
        await expect(own.locator(".auth-card .auth-brand")).toHaveCount(0);
      }),
    ]);
    await context.close();
  });
});

// A sign-in page drawn in a custom palette made in basic mode (#815), a brand of the test's own given to
// a client of its own, so no other page changes. The brand is automatic, so each scheme draws its mode.
test("the auth server's sign-in in a custom palette", async ({ page, browser, clients }) => {
  const { client } = await browserSignInClient(page, clients);
  await withCustomBrand(page, "auto", warmBasicPalette, async (brand) => {
    await setClientBrand(page, client.id, brand);
    const context = await browser.newContext(signedOut);
    const own = await context.newPage();
    await checkStates(own, [
      titled(own, "sign-in in a custom palette", "Sign in", async () => {
        await own.goto(authorizeUrl(client.identifier));
      }),
    ]);
    await context.close();
  });
});

test("the auth server's forgot password and reset pages", async ({ browser, request, users }) => {
  // Verified: a reset link is only ever mailed to a verified address.
  const user = await users.create({ emailVerified: true });
  const context = await browser.newContext(signedOut);
  const own = await context.newPage();
  const newPassword = `${randomBytes(12).toString("base64url")}-Aa1`;

  await checkStates(own, [
    titled(own, "forgot password", "Reset your password", () => own.goto(`${env.authUrl}/forgot-password`)),
    refused(own, "forgot password, the address refused", "email", async () => {
      await own.locator("#email").fill("not-an-address");
      await own.getByRole("button", { name: "Send reset link" }).click();
    }),
    titled(own, "forgot password, the link sent", "Check your email", async () => {
      await own.locator("#email").fill(user.email);
      await own.getByRole("button", { name: "Send reset link" }).click();
    }),
    titled(own, "reset password", "Set your password", async () => {
      const mail = await waitForMail(request, user.email);
      await own.goto(linksIn(mail).find((link) => link.includes("/reset-password"))!);
    }),
    {
      name: "reset password, the passwords not matching",
      reach: async () => {
        await own.locator("#password").fill(newPassword);
        await own.locator("#passwordConfirmation").fill(`${newPassword}-not`);
        await own.getByRole("button", { name: "Set password" }).click();
        await expect(own.locator("#reset-error")).toBeVisible();
      },
    },
    titled(own, "reset password, the password set", "Password set", async () => {
      await own.locator("#password").fill(newPassword);
      await own.locator("#passwordConfirmation").fill(newPassword);
      await own.getByRole("button", { name: "Set password" }).click();
    }),
    titled(own, "a reset link that can't be used", "This link can't be used", () => own.goto(`${env.authUrl}/reset-password?code=not-a-code`)),
  ]);
  await context.close();
});

test("the pages reached with no session: errors, not found, and the console signed out", async ({ browser, users }) => {
  const context = await browser.newContext(signedOut);
  const own = await context.newPage();
  const user = await users.create();

  await checkStates(own, [
    at(own, "the console's home, signed out", `${env.adminUrl}/`),
    {
      // Only a console session can end: a browser with none holds no cookie to carry the notice home
      // (#620). So the user signs in first, and the cookies go after, for the states below, which
      // need no session at the console or the auth server.
      name: "the console's home, the session ended",
      reach: async () => {
        await own.goto(`${env.adminUrl}/account/profile`);
        await submitPassword(own, user.email, user.password);
        await own.waitForURL((url) => url.origin === env.adminUrl || url.pathname === "/auth/keep-signed-in");
        await declineKeepSignedInIfShown(own);
        await own.waitForURL((url) => url.origin === env.adminUrl);
        await signOutAtAuthServer(own);
        await own.goto(`${env.adminUrl}/account/profile`);
        await expect(own).toHaveURL(`${env.adminUrl}/`);
        await expect(own.locator(".notice-caution[role=status]")).toBeVisible();
      },
      leave: () => context.clearCookies(),
    },
    {
      // The console's callback takes the form_post response mode, so a refusal is posted to it.
      name: "the console's sign-in error",
      reach: async () => {
        await own.goto(`${env.adminUrl}/`);
        await own.evaluate(() => {
          const form = document.createElement("form");
          form.id = "e2e-callback";
          form.method = "post";
          form.action = "/auth/callback";
          for (const [name, value] of [
            ["error", "access_denied"],
            ["error_description", "The user declined."],
            ["state", "not-the-one"],
          ]) {
            const input = document.createElement("input");
            input.type = "hidden";
            input.name = name;
            input.value = value;
            form.appendChild(input);
          }
          const button = document.createElement("button");
          button.textContent = "Post";
          form.appendChild(button);
          document.body.appendChild(form);
        });
        await own.locator("#e2e-callback button").click();
        await expect(own).toHaveURL(`${env.adminUrl}/auth/callback`);
        await expect(own.locator("h1")).toBeVisible();
      },
    },
    // The callback's address opened on its own (405) draws the same sign_in_error.html template
    // (serverFault=false) already scanned above.
    at(own, "a POST-only console address", `${env.adminUrl}/auth/sign-in-again`, 405),
    titled(own, "a sign-in request no longer active", "This request is no longer active", async () => {
      // The console sends the browser to sign in, which starts a request; this page names another.
      await own.goto(`${env.adminUrl}/account/profile`);
      await expect(own).toHaveURL(/\/auth\/pwd/);
      await own.goto(`${env.authUrl}/auth/pwd?ceremony=not-the-one-in-progress`);
    }),
    {
      name: "an authorization request refused",
      reach: async () => {
        await own.goto(authorizeUrl(uniqueIdentifier("c")));
        await expect(own.getByText(/The application does not exist\./)).toBeVisible();
      },
    },
    at(own, "the auth server's page not found", `${env.authUrl}/e2e-no-such-page`, 404),
  ]);
  await context.close();
});

test("the console's home, page not found and menus", async ({ page }) => {
  const desktop = page.viewportSize()!;
  await checkStates(page, [
    at(page, "home", `${env.adminUrl}/`),
    at(page, "page not found", `${env.adminUrl}/e2e-no-such-page`, 404),
    {
      name: "the user menu open",
      reach: async () => {
        await page.goto(`${env.adminUrl}/admin/clients`);
        await page.locator("button[data-user-menu-button]").click();
        await expect(page.locator("#user-menu-panel")).toBeVisible();
      },
    },
    {
      name: "the menu open on a phone",
      reach: async () => {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.goto(`${env.adminUrl}/admin/clients`);
        await page.locator("button[data-app-menu-open]").click();
        await expect(page.locator("#app-sidebar")).toBeVisible();
      },
      leave: () => page.setViewportSize(desktop),
    },
  ]);
});

// An admin page and an Account page while the console session is in safe mode (#816 decision 2): the
// admin page draws a notice saying so. Signed in in a browser of its own, since safe mode lasts for its
// console session, and signed out after.
test("the console in safe mode, with its notice", async ({ browser }) => {
  const { context, page: safe } = await signInAsAdminInSafeMode(browser);
  try {
    await checkStates(safe, [
      {
        name: "an admin page in safe mode, with its notice",
        reach: async () => {
          await safe.goto(`${env.adminUrl}/admin/settings/general`);
          await expect(safeModeNotice(safe)).toHaveText(safeModeSessionNotice);
        },
      },
      at(safe, "an Account page in safe mode", `${env.adminUrl}/account/profile`),
    ]);
  } finally {
    await signOutOfConsole(safe);
    await context.close();
  }
});

test("a user's account pages", async ({ page, browser, clients, users, legalDocuments }) => {
  const { client } = await browserSignInClient(page, clients, { consentRequired: true });
  const { client: termsClient } = await browserSignInClient(page, clients);
  const terms = await termsToAccept(legalDocuments, termsClient);
  const user = await users.create();
  const { context, page: own } = await signInToConsole(browser, user);
  const account = (path: string) => `${env.adminUrl}/account/${path}`;
  const submit = () => own.locator('main form[method="post"] button[type="submit"]').click();
  const picture = { name: "picture.png", mimeType: "image/png", buffer: solidPng(320, 320, [36, 86, 196]) };

  await checkStates(own, [
    at(own, "home, signed in as a user", `${env.adminUrl}/`),
    titled(own, "an administrator's page, to a user", "Access denied", () => own.goto(`${env.adminUrl}/admin/clients`)),
    at(own, "profile", account("profile")),
    {
      name: "profile, the time zone list open",
      reach: async () => {
        await own.goto(account("profile"));
        await own.locator("#zoneInfo").pressSequentially("paris");
        await expect(own.locator("#zoneInfo-options")).toBeVisible();
      },
      leave: () => own.keyboard.press("Escape"),
    },
    refused(own, "profile, the website refused", "website", async () => {
      await own.goto(account("profile"));
      await own.locator("#website").fill("not a website");
      await submit();
    }),
    saved(own, "profile saved", async () => {
      await own.goto(account("profile"));
      await own.locator("#nickname").fill("Checked");
      await submit();
    }),
    at(own, "email", account("email")),
    refused(own, "email, the addresses not matching", "emailConfirmation", async () => {
      await own.goto(account("email"));
      await own.locator("#email").fill(`${uniqueIdentifier("u")}@example.com`);
      await own.locator("#emailConfirmation").fill(`${uniqueIdentifier("u")}@example.com`);
      await own.locator("#currentPassword").fill(user.password);
      await submit();
    }),
    at(own, "email verification", account("email-verification")),
    says(own, "email verification, the code sent", "verification-status", () => own.locator("button[data-send-verification]").click()),
    refused(own, "email verification, the code refused", "verificationCode", async () => {
      await own.locator("#verificationCode").fill("WRONG123");
      await submit();
    }),
    at(own, "address", account("address")),
    at(own, "phone", account("phone")),
    refused(own, "phone, the number refused", "phoneNumber", async () => {
      await own.goto(account("phone"));
      await own.locator("#phoneNumber").fill("12");
      await submit();
    }),
    at(own, "picture", account("picture")),
    {
      name: "picture, a file that is no image refused",
      reach: async () => {
        await own.locator("#imageUploadInput").setInputFiles({ name: "picture.png", mimeType: "image/png", buffer: Buffer.from("not an image") });
        await expect(own.locator("#imageUploadStatus .notice-danger")).toBeVisible();
      },
    },
    {
      name: "picture, the crop dialog",
      reach: async () => {
        await own.locator("#imageUploadInput").setInputFiles(picture);
        await expect(own.locator("#cropDialog")).toBeVisible();
        await expect(own.locator("#confirmCropBtn")).toBeEnabled();
      },
    },
    {
      name: "picture saved",
      reach: async () => {
        await own.locator("#confirmCropBtn").click();
        await expect(own.locator("#imagePreview img")).toBeVisible();
        await expect(own.locator("#imageUploadStatus .notice")).toBeVisible();
      },
    },
    asks(own, "picture, deleting it asking first", () => own.locator("#deleteImageBtn").click()),
    withPasswordRules(own, "newPassword", at(own, "change password", account("change-password"))),
    withPasswordRules(
      own,
      "newPassword",
      refused(own, "change password, the new password refused", "newPassword", async () => {
        await own.goto(account("change-password"));
        await own.locator("#currentPassword").fill(user.password);
        await own.locator("#newPassword").fill("abc");
        await own.locator("#newPasswordConfirmation").fill("abc");
        await submit();
      }),
    ),
    {
      // The console holds the user's grant, so it is listed, tagged and with nothing to press.
      name: "applications, the console's own alone",
      reach: async () => {
        await own.goto(account("applications"));
        await expect(own.locator("table tbody tr")).toHaveCount(1);
        await expect(own.getByText("This application", { exact: true })).toBeVisible();
        await expect(own.locator("button[data-action-url]")).toHaveCount(0);
      },
    },
    {
      // Signed in already, the user goes straight to the client's consent screen.
      name: "applications, one with a consent",
      reach: async () => {
        await own.goto(authorizeUrl(client.identifier));
        await own.getByRole("button", { name: "Allow", exact: true }).click();
        await own.waitForURL((url) => url.href.startsWith(testRedirectUri));
        await own.goto(account("applications"));
        await expect(own.locator("button[data-action-url]")).toBeVisible();
      },
    },
    asks(own, "applications, disconnecting one asking first", () => own.locator("button[data-action-url]").click()),
    at(own, "legal documents, none yet", account("legal-documents")),
    {
      // Signed in already, the user goes straight to the client's acceptance step.
      name: "legal documents, one in effect and one retired",
      reach: async () => {
        await own.goto(authorizeUrl(termsClient.identifier));
        await acceptEverything(own);
        await retireLegalDocument(page, terms.retired.id);
        await own.goto(account("legal-documents"));
        await expect(own.locator("#acceptancesTable tbody tr")).toHaveCount(2);
        // The retired document is no longer linked.
        await expect(own.locator("#acceptancesTable tbody a")).toHaveCount(1);
      },
    },
    at(own, "sessions", account("sessions")),
    asks(own, "sessions, ending this device's asking first", () => own.locator('button[data-dialog="endCurrentSession"]').click()),
    at(own, "two-factor authentication, setting it up", account("otp")),
    refused(own, "two-factor authentication, the code refused", "otp", async () => {
      await own.locator("#password").fill(user.password);
      await own.locator("#otp").fill("000000");
      await own.locator('button[name="otpAction"]').click();
    }),
    {
      name: "first enrollment, with the account's recovery codes",
      reach: async () => {
        // The key the page shows is the pending enrolment's, which the refusals above kept.
        const secret = (await own.locator("#otp-secret").innerText()).trim();
        await own.locator("#password").fill(user.password);
        await own.locator("#otp").fill(await freshTotp(secret));
        await own.locator('button[name="otpAction"]').click();
        await expect(own.locator("#recovery-codes")).toBeVisible();
        await expect(own.locator('button[name="otpAction"][value="disable"]')).toBeVisible();
        await expect(own.locator(".panel-body > .notice-positive")).toBeVisible();
      },
    },
    at(own, "two-factor authentication on", account("otp")),
    at(own, "recovery codes, the unused count", account("recovery-codes")),
    asks(own, "deleting recovery codes asks first", async () => {
      await own.locator("#delete-codes-password").fill(user.password);
      await own.locator('button[name="action"][value="delete"]').click();
    }),
    asks(own, "a new set of recovery codes asking first", async () => {
      await own.locator("#recovery-codes-password").fill(user.password);
      await own.locator('button[name="action"][value="generate"]').click();
    }),
    refused(own, "a new set of recovery codes refused", "recovery-codes-password", async () => {
      await own.locator("#recovery-codes-password").fill("not-the-password");
      await own.locator('button[name="action"][value="generate"]').click();
      await confirmDialog(own);
    }),
    // Your data, and the notice it shows on the way back from signing in again (#782). The download
    // itself saves a file and leaves the page as it was.
    at(own, "your data", account("data")),
    at(own, "your data, back from signing in again", `${account("data")}?signed_in_again=1`),
    // Delete account, with two-factor authentication on by now; the deletion itself is never
    // confirmed, so the user stays for the states after it (#783).
    at(own, "delete account, two-factor authentication on", account("delete")),
    asks(own, "delete account, asking first", async () => {
      await own.locator("#password").fill(user.password);
      await submit();
    }),
    {
      name: "delete account, a recovery code instead",
      reach: async () => {
        await own.getByRole("button", { name: "Use a recovery code instead" }).click();
        await expect(own.locator("#recoveryCode")).toBeVisible();
      },
    },
    refused(own, "delete account, the password refused", "password", async () => {
      await own.locator("#password").fill("not-the-password");
      await submit();
      await confirmDialog(own);
    }),
    titled(own, "the page after deleting an account", "Your account is deleted", () => own.goto(account("deleted"))),
    titled(own, "the sign-out question", "Sign out", () => own.goto(`${env.adminUrl}/auth/logout`)),
    {
      // As a browser without JavaScript shows it: its script never loads, so the page stays.
      name: "signing out, on the way to the auth server",
      reach: async () => {
        await own.route("**/static/form-post.js*", (route) => route.abort());
        await own.getByRole("button", { name: "Sign out", exact: true }).click();
        await expect(own.getByRole("heading", { level: 1, name: "Signing you out" })).toBeVisible();
      },
    },
  ]);
  await context.close();
});

test("the auth server's account hub and single-card pages", async ({ browser, users }) => {
  const user = await users.create();
  const context = await browser.newContext(signedOut);
  const own = await context.newPage();
  await own.goto(`${env.authUrl}/account`);
  await submitPassword(own, user.email, user.password);
  await declineKeepSignedInIfShown(own);
  await expect(own.locator('body[data-page="account-hub"]')).toBeVisible();

  await checkStates(own, [
    at(own, "authserver account hub", `${env.authUrl}/account`),
    at(own, "authserver account password", `${env.authUrl}/account/password`),
    at(own, "authserver account email", `${env.authUrl}/account/email`),
    at(own, "authserver account two-factor", `${env.authUrl}/account/otp`),
    at(own, "authserver account recovery codes", `${env.authUrl}/account/recovery-codes`),
    at(own, "authserver account data", `${env.authUrl}/account/data`),
    at(own, "authserver account sessions", `${env.authUrl}/account/sessions`),
    at(own, "authserver account applications", `${env.authUrl}/account/applications`),
    at(own, "authserver account profile", `${env.authUrl}/account/profile`),
    at(own, "authserver account picture", `${env.authUrl}/account/picture`),
    at(own, "authserver account phone", `${env.authUrl}/account/phone`),
    at(own, "authserver account address", `${env.authUrl}/account/address`),
    at(own, "authserver account legal documents", `${env.authUrl}/account/legal-documents`),
    at(own, "authserver account deleted", `${env.authUrl}/account/deleted`),
  ]);
  await context.close();
});

test("the clients' pages", async ({ page, clients, groups, resources, roles }) => {
  const client = await clients.create();
  // The client credentials flow alone: its permissions tab holds a list, its redirect URIs tab a note.
  const machine = await clients.create({ authorizationCode: false, clientCredentials: true });
  // A client that had a back-channel logout URI before losing its sign-in flows: its Back-channel
  // logout tab is in the clearing state (#793 decision 1).
  const staleBackchannel = await clients.create();
  await page.goto(clientUrl(staleBackchannel.id, "backchannel-logout"));
  await page.locator("#backchannelLogoutUri").fill(`${env.webtest1Url}/backchannel-logout`);
  await page.locator("#btnSave").click();
  await expect(page.getByText("Back-channel logout settings saved.")).toBeVisible();
  await page.goto(clientUrl(staleBackchannel.id, "oauth2-flows"));
  await page.locator("#authCodeEnabled").uncheck();
  await page.locator("#btnSave").click();
  await expect(page.getByText("OAuth2 flows saved.")).toBeVisible();
  const resource = await resources.create({ permissions: ["read"] });
  const role = await roles.create({ description: "Checked for accessibility" });
  const group = await groups.create({ description: "Checked for accessibility" });
  const system = await clientIdFromList(page, "admin-console-client");
  const tab = (name: ClientTab) => clientUrl(client.id, name);

  // A brand of the test's own, given to the client (#812): its Settings tab with the brand chosen, and
  // the brand's delete page saying the client uses it. It is not the default, so no other page changes.
  await withBrand(page, { appearance: "dark", theme: "plum" }, (brand) => checkStates(page, [
    at(page, "the clients list", `${env.adminUrl}/admin/clients`),
    at(page, "a new client", `${env.adminUrl}/admin/clients/new`),
    refused(page, "a new client with no identifier", "clientIdentifier", async () => {
      await page.goto(`${env.adminUrl}/admin/clients/new`);
      await page.locator("#btnCreate").click();
    }),
    at(page, "deleting a client", tab("delete")),
    refused(page, "deleting a client, the identifier mistyped", "clientIdentifier", async () => {
      await page.goto(tab("delete"));
      await page.locator("#clientIdentifier").fill("not-this-client");
      await page.locator("#btnDelete").click();
    }),
    at(page, "the admin console's client, which can't be deleted", clientUrl(system, "delete")),
    at(page, "a client's settings", tab("settings")),
    asks(page, "a client's settings, a rename asking first", async () => {
      await page.goto(tab("settings"));
      await page.locator("#clientIdentifier").fill(`${client.identifier}-renamed`);
      await page.locator("#btnSave").click();
    }),
    refused(page, "a client's settings, the description refused", "description", async () => {
      await page.goto(tab("settings"));
      await page.locator("#description").fill("<b>not allowed</b>");
      await page.locator("#btnSave").click();
    }),
    saved(page, "a client's settings saved, with a brand chosen", async () => {
      await page.goto(tab("settings"));
      await page.locator("#description").fill("Checked for accessibility");
      await page.locator("#brandId").selectOption(String(brand.id));
      await page.locator("#btnSave").click();
      await expect(page.locator("#brandId")).toHaveValue(String(brand.id));
    }),
    {
      name: "deleting a brand a client uses",
      reach: async () => {
        await page.goto(brandUrl(brand.id, "delete"));
        await expect(page.locator(".page-lead")).toContainText("1 client uses it. It will move to the default brand,");
      },
    },
    asks(page, "the admin console's client's settings, whose every save asks first", async () => {
      await page.goto(clientUrl(system, "settings"));
      await page.locator("#btnSave").click();
    }),
    at(page, "a client's logo", tab("logo")),
    at(page, "a client's tokens", tab("tokens")),
    refused(page, "a client's tokens, a lifetime refused", "refreshTokenOfflineIdleTimeoutAmount", async () => {
      await page.goto(tab("tokens"));
      await page.locator("#refreshTokenOfflineIdleTimeoutAmount").fill("two hours");
      await page.locator("#btnSave").click();
    }),
    {
      name: "a client's tokens, an incompatible unit note showing",
      reach: async () => {
        await page.goto(tab("tokens"));
        await page.locator("#tokenExpirationUnit").selectOption("days");
        await page.locator("#tokenExpirationAmount").fill("30");
        await page.locator("#tokenExpirationUnit").selectOption("weeks");
        await expect(page.locator("#tokenExpirationUnitNote")).toContainText("can't be converted");
      },
    },
    at(page, "a client's authentication", tab("authentication")),
    says(page, "a client's secret shown, and a new one generated", "secret-status", async () => {
      await page.locator("#showSecretBtn").click();
      await page.locator("#generateSecretBtn").click();
    }),
    asks(page, "a client made public, asking first", async () => {
      await page.goto(tab("authentication"));
      await page.locator("#publicClientRadio").check();
      await page.locator("#btnSave").click();
    }),
    at(page, "a client's OAuth2 flows", tab("oauth2-flows")),
    {
      name: "a client's OAuth2 flows, every caution showing",
      reach: async () => {
        await page.locator('input[name="pkceRequired"][value="off"]').check();
        await page.locator('input[name="implicitGrantEnabled"][value="on"]').check();
        await page.locator('input[name="ropcEnabled"][value="on"]').check();
        for (const caution of ["#pkceWarning", "#implicitWarning", "#ropcWarning"]) await expect(page.locator(caution)).toBeVisible();
      },
    },
    at(page, "a client's redirect URIs, none yet", tab("redirect-uris")),
    refused(page, "a client's redirect URIs, an entry refused", "redirectURI", async () => {
      await page.locator("#redirectURI").fill("not a url");
      await page.locator("#addURIBtn").click();
    }),
    saved(page, "a client's redirect URIs saved", async () => {
      await page.goto(tab("redirect-uris"));
      await page.locator("#redirectURI").fill(testRedirectUri);
      await page.locator("#addURIBtn").click();
      await page.locator("#btnSave").click();
    }),
    at(page, "the redirect URIs of a client with no flow that redirects", clientUrl(machine.id, "redirect-uris")),
    at(page, "a client's sign-out redirect URIs, none yet", tab("sign-out-redirect-uris")),
    refused(page, "a client's sign-out redirect URIs, an entry refused", "signOutRedirectURI", async () => {
      await page.locator("#signOutRedirectURI").fill("not a url");
      await page.locator("#addURIBtn").click();
    }),
    saved(page, "a client's sign-out redirect URIs saved", async () => {
      await page.goto(tab("sign-out-redirect-uris"));
      await page.locator("#signOutRedirectURI").fill(`${env.webtest1Url}/signed-out`);
      await page.locator("#addURIBtn").click();
      await page.locator("#btnSave").click();
    }),
    at(page, "the sign-out redirect URIs of a client with no flow that redirects", clientUrl(machine.id, "sign-out-redirect-uris")),
    at(page, "a client's account return URIs, none yet", tab("account-return-uris")),
    refused(page, "a client's account return URIs, an entry refused", "accountReturnURI", async () => {
      await page.locator("#accountReturnURI").fill("not a url");
      await page.locator("#addURIBtn").click();
    }),
    saved(page, "a client's account return URIs saved", async () => {
      await page.goto(tab("account-return-uris"));
      await page.locator("#accountReturnURI").fill(`${env.webtest1Url}/settings`);
      await page.locator("#addURIBtn").click();
      await page.locator("#btnSave").click();
    }),
    at(page, "the account return URIs of a client with no flow that redirects", clientUrl(machine.id, "account-return-uris")),
    at(page, "a client's back-channel logout, none yet", tab("backchannel-logout")),
    refused(page, "a client's back-channel logout, the URI refused", "backchannelLogoutUri", async () => {
      await page.locator("#backchannelLogoutUri").fill("ftp://app.example.com/backchannel-logout");
      await page.locator("#btnSave").click();
    }),
    saved(page, "a client's back-channel logout saved", async () => {
      await page.goto(tab("backchannel-logout"));
      await page.locator("#backchannelLogoutUri").fill(`${env.webtest1Url}/backchannel-logout`);
      await page.locator("#backchannelLogoutSessionRequired").check();
      await page.locator("#btnSave").click();
    }),
    at(page, "the back-channel logout of a client with no flow that signs users in", clientUrl(machine.id, "backchannel-logout")),
    at(page, "the back-channel logout of a client with no flow that signs users in, with a stored URI", clientUrl(staleBackchannel.id, "backchannel-logout")),
    asks(page, "clearing a stored back-channel logout URI, asking first", () => page.locator("#btnClearUri").click()),
    at(page, "a client's web origins, none yet", tab("web-origins")),
    saved(page, "a client's web origins saved", async () => {
      await page.locator("#webOrigin").fill(env.webtest1Url);
      await page.locator("#addOriginBtn").click();
      await page.locator("#btnSave").click();
    }),
    at(page, "a client's sessions, none yet", tab("user-sessions")),
    at(page, "the permissions of a client without the client credentials flow", tab("permissions")),
    at(page, "a client's permissions, none yet", clientUrl(machine.id, "permissions")),
    refused(page, "a client's permissions, Grant with nothing chosen", "permissionsSelect", () => page.locator("#grantPermissionBtn").click()),
    {
      name: "a client's permissions, a built-in permission selected",
      reach: async () => {
        await page.goto(clientUrl(machine.id, "permissions"));
        const resources = page.locator("#resourcesSelect");
        const loaded = page.waitForResponse((r) => r.url().includes("/admin/get-permissions"));
        await resources.selectOption((await resources.locator('option[data-resource-identifier="authserver"]').getAttribute("value"))!);
        await loaded;
        const permissions = page.locator("#permissionsSelect");
        await permissions.selectOption((await permissions.locator('option[data-permission-identifier="admin-read"]').getAttribute("value"))!);
        await expect(page.locator("#permissionsSelect-description [data-choice-description]")).toBeVisible();
        await expect(page.locator("#permissionsSelect-description [data-builtin-permission-help-label]")).toHaveText("What this permission allows");
        await expect(page.locator("#permissionsSelect-description [data-builtin-permission-help-text]")).toBeVisible();
      },
    },
    saved(page, "a client's permissions saved", async () => {
      await page.goto(clientUrl(machine.id, "permissions"));
      await addPermissionRow(page, resource.identifier, "read");
      await page.locator("#btnSave").click();
    }),
    at(page, "the roles of a client without the client credentials flow", tab("roles")),
    at(page, "a client's roles, none yet", clientUrl(machine.id, "roles")),
    refused(page, "a client's roles, Add with nothing chosen", "rolesSelect", () => page.locator("#addRoleBtn").click()),
    saved(page, "a client's roles saved", async () => {
      await page.goto(clientUrl(machine.id, "roles"));
      await page.locator("#rolesSelect").selectOption(String(role.id));
      await page.locator("#addRoleBtn").click();
      await page.locator("#btnSave").click();
    }),
    asks(page, "the admin console's client's roles, whose every save asks first", async () => {
      await page.goto(clientUrl(system, "roles"));
      await page.locator("#btnSave").click();
    }),
    at(page, "the groups of a client without the client credentials flow", tab("groups")),
    at(page, "a client's groups, none yet", clientUrl(machine.id, "groups")),
    refused(page, "a client's groups, Add with nothing chosen", "groupsSelect", () => page.locator("#addGroupBtn").click()),
    {
      name: "a client's groups, candidate group previewed",
      reach: async () => {
        await page.goto(clientUrl(machine.id, "groups"));
        const previewLoaded = page.waitForResponse(
          (r) => new URL(r.url()).pathname === `/admin/clients/${machine.id}/groups/${group.id}/holdings`,
        );
        await page.locator("#groupsSelect").selectOption(String(group.id));
        await previewLoaded;
        await expect(page.locator("#groupPreview")).toBeVisible();
      },
    },
    saved(page, "a client's groups saved", async () => {
      await page.locator("#addGroupBtn").click();
      await page.locator("#btnSave").click();
    }),
    asks(page, "the admin console's client's groups, whose every save asks first", async () => {
      await page.goto(clientUrl(system, "groups"));
      await page.locator("#btnSave").click();
    }),
    at(page, "a client's introspection resources, none yet", tab("introspection")),
    refused(page, "a client's introspection resources, Add with nothing chosen", "introspectionResourcesSelect", () =>
      page.locator("#addIntrospectionResourceBtn").click(),
    ),
    saved(page, "a client's introspection resources saved", async () => {
      await page.goto(tab("introspection"));
      await addIntrospectionResource(page, resource.identifier);
      await page.locator("#btnSave").click();
    }),
    at(page, "a client's legal documents", tab("legal-documents")),
  ]));
});

test("a signed-in user's sessions and connected client, as the administrator sees them", async ({ page, browser, clients, users }) => {
  const { client } = await browserSignInClient(page, clients, { consentRequired: true });
  const user = await users.create();
  const signIn = await signInThroughClient(browser, { clientId: client.identifier, email: user.email, password: user.password, scope: "openid" });

  await checkStates(page, [
    at(page, "a client's sessions", clientUrl(client.id, "user-sessions")),
    asks(page, "a client's session, ending it asking first", () => page.locator("button[data-end-session]").click()),
    at(page, "a user's sessions", userUrl(user.id, "sessions")),
    asks(page, "a user's session, ending it asking first", () => page.locator("button[data-end-session]").click()),
    at(page, "a user's connected clients", userUrl(user.id, "connected-clients")),
    asks(page, "a user's connected client, disconnecting it asking first", () => page.locator("button[data-action-url]").click()),
  ]);
  await signIn.context.close();
});

test("the resources' pages", async ({ page, resources, groups, roles, users }) => {
  const resource = await resources.create({ description: "Checked for accessibility", permissions: ["read", "write"] });
  const bare = await resources.create();
  const group = await groups.create();
  const role = await roles.create({ description: "Checked for accessibility" });
  const user = await users.create();
  const system = await idFromListLink(page, `${env.adminUrl}/admin/resources`, "authserver");
  const tab = (name: ResourceTab) => resourceUrl(resource.id, name);

  await checkStates(page, [
    at(page, "the resources list", `${env.adminUrl}/admin/resources`),
    at(page, "a new resource", `${env.adminUrl}/admin/resources/new`),
    refused(page, "a new resource with no identifier", "resourceIdentifier", () => page.locator("#btnCreate").click()),
    at(page, "deleting a resource", tab("delete")),
    refused(page, "deleting a resource, the identifier mistyped", "resourceIdentifier", async () => {
      await page.locator("#resourceIdentifier").fill("not-this-resource");
      await page.locator("#btnDelete").click();
    }),
    at(page, "the auth server's resource, which can't be deleted", resourceUrl(system, "delete")),
    at(page, "a resource's settings", tab("settings")),
    asks(page, "a resource's settings, a rename asking first", async () => {
      await page.locator("#resourceIdentifier").fill(`${resource.identifier}-renamed`);
      await page.locator("#btnSave").click();
    }),
    refused(page, "a resource's settings, the description refused", "description", async () => {
      await page.goto(tab("settings"));
      await page.locator("#description").fill("<b>not allowed</b>");
      await page.locator("#btnSave").click();
    }),
    asks(page, "the auth server's resource's settings, whose every save asks first", async () => {
      await page.goto(resourceUrl(system, "settings"));
      await page.locator("#btnSave").click();
    }),
    at(page, "a resource's permissions", tab("permissions")),
    {
      name: "a resource's permission being edited",
      reach: async () => {
        await page.locator("[data-entry-edit]").first().click();
        await expect(page.locator("#permissionsTable tr[data-editing]")).toBeVisible();
      },
    },
    refused(page, "a resource's permissions, an identifier refused", "permissionIdentifier", async () => {
      await page.goto(tab("permissions"));
      await page.locator("#permissionIdentifier").fill("9 not valid");
      await page.locator("#addPermissionBtn").click();
    }),
    at(page, "a resource's permissions, none yet", resourceUrl(bare.id, "permissions")),
    at(page, "the auth server's resource's permissions", resourceUrl(system, "permissions")),
    {
      name: "granting a built-in authserver permission to a user",
      reach: async () => {
        await page.goto(resourceUrl(system, "users-with-permission"));
        const adminReadValue = await page.locator("#permissionSelect option").evaluateAll((options) => {
          const match = options.find((opt) => (opt.textContent ?? "").startsWith("admin-read"));
          return match ? (match as HTMLOptionElement).value : "";
        });
        expect(adminReadValue).not.toBe("");
        await page.locator("#permissionSelect").selectOption(adminReadValue);
        await page.getByRole("button", { name: "Show", exact: true }).click();
        await page.getByRole("link", { name: "Grant to a user", exact: true }).click();
        await expect(page.locator("[data-builtin-permission-help]")).toBeVisible();
        await expect(page.locator("[data-builtin-permission-help-label]")).toHaveText("What this permission allows");
        await expect(page.locator("[data-builtin-permission-help-text]")).toBeVisible();
      },
    },
    at(page, "the users holding a permission, none yet", tab("users-with-permission")),
    ...searchFinds(
      page,
      "granting a permission to a user",
      async () => {
        await page.goto(tab("users-with-permission"));
        await page.getByRole("link", { name: "Grant to a user" }).click();
      },
      user.email,
    ),
    {
      name: "the users holding a permission",
      reach: async () => {
        await grantUserPermission(page, user.id, resource.identifier, "read");
        await page.goto(tab("users-with-permission"));
        await expect(page.locator("#usersTable").getByRole("link", { name: user.email, exact: true })).toBeVisible();
      },
    },
    asks(page, "the users holding a permission, removing one asking first", () => page.locator("#usersTable button[data-action-url]").click()),
    at(page, "the users holding a permission of a resource with none", resourceUrl(bare.id, "users-with-permission")),
    says(page, "the groups holding a permission, one granted", "row-actions-status", async () => {
      await groupsWithPermissionPageOf(page, resource.id, group.id);
      await page.locator(`#grant-${group.id}`).click();
    }),
    asks(page, "the groups holding a permission, removing one asking first", () => page.locator(`#remove-${group.id}`).click()),
    at(page, "the roles holding a permission, none yet", tab("roles-with-permission")),
    {
      name: "the roles holding a permission",
      reach: async () => {
        await openRolePermissionsConfirm(page, role.id, resource.identifier, "read");
        await page.locator("#btnConfirm").click();
        await expect(page).toHaveURL(roleUrl(role.id, "permissions"));
        await page.goto(tab("roles-with-permission"));
        await expect(page.locator("#rolesTable").getByRole("link", { name: role.identifier, exact: true })).toBeVisible();
      },
    },
    at(page, "the roles holding a permission of a resource with none", resourceUrl(bare.id, "roles-with-permission")),
  ]);
});

test("the groups' pages", async ({ page, groups, users, clients, resources, roles }) => {
  const group = await groups.create({ description: "Checked for accessibility" });
  const user = await users.create();
  const client = await clients.create();
  const resource = await resources.create({ permissions: ["read"] });
  const role = await roles.create({ description: "Checked for accessibility" });
  const tab = (name: GroupTab) => groupUrl(group.id, name);

  await checkStates(page, [
    at(page, "the groups list", `${env.adminUrl}/admin/groups`),
    at(page, "a new group", `${env.adminUrl}/admin/groups/new`),
    refused(page, "a new group with no identifier", "groupIdentifier", () => page.locator("#btnCreate").click()),
    at(page, "deleting a group", tab("delete")),
    refused(page, "deleting a group, the identifier mistyped", "groupIdentifier", async () => {
      await page.locator("#groupIdentifier").fill("not-this-group");
      await page.locator("#btnDelete").click();
    }),
    at(page, "a group's settings", tab("settings")),
    asks(page, "a group's settings, a rename asking first", async () => {
      await page.locator("#groupIdentifier").fill(`${group.identifier}-renamed`);
      await page.locator("#btnSave").click();
    }),
    refused(page, "a group's settings, the description refused", "description", async () => {
      await page.goto(tab("settings"));
      await page.locator("#description").fill("<b>not allowed</b>");
      await page.locator("#btnSave").click();
    }),
    at(page, "a group's attributes, none yet", tab("attributes")),
    at(page, "a new group attribute", `${tab("attributes")}/add`),
    refused(page, "a new group attribute, the key refused", "attributeKey", async () => {
      await page.locator("#attributeKey").fill("9 not valid");
      await page.locator("#btnSave").click();
    }),
    {
      name: "a group's attributes",
      reach: async () => {
        await addGroupAttribute(page, group.id, { key: "department", value: "Accessibility" });
        await expect(page.locator("#attributesTable")).toBeVisible();
      },
    },
    {
      name: "a group attribute being edited",
      reach: async () => {
        await page.locator("#attributesTable").getByRole("link", { name: "department", exact: true }).click();
        await expect(page).toHaveURL(/\/attributes\/edit\/\d+(\?|$)/);
      },
    },
    asks(page, "a group's attribute, removing it asking first", async () => {
      await page.goto(tab("attributes"));
      await page.locator("#attributesTable button[data-action-url]").click();
    }),
    at(page, "a group's members, none yet", tab("members")),
    at(page, "adding users to a group", `${tab("members")}/add`),
    ...searchFinds(page, "adding users to a group", () => page.goto(`${tab("members")}/add`), user.email),
    at(page, "adding clients to a group", `${tab("members")}/clients/add`),
    ...holderSearchFinds(page, "adding clients to a group", () => page.goto(`${tab("members")}/clients/add`), client.identifier),
    {
      name: "a group's members, with a user and a client",
      reach: async () => {
        await addGroupMember(page, group.id, user.email);
        await addGroupClientMember(page, group.id, client.identifier);
        await page.goto(tab("members"));
        await expect(page.locator("#usersTable").getByRole("link", { name: user.email, exact: true })).toBeVisible();
        await expect(page.locator("#clientsTable").getByRole("link", { name: client.identifier, exact: true })).toBeVisible();
      },
    },
    asks(page, "a group's user member, removing them asking first", () => page.locator("#usersTable button[data-action-url]").click()),
    asks(page, "a group's client member, removing it asking first", () => page.locator("#clientsTable button[data-action-url]").click()),
    at(page, "a group's permissions, none yet", tab("permissions")),
    refused(page, "a group's permissions, Grant with nothing chosen", "permissionsSelect", () => page.locator("#grantPermissionBtn").click()),
    saved(page, "a group's permissions saved", async () => {
      await page.goto(tab("permissions"));
      await addPermissionRow(page, resource.identifier, "read");
      await page.locator("#btnSave").click();
    }),
    at(page, "a group's roles, none yet", tab("roles")),
    refused(page, "a group's roles, Add with nothing chosen", "rolesSelect", () => page.locator("#addRoleBtn").click()),
    saved(page, "a group's roles saved", async () => {
      await page.goto(tab("roles"));
      await page.locator("#rolesSelect").selectOption(String(role.id));
      await page.locator("#addRoleBtn").click();
      await page.locator("#btnSave").click();
    }),
  ]);
});

test("the roles' pages", async ({ page, roles, users, groups, clients, resources }) => {
  const role = await roles.create({ description: "Checked for accessibility" });
  const user = await users.create();
  const group = await groups.create({ description: "Checked for accessibility" });
  const client = await clients.create();
  const resource = await resources.create({ permissions: ["read"] });
  const list = `${env.adminUrl}/admin/roles`;
  const tab = (name: RoleTab) => roleUrl(role.id, name);

  await checkStates(page, [
    at(page, "the roles list", list),
    {
      name: "the roles list, a search finding no one",
      reach: async () => {
        await page.goto(`${list}?${new URLSearchParams({ query: `e2e-nobody-${randomBytes(4).toString("hex")}` })}`);
        await expect(page.locator(".empty-state")).toBeVisible();
      },
    },
    at(page, "a new role", `${list}/new`),
    refused(page, "a new role with no identifier", "roleIdentifier", () => page.locator("#btnCreate").click()),
    at(page, "deleting a role", tab("delete")),
    refused(page, "deleting a role, the identifier mistyped", "roleIdentifier", async () => {
      await page.locator("#roleIdentifier").fill("not-this-role");
      await page.locator("#btnDelete").click();
    }),
    at(page, "a role's details", tab("details")),
    refused(page, "a role's details, the description refused", "description", async () => {
      await page.locator("#description").fill("<b>not allowed</b>");
      await page.locator("#btnSave").click();
    }),
    saved(page, "a role's details saved", async () => {
      await page.goto(tab("details"));
      await page.locator("#description").fill("Checked for accessibility, updated");
      await page.locator("#btnSave").click();
    }),
    at(page, "a role's users, none yet", tab("users")),
    at(page, "adding users to a role", `${tab("users")}/add`),
    ...searchFinds(page, "adding users to a role", () => page.goto(`${tab("users")}/add`), user.email),
    {
      name: "a role's users",
      reach: async () => {
        await giveRoleToUser(page, role.id, user.email);
        await page.goto(tab("users"));
        await expect(page.locator("#usersTable").getByRole("link", { name: user.email, exact: true })).toBeVisible();
      },
    },
    asks(page, "a role's user, removing them asking first", () => page.locator("#usersTable button[data-action-url]").click()),
    at(page, "a role's groups, none yet", tab("groups")),
    at(page, "adding groups to a role", `${tab("groups")}/add`),
    ...holderSearchFinds(page, "adding groups to a role", () => page.goto(`${tab("groups")}/add`), group.identifier),
    {
      name: "a role's groups",
      reach: async () => {
        await giveRoleToGroup(page, role.id, group.identifier);
        await page.goto(tab("groups"));
        await expect(page.locator("#groupsTable").getByRole("link", { name: group.identifier, exact: true })).toBeVisible();
      },
    },
    asks(page, "a role's group, removing it asking first", () => page.locator("#groupsTable button[data-action-url]").click()),
    at(page, "a role's clients, none yet", tab("clients")),
    at(page, "adding clients to a role", `${tab("clients")}/add`),
    ...holderSearchFinds(page, "adding clients to a role", () => page.goto(`${tab("clients")}/add`), client.identifier),
    {
      name: "a role's clients",
      reach: async () => {
        await giveRoleToClient(page, role.id, client.identifier);
        await page.goto(tab("clients"));
        await expect(page.locator("#clientsTable").getByRole("link", { name: client.identifier, exact: true })).toBeVisible();
      },
    },
    asks(page, "a role's client, removing it asking first", () => page.locator("#clientsTable button[data-action-url]").click()),
    at(page, "a role's permissions, none yet", tab("permissions")),
    refused(page, "a role's permissions, Add with nothing chosen", "permissionsSelect", () => page.locator("#grantPermissionBtn").click()),
    // Both confirmation previews come from real session drafts and are left unconfirmed.
    {
      name: "saving a role's permissions, confirmation without prospective administrators",
      reach: async () => {
        await openRolePermissionsConfirm(page, role.id, resource.identifier, "read");
        await expect(page.locator("#addedPermissionsList")).toContainText(`${resource.identifier}:read`);
        await expect(page.locator("#newAdminsNotice")).toHaveCount(0);
      },
    },
    {
      name: "saving a role's permissions, confirmation naming prospective administrators",
      reach: async () => {
        await openRolePermissionsConfirm(page, role.id, "authserver", "admin-read");
        await expect(page.locator("#newAdminsNotice")).toBeVisible();
        await expect(page.locator("#newAdminsTable")).toContainText(user.email);
        await expect(page.locator("#newAdminsTable")).toContainText(client.identifier);
      },
    },
  ]);
});

// The documents here are notices for information: one never published, deleted afterwards, and
// one published, retired afterwards, by the fixture. The published one is set to a client of the
// test's own before it is published, so no other test's sign-in shows it.
test("the legal documents' pages", async ({ page, clients, legalDocuments }) => {
  const client = await clients.create();
  const draft = await legalDocuments.create({ markdown: "# Draft\n\nNot published yet." });
  const published = await legalDocuments.create({
    markdown: "# Notice\n\nWe keep **your email**.\n\n| Data | Kept for |\n|---|---|\n| Email | A year |\n\n![logo](https://example.com/logo.png)",
    apps: [client.identifier],
    publish: true,
  });
  const list = `${env.adminUrl}/admin/legal-documents`;

  await checkStates(page, [
    at(page, "the legal documents list", list),
    at(page, "a new legal document", `${list}/new`),
    refused(page, "a new legal document with no kind chosen", "kindMustAccept", () => page.locator("#btnCreate").click()),
    {
      name: "a draft beside its preview",
      reach: async () => {
        await page.goto(legalDocumentUrl(draft.id, "draft"));
        await expect(page.locator("#legalDocumentPreview").getByRole("heading", { name: "Draft" })).toBeVisible();
      },
    },
    saved(page, "a draft saved", () => page.locator("#btnSave").click()),
    asks(page, "a draft, publishing it asking first", () => page.locator("#btnPublish").click()),
    refused(page, "a draft, the short name refused", "shortName", async () => {
      await page.goto(legalDocumentUrl(draft.id, "draft"));
      await page.locator("#shortName").fill("Not Valid");
      await page.locator("#btnSave").click();
    }),
    at(page, "a document's Applies to", legalDocumentUrl(draft.id, "apps")),
    saved(page, "a document's Applies to saved, no app ticked", async () => {
      await page.locator("#appliesToSelectedApps").check();
      await page.locator("#btnSaveApps").click();
    }),
    at(page, "the legal documents list, a document with no apps flagged", list),
    at(page, "a document never published, its versions", legalDocumentUrl(draft.id, "versions")),
    at(page, "deleting a legal document", legalDocumentUrl(draft.id, "delete")),
    refused(page, "deleting a legal document, the short name mistyped", "shortName", async () => {
      await page.locator("#shortName").fill("not-this-one");
      await page.locator("#btnDelete").click();
    }),
    {
      name: "a published document's versions",
      reach: async () => {
        await page.goto(legalDocumentUrl(published.id, "versions"));
        await expect(page.locator("#versionsTable")).toBeVisible();
      },
    },
    asks(page, "a published document, retiring it asking first", () => page.locator("#btnRetire").click()),
    {
      name: "a published version's text",
      reach: async () => {
        await page.goto(`${legalDocumentUrl(published.id, "versions")}/1`);
        await expect(page.locator("#legalDocumentPreview").getByRole("cell", { name: "A year" })).toBeVisible();
      },
    },
    {
      name: "a published document's draft, with no draft",
      reach: async () => {
        await page.goto(legalDocumentUrl(published.id, "draft"));
        await expect(page.locator("#legalDocumentPreview").getByRole("heading", { name: "Notice" })).toBeVisible();
      },
    },
    at(page, "a published document's delete page", legalDocumentUrl(published.id, "delete")),
  ]);
});

test("the users' list, new and delete pages, and a user's details, profile and contact", async ({ page, users }) => {
  const user = await users.create();
  const list = `${env.adminUrl}/admin/users`;
  const tab = (name: UserTab) => userUrl(user.id, name);

  await checkStates(page, [
    at(page, "the users list", list),
    {
      name: "the users list, a search finding no one",
      reach: async () => {
        await page.goto(`${list}?${new URLSearchParams({ query: `e2e-nobody-${randomBytes(4).toString("hex")}` })}`);
        await expect(page.locator(".empty-state")).toBeVisible();
      },
    },
    withPasswordRules(page, "password", at(page, "a new user", `${list}/new`)),
    withPasswordRules(
      page,
      "password",
      refused(page, "a new user, the password refused", "password", async () => {
        await page.locator("#email").fill(`${uniqueIdentifier("u")}@example.com`);
        await page.locator("#password").fill("abc");
        await page.locator("#btnCreate").click();
      }),
    ),
    {
      // Offered while email is set up, as it is in the baseline.
      name: "a new user, the password link to be emailed",
      reach: async () => {
        await page.goto(`${list}/new`);
        await page.locator("#setPasswordTypeEmail").check();
        await expect(page.locator("#password")).toBeHidden();
      },
    },
    at(page, "deleting a user", tab("delete")),
    refused(page, "deleting a user, the email mistyped", "email", async () => {
      await page.locator("#email").fill("someone-else@example.com");
      await page.locator("#btnDelete").click();
    }),
    at(page, "a user's details", tab("details")),
    asks(page, "a user's details, disabling them asking first", async () => {
      await page.locator("#enabledDisabled").uncheck();
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's profile", tab("profile")),
    refused(page, "a user's profile, the birth date refused", "dateOfBirth", async () => {
      await page.locator("#dateOfBirth").fill("22/12/1980");
      await page.locator("#btnSave").click();
    }),
    saved(page, "a user's profile saved", async () => {
      await page.goto(tab("profile"));
      await page.locator("#nickname").fill("Checked");
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's email", tab("email")),
    refused(page, "a user's email refused", "email", async () => {
      await page.locator("#email").fill("not an email");
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's phone", tab("phone")),
    refused(page, "a user's phone, the number refused", "phoneNumber", async () => {
      await page.locator("#phoneNumber").fill("12");
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's address", tab("address")),
    refused(page, "a user's address, the postal code refused", "addressPostalCode", async () => {
      await page.locator("#addressPostalCode").fill("x".repeat(40));
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's picture", tab("picture")),
    withPasswordRules(page, "newPassword", at(page, "a user's authentication, without two-factor authentication", tab("authentication"))),
    withPasswordRules(
      page,
      "newPassword",
      refused(page, "a user's authentication, the new password refused", "newPassword", async () => {
        await page.locator("#newPassword").fill("abc");
        await page.locator("#btnSave").click();
      }),
    ),
  ]);
});

test("a user's attributes, groups, permissions, roles, sessions, connected clients and legal documents, empty and full", async ({
  page,
  browser,
  clients,
  users,
  groups,
  resources,
  roles,
  legalDocuments,
}) => {
  const user = await users.create();
  const { client: termsClient } = await browserSignInClient(page, clients);
  const terms = await termsToAccept(legalDocuments, termsClient);
  const group = await groups.create();
  const resource = await resources.create({ permissions: ["read"] });
  const role = await roles.create({ description: "Checked for accessibility" });
  const tab = (name: UserTab) => userUrl(user.id, name);

  await checkStates(page, [
    at(page, "a user's attributes, none yet", tab("attributes")),
    at(page, "a new user attribute", `${tab("attributes")}/add`),
    refused(page, "a new user attribute, the key refused", "attributeKey", async () => {
      await page.locator("#attributeKey").fill("9 not valid");
      await page.locator("#btnSave").click();
    }),
    {
      name: "a user's attributes",
      reach: async () => {
        await page.goto(`${tab("attributes")}/add`);
        await page.locator("#attributeKey").fill("department");
        await page.locator("#attributeValue").fill("Accessibility");
        await page.locator("#btnSave").click();
        await expect(page).toHaveURL(new RegExp(`/admin/users/${user.id}/attributes(\\?|$)`));
        await expect(page.locator("#attributesTable")).toBeVisible();
      },
    },
    {
      name: "a user attribute being edited",
      reach: async () => {
        await page.locator("#attributesTable").getByRole("link", { name: "department", exact: true }).click();
        await expect(page).toHaveURL(/\/attributes\/edit\/\d+(\?|$)/);
      },
    },
    asks(page, "a user's attribute, removing it asking first", async () => {
      await page.goto(tab("attributes"));
      await page.locator("#attributesTable button[data-action-url]").click();
    }),
    at(page, "a user's sessions, none yet", tab("sessions")),
    at(page, "a user's connected clients, none yet", tab("connected-clients")),
    at(page, "a user's legal documents, none yet", tab("legal-documents")),
    {
      name: "a user's legal documents, one in effect and one retired",
      reach: async () => {
        const { context, page: own } = await openSignIn(browser, { clientId: termsClient.identifier, scope: "openid" });
        await submitPassword(own, user.email, user.password);
        await own.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/legal-acceptance");
        await declineKeepSignedInIfShown(own);
        await acceptEverything(own);
        await context.close();
        await retireLegalDocument(page, terms.retired.id);
        await page.goto(tab("legal-documents"));
        await expect(page.locator("#acceptancesTable tbody tr")).toHaveCount(2);
        await expect(page.locator("#acceptancesTable .tag")).toHaveText("Retired");
      },
    },
    at(page, "a user's groups, none yet", tab("groups")),
    refused(page, "a user's groups, Add with nothing chosen", "groupsSelect", () => page.locator("#addGroupBtn").click()),
    saved(page, "a user's groups saved", async () => {
      await page.goto(tab("groups"));
      await page.locator("#groupsSelect").selectOption(String(group.id));
      await page.locator("#addGroupBtn").click();
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's permissions, none yet", tab("permissions")),
    refused(page, "a user's permissions, Grant with nothing chosen", "permissionsSelect", () => page.locator("#grantPermissionBtn").click()),
    saved(page, "a user's permissions saved", async () => {
      await page.goto(tab("permissions"));
      await addPermissionRow(page, resource.identifier, "read");
      await page.locator("#btnSave").click();
    }),
    at(page, "a user's roles, none yet", tab("roles")),
    refused(page, "a user's roles, Add with nothing chosen", "rolesSelect", () => page.locator("#addRoleBtn").click()),
    saved(page, "a user's roles saved", async () => {
      await page.goto(tab("roles"));
      await page.locator("#rolesSelect").selectOption(String(role.id));
      await page.locator("#addRoleBtn").click();
      await page.locator("#btnSave").click();
    }),
  ]);
});

// The settings pages as they are, and what can be done on them without saving: the saves, and the
// confirmations a save asks, are in axe.system.ts.
test("the settings pages and the audit log", async ({ page }) => {
  const settings = (path: string) => `${env.adminUrl}/admin/settings/${path}`;
  const seededBrand = await defaultBrand(page);

  await checkStates(page, [
    at(page, "general settings", settings("general")),
    {
      // Switched in the page, never saved.
      name: "general settings, every caution showing",
      reach: async () => {
        await page.locator("#selfRegistrationEnabled").setChecked(true);
        await page.locator("#pkceRequired").setChecked(false);
        await page.locator("#implicitFlowEnabled").setChecked(true);
        await page.locator("#ropcFlowEnabled").setChecked(true);
        for (const shown of ["#emailVerificationRow", "#pkceWarning", "#implicitFlowWarning", "#ropcFlowWarning"]) {
          await expect(page.locator(shown)).toBeVisible();
        }
      },
    },
    at(page, "sign-in methods", settings("sign-in-methods")),
    at(page, "branding, the brands", settings("branding")),
    withBrandPreview(page, at(page, "branding, a new brand", newBrandUrl)),
    {
      // The preview's switch moved, never saved: the dark sample shown beside the console's own scheme.
      name: "branding, a new brand, the preview switched to Dark",
      reach: async () => {
        await switchPreviewTo(page, "dark");
        await expect(previewSample(page, "dark")).toBeVisible();
        await expect(previewSample(page, "light")).toBeHidden();
      },
    },
    {
      // The preview's second view (#815 decision 10), switched to and never saved: the Messages card
      // in the dark sample, its notices, row link, selected item, focused field and buttons drawn.
      name: "branding, a new brand, the preview's Messages view",
      reach: async () => {
        await switchPreviewViewTo(page, "messages");
        await expect(previewView(page, "dark", "messages")).toBeVisible();
        await expect(previewView(page, "dark", "signin")).toBeHidden();
      },
    },
    // The kit's fields (#813): each file uploaded and drawn in the sample, a file refused at its field,
    // and a dark logo without a logo refused at the logo's field. Nothing is saved.
    says(page, "branding, a new brand, its files uploaded", "boldFontStatus", async () => {
      await page.goto(newBrandUrl);
      await fillBrandForm(page, { font: "uploaded" });
      await uploadKit(page);
      await expectPreviewDrawn(page);
    }),
    says(page, "branding, a new brand, a file refused at its field", "faviconStatus", async () => {
      expect(await pickInEditor(page, "favicon", pngFile("wide.png", 96, 64, [10, 20, 30]))).toContain("must be square");
    }),
    {
      name: "branding, a new brand, a dark logo without a logo refused at the logo's field",
      reach: async () => {
        await page.locator("#logoRemove").click();
        await page.locator("#name").fill(uniqueIdentifier("brand"));
        await page.locator("#btnCreate").click();
        await expectGroupRefusal(page, "logo-error", "logoUpload", "Upload a logo to use a dark logo.", { invalid: false });
        await expectPreviewDrawn(page);
      },
    },
    // The footer's sections (#814 decision 11, #956): filled with both a valid language row (de) and
    // a refused language row (pt-BR) on view, on an English page (dir="ltr") and an Arabic one
    // (dir="rtl"). Nothing is saved.
    refused(page, "branding, a new brand, its footer filled and a language label refused (en, ltr)", "footerLinks-0-labels-pt-BR", async () => {
      await page.goto(newBrandUrl);
      await expect(page.locator("html")).toHaveAttribute("lang", "en");
      await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
      await page.locator("#name").fill(uniqueIdentifier("brand"));
      await fillBrandFooter(page, {
        ...fullFooter,
        footerLinks: [
          { ...fullFooter.footerLinks[0], labels: { de: "Datenschutz", "pt-BR": "<b>Privacidade</b>" } },
          ...fullFooter.footerLinks.slice(1),
        ],
      });
      await page.locator("#btnCreate").click();
      await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
      await expectFieldRefusal(page, "footerLinks-0-labels-pt-BR", "The pt-BR label of link 1 cannot contain the characters < or >.");
      expect(await shownFooterLanguages(page, 0)).toEqual(["de", "pt-BR"]);
      await expect(footerLanguageRow(page, 0, "de")).toBeVisible();
      await expect(footerLanguageRow(page, 0, "pt-BR")).toBeVisible();
    }),
    refused(page, "branding, a new brand, its footer filled and a language label refused (ar, rtl)", "footerLinks-0-labels-pt-BR", async () => {
      await page.goto(`${newBrandUrl}?ui_locales=ar`);
      await expect(page.locator("html")).toHaveAttribute("lang", "ar");
      await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
      await page.locator("#name").fill(uniqueIdentifier("brand"));
      await fillBrandFooter(page, {
        ...fullFooter,
        footerLinks: [
          { ...fullFooter.footerLinks[0], labels: { de: "Datenschutz", "pt-BR": "<b>Privacidade</b>" } },
          ...fullFooter.footerLinks.slice(1),
        ],
      });
      await page.locator("#btnCreate").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "ar");
      await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
      await expectFieldRefusal(page, "footerLinks-0-labels-pt-BR", "لا يمكن أن تحتوي تسمية الرابط 1 بلغة \u2066pt-BR\u2069 على الحرفين < أو >.");
      expect(await shownFooterLanguages(page, 0)).toEqual(["de", "pt-BR"]);
      await expect(footerLanguageRow(page, 0, "de")).toBeVisible();
      await expect(footerLanguageRow(page, 0, "pt-BR")).toBeVisible();
    }),
    // The Custom CSS field (#816): an @import refused at it, the message naming its line. Nothing is saved.
    refused(page, "branding, a new brand, its custom CSS refused at its field", "customCss", async () => {
      await page.goto(newBrandUrl);
      await page.locator("#name").fill(uniqueIdentifier("brand"));
      await customCssField(page).fill('.auth-card {\n  color: red;\n}\n@import "https://cdn.example.com/theme.css";\n');
      await page.locator("#btnCreate").click();
      await expectFieldRefusal(page, "customCss", "Line 4 of the custom CSS has an @import. Custom CSS cannot load another stylesheet.");
    }),
    // The Colors section (#815 decisions 7 and 8): Custom picked in Advanced (all 23 rows, a superset
    // of Basic's four), the preview's light Messages view, and a value that is not a color refused at
    // its field in the column the appearance hides, drawn for it. Nothing is saved.
    withBrandPreview(page, {
      name: "branding, a new brand on Custom, in Advanced",
      reach: async () => {
        await page.goto(newBrandUrl);
        await page.locator("#theme-custom").check();
        await expect(page.locator("#brand-palette")).toBeVisible();
        await page.locator("#paletteMode-advanced").check();
        await expect(page.locator("[data-palette-row]:visible")).toHaveCount(23);
      },
    }),
    {
      name: "branding, a new brand on Custom, in Advanced, the preview's Messages view",
      reach: async () => {
        await switchPreviewViewTo(page, "messages");
        await expect(previewView(page, "light", "messages")).toBeVisible();
      },
    },
    refused(page, "branding, a new brand on Custom, a dark color refused at its field under Light", "palette-dark-brand", async () => {
      await page.goto(newBrandUrl);
      await fillBrandForm(page, { name: uniqueIdentifier("brand"), appearance: "auto" });
      await page.locator("#theme-custom").check();
      await paletteField(page, "dark", "brand").fill("navy");
      await fillBrandForm(page, { appearance: "light" });
      await page.locator("#btnCreate").click();
      await expectFieldRefusal(page, "palette-dark-brand", /dark brand color/);
    }),
    withBrandPreview(page, at(page, "branding, the default brand", brandUrl(seededBrand.id, "edit"))),
    at(page, "branding, the default brand's delete page", brandUrl(seededBrand.id, "delete")),
    at(page, "session settings", settings("sessions")),
    at(page, "token settings", settings("tokens")),
    at(page, "signing keys", settings("keys")),
    {
      name: "signing keys, a public key shown",
      reach: async () => {
        await page.locator('button[data-format="pem"]').first().click();
        await expect(page.locator("#publicKeyDialog")).toBeVisible();
        await expect(page.locator("#publicKeyContent")).toContainText("PUBLIC KEY");
      },
      leave: async () => {
        await page.keyboard.press("Escape");
        await expect(page.locator("#publicKeyDialog")).toBeHidden();
      },
    },
    at(page, "email settings", settings("email")),
    at(page, "sending a test email", settings("email/send-test-email")),
    saved(page, "a test email sent", async () => {
      await page.locator("#destinationEmail").fill(`${uniqueIdentifier("u")}@example.com`);
      await page.locator("#btnSend").click();
    }),
    refused(page, "a test email, the address refused", "destinationEmail", async () => {
      await page.goto(settings("email/send-test-email"));
      await page.locator("#destinationEmail").fill("not-an-address");
      await page.locator("#btnSend").click();
    }),
    // The Email templates tab (#818 decision 14): the list, and an email's editor, its button label,
    // placeholder buttons and language selector drawn. Nothing is saved.
    at(page, "email templates", settings("email/templates")),
    at(page, "an email template", settings("email/templates/password_reset_link/en")),
    at(page, "audit logging settings", settings("audit-logs")),
    at(page, "the audit log", settings("audit-log-viewer")),
    {
      name: "the audit log, one request's events",
      reach: async () => {
        await page.locator('#auditLogsTable a[href*="requestId="]').first().click();
        await expect(page).toHaveURL(/requestId=/);
        await expect(page.locator("#requestIdFilter")).not.toHaveValue("");
      },
    },
    {
      name: "the audit log, the filters matching nothing",
      reach: async () => {
        await page.goto(`${settings("audit-log-viewer")}?requestId=e2e-no-such-request`);
        await expect(page.locator(".empty-state")).toBeVisible();
      },
    },
    {
      name: "the audit log, the event list open",
      reach: async () => {
        await page.goto(settings("audit-log-viewer"));
        await page.locator("#auditEventFilter").fill("user");
        await expect(page.locator("#auditEventFilter-options")).toBeVisible();
      },
      leave: () => page.keyboard.press("Escape"),
    },
  ]);
});

// Read-only views of Sessions, global Tokens, and client Tokens (#1204 decision 9): exact formatted
// durations, text-only session groups and explanations, and inherited versus fixed client values
// with no form controls. Uses a fresh client of its own and never changes global settings.
test("read-only session and token views", async ({ page, browser, clients, users }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "tokens"));
  await page.locator("#tokenExpirationUnit").selectOption("seconds");
  await page.locator("#tokenExpirationAmount").fill("90");
  await page.locator("#btnSave").click();
  await expect(page.getByText("Token settings saved.", { exact: true })).toBeVisible();

  const reader = await users.create();
  await grantUserPermission(page, reader.id, "authserver", "admin-read");

  const { context, page: readerPage } = await signInToConsole(browser, reader, "/admin");
  try {
    await checkStates(readerPage, [
      {
        name: "read-only session settings",
        reach: async () => {
          await readerPage.goto(`${env.adminUrl}/admin/settings/sessions`);
          await expect(readerPage.locator("#regularSessionsGroup")).toBeVisible();
          await expect(readerPage.locator("#keepSignedInSessionsGroup")).toBeVisible();
          await expect(readerPage.locator("#btnSave")).toHaveCount(0);
          await expect(readerPage.locator("main form")).toHaveCount(0);
        },
      },
      {
        name: "read-only global token settings",
        reach: async () => {
          await readerPage.goto(`${env.adminUrl}/admin/settings/tokens`);
          await expect(readerPage.locator("dl.detail-list").first()).toBeVisible();
          await expect(readerPage.locator("#btnSave")).toHaveCount(0);
          await expect(readerPage.locator("main form")).toHaveCount(0);
        },
      },
      {
        name: "read-only client token settings, with fixed and inherited durations",
        reach: async () => {
          await readerPage.goto(clientUrl(client.id, "tokens"));
          await expect(readerPage.locator("dl.detail-list")).toContainText("90 seconds");
          await expect(readerPage.locator("dl.detail-list")).toContainText("Uses the global setting (");
          await expect(readerPage.locator("#btnSave")).toHaveCount(0);
          await expect(readerPage.locator("main form")).toHaveCount(0);
        },
      },
    ]);
  } finally {
    await context.close();
  }
});
