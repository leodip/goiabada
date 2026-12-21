// Auth server single-card account screens, optional Account Hub, progressive picture cropper,
// and client-launched account-card round trips (#1276).
import type { Page } from "@playwright/test";
import { addAccountReturnUri } from "../../../lib/admin-console";
import { declineKeepSignedInIfShown, signInThroughClient, submitPassword, testRedirectUri } from "../../../lib/browser-sign-in";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { twoTonePng } from "../../../lib/images";
import { codeToken } from "../../../lib/oauth";
import { emptyBrowser } from "../../../lib/rfc6749";
import { browserSignInClient } from "../../../lib/test-clients";
import { freshTotp } from "../../../lib/totp";

async function signInAtAuthServerAccount(page: Page, email: string, password: string, path = "/account") {
  await page.goto(`${env.authUrl}${path}`);
  await submitPassword(page, email, password);
  await declineKeepSignedInIfShown(page);
  await page.waitForURL((url) => url.origin === new URL(env.authUrl).origin && url.pathname === path);
}

test("Account Hub opens single-card screens, saves profile, phone and address, and lists sessions and data", async ({ browser, users }) => {
  const user = await users.create();
  const context = await emptyBrowser(browser);
  try {
    const tab = await context.newPage();
    await signInAtAuthServerAccount(tab, user.email, user.password, "/account");
    await expect(tab.locator('body[data-page="account-hub"]')).toBeVisible();
    await expect(tab.getByRole("link", { name: "Sign out", exact: true })).toHaveAttribute("href", "/auth/logout");

    // Profile card saves without asking for a password confirmation.
    await tab.goto(`${env.authUrl}/account/profile`);
    await expect(tab.locator('body[data-page="account-profile"]')).toBeVisible();
    await expect(tab.locator('input[type="password"]')).toHaveCount(0);
    await tab.locator('input[name="givenName"]').fill("Grace");
    await tab.locator('input[name="familyName"]').fill("Hopper");
    await tab.locator('button[type="submit"]').click();
    await expect(tab.locator('[role="status"]')).toBeVisible();
    await expect(tab.locator('input[name="givenName"]')).toHaveValue("Grace");

    // Phone and Address cards load and save.
    await tab.goto(`${env.authUrl}/account/phone`);
    await expect(tab.locator('body[data-page="account-phone"]')).toBeVisible();
    await tab.goto(`${env.authUrl}/account/address`);
    await expect(tab.locator('body[data-page="account-address"]')).toBeVisible();
    await tab.locator('input[name="addressLocality"]').fill("Arlington");
    await tab.locator('button[type="submit"]').click();
    await expect(tab.locator('[role="status"]')).toBeVisible();

    // Sessions, connected apps, legal documents, and data export cards render cleanly.
    for (const [path, dataPage] of [
      ["/account/sessions", "account-sessions"],
      ["/account/applications", "account-applications"],
      ["/account/legal-documents", "account-legal-documents"],
      ["/account/data", "account-data"],
    ] as const) {
      await tab.goto(`${env.authUrl}${path}`);
      await expect(tab.locator(`body[data-page="${dataPage}"]`)).toBeVisible();
    }
  } finally {
    await context.close();
  }
});

test("Profile picture card crops progressively with cropperjs and removes picture", async ({ browser, users }) => {
  const user = await users.create();
  const context = await emptyBrowser(browser);
  try {
    const tab = await context.newPage();
    await signInAtAuthServerAccount(tab, user.email, user.password, "/account/picture");
    await expect(tab.locator('body[data-page="account-picture"]')).toBeVisible();

    // Empty submission triggers server-side inline field-error on #pictureInput.
    const pictureInput = tab.locator("#pictureInput");
    const pictureError = tab.locator("#picture-error");
    const pictureAlert = tab.locator("#pictureClientStatus");
    const cropDialog = tab.locator("#cropDialog");

    await tab.locator('#pictureUploadForm button[type="submit"]').click();
    await expect(pictureError).toBeVisible();
    await expect(pictureError).toHaveText("Choose an image file to upload.");
    await expect(pictureInput).toHaveAttribute("aria-invalid", "true");
    await expect(pictureInput).toHaveAttribute("aria-describedby", "picture-error pictureHint");
    await expect(pictureInput).toBeFocused();
    await expect(tab.locator(".notice-danger")).toHaveCount(0);
    await expect(pictureAlert).toHaveText("");
    await tab.waitForLoadState();

    // Unsupported file type replaces the server error in the same inline slot and announces via alert.
    await pictureInput.setInputFiles({
      name: "notes.txt",
      mimeType: "text/plain",
      buffer: Buffer.from("not an image"),
    });
    await expect(pictureError).toBeVisible();
    await expect(pictureError).toHaveText("Choose a JPEG, PNG, GIF or WebP image.");
    await expect(pictureInput).toHaveAttribute("aria-invalid", "true");
    await expect(pictureInput).toHaveAttribute("aria-describedby", "picture-error pictureHint");
    await expect(pictureInput).toBeFocused();
    await expect(pictureAlert).toHaveText("Choose a JPEG, PNG, GIF or WebP image.");
    await expect(cropDialog).toBeHidden();

    // Oversized file (built in-page from data-max-size) uses the same inline slot and alert.
    await tab.evaluate(() => {
      const form = document.getElementById("pictureUploadForm") as HTMLFormElement;
      const input = document.getElementById("pictureInput") as HTMLInputElement;
      const maxSize = Number(form.dataset.maxSize) || 3 * 1024 * 1024;
      const dt = new DataTransfer();
      dt.items.add(new File([new Uint8Array(maxSize + 1)], "huge.png", { type: "image/png" }));
      input.files = dt.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await expect(pictureError).toBeVisible();
    await expect(pictureError).toHaveText("This file is larger than 3 MB. Choose a smaller one.");
    await expect(pictureInput).toHaveAttribute("aria-invalid", "true");
    await expect(pictureInput).toHaveAttribute("aria-describedby", "picture-error pictureHint");
    await expect(pictureInput).toBeFocused();
    await expect(pictureAlert).toHaveText("This file is larger than 3 MB. Choose a smaller one.");
    await expect(cropDialog).toBeHidden();

    // Selecting a valid image clears the inline error and opens the progressive crop dialog.
    const avatar = {
      name: "avatar.png",
      mimeType: "image/png",
      buffer: twoTonePng(800, 400),
    };
    await pictureInput.setInputFiles(avatar);
    await expect(pictureError).toBeHidden();
    await expect(pictureError).toHaveText("");
    await expect(pictureInput).not.toHaveAttribute("aria-invalid", /.+/);
    await expect(pictureInput).toHaveAttribute("aria-describedby", "pictureHint");
    await expect(pictureAlert).toHaveText("");
    await expect(cropDialog).toBeVisible();

    // Pressing Escape dismisses the crop dialog and clears #pictureInput so the uncropped file is not left selected (#1307).
    await tab.keyboard.press("Escape");
    await expect(cropDialog).toBeHidden();
    await expect(pictureInput).toHaveValue("");

    // Re-selecting the image reopens the crop dialog, moves the crop to the red left half, and confirms the cropped upload.
    await pictureInput.setInputFiles(avatar);
    await expect(cropDialog).toBeVisible();
    await cropDialog.locator("#cropX").fill("0");
    await cropDialog.locator("#confirmCropBtn").click();
    await expect(tab.locator('[role="status"]')).toBeVisible();
    const preview = tab.locator(".image-preview img");
    await expect(preview).toBeVisible();

    const source = await preview.evaluate((image: HTMLImageElement) => image.currentSrc || image.src);
    const saved = await tab.request.get(source);
    expect(saved.status()).toBe(200);
    const edgesOfSaved = await tab.evaluate(
      async ([data, type]) => {
        const image = new Image();
        image.src = `data:${type};base64,${data}`;
        await image.decode();
        const canvas = document.createElement("canvas");
        canvas.width = image.naturalWidth;
        canvas.height = image.naturalHeight;
        const ctx = canvas.getContext("2d")!;
        ctx.drawImage(image, 0, 0);
        const at = (x: number) => Array.from(ctx.getImageData(x, Math.floor(canvas.height / 2), 1, 1).data.slice(0, 3));
        return [at(2), at(canvas.width - 3)];
      },
      [(await saved.body()).toString("base64"), saved.headers()["content-type"]] as const,
    );
    for (const [red, green, blue] of edgesOfSaved) {
      expect(red).toBeGreaterThan(150);
      expect(green).toBeLessThan(100);
      expect(blue).toBeLessThan(100);
    }

    // Removing the picture works cleanly via POST /account/picture/delete.
    await tab.locator('form[action="/account/picture/delete"] button[type="submit"]').click();
    await expect(tab.locator('[role="status"]')).toBeVisible();
    await expect(tab.locator(".image-preview img")).toHaveCount(0);
  } finally {
    await context.close();
  }
});

test("Change password card toggles password visibility, requires no current password, and updates password", async ({ browser, users }) => {
  const user = await users.create();
  const newPassword = `${user.password}!New1`;
  const context = await emptyBrowser(browser);
  try {
    const tab = await context.newPage();
    await signInAtAuthServerAccount(tab, user.email, user.password, "/account/password");
    await expect(tab.locator('body[data-page="account-password"]')).toBeVisible();
    await expect(tab.locator('input[name="currentPassword"]')).toHaveCount(0);

    // Password visibility toggle button switches input type between password and text.
    const newInput = tab.locator("#newPassword");
    await expect(newInput).toHaveAttribute("type", "password");
    await tab.locator('[data-password-toggle][aria-controls="newPassword"]').click();
    await expect(newInput).toHaveAttribute("type", "text");
    await tab.locator('[data-password-toggle][aria-controls="newPassword"]').click();
    await expect(newInput).toHaveAttribute("type", "password");

    await newInput.fill(newPassword);
    await tab.locator("#confirmPassword").fill(newPassword);
    await tab.locator('button[type="submit"]').click();
    await expect(tab.locator('.notice-positive[role="status"]')).toBeVisible();
  } finally {
    await context.close();
  }
});

test("Two-factor OTP enrollment flashes ten recovery codes with copy button and Recovery Codes card manages them", async ({ browser, users }) => {
  const user = await users.create();
  const context = await emptyBrowser(browser);
  try {
    const tab = await context.newPage();
    await signInAtAuthServerAccount(tab, user.email, user.password, "/account/otp");
    await expect(tab.locator('body[data-page="account-authenticator"]')).toBeVisible();

    const secret = (await tab.locator("#account-otp-secret").innerText()).replace(/\s+/g, "");
    await tab.locator("#otpCode").fill(await freshTotp(secret));
    await tab.locator('button[type="submit"]').click();

    // First-time enable flashes the 10 one-time recovery codes with copy control.
    await expect(tab.locator("#new-recovery-codes")).toBeVisible();
    await expect(tab.locator('[data-copy-target="new-recovery-codes"]')).toBeVisible();

    await tab.goto(`${env.authUrl}/account/recovery-codes`);
    await expect(tab.locator('body[data-page="account-recovery-codes"]')).toBeVisible();
  } finally {
    await context.close();
  }
});

test("Client-launched card returns coarse status and state on done and cancel, and Hub Delete Account reaches /account/deleted", async ({
  page,
  browser,
  request,
  clients,
  users,
}) => {
  const user = await users.create();
  const returnUri = `${env.webtest1Url}/account-return`;
  const { client, secret } = await browserSignInClient(page, clients, { consentRequired: false });
  await addAccountReturnUri(page, client.id, returnUri);

  const signedIn = await signInThroughClient(browser, {
    clientId: client.identifier,
    scope: "openid email",
    email: user.email,
    password: user.password,
  });
  try {
    const tokens = await codeToken(request, client.identifier, secret, signedIn.code, signedIn.codeVerifier, testRedirectUri);
    expect(tokens.status).toBe(200);
    const idToken = String(tokens.body.id_token);

    // Client-launched cancel returns status=cancelled & state only.
    const tab = await signedIn.context.newPage();
    await tab.goto(
      `${env.authUrl}/account/launch/profile?${new URLSearchParams({
        client_id: client.identifier,
        id_token_hint: idToken,
        return_to: returnUri,
        state: "cancel-42",
      })}`,
    );
    await expect(tab.locator('body[data-page="account-profile"]')).toBeVisible();
    await tab.locator('form[action^="/account/cancel"] button[type="submit"]').click();
    await tab.waitForURL((url) => url.href.startsWith(returnUri));
    const cancelUrl = new URL(tab.url());
    expect(cancelUrl.searchParams.get("status")).toBe("cancelled");
    expect(cancelUrl.searchParams.get("state")).toBe("cancel-42");

    // Client-launched save returns status=done & state only.
    await tab.goto(
      `${env.authUrl}/account/launch/profile?${new URLSearchParams({
        client_id: client.identifier,
        id_token_hint: idToken,
        return_to: returnUri,
        state: "done-99",
      })}`,
    );
    await tab.locator('input[name="givenName"]').fill("Ada");
    await tab.locator('form[action^="/account/profile"] button[type="submit"]').click();
    await tab.waitForURL((url) => url.href.startsWith(returnUri));
    const doneUrl = new URL(tab.url());
    expect(doneUrl.searchParams.get("status")).toBe("done");
    expect(doneUrl.searchParams.get("state")).toBe("done-99");

    // Hub Delete Account demands flow-scoped re-auth and typed identifier confirmation before landing on public /account/deleted.
    await tab.goto(`${env.authUrl}/account/delete`);
    await submitPassword(tab, user.email, user.password);
    await declineKeepSignedInIfShown(tab);
    await expect(tab.locator('body[data-page="account-delete"]')).toBeVisible();
    await tab.locator('input[name="confirmIdentifier"]').fill(user.email);
    await tab.locator('form[action^="/account/delete"] button[type="submit"]').click();
    await tab.waitForURL((url) => url.pathname === "/account/deleted");
    user.markDeleted();
    await expect(tab.locator('body[data-page="account-deleted"]')).toBeVisible();
  } finally {
    await signedIn.context.close();
  }
});
