// The acceptance step (#622) in a real browser: the form lists the must-accept document owed for
// the app with an unticked box and a new-tab link carrying the ceremony, Decline answers
// access_denied and asks again on the next sign-in, Accept with the box unticked refuses with
// aria-invalid, and ticking the box and clicking Accept moves on so the next sign-in skips the
// step. The lifecycle rules (new versions, SSO and prompt=none, retire/restore, app list changes)
// are held by src/authserver/tests/integration/legal_acceptance_test.go.
//
// The document is set to a selected client of the test's own before it is published, so no other
// test's sign-in owes it. The clients fixture deletes the client, and the legal documents fixture
// retires the document.
import type { Browser, Page } from "@playwright/test";
import { type LegalDocumentKind, publishLegalDocument, setLegalDocumentApps } from "../../lib/admin-console";
import { declineKeepSignedInIfShown, openSignIn, redirectParams, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, type TestClient, type TestLegalDocument, test } from "../../lib/fixtures";
import { codeRequest } from "../../lib/rfc6749";
import { browserSignInClient } from "../../lib/test-clients";

interface LegalDocumentsFixture {
  create(options?: { kind?: LegalDocumentKind; markdown?: string }): Promise<TestLegalDocument>;
}

// A must-accept document for the client alone, published.
async function termsFor(page: Page, legalDocuments: LegalDocumentsFixture, client: TestClient) {
  const doc = await legalDocuments.create({ kind: "must_accept", markdown: "Be nice to each other." });
  await setLegalDocumentApps(page, doc.id, [client.identifier]);
  await publishLegalDocument(page, doc.id);
  return doc;
}

// Signs in to the client with a password in a browser of its own, and returns the page where the
// sign-in stopped: the step, or back at the redirect URI.
async function signIn(browser: Browser, client: TestClient, user: { email: string; password: string }) {
  const { context, page } = await openSignIn(browser, { clientId: client.identifier, scope: "openid" });
  await submitPassword(page, user.email, user.password);
  await page.waitForURL((url) => url.pathname === "/auth/keep-signed-in" || url.pathname === "/auth/legal-acceptance" || url.href.startsWith(testRedirectUri));
  await declineKeepSignedInIfShown(page);
  await page.waitForURL((url) => url.pathname === "/auth/legal-acceptance" || url.href.startsWith(testRedirectUri));
  return { context, page };
}

// Sends a browser that holds a session to the client's authorization request, with any other
// parameters, and waits for where it stops.
async function authorizeAgain(page: Page, client: TestClient, params: Record<string, string> = {}) {
  const { params: request } = codeRequest(client.identifier, params);
  await page.goto(`${env.authUrl}/auth/authorize?${new URLSearchParams(request)}`);
  await page.waitForURL((url) => url.pathname === "/auth/legal-acceptance" || url.href.startsWith(testRedirectUri));
}

function backAtTheApp(page: Page) {
  return redirectParams(new URL(page.url()));
}

const accept = (page: Page) => page.getByRole("button", { name: "Accept", exact: true }).click();

test("the step lists what is owed; Decline, an unticked box, and Accept each work in the browser", async ({
  page,
  browser,
  clients,
  users,
  legalDocuments,
}) => {
  const user = await users.create();
  const { client } = await browserSignInClient(page, clients);
  const doc = await termsFor(page, legalDocuments, client);

  const { context, page: own } = await signIn(browser, client, user);
  await expect(own).toHaveURL(/\/auth\/legal-acceptance/);
  await expect(own.getByRole("heading", { level: 1, name: "Accept the terms" })).toBeVisible();
  const box = own.getByRole("checkbox", { name: doc.title, exact: true });
  await expect(box).toHaveCount(1);
  await expect(box).not.toBeChecked();
  await expect(box).toHaveAccessibleName(doc.title);
  await expect(box).toHaveAccessibleDescription("Version 1");
  const docLink = own.locator("form").getByRole("link", { name: `${doc.title} (opens in a new tab)`, exact: true });
  // The link names the sign-in, so the document is drawn in the app's brand (#812).
  const ceremony = await own.locator('form input[name="ceremonyId"]').inputValue();
  await expect(docLink).toHaveAttribute("href", `/legal/${doc.shortName}?${new URLSearchParams({ ceremony })}`);
  await expect(docLink).toHaveAttribute("target", "_blank");

  await own.getByRole("button", { name: "Decline", exact: true }).click();
  await own.waitForURL((url) => url.href.startsWith(testRedirectUri));
  expect(backAtTheApp(own).get("error")).toBe("access_denied");
  expect(backAtTheApp(own).get("code")).toBeNull();

  // The session stays: no password is asked, and the step is.
  await authorizeAgain(own, client);
  await expect(own).toHaveURL(/\/auth\/legal-acceptance/);

  await accept(own);
  await expect(own.locator("#legal-acceptance-error")).toContainText("Tick the box beside every document");
  const invalidBox = own.getByRole("checkbox", { name: doc.title, exact: true });
  await expect(invalidBox).toHaveAttribute("aria-invalid", "true");
  await expect(invalidBox).toHaveAccessibleName(doc.title);
  await expect(invalidBox).toHaveAccessibleDescription(
    "Tick the box beside every document to accept them, or decline. Version 1",
  );
  await expect(own.locator("form").getByRole("link", { name: `${doc.title} (opens in a new tab)`, exact: true })).toBeVisible();

  await invalidBox.check();
  await accept(own);
  await own.waitForURL((url) => url.href.startsWith(testRedirectUri));
  expect(backAtTheApp(own).get("code"), "the app gets its code").toBeTruthy();

  await authorizeAgain(own, client);
  expect(own.url().startsWith(testRedirectUri), "accepted once, the next sign-in goes straight through").toBe(true);
  expect(backAtTheApp(own).get("code")).toBeTruthy();
  await context.close();
});
