import { clientIdFromList, clientUrl, expectFieldRefusal, grantClientPermission, readClientSecret, saveAndExpectSaved } from "../../../lib/admin-console";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken, errorCodeOr } from "../../../lib/oauth";

const saved = "Token settings saved.";

test("token durations preserve zero inheritance across units, save positive overrides in exact units, and return to zero", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "tokens"));

  const tokenAmount = page.locator("#tokenExpirationAmount");
  const tokenUnit = page.locator("#tokenExpirationUnit");
  const tokenReadout = page.locator('[data-duration-for="tokenExpirationAmount"]');
  const idleAmount = page.locator("#refreshTokenOfflineIdleTimeoutAmount");
  const idleUnit = page.locator("#refreshTokenOfflineIdleTimeoutUnit");
  const idleReadout = page.locator('[data-duration-for="refreshTokenOfflineIdleTimeoutAmount"]');
  const maxAmount = page.locator("#refreshTokenOfflineMaxLifetimeAmount");
  const maxUnit = page.locator("#refreshTokenOfflineMaxLifetimeUnit");
  const maxReadout = page.locator('[data-duration-for="refreshTokenOfflineMaxLifetimeAmount"]');

  // Inheritance opens as 0 seconds with the shared zero hint linked to all three fields and both
  // three-way claim choices on the global setting.
  await expect(page.locator("#tokensZeroHint")).toContainText("A duration of 0 uses the global setting.");
  for (const field of [tokenAmount, idleAmount, maxAmount]) {
    await expect(field).toHaveValue("0");
    await expect(field).toHaveAttribute("aria-describedby", /\btokensZeroHint\b/);
  }
  await expect(tokenUnit).toHaveValue("seconds");
  await expect(idleUnit).toHaveValue("seconds");
  await expect(maxUnit).toHaveValue("seconds");
  await expect(tokenReadout).toHaveText(/^Uses the global setting \(.+\)$/);
  await expect(idleReadout).toHaveText(/^Uses the global setting \(.+\)$/);
  await expect(maxReadout).toHaveText(/^Uses the global setting \(.+\)$/);
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="default"]')).toBeChecked();
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="default"]')).toBeChecked();

  // Switching an inherited 0 across units keeps 0, saves inheritance, and reopens as 0 seconds.
  await tokenUnit.selectOption("weeks");
  await idleUnit.selectOption("months");
  await maxUnit.selectOption("days");
  await expect(tokenAmount).toHaveValue("0");
  await expect(idleAmount).toHaveValue("0");
  await expect(maxAmount).toHaveValue("0");
  await expect(tokenReadout).toHaveText(/^Uses the global setting \(.+\)$/);
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(tokenAmount).toHaveValue("0");
  await expect(tokenUnit).toHaveValue("seconds");
  await expect(idleAmount).toHaveValue("0");
  await expect(idleUnit).toHaveValue("seconds");
  await expect(maxAmount).toHaveValue("0");
  await expect(maxUnit).toHaveValue("seconds");

  // Positive opt-out in chosen units (including weeks and 30-day months) saves exact seconds and
  // reopens in the largest exact whole unit through days.
  await tokenUnit.selectOption("minutes");
  await tokenAmount.fill("10");
  await idleUnit.selectOption("weeks");
  await idleAmount.fill("1");
  await maxUnit.selectOption("months");
  await maxAmount.fill("1");
  await page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="off"]').check();
  await page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="on"]').check();
  await saveAndExpectSaved(page, saved);

  await page.reload();
  await expect(tokenAmount).toHaveValue("10");
  await expect(tokenUnit).toHaveValue("minutes");
  await expect(tokenReadout).toHaveText("10 minutes");
  await expect(idleAmount).toHaveValue("7");
  await expect(idleUnit).toHaveValue("days");
  await expect(idleReadout).toHaveText("7 days");
  await expect(maxAmount).toHaveValue("30");
  await expect(maxUnit).toHaveValue("days");
  await expect(maxReadout).toHaveText("30 days");
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="off"]')).toBeChecked();
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="on"]')).toBeChecked();

  // Returning one override to 0 in any unit restores inheritance independently of the other fields.
  await tokenAmount.fill("0");
  await expect(tokenReadout).toHaveText(/^Uses the global setting \(.+\)$/);
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(tokenAmount).toHaveValue("0");
  await expect(tokenUnit).toHaveValue("seconds");
  await expect(tokenReadout).toHaveText(/^Uses the global setting \(.+\)$/);
  await expect(idleAmount).toHaveValue("7");
  await expect(idleUnit).toHaveValue("days");
});

// Under each duration the page says what was typed as a duration, converts exactly, and says what 0 stands for.
test("each duration is read back in words as it is typed and converted", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "tokens"));
  const field = page.locator("#tokenExpirationAmount");
  const unit = page.locator("#tokenExpirationUnit");
  const readout = page.locator('[data-duration-for="tokenExpirationAmount"]');
  await expect(readout).toHaveText(/^Uses the global setting \(.+\)$/);
  await field.fill("+600");
  await expect(readout).toHaveText("10 minutes");
  await unit.selectOption("minutes");
  await expect(field).toHaveValue("10");
  await expect(readout).toHaveText("10 minutes");
  await field.fill("-0");
  await expect(readout).toHaveText(/^Uses the global setting \(.+\)$/);
  await field.fill("ten");
  await expect(readout).toHaveText("Enter a whole number using digits 0 to 9.");
  await expect(field).not.toHaveAttribute("aria-invalid");
});

// Back may bring the page back with what was typed put back in the field, without an input event, or
// with the stored value: either way the readout says what the field and unit then hold. Which one
// Chromium does is its own choice, so the restoration itself is then played as a browser plays it:
// an amount and hidden unit restored with no input event, then pageshow.
test("a duration the browser restores on Back is read back as the field holds it", async ({ page, clients }) => {
  const client = await clients.create();
  const tokens = clientUrl(client.id, "tokens");
  await page.goto(tokens);
  const field = page.locator("#tokenExpirationAmount");
  const unit = page.locator("#tokenExpirationUnit");
  const readout = page.locator('[data-duration-for="tokenExpirationAmount"]');
  await unit.selectOption("minutes");
  await field.fill("10");
  await expect(readout).toHaveText("10 minutes");
  await page.goto(clientUrl(client.id, "settings"));
  await page.goBack();
  await expect(page).toHaveURL(tokens);
  const value = await field.inputValue();
  expect(["10", "0"], "the field holds what was typed or what is stored").toContain(value);
  await expect(readout).toHaveText(value === "10" ? "10 minutes" : /^Uses the global setting \(.+\)$/);
  await page.evaluate(() => {
    const input = document.getElementById("tokenExpirationAmount") as HTMLInputElement;
    const hiddenUnit = document.querySelector('input[name="tokenExpirationUnit"]') as HTMLInputElement;
    input.value = "90";
    hiddenUnit.value = "minutes";
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
  await expect(unit).toHaveValue("minutes");
  await expect(readout).toHaveText("1 hour, 30 minutes");
});

test("a refused token expiration keeps what was typed, its unit and other choices, and hands over to the live readout on edit", async ({ page, clients }) => {
  const client = await clients.create();
  const accessOff = page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="off"]');
  const idOn = page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="on"]');
  const field = page.locator("#tokenExpirationAmount");
  const unit = page.locator("#tokenExpirationUnit");
  const readout = page.locator('[data-duration-for="tokenExpirationAmount"]');

  await page.goto(clientUrl(client.id, "tokens"));
  await accessOff.check();
  await idOn.check();
  await unit.selectOption("hours");
  await field.fill("abc");
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "tokenExpirationAmount", "Enter a whole number using digits 0 to 9.");
  await page.waitForLoadState();

  // The refused save keeps what was typed, its unit, and both claim choices, and the readout stays
  // silent until edited, when the live check removes the stale server sentence and drives aria-invalid (#845 decision 14, #1204).
  await expect(field).toHaveValue("abc");
  await expect(unit).toHaveValue("hours");
  await expect(accessOff).toBeChecked();
  await expect(idOn).toBeChecked();
  await expect(readout).toHaveText("");
  await field.fill("ab");
  await expect(readout).toHaveText("Enter a whole number using digits 0 to 9.");
  await expect(page.locator("#tokenExpirationAmount-error")).toHaveCount(0);
  await expect(field).toHaveAttribute("aria-invalid", "true");
  await field.fill("0");
  await expect(readout).toHaveText(/^Uses the global setting \(.+\)$/);
  await expect(field).not.toHaveAttribute("aria-invalid", "true");

  // Nothing was saved: the tab opens on the stored choices again.
  await page.goto(clientUrl(client.id, "tokens"));
  await expect(field).toHaveValue("0");
  await expect(unit).toHaveValue("seconds");
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="default"]')).toBeChecked();
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="default"]')).toBeChecked();
});

test("the admin console's client asks first before saving Tokens and cancels without mutation", async ({ page }) => {
  const systemId = await clientIdFromList(page, "admin-console-client");
  await page.goto(clientUrl(systemId, "tokens"));

  // The system client is not offered DPoP and asks before every save (#42 decision 12, #1204 decision 3).
  await expect(page.locator("#dpopBoundAccessTokens")).toHaveCount(0);
  const tokenAmount = page.locator("#tokenExpirationAmount");
  const tokenUnit = page.locator("#tokenExpirationUnit");
  const originalAmount = await tokenAmount.inputValue();
  const originalUnit = await tokenUnit.inputValue();

  await tokenAmount.fill(originalAmount === "15" ? "16" : "15");
  await page.locator("#btnSave").click();
  await expect(page.locator("dialog[open]")).toBeVisible();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.locator("dialog[open]")).toHaveCount(0);

  await page.reload();
  await expect(tokenAmount).toHaveValue(originalAmount);
  await expect(tokenUnit).toHaveValue(originalUnit);
});

// "Require DPoP for token requests" is a switch of the tab, saved by its one Save through the auth
// server's PUT /clients/{id}/dpop, with the implicit-flow restriction said beside it (#42 decisions
// 12 and 13). What it saves is what the token endpoint applies.
test("Require DPoP for token requests is saved, shown, and applied by the token endpoint", async ({ page, clients, request }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, client.id, "authserver", "manage-account");
  const secret = await readClientSecret(page, client.id);
  const requireDPoP = page.getByRole("checkbox", { name: "Require DPoP for token requests" });

  await page.goto(clientUrl(client.id, "tokens"));
  await expect(requireDPoP).not.toBeChecked();
  await expect(requireDPoP).toHaveAccessibleDescription(
    /must carry a DPoP proof.*can't get access tokens through the implicit flow: the token and id_token token response types are refused/,
  );

  await test.step("switched on, a token request without a proof is refused", async () => {
    await requireDPoP.check();
    await saveAndExpectSaved(page, saved);
    await page.reload();
    await expect(requireDPoP).toBeChecked();
    const refused = await clientCredentialsToken(request, client.identifier, secret, "authserver:manage-account");
    expect(refused.status, errorCodeOr(refused.body, "token request without DPoP proof")).toBe(400);
    expect(refused.body.error).toBe("invalid_dpop_proof");
    expect(refused.body.error_description).toBe("This client requires a DPoP proof with every token request.");
  });

  await test.step("saving the tab's other settings leaves it on", async () => {
    await page.locator("#tokenExpirationUnit").selectOption("minutes");
    await page.locator("#tokenExpirationAmount").fill("10");
    await saveAndExpectSaved(page, saved);
    await page.reload();
    await expect(page.locator("#tokenExpirationAmount")).toHaveValue("10");
    await expect(page.locator("#tokenExpirationUnit")).toHaveValue("minutes");
    await expect(requireDPoP).toBeChecked();
  });

  await test.step("switched off, a token request without a proof is answered again", async () => {
    await requireDPoP.uncheck();
    await saveAndExpectSaved(page, saved);
    await page.reload();
    await expect(requireDPoP).not.toBeChecked();
    const answered = await clientCredentialsToken(request, client.identifier, secret, "authserver:manage-account");
    expect(answered.status, errorCodeOr(answered.body, "token request after DPoP disabled")).toBe(200);
    expect(answered.body.token_type).toBe("Bearer");
  });
});
