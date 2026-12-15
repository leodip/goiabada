import { clientUrl, expectFieldRefusal, grantClientPermission, readClientSecret, saveAndExpectSaved } from "../../../lib/admin-console";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken, errorCodeOr } from "../../../lib/oauth";

const saved = "Token settings saved.";

test("token durations and the OIDC claim options start on the defaults and are saved", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "tokens"));
  // Both three-way choices start on the global setting, and the tab saves as loaded.
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="default"]')).toBeChecked();
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="default"]')).toBeChecked();
  await saveAndExpectSaved(page, saved);

  await page.locator("#tokenExpirationInSeconds").fill("600");
  await page.locator("#refreshTokenOfflineIdleTimeoutInSeconds").fill("3600");
  await page.locator("#refreshTokenOfflineMaxLifetimeInSeconds").fill("86400");
  await page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="off"]').check();
  await page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="on"]').check();
  await saveAndExpectSaved(page, saved);

  await page.reload();
  await expect(page.locator("#tokenExpirationInSeconds")).toHaveValue("600");
  await expect(page.locator("#refreshTokenOfflineIdleTimeoutInSeconds")).toHaveValue("3600");
  await expect(page.locator("#refreshTokenOfflineMaxLifetimeInSeconds")).toHaveValue("86400");
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="off"]')).toBeChecked();
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="on"]')).toBeChecked();
});

// Under each duration the page says what was typed as a duration, and what 0 stands for.
test("each duration is read back in words as it is typed", async ({ page, clients }) => {
  const client = await clients.create();
  await page.goto(clientUrl(client.id, "tokens"));
  const field = page.locator("#tokenExpirationInSeconds");
  const readout = page.locator('[data-duration-for="tokenExpirationInSeconds"]');
  await expect(readout).toHaveText(/^Uses the global setting \(.+\)$/);
  await field.fill("+600");
  await expect(readout).toHaveText("10 minutes");
  await field.fill("-0");
  await expect(readout).toHaveText(/^Uses the global setting \(.+\)$/);
  await field.fill("ten");
  await expect(readout).toHaveText("Enter a whole number of seconds using digits 0 to 9.");
  await expect(field).not.toHaveAttribute("aria-invalid");
});

// Back may bring the page back with what was typed put back in the field, without an input event, or
// with the stored value: either way the readout says what the field then holds. Which one Chromium
// does is its own choice, so the restoration itself is then played as a browser plays it: a value put
// in the field with no input event, then pageshow. Only the readout's pageshow listener can say it.
test("a duration the browser restores on Back is read back as the field holds it", async ({ page, clients }) => {
  const client = await clients.create();
  const tokens = clientUrl(client.id, "tokens");
  await page.goto(tokens);
  const field = page.locator("#tokenExpirationInSeconds");
  const readout = page.locator('[data-duration-for="tokenExpirationInSeconds"]');
  await field.fill("600");
  await expect(readout).toHaveText("10 minutes");
  await page.goto(clientUrl(client.id, "settings"));
  await page.goBack();
  await expect(page).toHaveURL(tokens);
  const value = await field.inputValue();
  expect(["600", "0"], "the field holds what was typed or what is stored").toContain(value);
  await expect(readout).toHaveText(value === "600" ? "10 minutes" : /^Uses the global setting \(.+\)$/);
  await field.evaluate((input: HTMLInputElement) => {
    input.value = "5400";
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
  await expect(readout).toHaveText("1 hour, 30 minutes");
});

test("a refused token expiration keeps what was typed and hands over to the live readout on edit", async ({ page, clients }) => {
  const client = await clients.create();
  const accessOff = page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="off"]');
  const idOn = page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="on"]');
  const field = page.locator("#tokenExpirationInSeconds");
  const readout = page.locator('[data-duration-for="tokenExpirationInSeconds"]');

  await page.goto(clientUrl(client.id, "tokens"));
  await accessOff.check();
  await idOn.check();
  await field.fill("abc");
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "tokenExpirationInSeconds", "Enter the token lifetime as a whole number of seconds using digits 0 to 9.");
  await page.waitForLoadState();

  // The refused save keeps what was typed, both claim choices included, and the readout stays silent
  // until edited, when the live check removes the stale server sentence and drives aria-invalid (#845 decision 14, D2).
  await expect(field).toHaveValue("abc");
  await expect(accessOff).toBeChecked();
  await expect(idOn).toBeChecked();
  await expect(readout).toHaveText("");
  await field.fill("ab");
  await expect(readout).toHaveText("Enter a whole number of seconds using digits 0 to 9.");
  await expect(page.locator("#tokenExpirationInSeconds-error")).toHaveCount(0);
  await expect(field).toHaveAttribute("aria-invalid", "true");
  await field.fill("600");
  await expect(readout).toHaveText("10 minutes");
  await expect(field).not.toHaveAttribute("aria-invalid", "true");

  // Nothing was saved: the tab opens on the stored choices again.
  await page.goto(clientUrl(client.id, "tokens"));
  await expect(field).toHaveValue("0");
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInAccessToken"][value="default"]')).toBeChecked();
  await expect(page.locator('input[name="includeOpenIDConnectClaimsInIdToken"][value="default"]')).toBeChecked();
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
    await page.locator("#tokenExpirationInSeconds").fill("600");
    await saveAndExpectSaved(page, saved);
    await page.reload();
    await expect(page.locator("#tokenExpirationInSeconds")).toHaveValue("600");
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
