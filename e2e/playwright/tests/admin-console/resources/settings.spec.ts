import {
  cancelDialog,
  confirmDialog,
  expectFieldRefusal,
  grantClientPermission,
  grantUserPermission,
  idFromListLink,
  readClientSecret,
  type ResourceTab,
  resourceUrl,
  rowWithCell,
  saveAndExpectSaved,
  userUrl,
} from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken } from "../../../lib/oauth";
import { uniqueIdentifier } from "../../../lib/unique";

const list = `${env.adminUrl}/admin/resources`;
const saved = "Settings saved.";
// What the one confirmation says about a rename.
const renaming = "You're changing the resource identifier";
const resourceSettingsChanged =
  "This resource's settings changed after they were loaded. Nothing was saved: read the resource again, review it and try again.";
const staleSettingsForm =
  "This page is out of date or incomplete. Nothing was saved: review the current settings and reapply your changes.";
const systemCaution =
  "This is the auth server's own resource. Permissions can't be added or renamed here, its built-in permissions can't be deleted, and a wrong change can stop administrators from managing Goiabada.";

test("the description is saved, and shows on the list", async ({ page, resources }) => {
  const resource = await resources.create({ description: "before" });
  await page.goto(resourceUrl(resource.id, "settings"));
  await expect(page).toHaveTitle(new RegExp(`^Settings – ${resource.identifier} – `));
  await expect(page.locator('textarea[name="description"]')).toHaveValue("before");
  await page.locator('textarea[name="description"]').fill("after");
  // Nothing renamed, so nothing to ask.
  await saveAndExpectSaved(page, saved);

  await page.reload();
  await expect(page.locator('textarea[name="description"]')).toHaveValue("after");
  // The one-time message is gone once read.
  await expect(page.getByText(saved)).toHaveCount(0);
  await page.goto(list);
  await expect(rowWithCell(page, resource.identifier).getByText("after", { exact: true })).toBeVisible();
});

test("renaming asks first: Cancel keeps the old identifier, Save saves the new one", async ({ page, resources }) => {
  const resource = await resources.create();
  const renamed = uniqueIdentifier("r");
  await page.goto(resourceUrl(resource.id, "settings"));
  await page.locator("#resourceIdentifier").fill(renamed);

  await page.locator("#btnSave").click();
  await cancelDialog(page, renaming);
  await page.goto(resourceUrl(resource.id, "settings"));
  await expect(page.locator("#resourceIdentifier")).toHaveValue(resource.identifier);

  await page.locator("#resourceIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await expect(page.locator("#resourceIdentifier")).toHaveValue(renamed);
  await expect(page.getByRole("heading", { level: 1, name: renamed, exact: true })).toBeVisible();

  await page.goto(list);
  await expect(rowWithCell(page, renamed)).toHaveCount(1);
  await expect(rowWithCell(page, resource.identifier)).toHaveCount(0);
  // Same row, new name: the fixture deletes it by id.
  expect(await idFromListLink(page, list, renamed)).toBe(resource.id);
});

test("an invalid identifier is refused on save", async ({ page, resources }) => {
  const resource = await resources.create();
  await page.goto(resourceUrl(resource.id, "settings"));
  await page.locator("#resourceIdentifier").fill("not valid");
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expectFieldRefusal(page, "resourceIdentifier", /^Invalid identifier format\./);

  await page.goto(resourceUrl(resource.id, "settings"));
  await expect(page.locator("#resourceIdentifier")).toHaveValue(resource.identifier);
});

test("a refused rename is drawn with the stored identifier, and the same rename asks again", async ({ page, resources }) => {
  const resource = await resources.create();
  const renamed = uniqueIdentifier("r");
  await page.goto(resourceUrl(resource.id, "settings"));
  await page.locator("#resourceIdentifier").fill(renamed);
  await page.locator('textarea[name="description"]').fill("a <script> tag");
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expectFieldRefusal(page, "description", "The description cannot contain the characters < or >.");
  await page.waitForLoadState();
  await expect(page.getByRole("heading", { level: 1, name: resource.identifier, exact: true })).toBeVisible();
  await expect(page).toHaveTitle(new RegExp(`^Settings – ${resource.identifier} – `));
  await expect(page.locator("#resourceIdentifier")).toHaveValue(renamed);

  // Still a rename of the stored resource, so Save asks again.
  await page.locator("#btnSave").click();
  await cancelDialog(page, renaming);
  await page.goto(resourceUrl(resource.id, "settings"));
  await expect(page.locator("#resourceIdentifier")).toHaveValue(resource.identifier);
});

test("the system resource warns, keeps its identifier read-only, and asks before saving", async ({ page }) => {
  const id = await idFromListLink(page, list, "authserver");
  await page.goto(resourceUrl(id, "settings"));
  await expect(page.getByText(systemCaution)).toBeVisible();
  await expect(page.locator("#resourceIdentifier")).toHaveAttribute("readonly", "");

  await page.locator("#btnSave").click();
  // Cancel: nothing of the system resource changes in a shared environment.
  await cancelDialog(page, "This is the auth server's own resource: a wrong change can stop administrators from managing Goiabada.");
  await expect(page).toHaveURL(resourceUrl(id, "settings"));
  await expect(page.getByText(saved)).toHaveCount(0);
});

test("the system resource's caution shows on every tab", async ({ page }) => {
  const id = await idFromListLink(page, list, "authserver");
  for (const tab of ["settings", "permissions", "groups-with-permission", "users-with-permission", "roles-with-permission"] satisfies ResourceTab[]) {
    await page.goto(resourceUrl(id, tab));
    await expect(page.getByText(systemCaution)).toBeVisible();
  }
});

test("API-created mixed-ending and empty descriptions round-trip verbatim, and two tabs refuse stale saves and malformed forms", async ({
  page,
  context,
  request,
  clients,
}) => {
  const caller = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, caller.id, "authserver", "manage-resources");
  const tokenResp = await clientCredentialsToken(
    request,
    caller.identifier,
    await readClientSecret(page, caller.id),
    "authserver:manage-resources",
  );
  expect(tokenResp.status).toBe(200);
  const token = String(tokenResp.body.access_token);
  const authHeaders = { Authorization: `Bearer ${token}` };

  const createdIds: number[] = [];
  const createResourceViaAPI = async (payload: {
    resourceIdentifier: string;
    description: string;
  }): Promise<number> => {
    const resp = await request.post(`${env.authUrl}/api/v1/admin/resources`, {
      headers: authHeaders,
      data: payload,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(201);
    const body = await resp.json();
    createdIds.push(body.resource.id);
    return body.resource.id as number;
  };
  const readResourceViaAPI = async (id: number) => {
    const resp = await request.get(`${env.authUrl}/api/v1/admin/resources/${id}`, {
      headers: authHeaders,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(200);
    return (await resp.json()).resource as {
      id: number;
      resourceIdentifier: string;
      description: string;
    };
  };

  try {
    // Empty description round-trips through the console form and API.
    const emptyIdent = uniqueIdentifier("re");
    const emptyRenamed = uniqueIdentifier("re");
    const emptyId = await createResourceViaAPI({
      resourceIdentifier: emptyIdent,
      description: "",
    });
    await page.goto(resourceUrl(emptyId, "settings"));
    await expect(page.locator('textarea[name="description"]')).toHaveValue("");
    await page.locator("#resourceIdentifier").fill(emptyRenamed);
    await page.locator("#btnSave").click();
    await confirmDialog(page, renaming);
    await expect(page.getByText(saved)).toBeVisible();
    const emptyAfter = await readResourceViaAPI(emptyId);
    expect(emptyAfter.resourceIdentifier).toBe(emptyRenamed);
    expect(emptyAfter.description).toBe("");

    // Mixed CRLF and lone CR endings created through the API survive an unrelated rename.
    const mixedDesc = "Orders\r\nBilling\rOps";
    const mixedIdent = uniqueIdentifier("rm");
    const mixedRenamed = uniqueIdentifier("rm");
    const mixedId = await createResourceViaAPI({
      resourceIdentifier: mixedIdent,
      description: mixedDesc,
    });

    await page.goto(resourceUrl(mixedId, "settings"));
    const staleTab = await context.newPage();
    try {
      await staleTab.goto(resourceUrl(mixedId, "settings"));
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Orders\nBilling\nOps");

      // Tab 1 renames the resource without touching description.
      await page.locator("#resourceIdentifier").fill(mixedRenamed);
      await page.locator("#btnSave").click();
      await confirmDialog(page, renaming);
      await expect(page.getByText(saved)).toBeVisible();
      const afterTab1 = await readResourceViaAPI(mixedId);
      expect(afterTab1.resourceIdentifier).toBe(mixedRenamed);
      expect(afterTab1.description).toBe(mixedDesc);

      // Tab 2 submits a stale draft: refused with 409 alert and refreshed to Tab 1's current values.
      await staleTab.locator('textarea[name="description"]').fill("Stale draft");
      await staleTab.locator("#btnSave").click();
      await expect(staleTab.locator('#resource-error[role="alert"]')).toHaveText(resourceSettingsChanged);
      await expect(staleTab.locator('.notice-positive[role="status"]')).toHaveCount(0);
      await expect(staleTab.locator("#resourceIdentifier")).toHaveValue(mixedRenamed);
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Orders\nBilling\nOps");

      // Clicking Save again without editing uses the fresh baseline and does not reapply discarded changes.
      await saveAndExpectSaved(staleTab, saved);
      const afterSecondSave = await readResourceViaAPI(mixedId);
      expect(afterSecondSave.resourceIdentifier).toBe(mixedRenamed);
      expect(afterSecondSave.description).toBe(mixedDesc);

      // Tampered or incomplete form baselines refuse locally without writing.
      const tamperCases: Array<{ name: string; mutate: () => void }> = [
        {
          name: "missing expectedSettings",
          mutate: () => {
            document.querySelector('input[name="expectedSettings"]')?.remove();
          },
        },
        {
          name: "malformed expectedSettings",
          mutate: () => {
            const el = document.querySelector<HTMLInputElement>('input[name="expectedSettings"]');
            if (el) el.value = "not!valid=base64";
          },
        },
        {
          name: "repeated expectedSettings",
          mutate: () => {
            const form = document.querySelector("form.panel");
            const existing = document.querySelector<HTMLInputElement>('input[name="expectedSettings"]');
            if (form && existing) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "expectedSettings";
              dup.value = existing.value;
              form.appendChild(dup);
            }
          },
        },
        {
          name: "missing description",
          mutate: () => {
            document.querySelector('textarea[name="description"]')?.remove();
          },
        },
        {
          name: "repeated description",
          mutate: () => {
            const form = document.querySelector("form.panel");
            if (form) {
              const dup = document.createElement("input");
              dup.type = "hidden";
              dup.name = "description";
              dup.value = "Duplicate";
              form.appendChild(dup);
            }
          },
        },
      ];

      for (const tc of tamperCases) {
        await staleTab.goto(resourceUrl(mixedId, "settings"));
        await staleTab.locator('textarea[name="description"]').fill(`Tampered ${tc.name}`);
        await staleTab.evaluate(tc.mutate);
        await staleTab.locator("#btnSave").click();
        await expect(staleTab.locator('#resource-error[role="alert"]'), tc.name).toHaveText(staleSettingsForm);
        await expect(staleTab.locator('.notice-positive[role="status"]'), tc.name).toHaveCount(0);
        await expect(staleTab.locator('textarea[name="description"]'), tc.name).toHaveValue("Orders\nBilling\nOps");
        const untouched = await readResourceViaAPI(mixedId);
        expect(untouched.description, tc.name).toBe(mixedDesc);
      }

      // After recovering from the last refusal, reapplying an edit with the fresh baseline succeeds.
      await staleTab.locator('textarea[name="description"]').fill("Reviewed\nUpdate");
      await saveAndExpectSaved(staleTab, saved);
      const finalResource = await readResourceViaAPI(mixedId);
      expect(finalResource.description).toBe("Reviewed\nUpdate");
    } finally {
      await staleTab.close();
    }
  } finally {
    for (const id of createdIds) {
      await request.delete(`${env.authUrl}/api/v1/admin/resources/${id}`, {
        headers: authHeaders,
        failOnStatusCode: false,
      });
    }
  }
});

test("loss of manage-resources permission while Resource Settings is open refuses save and leaves current values read-only", async ({
  page,
  browser,
  resources,
  users,
}) => {
  const user = await users.create();
  await grantUserPermission(page, user.id, "authserver", "read-settings");
  await grantUserPermission(page, user.id, "authserver", "manage-resources");
  const resource = await resources.create({ description: "Before revocation" });

  const editor = await signInToConsole(browser, user, `/admin/resources/${resource.id}/settings`);
  try {
    await expect(editor.page.locator("#btnSave")).toBeVisible();
    await expect(editor.page.locator('textarea[name="description"]')).toHaveValue("Before revocation");

    // Full administrator revokes authserver:manage-resources from the user while the form stays open.
    await page.goto(userUrl(user.id, "permissions"));
    await page.locator("#permissionsTable tr", { hasText: "authserver:manage-resources" }).locator("button[data-list-remove]").click();
    await page.locator("#btnSave").click();
    await expect(page.getByText("Permissions saved.")).toBeVisible();

    await editor.page.locator('textarea[name="description"]').fill("Unauthorized edit");
    await editor.page.locator("#btnSave").click();

    await expect(editor.page.getByText("Your sign-in has ended. Sign in again.")).toBeVisible();

    // Verify nothing was saved.
    await page.goto(resourceUrl(resource.id, "settings"));
    await expect(page.locator('textarea[name="description"]')).toHaveValue("Before revocation");
  } finally {
    await editor.context.close();
  }

  // Signing in again with read-settings alone renders read-only current values without form or expectedSettings.
  const reader = await signInToConsole(browser, user, `/admin/resources/${resource.id}/settings`);
  try {
    await expect(reader.page.locator("#btnSave")).toHaveCount(0);
    await expect(reader.page.locator('input[name="expectedSettings"]')).toHaveCount(0);
    await expect(reader.page.getByText("Before revocation", { exact: true })).toBeVisible();
    await expect(reader.page.getByText("Unauthorized edit")).toHaveCount(0);
  } finally {
    await reader.context.close();
  }
});
