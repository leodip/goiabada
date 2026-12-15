import {
  cancelDialog,
  confirmDialog,
  expectFieldRefusal,
  grantClientPermission,
  grantGroupPermission,
  grantUserPermission,
  groupUrl,
  idFromListLink,
  readClientSecret,
  rowWithCell,
  saveAndExpectSaved,
} from "../../../lib/admin-console";
import { signInToConsole } from "../../../lib/console-user";
import { env } from "../../../lib/environment";
import { expect, test } from "../../../lib/fixtures";
import { clientCredentialsToken } from "../../../lib/oauth";
import { uniqueIdentifier } from "../../../lib/unique";

const list = `${env.adminUrl}/admin/groups`;
const saved = "Settings saved.";
// What the one confirmation says about a rename.
const renaming = "You're changing the group identifier";
const groupSettingsChanged =
  "This group's settings changed after they were loaded. Nothing was saved: read the group again, review it and try again.";
const staleSettingsForm =
  "This page is out of date or incomplete. Nothing was saved: review the current settings and reapply your changes.";

test("the description and include switches are saved, and show on the list", async ({ page, groups }) => {
  const group = await groups.create({ description: "before" });
  await page.goto(groupUrl(group.id, "settings"));
  await expect(page).toHaveTitle(new RegExp(`^Settings – ${group.identifier} – `));
  await expect(page.locator('textarea[name="description"]')).toHaveValue("before");
  await page.locator('textarea[name="description"]').fill("after");
  await page.locator('input[name="includeInAccessToken"]').uncheck();
  await page.locator('input[name="includeInIdToken"]').uncheck();
  // Nothing renamed, so nothing to ask.
  await saveAndExpectSaved(page, saved);

  await page.reload();
  await expect(page.locator('textarea[name="description"]')).toHaveValue("after");
  await expect(page.locator('input[name="includeInAccessToken"]')).not.toBeChecked();
  await expect(page.locator('input[name="includeInIdToken"]')).not.toBeChecked();
  await expect(page.getByText(saved)).toHaveCount(0);

  await page.goto(list);
  const row = rowWithCell(page, group.identifier);
  await expect(row.getByText("after", { exact: true })).toBeVisible();
  // In neither token.
  await expect(row.getByRole("cell").nth(2)).toHaveText("Neither");
});

test("renaming asks first: Cancel keeps the old identifier, Save saves the new one", async ({ page, groups }) => {
  const group = await groups.create();
  const renamed = uniqueIdentifier("g");
  await page.goto(groupUrl(group.id, "settings"));
  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await cancelDialog(page, renaming);
  await page.goto(groupUrl(group.id, "settings"));
  await expect(page.locator("#groupIdentifier")).toHaveValue(group.identifier);

  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(page.getByRole("heading", { level: 1, name: renamed, exact: true })).toBeVisible();

  await page.goto(list);
  await expect(rowWithCell(page, group.identifier)).toHaveCount(0);
  expect(await idFromListLink(page, list, renamed)).toBe(group.id);
});

test("renaming to an invalid identifier is refused", async ({ page, groups }) => {
  const group = await groups.create();
  await page.goto(groupUrl(group.id, "settings"));
  await page.locator("#groupIdentifier").fill("not valid");
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expectFieldRefusal(page, "groupIdentifier", /^Invalid identifier format\./);
  await page.goto(groupUrl(group.id, "settings"));
  await expect(page.locator("#groupIdentifier")).toHaveValue(group.identifier);
});

test("a refused rename is drawn with the stored identifier, and the same rename asks again", async ({ page, groups }) => {
  const group = await groups.create();
  const renamed = uniqueIdentifier("g");
  await page.goto(groupUrl(group.id, "settings"));
  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator('textarea[name="description"]').fill("a <b> tag");
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expectFieldRefusal(page, "description", "The description cannot contain the characters < or >.");
  await page.waitForLoadState();
  await expect(page.getByRole("heading", { level: 1, name: group.identifier, exact: true })).toBeVisible();
  await expect(page).toHaveTitle(new RegExp(`^Settings – ${group.identifier} – `));
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(page.locator('textarea[name="description"]')).toHaveValue("a <b> tag");

  // Still a rename of the stored group, so Save asks again; fixing the description and confirming saves both.
  await page.locator('textarea[name="description"]').fill("Sales\nSupport");
  await page.locator("#btnSave").click();
  await cancelDialog(page, renaming);

  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await page.reload();
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(page.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport");
});

test("multiline group description survives switch toggles, paste, 100-unit boundary, refusal and rename", async ({ page, groups }) => {
  const group = await groups.create({ description: "Sales\nSupport" });
  const renamed = uniqueIdentifier("g");
  await page.goto(groupUrl(group.id, "settings"));

  const description = page.locator('textarea[name="description"]');
  await expect(description).toHaveValue("Sales\nSupport");

  // Toggling a switch without editing the description preserves its line breaks verbatim.
  await page.locator('input[name="includeInIdToken"]').uncheck();
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(description).toHaveValue("Sales\nSupport");
  await expect(page.locator('input[name="includeInIdToken"]')).not.toBeChecked();

  // Enter in the textarea inserts a newline without submitting; pasting a 101-unit multiline draft is refused and keeps the draft.
  await description.click();
  await page.keyboard.press("End");
  await page.keyboard.press("Enter");
  await page.keyboard.type("Ops");
  await expect(page.getByText(saved)).toHaveCount(0);
  await expect(description).toHaveValue("Sales\nSupport\nOps");

  const overLimit = `${"a".repeat(99)}\nb`;
  await description.fill(overLimit);
  await page.locator("#btnSave").click();
  await expectFieldRefusal(page, "description", "The description cannot exceed a maximum length of 100 characters");
  await expect(description).toHaveValue(overLimit);

  // Correcting to exactly 100 UTF-16 code units with an internal line break saves cleanly, and survives a subsequent rename.
  const exactLimit = `${"a".repeat(98)}\nb`;
  await description.fill(exactLimit);
  await saveAndExpectSaved(page, saved);
  await page.reload();
  await expect(description).toHaveValue(exactLimit);

  await page.locator("#groupIdentifier").fill(renamed);
  await page.locator("#btnSave").click();
  await confirmDialog(page, renaming);
  await expect(page.getByText(saved)).toBeVisible();
  await page.reload();
  await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
  await expect(description).toHaveValue(exactLimit);
});

test("API-created mixed-ending and empty descriptions round-trip verbatim, and two tabs refuse stale saves and malformed forms", async ({
  page,
  context,
  request,
  clients,
}) => {
  const caller = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, caller.id, "authserver", "manage");
  const tokenResp = await clientCredentialsToken(
    request,
    caller.identifier,
    await readClientSecret(page, caller.id),
    "authserver:manage",
  );
  expect(tokenResp.status).toBe(200);
  const token = String(tokenResp.body.access_token);
  const authHeaders = { Authorization: `Bearer ${token}` };

  const createdIds: number[] = [];
  const createGroupViaAPI = async (payload: {
    groupIdentifier: string;
    description: string;
    includeInIdToken: boolean;
    includeInAccessToken: boolean;
  }): Promise<number> => {
    const resp = await request.post(`${env.authUrl}/api/v1/admin/groups`, {
      headers: authHeaders,
      data: payload,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(201);
    const body = await resp.json();
    createdIds.push(body.group.id);
    return body.group.id as number;
  };
  const readGroupViaAPI = async (id: number) => {
    const resp = await request.get(`${env.authUrl}/api/v1/admin/groups/${id}`, {
      headers: authHeaders,
      failOnStatusCode: false,
    });
    expect(resp.status(), await resp.text()).toBe(200);
    return (await resp.json()).group as {
      id: number;
      groupIdentifier: string;
      description: string;
      includeInIdToken: boolean;
      includeInAccessToken: boolean;
    };
  };

  try {
    // Empty description and false switches round-trip through the console form and API.
    const emptyId = await createGroupViaAPI({
      groupIdentifier: uniqueIdentifier("ge"),
      description: "",
      includeInIdToken: false,
      includeInAccessToken: false,
    });
    await page.goto(groupUrl(emptyId, "settings"));
    await expect(page.locator('textarea[name="description"]')).toHaveValue("");
    await expect(page.locator('input[name="includeInIdToken"]')).not.toBeChecked();
    await expect(page.locator('input[name="includeInAccessToken"]')).not.toBeChecked();
    await page.locator('input[name="includeInAccessToken"]').check();
    await saveAndExpectSaved(page, saved);
    const emptyAfter = await readGroupViaAPI(emptyId);
    expect(emptyAfter.description).toBe("");
    expect(emptyAfter.includeInIdToken).toBe(false);
    expect(emptyAfter.includeInAccessToken).toBe(true);

    // Mixed CRLF and lone CR endings created through the API survive an unrelated switch save.
    const mixedDesc = "Sales\r\nSupport\rOps";
    const mixedIdent = uniqueIdentifier("gm");
    const mixedId = await createGroupViaAPI({
      groupIdentifier: mixedIdent,
      description: mixedDesc,
      includeInIdToken: true,
      includeInAccessToken: false,
    });

    await page.goto(groupUrl(mixedId, "settings"));
    const staleTab = await context.newPage();
    try {
      await staleTab.goto(groupUrl(mixedId, "settings"));
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport\nOps");

      // Tab 1 toggles includeInAccessToken without touching description.
      await page.locator('input[name="includeInAccessToken"]').check();
      await saveAndExpectSaved(page, saved);
      const afterTab1 = await readGroupViaAPI(mixedId);
      expect(afterTab1.description).toBe(mixedDesc);
      expect(afterTab1.includeInIdToken).toBe(true);
      expect(afterTab1.includeInAccessToken).toBe(true);

      // Tab 2 submits a stale draft: refused with 409 alert and refreshed to Tab 1's current values.
      await staleTab.locator('textarea[name="description"]').fill("Stale draft");
      await staleTab.locator('input[name="includeInIdToken"]').uncheck();
      await staleTab.locator("#btnSave").click();
      await expect(staleTab.locator('#group-error[role="alert"]')).toHaveText(groupSettingsChanged);
      await expect(staleTab.locator('.notice-positive[role="status"]')).toHaveCount(0);
      await expect(staleTab.locator('textarea[name="description"]')).toHaveValue("Sales\nSupport\nOps");
      await expect(staleTab.locator('input[name="includeInIdToken"]')).toBeChecked();
      await expect(staleTab.locator('input[name="includeInAccessToken"]')).toBeChecked();

      // Clicking Save again without editing uses the fresh baseline and does not reapply discarded changes.
      await saveAndExpectSaved(staleTab, saved);
      const afterSecondSave = await readGroupViaAPI(mixedId);
      expect(afterSecondSave.description).toBe(mixedDesc);
      expect(afterSecondSave.includeInIdToken).toBe(true);
      expect(afterSecondSave.includeInAccessToken).toBe(true);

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
        await staleTab.goto(groupUrl(mixedId, "settings"));
        await staleTab.locator('textarea[name="description"]').fill(`Tampered ${tc.name}`);
        await staleTab.evaluate(tc.mutate);
        await staleTab.locator("#btnSave").click();
        await expect(staleTab.locator('#group-error[role="alert"]'), tc.name).toHaveText(staleSettingsForm);
        await expect(staleTab.locator('.notice-positive[role="status"]'), tc.name).toHaveCount(0);
        await expect(staleTab.locator('textarea[name="description"]'), tc.name).toHaveValue("Sales\nSupport\nOps");
        const untouched = await readGroupViaAPI(mixedId);
        expect(untouched.description, tc.name).toBe(mixedDesc);
      }

      // After recovering from the last refusal, reapplying an edit with the fresh baseline succeeds.
      await staleTab.locator('textarea[name="description"]').fill("Reviewed\nUpdate");
      await saveAndExpectSaved(staleTab, saved);
      const finalGroup = await readGroupViaAPI(mixedId);
      expect(finalGroup.description).toBe("Reviewed\nUpdate");
    } finally {
      await staleTab.close();
    }
  } finally {
    for (const id of createdIds) {
      await request.delete(`${env.authUrl}/api/v1/admin/groups/${id}`, {
        headers: authHeaders,
        failOnStatusCode: false,
      });
    }
  }
});

test("loss of edit permission while Group Settings is open refuses save and shows read-only current values", async ({
  page,
  browser,
  groups,
  users,
}) => {
  const user = await users.create();
  await grantUserPermission(page, user.id, "authserver", "manage-users");
  const group = await groups.create({ description: "Before promotion" });

  const editor = await signInToConsole(browser, user, `/admin/groups/${group.id}/settings`);
  try {
    await expect(editor.page.locator("#btnSave")).toBeVisible();
    await expect(editor.page.locator('textarea[name="description"]')).toHaveValue("Before promotion");

    // Full administrator grants authserver:manage to the group, removing manage-users' edit rights.
    await grantGroupPermission(page, group.id, "authserver", "manage");

    await editor.page.locator('textarea[name="description"]').fill("Unauthorized edit");
    await editor.page.locator("#btnSave").click();

    await expect(editor.page.locator('#group-error[role="alert"]')).toContainText("authserver:manage");
    await expect(editor.page.locator("#btnSave")).toHaveCount(0);
    await expect(editor.page.locator('input[name="expectedSettings"]')).toHaveCount(0);
    await expect(editor.page.getByText("Before promotion", { exact: true })).toBeVisible();
    await expect(editor.page.getByText("Unauthorized edit")).toHaveCount(0);
  } finally {
    await editor.context.close();
  }
});
