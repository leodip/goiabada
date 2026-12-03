// Early form submissions in the admin console (#995): a form whose submission a script takes over
// is held by form-guard.js until that script has taken it over. Pressed too early, Save or Enter
// does nothing and saves nothing; pressed again once the page has arrived, it behaves as usual.
import type { Page, Response } from "@playwright/test";
import { cancelDialog, clientUrl, confirmDialog, groupUrl, rowWithCell, userUrl } from "../../lib/admin-console";
import { expect, test } from "../../lib/fixtures";
import { holdPageEnd, holdScript } from "../../lib/hold";
import { uniqueIdentifier } from "../../lib/unique";

const detailsSaved = "Changes saved.";
const disableWarning = "You're disabling the user, so they won't be able to sign in";
const groupSaved = "Settings saved.";
const renameWarning = "You're changing the group identifier";
const redirectURIsSaved = "Redirect URIs saved.";

async function storedUserEnabled(page: Page, userId: number): Promise<boolean> {
  const check = await page.context().newPage();
  await check.goto(userUrl(userId, "details"));
  const enabled = await check.locator("#enabledDisabled").isChecked();
  await check.close();
  return enabled;
}

async function storedGroupIdentifier(page: Page, groupId: number): Promise<string> {
  const check = await page.context().newPage();
  await check.goto(groupUrl(groupId, "settings"));
  const value = await check.locator("#groupIdentifier").inputValue();
  await check.close();
  return value;
}

async function storedClientRedirectURIs(page: Page, clientId: number): Promise<string[]> {
  const check = await page.context().newPage();
  await check.goto(clientUrl(clientId, "redirect-uris"));
  const uris = await check
    .locator("#redirectURIsTable tbody tr")
    .evaluateAll((rows) => rows.map((row) => (row as HTMLElement).dataset.value ?? ""));
  await check.close();
  return uris;
}

for (const how of ["click", "Enter"] as const) {
  test(`user Details with page end held, Save by ${how}: does nothing early, then asks`, async ({ page, users }) => {
    const user = await users.create();
    const detailsPath = `/admin/users/${user.id}/details`;
    let pageRequests = 0;
    page.on("request", (req) => {
      if (new URL(req.url()).pathname === detailsPath) pageRequests++;
    });

    const hold = await holdPageEnd(page, new RegExp(`^${detailsPath}$`));
    try {
      await page.goto(userUrl(user.id, "details"), { waitUntil: "commit" });
      await page.locator("#enabledDisabled").uncheck();
      expect(await page.evaluate(() => document.readyState)).toBe("loading");

      if (how === "click") await page.locator("#btnSave").click();
      else await page.locator("#btnSave").press("Enter");
      await page.waitForTimeout(500);

      await expect(page.locator("dialog[open]")).toHaveCount(0);
      expect(page.url()).toBe(userUrl(user.id, "details"));
      expect(pageRequests).toBe(1);
      expect(await storedUserEnabled(page, user.id)).toBe(true);
    } finally {
      hold.release();
    }

    await page.waitForLoadState();

    if (how === "click") await page.locator("#btnSave").click();
    else await page.locator("#btnSave").press("Enter");
    await cancelDialog(page, disableWarning);
    expect(await storedUserEnabled(page, user.id)).toBe(true);

    if (how === "click") await page.locator("#btnSave").click();
    else await page.locator("#btnSave").press("Enter");
    await confirmDialog(page, disableWarning);
    await expect(page.getByText(detailsSaved)).toBeVisible();
    expect(await storedUserEnabled(page, user.id)).toBe(false);
  });
}

test("user Details with utils.js held: does nothing early, then asks", async ({ page, users }) => {
  const user = await users.create();
  const detailsPath = `/admin/users/${user.id}/details`;
  let pageRequests = 0;
  page.on("request", (req) => {
    if (new URL(req.url()).pathname === detailsPath) pageRequests++;
  });

  const hold = await holdScript(page, "utils.js");
  try {
    await page.goto(userUrl(user.id, "details"), { waitUntil: "commit" });
    await page.locator("#enabledDisabled").uncheck();
    await expect.poll(() => page.evaluate(() => document.readyState)).toBe("interactive");

    await page.locator("#btnSave").click();
    await page.waitForTimeout(500);

    await expect(page.locator("dialog[open]")).toHaveCount(0);
    expect(page.url()).toBe(userUrl(user.id, "details"));
    expect(pageRequests).toBe(1);
    expect(await storedUserEnabled(page, user.id)).toBe(true);
  } finally {
    hold.release();
  }

  await page.waitForLoadState();

  await page.locator("#btnSave").click();
  await cancelDialog(page, disableWarning);
  expect(await storedUserEnabled(page, user.id)).toBe(true);

  await page.locator("#btnSave").click();
  await confirmDialog(page, disableWarning);
  await expect(page.getByText(detailsSaved)).toBeVisible();
  expect(await storedUserEnabled(page, user.id)).toBe(false);
});

test("group Settings with page end held, Enter in the identifier field: keeps typing and saves nothing, then asks", async ({ page, groups }) => {
  const group = await groups.create();
  const renamed = uniqueIdentifier("g");
  const settingsPath = `/admin/groups/${group.id}/settings`;
  let pageRequests = 0;
  page.on("request", (req) => {
    if (new URL(req.url()).pathname === settingsPath) pageRequests++;
  });

  const hold = await holdPageEnd(page, new RegExp(`^${settingsPath}$`));
  try {
    await page.goto(groupUrl(group.id, "settings"), { waitUntil: "commit" });
    await page.locator("#groupIdentifier").fill(renamed);
    expect(await page.evaluate(() => document.readyState)).toBe("loading");

    await page.locator("#groupIdentifier").press("Enter");
    await page.waitForTimeout(500);

    await expect(page.locator("dialog[open]")).toHaveCount(0);
    expect(page.url()).toBe(groupUrl(group.id, "settings"));
    expect(pageRequests).toBe(1);
    await expect(page.locator("#groupIdentifier")).toHaveValue(renamed);
    expect(await storedGroupIdentifier(page, group.id)).toBe(group.identifier);
  } finally {
    hold.release();
  }

  await page.waitForLoadState();

  await page.locator("#groupIdentifier").press("Enter");
  await cancelDialog(page, renameWarning);
  expect(await storedGroupIdentifier(page, group.id)).toBe(group.identifier);

  await page.locator("#groupIdentifier").press("Enter");
  await confirmDialog(page, renameWarning);
  await expect(page.getByText(groupSaved)).toBeVisible();
  expect(await storedGroupIdentifier(page, group.id)).toBe(renamed);
});

test("user Details with the guard loaded and utils.js never arriving: nothing saved", async ({ page, users }) => {
  const user = await users.create();
  const detailsPath = `/admin/users/${user.id}/details`;
  let pageRequests = 0;
  page.on("request", (req) => {
    if (new URL(req.url()).pathname === detailsPath) pageRequests++;
  });

  await page.route(
    (url) => url.pathname === "/static/utils.js",
    (route) => route.abort(),
  );
  await page.goto(userUrl(user.id, "details"));
  expect(await page.evaluate(() => document.readyState)).toBe("complete");

  await page.locator("#enabledDisabled").uncheck();
  await page.locator("#btnSave").click();
  await page.waitForTimeout(500);

  await expect(page.locator("dialog[open]")).toHaveCount(0);
  expect(page.url()).toBe(userUrl(user.id, "details"));
  expect(pageRequests).toBe(1);
  expect(await storedUserEnabled(page, user.id)).toBe(true);
});

test("client Redirect URIs with page end held: early Save sends nothing and keeps the typed URI, then Add and Save store it", async ({
  page,
  clients,
}) => {
  const client = await clients.create();
  const redirectURIsPath = `/admin/clients/${client.id}/redirect-uris`;
  const typedURI = "https://app.example.com/early-callback";
  let pageRequests = 0;
  page.on("request", (req) => {
    if (new URL(req.url()).pathname === redirectURIsPath) pageRequests++;
  });

  const hold = await holdPageEnd(page, new RegExp(`^${redirectURIsPath}$`));
  try {
    await page.goto(clientUrl(client.id, "redirect-uris"), { waitUntil: "commit" });
    await page.locator("#redirectURI").fill(typedURI);
    expect(await page.evaluate(() => document.readyState)).toBe("loading");

    await page.locator("#btnSave").click();
    await page.waitForTimeout(500);

    expect(page.url()).toBe(clientUrl(client.id, "redirect-uris"));
    expect(pageRequests).toBe(1);
    await expect(page.locator("#redirectURI")).toHaveValue(typedURI);
    expect(await storedClientRedirectURIs(page, client.id)).toEqual([]);
  } finally {
    hold.release();
  }

  await page.waitForLoadState();

  await page.locator("#addURIBtn").click();
  await page.locator("#btnSave").click();
  await expect(page.getByText(redirectURIsSaved)).toBeVisible();
  expect(await storedClientRedirectURIs(page, client.id)).toEqual([typedURI]);
});

test("add group members search box with page end held: early Enter keeps typing with no page or search request, then Enter searches on its own", async ({
  page,
  groups,
  users,
}) => {
  const group = await groups.create();
  const user = await users.create();
  const query = user.email.split("@")[0];
  const addPath = `/admin/groups/${group.id}/members/add`;
  const searchPath = `/admin/groups/${group.id}/members/search`;
  const addUrl = `${groupUrl(group.id, "members")}/add`;
  let pageRequests = 0;
  let searchRequests = 0;
  page.on("request", (req) => {
    const pathname = new URL(req.url()).pathname;
    if (pathname === addPath) pageRequests++;
    else if (pathname === searchPath) searchRequests++;
  });

  let released = false;
  let pageshowSearch!: Promise<Response>;
  const hold = await holdPageEnd(page, new RegExp(`^${addPath}$`));
  try {
    await page.goto(addUrl, { waitUntil: "commit" });
    await page.locator("#search").fill(query);
    expect(await page.evaluate(() => document.readyState)).toBe("loading");

    await page.locator("#search").press("Enter");
    await page.waitForTimeout(500);

    expect(page.url()).toBe(addUrl);
    expect(pageRequests).toBe(1);
    expect(searchRequests).toBe(0);
    await expect(page.locator("#search")).toHaveValue(query);

    // Register the waiter before releasing so the search pageshow starts for the kept text is caught.
    pageshowSearch = page.waitForResponse((r) => new URL(r.url()).pathname === searchPath);
    released = true;
    hold.release();
  } finally {
    if (!released) hold.release();
  }

  await page.waitForLoadState();
  await pageshowSearch;
  await expect(rowWithCell(page, user.email)).toHaveCount(1);

  const searchesBeforeEnter = searchRequests;
  const enterSearch = page.waitForResponse((r) => new URL(r.url()).pathname === searchPath);
  await page.locator("#search").press("Enter");
  await enterSearch;

  expect(page.url()).toBe(addUrl);
  expect(pageRequests).toBe(1);
  expect(searchRequests).toBe(searchesBeforeEnter + 1);
  await expect(rowWithCell(page, user.email)).toHaveCount(1);
});
