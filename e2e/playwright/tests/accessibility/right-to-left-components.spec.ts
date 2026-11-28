// The console's components, drawn right to left (#936 decision 10), in Chromium, Firefox and WebKit:
// where each box lands is the engine's own layout. Every page is English drawn right to left by
// lib/right-to-left.ts, since no built-in language is read right to left until Arabic (#667). The
// walk of every page at a phone's width is right-to-left.spec.ts, in Chromium.
import type { Locator, Page } from "@playwright/test";
import { clientUrl, deleteUser, submitNewUser, userUrl } from "../../lib/admin-console";
import { env } from "../../lib/environment";
import { expect, test as base } from "../../lib/fixtures";
import { twoTonePng } from "../../lib/images";
import { rewriteRightToLeft, stopRewritingRightToLeft } from "../../lib/right-to-left";
import { uniqueIdentifier } from "../../lib/unique";

// rtl: a tab of the administrator's session in a browser drawing every page right to left. The
// fixtures keep to the test's own tab, which draws pages as the servers write them.
const test = base.extend<{ rtl: Page }>({
  rtl: async ({ browser }, use) => {
    // Inside a test, browser.newContext() starts from the test's options, which carry the
    // administrator's signed-in state.
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, reducedMotion: "reduce" });
    await rewriteRightToLeft(context);
    await use(await context.newPage());
    await context.close();
  },
});

// A box's edges, in CSS pixels from the window's left.
async function edges(locator: Locator) {
  const box = await locator.boundingBox();
  expect(box, `${locator} is drawn`).not.toBeNull();
  return { left: box!.x, right: box!.x + box!.width, top: box!.y, width: box!.width };
}

// The width of the window's layout, without a scrollbar.
function windowWidth(page: Page) {
  return page.evaluate(() => document.documentElement.clientWidth);
}

// Opens a console page, and checks it is drawn right to left.
async function open(page: Page, url: string) {
  await page.goto(url);
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
}

// A mirror image: a flipped icon's transform.
const mirrored = "matrix(-1, 0, 0, 1, 0, 0)";

// Whether an element's text is laid out left to right: its first character drawn left of its last.
function readsLeftToRight(locator: Locator) {
  return locator.evaluate((element) => {
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    const texts: Text[] = [];
    for (let node = walker.nextNode(); node; node = walker.nextNode()) if ((node as Text).data.trim()) texts.push(node as Text);
    const first = texts[0];
    const last = texts.at(-1)!;
    const at = (text: Text, offset: number) => {
      const range = document.createRange();
      range.setStart(text, offset);
      range.setEnd(text, offset + 1);
      return range.getBoundingClientRect();
    };
    const start = first.data.length - first.data.trimStart().length;
    const end = last.data.trimEnd().length - 1;
    return at(first, start).left < at(last, end).left;
  });
}

test("the console's shell mirrors: the sidebar and its drawer at the right, the user menu inside the window", async ({ rtl }) => {
  await open(rtl, `${env.adminUrl}/admin/clients`);
  const width = await windowWidth(rtl);
  const sidebar = await edges(rtl.locator(".app-sidebar"));
  expect(sidebar.right).toBeCloseTo(width, 0);
  expect(sidebar.left).toBeGreaterThan(width / 2);
  expect((await edges(rtl.locator("main"))).right).toBeLessThanOrEqual(sidebar.left + 1);

  // The current page's marker, a border on the link's start side: its right.
  const current = rtl.locator('.app-sidebar .nav-link[aria-current="page"]');
  await expect(current).toHaveCSS("border-left-width", "0px");
  expect(parseFloat(await current.evaluate((link) => getComputedStyle(link).borderRightWidth))).toBeGreaterThan(0);

  // The user menu opens at the header's end, its left, inside the window, and its sign-out arrow
  // points the other way.
  await rtl.locator("[data-user-menu-button]").click();
  const panel = rtl.locator("#user-menu-panel");
  await expect(panel).toBeVisible();
  const menu = await edges(panel);
  expect(menu.left).toBeGreaterThanOrEqual(0);
  expect(menu.right).toBeLessThanOrEqual(width);
  expect(menu.left).toBeLessThan(width / 2);
  await expect(panel.locator(".flip-in-rtl")).toHaveCSS("transform", mirrored);

  // On a phone, the closed drawer waits beyond the right edge, where the page cannot scroll to, and
  // opens from it.
  await rtl.setViewportSize({ width: 320, height: 740 });
  await open(rtl, `${env.adminUrl}/admin/clients`);
  const phone = await windowWidth(rtl);
  expect((await edges(rtl.locator(".app-sidebar"))).left).toBeGreaterThanOrEqual(phone - 1);
  expect(await rtl.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(phone);
  await rtl.locator(".app-menu-button").click();
  await expect.poll(async () => (await edges(rtl.locator(".app-sidebar"))).right).toBeCloseTo(phone, 0);
  expect((await edges(rtl.locator(".app-sidebar"))).left).toBeGreaterThanOrEqual(0);
});

test("the pager and a back link point the other way, and a left-to-right value reads left to right in a cell, in a stacked table and in a field", async ({ page, rtl }) => {
  // Eleven users, one more than a page holds, sharing a token in their addresses: created by hand to
  // choose those addresses, and deleted below.
  test.slow();
  const token = uniqueIdentifier("u");
  const ids: number[] = [];
  try {
    for (let i = 0; i < 11; i++) {
      await submitNewUser(page, { email: `${token}-${i}@example.com`, password: "a-good-password" });
      await expect(page).toHaveURL(/\/admin\/users\/\d+\/details/);
      ids.push(Number(page.url().match(/\/admin\/users\/(\d+)\/details/)![1]));
    }

    await open(rtl, `${env.adminUrl}/admin/users?query=${token}`);
    const pager = rtl.getByRole("navigation", { name: "Pagination" });
    const next = pager.getByRole("link", { name: "Next page" });
    // The next page lies to the left of the first, and its arrow points left.
    expect((await edges(next)).right).toBeLessThanOrEqual((await edges(pager.getByRole("link", { name: "1", exact: true }))).left);
    await expect(next.locator("svg")).toHaveCSS("transform", mirrored);
    await expect(pager.locator('[aria-disabled="true"] svg')).toHaveCSS("transform", mirrored);

    // A cell's address and subject read left to right, in a cell that follows the page.
    const row = rtl.locator("#usersTable tbody tr").first();
    const subject = row.locator("td.cell-mono");
    await expect(subject).toHaveCSS("direction", "rtl");
    await expect(subject.locator("bdi")).toHaveCSS("direction", "ltr");
    expect(await readsLeftToRight(row.locator("td").first().locator("bdi"))).toBe(true);
    expect(await readsLeftToRight(subject.locator("bdi"))).toBe(true);

    // On a phone the table stacks into cards, each line starting at the right: the card's title and
    // its action at the right edge, and the subject still left to right. (A label and an English
    // value beside it read as one English phrase, so their order is English's, not the layout's.)
    await rtl.setViewportSize({ width: 320, height: 740 });
    await open(rtl, `${env.adminUrl}/admin/users?query=${token}`);
    const card = rtl.locator("#usersTable tbody tr").first();
    await expect(card).toHaveCSS("display", "block");
    for (const cell of [card.locator("td").first(), card.locator("td.cell-actions")]) {
      expect((await edges(cell.locator("a"))).right).toBeCloseTo((await edges(cell)).right, 0);
    }
    expect(await readsLeftToRight(card.locator("td.cell-mono bdi"))).toBe(true);

    // A record's back link: its arrow at the start, its right, pointing right.
    await rtl.setViewportSize({ width: 1280, height: 800 });
    await open(rtl, userUrl(ids[0], "delete"));
    const back = rtl.locator(".page-eyebrow a");
    await expect(back.locator("svg")).toHaveCSS("transform", mirrored);
    expect((await edges(back.locator("svg"))).right).toBeCloseTo((await edges(back)).right, 0);

    // An email field reads left to right in a form that follows the page.
    await open(rtl, userUrl(ids[0], "email"));
    await expect(rtl.locator("form").filter({ has: rtl.locator("#email") })).toHaveCSS("direction", "rtl");
    await expect(rtl.locator("#email")).toHaveCSS("direction", "ltr");
  } finally {
    for (const id of ids) await deleteUser(page, id);
  }
});

test("a switch's thumb starts at the right and slides left", async ({ rtl }) => {
  // No page draws a switch yet, so the check draws two: off and on.
  await open(rtl, `${env.adminUrl}/admin/settings/general`);
  const thumbs = await rtl.evaluate(() => {
    const main = document.querySelector("main")!;
    return [false, true].map((checked) => {
      const control = document.createElement("input");
      control.type = "checkbox";
      control.className = "switch";
      control.setAttribute("role", "switch");
      control.checked = checked;
      main.prepend(control);
      const thumb = getComputedStyle(control, "::before");
      const shift = new DOMMatrixReadOnly(thumb.transform === "none" ? undefined : thumb.transform).m41;
      // The thumb's centre, from the switch's left, and the switch's width.
      return { centre: parseFloat(thumb.left) + parseFloat(thumb.width) / 2 + shift, width: control.getBoundingClientRect().width };
    });
  });
  const [off, on] = thumbs;
  expect(off.centre).toBeGreaterThan(off.width / 2);
  expect(on.centre).toBeLessThan(on.width / 2);
});

test("a searchable select's chevron is at its left, and its popup opens under it", async ({ rtl, users }) => {
  const user = await users.create();
  await open(rtl, userUrl(user.id, "phone"));
  const field = rtl.locator(".combobox-input").first();
  // The chevron at the end, the left, with the room kept for it.
  expect(parseFloat(await field.evaluate((input) => getComputedStyle(input).paddingLeft))).toBeGreaterThan(
    parseFloat(await field.evaluate((input) => getComputedStyle(input).paddingRight)),
  );
  await expect(field).toHaveCSS("background-position-x", "12px");
  await field.click();
  const popup = rtl.locator(".combobox-popup");
  await expect(popup).toBeVisible();
  const input = await edges(field);
  const list = await edges(popup);
  expect(list.left).toBeCloseTo(input.left, 0);
  expect(list.right).toBeCloseTo(input.right, 0);
  // An option's name starts at the right.
  const option = popup.getByRole("option").first();
  const name = await option.evaluate((element) => {
    const range = document.createRange();
    range.selectNodeContents(element);
    return range.getBoundingClientRect().right;
  });
  const box = await edges(option);
  expect(name).toBeGreaterThan(box.left + box.width / 2);
});

test("a wrapped tab bar runs from the right", async ({ rtl, clients }) => {
  const client = await clients.create();
  await rtl.setViewportSize({ width: 320, height: 740 });
  await open(rtl, clientUrl(client.id, "settings"));
  const bar = rtl.locator(".tab-bar");
  await expect(bar).toHaveAttribute("data-wrapped", /.*/);
  const items = await bar.locator(".tab-item").evaluateAll((tabs) =>
    tabs.map((tab) => {
      const box = tab.getBoundingClientRect();
      return { left: box.left, right: box.right, top: Math.round(box.top) };
    }),
  );
  const rows = [...new Set(items.map((item) => item.top))];
  expect(rows.length, "the tabs wrap").toBeGreaterThan(1);
  const barBox = await edges(bar);
  for (const top of rows) {
    const row = items.filter((item) => item.top === top);
    // Each row starts at the bar's right, and each tab sits left of the one before it.
    expect(barBox.right - row[0].right).toBeLessThan(barBox.width / 4);
    for (let i = 1; i < row.length; i++) expect(row[i].right).toBeLessThanOrEqual(row[i - 1].left + 1);
  }
});

// A picture red on its left half and blue on its right keeps its own left and right: the crop is
// drawn on it, the left-right slider moves the crop the way its thumb moves, and the crop saved is
// the half chosen (#936 decision 9).
test("the crop dialog keeps the picture's left and right", async ({ rtl, users }) => {
  const user = await users.create();
  await open(rtl, userUrl(user.id, "picture"));
  await rtl.locator("#imageUploadInput").setInputFiles({ name: "halves.png", mimeType: "image/png", buffer: twoTonePng(800, 400) });
  await expect(rtl.locator("#confirmCropBtn")).toBeEnabled();
  // The picture's own controls stay left to right; the others follow the page.
  await expect(rtl.locator("#cropArea")).toHaveCSS("direction", "ltr");
  await expect(rtl.locator("#cropX")).toHaveCSS("direction", "ltr");
  for (const slider of ["#cropZoom", "#cropY"]) await expect(rtl.locator(slider)).toHaveCSS("direction", "rtl");

  const picture = rtl.locator("cropper-image");
  const crop = rtl.locator("cropper-selection");
  // The crop, inside the picture: by a pixel at most, which the frame's rounding may take.
  const inside = async () => {
    const image = await edges(picture);
    const selection = await edges(crop);
    expect(selection.left).toBeGreaterThanOrEqual(image.left - 1);
    expect(selection.right).toBeLessThanOrEqual(image.right + 1);
    return { fromLeft: selection.left - image.left, fromRight: image.right - selection.right };
  };
  await inside();
  const slider = rtl.locator("#cropX");
  await slider.fill("100");
  expect((await inside()).fromRight).toBeLessThanOrEqual(1);
  await slider.fill("0");
  expect((await inside()).fromLeft).toBeLessThanOrEqual(1);
  // The thumb put near the slider's left end puts the crop near the picture's left.
  const track = await edges(slider);
  const height = (await slider.boundingBox())!.height;
  await rtl.mouse.click(track.left + track.width * 0.1, track.top + height / 2);
  await expect.poll(async () => Number(await slider.inputValue())).toBeLessThan(50);
  const near = await inside();
  expect(near.fromLeft).toBeLessThan(near.fromRight);

  // Saved at the left end: the picture's left half, red from edge to edge. The page stays as it was
  // drawn while its script sends the picture, which WebKit would send empty through the rewrite.
  await slider.fill("0");
  await stopRewritingRightToLeft(rtl.context());
  await rtl.locator("#confirmCropBtn").click();
  await expect(rtl.locator("#imageUploadStatus")).toContainText("Picture saved.");
  const source = await rtl.locator("#imagePreview img").evaluate((image: HTMLImageElement) => image.currentSrc || image.src);
  const saved = await rtl.request.get(source);
  expect(saved.status()).toBe(200);
  const edgesOfSaved = await rtl.evaluate(
    async ([data, type]) => {
      const image = new Image();
      image.src = `data:${type};base64,${data}`;
      await image.decode();
      const canvas = document.createElement("canvas");
      canvas.width = image.naturalWidth;
      canvas.height = image.naturalHeight;
      const context = canvas.getContext("2d")!;
      context.drawImage(image, 0, 0);
      const at = (x: number) => Array.from(context.getImageData(x, Math.floor(canvas.height / 2), 1, 1).data.slice(0, 3));
      return [at(2), at(canvas.width - 3)];
    },
    [(await saved.body()).toString("base64"), saved.headers()["content-type"]] as const,
  );
  for (const [red, green, blue] of edgesOfSaved) {
    expect(red).toBeGreaterThan(150);
    expect(blue).toBeLessThan(100);
    expect(green).toBeLessThan(100);
  }
});
