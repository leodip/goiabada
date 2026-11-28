// Each translation uses the same responsive components as the other catalogs. Exercise its rendered
// wording at the smallest supported phone width, including tabs, tables, dialogs and refusals, for
// every row of the table in lib/translations.ts: the walk in lib/translations-walk.ts.
import type { Locator } from "@playwright/test";
import { clientUrl } from "../../lib/admin-console";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { translations } from "../../lib/translations";
import { walkPagesIn } from "../../lib/translations-walk";

for (const translation of translations) walkPagesIn(translation);

// A browser may break a Japanese line between any two characters, so a title too long for one line
// at a phone width broke inside a word: the new user setup email's title read "新規ユーザーのセットア /
// ップ". On a Japanese page a title breaks between phrases (#662 decision 7), which Chromium applies.
test("A Japanese page title breaks between phrases on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto(`${env.adminUrl}/admin/settings/email/templates/new_user_setup/ja?ui_locales=ja`);
  const title = page.getByRole("heading", { level: 1 });
  await expect(title).toHaveText("新規ユーザーのセットアップ");
  // The title's text, one string for each line it is drawn on, read from where each character sits.
  const lines = await title.evaluate((heading) => {
    const text = heading.firstChild as Text;
    const drawn: { top: number; text: string }[] = [];
    for (let i = 0; i < text.length; i++) {
      const range = document.createRange();
      range.setStart(text, i);
      range.setEnd(text, i + 1);
      const top = Math.round(range.getBoundingClientRect().top);
      if (drawn.at(-1)?.top !== top) drawn.push({ top, text: "" });
      drawn.at(-1)!.text += text.data[i];
    }
    return drawn.map((line) => line.text);
  });
  expect(lines).toEqual(["新規ユーザーの", "セットアップ"]);
});

// A browser may break a Chinese line between any two characters, so at a phone width a short label
// could leave one character alone on its last line: a client's legacy flows title read "旧版流程（在
// OAuth 2.1 中已弃 / 用）". On a Chinese label the browser moves a break to keep a single character
// from standing alone (#663 decision 7), which Chromium applies.
test("A Chinese label does not end in one character alone on a phone", async ({ page, clients }) => {
  const client = await clients.create();
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto(`${clientUrl(client.id, "oauth2-flows")}?ui_locales=zh-Hans`);
  // Held at 320 px usable: a classic scrollbar, where the browser draws one, narrows the page and
  // moves the break.
  const scrollbar = await page.evaluate(() => window.innerWidth - document.documentElement.clientWidth);
  if (scrollbar > 0) await page.setViewportSize({ width: 320 + scrollbar, height: 740 });
  expect(await page.evaluate(() => document.documentElement.clientWidth)).toBe(320);
  const title = page.getByRole("heading", { level: 2, name: "旧版流程（在 OAuth 2.1 中已弃用）", exact: true });
  await expect(title).toBeVisible();
  const lines = await drawnLines(title);
  // Still too long for one line, so the check reads where the title breaks: its last line holds
  // the word 弃用 whole, not 用 alone before the parenthesis.
  expect(lines.length, lines.join(" / ")).toBeGreaterThan(1);
  expect(lines.at(-1)!.match(/\p{Script=Han}/gu)?.length ?? 0, lines.join(" / ")).toBeGreaterThanOrEqual(2);
});

// The lines a label is drawn on, each the text of one line, read from where each character of its
// own text sits.
async function drawnLines(label: Locator) {
  return label.evaluate((element) => {
    const text = element.firstChild as Text;
    const drawn: { top: number; text: string }[] = [];
    for (let i = 0; i < text.length; i++) {
      const range = document.createRange();
      range.setStart(text, i);
      range.setEnd(text, i + 1);
      const rect = range.getBoundingClientRect();
      if (rect.width === 0) continue;
      const top = Math.round(rect.top);
      if (drawn.at(-1)?.top !== top) drawn.push({ top, text: "" });
      drawn.at(-1)!.text += text.data[i];
    }
    return drawn.map((line) => line.text.trim());
  });
}

// A label one character too long for a 320 px phone split a word: the audit logging choices read
// "将审计事件存储在数据 / 库中" and "将审计事件写入服务器的 / 输出", and the new client's flow
// "Authorization code（使 / 用 PKCE）". They are worded to fit, or to break between words (#663).
test("Chinese choice labels a phone once split inside a word fit it or break between words", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto(`${env.adminUrl}/admin/settings/audit-logs?ui_locales=zh-Hans`);
  for (const [id, text] of [["auditLogsInConsoleEnabled", "写入服务器的输出"], ["auditLogsInDatabaseEnabled", "存储在数据库中"]]) {
    const label = page.locator(`label[for="${id}"] .choice-label`);
    await expect(label).toHaveText(text);
    expect(await drawnLines(label), id).toEqual([text]);
  }
  await page.goto(`${env.adminUrl}/admin/clients/new?ui_locales=zh-Hans`);
  const flow = page.locator('label[for="authorizationCodeEnabled"] .choice-label');
  await expect(flow).toHaveText("Authorization code（含 PKCE）");
  // Broken between words, never between two Chinese characters or two Latin letters: at the space
  // before PKCE, or before the parenthesis where a classic scrollbar narrows the page.
  const lines = await drawnLines(flow);
  const insideWords = lines.slice(1).filter((line, i) => (/\p{Script=Han}$/u.test(lines[i]) && /^\p{Script=Han}/u.test(line)) || (/[A-Za-z]$/.test(lines[i]) && /^[A-Za-z]/.test(line)));
  expect(insideWords, lines.join(" / ")).toEqual([]);
});

// Korean is spaced into words, but a browser may break a Korean line between any two syllables, so
// at a phone width the audit log settings' choice read "데이터베이스에 감사 이벤 / 트 저장" and the
// page's lead "감사 이벤트를 기록할 위치와 데이터베 / 이스에 보관할 기간을 설정합니다.". On a Korean
// page every text breaks at a space alone (#664 decision 7), a label and a paragraph alike.
test("Korean text a phone once split inside a word breaks only at spaces", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto(`${env.adminUrl}/admin/settings/audit-logs?ui_locales=ko`);
  // Held at 320 px usable: a classic scrollbar, where the browser draws one, narrows the page and
  // moves the breaks.
  const scrollbar = await page.evaluate(() => window.innerWidth - document.documentElement.clientWidth);
  if (scrollbar > 0) await page.setViewportSize({ width: 320 + scrollbar, height: 740 });
  expect(await page.evaluate(() => document.documentElement.clientWidth)).toBe(320);
  for (const [label, text] of [
    [page.locator('label[for="auditLogsInDatabaseEnabled"] .choice-label'), "데이터베이스에 감사 이벤트 저장"],
    [page.locator(".page-lead"), "감사 이벤트를 기록할 위치와 데이터베이스에 보관할 기간을 설정합니다."],
  ] as const) {
    await expect(label).toHaveText(text);
    // Still too long for one line, so the check reads where it breaks: each line a run of whole
    // words, which joined by a space give the text back.
    const lines = await drawnLines(label);
    expect(lines.length, lines.join(" / ")).toBeGreaterThan(1);
    expect(lines.join(" "), lines.join(" / ")).toBe(text);
  }
});
