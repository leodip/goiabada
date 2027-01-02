// The suite's Content-Security-Policy watcher (lib/csp-violations.ts), against pages of its own: a
// server on this machine that sends the servers' policy, started twice so it answers on two origins,
// one watched and one not, as the auth server's is and the test app's is not. Needs no environment.
import http from "node:http";
import type { AddressInfo } from "node:net";
import { webkit, type Browser } from "@playwright/test";
import { CspViolationWatcher, expect, test as watched } from "../lib/csp-violations";

const policy =
  "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

// A one-pixel GIF, which img-src's data: admits.
const pixel = "data:image/gif;base64,R0lGODlhAQABAAAAACw=";

// Each element on a line of its own, so the line a violation names is known.
const pages: Record<string, { type: string; body: string }> = {
  "/clean": {
    type: "text/html",
    body: [
      "<!DOCTYPE html>",
      "<title>Clean</title>",
      '<script type="application/json" id="data">{"a": 1}</script>',
      '<script src="/clean.js"></script>',
      '<link rel="stylesheet" href="/clean.css">',
      `<img src="${pixel}" alt="">`,
      "<h1>Clean</h1>",
    ].join("\n"),
  },
  "/clean.js": { type: "text/javascript", body: "document.body;" },
  "/clean.css": { type: "text/css", body: "h1 { color: green; }" },
  // Styles, an image and a font, each written inline or loaded from another site.
  "/styled": {
    type: "text/html",
    body: [
      "<!DOCTYPE html>",
      "<title>Styled</title>",
      "<style>h1 { color: red; }</style>",
      '<h1 style="color: red">Styled</h1>',
      '<link rel="stylesheet" href="https://styles.invalid/page.css">',
      '<img src="https://images.invalid/picture.png" alt="">',
      '<link rel="stylesheet" href="/font.css">',
      "<p>Text</p>",
    ].join("\n"),
  },
  "/font.css": {
    type: "text/css",
    body: '@font-face { font-family: Remote; src: url("https://fonts.invalid/remote.woff2"); } p { font-family: Remote; }',
  },
  "/dirty": {
    type: "text/html",
    body: [
      "<!DOCTYPE html>",
      "<title>Dirty</title>",
      "<script>document.title = 'Ran';</script>",
      '<button onclick="1">Button</button>',
      '<script src="/eval.js"></script>',
      "<h1>Dirty</h1>",
    ].join("\n"),
  },
  "/eval.js": { type: "text/javascript", body: "try { eval('1'); } catch {}" },
  // Refuses its eval only when the button is pressed, so a test can close the page straight after.
  "/on-press": {
    type: "text/html",
    body: [
      "<!DOCTYPE html>",
      "<title>On press</title>",
      '<button>Press</button>',
      '<script src="/on-press.js"></script>',
    ].join("\n"),
  },
  "/on-press.js": {
    type: "text/javascript",
    body: 'document.querySelector("button").addEventListener("click", () => { try { eval("1"); } catch {} });',
  },
  // The same button, whose code refuses nothing.
  "/on-press-clean": {
    type: "text/html",
    body: [
      "<!DOCTYPE html>",
      "<title>On press</title>",
      '<button>Press</button>',
      '<script src="/on-press-clean.js"></script>',
    ].join("\n"),
  },
  "/on-press-clean.js": {
    type: "text/javascript",
    body: 'document.querySelector("button").addEventListener("click", () => { document.title = "Pressed"; });',
  },
};

async function serve(): Promise<{ port: number; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    const page = pages[req.url ?? ""];
    res.setHeader("Content-Security-Policy", policy);
    if (!page) {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.setHeader("Content-Type", page.type);
    res.end(page.body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

const test = watched.extend<object, { watchedOrigin: string; otherPort: number }>({
  watchedOrigin: [
    async ({}, use) => {
      const server = await serve();
      await use(`http://127.0.0.1:${server.port}`);
      await server.close();
    },
    { scope: "worker" },
  ],
  // Answers as http://127.0.0.1:<port> and as http://localhost:<port>, two origins neither watched.
  otherPort: [
    async ({}, use) => {
      const server = await serve();
      await use(server.port);
      await server.close();
    },
    { scope: "worker" },
  ],
  cspWatchedOrigins: [async ({ watchedOrigin }, use) => use([watchedOrigin]), { scope: "worker" }],
});

test("a page of a watched origin whose scripts are files, and whose data is a JSON block, passes", async ({ page, watchedOrigin }) => {
  await page.goto(`${watchedOrigin}/clean`);
  await expect(page.getByRole("heading", { name: "Clean" })).toBeVisible();
});

test("a page of a watched origin that runs inline code fails the test", async ({ page, watchedOrigin }) => {
  test.fail();
  await page.goto(`${watchedOrigin}/dirty`);
  await expect(page.getByRole("heading", { name: "Dirty" })).toBeVisible();
});

test("a page of a watched origin that styles itself inline, or loads styles, images or fonts from elsewhere, fails the test", async ({ page, watchedOrigin }) => {
  test.fail();
  await page.goto(`${watchedOrigin}/styled`);
  await expect(page.getByRole("heading", { name: "Styled" })).toBeVisible();
});

test("a page of a watched origin in a context the test made fails the test", async ({ browser, watchedOrigin }) => {
  test.fail();
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(`${watchedOrigin}/dirty`);
  await expect(page.getByRole("heading", { name: "Dirty" })).toBeVisible();
  await context.close();
});

test("a page of an origin not watched may run inline code", async ({ page, browser, otherPort }) => {
  await page.goto(`http://127.0.0.1:${otherPort}/dirty`);
  await expect(page.getByRole("heading", { name: "Dirty" })).toBeVisible();
  const context = await browser.newContext();
  const other = await context.newPage();
  await other.goto(`http://localhost:${otherPort}/dirty`);
  await expect(other.getByRole("heading", { name: "Dirty" })).toBeVisible();
  await context.close();
});

test("the watcher names the page, the directive and what was blocked, on its origins only", async ({ browser, otherPort }) => {
  const origin = `http://127.0.0.1:${otherPort}`;
  const watcher = new CspViolationWatcher([origin]);
  const context = await browser.newContext();
  await watcher.watch(context);
  const page = await context.newPage();

  await page.goto(`${origin}/clean`);
  await expect(page.getByRole("heading", { name: "Clean" })).toBeVisible();
  // Every page of the context is watched, the second as well as the first, and after a navigation.
  const second = await context.newPage();
  await second.goto(`http://localhost:${otherPort}/dirty`);
  await expect(second.getByRole("heading", { name: "Dirty" })).toBeVisible();
  await page.goto(`${origin}/dirty`);
  await expect(page.getByRole("heading", { name: "Dirty" })).toBeVisible();

  const expected = [
    `${origin}/dirty: script-src blocked eval, at ${origin}/eval.js:1`,
    // Chromium gives no place for an attribute's code.
    `${origin}/dirty: script-src-attr blocked inline`,
    `${origin}/dirty: script-src-elem blocked inline, at ${origin}/dirty:3`,
  ];
  await expect.poll(() => [...watcher.violations()].sort()).toEqual(expected);
  // The failure lists them.
  let failure = "";
  try {
    watcher.expectNone();
  } catch (error) {
    failure = String(error);
  }
  for (const line of expected) expect(failure).toContain(line);
  await context.close();
});

// The servers' policy refuses a <style> element, a style attribute, and a stylesheet, an image or a
// font from another site, and the watcher names each, so a page that needs one fails its test.
test("the watcher names each style, image and font the policy refuses", async ({ browser, otherPort }) => {
  const origin = `http://127.0.0.1:${otherPort}`;
  const watcher = new CspViolationWatcher([origin]);
  const context = await browser.newContext();
  await watcher.watch(context);
  const page = await context.newPage();

  await page.goto(`${origin}/styled`);
  await expect(page.getByRole("heading", { name: "Styled" })).toBeVisible();

  // Where the browser says the refused code or address was named is its own to give.
  const refused = () => [...watcher.violations()].map((line) => line.replace(/, at .*$/, "")).sort();
  await expect
    .poll(refused)
    .toEqual([
      `${origin}/styled: font-src blocked https://fonts.invalid/remote.woff2`,
      `${origin}/styled: img-src blocked https://images.invalid/picture.png`,
      `${origin}/styled: style-src-attr blocked inline`,
      `${origin}/styled: style-src-elem blocked https://styles.invalid/page.css`,
      `${origin}/styled: style-src-elem blocked inline`,
    ]);
  await context.close();
});

// A failed WebKit test leaves out the <style> element Playwright's screenshot adds (expectNone), and
// must leave out nothing else. WebKit is started here because only it names no place for that element.
test("a failed WebKit test leaves out the screenshot's style element alone", async ({ otherPort }) => {
  const origin = `http://127.0.0.1:${otherPort}`;
  const watcher = new CspViolationWatcher([origin]);
  const browser = await webkit.launch();
  try {
    const context = await browser.newContext();
    await watcher.watch(context);
    const page = await context.newPage();
    await page.goto(`${origin}/styled`);
    await expect.poll(() => watcher.violations().length).toBe(5);

    expect(() => watcher.expectNone()).toThrow(`${origin}/styled: style-src-elem blocked inline`);
    let report = "";
    try {
      watcher.expectNone({ screenshotInWebKit: true });
    } catch (error) {
      report = String(error);
    }
    for (const kept of [
      "font-src blocked https://fonts.invalid/remote.woff2",
      "img-src blocked https://images.invalid/picture.png",
      "style-src-attr blocked inline",
      "style-src-elem blocked https://styles.invalid/page.css",
    ]) {
      expect(report).toContain(`${origin}/styled: ${kept}`);
    }
    expect(report).not.toContain("style-src-elem blocked inline");
  } finally {
    await browser.close();
  }
});

// A test or a helper that closes its context or a page as soon as it is done must not lose a
// violation the page has fired but not yet handed over: closing a watched context or page hands it
// over first. Each test closes straight after the press, with nothing between that would let it
// arrive.
test.describe("closing straight after a violation", () => {
  async function pressed(browser: Browser, origin: string, path: string) {
    const watcher = new CspViolationWatcher([origin]);
    const context = await browser.newContext();
    await watcher.watch(context);
    const page = await context.newPage();
    await page.goto(`${origin}${path}`);
    await page.getByRole("button", { name: "Press" }).click();
    return { watcher, context, page };
  }

  function failureOf(watcher: CspViolationWatcher): string {
    try {
      watcher.expectNone();
    } catch (error) {
      return String(error);
    }
    return "";
  }

  test("the context still counts it", async ({ browser, otherPort }) => {
    const origin = `http://127.0.0.1:${otherPort}`;
    const { watcher, context } = await pressed(browser, origin, "/on-press");
    await context.close();
    const expected = `${origin}/on-press: script-src blocked eval, at ${origin}/on-press.js:1`;
    expect([...watcher.violations()]).toEqual([expected]);
    expect(failureOf(watcher)).toContain(expected);
  });

  test("the page still counts it", async ({ browser, otherPort }) => {
    const origin = `http://127.0.0.1:${otherPort}`;
    const { watcher, context, page } = await pressed(browser, origin, "/on-press");
    await page.close();
    const expected = `${origin}/on-press: script-src blocked eval, at ${origin}/on-press.js:1`;
    expect([...watcher.violations()]).toEqual([expected]);
    expect(failureOf(watcher)).toContain(expected);
    await context.close();
  });

  test("a page that refused nothing counts nothing", async ({ browser, otherPort }) => {
    const origin = `http://127.0.0.1:${otherPort}`;
    const { watcher, context, page } = await pressed(browser, origin, "/on-press-clean");
    await page.close();
    await context.close();
    expect([...watcher.violations()]).toEqual([]);
    expect(failureOf(watcher)).toBe("");
  });
});

// A context that runs no script runs no listener either, and its pages never answer the watcher's
// settle, so closing one or its pages, or ending the test with one open, must not wait on them.
test("a context that runs no script closes at once", async ({ browser, watchedOrigin }) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(`${watchedOrigin}/clean`);
  await expect(page.getByRole("heading", { name: "Clean" })).toBeVisible();
  await page.close();
  const open = await context.newPage();
  await open.goto(`${watchedOrigin}/clean`);
  await context.close();
});

test.describe("a test whose own context runs no script", () => {
  test.use({ javaScriptEnabled: false });

  test("ends at once with its page open", async ({ page, watchedOrigin }) => {
    await page.goto(`${watchedOrigin}/clean`);
    await expect(page.getByRole("heading", { name: "Clean" })).toBeVisible();
  });
});
