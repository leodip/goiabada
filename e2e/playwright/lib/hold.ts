// Helpers that hold a console page's end or one of its deferred scripts back inside the browser,
// without a forward proxy, so tests work over HTTPS and keep the CSP watcher quiet (#995).
import type { Page } from "@playwright/test";

export type Hold = { release: () => void };

const holdPageEndScript = "/static/e2e-hold-page-end.js";

// Holds the end of the page back from the browser's HTML parser: the first matching GET document
// response is fulfilled with a parser-blocking script of the console's own origin inserted straight
// before </body>, and that script's answer is held until release(). Until then document.readyState
// stays "loading" and deferred scripts have not run, matching bytes that have not arrived yet.
export async function holdPageEnd(page: Page, pagePath: RegExp): Promise<Hold> {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  let once = true;
  await page.route(
    (url) => pagePath.test(url.pathname),
    async (route) => {
      if (route.request().method() !== "GET" || route.request().resourceType() !== "document") return route.fallback();
      const response = await route.fetch();
      let body = await response.text();
      if (once) {
        once = false; // the first drawing only: what a save answers with arrives whole
        if (!body.includes("</body>")) throw new Error(`holdPageEnd: ${route.request().url()} has no </body>`);
        body = body.replace("</body>", `<script src="${holdPageEndScript}"></script></body>`);
      }
      await route.fulfill({ response, body });
    },
  );
  await page.route(
    (url) => url.pathname === holdPageEndScript,
    async (route) => {
      await released;
      await route.fulfill({ contentType: "text/javascript", body: "" });
    },
  );
  return { release };
}

// Holds one of the console's own static scripts at the network until release(): the HTML page
// arrives whole (document.readyState reaches "interactive") while deferred scripts wait for it.
// Pass the path under /static/, such as "utils.js" or "pages/client-uri-list.js".
export async function holdScript(page: Page, name: string): Promise<Hold> {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  let once = true;
  const scriptPath = `/static/${name}`;
  await page.route(
    (url) => url.pathname === scriptPath,
    async (route) => {
      const response = await route.fetch();
      if (once) {
        once = false;
        await released;
      }
      await route.fulfill({ response });
    },
  );
  return { release };
}
