// A Content-Security-Policy violation on a page of the auth server or the admin console fails the
// test. Both servers send script-src 'self' (with object-src and base-uri 'none'), so a page that
// carried an inline script, an on… attribute, a javascript: URL or an eval would have that code
// refused by the browser, and the page would break, perhaps in no way a test asserts. They send
// style-src, img-src and font-src 'self' too, img-src with data:, and the console's three with the
// auth server's origin, so a <style> element, a style attribute, or a stylesheet, image or font
// from any other site is refused the same way.
//
// The watcher listens for the securitypolicyviolation event in every page of a browser context, not
// for console messages: a caught eval fires the event and logs nothing. Pages of other origins, the
// test app's and Mailpit's, are not under the servers' policy and are not watched.
//
// lib/fixtures.ts names the two origins. The test object here watches the test's own context and
// every context made with browser.newContext() during the test, by a test or by a helper.
import { randomBytes } from "node:crypto";
import { test as base, expect, type Browser, type BrowserContext, type Page } from "@playwright/test";

// What the page's event says, as the page hands it over.
interface Report {
  documentURI: string;
  effectiveDirective: string;
  blockedURI: string;
  sourceFile: string;
  lineNumber: number;
}

export class CspViolationWatcher {
  private readonly origins: ReadonlySet<string>;
  // A name of its own, so two watchers can watch one context.
  private readonly binding = `__cspViolation_${randomBytes(6).toString("hex")}`;
  private readonly watched = new Set<BrowserContext>();
  // Contexts being closed, their pages already settled: what they report from then on is Playwright's.
  private readonly closing = new WeakSet<BrowserContext>();
  private readonly found: string[] = [];

  // origins: such as https://e2e-auth.goiabada.dev, as URL.origin spells them.
  constructor(origins: readonly string[]) {
    this.origins = new Set(origins);
  }

  // Watches every page the context has from now on, in every frame, across navigations. Closing the
  // context or one of its pages, by a test or a helper, first lets its pages hand over what they
  // have queued, as settle() does: a closed page's queued violation is lost. What a page reports
  // after that, while the context closes, is not counted: under the suite's screenshot option
  // Playwright then screenshots each page, and in WebKit that adds a <style> element to the page
  // (to restart its animations), which the servers' style-src refuses. The pages still open when a
  // test fails are screenshotted at once, before their context closes: see expectNone.
  //
  // javaScriptEnabled: as the context was made. A context that runs no script runs no listener and
  // refuses no script, so it has nothing to report, and its pages never answer an evaluate: it is
  // left unwatched, or settling it would wait for ever.
  async watch(context: BrowserContext, { javaScriptEnabled = true }: { javaScriptEnabled?: boolean } = {}): Promise<void> {
    if (!javaScriptEnabled || this.watched.has(context)) return;
    this.watched.add(context);
    context.on("close", () => this.watched.delete(context));
    const closeContext = context.close.bind(context);
    context.close = async (options) => {
      await settlePages(context.pages());
      this.closing.add(context);
      return closeContext(options);
    };
    for (const page of context.pages()) settleBeforeClose(page);
    context.on("page", settleBeforeClose);
    await context.exposeBinding(this.binding, (source, report: Report) => {
      if (!this.closing.has(source.context)) this.record(report);
    });
    await context.addInitScript((binding: string) => {
      document.addEventListener("securitypolicyviolation", (event) => {
        const report = (window as unknown as Record<string, (report: unknown) => void>)[binding];
        void report({
          documentURI: event.documentURI,
          effectiveDirective: event.effectiveDirective,
          blockedURI: event.blockedURI,
          sourceFile: event.sourceFile,
          lineNumber: event.lineNumber,
        });
      });
    }, this.binding);
  }

  private record(report: Report): void {
    let origin: string;
    try {
      origin = new URL(report.documentURI).origin;
    } catch {
      return;
    }
    if (!this.origins.has(origin)) return;
    const where = report.sourceFile ? `, at ${report.sourceFile}:${report.lineNumber}` : "";
    this.found.push(`${report.documentURI}: ${report.effectiveDirective} blocked ${report.blockedURI}${where}`);
  }

  // One line per violation on a watched origin: the page, the directive and what it blocked (inline,
  // eval, or the address of what was refused), then where the code was.
  violations(): readonly string[] {
    return this.found;
  }

  // Lets each open page of the contexts still watched run what it has queued, so a violation its
  // page has fired but not yet handed over is counted.
  async settle(): Promise<void> {
    await settlePages([...this.watched].flatMap((context) => context.pages()));
  }

  // screenshotInWebKit: whether Playwright has just screenshotted the pages still open in WebKit, as it
  // does when a test fails. The <style> element that adds (see watch) is reported exactly as one the
  // server sent would be, so neither counts then: a page's own still fails in Chromium, which runs
  // every spec, and in a test that passes.
  expectNone({ screenshotInWebKit = false } = {}): void {
    const found = screenshotInWebKit ? this.found.filter((line) => !line.endsWith(": style-src-elem blocked inline")) : this.found;
    expect(found, "pages of the auth server or the admin console reported Content-Security-Policy violations").toEqual([]);
  }
}

// Lets each page run what it has queued: a violation fired before is handed over to the binding
// before the page answers. A page already closing or closed has nothing left to hand over.
async function settlePages(pages: readonly Page[]): Promise<void> {
  await Promise.all(
    pages.map((page) => page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 0))).catch(() => undefined)),
  );
}

// Closing the page first settles it. Two watchers of one context each wrap it, which settles twice.
function settleBeforeClose(page: Page): void {
  const closePage = page.close.bind(page);
  page.close = async (options) => {
    await settlePages([page]);
    return closePage(options);
  };
}

// Watches each context browser.newContext() makes until the returned function is called. Playwright's
// own context fixture makes the test's context through it as well. javaScriptEnabled: the test's
// option, which Playwright applies to every context the test makes without passing it in the options.
function watchNewContexts(browser: Browser, watcher: CspViolationWatcher, javaScriptEnabled: boolean): () => void {
  const newContext = browser.newContext;
  browser.newContext = async (options) => {
    const context = await newContext.call(browser, options);
    await watcher.watch(context, { javaScriptEnabled: options?.javaScriptEnabled ?? javaScriptEnabled });
    return context;
  };
  return () => {
    browser.newContext = newContext;
  };
}

export const test = base.extend<{ cspWatcher: CspViolationWatcher }, { cspWatchedOrigins: string[] }>({
  // The origins whose pages must report no violation: none unless a test object says.
  cspWatchedOrigins: [[], { option: true, scope: "worker" }],
  cspWatcher: [
    async ({ browser, browserName, cspWatchedOrigins, javaScriptEnabled }, use, testInfo) => {
      const watcher = new CspViolationWatcher(cspWatchedOrigins);
      const stop = watchNewContexts(browser, watcher, javaScriptEnabled);
      try {
        await use(watcher);
      } finally {
        stop();
      }
      // The contexts a test made and left open.
      await watcher.settle();
      watcher.expectNone({ screenshotInWebKit: browserName === "webkit" && testInfo.status !== testInfo.expectedStatus });
    },
    { auto: true },
  ],
  // The test's own context: Playwright makes it through browser.newContext(), which the watcher
  // already watches; watched here as well, whatever order the two fixtures are set up in.
  context: async ({ context, cspWatcher, javaScriptEnabled }, use) => {
    await cspWatcher.watch(context, { javaScriptEnabled });
    await use(context);
    await cspWatcher.settle();
  },
});

export { expect };
