// Right-to-left pages before a right-to-left language ships (#936 decision 1). No built-in language
// is read right to left until Arabic (#667), so no reader can reach such a page. A browser context
// that rewritesRightToLeft draws every page of the auth server and the admin console right to left
// anyway: each HTML answer of theirs that a tab loads reaches the browser with `dir="rtl"` in place
// of the `dir="ltr"` its <html> carries, so the page is right to left from its first byte. The text
// stays English, so a sentence's full stop lands on its left: that is English laid out right to
// left, not a defect. Only the layout is under test here; the direction the servers write, and the
// isolation of a sentence's values, are the Go tests'.
import type { BrowserContext, Route } from "@playwright/test";
import { env } from "./environment";

const servers = new Set([new URL(env.authUrl).origin, new URL(env.adminUrl).origin]);

// Rewrites, from now on, every page a tab of this context loads from the auth server or the admin
// console. Only a tab's own document is rewritten: a frame inside a page keeps the direction its
// server wrote, as the email template editor's preview frame, a document of its own written in the
// email's direction, must.
//
// Playwright routes a navigation's first request and none of the requests a redirect leads to, so
// a page reached through a redirect, as every page of a sign-in is, would arrive unrewritten. A
// redirect is therefore answered as a page of its own that sends the browser on to the redirect's
// address at once, with the redirect's cookies, and the browser asks for that address afresh, as a
// navigation this route sees. The server answers each request once, as it would the browser. Until
// that page has sent the browser on, the tab shows it, so a test waits for what the next page shows
// before reading it, as it does for any navigation; the address the tab names stays the redirect's
// own until then. Chromium and WebKit keep the page in the tab's history, so Back returns to it.
export async function rewriteRightToLeft(context: BrowserContext) {
  await context.route(fromTheServers, rightToLeft);
}

// Stops the rewrite; a page already drawn stays as it was. WebKit sends a request the route sees with
// no FormData body, as a picture's upload is sent, so a test stops the rewrite before a page's
// script sends a file.
export async function stopRewritingRightToLeft(context: BrowserContext) {
  await context.unroute(fromTheServers, rightToLeft);
}

function fromTheServers(url: URL) {
  return servers.has(url.origin);
}

async function rightToLeft(route: Route) {
  const request = route.request();
  if (!request.isNavigationRequest() || request.frame().parentFrame()) return route.fallback();
  const response = await route.fetch({ maxRedirects: 0 });
  const location = response.headers()["location"];
  if (response.status() >= 300 && response.status() < 400 && location) {
    return route.fulfill({
      response,
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: `<!DOCTYPE html><meta http-equiv="refresh" content="0; url=${attribute(location)}">`,
    });
  }
  if (!(response.headers()["content-type"] ?? "").startsWith("text/html")) return route.fulfill({ response });
  // Left as it came when its <html> writes no dir="ltr", so the check that reads the page's
  // direction fails on it rather than this rewrite hiding the omission.
  const page = await response.text();
  return route.fulfill({ response, body: page.replace(/(<html\b[^>]*\sdir=")ltr"/, '$1rtl"') });
}

// A value as an HTML attribute holds it, between double quotes.
function attribute(value: string) {
  return value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}
