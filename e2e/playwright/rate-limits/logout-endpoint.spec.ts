// The logout endpoint's POST rate limiter (#948 decision 5): one client address may make 120
// POST /auth/logout requests a minute, every POST reaching the route counted (with a hint or
// without), because a hinted POST that validates parks a row in parked_requests. Past it the
// browser gets 429 Too Many Requests with Retry-After and the "Too many attempts" page. A
// cross-site POST without a hint is still refused 403 by the origin check before the route and is
// not counted, and GET /auth/logout is never limited.
import type { Response } from "@playwright/test";
import { env } from "../lib/environment";
import { expect, test } from "../lib/rate-limits";
import { emptyBrowser } from "../lib/rfc6749";

const logoutEndpoint = `${env.authUrl}/auth/logout`;
// The POST requests one address may make to /auth/logout in a minute.
const budget = 120;
const windowMs = 60_000;
// The limiter's window slides by weighing the previous minute's count linearly down to zero across
// the new minute. Over any span of elapsedMs, even across one or more rollovers, a correct limiter
// can admit at most budget + budget * (elapsedMs / windowMs) + 0.5 requests (round(rate) + 1 <=
// budget); + 1 absorbs the 0.5 rounding margin and sub-millisecond clock skew. Nothing brings the
// refusal forward: the test starts with the budget whole.
const maxAdmittedFor = (elapsedMs: number) =>
  budget + Math.ceil((budget * Math.max(0, elapsedMs)) / windowMs) + 1;
// A page on another site, which posts to /auth/logout as a client's own page would.
const clientPage = "https://client.example/sign-out";
const clientOrigin = "https://client.example";

test("POST /auth/logout refuses one address past 120 requests a minute while cross-site hintless POSTs stay 403 and GET stays open", async ({
  browser,
}) => {
  const anonymous = await emptyBrowser(browser);

  try {
    // Cross-site POSTs without an id_token_hint are refused 403 by the CSRF origin check ahead of
    // the route and spend none of the logout budget.
    for (let i = 0; i < 5; i++) {
      const answer = await anonymous.request.post(logoutEndpoint, {
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: clientOrigin,
          "Sec-Fetch-Site": "cross-site",
        },
        data: "",
        failOnStatusCode: false,
        maxRedirects: 0,
      });
      expect(answer.status(), "a cross-site POST without a hint is refused 403").toBe(403);
    }

    // Spend the budget with cross-site hinted POSTs (whose invalid hint is answered 303 without
    // parking, yet still counted by the limiter). Eight at a time, so the burst lands within the
    // minute.
    const burstStartedAt = performance.now();
    let admitted = 0;
    let refused = false;
    let elapsedMs = 0;
    while (!refused && admitted <= maxAdmittedFor(elapsedMs) && elapsedMs < windowMs) {
      const statuses = await Promise.all(
        Array.from({ length: 8 }, async () => {
          const answer = await anonymous.request.post(logoutEndpoint, {
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
              Origin: clientOrigin,
              "Sec-Fetch-Site": "cross-site",
            },
            data: "id_token_hint=not-a-jwt",
            failOnStatusCode: false,
            maxRedirects: 0,
          });
          return answer.status();
        }),
      );
      expect(statuses.filter((status) => status >= 500), `statuses ${statuses}`).toEqual([]);
      admitted += statuses.filter((status) => status !== 429).length;
      refused = statuses.includes(429);
      elapsedMs = performance.now() - burstStartedAt;
    }
    const upperBound = maxAdmittedFor(elapsedMs);
    expect(refused, "POST /auth/logout never refused the address").toBe(true);
    expect(admitted, "the whole budget was admitted before the refusal (the 403s spent none)").toBeGreaterThanOrEqual(budget);
    expect(
      admitted,
      `admitted ${admitted} over ${Math.round(elapsedMs)}ms, past the sliding-window upper bound ${upperBound}`,
    ).toBeLessThanOrEqual(upperBound);

    // A refusal holds nothing: the limiter weighs the previous minute's count less every second,
    // so each check below brings the address back to refusal before sending its own request.
    const spendUntilRefused = async () => {
      const startedAt = performance.now();
      let sent = 0;
      let spentElapsedMs = 0;
      while (sent <= maxAdmittedFor(spentElapsedMs) && spentElapsedMs < windowMs) {
        const answer = await anonymous.request.post(logoutEndpoint, {
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: clientOrigin,
            "Sec-Fetch-Site": "cross-site",
          },
          data: "id_token_hint=not-a-jwt",
          failOnStatusCode: false,
          maxRedirects: 0,
        });
        expect(answer.status(), "a hinted POST").toBeLessThan(500);
        if (answer.status() === 429) return;
        sent++;
        spentElapsedMs = performance.now() - startedAt;
      }
      throw new Error("POST /auth/logout never refused the address");
    };

    // A browser submitting a cross-site hinted form gets 429 with Retry-After and the "Too many
    // attempts" page, with no redirect to follow.
    await anonymous.route(clientPage, (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html",
        body: `<form method="post" action="${logoutEndpoint}">
          <input type="hidden" name="id_token_hint" value="not-a-jwt">
          <button type="submit">Sign out</button>
        </form>`,
      }),
    );
    const own = await anonymous.newPage();
    let posted = null as Response | null;
    await expect(async () => {
      if (own.url() !== clientPage) await own.goto(clientPage);
      await spendUntilRefused();
      const [answer] = await Promise.all([
        own.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/auth/logout"),
        own.getByRole("button", { name: "Sign out" }).click(),
      ]);
      posted = answer;
      expect(answer.status()).toBe(429);
    }).toPass({ timeout: 20_000 });
    expect(posted!.headers()["retry-after"]).toBe("60");
    expect(posted!.headers()["location"]).toBeUndefined();
    await expect(own.getByRole("heading", { name: "Too many attempts" })).toBeVisible();
    expect(new URL(own.url()).pathname, "the browser stays on the endpoint").toBe("/auth/logout");

    // While POST /auth/logout is refusing this address, a cross-site POST without a hint is still
    // answered 403 ahead of the route.
    await spendUntilRefused();
    const csrfRefused = await anonymous.request.post(logoutEndpoint, {
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: clientOrigin,
        "Sec-Fetch-Site": "cross-site",
      },
      data: "",
      failOnStatusCode: false,
      maxRedirects: 0,
    });
    expect(csrfRefused.status(), "cross-site POST without a hint is still 403 before the route").toBe(403);

    // And GET /auth/logout is unaffected even while POST /auth/logout is refusing this address.
    const getPage = await anonymous.newPage();
    await spendUntilRefused();
    const gotten = await getPage.goto(logoutEndpoint);
    expect(gotten?.status(), "GET /auth/logout is never rate-limited").toBe(200);
    await expect(getPage.getByText("Do you want to sign out?")).toBeVisible();

    // The refusal lapses as the window slides, within the minute its Retry-After names: once
    // admitted again, a hinted POST receives its 303 redirect.
    await expect
      .poll(
        async () => {
          const answer = await anonymous.request.post(logoutEndpoint, {
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
              Origin: clientOrigin,
              "Sec-Fetch-Site": "cross-site",
            },
            data: "id_token_hint=not-a-jwt",
            failOnStatusCode: false,
            maxRedirects: 0,
          });
          return answer.status();
        },
        {
          message: "POST /auth/logout is admitted again once the sliding window opens",
          intervals: [5_000],
          timeout: 90_000,
        },
      )
      .toBe(303);
  } finally {
    await anonymous.close();
  }
});
