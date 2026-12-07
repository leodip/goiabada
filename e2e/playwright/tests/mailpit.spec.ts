// The suite's mail wait (lib/mailpit.ts), against a Mailpit of its own: a server on this machine whose
// every read answers, hangs or drops the connection as the test scripts it, as reads through a tunnel
// whose connection died do. Needs no environment.
import http from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test as base } from "@playwright/test";
import { defaultMailWaitMs, defaultReadTimeoutMs, mailTo, waitForMail, waitForSubject } from "../lib/mailpit";

// One read's answer: JSON with a status, given after a delay of after milliseconds if set, no answer at
// all, or the connection closed under it.
type Reply = { status: number; body: unknown; after?: number };
type Answer = Reply | "hang" | "drop";

// What the stub was asked: each search's query, when it arrived, and each message's ID, in order.
interface Asked {
  searches: string[];
  searchTimes: number[];
  messages: string[];
}

const address = "someone@example.com";
const found = (...messages: { ID: string; Subject: string }[]): Reply => ({ status: 200, body: { messages } });
const message = (subject: string): Reply => ({ status: 200, body: { Subject: subject, Text: `${subject} text`, HTML: "" } });

// Starts a stub Mailpit and points the mail wait at it, for the test. Each read takes the next answer
// of its kind, and the last answer repeats.
const test = base.extend<{ mailpit: (searches: Answer[], messages?: Answer[]) => Promise<Asked> }>({
  mailpit: async ({}, use) => {
    const servers: http.Server[] = [];
    // A worker runs one test at a time, so the address e2e/test.sh set is put back before the next.
    const before = process.env.E2E_MAILPIT_URL;
    await use(async (searches, messages = [message("unused")]) => {
      const asked: Asked = { searches: [], searchTimes: [], messages: [] };
      const next = (queue: Answer[]) => (queue.length > 1 ? queue.shift()! : queue[0]);
      const server = http.createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://stub");
        let answer: Answer = { status: 404, body: {} };
        if (url.pathname === "/api/v1/search") {
          asked.searches.push(url.searchParams.get("query") ?? "");
          asked.searchTimes.push(Date.now());
          answer = next(searches);
        } else if (url.pathname.startsWith("/api/v1/message/")) {
          asked.messages.push(url.pathname.slice("/api/v1/message/".length));
          answer = next(messages);
        }
        if (answer === "hang") return;
        if (answer === "drop") {
          req.socket.destroy();
          return;
        }
        const reply = answer;
        setTimeout(() => {
          res.writeHead(reply.status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(reply.body));
        }, reply.after ?? 0);
      });
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      servers.push(server);
      process.env.E2E_MAILPIT_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      return asked;
    });
    if (before === undefined) delete process.env.E2E_MAILPIT_URL;
    else process.env.E2E_MAILPIT_URL = before;
    for (const server of servers) {
      // A hung read holds its connection open, and close waits for every connection.
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  },
});

test("a search and a message read that get no answer, or lose their connection, are read again, and the wait returns the message", async ({
  mailpit,
  request,
}) => {
  const asked = await mailpit(["hang", "drop", found(), found({ ID: "m1", Subject: "Welcome" })], ["hang", message("Welcome")]);
  const started = Date.now();

  const mail = await waitForMail(request, address, 1, { waitMs: 3_000, readTimeoutMs: 250 });

  expect(mail).toEqual({ id: "m1", subject: "Welcome", text: "Welcome text", html: "" });
  // The four scripted searches, and one more after the message's first read went unanswered: each try
  // starts from the search.
  expect(asked.searches).toEqual(Array(5).fill(`to:"${address}"`));
  expect(asked.messages).toEqual(["m1", "m1"]);
  // Two reads of 250ms went unanswered; neither took the whole 3-second wait with it.
  expect(Date.now() - started).toBeLessThan(2_800);
});

test("a wait whose reads Mailpit never answers ends after its window, saying its last read failed", async ({ mailpit, request }) => {
  const asked = await mailpit(["hang"]);
  const started = Date.now();

  const error = await waitForMail(request, address, 1, { waitMs: 2_000, readTimeoutMs: 700 }).catch((e: Error) => e);

  expect(error).toBeInstanceOf(Error);
  expect((error as Error).message).toMatch(
    /^mail to someone@example\.com: not found within 2s\. The last read failed: Mailpit at http:\/\/127\.0\.0\.1:\d+ did not answer \/api\/v1\/search: .*Timeout 700ms exceeded/,
  );
  // Two 700ms hung reads plus the 100ms pause take ~1.5s; a third starts only if more than the
  // 200ms backoff remains before the 2s deadline, so scheduler delay can legitimately finish after
  // two reads without reaching 2s, while a fourth read can never start before the deadline.
  expect(asked.searches.length).toBeGreaterThanOrEqual(2);
  expect(asked.searches.length).toBeLessThanOrEqual(3);
  for (const at of asked.searchTimes) expect(at - started).toBeLessThan(2_050);
  // At most the last read, started before the window was up, runs past it.
  expect(Date.now() - started).toBeLessThan(3_200);
});

test("a wait that Mailpit answers without the message ends after its window, naming what Mailpit holds for the address", async ({
  mailpit,
  request,
}) => {
  await mailpit(["drop", found({ ID: "m1", Subject: "Welcome" })]);

  const error = await waitForMail(request, address, 2, { waitMs: 1_000 }).catch((e: Error) => e);

  expect((error as Error).message).toBe(
    'message 2 to someone@example.com: not found within 1s. Mailpit answered, holding 1 ("Welcome") for the address',
  );
});

// Three dropped searches, and the pauses after them (100ms, 200ms, 400ms), take a wait some 700ms in,
// with the next pause at 800ms.
const threeDropped: Answer[] = ["drop", "drop", "drop"];

test("no search starts once the wait is up, even when the one before answered with less than a pause left", async ({
  mailpit,
  request,
}) => {
  // The fourth search answers some 700ms into a 1.2s wait, leaving ~500ms against an 800ms pause, so
  // the wait ends without sleeping into the deadline (#931) or starting a fifth search.
  const asked = await mailpit([...threeDropped, found()]);
  const started = Date.now();

  const error = await waitForMail(request, address, 1, { waitMs: 1_200 }).catch((e: Error) => e);

  expect((error as Error).message).toBe("mail to someone@example.com: not found within 1.2s. Mailpit answered, holding no message for the address");
  expect(asked.searches).toHaveLength(4);
  expect(Date.now() - started).toBeLessThan(1_100);
});

test("a search that lists the message only after the wait is up ends the wait without reading the message, saying so", async ({
  mailpit,
  request,
}) => {
  // The fourth search starts some 700ms into a 1s wait and answers 500ms later.
  const asked = await mailpit([...threeDropped, { ...found({ ID: "m1", Subject: "Welcome" }), after: 500 }], [message("Welcome")]);

  const error = await waitForMail(request, address, 1, { waitMs: 1_000, readTimeoutMs: 1_000 }).catch((e: Error) => e);

  expect((error as Error).message).toBe(
    "mail to someone@example.com: not found within 1s. The search that listed it answered after the wait was over",
  );
  expect(asked.searches).toHaveLength(4);
  expect(asked.messages).toEqual([]);
});

test("waitForMail counts from the oldest message, and waitForSubject takes the newest with the subject", async ({ mailpit, request }) => {
  // The helper's own defaults stay 30 seconds for a wait and 5 seconds for one read.
  expect(defaultMailWaitMs).toBe(30_000);
  expect(defaultReadTimeoutMs).toBe(5_000);
  // Newest first, as Mailpit lists them.
  const listed = found({ ID: "m3", Subject: "Reset" }, { ID: "m2", Subject: "Welcome" }, { ID: "m1", Subject: "Welcome" });
  const asked = await mailpit([listed], [message("Welcome"), message("Welcome"), message("Reset")]);

  expect((await waitForMail(request, address)).id).toBe("m1");
  expect((await waitForSubject(request, address, "Welcome")).id).toBe("m2");
  expect((await waitForMail(request, address, 3)).id).toBe("m3");
  expect(asked.messages).toEqual(["m1", "m2", "m3"]);
});

test("mailTo reads once: a read Mailpit does not answer fails within its read timeout, saying so", async ({ mailpit, request }) => {
  await mailpit(["hang"]);
  const started = Date.now();

  await expect(mailTo(request, address, { readTimeoutMs: 300 })).rejects.toThrow(
    /^Mailpit at http:\/\/127\.0\.0\.1:\d+ did not answer \/api\/v1\/search: /,
  );
  expect(Date.now() - started).toBeLessThan(1_500);
});
