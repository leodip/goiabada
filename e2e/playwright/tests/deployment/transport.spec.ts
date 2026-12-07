// Deployment transport edge: nginx terminates TLS as the docs' Reverse proxy page describes,
// redirects plain HTTP to HTTPS without issuing anything (RFC 6749 sections 1.6, 3.1, 3.2, 10.9),
// accepts TLS 1.2 and 1.3 while refusing retired TLS 1.0 and 1.1 (RFC 8996), and delivers
// Strict-Transport-Security and the baseline security headers on CORS preflights over HTTPS
// (RFC 6797 section 7.1, #715).
import { connect } from "node:tls";
import { clientUrl, grantClientPermission, readClientSecret } from "../../lib/admin-console";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { basicAuth, codeRequest, readAnswer, tokenEndpoint } from "../../lib/rfc6749";

const authHost = new URL(env.authUrl).hostname;
const plainHttp = (path: string) => `http://${authHost}${path}`;

const contentSecurityPolicy =
  "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

test("over plain HTTP the endpoints only redirect to HTTPS, and nothing is issued", async ({ page, clients, request }) => {
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, client.id, "authserver", "manage-account");
  const secret = await readClientSecret(page, client.id);

  const authorize = await request.get(plainHttp(`/auth/authorize?${new URLSearchParams(codeRequest(client.identifier).params)}`), {
    failOnStatusCode: false,
    maxRedirects: 0,
  });
  expect([301, 302, 307, 308]).toContain(authorize.status());
  expect(authorize.headers()["location"]).toMatch(new RegExp(`^https://${authHost}/auth/authorize\\?`));

  const token = await readAnswer(
    await request.post(plainHttp("/auth/token"), {
      form: { grant_type: "client_credentials", scope: "authserver:manage-account" },
      headers: { Authorization: basicAuth(client.identifier, secret) },
      failOnStatusCode: false,
      maxRedirects: 0,
    }),
  );
  expect([301, 302, 307, 308]).toContain(token.status);
  expect(token.text).not.toContain("access_token");
});

// The protocol a TLS handshake with the auth server settles on when the client offers only version, or
// the error it ends in. The client's own floor is lowered so that it can offer TLS 1.0 and 1.1 at all,
// leaving any refusal to the server.
function handshake(version: "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3"): Promise<string> {
  return new Promise((resolve) => {
    const socket = connect({ host: authHost, port: 443, servername: authHost, minVersion: version, maxVersion: version, ciphers: "DEFAULT@SECLEVEL=0" }, () => {
      resolve(socket.getProtocol() ?? "none");
      socket.end();
    });
    socket.on("error", (error: NodeJS.ErrnoException) => resolve(`error ${error.code ?? error.message}`));
  });
}

test("TLS 1.2 and 1.3 are accepted, TLS 1.0 and 1.1 refused (RFC 8996)", async () => {
  expect(await handshake("TLSv1.2")).toBe("TLSv1.2");
  expect(await handshake("TLSv1.3")).toBe("TLSv1.3");
  for (const retired of ["TLSv1", "TLSv1.1"] as const) {
    // Refused by the server's protocol_version alert, not by this client failing to offer it.
    expect(await handshake(retired), `${retired} refused`).toBe("error ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION");
  }
});

test("a CORS preflight to the token endpoint carries Strict-Transport-Security and the baseline security headers over HTTPS, granted or refused (RFC 6797 section 7.1, #715)", async ({
  page,
  clients,
  request,
}) => {
  const client = await clients.create();
  const registered = `https://${client.identifier}.example.com`;
  await page.goto(clientUrl(client.id, "web-origins"));
  await page.locator("#webOrigin").fill(registered);
  await page.locator("#addOriginBtn").click();
  await page.locator("#btnSave").click();
  await expect(page.getByText("Web origins saved.")).toBeVisible();
  expect(new URL(tokenEndpoint).protocol, "the preflight crosses the deployment's HTTPS edge").toBe("https:");

  for (const [origin, allowed] of [
    [registered, registered],
    ["https://elsewhere.example", undefined],
  ] as const) {
    await test.step(origin, async () => {
      const response = await request.fetch(tokenEndpoint, {
        method: "OPTIONS",
        headers: { Origin: origin, "Access-Control-Request-Method": "POST" },
        failOnStatusCode: false,
        maxRedirects: 0,
      });
      expect(response.status()).toBe(200);
      const headers = response.headers();
      expect(headers["access-control-allow-origin"]).toBe(allowed);
      expect(headers["strict-transport-security"]).toBe("max-age=31536000; includeSubDomains");
      expect(headers["x-frame-options"]).toBe("DENY");
      expect(headers["content-security-policy"]).toBe(contentSecurityPolicy);
      expect(headers["x-content-type-options"]).toBe("nosniff");
      expect(headers["referrer-policy"]).toBe("same-origin");
    });
  }
});
