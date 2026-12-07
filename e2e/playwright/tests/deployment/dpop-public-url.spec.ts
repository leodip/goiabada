// DPoP htu behind the reverse proxy (RFC 9449 sections 4.3 and 7.1): CI's integration tier runs
// with the public base URL equal to the internal one, so only the real deployment shows that the
// auth server checks DPoP proofs against its public HTTPS address rather than its internal
// container address, the nginx upstream hop, or another host — both at the token endpoint and at a
// protected resource. The rest of the DPoP validation matrix is in the Go tiers.
import { grantClientPermission, readClientSecret } from "../../lib/admin-console";
import { dpopKey, dpopProof, expectBoundTokenResponse, nonceOf, postTokenWithDPoP } from "../../lib/dpop";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { basicAuth, expectTokenError, postToken, tokenEndpoint } from "../../lib/rfc6749";
import { passwordGrantClient } from "../../lib/test-clients";

const userinfoUrl = `${env.authUrl}/userinfo`;

test("htu names the public URL at the token endpoint: a proof naming the internal URL, or another host, is invalid_dpop_proof (RFC 9449 section 4.3)", async ({
  page,
  clients,
  resources,
  request,
}) => {
  const resource = await resources.create({ permissions: ["read"] });
  const client = await clients.create({ authorizationCode: false, clientCredentials: true });
  await grantClientPermission(page, client.id, resource.identifier, "read");
  const basic = { Authorization: basicAuth(client.identifier, await readClientSecret(page, client.id)) };
  const body = { grant_type: "client_credentials", scope: `${resource.identifier}:read` };

  const key = dpopKey();
  const nonce = nonceOf(await postToken(request, body, { headers: { ...basic, DPoP: dpopProof(key) } }));

  for (const htu of [
    // The setup wizard's internal URL, which the admin console reaches the auth server at.
    "http://goiabada-authserver:9090/auth/token",
    // The address nginx proxies to.
    "http://127.0.0.1:9090/auth/token",
    `${new URL(env.adminUrl).origin}/auth/token`,
  ]) {
    await test.step(htu, async () => {
      const refused = await postToken(request, body, { headers: { ...basic, DPoP: dpopProof(key, { htu, nonce }) } });
      expectTokenError(refused, "invalid_dpop_proof");
      expect(refused.body.error_description).toBe("The DPoP proof is invalid.");
      nonceOf(refused);
    });
  }
  await test.step(`the public URL, ${tokenEndpoint}, is accepted`, async () => {
    expectBoundTokenResponse(await postToken(request, body, { headers: { ...basic, DPoP: dpopProof(key, { nonce }) } }), key);
  });
});

test("htu names the public URL at a resource: a proof naming the internal URL is invalid_dpop_proof, and one naming the public URL is answered (RFC 9449 sections 4.3 and 7.1)", async ({
  page,
  clients,
  users,
  request,
}) => {
  const user = await users.create();
  const { client, secret } = await passwordGrantClient(page, clients);
  const key = dpopKey();
  const issued = await postTokenWithDPoP(
    request,
    { grant_type: "password", username: user.email, password: user.password, scope: "openid" },
    key,
    { headers: { Authorization: basicAuth(client.identifier, secret) } },
  );
  expectBoundTokenResponse(issued, key);
  const token = String(issued.body.access_token);

  for (const htu of [
    "http://goiabada-authserver:9090/userinfo",
    "http://127.0.0.1:9090/userinfo",
    `${new URL(env.adminUrl).origin}/userinfo`,
  ]) {
    await test.step(htu, async () => {
      const response = await request.get(userinfoUrl, {
        headers: { Authorization: `DPoP ${token}`, DPoP: dpopProof(key, { htm: "GET", htu, accessToken: token }) },
        failOnStatusCode: false,
      });
      expect(response.status()).toBe(401);
      expect((await response.json()).error).toBe("invalid_dpop_proof");
    });
  }

  await test.step(`the public URL, ${userinfoUrl}, is answered`, async () => {
    const response = await request.get(userinfoUrl, {
      headers: { Authorization: `DPoP ${token}`, DPoP: dpopProof(key, { htm: "GET", htu: userinfoUrl, accessToken: token }) },
      failOnStatusCode: false,
    });
    expect(response.status()).toBe(200);
    expect((await response.json()).sub).toBeTruthy();
  });
});
