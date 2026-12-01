// RFC 9700 at dynamic client registration (RFC 7591). Section 2.6: no http redirect URI but on
// loopback, for any client. Section 4.15.1: a client does not choose its own client_id, which could
// pass for a user's subject in a client credentials token. Section 4.11.2: a client anyone could
// register is not where a declined authorization sends the user, nor where a sign-out sends them
// unless the browser is signed in to the session a confirmed hint names (#682, #948). A
// registration's post_logout_redirect_uris take the redirect URI rules, and are the only addresses
// a sign-out returns to (#147). A system test because registration is a global switch, put back
// afterwards; the clients it registers are deleted.
import { randomUUID } from "node:crypto";
import type { APIRequestContext, BrowserContext, Page } from "@playwright/test";
import { clientIdFromList, deleteClient } from "../../lib/admin-console";
import { signInThroughClient, submitPassword, testRedirectUri } from "../../lib/browser-sign-in";
import { env } from "../../lib/environment";
import { expect, test } from "../../lib/fixtures";
import { codeToken } from "../../lib/oauth";
import { authorizeEndpoint, codeRequest, emptyBrowser, readAnswer } from "../../lib/rfc6749";
import { fillSettingsForm, saveSettings, withSettingsRestored } from "../../lib/settings";

async function register(request: APIRequestContext, metadata: Record<string, unknown>) {
  return readAnswer(await request.post(`${env.authUrl}/connect/register`, { data: { client_name: "e2e rfc9700", ...metadata }, failOnStatusCode: false }));
}

// Runs body with registration on, then deletes every client it registered and puts the setting back.
async function withRegistration(page: Page, body: (registered: string[]) => Promise<void>) {
  const registered: string[] = [];
  try {
    await withSettingsRestored(page, "/admin/settings/general", async () => {
      await fillSettingsForm(page, { dynamicClientRegistrationEnabled: true });
      await saveSettings(page);
      await body(registered);
    });
  } finally {
    for (const identifier of registered) await deleteClient(page, await clientIdFromList(page, identifier));
  }
}

test("an http redirect URI is registered only on loopback, for a confidential client and a public one (section 2.6 MUST NOT)", async ({
  page,
  request,
}) => {
  await withRegistration(page, async (registered) => {
    for (const method of ["client_secret_basic", "none"]) {
      await test.step(method, async () => {
        const refused = await register(request, { redirect_uris: ["http://app.example.com/callback"], token_endpoint_auth_method: method });
        expect(refused.status, refused.text).toBe(400);
        expect(refused.body.error).toBe("invalid_redirect_uri");
        expect(refused.body.client_id).toBeUndefined();

        const loopback = await register(request, { redirect_uris: ["http://127.0.0.1:8765/callback"], token_endpoint_auth_method: method });
        expect(loopback.status, loopback.text).toBe(201);
        registered.push(loopback.body.client_id as string);
      });
    }
  });
});

// A sign-out redirect URI gets the redirect URI rules for its kind of client, so a public client
// can't register through post_logout_redirect_uris an https address it can't register as a redirect
// URI. The refusal names the field, as invalid_client_metadata: invalid_redirect_uri is for
// redirect_uris (OpenID Connect Dynamic Client Registration 1.0 section 3.3).
test("a sign-out redirect URI is registered under the redirect URI rules: a public client's https one is refused as invalid_client_metadata", async ({
  page,
  request,
}) => {
  await withRegistration(page, async (registered) => {
    const refused = await register(request, {
      redirect_uris: ["http://127.0.0.1:8765/callback"],
      post_logout_redirect_uris: ["https://app.example.com/signed-out"],
      token_endpoint_auth_method: "none",
    });
    expect(refused.status, refused.text).toBe(400);
    expect(refused.body.error).toBe("invalid_client_metadata");
    expect(refused.body.error_description).toContain("post_logout_redirect_uris");
    expect(refused.body.error_description).toContain("https://app.example.com/signed-out");
    expect(refused.body.client_id).toBeUndefined();

    const loopback = await register(request, {
      redirect_uris: ["http://127.0.0.1:8765/callback"],
      post_logout_redirect_uris: ["http://127.0.0.1:8765/signed-out"],
      token_endpoint_auth_method: "none",
    });
    expect(loopback.status, loopback.text).toBe(201);
    registered.push(loopback.body.client_id as string);
    expect(loopback.body.post_logout_redirect_uris).toEqual(["http://127.0.0.1:8765/signed-out"]);
  });
});

// RFC 3986 syntax, RFC 9110 userinfo, and reserved authorization-response query parameter names at
// dynamic client registration (#712). Userinfo refusals leave the URI and password out of the
// description; reserved query parameter names apply to redirect_uris only, so post_logout_redirect_uris
// still accepts a registered state parameter.
test("registration refuses userinfo and non-RFC 3986 URIs on both lists, and reserved query names on redirect_uris only", async ({
  page,
  request,
}) => {
  await withRegistration(page, async (registered) => {
    await test.step("redirect_uris with userinfo is refused without repeating the URI or password", async () => {
      const refused = await register(request, {
        redirect_uris: ["https://alice:s3cr3t@app.example.com/callback"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      expect(refused.status, refused.text).toBe(400);
      expect(refused.body.error).toBe("invalid_redirect_uri");
      expect(refused.body.error_description).toBe("an http or https redirect_uri cannot carry a user name or password");
      expect(refused.body.error_description).not.toContain("s3cr3t");
      expect(refused.body.error_description).not.toContain("alice");
      expect(refused.body.client_id).toBeUndefined();
    });

    await test.step("redirect_uris with invalid RFC 3986 syntax is refused", async () => {
      const refused = await register(request, {
        redirect_uris: ["https://app.example.com/cb[bad]"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      expect(refused.status, refused.text).toBe(400);
      expect(refused.body.error).toBe("invalid_redirect_uri");
      expect(refused.body.error_description).toContain("redirect_uri");
      expect(refused.body.error_description).toContain("RFC 3986");
      expect(refused.body.error_description).toContain("https://app.example.com/cb[bad]");
      expect(refused.body.client_id).toBeUndefined();
    });

    await test.step("redirect_uris with a reserved query parameter name is refused", async () => {
      const refused = await register(request, {
        redirect_uris: ["https://app.example.com/callback?state=fixed"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      expect(refused.status, refused.text).toBe(400);
      expect(refused.body.error).toBe("invalid_redirect_uri");
      expect(refused.body.error_description).toContain("redirect_uri");
      expect(refused.body.error_description).toContain("reserved query parameter state");
      expect(refused.body.error_description).toContain("https://app.example.com/callback?state=fixed");
      expect(refused.body.client_id).toBeUndefined();
    });

    await test.step("post_logout_redirect_uris with userinfo is refused without repeating the URI or password", async () => {
      const refused = await register(request, {
        redirect_uris: ["https://app.example.com/callback"],
        post_logout_redirect_uris: ["https://alice:s3cr3t@app.example.com/signed-out"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      expect(refused.status, refused.text).toBe(400);
      expect(refused.body.error).toBe("invalid_client_metadata");
      expect(refused.body.error_description).toBe("an http or https post_logout_redirect_uris entry cannot carry a user name or password");
      expect(refused.body.error_description).not.toContain("s3cr3t");
      expect(refused.body.error_description).not.toContain("alice");
      expect(refused.body.client_id).toBeUndefined();
    });

    await test.step("post_logout_redirect_uris with invalid RFC 3986 syntax is refused", async () => {
      const refused = await register(request, {
        redirect_uris: ["https://app.example.com/callback"],
        post_logout_redirect_uris: ["https://app.example.com/signed-out[bad]"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      expect(refused.status, refused.text).toBe(400);
      expect(refused.body.error).toBe("invalid_client_metadata");
      expect(refused.body.error_description).toContain("post_logout_redirect_uris");
      expect(refused.body.error_description).toContain("RFC 3986");
      expect(refused.body.error_description).toContain("https://app.example.com/signed-out[bad]");
      expect(refused.body.client_id).toBeUndefined();
    });

    await test.step("post_logout_redirect_uris still accepts a state query parameter", async () => {
      const accepted = await register(request, {
        redirect_uris: ["https://app.example.com/callback"],
        post_logout_redirect_uris: ["https://app.example.com/signed-out?state=fixed"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      expect(accepted.status, accepted.text).toBe(201);
      registered.push(accepted.body.client_id as string);
      expect(accepted.body.post_logout_redirect_uris).toEqual(["https://app.example.com/signed-out?state=fixed"]);
    });
  });
});

test("a registration cannot choose its client_id: the server assigns one (section 4.15.1 SHOULD NOT)", async ({ page, request }) => {
  await withRegistration(page, async (registered) => {
    // Shaped like a user's subject, which is what would make a chosen one dangerous.
    const chosen = randomUUID();
    const answer = await register(request, {
      client_id: chosen,
      redirect_uris: ["https://app.example.com/callback"],
      token_endpoint_auth_method: "client_secret_basic",
    });
    expect(answer.status, answer.text).toBe(201);
    registered.push(answer.body.client_id as string);
    expect(answer.body.client_id).not.toBe(chosen);
  });
});

// RFC 9700 4.11.2's second attack: a client registered to point at its own host gets a user to
// decline it, and the error redirect would deliver the browser there. The consent screen says the
// client registered itself, and declining it ends on the auth server's page. The client is
// confidential: one registered as public may not use an https redirect URI at all.
test("declining a client that registered itself sends the user nowhere: the page names where it asked to send them (section 4.11.2 MUST)", async ({
  page,
  browser,
  request,
  users,
}) => {
  const user = await users.create();
  await withRegistration(page, async (registered) => {
    const answer = await register(request, { redirect_uris: [testRedirectUri], token_endpoint_auth_method: "client_secret_basic" });
    expect(answer.status, answer.text).toBe(201);
    const clientId = answer.body.client_id as string;
    registered.push(clientId);

    const context = await emptyBrowser(browser);
    const tab = await context.newPage();
    await tab.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(clientId).params)}`);
    await submitPassword(tab, user.email, user.password);
    await expect(tab).toHaveURL(/\/auth\/consent/);
    await expect(tab.getByText("This application registered itself and has not been verified.")).toBeVisible();
    await tab.getByRole("button", { name: "Don't allow" }).click();

    await expect(tab.getByRole("heading", { name: "You have not been sent anywhere" })).toBeVisible();
    await expect(tab.getByText("e2e rfc9700", { exact: true })).toBeVisible();
    await expect(tab.getByText(new URL(testRedirectUri).host, { exact: true })).toBeVisible();
    await expect(tab.getByText("It registered itself with this server, so nobody here has checked who it is or where it wants to send you.")).toBeVisible();
    expect(new URL(tab.url()).origin).toBe(env.authUrl);
    await context.close();
  });
});

// The same attack at /auth/logout: anyone registers a client pointing at their own host, and a link
// naming it and that URI, with no id_token_hint or with an ID token for another browser's session,
// would make the auth server deliver the visitor's browser there. A self-registered client's URIs
// confirm nothing about where the user should go, and an ID token alone proves only that somebody
// signed in to the client, not the person at this browser. So a self-registered client gets the
// return only with a confirmed hint while the browser is signed in to that session, to a sign-out
// redirect URI it registered and never to one of its redirect URIs.
test("a sign-out returns to a client that registered itself only with a confirmed hint for the browser's session, and to its sign-out redirect URI (section 4.11.2)", async ({
  page,
  browser,
  request,
  users,
}) => {
  const user = await users.create();
  await withRegistration(page, async (registered) => {
    const signOutUri = `${env.webtest1Url}/signed-out`;
    const answer = await register(request, {
      redirect_uris: [testRedirectUri],
      post_logout_redirect_uris: [signOutUri],
      token_endpoint_auth_method: "client_secret_basic",
    });
    expect(answer.status, answer.text).toBe(201);
    const clientId = answer.body.client_id as string;
    const secret = answer.body.client_secret as string;
    registered.push(clientId);
    expect(answer.body.post_logout_redirect_uris).toEqual([signOutUri]);

    // Opens the logout endpoint with query in a tab of context, confirms when asked, and returns the tab.
    const signOut = async (context: BrowserContext, query: Record<string, string>) => {
      const tab = await context.newPage();
      await tab.goto(`${env.authUrl}/auth/logout?${new URLSearchParams(query)}`);
      const signOutButton = tab.getByRole("button", { name: "Sign out", exact: true });
      if (await signOutButton.isVisible()) {
        await signOutButton.click();
        await tab.waitForLoadState();
      }
      return tab;
    };
    const hintless = { client_id: clientId, post_logout_redirect_uri: signOutUri, state: "s" };
    const expectSignedOutHere = async (tab: Page) => {
      expect(new URL(tab.url()).origin).toBe(env.authUrl);
      await expect(tab.getByRole("heading", { name: "Signed out" })).toBeVisible();
      await expect(tab.getByText("We couldn't take you back to the application you signed out from.")).toBeVisible();
    };

    await test.step("from a browser with no session, the page asks and then stays on the auth server", async () => {
      const context = await emptyBrowser(browser);
      const tab = await context.newPage();
      await tab.goto(`${env.authUrl}/auth/logout?${new URLSearchParams(hintless)}`);
      // The hintless GET asks first, so nothing is sent anywhere before the confirming POST.
      expect(new URL(tab.url()).origin).toBe(env.authUrl);
      await tab.getByRole("button", { name: "Sign out", exact: true }).click();
      await tab.waitForLoadState();
      await expectSignedOutHere(tab);
      await context.close();
    });

    await test.step("a user signed in through the client is signed out and stays on the auth server", async () => {
      const signIn = await signInThroughClient(browser, { clientId, email: user.email, password: user.password, scope: "openid" });
      await expectSignedOutHere(await signOut(signIn.context, hintless));

      // The session ended: the next sign-in in the same browser asks for the password again.
      const next = await signIn.context.newPage();
      await next.goto(`${authorizeEndpoint}?${new URLSearchParams(codeRequest(clientId).params)}`);
      await expect(next).toHaveURL(/\/auth\/pwd/);
      await signIn.context.close();
    });

    // Signs the user in through the client and answers the context with the ID token it was issued.
    const signInWithIdToken = async () => {
      const signIn = await signInThroughClient(browser, { clientId, email: user.email, password: user.password, scope: "openid" });
      const token = await codeToken(request, clientId, secret, signIn.code, signIn.codeVerifier, testRedirectUri);
      expect(token.status, JSON.stringify(token.body)).toBe(200);
      return { context: signIn.context, idToken: token.body.id_token as string };
    };

    await test.step("with the hint, the client's redirect URI isn't a sign-out target: the user stays on the auth server", async () => {
      const { context, idToken } = await signInWithIdToken();
      await expectSignedOutHere(await signOut(context, { id_token_hint: idToken, post_logout_redirect_uri: testRedirectUri, state: "s" }));
      await context.close();
    });

    await test.step("with a confirmed hint from a browser with no session, the user stays on the auth server", async () => {
      const { context, idToken } = await signInWithIdToken();
      const visitor = await emptyBrowser(browser);
      const tab = await visitor.newPage();
      await tab.goto(
        `${env.authUrl}/auth/logout?${new URLSearchParams({ id_token_hint: idToken, post_logout_redirect_uri: signOutUri, state: "s" })}`,
      );
      await expectSignedOutHere(tab);
      await visitor.close();
      await context.close();
    });

    await test.step("with the ID token the client was issued as the hint from the signed-in browser, the browser goes back to its sign-out redirect URI", async () => {
      const { context, idToken } = await signInWithIdToken();
      const tab = await signOut(context, { id_token_hint: idToken, post_logout_redirect_uri: signOutUri, state: "s" });
      const landed = new URL(tab.url());
      expect(landed.href.startsWith(signOutUri), landed.href).toBe(true);
      expect(landed.searchParams.get("state")).toBe("s");
      await context.close();
    });
  });
});
