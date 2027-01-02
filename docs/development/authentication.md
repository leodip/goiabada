# Authentication and issuance

Change authorization ceremonies, session reuse and token issuance while preserving their security
invariants.

Paths in backticks are relative to the repository root unless a module directory is named. Read the
sections relevant to the change; [AGENTS.md](../../AGENTS.md) lists the common commands.

## OAuth2 Flows Supported

For the public protocol documentation, see `site/src/content/docs/`. Handler filenames below are
relative to `src/authserver/internal/handlers/`; service filenames are relative to
`src/authserver/internal/`.

### Authorization Code (with PKCE)
Primary flow for web/mobile apps. User authenticates via browser, receives code, exchanges for
tokens.
- Endpoint: `GET /auth/authorize` → `POST /auth/token` (grant_type=authorization_code)
- Requires: `Client.AuthorizationCodeEnabled = true`; existing access tokens issued through this
  flow (initial or refreshed, session-bound or offline) are also refused by `liveness.AccessToken`
  while the flow is off (#968)
- PKCE: always required for a public client; otherwise configurable globally
  (`Settings.PKCERequired`) or per-client (`Client.PKCERequired`)
- Supports `response_type=code` with optional `code_challenge` + `code_challenge_method`
- A change of a client's identifier revokes its unredeemed codes in the rename's transaction (#710
  decision 5). Issuance looks the client up by the identifier the ceremony named with a plain read,
  then, before inserting the code, reads its row again with `GetClientByIDForShare`: a shared lock
  held to the end of the issuance transaction on MySQL, PostgreSQL and SQL Server, and a plain read
  on SQLite, whose one connection runs one transaction at a time. Either the code commits first and
  the rename's sweep revokes it, or the rename commits first and issuance, finding the identifier
  changed, refuses with `ErrIssuingClientGone`, which `/auth/issue` answers as a client that is gone
  (#866). Two issuances' shared reads of one client's row do not wait for each other.
  `code_issuance_rename_ordering_test.go` shows both orders on MySQL, PostgreSQL and SQL Server, and
  again with READ_COMMITTED_SNAPSHOT on
- Code replay (RFC 6749 sections 4.1.2 and 10.5): after client authentication, PKCE and any DPoP
  binding pass, presenting a used code again (at any age) returns `AuthCodeReusedError` and runs
  `revocation.RevokeOnAuthCodeReuseTx`, which reads only the refresh tokens descended from that code
  (`GetRefreshTokensByCodeID`), records that grant's family under `ReasonAuthCodeReuse` and revokes
  them, taking no session row, ending no session and sending no back-channel logout token (#949
  decisions 1, 2, 3 and 7)
- Redemption against account revocation (#1220): `IssueAuthorizationCodeGrant` keeps the
  `MarkCodeAsUsed` claim committed separately, then opens `RunInTransaction`, reads the user with
  `GetUserByIDForUpdate`, and holds that row lock through inserting the first refresh token (and
  any session-bound `user_sessions` read on the same transaction). On each attempt it treats a
  missing account as stale (`ErrAuthorizationCodeStale`), and for a present account checks
  `!currentUser.Enabled` (`ErrAuthorizationCodeUserDisabled`) before
  `currentUser.AuthStateGeneration != code.AuthStateGeneration` (`ErrAuthorizationCodeStale`),
  covering offline and session-bound grants alike — including a session kept across a self-service
  password change. `respondAuthorizationCode` maps both sentinels to `400 invalid_grant`
  (`Code is invalid.`), writes `audit.EventUserDisabled` once outside the transaction only for
  `ErrAuthorizationCodeUserDisabled` (with the same `user_id` and `client_identifier` as a
  validation-time refusal), leaves the code spent with no refresh token or issuance audit, and
  keeps ordinary fault reporting for storage or signing errors. If issuance commits first, account
  revocation's sweep sees the new refresh token under the same users-first lock order
  (`auth_code_revocation_test.go` shows both orders on every engine and overlapping waits on MySQL,
  PostgreSQL and SQL Server)
- Implementation: `handler_authorize.go`, `authflow/authorization.go`, `issuance/code_issuer.go`;
  redeemed by `handler_token_authorization_code.go`,
  `protocolvalidation/token_grant_authorization_code.go`, `issuance/grant_authorization_code.go`

### Client Credentials
Server-to-server auth. No user context, client authenticates directly for access token.
- Endpoint: `POST /auth/token` (grant_type=client_credentials)
- Requires: `Client.ClientCredentialsEnabled = true` and a confidential client; existing access
  tokens issued through this flow are also refused by `liveness.AccessToken` while the flow is off
  or the client is public (#968)
- Auth methods: `client_secret_basic` (Authorization header) or `client_secret_post` (form body)
- Scope check: `validateClientCredentialsGrant` reads `GetClientPermissionScopes` once per request
  (direct grants, direct roles, and groups' own grants and roles) after checking
  `ClientCredentialsEnabled` and `!IsPublic`. When `scope` is omitted, every held scope is granted
  (empty default refused `invalid_scope`). When `scope` is named, claim scopes (including `groups`,
  `attributes` and `roles`) and `offline_access` are refused `invalid_scope`, scopes in the held
  set pass with no scope lookup, and only a scope outside the held set is resolved via
  `permissions.ResolveScope` to word its refusal (#906, #1116 decision 8, #1120 decision 3).
- Implementation: `handler_token_client_credentials.go`,
  `protocolvalidation/token_grant_client_credentials.go`, `issuance/grant_client_credentials.go`

### Client authentication
Every endpoint that authenticates its calling client (RFC 6749 section 2.3) does so the one way.
- Credentials: `client_authentication.go` reads them from the Authorization header or the form,
  never both, the header's values percent-decoded, and writes the Warn record of a refusal, naming
  the endpoint that refused. A refusal is a log record, not an audit event: the identifier is the
  caller's own and unproven
- Header: one or more spaces may follow `Basic` (RFC 9110 section 11.4); two or more Authorization
  fields are 400 `invalid_request` before any is read; a Basic header with no credentials, or ones
  that are not base64 or have no colon, is `clientauth.UnreadableBasicCredentials`, and one with
  nothing before the colon is `clientauth.BasicCredentialsNamingNoClient`: both 401 `invalid_client`
  with the challenge, and the body is not read in their place (RFC 6749 section 5.2). Another
  scheme, such as Bearer, is ignored (#707)
- Registered method: `extractClientCredentials` also reports the `clientauth.Method` a request
  used, `client_secret_basic` for a Basic header (even with an empty secret), `client_secret_post`
  for a secret in the body, or `none`. `VerifySecret` refuses a confidential client whose
  `TokenEndpointAuthMethod` names the other method, 401 `invalid_client` with the challenge, before
  the secret is decrypted or compared, so a right and a wrong secret get the one answer. No secret
  at all keeps the missing-secret refusal, and an empty stored method accepts both. The token
  validator carries the method in `ValidateTokenRequestInput.ClientAuthMethod` to `Authenticate`,
  as revocation passes it to `Authenticate` and introspection to `AuthenticateConfidential` (#708)
- Decision: `clientauth` takes the identifier and the secret as plain values and owns the
  refusals: an unknown or disabled client, or a confidential client's missing or wrong secret, is
  401 `invalid_client` with the Basic challenge; a public client that presents a secret is 400
  `invalid_request`; the secret is compared in constant time
- Order at the token endpoint: `ValidateTokenRequest` calls `Authenticate` first, the call the
  revocation endpoint makes, then refuses a client set to "Require DPoP for token requests" whose
  request has no proof (`refuseWithoutRequiredProof`, 400 `invalid_dpop_proof` with the Warn record
  `token request refused: the client requires dpop`, which carries `grant_type` as given, empty or
  unaccepted included), and only then reads `grant_type`, judges and normalizes the scope for the
  grants that read it (a malformed one is 400 `invalid_scope`, `ErrMalformedScope`, which the scope
  denial audit leaves out), and hands the request to its grant; the four grants neither
  authenticate the client nor check the requirement themselves. So, once the request is past the
  handler's own checks, a confidential client's wrong or missing secret is 401 `invalid_client`,
  and a public client's secret 400 `invalid_request`, whatever else the request got wrong: a
  missing or unaccepted `grant_type`, a malformed scope, a grant off for the client, a missing
  parameter, anything about a code. RFC 6749 section 5.2 words `unauthorized_client` for "the
  authenticated client", and section 4.1.3 authenticates the client before it verifies the code
  (#437, #676, #905, #942). The handler's checks come before: `parseTokenRequest` refuses a body
  that cannot be parsed, a repeated form parameter (two `grant_type` fields even when they agree),
  two `Authorization` headers and two client authentication methods at once, 400
  `invalid_request`, and Basic credentials that cannot be read or name no client, 401
  `invalid_client`, before the client is found; a supplied DPoP proof is checked before that, by
  the handler (see below)
- No limit: no rate limit bounds a client's secret check, at the token, revocation or
  introspection endpoint. Goiabada generates every secret with `securerandom.String(60)`, about 361
  bits, far past the 2^-128 guessing bound RFC 6749 section 10.10 sets for credentials not handled
  by end users, and one an administrator sets must also be at least 60 characters
  (`clientsecret.ValidateSecret`). A limit counted by client would protect nothing those secrets don't,
  and would let anyone who knows a confidential client's identifier, which every authorization
  request of a client signing users in carries, have its right secret refused and stop its users'
  sign-ins and refreshes. That departs from section 2.3.1's brute-force MUST, knowingly (#707)

### Access token claims (RFC 9068)
Every access token, from every grant, is an RFC 9068 JWT access token.
- One finishing step, `issuance.finishAccessToken`, ends every grant's access token, the client
  credentials grant's included: it writes the claims every access token carries (`iss`,
  `client_id`, `client_internal_id`, `iat`, `nbf`, `jti`, `typ`, `exp`, `scope`, and, with an
  `authserver:` scope of generation 1, `authserver_permissions_generation`), sets the JOSE header
  `typ: at+jwt` (`issuance.AccessTokenHeaderType`) and signs it. Each grant's builder decides only
  `sub`, `aud` and, for a user's grant, the claims of the sign-in. ID and refresh tokens keep the
  library's `JWT` header. The `typ: Bearer` claim stays on every access token, bound or not. A
  token issued for a request with a valid DPoP proof also carries `cnf.jkt`, the proof key's RFC
  7638 thumbprint, written by the same step, and its token response says `token_type: DPoP`
  (#42 decisions 2 and 3). Implicit-flow tokens are never bound
- The authorization code, refresh and password grants add `grant_id`, the identifier the grant's
  refresh token family shares (`FirstRefreshTokenJTI`). The code exchange and the password grant fix
  it, as the first refresh token's jti, before they mint the access token; a refresh copies its
  parent's. The client credentials grant and the implicit flow issue no refresh token and no
  `grant_id`
- Claim scopes (`oidc.claimScopes`: `openid`, `profile`, `email`, `address`, `phone`, `groups`,
  `attributes`, `roles`) and `offline_access` name `authserver` in `aud` (RFC 9068 section 2.2.3).
  `groups`, `attributes` and `roles` (and every other claim scope) are refused on client
  credentials (`invalid_scope`) and never emitted on client credentials tokens; `roles` is also
  never emitted on refresh tokens or introspection responses (#1119, #1120 decision 3)
- Shared user-claims load and disclosure rule (`userclaims.LoadGroupsAttributesAndRoles` and
  `userclaims.Mapper`): all five user grant paths (`issuance`) and `/userinfo` read group
  memberships once when any of `groups`, `attributes` or `roles` is in the effective granted scope,
  read attributes only for `attributes`, and read direct user roles, group roles, role rows and
  visibility rows (for restricted roles) only for `roles`, reusing the caller's context and
  transaction. `AddRoleClaims` takes the union of direct and group roles, filters by the
  destination switch (`IncludeInAccessToken` for access tokens; `IncludeInIDToken` for ID tokens
  and `/userinfo`, independent of the global or per-client OIDC profile switches) and the validated
  issuing client's database ID (`VisibleToAllClients` or selected in `roles_visible_clients`;
  unknown client ID never admits a restricted role), deduplicates case-sensitively, sorts, and
  omits `roles` when empty (#912, #1119)
- Departures from its SHOULDs, documented on the tokens page: a request naming several resources
  gets one token for all of them rather than `invalid_scope` (section 3; no RFC 8707), and `groups`
  and `roles` are arrays of identifiers rather than SCIM objects (section 2.2.3.1). The private
  claims have plain names, which section 2.2.2 allows (#676, #1119)

### DPoP at the token endpoint (RFC 9449)
- A request carrying a `DPoP` header is a DPoP request, on any of the four grants.
  `handlers.TokenDPoPNonce` heads the token route, ahead of the ROPC limiter, and sets one
  `DPoP-Nonce` header with a fresh nonce and `no-store`, so every answer to it carries one, the
  limiter's 400 and 429 and the handler's 400s and 500s included (sections 8 and 8.2). It is the
  only place the endpoint mints a nonce.
- The proof is checked once the form is parsed, before the client's credentials are read and
  `ValidateTokenRequest` authenticates the client, so the nonce round trip is never a
  client-authentication refusal or a charged password guess, however the credentials read (#42
  decision 7). `handlers.TokenProofs` holds the `dpop.Checker` for the public base URL,
  never the internal one, and the `dpop.Nonces`; `main` builds both, from
  `GOIABADA_AUTHSERVER_BASEURL`, the current session authentication key and, when configured, the
  previous one (`newTokenNonces`).
- Freshness comes from the nonce alone (decision 8). A nonce is a Unix-seconds timestamp and its
  HMAC-SHA256 tag under an HKDF-derived key, base64url: minted under the current session
  authentication key and accepted under the current key or, when configured, the previous key, for
  ten minutes after minting and up to a minute before by an instance whose clock runs behind (#893).
  During a session key rotation's swap round, instances on opposite keys hold both and accept each
  other's nonces; replay records still key on the proof and outlive whichever nonce it carried.
- `dpop.ErrNonceRequired` is answered `use_dpop_nonce` with a Debug record; `dpop.ErrInvalidProof`
  is `invalid_dpop_proof` with the Warn record `dpop proof refused at the token endpoint`. Both are
  400 and values of the token-refusal metric's error label. A valid proof's thumbprint goes to the
  grant's issuer, which binds the access token.
- Each proof is accepted once (section 11.1, #42 decision 9). Once `ValidateTokenRequest` has
  accepted the grant, just before the issuer mints, `TokenProofs.Replays` inserts the proof's
  `dpop.Proof.ReplayKey`, the SHA-256 hex of its normalized `htu`, a space and its `jti`, into
  `dpop_proofs` with its nonce's expiry (`dpop.Nonces.ExpiresAt`) plus
  `record.InstanceClockSkewAllowance`, five minutes, so a sweep by one instance's clock never
  removes a record while an instance whose clock runs behind could still accept the proof (shared
  with the revoked-access-token sweep, #949 decision 6). The nonce is judged again at that moment, by the
  clock then: one that expired while the grant was validated is `use_dpop_nonce`, so a request in
  flight across a sweep cannot record a spent proof as new. The primary key makes the insert atomic
  across requests and instances: a taken key is a replay, `invalid_dpop_proof` with the same Warn
  record. A request refused earlier records nothing, so its proof stays unspent. A
  store failure is a 500, and nothing is minted. The cleanup worker deletes expired rows on every
  poll, outside the claim.
- A public client's refresh-token family is bound to a proof key (section 5, #42 decision 11):
  `refresh_tokens.dpop_jkt` (000086) holds the thumbprint, NULL for an unbound family, tagged
  `dont-update` like `auth_state_generation`. `issuance.refreshTokenBinding` decides a new row's
  value: a rotation copies its parent's, never the request's; otherwise, for a family's first token
  and an unbound family's refresh, the request's thumbprint when the client, as the issuer loaded
  it, is public, and NULL for a confidential one. The handler passes the proof's thumbprint as
  `ValidateTokenRequestInput.DPoPThumbprint`; the refresh arm refuses a bound token whose request
  has no proof by its key `invalid_grant` (`BoundRefreshTokenMessage`), with the Warn record
  `refresh token refused for its dpop binding`, below client authentication and ownership and
  above every check of the token's state. It is above the redemption, so a revoked bound token
  without its key never triggers containment, and nothing is spent. The rotation re-checks on the
  row it holds and rolls back with `issuance.ErrRefreshTokenBindingMismatch`, so no rotation, however
  raced, mints from a bound token without its key or inserts an unbound child into a bound family.
  The binding is enforced whatever the client's current type; refresh tokens carry no `cnf`, and
  revocation and refresh-token introspection ignore the binding.
- An authorization request's `dpop_jkt` binds its code to a key (section 10, #42 decision 14).
  `ValidateRequest` refuses it `invalid_request` beside a response type that returns no code, or
  when it fails `isBase64URLSHA256`, the S256 challenge's validator; an empty value is absent, and a
  repeat is refused with the other repeated parameters. `ceremony.Request.DPoPJkt` is a request
  field (read through `AuthContext.Request()`), kept by `Restart`, so every step, the parked POST
  included, carries it to `codes.dpop_jkt`
  (000088), NULL for none and tagged `dont-update`. The code arm refuses a bound code whose request
  has no proof by its key `invalid_grant` (`BoundCodeMessage`), with the Warn record `authorization
  code refused for its dpop binding`, beside PKCE: below client authentication, above the reuse
  return and every check of the grant's state. The issuer has not claimed the code yet, so a
  refused attempt spends nothing, and `MarkCodeAsUsed` still lets exactly one redemption mint.
- The CORS middleware's global lists allow the `DPoP` request header and expose `DPoP-Nonce`, so a
  browser app can send a proof and read the nonce (section 8, #42 decision 15). Which origins are
  granted, and where, is unchanged.

### DPoP at the auth server's own resources (RFC 9449 section 7)
- `/userinfo` and every `/api/v1/*` route take an access token with the `DPoP` scheme as well as
  Bearer (#42 decision 10). `JWTAuthorizationHeaderToContext` reads the scheme: Bearer in the
  header or the form body, DPoP in the header only. A token carrying `cnf.jkt` sent by a Bearer
  method, and a token without it sent with DPoP, are 401 `invalid_token`; a stray `DPoP` header
  beside an unbound Bearer token is ignored.
- With the DPoP scheme the guard checks the proof through `middleware.ResourceProofs`, the token
  endpoint's `dpop.Checker` and replay store with no nonce judge, so `iat` must lie within 60
  seconds of the server's clock (decision 8). `ath` is the presented token's. A proof problem is
  401 `invalid_dpop_proof` (`INVALID_DPOP_PROOF` in the API envelope) with the Warn record `dpop
  proof refused at a resource`; a valid proof by another key than `cnf.jkt` is 401
  `invalid_token` (figure 16). An accepted proof goes on the context with
  `reqctx.WithDPoPProof`, which is what makes the guards behind challenge in the DPoP scheme.
- The guard spends an accepted proof at once, into `dpop_proofs` until
  `dpop.Proof.IssuedAtWindowEnds` (`iat` plus 60 seconds, rounded up to the second) plus
  `record.InstanceClockSkewAllowance`, before any other guard, rate limiter or handler runs. A replay is
  `invalid_dpop_proof`, a store failure a 500. The proof stays spent whatever the request is then
  answered: a proof covers the method, URL and token but not the body (section 11.7), so a refused
  request's proof left unspent could be resent with another body. A client corrects a refused
  request with a new proof. A second parse guard on a route would refuse every proof as a replay;
  `TestInitRoutes_EveryBearerRouteSpendsTheDPoPProofOnce` holds every route to one, first.
- `htu` is compared with the path the client sent, `dpop.RequestPath` over `RequestURI`, at the
  token endpoint and the resources alike: `httpmw.StripTrailingSlash` rewrites `r.URL` before
  routing.
- Every 401 carries one `WWW-Authenticate` field line with `Bearer realm="goiabada"` first and
  `DPoP realm="goiabada", algs="…"` second (`dpop.SigningAlgorithms`), the error in the challenge
  of the scheme used; a request with no credential gets both with no error. A 400 or 403 carries
  the challenge of each scheme used, Bearer alone when none was, so every Bearer 400 and 403 is
  unchanged. Handlers behind the guards build theirs with `middleware.UnauthorizedChallenge` and
  `InsufficientScopeChallenge`, which read the scheme off the context.

### Access token liveness
One check decides whether an access token is one under RFC 9068 and still stands for live state.
- `liveness.AccessTokenTx` runs the full access-token liveness check on a caller-supplied `*sql.Tx`
  (or outside any transaction when `tx` is `nil`), threading `tx` through all nine database reads so
  a write transaction that has acquired its row locks can re-evaluate the same access token's live
  authority against current committed state without duplicating rules (#1170 decision 3).
  `liveness.AccessToken` delegates directly to `AccessTokenTx` with a `nil` transaction, keeping
  existing callers unchanged. `liveness.IsUserBoundToken` is the single `auth_time` discriminator
  shared by `AccessTokenTx` and `RequireUserBoundToken`
- `liveness.AccessToken` checks the token first: its header `typ` is `at+jwt` (or
  `application/at+jwt`, without regard to case) and its `iss` is exactly the configured issuer, as
  RFC 9068 section 4 requires of a resource server. Then the client its `client_id` names exists, is
  the one the token was issued to, and is enabled. A rename can give the identifier to another
  client, so every access token carries `client_internal_id`, the internal id of its client's row
  (written by `finishAccessToken`), and is refused when it is not the id of the client `client_id`
  names; internal ids are never reused, and no stored time is involved, so a token signed while the
  identifier changed hands is refused too. A claim that is not a whole number is refused before the
  client is read. A token without it was issued before #710 and is judged by the creation-time rule
  alone, which still applies to every token: a new client may take a deleted client's
  identifier, so a token whose `iat` second is before the client's `created_at` second is refused,
  and one issued in that very second reads `deleted_clients` (written by `DeleteClient` in its
  transaction) and is refused when the identifier was deleted in or after that second, failing
  closed. Then it reads the user and the session the token names and returns a verdict: live, or
  the refusal. A token without `auth_time` is a client's and has no user to check. With `sid`, the
  session decides, its generation included, and the token's own generation claim is ignored; without
  `sid`, the token's claim decides, an absent one reading as 0. Every token past its header needs the
  settings, for the issuer
- Next, a token carrying `grant_id` is live only while its grant is: `GetRefreshTokenFamilyLiveness`
  answers whether the family has no revocation record and still has a member that is not revoked
  and, when live, whether the grant was issued by the password flow (`code_id IS NULL`) rather than
  the authorization code flow, in one indexed read. Every revocation that ends a grant writes the record in its transaction, for
  every family it reads: a disconnect, a client made public or renamed, a session's termination,
  authorization-code reuse containment, replay containment, `/auth/revoke`, and turning two-factor
  authentication on (`RevokePasswordGrants`, under `ReasonTwoFactorEnabled`, #949 decision 5). A sweep alone misses
  the child of a rotation that claimed its parent before the sweep read the rows, so the record is
  what refuses that child's access token at once. A credential change ends access tokens through
  their generation instead. A rotation revokes the parent and inserts the child in one
  transaction, and a credential change promotes the preserved session's tokens (retired ones of
  any earlier generation included, staying retired so a replay still reaches containment, #910), so
  both keep the grant live. A family whose rows are all gone is not live. A token
  without `grant_id` (client credentials, implicit) reads no grant; it is live only while its jti
  is not stored in `revoked_access_tokens` (`IsAccessTokenRevoked`, one indexed read), and one
  without a jti is refused unread
- Next, `permissionRenameAccessToken` refuses a token carrying an `authserver:` permission scope
  renamed during an upgrade unless the upgraded server issued it after the rename (`PermissionRenamed`,
  not revocable, #1126 decision 15). `finishAccessToken` stamps the reserved integer claim
  `authserver_permissions_generation: 1` (with no database read) on every access token carrying any
  of the eleven `authserver:` scopes added in this release, from every grant; tokens carrying none
  of them keep their exact form. `liveness.AccessToken` reads `permission_renames` at check time
  (`GetPermissionRenamesByOldIdentifiers`) only for tokens carrying one of those eleven scopes, so
  every other token pays no read. When a carried name appears in `permission_renames`, the token is
  refused unless `authserver_permissions_generation` is an integer of at least 1 and its whole-second
  `iat` is strictly after `renamed_at` (so a token issued in the rename's second is refused)
- Next, `flowAccessToken` checks whether the flow that issued the access token is still on for its
  client, using the client, settings and (for a token carrying `grant_id`) the grant family read
  already in hand, at no extra database read and with no exemption for the admin console's own
  client (#968 decisions 1 to 4 and 6): a client's own token (no `auth_time`, client credentials)
  is live while its client is confidential and `Client.ClientCredentialsEnabled` is true
  (`FlowDisabled`, `FlowClientCredentials`); a user's token with no `grant_id` (implicit flow) is
  live while `Client.IsImplicitGrantEnabled(settings.ImplicitFlowEnabled)` is true — the client's
  own setting, or the global switch when the client follows it (`FlowDisabled`, `FlowImplicit`);
  and a user's token carrying `grant_id` (initial or refreshed) is live while
  `Client.IsRefreshIssuingFlowEnabled(grantFamily.IsROPC, settings.ResourceOwnerPasswordCredentialsEnabled)`
  is true — `Client.AuthorizationCodeEnabled` for an authorization code grant (`FlowDisabled`,
  `FlowAuthorizationCode`), or the client's own password setting or the global
  `Settings.ResourceOwnerPasswordCredentialsEnabled` switch when following it for a password grant
  (`FlowDisabled`, `FlowPassword`). Turning the flow back on before the token expires makes it live
  again if every other check still passes. Known limit: `liveness.AccessToken` runs once per
  request and reads the client then, while the settings holding the global switches are read once
  per request before the guard runs, so a request that read the client or the settings before a
  save committed is judged by what it read, and requests starting after the commit see the new value
- Last, permission authority (`permissionAccessToken`, #944 decisions 1 to 3 and 5, #969 decisions
  1 to 6): for every access token carrying any `resource:permission` scope
  (`permissions.IsResourceScope`: custom resource permissions, the seventeen administrative scopes on
  `authserver`, `authserver:manage-account` and any permission an operator added to `authserver`),
  its holder must still hold every `resource:permission` scope the token carries. For a user's
  token, if it carries any of the seventeen administrative scopes
  (`permissions.IsAdministrativeScope`, reading `builtin.IsAdministrativePermission`), its client
  must first still be allowed to request administrative scopes
  (`record.Client.MayRequestAdministrativeScopes`, which always admits the admin console's own
  client and costs no read; refusing with `AdministrativeScopeNotAllowed`), and then the user must
  still hold every `resource:permission` scope the token carries, directly, through a role, or
  through a group (the group's own permissions or its roles) (`GetUserPermissionScopes`, one indexed
  read across `users_permissions`, `users_groups`, `groups_permissions`, `users_roles`,
  `groups_roles` and `roles_permissions`; refusing with `PermissionNotHeld`). `permissions.Checker`
  reads the same single query for sign-in, refresh and password-grant checks (#1116 decision 7). For
  a client's own token (client credentials), the allowance switch does not apply and the client must
  still hold every `resource:permission` scope the token carries, directly, through a role, or
  through a group (the group's own permissions or its roles) (`GetClientPermissionScopes`, one
  indexed read across `clients_permissions`, `clients_groups`, `groups_permissions`,
  `clients_roles`, `groups_roles` and `roles_permissions`; refusing with `PermissionNotHeld`,
  #1120 decisions 3 and 4). A token carrying no
  `resource:permission` scope (OpenID Connect scopes including `roles`, or `offline_access` only, or
  an empty scope) pays no extra read: removing a role alone leaves an `openid roles` access token
  live until expiry (while `/userinfo` and refresh drop the name), whereas losing the last route to
  a carried `resource:permission` scope fails `liveness.AccessToken` (`PermissionNotHeld`) and
  unscoped refresh (`invalid_grant`, leaving the refresh token usable for a narrower scope) (#1119).
  Restoring the authority before the token expires makes it live again if every other check still
  passes. Known limit: the check runs once per request, before any handler or transaction runs, so
  requests that passed it before the authority removal commits may still complete and write,
  including granting the permission back
- An access token issued before #676 carries the header `typ: JWT` and is refused, and changing the
  issuer setting ends every outstanding access token at the auth server's own endpoints
- `RequireValidSession` calls it in front of `/userinfo`, the admin and account APIs and the
  admin console's browser session API (`/api/v1/sessions`), stores the verified client's database
  ID (`verdict.Client.ID`) on the context via `reqctx.WithValidatedClientID` so `/userinfo` filters
  `roles` by validated client identity (#1119), and owns
  the 401 `invalid_token` descriptions and the Warn record of each refusal; a revoked grant, a
  revoked jti, a renamed `authserver` permission from before the rename, a disabled issuing flow, a
  withdrawn client administrative-scope allowance and a
  lost permission each answer "The access token is invalid." as a refusal of the token or its
  client does, with no audit entry. `GrantRevoked` logs `grant_id`, `AccessTokenRevoked` logs
  `jti`, `PermissionRenamed` logs the holder's identifier (`user_id` or `client_identifier`) and
  `scope`, `FlowDisabled` logs `client_identifier` and `flow` (`authorization_code`,
  `client_credentials`, `implicit` or `password`), while the allowance and permission refusals
  (`AdministrativeScopeNotAllowed` and `PermissionNotHeld`) log one Warn record naming the holder's
  identifier (`user_id` or `client_identifier`) and `scope` (plus `client_id` when the client's
  allowance was withdrawn); a fault is a 500, never a refusal (#106, #133, #676, #944 decision 4,
  #968 decision 5, #969 decision 6, #1126 decision 15). `middleware.RefuseAPIAccessTokenVerdict`,
  `middleware.RefuseAPIUserContextRequired` and `middleware.RefuseAPIInsufficientScope` share the
  same refusal logging, error envelopes and Bearer/DPoP `WWW-Authenticate` challenges with
  `RequireValidSession`, `RequireUserBoundToken`, `RequireBearerTokenScope*` and `RequireAbility`,
  so handlers that re-evaluate live authority inside a write transaction and roll back on refusal
  emit the identical standard API response after rollback without writing responses or logs inside
  a retryable transaction (#1170 decision 3)

### Refresh Token
Exchange refresh token for new access/refresh tokens. Works with auth code and ROPC flows.
- Endpoint: `POST /auth/token` (grant_type=refresh_token)
- Offline tokens: Configurable idle timeout and max lifetime per client/globally
- Revocation: Old refresh token revoked on use, new one issued
- Liveness: `liveness.FindRefreshToken` reads the row with its code, user and client, and
  `liveness.RefreshToken` judges it: for a row not revoked, its `iss` and `aud` each exactly the
  current issuer, read from the claims alone and storing nothing, so an issuer change refuses every
  earlier refresh token and changing it back restores them (#710); then user enabled, the row's
  generation current, a password grant token's authentication instant, the code not revoked, no
  family revocation record, then the session (session-bound) or the maximum lifetime and the code's
  session owner (offline), and last the row's own revocation. A rotated token of an earlier issuer
  skips the issuer comparison and is judged as any rotated token, so its replay still contains the
  family. The validator matches the client to the token and the DPoP key between the two calls,
  answers the issuer refusal with "The refresh token is invalid." and a Warn record naming both
  issuers, keeps PKCE, which it answers before the family and session refusals, and for live tokens
  first refuses a password-grant token whose user holds any registered level-2 sign-in method
  (`isROPCToken && signinmethods.Registry.HoldsAnyRegisteredAtLevel(signinmethods.Level2, stored.User)`,
  independent of selection, lockout and skip markers; 400 `invalid_grant`, "The refresh token is
  invalid.", revoking nothing, spending neither the refresh token nor any DPoP proof, reading
  nothing more, and writing no audit entry; browser sign-in tokens are untouched, #949 decision 5,
  #1109 decision 7), then checks
  the scope — including refusing a stored grant holding only `offline_access`
  (`oidc.ScopeGrantsNothing(tokenScope)`, `invalid_grant`, unrevoked and unaudited) and a request
  narrowed to `offline_access` alone (`oidc.ScopeGrantsNothing(input.Scope)`, `invalid_scope`,
  unrevoked and audited as `token_scope_denied`, #903) (#676, #903, #949)
- Replay first: after the shared request-syntax checks (including `scope` syntax in
  `ValidateTokenRequest`), client authentication, token expiry and ownership, and verification of
  any required key binding, a token whose own row is revoked (`liveness.RefreshTokenRevoked`), of a
  grant nothing else has ended, is handed to the redemption's containment before any live-token
  check — password-grant two-factor, what scope the refresh would issue, the consent or the user's
  permissions — reading nothing more,
  or its live successor survives a replay (RFC 9700 section 4.14.2; #250, #509, #903, #910, #949). A
  refusal added to the refresh grant for such a reason applies to a live token only, and its tests
  include the replay case. A refusal that ends the whole grant is the liveness check's, and leaves
  no live token of the family behind. The endpoint's last check of a DPoP proof still comes between
  the hand-over and the containment
- Implementation: `handler_token_refresh_token.go`,
  `protocolvalidation/token_grant_refresh_token.go`, `liveness/refresh.go`,
  `issuance/grant_refresh_token.go`

### Token revocation (RFC 7009)
A client ends one of its grants by sending a token of it.
- Endpoint: `POST /auth/revoke`, form-encoded, CSRF-exempt, CORS for registered web origins, on a
  branch of its own whose faults answer 503
- Order: the client authenticates first through `clientauth` (a public client by `client_id`
  alone); the token parser refuses a malformed or non-RS256 token before reading a key, and checks
  any other against the current key and then each stored one; the token says its type (an access token by its `at+jwt` header, a refresh token by its `typ` claim), and
  `token_type_hint` is never read
- Ownership before state: the endpoint settles whose token it is before reading anything about the
  token's state (#949 decisions 4 and 9), so a public caller presenting a stolen token cannot learn
  whether it still works. Still answered 200 before any ownership comparison: a token the parser
  refuses, one that is neither an access nor a refresh token, and a refresh token with no stored
  row. An access token's owner comes from `liveness.AccessTokenOwner`: its signed
  `client_internal_id` claim with no database read, or, for an older token without that claim, the
  existing identity-only checks (`client_id` lookup, creation time and, for the same second, the
  record of deleted identifiers; 200 with no audit entry when no owner can be established). A
  refresh token's owner comes from `liveness.RefreshTokenOwner`, which calls
  `GetRefreshTokenOwnerClientIDByJTI` to project only the token's JTI (for exact-match verification)
  and its owning client id (`refresh_tokens.client_id` for a password-grant token, `codes.client_id`
  for a code-descended one) without selecting or scanning any grant state column. Another client's
  token is always 400 `invalid_grant`, "The token was issued to another client.", whether it works
  or not and whether or not its owner is disabled, with nothing revoked and
  `token_revocation_refused` recorded. Once the caller is the owner, an access token is judged by
  `liveness.AccessToken` and a refresh token by `liveness.FindRefreshToken` and
  `liveness.RefreshToken`; an access token that is live or refused only because its issuing
  flow is off (`FlowDisabled`, alone or together with lost permission authority), its holder lacks
  a permission it carries (`PermissionNotHeld`), or, for a user's token, its client's
  administrative scope allowance was withdrawn (`AdministrativeScopeNotAllowed`)
  (`verdict.Revocable()`, every other check having passed) is still revoked so turning the flow
  back on or restoring the authority afterwards leaves the token refused (#944 decision 10, #968
  decision 4, #969 decision 6). Any other non-live token of the owner is answered 200 with nothing
  revoked or recorded
- Refusal auditing: the handler uses `ratelimit.Gate`, as rate-limit refusals do, to record at most
  one `token_revocation_refused` per verified token owner client id per minute window per instance.
  The gate is shared across access and refresh tokens and callers: changing public client
  identifiers, tokens or hints cannot reset it. Every request is still refused and counted;
  successful revocations are audited independently
- Revocation: `revocation.RevokeGrantTx` records the family under
  `client_revoked` and revokes every member in one transaction; `revoked_grant` is written after the
  commit. It ends no session and no other grant
- A revocable access token without `grant_id` (client credentials, implicit) is revoked by its jti:
  `revocation.RevokeAccessToken` stores the jti with the token's `exp` in `revoked_access_tokens`,
  on no transaction (a lookup, then an insert a concurrent revocation's row refuses as a duplicate),
  and `revoked_access_token` is written only by the call that stored it. `liveness.AccessToken` refuses a token without `grant_id` while its jti is stored, or
  when it carries none, so a second revocation answers 200 as an invalid token; a token with
  `grant_id` never reads the table. The cleanup worker deletes a stored jti once its token expired
  more than `record.InstanceClockSkewAllowance` (five minutes) ago — the stored `expires_at` stays
  the token's own `exp`, and the shared allowance covers instances whose clocks run behind the
  sweeper's (#949 decision 6)
- A fault reading the database or the keys answers 503 `temporarily_unavailable`, never 200.
  `goiabada_revocation_requests_total` counts each answer by outcome (#676)
- Implementation: `handler_revoke.go`, `revocation/revocation.go`, `revocationmetrics`

### Disconnect
A user, or an administrator acting for them, ends everything the user holds with one client.
- Entry: `POST /account/applications/disconnect` on the auth server's Applications card (via
  `accountops`), `DELETE /api/v1/account/connected-clients/{clientId}` (Account API), and
  `DELETE /api/v1/admin/users/{id}/connected-clients/{clientId}` (from a user's Connected clients
  tab in the admin console); withdrawing a consent,
  `DELETE /api/v1/account/consents/{id}` and `DELETE /api/v1/admin/user-consents/{id}`, is a
  disconnect of the consent's client (#135 decisions 1 and 2). The two `GET .../connected-clients`
  list the clients a user holds a stored consent or a live refresh token with (decision 4)
- Operation: `revocation.DisconnectClientTx` for self-service (`DELETE /api/v1/account/...`) and
  `revocation.DisconnectClientWithHooksTx` for administrative routes (`DELETE /api/v1/admin/...`),
  in one transaction: administrative disconnects take `AcquireManagePermissionRow` first on every
  attempt for every caller and, for callers below `authserver:manage`, re-check the owning user's
  target ceiling before collecting logout recipients, deleting any consent or sweeping grants
  (even when no consent exists), rolling back with `403 MANAGE_SCOPE_REQUIRED`, one
  `administrator_change_refused` audit entry and no sweep or delivery when the user became an
  administrator (`authserver:manage` skips target-policy reads; #1135 decisions 2, 4 and 6). Then:
  the consent's deletion when the caller passes one (`DeleteUserConsent` reports whether this call
  deleted the row), the user's unredeemed codes with the client marked revoked, each family of the
  user's refresh tokens with the client recorded under `client_disconnected`, and the live ones
  revoked, session-bound, offline and password grant alike. Sessions, the generation and the
  user's other clients are untouched
- Answer: from what the transaction changed, `DisconnectResult.Changed`: the consent deleted, a
  code marked, a token moved from live to revoked or a family newly recorded. A call that changed
  nothing, such as a repeat or a consent another request deleted first with nothing left to end,
  answers 404 `NOT_FOUND` and writes no audit entry. Otherwise `disconnected_client` is written
  after the commit, with `deleted_own_user_consent` or `deleted_user_consent` beside it only when
  this call deleted the consent (#135 decisions 2 and 6)
- Telling the client: after any administrative `BeforeDisconnect` lock and policy reads, the
  transaction reads its logout tokens before its consent and grant writes (`disconnectDeliveries`),
  and `DisconnectResult.LogoutDeliveries` carries them only when the call changed something; the
  caller sends them after the commit. See Back-channel logout below
- Gap: a code exchange that claimed its code before the commit and writes its first refresh token
  after it finishes, and its grant is live (#135 decision 11)
- Not reached: implicit-flow access tokens, which belong to no grant for a disconnect to revoke
  (decision 8; they end when their session ends, their jti is revoked, or the implicit flow is
  turned off for their client, #968), and a password-grant client, which can get new tokens at once
  with the user's password since that grant asks for no consent
- Implementation: `handler_api_account_connected_clients.go`, `handler_api_user_connected_clients.go`,
  `handler_api_account_consents.go`, `handler_api_user_consents.go`, `revocation/revocation.go`

### Hinted sign-out
A sign-out at `/auth/logout` with a confirmed `id_token_hint` ends the hint's client's part of the
session and revokes that client's session-bound grants from it (#135 decision 9).
- Hinted POST parking (#948 decisions 1, 2 and 7): a cross-site `POST /auth/logout` carrying an
  `id_token_hint` arrives without the `SameSite=Lax` session cookie, so `HandleLogoutPost` ends
  nothing and writes nothing to the browser's session (while staying behind `pageChain`'s shared
  session upkeep). It classifies the hint with `classifyIDTokenHintParams` leaving out only the
  comparison with the browser's session (`browserSessionIdentifier = ""`). A passing hint
  (including an unexpired hint whose session is already gone) is parked in `parked_requests` via
  `parkedrequest.Park` under `parkedrequest.EndpointLogout` for five minutes, holding only the five
  parameters `/auth/logout` reads (`id_token_hint`, `client_id`, `post_logout_redirect_uri`,
  `state`, `ui_locales`) with its query-then-body reading (a non-empty query value wins, and an
  empty query value falls back to a non-empty form value), an empty `state=` kept apart from an
  absent one, and an encrypted hint still encrypted, and answered `303 See Other` to
  `<baseURL>/auth/logout?request_handle=…` with `Cache-Control: no-store`. A failing hint keeps the `303` to
  `/auth/logout` without `id_token_hint` and `client_id`; a session/user lookup or park failure
  answers 500. `HandleLogoutGet` consumes the handle via `parkedrequest.Consume` for
  `EndpointLogout`, restores the five parameters before refining `ui_locales` and checking the hint
  again in full against the browser's session, and answers any unusable handle (malformed, unknown,
  expired, already used, issued by another endpoint, repeated, or sent beside any of the five
  sign-out parameters, with the latter two refused before consuming) with the consent page and no
  return to the app. A hintless POST remains the consent form's same-origin confirmation and runs
  directly.
- Browser-session rules (#948 decisions 3, 6 and 7): `classifyIDTokenHintParams` counts the
  browser as signed in to a session only when its `UserSession` row exists and passes
  `sessionLive(settings, …)` (within idle timeout and maximum lifetime). A timed-out browser
  session therefore does not conflict with a hint naming another session, and `finishLogout`
  clears the browser session (`MaxAge = -1`) on a confirmed hint only when
  `browserSignedInToHintSession` is true; otherwise the sign-out writes nothing to `httpSession`,
  leaving any sign-ins in progress intact while `pageChain`'s shared upkeep (cookie refresh and
  dangling-pointer removal) continues as on every page.
- Operation: `revocation.EndClientPartTx`, in one transaction under the session's row: the client's
  row deleted, the session too when the client was its last, then
  `RevokeUnusedCodesBySessionIdentifierAndClientID` and the client's session-bound tokens from the
  session (`GetSessionBoundRefreshTokensBySessionIdentifierAndClientID`, the tokens whose own
  `session_identifier` is the session's), each family recorded under `client_signed_out` before the
  live ones are revoked. Whether other clients share the session decides only whether it is deleted
- Untouched: the client's offline tokens (Back-Channel Logout 1.0 section 2.7: they "normally SHOULD
  NOT be" revoked), its used codes, its grants from other sessions, every other client's grants, and
  everything a hintless sign-out ends
- Audit: `revoked_sign_out_grants` after the commit, beside `deleted_user_session_client`, whenever
  the client's part ended, with the tokens it moved from live to revoked and the codes it marked
- Gap: a code exchange already under way when it commits may finish, as for a disconnect (#135
  decision 11)
- Implementation: `handler_logout.go`, `revocation/revocation.go`

### Token introspection (RFC 7662)
An API, calling as a confidential client, asks whether a token is active.
- Endpoint: `POST /auth/introspect`, form-encoded, CSRF-exempt, no CORS; every other method is
  answered 405 with `Allow: POST` and `no-store` by `HandleIntrospectOtherMethods`, registered for
  the path on the same branch, whose faults answer 500 and count as `error`
- Order: the client authenticates first through `clientauth.AuthenticateConfidential`, which
  refuses a public client 401 `invalid_client` whatever it sent (section 4); the token parser
  refuses a malformed or non-RS256 token before reading a key; `token_type_hint` is never read
- An access token is active when `liveness.AccessToken` finds it live — including that its issuing
  flow is still on for its client (#968) and the permission checks above, so an access token whose
  holder (user or client) lacks any permission it carries is answered `{"active": false}` to every
  caller, never narrowed (#969 decisions 1 and 2) — and its `aud` names a resource on the caller's
  introspection resources (`clients_introspection_resources`, compared exactly); a refresh token
  only to its own client, compared before `liveness.RefreshToken` runs, so another client's token
  reads nothing of its grant, while its issuing flow is enabled
  (`record.Client.IsRefreshIssuingFlowEnabled`), and, for a password-grant token, while its user
  holds no registered level-2 sign-in method (`signinmethods.Registry.HoldsAnyRegisteredAtLevel`,
  independent of selection, lockout and skip markers), which the grant also refuses (#949 decision
  5, #1109 decision 7). For a refresh
  token, active means live, not that a refresh would pass: the grant's consent, permission and
  scope-allowance re-checks run only at the token endpoint. Introspection has no side effect: a
  rotated refresh token is answered inactive and triggers no replay containment
- Every other token is exactly `{"active": false}`. An active access token carries the token's own
  `scope`, `client_id`, `sub`, `aud`, `iss`, `exp`, `iat`, `nbf`, `jti` and `token_type`, which is
  `DPoP` beside a `cnf` with the token's `jkt` when the token carries `cnf.jkt`
  (`issuance.AccessTokenThumbprint`, RFC 9449 section 6.2), `Bearer` otherwise, and never includes
  the `roles` claim array even when `scope` contains `roles` (#1119); a refresh
  token `scope`, its client's `client_id`, `sub`, `iss`, `exp`, `iat` and `jti`. Every answer carries
  `Cache-Control: no-store`; a fault answers 500, never inactive. No audit event;
  `goiabada_introspection_requests_total` counts each answer by outcome (#676)
- Implementation: `handler_introspect.go`, `clientauth`, `liveness`, `introspectionmetrics`

### Back-channel logout (OpenID Connect Back-Channel Logout 1.0)
The auth server tells an app that a session it was on ended, by POSTing a logout token to the
client's back-channel logout URI (#784).
- Triggers: an end of a session still valid when it ended, judged by the idle timeout and maximum
  lifetime, never `max_age`. Expiry tells nobody (decision 1). Today these are:
  - the account session end and the cross-user handover at `/auth/completed` through
    `revocation.TerminateUserSessionTx`, and the admin session end through
    `revocation.TerminateUserSessionWithHooksTx`, whose `live` argument is the caller's judgement;
  - a sign-in's removals in `usersession.StartNewUserSession` (`replaced_by_sign_in`,
    `same_device`, `session_cap`), each `Removal` carrying its `LogoutDeliveries`;
  - a sign-out at `/auth/logout`: a confirmed hint tells only the hint's client, for its part of the
    session; a hintless one ends the session in a transaction that reads every app first (decision 2);
  - the credential sites, through `revocation.RevokeUserAuthStateTx`'s `LogoutNotice`, and the
    deletion of a user, through `revocation.UserWideDeliveries` inside the deletion's transaction,
    under `GetUserByIDForUpdate` and before `DeleteUser` cascades the sessions and grants away. Every
    deletion of a user must call it there
  - a disconnect, which ends no session (#135 decision 3): the client alone, with a `sub`-only
    token, or, when it has `backchannel_logout_session_required`, a `sub`+`sid` token per valid
    session of the user it is on and nothing when it is on none. `revocation.DisconnectClientTx`
    (and `revocation.DisconnectClientWithHooksTx`, after its `BeforeDisconnect` hook takes
    `AcquireManagePermissionRow` and re-checks the user target ceiling for callers below
    `authserver:manage`) reads the client, the user and, for `sid`, the sessions and their apps
    with ordinary reads before its consent and grant writes and takes no session row: it deletes
    nothing to hold them for, and a read made after the sweep could wait, on SQL Server, for a
    termination that waits for the tokens the sweep holds. The client's row on each session stays
- Two shapes (decision 3). A user-wide end (`LogoutNotice.UserWide`: disabling or deleting the
  user, a password reset, an administrator setting the password) sends one `sub`-only token to each
  app with a URI on any stored session of the user, valid or not, or holding an unrevoked, unexpired
  refresh token (`GetUsableRefreshTokenClientIDsByUserID`, read before the sweep revokes them); an
  app with `backchannel_logout_session_required` gets `sub`+`sid` per valid session instead, and
  nothing for a grant alone. The user's own password change is session-specific: `sub`+`sid` per
  app on each ended valid session, never the kept one. The `recover` command is a user-wide end too
  (decision 11): `recovery.Run` builds the notice from the settings it reads, and the command
  delivers `Outcome.Revocation.LogoutDeliveries` itself after the commit, through
  `backchannel.NewCommandSender`'s `SendAndWait`, which runs them at once and waits; no job budget
  and no metric apply, and its `sent_logout_token` entries name the command under `command`. The
  command opens the signing key with the server's two-key data cipher (`readRecoverDataKey`), the
  current key and then `GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS`, so a recovery between a rotation's
  swap and the end of `reencrypt` still signs its tokens, and re-encrypts nothing (#794). A data
  key that is unusable, or a signing key neither key opens, leaves the recovery committed and the
  apps untold, said on stderr
- Recipients are collected inside the end's transaction, under each ended session's row
  (`AcquireUserSessionRow`), before the deletion cascades the session's apps away. The apps and their
  clients are read with `GetCommittedUserSessionClients`, a locking read on MySQL, so a sign-in that
  added an app after the transaction's first read is still told; an ordinary read there answers
  InnoDB's snapshot. A row already gone names nobody. Self-service and handover terminations and
  both sign-outs take that session's row first and hold no users row; an administrative
  termination (`HandleUserSessionDelete` via `revocation.TerminateUserSessionWithHooksTx`) takes
  `AcquireManagePermissionRow` first, then `AcquireUserSessionRow` (even without a subject, so
  MySQL's snapshot is not fixed before the wait), and for callers below `authserver:manage`
  re-checks the owning user's target ceiling before reading recipients or deleting and sweeping,
  still holding no users row: the subject is read before the transaction (#1135 decision 6). A
  sign-in takes the user's row first, then the session it replaces, if any, and after its own
  writes each other session it removes. A user-wide end and a credential change take the user's
  row first (the generation increment, or `GetUserByIDForUpdate` for a deletion and the
  administrator's disable), then each of the user's sessions in id order, as the
  [data guide](data.md#transactions) sets out. On MySQL, where at REPEATABLE READ a transaction's
  first ordinary read fixes the snapshot every later one answers, a deletion and the disable make
  no ordinary read before the user's row: their administrators' lock reads `FOR SHARE` there. The
  sessions and refresh tokens a sign-in committed while they waited for that row are therefore
  among those they tell, and the disable ends and revokes them (#796). The hinted
  sign-out (`revocation.EndClientPartTx`) deletes the hinting app's row, and the session when that
  app is its last as read under the row, so an app a sign-in added after the sign-out first read the
  session keeps it, and revokes the app's session-bound grants (see Hinted sign-out above); it tells
  the hinting app after the commit. Each caller hands its deliveries to
  `backchannel.Sender.Send` after the commit, beside its audit events
- The token: `typ: logout+jwt`, RS256 under the current signing key's `kid`; `iss`, `aud` (the
  client identifier), `iat`, `exp` 120 seconds on, `jti`, the back-channel logout event with `{}`,
  `sub`, and `sid` for a session end; no `nonce` or `nbf` (decision 4). The typed header is what
  `issuance.HasIDTokenHeader` refuses as an `id_token_hint` (decision 12)
- Delivery: each one an after-response job, `ClassBackchannelLogout` or, for a client created
  through DCR, `ClassBackchannelLogoutSelfRegistered`. The URI is checked again with
  `urlmatch.CheckBackchannelLogoutURI` (http only for an administrator's confidential client), else
  `skipped`. At most three attempts at about 0, 15 and 60 seconds with jitter, each with a 5-second
  deadline, none that could outlive the token; the same token every time; no redirect followed. Any
  2xx is `delivered`; 408, 429, 5xx, a timeout and a connection failure are retried; another status
  is `refused`; a certificate failure, or no success after the last attempt, is `failed` (decision 5)
- Address guard (decision 7): a delivery to a client created through DCR, whoever set its URI, goes
  through `backchannel.newDeliveryClients`' guarded client: no proxy, and a `net.Dialer.Control`
  that refuses any dialed address `publicUnicast` rejects (loopback, RFC 1918, `fc00::/7`,
  link-local, unspecified, multicast, broadcast, and every IANA special-purpose block that is not
  globally reachable, with 6to4, IPv4-compatible and site-local; IPv4-mapped and NAT64
  `64:ff9b::/96` addresses are judged by the IPv4 address they carry). Control sees the resolved
  address, so DNS rebinding gains nothing. A refusal is final, `blocked`. An administrator's client
  uses a separate transport with the environment's proxy and reaches any address
- Each delivery counts on `goiabada_backchannel_logout_deliveries_total` by outcome, writes
  `sent_logout_token` when it finishes, and one Warn record when it was not delivered (decision 8)
- Discovery advertises `backchannel_logout_supported` and `backchannel_logout_session_supported`
- Implementation: `backchannel`, `revocation/revocation.go`, `authflow/completion.go`,
  `usersession/usersession_manager.go`, `handler_logout.go`,
  `handler_api_account_sessions.go`, `handler_api_users_sessions.go`, `handler_api_users_crud.go`,
  `handler_api_account_password.go`, `accounthandlers/handler_reset_password.go`,
  `handler_api_account_consents.go`, `handler_api_user_consents.go`

### Implicit Flow (Deprecated)
Legacy flow returning tokens directly in redirect URI fragment. **Deprecated in OAuth 2.1.**
- Endpoint: `GET /auth/authorize` with `response_type=token|id_token|id_token token`
- Disabled by default. Enable via `Settings.ImplicitFlowEnabled` or `Client.ImplicitGrantEnabled`;
  existing implicit-flow access tokens are also refused by `liveness.AccessToken` while the
  client's resolved implicit setting is off (#968)
- Security risk: Tokens exposed in browser history and to every script on the page
- Implementation: `handler_auth_issue.go`, `authflow/issuance.go`, `issuance/grant_implicit.go`,
  `protocolvalidation/authorize_validator.go`

### ROPC - Resource Owner Password Credentials (Deprecated)
Direct username/password exchange for tokens. **Deprecated in OAuth 2.1** due to credential
exposure. The existing RFC 9700 section 2.4 departure remains with #702; this legacy grant is
disabled by default, neither expanded nor claimed compliant with RFC 9700 section 2.4 (#1109
decision 7).
- Endpoint: `POST /auth/token` (grant_type=password, username, password)
- Disabled by default. Enable via `Settings.ResourceOwnerPasswordCredentialsEnabled` or per-client
  (`Client.ResourceOwnerPasswordCredentialsEnabled`); existing password-grant access tokens
  (initial or refreshed) are also refused by `liveness.AccessToken` while the client's resolved
  password setting is off (#968)
- Rate limited. Blocks disabled users, users who hold any registered level-2 sign-in method
  (`signinmethods.Registry.HoldsAnyRegisteredAtLevel(signinmethods.Level2, user)`, independent of
  selection policy, lockout and skip markers, shared across initial validation, the locked first
  issuance recheck, refresh validation and refresh-token introspection, #1109 decision 7), and users
  who owe the acceptance
  step a legal document for the client (`invalid_grant`, #622; the description depends on
  `Client.HasBrowserSignIn`, telling a client with a browser sign-in to sign in to the app and one
  with none to accept at another app the document applies to or add a browser flow, #909). Logs
  `audit.EventROPCAuthFailed`
  on every `invalid_grant`, but charges the failure budgets only for a
  `protocolvalidation.WrongCredentialsError`, the validator's one answer to a wrong password, an
  address with no account and an account with no password yet: a refusal after a right password
  spends nothing, as at the sign-in form (#908). After password verification, `validateROPCScopes`
  refuses `offline_access` alone through `oidc.ScopeGrantsNothing` with `invalid_scope` (audited as
  `token_scope_denied`; an omitted scope still defaults to `openid`, #903)
- The initial grant rechecks the account under the user row lock before inserting its first
  refresh token (#1206). If the account is gone, disabled or its `auth_state_generation` differs
  from the password check's snapshot, issuance returns `ErrPasswordGrantStale`. The endpoint
  answers `400 invalid_grant`, audits `ropc_auth_failed` and charges no wrong-password budget.
  No tokens are returned or stored. If issuance commits first, the revocation sweep sees the
  grant. The rules for validating already issued access tokens are unchanged.
- A change of a client's identifier revokes the client's grants in the rename's transaction
  (`revocation.RevokeClientGrantsTx` under `ReasonClientIdentifierChanged`, #710 decision 5), and
  all level-2 enrollment revokes the user's live password-grant grants at every client in the
  enrollment's transaction through one shared transactional call (`revocation.RevokePasswordGrantsTx`
  calling `revocation.RevokePasswordGrants` under `ReasonTwoFactorEnabled`, used by
  `otpcredential.Establish`, #949 decision 5, #1109 decision 7). A password grant has no code to
  mark, so the initial grant writes its first refresh token in a transaction that takes the user's
  row first with `GetUserByIDForUpdate` (matching `IssueAuthCode`'s users-before-clients lock order;
  #949 decision 8) and then reads the client with `GetClientByIDForUpdate`, both locking reads that
  write nothing. If an enrollment committed first (including an enrollment followed by removal,
  which clears holding while advancing `Level2Generation`, or any `Level2Generation` mismatch), the
  grant sees `HoldsAnyRegisteredAtLevel(signinmethods.Level2, currentUser)` or a changed
  `Level2Generation` and returns `ErrPasswordGrantTwoFactorEnabled`, answered
  with `protocolvalidation.PasswordGrantTwoFactorRefusal()` (`400 invalid_grant`), auditing
  `ropc_auth_failed` and charging no wrong-password budget; if a rename or deletion committed
  first, it returns `ErrPasswordGrantClientRenamed`, answered `invalid_client` ("Client does not
  exist."); either way nothing is issued. `password_grant_rename_ordering_test.go` and
  `password_grant_otp_ordering_test.go` show both orders on every engine
- Implementation: `handler_token_password.go`, `protocolvalidation/token_grant_password.go`,
  `issuance/grant_password.go`

### Dynamic Client Registration (RFC 7591)
Programmatic client registration for MCP clients, native apps, etc.
- Endpoint: `POST /connect/register`
- Disabled by default. Enable via `Settings.DynamicClientRegistrationEnabled`
- Creates public or confidential clients based on `token_endpoint_auth_method`
- Rate limited. Returns client_id and client_secret (if confidential)
- The answer's `grant_types` and `response_types` are built from the stored client, not the
  request (`registeredGrantTypes`, `registeredResponseTypes`), and the audit entry records the same
  grant list. A registration naming neither `authorization_code` nor `client_credentials` is
  refused `invalid_client_metadata` (#708)
- A confidential registration stores its method in `clients.token_endpoint_auth_method`
  (`client_secret_basic` or `client_secret_post`); every other client holds the empty string. The
  whole-row `UpdateClient` never writes it, and `SetClientPublic`'s transition clears it. Client
  authentication holds the client to it (above). The audit entry records the answer's method,
  `none` for a public client (#708)
- Implementation: `handler_dynamic_client_registration.go`

## Authentication Flow (Authorization Code)

The auth code flow uses a state machine tracked in `AuthContext` (stored in the server-side session
store, keyed by a cookie (#266)). A browser holds up to five ceremonies side by side, each its own
`AuthContext`, under the session key `AuthContexts` (`ceremony.Store`,
`ceremony.MaxHeldCeremonies`), so two tabs signing in to two applications both finish, and a link or
redirect from another site starts its own ceremony and ends none. `/auth/authorize` adds its
ceremony beside the others, a step's save makes its ceremony the most recently written, and an add
beyond five pushes out the least recently written. A rotation of the browser session's identifier,
at an accepted password or code and at `/auth/completed`'s rotations, is for the user the ceremony
authenticated and removes every held ceremony carrying another user (`heldRotation`), so a ceremony
someone abandoned after their password does not ride into the next user's session, where whoever
used the browser then could finish it as them. The key the one ceremony was held under before,
`AuthContext`, is never read, and the store's first write to a session removes it (#246).

### ACR Levels (Authentication Context Class Reference)
Defined in `src/authserver/internal/record/acr_level.go`:
- **`urn:goiabada:level1`** - Password only (single factor)
- **`urn:goiabada:level2_optional`** - Password plus a second factor if enrolled, unless a remembered browser skips it
- **`urn:goiabada:level2_mandatory`** - Password + OTP required (user must enroll if not already)

Target ACR determined by: the first level in the `acr_values` param of the authorize request, raised
to `Client.DefaultACRLevel`, which is a floor `acr_values` never lowers (#240); with no
`acr_values`, the client's level

### Auth States (State Machine)
The values below are the string constants declared in
`src/authserver/internal/ceremony/auth_context.go`, and `AssertAgentDocs` in
`core/guard/agentdocs.go` holds this section's roster to them: a state declared there with no row
here, or a row here naming no constant, fails core's unit tier. There is no single order: a
ceremony's path depends on the target ACR, the session, and `prompt`.

| State | Assigned by | When |
|---|---|---|
| `requires_level_1` | `authflow.Authorization`, `authflow.AccountCeremony` | four authorization conditions (a deferred error is parked; `prompt=login`; `id_token_hint` names another user; no valid session), or an internal account ceremony starting fresh (no live owned session, `ExpectedSubject` mismatch, disabled user, Delete Account `AccountFlowID != ""`, or stale `auth_time`) (#1275) |
| | `authflow.Level1Completion`, `authflow.Level2Selection`, `authflow.OTPPrompt`, `authflow.OTPSubmission`, `authflow.RecoveryCodePrompt`, `authflow.RecoveryCodeSubmission`, `authflow.RecoveryCodesPrompt`, `authflow.RecoveryCodesContinuation`, `authflow.KeepSignedInPrompt`, `authflow.KeepSignedInSubmission` | level 1 proof no longer stands (`checkStepProof`, `authflow/step_proof.go`): resolves the request's active deployment policy first (`ResolveUsablePolicy`, returning `ErrUnusablePolicy` for a generic 500 when either usable primary list is empty); for a session-backed ceremony (`!Level1AuthCompleted`) the browser's session is gone, foreign or invalid (with `max_age`), or for any ceremony the user's authentication generation moved on, or for a fresh level-1 ceremony (`Level1AuthCompleted`) its `Level1VerifiedAt` is missing, zero, or more than 30 minutes old (`ceremony.Level1ProofExpired`), or any freshly proved method (`FreshLevel1Method`, `FreshLevel2Method`) is no longer accepted under the active policy (`method_disallowed`), through `Restart()` (#945, #1167, #1109, #1110) |
| | `authflow.PasswordPrompt`, `authflow.PasswordSubmission` | password no longer accepted at level 1 by the active policy (`method_disallowed`), through `Restart()` |
| | `authflow.LegalAcceptance`, `authflow.ConsentPrompt`, `authflow.ConsentSubmission` | bound proof no longer stands (`checkBoundStepProof`, `authflow/step_proof.go`): resolves the active policy first, then checks that the browser's session is live and owned (without `max_age`), the user's authentication generation matches (the 30-minute level-1 proof cap no longer applies once recorded in a session), and any freshly proved method remains accepted under the active policy (`method_disallowed`), through `Restart()` (#945, #1109, #1110) |
| | `authflow.Completion` | no reusable session and `!Level1AuthCompleted`, or the user's authentication generation moved on since the ceremony authenticated, or the ceremony's level-2 evidence no longer stands under the active policy and generation (`Level2Evidence.StandsForWithRegistry`), or a fresh level-1/level-2 proof is disallowed under the active policy (`beforeBindingFreshProofDisallowed` / `ErrFreshProofDisallowed`), or for a fresh level-1 ceremony (`Level1AuthCompleted`) its `Level1VerifiedAt` is missing, zero, or more than 30 minutes old (`ceremony.Level1ProofExpired`, #945, #1109, #1110), checked before any session is bound and again by the session write under lock (restart route 1, through `Restart()`) |
| | `authflow.Issuance` | bound session gone, expired or foreign, or the user's authentication generation moved on since the ceremony authenticated, or the ceremony's level-2 evidence no longer stands under the active policy and generation, or a fresh proof is disallowed under the active policy (`sessionFreshProofDisallowed`), checked again by the issuer, or the ceremony's level claims a second factor its methods do not name (#199), or late remembered-browser permission loss on a marked optional code (entry, cookie, bound snapshot, or policy no longer standing under lock, #1172 decision 8), and not `prompt=none` (restart route 2, through `Restart()`) |
| `level1_choice` | `authflow.Level1Selection` | several usable level-1 methods, awaiting an explicit button on the shared form |
| `level1_password` | `authflow.Level1Selection` | password is the only usable level-1 method |
| `level1_password_completed` | `authflow.PasswordProof` | Go constant `AuthStateLevel1Completed` (wire value `level1_password_completed`, written by `RecordLevel1Verified`, also recording `FreshLevel1Method`): a first-level proof verified — today a password verified at `/auth/pwd` with the user enabled (`authflow.PasswordSubmission`, gated by active policy and `MethodAccountNeedsMet`), or just chosen at registration without verification, at activation or at a password reset, carrying on the sign-in the Create an account or Forgot your password? link named while the browser holds it at `level1_password` or `level1_choice` and active settings accept `pwd` (`accounthandlers.carryOnSignIn`, #622, #812, #1109, #1110) |
| `level1_existing_session` | `authflow.Authorization`, `authflow.AccountCeremony` | valid session, hint matches, user enabled (and for internal account ceremonies, `Freshness.Recent` holds and only a `remembered_browser` or ACR gap remains). Password entry is skipped and `/auth/level1completed` accepts this state directly (#1275) |
| `requires_level_2` | `authflow.Level1Completion` | once the sign-in's level 1 proof stands (`checkStepProof`, #945): for a session-backed ceremony, a required second proof excluded by client or deployment policy, target ACR above the owned session's ACR, or equal-level remembered-browser step-up when a marked optional session cannot reuse its remembered browser for an optional target (#1172 decision 6), or the session's `Level2Generation` differs from the user's and the target is above level 1, or the target is `level2_mandatory` and the user holds no level-2 method (a session-backed ceremony with no valid owned session restarts at `requires_level_1` instead); for a ceremony that verified the password itself (`Level1AuthCompleted`), which counts no session (#537), any target above level 1 |
| | `authflow.Completion` | a provisional remembered-browser skip declined before or during locked binding (`fallbackFailedSkip`, #1172 decision 5): abandons tentative skip changes, clears `RememberBrowserSpent`, marks `RememberBrowserSkipAttempted = true` so `/auth/level2` does not select another skip in this attempt, and preserves the valid password proof and Stay signed in answer; or locked optional reuse declined for an adopted marked session (`requireStepUpForDeniedReuse`, #1172 decision 6) |
| `level2_otp` | `authflow.Level2Selection` | `level2_optional` with OTP enabled (when no provisional remembered-browser skip was selected), or `level2_mandatory` (enrolment happens at `/auth/otp` if needed) |
| `level2_recovery_code` | `authflow.Level2Selection` | The user chose a recovery code at `/auth/level2` while holding an accepted primary and at least one unused code |
| `level2_recovery_codes` | `authflow.OTPSubmission` | First Level 2 enrollment created a set: the ceremony holds the account's new recovery codes (`RecoveryCodes`) until `/auth/recovery-codes` first renders them; that render takes them off in one conditional write (`ceremony.Store.TakeRecoveryCodes`) and shows only what it took, so a reload or an overlapping load shows them no more (#257) |
| `authentication_completed` | `authflow.Level1Completion` | no step-up needed |
| | `authflow.Level2Selection` | `level2_optional` and no OTP enrolled (ordinary skip bypassing `/auth/otp`), or an eligible fresh-password `level2_optional` sign-in with an active remembered-browser candidate selected (`PurposeNewSkip`, `SelectSkipCandidate`, saving `RememberBrowserSkip` provisionally without modifying `AuthMethods` or `last_used_at`, #1172 decision 5) |
| | `authflow.OTPSubmission` | OTP verified or enrollment completed without creating a recovery set |
| | `authflow.RecoveryCodeSubmission` | A recovery code was accepted |
| | `authflow.RecoveryCodesContinuation` | Continue on the recovery-codes page |
| | `authflow.KeepSignedInSubmission` | valid `yes` or `no` answer recorded on the post-authentication question (`RecordKeepSignedInAnswer`, #1167) |
| `requires_keep_signed_in` | `authflow.Completion` | before binding a session, when `Settings.KeepSignedIn` is `ask` (Let each user choose), the ceremony proved level 1 itself with any method (`Level1AuthCompleted`), `AuthContext.KeepSignedIn` is still `nil`, and the user holds no administrative permission (#1167) |
| `requires_legal_acceptance` | `authflow.Completion` | the user holds a requested scope other than `offline_access` and owes a legal document for the client: a must-accept document in effect for all apps or for the client whose current version the user has not accepted (`legaldocuments.Reader.Owed`); the admin console's client owes none (#622, #903) |
| `requires_consent` | `authflow.Completion` | `prompt=consent`, or `client.ConsentRequired`, or `offline_access` in scope, or `authserver:manage-account` still in scope, the client neither the admin console's nor a confidential Trusted First-Party client with `ConsentRequired` off, and no stored consent covering it (`userconsent.AlwaysOwed`, #509, #1278) or a client not remembering consent (`record.Client.RemembersConsent`, a public client with Remember consent off, whose stored consent is then not read, #711) |
| | `authflow.LegalAcceptance` | the same, decided once nothing is owed |
| `ready_to_issue_code` | `authflow.SilentAuthentication` | every silent check passed, skipping every hop between |
| | `authflow.Completion` | no consent needed |
| | `authflow.LegalAcceptance` | nothing owed any more, or the documents accepted, then decided as `authflow.Completion` decides it (`routeBoundCeremony`), consent included |
| | `authflow.ConsentPrompt` | scope already fully consented, the client remembering consent (#711), no `offline_access`, no `prompt=consent` |
| | `authflow.ConsentSubmission` | approved with a ticked scope other than `offline_access` and, for an implicit response type asking for an ID token (`id_token`, `id_token token`), `openid` ticked (both checked before permissions are read; else declined with no consent saved), and at least one scope other than `offline_access` still held after permission filtering (#903, #907) |

Every step handler takes the route boundary, `handlers.CeremonyBoundary` (`auth_ceremony.go`), and
every handler that answers a client with an error the client-error responder,
`handlers.ClientErrorResponder` (`client_error_responder.go`), which holds the emission gates, the
query, fragment and `form_post` encodings, the refusal interstitial, the `server_error` fallback
and — for internal account step-up ceremonies — the localized `/auth_error.html` refusal page
(`renderInternalAccountError`, #1287), and clears nothing; the route table builds one of each. Every step but `/auth/authorize` begins with
the boundary's `beginStep`, which reads the request's settings before anything else (a request
without them is the 500 page carrying `reqctx.ErrNoSettings`, as it is at `/auth/authorize`, which
reads them first too), then loads the ceremony and gates its state as below. It first reads, in the
boundary's `loadAuthContext`, the ceremony the request names, through the one rule
`ceremony.RequestedID`: the `ceremony` query parameter on a GET, built into every redirect between
steps by `stepRedirect`, and the `ceremonyId` form field on a POST. A browser holding no ceremony at
all goes to the Account Hub, or gets the "no longer active" page, 400, while the hub is off. An id missing, or naming a ceremony the browser does not hold while it
holds others, gets the "no longer active" page, 400, and the `auth_ceremony_mismatch` audit event,
whose details describe the ceremony the browser most recently wrote. Each route then gates on the
state it finds through `requireAuthState`, which answers 400 when it is not one it accepts (#246,
#437):

| Route | Method | Accepts | On mismatch |
|---|---|---|---|
| `/auth/authorize` | GET | anything, mints a new context, from the query or from a parked request | n/a |
| `/auth/authorize` | POST | parks the request, answers 303 to the GET | n/a |
| `/auth/level1` | GET | ceremony id first, then `requires_level_1` or `level1_choice` | 400, 400 |
| `/auth/pwd` | GET | ceremony id first, then `level1_password` or `level1_choice` | 400, 400 |
| `/auth/pwd` | POST | ceremony id first, then `level1_password` or `level1_choice` | 400, 400 |
| `/auth/level1completed` | GET | ceremony id first, then `level1_password_completed`, `level1_existing_session` | 400, 400 |
| `/auth/level2` | GET | ceremony id first, then `requires_level_2` | 400, 400 |
| `/auth/level2` | POST | ceremony id first, then `requires_level_2` or a registered verification or setup state (today `level2_otp` or `level2_recovery_code`) | 400, 400 |
| `/auth/otp` | GET | ceremony id first, then `level2_otp` | 400, 400 |
| `/auth/otp` | POST | ceremony id first, then `level2_otp` | 400, 400 |
| `/auth/recovery-code` | GET | ceremony id first, then `level2_recovery_code` | 400, 400 |
| `/auth/recovery-code` | POST | ceremony id first, then `level2_recovery_code` | 400, 400 |
| `/auth/recovery-codes` | GET | ceremony id first, then `level2_recovery_codes` | 400, 400 |
| `/auth/recovery-codes` | POST | ceremony id first, then `level2_recovery_codes` | 400, 400 |
| `/auth/completed` | GET | ceremony id first, then `authentication_completed` | 400, 400 |
| `/auth/keep-signed-in` | GET | ceremony id first, then `requires_keep_signed_in` | 400, 400 |
| `/auth/keep-signed-in` | POST | ceremony id first, then `requires_keep_signed_in` | 400, 400 |
| `/auth/legal-acceptance` | GET | ceremony id first, then `requires_legal_acceptance` | 400, 400 |
| `/auth/legal-acceptance` | POST | ceremony id first, then `requires_legal_acceptance` | 400, 400 |
| `/auth/consent` | GET | ceremony id first, then `requires_consent` | 400, 400 |
| `/auth/consent` | POST | ceremony id first, then `requires_consent` | 400, 400 |
| `/auth/issue` | GET | ceremony id first, then `ready_to_issue_code` | 400, 400 |

### Flow Handlers (in order)
| Handler | File | Purpose |
|---------|------|---------|
| `/auth/authorize` | `handler_authorize.go`, `authflow/authorization.go`, `authflow/silent_authentication.go` | Entry point. `authflow.Authorization` creates the ceremony, validates the request, checks the existing session and routes it to level1 or SSO; a `prompt=none` request is answered by `authflow.SilentAuthentication`, without a page. A POST (`handler_authorize_post.go`, `authflow/authorization_parking.go`) only parks the request and redirects to the GET |
| `/auth/level1` | `handler_auth_level1.go`, `authflow/level1_selection.go` | Resolves the deployment policy narrowed by the client on each GET. Redirects to the sole method (today `/auth/pwd`) or shows all usable entries in deployment order. No account lookup. An unusable policy answers 500 without saving |
| `/auth/pwd` | `handler_auth_pwd.go`, `authflow/password.go` | Password login form. Verifies the password, then `authflow.PasswordProof` rotates the browser session's identifier and records level 1 on the ceremony. Registration, activation and a password reset reach the same operation when they carry on the sign-in the Create an account or Forgot your password? link named (`accounthandlers/sign_in_continuation.go`, #622, #812); a reset proves the account as its own locked read left it, with the generation its revocation advanced to. They redirect to `/auth/level1completed` |
| `/auth/level1completed` | `handler_auth_level1.go`, `authflow/level1_completion.go`, `authflow/step_proof.go` | Checks first that the sign-in's level 1 proof still stands (`checkStepProof`), before delivering a parked error (RFC 9700 section 4.11.2) and restarting a session-backed ceremony with no valid owned session instead of sending it to level 2 (#945). Otherwise delivers a deferred authorization error if one is parked (see Deferred error redirects), else decides if level2 needed based on ACR and session state |
| `/auth/level2` | `handler_auth_level2.go`, `authflow/level2_selection.go`, `authflow/step_proof.go` | Both methods check the level-1 proof first. GET selects the first held method, offers mandatory setup or skips optional verification. POST checks an explicit choice against the current eligible methods. A transition captures `Level2Generation` |
| `/auth/otp` | `handler_auth_otp.go`, `authflow/otp.go`, `authflow/step_proof.go` | Checks first that the sign-in's level 1 proof still stands (`checkStepProof`): a session-backed ceremony whose session is gone, foreign or invalid (with `max_age`), any ceremony whose user's generation moved on, or a fresh level-1 ceremony whose `Level1VerifiedAt` is missing, zero, or more than 30 minutes old (`ceremony.Level1ProofExpired`), restarts at `/auth/level1` (302 on GET, 303 on POST) with a warning naming the reason and `user_id` and leaves submitted fields unused; a disabled account audits `user_disabled`, clears the ceremony and answers `access_denied` through `ClientErrorResponder` (#945, #1109). Otherwise OTP verification (or enrollment if user doesn't have OTP yet). Rotates the browser session's identifier, records level 2 on the ceremony (without moving `Level1VerifiedAt`). Only an enrollment that created a set goes on to `/auth/recovery-codes`, anything else to `/auth/completed` |
| `/auth/recovery-code` | `handler_auth_recovery_code.go`, `authflow/recovery_code.go` | GET and POST call `checkStepProof` under the same 30-minute cap and restart and disabled-account rules as OTP. Both require a held primary accepted by the deployment and client. A successful submission records `recovery_code` with the locked generation, rotates the browser session identifier and redirects to `/auth/completed` with 303. |
| `/auth/recovery-codes` | `handler_auth_recovery_codes.go`, `authflow/recovery_codes_step.go`, `authflow/step_proof.go` | Both GET and POST check first that the sign-in's level 1 proof still stands (`checkStepProof`, #945): a restarted sign-in shows no codes and clears any held set via `Restart()`, and a disabled account answers `access_denied`. Otherwise GET shows an enrolment's recovery codes once, taking them off the ceremony in a save before the page renders (a reload says they were already shown), and POST (Continue, `authflow.RecoveryCodesContinuation`) moves the ceremony to `authentication_completed` and answers 303 to `/auth/completed` |
| `/auth/completed` | `handler_auth_completed.go`, `authflow/completion.go` | Final auth check (a user who is not the id_token_hint's refused, a disabled user refused, a moved-on generation, a removed authenticator or a fresh level-1 ceremony past the 30-minute cap restarted with a warning, #945, #1109, all before any session is bound). When `Settings.KeepSignedIn` is `ask`, `Level1AuthCompleted` is true, `KeepSignedIn` is still `nil`, and the user holds no administrative permission, pauses at `requires_keep_signed_in` (`/auth/keep-signed-in`) without binding, rotating, or writing the device cookie (#1167). Otherwise, for a fresh level-1 proof, resolves the effective keep-signed-in policy (`resolveKeepSignedIn` / `keepSignedInForLevel1Auth`, marking administrators `NeverOutlives` and discarding any answer outside `ask`), runs session bump/create, scope filtering (`oidc.ScopeGrantsNothing` refuses an empty scope or `offline_access` alone with `access_denied`, #903), and legal/consent routing. The plan is one of three modes (`authflow/completion_decide.go`): reuse, which rotates the browser session's identifier before the bind when it raises the session; create, which confirms the ceremony, starts the session (`StartNewUserSession`, which writes nothing to the browser), then rotates and binds it to the browser session (`RegenerateSessionAndBind`), deletes it when that fails, and writes the device cookie only after; and restart |
| `/auth/keep-signed-in` | `handler_auth_keep_signed_in.go`, `authflow/keep_signed_in_step.go`, `authflow/step_proof.go` | Both GET and POST check first that the sign-in's level 1 proof still stands (`checkStepProof`, even on a malformed POST body, #1167): a restarted sign-in discards the attempt (`AuthContext.Restart`), saves the restarted ceremony before redirecting to `/auth/level1` (302 on GET, 303 on POST) without recording an answer, and a disabled account audits `user_disabled`, clears the ceremony and answers `access_denied`. Otherwise GET renders the branded "Stay signed in on this browser?" page with two equal non-primary buttons (`Yes`/`No`), and POST reads `answer` from the POST body alone (never query parameters), accepting only a single literal `"yes"` or `"no"`: any other input redraws the page at HTTP 400 with a localized alert without mutating or saving the ceremony, and a valid answer calls `RecordKeepSignedInAnswer`, saves the ceremony and answers 303 to `/auth/completed` |
| `/auth/legal-acceptance` | `handler_legal_acceptance.go`, `authflow/legal_acceptance.go`, `authflow/step_proof.go` | Both GET and POST (Decline included) check first that the sign-in's bound session (without `max_age`) and credential still stand (`checkBoundStepProof`, #945): a restarted sign-in redirects to `/auth/level1` (302 on GET, 303 on POST) without recording anything or answering the app, and a disabled account audits `user_disabled`, clears the ceremony and answers `access_denied`. Otherwise the acceptance step (#622) lists the must-accept legal documents the user owes for the client, each unticked. Accept records the versions shown (`legaldocuments.RecordAcceptances`), shows the step again for an unticked box or a version published meanwhile, and goes on to consent or issuance through `routeBoundCeremony` (refusing empty or `offline_access`-only scope with `access_denied`, #903); Decline answers `access_denied` and keeps the session. `prompt=none` answers `interaction_required` for what is owed, the password grant `invalid_grant`, and refresh is not checked |
| `/auth/consent` | `handler_consent.go`, `authflow/consent.go`, `authflow/step_proof.go` | Both GET and POST (Cancel included) check first that the sign-in's bound session (without `max_age`) and credential still stand (`checkBoundStepProof`, #945): a restarted sign-in redirects to `/auth/level1` (302 on GET, 303 on POST) without recording anything or answering the app, and a disabled account audits `user_disabled`, clears the ceremony and answers `access_denied`. Otherwise renders the user consent screen (if required), and checks the submission before reading permissions with `oidc.ScopeGrantsNothing` (empty or `offline_access` alone declined as user choice) and `oidc.HasOpenIDScope` for an implicit ID token (`id_token`, `id_token token`; missing `openid` declined as user choice with nothing saved, #907), then weighs it against the permissions the user holds now (empty or `offline_access` alone refused with `access_denied` and warning log, nothing recorded), else records it through `userconsent` (#903) |
| `/auth/issue` | `handler_auth_issue.go`, `authflow/issuance.go` | Final re-checks (redirect URI, client, flow, hint, session, user, level, live scope through `oidc.ScopeGrantsNothing`, and `oidc.HasOpenIDScope` for an implicit ID token, #903, #907), then issues the authorization code or the implicit tokens, redirects to client |

### AuthContext field rule
A sign-in splits into two types: `ceremony.Request` holds what `/auth/authorize` accepted,
including `RequestedScope` (the scope as asked for before any hop narrows `Scope` to what a user
holds), and `AuthContext`'s exported fields hold the attempt — everything an authentication writes.
`AuthContext` keeps the `Request` in an unexported field set only when creating a sign-in
(`ceremony.NewAuthContext`) or restoring one from the session store through `ceremony.Store`'s
private decoder (`storedAuthContext.toAuthContext`), and hands out a copy through
`AuthContext.Request()` (cloning `UILocales` in both directions); `AuthContext` exposes no JSON
methods, and `ceremony.Store` encodes and decodes the flat JSON through a private form built from
both structs' declarations, always into fresh sign-ins (#1089). The compiler therefore refuses a
direct write to an existing sign-in's request outside `ceremony`. A restart
keeps the request and discards the attempt: `AuthContext.Restart()` zeroes every attempt field,
puts `Scope` back from `Request().RequestedScope` and sets `requires_level_1`, so the second pass
earns its own `amr`, scope and consent (#140, #436). Four restart paths call it:
`authflow/password.go` (`PasswordPrompt` and `PasswordSubmission` on `/auth/pwd` GET and POST)
when the active policy no longer accepts `pwd` at level 1 (`method_disallowed`);
`authflow/step_proof.go` (`checkStepProof` on
`/auth/level1completed`, `/auth/level2` GET and POST, `/auth/otp` GET and POST,
`/auth/recovery-code` GET and POST, `/auth/recovery-codes` GET
and POST, and `/auth/keep-signed-in` GET and POST, where a session-backed ceremony's session is checked with `max_age` and a fresh level-1
ceremony is capped at 30 minutes from `Level1VerifiedAt`, `ceremony.Level1ProofExpired`; and
`checkBoundStepProof` on `/auth/legal-acceptance` GET and POST and `/auth/consent` GET and POST,
where every ceremony's session is checked without `max_age` and the level-1 proof cap no longer applies)
when the relied-on session is gone, foreign or invalid, the user's authentication generation has
moved on, or the 30-minute level-1 proof cap has elapsed (#945, #1109); `authflow.Completion` when no session is
reusable and level 1 was never completed, or when the user's generation has moved on, or when the
ceremony names `otp` from an authenticator the user no longer has (#542), or when a fresh level-1
ceremony has passed the 30-minute cap (#945, #1109), decided before it binds a
session (#522); and `authflow.Issuance` at `/auth/issue` when the bound session is gone, expired or
foreign, or the user's generation has moved on, or the ceremony names `otp` from an authenticator
the user no longer has, or its level claims a second factor its methods do not name (#199), and the
request is not `prompt=none`. The two types hold the split by construction:
`TestRestart_KeepsTheRequestAndDiscardsTheAttempt` in `ceremony` fills every field of `Request` and
`AuthContext` and checks that `Restart()` keeps the request and clears every attempt field, while
the compiler refuses a direct write to an existing sign-in's request outside `ceremony` (#1089). A
bind or same-user replacement that finds a newer authentication already on the session is not a
restart: it writes nothing (`ErrStaleAuthentication`, #538, #1107) and `/auth/completed` answers it
with the "no longer active" page, saving no auth context: a newer sign-in's authentication has
already reached the session. A restart would make it verify the password itself, so its bind would replace the
session's authentication, asking an SSO ceremony for a password nobody requested. A reuse arm that
rotates the browser session's identifier asks the same rule first (`AuthenticationIsStale`) and
answers the same page without rotating. Beyond that rule, every write a step after `/auth/authorize`
makes to the browser session lands only while the session still holds that step's ceremony (#579):
the ceremony store's save, clear and rotation read the session afresh, refuse when it does not hold
the ceremony (ended by another request of it, or pushed out by newer ones) or is gone (signed out,
expired, or rotated away by another request of the browser), apply only their own change to what
they read, touching no other ceremony but, at a rotation, those carrying another user, and write on
condition the stored row is unchanged, trying again after a short random pause, at most ten times in
all, when another write lands between: tabs reopened together each write the one session several
times as they sign in. A step so refused writes nothing and answers the "no longer active" page
(`ceremony.ErrCeremonyReplaced`), so the ceremonies the browser holds carry on. The create arm of
`/auth/completed` asks first (`ConfirmCeremony`), before it ends a foreign session or commits a new
one, and its rotation carries the same condition and every held ceremony. `/auth/authorize`'s add is
made the same way, on a fresh read and on condition, so a step's write landing meanwhile is kept,
and when the session it loaded is gone it starts a new one holding its ceremony alone. A request
`/auth/authorize` answers at once with an error stores nothing and removes nothing. A hintless
confirming logout, or a confirmed-hint logout while the browser holds a live `UserSession`
matching the hint's `sid`, deletes the browser session whole, every ceremony with it; a
confirmed-hint logout when the browser is not signed in to that live session (no cookie, only
ceremonies in progress, a dead pointer, or a session past its idle timeout or maximum lifetime)
leaves the browser session and its ceremonies alone (#948 decisions 3, 6 and 7). Two requests of
one ceremony stay last-writer-wins between themselves, so a double-submitted consent form works. The
session-identifier middleware and the emailed-link marker write only their own key the same way, and
the marker's clear removes only the marker of the continuation that consumed it, so a flow finishing
after its marker expired leaves a newer link's in place.

### Deferred error redirects (#213)
`/auth/authorize` never redirects an unauthenticated browser to a client's `redirect_uri` on a
failed request, per RFC 9700 4.11.2. A validation failure is answered at once when the request is
silent (`prompt=none`, read from the raw parameter), when the browser holds a valid session and did
not ask for `prompt=login`, or when no redirect would be emitted anyway (the responder's
`RedirectWillBeEmitted` false). `authflow.Authorization` decides which (`decideAuthorizeRoute`).
Otherwise the error code and description are parked on `ceremony.Request.DeferredErrorCode` /
`DeferredErrorDescription` (read through `AuthContext.Request()`), the visitor goes to
`/auth/level1`, and the redirect is emitted from
`/auth/level1completed` once the password is verified and the sign-in's level 1 proof still stands
(`checkStepProof`, #945). That ceremony ends there and creates no session.

One failure is answered before any of that and never redirects at all: a `response_mode` outside
`query`, `fragment`, `form_post` renders the refusal page at 400 with no error parameters, per OIDC
Core 3.1.2.6, since the server cannot encode a response in a mode it does not implement. The set has
one definition, `protocolvalidation.IsSupportedResponseMode`, shared by `authflow.Authorization` and
`ValidateRequest`.

A second response_mode rule, form_post's own, is answered on the same page for the same reason: the
redirect URI's scheme must be http or https, because the mode answers through an HTML form whose
action is the URI and `html/template`'s URL filter — the one guard standing between a stored
`javascript:` redirect URI and a live form action — rewrites every scheme outside http, https and
mailto to `#ZgotmplZ`, and a form cannot post to mailto either, so a private-use scheme (RFC 8252
7.1) used to get a form that posted the code to this server, and an error in that mode would go the
same way. `refuseUnaddressableAuthorizeRequest` refuses it after the unsupported mode, as
`AuthorizePageRefusalFormPostUnreachable`, its page naming `fragment` alone for an implicit request
(#121).

### Key Logic in Level1Completed
`authflow/level1_completion.go:Level1Completion.Run`, answered by
`handler_auth_level1.go:HandleAuthLevel1CompletedGet`:
- First checks that the sign-in's level 1 proof still stands (`checkStepProof`; see the
  `requires_level_1` row in **Auth States (State Machine)** above for the full rule, #945): when
  it does not, restarts from the password at `/auth/level1`, and when the account is disabled,
  audits `user_disabled`, clears the ceremony and answers `access_denied`. Only once the proof
  stands does the step proceed:
- If a deferred error is parked → answer the client and stop (see above)
- If the ceremony verified the password itself (`Level1AuthCompleted`: `prompt=login`, an
  `id_token_hint` naming someone else, a restart) → the session counts for nothing, and the step-up
  is decided as with no session: target above level 1 → redirect to level2. See **Re-authentication
  over a session** below (#537)
- Otherwise the proof check confirmed a valid owned session to reuse (the
  `level1_existing_session` SSO shortcut), and:
- If session ACR is `level1` and target is `level2_*` → redirect to level2
- If session ACR is `level2_optional` and target is `level2_mandatory` → redirect to level2
- If the target is `level2_mandatory` and the user has no authenticator now → redirect to level2,
  where they set one up. A removal lowers the user's sessions below level 3 (#542), and migration
  000062 ended the sessions stored before that, so no write leaves such a session now; the check is
  kept as a second line. Checked apart from the generation, because a `level2_optional` ceremony
  answers a moved generation for such a user by skipping the code and promoting it
- If the target is above level 1 and the session's `Level2Generation` differs from the user's →
  re-auth level2 (user changed level-2 credentials). This block writes nothing: the obligation is
  discharged at `/auth/completed`
- If the target is above level 1 and the session carries `remembered_browser` → requires
  `target == level2_optional`, `session.ACRLevel == level2_optional`, exact canonical
  `pwd remembered_browser`, and destination reuse permission (read-only `PurposeReuse` + matching
  active entry for the presented cookie), else redirect to `/auth/level2`
  (`StepUpRememberedBrowser`, #1172 decision 6)
- Otherwise → auth completed

### Key Logic in Level2
`Level2Selection.Select` uses `signinmethods.Registry.Level2Choices` with the current client policy.
- Checks `checkStepProof` first (resolving the active policy and refusing unusable settings with `ErrUnusablePolicy` even for `level2_optional`)
- Selects the first held accepted primary method at level 2 in active settings order whose account needs are met (`otp` in the default policy, where holding is `user.OTPEnabled` even during lockout): for `level2_optional` with `otp` selected on a fresh password attempt (`Level1AuthCompleted`) with a revision and no prior failed skip, evaluates `PurposeNewSkip` and `SelectSkipCandidate` against the presented cookie; a match stores provisional `RememberBrowserSkip` and redirects to `/auth/completed`, otherwise routes to the selected method's step (`/auth/otp`, #1172 decisions 5 and 10)
- If no accepted primary is held and target is `level2_optional` → skip to auth completed (clearing any adopted `remembered_browser` marker)
- With several held methods the first page offers the others, including on a code refusal.
  Verification pages also offer recovery when at least one code is unused. The switch
  POST checks availability again. Lockout of either method leaves the choices unchanged.
  The recovery form offers the accepted held primaries and never offers to remember a browser.
- With none held and `level2_mandatory`, go directly to the only usable setup step or show
  the eligible methods in deployment order before creating any enrollment secret.
- POST reads one `method` from the body after checking the proof. Recompute the choices from
  the target, policy, account needs and holdings. Refuse an unavailable choice with 400.
  A switch discards any pending OTP key and remembered-browser offer, saves the new step
  and redirects with 303. It never earns proof or selects a remembered-browser skip.
- Any other target (`level1` or unknown) returns `invalid targetAcrLevel: ...`

### Session Reuse (SSO)
When user has valid session (`UserSession` in DB + session cookie):
- Every check of a session, normal refresh token expiry and maximum lifetime, the cleanup sweeps, the
  auth server's browser session row, a kept cookie and the device cookie read a session's idle
  timeout and maximum lifetime through one rule, `Settings.UserSessionLifetimes(session)`: while
  `Settings.KeepSignedIn` is `ask` (Let each user choose) and `session` is non-nil with
  `KeepSignedIn` true, it returns `KeepSignedInIdleTimeoutInSeconds` and
  `KeepSignedInMaxLifetimeInSeconds`; under `always`, `never`, for a session that answered No or for nil,
  it returns `UserSessionIdleTimeoutInSeconds` and `UserSessionMaxLifetimeInSeconds` (#1107
  decision 3). A changed mode or lifetime applies to every live session check at once, and reaches
  an issued cookie or browser session row at the browser's next auth server page and a normal
  refresh token at its next rotation, never reviving one already expired
- Session validated via `usersession.Manager.HasValidUserSession` (checks idle timeout, max
  lifetime from `Settings.UserSessionLifetimes`, and `max_age` param)
- A valid session must also meet the requesting client's sign-in policy. Both interactive SSO
  and `prompt=none` use the step-up rule below. The
  decision writes nothing. Abandoning a prompt leaves the session's authentication intact.
- Changing the deployment or client policy ends no sessions and revokes no grants. Code
  redemption and refresh keep the authentication claims captured at issuance (#1111).
- Reuse never lowers a session's ACR. A real second factor replaces the `remembered_browser` marker (#537, #1172).
- Every whole-row session write takes the session's row first (`AcquireUserSessionRow`) and reads it
  after, in one transaction: `BumpUserSession`, and `BindUserSession`, which is `/auth/completed`'s
  reuse arm and also writes a replacing authentication, the auth time and — when passed a non-nil
  captured `level2Generation` — promotes `otp_config_generation` (`PromoteUserSessionLevel2Generation`)
  on that same transaction rather than in a second write after commit (#1172 decision 7). Read without
  the lock, a concurrent removal's lowering was written back over (#542).
  The token endpoint and `prompt=none` bump with no methods, no level and no generation promotion. Under the session's row
  lock, `BindUserSession` — and `StartNewUserSession` on a same-user replacement, before creating or
  deleting anything — apply `staleAuthentication` at the column's microsecond precision: a write
  whose sign-in is older than the session's current `AuthTime`, whose ceremony adopted the session
  and the row holds neither the `AuthTime` it adopted (`AdoptedAuthTime`, the SSO case, which enters
  no credential of its own) nor the ceremony's own credential instant (its own earlier bind, which a
  reload after a later failure binds again), or — for a replacing bind or same-user replacement —
  whose `Level1AuthTime` is older than the session's `Level1AuthTime` (so an earlier first-level
  proof is refused even when a later second factor makes its `AuthTime` later), writes nothing —
  including no OTP configuration generation promotion — and
  returns `ErrStaleAuthentication` (#538, #1107, #1172 decision 7): a newer sign-in's level, methods, `auth_time`,
  `password_auth_time`, `KeepSignedIn` answer and `otp_config_generation` are not overwritten or replaced by an older
  ceremony that resumed after it, and `/auth/completed` answers that ceremony with the "no longer
  active" page, since a newer authentication already describes the session
- The auth server's signed-in browser session row (`sessionbackend.NewAuthServerBackend`) has no
  idle deadline of its own: it ends one maximum lifetime after the row was created
  (`sessionstore.ExpiresAt` with `idleTimeout <= 0`, uncapped), and every update or touch recomputes
  the end from that same `created_at` without moving it; a kept cookie's `Max-Age` is the time left
  until its row ends, capped at 400 days (`sessionstore.MaxCookieMaxAgeInSeconds`). `user_sessions`
  alone enforces the idle timeout, so a token refresh keeps single sign-on and `prompt=none` alive
  without touching `browser_sessions`, and where a rotation gives the browser row a later end than
  the user session's, the user session decides. The shared store (`sessionstore.ServerSideStore`)
  takes an optional `sessionstore.MaxLifetime` rule via `CookieLifetime.WithMaxLifetime`, asks it on
  create, update, conditional update and touch of a signed-in session, and passes the answer to its
  backend on the write context (`sessionstore.WithMaxLifetime` / `sessionstore.MaxLifetimeFrom`);
  with no rule it behaves as before and the backend falls back to `Settings.UserSessionMaxLifetimeInSeconds`.
  The auth server wires `sessionbackend.NewMaxLifetime`, which reads the `UserSession` named by
  `sessionkeys.SessionIdentifier` and answers the maximum from `Settings.UserSessionLifetimes`,
  falling back to the regular maximum when the pointer names no row. The admin console supplies no
  `MaxLifetime` rule: its HTTP backend, the `/api/v1/sessions` endpoint and that endpoint's request
  format are unchanged, and its browser sessions (`sessionbackend.NewAdminConsoleBackend`) keep both
  the idle timeout and maximum lifetime deadlines. A sign-in in progress keeps its flat 30 minutes
  (`sessionstore.PreAuthLifetime`), and `/auth/completed`'s create arm writes the device cookie for
  the new session's maximum lifetime from `Settings.UserSessionLifetimes`, capped at 400 days
  (#1107 decisions 2, 3 and 9)
- Only the page branch refreshes the browser session (`sessionstore.Refreshing`, in `pageChain`
  behind `middleware.NoStore`): a row more than ten seconds stale is touched there, and the
  session's cookie is sent again. A sign-in in progress gets the renewed 30 minutes its row has, so
  reloading a sign-in's pages does not leave its cookie expiring before the row. A signed-in
  session's cookie goes as `KeepSignedIn` answers now, with the row's new expiry or with neither
  Max-Age nor Expires. The second replaces a cookie that outlives the browser, written before an
  upgrade or a stricter setting, without waiting for a sign-in. The touch happens at the
  session's first read, before the handler, but the cookie is held until the final answer's
  headers go out (an informational status leaves it held, and a panic's 500 carries it) and
  dropped if the request wrote the session's cookie itself or the row no longer holds the contents
  the read found: another request of the browser that rotated, ended or rewrote the session and
  answered first would otherwise be undone by a cookie naming the removed row or built from the
  older contents, such as a Stay signed in answer just replaced. Every answer on that branch is
  `no-store`, the router's 405 under a page group included (#743)
- Only the page branch reads the browser session at all (#825). The cookie reset
  (`httpmw.CookieReset`), which deletes what the old chunked cookie store left, and the session
  identifier (`middleware.SessionIdentifier`), which removes a pointer to an ended user session and
  sends the cookie again, run in `pageChain` alone. The files, protocol, token, revocation,
  introspection and API branches (`applicationChain`) load no browser session, look up no user
  session from the cookie and send no cookie, so none rides on the OpenAPI document, a client logo,
  discovery or the key set, which shared caches may keep. A fault in that user-session lookup stops
  page requests only. Their answers written in a language take it from the request alone:
  `ui_locales`, then `Accept-Language`, then English, never a sign-in in progress. What a route
  reads for its own credentials stays its own: the user session a bearer token or an authorization
  code names, and the session store API the admin console keeps its sessions through. A brand's
  stylesheets and assets are registered on the root as the static files are, and read neither the
  settings nor the session (#810). Each answers only a request naming its id and its current
  twelve-digit lower-case hex fingerprint in `v` (compared in constant time, kept for a year); a
  missing, repeated or malformed `v` is refused with a no-store `404` before storage is read, and
  any other `v` or a stored brand that cannot produce the stylesheet gets that same `404` (#946
  decision 4)
- Whether a signed-in cookie outlives the browser is the store's `KeepSignedIn` rule
  (`sessionbackend.NewKeepSignedIn`), asked per cookie write. It reads
  `sessionkeys.NeverKeepSignedIn` ahead of the mode and answers false whenever that mark is true, so
  an administrator's cookie ends with the browser under every mode, **Always** and later page
  refreshes included. Otherwise, under Let each user choose it reads the post-authentication Stay
  signed in answer from the browser session (`sessionkeys.KeepSignedIn`, a bool; no key counts as
  No). The answer travels on the ceremony (`AuthContext.KeepSignedIn`, cleared to `nil` by
  `RecordLevel1Verified` and written only by `RecordKeepSignedInAnswer`), and `/auth/completed`
  records it only when the ceremony verified level 1 itself. Any fresh method qualifies.
  The answer belongs to the original `Level1VerifiedAt`. An SSO pass leaves the stored
  answer alone. The two paths for a fresh proof are the create arm in
  `RegenerateSessionAndBind`'s write and the reuse arm (`replaceAuthentication`) through
  `RecordKeepSignedIn` after the bind. At that fresh level-1 proof `/auth/completed` reads the user's
  current permission scopes (`GetUserPermissionScopes`) and checks
  `permissions.IsAdministrativeScope` (the seventeen administrative permissions on `authserver`,
  directly, through a role, or through a group), reusing the pre-bind check when the user is an
  administrator and checking again when an answered ceremony returns from `/auth/keep-signed-in`:
  for an administrator, `user_sessions.keep_signed_in` is recorded as false,
  `sessionkeys.NeverKeepSignedIn` is set to true and `sessionkeys.KeepSignedIn` is deleted, whatever
  the answer said; for a non-administrator, `sessionkeys.NeverKeepSignedIn` is deleted, and under
  `ask` `sessionkeys.KeepSignedIn` records the answer (outside `ask`, any prior answer is discarded
  so `user_sessions.keep_signed_in` is false and `sessionkeys.KeepSignedIn` is deleted). No
  permission is read after that proof: an SSO pass leaves both keys as they are, and the
  next fresh level-1 proof sets or clears them anew (#743, #778, #1107 decision 7, #1167, #1109). Each record
  stamps the answer and mark with its ceremony's `Level1VerifiedAt`
  (`sessionkeys.KeepSignedInPasswordAt`), and `RecordKeepSignedIn` leaves a record stamped later as
  it is, checked in its conditional write: two held ceremonies can bind in one order and record in
  the other, and the newer password entry's answer and mark must stand. The create arm records its
  own whatever the stamp, since the session it binds started from that entry

## SSO and ACR/AMR Details

### Sign-in Method Registry (`signinmethods/registry.go`, #1109)
One ordered auth-server registry (`signinmethods.Default()`) owns method metadata, fixed defaults,
selection, holding checks, proof recognition and mandatory-level credit, keeping protocol values
(`Protocol`: stable ID, factor kinds, standalone multi-factor and phishing-resistance flags,
ordered AMR values) separate from ceremony flow wiring (`Flow`: allowed levels, enrollment
requirement, holding predicate, deployment/account needs, fallback linkage and step routing):
- `pwd` (knowledge, level 1, held when `PasswordHash != ""`, step `level1_password` / `/auth/pwd`);
  level 1 does not check holdings at selection because the account is unknown, and
  `PasswordSubmission` checks `IsHeld("pwd", user)` on submission while preserving dummy-hash work
  and the generic refusal for unknown or passwordless accounts
- `otp` (possession, level 2, requires enrollment, held when `OTPEnabled` even during lockout, step
  and setup step `level2_otp` / `/auth/otp`)
- `recovery_code` (possession, account fallback at level 2 only, never independently selectable).
  Its verification step is `level2_recovery_code` at `/auth/recovery-code`. It cannot provide setup, appear in either policy list
  or be excluded directly by a client. The admin API marks it with `fallback: true` and
  `fallbackOf: null`. A linked fallback instead names its primary and shares its failure tier.
  Recovery codes are neither phishing-resistant nor eligible for remembered-browser enrollment.
- Default policy: level 1 accepts `["pwd"]`, level 2 accepts `["otp"]`. Every sign-in request
  derives one active deployment policy from `Settings.SignInMethodsLevel1`,
  `Settings.SignInMethodsLevel2` and `Settings.SMTPEnabled` via `ResolvePolicy` /
  `ResolveUsablePolicy` (#1110 decision 1). `LevelPolicy.ForClient` removes the primary IDs in
  `Client.DisabledSignInMethods` at both levels, preserving deployment order. A linked fallback follows
  its primary. An account fallback requires a held, accepted level-2 primary, even if locked out. New clients, including dynamic registrations, start with no exclusions
  and inherit newly enabled methods. If either usable primary list is empty, sign-in is
  refused wherever this policy applies — even for `level2_optional` — answering the generic 500
  error page on interactive requests (`signinmethods.ErrUnusablePolicy`) and redirecting
  `server_error` without showing a page on `prompt=none` (`SilentAuthentication` and `Issuance`,
  after redirect URI and client checks; #1110 decision 2).
- Selection (`Level1Choices`, `Level2Choices`), credential prompts and
  submissions (`PasswordPrompt`, `PasswordSubmission`, `accounthandlers.carryOnSignIn`,
  `OTPPrompt`, `OTPSubmission`, `RecoveryCodePrompt`, `RecoveryCodeSubmission`), `checkStepProof` /
  `checkBoundStepProof`, `Level1Completion` (`Level1ProofCompletesLevel2WithPolicy`,
  `StepUpOwedWithPolicy`), `SilentAuthentication`, `Completion` and `Issuance` all evaluate the
  request's active usable policy. `AuthContext.FreshLevel1Method` and `FreshLevel2Method` record
  methods proved freshly in the current ceremony (cleared on `Restart()`): if settings switch
  between requests and disallow the selected method or a fresh proof (even when the user also
  holds another allowed method), interactive steps restart at `/auth/level1` without that credit
  (`method_disallowed` / `ErrFreshProofDisallowed`), while `prompt=none` keeps silent refusals
  (`login_required` for stale/disallowed evidence, `interaction_required` for step-up) with no UI.
- A standalone multi-factor first method also completes level 2 under active policy
  (`Level1ProofCompletesLevel2WithPolicy`, read by `Level1Completion`, and
  `LevelClaimsUnnamedFactor`); eligibility at both levels alone gives a single-factor level-1
  proof no second-step credit.
  `HoldsAnyRegisteredAtLevel` remains policy-independent (ignoring active deployment lists,
  lockout and skip markers) and continues to drive all four password-grant level-2 checks
  (#1109 decision 7, #1110 out of scope).
- **Admin API settings management and administrator lockout protection (#1110 decisions 3, 4, 6,
  9, 12 and 13).** `GET` and `PUT /api/v1/admin/settings/sign-in-methods` expose the complete
  configuration (`level1`, `level2`, registry-ordered `methods`, separate `hints` and `warnings`,
  and `diagnostics`). `GET` requires `settings.read` (plus verify-at-entry when `adminVerification`
  is `entry`); `PUT` requires `settings.write` (`noCeiling`, matching Remembered browsers) and is
  classified under Deployment policy for selective verification (`RequireAdminVerification`).
  `PUT` parses strictly (exact keys `level1` and `level2`, once each, no extra/mis-cased/duplicate
  keys -> `400 INVALID_REQUEST_BODY`; missing/null/wrong-type/non-string items, `ValidatePolicy`,
  and lockout refusals -> `400` with catalog `error_code`, localized `error_description` and JSON
  Pointer `error_field`). For user-bound tokens (`liveness.IsUserBoundToken`), `PUT` locks the
  acting user, settings, and built-in `admin-console-client` (full policy share) and runs
  `signinmethods.Registry.ValidateAdminSignInAccess` looking for any complete path through the offered methods, accounting for
  prerequisites, client default ACR, verify-at-entry floor, optional skip, mandatory setup,
  standalone multi-factor credit, and verification rules (`trust` adds no proof; `entry` requires
  genuine `otp`/`recovery_code` for OTP holders; `selective` also requires fresh `pwd` proof at
  level 1), pointing refusals at the first blocked level (`/level1` for level-1, selective
  password, or missing/disabled/unusable console client; `/level2` for level-2 or OTP verification
  proof). Verified client-credentials grants bypass the personal check so automation can repair
  corrupt or unusable stored policies while still validating against locked settings.

### Sign-in names and authenticator labels (#674)

`core/identity` defines the policy shared by setup and both servers. Email is the default.
An ASCII username starts with a letter and has 2–24 letters, digits or underscores. Check
the spelling before folding it. For this subset of [RFC 8265 §3.3](https://www.rfc-editor.org/rfc/rfc8265.html#section-3.3),
the case-mapped comparison key is the lowercase spelling. Preserve the original for display.
`signinmethods.Resolve` uses a single namespace. Mixed mode chooses email for input containing
`@` and username otherwise. The password grant checks for a missing raw `username` before
normalization. Whitespace alone still counts as a wrong guess.

Both password paths call `AccountResolver.ResolveCredential`. They reserve by normalized input
and, in mixed mode, also by permanent subject before verifying a real password. Reaching the
subject limit alone follows the unknown-account path, including a dummy comparison. Only the
visible typed limit can reveal a 429 for that name. This prevents a cross-name response from
linking a username to a mailbox. Recovery checks the shared delivery limit after the response
and before issuing a code, preserving a previous link when the limit is full.

`signinmethods.AccountLabel(settings, user)` chooses the preferred sign-in name for both OTP
enrollment paths, with the other name and then subject as display fallbacks. Username changes
keep the subject. Relying parties key on issuer and subject ([OIDC Core §5.7](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)).
Without an address both email claims are absent, including with the email scope.

### AMR (Authentication Methods Reference)
Three methods tracked (`oidc/auth_method.go`, registered in `signinmethods/registry.go`): `pwd`
(password, knowledge), `otp` (time-based OTP, possession) and
`recovery_code` (a recovery code entered in place of an authenticator code, possession, Goiabada's
own value, #257). Ceremonies (`AuthContext.AuthMethods`) and sessions (`UserSession.AuthMethods`)
store the space-separated proved method IDs and any skip marker (`"pwd"`, `"pwd otp"`,
`"pwd recovery_code"`, or `"pwd remembered_browser"`), never `mfa`.

At new authorization issuance, `signinmethods.Registry.ProjectAMR` / `ProjectAMRString` expands
whitespace-separated method IDs in order to their declared `Protocol.AMRValues`, preserves specific
values' order and multiplicity, passes through unknown words and `remembered_browser` with zero
credit, discards incoming literal `mfa` before deriving the summary, and appends `mfa` (RFC 8176)
once at the end when the proved registered methods span at least two distinct factor kinds or
include a `StandaloneMultiFactor` method (#1109 decision 4). Empty projections omit `amr`.

- **Authorization code grants**: `CodeIssuer` projects once at `insertAuthCode` (after proof and
  skip checks) and stores the final space-separated list in `codes.auth_methods` (e.g., `"pwd"`,
  `"pwd otp mfa"`, `"pwd recovery_code mfa"`, `"pwd remembered_browser"`). `TokenIssuer` splits the
  saved `code.AuthMethods` verbatim with no re-projection at code redemption and on every refresh
  (`createTokenInputFromCode`), preserving pre-upgrade grants (`["pwd", "otp"]`) and new grants
  (`["pwd", "otp", "mfa"]`) in both ID and access tokens across upgrades and rollbacks (#1109
  decision 1; RFC 9068 §2.2.1; OIDC Core §12.2).
- **Implicit and password grants**: `TokenIssuer.createTokenInputFromImplicit` projects the
  ceremony's proved methods directly, and `createTokenInputFromROPC` projects `signinmethods.IDPassword`
  (producing `["pwd"]` under the default registry). Machine tokens (`client_credentials`) emit no
  `amr`.

`AuthContext.ClaimsLevel2` delegates to
`signinmethods.Default().ClaimsLevel2Method`, counting any registered level-2 method (including
the account fallback `recovery_code`) tied to `Level2Generation` (`otp_config_generation`), so
removing the level-2 credential lowers a recovery-code session and restarts a ceremony in flight
exactly as for a one-time code (#542, #1109).
A separate private marker, `oidc.AMRRememberedBrowser` (`remembered_browser`, outside
`oidc.AuthMethod`), marks an optional second-factor step skipped via a remembered browser as
`pwd remembered_browser` (`["pwd", "remembered_browser"]`): it contributes zero factor kinds,
`AuthContext.ClaimsLevel2` returns `false`, and it never earns `mfa` or satisfies
`level2_mandatory` (see **Remembered browser** below).

### UserSession Model
```
UserSession (DB)
├── SessionIdentifier (UUID stored in the server-side browser session, not directly in its cookie)
├── Started (for max lifetime check)
├── LastAccessed (for idle timeout check)
├── AuthMethods ("pwd", "pwd otp", "pwd recovery_code", or "pwd remembered_browser")
├── ACRLevel ("urn:goiabada:level1" etc.)
├── AuthTime (when auth occurred: the last credential, a code's time after a step-up)
├── Level1AuthTime (db `password_auth_time`: when level 1 was last verified; a removal lowers AuthTime to it)
├── KeepSignedIn (bool: answer recorded at the last password entry; false for administrators)
├── AuthStateGeneration (snapshot of users.auth_state_generation)
├── Level2Generation (db `otp_config_generation`: snapshot of users.otp_config_generation)
├── RememberedBrowserManagementID (nullable 32-char snapshot of the linked remembered browser; dont-update)
├── DeviceID (digest of the separate device cookie, for same-browser session replacement)
└── UserID
```

### Session Validity (`record/user_session.go`, `IsValid`)
Valid if ALL true (with `IdleTimeoutSeconds` and `MaxLifetimeSeconds` from `Settings.UserSessionLifetimes`):
1. `now <= LastAccessed + IdleTimeoutSeconds`
2. `now <= Started + MaxLifetimeSeconds`
3. If `max_age` param: `now <= AuthTime + max_age` (`Started` when `AuthTime` is zero)

### ACR Step-Up Logic (`ceremony/step_up.go`)
One rule, `StepUpOwedWithPolicy` (with `StepUpOwed` and `StepUpOwedWithRegistry` delegating to
`DefaultPolicy()`), read by `authflow.Level1Completion` and `authflow.SilentAuthentication` using
the deployment policy narrowed by the requesting client (#1111). Uses `record.ACRLevel.IsHigherThan()`
for comparison (priority: level1=1, level2_optional=2, level2_mandatory=3).

**With valid session:**
- No recorded first method is accepted → `StepUpLevel1Method`. Restart at `/auth/level1` and
  replace the session's authentication only on completion, as for `prompt=login`.
  `prompt=none` returns `login_required`, even if the session reached a higher level.
- Target ACR higher than session ACR → redirect to level2 (step-up)
- Target `level2_mandatory` and the user holds no active usable level-2 method whose account needs
  are met (`HoldsAnyAtLevelWithPolicy`) → redirect to level2 to set one up
  (`StepUpLevel2MethodMissing`; `prompt=none` answers "Additional authentication setup required")
- Session `Level2Generation` != user's + target requires level2 → re-prompt level2
  (`StepUpLevel2GenerationChanged`)
- Target above level 1 and session carries `remembered_browser` (`HasRememberedBrowserMethod`) →
  requires `target == level2_optional`, `session.ACRLevel == level2_optional`, exact canonical
  `pwd remembered_browser` (`CanonicalRememberedBrowserMethods` /
  `IsCanonicalRememberedBrowserMethods`), and destination reuse permission
  (`rememberedBrowserReuseAllowed`), otherwise `StepUpRememberedBrowser` (interactive SSO routes to
  `/auth/level2`; `prompt=none` answers `interaction_required`, "Higher authentication level
  required"). Repeated, reversed, mixed, or malformed markers earn no credit even when reuse is
  permitted; level 1 targets require no entry, and genuine stronger or unenrolled sessions never
  depend on reuse permission (#1172 decision 6)
- When the target requires a second proof (mandatory, or optional with an accepted method
  on the account) and none of the recorded proofs satisfies it, `StepUpLevel2Method` asks
  for an accepted one. Completion adds that proof to the session. As with the other
  second-factor prompts, `prompt=none` returns `interaction_required`.
- Otherwise → SSO succeeds, bump session

**Without a reusable session** (a ceremony that verified the password itself, `Level1AuthCompleted`; a session-backed ceremony with no valid owned session restarts at `/auth/level1` in `checkStepProof` before `StepUpOwed` runs, #945):
- Target > level1 → redirect to level2

### ACR in Token (`auth_context.go:SetACRLevel`)
The grant normally takes `max(targetACR, sessionACR)` from the session the ceremony bound to.
The following rules limit what the grant inherits while preserving the session.

- `ceremony.SessionForGrant` removes proofs excluded by the destination before projecting
  `amr` and computing `mfa`. If only the first proof still fits a level 1 request, the grant
  carries `urn:goiabada:level1`, the accepted first method and its original `Level1AuthTime`.
  With TOTP as the only primary, excluding it also removes recovery-code credit before computing `mfa`.
- A grant inherits `level2_mandatory` only while its proofs still earn level 2. If a
  dual-level method remains accepted only at level 1, its ID stays in `amr` but it
  cannot count as the second proof. Issuance rechecks this if policy changed after
  completion.
- On reuse, `auth_time` and `max_age` use the session's `AuthTime` only if all methods survive
  filtering. Removing **any** method uses `Level1AuthTime` (`password_auth_time`), even when
  the remaining proofs still satisfy level 2. The list records first use. Repeating a proof
  advances `AuthTime` without moving its ID. A fresh accepted step-up uses its own proof time.
  Add per-method times with the next primary level-2 method and keep this fallback for older
  sessions. The stored session and its ordering check retain the original `AuthTime` on reuse.
- A level 1 target reusing a session marked with `remembered_browser` gets
  `urn:goiabada:level1`, `Level1AuthTime` and `["pwd", "remembered_browser"]` without consulting
  `remembered_browsers` (#1172 decision 6).

A fresh authentication has just written its target onto the session, so its token ACR is the
target (#537).

A stored sign-in (`codes`) keeps its level and methods, and every refresh of its grant copies them
into the new tokens. A level never claims a second factor its methods do not name: `level2_mandatory`
needs an exact registered level-2 method (including a fallback such as `recovery_code`) or a
standalone multi-factor method in the list split on literal single spaces, the boundaries migration
000097 matches; a tab separates nothing there, though `AuthContext.ClaimsLevel2`
(`signinmethods.Registry.ClaimsLevel2Method`), which triggers the authenticator checks, splits on
any whitespace. `signinmethods.Registry.LevelClaimsUnnamedFactor` is the rule's one statement
(#199, #1109). Releases before 1.7.0
broke it through three bugs, since fixed: the cross-user bind (#133), a user's own expired session
lending its level to a fresh password sign-in, and `prompt=login` over a level 3 session (#537).
Migration 000097 lowered every stored sign-in breaking it to `level1`, and changed nothing else; its
down migration does nothing, since the earlier level is recorded nowhere. From then on
`authflow.Issuance` refuses to issue a code or implicit tokens for a ceremony breaking it, the
unearned-level shape of `refuseUnusableSession`: the ceremony restarts at level 1, or `prompt=none`
is answered `login_required` in the request's response mode, with a Warn record naming the user and
no audit event. A refresh is not checked, since no stored sign-in breaks the rule after the
migration. The ownership comparisons of #133, at code redemption and on both refresh arms, guard the
rule that a grant's session belongs to its user; they are not what corrected the level, and on an
offline grant they reach only a session row that still exists.

### Re-authentication over a session (#537)
A ceremony that verified the password itself is a **new authentication**, not an extension of the
browser's session. That is `AuthContext.Level1AuthCompleted`, set only by `RecordLevel1Verified`,
and it covers `prompt=login` over a valid session, an `id_token_hint` naming someone else, and a
restart. OIDC Core 1.0 section 3.1.2.3 says that with `prompt=login` the server "MUST reauthenticate
the End-User even if the End-User is already authenticated", and section 2 defines `acr`, `amr` and
`auth_time` as describing the same "authentication". So such a ceremony:

1. **Owes every factor its target needs.** `authflow.Level1Completion` passes no session to
`StepUpOwed`, so a level 3 target asks for the code (or enrolment), and a level 2 target asks for it
when the user has one, whatever the session already gave.
2. **Replaces the session's authentication** on `/auth/completed`'s reuse arm
(`reuseSessionPlan.replaceAuthentication`): the session takes the target level, this ceremony's
methods, its credential's instant, its password's, and its `KeepSignedIn` answer (always false for
an administrator), as the create arm would stamp a new session. That can lower the session
(`prompt=login` at a level 1 client over a level 3 session leaves it at level 1, `pwd`), and the
next level 3 request then steps up. Reuse requires the session to be valid both under its pre-entry
lifetimes (with ownership and `max_age`) and under the lifetimes the entry's effective answer gives
it (#1107 decision 5): a session that answered No and passed its regular idle timeout or maximum
lifetime is never revived by answering Yes, and a kept session past the regular lifetimes whose new
entry answers No (or is for an administrator, or runs under Always or Never) is replaced instead of
reused. When a session is replaced,
whether its apps receive back-channel logout tokens is judged by the stored row's pre-entry
lifetimes without `max_age`, so a replaced live kept session notifies its apps. Otherwise the
session row is kept, not replaced, so other clients' session-bound refresh tokens keep working;
their tokens carry the `acr`/`amr` of their own codes.

Do not "fix" this back. Until #537 the session's code counted: the token said level 3 with `amr`
`["pwd"]` and a fresh `auth_time`, and `BumpUserSession` replaced the session's `pwd otp` with `pwd`
while keeping level 3, so every later SSO token contradicted itself (#239 finding F4). Merging the
methods back instead (`pwd otp` beside the fresh `auth_time`) claims a code that was never entered
at that time, which PR #238 decision 9 rejected. `max_age` already worked this way: a session
outside it is not valid, so the ceremony takes the create arm.

### Level-2 generation and evidence

The first level-2 enrollment creates ten account recovery codes. Adding another method keeps
any existing set and respects an explicit deletion. Removing the last primary deletes the set.
The lifecycle hooks in `recoverycode` check registered holdings independently of policy.
Creating, replacing or deleting the set leaves sessions and `Level2Generation` unchanged.
Evidence for `recovery_code` requires a matching generation and a held primary accepted under
the effective policy. It stays valid after spending the final code. The number left governs
future verification, not evidence already earned (#1259).

Administrators with `users.find` can read the set size, unused count and lockout status.
Removing the set requires `users.support` and the same target checks as OTP removal.
The Admin API audits the deletion and notifies the user after commit. The operator command
`recover --remove-recovery-codes` includes deletion in its usual session revocation
transaction and records the command as the actor without sending email (#1263).

`users.otp_config_generation` (mapped to `record.User.Level2Generation`, with JSON wire key
`OtpConfigGeneration` on `AuthContext` and `OtpClaimGeneration` for `Level2EvidenceGeneration`) is
one per-user generation counter covering all level-2 credentials (#1109 decision 6). It advances by
one at every site that establishes or removes a level-2 credential (`IncrementUserLevel2Generation`
in `otpcredential.Establish` and `otpcredential.Remove`), inside the same transaction as the write
that changed it. `user_sessions.otp_config_generation` (`record.UserSession.Level2Generation`)
records the value that session last satisfied, so a session owes a level-2 re-prompt whenever the
two differ. Being per user means one statement covers every session of that user.

Enrolling a level-2 credential routes through one shared conflict-retrying transactional revocation
call (`revocation.RevokePasswordGrantsTx`, used by `otpcredential.Establish`, running in
`data.RunInTransactionRetryingConflict` so a family-record conflict with an overlapping revocation
retries cleanly), permanently revoking every live password-grant refresh token the user holds at
every client in the same transaction via `revocation.RevokePasswordGrants` under
`ReasonTwoFactorEnabled` and recording their families revoked so their access tokens are refused at
once at the auth server's own endpoints and at introspection (#949 decision 5, #1109 decision 7).
Browser sign-in tokens are untouched, no back-channel logout token is sent, families already
recorded keep their first reason and time, removing a level-2 credential later never revives revoked
grants, and every enrollment site (`PUT /api/v1/account/otp`, `POST /account/otp` and `POST /auth/otp`) writes
`audit.EventRevokedPasswordGrants` after commit beside `enabled_otp` only when this call moved at
least one token from live to revoked.

A removal also purges the user's stored remembered browsers (under the held user row lock, before
lowering sessions, returning the deleted count in `RemoveResult.ForgottenRememberedBrowserCount`,
#1170 decision 4) and lowers each of the user's sessions, in the same transaction and one statement
(`LowerUserSessions`), to the target returned by `signinmethods.Registry.Level2RemovalLoweringTarget()`.
Today, with one selectable level-1 method (`pwd`), that target lowers `auth_methods` to `pwd`,
`level2_mandatory` to `level2_optional`, `auth_time` back to `password_auth_time` (the time level 1
was entered, since after a level-2 factor `auth_time` is the factor's and `["pwd"]` beside it would
claim a password entered then, OIDC Core 1.0 section 2), and clears any
`remembered_browser_management_id` association to `NULL` (#1172 decision 7, #1109).
`Level2RemovalLoweringTarget` refuses registries with zero or more than one selectable level-1
method (or a standalone multi-factor first method) so adding a second independent level-1 method
cannot silently rewrite every lowered session to one method string; storage receives the derived
target rather than hardcoding `pwd`. Without lowering, a session that reached level 3 went on
claiming level 3 and `["pwd","otp"]` in every SSO token after the authenticator was gone.
`password_auth_time` (`record.UserSession.Level1AuthTime`) is written whenever a sign-in verifies
level 1: the create arm, and the reuse arm when it replaces the session's authentication (#537); a
step-up leaves it. Migration 000062 added it and ended every stored session, whose password time
could not be recovered.

A ceremony in flight adopted the session's methods before the lowering, so its level-2 evidence is
checked against the user's current holdings, active deployment policy and generation
(`signinmethods.Level2Evidence`): `AuthContext.Level2EvidenceGeneration` (`json:"OtpClaimGeneration"`)
is the session's snapshot when it adopted the session, and the generation the level-2 credential was
checked against or enrolled at when it completed level 2 (`AuthContext.RecordLevel2Verified`, which
`RecordOTPVerified` and `RecordRecoveryCodeVerified` call without touching
`Level1Level2Generation`). `Level2Evidence` carries the request's active `Policy` and any freshly
proved level-2 `FreshMethods`: the evidence stands (`StandsForWithPolicy` / `StandsForWithRegistry`)
only while the user still holds at least one active usable level-2 method (`HoldsAnyAtLevelWithPolicy`,
account needs met), every method in `FreshMethods` remains accepted under the active policy
(`AcceptsProofForUser`) and held (`IsHeld`), and `user.Level2Generation` matches the non-nil
captured generation; a nil generation, an ahead or behind generation, a removal, a removal followed
by a new enrolment, or a policy switch disallowing the held or fresh method all fail closed
(`signinmethods.ErrLevel2EvidenceStale`). `/auth/completed` and `/auth/issue` restart a ceremony
whose evidence no longer stands, rather than merging level-2 methods back into the session or
issuing them in a code; `prompt=none` there answers `login_required`. The session writes
(`BindUserSession*`, `StartNewUserSession*`) and both issuers (`CodeIssuer.IssueAuthCode`,
`TokenIssuer.IssueImplicit`) ask again first in their transactions, under the user's row lock
(`Level2Evidence.RecheckWithPolicy` / `RecheckWithRegistry`), and paths that already lock settings
via `GetSettingsByIDForShare` (`rememberedbrowser.AcquireLocksTx`, opt-in/skip/reuse binds, and
marked optional code issuance) re-resolve the locked settings row so a concurrent policy edit vetoes
stale evidence (`ErrLevel2EvidenceStale`), fresh disallowed level-1 proof
(`ErrFreshProofDisallowed`) or unusable settings (`ErrUnusablePolicy`) without adding new locks or
changing lock order (#542 decision 1, #1109 decision 6, #1110 decision 1).
Tokens already issued, and the refresh tokens that renew them, keep their claims: ending the user's
sessions revokes those (#542 decision 1, #1109 decision 6).

Both readers, `authflow.Level1Completion` and `authflow.SilentAuthentication`, only compare and
write nothing, so an abandoned ceremony spends no re-prompt. The snapshot is captured onto
`AuthContext.Level2Generation` at `authflow.PasswordSubmission` and on every arm of
`authflow.Level2Selection`, and promoted once, at `/auth/completed`: `StartNewUserSession` writes it
on the create arm, and on the reuse arm, when the target ACR is above level 1 and a snapshot was
captured, `Completion` passes it to `BindUserSession`, which runs
`PromoteUserSessionLevel2Generation` inside the binding transaction after `UpdateUserSession` (so
proof, client association, and generation commit or roll back together, and a stale or rejected bind
promotes nothing). Both `otp_config_generation` columns are `dont-update` (#242, #1172 decision 7).

### Scenario Summary

**Fresh login with the default methods and no remembered-browser skip**

| Target ACR | User has OTP | Result |
|------------|--------------|--------|
| level1 | N/A | pwd only, ACR=level1, AMR=[pwd] |
| level2_optional | No | pwd only, ACR=level2_optional, AMR=[pwd] |
| level2_optional | Yes | pwd+otp, ACR=level2_optional, AMR=[pwd,otp,mfa] |
| level2_mandatory | No | pwd + forced OTP enrollment, ACR=level2_mandatory, AMR=[pwd,otp,mfa] |
| level2_mandatory | Yes | pwd+otp, ACR=level2_mandatory, AMR=[pwd,otp,mfa] |

**SSO (valid session exists):**
- No accepted first proof → fresh sign-in. A required second proof that no longer fits →
  step up with an accepted method, enrolling one if mandatory and necessary.
- Session ACR >= target ACR and valid proofs → keep the higher level when it fits. A level 1
  request that excludes the only second proof gets the first proof and its time alone.
- The user's authenticator removed → the session is already lowered to `level2_optional` and `pwd`,
  its `auth_time` the password's, and every later token says so (#542)
- Session ACR < target ACR → step-up required (prompt for OTP)
- Session `Level2Generation` != user's + target requires level2 → re-prompt level2
- Marked optional session (`pwd remembered_browser`) → at `level2_optional`, requires destination
  reuse permission and the matching active entry, else equal-level step-up to a real second factor
  (clearing the marker and association); at `level1`, projects `urn:goiabada:level1` and
  `Level1AuthTime` without checking an entry (#1172 decisions 6–8)

**Re-authentication (`prompt=login` over the user's own valid session, #537):**
- Exactly the fresh login table above, whatever the session held: the same prompts, ACR and AMR
- The session then holds this sign-in's ACR, AMR and auth time; its ACR can be lower than before
  when the new target is lower.

## Remembered browser

Remembered-browser sign-in is active on normal HTTPS builds through a single production
`rememberbrowser.SignInPolicy` wired by `server.NewServer` (#1173 decision 1). Below are the
trusted policy inputs and restriction composition (#1172 decision 11, #1173 decision 1), the stored
policy and side-effect-free decision (#1168), the HTTPS cookie adapter and
storage/revocation/confirmation operations (#1169), the remembered-browser management APIs,
user-wide revocation purges, audit vocabulary, policy-effect summaries, and sign-in audit contract
(#1170), and sensitive-action step-up protection (#1171).

### Trusted policy inputs and restriction composition (#1172 decision 11, #1173 decision 1, #1110 decision 1)
- **Single source of trusted policy inputs (`rememberbrowser.TrustedInputs`, `SignInPolicy`):**
  `server.Server.rememberBrowserPolicy()` constructs one `rememberbrowser.SignInPolicy` from
  `rememberbrowser.DefaultTrustedInputs(cfg.AuthServer.IsCookieSecure())` (`DefaultMethodAcceptance()`,
  derived from `signinmethods.Default()` via `MethodAcceptanceFromRegistry` using
  `AcceptsAtLevel(Level1, IDPassword)` and `AcceptsAtLevel(Level2, IDOTP)` without broadening
  eligibility to other methods, and `ForcedStepUp: false`, with no invented risk signal). On every
  `FreezeMaxDays` and `Evaluate` call (including locked `GetSettingsByIDForShare` reads in
  `usersession` opt-in/skip/reuse confirmation and `CodeIssuer.issueMarkedOptionalAuthCode`),
  `FreezeMaxDays` composes `in.Methods` with `methodAcceptanceForClient(registry, in.Settings, in.Client)`,
  which parses the active deployment sign-in methods (`registry.ParsePolicy(settings).Usable`) and
  requires the client to accept both `IDPassword` at level 1 and `IDOTP` at level 2 (other configured or
  registered methods never broaden eligibility, and methods with unmet deployment prerequisites are
  excluded). `DeploymentMethodsAcceptRememberedBrowser`,
  `AdminEntryVerificationBlocksRememberedBrowser` (reused by `FreezeMaxDays` for the built-in
  `admin-console-client` under `record.AdminVerifyAtEntry`) and `PolicyBlocksRememberedBrowser`
  expose those live predicates for `apimapping.ToClientGlobalSettingsResponse`
  (`globalSettings.rememberBrowserBlockedByPolicy`, #1110 decision 10). The zero value of `MethodAcceptance` and `SignInPolicy` fail closed
  (`CookieSecure: false`, no accepted methods), and plain-HTTP builds (`IsCookieSecure() == false`)
  freeze `RememberBrowserMaxDays = 0` and deny every live purpose with `ReasonInsecureTransport`.
  `MethodAcceptance.Compose`, `TrustedInputs.Compose`, `SignInPolicy.WithRestrictions` and
  `SignInPolicy.WithDeploymentPolicy` combine restrictions so either side vetoes without ever
  widening transport or relaxing a denied input. `SignInPolicy.WithRegistry` and
  `SignInPolicy.WithDefaultRegistry` bind a sign-in method registry so synthetic-registry tests in
  `authflow` and `usersession` evaluate active deployment methods against the same registry.
  `SignInPolicy.FreezeMaxDays` computes `ceremony.Request.RememberBrowserMaxDays`, and
  `SignInPolicy.Evaluate` supplies the policy's trusted transport, method-acceptance, and
  forced-step-up facts consistently across sign-in steps.
- **Isolated TLS integration harness on normal wiring:** `server.NewTestHandler`
  (`remembered_browser_fixture.go`, tagged `//go:build !production`) wraps `server.NewServer` with
  its normal route table and middleware chain so isolated HTTPS integration tests
  (`tests/integration/remember_browser_https_helpers_test.go`) exercise real TLS
  (`httptest.NewTLSServer`), Secure and `__Host-` cookies, HSTS, real CSRF checks, server-side
  session storage, and real RS256 token verification on the exact production wiring.

### Policy, authorization ceiling, and eligibility (#1168)
- **Stored policy and registration defaults:** `Settings.RememberBrowserEnabled` (default `true`,
  backfilled on migration 000110) and `Settings.RememberBrowserLifetimeDays` (default `30`, valid
  inclusive range 1–90 whole days even while disabled) govern the deployment via `GET`/`PUT
  /api/v1/admin/settings/remember-browser`, which executes `rememberedbrowser.ApplyPolicyTransitionTx`
  in the same `AcquireSettingsRow` transaction so disabling deletes all stored entries and shortening
  caps surviving deadlines atomically. `Client.AllowRememberedBrowser` defaults to `false` on
  upgrade (including the admin console), `true` on fresh bootstrap for the admin console and on
  Admin API client creation unless explicitly `false`, and always `false` on Dynamic Client
  Registration (unsupported opt-in metadata is ignored and the choice is never advertised, RFC 7591
  section 2). Turning the global switch off overrides every client without rewriting client rows.
- **Authorization snapshot (`ceremony.Request.RememberBrowserMaxDays`):** an immutable integer
  tagged `json:"RememberBrowserMaxDays"` beside `TargetACRLevel`, preserved across storage and
  `Restart()`. `authflow.Authorization.Run` freezes it once via
  `rememberbrowser.SignInPolicy.FreezeMaxDays` (delegating to `rememberbrowser.FreezeMaxDays` with
  the server's trusted policy inputs) only after validation succeeds (`refusal == nil`), before
  either interactive or silent handling, including for resolved parked POST requests; deferred
  errors never reach that step and stay `0`.
  A positive value (`Settings.RememberBrowserLifetimeDays`, 1–90) is recorded only when: the public
  auth server URL is HTTPS per `AuthServerConfig.IsCookieSecure()` (trusted configuration, never
  untrusted forwarding headers), both policy switches allow and the lifetime is 1–90, the client
  is enabled with `AuthorizationCodeEnabled`, deployment and client accept password and TOTP
  (checked by `methodAcceptanceForClient` against the active deployment and client exclusions),
  no forced step-up applies, `response_type`
  is exact code-only (`protocolvalidation.ParseResponseType.IsCodeOnly()`, regardless of `openid`
  scope or `response_mode`), both frozen `TargetACRLevel` and current `Client.DefaultACRLevel` are
  `urn:goiabada:level2_optional`, neither recognized level 2 URN (`level2_optional` or
  `level2_mandatory`) appears anywhere in `acr_values` (`Request.RequestsExplicitLevel2ACR()`,
  using the existing ACR parser — level 1 alone, ignored unknowns and malformed lists treated as
  absent add no veto), normalized `prompt` does not contain `login` (`consent` alone is allowed),
  and `max_age` is empty (`""`; any non-empty value including `"0"` excludes). Zero, absent legacy
  fields, invalid days (> 90 or <= 0), and missing or invalid `TargetACRLevel` snapshots confer no
  permission (ordinary `GetTargetACRLevel` fallback stays unchanged).
- **Shared decision and reuse distinction (`rememberbrowser.Evaluate`):** one side-effect-free
  decision with explicit `Purpose` (`PurposeOffer`, `PurposeCreate`, `PurposeNewSkip`,
  `PurposeReuse`, `PurposeIssueBoundSkip`) and typed `Reason`, applying the same rules to
  administrators and ordinary users alike. Every purpose rechecks the frozen ceiling (1–90) and
  current transport, deployment, client, method-acceptance, forced-step-up and request conditions
  (so an in-flight disable or client-default change suppresses eligibility without retargeting the
  ceremony, and a later enable cannot open a closed request), plus a matching enabled account,
  `id_token_hint` subject match when present, and an already enrolled usable TOTP
  (`registry.IsHeld(IDOTP, user)`, non-empty `OTPSecretEncrypted`,
  `!OTPAuthenticatorDisabled()`, and no required setup or pending `OTPKeyURL`):
  - `PurposeOffer`: at `level2_otp` after this attempt verified the user's password
    (`Level1AuthCompleted` with `pwd` in `AuthMethods`, matching `UserID`, `AuthStateGeneration`,
    `Level2Generation`, `Level1AuthStateGeneration` and `Level1Level2Generation`, within the
    30-minute `Level1ProofMaxAge`, and no prior skip via `ceremony.HasRememberedBrowserMethod`);
    returns `LifetimeDays = min(frozen, current)`.
  - `PurposeCreate`: that eligible path, deliberate `OptIn` (initially `false`), and trusted
    verification of the already enrolled TOTP (`SecondFactorProofEnrolledTOTP`) at or after
    `Level1VerifiedAt` (wrong/replayed codes, recovery codes, enrollment, SSO-only step-up,
    prior skips and forged choices deny; AMR strings alone grant nothing); returns
    `LifetimeDays = min(frozen, current)`.
  - `PurposeNewSkip`: post-password attempt state (`level1_password_completed`, `requires_level_2`
    or `authentication_completed`), this attempt's own valid password proof (`Level1AuthCompleted`
    with `pwd` in `AuthMethods`) and matching current and
    original password generations, and a currently valid trusted entry owned by that user (no
    checkbox required; a cookie alone cannot sign in or upgrade a `level1` session); returns
    `LifetimeDays = 0` (no skip renews an entry).
  - `PurposeReuse`: no fresh password in this attempt (`!Level1AuthCompleted`), an otherwise
    fitting valid owned `level2_optional` session with non-zero `AuthTime` and matching
    `AuthStateGeneration`/`Level2Generation` already marked with the shared exact canonical pair
    `ceremony.CanonicalRememberedBrowserMethods` (`pwd remembered_browser`, checked by
    `ceremony.IsCanonicalRememberedBrowserMethods`; repeated, reversed, mixed, or malformed
    values such as `otp` or `recovery_code` earn no credit, #1172 decision 6, #1109), plus the matching
    still-valid entry and session binding (`MatchesSessionBinding`); when the ceremony has already
    adopted a session, the adopted snapshot must still match the current authentication (present
    non-zero `AdoptedSessionAuthTime` and any non-nil `AuthenticatedAt` within #538's microsecond
    precision, `level2_optional`, and matching canonical marked methods); the only purpose allowed
    under `prompt=none`; returns `LifetimeDays = 0` (no reuse extends an entry). Denial leaves
    ordinary policy in charge, including optional password-only sign-in without enrollment, reuse
    of genuine stronger sessions (`pwd otp` / `pwd recovery_code`), and ordinary silent outcomes
    (`login_required`, `interaction_required`).
  - `PurposeIssueBoundSkip`: dedicated issuance purpose for a ceremony that verified its own
    password and bound a confirmed new skip (#1172 decision 8). Requires `ready_to_issue_code`,
    `Level1AuthCompleted`, spent bind permission (`RememberBrowserSpent` with no unspent offer,
    opt-in, or skip), a non-nil `RememberBrowserBoundSkip` snapshot matching the live owned valid
    `level2_optional` session (`UserID`, `SessionIdentifier`, canonical `pwd remembered_browser`
    methods, `PasswordVerifiedAt`/`AuthenticatedAt` against session `Level1AuthTime`/`AuthTime`
    at #538's microsecond precision, canonical `RememberedBrowserManagementID`, and both current
    and original first-proof generations against live rows), and a matching still-valid entry and
    session binding. Unlike `PurposeNewSkip`, it does not reapply the 30-minute
    `Level1ProofMaxAge` cap (so legal acceptance or consent may exceed 30 minutes while session
    and entry stay valid); it forbids `prompt=none` and returns `LifetimeDays = 0`.
- **Private marker (`oidc.AMRRememberedBrowser = "remembered_browser"`):** declared
  separately from `oidc.AuthMethod`, outside selectable or proof-bearing methods. It contributes
  zero factor kinds, supplies no enrollment or last allowed method for lockout checks, earns no
  `otp`, `mfa` or `level2_mandatory` credit (`ClaimsLevel2` / `ClaimsLevel2Method` returns `false`;
  `signinmethods.Registry.LevelClaimsUnnamedFactor` still refuses `level2_mandatory` without a
  level-2 or standalone multi-factor proof while allowing `level2_optional` with one factor), and cannot make a password grant eligible.
  Discovery and the three ACR levels stay unchanged. Skipped ID tokens and user access tokens
  carry `acr: "urn:goiabada:level2_optional"`, `amr: ["pwd", "remembered_browser"]`, and
  `auth_time` set to password verification time (and `level1` targets reusing a marked session
  project `urn:goiabada:level1`, `["pwd", "remembered_browser"]`, and `Level1AuthTime`),
  documented as a private value despite OIDC Core 1.0 section 2's registered-value recommendation,
  because the IANA AMR registry has no exact marker and RFC 8176 sections 2–3 distinguish policy
  satisfied from methods used; refreshed tokens preserve those original claims per RFC 9068
  section 2.2.1 and OIDC Core 1.0 section 12.2.

### Ceremony attempt storage and single-use consumption
- **First-proof generation snapshots (`Level1AuthStateGeneration`, `Level1Level2Generation`):**
  additive `*int64` attempt fields on `ceremony.AuthContext` (`json:"PasswordAuthStateGeneration"`,
  `json:"PasswordOtpConfigGeneration"`) captured by `RecordLevel1Verified` from the user at
  level-1 verification and never overwritten by later level 2 `Level2Generation` capture or
  enrollment promotion (#1172 decision 3, #1109 decisions 5 and 6). `rememberbrowser.Evaluate`'s `checkAttemptPasswordProof`
  requires both non-nil snapshots to match the current user alongside `AuthStateGeneration` and
  `Level2Generation`, so legacy ceremonies decoded without them or attempts whose level-2
  generation moved after level-1 verification confer no remembered-browser exception.
- **Tagged attempt fields and opaque skip carrier:** `RememberBrowserRevision`,
  `RememberBrowserOffer`, `RememberBrowserOptIn`, `RememberBrowserSkip`, `RememberBrowserSpent`,
  `RememberBrowserSkipAttempted`, and `RememberBrowserBoundSkip` are additive explicitly JSON-tagged
  attempt fields encoded flat in the ceremony JSON, preserving all existing keys and adding no
  `AuthState`. `AuthContext.Restart()` and `RecordLevel1Verified()` clear all of them (and
  `Restart()` clears both first-proof generation pointers) while leaving the immutable `Request`
  intact.
  - `RememberBrowserOffer` stores a fresh random `OfferID` and bounded `DisplayedDays`
    (`min(frozen, current)` in 1–90), matched in constant time and cleared when leaving OTP
    (`RecordLevel2Verified`, via `RecordOTPVerified` / `RecordRecoveryCodeVerified`).
  - `RememberBrowserOptIn` carries `OfferID`, bounded `DisplayedDays` and `AcceptedDays`,
    `ProofKind` (`password_and_existing_totp`), UTC `PasswordVerifiedAt` and `OTPVerifiedAt` (at or
    after `PasswordVerifiedAt`), and both password generations as `*int64` (distinguishing explicit
    `0` from absent `nil`). `BoundedLifetimeDays` returns
    `min(frozen, displayed, accepted, lockedCurrent)` so a later policy increase cannot outgrow
    what the user saw.
  - `RememberBrowserSkip` pairs a fresh server-only random `AttemptID` with
    `ceremony.OpaqueSkipReference`, an immutable JSON object carrier for #1169's
    `rememberedbrowser.SkipReference` that avoids a `ceremony`/`rememberedbrowser` package cycle,
    redacts to `[redacted]` across formatting and `slog`, fails closed on `null` or non-object
    JSON, and never persists cookie secrets, digests, or OTP codes.
  - `RememberBrowserSkipAttempted` marks that a provisional skip in this attempt was consumed at
    `/auth/completed` and declined before binding; `fallbackFailedSkip` clears
    `RememberBrowserSpent` and sets `RememberBrowserSkipAttempted = true` while returning to
    `requires_level_2` via `SaveAuthContextIfExpected`, preventing another skip in the same attempt
    (`rememberedBrowserWork` rejects a `RememberBrowserSkip` alongside
    `RememberBrowserSkipAttempted`) while allowing the subsequent genuine OTP or no-OTP completion
    to finish normally without tripping `Completion`'s `RememberBrowserSpent` duplicate-completion
    guard.
  - `RememberBrowserBoundSkip` (`AuthContext.NewRememberBrowserBoundSkip`, redacted across
    formatting and `slog`) is the non-secret trusted bound snapshot stored only after a confirmed
    fresh skip bound successfully to a session (`RememberBrowserSpent = true`), kept separate from
    the spent bind permission so `PurposeIssueBoundSkip` can verify the exact bound user, session
    identifier, optional level, canonical methods, password/authentication instants, management ID
    association, and both generations through code insertion (#1172 decision 8). `SaveAuthContextIfExpected`
    refuses invalid `RememberBrowserBoundSkip` payloads and requires `RememberBrowserSpent`.
- **Conditional transitions and single-use consumption (`ceremony.Store`, `handlers.CeremonyStore`,
  `handlers.browserSession`):** `RecordLevel1Verified` assigns a fresh distinct random
  `RememberBrowserRevision` when `Request.RememberBrowserMaxDays > 0` (clearing it otherwise), and `Restart()` resets it to
  `""` so a post-restart attempt never reuses an earlier revision (#1172 decision 4). When a
  ceremony carries remembered-browser tracking or state, `authflow` saves transitions across level 1
  completion, level 2 selection, OTP, Stay signed in, completion, and restart through
  `SaveAuthContextIfExpected` instead of `SaveAuthContext`. Inside `ChangeAndSave` on every retry,
  `SaveAuthContextIfExpected` verifies `CeremonyID`, expected prior `AuthState`,
  `RememberBrowserWorkKind` (`none`, `offer`, `opt_in`, `skip`, `spent`), key (`OfferID` for offers
  and pending opt-ins, `AttemptID` for pending skips, empty for `none` and `spent`), and
  `RememberBrowserRevision` against the fresh browser-session record, advancing the revision on
  non-restart transitions so stale saves are refused even after a stage returns to an earlier value
  (such as returning to `authentication_completed` after Stay signed in).
  `ConsumeRememberedBrowserWork` runs those same checks at `authentication_completed`, validates
  the fresh pending opt-in or skip against the ceremony, atomically clears the pending payload,
  marks `RememberBrowserSpent = true`, and advances the revision so only one concurrent completion
  can bind and advance or fall back. Every failed conditional write or duplicate completion answers
  `ceremony.ErrCeremonyReplaced` with nothing written; unrelated held ceremonies and `#579`'s
  ordinary `SaveAuthContext` behavior for non-participating ceremonies and post-completion steps
  (such as double-submitted consent forms) remain unchanged.

### Cookie adapter and HTTPS trust boundary
- **Public HTTPS boundary**: `handlers.NewRememberedBrowserCookie(secure)` takes the configured
  public HTTPS boundary from `AuthServerConfig.IsCookieSecure()` (`https://` public base URL),
  including deployments where a trusted reverse proxy terminates TLS and forwards plain HTTP to
  the auth server backend. When `secure` is false (plain public HTTP), `Read`, `Issue` and `Clear`
  do nothing regardless of `X-Forwarded-Proto`, `Forwarded`, `r.TLS` or `r.URL.Scheme` (#1169
  decision 2).
- **Protected backend and dedicated hostname**: because TLS termination may sit at a reverse proxy,
  protect the upstream connection and restrict direct access to trusted callers (see
  [Standards](#standards)). Deploy the auth server on a dedicated
  trusted hostname: the `__Host-` prefix binds the cookie to one host with `Path=/`, `Secure` and
  no `Domain`, preventing sibling subdomains from planting or reading it, but HTTP cookies do not
  isolate ports or separate applications sharing the same hostname (RFC 6265 section 8.5).
- **Strict wire parsing**: `Read` scans every `Cookie` header field on the request (splitting on
  `;` without Go's `net/http` quote-stripping or invalid-octet dropping) for exactly one
  case-sensitive `__Host-authserver_remembered` entry holding 64 unquoted lowercase hex characters
  encoding 32 random bytes (`rememberedbrowser.ParseSecret`). Unrelated cookie names (including
  bare `authserver_remembered` and wrong-case spellings) are ignored, while malformed attempts at
  `__Host-authserver_remembered` (including missing `=`, padded names/values, quoted values, and
  invalid octets) count toward the occurrence total so a malformed duplicate beside a valid value
  in either order is refused (RFC 6265 section 4.2.2). Missing, malformed, and duplicate (even
  identical) values return no secret; `Read` takes no response writer and never mints, writes, or
  clears a cookie. Interpretation of a syntactically valid token belongs to storage.
- **Transient secrets, deadline-bound issue, and explicit clear**: `rememberedbrowser.Secret` and
  `rememberedbrowser.IssuedCookie` keep raw secret text inside unexported closures, redact to
  `[redacted]` across formatting and `slog`, and fail closed (`ErrSecretNotSerializable`) on text,
  JSON, and gob marshaling. `MintIssuedCookie` mints a fresh independent 32-byte secret bound to a
  UTC deadline; `Issue` consumes the candidate once (`TakeForHeader`), emits one `Set-Cookie` with
  `Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`, no `Domain`, and positive `Max-Age` in whole
  seconds remaining to the committed deadline (truncated down, e.g. `2592000` for 30 full days),
  and emits nothing (discarding the candidate) when `secure` is false or less than one second
  remains. `Clear` alone removes the cookie on configured HTTPS deployments, sending an empty value
  with matching scope and flags and `Expires=Thu, 01 Jan 1970 00:00:00 GMT`, omitting `Max-Age`
  (RFC 6265 sections 4.1.1–4.1.2).

### Eligibility, lock acquisition, listing, and revocation
- **Policy and deadline enforcement**: Storage operations in `internal/rememberedbrowser` take an
  explicit trusted `rememberedbrowser.Policy` (populated from `Settings.RememberBrowserEnabled` and
  `Settings.RememberBrowserLifetimeDays`) whose lifetime must lie within 1–90 elapsed 24-hour days
  (`ErrInvalidPolicy` otherwise, including zero-value policies). Deadlines are enforced on the
  server at UTC microsecond precision against the earlier of the stored `expires_at` and
  `created_at + policy.LifetimeDays * 24h`, and equality with the deadline is expired (#1169
  decision 4).
- **Account and authenticator eligibility**: `IsUserEligible` and `EvaluateEntryActive` require an
  enabled account, an enrolled TOTP authenticator (`OTPEnabled`) with a non-empty
  `OTPSecretEncrypted`, no consecutive-failure lockout (`!user.OTPAuthenticatorDisabled()`, because
  `OTPEnabled` remains true while an authenticator is locked out), and exact matches on both
  `AuthStateGeneration` and `Level2Generation`. Generation checks remain authoritative, and
  password changes and resets, account disable, user-wide revocation, operator recovery,
  authenticator removal or replacement, and account deletion also physically purge the owner's
  `remembered_browsers` rows in the same transaction under the owner lock before session or cascade
  work (see the revocation section below), with the 12-hour cleanup sweep remaining as a safety net
  for natural expiry, automatic authenticator lockout, and out-of-band invalidations; logout and
  ending a single session leave entries intact (#1169 decision 4, #1170 decision 4).
- **Ordered lock acquisition**: Participating caller-owned transactions take only needed locks in
  this order (#1169 decisions 7 and 10): existing administrator permission lock when applicable
  (`AcquireManagePermissionRow`) → involved users in ascending ID order (`GetUserByIDForUpdate`) →
  settings (`GetSettingsByIDForShare`) → client (`GetClientByIDForPolicyShare`) → exact entry or
  owner set → replaced or reused session (`AcquireUserSessionRow`). `AcquireLocksTx` implements the
  users → settings → client phase inside the caller's transaction: it sorts and deduplicates
  involved user IDs ascending, locks the signing-in user even when `Level2Evidence.Claimed` is false,
  rechecks claimed `Level2Evidence` against the locked user row (returning
  `signinmethods.ErrLevel2EvidenceStale` before locking settings or client when stale), leaves
  `settings.updated_at` and `clients.updated_at` untouched, and uses current locking reads across
  waits so callers can sample time and evaluate final conditions after waits without reading a
  stale MySQL snapshot. Ordinary code issuance continues using `GetClientByIDForShare` (`FOR KEY
  SHARE` on PostgreSQL) unchanged.
- **Owner-scoped active listing**: `ListActiveEntries` and `ListActiveEntriesTx` lock the owner
  (and optional settings row) and owner entry set (`GetRememberedBrowsersByUserIDForUpdate`),
  sample `ListRequest.Now` once per attempt after those locking reads return, ignore individual
  client preferences, filter to currently active entries under current user state, policy, and that
  post-wait instant, preserve newest-creation then highest-numeric-key order, and project only safe
  metadata (`ManagementID`, `BrowserName`, `BrowserOS`, `CreatedAt`, `LastUsedAt` with `nil` for
  never used, and effective `ExpiresAt`) (#1169 decision 7). When `SettingsID > 0`, both entry
  points derive and validate the enabled flag and lifetime cap from the locked settings row rather
  than short-circuiting on a stale `ListRequest.Policy`.
- **Idempotent owner revocation and safe outcomes**: `ForgetTx` takes `AcquiredLocks` from
  `AcquireLocksTx`, refuses an owner who was not locked, and physically deletes either one entry
  (`All: false`) or every entry (`All: true`) for that owner — active and stale alike — without
  terminating or modifying any user session. Malformed management IDs are rejected before database
  queries and return the identical zero no-change `ForgetResult{}` as missing, foreign, and
  repeated IDs so cross-account facts stay isolated. Only effective committed changes populate
  `ChangeReason` (`forgotten` or `forgotten_all`) alongside a positive `AffectedCount`; callers
  rebuild attempt-local state inside `RunInTransaction` and emit audit events only after commit
  (#1169 decision 7, #1170, #1320).

### Opt-in confirmation, predecessor rotation, and #1172 composition
- **Pre-transaction predecessor hint**: Before opening the binding transaction, callers pass any
  parsed cookie secret to `rememberedbrowser.DiscoverPredecessorHint`, which looks up the digest
  read-only and returns an opaque, redacted, non-serializable `PredecessorHint` only when a row is
  currently active for its owner. Absent, malformed, duplicate, unknown, expired, or stale inputs
  return an unrecognized hint so a fresh eligible opt-in mints independently without adopting the
  supplied secret or guessing what to delete (#1169 decisions 5 and 7).
- **How #1172 locks both owners in order and preserves the OTP recheck before mutation**: At the
  start of every participating opt-in transaction attempt (before ordinary reads, entry mutations,
  or session locks), #1172 calls `rememberedbrowser.AcquireLocksTx` with
  `UserIDs: hint.LockUserIDs(signingInUserID)`, `SettingsID`, `ClientID`, `Level2EvidenceUserID`, and
  `Level2Evidence` (#1169 decisions 7 and 10, #1109). `LockUserIDs` returns `[signingInUserID]` when no
  predecessor is recognized or the predecessor belongs to the same user, and the two distinct owner
  IDs sorted ascending for cross-account replacement. `AcquireLocksTx` locks every involved user
  row (`GetUserByIDForUpdate`) in ascending ID order first, immediately rechecks `Level2Evidence` against
  the locked signing-in user row (returning `signinmethods.ErrLevel2EvidenceStale` before taking
  settings/client locks or mutating any remembered-browser or session row when the authenticator
  was removed or replaced), and then takes non-mutating shared locks on settings and client
  (`GetSettingsByIDForShare`, `GetClientByIDForPolicyShare`). Next, still before any replaced or
  reused session lock (`AcquireUserSessionRow`), #1172 calls `rememberedbrowser.AcquireOptInEntriesTx`
  to lock any recognized predecessor row (`GetRememberedBrowserBySecretHashForUpdate`) and the new
  owner's rows (`GetRememberedBrowsersByUserIDForUpdate`), then acquires any replaced or reused
  session lock. After all waits pass, #1172 samples the current clock once and calls
  `ConfirmOptInTx` followed by the caller's session write in the same transaction so predecessor
  rotation, stale pruning, cap eviction, entry insertion, and session binding commit or roll back
  atomically.
- **Trusted proof, ceilings, rotation, and account cap**: `ConfirmOptInTx` derives the current
  deployment policy (enabled flag and validated 1–90 day lifetime) from `locks.Settings` and client
  permission from `locks.Client.AllowRememberedBrowser` (requiring both locked rows and treating
  `OptInRequest.Policy` and `OptInRequest.ClientAllowed` only as further restrictions). It accepts
  only an explicit opt-in (`CreationProof.ExplicitOptIn`) from an active completing ceremony
  (`CeremonyActive`) with fresh password-then-existing-TOTP proof
  (`ProofKindPasswordAndExistingTOTP`, `!OTPSetupRequired`, non-zero timestamps with
  `OTPVerifiedAt >= PasswordVerifiedAt` and `PasswordVerifiedAt` within `ceremony.Level1ProofMaxAge`
  of post-wait `Now`), matching `AuthStateGeneration` and `Level2Generation`, eligible locked
  user, enabled policy, allowed client, and valid 1–90 day frozen and accepted lifetime ceilings. Missing evidence, abandoned/stale/superseded ceremonies,
  recovery, enrollment, prior-skip, and session-only proofs, client refusals, and ordinary
  non-opt-in sign-ins return `OptInResult{Created: false}` with zero writes, leaving any foreign
  entry intact. When a recognized predecessor hint is present, `ConfirmOptInTx` revalidates its
  exact digest, `ManagementID`, `UserID`, and live active eligibility from the `LockedOptInEntries`
  snapshot against the post-wait clock before mutating any row: if the candidate disappeared,
  changed identity, or ceased to qualify (including expiring during a lock wait), it declines
  remembering cleanly with zero deletes, zero inserts, and no cookie (leaving the genuine OTP
  sign-in intact, never chasing a successor or disclosing the earlier owner). Before making any
  mutation, it calculates stale pruning, cap eviction (`created_at ASC`, then `id ASC`, never
  `last_used_at`, leaving at most `MaxActiveEntriesPerUser` (10) active rows including the new
  one), and the new deadline (`min(frozenDays, acceptedDays, currentPolicyDays)`), then deletes the
  validated predecessor first (freeing a same-owner slot), prunes stale rows, evicts excess active
  rows, inserts the new row with a fresh independent secret and management ID, and reports only
  committed replacements (`ChangeReasonReplaced`) and evictions (`ChangeReasonEvicted`) in
  `AuditRemovals` for trusted server-side audit logging without exposing cross-account facts to
  callers (#1169 decisions 4–7).
- **Publication after browser save and post-commit compensation**: Callers discard any attempt-local
  `OptInResult` (`Discard`) on deadlock retries, rollbacks, or failed/uncertain commits so no
  uncommitted secret can be emitted. Only after the binding transaction commits does the response
  boundary call `RememberedBrowserCookie.PublishOptIn`: when sign-in and browser save both succeed,
  it emits one `Set-Cookie` once via `Issue`; on a known post-commit browser save or sign-in
  failure, it emits no header, discards the transient candidate so the unissued secret remains
  inaccessible even if cleanup fails, and runs `rememberedbrowser.CleanupUnissuedEntry` under the
  owner's lock to delete only that exact unissued row while leaving previously committed
  replacements and evictions effective (#1169 decision 6).
- **Live sign-in opt-in flow (`/auth/otp` and `/auth/completed`, #1172 decisions 2, 3, 5 and 9)**:
  - *Offer rendering and refusal reassessment (`authflow.OTPPrompt`, `authflow.OTPSubmission.refuse`,
    `handler_auth_otp.go`, `auth_otp.html`)*: On eligible enrolled code-form renders (never setup or
    recovery-code forms), `OTPPrompt.Run` evaluates `SignInPolicy.Evaluate` with `PurposeOffer`,
    mints a fresh random `RememberBrowserOffer` (`OfferID` + bounded `DisplayedDays`), saves it via
    `SaveAuthContextIfExpected`, and renders an unchecked `rememberBrowser` checkbox (`value="yes"`)
    with hidden `rememberBrowserOffer` inside `check-list`/`check-row` using CLDR-pluralized
    `auth.otp.remember_browser` and `auth.otp.remember_browser_hint` in all 15 catalogs. Any
    ineligible render or refusal clears an obsolete saved offer; eligible code-form refusals (empty,
    wrong, or replayed codes) mint and save a fresh offer while lockout refusals clear any obsolete
    offer against the locked post-failure user row and still deliver committed account notices.
  - *Strict POST acceptance before leaving `level2_otp` (`authflow.OTPSubmission.runCode`)*: After
    `checkStepProof` confirms level 1 proof and already-enrolled TOTP verification succeeds,
    `parseRememberBrowserOptInSubmission` accepts an opt-in only when the POST body contains exactly
    one `rememberBrowser` value equal to `"yes"` and exactly one `rememberBrowserOffer` value
    matching the saved offer in constant time (query-string fallbacks, duplicates, unknown values,
    and stale/forged offers are ignored, leaving the genuine OTP sign-in ordinary). Before
    `RecordOTPVerified` leaves `level2_otp` and clears `RememberBrowserOffer`, `OTPSubmission`
    evaluates `PurposeCreate` and records bounded `RememberBrowserOptIn` on the ceremony.
  - *Stay signed in, locked session bind, publication, compensation, and audit
    (`authflow.Completion`, `usersession.Manager.StartNewUserSessionWithOptIn`,
    `BindUserSessionWithOptIn`)*: When `Settings.KeepSignedIn` is `ask` and a non-administrator has
    not answered yet, `/auth/completed` pauses at `requires_keep_signed_in` with
    `RememberBrowserOptIn` untouched; both `yes` and `no` answers (and administrators, who skip the
    pause with `NeverOutlives`) then proceed to binding. Before binding, `Completion` consumes
    pending work once via `ConsumeRememberedBrowserWork`, reads any presented cookie through
    `RememberedBrowserCookie.Read`, and runs `DiscoverPredecessorHint` (logging a redacted warning
    and carrying `SuppressCreation: true` if lookup fails so entry locking, rotation, and creation
    are suppressed while the locked post-wait password cap and session-lifetime checks stay active
    across both reuse and replacement, letting genuine OTP finish without remembering when proof
    remains valid). On active opt-ins,
    `StartNewUserSessionWithOptIn` and `BindUserSessionWithOptIn` compose `AcquireLocksTx` →
    `AcquireOptInEntriesTx` → `AcquireUserSessionRow` → single post-wait clock sample →
    `FreezeMaxDays`/`BoundedLifetimeDays`/`ConfirmOptInTx` → session write (and
    `PromoteUserSessionLevel2Generation` on reuse) in one transaction, discarding transient
    candidates on retries, rollbacks, errors, or `data.ErrCommitOutcomeUnknown`. Committed
    replacements and cap evictions are audited via `rememberedbrowser.LogSignInRemovals` immediately
    after commit; `PublishRememberedBrowserOptIn` emits the cookie and `rememberedbrowser.LogCreated`
    only after the final `SaveAuthContextIfExpected` leaving completion (`ready_to_issue_code`,
    `requires_consent`, or `requires_legal_acceptance`) succeeds. Known post-commit failures
    (rotation, `RecordKeepSignedIn`, routing, or final save failure) invoke `compensateUnissuedOptIn`
    on a detached bounded context (`context.WithoutCancel` + 10s timeout), discarding the secret,
    emitting no cookie, omitting `remembered_browser_created`, deleting only the unissued row, and
    logging any cleanup error without secret or management ID.

### Skip selection, locked confirmation, reuse matching, and #1172 session-binding contract
- **Read-only selection returning an opaque, non-authorizing reference**: After verifying the
  owner's password, callers pass the known owner ID, presented cookie secret, policy, client
  permission, and `SkipProof` (`SkipPurposeOptionalTOTPSignIn`, `CeremonyActive`, non-zero
  `PasswordVerifiedAt`, `!OTPSetupRequired`, and captured generations) to
  `rememberedbrowser.SelectSkipCandidate`. No cookie identifies a user to sign in (`UserID <= 0` is
  refused). Selection reads `remembered_browsers` and `users` without taking locks or writing
  `last_used_at` and returns an opaque, redacted `SkipReference` carrying no secret or digest
  (JSON-serializable for server-side ceremony persistence, failing closed on missing or invalid
  fields). Lookup errors propagate with an unselected reference and never authorize a skip (#1169
  decision 6).
- **Replacing skipped proof on genuine step-up or reauthentication (#1172 decision 7, #1109)**:
  - *Ceremony marker removal (`ceremony.StripRememberedBrowserMethod`, `ceremony.AuthContext.ClearRememberedBrowserMethod`)*:
    `RecordOTPVerified` and `RecordRecoveryCodeVerified` strip any `remembered_browser` marker
    adopted from a marked session before adding `otp` or `recovery_code`, leaving `AuthMethods` as
    `pwd otp` or `pwd recovery_code` (and `Level2Selection` strips it when skipping optional OTP
    for a user who no longer has an authenticator). Refusals, lockouts, and abandoned ceremonies
    leave the ceremony marker and stored session untouched; recovery codes continue to work while
    the authenticator is locked out without renewing trust.
  - *Atomic session binding and association clearing (`usersession.Manager.BindUserSession`,
    `BindUserSessionWithOptIn`)*: For any owned bind that replaces authentication (`replace = true`,
    including downward replacement to `level1` per #537) or steps up with a registry-recognized
    level-2 proof (`signinmethods.Registry.ProofCompletesLevel2`, covering registered level-2
    methods, fallbacks, and standalone multi-factor methods rather than an independent factor list),
    `bindUserSession` acquires the owning user row first via
    `rememberedbrowser.AcquireLocksTx` (rechecking any claimed `Level2Evidence` on that locked row)
    before `AcquireUserSessionRow`, preserving the `users → user_sessions` lock order. On genuine
    step-up over a marked session (`ceremony.HasRememberedBrowserMethod`), `bindUserSession` strips
    `remembered_browser` via `ceremony.StripRememberedBrowserMethod`, stores the real
    level and methods (`pwd otp` or `pwd recovery_code`), advances `auth_time` to the factor
    instant while preserving `password_auth_time` and `keep_signed_in`, promotes
    `otp_config_generation` when passed, and clears any non-null `remembered_browser_management_id`
    via `rememberedbrowser.ClearSessionAssociationTx` in the same transaction without deleting any
    `remembered_browsers` row. Fresh password replacement (`replace = true`, including
    `BindUserSessionWithOptIn`) replaces the entire proof, `password_auth_time`, and
    `keep_signed_in`, and clears any obsolete `remembered_browser_management_id` in the same
    transaction. `WillRaisePrivilege` (delegating to `WillRaisePrivilegeWithRegistry`) counts a
    registry-recognized level-2 proof over any `remembered_browser`-marked session as
    a privilege raise even at equal optional ACR (including malformed mixed markers) so
    `/auth/completed` rotates the browser session
    identifier before binding; `#538` stale refusals (`ErrStaleAuthentication`), foreign-user
    refusals, and failed `Level2Evidence` rechecks exit before writing, promoting, or clearing.
    `raisesAuthMethods` and `mergeAuthMethods` ignore `remembered_browser` in incoming methods so
    non-replacing binds never inject the marker onto an unmarked or lowered session, while
    ordinary unmarked merges, SSO reuse (e.g. level 1 target), and `BumpUserSession` (refresh)
    preserve a marked session's proof and association untouched.
- **How #1172 composes participating `StartNewUserSession` and `bindUserSession` attempts**:
  Ordinary unmarked `StartNewUserSession` attempts start by locking the signing-in user, through
  `Level2Evidence.Recheck` when `Level2Evidence.Claimed` is true and `AcquireUserRow` when it is
  false, while owned replacing and real-second-factor `bindUserSession` attempts already lock the
  owning user via `AcquireLocksTx` before `AcquireUserSessionRow` so obsolete session associations
  can be cleared in lock order. For participating opt-in and skip attempts in both paths (#1169 decisions 7 and 10), #1172 begins
  the attempt — before any ordinary read or `AcquireUserSessionRow` — with:
  1. `rememberedbrowser.AcquireLocksTx` locking the signing-in user (`GetUserByIDForUpdate`) even
     when `Level2Evidence.Claimed` is false (or both involved owners in ascending ID order for
     cross-account opt-in replacement), rechecking any claimed `Level2Evidence` against the locked user
     row before proceeding, then taking non-mutating shared locks on settings and client
     (`GetSettingsByIDForShare`, `GetClientByIDForPolicyShare`);
  2. `rememberedbrowser.AcquireEntryLockTx` (skips and reuse) or `AcquireOptInEntriesTx` (opt-ins)
     locking the exact `remembered_browsers` row (or the predecessor row and all of the owner's
     rows) so entry locks precede any session lock and read current committed state across waits;
  3. any replaced or reused session lock (`AcquireUserSessionRow`), session read, ownership check,
     and `staleAuthentication` check;
  4. sampling the current clock after all waits have passed (including any replaced or reused
     session lock wait) and running `ConfirmOptInTx`, `ConfirmNewSkipTx` or `ConfirmSkipReuseTx`
     under those locks, committing or rolling back the session write and association together.
- **Locked confirmation, exact session binding, and reuse matching**: `ConfirmNewSkipTx` and
  `ConfirmSkipReuseTx` both require `locks.Settings` and `locks.Client`, deriving the current
  deployment policy (enabled flag and validated 1–90 day lifetime cap) from `locks.Settings` and
  client permission from `locks.Client.AllowRememberedBrowser` while keeping request-level `Policy`
  and `ClientAllowed` only as further restrictions. `ConfirmNewSkipTx` requires this ceremony's
  fresh password proof (within `ceremony.Level1ProofMaxAge` of post-wait `Now`), approved purpose,
  active ceremony, enabled policy, allowed client, current generations, the matching live
  `SkipReference`, and the same entry and presented cookie again under lock, and returns
  `NewSkipResult` without mutating `remembered_browsers`, crediting OTP, or touching OTP counters.
  New sessions stamp `NewSkipResult.SessionManagementID()` at `CreateUserSession`; existing sessions
  bind under their owned lock via `BindSessionAssociationTx` (or clear via
  `ClearSessionAssociationTx`), which refuses stale (`SessionStale`, generation mismatch, or expired
  under `locks.Settings`), foreign, or disabled accounts without writing and rolls back atomically
  with the caller's transaction. `ConfirmSkipReuseTx` requires a live, owned, non-stale session
  marked with a canonical `RememberedBrowserManagementID`, the matching live owned entry and
  presented cookie, current user and session generations, enabled policy, allowed client, and reuse
  permission (`ReuseAllowed`); unmarked, mismatched, and dangling associations fail closed without
  terminating or modifying the session (#1169 decisions 3 and 6).
- **Live sign-in new-skip flow (`/auth/level2` and `/auth/completed`, #1172 decisions 3, 4, 5, 8 and 9)**:
  - *Provisional selection (`authflow.Level2Selection`, `handler_auth_level2.go`)*: Runs
    `checkStepProof` first, loads the client and checks `Level2Choices`. The initial GET
    considers a skip only when `targetACRLevel == level2_optional`, `user.OTPEnabled` is true,
    `Level1AuthCompleted` is true (never on SSO-only step-up),
    `RememberBrowserRevision` is set, and no prior skip failed (`!RememberBrowserSkipAttempted`).
    Only then does `Level2Selection` read any presented `__Host-authserver_remembered` cookie
    through `RememberedBrowserCookie.Read`, evaluate `SignInPolicy.Evaluate(PurposeNewSkip)`, and
    run read-only `rememberedbrowser.SelectSkipCandidate`. Absent, malformed, duplicate, unknown,
    foreign, stale, expired, revoked, or unreadable evidence (lookup failures logged redacted with
    no secret) falls through to ordinary `/auth/otp`. On selection, `Level2Selection` stores
    `ceremony.RememberBrowserSkip` (`AttemptID` + `OpaqueSkipReference`) without touching
    `AuthMethods`, `last_used_at`, or OTP counters, saves `AuthStateAuthenticationCompleted` via
    `SaveAuthContextIfExpected`, and redirects to `/auth/completed`.
  - *Stay signed in, locked bind, fallback, bound snapshot, post-save last use, and audit
    (`authflow.Completion`, `usersession.Manager.StartNewUserSessionWithSkip`,
    `BindUserSessionWithSkip`)*: `decideBeforeBinding` preserves ordinary hint, disabled-user,
    moved-generation, and 30-minute password-cap outcomes before any Stay pause or skip
    consumption. When `Settings.KeepSignedIn` is `ask` and a non-administrator has not answered yet,
    `/auth/completed` pauses at `requires_keep_signed_in` with `RememberBrowserSkip` untouched;
    both `yes` and `no` answers (and administrators, who skip the pause with `NeverOutlives`) then
    proceed to binding. Before binding, `Completion` consumes `RememberBrowserSkip` once via
    `ConsumeRememberedBrowserWork`, checks the decoded `SkipReference`, freshly presented
    cookie, and `PurposeNewSkip`, and composes `StartNewUserSessionWithSkip` or
    `BindUserSessionWithSkip` (`replace = true`, acquiring `AcquireLocksTx` → `AcquireEntryLockTx`
    → `AcquireUserSessionRow`, checking `staleAuthentication`, sampling the clock once after waits,
    and running locked `PurposeNewSkip` + `ConfirmNewSkipTx` before stamping `level2_optional`,
    `ceremony.CanonicalRememberedBrowserMethods` (`pwd remembered_browser`), `Level1AuthTime`, and the exact management ID via
    `CreateUserSession` or `BindSessionAssociationTx` + `PromoteUserSessionLevel2Generation`).
    If the skip fails pre-bind or returns `usersession.ErrRememberedBrowserSkipDeclined` (rolling
    back the transaction with zero writes), `fallbackFailedSkip` returns the ceremony to
    `/auth/level2` (`AuthStateRequiresLevel2`, `RememberBrowserSkipAttempted = true`,
    `RememberBrowserSpent = false`) via `SaveAuthContextIfExpected`, keeping the valid password
    proof and Stay answer without touching `last_used_at` or auditing `remembered_browser_used`.
    On confirmed bind, `Completion` updates `AuthMethods`, `AuthenticatedAt`, `ACRLevel`, and
    `RememberBrowserBoundSkip` (`NewRememberBrowserBoundSkip`), saves the transition leaving
    completion (`requires_legal_acceptance`, `requires_consent`, or `ready_to_issue_code`) via
    `SaveAuthContextIfExpected`, and only after that final save succeeds runs
    `rememberedbrowser.PublishSkipLastUse` in a separate monotonic transaction and emits
    `remembered_browser_used` (`actor_source="sign_in"`, `reason="code_skipped"`,
    `affected_count=1`, `client_id`, no `logged_in_user`), still emitting the audit event and
    logging a redacted error if last-use bookkeeping fails. Post-commit rotation,
    `RecordKeepSignedIn`, routing, scope-refusal, or final-save failures discard `NewSkipResult`
    and trigger neither `PublishSkipLastUse` nor `remembered_browser_used`.
- **Monotonic post-save last use**: Only `ConfirmNewSkipTx` produces a `PendingLastUse` carrying
  the confirmed skip instant; creation, selection, refusal, abandonment, and SSO reuse never do.
  Callers discard attempt-local `NewSkipResult` on retries, rollbacks, or failed/uncertain commits,
  and invoke `PublishSkipLastUse` only after both the binding transaction commits and the browser
  session save succeeds. `PublishSkipLastUse` runs `RecordLastUsedTx` in a separate transaction
  scoped to `(userID, managementID)` that monotonically advances `last_used_at` without regressing
  on out-of-order reports, extending `expires_at`, or resurrecting a forgotten row, and returns any
  bookkeeping error so the caller can report it without undoing completed sign-in or granting
  authority (#1169 decision 6).
- **Interactive and silent SSO destination policy and locked reuse checks (`ceremony.StepUpOwed`,
  `authflow.Level1Completion`, `authflow.SilentAuthentication`, `authflow.Completion`,
  `usersession.Manager.BindUserSessionWithReuse`, #1172 decision 6):**
  - *Unified step-up routing*: Both `Level1Completion` (`/auth/level1completed`, after
    `checkStepProof`) and `decideSilentAuthentication` (`prompt=none`, after session existence,
    validity/`max_age`, enabled user, and `id_token_hint`, and before scope, legal documents, and
    consent) check `ceremony.NeedsRememberedBrowserReuseCheck`. Only when a valid owned
    `level2_optional` session with matching `Level2Generation` carries exact canonical
    `pwd remembered_browser` do they read `__Host-authserver_remembered` through
    `RememberedBrowserCookie.Read` and run read-only `evaluateRememberedBrowserReuseReadOnly`
    (`PurposeReuse` + `GetRememberedBrowserBySecretHash` + `EvaluateEntryActive` matching the
    session's canonical `RememberedBrowserManagementID`). Lookup errors log a redacted warning (no
    secret, digest, or management ID) and fail closed so interactive SSO routes to `/auth/level2`
    and `prompt=none` answers `interaction_required` (`"Higher authentication level required"`,
    preserving the request's response mode). Non-canonical markers fail closed in `StepUpOwed`
    without reading storage; level 1 targets, genuine stronger sessions (`level2_mandatory`), and
    unenrolled optional sessions bypass the reuse check completely.
  - *Locked reuse bump (`usersession.Manager.BindUserSessionWithReuse`)*: Both interactive SSO
    completion (`/auth/completed` when `!replace`, `target == level2_optional`, and the ceremony
    carries `remembered_browser`) and silent SSO (`SilentAuthentication` when `target ==
    level2_optional` and the session carries `remembered_browser`) bump the session through
    `BindUserSessionWithReuse` in decision 5's lock order (`AcquireLocksTx` → `AcquireEntryLockTx`
    → `AcquireUserSessionRow` → `GetUserSessionBySessionIdentifier`), sampling the clock once
    after all waits, verifying session liveness (`ErrRememberedBrowserSessionInvalid`), enabled
    user (`ErrRememberedBrowserUserDisabled`), `auth_state_generation`, `#538` `staleAuthentication`
    against `AdoptedAuthTime` (`ErrStaleAuthentication`, preventing adoption of a newer sign-in's
    methods), `ConfirmSkipReuseTx`, and `PurposeReuse` (`ErrRememberedBrowserReuseDeclined`). On
    confirmation it updates only `LastAccessed`, `IPAddress`, and `user_session_clients`, leaving
    the session proof, association, and `remembered_browsers` (`last_used_at` and `expires_at`)
    untouched. On locked refusal, interactive completion routes `ErrRememberedBrowserReuseDeclined`
    to `/auth/level2` (keeping the adopted session for genuine step-up), restarts
    `ErrRememberedBrowserSessionInvalid` at `/auth/level1`, audits and returns `access_denied` for
    `ErrRememberedBrowserUserDisabled`, and answers `Stale` for `ErrStaleAuthentication`; silent
    SSO returns `interaction_required` (`"Higher authentication level required"`), `login_required`,
    or `access_denied` respectively with no bump and no ceremony saved. Level 1 targets over a
    marked session and token-endpoint refreshes continue using ordinary `BindUserSession` /
    `BumpUserSession` without consulting `remembered_browsers`.
- **Marked grant protection through code issuance and level 1 projection (`ceremony.AuthContext.SetACRLevel`,
  `authflow.Issuance`, `issuance.CodeIssuer`, #1172 decisions 6 and 8):**
  - *Level 1 projection*: When a level 1 target reuses a valid marked session, `AuthContext.SetACRLevel`
    and `ceremony.ProjectedAuthTime` project `urn:goiabada:level1`, the session's password instant,
    and `pwd remembered_browser` onto the grant without altering the session proof or requiring a
    remembered-browser cookie or active entry.
  - *Marked optional issuance protection*: At `/auth/issue`, any `level2_optional` ceremony carrying
    `oidc.AMRRememberedBrowser` is denied immediately for implicit response types (no implicit
    optional shortcut). For authorization code requests, `authflow.Issuance` reads any presented
    cookie through `RememberedBrowserCookie.Read`, evaluates `SignInPolicy.Evaluate`
    (`PurposeIssueBoundSkip` when `Level1AuthCompleted`, `PurposeReuse` for adopted SSO) before
    scope filtering, and passes `issuance.RememberedBrowserIssuanceCheck` into `CodeIssuer.IssueAuthCodeTx`.
    Inside the transaction, `CodeIssuer.issueMarkedOptionalAuthCode` acquires locks in decision 5's
    order (`AcquireLocksTx` → `AcquireEntryLockTx` → `AcquireUserSessionRow` →
    `GetUserSessionBySessionIdentifier`), verifies client deletion/rename via
    `GetClientByIDForPolicyShare`, samples the clock once after all waits, distinguishes disabled
    user (`ErrIssuingUserDisabled`) and invalid session (`ErrIssuingSessionInvalid`) from skip
    denial (`ErrIssuingRememberedBrowserDenied`), runs `ConfirmSkipReuseTx` (no `max_age` or
    password cap reapplied, no `last_used_at` written) and `EvaluatePolicy` against the locked rows,
    and inserts the code only when both pass. On refusal, interactive ceremonies restart at
    `/auth/level1` (preserving conditional remembered-browser save for participating attempts) while
    `prompt=none` returns `interaction_required` (`"Higher authentication level required"`) when a
    valid session owes a factor and `login_required` when the session is invalid.
  - *Original claims preserved on redemption and refresh*: Stored marked codes carry
    `urn:goiabada:level2_optional` (or projected `urn:goiabada:level1`), exact
    `["pwd","remembered_browser"]`, and the password verification time. Redemption and both
    session-bound and offline refreshes copy those original code claims into ID tokens (when
    `openid` is granted) and user access tokens without consulting `remembered_browsers`, even after
    session step-up or entry forgetting, while preserving session liveness, grant revocation, client,
    scope, and offline-consent checks.

### Audit events and shared #1172 sign-in audit contract (#1170 decisions 5 and 12)
- **Registered events, `actor_source`, and `reason` vocabulary (`internal/audit/events.go`):**
  - `remembered_browser_created` (`reason`: `opt_in`)
  - `remembered_browser_used` (`reason`: `code_skipped`)
  - `remembered_browser_forgotten` (`reason`: `forgotten`, `forgotten_all`, `replaced`, `evicted`,
    `policy_disabled`, `password_change`, `password_reset`, `admin_password_set`,
    `account_disabled`, `recovery_command`, `authenticator_removed`, or `account_deleted`)
  - `remembered_browser_expiry_shortened` (`reason`: `policy_shortened`)
  - `actor_source` values: `self` (the auth server's account pages or the Account API), `administrator` (user-bound Admin API,
    even on oneself), `client` (machine grants), `recovery_command` (operator recovery),
    `password_reset` (tokenless reset), and `sign_in` (sign-in creation, use, replacement, and
    eviction).
  - Every event carries `reason`, positive `affected_count`, and `actor_source`, plus `user_id`
    for owner-scoped events, `logged_in_user` on API requests, `client_id` on sign-in events, and
    `command` on operator recovery. Never carry management IDs, display labels, session
    identifiers, cookies, digests, or raw user agents.
- **Shared post-commit emitters (`internal/rememberedbrowser/audit.go`):**
  - `LogPolicyTransition`: emits one global `remembered_browser_forgotten` (`policy_disabled`) or
    `remembered_browser_expiry_shortened` (`policy_shortened`) summary with no `user_id` beside
    `updated_remember_browser_settings` only when the committed attempt's `PolicyTransitionResult`
    affected at least one row (callers reset captured attempt results on deadlock retry and emit
    nothing on rollback, uncertain commit, or zero rows).
  - `LogOwnerForgotten`: emits one owner-scoped `remembered_browser_forgotten` summary for a
    positive committed removal count.
  - `LogSignInRemovals`, `LogCreated`, and `LogUsed` (shared `#1172` decision 9 handoff):
    `LogCreated` requires a committed `OptInResult.Created`, successful browser save, and cookie
    publication, and stays free of cross-account links; `LogSignInRemovals` summarizes committed
    replacements and cap evictions per `(owner, cause)` even when browser save or cookie publication
    fails, attributing cross-owner replacement to the displaced owner (`user_id`) with
    `actor_source: "sign_in"` and a separate internal `initiating_user_id` in details, which
    `userexport.Build` strips in both Admin and Account personal-data downloads (failing closed on
    unparseable `remembered_browser_forgotten` details); `LogUsed` audits a confirmed new skip after
    browser save succeeds even if `PublishSkipLastUse` fails; SSO reuse (`ConfirmSkipReuseTx` /
    `SkipReuseResult`) emits no `remembered_browser_used` event.

### Management APIs and in-transaction authority rechecks (#1170 decisions 2 and 3)
- **Owner-scoped routes (`handler_api_remembered_browsers.go`, `routes.go`):**
  - Account API: `GET /api/v1/account/remembered-browsers`,
    `DELETE /api/v1/account/remembered-browsers/{managementId}`, and
    `POST /api/v1/account/remembered-browsers/forget-all` (Tier 2a: live user-bound token with
    `authserver:manage-account` issued to a Trusted First-Party client for a non-administrator
    account, resolving only its verified owner).
  - Admin API: `GET /api/v1/admin/users/{id}/remembered-browsers` (`abilities.UsersSessionsRead`,
    admitting administrator targets for readers),
    `DELETE /api/v1/admin/users/{id}/remembered-browsers/{managementId}` and
    `POST /api/v1/admin/users/{id}/remembered-browsers/forget-all` (`abilities.UsersSupport` plus
    user target ceiling; only `authserver:manage` may forget remembered browsers for an
    administrator account through Admin, even oneself).
  - Collection `DELETE` (with or without a trailing slash) and `DELETE .../forget-all` are rejected
    (`405 Method Not Allowed`) and never invoke bulk; both writes accept no request body, need or
    change no cookies, carry `Cache-Control: no-store`, and return uniform `200 {"success":true}` on
    successful deletion, malformed single ID, absent/foreign/repeated ID, or empty bulk after
    authorization and owner checks pass.
- **Per-attempt lock order, live authority recheck, and isolation:**
  - Every Admin forget attempt takes `AcquireManagePermissionRow` first (even for
    `authserver:manage`), then `rememberedbrowser.AcquireLocksTx` locking involved users (caller and
    target when user-bound, target alone for machine grants) in ascending ID order, `settings`
    (`GetSettingsByIDForShare`), and `client` (`GetClientByIDForPolicyShare`). Every Account API
    forget attempt takes `AcquireManagePermissionRowForShare` first (serializing against concurrent
    permission/role/group edits without blocking unrelated account callers), then `AcquireLocksTx`
    for the owner, `settings`, and `client`. Browser forget operations from the auth server's
    account pages (`accountops.ForgetRememberedBrowser` and `ForgetAllRememberedBrowsers`, passing
    `tokenCheck == nil`) take `AcquireManagePermissionRowForShare` and `AcquireLocksTx` for the
    owner and `settings` only (with `ClientID == 0`, so no client-row lock is taken), verify the
    owner's identity, and skip the bearer-token recheck.
  - After all lock waits pass (leaving MySQL's `REPEATABLE READ` snapshot unfixed until then),
    each API attempt reads the clock once, checks JWT expiration at that instant via
    `signingkeys.ValidateTokenExpirationAt`, re-evaluates the access token on `tx` through
    `liveness.AccessTokenTx` at the same instant, rechecks user-bound/scope/ability requirements,
    verifies locked owner existence and identity match, and (for Admin callers below
    `authserver:manage`) rechecks `checkUserTargetCeilingTx` (direct, role, group, and group-role
    holdings) before mutating — even for a malformed single ID no-op. Refusals roll back and emit
    the standard post-rollback API response via `middleware.RefuseAPIInvalidToken`,
    `RefuseAPIAccessTokenVerdict`, `RefuseAPIUserContextRequired`, `RefuseAPIInsufficientScope`, or
    `handleAdministratorChangeRefused`.
  - Forgetting never locks or modifies `user_sessions`, `user_session_clients`, `codes`,
    `refresh_tokens`, or `user_consents` and triggers no back-channel logout. It does not serialize
    unrelated token revocations. Captured removal counts reset on every retry attempt and publish
    at most one post-commit `remembered_browser_forgotten` audit event (`forgotten` or
    `forgotten_all`) via `rememberedbrowser.LogOwnerForgotten` with `actor_source` set to `self`
    (the auth server's account pages or the Account API), `administrator` (user-bound Admin, even on oneself), or `client` (machine Admin)
    only when the committing attempt deleted at least one row.
- **Step-up enforcement (#1229)**. Admin forget writes and lists follow the deployment's
  administrator verification policy. Own-account forget writes and lists stay available without
  step-up. The Account API export keeps its independent five-minute guard. Both admin forget POST
  handlers check `render.IsStepUpRequired` ahead of `render.HandleAPIErrorJSON` and return safely to
  `/admin/users/{userId}/sessions` via `render.HandleStepUpJSON` without replaying the POST.

### User-wide revocation, authenticator removal, account deletion, and operator recovery purges (#1170 decisions 4 and 12)
- **Atomic purge before session work (`internal/revocation`, `internal/otpcredential`, `internal/recovery`, `apihandlers`):**
  `revocation.RevokeUserAuthState` (and `RevokeUserAuthStateTx`) advances `auth_state_generation`
  and immediately calls `DeleteRememberedBrowsersByUserID` inside the same transaction under the
  owner's row lock, before reading or deleting `user_sessions` and `refresh_tokens`, reporting the
  deleted row count (active and stale alike) in `UserAuthStateResult.ForgottenRememberedBrowserCount`
  without changing `EventRevokedUserAuthState`'s payload. Likewise, `otpcredential.Remove` and
  `otpcredential.RemoveTx` call `DeleteRememberedBrowsersByUserID` in the same transaction right
  after `IncrementUserLevel2Generation` and before `LowerUserSessions`, reporting the
  deleted row count in `RemoveResult.ForgottenRememberedBrowserCount` without ending live sessions.
  Account deletion (`accountops.DeleteAccount`, reached from `POST /account/delete`) and admin user deletion (`HandleUserDelete`) call
  `DeleteRememberedBrowsersByUserID` inside their deletion transaction under the held
  administrators' and owner row locks, after credential, target-ceiling, and pre-delete guard checks
  and before reading sessions (`revocation.UserWideDeliveries`) and `DeleteUser`'s cascade.
  Generation checks remain authoritative; immediate deletion prevents stale rows from being
  recounted later, captures the pre-cascade removal count on deletion, and ensures a purge failure
  rolls the entire credential change, generation advance, session/token work, or user deletion back.
- **Covered sites and audit attribution:**
  - Account password change (`accountops.ChangePassword`, reached from `HandleAccountPasswordPut`
    and `POST /account/password`): keeps `exceptSid` session and refresh-token
    preservation while purging all of the owner's remembered browsers, emitting
    `remembered_browser_forgotten` (`reason: "password_change"`, `actor_source: "self"`,
    `logged_in_user`).
  - Password reset (`HandleResetPasswordPost`): purges on a claimed reset only (lost claims roll back
    before any purge), emitting `reason: "password_reset"`, `actor_source: "password_reset"` (no
    `logged_in_user` or `command`).
  - Admin password set (`HandleUserPasswordPut`): purges on committed password set, emitting
    `reason: "admin_password_set"`, `actor_source: "administrator"` (user-bound, even on self) or
    `"client"` (machine grant), and `logged_in_user`.
  - Account disable (`HandleUserEnabledPut`): purges only on an actual `enabled: true -> false`
    transition (enabling, re-disabling an already-disabled account, and last-administrator refusals
    do not purge), emitting `reason: "account_disabled"`, `actor_source: "administrator"` or
    `"client"`, and `logged_in_user`.
  - Account authenticator removal and replacement (`accountops.DisableOTP`, reached from
    `HandleAccountOTPPut` with `enabled: false` and `POST /account/otp`):
    purges active and stale remembered browsers in `otpcredential.Remove` before lowering sessions,
    emitting `reason: "authenticator_removed"`, `actor_source: "self"`, and `logged_in_user`.
    Replacing an authenticator purges on this removal step; the subsequent enrollment step
    (`otpcredential.Establish`) leaves remembered browsers untouched.
  - Admin authenticator removal (`HandleUserOTPPut` with `enabled: false`): purges active and stale
    remembered browsers via `otpcredential.Remove` (`authserver:manage`) or `otpcredential.RemoveTx`
    inside the administrators-locked target-ceiling transaction (below `authserver:manage`) before
    lowering sessions, emitting `reason: "authenticator_removed"`, `actor_source: "administrator"`
    (user-bound, even on self) or `"client"` (machine grant), and `logged_in_user`. Target-ceiling
    refusals and lost compare-and-sets never purge.
  - Account deletion (`accountops.DeleteAccount`, reached from `POST /account/delete`) and admin user deletion (`HandleUserDelete`):
    purge active and stale remembered browsers under the held `manage permission` → `users` row
    locks before `revocation.UserWideDeliveries` and `DeleteUser`, preserving `DeleteUser`'s
    `ON DELETE CASCADE` and last-administrator rollback (`errLastAdministrator` rolls back both the
    purge and `DeleteUser` with no audit event). After commit, a positive count publishes one
    `remembered_browser_forgotten` summary (`reason: "account_deleted"`, `actor_source: "self"` for
    Account deletion, `"administrator"` for user-bound Admin deletion even on self, or `"client"`
    for machine Admin deletion, plus `logged_in_user`). Refusals before the purge (wrong password,
    wrong/used OTP or recovery code, replaced credentials, missing user, or target-ceiling refusal)
    never touch `remembered_browsers`.
  - Operator recovery (`recovery.Run`): purges on every user-scoped recovery. When `RemoveOTP` is
    asked for a user with an enrolled authenticator, `otpcredential.RemoveTx` purges remembered
    browsers under the held user row lock before lowering `user_sessions`, and `recovery.Run`
    combines its `RemoveResult.ForgottenRememberedBrowserCount` with `RevokeUserAuthState`'s result
    into a single `remembered_browser_forgotten` summary (`reason: "recovery_command"`,
    `actor_source: "recovery_command"`, `command: recovery.Actor`). Non-user recovery actions
    (`--disable-turnstile`, `--reset-sign-in-methods` or `--register-admin-console-uris` without
    `--email` or `--username`) touch no user or remembered browsers.
  - Every site resets captured attempt counts on deadlock retries and emits nothing on rollback,
    refusal, uncertain commit, or zero deleted rows. First enrollment (`otpcredential.Establish`),
    failed OTP attempts, automatic authenticator lockout (`VerifyStored` reaching
    `OTPConsecutiveFailureLimit`), signing out (`/auth/logout`), ending a session
    (`TerminateUserSessionTx`), failed credential checks, and natural expiry leave remembered
    browsers untouched.

## Rate limiting

Every method that checks a credential declares `Flow.Credential`. The registry requires
a failure budget of 1 to 100 per typed identifier or signing-in account, enforced even when
the rate limiter switch is off. Mount `LimitMethod` on the submission route and charge only
a failed check. For a method available at both levels, the ceremony determines what
to count. Before identification the key comes from the typed name. After identification
the key comes from the ceremony's user ID, even if a name is submitted.

Use `AccountResolver.ResolveCredential` with `middleware.ReserveCredentialSubject` supplied
at route construction for level-1 checks. In mixed mode this reserves the same budget for
the stable subject across both names. Treat an exhausted subject like an unknown account
so the refusal cannot link the two names. The password and password grant retain their shared reservations. Address-dependent tiers still follow the switch.

`POST /auth/recovery-code` uses the `recovery_code` tier and `POST /auth/otp` uses `otp`.
Both allow five failures per signing-in user in 15 minutes, even with the switch off.
Each has a separate stored limit of 100 consecutive failures. Wrong and replayed recovery codes
advance `users.recovery_code_consecutive_failures` under the user lock. Only the transition to
100 emits `recovery_codes_disabled` and requests the `recovery_codes_lockout` notice. A successful claim or set change clears the counter.
A disabled set cannot accept further claims. Passwords have an hourly rate under #489 and
no stored consecutive count. The password rate deliberately
departs from [NIST SP 800-63B-4 §3.2.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle).
Decide and implement any required stored counter in the method's verifier.

Use `Registry.LogAttempt` for the registered method's `auth_success_<id>` and `auth_failed_<id>`
and list both in the audit catalog. Before identification use the normalized typed identifier's
digest. Include `user_id` when known. Never digest an empty address. Keep method labels on
metrics closed over registry IDs.

Applied to credential checks and unauthenticated endpoints (login, OTP, recovery codes, ROPC,
account credential and email changes, account data export, email verification and its resend,
forgot/reset password, self-registration, activation, DCR, the authorization endpoint, both methods
of which share one admission budget per client block (#504), `POST /auth/logout`, which has its own
`logout` budget of 120 a minute per client block while the switch is on (#948 decision 5), and
`POST`/`GET /account/launch/{card}`, which share the `account_launch` budget of 120 a minute per
client block while the switch is on (#1276)). Credential checks count failures only, so a successful attempt spends
nothing. At the sign-in form and the password grant alike a failure is a wrong password, an
address with no account or an account with no password yet; a password grant refused after a right
password (a disabled user, two-factor authentication, a legal document owed) spends none of
`pwd_account`, `pwd_account_net` or `ropc_ip`, though, while `GOIABADA_AUTHSERVER_RATELIMITER_ENABLED` is on, every grant spends
`ropc_ip_requests` (#908). Two tiers count every request on Tier-2b mutations: `account_email_change`,
since it mails a verification code to whatever address the user asks for, whatever the resend
cooldown (#683, #947 decision 7), and `account_credential_change`, 10 an hour per account shared
by password change, sign-in username change, optional email removal, two-factor change and
recovery code creation, replacement and deletion, because each sends a security notice (#724
decision 3). Both tiers, along with `account_export` (5 an hour per token user, every request
counted), are mounted after `RequireTrustedFirstPartyClient`, `RefuseAdministratorAccountAPI` and
`RequireRecentAuthentication(300s, urn:goiabada:level2_optional)`, so requests refused by the
client, administrator or step-up guards spend no quota (#782 decision 5, #1278). Account deletion
is card-only (no Account API route), and the `account_password` limiter is retired (#1278).
The limits counted by a user or by a
sign-in name apply whatever
`GOIABADA_AUTHSERVER_RATELIMITER_ENABLED` says: those counted by a user something has already
authenticated, the signing-in user or a token's subject (OTP, credential change,
email change, email verification and its resend, data download), since no stranger can spend them (#542), and those counted by a sign-in name anyone can
type (wrong passwords per account, 100 an hour shared by the sign-in form and the password grant,
and reset mails and registration notices per sign-in name), since only Goiabada can count them (#503).
Each auth server instance caps `forgot_pwd_email` and `register_email` at 100,000 distinct sign-in
names per 5-minute window (#950 decisions 3 to 5); past the cap, an address not yet counted in
the current window gets the usual 429 and `Retry-After` and counts nothing, while an already-counted
address keeps its own budget. A refusal at the cap counts in `goiabada_rate_limit_refusals_total`,
logs `rate limit reached` with `reason: limiter_full`, writes `rate_limit_exceeded` with `limiter`
and `reason: limiter_full` (and no `identifier_digest` or `ip`) at most once per limiter per window per
instance, and remembers nothing per refused address. No other tier is capped.
The switch governs only the tiers that read the client's address, those counted by an IP address and
`pwd_account_net`, the 10 wrong passwords per 15 minutes for one sign-in name from one client block; with
it off the password check reserves the account-wide tier alone. The price is #89's lockout: 100
wrong passwords block an account's password sign-in for up to an hour, its remedy blocking the
attacker at the proxy or CDN (#503), or the optional Turnstile challenge (#642). While the challenge
is on, `RequirePasswordChallenge`, `RequireForgotPasswordChallenge` and `RequireRegistrationChallenge`
run ahead of their forms' limiters, after the forms' own availability refusals, so a submission
without a verified token spends no tier, those counted by a sign-in name and by a client block alike, and
no password is compared; the limiter itself is unchanged. The password grant shares `pwd_account`
and carries no challenge, so the lockout stays closed only while no public client has the grant
enabled (#642 decision 8). `internal/turnstile` refuses on Cloudflare's verdict or a missing token
and fails open on a configuration fault or no usable answer, so its worst case is the limiter alone.
A refused token spends no limiter budget, so the verifier caps the forms' checks in flight at 64; a
check that finds no free slot before its 3-second deadline fails open, logged with the reason `busy`.
Their transport's per-host cap of 64 also bounds the dials a canceled check leaves running in the
background; over HTTP/2 it is not a ceiling on every open connection. An administrator's check of a
secret key takes no slot and has its own transport, so a flood cannot block saving one.

## Post-logout redirects

`src/authserver/internal/handlers/handler_logout.go` resolves a hintless sign-out's client through
`clientForPostLogoutRedirect`. An absent, unknown, unreadable or self-registered (`CreatedViaDCR`)
client earns no redirect. A self-registered client's chosen URIs do not establish a trusted target
(#682); on a confirmed `id_token_hint`, `doLogout` still refuses the return (writing a Warn record
naming `client_identifier`, without the URI or state) unless `browserSignedInToHintSession` is true,
meaning the browser is currently signed in to the live session the hint names (#948 decision 4). An
administrator's client is not subject to that browser-session condition. An unauthenticated
`client_id` never scopes session teardown. See the
[logout endpoint reference](../../site/src/content/docs/reference/endpoints/logout.mdx) for the full
confirmation and redirect rules.

## Standards

Goiabada implements published standards. When a change touches behavior one of them defines, read
the relevant section of the official text (rfc-editor.org, openid.net) rather than relying on
memory, and follow its MUST and SHOULD requirements. The main ones: OAuth 2.0 (RFC 6749) and bearer
tokens (RFC 6750), PKCE (RFC 7636), revocation (RFC 7009), introspection (RFC 7662), dynamic client
registration (RFC 7591), authorization server metadata (RFC 8414), JWT (RFC 7519), JWS (RFC
7515), JWA (RFC 7518), JWK (RFC 7517) and JWK thumbprints (RFC 7638), JWT access tokens (RFC 9068),
DPoP (RFC 9449), the OAuth 2.0 Security Best Current Practice (RFC 9700), and OpenID Connect Core
1.0, Discovery 1.0 and Back-Channel Logout 1.0.

New production Compose and Kubernetes configurations use verified HTTPS for the console's direct
token and API requests (RFC 6749 sections 3.2, 10.3, 10.4 and 10.9). The console needs this route
before it can listen. The bearer request allowance in RFC 6750 section 5.3 does not relax the token
endpoint rule. The routing layer must verify both backends, sanitize security-sensitive headers
and protect every upstream link against observation, injection and replay (RFC 9700 section 4.13).
The wizard writes Gateway API policies where applicable. Operators configure other proxies, manage
certificates and enforce any explicit strict mTLS alternative. NetworkPolicies remain opt-in.
Regenerating pre-#1217 answers retains HTTP endpoints so existing overlays keep working. Plain HTTP
without additional protection falls short of these requirements.

Every JWT the auth server or the admin console reads, its own tokens, the console's ID tokens and
DPoP proofs, first passes `oauth.CheckJWTStructure` in core, before its signature is checked (#709):
three segments of the unpadded base64url alphabet only, so `=`, CR, LF and whitespace are refused
(RFC 7515 sections 2 and 5.2); a header and payload of valid UTF-8 (RFC 7519 section 7.2); no
`crit` header, whatever its value, since Goiabada understands no extension (RFC 7515 section
4.1.11); and no `cty` of `JWT` or `application/jwt`, since it supports no nested JWT. Each reader
answers a refusal as it answers a malformed token. The console's ID-token reader also requires a
string `sub` of 1 to 255 characters and a numeric `iat` (OpenID Connect Core 1.0 section 2), refuses
an RSA key under 2048 bits or with an even, small or overlong exponent (RFC 7518 section 3.3), and
skips a key whose `use` is not `sig` or whose `alg` is not `RS256` (Core section 10.1).

Goiabada departs from two of RFC 9068's SHOULDs, and the tokens page documents each: a request
whose scopes name several resources gets one token naming them all in `aud` (section 3, since there
is no RFC 8707 `resource` parameter; each scope still belongs to one resource in `aud`), and
`groups` and `roles` are arrays of identifiers rather than SCIM objects (section 2.2.3.1). The private
claims `attributes`, `auth_state_generation`, `authserver_permissions_generation`,
`client_internal_id`, `grant_id` and the `typ` claim
have plain names, which section 2.2.2 allows.

## API Routes

- `/auth/authorize` - OAuth2 authorization endpoint
- `/auth/token` - Token endpoint
- `/auth/revoke` - Token revocation endpoint (RFC 7009)
- `/auth/introspect` - Token introspection endpoint (RFC 7662)
- `/auth/logout` - Sign-out and post-logout redirect endpoint
- `/userinfo` - OIDC userinfo
- `/certs` - JWKS endpoint
- `/.well-known/openid-configuration` - OIDC discovery
- `/connect/register` - Dynamic Client Registration
- `/api/v1/admin/*` - Admin API; every route is registered under an ability from `core/abilities`
  (`adminRoutes.read` for reads without a ceiling, `adminRoutes.readWith` when a read also mounts an
  extra route guard, `adminRoutes.route` for writes and ceiling-guarded reads) in
  `src/authserver/internal/server/routes.go`, mounting `apiBearer.RequireAbility` so the route's
  gate comes from that ability's scope sets (OR over sets, AND within each set).
  `TestAdminRoutes_EveryRouteDeclaresItsAbility` walks the router and fails any `/api/v1/admin`
  route registered without a valid ability. The admin console's pages and controls read the same
  table (#1127, #1131)
  - **Administrator verification** (#1229). After token liveness and ability checks,
    `RequireAdminVerification` applies the live deployment policy to user-bound grants.
    `trust` accepts a remembered sign-in. `entry` checks every call, including reads, and
    prevents remembered skips and reuse at console authorization. `selectiveOperation` classifies
    the registered API pattern and grant ceiling. Keep its mapping in
    `site/src/content/docs/reference/api/authentication.mdx` in sync. Sign-in username, email,
    password, OTP and recovery code changes check the target under the administrators' lock when verification is due.
    Issuing an email verification code counts as an email change because it clears
    the verified flag and discards any pending address.
    Changes to the caller's own email, sign-in username, password, OTP or recovery codes belong to Account.
    The console reads the deployment policy through `POST /api/v1/sessions/verification-policy`
    with its own client token and the browser-sessions scope. The anonymous public settings
    response omits it. The console caches both reads together for entry checks and advance
    notices. During a rolling upgrade, a 404 on the policy endpoint leaves the policy
    unknown until the next cache refresh. Other errors still fail the settings fetch.
    The Admin API enforces the current policy independently of that cache.
    Client settings updates compare policy fields against the required baseline, which
    must match the locked row before a write.
    The user row supplies current enrollment. A qualifying grant has a password and, if
    enrolled, OTP or recovery-code proof. Selective proof expires at 1,800 seconds from the
    original `auth_time`, so the inclusive RFC 9470 challenge uses `max_age="1799"`.
    Token refresh and subsequent actions do not extend it. Machine grants have no user proof.
    Malformed method claims still fail on the previously guarded routes.
  - **User search marks** (`routes.go`, #1131 decision 8): `GET /api/v1/admin/users/search` is
    registered under `users.find`, and mounts `apiBearer.RequireAbilityWhen(abilities.UsersAccessRead, userSearchRequestsMarks)`
    ahead of `HandleUsersSearchGet`. A search carrying a non-empty `annotateGroupMembership` or
    `annotatePermissionId` query parameter therefore requires `users.access.read` and is refused
    with the gate's `403 INSUFFICIENT_SCOPE` and `insufficient_scope` challenge before the handler
    validates parameters (including sending both marks) or reads the database.
  - **Combined holder gates** (`routes.go`, `core/abilities`, #1121 decisions 6 and 10):
    `GET /api/v1/admin/roles/{id}/holders` is registered under `abilities.RolesHoldersRead` (the
    complete single-scope alternatives for `roles.read` plus at least one of `users.access.read` or
    `clients.read`), and `GET /api/v1/admin/permissions/{id}/holders` is registered under
    `abilities.PermissionsHoldersRead` (`admin-read`, `manage`, or each pair of
    `manage-settings`/`read-settings`/`manage-resources` with
    `manage-users`/`read-users`/`grant-permissions`/`manage-clients`/`read-clients`). Tokens
    lacking the parent read or a qualifying holder part (such as `authserver:manage-roles` alone on
    role holders, or `authserver:manage-resources` alone or paired with `authserver:support-users`
    on permission holders) are refused `403 INSUFFICIENT_SCOPE` before ID validation or target
    lookup. Inside both `HandleRoleHoldersGet` and `HandlePermissionHoldersGet`, each part is gated
    on `callerHasAbility`: `usersAndGroups` is queried and returned only under `users.access.read`,
    and `clients` only under `clients.read`, omitting any unreadable part (including its totals and
    paging metadata) without fetching it.
  - **Three `authserver` permission and scope sets** (`core/builtin` and `core/abilities`, #1126
    decision 5, #1131 decision 11): kept apart and shared by the auth server and the admin console:
    - **Built-in permissions** (`builtin.AuthServerPermissionIdentifiers`, 18 names, each at most 22
      characters): `manage-account`, `manage`, `admin-read`, `manage-users`, `manage-clients`,
      `manage-settings`, `browser-sessions`, `read-users`, `read-clients`, `read-settings`,
      `read-audit-log`, `support-users`, `grant-permissions`, `manage-branding`,
      `manage-legal-documents`, `manage-resources`, `manage-keys` and `manage-roles`. These cannot
      be renamed or deleted.
    - **Administrative permissions** (`builtin.AdministrativePermissionIdentifiers` /
      `builtin.IsAdministrativePermission`, 17 names): every built-in permission except
      `manage-account`. The administrative policy, the kept-signed-in refusal, the client
      administrative-scopes allowance (#499) and token liveness all read this set.
    - **Admin API scopes** (`abilities.AdminAPIScopes`, 16 full `authserver:*` scope strings, the
      five wide scopes first in `core/builtin`'s order followed by the eleven narrow scopes in its
      order): the scopes that open the Admin API (`manage-account` and `browser-sessions` are
      excluded). Each of the eleven narrow permissions opens its part of the Admin API through the
      abilities table in `core/abilities` (and each opens `GET /api/v1/admin/phone-countries`),
      while writes to administrators and other `authserver:manage`-only operations remain behind
      the handler ceilings. The admin console's Admin pages open to these sixteen scopes.
  - **Administrative policy** (`apihandlers/administrative_policy.go`): only an `authserver:manage`
    token creates an administrator, changes one, or changes what reaches one; any other token is
    refused `403 MANAGE_SCOPE_REQUIRED` with one `administrator_change_refused` audit record
    (#402, #1116 decisions 11, 12 and 23). An administrator is any holder of one of the seventeen
    administrative permissions on `authserver` (`permissions.AdministrativePermissions`, reading
    `builtin.IsAdministrativePermission`):
    - a user holding one directly, through any of their roles, or through any of their groups (the
      groups' own permissions or the groups' roles) (`userIsAdministrator`);
    - a group holding one directly or through any of its roles (`administrativeGroups`), which
      also governs moving a user or client into or out of such a group (`membershipCeilingAllows`,
      `userGroupsCeilingAllows`, `clientMembershipCeilingAllows`, `clientGroupsCeilingAllows`) and
      deleting it (`groupDeletionCeilingAllows`); when a group gives an administrative permission
      through roles, both `administrator_change_refused` and `administrative_permission_changed`
      name those roles in `role_ids`. Client membership writes (`HandleClientGroupsPut`,
      `HandleGroupClientMemberAddPost`, `HandleGroupClientMemberDelete`) also enforce
      `clientTargetCeilingAllows` (and re-check both ceilings under `AcquireManagePermissionRow`,
      without invoking the last-administrator guard), emitting `client_added_to_group` or
      `client_removed_from_group` first and then client-target `administrative_permission_changed`
      via `recordClientMembershipChanges` for each administrative group joined or left (#1120
      decisions 5, 9 and 15). Group-target
      `administrative_permission_changed` records also include `user_count` and `client_count`
      collected under `AcquireManagePermissionRow`, and deleting an administrative group emits one
      group-target revocation after `deleted_group` with its pre-deletion counts, unique
      `permission_identifiers` and contributing `role_ids` (#1120 decision 15).
    - a client holding one directly, through any of its roles, or through any of its groups (the
      groups' own permissions or the groups' roles) (`clientIsAdministrator`), whether its client
      credentials flow is on or off and whether it is public, plus the admin console's own client
      and any client allowed to request the administrative scopes (#1120 decision 5).
    - **Groups with client members** (`groupClientMembersScopeAllows`, `checkGroupClientMembersScopeTx`):
      changing a group's permissions (`PUT /groups/{id}/permissions`), assigning or removing a role on
      a group (`PUT /groups/{id}/roles`, `POST`/`DELETE /roles/{id}/groups`), or deleting a group
      (`DELETE /groups/{id}`) also requires `authserver:manage-clients` (or `authserver:manage`)
      when the group has any client member (#1120 decision 9). Administrative ceilings still run
      first (`403 MANAGE_SCOPE_REQUIRED` with `administrator_change_refused`); an ordinary group
      with client members refused for missing `authserver:manage-clients` answers `403
      INSUFFICIENT_SCOPE` with a `WWW-Authenticate` challenge naming
      `scope="authserver:manage-clients"`, a localized `error_description`
      (`errcode.GroupClientMembersScopeRequired`), and no audit record. The check runs before the
      transaction and again under `AcquireManagePermissionRow`. `GroupCallerCanResponse` surfaces
      separate `change`, `changeHoldings` and `delete` flags on both group detail and group list
      responses (#1120 decision 11).
    - **New-user default guards** (`handler_api_settings_new_user_defaults.go`,
      `handler_api_role_permissions.go`, `handler_api_group_permissions.go`,
      `handler_api_holder_roles.go`, `handler_api_role_holders.go`, #1122 decisions 6 to 11):
      - Reading `GET /api/v1/admin/settings/new-user-defaults` requires `abilities.SettingsRead`;
        saving `PUT /api/v1/admin/settings/new-user-defaults` requires
        `abilities.NewUserDefaultsWrite` (`authserver:manage`, or `authserver:manage-settings`
        paired with `authserver:manage-users` or `authserver:grant-permissions`). Before opening a
        transaction, `HandleSettingsNewUserDefaultsPut` checks `groupIds` against the 1,000-entry
        cap before deduplication (`handler.new_user_defaults.groups_too_many`) and requires both
        `expectedRoleIds` and `expectedGroupIds`. Under `AcquireManagePermissionRow`, it compares
        both expected sets against current storage before checking target existence (so a stale set
        — including a cascaded deletion — answers `409 CONCURRENT_UPDATE` rather than being masked
        by a missing-target 400), answers unknown requested targets with localized HTTP `400`
        (`handler.new_user_defaults.role_not_found` or `handler.new_user_defaults.group_not_found`), refuses any administrative role or any group
        holding an administrative permission directly or through its roles for every caller
        including `authserver:manage` (`handler.new_user_defaults.role_administrative` or
        `handler.new_user_defaults.group_administrative`), replaces both sets atomically, and emits
        one `updated_new_user_defaults` audit event after commit naming what was added and removed
        by kind.
      - In reverse, even an `authserver:manage` token cannot add any of the seventeen
        administrative permissions on `authserver` to a role selected in `new_user_default_roles`,
        a group selected in `new_user_default_groups`, or a role held by a group selected in
        `new_user_default_groups`, nor assign a role containing an administrative permission to a
        selected default group via `PUT /groups/{id}/roles` or `POST /roles/{id}/groups`. Each route
        checks `IsRoleInNewUserDefaults` or `IsGroupInNewUserDefaults` inside its transaction under
        `AcquireManagePermissionRow` after its optimistic concurrency checks and refuses with
        localized HTTP `400` (`handler.role.new_user_default_administrative_permission`,
        `handler.group.new_user_default_administrative_permission`, or
        `handler.group.new_user_default_administrative_role`), leaving storage unchanged and
        emitting no audit event. Ordinary edits, removals, same-named permissions on other
        resources, `authserver:manage-account`, and former defaults no longer reached by either table
        stay under the ordinary scope, client-member, conflict, and last-administrator rules.
  - **Last-administrator guard** (`permissions/last_administrator.go`, adapted for HTTP in
    `apihandlers/last_administrator.go`): every write that can remove a holder of
    `authserver:manage` opens its transaction with `AcquireManagePermissionRow`, decides under
    that lock whether it removes a holder via `UserHoldsManage` (direct grant, direct roles, or
    groups' own permissions or roles) or `GroupsGiveManage` (groups' own permissions or roles),
    and counts enabled users holding `authserver:manage` across all routes via
    `CountEnabledUsersHoldingPermission` before and after the write (clients and disabled users do
    not count). Bringing the count from above zero to zero rolls back the transaction and answers
    `409 LAST_ADMINISTRATOR` with nothing audited (#402 decisions 10 to 12, #1116 decision 14,
    #1274).
- `/api/v1/account/*` - User self-service API (base chain in `routes.go`: `APIDebug` →
  `JWTAuthorizationHeaderToContext` → `RequireBearerTokenScope(authserver:manage-account)` →
  `RequireUserBoundToken` → `RequireValidSession` → `TokenPageClient`).
  All self-service business logic (except the OAuth-specific `POST /api/v1/account/logout-request`)
  lives in plain-value operations under `internal/accountops/` so `/api/v1/account/*` handlers and
  browser-session account cards share one implementation of validation, row locks, last-administrator
  checks, session revocation, Level 2 credential changes, audits, and post-commit notices; pure
  freshness, ACR, and AMR step-up checks live in `internal/authproof/` and are shared by
  `middleware.RequireRecentAuthentication`, `middleware.RequireNoRememberedBrowser`,
  `middleware.RequireAdminVerification`, and `middleware.AdminVerificationDue` (#1274, #1278).
  - **Tier 1 (10 routes, any client with `authserver:manage-account`, administrators allowed):**
    `GET`/`PUT /profile`, `GET`/`POST`/`DELETE /profile-picture`, `PUT /phone`, `PUT /address`,
    `GET /legal-document-acceptances`, `GET /recovery-codes` (status only), and
    `POST /logout-request`.
  - **Tier 2 guards:** Every Tier 2 route mounts `RequireTrustedFirstPartyClient` (checking
    `Client.IsTrustedFirstParty()`, i.e. `Client.TrustedFirstParty && !Client.IsSystemLevelClient()`,
    answering `403 CLIENT_NOT_ALLOWED` with `insufficient_scope`) followed by
    `RefuseAdministratorAccountAPI` (reading `reqctx.ActingUserIsAdministratorFrom`, populated by
    `RequireValidSession` via `reqctx.WithActingUserIsAdministrator` from
    `liveness.Verdict.UserIsAdministrator` when `liveness.Verdict.UserPermissionScopesLoaded` is
    true on live `permissionAccessToken` reads, failing closed with `500` if absent, and answering
    `403 ADMIN_ACCOUNT_NOT_ALLOWED` with `insufficient_scope` for any user holding any of the 17
    administrative permissions directly, via a role, or via a group).
    `PUT /api/v1/admin/clients/{id}/trusted-first-party` toggles `TrustedFirstParty` (mounted under
    `abilities.ClientsWrite` with `withCeilings(ceilingTarget)` and gated inside the handler on
    `callerHoldsManage` so only `authserver:manage` may call it, refusing `admin-console-client`
    with `400`, logging `updated_client_trusted_first_party`). A client with
    `TrustedFirstParty == true` is also reserved for `authserver:manage` by the client target
    ceiling (`clientTargetCeilingStatus`), without marking it an administrator in
    `clientAdministrativeStatus` / role-reach reporting.
  - **Tier 2a plain (9 routes, no step-up):** `GET`/`DELETE /sessions{,/{id}}`,
    `GET`/`DELETE /remembered-browsers{,/{managementId}}`, `POST /remembered-browsers/forget-all`,
    `GET`/`DELETE /connected-clients{,/{clientId}}`, `GET`/`DELETE /consents{,/{id}}`.
  - **Tier 2a no-remembered-browser (3 routes):** `DELETE /email/pending`,
    `POST /email/verification/send`, and `POST /email/verification`. Each runs
    `RequireTrustedFirstPartyClient` → `RefuseAdministratorAccountAPI`, then, on the two `POST`
    routes, its per-subject limiter (`LimitEmailVerificationSend` or `LimitEmailVerification`)
    ahead of `RequireNoRememberedBrowser` so 429 precedence stays intact on the verification
    follow-ups; `DELETE /email/pending` has no limiter.
  - **Tier 2b fresh sign-in confirmation (9 routes):** `PUT /email`, `DELETE /email`,
    `PUT /username`, `PUT /password`, `GET /otp/enrollment` (no limiter), `PUT /otp`,
    `POST /recovery-codes`, `DELETE /recovery-codes`, and `GET /export`. Each runs
    `RequireTrustedFirstPartyClient` → `RefuseAdministratorAccountAPI` →
    `RequireRecentAuthentication(300s, urn:goiabada:level2_optional)` → its per-subject limiter
    (`LimitAccountEmailChange`, `LimitAccountCredentialChange`, or `LimitAccountExport`), matching
    `GET /export` (#782 decision 5) so requests refused by the client, administrator or step-up
    guard spend no quota.
  - **No request-body passwords & retired deletion:** None of the Tier 2b mutation endpoints accept
    confirmation passwords (`decodeAccountMutationBody` rejects top-level `password` or
    `currentPassword` matched case-insensitively with `400 PASSWORD_FIELD_NOT_ACCEPTED`, and
    `PUT /otp` still rejects `secretKey` with `400 SECRET_KEY_NOT_ACCEPTED`). `POST /api/v1/account/deletion`
    is retired (`404`); account deletion is exclusively browser-card driven on the auth server.
  - **RFC 9470 step-up semantics:** `RequireRecentAuthentication` refuses a token whose `auth_time`
    is older than the maximum age, whose `acr` ranks below the minimum, whose `amr` contains the
    exact case-sensitive element `oidc.AMRRememberedBrowser` (`"remembered_browser"`, even beside
    `otp` or `mfa`), or whose present `amr` is null, non-array, or contains any non-string member;
    it fails closed on a missing or non-integer `auth_time` or an unknown `acr`, answering 401
    `INSUFFICIENT_USER_AUTHENTICATION` with `error="insufficient_user_authentication"`,
    `acr_values` and `max_age` on every refusal, in the challenge of the scheme used. The reusable
    `RequireNoRememberedBrowser` middleware enforces the same `amr` rule alone (admitting absent
    `amr`, machine grants, ordinary optional `pwd`, real `otp`, and `recovery_code` without
    imposing an age limit or ACR floor) and emits the same 401 challenge with
    `acr_values="urn:goiabada:level2_optional"` and `max_age="300"` (#1171 decision 2). A refresh
    keeps the original grant's `auth_time`, `acr`, and `amr`, so refreshing a marked grant never
    satisfies the challenge. `GET /api/v1/account/export` uses the admin export's builder and
    writer and audits `exported_own_user_data` after it (#782). In the admin console, retired
    `/account/*` pages were removed in #1277; guarded admin routes and scripted admin actions check
    `render.IsStepUpRequired` (recognising `401 INSUFFICIENT_USER_AUTHENTICATION` while
    `render.IsSessionEnded` leaves it out) before the API error classifier and hand off to
    `render.HandleStepUpRedirect` (`render.PrepareStepUp` + `oauthclient.AuthHelper.PrepareSignIn`),
    or `render.HandleStepUpJSON`. `PrepareStepUp` binds the sealed handshake cookie to the verified
    ID token's subject (`sessionkeys.ExpectedSubject`), validates a canonical local GET destination
    within `render.MaxReturnPathLen` (512 bytes) carrying `?signed_in_again=1`, and offers Continue
    or Cancel. Continue requests `acr_values=urn:goiabada:level2_optional`, excluding remembered
    skips. A recent skipped password can use SSO for just the missing code. Other challenges request
    `prompt=login`. None set `max_age`, which could replace the session. The ordinary sign-in omits
    `prompt`, `acr_values`, and `ExpectedSubject`. On return,
    `HandleAuthCallbackPost` rejects a missing or different verified subject with a localized 400
    refusal leaving the console session untouched, keeps unrelated role-permission confirmation
    drafts only when the prior session verifies as the same subject (clearing them otherwise, while
    `HandlePermissionsConfirmPost` removes the challenged draft by ID before starting step-up), and
    falls back to `/` on any off-origin, unsafe, or oversize destination. A repeated automatic GET
    challenge (`?signed_in_again=1` already present) stops redirecting and renders a visible manual
    retry page. A step-up refusal that reaches `HandleAPIError`, `HandleAPIErrorWithCallback` or
    `HandleAPIErrorJSON` is that page's fault: each answers it with the 500 writer, whose log names
    the missing check, and leaves the user signed in.

## Internal Account Step-Up Ceremony and Launch Plumbing (#1275)

Authserver-hosted account cards (`#1276`) launch either from an OAuth client (via `POST` parked
under `parkedrequest.EndpointAccountLaunch` -> `303 See Other` to clean `GET ?request_handle=...`,
or direct `GET`) or directly from the authserver Account Hub (with no `client_id`):

- **Launch validation (`internal/accountlaunch/`):** `ParkLaunch` validates multiplicity and
  `client_id` + exact `return_to` match in `client_account_return_uris` (never falling back to
  `redirect_uris` or `post_logout_redirect_uris`), then parks only the five allowlisted raw
  parameters (`client_id`, `id_token_hint`, `return_to`, `state`, `ui_locales`) and drops any
  other parameters (no prefilled action fields). `ResolveLaunch` consumes `request_handle` (when
  present alone) and runs `ValidateLaunch` on both parked and direct `GET` requests, using the
  shared `idtokenhint.Validate` gates (JWE decrypt, signature, ID-token header/typ, `sub`, `iat`,
  `iss`, `aud == client_id`, `nbf`, `exp` present; ignoring past `exp` and requiring no `sid`) and
  re-checking client enabled state, browser sign-in flow, and `return_to` registration so changes
  during the 5-minute parking window are refused on `GET`.
- **Return payload (`accountlaunch.BuildReturnURL`):** emits only `status` (`done`, `cancelled`,
  or `deleted`) and optional echoed `state` through shared `urlmatch.WriteResponseParams`,
  replacing any pre-existing `status` or `state` on a registered `return_to` URI.
- **Session freshness and loop guard (`accountlaunch/freshness.go`):** delegates directly to
  `internal/authproof` over `record.UserSession` (`EvaluateSessionFreshness`,
  `SessionSatisfiesNoRememberedBrowser`, `EvaluateCardAccess`) and carries `?signed_in_again=1` so
  a repeated failure after step-up stops automatic redirects (`CardGuardLoopStopped`).
- **Branding and flow-scoped Delete Account proof (`accountlaunch.Store`, `middleware.AccountCardPageClient`):**
  active launch contexts (`sessionkeys.AccountLaunches`) let `AccountCardPageClient` draw card
  screens in the referring client's brand (or the default brand for direct Hub). Delete Account
  proofs (`sessionkeys.AccountDeleteProofs`) are bound to `(FlowID, UserID, SessionIdentifier,
  AuthStateGeneration)`, expire after 5 minutes, and are consumed atomically via `ChangeAndSave`.
- **Internal step-up ceremony (`ceremony.Request`, `authflow.AccountCeremony`, `authflow.Completion`):**
  `ceremony.Request` carries immutable `AccountReturnPath` (validated local `/account...` path;
  non-empty marks an internal account ceremony via `IsInternalAccount()`), `RequireFreshAuth`, and
  `AccountFlowID` (all kept across `Restart()`). `AccountCeremony.Start` snapshots
  `TargetACRLevel = max(liveSession.ACRLevel, minACR, level2_optional)` and
  `RememberBrowserMaxDays = 0`; starts at `requires_level_1` when no live owned session, wrong
  user, disabled user, Delete Account, or `!Freshness.Recent`; and adopts `level1_existing_session`
  only when `Freshness.Recent` holds and the gap is `RememberedBrowser` or `Strong`. Direct Hub
  ceremonies run with `ClientID == ""` (nil client across every step). `Completion` enforces fresh
  credentials when `RequireFreshAuth` is set, skips `requires_keep_signed_in`, legal acceptance,
  consent, and `/auth/issue`, binds all internal ceremonies with `clientID == 0` (writing no
  `user_session_clients` rows), updates live same-user sessions in place with
  `replaceAuthentication = false` (preserving `keep_signed_in`, updating `Level1AuthTime` and
  clearing `remembered_browser` / `remembered_browser_management_id` on fresh level 1 without
  logout tokens), omits `client_id` from session audits for direct Hub (recording the referring
  client's row ID for client-launched cards), renders localized HTTP 403 `/auth_error.html`
  refusals inside `/layouts/auth_layout.html` via `ClientErrorResponder.renderInternalAccountError`
  on `ExpectedSubject` mismatch (`account.error.wrong_account_signin_title` /
  `account.error.wrong_account_signin_body`, with `retryURL` stripped of `signed_in_again` and
  client `cancelAction` back to `/account/cancel?flow=...`, whereas `renderLoopStopped` on live
  wrong-user sessions keeps `account.error.wrong_account_title` /
  `account.error.wrong_account_body`) or disabled account (`handler.login.account_disabled`)
  instead of OAuth's `/auth_redirect_blocked.html` (#1287), mints `AccountDeletionProof` when
  `AccountFlowID != ""`, clears the ceremony, and redirects to `AccountReturnPath`.

## Authserver Single-Card Account Screens and Account Hub (#1276)

Authserver serves 13 self-service single-card screens, an optional Account Hub (`GET /account`,
gated by `settings.account_hub_enabled`, default `true`), client launch/return endpoints, and the
public deletion confirmation page (`GET /account/deleted`) from
`src/authserver/internal/handlers/accountcardhandlers/`. Every mutation delegates directly to
`internal/accountops` — none calls the Account REST API over HTTP and none asks for a separate
password confirmation on the card itself.

- **Canonical card slugs and URLs:**
  - Launch (`POST` & `GET`, guarded by per-IP `account_launch` limiter `120/min`):
    `/account/launch/{card}` for each of the 13 slugs: `password`, `email`, `otp`,
    `recovery-codes`, `data`, `delete`, `sessions`, `applications`, `profile`, `picture`, `phone`,
    `address`, `legal-documents`.
    Unknown slugs answer `404`.
  - Cards & sub-actions:
    - `/account` (`GET`, Account Hub) and `/account/deleted` (`GET`, public static landing)
    - `/account/cancel` (`POST`) and `/account/done` (`POST`): delete the launch, clear that
      flow's recovery-codes flash (if any), and redirect `303` to `BuildReturnURL` (`cancelled` /
      `done`) for client launches, or delete the Hub marker and redirect `303` to `/account` (or
      `404` if Hub is off). Direct Hub `POST /account/done` (no `flow` parameter) clears any
      Hub-scoped recovery-codes flash and redirects `303` to `/account` (or `404` if Hub is off;
      `POST /account/cancel` without `flow` still returns `400`).
    - `/account/password` (`GET`, `POST`)
    - `/account/email` (`GET`, `POST`), `/account/email/username` (`POST`),
      `/account/email/remove` (`POST`), `/account/email/pending/cancel` (`POST`),
      `/account/email/verify` (`GET`, `POST`), `/account/email/verify/send` (`POST`). When
      `EmailCollection == none`, `/account/email` stays reachable showing only the sign-in
      username form and the Hub labels it `"Sign-in username"`.
    - `/account/otp` (`GET`, `POST`)
    - `/account/recovery-codes` (`GET`, `POST`)
    - `/account/data` (`GET`, `POST`)
    - `/account/delete` (`GET`, `POST`)
    - `/account/sessions` (`GET`), `/account/sessions/end` (`POST`),
      `/account/sessions/remembered-browsers/forget` (`POST`),
      `/account/sessions/remembered-browsers/forget-all` (`POST`) — `sessionId` and `managementId`
      are read strictly via `r.PostFormValue`, never from the URL path or query string.
    - `/account/applications` (`GET`), `/account/applications/disconnect` (`POST`)
    - `/account/profile` (`GET`, `POST`), `/account/picture` (`GET`, `POST`, plus
      `/account/picture/delete` `POST`), `/account/phone` (`GET`, `POST`),
      `/account/address` (`GET`, `POST`), `/account/legal-documents` (`GET`).
- **CSRF policy (`csrfPolicy()` in `server.go`):** ONLY the 13 exact `/account/launch/{card}`
  paths (generated from `accountcardhandlers.LaunchExactPaths()`) are added to `ExactPaths` — no
  `/account/launch/` prefix exemption and no conditional exemption. Every `/account/{card}` view,
  mutation, `/account/cancel`, and `/account/done` keeps unconditional CSRF protection even when
  `id_token_hint` is supplied in the body.
- **Access & freshness matrix (enforced by `wrapCardRoute` and checked by router-walk test):**
  - `AccessPublic`: `GET /account/deleted` (always reachable, even with Hub off and no session).
  - `AccessReturnFlow`: `POST /account/cancel`, `POST /account/done`.
  - `AccessLiveSession`: `GET /account`, `GET /account/recovery-codes`, `sessions`, `applications`,
    `profile`, `picture`, `phone`, `address`, `legal-documents`.
  - `AccessNoRememberedBrowser`: `GET/POST /account/email/verify`,
    `POST /account/email/verify/send`, `POST /account/email/pending/cancel` (no 5-minute window,
    steps up if `remembered_browser` is in `amr`).
  - `AccessFresh` (5-minute window on `GET`, 15-minute window on `POST`, non-remembered,
    `level2_optional`): `password`, `email` (and `username`/`remove`), `otp`, `data`. On direct
    Hub visits, the immediate one-time PRG `GET` carrying an `AccessFresh` `finishMutation` flash
    (bound to user, session, card, path, and flow within a 1-minute grace) renders the flash
    without re-running the 5-minute age cap while still enforcing `level2_optional` and
    no-remembered-browser.
  - `AccessFreshStrict` (5-minute window on every method, non-remembered, `level2_optional`):
    `POST /account/recovery-codes`.
  - `AccessDeleteFlow`: `GET/POST /account/delete` (gated by `settings.AccountDeletionEnabled`;
    direct Hub `GET /account/delete` mints a Hub marker `StoredLaunch` with empty `ClientID` and
    `ReturnTo` and redirects `302` to `/account/delete?flow=<id>`; sole-administrator check runs
    via `accountops.CheckSoleAdministrator` before step-up on `GET` and before checking typed
    confirmation or consuming the single-use 5-minute flow-scoped deletion proof on `POST`; `POST`
    requires typing the user's sign-in identifier from `signinmethods.AccountLabel` via
    `r.PostFormValue("confirmIdentifier")`, trimmed and matched case-insensitively before consuming
    the proof, returning `400` with an inline field error and keeping the proof intact on empty or
    mismatched input; `accountops.DeleteAccount` runs and keeps all
    in-lock account/session/admin checks).
  - An explicit `flow` query parameter whose `StoredLaunch` is absent or expired renders a
    localized `400` expired-launch refusal and never silently falls back to the Hub. Loop-stopped
    refusals show the client `Cancel` form only when `ClientID != ""` (Hub markers show the Hub
    link instead).
- **OTP enrollment seed & PRG recovery-code survival:** `GET /account/otp` calls
  `accountops.GetOTPEnrollment`, which is idempotent for 15 minutes (reusing the pending secret
  while valid rather than rotating on reload). After first-time OTP enable or recovery-code
  regeneration, the 10 one-time codes are flashed in `sessionkeys.AccountRecoveryCodesFlash`
  (bound to user, session identifier, `AuthStateGeneration`, `Level2Generation`, flow, and card)
  for up to 15 minutes and remain visible across reloads of `/account/otp` or
  `/account/recovery-codes` on that live session even after the 5-minute freshness window elapses
  (#1288). Clicking **Done** (`POST /account/done` or `POST /account/done?flow=...`) or **Cancel**
  clears that flow's flash; disabling OTP, deleting recovery codes, ending the current session,
  deleting the account, or signing out clears it unconditionally; expired or generation-mismatched
  entries are lazily purged on revisit of `/account/otp`, `/account/recovery-codes`, `/account`
  (Hub), or return handlers. After the 15-minute flash expires, reloading a client-launched card
  falls back to its normal state (Cancel only), while clicking Done without reloading continues to
  work for the 1-hour launch lifetime.
- **Shared rate-limiter buckets:** Browser card mutations share the exact per-subject limiter
  instances with the Account API (`account_credential_change`, `account_email_change`,
  `email_verification_send`, `email_verification`, `account_export`) via fail-closed `500`
  browser wrappers keyed from `reqctx.AccountCardSubjectFrom`, returning browser `429` responses.
- **Hub-gated links/claims, console card launcher, and code-only verification (#1277):**
  - `(*record.Settings).AccountURL(baseURL, path)` returns `""` when `AccountHubEnabled` is false
    and `<trimmed baseURL><path>` when true. Auth server links on register/activate/forgot/reset
    pages, `CeremonyBoundary.loadAuthContext`, OIDC `profile` claim emission (evaluated on live
    settings for both ID token and `/userinfo`, omitting `profile` when Hub is off), and the
    `Welcome` email (`BuiltInNoLink` when Hub is off; custom edits still naming `{{link}}` or
    `{{button}}` fall back to `BuiltInNoLink` with a `Warn` log while the editor continues to offer
    both placeholders) all derive from this helper. Sign-in recovery-code and OTP-enrollment hints
    choose their `*_hub` wording when `AccountHubEnabled` is true and Hub-off wording otherwise.
  - `emailtemplate.VerificationCode` is code-only (`{{app_name}}`, `{{name}}`, `{{code}}`,
    `{{expiry}}`; `{{link}}` removed). Custom saved edits still referencing `{{link}}` fail
    validation on render and fall back to the built-in code-only text with a `Warn` log.
  - The admin console launches the 13 auth-server cards from its user menu
    and `$self` user tabs via `POST /auth/account/{card}` (mounted in its own `adminGroupAuth`
    subrouter so unauthenticated requests redirect rather than leaking `405 Allow: POST`). It stores
    `AccountLaunchState`, `AccountLaunchCard`, and `AccountLaunchReturnTo` in the console session
    and form-posts `client_id`, `id_token_hint`, `return_to` (`<adminConsoleBaseURL>`), `state`,
    and `ui_locales` to `<authServerBaseURL>/account/launch/{card}`. `HandleIndexGet` matches
    `status` + constant-time `state` before `canOpenAdmin`: `status=deleted` clears the console
    session and redirects to `<authServerBaseURL>/account/deleted` even if token refresh already
    cleared console tokens; `status=done` on `profile` refreshes `PageLanguage` via
    `GetAccountProfile` before redirecting back to `return_to`. Signed-in non-admins hitting `/`
    are redirected to `<authServerBaseURL>/account` when Hub is enabled or `/unauthorized`
    otherwise.
  - Fresh installs (`bootstrap/seed.go`), authserver startup
    (`recovery.EnsureAdminConsoleAccountReturnURI`, warn-and-continue on DB errors), and
    `recover --register-admin-console-uris` keep `<adminConsoleBaseURL>` (bare base URL, no trailing
    slash) registered as an Account return URI on `admin-console-client`, and the startup
    unregistered-URI warning checks Account return URIs alongside redirect and post-logout URIs.
