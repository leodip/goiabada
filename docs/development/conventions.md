# Application conventions

Apply the shared handler, error, logging and metrics conventions when changing application code.

Paths in backticks are relative to the repository root unless a module directory is named. Read the
sections relevant to the change; [AGENTS.md](../../AGENTS.md) lists the common commands.

## Handler signature

`HandleXxxGet/Post(dependencies...) http.HandlerFunc`

## Go names

An initialism in a Go name is spelled in one case: `UserID`, `redirectURI`, `JWTInfo`, never
`UserId`. ST1003 holds it in the lint tier against the list in `.golangci.yml`: staticcheck's 42
and this product's JWT, OTP, ACR, JWKS, JWK, JTI, CSRF, CORS, OIDC and AMR. The configuration
excludes no directory or file. golangci-lint skips generated Go files, such as those marked
`// Code generated ... DO NOT EDIT.`, so a generator's names follow by review, and a mock takes
its names from the port it implements. `DPoP` and `PKCE` keep their one spelling. No check reads
plurals, test function names, receivers or interface method names, so those follow by review:
`IDs`, never `Ids`, and `TestGetClientByID` like the method it tests.

A name that is stored or sent is declared by a tag or a stored shape, never left to a Go field's
name, so a respelling cannot change it. JSON fields carry `json` tags (`ceremony.Request`'s and
`AuthContext`'s keep the keys of sign-ins in flight), and the admin console's session stores
`sessionkeys.StoredTokenResponse`,
whose field names gob writes into the session; its `IdToken` is the one suppression of ST1003. JSON
keys, columns, routes, form fields and a template's lower-case data-map keys keep the spelling the
wire has (#482)

## Audit logging

All security events logged via `auditLogger` (see `authserver/internal/audit/events.go` for event
names)

## Permissions model

Resources contain permissions, and roles collect them. Users, groups and clients can hold
permissions directly or through roles; a user or client also gets those of its groups.

## Credential form fields

A handler reads a credential-bearing field (`password`, `passwordConfirmation`, `confirmPassword`,
`currentPassword`, `newPassword`, `newPasswordConfirmation`, `otp`, `otpCode`, `secretKey`,
`base64Image`, `verificationCode`, `recoveryCode`, `clientSecret`) and a form-binding marker
(`ceremonyId`, `continuationId`) with `r.PostFormValue`,
never `r.FormValue`. `r.FormValue` merges the URL query behind the request body, so the value would
be accepted from the request target, where it reaches the browser's history, the `Referer` of
anything the page loads, and the access log of every proxy, gateway and CDN in front of the
deployment. Every such form is POST-only with a separate GET handler that renders it, so the query
is never a submission. Enforced by `core/guard.AssertNoCredentialQueryFallback`, which carries the
walk and the four merged-form accessors it refuses, called from a `credential_read_lint_test.go` in
each `internal/handlers` package and from `core/httpmw`; each caller owns its own name list, because
the lists must differ. The auth server's adds the four token-endpoint credentials (`code`,
`code_verifier`, `refresh_token`, `client_secret`), `token` (read by `/auth/introspect` and
`/auth/revoke`), and `access_token`, which
`JWTAuthorizationHeaderToContext` in `authserver/internal/middleware` reads lawfully from a form
body per OIDC Core 1.0 5.3.1; the kernel's is `access_token` alone, and since #385 moved that read
out of core it refuses the read coming back rather than holding a site. Only `state` is exempt, at
`/auth/authorize`, which OIDC Core 3.1.2.1 requires the authorization endpoint to accept over GET as
well as POST; `code` is not, being an authorization *response* value the client returns in the
request entity-body (RFC 6749 4.1.2, 4.1.3) (#202, #333)

## Response caching

Outside the page branch only a resource itself may be cached, with the lifetime its handler sets:
a client logo, a brand stylesheet or asset, a static file, the OpenAPI document, discovery and the
key set. A public resource that is not found answers through `handlers.ResourceNotFound`,
net/http's plain-text 404 with `Cache-Control: no-store` and `Pragma: no-cache`, the pair every
other no-store answer sends. A 404 is heuristically cacheable (RFC 9110 15.5.5) and a cache may keep
one with no directive as long as it chooses (RFC 9111 4.2.2), so a bare `http.NotFound` there could
go on answering "not found" after the resource is uploaded. Every answer on the API branch, the
admin, account and session APIs and the public settings, is no-store, behind `middleware.NoStore` at
the head of the branch so that a group's guard and a fault in front of the groups are covered; the
admin console keeps its own copy of the public settings. Every page answer is no-store, written by
`middleware.NoStore` at the head of the page chain (#247, #825).

## Error handling

Every error this tree constructs goes through `core/errs` (`New`, `Errorf`, `Wrap`, `Wrapf`,
`WithStack`, `Join`), which captures one stack per error tree, the origin's, and prints it under
`%+v`; a package-level sentinel is the one exception and stays on stdlib `errors.New`, written
directly in its `var` (e.g. `var ErrX = errors.New("...")`), because a stack captured at init would
masquerade as the origin of everything wrapping it. Match with `errors.Is` / `errors.As`, never a
bare type assertion and never the error's text. `errorlint` in `.golangci.yml` holds the first
half; the few places that mean the error value itself carry a `//nolint:errorlint` saying why:
`core/errs`'s own tree walk, the migrator's `IsNoChange` and `IsNilVersion`, whose identity is the
whole test (#268), and the migrate command's `reportStop`. `.golangci.yml` holds error construction
across all four modules: `forbidigo` refuses `fmt.Errorf` and `errors.Join` in production code
(`core/errs`, tests and mocks exempt); `depguard` refuses importing `github.com/pkg/errors` in
every hand-written file; and `err113` refuses calling stdlib `errors.New` (and `fmt.Errorf` without
`%w`) directly inside a function in production code (`core/errs`, tests and mocks exempt), including
a sentinel built through a same-file helper instead of a direct `errors.New` in its `var`. An
`err113` finding ("use wrapped static errors instead") asks here to construct the error with
`core/errs`, or to declare a package-level sentinel directly with `errors.New` (#279). In the
admin console a handler answers either a page or JSON, never both:
`NotFound`/`InternalServerError`/`HandleAPIError` render HTML, and
`JSONNotFound`/`JSONBadRequestBody`/`JSONError`/`HandleAPIErrorJSON` answer the same statuses as
JSON. Mixing them makes the browser's `response.json()` throw on that branch alone, so every branch
of an AJAX handler answers with JSON. A console script sends every
request with `utils.js`'s `scriptRequestHeaders`, whose `X-Requested-With` lets `RequiresAbilities`
and `RequiresAccess` answer an authenticated refusal with `render.ForbiddenError` and a request
whose session has no tokens with `render.SessionEndedError` instead of a redirect `fetch` cannot
follow, and follows that `session_ended` code with `goToSessionEnded`.
The one exception is the brand editor's live check of a custom palette in `pages/brand-palette.js`,
which runs in the background while the colors are edited: on `session_ended` or `step_up_required`,
as on a network failure, it says the colors could not be checked and stays on the unsaved form,
whose save then meets the ended sign-in or step-up challenge (#815 decision 6, #1171 decision 6).
Every fetch site sends `scriptRequestHeaders` and tests for `isSessionEnded`, every one but the
live check follows it with `goToSessionEnded`, and the live check never calls `goToSessionEnded`.
Every fetch site outside the live check (`utils.js`'s `sendAjaxRequest`, `image-upload.js`'s upload
and delete, and `pages/brand-assets.js`'s upload) also checks `isStepUpRequired(response.status, data)`
for HTTP 403 + `error="step_up_required"`, navigates the full page once to the validated `http(s)`
`redirectUrl` via `goToStepUp` (suppressing success callbacks and replays), and fails visibly on
unusable answers (#1171 decision 6). Which of the two kinds of writer a
handler picks is the only decision it makes about an `apiClient` failure — except on step-up-guarded
operations (all Admin API writes, `GetClientSecret`, and `GetUserExport`), which check
`render.IsStepUpRequired` first and delegate to
`render.HandleStepUpRedirect` (for navigations, form posts, and downloads) or
`render.HandleStepUpJSON` (for scripted JSON and upload routes, answering 403 JSON with
`error="step_up_required"`, localized `error_description`, and `redirectUrl`) before calling a
classifier, follow-on write, partial-success redraw, or holder-role lookup (#782, #1171). Pass a
server-selected canonical local `GET` page path derived only from the route parameters (never from a
submitted body, query, or `Referer`) and never an action-only or confirmation route (enforced by
`render.SafeStepUpReturnPath`); on `HandlePermissionsConfirmPost`, discard the confirmation draft
from the console session only when a verified ID-token subject is present so returning to the
permissions tab starts a fresh confirmation while a missing-subject refusal leaves the session
untouched. For ordinary admin reads, including reads before form saves, the classifiers use
`CheckConsoleEntry`'s fallback after the route ability checks. The API can request verification
even while the console caches an earlier policy or after the administrator enrolls in 2FA.
Script challenges return JSON and use the admin landing page as the fallback destination.
Cancelling an upload challenge restores its controls without replaying the request.
Otherwise `HandleAPIError`,
`HandleAPIErrorWithCallback` and `HandleAPIErrorJSON` turn the auth server's status into the
console's, so a guard forwards the error to a classifier rather than answering one itself or catching
every status as a rejected value (#279). In the auth server the type makes the
choice: `internal/handlers` declares the page and JSON writers as two ports, `PageRenderer` and
`JSONWriter`, and hands the token, userinfo, JWKS and discovery endpoints only the second, so a page
writer there does not compile; `routes.go` registers them, registration and the APIs on the branches
of `initMiddleware` whose settings and session middleware answer their own faults, and a panic, as
JSON too (#435)

The admin API's error answer (`core/api.ErrorResponse`) is `error_code`, `error_description` and,
optionally, `error_field`: a JSON Pointer (RFC 6901) to the member of the request body the refusal
is about, such as `/pkceRequired`, `/footerLinks/1/url`, `/footerLinks/1/labels/pt-BR` (#814
decision 10), or `/palette/mode` and `/palette/light/brand` (#815 decision 2). A 409
`ROLE_HOLDERS_CHANGED` also carries `userCount`, `groupCount` and `clientCount` (#1116 decision 17). Set it on missing
required PUT fields and on refusals about one member of a request body, list item or nested object:
the validator returns `refusalAt(localizedErr, tokens...)`, which escapes each token as RFC 6901
section 3 says (`~` as `~0`, then `/` as `~1`), and `writeValidationError` answers it through
`apiresponse.WriteErrorAt`. The index is zero-based, as the pointer's, while the sentence names the
item by its number from 1 for a person. The console reads a pointer with `render.ErrorPointer`,
which unescapes its tokens, and maps it to the input it draws for that member, as the brand
editor's `footerLinkInput` and `paletteInput` do. The member is optional, so a caller ignoring it is
unaffected: reuse it for the next list of items with several fields rather than adding a code per
item and field.

## PUT request fields

Every `PUT` endpoint in the Admin API and Account API replaces the resource representation (RFC 9110
section 9.3.4) and never resets a field because it was left out (#1318). Mark every exported JSON
field of a PUT request struct in `src/core/api/` with a `put` struct tag: `put:"required"` (must be
present and non-null), `put:"nullable"` (must be present, `null` accepted for a distinct meaning),
`put:"optional"` (absent or `null` keeps the stored value, or false for an action switch), or
`put:"conditional"` (required only when its documented condition applies, enforced by the handler).
Decode PUT request bodies in `authserver/internal/handlers/apihandlers` through the shared strict
PUT decoder (`decodePutBody`, built on `parseStrictJSONObject`), answering missing or `null`
required fields with 400 and `error_field` pointing at the member (`VALIDATION_ERROR` for newly
required fields; existing `…_required` codes keep their code and gain `error_field`). Initialize
empty lists in `adminconsole` handlers as non-nil slices (`[]T{}`) so they marshal as `[]` rather
than `null`. `TestOpenAPI_PutRequestRequirednessMatchesTags` holds `openapi.yaml`'s `required` and
`nullable` declarations to the `put` tags.

A refusal, warning or log message about a submitted URI or URL leaves the address out whenever its
raw text contains `@` anywhere, whatever the scheme, its length and whether it parses, so embedded
credentials are not repeated in responses or logs (RFC 3986 section 3.2.1). Check submitted
addresses with `urlmatch.OmitURIInRefusal` rather than parsing the URL or scanning only http/https
authorities; keep the refusal's HTTP status and error code, and answer its address-free sentence
(under an auth-server-only `*_no_uri` key in `authserver/internal/errcode` when the Admin API
translates the refusal). When an unparsable `http` or `https` redirect or sign-out redirect URI
carries `@` in its authority (`urlmatch.HasHTTPUserinfo`), it still omits the address and keeps the
intake's existing error code (the Admin API list's `.invalid` code; `invalid_redirect_uri` or
`invalid_client_metadata` in dynamic client registration), but answers the list's user-info sentence
instead of the generic parse sentence (#738, #1034).

## Logging

`core/logging` owns the one `slog` handler, installed by both servers at startup. Every message is a
lowercase string literal with no `component:` prefix and no `failed to` or `error ` opener, the one
verb being "unable to"; values ride as snake_case attributes, one fixed name per concept, `error`
for an error, `client_identifier` for the wire string against `client_id` for the row id.
`request_id` is the handler's, injected from the context, so a site with a `context.Context` or
`*http.Request` in scope at any depth uses the `*Context` variant. A log line names a person by
`user_id`, never by their address, so no record keeps an address after the account is deleted
(#779), and never carries what a person typed into a search, which is a name or an address as
often as not: a record says at most whether a search text was sent, as `query_present` (#913).
Error means someone must act,
Warn a refused or handled request, Info lifecycle and configuration, Debug per-request tracing.
`.golangci.yml`, run by `./run-tests.sh --type lint` and CI's Lint job over type-checked code,
holds the mechanical rules. `sloglint` holds the static lowercase message, the snake_case keys, the
refused `err`, `request_id`, `email` and `query` keys, and the `*Context` variant inside any
function (at any enclosing depth) with a `context.Context` or `*http.Request` parameter; a function
that hands its caller's key/value run to a record is registered there under `custom-funcs` so the
keys are read at its call sites.
`forbidigo` refuses `slog.SetDefault`, `slog.New`, `slog.Default` and `slog.With` in production
code outside `core/logging` (including `logtest`), both server mains and `schemadump` (tests and
mocks exempt). `forbidigo` also holds request-path contexts: it refuses `context.Background` and
`context.TODO` in production code outside the 32 no-request directories listed in `.golangci.yml`
— startup and composition (both server mains, both `config` and `server` packages, `datafactory`,
`migrator`, the four engine adapters, `bootstrap`), `cleanup`, developer tools and generators, test
support, and standalone commands (`cmd/goiabada-setup`, `core/healthcheck`). Each entry is one
directory and not its subtree, so a package created anywhere else, beneath a listed one included,
is checked from its first commit (#442). A package holding both startup and request work, like
`core/i18n` with its locale middleware, stays in scope; `core/sessionstore`'s `requestContext` and
`core/i18n`'s `WithLocale` each carry a `//nolint:forbidigo` with the reason no request or no
context is handed to them. A request-path helper therefore takes a `context.Context`; a helper with
neither a context nor a request is a startup or template site (such as the admin console's template
function `addURLParam` and the `convertToString` it calls, `core/i18n`'s `orEmpty`, and `StaticFS`
and `TemplateFS` in each application's `web` package). No request-path writer is left carrying no
`request_id`: the audit path was the last but one until #328 gave `AuditLogger.Log` a context, and
`commondb`'s transaction and statement records were the last until #386 gave every `Database`
method one. Message wording (literal over constant, no component prefix, no `failed to` or `error `
opener) is kept by convention, and level is pinned per site through `logtest.CaptureSlog(t)`, the
one way a test reads records (#320)

## Metric labels

A metric label takes only values from a closed set declared when its family is registered with
`core/metrics`, through `metrics.Enum` (listed in the catalog) or `metrics.Described` (named there
in words, for the status codes, the route table or the build stamp), and a value outside the set is
recorded as `other`, so no family can exceed the product of its sets whatever the requests. Nothing
taken from a request or from the database reaches a label without being mapped into a declared set
first: no user id, subject, email, username, session identifier, client identifier, IP address, raw
path, query, user agent or error description. `client_identifier` is never a label, because with
dynamic client registration on anyone can mint identifiers. The route label is the router's own
table read once at startup, `unmatched` for a request no route answered, read off the request
through `routing.RouteName` in `core/routing` by `metrics.HTTPRequests` in `core/metrics/http.go`;
the method label is a standard verb or `other`; the status label is the exact code. Each server's
unit tier holds every family it registers, name, type, labels and value sets, to the catalog table
on the docs' Monitoring page through `core/guard.AssertMetricsCatalog`, in both directions, so a new
family or label fails until the docs describe it (#400)
