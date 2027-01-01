# Package responsibilities

Locate the owner and the rationale for a package before moving responsibilities between modules.

Paths in backticks are relative to the repository root unless a module directory is named. Read the
sections relevant to the change; [AGENTS.md](../../AGENTS.md) lists the common commands.

### Core (`src/core/`)
- `abilities/` - The single table of administrative abilities (`Ability`, `ScopeSets`, `IsValid`,
  and `FullAdministrator`): each ability maps to its disjunctive normal form of `authserver` scope
  sets (OR over outer slices, AND within each inner slice), returned as a fresh deep copy on every
  call. The auth server registers every Admin API route under an ability from this table and mounts
  its scope gate from it (`apiBearer.RequireAbility`), and the admin console's pages and
  controls read the same table so route gates and UI checks cannot drift apart. Imports only the
  standard library and `core/builtin` (#1127, #1131)
- `adminpassword/` - The one rule for the first administrator's password, `Check`: at least 15
  characters, at most bcrypt's 72 bytes, never `changeme`, never a password on `passwordblocklist`'s
  list, and never the admin email, its local part or the app name, or a derivative of them, the
  email and app name each caller seeds handed in beside the password (#550). The auth server's first
  start and the setup wizard both apply it, so the two cannot disagree on which passwords seed. A
  leaf of its own, importing only `core/errs` and `core/passwordblocklist`, a standard-library leaf,
  because in `inputvalidation` it linked `core/i18n`, `core/oauth`, TOML and JWT into the wizard.
  `depguard` in `.golangci.yml` (list `adminpassword`) holds it there. Because `go mod tidy` reads
  the tests of every package the wizard imports, no test in a core package the wizard imports should
  import `core/guard`, which would put `core/guard`'s dependencies in the wizard's `go.sum` (#500)
- `api/` - The admin API wire contract: request and response DTOs, declarations only, importing no
  persistence model. The model-to-DTO mapping belongs to the auth server, in `internal/apimapping`
  (#350). One file per resource, each holding its requests beside its responses (#441)
- `baseurl/` - The one base-URL rule (`Check`, `ErrTrailingSlash`) and secret-safe quoting check
  (`SafeToPrint`), built on `core/rfc3986` and Go's URL parser: an absolute `http` or `https` URI
  (scheme in any case) accepted by both, with a host, an optional path whose written form does not
  end in `/`, and no user info, query or fragment; `ErrTrailingSlash` lets the issuer rule leave
  out the trailing-slash refusal, and `SafeToPrint` withholds any value that carries user info, a
  query or a fragment or cannot be parsed safely (#713). Shared by both servers' configuration
  loads, the issuer rule and the setup wizard. A leaf importing only `core/errs`, `core/rfc3986`
  and the standard library, for `adminpassword/`'s reason, held there by `depguard` in
  `.golangci.yml` (list `baseurl`)
- `boundedread/` - The one rule for a capped response body: read one byte past the cap and refuse
  the overrun rather than decode a prefix. Used by the console's API executor, public-settings
  client, session backend, token client, JWKS parser and release check; by the auth server's
  Turnstile client; by `internal/pinnedfetch`, which the
  generators download through; and by the timezones generator for the decompressed tarball (#386,
  #432)
- `brandkit/` - What a brand's kit draws (#813): `CornerRadii`, the two radius tokens of square and
  pill; `FontStack`, the font-family list of each system family but System UI and of the uploaded
  font, followed by System UI; `RegularFontWeights` and `BoldFontWeights`, the weights each uploaded
  font file draws while both are there; and `BackgroundLayout`, how a background is laid out at each
  fit. Rounded and System UI are ui.css's and main.css's own tokens and set nothing. The auth
  server's full brand stylesheet and the admin console's brand editor, whose sample takes them as
  they are picked, both draw from it. It also holds each kind of brand asset's byte limit, which the
  auth server holds an upload to and the console's request-body table sizes its upload routes from
- `buildinfo/` - The build stamp both servers report, `Version`, `BuildDate` and `GitCommit`, which
  the release builds set with `-ldflags -X` and which read `development` in any other build. It left
  `core/constants` beside `builtin/` when that package split, because the linker writes these values
  rather than the two processes agreeing on them (#442)
- `builtin/` - The built-in vocabulary both processes must agree on: the `authserver` resource, the
  eighteen built-in permissions on it, listed by `AuthServerPermissionIdentifiers()`, the seventeen
  of them that confer administrative authority, listed by `AdministrativePermissionIdentifiers()`
  and checked by `IsAdministrativePermission`, the admin console's client identifier, and its
  session name in `session_name.go`; plus the five original standard administrator role defaults
  for fresh setup, listed by `StandardAdministratorRoles()` as `StandardAdministratorRole` values
  (each list function returns a fresh copy on every call, so both processes share one definition of
  which permissions are built in and administrative and callers cannot mutate the defaults). Unlike
  the `authserver` resource and its built-in permissions, the five standard administrator roles
  remain ordinary editable rows whose identifiers are not reserved; they are written on fresh setup
  (matching migration 000106) and the admin console displays each role's stored identifier and
  description as-is without recognizing them or inferring grants from name or description (#1192).
  No context key and no other session key: each process declares its own, the auth server and the
  admin console alike their context keys in `internal/reqctx` and their session keys in
  `internal/sessionkeys`. It was `core/constants` until #442 moved the build stamp to `buildinfo/`
  (#351, #385, #433, #440, #442, #1117, #1126, #1192)
- `clientsecret/` - The one rule for a confidential client's secret, `ValidateSecret`: 60 to 255
  characters, each an ASCII letter, digit, `-`, `_` or `.` (`MinLength`, `MaxLength`). The auth
  server's first start, its Admin API client authentication save and its
  `rotate-admin-console-secret` recovery action, and the admin console's startup check all apply
  it, so none of them can disagree on which secrets are accepted (#952, #1033). A leaf of
  `core/errs` and the standard library because the admin console is a separate Go module and
  cannot import the auth server's internal packages; `depguard` in `.golangci.yml` (list
  `clientsecret`) holds it there.
- `cmd/` - `imagescanreport`, which the weekly Image scan workflow runs over Trivy's, Grype's and
  govulncheck's JSON for each published image to write the one `security` issue: a finding with a
  fixed version, or a Go finding whose vulnerable symbol govulncheck detects in the binary, which
  does not prove the code reaches it, merged across scanners and identifiers into one entry per
  advisory, the rest to the run's log, and the same bytes for the same scans, since the workflow
  compares the report with the issue's body (#520). And `screenshotcheck`, which
  `e2e/screenshots.sh` runs in the release build's Go image to decode each image its capture wrote,
  before it writes any over the committed ones (#534)
- `countries/` - Self-maintained ISO 3166-1 reference data: names, alpha-2 and alpha-3 codes, flag
  emoji and ITU-T E.164 calling codes, generated into `data_generated.go` from the datahub dataset.
  It replaced `github.com/biter777/countries` and deliberately depends on nothing (#272)
- `displayfmt/` - Pure, locale-aware display formatting helpers shared by the auth server's account
  screens and the admin console's pages: timestamps, CLDR country/phone/timezone/locale labels,
  session device and remembered-browser labels, and OAuth scope descriptions (#1276)
- `dnslabel/` - The one RFC 1123 section 2.1 host name label rule, `Check`: 1 to 63 ASCII letters,
  digits and hyphens, starting and ending with a letter or digit (#713 decision 7). Shared by the
  auth server's `GOIABADA_AUTHSERVER_SMTP_EHLO_NAME` check, the setup wizard's host-name checks
  (URL hosts and the database host) and `core/emailaddress`. A leaf importing only `core/errs`
  and the standard library, for `adminpassword/`'s reason, held there by `depguard` in
  `.golangci.yml` (list `dnslabel`)
- `docsreader/` - The shared Markdown section and table reader every module's docs tests read the
  docs site through (#536). A leaf of its own rather than a file in `core/guard` because the setup
  wizard's docs tests read through it too, and `go mod tidy` reads test dependencies into the
  wizard's `go.sum`: held to `core/errs` and the standard library by `depguard` in `.golangci.yml`
  (list `docsreader`) (#500)
- `durationbounds/` - The shared inclusive per-field duration bounds in seconds (`All`, `Bounds`,
  `Sessions`, `Tokens`, `Set`) for all four session durations, three global token durations and
  three client token override durations (#1204 decision 2). Both the auth server's Admin API
  validation and the admin console's conversion, hints and refusals read from it; it is a package
  of its own rather than part of `core/api`, which holds only wire DTOs matched against
  `openapi.yaml`
- `emailaddress/` - The one email address format rule (`CheckFormat`: 1 to 64 ASCII local-part
  characters from `[a-zA-Z0-9._%+-]` with no leading/trailing `.` or `..`, a domain of RFC 1123
  labels through `core/dnslabel`, and a final label of two or more ASCII letters) and beside it the
  254-character bound (`MaxLength`, `CheckLength`, RFC 5321 section 4.5.3.1.3) as a separate outcome
  so callers distinguish overlong from badly formed addresses (#713 decisions 5, 6 and 11). Shared
  by the auth server's `accountvalidation.EmailValidator`, its first-start `GOIABADA_ADMIN_EMAIL`
  check and the setup wizard. A leaf importing only `core/errs`, `core/dnslabel` and the standard
  library, for `adminpassword/`'s reason, held there by `depguard` in `.golangci.yml` (list
  `emailaddress`)
- There is no `enums/` here: the six auth-server-only enumerations it held went to the domains that
  own them — `ACRLevel`, `PasswordPolicy`, `ThreeStateSetting` and `KeyState` to
  `authserver/internal/record`, forced there because `internal/data` names them and imports nothing
  above it, `AuthMethod` to `ceremony` and since to `oidc` (#437), `TokenType` to `issuance` and
  `SMTPEncryption` to `emaildelivery` — leaving `Gender` as `core/gender`. A package named for a Go
  construct is what invites the next unrelated one in beside it (#385)
- `errs/` - The one way this tree constructs an error, with the convention in [Error
  handling](conventions.md#error-handling): one stack per error tree, the leftmost origin's, printed
  under `%+v`
- `gender/` - The three gender values the OIDC `gender` claim is written from, and the bound that
  says which integers name one. A fourth shared reference vocabulary beside `countries/`, `locales/`
  and `timezones/`: the auth server validates and stores a gender, the admin console renders and
  re-renders one, and both name the same three strings (#385)
- `guard/` - The shared guards core's unit tier runs across the tree, the per-module guards each
  server's unit tier calls for its own code, templates and styles, and the `Reporter` /
  `Run` pair they are written against. See [Guard shape](guards.md#guard-shape) for what that shape
  is and what each guard owes. Test support compiled into no binary, holding guards and nothing
  else: it was `core/testutil` until #442, when `SkipWithoutIPv6Loopback`, the one helper in it that
  was no guard, left for `hostport/hostporttest`
- There is no renderer here: each application renders its own pages from its own `internal/render`,
  so each server binds only its own page data and declares only the template functions its own
  templates call (#385)
- `hashutil/` - SHA-256 over a string, and nothing else. It stayed here when password hashing went
  to `authserver/internal/passwordhash`, because both processes reach it independently: the auth
  server hashes authorization, verification and reset codes to locate rows, the admin console hashes
  the nonce it sends, and again to check the ID token's (#360, #427)
- `healthcheck/` - The `healthcheck` command both servers' binaries run: one `GET` of the server's
  own `/health`, reading only the listener variables and defaults (#808)
- `hostport/` - The one join of a configured host and port into an address: both servers' listeners,
  the three database connection strings and the SMTP dial go through `Join`, which brackets an IPv6
  literal and reads `[::1]` as `::1`, per RFC 4038 section 5.1. A Sprintf'd `host:port` stopped
  either server at start on an IPv6 listen host, and a plain `net.JoinHostPort` would have broken
  `[::1]`, the one IPv6 spelling that worked before (#424). `hostporttest.SkipWithoutIPv6Loopback`,
  beside it, skips a test that listens on or dials an IPv6 literal on a machine with no `::1` (#442)
- `httpmw/` - The request middleware both processes mount: real IP, CSRF, security headers, the
  request logger, the panic recovery, which answers an empty 500 and writes one ERROR record with
  the request id and the stack, the one-trailing-slash strip, which rewrites `r.URL.Path` itself,
  and the cookie reset; and `statuswriter`, the writer the request logger and the HTTP metrics read
  a response's status through. They replaced chi's middleware package, which linked `net/http/pprof`
  and `expvar` into both servers (#462). Each application's own middleware - session, JWT, rate
  limiting - is in its `internal/middleware`
- `i18n/` - The internationalization layer: the message catalogs built into Goiabada, the `Locale`
  middleware early in every request chain, the three locale setters
  (`WithLocale` for a locale the request asks for, a non-explicit call deferring to explicit intent
  already on the context; `WithPageLanguage` for a user's page language, which wins over it, and
  whose Automatic gives the request's language back; `WithRecipientLanguage` for an email to a
  user), the built-in catalogs a page language and a brand's footer link label can name
  (`CatalogTags`, `IsCatalogTag`), and the
  shared error-code constants in `error_codes.go`. Both servers' `<html lang>` and `displayfmt`'s
  CLDR labels read `CatalogTag`, the catalog the page
  was rendered from, and `<html dir>` reads `Direction` of the same tag, and `LocaleTag`, the first preference asked for, is what an email's language
  is chosen from (#645, #818). `Raw` stays, because it reads the catalog state this package keeps private
  (#442)
- `inputvalidation/` - Identifier validation and the angle-bracket predicate, the two rules both
  applications apply, to text an administrator or a registering client supplies.
  `IdentifierValidator.Validate` matches against a pattern compiled once, and the admin console
  names it through its own port. It was `core/validators` until #442. `ValidateNoAngleBrackets`,
  which wraps the predicate in an error only the auth server emits, is in
  `authserver/internal/accountvalidation` beside the other account validators — email, password,
  profile, address, phone — and the authorize and token validators are in
  `authserver/internal/protocolvalidation` (#344, #385, #442)
- `internal/refgraph/` - The reference-graph reader the tree-wide guards in `guard/` share: the
  import graph, which resolves against the module directories `sourceroot/` declares, build
  constraints, and the tables `ARCHITECTURE.md` holds as data. It left `core/testutil`, now
  `guard/`, under `core/internal` (#431, #442)
- `internal/pinnedfetch/` - The download the reference-data generators share: a GET through an
  injectable doer, read through `boundedread`, and the SHA-256 check against the digest each
  generator pins in its source, whose refusal prints the digest received so updating a pin is edit,
  run, paste, run (#432)
- `issuerlength/` - The one bound on an issuer's length, `Check`: 60 UTF-16 code units, under the
  issuer column's 64. The auth server's start holds the base URL to it, since the first start seeds
  the base URL as the issuer, the general settings save every issuer, and the setup wizard the auth
  server URL it writes, so the three cannot disagree on which base URLs start and save. A leaf
  importing only `core/errs` and the standard library, for `adminpassword/`'s reason, held there
  by `depguard` in `.golangci.yml` (list `issuerlength`) (#615)
- `locales/` - The locale identifiers and display names a user picks from. A shared reference
  vocabulary beside `countries/`, `timezones/` and `gender/`
- `localzone/` - The process's local time zone, resolved from `TZ` by `Install`, which both servers
  call before their first record: a dependency fixes the local zone during package initialization,
  before the embedded `time/tzdata` registers, so `TZ` was ignored on a host with no zone database.
  A name that is no zone, `Local`, or an absolute zone-file path that does not load stops the server
  with one stderr line and exit 2 (#331)
- `logging/` - The one `slog` handler, installed by both servers at startup, and the field helpers
  described in [Logging](conventions.md#logging). Nothing else calls `slog.SetDefault`, `New`,
  `Default` or `With`, and a guard says so (#320). `RequestTargetForLog` is here beside
  `FieldForLog`, the one rendering of a request target for a record: the path escaped with
  remembered-browser item segments masked, every query value redacted but those an allowlist names,
  and the whole bounded, alongside `IsRememberedBrowserAPIPath` for API debug payload omission. The
  request logger and the CSRF refusal in `httpmw/`, the admin console's API client and the auth
  server's API debug middleware call it (#159, #442, #1170)
- `loopback/` - The one answer to "is this the loopback interface", `IsHost`: `127.0.0.1` and any
  legitimate RFC 4291 spelling of `::1` without a zone, recognized by parsed address via
  `net/netip` (so `127.0.0.2`, `127.000.000.001`, `[::ffff:127.0.0.1]` and zoned `::1` are not
  loopback), plus `localhost` exact after case folding (so `localhost.attacker.com` is not
  loopback), with a numeric port or IPv6 brackets accepted. `IsPlainHTTPOff` builds RFC 9700
  section 2.6's rule on it: an `http` URI on any other host. The auth server's redirect-URI
  matching grants loopback port flexibility by `IsHost`, and its redirect-URI intakes and start
  check of the admin console URL refuse by `IsPlainHTTPOff`. A standard-library leaf, for
  `adminpassword/`'s reason, held there by `depguard` in `.golangci.yml` (list `loopback`) (#590,
  #712)
- `metrics/` - The Prometheus metrics both servers expose, written here with no third-party
  dependency: counters, gauges and fixed-bucket histograms in a `Registry`, the text exposition
  format 0.0.4 its `Handler` writes under `Content-Type: text/plain; version=0.0.4; charset=utf-8`,
  `HTTPRequests`, the middleware recording requests by route, method and status, and
  `RegisterBuildInfo` and `RegisterRuntime`. Every label is declared with its closed value set; see
  [Metric labels](conventions.md#metric-labels), and `guard.AssertMetricsCatalog` holds each
  server's registry to the catalog table in the docs (#400). The `metricstest` subpackage parses the
  text format subset the writer emits for the core and both servers' unit tests
- `oauth/` - The OAuth/OIDC values both processes share: token, JWT and JWKS types, the PKCE
  challenge helper, and the error response of RFC 6749 section 5.2. `ErrorDetail` is a comparable
  struct of code, description, HTTP status and WWW-Authenticate challenge, read through `Code()`,
  `Description()`, `HTTPStatus()` and `WWWAuthenticate()`, whose `Is` compares with `==`;
  `ConformErrorDescription` replaces every character RFC 6749 Appendix A.8 forbids in an
  `error_description` and bounds the result to 512 bytes, because a description interpolates request
  text and, since #213's deferral, is parked on an auth context every request of that ceremony then
  carries. Both were `core/customerrors`, the detail a map, until #442. The admin console's client
  of the protocol — JWKS parser, token client, authorize redirect — is
  `adminconsole/internal/oauthclient`; `response_type` parsing is the provider's and is in
  `authserver/internal/protocolvalidation` (#385). `IsWellFormedSpaceDelimited` and
  `SplitSpaceDelimited`, the one grammar and the one splitter of the five space-delimited request
  parameters (exactly one space between values, none at either end, and no other separator), are
  here because `core/i18n` reads `ui_locales` with them in a middleware both processes mount (#244)
- `palette/` - What a brand's colors are checked against and worked out with (#815): `Tokens`, the
  23 color tokens of a palette's mode in `ui.css`'s order; `Pairs`, the shared list of the pairs
  the pages draw text, a boundary or the focus ring in, each once at its minimum, `TextMinimum`
  4.5:1 or `NonTextMinimum` 3:1; `ContrastRatio`, WCAG 2.2's; `Check`, a mode's failing pairs in the
  list's order, each ratio cut to two decimals and never rounded up; `IsColor`, the one test of a
  `#rrggbb` value; and `Derive`, which works a basic palette's mode out from its four entered colors
  (`BasicTokens`) in OKLCH (`ToOKLCH`). They are pure functions of colors. The auth server's web
  tests hold the built-in themes to the list, its brand writes derive and its brand answers check
  with it, and the admin console's live preview route does both with the same code, so the preview
  never lists a pair the save does not. Blueberry's eleven status colors are copied here, since core
  cannot read the auth server's themes, and `TestThemeContrast_BasicPaletteStatusColorsAreBlueberrys`
  holds them equal
- `passwordblocklist/` - The two whole-password checks the `nist` password policy is written to
  apply: `IsCommon`, whether a password, lowercased, is an entry of the built-in list of commonly
  used passwords, compared whole and never as a substring, and `IsTooClose`, whether it is one of
  the words it is given (the account's email, its local part, its username, the app name) or that
  word repeated, each read lowercased as is and with digits and symbols trimmed from both ends. The
  list is `data_generated.go`: the 16,043 entries of 15 characters or more and at most 72 bytes of
  the NCSC's top 100,000, Pwdb's top 1,000,000 and xato's top 1,000,000, their hashcat `$HEX[]`
  lines read as the passwords they encode, lowercased and de-duplicated, written by `generate/` from
  the three lists at a pinned SecLists commit, each checked against the SHA-256 it pins, its header
  naming each source and licence. A leaf importing the standard library alone, for
  `adminpassword/`'s reason, held there by `depguard` in `.golangci.yml` (list `passwordblocklist`)
  (#550)
- `passwordrules/` - The one wording of the stored password policy's rules, `Describe`: the sentence
  a page that sets a password shows under the field, built from `api.PasswordRulesResponse`, the
  rules as data the anonymous public settings carry, the length, the kinds of character required and
  whether common passwords and the account's words are refused. The auth server's registration,
  activation, reset and `/account/password` forms and the admin console's new user and Authentication
  tab pages all call it, so the two applications cannot word the same rules differently; the auth
  server maps a policy to its rules in `internal/apimapping`, from what its validator applies (#550)
- `personname/` - Full-name ordering shared by the auth server (`name` claim, email `{{name}}`) and
  the admin console, ordering Han/Hiragana/Katakana/Hangul family names first with no space (#662)
- `phonecountries/` - The phone country list a user picks a phone number's country from: one entry
  per country and E.164 calling code, built once from `countries/`, sorted by country name, with
  `ByUniqueID` its lookup. An entry's id, `<alpha3>_<index>`, is stored on the user row, so the
  order of a country's codes is stored data (#432). Shared by the auth server's `/account/phone`
  card and the admin console's user Phone page
- `pkgload/` - The shared loader: `Load` returns a module's packages type-checked for one `Build`
  through `golang.org/x/tools/go/packages`, each build of a module at most once in a process, a
  package that does not load or type-check, or that imports a package of its module `./...` skips,
  as an error naming it, and a build that selects no package as `ErrNoPackages`; `LoadBuilds` loads
  several modules for several builds, one slice per build, where a module a build selects no package
  of adds nothing, and returns the first other error in build order, so it never reports an empty
  walk; `Position` is where a loaded position is in the file a developer edits, its physical
  position or, in a file cgo generated, the original's. It declares the five release platforms,
  `ReleasePlatforms`, and their release builds, `ReleaseBuilds` (the `production` tag and
  `ReleaseEnv`: cgo off, the default `GOAMD64` and `GOARM64`), which rule 7 and the guards that load
  release builds read, and `MakeLoadable`, which gives a fixture tree's go.mod files a go line and each
  other module by its directory. It imports neither `testing` nor testify, and the refused-packages
  table keeps `golang.org/x/tools` out of every shipped binary (#420)
- `requestid/` - The request id both servers carry: `Middleware` adopts an incoming `X-Request-Id`
  verbatim or mints `<hostname>/<10 base62>-<counter>`, exactly as chi's middleware did, and writes
  no response header; `FromContext` is how the log handler, the audit log, the error pages and the
  500's `error_description` read it, and `NewContext` how a test plants one (#462)
- `rfc3986/` - The general RFC 3986 section 4.3 `absolute-URI` grammar check, `IsAbsoluteURI`:
  reads the raw string directly without parsing and re-rendering, checking scheme, authority
  (userinfo, IPv6address, IPvFuture, IPv4address, reg-name, port), hier-part and query, and
  refusing fragments, malformed percent-escapes, IPv6 zone identifiers and characters outside each
  component's production. `IsURI` also accepts a fragment under Appendix A (#973). The grammar
  moved from `authserver/internal/urlmatch` so redirect-URI and
  back-channel logout checks share one grammar with the base-URL and issuer rules across the
  servers and the setup wizard (#712, #713). A standard-library leaf, for `adminpassword/`'s
  reason, held there by `depguard` in `.golangci.yml` (list `rfc3986`)
- `routing/` - The router both servers register their routes on, built on `net/http.ServeMux`:
  `Use`, `With`, `Route`, the method verbs, `NotFound`, `Walk`, and an opt-in `MethodNotAllowed`.
  It decides once what every route follows: a group's middleware meets an unmatched path under it
  first, then the 404 of the router the group was created from, or, by default, a 405 with an empty
  body and a single sorted `Allow` naming every registered method, HEAD only where registered;
  `MethodNotAllowed` opts in to a selective 405 handler with the same inheritance, nearest override
  and middleware behavior as `NotFound`, selecting on the rejected method and sorted allowed methods
  before fallback-only middleware runs and handing the computed `Allow` to the handler with an
  uncommitted response while leaving `RouteFor`, `RouteName` and `Walk` unchanged (#1153); a
  non-canonical path is a 404, never ServeMux's redirect; a route is named in chi's spelling, read
  by `RouteName` once reached and by `RouteFor` before routing; a path's parameters have one name
  for every method registered on it, and a method naming them otherwise, or in another order, panics
  at registration, as OpenAPI requires of one path (#651). `metrics.HTTPRequests` and
  `httpmw.BodyLimit` read routes from it. It replaced chi, which no module requires any more (#462)
- `securerandom/` - Random strings over `crypto/rand`, drawn by rejection sampling so an alphabet
  whose length does not divide 256 introduces no modulo bias: `String(n)` over the alphabet ids,
  secrets and security tokens are minted over, `StringFromAlphabet(n, alphabet)` over one the caller
  names, at most 256 bytes. Neither returns an error, because a CSPRNG failure ends the process
  (#211). It was `core/stringutil` until #442, which deleted the auth server's `randomstring`
  wrapper beside it
- `sessionstore/` - The server-side session store and its codec, which is where an `AuthContext`
  lives; the cookie carries the key and nothing else (#266). The one exception is
  `SealCookieValues`, `OpenCookieValues` and `ValuesCookie`: a short-lived state a browser carries
  itself, sealed under a key of its own so it never opens as a session cookie, which the admin
  console's sign-in handshake rides in from the authorize redirect to the callback, so an anonymous
  request to `/admin` writes no row (#620). `Options` is the six cookie attributes
  this repository sets rather than an `http.Cookie`, so a MaxAge below zero is the one way to say
  "delete this" and there is no `Expires` beside it to disagree (#269). It holds the one session-key
  rule both configurations apply, `ParseKeys`, whose refusals name the variable each value was
  configured under (#434). `ConditionalStore` writes a session on condition nothing wrote it since a
  fresh read, which the auth server's store is built with and the admin console's is not, so the
  console's browser session stays last-writer-wins (#579). `GetFresh` loads the session as stored
  now, past the request's memo and writing nothing, which the admin console's refresh re-reads
  through under its per-session lock (#621)
- `shutdownbudget/` - Both servers' shutdown bounds (`AuthServerListenerDrain`,
  `AuthServerHandedOffWork`, `AuthServerCleanupWorker`, `AuthServerBudget`,
  `AdminConsoleListenerDrain`), the deployment `Headroom`, and the shared `GracePeriod` (the longer
  stop budget plus headroom). Both servers stop by these values and the setup wizard derives its
  Compose and Kubernetes grace periods and comment numbers from them, so neither deployment can fall
  short of either server's stop budget. A standard-library leaf, for `adminpassword/`'s reason, held
  there by `depguard` in `.golangci.yml` (list `shutdownbudget`) (#1092)
- `signinmethodadvice/` - The shared pure rule over sign-in method registration metadata that
  computes informational `Hints` (password-only enrollment note) and `Warnings`
  (`restricted_level1` for other restricted level-1 choices and `shared_factor_kind` at level 2 in
  canonical `knowledge`/`possession`/`inherence` order) via `Evaluate`, plus confirmation-diff
  comparison (`NewWarnings`, `RequiresConfirmation`) by code, level and shared kinds and shared
  level-to-field JSON Pointer mapping (`LevelFieldPointer`, `LevelFromFieldPointer`) (#1110
  decisions 5, 6, 9 and 13). Shared by the auth server's policy responses and refusals and the
  admin console's preview, focus and conditional confirmation flow so the two cannot disagree.
  Imports only the standard library
- `sourceroot/` - The one declaration of the four module directories, `ModuleDirs`, and the ascent
  that finds the source root from them, `FindSourceRoot`, which the tree-wide guards (through
  `guard.SourceRoot`) and the auth server's `schemadump` root their walks with. It
  left `core/internal/refgraph` because Go's internal rule kept `schemadump` from reading it there,
  which is how the same four directories came to be declared twice (#480)
- `stylingcontract/` - The styling contract (`CSS` variables, `data-page` values, and hook classes)
  shared by both servers' templates, renderers, docs tests, and `core/guard.AssertStylingContract`
  (#816)
- `timezones/` - The IANA zone table a user's zone is picked from, one row per country and zone,
  generated from the tzdata release and SHA-256 its generator pins. Nothing loads it at startup; a
  test checks every zone loads (#49, #432)

### Auth Server (`src/authserver/`)
- `internal/handlers/` - HTTP handlers (auth flows, token, userinfo, DCR). A ceremony handler keeps
  only the HTTP side of its step: the route boundary (`CeremonyBoundary`, `auth_ceremony.go`), its
  `internal/authflow` operation called with a per-request browser adapter (`browserSession`,
  `browser_session.go`), and the response its result names, written through the client-error
  responder (`ClientErrorResponder`) or a step redirect. The device cookie is read and written here
  (`device_cookie.go`). `doubled_services.go` declares, whole, the six services the route table
  hands straight to the operations, which no handler takes, so mockery generates the doubles the
  handler tests build every operation from (#580)
- `internal/handlers/accounthandlers/` - Pages reached without a session: self-registration and its
  activation link, forgot password and its reset link (#435)
- `internal/handlers/accountcardhandlers/` - Authenticated self-service single-card account
  screens, client launch/return handlers (`/account/launch/{card}`, `/account/cancel`,
  `/account/done`), the optional Account Hub (`GET /account`), and the static `/account/deleted`
  confirmation, backed by `internal/accountops`, `internal/accountlaunch`, and
  `internal/authflow.AccountCeremony` (#1276)
- `internal/handlers/apihandlers/` - Admin and Account API HTTP adapters. Self-service
  `/api/v1/account/*` handlers (except the OAuth-specific `POST /api/v1/account/logout-request`)
  are thin HTTP adapters delegating domain logic to `internal/accountops`, keeping API-edge body
  validation (`decodeAccountMutationBody`) and response/error formatting here (#1274, #1278)
- `internal/apiresponse/` - The admin and account API's JSON envelope writer and shared 500 writer,
  sitting below both `apihandlers` and `internal/middleware` (#279)
- `internal/authproof/` - Pure authentication freshness, ACR, and AMR evaluation predicates over
  plain values (`Proof`, `ParseAMRClaim`, `CheckAMR`, `CheckAMRClaim`,
  `SatisfiesNoRememberedBrowser`, `EvaluateRecentAuthentication`, `SatisfiesRecentAuthentication`).
  Held to the standard library, `internal/oidc` and `internal/record` by `depguard` in
  `.golangci.yml` (list `authproof`), so bearer step-up middleware (`internal/middleware`) and
  the browser-session account guards share one evaluation rule (#1274)
- `internal/accountops/` - Plain-value shared self-service account operations for
  `/api/v1/account/*` handlers and the browser-session account cards: profile, profile picture,
  phone, address, email change/cancel/verification, identifier changes, password change, OTP
  enrollment and toggle, recovery codes, sessions, remembered browsers, connected clients, consents,
  legal document acceptances, account export, and account deletion. Held off HTTP and
  `internal/reqctx` by `depguard` in `.golangci.yml` (list `accountops`, mirroring `authflow`).
  Operations declare narrow ports beside each function, and operations using `RunInTransaction`
  emit audits, post-commit notices and logout deliveries only after it commits (#1274)
- `internal/{ceremony,issuance,signingkeys}/` - Provider-side issuance: codes, tokens, key rotation,
  ceremony context
- `internal/authflow/` - The ceremony steps' operations, one per step: its loads, the decision it
  applies, its database and browser-session writes, and a typed result its handler answers from. It
  cannot reach HTTP (`depguard` in `.golangci.yml`, list `authflow`, refuses `net/http`,
  `core/routing`, `core/httpmw`,
  `core/requestid`, `internal/handlers`, `internal/middleware` and `internal/reqctx`): what the
  request carries arrives as plain values, every browser-session write goes through a port the
  handler satisfies with a per-request adapter (`handlers.browserSession`), and the handler writes
  the response after the operation returns. Every ceremony route has one: `/auth/authorize`
  (`Authorization` on the GET, which creates the ceremony and routes it with `decideAuthorizeRoute`,
  after `ResolveParked` swaps in a parked request; `AuthorizationParking` on the POST),
  `/auth/level1` (`Level1Selection`), `/auth/level1completed` (`Level1Completion`),
  `/auth/level2` (`Level2Selection`), `/auth/pwd` (`PasswordPrompt` on the GET and beside a refusal,
  `PasswordSubmission` on the POST), `/auth/otp` (`OTPPrompt` on the GET, `OTPSubmission` on the
  POST), `/auth/recovery-code` (`RecoveryCodePrompt` on the GET, `RecoveryCodeSubmission` on the
  POST), `/auth/recovery-codes` (`RecoveryCodesPrompt` on the GET, `RecoveryCodesContinuation` on
  the POST), `/auth/keep-signed-in` (`KeepSignedInPrompt` on the GET, `KeepSignedInSubmission` on
  the POST), `/auth/legal-acceptance` (`LegalAcceptance`), `/auth/completed` (`Completion`), `/auth/consent` (`ConsentPrompt` on the GET,
  `ConsentSubmission` on the POST), `/auth/issue` (`Issuance`) and a `prompt=none` request at
  `/auth/authorize` (`SilentAuthentication`, with `decideSilentAuthentication`, which
  `Authorization` hands it to). The handlers keep what reads the request and writes the response:
  `/auth/authorize`'s parameter parse, its settings read and its `ui_locales` swap of the request's
  localizer among them (#580)
- `internal/{permissions,usercreation,usersession,useragent,emaildelivery,otp,imageupload}/` - Application services and leaf helpers: permissions (including the shared last-administrator
  guard in `permissions/last_administrator.go`), user creation, sessions (including shared
  `BuildSessionDetails` and `SessionIsLive` in `usersession/details.go`), email, OTP, image
  uploads
- `internal/brandthemes/` - The eight built-in themes a brand is drawn in (#810): each preset's key
  and its light and dark palettes, 23 `#rrggbb` values by token name, in display order, and the
  colors stylesheet each draws, built once. A custom brand's colors stylesheet is built from its
  stored palette on each call (#815), and one whose palette cannot be drawn is an error, as an
  unknown theme is. A brand has two stylesheets (#813): the full one, its
  colors then the radius and font tokens its corners and family set, from `core/brandkit`, served at
  `StylesheetRoute` and linked by `StylesheetPath`; and the colors-only one, served at
  `ColorsStylesheetRoute` and linked by `ColorsStylesheetPath`. The brand validation, the admin API's
  `GET /brand-themes`, the stylesheet handlers and the pages read it; the console reaches it only
  through the API and `/api/public/settings`
- `internal/brandasset/` - A brand's kit as stored files (#813): the rules an upload of each kind
  is held to (a logo, favicon or background by `imageupload`'s rules for it, which refuse an
  animated image; a font by its WOFF2 signature), the fingerprint of an asset's bytes, and `Route`
  and `Path`, where an asset is served only by its id and current content fingerprint in `v` (any
  other request gets a no-store `404`, #946 decision 4). `Slots` and `ReadSlots` read the assets in a
  brand's six slots without their bytes, which the admin API's brand answers, the pages' logo and
  favicon and the full stylesheet share. The admin API's uploads, the public asset handler and the
  request-body table's rows read it. The public asset handler grants a font's answer to the admin
  console's origin, which `routes.go` derives from `GOIABADA_ADMINCONSOLE_BASEURL`. The cleanup
  worker sweeps an asset no brand uses once it is a day old (see the [data guide](data.md#brand-assets))
- `internal/customcss/` - The check a brand's custom CSS passes before it is saved (#816
  decision 4): `Check`, from CSS text to nil or a `Refusal` naming its rule and line. It reads the
  CSS as tokens, by a tokenizer of its own that follows CSS Syntax Level 3 section 4, so an escape
  (`@\69mport`, `\75rl(`) reaches the same rule its plain spelling does. It refuses more than 64 KB,
  `@import`, a `url()` that is not a `data:` image, `src()`, `image()` and `image-set()` under any
  vendor prefix, and CSS that does not tokenize cleanly; it rewrites nothing
- `internal/clientauth/` - Client authentication from plain values, the client identifier and the
  secret presented: the lookup, the secret check and their refusals' wording and shape, shared by
  every endpoint that authenticates its caller. Reading the credentials off a request and logging a
  refusal stay in `internal/handlers`. It also declares `ChallengeRealm`, the realm the Basic and
  Bearer challenges share, as the lowest package that writes a challenge (#676)
- `internal/clientsecretrotation/` - Staged rotation of `admin-console-client`'s own client secret
  (`Prepare`, `Status`, `Complete`, `Cancel`), running inside `RunInTransaction` under the client's
  row lock with fresh-sign-in and multi-instance switch verification and no secret output (#1033)
- `internal/dpop/` - The DPoP proof checker (RFC 9449), the one function the token endpoint and the
  auth server's own resources call. `Checker.Check` takes plain values: the request's `DPoP`
  header values, method and escaped path, the access token presented beside the proof when there
  is one, the clock, and a nonce judge when freshness comes from a server nonce. It refuses a
  missing or doubled header and one over 8 KiB, runs `oauth.CheckJWTStructure`, and checks `typ`
  as a media type, the algorithm against a written-out list (`SigningAlgorithms`), the
  key against its algorithm (type, curve, an on-curve point, RSA 2048 to 8192 bits, no private
  member), the signature by the standard library alone, `htm` exactly, `htu` against the public
  base URL plus the path after RFC 3986 normalization, `ath` when a token is presented, and
  freshness by the nonce or by `iat` within 60 seconds. A failure carries `ErrInvalidProof`; a
  proof whose only fault is its nonce carries `ErrNonceRequired` instead. It returns the key's RFC
  7638 thumbprint, `jti` and the normalized `htu`, and leaves the answer, the log record and the
  replay record to its caller. `Nonces` mints the token endpoint's stateless server nonces under a
  key derived from the current session authentication key and accepts nonces made under the current
  key or, when configured, the previous one (#42, #893). `dpoptest` builds ES256 proofs from two
  published P-256 keys for tests, importing nothing from `dpop` (#42)
- `internal/introspectionmetrics/` - `goiabada_introspection_requests_total`, the introspection
  endpoint's answers by outcome, a closed set (#676)
- `internal/liveness/` - Whether a token the auth server issued is still live. An access token:
  its header is `at+jwt` and its `iss` the configured issuer (RFC 9068 section 4); its client exists
  and is enabled; its user exists and is enabled; its `sid` session exists, belongs to the user, is within its
  bounds and on the user's generation; or, without `sid`, its own generation is current; with
  `grant_id`, its refresh token family has no revocation record and a member not revoked (or without
  `grant_id`, its jti is not stored as revoked); any carried generation-1 renamed `authserver:`
  permission was issued after the rename; its issuing flow is still enabled; and its holder (plus
  client administrative-scope allowance for user tokens) still holds every carried
  `resource:permission` scope. `AccessTokenTx` threads a caller-owned `*sql.Tx` through every
  database read so write transactions can re-evaluate live authority under lock, and `AccessToken`
  delegates to it with a `nil` transaction (#1170 decision 3). A refresh
  token: `FindRefreshToken` reads its row and what it names, and `RefreshToken` judges the state the
  refresh grant checks, leaving ownership, PKCE and scope to the grant's validator. Each returns a
  verdict and leaves the answer and the log record to the caller: the bearer guard
  `RequireValidSession`, transactional write rechecks, the refresh grant, revocation and
  introspection, so they cannot disagree. `Subject` is the one reading of a token's subject, which
  `reqctx` answers through, and `IsUserBoundToken` is the one `auth_time` discriminator shared with
  `middleware.RequireUserBoundToken` (#676, #1170)
- `internal/middleware/` - The auth server's own request middleware: settings and session-identifier
  context loaders, bearer and DPoP token parsing, scope/ability/user-bound/liveness/step-up guards,
  CORS, rate limiting, no-store and API debug logging. Exposes `UnauthorizedChallenge` and
  `InsufficientScopeChallenge` alongside the shared API refusal writers
  `RefuseAPIAccessTokenVerdict`, `RefuseAPIUserContextRequired` and `RefuseAPIInsufficientScope`,
  backed by the same logging, envelope and Bearer/DPoP challenge logic as the route guards so
  handlers answering post-rollback in-transaction refusals match middleware responses (#42, #435,
  #1170 decision 3)
- `internal/revocation/` - The revocation operations, their results, reason constants and audit
  helpers, including `RevokeUserAuthState` / `RevokeUserAuthStateTx` (which advance
  `auth_state_generation`, purge the user's remembered browsers via
  `DeleteRememberedBrowsersByUserID` under the user row lock before session work and return
  `ForgottenRememberedBrowserCount` for post-commit auditing, #1170 decision 4, then sweep sessions,
  codes and refresh tokens), `RevokeOnAuthCodeReuseTx` (which ends only the replayed code's grant, taking no
  session row and sending no logout token; #949 decisions 1 and 7), `RevokeGrantTx` (ending one
  grant at its client's request at `/auth/revoke`, #676), and `RevokePasswordGrants` /
  `RevokePasswordGrantsTx` (routing every level-2 credential enrollment through one
  conflict-retrying transaction that ends every live password-grant grant of a user across every
  client under `ReasonTwoFactorEnabled`, with `LogRevokedPasswordGrants`, #949 decision 5, #1109
  decision 7). No handler package owns revocation orchestration or
  its transactions any more (#387)
- `internal/revocationmetrics/` - `goiabada_revocation_requests_total`, the revocation endpoint's
  answers by outcome, a closed set (#676)
- `internal/turnstile/` - The Cloudflare Turnstile challenge's check: `Verifier.Check` refuses an
  empty or oversized token without a call, asks siteverify once under a 3-second deadline with the
  secret key and the token alone, and decides pass, refuse or fail open from the answer, checking the
  token's hostname against the base URL's host and its action against the form's. It logs what an
  operator must see, never the token or the secret key, and counts every check in
  `goiabada_challenge_verifications_total`. `WithWidget` draws each render of a form the challenge
  is on with the widget, and Cloudflare's origin in that response's `script-src`, which it puts
  back as it was when the form fails to render, so the error page replacing it keeps today's
  policy. The forms' middleware reads the token and draws the refusal: the sign-in form's in
  `internal/handlers`, the forgot-password and registration forms' in
  `internal/handlers/accounthandlers`.
  `Verifier.CheckSecretKey` asks siteverify about a secret key with Cloudflare's dummy token, and
  counts nothing: the admin API's Turnstile save calls it before storing a new secret key or turning
  the challenge on (#642)
- `internal/recovery/` - The `recover` subcommand's operation, `Run`: for one named, enabled user, a
  manage grant, a password held to the stored policy and the authenticator's removal, each only as
  asked, in one transaction with the #106 revocation sweep, the user, the authenticator and the
  sessions and refresh tokens swept read under the user's row, taken first, and the held grant under
  the manage permission's, taken after it, where the Admin API's grant saves take that row first and
  never the user's, so a save and a recovery can deadlock, as they do on MySQL, and
  `RunInTransaction` reruns the one the engine rolls back (#301), and the audit events after the
  commit naming the command under `command`. User-scoped recoveries also purge the user's remembered
  browsers in the same transaction (through `otpcredential.RemoveTx` before lowering sessions when
  removing an enrolled authenticator, and `revocation.RevokeUserAuthState`) and emit at most one
  `remembered_browser_forgotten` (`recovery_command`) summary after commit (#1170 decisions 4 and
  12). Three userless actions (`--disable-turnstile`, `--reset-sign-in-methods`, and
  `--register-admin-console-uris`) run alone, together, or beside user actions in the same
  transaction; Turnstile and sign-in-method recovery share one `AcquireSettingsRow` lock and one
  `UpdateSettings` write, and a committed sign-in-method restore or repair emits
  `updated_sign_in_methods_settings` via `signinmethods.LogPolicyChange` with `actor_source:
  "recovery_command"` and `command: recovery.Actor` (#642 decision 11, #738, #1110 decisions 7
  and 14). The command in `cmd/goiabada-authserver` parses,
  refuses a schema other than its head, and prints; the data tier runs `Run` on every engine (#498)
- `internal/poolmetrics/` - Database connection pool metrics read from `database/sql` statistics at
  scrape time on the metrics listener (#400)
- `internal/tokenmetrics/` - Token issuance and refusal counters on the metrics listener over closed
  grant-type and error-code label sets (#400)
- `internal/reqctx/` - The auth server's request-scoped values (settings, session identifier and
  that session's user, bearer token, validated token, the credential reservation a failures-only
  rate-limit tier holds, the acting user, administrator flag, OTP state and validated client
  (including its Trusted First-Party flag) the session guard found live, the DPoP proof the bearer
  guard accepted beside a token sent with the DPoP scheme, the client a page is drawn for, the
  operator's brand safe-mode switch, the password-reset allowance, and the verified account-card
  subject — see the package doc in `src/authserver/internal/reqctx/reqctx.go`),
  each written by middleware and read through a typed accessor; services take theirs as
  parameters, and `forbidigo` in `.golangci.yml` refuses raw `context.WithValue` calls and `Value`
  calls on direct `context.Context` receivers (and type aliases) everywhere else in the module's
  production code (including subdirectories of `internal/reqctx`) (#433, #439, #1119)
- `internal/recoverycode/` - Account recovery codes (#1259). Generates ten 120-bit codes,
  normalizes input and stores only hashes. `UseRecoveryCode` serializes the single-use claim,
  replay check and consecutive-failure counter under the user lock. At sign-in it rechecks
  that the user holds a primary accepted by the effective policy. `CreateOrReplace` counts
  spent codes too when identifying an existing set. `Delete` and `DeleteTx` report actual
  deletions. An explicit delete clears the counter only when a set existed. Removal of the
  last primary clears it even when no set remains. Every level-2 primary calls `EnsureOnFirstLevel2Tx` with pre-enrollment holdings
  and `DeleteIfNoLevel2RemainsTx` with post-removal holdings in its own transaction.
- `internal/otpcredential/` - The stored TOTP credential: establish, remove, verify a stored or a
  supplied code, and the seed's encryption at rest. An establish routes through
  `revocation.RevokePasswordGrantsTx` to permanently revoke the user's live password-grant grants
  across every client in the same conflict-retrying transaction (#949 decision 5, #1109 decision 7).
  A removal also purges the user's remembered browsers
  under the held user row lock before lowering sessions (#1170 decision 4) and lowers the user's
  sessions in the same transaction using `signinmethods.Default().Level2RemovalLoweringTarget()`
  (#542, #1109). `internal/otp` underneath stays the stateless primitive (#387)
- `internal/typedcode/` - How a typed code's characters are read before it is compared: every
  Unicode decimal digit as its ASCII digit, for a one-time code, and full-width Latin letters as
  ASCII ones too, for a recovery code and a verification code. Each check keeps its own trimming
  and refusals around it (#662 decision 9)
- `internal/userclaims/` - The one stored-user-to-OIDC-claims conversion, serving `/userinfo` and
  issuance from the same mapper, and the one loader (`LoadGroupsAttributesAndRoles`) deciding which
  group, attribute and role rows a granted scope reads so the read half and the write half share
  their scope tests (`groups` reads memberships, `attributes` reads memberships, the groups'
  attributes and the user's attributes, `roles` reads memberships, direct user roles, group roles,
  role rows and restricted-role visibility rows, sharing the single membership read across any
  combination and reading none when none of those scopes is present; #912, #1119). `AddRoleClaims`
  filters direct and group roles by each role's destination switch and the validated issuing
  client's visibility (`VisibleToAllClients` or membership in `VisibleClientIDs`), independent of
  the global or per-client OIDC profile switches, deduplicating case-sensitively, sorting, and
  omitting `roles` when empty. The two places `/userinfo` and
  issuance disagree — the auth server's base URL that `picture` and `profile` are built on (#527,
  #1277), and which include flag filters groups, attributes and roles —
  stay as inputs rather than merged away. `updated_at` was a third until it turned out to be a defect: it
  rides with the `profile` scope at every site now, which is what OIDC Core 5.4 and this
  repository's own docs site both say it is, where issuance used to emit it for any scope beyond a
  lone `openid` and, in an access token, for a lone `openid` too, because the audience loop extends
  the scope slice before the claim block reads it (#387, #422)
- `internal/userconsent/` - The stored consent a user gives a client: `AlwaysOwed` decides when
  mandatory `authserver:manage-account` consent is owed (exempting `admin-console-client` and a
  confidential Trusted First-Party client when `ConsentRequired` is off, #509, #1278), and `Record`
  reads the row and creates or rewrites it with the scope the consent screen granted, replacing it
  whole. The handler parses, decides and answers (#437)
- `internal/parkedrequest/` - A request a POST parks in `parked_requests` for the GET it is
  answered with, scoped to the endpoint that issued the handle (`authorize` or `logout`): `Park`
  stores it under a one-time handle (only its digest is kept), `Consume` takes it once for its
  endpoint. The POST touches nothing of the browser's own session, because a cross-site POST
  arrives without the Lax cookie (#246, #437, #948)
- `internal/signinmethods/` - The ordered sign-in method registry, fixed defaults, deployment
  policy parser and validator, shared sign-in lookup and authenticator account label source (#1109,
  #1110):
  separates protocol properties (`Protocol`: stable ID, factor kinds, standalone multi-factor and
  phishing-resistance flags, ordered AMR values) from ceremony flow wiring (`Flow`: allowed levels,
  enrollment requirement, holding predicate, deployment/account needs, fallback linkage and step
  routing). Registers `pwd` (level 1, knowledge, password hash present), `otp` (level 2,
  possession, OTP enabled even during lockout) and `recovery_code` (possession fallback for any
  held and accepted level-2 primary, never independently selectable) with fixed defaults (`pwd` at
  level 1, `otp` at level 2). Provides the single deployment policy parser (`ParsePolicy`,
  `ResolvePolicy`, `ResolveUsablePolicy` returning `ErrUnusablePolicy` when either usable list is
  empty, producing `Configured` vs `Usable` lists, bounded Warn logs, `InvalidLevels` and
  `Diagnostics`), canonical JSON encoding (`EncodeLevelMethods`, `EncodePolicy`), ordered policy
  validation (`ValidatePolicy`, enforcing nonemptiness, exact IDs, no reserved/fallback/wrong-level/
  unavailable/duplicate entries and a universal mandatory level-2 setup route shared with
  `SelectLevel2WithPolicy` via `HasUniversalLevel2SetupRoute`, including shared ordinary steps and
  rejecting incomplete setup steps), registration projection (`MethodDescriptors`), shared
  metadata advice delegation (`AdviceForPolicy` through `core/signinmethodadvice`), administrator
  lockout protection (`ValidateAdminSignInAccess`, `AdminAccessError`, pointing refusals at the
  first blocked level under real selection, client default/entry floor, optional skip, mandatory
  setup, standalone multi-factor credit and trust/entry/selective verification rules), and shared
  change detection and after-commit audit emission (`DetectPolicyChange`, `LogPolicyChange`,
  emitting `updated_sign_in_methods_settings` with `old.invalid_levels` only on repairs while
  ignoring formatting-only differences). Drives active-policy level 1 and level 2 method selection
  (`SelectLevel1WithPolicy`, `SelectLevel2WithPolicy`, applying account needs via
  `MethodAccountNeedsMet` on known users), active acceptance and fresh-proof checks
  (`AcceptsAtLevelWithPolicy`, `AcceptsProofAtLevelWithPolicy`, `AcceptsProofForUser`,
  `FreshLevel1ProofAllowed`, `FreshLevel2Methods`, `ErrFreshProofDisallowed`), holding checks
  (`IsHeld`, `HoldsAnyAtLevelWithPolicy`, `HoldsAnyRegisteredAtLevel` for policy-independent
  level-2 checks on password grants), whitespace-delimited level-2 proof recognition
  (`ClaimsLevel2Method`), standalone multi-factor level-2 completion
  (`MethodCompletesLevel2`, `Level1ProofCompletesLevel2WithPolicy`, where eligibility at both
  levels alone gives no second-step credit), literal-space mandatory issuance
  checks (`LevelClaimsUnnamedFactor`), unified active-policy level-2 evidence rechecking
  (`Level2Evidence`, `ErrLevel2EvidenceStale`, `StandsForWithPolicy`, `RecheckWithPolicy`, verifying
  that the user still holds at least one active usable level-2 method at the captured
  `Level2Generation` and that any fresh level-2 method remains accepted and held), and the
  registry-derived session-lowering target (`Level2RemovalLoweringTarget`, requiring a single
  selectable level-1 method for the atomic lowering statement). Also owns `NormalizeSignInIdentifier` (trim and lowercase, shared
  by both password paths, `ratelimit.AccountKey`, and sign-in `identifier_digest` records),
  `NewAccountResolver` / `AccountResolver` (email and username lookup and shared reservation
  before password comparison), `Resolve` (also used by password recovery) and `AccountLabel`
  (the display name shared by both OTP enrollment paths).
- `internal/rememberbrowser/` - The side-effect-free remembered-browser sign-in policy (#1168
  decisions 6–8, #1172 decision 11, #1173 decision 1, #1110 decisions 1 and 10): `TrustedInputs`
  and `SignInPolicy` supply the single source of trusted transport, method-acceptance and
  forced-step-up inputs (failing closed on zero values or plain HTTP, and composing restrictions via
  `WithRestrictions` and `WithDeploymentPolicy` so they only narrow); `MethodAcceptanceFromSettings`,
  `DeploymentMethodsAcceptRememberedBrowser`, `AdminEntryVerificationBlocksRememberedBrowser` and
  `PolicyBlocksRememberedBrowser` derive active deployment acceptance of password at level 1 and
  TOTP at level 2 from `settings` and `signinmethods.Registry` and the built-in console
  entry-verification restriction (reused by `FreezeMaxDays` and
  `apimapping.ToClientGlobalSettingsResponse` for `rememberBrowserBlockedByPolicy`); `FreezeMaxDays`
  computes the immutable `ceremony.Request.RememberBrowserMaxDays` ceiling once after authorization
  validation, and `Evaluate` decides eligibility with typed reasons and bounded duration across
  `PurposeOffer`, `PurposeCreate`, `PurposeNewSkip`, `PurposeReuse` and `PurposeIssueBoundSkip`
  over trusted current facts (including locked settings reads) and the frozen request, without HTTP
  or database I/O
- `internal/afterresponse/` - The work a handler hands off so its response does not wait for it:
  `Go` runs a job under the request's context detached from its cancellation, so its records keep
  the request id, and `Wait`, called by the server once the listeners have drained, waits for the
  jobs in flight. Forgot-password's code store, audit record and mail run here, so every well-formed
  request answers alike, and so do the account notices, which never fail the change (#404, #724).
  At most 64 jobs of each `Class` run at once, recovery, registration, the email change's account
  notice, the security notices and the logout tokens to administrator-registered and to
  self-registered clients each against a budget of its own, so the two public forms cannot
  fill the slot the authenticated notices need, and a flood of security notices cannot drop the
  notice to an address just changed away from; past that `Go` drops the job with one Warn record on
  the request's id, never running it inline, and a dropped job is never counted in flight (#485,
  #394 review, #724 decision 4)
- `internal/backchannel/` - OpenID Connect Back-Channel Logout 1.0's sending side (#784): the
  `Delivery` an end of a session collects inside its transaction (`SessionDeliveries`, one per app
  on the session with a back-channel logout URI), and the `Sender` that hands each to an
  after-response job of its own once the end commits. A job checks the stored URI again, signs one
  `logout+jwt` token under the current signing key, POSTs it with at most three attempts within the
  token's two minutes (a self-registered client's only to a public unicast address it dials,
  never through a proxy), and records the delivery: `goiabada_backchannel_logout_deliveries_total`
  (registered once by the server, `Register`), `sent_logout_token` (`LogSentLogoutToken`) and a Warn
  record when it was not delivered
- `internal/accountnotice/` - The one notifier for every email about a change to an account: the
  email change's notice to the previous address and the security notices, such as a changed
  password. A handler calls `Send`, or `SendRecoveryCodeUsed` with the count of codes left, after
  its change commits; the notifier sends nothing with SMTP off or to an unverified address, hands
  the rest to an after-response job of the notice's class, renders it from its built-in definition
  in the recipient's language with no link, and logs a failure as one Error record (#724, #737,
  #818)
- `internal/emaillinks/` - The emailed-link round trip for password reset and activation: build the
  link, mark it followed, redeem it once. Beside `emaildelivery`, which sends it (#387)
- `internal/legaldocuments/` - Which legal documents are in effect where: published, not retired, and
  applying to all apps or listing the client a sign-in names, each with its current version. The
  registration form reads them through it, the acceptance step asks it what a user owes, and the
  account and admin APIs read back the versions a user accepted (#622)
- `internal/userexport/` - The document holding what the auth server holds about one user, but
  for the attributes no app receives, which an operator hands a person asking for their data: `Build` assembles it from the user and
  the `Parts` the admin API reads about them, every list in ascending numeric row id order, whoever asks, projecting
  each direct and group role to its identifier, description and permissions only (#1116 decision
  24), projecting active remembered browsers (read via `rememberedbrowser.ListActiveEntries` with
  `ListOrderByIDAsc` so ascending internal numeric row id order is applied before discarding that
  key) to their five display fields only without `managementId` (#1170 decisions 6 and 13),
  deciding each refresh token's entry from its row, code and family, and `FileName` is the
  name it is saved as. `Load` reads the parts (including direct and group roles, their permissions
  and resources in batched reads, live sessions through `usersession.BuildSessionDetails`, active
  remembered browsers through `rememberedbrowser.ListActiveEntries`, and legal document
  acceptances through `legaldocuments.AcceptedBy`) and builds the document for both the Admin API
  export route and `accountops.PrepareAccountExport` (#781, #1274)
- `internal/legalmarkdown/` - A legal document's Markdown rendered to HTML through goldmark, for the
  admin API's preview and the public pages alike: CommonMark and tables, raw HTML left out,
  dangerous addresses dropped, images drawn as links. Its output is one of the auth server's two
  `template.HTML` values built from data, which its `trusted_html_lint_test.go` holds (#622
  decision 4)
- `internal/emailtemplate/` - The emails as email templates: each email's built-in definition, its
  placeholders and its text in each built-in language, and the email format, a small Markdown
  set with `{{name}}` placeholders, which `Email.Check` checks and `Email.Render` draws in the
  brand's look; the other of the two guarded `template.HTML` values. `render.Renderer.RenderEmail`
  draws it inside the email layout (#818)
- `internal/errcode/` - The catalog keys of the refusals only the auth server writes, whose sentence
  `i18n.NewLocalizedError` carries and no refusal answers as its `error_code`: the account API's,
  the conflicts and uploads the admin API answers under a code of their own, the SMTP test send's,
  the OTP and Turnstile refusals on the sign-in pages, and the `/auth/authorize` refusal pages. The
  keys both applications name, or that a refusal answers as its `error_code`, stay in
  `core/i18n`'s `error_codes.go`, and `core/i18n/catalogs/active.en.toml` holds every key's English sentence (#819)
- `internal/{encryption,passwordhash,oidc,rsakey,urlmatch,uuid}/` - The authserver-only utilities
  #360 moved out of `core`: AES and bcrypt, discovery metadata, RSA key generation, redirect-URI and
  origin predicates, UUIDs (#360). `urlmatch` holds the website and document link rule
  (`ParseClientLink`, #973), the back-channel logout URI rule every intake
  and delivery checks (#784), the redirect-URI rule check (`CheckRedirectURIRules`, which calls
  `core/rfc3986`), the shared query response-parameter writer (`WriteResponseParams`, shared by
  authorization, post-logout, and account-card return builders, #1275), and the authorization
  response's reserved query parameter names (`AuthorizationResponseParamNames`, #712, #713); `oidc`
  also holds the grant type list every grant-type reader consults and the `amr` values (#437);
  `internal/idtokenhint` holds symmetric JWE encryption/decryption and the shared `Validate` gates
  used by both RP-Initiated Logout and authserver account-card launches (#434, #1275)
- `internal/accountlaunch/` - Authserver account-card launch parking (`ParkLaunch` /
  `ResolveLaunch` over `parkedrequest.EndpointAccountLaunch`), launch validation, coarse return URL
  construction (`BuildReturnURL`), session-freshness / loop-guard helpers over `internal/authproof`,
  and browser-session storage (`Store`) for active launch contexts (`sessionkeys.AccountLaunches`)
  and flow-scoped single-use 5-minute Delete Account confirmation proofs
  (`sessionkeys.AccountDeleteProofs`) (#1275)
- `internal/cleanup/` - The auth server's background cleanup worker (`Worker`): polls every five
  minutes on every instance to reap expired browser sessions, parked requests, shared rate-limit
  counters, and DPoP proofs outside the claim, and claims the single-flight 12-hour run on
  `settings.last_cleanup_at` (`TryClaimCleanupRun`) to sweep expired refresh tokens, orphaned
  refresh-token family revocations, expired revoked access tokens (past
  `record.InstanceClockSkewAllowance`), codes without refresh tokens (past `codeCleanupGrace`),
  dead pre-registrations, day-old unattached brand assets, lapsed pending email changes, expired or
  invalidated remembered browsers (`DeleteExpiredOrInvalidatedRememberedBrowsers`, #1169 decision
  8), idle and expired user sessions, and old audit logs in batches. Respects its lifecycle context
  across steps, continues after individual step failures, and records
  `goiabada_cleanup_runs_total`, `goiabada_cleanup_last_run_duration_seconds`, and
  `goiabada_cleanup_last_success_timestamp_seconds`
- `internal/rememberedbrowser/` - Remembered-browser domain operations (#1169, #1170): transient
  secret minting and SHA-256 hashing, eligibility and UTC microsecond expiry evaluation, ordered
  lock acquisition for caller-owned transactions (`AcquireLocksTx`, `AcquireEntryLockTx`),
  owner-scoped active entry listing and idempotent revocation, atomic global policy transitions
  (`ApplyPolicyTransitionTx`), opt-in confirmation with predecessor rotation, cap eviction (at most
  ten active entries per user) and post-save failure cleanup, read-only skip selection, locked
  new-skip and marked-session reuse confirmation, narrow owned session association writes,
  monotonic post-save last-use bookkeeping, and post-commit audit emitters (`LogPolicyTransition`,
  `LogOwnerForgotten`, `LogSignInRemovals`, `LogCreated`, `LogUsed`)
- `internal/record/` - The persistence records (Client, User, Permission, Group, Role, etc.), one struct
  per table: no cryptography, no claim construction, and nothing imported in production files but
  the standard library, `core/builtin`, `core/identity` and `core/errs`, held there by `depguard` in `.golangci.yml`
  (list `record`) (#359, #387, #442)
- `internal/data/` - The composition-only `Database` interface, `commondb/`, the four engine
  adapters, and the generated `Database` mock that every narrow port is tested through (#354, #359,
  #386). `sqlitedb/sqlitedbtest` gives unit tests SQLite databases already at the migration head,
  each a copy of one database its test binary migrated once. `ReencryptStoredSecrets` is the only
  re-encryption of the stored secrets: the `reencrypt` command in `cmd/goiabada-authserver` runs it
  beside serving auth servers, and parses, refuses a schema other than its head, prints and writes
  its audit event (#492)
- `internal/data/datafactory/` - Database composition: engine selection, config mapping, the
  email-case pre-flight, which the migrator runs under its lock on its own connection (#542), the
  startup data tasks, which read the current signing key, refuse a start whose data keys do not
  open it or a seeded database without one, warn when it is under the previous key, and write
  nothing (#353, #438, #542, #492)
- `internal/bootstrap/` - The first run: which of the three bootstrap modes applies, and the seed,
  whose writes commit in one transaction with the bootstrap file published only after it (#424).
  A seed that loses an empty database to another instance seeding it at once (a unique key, and the
  database now reads as seeded) carries on as a later start would (#542)
- `internal/server/routes.go` - All route definitions
- `web/template/` - HTML templates
- `tests/integration/` - Integration tests

### Admin Console (`src/adminconsole/`)
- `internal/handlers/` - Admin UI handlers
- `internal/apiclient/` - The admin API client: `AuthServerClient`, its methods behind the one
  deadlined, bounded executor, and `APIError`. There is no interface over it: each handler declares
  an unexported port beside the function taking it, and each test fake implements the port of the
  handler it is passed to, embedding no interface, so a method a handler starts calling that a fake
  lacks fails to compile rather than panicking at test time.
  `TestAuthServerClient_TheCharacterizationCoversEveryMethod` holds every exported method to a wire
  characterization row and guards that the console calls only `/api/v1/account/profile` and
  `/api/v1/account/logout-request` under `/api/v1/account/`.
  One file per resource the methods call, with no `_client.go` suffix, and a test beside the file of
  the method it tests (#386, #441, #1277)
- `internal/confirmationdraft/` - Shared session-draft mechanics for console confirmation flows:
  opaque draft ID generation, expiry pruning, count limiting, and subject-change cleanup
- `internal/pagination/` - Computes the page bar (previous/next links, page numbers, and ellipses)
  for the admin console's `paginator` template partial
- `internal/noredirect/` - The redirect refusal every one of the console's five clients of the
  auth server sends through, outside its `upstreammetrics` recording: a redirect net/http would
  follow fails as `noredirect.Error`, naming the target's origin alone and
  `GOIABADA_AUTHSERVER_INTERNALBASEURL`. The session backend does not retry it, and the start-up
  token check stops on it (#715)
- `internal/publicsettings/` - The auth server's public settings every page renders with: `Client`
  reads `/api/public/settings` under its own timeout and bound, and `Cache` serves the answer for a
  TTL, every request arriving during a fetch sharing that one fetch with no lock held across it, and
  an `Invalidate` never undone by a fetch that started before it. It was `internal/cache`, and the
  client `apiclient.SettingsClient`, until #441
- `internal/releasecheck/` - The background check of GitHub's latest stable Goiabada release
  (`GET https://api.github.com/repos/leodip/goiabada/releases/latest` over HTTPS to that host only,
  bounded to 1 MiB and 10 seconds, sending no installation data): validates the running version and
  GitHub's `tag_name` under strict Semantic Versioning 2.0.0 rules, checks at start, every 24 hours
  after a success and every hour after a failure, keeps the last good answer in memory, and logs
  one Warn per run of failures then Debug (#1050)
- `internal/reqctx/` - Typed accessors over unexported keys for the signed-in administrator's
  token set, the operation to clear that set on an API refusal, the auth server's public settings
  and whether the request is in safe mode. The token set and public settings are each written by one
  middleware, and callers that require them treat an absence as `ErrNoJWTInfo` or `ErrNoSettings`
  rather than a panic; safe mode is a boolean defaulting to `false` when unset, written by
  `middleware.SafeMode` and the sign-in callback. The twin of the auth server's, and `forbidigo`
  in `.golangci.yml` refuses raw `context.WithValue` calls and `Value` calls on direct
  `context.Context` receivers (and type aliases) everywhere else in the module's production code
  (including subdirectories of `internal/reqctx`) (#440, #462)
- `internal/sessionbackend/` - The HTTP backend of `core/sessionstore` over the auth server's
  browser-session endpoint, the twin of the auth server's package of the same name, and its
  `TokenSource` port, which `oauthclient.SessionTokenSource` implements as a cache over the token
  client's client-credentials grant. It left `apiclient` in #441
- `internal/sessionkeys/` - The console's browser-session keys (the token set, its expiry, page
  language, safe mode, session-ended return path, the account-card launch return keys
  `AccountLaunchState`, `AccountLaunchCard`, `AccountLaunchReturnTo` (#1277), and the three
  confirmation-draft keys listed by `ConfirmationDraftKeys`: `RolePermissionsDrafts`,
  `RememberBrowserSettingsDrafts` and `SignInMethodsSettingsDrafts`) and the sealed sign-in handshake
  keys (`State`, `Nonce`,
  `RedirectURI`, `CodeVerifier`, `RedirectBack`, `RequestedScope`, `SafeMode` and
  `ExpectedSubject`). Stored data: a live session carries the stored spellings, so renaming the
  authenticated-session keys signs every administrator out at deploy, and renaming one of the
  handshake keys fails the sign-ins in flight at the deploy. The handshake keys stay declared
  because they key the sealed map and the callback deletes stale copies a session written before
  #620 can hold. `SafeMode` is in both: the handshake of a sign-in started in safe mode carries it,
  and the callback writes it into the signed-in session (#816). `StoredTokenResponse` is the value
  stored under the token set's key, registered under the gob name and with the field names sessions
  carry, which are stored data too: the callback and the JWT middleware convert to and from
  `oauth.TokenResponse` where they write and read it (#482). It was
  `internal/constants` until the context keys left for `reqctx` (#440, #620, #1110, #1173)
- `internal/render/` - The console's page renderer. Every page is drawn in the brand
  `/api/public/settings` answers (`PageBrand`): an admin page, one whose `menu` template calls
  `admin_menu`, takes the brand's colors-only stylesheet and its logo and keeps Goiabada's icons;
  every other page takes the full stylesheet, the logo and the brand's favicon (#813). A request in
  safe mode (`reqctx.SafeModeFrom`, which `middleware.SafeMode` writes from the console session or
  a `goiabada_safe_mode=true` URL) links the safe twin of that stylesheet, or none when the auth
  server publishes no safe links, and an admin page then draws a notice, which the auth server's
  switch (`safeMode` on the published brand) draws too (#816). Production files here may name
  `apiclient.APIError` and `apiclient.IsCanonicalRememberedBrowserManagementID`, while `forbidigo`
  in `.golangci.yml` refuses
  `apiclient.NewAuthServerClient`, `apiclient.AuthServerClient` and method calls on a client value
  (#440, #803, #1178)
- `internal/renderintegration/` - Test support package that executes the admin console's pages
  through the real `render.Renderer`, embedded templates, funcmap and layouts, verifying `<html
  lang>`, escaping and localized output without leaking raw catalog keys
- `web/template/` - Admin UI templates

## Configuration

Each application loads its own configuration from environment variables with the `GOIABADA_` prefix,
then parses its command-line flags. A flag overrides its environment value where a flag is
registered. Key environment variables:
- `GOIABADA_DB_TYPE` - sqlite/mysql/postgres/mssql
- `GOIABADA_AUTHSERVER_BASEURL` - Public URL
- `GOIABADA_ADMIN_EMAIL` / `GOIABADA_ADMIN_PASSWORD` - Initial admin

See `src/authserver/internal/config/config.go` and `src/adminconsole/internal/config/config.go` for
all options; each binary loads only its own. Each `main` loads it once, through its own
`config.Load(fs, args)`, refusing a malformed numeric or boolean variable on one stderr line with
exit 2, and hands the result to `server.NewServer`; the route table gives each handler the values it
uses (the base URL it redirects to, the auth server's) when it builds it. Neither binary keeps a
configuration global, and nothing reads one at request time (#434, #441).
