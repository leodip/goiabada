# Test audit

Inventory and baseline for the test audit (#1051), started in #1052. Slices add each suite's review decisions (#1053–#1057, #1061) and #1058 adds the before-and-after verification to this guide.

Paths in backticks are relative to the repository root unless a working directory is named.

## Measurement provenance

- **Commits measured:** suite inventory and CI time baseline at `b88190cb76d32973a04bdff4c8a2cffc1445f333` (`b88190cb7`, tag `v1.13.0`); coverage baseline originally measured (nine `covdata` inputs) at `9b071b781aa688d254d5ff864d2bc9a50b11db4a` (`9b071b781`, which adds `--cover` to `src/authserver/run-tests.sh` and forwards `GOCOVERDIR` in the `cmd/` re-exec helpers per decision D1), and corrected with zero-hit untested-package inventories (`untested-<tier>.coverprofile`, restoring `core/cmd/ownershipdump`'s 21 statements at `0.0%`) and reproduced via the revised runner at `9982677d60d8a046ac610954acecfd09438b3cac` (`9982677d6`; no non-test Go source file differs from `b88190cb7` at either commit); tool mutation baseline (`go-mutesting`) at `258732e23fe628e20067c6f5b4f8ef3f3f08bb64` (`258732e23`, whose target packages' source and test files are identical to `b88190cb7`); cross-tier hand-written mutation baseline at `a5d0e1f460a78aa392b3872e894f4a80f975d667` (`a5d0e1f46`, whose non-test Go source files are identical to `b88190cb7`).
- **History record:** the [#1051 test history comment](https://github.com/leodip/goiabada/issues/1051#issuecomment-7437882358) and its raw data [gist `66792f2c60ede4e46f460b452dd4add5`](https://gist.github.com/leodip/66792f2c60ede4e46f460b452dd4add5) (`ci-failures.csv`, `e2e-tests.csv`, `test-files-git.csv`, `ci-baseline.json`), collected on 2026-12-05.
- **CI baseline sample:** the 15 green `push` runs of `.github/workflows/check.yml` on `main` named in `ci-baseline.json` (`47241221999` through `47515109003`). Go tests and subtests executed in CI and the slowest Go tests come from run [`47515109003`](https://github.com/leodip/goiabada/actions/runs/47515109003).
- **Scope of #1052:** no test case, input, or assertion is changed (under decision D1, `GOCOVERDIR` is forwarded when set in the `cmd/` re-exec helpers so those packages pass under `--cover`). The e2e and rate-limits suites receive no coverage or mutation baseline; their baseline is test count, runtime (where a record exists), flaky tests, and failure history.

## Suite inventory

Every test suite run by CI (`.github/workflows/check.yml`), placido, or Leonardo. Go test counts are given two ways: top-level `func Test*` declarations parsed from the Go AST (excluding `TestMain` and test code inside string fixtures) beside the total passed tests and subtests recorded in CI run `47515109003`. Go test files are counted both as all `*_test.go` files (excluding `testdata/`) and as files declaring at least one top-level test function. Playwright counts come from `playwright test --list`.

| Suite | Location | Where it runs | Command | Test files (all / with tests) | Declared or listed tests | CI passed (top + subtests) | Runtime (median whole / test step) | CI job | Reviewed by |
|---|---|---|---|---:|---:|---:|---|---|---|
| Go unit: core | `src/core/...` | CI runner, dev container | `./run-tests.sh --type core --no-build` | 192 / 189 | 1,333 | 4,525 (1,333 + 3,192) | 4.1 min / 3.3 min | Unit / core | #1053 (guards in #1049) |
| Go unit: authserver | `src/authserver/{cmd,internal,web}` | CI runner (with Mailpit), dev container | `./run-tests.sh --type internal --no-build` | 829 / 793 | 4,888 | 27,274 (4,887 + 22,387); 1 skipped | 5.5 min / 4.1 min | Unit / authserver | #1053 (guards in #1049; 2 link files in #1054 / #1049) |
| Go unit: adminconsole | `src/adminconsole/...` | CI runner, dev container | `./run-tests.sh --type adminconsole --no-build` | 445 / 431 | 1,841 | 7,645 (1,838 + 5,807); 3 skipped | 3.3 min / 2.7 min | Unit / adminconsole | #1053 (guards in #1049; 1 link file in #1054 / #1049) |
| Go unit: setup wizard | `src/cmd/goiabada-setup` | CI runner, dev container | `./run-tests.sh --type setup --no-build` | 39 / 38 | 278 | 1,766 (278 + 1,488) | 0.8 min / 0.6 min | Unit / setup | #1053 |
| Go unit (race): authserver | `src/authserver/{cmd,internal,web}` | CI runner (with Mailpit), dev container | `./run-tests.sh --type internal --race --no-build` | Same as plain tier (skips `!race`) | 4,624 (`-264` `!race`) | 26,904 (4,623 + 22,281); 1 skipped | 6.5 min / 5.6 min | Unit / race (internal) | #1053 |
| Go unit (race): core | `src/core/...` | CI runner, dev container | `./run-tests.sh --type core --race --no-build` | Same as plain tier (skips `!race`) | 1,285 (`-48` `!race`) | 4,455 (1,285 + 3,170) | 3.0 min / 2.4 min | Unit / race (core) | #1053 |
| Go unit (race): adminconsole | `src/adminconsole/...` | CI runner, dev container | `./run-tests.sh --type adminconsole --race --no-build` | Same as plain tier (skips `!race`) | 1,772 (`-69` `!race`) | 7,397 (1,769 + 5,628); 3 skipped | 3.0 min / 2.2 min | Unit / race (adminconsole) | #1053 |
| Go data: sqlite | `src/authserver/tests/data` | CI Go container, dev container | `./run-tests.sh --type data --db sqlite --no-build` | 214 / 209 | 975 | 1,498 (858 + 640); 120 skipped | 2.2 min / 1.2 min | Data / sqlite | #1055 |
| Go data: mysql | `src/authserver/tests/data` | CI Go container + MySQL service, dev container | `./run-tests.sh --type data --db mysql --no-build` | 214 / 209 | 975 | 1,612 (932 + 680); 43 skipped | 4.7 min / 3.2 min | Data / mysql | #1055 |
| Go data: postgres | `src/authserver/tests/data` | CI Go container + PostgreSQL service, dev container | `./run-tests.sh --type data --db postgres --no-build` | 214 / 209 | 975 | 1,621 (936 + 685); 39 skipped | 3.1 min / 2.0 min | Data / postgres | #1055 |
| Go data: mssql | `src/authserver/tests/data` | CI Go container + SQL Server service, dev container | `./run-tests.sh --type data --db mssql --no-build` | 214 / 209 | 975 | 1,656 (958 + 698); 17 skipped | 6.2 min / 4.3 min | Data / mssql | #1055 |
| Go integration: sqlite | `src/authserver/tests/integration` | CI Go container + Mailpit, dev container | `./run-tests.sh --type integration --db sqlite` (CI shards `1/2`, `2/2`) | 319 / 310 | 1,985 | 4,068 (1,985 + 2,083; 1/2: 2,018, 2/2: 2,050) | 1/2: 4.7 min / 3.8 min; 2/2: 4.5 min / 3.6 min | Integration (1/2) / sqlite, Integration (2/2) / sqlite | #1056 (1 link file in #1054 / #1049; 1 lint file in #1049) |
| Go integration: mysql | `src/authserver/tests/integration` | CI Go container + Mailpit + MySQL service, dev container | `./run-tests.sh --type integration --db mysql` (CI shards `1/2`, `2/2`) | 319 / 310 | 1,985 | 4,068 (1,985 + 2,083; 1/2: 2,018, 2/2: 2,050) | 1/2: 5.7 min / 4.2 min; 2/2: 5.4 min / 3.9 min | Integration (1/2) / mysql, Integration (2/2) / mysql | #1056 (1 link file in #1054 / #1049; 1 lint file in #1049) |
| Go integration: postgres | `src/authserver/tests/integration` | CI Go container + Mailpit + PostgreSQL service, dev container | `./run-tests.sh --type integration --db postgres` (CI shards `1/2`, `2/2`) | 319 / 310 | 1,985 | 4,068 (1,985 + 2,083; 1/2: 2,018, 2/2: 2,050) | 1/2: 4.9 min / 3.7 min; 2/2: 4.7 min / 3.4 min | Integration (1/2) / postgres, Integration (2/2) / postgres | #1056 (1 link file in #1054 / #1049; 1 lint file in #1049) |
| Go integration: mssql | `src/authserver/tests/integration` | CI Go container + Mailpit + SQL Server service, dev container | `./run-tests.sh --type integration --db mssql` (CI shards `1/2`, `2/2`) | 319 / 310 | 1,985 | 4,068 (1,985 + 2,083; 1/2: 2,018, 2/2: 2,050) | 1/2: 5.9 min / 4.0 min; 2/2: 6.5 min / 4.5 min | Integration (1/2) / mssql, Integration (2/2) / mssql | #1056 (1 link file in #1054 / #1049; 1 lint file in #1049) |
| Docs site: link checks & tests | `site/checks/{shipped-links,api-reference-links}.*`, `starlight-links-validator` | CI Docker build (`site/Dockerfile`), host (`site/`) | `npm test` (unit) + `npm run build` (build checks) | 2 / 2 (unit) | 13 unit + build-time checks | 13 (inside 75 `npm test`) + 85 shipped & 56,368 API-ref links checked | Part of `Docs` (2.4 min / 0.8 min) | Docs | #1054 (also in #1049) |
| Docs site: other check tests & build checks | `site/checks/{api-reference,csp,llms,privacy}.*`, `build-checks.mjs` | CI Docker build (`site/Dockerfile`), host (`site/`) | `npm test` (unit) + `npm run build` (build checks) | 4 / 4 (unit) | 48 unit + build-time checks | 48 (inside 75 `npm test`) + 277 pages checked | Part of `Docs` (2.4 min / 0.8 min) | Docs | #1049 |
| Docs site: HTTP image check | `site/checks/docs-image.sh` | CI runner against built `goiabada-docs:ci` container | `site/checks/docs-image.sh goiabada-docs:ci` | 1 script | Shell assertions over nginx answers | Passed (`every answer ... is right`) | Part of `Docs` (step median 4 s (3–5 s)) | Docs | #1049 |
| Docs site: browser check | `site/browser/site.spec.mjs` | CI runner (Playwright Chromium) against `goiabada-docs:ci` | `site/checks/docs-browser.sh goiabada-docs:ci` | 1 / 1 | 12 | 12 | Part of `Docs` (step median 18 s (14–19 s)) | Docs | #1049 |
| Docs site: table-code-words plugin test | `site/plugins/table-code-words.test.mjs` | CI Docker build (`site/Dockerfile`), host (`site/`) | `npm test` (in `site/`) | 1 / 1 | 6 | 6 (inside 75 `npm test`) | Part of `Docs` (`Site check tests` 27 s (24–31 s)) | Docs | #1061 |
| Docs site: consent config test | `site/src/consent/config.test.mjs` | CI Docker build (`site/Dockerfile`), host (`site/`) | `npm test` (in `site/`) | 1 / 1 | 8 | 8 (inside 75 `npm test`) | Part of `Docs` (`Site check tests` 27 s (24–31 s)) | Docs | #1061 |
| Test app unit tests | `e2e/testapp/test` (`dpop.test.mjs`, `logout-token.test.mjs`) | CI Docker build (`e2e/testapp/Dockerfile`), host (`e2e/testapp/`) | `npm test` (in `e2e/testapp/`) | 2 / 2 | 25 | 25 | 0.8 min / 0.5 min | Test app | #1061 |
| Browser e2e suite | `e2e/playwright/tests` | Placido last gate on a local Docker lane (since 2026-12-05; shared VPS before); Leonardo by hand | `e2e/test.sh` (placido: `.placido/e2e.sh`) | 157 / 157 | 1,369 | N/A (not in CI) | 31.5 min wall clock / 97 min worker time (#995 on VPS, 2026-12-03) | None | #1057 |
| Browser rate-limits suite | `e2e/playwright/rate-limits` | Leonardo, by hand, before a release (against VPS or lane, rate limiter on) | `e2e/test-rate-limits.sh` | 3 / 3 | 5 | N/A (not in CI) | Unavailable | None | #1057 |

### Notes on Go counts, skips, and build tags

- **All Go test files accounted for:** across the six Go tiers there are 2,038 `*_test.go` files outside `testdata/` (1,970 declaring at least one top-level `func Test*`) and 11,300 declared top-level test functions (excluding `TestMain`). The 68 `*_test.go` files declaring no top-level test function are shared test helpers, fixtures, `TestMain` files, and the three `//go:build race` constant files (`src/authserver/internal/{authflow,protocolvalidation}/testdummyhash_race_test.go` and `src/authserver/internal/passwordhash/racecost_test_race_test.go`).
- **Windows-only test in `authserver`:** `TestClassifyConnectionError_AWinsockRefusal` lives in a `*_windows_test.go` file inside `src/authserver/internal/emaildelivery`, so CI on Linux runs 4,887 of the 4,888 declared top-level functions.
- **Source-text lint guards under `--race`:** `*_lint_test.go` files and `src/authserver/internal/server/openapi_connected_clients_test.go` carry `//go:build !race` and run only in the plain unit tiers (48 top-level tests excluded in `Unit / race (core)`, 264 in `Unit / race (internal)`, 69 in `Unit / race (adminconsole)`). `src/authserver/tests/integration/fixture_email_lint_test.go` also carries `//go:build !race` (2 tests), though the integration tier does not run under `-race`. Three non-test constant files (`testdummyhash_norace_test.go` in `authflow` and `protocolvalidation`, and `racecost_test_norace_test.go` in `passwordhash`) carry `//go:build !race` to pair with the `//go:build race` files above.
- **Tests skipped in CI run `47515109003`:**
  - `Unit / adminconsole` and `Unit / race (adminconsole)` skip 3 top-level tests (`TestInternalCAFile_KeepsTheSystemRootsBesideTheNamedCA`, `TestInternalBaseURL_HTTPS_TrustsWhatTheSystemRootsTrust`, `TestStoredTokenResponse_PreviousBinaryChild`): re-exec child helpers that skip unless invoked by their parent test.
  - `Unit / authserver` and `Unit / race (internal)` skip 1 subtest (`TestStartMainChild_ReapsAChildTheTestLeavesBeforeWaiting/leaves_while_the_child_serves`).
  - `Data` skips engine-specific tests that do not apply to the engine under test: 17 top-level tests on `mssql`, 43 on `mysql`, 39 on `postgres`, and 117 top-level tests plus 3 subtests (`TestTryConsumeEnrolledUserOTPStep`, `TestTryEstablishUserOTP`, `TestTryRemoveUserOTP` concurrent-claim cases) on `sqlite`.
- **GitHub Actions log masking:** in run `47515109003`, GitHub Actions masked `Bearer (0.00s)` to `***` on 6 subtest `--- PASS:` lines in `Unit / authserver` and `Unit / race (internal)`. Counting `^--- PASS: (\S+)` (without requiring a trailing ` (`) matches `=== RUN` minus `--- SKIP:` across all 19 Go CI jobs.

### Go link test files (reviewed by #1054 / #1049)

These four Go test files are counted inside their parent Go tiers in the inventory above (not double-counted) and are named in #1054 (and #1049) for link-check review:

| File | Parent Go tier | Top-level tests |
|---|---|---:|
| `src/adminconsole/web/table_links_test.go` | Go unit: adminconsole | 1 |
| `src/authserver/internal/emaillinks/reset_links_test.go` | Go unit: authserver | 7 |
| `src/authserver/internal/handlers/accounthandlers/sign_in_link_test.go` | Go unit: authserver | 1 |
| `src/authserver/tests/integration/consent_client_document_links_test.go` | Go integration | 3 |

### Docs site checks and tests breakdown (CI job `Docs`)

CI's `Docs` job runs `npm test` inside the `sources` stage of `site/Dockerfile` (75 tests across 8 files), builds the site and nginx image (running `starlight-links-validator` and `site/checks/build-checks.mjs`), asserts nginx HTTP responses with `site/checks/docs-image.sh`, and runs Playwright Chromium tests via `site/checks/docs-browser.sh`:

| File or check | CI step | Tests | Reviewed by |
|---|---|---:|---|
| `site/checks/api-reference-links.test.mjs` | Site check tests | 6 | #1054 (also in #1049) |
| `site/checks/shipped-links.test.mjs` | Site check tests | 7 | #1054 (also in #1049) |
| `site/checks/api-reference.test.mjs` | Site check tests | 8 | #1049 |
| `site/checks/csp.test.mjs` | Site check tests | 13 | #1049 |
| `site/checks/llms.test.mjs` | Site check tests | 17 | #1049 |
| `site/checks/privacy.test.mjs` | Site check tests | 10 | #1049 |
| `site/plugins/table-code-words.test.mjs` | Site check tests | 6 | #1061 |
| `site/src/consent/config.test.mjs` | Site check tests | 8 | #1061 |
| `site/checks/build-checks.mjs` + `starlight-links-validator` | Build the site and the docs image | Build-time checks (277 pages, 85 shipped links, 56,368 API-ref links) | #1054 (links) / #1049 (other checks) |
| `site/checks/docs-image.sh` | Docs server answers | Shell HTTP assertions | #1049 |
| `site/browser/site.spec.mjs` (`site/checks/docs-browser.sh`) | Docs in a browser | 12 | #1049 |

### Rate-limits suite

- **Location:** `e2e/playwright/rate-limits/` (`authorization-endpoint.spec.ts`, `logout-endpoint.spec.ts`, `sign-ins-from-one-address.spec.ts`).
- **Test count:** 5 tests in 3 files (from `playwright test --config rate-limits.config.ts --list`).
- **Command:** `e2e/test-rate-limits.sh` (switches `GOIABADA_AUTHSERVER_RATELIMITER_ENABLED` on, runs Playwright serially with an auth-server restart before each test via `lib/rate-limits.ts`, and switches the limiter back off on exit).
- **Operator:** Leonardo, by hand, before a release.
- **CI job:** None (not in CI and not part of placido's `e2e` gate).
- **Runtime:** Unavailable (no recorded run exists; no timing is borrowed from the e2e suite and no run was executed for this baseline).
- **Failure history and flaky tests:** Unavailable (the #1051 history comment holds no run of this suite).
- **Reviewed by:** #1057.

## CI jobs that are checks and not test suites

Five jobs in `.github/workflows/check.yml` run checks, scanners, or release-path validation rather than test suites. Their test count and test step time are not applicable (`N/A`). `.github/workflows/check.yml` is the sole test-running workflow; the other workflows (`docs.yml`, `image-scan.yml`, `mirror.yml`, `publish.yml`, `release.yml`) publish, mirror, or scan images, and `release.yml` checks `main`'s green `Check` run rather than re-running it.

| CI job | What it checks | Test count | Test step time | Whole-job runtime (median, range) | Events | Reviewed by |
|---|---|---|---|---|---|---|
| Versions | Reads tool pins from `src/authserver/versions.yaml`, draws per-run DB passwords, verifies the CI image mirror holds every tag (`.github/mirror/mirror.sh missing`) | N/A | N/A | 0.2 min (0.1–0.3) | Draft PR, ready PR, push to `main` | Not a test suite (CI setup/check) |
| Lint | `gofmt`, `go vet`, `unparam -exported`, `golangci-lint` across all four Go modules; checks `versions.yaml` is applied, Tailwind CSS and mocks are committed, generated OpenAPI Go client compiles (`check-openapi-client.sh`), and no compiled binaries are tracked. Local equivalent: `./run-tests.sh --type lint` (runs `unparam`, `golangci-lint`, Tailwind CSS, mocks, `ownershipdump`, and `check-openapi-client.sh`; omits `gofmt`, `go vet`, `versions.yaml`, and tracked-binaries checks) | N/A | N/A | 3.7 min (2.6–4.8) | Draft PR, ready PR, push to `main` | #1049 |
| Vulnerabilities | `govulncheck ./...` across all four Go modules | N/A | N/A | 0.6 min (0.4–4.5) | Draft PR, ready PR, push to `main` | Not a test suite (dependency scanner) |
| E2E types | `npm run typecheck` in `e2e/playwright` | N/A | N/A | 0.2 min (0.2–0.3) | Draft PR, ready PR, push to `main` | Not a test suite (TypeScript type check) |
| Build validation | Cross-compiles release binaries (`src/build/build-binaries.sh`, `src/cmd/goiabada-setup/build-binaries.sh`), builds both server Docker images for `linux/amd64` and `linux/arm64`, scans all four binaries with `govulncheck -mode=binary` (`scan-image-binaries.sh`), and smoke-runs the `linux/amd64` images (`smoke-test-images.sh`) | N/A | N/A | 6.5 min (4.8–7.0) | Push to `main` (and `workflow_call` with `full: true`) | Not a test suite (release build validation) |

## Go tiers by package

Per-package breakdown of the multi-package Go unit tiers, combining AST declaration counts at `b88190cb7` with passed test/subtest counts and package wall times from CI run `47515109003`. Single-package tiers (`src/cmd/goiabada-setup`, `src/authserver/tests/data`, `src/authserver/tests/integration`) appear in the [suite inventory](#suite-inventory) above (`Unit / setup`: 4.8 s package time; `Data`: 64.9 s sqlite, 121.5 s postgres, 160.0 s mysql, 202.6 s mssql; `Integration` on sqlite: 215.9 s shard 1/2, 204.4 s shard 2/2).

### Core unit tier (50 packages)

| Package | Test files (all / with tests) | Declared tests | `!race` tests | CI passed (top + subtests) | CI pkg time |
|---|---:|---:|---:|---:|---:|
| `src/core/adminpassword` | 1 / 1 | 6 | 0 | 25 (6 + 19) | 0.01 s |
| `src/core/api` | 2 / 2 | 2 | 0 | 7 (2 + 5) | 0.01 s |
| `src/core/baseurl` | 1 / 1 | 2 | 0 | 105 (2 + 103) | 0.01 s |
| `src/core/boundedread` | 1 / 1 | 5 | 0 | 5 (5 + 0) | 0.01 s |
| `src/core/brandkit` | 2 / 2 | 7 | 0 | 26 (7 + 19) | 0.00 s |
| `src/core/buildinfo` | 1 / 1 | 1 | 0 | 1 (1 + 0) | 0.01 s |
| `src/core/builtin` | 1 / 1 | 3 | 0 | 3 (3 + 0) | 0.01 s |
| `src/core/cmd/imagescanreport` | 1 / 1 | 13 | 0 | 29 (13 + 16) | 0.09 s |
| `src/core/cmd/screenshotcheck` | 1 / 1 | 6 | 0 | 14 (6 + 8) | 0.02 s |
| `src/core/countries` | 1 / 1 | 9 | 0 | 9 (9 + 0) | 0.01 s |
| `src/core/countries/generate` | 1 / 1 | 10 | 0 | 20 (10 + 10) | 0.01 s |
| `src/core/dnslabel` | 1 / 1 | 1 | 0 | 26 (1 + 25) | 0.01 s |
| `src/core/docsreader` | 1 / 1 | 32 | 0 | 49 (32 + 17) | 0.01 s |
| `src/core/emailaddress` | 1 / 1 | 3 | 0 | 53 (3 + 50) | 0.00 s |
| `src/core/errs` | 1 / 1 | 18 | 0 | 68 (18 + 50) | 0.01 s |
| `src/core/gender` | 1 / 1 | 4 | 0 | 17 (4 + 13) | 0.01 s |
| `src/core/guard` | 73 / 71 | 463 | 47 | 1,446 (463 + 983) | 89.04 s |
| `src/core/hashutil` | 1 / 1 | 1 | 0 | 4 (1 + 3) | 0.00 s |
| `src/core/hostport` | 1 / 1 | 4 | 0 | 35 (4 + 31) | 0.01 s |
| `src/core/httpmw` | 10 / 10 | 54 | 1 | 398 (54 + 344) | 0.21 s |
| `src/core/httpmw/statuswriter` | 1 / 1 | 6 | 0 | 6 (6 + 0) | 0.00 s |
| `src/core/i18n` | 30 / 30 | 224 | 0 | 694 (224 + 470) | 4.95 s |
| `src/core/inputvalidation` | 3 / 3 | 5 | 0 | 51 (5 + 46) | 0.17 s |
| `src/core/internal/pinnedfetch` | 1 / 1 | 2 | 0 | 11 (2 + 9) | 0.01 s |
| `src/core/internal/refgraph` | 3 / 2 | 60 | 0 | 60 (60 + 0) | 63.89 s |
| `src/core/issuerlength` | 1 / 1 | 1 | 0 | 6 (1 + 5) | 0.00 s |
| `src/core/locales` | 1 / 1 | 9 | 0 | 21 (9 + 12) | 0.00 s |
| `src/core/localzone` | 2 / 2 | 3 | 0 | 5 (3 + 2) | 0.00 s |
| `src/core/logging` | 4 / 4 | 34 | 0 | 134 (34 + 100) | 0.57 s |
| `src/core/logging/logtest` | 1 / 1 | 13 | 0 | 14 (13 + 1) | 0.01 s |
| `src/core/loopback` | 1 / 1 | 2 | 0 | 60 (2 + 58) | 0.01 s |
| `src/core/metrics` | 4 / 4 | 28 | 0 | 51 (28 + 23) | 0.11 s |
| `src/core/oauth` | 10 / 10 | 30 | 0 | 242 (30 + 212) | 0.02 s |
| `src/core/palette` | 3 / 3 | 20 | 0 | 100 (20 + 80) | 5.10 s |
| `src/core/passwordblocklist` | 1 / 1 | 8 | 0 | 55 (8 + 47) | 0.10 s |
| `src/core/passwordblocklist/generate` | 1 / 1 | 5 | 0 | 24 (5 + 19) | 0.76 s |
| `src/core/passwordrules` | 1 / 1 | 5 | 0 | 31 (5 + 26) | 0.24 s |
| `src/core/personname` | 1 / 1 | 1 | 0 | 40 (1 + 39) | 0.01 s |
| `src/core/phonecountries` | 1 / 1 | 9 | 0 | 16 (9 + 7) | 0.01 s |
| `src/core/pkgload` | 1 / 1 | 40 | 0 | 40 (40 + 0) | 3.20 s |
| `src/core/requestid` | 1 / 1 | 4 | 0 | 4 (4 + 0) | 0.01 s |
| `src/core/rfc3986` | 1 / 1 | 1 | 0 | 129 (1 + 128) | 0.01 s |
| `src/core/routing` | 1 / 1 | 21 | 0 | 46 (21 + 25) | 0.01 s |
| `src/core/securerandom` | 1 / 1 | 7 | 0 | 13 (7 + 6) | 0.01 s |
| `src/core/sessionstore` | 7 / 7 | 107 | 0 | 236 (107 + 129) | 0.05 s |
| `src/core/sessionstore/sessiontest` | 2 / 2 | 15 | 0 | 22 (15 + 7) | 0.01 s |
| `src/core/sourceroot` | 1 / 1 | 4 | 0 | 8 (4 + 4) | 0.01 s |
| `src/core/stylingcontract` | 2 / 2 | 9 | 0 | 14 (9 + 5) | 0.01 s |
| `src/core/timezones` | 1 / 1 | 11 | 0 | 20 (11 + 9) | 0.30 s |
| `src/core/timezones/generate` | 1 / 1 | 5 | 0 | 32 (5 + 27) | 0.27 s |
| **Total** | **192 / 189** | **1,333** | **48** | **4,525 (1,333 + 3,192)** | — |

### Auth server unit tier (78 packages)

| Package | Test files (all / with tests) | Declared tests | `!race` tests | CI passed (top + subtests) | CI pkg time |
|---|---:|---:|---:|---:|---:|
| `src/authserver/cmd/droptestdb` | 3 / 3 | 26 | 0 | 91 (26 + 65) | 6.63 s |
| `src/authserver/cmd/goiabada-authserver` | 26 / 26 | 164 | 0 | 499 (164 + 335) | 44.04 s |
| `src/authserver/cmd/schemadump` | 2 / 2 | 16 | 0 | 19 (16 + 3) | 0.22 s |
| `src/authserver/internal/accountvalidation` | 7 / 7 | 61 | 0 | 457 (61 + 396) | 0.12 s |
| `src/authserver/internal/afterresponse` | 2 / 2 | 15 | 0 | 15 (15 + 0) | 0.12 s |
| `src/authserver/internal/apimapping` | 4 / 4 | 69 | 0 | 151 (69 + 82) | 0.18 s |
| `src/authserver/internal/apiresponse` | 1 / 1 | 10 | 0 | 10 (10 + 0) | 0.00 s |
| `src/authserver/internal/audit` | 6 / 6 | 46 | 14 | 82 (46 + 36) | 0.02 s |
| `src/authserver/internal/authflow` | 25 / 23 | 75 | 11 | 461 (75 + 386) | 0.62 s |
| `src/authserver/internal/backchannel` | 2 / 2 | 22 | 0 | 170 (22 + 148) | 2.85 s |
| `src/authserver/internal/bootstrap` | 5 / 4 | 45 | 0 | 125 (45 + 80) | 16.08 s |
| `src/authserver/internal/brandasset` | 1 / 1 | 10 | 0 | 17 (10 + 7) | 0.12 s |
| `src/authserver/internal/ceremony` | 8 / 8 | 85 | 11 | 474 (85 + 389) | 12.21 s |
| `src/authserver/internal/cleanup` | 10 / 10 | 65 | 0 | 87 (65 + 22) | 2.94 s |
| `src/authserver/internal/clientauth` | 1 / 1 | 6 | 0 | 56 (6 + 50) | 0.01 s |
| `src/authserver/internal/config` | 15 / 15 | 97 | 0 | 763 (97 + 666) | 0.86 s |
| `src/authserver/internal/customcss` | 1 / 1 | 7 | 0 | 131 (7 + 124) | 0.01 s |
| `src/authserver/internal/data` | 16 / 15 | 61 | 40 | 280 (61 + 219) | 1.65 s |
| `src/authserver/internal/data/commondb` | 17 / 16 | 109 | 1 | 944 (109 + 835) | 25.95 s |
| `src/authserver/internal/data/datafactory` | 9 / 7 | 46 | 0 | 217 (46 + 171) | 1.38 s |
| `src/authserver/internal/data/migrator` | 5 / 5 | 39 | 0 | 71 (39 + 32) | 0.37 s |
| `src/authserver/internal/data/mocks` | 1 / 1 | 8 | 0 | 13 (8 + 5) | 0.00 s |
| `src/authserver/internal/data/mssqldb` | 4 / 4 | 11 | 0 | 92 (11 + 81) | 0.09 s |
| `src/authserver/internal/data/mysqldb` | 4 / 4 | 12 | 0 | 90 (12 + 78) | 0.08 s |
| `src/authserver/internal/data/postgresdb` | 4 / 4 | 11 | 0 | 118 (11 + 107) | 0.15 s |
| `src/authserver/internal/data/schemadump` | 2 / 2 | 14 | 0 | 14 (14 + 0) | 0.00 s |
| `src/authserver/internal/data/sqlitedb` | 3 / 3 | 11 | 0 | 37 (11 + 26) | 10.02 s |
| `src/authserver/internal/data/sqlitedb/sqlitedbtest` | 1 / 1 | 1 | 0 | 1 (1 + 0) | 0.14 s |
| `src/authserver/internal/dpop` | 4 / 3 | 33 | 0 | 269 (33 + 236) | 1.75 s |
| `src/authserver/internal/dpop/dpoptest` | 1 / 1 | 4 | 0 | 6 (4 + 2) | 0.00 s |
| `src/authserver/internal/emaildelivery` | 11 / 9 | 67 | 0 | 519 (66 + 453) | 12.54 s |
| `src/authserver/internal/emaillinks` | 3 / 3 | 32 | 0 | 86 (32 + 54) | 0.01 s |
| `src/authserver/internal/emailtemplate` | 7 / 7 | 76 | 0 | 1,345 (76 + 1,269) | 0.21 s |
| `src/authserver/internal/encryption` | 3 / 3 | 20 | 0 | 26 (20 + 6) | 0.00 s |
| `src/authserver/internal/errcode` | 1 / 1 | 1 | 0 | 1 (1 + 0) | 0.12 s |
| `src/authserver/internal/fake` | 1 / 1 | 17 | 0 | 17 (17 + 0) | 0.06 s |
| `src/authserver/internal/handlers` | 132 / 125 | 674 | 3 | 3,398 (674 + 2,724) | 14.26 s |
| `src/authserver/internal/handlers/accounthandlers` | 20 / 15 | 90 | 0 | 403 (90 + 313) | 3.71 s |
| `src/authserver/internal/handlers/apihandlers` | 135 / 131 | 951 | 18 | 4,483 (951 + 3,532) | 52.06 s |
| `src/authserver/internal/idtokenhint` | 1 / 1 | 10 | 0 | 79 (10 + 69) | 0.10 s |
| `src/authserver/internal/imageupload` | 3 / 3 | 12 | 0 | 139 (12 + 127) | 0.28 s |
| `src/authserver/internal/issuance` | 29 / 27 | 193 | 0 | 442 (193 + 249) | 5.94 s |
| `src/authserver/internal/legaldocuments` | 5 / 5 | 23 | 0 | 33 (23 + 10) | 0.45 s |
| `src/authserver/internal/legalmarkdown` | 2 / 2 | 15 | 5 | 35 (15 + 20) | 0.18 s |
| `src/authserver/internal/liveness` | 7 / 7 | 34 | 0 | 299 (34 + 265) | 0.07 s |
| `src/authserver/internal/middleware` | 44 / 44 | 226 | 9 | 1,054 (226 + 828) | 0.67 s |
| `src/authserver/internal/oidc` | 6 / 6 | 18 | 0 | 174 (18 + 156) | 0.01 s |
| `src/authserver/internal/otp` | 4 / 4 | 20 | 0 | 133 (20 + 113) | 0.23 s |
| `src/authserver/internal/otp/otptest` | 1 / 1 | 5 | 0 | 23 (5 + 18) | 0.01 s |
| `src/authserver/internal/otpcredential` | 6 / 5 | 30 | 0 | 61 (30 + 31) | 0.02 s |
| `src/authserver/internal/parkedrequest` | 1 / 1 | 17 | 0 | 32 (17 + 15) | 0.01 s |
| `src/authserver/internal/passwordhash` | 3 / 1 | 5 | 0 | 23 (5 + 18) | 1.45 s |
| `src/authserver/internal/permissions` | 2 / 2 | 36 | 0 | 79 (36 + 43) | 0.01 s |
| `src/authserver/internal/protocolvalidation` | 36 / 33 | 211 | 0 | 1,384 (211 + 1,173) | 5.75 s |
| `src/authserver/internal/ratelimit` | 9 / 9 | 51 | 0 | 85 (51 + 34) | 0.19 s |
| `src/authserver/internal/record` | 10 / 10 | 44 | 1 | 272 (44 + 228) | 0.01 s |
| `src/authserver/internal/recovery` | 1 / 1 | 4 | 0 | 6 (4 + 2) | 0.01 s |
| `src/authserver/internal/render` | 35 / 35 | 162 | 0 | 3,434 (162 + 3,272) | 4.20 s |
| `src/authserver/internal/reqctx` | 1 / 1 | 10 | 0 | 29 (10 + 19) | 0.01 s |
| `src/authserver/internal/revocation` | 9 / 9 | 80 | 0 | 160 (80 + 80) | 0.05 s |
| `src/authserver/internal/rsakey` | 1 / 1 | 3 | 0 | 7 (3 + 4) | 0.09 s |
| `src/authserver/internal/server` | 62 / 62 | 305 | 140 | 1,980 (305 + 1,675) | 66.19 s |
| `src/authserver/internal/sessionbackend` | 4 / 4 | 19 | 0 | 93 (19 + 74) | 0.01 s |
| `src/authserver/internal/sessionkeys` | 1 / 1 | 2 | 0 | 2 (2 + 0) | 0.01 s |
| `src/authserver/internal/signingkeys` | 7 / 6 | 35 | 0 | 84 (35 + 49) | 1.59 s |
| `src/authserver/internal/testutil/mailpit` | 1 / 1 | 9 | 0 | 9 (9 + 0) | 0.11 s |
| `src/authserver/internal/turnstile` | 2 / 2 | 27 | 0 | 72 (27 + 45) | 10.21 s |
| `src/authserver/internal/typedcode` | 1 / 1 | 3 | 0 | 28 (3 + 25) | 0.01 s |
| `src/authserver/internal/urlmatch` | 4 / 4 | 11 | 0 | 277 (11 + 266) | 0.01 s |
| `src/authserver/internal/useragent` | 1 / 1 | 15 | 0 | 345 (15 + 330) | 0.01 s |
| `src/authserver/internal/userclaims` | 1 / 1 | 19 | 0 | 97 (19 + 78) | 0.01 s |
| `src/authserver/internal/userconsent` | 2 / 2 | 7 | 0 | 22 (7 + 15) | 0.01 s |
| `src/authserver/internal/usercreation` | 1 / 1 | 10 | 0 | 10 (10 + 0) | 0.01 s |
| `src/authserver/internal/userexport` | 1 / 1 | 7 | 0 | 13 (7 + 6) | 0.01 s |
| `src/authserver/internal/usersession` | 8 / 8 | 73 | 0 | 176 (73 + 103) | 0.06 s |
| `src/authserver/internal/uuid` | 1 / 1 | 2 | 0 | 2 (2 + 0) | 0.01 s |
| `src/authserver/internal/uuid/uuidtest` | 1 / 1 | 1 | 0 | 16 (1 + 15) | 0.01 s |
| `src/authserver/web` | 12 / 11 | 27 | 11 | 27 (27 + 0) | 0.58 s |
| **Total** | **829 / 793** | **4,888** | **264** | **27,274 (4,887 + 22,387)** | — |

### Admin console unit tier (25 packages)

| Package | Test files (all / with tests) | Declared tests | `!race` tests | CI passed (top + subtests) | CI pkg time |
|---|---:|---:|---:|---:|---:|
| `src/adminconsole/cmd/goiabada-adminconsole` | 11 / 11 | 44 | 0 | 137 (42 + 95) | 3.03 s |
| `src/adminconsole/internal/apiclient` | 20 / 19 | 79 | 0 | 736 (79 + 657) | 32.69 s |
| `src/adminconsole/internal/config` | 11 / 11 | 59 | 0 | 347 (59 + 288) | 0.21 s |
| `src/adminconsole/internal/handlers` | 15 / 15 | 47 | 14 | 140 (47 + 93) | 2.23 s |
| `src/adminconsole/internal/handlers/accounthandlers` | 20 / 19 | 98 | 0 | 303 (98 + 205) | 0.37 s |
| `src/adminconsole/internal/handlers/adminclienthandlers` | 22 / 20 | 89 | 0 | 331 (89 + 242) | 0.25 s |
| `src/adminconsole/internal/handlers/admingrouphandlers` | 12 / 11 | 18 | 0 | 88 (18 + 70) | 0.29 s |
| `src/adminconsole/internal/handlers/adminlegaldocumenthandlers` | 2 / 2 | 24 | 0 | 46 (24 + 22) | 0.22 s |
| `src/adminconsole/internal/handlers/adminresourcehandlers` | 15 / 14 | 24 | 0 | 187 (24 + 163) | 0.28 s |
| `src/adminconsole/internal/handlers/adminsettingshandlers` | 25 / 24 | 141 | 0 | 566 (141 + 425) | 0.44 s |
| `src/adminconsole/internal/handlers/adminuserhandlers` | 26 / 25 | 62 | 0 | 261 (62 + 199) | 0.32 s |
| `src/adminconsole/internal/handlertest` | 1 / 1 | 19 | 0 | 19 (19 + 0) | 0.01 s |
| `src/adminconsole/internal/middleware` | 18 / 17 | 72 | 0 | 196 (72 + 124) | 1.04 s |
| `src/adminconsole/internal/noredirect` | 1 / 1 | 5 | 0 | 20 (5 + 15) | 0.02 s |
| `src/adminconsole/internal/oauthclient` | 13 / 13 | 105 | 0 | 628 (105 + 523) | 2.23 s |
| `src/adminconsole/internal/pagination` | 2 / 2 | 11 | 0 | 436 (11 + 425) | 0.03 s |
| `src/adminconsole/internal/publicsettings` | 5 / 5 | 24 | 0 | 29 (24 + 5) | 0.20 s |
| `src/adminconsole/internal/render` | 31 / 31 | 126 | 0 | 429 (126 + 303) | 1.36 s |
| `src/adminconsole/internal/renderintegration` | 81 / 80 | 455 | 0 | 1,949 (455 + 1,494) | 17.07 s |
| `src/adminconsole/internal/reqctx` | 1 / 1 | 7 | 0 | 13 (7 + 6) | 0.01 s |
| `src/adminconsole/internal/server` | 46 / 44 | 101 | 21 | 303 (101 + 202) | 45.02 s |
| `src/adminconsole/internal/sessionbackend` | 3 / 3 | 23 | 0 | 39 (23 + 16) | 0.24 s |
| `src/adminconsole/internal/sessionkeys` | 2 / 2 | 5 | 0 | 4 (4 + 0) | 0.01 s |
| `src/adminconsole/internal/upstreammetrics` | 1 / 1 | 7 | 0 | 7 (7 + 0) | 0.31 s |
| `src/adminconsole/web` | 61 / 59 | 196 | 34 | 431 (196 + 235) | 19.32 s |
| **Total** | **445 / 431** | **1,841** | **69** | **7,645 (1,838 + 5,807)** | — |

## Playwright e2e suite by project and folder

Measured from `e2e/playwright` via `playwright test --list` (1,369 tests in 157 spec files).

### By browser project

| Project | Spec files | Listed tests | Workers | Scope |
|---|---:|---:|---:|---|
| `chromium` | 129 | 1,015 | 8 | All 129 `*.spec.ts` files (Desktop Chrome) |
| `firefox` | 6 | 107 | 1 | Six engine-sensitive specs (`inEveryEngine` in `playwright.config.ts`) |
| `webkit` | 6 | 107 | 1 | Same six engine-sensitive specs in Desktop Safari |
| `system` | 27 | 139 | 1 | Serial `*.system.ts` specs that mutate shared instance settings or keys (teardown of `setup`) |
| `setup` | 1 | 1 | 1 | `admin.setup.ts` pre-run sweep and baseline restore |
| **Total** | **157 unique** | **1,369** | — | `firefox` and `webkit` each re-run 6 of the 129 `chromium` files |

### By folder

Tests registered via `walkPagesIn` and `walkRegistrationIn` in `e2e/playwright/lib/translations-walk.ts` (130 `chromium` and 26 `system` tests) are printed under `../lib/translations-walk.ts` by Playwright's text `--list` and attributed to their importing specs (`accessibility/translations.spec.ts` and `accessibility/translations.system.ts`) by `--list --reporter=json`, which this table follows:

| Folder under `e2e/playwright/tests/` | Spec files | Total tests | Chromium | Firefox | WebKit | System | Setup |
|---|---:|---:|---:|---:|---:|---:|---:|
| `(root)` (`admin.setup.ts`, `csp-violations.spec.ts`, `mailpit.spec.ts`) | 3 | 20 | 19 | 0 | 0 | 0 | 1 |
| `accessibility/` | 12 | 289 | 232 | 12 | 12 | 33 | 0 |
| `admin-console/` | 94 | 817 | 542 | 95 | 95 | 85 | 0 |
| `oauth/` | 2 | 5 | 5 | 0 | 0 | 0 | 0 |
| `rfc6749/` | 14 | 88 | 82 | 0 | 0 | 6 | 0 |
| `rfc7009/` | 1 | 8 | 8 | 0 | 0 | 0 | 0 |
| `rfc7662/` | 1 | 5 | 5 | 0 | 0 | 0 | 0 |
| `rfc9068/` | 1 | 6 | 6 | 0 | 0 | 0 | 0 |
| `rfc9449/` | 3 | 13 | 13 | 0 | 0 | 0 | 0 |
| `rfc9700/` | 13 | 48 | 42 | 0 | 0 | 6 | 0 |
| `testapp/` | 12 | 61 | 61 | 0 | 0 | 0 | 0 |
| `turnstile/` | 1 | 9 | 0 | 0 | 0 | 9 | 0 |
| **Total** | **157** | **1,369** | **1,015** | **107** | **107** | **139** | **1** |

## Flaky tests and repeated failures

Taken from the [#1051 test history comment](https://github.com/leodip/goiabada/issues/1051#issuecomment-7437882358), its raw data gist (`ci-failures.csv`, `e2e-tests.csv`), and open issue #872. Nothing was re-collected for this baseline.

### Known flaky Go test (#872)

- **Issue #872 (open, untouched in #1052):** `TestWorker_Poll_ReapsAuthorizeRequestsWithACurrentTimestamp` (`src/authserver/internal/cleanup/background_worker_test.go`) failed once during a local `./run-tests.sh --type modules` run in the dev container at its strict `assert.False(t, gotNow.After(after))` bound, then passed 20 focused reruns and a full rerun. `time.Now().UTC()` strips Go's monotonic clock reading, leaving strict before/after wall-clock assertions exposed to NTP or WSL2 host clock resyncs. Four other timestamp tests in the same file, the separate pending-email-change sweep test added by #947 (PR #1021), and other strict `time.Now().UTC()` before/after assertions under `src/authserver` share the same pattern.

### CI failures (`check.yml`, 2026-10-12 to 2026-12-05)

- **118 failed runs:** 100 on pull requests, 18 on `main`. By category: 31 naming Go tests, 12 `Lint` alone, 3 workflow errors, and 72 build or other failures.
- **Verdicts for the 31 runs naming Go tests** (comparing what changed before the next green run on the same branch): 17 fixed with product code, 6 fixed in tests alone, 4 never green after, 3 fixed elsewhere, and 1 fixed in product code alone.
- **Flaky Go tests in CI:** 0 of the 31 test-naming runs had the `flaky: the same commit passed on a rerun` verdict. The 2 runs in `ci-failures.csv` with that verdict (2026-10-13) were workflow YAML template validation errors (`The template is not valid`), not test failures.
- **Non-Go CI suites:** `Docs` appeared in 9 failed runs (all `build or other`, none naming a unit or browser test failure in `ci-failures.csv`); `Test app` and `E2E types` had 0 failures in the window.
- **Go tests that failed on `main`** (7 failed `push` runs on `main` naming Go tests; the two 2026-12-01 runs failed 228 tests together across authserver, data, and integration, accounting for most of the 124 top-level tests that appear in 2 or more runs in `ci-failures.csv`):

| Date | Run | Jobs | Tests failed | Verdict | Representative failing test(s) |
|---|---|---|---:|---|---|
| 2026-10-12 | [38292604263](https://github.com/leodip/goiabada/actions/runs/38292604263) | Unit / race; Unit / authserver | 1 | fixed elsewhere | `TestAddOpenIDConnectClaims_TheDocsGiveThePhoneNumberFormat` |
| 2026-11-01 | [41303383250](https://github.com/leodip/goiabada/actions/runs/41303383250) | Tests / mysql | 1 | fixed with product code | `TestPermissionsLoadResources` |
| 2026-11-10 | [42733164846](https://github.com/leodip/goiabada/actions/runs/42733164846) | 6 jobs (`Unit / core`, `adminconsole`, `authserver`, and all 3 `Unit / race` jobs) | 1 | fixed elsewhere | `TestNoLiteralStackSecrets` |
| 2026-11-21 | [44889116934](https://github.com/leodip/goiabada/actions/runs/44889116934) | Unit / authserver | 4 | fixed with product code | `TestMain_TheDataKeyRotatesThroughOrdinaryRestarts`, `TestSend_AStoredURIBreakingTheRulesIsSkipped/malformed`, `TestSend_AStoredURIBreakingTheRulesIsSkipped/public`, `TestSend_AStoredURIBreakingTheRulesIsSkipped/self-registered` |
| 2026-12-01 | [46548856311](https://github.com/leodip/goiabada/actions/runs/46548856311) | 15 jobs (authserver, race internal, data ×4, integration ×8, Build validation) | 228 | fixed with product code | `TestConceptDocs_TheDefaultsAreWhatTheSeedWrites`, `TestHandleActivateGet_ExpiredLink_OnSQLite/a_code_replaced_after_the_lookup_survives_the_expired_link's_delete`, … (228 total) |
| 2026-12-01 | [46622002885](https://github.com/leodip/goiabada/actions/runs/46622002885) | 15 jobs (authserver, race internal, data ×4, integration ×8, Build validation) | 228 | fixed with product code | `TestConceptDocs_TheDefaultsAreWhatTheSeedWrites`, `TestHandleActivateGet_ExpiredLink_OnSQLite/a_code_replaced_after_the_lookup_survives_the_expired_link's_delete`, … (228 total) |
| 2026-12-02 | [46802941479](https://github.com/leodip/goiabada/actions/runs/46802941479) | Integration (1/2) / postgres | 1 | fixed with product code | `TestAPIAccountExport_AnOldSignInSignsInAgainWithTheCode` |

- **Go tests failing across 3 or more distinct branches** in `ci-failures.csv` (excluding tests whose repeats came only from the 2026-12-01 mass failure + one PR):

| Test | Failed runs | Verdicts | Branches |
|---|---:|---|---|
| `TestMain_RefusesAMalformedPreviousSessionKeyAfterBootstrap` | 4 | fixed with product code (4) | 3 branches incl. `main` |
| `TestMain_ReportsAStoredIssuerTheRuleRefusesAndContinues` | 4 | fixed with product code (4) | 3 branches incl. `main` |
| `TestNoLiteralStackSecrets` | 4 | fixed elsewhere (2), fixed with product code (2) | 3 branches incl. `main` |
| `TestArchitectureBoundaryHolds` | 3 | never green after (2), fixed in product code alone (1) | 3 branches |
| `TestArchitecture_TheRealShippedMainsAreWalked` | 3 | never green after (2), fixed in product code alone (1) | 3 branches |

The complete per-run table of all 149 failing Go tests (128 failing more than once or on `main`) is in `ci-failures.csv` in the history gist.

### E2E suite (placido's last gate, 2026-10-14 to 2026-12-03)

115 gate runs across 109 issues: 43 failed, including 5 mass failures (more than 20 tests failing at once, attributed to the shared VPS environment rather than to the tests and counted apart). Since 2026-12-05 placido's e2e gate runs on a local Docker lane instead of the shared VPS.

**Flaky e2e tests** (failed on the first run and passed when the gate reran them alone against the same environment; 7 tests):

| Test | Flaky times | Issues |
|---|---:|---|
| `[webkit] admin-console/branding/preview.spec.ts › at 1440×900 the whole preview with three footer links and the whole support contact stays on screen beside the form, in every language` | 3 | #712 #944 #948 |
| `[chromium] admin-console/account/profile-and-contact.spec.ts › a filled country code or name is saved, and a fill naming no country keeps the one stored` | 1 | #668 |
| `[chromium] admin-console/branding/kit-pages.spec.ts › the brand's files and stylesheets are served with their type, nosniff, and a year's cache at the address a page links` | 1 | #668 |
| `[chromium] admin-console/resources/users-and-groups-with-permission.spec.ts › removing a user's permission can be cancelled` | 1 | #910 |
| `[chromium] mailpit.spec.ts › no search starts once the 30 seconds are up, even when the one before answered with less than a pause left` | 1 | #931 |
| `[chromium] rfc9700/browser-protections.spec.ts › a sign-in in progress finishes after a prompt=none request in another tab of the same browser is answered with login_required (#246)` | 1 | #908 |
| `[webkit] admin-console/branding/preview.spec.ts › the sample cannot be reached by Tab, is hidden from assistive technology, and the page says in text what it shows` | 1 | #931 |

**Repeated e2e failures** (failed in 2 or more non-mass gate runs; 24 tests):

| Test | Failed runs | Issues |
|---|---:|---|
| `[system] tests/admin-console/refresh.system.ts › two tabs of one console session refreshing at once both stay signed in` | 5 | #42 #257 #518 #520 #812 |
| `[chromium] tests/accessibility/axe.spec.ts › the pages reached with no session: errors, not found, and the console signed out` | 4 | #199 #246 #489 #550 #632 |
| `[chromium] tests/testapp/authorize-parameters.spec.ts › a sign-in by someone other than the id_token_hint's user is refused with no consent screen, and ends the session the browser held` | 4 | #199 #462 #644 #651 #817 |
| `[chromium] tests/rfc9700/password-grant.spec.ts › a user with an authenticator is refused the password grant, which cannot ask for the code (section 2.4)` | 3 | #246 #645 #646 |
| `[chromium] tests/rfc9700/redirect-uri.spec.ts › a redirect URI equal to the registered one only after normalisation is refused (section 4.1.3: simple string comparison)` | 3 | #489 #550 #632 |
| `[chromium] tests/testapp/authorize-parameters.spec.ts › an id_token_hint naming the signed-in user signs in silently; naming someone else asks for the password` | 3 | #644 #651 #784 |
| `[webkit] tests/admin-console/branding/preview.spec.ts › at 1440×900 the whole preview with three footer links and the whole support contact stays on screen beside the form, in every language` | 3 | #712 #815 #816 #944 #948 |
| `[chromium] tests/accessibility/italian.spec.ts › Italian account recovery codes fit a phone in light` | 2 | #257 #482 |
| `[chromium] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview of a brand with a logo, a background and an uploaded font stays on screen beside the form, in every language` | 2 | #666 #813 #815 |
| `[chromium] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview stays on screen beside the form as the page scrolls, in every language` | 2 | #662 #666 #815 |
| `[chromium] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview stays on screen beside the form on Custom, in Basic and Advanced, in every language` | 2 | #662 #666 #815 |
| `[chromium] tests/admin-console/branding/preview.spec.ts › at 1440×900 the whole preview stays on screen beside the form as the page scrolls, in every language` | 2 | #662 #666 #815 |
| `[chromium] tests/admin-console/branding/preview.spec.ts › at 1440×900 the whole preview stays on screen beside the form on Custom, in Basic and Advanced, in every language` | 2 | #662 #666 #815 |
| `[chromium] tests/admin-console/sign-in.spec.ts › without signing in, the admin console's pages stay out of reach` | 2 | #520 #669 |
| `[chromium] tests/rfc9700/browser-protections.spec.ts › form_post to a custom-scheme redirect URI is refused on the page, signed in or not (#121, OIDC Core 3.1.2.6)` | 2 | #492 #669 |
| `[chromium] tests/rfc9700/open-redirection.spec.ts › the admin console, a client itself, returns a user only to its own pages after sign-in (section 4.11.1)` | 2 | #651 #669 |
| `[chromium] tests/testapp/authorize-parameters.spec.ts › acr_values level 2 mandatory makes a user enrol an authenticator, and the tokens say a code was entered` | 2 | #462 #520 |
| `[firefox] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview of a brand with a logo, a background and an uploaded font stays on screen beside the form, in every language` | 2 | #666 #813 #815 |
| `[firefox] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview stays on screen beside the form as the page scrolls, in every language` | 2 | #662 #666 #815 |
| `[firefox] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview stays on screen beside the form on Custom, in Basic and Advanced, in every language` | 2 | #662 #666 #815 |
| `[firefox] tests/admin-console/branding/preview.spec.ts › at 1440×900 the whole preview stays on screen beside the form as the page scrolls, in every language` | 2 | #662 #666 #815 |
| `[firefox] tests/admin-console/branding/preview.spec.ts › at 1440×900 the whole preview stays on screen beside the form on Custom, in Basic and Advanced, in every language` | 2 | #662 #666 #815 |
| `[system] tests/admin-console/settings/general.system.ts › registering an address that already has an account answers the same, and mails the account a notice` | 2 | #135 #199 #520 #867 |
| `[webkit] tests/admin-console/branding/preview.spec.ts › at 1280×800 the whole preview with three footer links and the whole support contact stays on screen beside the form, in every language` | 2 | #420 #482 #815 #816 |

### Rate-limits suite failures

Unavailable: the history comment and its gist contain no runs of `e2e/test-rate-limits.sh`, and no manual run failure log exists in the repository.

## CI time baseline

Measured from the 15 green `push` runs of `.github/workflows/check.yml` on `main` named in `ci-baseline.json`:
`47241221999`, `47243689858`, `47250470002`, `47268323721`, `47307773742`, `47325350799`, `47434605606`, `47442938691`, `47454083855`, `47459646388`, `47460798318`, `47507023171`, `47512920009`, `47514599738`, `47515109003`.

### Overall duration

- **Elapsed time** (first job start to last job end): **7.8 min** median (range **6.9–12.2 min**).
- **Sum of all 26 jobs' time:** **97.8 min** median (range **90.2–124.2 min**).

### Jobs by trigger event

- **Draft pull request (10 jobs):** `Versions`, `Lint`, `Vulnerabilities`, `Unit / core`, `Unit / authserver`, `Unit / adminconsole`, `Unit / setup`, `Docs`, `Test app`, `E2E types`.
- **Ready pull request (25 jobs):** the 10 draft jobs plus the 3 `Unit / race` jobs (`internal`, `core`, `adminconsole`) and all 12 database matrix jobs (`Data`, `Integration (1/2)`, `Integration (2/2)` across `sqlite`, `mysql`, `postgres`, `mssql`).
- **Push to `main` (26 jobs):** the 25 ready-PR jobs plus `Build validation`. A `workflow_call` runs the 25 ready-PR jobs by default (`full: false`) or all 26 when `full: true` is passed.

### All 26 jobs: whole-job duration, test-step duration, and longest jobs by median

Sorted by whole-job median descending (so the top rows are the longest jobs by median). Test-step time is the duration of the job's test step (for `Docs`, the sum of `Site check tests`, `Docs server answers`, and `Docs in a browser`; `N/A` for the five check-only jobs). Longest jobs by median are reported here apart from which jobs finished last.

| Job | Whole job median (range) | Test step median (range) | Events |
|---|---:|---:|---|
| Integration (2/2) / mssql | 6.5 min (5.0–11.9) | 4.5 min (3.3–4.8) | Ready PR, push to `main` |
| Build validation | 6.5 min (4.8–7.0) | N/A | Push to `main` (and `workflow_call` with `full: true`) |
| Unit / race (internal) | 6.5 min (4.2–6.8) | 5.6 min (3.5–6.2) | Ready PR, push to `main` |
| Data / mssql | 6.2 min (5.0–11.1) | 4.3 min (3.5–5.1) | Ready PR, push to `main` |
| Integration (1/2) / mssql | 5.9 min (5.2–6.9) | 4.0 min (3.5–5.0) | Ready PR, push to `main` |
| Integration (1/2) / mysql | 5.7 min (4.5–9.4) | 4.2 min (3.3–4.7) | Ready PR, push to `main` |
| Unit / authserver | 5.5 min (2.9–8.6) | 4.1 min (1.9–5.8) | Draft PR, ready PR, push to `main` |
| Integration (2/2) / mysql | 5.4 min (4.6–6.3) | 3.9 min (3.3–4.7) | Ready PR, push to `main` |
| Integration (1/2) / postgres | 4.9 min (3.9–5.3) | 3.7 min (2.9–4.1) | Ready PR, push to `main` |
| Data / mysql | 4.7 min (3.7–5.5) | 3.2 min (2.5–4.2) | Ready PR, push to `main` |
| Integration (1/2) / sqlite | 4.7 min (3.6–5.3) | 3.8 min (2.8–4.2) | Ready PR, push to `main` |
| Integration (2/2) / postgres | 4.7 min (3.8–5.3) | 3.4 min (2.7–4.0) | Ready PR, push to `main` |
| Integration (2/2) / sqlite | 4.5 min (3.8–8.6) | 3.6 min (2.8–4.5) | Ready PR, push to `main` |
| Unit / core | 4.1 min (2.4–6.2) | 3.3 min (1.6–4.3) | Draft PR, ready PR, push to `main` |
| Lint | 3.7 min (2.6–4.8) | N/A | Draft PR, ready PR, push to `main` |
| Unit / adminconsole | 3.3 min (1.6–4.3) | 2.7 min (0.7–3.8) | Draft PR, ready PR, push to `main` |
| Data / postgres | 3.1 min (2.3–3.6) | 2.0 min (1.4–2.5) | Ready PR, push to `main` |
| Unit / race (adminconsole) | 3.0 min (2.4–5.3) | 2.2 min (1.7–2.9) | Ready PR, push to `main` |
| Unit / race (core) | 3.0 min (2.7–3.5) | 2.4 min (1.8–2.9) | Ready PR, push to `main` |
| Docs | 2.4 min (2.0–2.6) | 0.8 min (0.7–0.9) | Draft PR, ready PR, push to `main` |
| Data / sqlite | 2.2 min (1.8–3.2) | 1.2 min (0.9–1.8) | Ready PR, push to `main` |
| Unit / setup | 0.8 min (0.6–1.2) | 0.6 min (0.5–0.8) | Draft PR, ready PR, push to `main` |
| Test app | 0.8 min (0.7–1.1) | 0.5 min (0.5–0.6) | Draft PR, ready PR, push to `main` |
| Vulnerabilities | 0.6 min (0.4–4.5) | N/A | Draft PR, ready PR, push to `main` |
| E2E types | 0.2 min (0.2–0.3) | N/A | Draft PR, ready PR, push to `main` |
| Versions | 0.2 min (0.1–0.3) | N/A | Draft PR, ready PR, push to `main` |

Per-step breakdown of the `Docs` job across the same 15 runs:

| `Docs` step | Median (range) |
|---|---:|
| Site check tests | 27 s (24–31 s) |
| Build the site and the docs image | 53 s (40–67 s) |
| Docs server answers | 4 s (3–5 s) |
| Docs in a browser | 18 s (14–19 s) |

### Jobs that finished last (reported apart from durations)

Across the 15 baseline runs, **8 distinct jobs** finished last (16 credits total; ties are credited to each tied job — run `47514599738` tied `Integration (1/2) / mssql` and `Build validation`). A full run on `main` schedules 26 jobs against GitHub Free's 20-concurrent-job cap, so a shorter job that waits longer to start (such as `Integration (2/2) / mysql` with a 46 s median start lag, or `Integration (1/2) / postgres` with 30 s) can finish last even with a shorter median duration than the top-median jobs:

| Job | Times finished last | Median whole-job duration | Median start lag | Runs |
|---|---:|---:|---:|---|
| Data / mssql | 3 | 6.2 min | 20 s | `47268323721`, `47307773742`, `47460798318` |
| Integration (2/2) / mssql | 3 | 6.5 min | 20 s | `47241221999`, `47250470002`, `47459646388` |
| Build validation | 2 | 6.5 min | 16 s | `47514599738`, `47515109003` |
| Integration (1/2) / mssql | 2 | 5.9 min | 17 s | `47243689858`, `47514599738` |
| Integration (2/2) / mysql | 2 | 5.4 min | 46 s | `47434605606`, `47454083855` |
| Unit / race (internal) | 2 | 6.5 min | 16 s | `47325350799`, `47442938691` |
| Integration (1/2) / postgres | 1 | 4.9 min | 30 s | `47507023171` |
| Unit / authserver | 1 | 5.5 min | 16 s | `47512920009` |

### Slowest individual tests

**Slowest Go tests** in run [`47515109003`](https://github.com/leodip/goiabada/actions/runs/47515109003) (top 15 from `ci-baseline.json`):

| Seconds | Test | Job |
|---:|---|---|
| 85.3 | `TestMigrationChain_EveryDownRestoresTheCatalog` | Data / mssql |
| 53.2 | `TestMigrationChain_EveryDownRestoresTheCatalog` | Data / postgres |
| 48.3 | `TestDerive_NoPairOfWorkedOutAndEnteredColorsFailsOverAllOfSRGB` | Unit / race (core) |
| 38.3 | `TestMain_MigrateFindsItsFlagsWhereverTheyAre` | Unit / race (internal) |
| 34.5 | `TestMigrationChain_EveryDownRestoresTheCatalog` | Data / mysql |
| 21.8 | `TestMain_TheDataKeyRotatesThroughOrdinaryRestarts` | Unit / race (internal) |
| 20.0 | `TestMain_AShutdownSignalDuringStartupStopsCleanly` | Unit / race (internal) |
| 17.8 | `TestSendEmail_ASlowButSteadyBodyIsNotCutByTheCommandLimit` | Unit / race (internal) |
| 16.5 | `TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds` | Data / postgres |
| 16.5 | `TestBackchannelLogout_AnAppThatFailsIsTriedAgain` | Integration (1/2) / mssql |
| 16.2 | `TestBackchannelLogout_AnAppThatFailsIsTriedAgain` | Integration (1/2) / postgres |
| 16.2 | `TestBackchannelLogout_AnAppThatFailsIsTriedAgain` | Integration (1/2) / sqlite |
| 15.9 | `TestBackchannelLogout_AnAppThatFailsIsTriedAgain` | Integration (1/2) / mysql |
| 15.7 | `TestMain_MetricsOffLeavesTheMetricsPortAlone` | Unit / race (internal) |
| 15.1 | `TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds` | Data / mysql |

**Slowest e2e tests** in the last whole passing gate run (#995, 2026-12-03; 31.5 min wall clock, 97 min total test time across workers, from the history comment):

| Seconds | Test |
|---:|---|
| 59.5 | [chromium] tests/admin-console/account/password-and-otp.spec.ts › a code used to sign in is refused at the next sign-in while still in its window, and a later one signs in |
| 52.3 | [chromium] tests/accessibility/axe.spec.ts › a user's account pages |
| 48.8 | [chromium] tests/accessibility/axe.spec.ts › the settings pages and the audit log |
| 45.7 | [system] tests/admin-console/refresh.system.ts › two tabs of one console session refreshing at once both stay signed in |
| 40.0 | [chromium] tests/accessibility/axe.spec.ts › the clients' pages |
| 39.5 | [chromium] tests/admin-console/account/delete-account.spec.ts › with two-factor authentication on, a deletion with a recovery code instead |
| 32.5 | [chromium] tests/mailpit.spec.ts › a wait whose reads Mailpit never answers ends after 30 seconds, saying its last read failed |
| 32.3 | [chromium] tests/admin-console/account/password-and-otp.spec.ts › the user enrols an authenticator, is asked for its code at sign-in, and turns it off |
| 31.8 | [chromium] tests/admin-console/account/password-and-otp.spec.ts › setting up an authenticator sends the user a notice that mentions its recovery codes, and turning it off sends another |
| 31.5 | [chromium] tests/mailpit.spec.ts › a search that lists the message only after the 30 seconds are up ends the wait without reading the message, saying so |
| 30.0 | [chromium] tests/mailpit.spec.ts › a wait that Mailpit answers without the message ends after 30 seconds, naming what Mailpit holds for the address |
| 30.0 | [chromium] tests/mailpit.spec.ts › no search starts once the 30 seconds are up, even when the one before answered with less than a pause left |
| 29.7 | [chromium] tests/rfc9700/refresh-token.spec.ts › an offline refresh token unused for longer than the client's idle timeout is refused (section 4.14.2 SHOULD) |
| 28.2 | [chromium] tests/admin-console/account/password-and-otp.spec.ts › a code from the next 30 seconds is refused with the clock message, on the account page and at sign-in |
| 25.0 | [chromium] tests/testapp/authorize-parameters.spec.ts › acr_values level 2 mandatory makes a user enrol an authenticator, and the tokens say a code was entered |

## Coverage baseline

Original nine-input `covdata` runs were measured at commit `9b071b781aa688d254d5ff864d2bc9a50b11db4a` (`9b071b781`), and the four zero-hit untested-package inventories (`untested-<tier>.coverprofile`, restoring `core/cmd/ownershipdump`'s 21 statements at `0.0%`) and corrected table are reproduced by the revised runner at commit `9982677d60d8a046ac610954acecfd09438b3cac` (`9982677d6`, whose non-test Go source files are identical to `b88190cb7` and `9b071b781`). Measured using `./run-tests.sh --cover` inside the dev container (`src/authserver`) in nine separate runs, merged into one statement-level record so each statement is counted once however many runs covered it.

Go's coverage tool measures statements in every mode and has no branch measure, so the audit uses the mutation baseline as separate evidence of how sensitive the tests are to changes in the code. A surviving mutant is not a missing branch: it is a change that the tests run against it passed—which may be a change to a computed value, or one that alters nothing a caller can observe—and saying which takes reading the mutant.

### Counting rules and inputs

- **One counting rule across tiers:** a statement is covered by a tier when any test of that tier ran it, in whichever package the test lives (for example, a `core` statement executed only by an `authserver` unit test counts as covered by the unit tiers; the integration tier merges the coverage server's record and the integration test binary's own record).
- **Nine separate runs merged, never averaged:** no single `./run-tests.sh` invocation produces this mix (`--db` applies to both data and integration, and `--type modules` excludes `setup`), so the baseline runs nine commands and merges their Go `covdata` directories with `go tool covdata merge` and `go tool covdata textfmt`, together with each unit tier's Go-produced zero-hit inventory (`untested-<tier>.coverprofile`) for executable packages with no test files (merged by statement block so each statement is counted once and a package's denominator stays intact if its last test disappears; percentages from separate runs are never added or averaged):
  - **Unit tiers (4 inputs):** `unit-internal/coverage/internal` (`--type internal --no-build --cover`), `unit-core/coverage/core` (`--type core --no-build --cover`), `unit-adminconsole/coverage/adminconsole` (`--type adminconsole --no-build --cover`), and `unit-setup/coverage/setup` (`--type setup --no-build --cover`), plus each run's `coverage/untested-<tier>.coverprofile`.
  - **Data tier (4 inputs, one per engine):** `data-sqlite/coverage/data-sqlite`, `data-mysql/coverage/data-mysql`, `data-postgres/coverage/data-postgres`, and `data-mssql/coverage/data-mssql` (`--type data --db <engine> --no-build --cover`).
  - **Integration tier (1 input):** `integration-sqlite/coverage/integration-sqlite` (`--type integration --db sqlite --cover`).
- **Reading the tables:** package paths omit the `github.com/leodip/goiabada/` module prefix. A dash (`—`) means that tier did not build or instrument the package (counted as 0 covered statements in module and overall totals); `0.0%` means the tier compiled or inventoried the package and executed zero statements in it (including zero-hit executable packages with no test files in that module, such as `core/cmd/ownershipdump`). Generated mocks and test-support packages are listed apart and excluded from module and overall totals, using the same classification as `run-tests.sh` (`/mocks$`, `*test`, `/testdata/`, `/testutil`, `core/guard`, `core/docsreader`, `authserver/internal/fake`).
- **Narrowed runs (`--cover --run`):** when later slices use `./run-tests.sh --cover --run '<pattern>'` to inspect what one test covers, the result also counts whatever the tier's shared setup (such as `TestMain` or the integration server's startup and `/health` readiness check) ran before any test was selected.
- **No coverage baseline for browser suites:** the Playwright e2e and rate-limits suites are browser suites rather than Go test tiers and receive no coverage baseline here.

### Totals by module

| Module | Packages | Statements | Unit | Data | Integration | All |
|---|---:|---:|---:|---:|---:|---:|
| `core` | 46 | 4,365 | 94.4% | 18.3% | 43.0% | 94.4% |
| `authserver` | 75 | 28,084 | 84.4% | 27.5% | 69.0% | 91.7% |
| `adminconsole` | 23 | 9,357 | 81.1% | — | — | 81.1% |
| `goiabada-setup` | 1 | 4,153 | 96.1% | — | — | 96.1% |
| **Total (excluding mocks and test-support)** | **145** | **45,959** | **85.7%** | **18.5%** | **46.3%** | **90.2%** |

### Core coverage (46 packages)

| Package | Statements | Unit | Data | Integration | All |
|---|---:|---:|---:|---:|---:|
| `core/adminpassword` | 16 | 100.0% | 62.5% | 62.5% | 100.0% |
| `core/baseurl` | 42 | 100.0% | 45.2% | 50.0% | 100.0% |
| `core/boundedread` | 6 | 100.0% | 0.0% | 66.7% | 100.0% |
| `core/brandkit` | 24 | 100.0% | 0.0% | 95.8% | 100.0% |
| `core/builtin` | 1 | 100.0% | 100.0% | 100.0% | 100.0% |
| `core/cmd/imagescanreport` | 305 | 94.1% | — | — | 94.1% |
| `core/cmd/ownershipdump` | 21 | 0.0% | — | — | 0.0% |
| `core/cmd/screenshotcheck` | 52 | 92.3% | — | — | 92.3% |
| `core/countries` | 17 | 94.1% | 64.7% | 88.2% | 94.1% |
| `core/countries/generate` | 179 | 76.0% | — | — | 76.0% |
| `core/dnslabel` | 11 | 100.0% | 63.6% | 63.6% | 100.0% |
| `core/emailaddress` | 56 | 100.0% | 57.1% | 71.4% | 100.0% |
| `core/errs` | 46 | 97.8% | 93.5% | 89.1% | 97.8% |
| `core/gender` | 4 | 100.0% | 50.0% | 75.0% | 100.0% |
| `core/hashutil` | 2 | 100.0% | 100.0% | 100.0% | 100.0% |
| `core/healthcheck` | 64 | 98.4% | 0.0% | 0.0% | 98.4% |
| `core/hostport` | 4 | 100.0% | 75.0% | 100.0% | 100.0% |
| `core/httpmw` | 232 | 99.1% | 0.0% | 62.5% | 99.1% |
| `core/httpmw/statuswriter` | 17 | 100.0% | 0.0% | 82.4% | 100.0% |
| `core/i18n` | 330 | 96.4% | 27.3% | 67.6% | 96.4% |
| `core/inputvalidation` | 18 | 100.0% | 27.8% | 94.4% | 100.0% |
| `core/internal/pinnedfetch` | 17 | 94.1% | — | — | 94.1% |
| `core/internal/refgraph` | 627 | 95.1% | — | 0.0% | 95.1% |
| `core/issuerlength` | 6 | 100.0% | 83.3% | 100.0% | 100.0% |
| `core/locales` | 7 | 100.0% | 57.1% | 85.7% | 100.0% |
| `core/localzone` | 26 | 92.3% | 11.5% | 11.5% | 92.3% |
| `core/logging` | 195 | 99.0% | 11.8% | 63.6% | 99.0% |
| `core/loopback` | 28 | 100.0% | 60.7% | 82.1% | 100.0% |
| `core/metrics` | 268 | 99.3% | 42.9% | 86.9% | 99.3% |
| `core/oauth` | 128 | 98.4% | 46.1% | 73.4% | 98.4% |
| `core/palette` | 220 | 99.5% | 3.6% | 79.5% | 99.5% |
| `core/passwordblocklist` | 20 | 100.0% | 100.0% | 100.0% | 100.0% |
| `core/passwordblocklist/generate` | 106 | 74.5% | — | — | 74.5% |
| `core/passwordrules` | 15 | 100.0% | 0.0% | 53.3% | 100.0% |
| `core/personname` | 27 | 100.0% | 85.2% | 88.9% | 100.0% |
| `core/phonecountries` | 15 | 100.0% | 80.0% | 100.0% | 100.0% |
| `core/pkgload` | 167 | 92.8% | — | 0.0% | 92.8% |
| `core/requestid` | 14 | 85.7% | 21.4% | 85.7% | 85.7% |
| `core/rfc3986` | 177 | 98.3% | 34.5% | 61.0% | 98.3% |
| `core/routing` | 176 | 97.2% | 0.0% | 83.5% | 97.2% |
| `core/securerandom` | 23 | 100.0% | 87.0% | 87.0% | 100.0% |
| `core/sessionstore` | 464 | 93.8% | 40.1% | 57.8% | 93.8% |
| `core/sourceroot` | 14 | 100.0% | 71.4% | 0.0% | 100.0% |
| `core/stylingcontract` | 23 | 100.0% | 0.0% | 34.8% | 100.0% |
| `core/timezones` | 12 | 100.0% | 33.3% | 91.7% | 100.0% |
| `core/timezones/generate` | 143 | 84.6% | — | — | 84.6% |
| **Total** | **4,365** | **94.4%** | **18.3%** | **43.0%** | **94.4%** |

### Auth server coverage (75 packages)

| Package | Statements | Unit | Data | Integration | All |
|---|---:|---:|---:|---:|---:|
| `authserver/cmd/droptestdb` | 22 | 54.5% | — | — | 54.5% |
| `authserver/cmd/goiabada-authserver` | 674 | 90.7% | 13.4% | 16.2% | 91.1% |
| `authserver/cmd/schemadump` | 116 | 15.5% | — | — | 15.5% |
| `authserver/internal/accountnotice` | 42 | 92.9% | 2.4% | 81.0% | 92.9% |
| `authserver/internal/accountvalidation` | 235 | 99.6% | 15.7% | 75.3% | 99.6% |
| `authserver/internal/afterresponse` | 52 | 100.0% | 0.0% | 76.9% | 100.0% |
| `authserver/internal/apimapping` | 389 | 99.0% | 16.2% | 93.1% | 99.5% |
| `authserver/internal/apiresponse` | 26 | 92.3% | 80.8% | 50.0% | 92.3% |
| `authserver/internal/audit` | 36 | 100.0% | 0.0% | 77.8% | 100.0% |
| `authserver/internal/authflow` | 1,276 | 98.4% | 0.0% | 83.7% | 99.1% |
| `authserver/internal/backchannel` | 149 | 95.3% | 6.0% | 77.2% | 97.3% |
| `authserver/internal/bootstrap` | 169 | 85.2% | 54.4% | 47.3% | 85.2% |
| `authserver/internal/brandasset` | 51 | 100.0% | 0.0% | 80.4% | 100.0% |
| `authserver/internal/brandthemes` | 129 | 96.9% | 11.6% | 90.7% | 96.9% |
| `authserver/internal/ceremony` | 331 | 98.5% | 24.5% | 84.3% | 98.8% |
| `authserver/internal/cleanup` | 163 | 92.0% | 0.0% | 65.6% | 95.7% |
| `authserver/internal/clientauth` | 43 | 100.0% | 0.0% | 93.0% | 100.0% |
| `authserver/internal/config` | 414 | 99.0% | 41.3% | 40.3% | 99.0% |
| `authserver/internal/customcss` | 264 | 89.4% | 0.0% | 57.2% | 89.4% |
| `authserver/internal/data` | 30 | 100.0% | 90.0% | 33.3% | 100.0% |
| `authserver/internal/data/commondb` | 3,376 | 59.3% | 84.9% | 64.0% | 85.8% |
| `authserver/internal/data/datafactory` | 169 | 94.7% | 89.3% | 36.1% | 99.4% |
| `authserver/internal/data/migrator` | 419 | 72.8% | 77.6% | 34.4% | 89.5% |
| `authserver/internal/data/mssqldb` | 139 | 44.6% | 87.1% | 0.0% | 89.2% |
| `authserver/internal/data/mysqldb` | 102 | 74.5% | 83.3% | 0.0% | 91.2% |
| `authserver/internal/data/postgresdb` | 129 | 47.3% | 83.7% | 0.0% | 87.6% |
| `authserver/internal/data/schemadump` | 488 | 71.5% | 83.8% | — | 90.6% |
| `authserver/internal/data/sqlitedb` | 89 | 86.5% | 77.5% | 66.3% | 86.5% |
| `authserver/internal/dpop` | 369 | 93.5% | 0.0% | 58.5% | 93.5% |
| `authserver/internal/emaildelivery` | 501 | 94.8% | 1.0% | 60.7% | 94.8% |
| `authserver/internal/emaillinks` | 74 | 97.3% | 2.7% | 81.1% | 97.3% |
| `authserver/internal/emailtemplate` | 357 | 95.0% | 1.1% | 76.5% | 95.0% |
| `authserver/internal/encryption` | 62 | 91.9% | 77.4% | 61.3% | 91.9% |
| `authserver/internal/handlers` | 2,078 | 96.0% | 5.4% | 78.4% | 96.9% |
| `authserver/internal/handlers/accounthandlers` | 697 | 88.8% | 0.0% | 71.4% | 88.8% |
| `authserver/internal/handlers/apihandlers` | 7,930 | 77.3% | 10.9% | 77.0% | 87.3% |
| `authserver/internal/idtokenhint` | 114 | 93.9% | 0.0% | 71.1% | 93.9% |
| `authserver/internal/imageupload` | 99 | 92.9% | 0.0% | 47.5% | 92.9% |
| `authserver/internal/introspectionmetrics` | 2 | 100.0% | 0.0% | 100.0% | 100.0% |
| `authserver/internal/issuance` | 619 | 95.0% | 79.2% | 85.9% | 95.2% |
| `authserver/internal/legaldocuments` | 120 | 100.0% | 0.0% | 86.7% | 100.0% |
| `authserver/internal/legalmarkdown` | 56 | 89.3% | 0.0% | 76.8% | 89.3% |
| `authserver/internal/liveness` | 286 | 97.9% | 21.3% | 73.8% | 97.9% |
| `authserver/internal/middleware` | 873 | 97.6% | 2.3% | 71.1% | 97.7% |
| `authserver/internal/oidc` | 80 | 95.0% | 20.0% | 90.0% | 95.0% |
| `authserver/internal/otp` | 117 | 98.3% | 35.0% | 76.1% | 98.3% |
| `authserver/internal/otpcredential` | 197 | 92.9% | 57.9% | 79.2% | 92.9% |
| `authserver/internal/parkedrequest` | 40 | 97.5% | 75.0% | 77.5% | 97.5% |
| `authserver/internal/passwordhash` | 16 | 100.0% | 62.5% | 87.5% | 100.0% |
| `authserver/internal/permissions` | 100 | 100.0% | 0.0% | 80.0% | 100.0% |
| `authserver/internal/poolmetrics` | 12 | 100.0% | 100.0% | 100.0% | 100.0% |
| `authserver/internal/protocolvalidation` | 538 | 97.4% | 0.2% | 90.3% | 97.4% |
| `authserver/internal/ratelimit` | 166 | 98.8% | 34.3% | 63.3% | 98.8% |
| `authserver/internal/record` | 155 | 95.5% | 50.3% | 89.0% | 96.8% |
| `authserver/internal/recovery` | 234 | 87.2% | 88.5% | 30.3% | 91.0% |
| `authserver/internal/render` | 324 | 95.4% | 0.9% | 79.3% | 95.4% |
| `authserver/internal/reqctx` | 54 | 100.0% | 18.5% | 96.3% | 100.0% |
| `authserver/internal/revocation` | 475 | 95.2% | 72.0% | 79.6% | 95.8% |
| `authserver/internal/revocationmetrics` | 2 | 100.0% | 0.0% | 100.0% | 100.0% |
| `authserver/internal/rsakey` | 24 | 83.3% | 75.0% | 75.0% | 83.3% |
| `authserver/internal/server` | 520 | 98.3% | 0.0% | 84.6% | 98.3% |
| `authserver/internal/sessionbackend` | 96 | 97.9% | 38.5% | 75.0% | 97.9% |
| `authserver/internal/signingkeys` | 124 | 98.4% | 50.8% | 80.6% | 99.2% |
| `authserver/internal/tokenmetrics` | 16 | 100.0% | 0.0% | 93.8% | 100.0% |
| `authserver/internal/turnstile` | 120 | 96.7% | 0.0% | 65.8% | 96.7% |
| `authserver/internal/typedcode` | 12 | 100.0% | 50.0% | 100.0% | 100.0% |
| `authserver/internal/urlmatch` | 201 | 98.0% | 56.2% | 77.1% | 98.0% |
| `authserver/internal/useragent` | 223 | 98.7% | 1.8% | 18.8% | 98.7% |
| `authserver/internal/userclaims` | 103 | 100.0% | 32.0% | 71.8% | 100.0% |
| `authserver/internal/userconsent` | 28 | 100.0% | 60.7% | 89.3% | 100.0% |
| `authserver/internal/usercreation` | 42 | 90.5% | 0.0% | 73.8% | 90.5% |
| `authserver/internal/userexport` | 82 | 97.6% | 0.0% | 91.5% | 97.6% |
| `authserver/internal/usersession` | 200 | 97.0% | 67.5% | 80.5% | 97.0% |
| `authserver/internal/uuid` | 15 | 100.0% | 100.0% | 100.0% | 100.0% |
| `authserver/web` | 9 | 55.6% | 22.2% | 55.6% | 55.6% |
| **Total** | **28,084** | **84.4%** | **27.5%** | **69.0%** | **91.7%** |

### Admin console coverage (23 packages)

| Package | Statements | Unit | Data | Integration | All |
|---|---:|---:|---:|---:|---:|
| `adminconsole/cmd/goiabada-adminconsole` | 144 | 90.3% | — | — | 90.3% |
| `adminconsole/internal/apiclient` | 582 | 97.9% | — | — | 97.9% |
| `adminconsole/internal/config` | 149 | 100.0% | — | — | 100.0% |
| `adminconsole/internal/handlers` | 182 | 95.6% | — | — | 95.6% |
| `adminconsole/internal/handlers/accounthandlers` | 810 | 83.3% | — | — | 83.3% |
| `adminconsole/internal/handlers/adminclienthandlers` | 1,263 | 69.8% | — | — | 69.8% |
| `adminconsole/internal/handlers/admingrouphandlers` | 614 | 65.3% | — | — | 65.3% |
| `adminconsole/internal/handlers/adminlegaldocumenthandlers` | 317 | 77.9% | — | — | 77.9% |
| `adminconsole/internal/handlers/adminresourcehandlers` | 763 | 72.9% | — | — | 72.9% |
| `adminconsole/internal/handlers/adminsettingshandlers` | 1,375 | 82.7% | — | — | 82.7% |
| `adminconsole/internal/handlers/adminuserhandlers` | 1,290 | 66.5% | — | — | 66.5% |
| `adminconsole/internal/middleware` | 241 | 97.5% | — | — | 97.5% |
| `adminconsole/internal/noredirect` | 21 | 100.0% | — | — | 100.0% |
| `adminconsole/internal/oauthclient` | 381 | 99.7% | — | — | 99.7% |
| `adminconsole/internal/pagination` | 52 | 100.0% | — | — | 100.0% |
| `adminconsole/internal/publicsettings` | 58 | 98.3% | — | — | 98.3% |
| `adminconsole/internal/render` | 567 | 94.7% | — | — | 94.7% |
| `adminconsole/internal/reqctx` | 9 | 100.0% | — | — | 100.0% |
| `adminconsole/internal/server` | 423 | 97.6% | — | — | 97.6% |
| `adminconsole/internal/sessionbackend` | 79 | 92.4% | — | — | 92.4% |
| `adminconsole/internal/sessionkeys` | 3 | 100.0% | — | — | 100.0% |
| `adminconsole/internal/upstreammetrics` | 26 | 100.0% | — | — | 100.0% |
| `adminconsole/web` | 8 | 50.0% | — | — | 50.0% |
| **Total** | **9,357** | **81.1%** | **—** | **—** | **81.1%** |

### Setup wizard coverage (1 package)

| Package | Statements | Unit | Data | Integration | All |
|---|---:|---:|---:|---:|---:|
| `goiabada-setup` | 4,153 | 96.1% | — | — | 96.1% |
| **Total** | **4,153** | **96.1%** | **—** | **—** | **96.1%** |

### Generated mocks and test-support packages (23 packages, excluded from totals)

Listed apart and excluded from the module and overall totals above (17,463 statements across 23 packages).

| Package | Statements | Unit | Data | Integration | All |
|---|---:|---:|---:|---:|---:|
| `adminconsole/internal/handlers/mocks` | 114 | 20.2% | — | — | 20.2% |
| `adminconsole/internal/handlertest` | 77 | 98.7% | — | — | 98.7% |
| `adminconsole/internal/middleware/mocks` | 153 | 32.7% | — | — | 32.7% |
| `adminconsole/internal/oauthclient/oauthclienttest` | 57 | 94.7% | — | — | 94.7% |
| `authserver/internal/data/mocks` | 10,151 | 26.7% | — | — | 26.7% |
| `authserver/internal/data/sqlitedb/sqlitedbtest` | 35 | 71.4% | — | — | 71.4% |
| `authserver/internal/data/tlstest` | 72 | 98.6% | — | — | 98.6% |
| `authserver/internal/dpop/dpoptest` | 50 | 84.0% | — | 84.0% | 84.0% |
| `authserver/internal/fake` | 53 | 92.5% | 84.9% | 66.0% | 92.5% |
| `authserver/internal/handlers/accounthandlers/mocks` | 186 | 50.5% | — | — | 50.5% |
| `authserver/internal/handlers/mocks` | 1,218 | 35.1% | 0.9% | — | 35.1% |
| `authserver/internal/middleware/mocks` | 42 | 26.2% | — | — | 26.2% |
| `authserver/internal/otp/otptest` | 42 | 90.5% | 69.0% | 78.6% | 90.5% |
| `authserver/internal/passwordhash/testdata/costprobe` | 13 | 53.8% | — | — | 53.8% |
| `authserver/internal/protocolvalidation/mocks` | 83 | 47.0% | — | — | 47.0% |
| `authserver/internal/testutil/mailpit` | 64 | 96.9% | — | 34.4% | 96.9% |
| `authserver/internal/uuid/uuidtest` | 11 | 100.0% | — | — | 100.0% |
| `core/docsreader` | 129 | 100.0% | — | 0.0% | 100.0% |
| `core/guard` | 4,722 | 94.1% | — | 0.0% | 94.1% |
| `core/hostport/hostporttest` | 6 | 83.3% | — | 83.3% | 83.3% |
| `core/logging/logtest` | 62 | 93.5% | 66.1% | — | 93.5% |
| `core/sessionstore/mocks` | 64 | 40.6% | — | — | 40.6% |
| `core/sessionstore/sessiontest` | 59 | 100.0% | 0.0% | — | 100.0% |

### Packages with zero executable statements (7 packages)

Seven packages reported by `go list ./...` across the four modules contain no executable non-test Go statements and therefore have no rows in the coverage tables above:

- `adminconsole/internal/renderintegration` (`doc.go` only), `authserver/internal/errcode` (constants only), `authserver/internal/sessionkeys` (constants only), `authserver/tests/data` (test-only), `authserver/tests/integration` (test-only), `core/api` (types and constants only), and `core/buildinfo` (package variables only).

`core/cmd/ownershipdump` (`src/core/cmd/ownershipdump/main.go`, 21 executable statements) has no `*_test.go` files and is exercised by `./run-tests.sh --type lint` rather than the Go test tiers; it is included in the Core coverage table at `0.0%` via the runner's Go-produced zero-hit inventory (`untested-core.coverprofile`).

### Tests whose started programs wrote no coverage record

Under `--cover`, `run-tests.sh` passes `GOFLAGS` (`-cover -coverpkg=...`) and `GOCOVERDIR` into each test process so programs a test builds and starts record coverage when they exit normally. Four groups of separately built or `main()`-re-exec'd programs **did** write records into this baseline:

- `TestMigrationLock_MigrateToInterruptedAtThePreCreateLeavesTheDatabaseUnchanged` (`src/authserver/tests/data/migration_lock_precreate_wait_test.go`), which builds and runs `cmd/goiabada-authserver migrate to` on PostgreSQL and SQL Server and stops it cleanly with `SIGINT` (contributing the `13.4%` data-tier coverage of `authserver/cmd/goiabada-authserver`).
- `TestCostOutsideGoTest` (`src/authserver/internal/passwordhash/passwordhash_test.go`), which runs `./testdata/costprobe` via `go run`.
- `TestScreenshotsCommand_*` (`src/core/guard/screenshots_command_test.go`), which builds and runs `core/cmd/screenshotcheck` via `e2e/screenshots.sh`.
- The `os.Args[0]` re-exec helpers in `src/authserver/cmd/goiabada-authserver` and `src/adminconsole/cmd/goiabada-adminconsole` that invoke `main()` before `m.Run()`, forward `GOCOVERDIR` (decision D1), and exit normally (including on `SIGTERM` or `SIGINT`).

The following tests start a Go child process whose execution wrote **no** coverage record, so statements executed solely inside those child processes are not counted:

| Test | File | Started program | Why no record was written |
|---|---|---|---|
| `TestStartMainChild_ReapsAChildTheTestLeavesBeforeWaiting` (`leaves while the child serves`) | `src/authserver/cmd/goiabada-authserver/main_metrics_test.go` | Re-execs `os.Args[0]` running `main()` | Subtest exits early via `t.SkipNow()` while the child is serving; `t.Cleanup` terminates the child with `cmd.Process.Kill()` (`SIGKILL`), bypassing Go's coverage exit hook |
| `TestNew_CrashesIrrecoverablyOnReaderFailure` | `src/authserver/internal/uuid/uuidutil_test.go` | Re-execs `os.Args[0]` with `-test.run=...` | Child intentionally terminates via runtime fatal (`crypto/rand: failed to read random data`) before any exit hook runs, and `-test.gocoverdir` is not passed |
| `TestString_CrashesIrrecoverablyOnReaderFailure` | `src/core/securerandom/securerandom_test.go` | Re-execs `os.Args[0]` with `-test.run=...` | Child intentionally terminates via runtime fatal (`crypto/rand: failed to read random data`) before any exit hook runs, and `-test.gocoverdir` is not passed |
| `TestInternalCAFile_AppendsTheNamedCAToTheSystemRoots` | `src/adminconsole/cmd/goiabada-adminconsole/internal_ca_test.go` | Re-execs `os.Args[0]` with `-test.run=^TestInternalCAFile_KeepsTheSystemRootsBesideTheNamedCA$` | Re-exec'd `go test` binary enters `testing.M.Run()` without `-test.gocoverdir`, so Go's test harness emits no counter file for the child |
| `TestInternalBaseURL_HTTPS_ReachesATrustedAuthServerAndRefusesAnUntrustedOne` | `src/adminconsole/cmd/goiabada-adminconsole/internal_https_test.go` | Re-execs `os.Args[0]` with `-test.run=^TestInternalBaseURL_HTTPS_TrustsWhatTheSystemRootsTrust$` | Re-exec'd `go test` binary enters `testing.M.Run()` without `-test.gocoverdir`, so Go's test harness emits no counter file for the child |
| `TestStoredTokenResponse_APreviousBinaryReadsWhatItWrites` | `src/adminconsole/internal/sessionkeys/token_response_test.go` | Re-execs `os.Args[0]` with `-test.run=^TestStoredTokenResponse_PreviousBinaryChild$` | Re-exec'd `go test` binary enters `testing.M.Run()` without `-test.gocoverdir`, so Go's test harness emits no counter file for the child |
| `TestScreenshotsCommand_LeavesNoCheckerBehind` | `src/core/guard/screenshots_command_test.go` | Re-execs `os.Args[0]` with `-test.run=^TestScreenshotsCommand_WritesEveryImageTheCaptureLists$` | Re-exec'd `go test` binary enters `testing.M.Run()` without `-test.gocoverdir` (the `screenshotcheck` binary built and run inside that child does still write its own record via inherited `GOFLAGS`/`GOCOVERDIR`) |

Note on root runs: `TestReadonlyDatabasePage_QuotesWhatAStartAnswers` (`src/authserver/internal/data/datafactory/troubleshooting_docs_test.go` / `unprivileged_unix_test.go`) ran in-process and was recorded in this baseline because the dev container executes tests as the non-root `vscode` user (`os.Geteuid() != 0`). If rerun as `root`, it copies and re-execs the test binary as `nobody` (uid 65534) without `-test.gocoverdir` (and without write permission to a `0755` `GOCOVERDIR`), so that child would write no record under a root run.

## Mutation baseline (`go-mutesting`)

Measured at commit `258732e23fe628e20067c6f5b4f8ef3f3f08bb64` (`258732e23`, whose target packages' source and test files are identical to `b88190cb7`) using `github.com/avito-tech/go-mutesting/cmd/go-mutesting@v0.0.0-20261002081621-9ce5f731e321` with all 15 default mutators (`arithmetic/{assign_invert,assignment,base,bitwise}`, `branch/{case,else,if}`, `expression/{comparison,remove}`, `loop/{break,condition,range_break}`, `numbers/{decrementer,incrementer}`, `statement/remove`).

The tool was installed temporarily into a scratch `GOBIN` inside the dev container for this measurement; it is not added to the dev container image, `src/authserver/versions.yaml`, or CI. Because `go-mutesting` modifies source files in place, every target ran on its own clean copy of the repository under `/tmp` inside the dev container, never in the worktree.

Per-mutant results for all **4,524** unique generated mutants are recorded in [go-mutesting-baseline.csv](test-audit/go-mutesting-baseline.csv) (`target,file,checksum,hunk,outcome`). The **186** duplicate mutants discarded by `go-mutesting` are counted per target in the table below and are not rows in the CSV.

### Targets and narrowing

Each mutant ran against its own package's unit tests (`go test -count=1 -failfast -timeout <T>s <pkg>`). Every package's `--exec-timeout` was set well above its baseline `go test -count=1` duration and above the tool's `10 s` default: `30 s` for packages under 2 s and `60 s` for slower packages (`protocolvalidation`, `issuance`, and the `handlers` endpoint targets).

- **Full-package targets (16):** all 16 full packages (`core/{rfc3986,oauth,sessionstore}`, `authserver/internal/{urlmatch,protocolvalidation,issuance,dpop,usersession,permissions,revocation,ratelimit,accountvalidation,encryption,backchannel}`, `adminconsole/internal/{oauthclient,middleware}`) finished within 30 minutes on their own (`16 s` to `21.7 min`), so none of the 16 packages was narrowed to named files. Passing a package directory to `go-mutesting` mutates only that package's non-test `.go` files and does not recurse into subpackages (such as `core/sessionstore/{mocks,sessiontest}` or `authserver/internal/dpop/dpoptest`).
- **Named-file targets in `authserver/internal/handlers` (2):** scoped to the token and authorize endpoints' own handler files rather than the whole 48-file package (shared multi-endpoint helpers such as `client_authentication.go` and `authorization_response.go` are outside these two targets):
  - `authserver/internal/handlers (token)` (6 files): `src/authserver/internal/handlers/handler_token.go`, `handler_token_authorization_code.go`, `handler_token_client_credentials.go`, `handler_token_password.go`, `handler_token_refresh_token.go`, `token_dpop.go`.
  - `authserver/internal/handlers (authorize)` (2 files): `src/authserver/internal/handlers/handler_authorize.go`, `handler_authorize_post.go`.
- **Browser suites and future comparisons:** the Playwright e2e and rate-limits suites receive no mutation baseline. When product work changes a target file before #1058, #1058 compares that file by its counts rather than mutant by mutant.

### Outcome classification and raw tool summaries

`go-mutesting`'s own words are inverted (`PASS` means the tool counted the mutant as killed; `FAIL` means the mutant survived). Under Go 1.27 (`go1.27.4`), `go test` exits `1` for test failures, compilation errors, and test timeouts alike, whereas `go-mutesting` treats only exit `2` as `SKIP`. Its raw `PASS` count therefore bundles failing tests, non-compiling mutants, and timeouts together and always reports `0 skipped`.

To separate genuine test protection from build errors, timeouts, and harness failures, each target runs with a custom `--exec` wrapper (`exec-classify.sh`, reproduced below) that runs `go test -json`, returns `go-mutesting`'s standard exit codes (preserving the tool's raw summary verbatim), and classifies every mutant from structured test events and exit status (preserving diagnostic `evidence` in JSONL for every non-surviving outcome):

- **`caught`:** `go test -json` recorded a test-level failure (`Action == "fail"` with a non-empty `Test`) or a non-timeout runtime `panic:` / `fatal error:` attributable to a running test. **Only `caught` counts as protection.**
- **`did not build`:** `go test -json` exited non-zero with a package compilation failure (`build-fail` / `FailedBuild` / `FAIL <pkg> [build failed]`) and not `[setup failed]`.
- **`timed out`:** `go test` printed `panic: test timed out after ` or exceeded the outer wall-clock limit (`TIMEOUT + 30 s`, exit `124` or `137`).
- **`surviving`:** `go test` exited `0` (the package's unit tests passed). A surviving mutant is not a missing branch: it is a change that passed the package's unit tests, which may be a change to a computed value or an equivalent mutation that alters nothing a caller can observe; deciding which requires reading the mutant.
- **`run failed`:** any other non-zero exit (including `[setup failed]`, `TestMain` or harness exits before any test fails, or dependency/environment errors), with diagnostic evidence preserved in JSONL (`0` across all 4,524 unique mutants; none of the 18 target packages defines `TestMain` or `init()`).

### Results by target

`Caught / buildable` is `caught / (unique - did not build)`. Neither `did not build` nor `timed out` is credited as caught.

| Target | Pkg `go test` | Timeout | Tool raw summary (P/F/D/S) | Unique | Caught | Did not build | Timed out | Surviving | Run failed | Duplicates | Caught / buildable |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `core/rfc3986` | 0.004 s | 30 s | 302P / 64F / 0D / 0S (82.5%) | 366 | 263 | 33 | 6 | 64 | 0 | 0 | 79.0% |
| `core/oauth` | 0.007 s | 30 s | 143P / 14F / 4D / 0S (91.1%) | 157 | 134 | 9 | 0 | 14 | 0 | 4 | 90.5% |
| `core/sessionstore` | 0.033 s | 30 s | 226P / 89F / 4D / 0S (71.7%) | 315 | 200 | 26 | 0 | 89 | 0 | 4 | 69.2% |
| `authserver/internal/urlmatch` | 0.007 s | 30 s | 264P / 91F / 13D / 0S (74.4%) | 355 | 233 | 31 | 0 | 91 | 0 | 13 | 71.9% |
| `authserver/internal/protocolvalidation` | 3.557 s | 60 s | 441P / 49F / 22D / 0S (90.0%) | 490 | 382 | 59 | 0 | 49 | 0 | 22 | 88.6% |
| `authserver/internal/issuance` | 2.934 s | 60 s | 361P / 94F / 33D / 0S (79.3%) | 455 | 306 | 55 | 0 | 94 | 0 | 33 | 76.5% |
| `authserver/internal/dpop` | 1.004 s | 30 s | 363P / 199F / 18D / 0S (64.6%) | 562 | 284 | 68 | 11 | 199 | 0 | 18 | 57.5% |
| `authserver/internal/usersession` | 0.028 s | 30 s | 134P / 26F / 11D / 0S (83.8%) | 160 | 115 | 19 | 0 | 26 | 0 | 11 | 81.6% |
| `authserver/internal/permissions` | 0.009 s | 30 s | 72P / 2F / 2D / 0S (97.3%) | 74 | 55 | 17 | 0 | 2 | 0 | 2 | 96.5% |
| `authserver/internal/revocation` | 0.027 s | 30 s | 233P / 73F / 12D / 0S (76.1%) | 306 | 198 | 35 | 0 | 73 | 0 | 12 | 73.1% |
| `authserver/internal/ratelimit` | 0.167 s | 30 s | 129P / 20F / 5D / 0S (86.6%) | 149 | 106 | 23 | 0 | 20 | 0 | 5 | 84.1% |
| `authserver/internal/accountvalidation` | 0.078 s | 30 s | 257P / 58F / 3D / 0S (81.6%) | 315 | 232 | 25 | 0 | 58 | 0 | 3 | 80.0% |
| `authserver/internal/encryption` | 0.003 s | 30 s | 30P / 10F / 0D / 0S (75.0%) | 40 | 28 | 2 | 0 | 10 | 0 | 0 | 73.7% |
| `authserver/internal/backchannel` | 1.351 s | 30 s | 94P / 46F / 8D / 0S (67.1%) | 140 | 66 | 27 | 1 | 46 | 0 | 8 | 58.4% |
| `authserver/internal/handlers (token)` | 8.329 s | 60 s | 114P / 11F / 14D / 0S (91.2%) | 125 | 103 | 11 | 0 | 11 | 0 | 14 | 90.4% |
| `authserver/internal/handlers (authorize)` | 8.329 s | 60 s | 52P / 7F / 15D / 0S (88.1%) | 59 | 47 | 5 | 0 | 7 | 0 | 15 | 87.0% |
| `adminconsole/internal/oauthclient` | 1.195 s | 30 s | 251P / 48F / 10D / 0S (83.9%) | 299 | 191 | 58 | 2 | 48 | 0 | 10 | 79.3% |
| `adminconsole/internal/middleware` | 0.657 s | 30 s | 138P / 19F / 12D / 0S (87.9%) | 157 | 100 | 36 | 2 | 19 | 0 | 12 | 82.6% |
| **Total (18 targets)** | — | — | **3,604P / 920F / 186D / 0S (79.7%)** | **4,524** | **3,043** | **539** | **22** | **920** | **0** | **186** | **76.4%** |

Notes on the classified outcomes:

- **Timed-out mutants (22):** every timeout was a genuine infinite loop or lock deadlock introduced by the mutation — 6 loop-index mutations (`i += 2` → `i -= 2` or `i = 2`) in `src/core/rfc3986/rfc3986.go`, 11 loop/slice-advance mutations in `src/authserver/internal/dpop/htu.go`, 1 `loop/break` insertion in `src/authserver/internal/backchannel/sender.go`, 2 removed mutex unlocks (`RUnlock`/`Unlock`) in `src/adminconsole/internal/oauthclient/token_parser_jwks.go`, and 2 refresh-lock/wait mutations in `src/adminconsole/internal/middleware/{middleware_jwt,refresh_lock}.go`.
- **Empty-hunk no-op mutants (7):** seven unique `branch/case` mutants across six targets (`src/core/oauth/jwt_structure.go`, `src/authserver/internal/accountvalidation/profile_validator.go`, `src/authserver/internal/backchannel/sender.go`, `src/authserver/internal/dpop/key.go`, `src/authserver/internal/protocolvalidation/{pkce,token_grant_refresh_token}.go`, `src/authserver/internal/ratelimit/store.go`) format to byte-for-byte identical Go source files, so their CSV `hunk` is empty and they survive as `go-mutesting` evaluates them.

## Cross-tier mutation baseline (15 hand-written changes)

Measured at commit `a5d0e1f460a78aa392b3872e894f4a80f975d667` (`a5d0e1f46`, whose non-test Go source files are identical to `b88190cb7`). Fifteen hand-written one-line changes — three in each of #1051's five areas — each still compile, stay `gofmt`-clean, sit on a path a request or stored row passes through, and are shared by all four database engines.

Each change ran apart with `placido mutate` against the unit tiers (`--type modules --no-build`, which covers `internal`, `core`, and `adminconsole`; the `setup` module imports none of `src/authserver`), the data tier on SQLite (`--type data --db sqlite --no-build`), and the integration tier on SQLite (`--type integration --db sqlite`) — 45 runs in total. A tier is credited with `Caught` only when its `run-tests.sh` log names a failing test (`^--- FAIL:`) with no build or formatting failure; `placido mutate` alone treats any non-zero exit as a kill. Zero build failures, zero formatting failures, and zero uncredited kills occurred across all 45 runs.

- **Summary across the 15 changes:** 15 / 15 caught by at least one tier — **Unit (`modules`):** 14 / 15; **Data (`sqlite`):** 7 / 15; **Integration (`sqlite`):** 13 / 15.
- **Breakdown by tier combination:** 6 caught by all three tiers (`M4`, `M5`, `M6`, `M13`, `M14`, `M15`); 7 caught by unit and integration (`M1`, `M2`, `M3`, `M7`, `M8`, `M10`, `M11`); 1 caught by data only (`M9`); 1 caught by unit only (`M12`).

| ID | Area | File and function | Original line | Changed line | Unit (`modules`) | Data (`sqlite`) | Integration (`sqlite`) |
|---|---|---|---|---|---|---|---|
| M1 | Authentication and authorization | `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` · `(*TokenValidator).validateAuthorizationCodeGrant` | `if codeEntity.CodeChallenge.String != codeChallenge {` | `if codeEntity.CodeChallenge.String == codeChallenge && false {` | Caught (`TestValidateTokenRequest_PKCE_PKCEUsed_WrongVerifier_Fails`) | Survived | Caught (`TestToken_AuthCode_InvalidCodeVerifier`) |
| M2 | Authentication and authorization | `src/authserver/internal/permissions/permission_checker.go` · `(*Checker).FilterOutScopesWhereUserIsNotAuthorized` | `if holder != nil && holdsPermission(holder, resolution.Permission.ID) {` | `if holder != nil {` | Caught (`TestFilterOutScopes_KeepsAuthorizedStripsUnauthorized`) | Survived | Caught (`TestPermissionRevokedOnConsentScreen_TokenLosesTheScope`) |
| M3 | Authentication and authorization | `src/authserver/internal/dpop/dpop.go` · `(*Checker).Check` | `if !hasATH \|\| subtle.ConstantTimeCompare([]byte(ath), []byte(want)) != 1 {` | `if !hasATH && subtle.ConstantTimeCompare([]byte(ath), []byte(want)) != 1 {` | Caught (`TestCheck_ATHMustHashTheAccessTokenWhenOneIsPresented`) | Survived | Caught (`TestDPoPResources_AProofForAnotherTokenOrByAnotherKeyIsRefused`) |
| M4 | Stored data | `src/authserver/internal/data/commondb/revoked_access_token.go` · `(*Database).IsAccessTokenRevoked` | `return !engineFoldedTheMatch(found, jti), nil` | `return engineFoldedTheMatch(found, jti), nil` | Caught (`TestGrantStatements_SendTheirStatementOnEveryEngine`) | Caught (`TestRecordAccessTokenRevoked`) | Caught (`TestRevoke_AClientCredentialsTokenIsRevokedByItsJTI`) |
| M5 | Stored data | `src/authserver/internal/data/commondb/user_session.go` · `(*Database).PromoteUserSessionGeneration` | `generation, time.Now().UTC(), userSessionID)` | `generation-1, time.Now().UTC(), userSessionID)` | Caught (`TestSessionStatements_SendTheirStatementOnEveryEngine`) | Caught (`TestPromoteUserSessionGeneration`) | Caught (`TestCredentialChange_SelfServicePreservesTheCallersSession`) |
| M6 | Stored data | `src/authserver/internal/data/commondb/code.go` · `(*Database).RevokeCodesBySessionIdentifier` | `true, time.Now().UTC(), sessionIdentifier, false)` | `false, time.Now().UTC(), sessionIdentifier, false)` | Caught (`TestGrantStatements_SendTheirStatementOnEveryEngine`) | Caught (`TestRevokeCodesBySessionIdentifier`) | Caught (`TestToken_Refresh_ChildOfATerminatedGrantIsBornRejected`) |
| M7 | Untrusted input | `src/authserver/internal/urlmatch/redirect_uri.go` · `IsAbsoluteRedirectURI` | `if !u.IsAbs() \|\| strings.Contains(raw, "#") {` | `if !u.IsAbs() {` | Caught (`TestIsAbsoluteRedirectURI`) | Survived | Caught (`TestAPIClientRedirectURIsPut_DuplicateAndInvalidURLs`) |
| M8 | Untrusted input | `src/authserver/internal/protocolvalidation/repeated_parameters.go` · `RepeatedParameter` | `if len(values[name]) > 1 {` | `if len(values[name]) > 2 {` | Caught (`TestRepeatedParameter`) | Survived | Caught (`TestToken_RepeatedParameters`) |
| M9 | Untrusted input | `src/authserver/internal/data/commondb/user.go` · `escapeLikePattern` | `case likeEscapeChar, '%', '_', '[':` | `case likeEscapeChar, '_', '[':` | Survived | Caught (`TestSearchUsersPaginated`) | Survived |
| M10 | Formats other systems consume | `src/authserver/internal/issuance/claims.go` · `finishAccessToken` | `token.Header["typ"] = AccessTokenHeaderType` | `token.Header["typ"] = "JWT"` | Caught (`TestRFC9068_AuthorizationCodeGrant`) | Survived | Caught (`TestAccessTokenGrant_ConsentWithdrawnEndsItsAccessTokens`) |
| M11 | Formats other systems consume | `src/authserver/internal/issuance/claims.go` · `(*TokenIssuer).calculateAtHash` | `leftHalf := hash[:len(hash)/2] // Left-most half (16 bytes for SHA256)` | `leftHalf := hash[len(hash)/2:] // Left-most half (16 bytes for SHA256)` | Caught (`TestCalculateAtHash`) | Survived | Caught (`TestImplicitFlow_AtHashValidation`) |
| M12 | Formats other systems consume | `src/authserver/internal/handlers/handler_well_known_oidc_config.go` · `HandleWellKnownOIDCConfigGet` | `CodeChallengeMethodsSupported:             []string{"S256"},` | `CodeChallengeMethodsSupported:             []string{"plain"},` | Caught (`TestHandleWellKnownOIDCConfigGet`) | Survived | Survived |
| M13 | Concurrency | `src/authserver/internal/data/commondb/code.go` · `(*Database).MarkCodeAsUsed` | `return rowsAffected == 1, nil` | `return rowsAffected >= 0, nil` | Caught (`TestGrantStatements_SendTheirStatementOnEveryEngine`) | Caught (`TestRedeemBoundCode_ConcurrentRedemptionsHaveExactlyOneWinner`) | Caught (`TestToken_AuthCode_ConcurrentDoubleSpend_IssuesOnlyOnce`) |
| M14 | Concurrency | `src/authserver/internal/data/commondb/refresh_token.go` · `(*Database).MarkRefreshTokenAsRevoked` | `return rowsAffected == 1, nil` | `return rowsAffected >= 0, nil` | Caught (`TestRefreshTokenBinding_ConcurrentRotationsNeverLeaveAnUnboundTokenInABoundFamily`) | Caught (`TestRefreshRotation_ConcurrentRotationsKeepTheFamilysDPoPBinding`) | Caught (`TestToken_Refresh_ConcurrentDoubleSpend_IssuesOnlyOnce`) |
| M15 | Concurrency | `src/authserver/internal/data/commondb/dpop_proof.go` · `(*Database).RecordDPoPProof` | `return false, nil` | `return true, nil` | Caught (`TestTokenDPoP_OfSimultaneousRequestsWithOneProofExactlyOneSucceeds`) | Caught (`TestRecordDPoPProof_OfSimultaneousUsesOfOneProofExactlyOneIsRecorded`) | Caught (`TestDPoP_AReplayedProofIsRefused`) |

Notes on single-tier protections:

- **`M9` (`escapeLikePattern`, SQL `LIKE` `%` escaping):** caught only by the data tier (`TestSearchUsersPaginated`). Neither the `commondb` unit tests nor the integration tier failed when `%` stopped being escaped in user search.
- **`M12` (`HandleWellKnownOIDCConfigGet`, `code_challenge_methods_supported`):** caught only by the unit tier (`TestHandleWellKnownOIDCConfigGet`). No integration test failed when discovery advertised `plain` instead of `S256`.
- **`M1`–`M3`, `M7`–`M8`, `M10`–`M12` in the data tier:** the data tier (`src/authserver/tests/data`) exercises the data layer directly rather than the HTTP handlers, protocol validators, DPoP checker, or token issuer, so changes outside `internal/data` survive the data tier by design.

## Review decisions

Each audit slice records its verdicts, changes, and cross-tier observations under this section in whatever shape fits its size.

### Test app unit tests and Docs site plugin and consent tests (#1061)

Three suites that CI runs on every pull request were outside the scope of #1053–#1057 and #1049: the test app's unit tests (`e2e/testapp/test/dpop.test.mjs`, `e2e/testapp/test/logout-token.test.mjs`), the docs site's table-code-words plugin test (`site/plugins/table-code-words.test.mjs`), and the docs site's consent config test (`site/src/consent/config.test.mjs`) — 39 tests across 4 files at baseline. #1061 reviewed all three directly rather than expanding #1054, #1057, or #1049.

#### Method and summary

Each of the 39 baseline tests was read against #1051's criteria and tested against **91** one-at-a-time changes to the code under test (`e2e/testapp/src/lib/dpop.ts`, `e2e/testapp/src/lib/logout-token.ts`, `site/plugins/table-code-words.mjs`, and `site/src/consent/config.mjs`):

- **67** changes were caught by one test alone (listed in that test's row below).
- **12** changes were caught by several tests (not repeated per row, since they decide no single test's verdict).
- **12** changes were caught by no test (listed below with what became of each: **7** closed in #1061 and **5** recorded with no new unit test here).

All **39** baseline tests stay; none was removed or merged. **33** tests were each the sole test to catch at least one change. The other **6** stay for reasons noted in their verdict rows (five cover inputs no other test exercises — the accepted case, non-JWT input, wrong signing key, plain single-word case, and hyphenated prose left alone — and the sixth isolates build-time from callback tag loading when a tag loads too early); each suite runs in under half a second, so removing any of the six would save nothing. Four tests were renamed so their names state everything they check, and **2** tests were added to `e2e/testapp/test/logout-token.test.mjs`. No product code changed.

Two patterns #1051's criteria flag remain on purpose:

- The DPoP and logout-token refusal tests match a word of the refusal reason (`htu`, `typ`, `alg`, `iss`, and similar — part of it `jose`'s error wording) so that a token or proof refused for another reason than the one under test does not pass.
- The consent test pins the button words `"Accept"` and `"Reject"`, what the Privacy page states (the choice kept in the browser for 182 days), and the site's own 390-day setting (`33696000` seconds) for Google's cookies, which keeps them under the Privacy page's "up to 13 months".

#### Per-test verdicts

Test names below are the names left after #1061. The last column lists the 67 baseline changes caught by one test alone, plus notes on the 6 tests with no sole catch and the 2 tests added in #1061.

**Test app DPoP test (`e2e/testapp/test/dpop.test.mjs`, 16 tests):**

| Test | Verdict | Changes only this test caught |
|---|---|---|
| a proof for this request by the token's key is accepted, and answers the key's RFC 7638 thumbprint | Keep | None alone. The accepted case the refusals are measured against; its expected thumbprint is worked out by hand from RFC 7638 section 3 |
| htu is compared without its query or fragment, after normalizing the scheme, host and port | Keep | htu keeps its query and fragment |
| no proof, or two, is refused | Keep | a request with no proof is not refused for it; two proofs are accepted |
| a proof for another URL or another method is refused | Keep | htm is compared without regard to case; htu is not compared |
| a proof whose ath isn't this token's hash, or that has none, is refused | Keep | ath is not checked; a proof with no ath is accepted |
| a proof made more than 60 seconds before or after now is refused; one within is accepted | Keep | the window is 59 seconds; a proof from the future is accepted |
| a proof missing jti, htm, htu or iat, or whose jti is empty or not a string, is refused | Keep (gained empty/non-string `jti` cases; renamed) | jti is neither required nor checked |
| a proof of another type, or no type, is refused; application/dpop+jwt is the same type | Keep | the proof's typ is not checked |
| a proof signed by another key than its jwk, with a private jwk, or with no jwk is refused | Keep | a private key in the jwk header is accepted |
| a proof with a symmetric algorithm, or one off the list, is refused | Keep | HS256 joins the accepted algorithms |
| a proof that isn't a JWT is refused | Keep | None alone. The one case where what arrives is not a token at all: untrusted input must be answered 401, not crash |
| each proof is accepted once, until its iat window has passed | Keep | expired replay records are never swept; a replayed proof is accepted |
| two proofs with the same jti for different URLs are different proofs | Keep | the replay key is the jti alone; the replay record ends at iat |
| a bound token is accepted only with the DPoP scheme and a proof by its key (sections 7.1 and 7.2) | Keep | a bound token is accepted as Bearer; an unbound token is accepted with the DPoP scheme; a proof by another key than the token's is accepted; a binding refusal answers invalid_dpop_proof |
| the Authorization header names the Bearer or DPoP scheme, case-insensitively; anything else is no credentials | Keep | the scheme is read case-sensitively; any scheme is read as Bearer |
| every 401 and 403 names both schemes, Bearer first, with the error and any scope in the challenge of the scheme used | Keep (renamed) | the error goes in the other scheme's challenge; the challenge leaves the scope out; the DPoP challenge lists no algorithms; the DPoP challenge comes first |

**Test app logout-token test (`e2e/testapp/test/logout-token.test.mjs`, 9 tests before, 11 after):**

| Test | Verdict | Changes only this test caught |
|---|---|---|
| a token the auth server would send is accepted, with its claims | Keep | only the sub and sid are answered |
| a token naming the user alone, with no session, is accepted | Keep | a sid is required |
| a token signed with another key is refused | Keep | None alone. The one case of a token right in every claim and signed by the wrong key |
| a token signed with another algorithm than RS256 is refused | Added (#1061) | Closes the uncaught RS256 algorithm-list removal below |
| a token not typed logout+jwt is refused, an ID token's JWT and no typ included | Keep | the typ is not checked |
| a token from another issuer or for another client is refused | Keep | the issuer is not checked; the audience is not checked |
| an expired token, or one with no iat, exp or jti, is refused | Keep (gained missing-`exp` case; renamed) | iat, exp and jti are not required; jti is not required; iat is not required |
| a token without the logout event is refused | Keep | any events object passes; the events claim is not checked; the logout event may be any value |
| a token naming neither a user nor a session is refused | Keep | a token naming neither sub nor sid is accepted |
| a token whose sub or sid is not a string is refused | Added (#1061) | Closes the uncaught non-string `sub` and `sid` removals below |
| a token with a nonce, as an ID token has, is refused | Keep | a nonce is accepted |

**Docs site table-code-words plugin test (`site/plugins/table-code-words.test.mjs`, 6 tests):**

| Test | Verdict | Changes only this test caught |
|---|---|---|
| a hyphenated word of code in a cell is kept whole | Keep | None alone. The plain case; the multi-word test does not replace it: wrapping a word only when it stands beside others passes that test and fails this one |
| the spaces between words are left to break, and only the hyphenated words are wrapped | Keep | the spaces between words are dropped; every word is wrapped; the whole code text is one span |
| code in a cell with no hyphen, and text outside code, are untouched | Keep | None alone. The only test with hyphenated prose in a cell, which the plugin must leave alone |
| code nested in a link inside a cell is reached | Keep | only a cell's direct child is reached |
| a header cell is reached as a body cell is | Keep | header cells are skipped |
| code outside a table, and a code block, are untouched | Keep | every code element counts as in a cell |

**Docs site consent config test (`site/src/consent/config.test.mjs`, 8 tests):**

| Test | Verdict | Changes only this test caught |
|---|---|---|
| the choice is kept in localStorage for 182 days | Keep | the choice is kept in a cookie; the choice is kept for a year |
| a browser sending Global Privacy Control is treated as having refused | Keep | the mode is opt-out; Global Privacy Control is ignored |
| Analytics is the one category, off until the visitor accepts it | Keep | a second category is added |
| withdrawing clears every _ga cookie and reloads the page | Keep | _gid is not cleared; any cookie with _ga in its name is cleared; withdrawing does not reload the page; cookies are not cleared on withdrawal |
| building the configuration loads nothing from Google | Keep | None alone. Says where the fault is when the tag loads too early: the next test fails too, and cannot tell building from a callback |
| no callback but the Analytics accept callback loads Google's tag | Keep | another callback loads the tag too |
| accepting Analytics loads Google's tag once, with the minimum settings | Keep | the tag loads on every accept call; Google signals are allowed; ads personalization is allowed; the cookies last 400 days; the script is not async; the tag is loaded from another id; the js command is not queued |
| the prompt offers Accept and Reject and links the Privacy page, and Cookie settings gives the two equal weight | Keep (gained Cookie settings equal-weight assertion; renamed) | the prompt's buttons differ in weight; Reject is worded otherwise; the prompt does not link the Privacy page; the page cannot be used until a choice is made |

#### Uncaught changes (12) and outcomes

**Closed in #1061 (7):**

1. **Logout event URI misspelt (`e2e/testapp/src/lib/logout-token.ts`):** `logout-token.test.mjs` previously imported `logoutEvent` from the module under test. It now spells `http://schemas.openid.net/event/backchannel-logout` as a literal from OpenID Connect Back-Channel Logout 1.0 section 2.4; misspelling the constant in `logout-token.ts` fails the accepted-token tests.
2. **`exp` no longer required (`e2e/testapp/src/lib/logout-token.ts`):** Back-Channel Logout 1.0 section 2.4 makes `exp` REQUIRED and section 2.6 validates it as for an ID token. Added a missing-`exp` case to the expired/missing-claim test and renamed it to include `exp`.
3. **`sub` non-string check removed (`e2e/testapp/src/lib/logout-token.ts`):** Added a test refusing a token with a non-string `sub`.
4. **`sid` non-string check removed (`e2e/testapp/src/lib/logout-token.ts`):** Covered by the same new test refusing a token with a non-string `sid`.
5. **RS256 algorithm restriction removed (`e2e/testapp/src/lib/logout-token.ts`):** Section 2.6 validates `alg` as for an ID token. The suite's main key names `alg: "RS256"`, so `jose` refused a `PS256` token at key lookup even with `algorithms: ["RS256"]` removed. Added a test with its own key set holding a `PS256` key with no `alg` member, which refuses `PS256` today and fails if `algorithms: ["RS256"]` is dropped.
6. **Post-verification `jti` check removed (`e2e/testapp/src/lib/dpop.ts`):** RFC 9449 section 4.2 requires a unique `jti` string; `requiredClaims` checks presence alone. Added empty-string and numeric `jti` cases to the missing-claim test and renamed it accordingly.
7. **Cookie settings box equal-weight buttons turned off (`site/src/consent/config.mjs`):** Added an assertion that `guiOptions.preferencesModal.equalWeightButtons` is not `false` to the prompt test and renamed it to cover both boxes.

**Recorded with no new unit test here (5):**

8. **Asking `jose` (`requiredClaims`) to require the DPoP proof's claims (`e2e/testapp/src/lib/dpop.ts`):** The explicit checks after `jwtVerify` still refuse a proof missing `jti`, `htm`, `htu`, or `iat` with the same `401` status and `invalid_dpop_proof` error code; removing `requiredClaims` can change only the diagnostic `error_description` wording, which this review leaves unpinned.
9. **The exact list of ten algorithms `dpop.ts` accepts (`e2e/testapp/src/lib/dpop.ts`, e.g., dropping `RS512`):** RFC 9449 section 11.6 rules out `none` and shared-secret algorithms, which `dpop.test.mjs` holds, and leaves the asymmetric list to the implementation. The unit challenge test takes `algorithms` from `dpop.ts`, so it holds that the `WWW-Authenticate` header advertises what the API accepts rather than which ten names. `e2e/playwright/tests/testapp/protect-an-api.spec.ts` spells the ten names and compares the header, making it the only test that holds the list. Whether that check stays there or moves to the unit test is #1057's to decide.
10. **The `pre` guard for a code block inside a table cell (`site/plugins/table-code-words.mjs`):** A Markdown table cell cannot contain a code block, so the ordinary Markdown fixture's fenced code block has no `td` or `th` ancestor above its `pre`; removing the early `pre` return therefore still returns `false` and leaves the rendered HTML unchanged.
11. **Skipping code elements with no hyphen (`site/plugins/table-code-words.mjs`):** Rebuilding a hyphen-free code element produces identical HTML, with no visible effect.
12. **The Cookie settings box's button wording (`site/src/consent/config.mjs`):** UI copy that this review does not pin further in the unit test. `site/browser/site.spec.mjs` finds the Cookie settings dialog's `Accept`, `Reject`, and `Save` buttons by exact name, so it holds their wording.

#### Counts after #1061

- **Test app unit tests (`npm test` in `e2e/testapp/`):** **27** tests in 2 files (up from 25 at baseline: 16 in `dpop.test.mjs`, 11 in `logout-token.test.mjs`).
- **Docs site unit tests (`npm test` in `site/`):** **75** tests in 8 files (unchanged from baseline: 6 in `table-code-words.test.mjs`, 8 in `config.test.mjs`).

The baseline numbers in the [suite inventory](#suite-inventory), the [Docs breakdown](#docs-site-checks-and-tests-breakdown-ci-job-docs), and the [reproduction commands](#commands-to-reproduce-this-baseline) remain at their `b88190cb7` values for #1058's before-and-after comparison.

#### Observations for other slices (no change made here)

- **For #1057 (`e2e/playwright`):** `e2e/playwright/tests/testapp/protect-an-api.spec.ts` repeats, through the route and against the real auth server, DPoP refusals that `e2e/testapp/test/dpop.test.mjs` holds one by one (a bound token sent as `Bearer`, a missing proof, a proof for another URL or method, a wrong `ath`, a proof by another key, an unbound token sent with `DPoP`, and a replay). Its challenge assertion is the only test that holds the exact list of ten DPoP algorithms (uncaught change 9 above). No e2e spec sends the test app a logout token of its own making (`e2e/playwright/tests/testapp/backchannel-logout.spec.ts` drives only real auth-server sessions and disconnects), so every refusal of a logout token is held by `e2e/testapp/test/logout-token.test.mjs` alone.
- **For #1049 (`site/browser` and other docs checks):** `site/browser/site.spec.mjs` holds in a real browser rules that `site/src/consent/config.test.mjs` holds on the configuration object: nothing reaches Google before Accept, a browser sending Global Privacy Control gets no prompt and nothing from Google, the prompt's buttons carry their names (`Accept`, `Reject`), the tag loads from the site's tag id (`G-CYZXDTHNB1`), and withdrawing from Cookie settings removes the two cookies Google's tag stub sets (`_ga`, `_ga_CYZXDTHNB1`) and reloads the page. Among these consent checks, `site/browser/site.spec.mjs` alone checks the prompt's side-by-side button layout and geometry at 375 and 1280 pixels wide, and the Cookie settings dialog's button names (`Accept`, `Reject`, `Save`, uncaught change 12 above). `site/src/consent/config.test.mjs` alone holds: the 182-day `localStorage` retention, the tag's settings (`allow_google_signals: false`, `allow_ad_personalization_signals: false`, and the 390-day `cookie_expires`), the wider rules for which cookies are cleared (`_ga*`, `_gat*`, `_gid`) and which are left (`session`, `cc_cookie`, `my_ga`), that no callback other than Analytics' `onAccept` loads the tag, that accepting loads the tag once, and that both modals (`consentModal` and `preferencesModal`) keep `equalWeightButtons` enabled.

### Go unit tiers (#1053)

The unit tiers of the four Go modules (`core`, `authserver`, `adminconsole`, `setup`), reviewed from
`30b99adef`: **8,355** top-level tests before, **8,219** after. Of them, **186** were merged into
another test and **2** removed, each below with the test that still catches its failure; **177**
were rewritten in place (independent expected values, the clock changes of #872, or made cheaper),
**52** added to close gaps, and **4** renamed; each slice's commit names them. **6,589** stayed as
they were. The guards, the tests that read Goiabada's own source or configuration (1,388 tests), are
left to #1049, and the link tests (9) to #1054.

#### Tests removed or merged (188)

| Test | File | Still caught by | Why |
|---|---|---|---|
| `TestGetAuditEventTypes_RequestsTheCatalogAndCarriesTheToken` | `adminconsole/internal/apiclient/audit_logs_test.go` | `TestAuthServerClient_EveryMethodPutsTheSameRequestOnTheWire` (`adminconsole/internal/apiclient/wire_characterization_test.go`) | Duplicate of wire_characterization_test.go's GetAuditEventTypes row, which asserts the same method, path, bearer token, headers, and complete ordered AuditEventTypes slice decode |
| `TestExecutor_AnOversizedAnswerIsNotAnAPIError` | `adminconsole/internal/apiclient/executor_test.go` | `TestExecutor_ABodyOneByteOverTheCeilingIsRefusedAndNeverDecoded` | Asserted one extra check on the identical maxAPIResponseBytes+1 fixture as TestExecutor_ABodyOneByteOverTheCeilingIsRefusedAndNeverDecoded; folded NotErrorAs(*APIError) into that test |
| `TestLoad_NamesTheInternalCAFileBesideEveryMalformedVariable` | `adminconsole/internal/config/internal_ca_test.go` | `TestLoad_NamesMalformedBaseURLBesideOtherMalformedValues` (`adminconsole/internal/config/base_url_test.go`) | Duplicate of TestLoad_NamesMalformedBaseURLBesideOtherMalformedValues in base_url_test.go, which sets the exact same LISTEN_PORT_HTTP and missing INTERNAL_CA_FILE beside malformed base URLs and asserts the full joined error string |
| `TestLoad_RefusesTheAuthServersOwnFlags` | `adminconsole/internal/config/load_matrix_test.go` | `TestLoad_RegistersExactlyTheAdminConsoleFlags` | Strictly subsumed by TestLoad_RegistersExactlyTheAdminConsoleFlags (which rejects any registered flag outside adminConsoleFlags) plus TestFlagLists_AgreeWithTheTable (which asserts refusedFlags and adminConsoleFlags are disjoint) |
| `TestHandleEmailPost_RedirectsToEmailVerificationWhenChangingAddress` | `adminconsole/internal/handlers/accounthandlers/handler_account_email_test.go` | `TestHandleEmailPost_SendsTheCurrentPasswordFromTheFormBody` | decision 3 duplicate: strict subset of TestHandleEmailPost_SendsTheCurrentPasswordFromTheFormBody, which invokes the same new-email HandleEmailPost branch and already asserts 302 Location baseURL/account/email-verification plus the forwarded request fields |
| `TestHandleOTPPost_ADisableRefusalStillDrawsTheCount` | `adminconsole/internal/handlers/accounthandlers/handler_account_otp_test.go` | `TestHandleOTPPost_DisableErrorFetchesNoEnrollment` | decision 3 duplicate: identical setup and disable-refusal path as TestHandleOTPPost_DisableErrorFetchesNoEnrollment; folded the recoveryCodesRemaining=4 and no-recoveryCodesError assertions into DisableErrorFetchesNoEnrollment before removal |
| `TestHandleOTPPost_AlreadyEnabledReloadsRatherThanRedrawing` | `adminconsole/internal/handlers/accounthandlers/handler_account_otp_test.go` | `TestHandleOTPPost_AStaleFormNeverSwitchesTheOtherWay` | decision 3 duplicate: exact duplicate of row 1 of TestHandleOTPPost_AStaleFormNeverSwitchesTheOtherWay, which triggers OTP_ALREADY_ENABLED on the identical branch and asserts a strict superset including exact Location and Enabled=true |
| `TestHandleBackchannelLogoutGet_ResolvesTheSignInFlows` | `adminconsole/internal/handlers/adminclienthandlers/handler_admin_client_backchannel_logout_test.go` | `TestHandleBackchannelLogoutGet_ChoosesTheTabState` | decision 3 duplicate: strictly subsumed by TestHandleBackchannelLogoutGet_ChoosesTheTabState, which drives all 5 sign-in flow combinations on HandleBackchannelLogoutGet while also checking CanClearBackchannelLogout and BackchannelLogoutURI |
| `TestHandlePermissionsPost_TheLastAdministratorRefusalReachesTheBrowser` | `adminconsole/internal/handlers/admingrouphandlers/last_administrator_test.go` | `TestHandlePermissionsPost_AConflictReachesTheBrowser` (`adminconsole/internal/handlers/admingrouphandlers/handler_admin_group_permissions_test.go`) | decision 3 duplicate: exercises the identical render.HandleAPIErrorJSON 409 branch on HandlePermissionsPost (which does not branch on apiErr.Code) as TestHandlePermissionsPost_AConflictReachesTheBrowser |
| `TestHandlePermissionsPost_AConflictReachesTheBrowser` | `adminconsole/internal/handlers/adminresourcehandlers/handler_admin_resource_permissions_save_test.go` | `TestResourcePermissionsPost_ForwardsTheAPIsStatus` (`adminconsole/internal/handlers/adminresourcehandlers/handler_admin_resource_permissions_forwarding_test.go`) | decision 3 duplicate: exact duplicate of row 3 of TestResourcePermissionsPost_ForwardsTheAPIsStatus, which tests the identical 409 conflict path through render.New and also asserts Success is nil |
| `TestHandleAuditLogViewerGet_TheEventFilterSurvivesTheSecondQuery` | `adminconsole/internal/handlers/adminsettingshandlers/handler_admin_settings_audit_logs_page_test.go` | `TestHandleAuditLogViewerGet_TheRequestIDFilterSurvivesTheSecondQuery` | decision 3 duplicate: strictly subsumed by TestHandleAuditLogViewerGet_TheRequestIDFilterSurvivesTheSecondQuery, which exercises the identical re-query line and asserts apiClient.events survival alongside requestIDs |
| `TestHandleBrandNewPost_AFailingPaletteGoesBackToTheList` | `adminconsole/internal/handlers/adminsettingshandlers/handler_admin_settings_branding_warnings_test.go` | `TestHandleBrandNewPost_CreatesTheBrandAndGoesBackToTheList` (`adminconsole/internal/handlers/adminsettingshandlers/handler_admin_settings_branding_test.go`) | decision 3 duplicate: HandleBrandNewPost does no contrast check, ignores CreateBrand's response, and takes no session store; its 302 redirect and custom palette submission are already held by TestHandleBrandNewPost_CreatesTheBrandAndGoesBackToTheList and TestHandleBrandNewPost_ACustomBrandIsCreatedWithItsPalette |
| `TestHandleEmailTemplatePreviewFramePost_OtherAnswersKeepTheConsolesHeaders` | `adminconsole/internal/handlers/adminsettingshandlers/handler_admin_settings_email_template_preview_test.go` | `TestInitMiddleware_EveryAnswerCarriesTheSecurityHeaders` (`adminconsole/internal/server/server_security_headers_test.go`) | decision 3 duplicate: never called HandleEmailTemplatePreviewFramePost or any adminsettingshandlers code, wrapping a no-op handler in httpmw.SecurityHeaders already held by server_security_headers_test.go::TestInitMiddleware_EveryAnswerCarriesTheSecurityHeaders and core/httpmw/middleware_security_headers_test.go |
| `TestUserConnectedClients_MalformedBodyAnswers400AsJSON` | `adminconsole/internal/handlers/adminuserhandlers/handler_admin_user_attributes_ajax_test.go` | `TestHandleConnectedClientsDisconnectPost_ABodyNamingNoClientIsRefused` (`adminconsole/internal/handlers/adminuserhandlers/handler_admin_user_connected_clients_test.go`) | decision 3 duplicate: strict subset of TestHandleConnectedClientsDisconnectPost_ABodyNamingNoClientIsRefused, which tests all three shapes plus zero/negative/fractional/consentId through the real JSON writer and asserts nothing was disconnected |
| `TestHandleGroupsPost_TheLastAdministratorRefusalReachesTheBrowser` | `adminconsole/internal/handlers/adminuserhandlers/last_administrator_test.go` | `TestHandleGroupsPost_AConflictReachesTheBrowser` (`adminconsole/internal/handlers/adminuserhandlers/handler_admin_user_groups_test.go`) | decision 3 duplicate: exercises the identical render.HandleAPIErrorJSON 409 branch on HandleGroupsPost (which does not branch on apiErr.Code) as TestHandleGroupsPost_AConflictReachesTheBrowser |
| `TestHandlePermissionsPost_TheLastAdministratorRefusalReachesTheBrowser` | `adminconsole/internal/handlers/adminuserhandlers/last_administrator_test.go` | `TestHandlePermissionsPost_AConflictReachesTheBrowser` (`adminconsole/internal/handlers/adminuserhandlers/handler_admin_user_permissions_test.go`) | decision 3 duplicate: exercises the identical render.HandleAPIErrorJSON 409 branch on HandlePermissionsPost (which does not branch on apiErr.Code) as TestHandlePermissionsPost_AConflictReachesTheBrowser |
| `TestBuildScopeString_Consistency` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestBuildScopeString` | Ran the exact same scope1..3 input 10 times while re-sorting the output; deterministic sorted output is directly held by rewritten TestBuildScopeString |
| `TestBuildScopeString_LargeInput` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestBuildScopeString` | Exercises no additional code path over TestBuildScopeString's multiple-scope row |
| `TestBuildScopeString_SpecialCharacters` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestBuildScopeString` | Folded its special-characters input into rewritten TestBuildScopeString as a table row with exact sorted-string equality |
| `TestRequiresScope_NoJWTInfo` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestRequiresScope_ReturnsToTheBaseURLPlusPathAndQuery` | Duplicate of TestRequiresScope_ReturnsToTheBaseURLPlusPathAndQuery, which likewise passes a request with no JWTInfo on context and asserts exact zero JWTInfo, clientID, and redirectBack |
| `TestRequiresScope_RedirectError` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestJWT_ServerErrorsRenderThePageAndKeepTheCauseOutOfTheResponse` (`adminconsole/internal/middleware/middleware_jwt_error_page_test.go`) | Strictly subsumed by TestJWT_ServerErrorsRenderThePageAndKeepTheCauseOutOfTheResponse/the_redirect_to_the_authorize_endpoint_fails, which also checks errorRenderer invocation and redaction |
| `TestRequiresScope_Unauthenticated` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestRequiresScope_BoundsTheReturnTargetItStoresForTheSignIn` (`adminconsole/internal/middleware/middleware_jwt_signin_test.go`) | Strictly subsumed by TestRequiresScope_BoundsTheReturnTargetItStoresForTheSignIn and TestRequiresScope_ReturnsToTheBaseURLPlusPathAndQuery, which also assert exact redirectBack URLs and clientID |
| `TestSessionHandler_InvalidSession` | `adminconsole/internal/middleware/middleware_jwt_test.go` | `TestJWT_ServerErrorsRenderThePageAndKeepTheCauseOutOfTheResponse` (`adminconsole/internal/middleware/middleware_jwt_error_page_test.go`) | Strictly subsumed by TestJWT_ServerErrorsRenderThePageAndKeepTheCauseOutOfTheResponse/the_session_cannot_be_read, which also verifies errorRenderer.InternalServerError is called and the raw cause is kept out of the body |
| `TestTokenClient_AcceptsABodyUnderTheCap` | `adminconsole/internal/oauthclient/token_client_bounds_test.go` | `TestTokenClient_AcceptsABodyOfExactlyTheCap` | Strictly subsumed by TestTokenClient_AcceptsABodyOfExactlyTheCap right above it, which exercises the same three grants at the exact inclusive MaxTokenResponseBytes boundary |
| `TestJWKSTokenParser_RejectsTokenSignedByUnpublishedKey` | `adminconsole/internal/oauthclient/token_parser_jwks_test.go` | `TestDecodeAndValidateStoredIDToken` (`adminconsole/internal/oauthclient/token_parser_id_token_test.go`) | Duplicate of TestDecodeAndValidateStoredIDToken/forged_is_refused,_not_as_foreign in token_parser_id_token_test.go, which tests the exact same forged-key signature rejection on DecodeAndValidateStoredIDToken plus asserts not ErrForeignToken |
| `TestRefreshJWKS_AcceptsADocumentUnderTheCap` | `adminconsole/internal/oauthclient/token_parser_jwks_test.go` | `TestJWKSTokenParser_RefreshJWKSStoresKeys` | Duplicate of TestJWKSTokenParser_RefreshJWKSStoresKeys (which already verifies refreshJWKS stores a single-key document using shared fixture keys without extra 2048-bit RSA generation), while the boundary is held by TestRefreshJWKS_AcceptsADocumentOfExactlyTheCap |
| `TestJSONBadRequestBody_Answers400WithoutLogging` | `adminconsole/internal/render/api_error_helper_test.go` | `TestJSONRefusals_AreInThePagesLanguage` | Decision 3 duplicate: strictly subsumed by TestJSONRefusals_AreInThePagesLanguage/JSONBadRequestBody_with_no_language, which asserts the same *oauth.ErrorDetail, HTTP 400, and code invalid_request_body plus exact English and pt-BR descriptions |
| `TestJSONConflict_Answers409WithoutLogging` | `adminconsole/internal/render/api_error_helper_test.go` | `TestJSONRefusals_AreInThePagesLanguage` | Decision 3 duplicate: strictly subsumed by TestJSONRefusals_AreInThePagesLanguage/JSONConflict_with_no_language, which asserts the same *oauth.ErrorDetail, HTTP 409, and code concurrent_update plus exact English and pt-BR descriptions |
| `TestJSONNotFound_Answers404WithoutLogging` | `adminconsole/internal/render/api_error_helper_test.go` | `TestJSONRefusals_AreInThePagesLanguage` | Decision 3 duplicate: strictly subsumed by TestJSONRefusals_AreInThePagesLanguage/JSONNotFound_with_no_language, which asserts the same *oauth.ErrorDetail, HTTP 404, and code not_found plus exact English and pt-BR descriptions |
| `TestNotFound_RenderFailureAnswers500` | `adminconsole/internal/render/http_helper_test.go` | `TestNotFound_RenderFailureStillLogsOnce` (`adminconsole/internal/render/http_helper_logging_test.go`) | Decision 3 duplicate: identical MapFS fixture (layouts/no_menu_layout.html + error.html, missing not_found.html) and routing call as TestNotFound_RenderFailureStillLogsOnce, which strictly subsumes its 500 status and Error: body assertions while also asserting request_id correlation and the single ERROR log |
| `TestRender_AccountDelete_ARefusalMarksItsField` | `adminconsole/internal/renderintegration/account_delete_render_test.go` | `TestRender_AccountDelete_FocusesRefusedFieldAndKeepsNoFieldFocus` (`adminconsole/internal/renderintegration/account_refusal_render_test.go`) | Decision 3 duplicate: tests the exact same account_delete.html refusal branches (password, otp, recoveryCode, no-field) via a synthetic bind map; TestRender_AccountDelete_FocusesRefusedFieldAndKeepsNoFieldFocus drives the real accounthandlers.HandleDeleteAccountPost handler and asserts every same marker plus empty #password and disabled-2FA fallback |
| `TestRender_AdminUserDetailsRefusedFocusesEnabled` | `adminconsole/internal/renderintegration/admin_users_render_test.go` | `TestRender_AdminUserDetails_Refusal` (`adminconsole/internal/renderintegration/admin_users_refusal_render_test.go`) | Decision 3 duplicate: renders admin_users_details.html with a synthetic bind map and checks only aria-invalid="true" and autofocus on #enabledDisabled; TestRender_AdminUserDetails_Refusal drives the real adminuserhandlers.HandleDetailsPost handler and asserts both markers plus aria-describedby, inline field-error, checked state, single autofocus, and no top danger notice |
| `TestInitMiddleware_CSRFIsRegistered` | `adminconsole/internal/server/server_csrf_test.go` | `TestInitMiddleware_CSRFPolicy` | Decision 3 duplicate: TestInitMiddleware_CSRFPolicy builds the same Server through initMiddleware and tests the same cross-site POST /admin/clients (403 + error.csrf_refused) and same-origin control (200, strictly stronger than != 403) alongside all exempt and unmounted routes |
| `TestUtilsJS_SearchableStatusCountsTheMatchesInHindi` | `adminconsole/web/hindi_duration_test.go` | `TestUtilsJS_SearchableStatusCountsTheMatches` (`adminconsole/web/utils_plural_test.go`) | Decision 3 duplicate: TestUtilsJS_SearchableStatusCountsTheMatches already runs makeSearchable in Hindi across both CLDR categories (one at 0,1 and other at 2,4,5,22) and TestUtilsJS_PluralCategoryFollowsThePagesCatalogTag covers count 11; no distinct plural boundary exists at 11 in Hindi |
| `TestUtilsJS_SearchableStatusCountsTheMatchesInKorean` | `adminconsole/web/korean_duration_test.go` | `TestUtilsJS_SearchableStatusCountsTheMatches` (`adminconsole/web/utils_plural_test.go`) | Decision 3 duplicate: Korean has a single CLDR plural category (other) already exercised in TestUtilsJS_SearchableStatusCountsTheMatches at 0,1,2,4,5,22 and in TestUtilsJS_PluralCategoryFollowsThePagesCatalogTag at 11 |
| `TestUtilsJS_SearchableStatusCountsTheMatchesInSimplifiedChinese` | `adminconsole/web/simplified_chinese_duration_test.go` | `TestUtilsJS_SearchableStatusCountsTheMatches` (`adminconsole/web/utils_plural_test.go`) | Decision 3 duplicate: Simplified Chinese has a single CLDR plural category (other) already exercised in TestUtilsJS_SearchableStatusCountsTheMatches at 0,1,2,4,5,22 and in TestUtilsJS_PluralCategoryFollowsThePagesCatalogTag at 11 |
| `TestUtilsJS_SearchableStatusCountsTheMatchesInJapanese` | `adminconsole/web/utils_plural_test.go` | `TestUtilsJS_SearchableStatusCountsTheMatches` | Decision 3 duplicate: Japanese has a single CLDR plural category (other) already exercised in TestUtilsJS_SearchableStatusCountsTheMatches at 0,1,2,4,5,22 and in TestUtilsJS_PluralCategoryFollowsThePagesCatalogTag at 11 |
| `TestSubjectResolutionIsConsistentAcrossValidators` | `authserver/internal/accountvalidation/email_validator_test.go` | `TestValidateEmailChange_UnresolvableSubjectReturnsError` | Duplicate of TestValidateEmailChange_UnresolvableSubjectReturnsError (and TestValidateProfile_UnresolvableSubjectReturnsError in profile_validator_test.go) |
| `TestValidateEmailChange_AMalformedAddressReachesNoRead` | `authserver/internal/accountvalidation/email_validator_test.go` | `TestValidateEmailChange_RejectedBeforeAnyLookup` | Duplicate of TestValidateEmailChange_RejectedBeforeAnyLookup which already verifies 8 malformed addresses against a strict datamocks.NewDatabase(t) |
| `TestPasswordValidator_ContainsLowerCase` | `authserver/internal/accountvalidation/password_validator_test.go` | `TestPasswordValidator_ValidatePassword` | Duplicate of TestPasswordValidator_ValidatePassword which exercises lowercase requirement via the exported ValidatePassword method |
| `TestPasswordValidator_ContainsNumber` | `authserver/internal/accountvalidation/password_validator_test.go` | `TestPasswordValidator_ValidatePassword` | Duplicate of TestPasswordValidator_ValidatePassword which exercises digit requirement via the exported ValidatePassword method |
| `TestPasswordValidator_ContainsSpecialChar` | `authserver/internal/accountvalidation/password_validator_test.go` | `TestPasswordValidator_ValidatePassword` | Duplicate of TestPasswordValidator_ValidatePassword which exercises special-character requirement via the exported ValidatePassword method |
| `TestPasswordValidator_ContainsUpperCase` | `authserver/internal/accountvalidation/password_validator_test.go` | `TestPasswordValidator_ValidatePassword` | Duplicate of TestPasswordValidator_ValidatePassword which exercises uppercase requirement via the exported ValidatePassword method |
| `TestValidateProfile_DateOfBirthInTheFuture` | `authserver/internal/accountvalidation/profile_validator_test.go` | `TestValidateProfile_DateOfBirthTimezoneToleranceBoundary` | Duplicate of TestValidateProfile_DateOfBirthTimezoneToleranceBoundary (now pinned to deterministic non-UTC clocks under #872) |
| `TestValidateProfile_DateOfBirthLocalTodayIsAccepted` | `authserver/internal/accountvalidation/profile_validator_test.go` | `TestValidateProfile_DateOfBirthTimezoneToleranceBoundary` | Duplicate of TestValidateProfile_DateOfBirthTimezoneToleranceBoundary which now deterministically pins both UTC-3 and UTC+14 clocks instead of reading time.Now() |
| `TestValidateProfile_DateOfBirthTodayIsAccepted` | `authserver/internal/accountvalidation/profile_validator_test.go` | `TestValidateProfile_DateOfBirthTimezoneToleranceBoundary` | Duplicate of TestValidateProfile_DateOfBirthTimezoneToleranceBoundary (now pinned to deterministic non-UTC clocks under #872) |
| `TestValidateProfile_DateOfBirthWellInThePastIsAccepted` | `authserver/internal/accountvalidation/profile_validator_test.go` | `TestValidateProfile_DateOfBirthFormat` | Duplicate of TestValidateProfile_DateOfBirthFormat which already verifies 1990-05-15 and leap-day past dates using the default nil clock |
| `TestValidateProfile_DateOfBirthYesterdayIsAccepted` | `authserver/internal/accountvalidation/profile_validator_test.go` | `TestValidateProfile_DateOfBirthTimezoneToleranceBoundary` | Duplicate of TestValidateProfile_DateOfBirthTimezoneToleranceBoundary which covers UTC yesterday under pinned UTC-3 and UTC+14 clocks |
| `TestListMappers_NilSliceBehaviorDiffersByType` | `authserver/internal/apimapping/mapping_test.go` | `TestWireJSON_ListMapperNilShapes` (`authserver/internal/apimapping/wire_json_test.go`) | Duplicate of TestWireJSON_ListMapperNilShapes, which verifies the exact [] vs null JSON wire shape on nil input across all 9 list mappers |
| `TestToUserResponse_InvalidNullTimesBecomeNil` | `authserver/internal/apimapping/mapping_test.go` | `TestWireJSON_UserFamily` (`authserver/internal/apimapping/wire_json_test.go`) | Duplicate of TestWireJSON_UserFamily (NULL timestamps subtest), which calls ToUserResponse with invalid CreatedAt, UpdatedAt, and BirthDate and asserts null on the wire |
| `TestToUserSessionResponse_ZeroTimesBecomeNil` | `authserver/internal/apimapping/mapping_test.go` | `TestWireJSON_UserSessionFamily` (`authserver/internal/apimapping/wire_json_test.go`) | Duplicate of TestWireJSON_UserSessionFamily (UserSessionResponse, zero times become null subtest), which asserts null for all five fields on the wire |
| `TestUserSessionResponses_PublishUserAgentWhenEmpty` | `authserver/internal/apimapping/mapping_test.go` | `TestWireJSON_UserSessionFamily` (`authserver/internal/apimapping/wire_json_test.go`) | Duplicate of TestWireJSON_UserSessionFamily, whose zero-times and empty-clients subtests assert exact JSON containing '"userAgent":""' for both response structs |
| `TestWriteInternalServerError_RepeatsTheWebSurfaceSentence` | `authserver/internal/apiresponse/apiresponse_test.go` | `TestWriteInternalServerError_AnswersOneCodeAndLogsOnce` | Duplicate of TestWriteInternalServerError_AnswersOneCodeAndLogsOnce, which asserts the identical full description literal |
| `TestLogger_BothConsoleAndDB` | `authserver/internal/audit/audit_test.go` | `TestLogger_TheRowCarriesTheRequestIDTheLogCarries` | Duplicate of TestLogger_TheRowCarriesTheRequestIDTheLogCarries, which runs with bothTargets() and asserts both CreateAuditLog persistence and one console slog record |
| `TestLogger_ConsoleEnabledDBDisabled` | `authserver/internal/audit/audit_test.go` | `TestLogger_ConsoleRecordCarriesTheEventAndTheDetails` | Weaker duplicate of TestLogger_ConsoleRecordCarriesTheEventAndTheDetails, which runs consoleOnly() with a strict mock DB and asserts full structured console record fields |
| `TestLogger_DBPersistence_CreateError` | `authserver/internal/audit/audit_test.go` | `TestLogger_EveryRecordCarriesTheRequestID` | Duplicate of TestLogger_EveryRecordCarriesTheRequestID (the row could not be persisted subtests), which asserts exact ERROR level, message, and mock DB call |
| `TestLogger_DBPersistence_Disabled` | `authserver/internal/audit/audit_test.go` | `TestLoggerDisabled` | Strict subset duplicate of TestLoggerDisabled, which already runs noTarget() and asserts CreateAuditLog is not called |
| `TestLogger_DBPersistence_JSONMarshalError` | `authserver/internal/audit/audit_test.go` | `TestLogger_EveryRecordCarriesTheRequestID` | Duplicate of TestLogger_EveryRecordCarriesTheRequestID (the details could not be marshalled subtests), which uses the same channel input, strict mock DB, and asserts exact ERROR level and message |
| `TestLogger_Log_DatabasePersistenceOffReachesNoInsertPort` | `authserver/internal/audit/context_propagation_test.go` | `TestLoggerDisabled` (`authserver/internal/audit/audit_test.go`) | Duplicate of TestLoggerDisabled, which already runs noTarget() and asserts CreateAuditLog is not called |
| `TestHasPromptValue_MultipleValues_ConsentLogin` | `authserver/internal/ceremony/auth_context_test.go` | `TestHasPromptValue_SharedSeparators` | Duplicate of TestHasPromptValue_SharedSeparators, which already checks matching both the first and second word in a multi-word space-separated prompt |
| `TestHasPromptValue_MultipleValues_LoginConsent` | `authserver/internal/ceremony/auth_context_test.go` | `TestHasPromptValue_SharedSeparators` | Duplicate of TestHasPromptValue_SharedSeparators (first-word and second-word subtests on 'login consent') |
| `TestHasPromptValue_SingleValue_None` | `authserver/internal/ceremony/auth_context_test.go` | `TestHasPromptValue_SingleValue_Match` | Duplicate of TestHasPromptValue_SingleValue_Match: HasPromptValue delegates to slices.Contains(oauth.SplitSpaceDelimited(ac.Prompt), value) with no special case for 'none' vs 'login' |
| `TestWorker_Poll_ReapsDPoPProofsEvenWhenTheClaimIsLost` | `authserver/internal/cleanup/background_worker_dpop_proof_sweep_test.go` | `TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost` (`authserver/internal/cleanup/background_worker_test.go`) | Duplicate of TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost which already asserts all four per-poll sweeps with .Once() when the claim is lost; also removed now-unused helper expectPollReaps |
| `TestWorker_Poll_BrowserSessionReapFailureStillReapsParkedRequests` | `authserver/internal/cleanup/background_worker_test.go` | `TestWorker_Poll_ReapFailureDoesNotStopTheClaim` | Byte-for-byte duplicate of TestWorker_Poll_ReapFailureDoesNotStopTheClaim which sets identical mock expectations (.Once() on all four sweeps and TryClaimCleanupRun) with DeleteExpiredBrowserSessions returning an error |
| `TestWorker_Poll_ReapsParkedRequestsEvenWhenTheClaimIsLost` | `authserver/internal/cleanup/background_worker_test.go` | `TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost` | Duplicate of TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost which already asserts all four per-poll sweeps with .Once() when the claim is lost |
| `TestWorker_Poll_ReapsRateLimitCountersEvenWhenTheClaimIsLost` | `authserver/internal/cleanup/background_worker_test.go` | `TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost` | Duplicate of TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost which already asserts all four per-poll sweeps with .Once() when the claim is lost |
| `TestWorker_Poll_LostClaimReachesNoSweepPort` | `authserver/internal/cleanup/context_propagation_test.go` | `TestWorker_Poll_ReapsUnderTheWorkersContext` | Duplicate of TestWorker_Poll_ReapsUnderTheWorkersContext which uses strict mock datamocks.NewDatabase(t) with identical expectations and already fails on any unexpected claimed sweep call |
| `TestLoad_RefusesTheAdminConsolesOwnFlags` | `authserver/internal/config/load_matrix_test.go` | `TestLoad_RegistersExactlyTheAuthServerFlags` | Duplicate of TestLoad_RegistersExactlyTheAuthServerFlags (which checks the exact registered flag set in both directions while TestFlagLists_AgreeWithTheTable holds authServerFlags disjoint from refusedFlags) |
| `TestPageOffset_SaturationIsPastTheEndOfAnyTable` | `authserver/internal/data/commondb/pagination_test.go` | `TestPageOffset_Table` | Weaker subset of TestPageOffset_Table (and TestPageOffset_IsTheProductUntilItCannotBe) which already assert exact equality to math.MaxInt/pageSize*pageSize for sizes 10, 20, and 200 |
| `TestHandleAccountLogoutRequestPost_AMissingSessionIsStill401` | `authserver/internal/handlers/apihandlers/handler_api_account_logout_test.go` | `TestHandleAccountLogoutRequestPost_Every401CarriesBothChallenges` | strictly subsumed by TestHandleAccountLogoutRequestPost_Every401CarriesBothChallenges/a_sid_naming_no_session, which uses the same strict mock (forbidding UserSessionLoadClients), runs requireRefused (401 INVALID_SESSION + empty slog capture), and also verifies Bearer/DPoP WWW-Authenticate headers |
| `TestHandleAccountProfilePictureDelete_NoToken` | `authserver/internal/handlers/apihandlers/handler_api_account_profile_picture_test.go` | `TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault` (`authserver/internal/handlers/apihandlers/handler_api_account_caller_test.go`) | exact duplicate of TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault/HandleAccountProfilePictureDelete/no_validated_token, which calls the same assertWiringFault helper with a strict mock |
| `TestHandleAccountProfilePictureGet_EmptySub` | `authserver/internal/handlers/apihandlers/handler_api_account_profile_picture_test.go` | `TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault` (`authserver/internal/handlers/apihandlers/handler_api_account_caller_test.go`) | exact duplicate of TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault/HandleAccountProfilePictureGet/an_empty_subject, which calls the same assertWiringFault helper with a strict mock |
| `TestHandleAccountProfilePictureGet_NoToken` | `authserver/internal/handlers/apihandlers/handler_api_account_profile_picture_test.go` | `TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault` (`authserver/internal/handlers/apihandlers/handler_api_account_caller_test.go`) | exact duplicate of TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault/HandleAccountProfilePictureGet/no_validated_token, which calls the same assertWiringFault helper with a strict mock |
| `TestHandleAccountProfilePicturePost_NoToken` | `authserver/internal/handlers/apihandlers/handler_api_account_profile_picture_test.go` | `TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault` (`authserver/internal/handlers/apihandlers/handler_api_account_caller_test.go`) | exact duplicate of TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault/HandleAccountProfilePicturePost/no_validated_token, which calls the same assertWiringFault helper with a strict mock |
| `TestBrandCreate_TheUploadedFontWithoutARegularFileIsRefused` | `authserver/internal/handlers/apihandlers/handler_api_brands_test.go` | `TestBrandCreate_SlotRefusals` (`authserver/internal/handlers/apihandlers/handler_api_brand_slots_test.go`) | Decision 3 duplicate: identical request (validBrandBody with font=uploaded), assertion (400 handler.brand.uploaded_font_regular_required), and AssertNotCalled(CreateBrand) as TestBrandCreate_SlotRefusals/the_uploaded_font_without_a_font_file |
| `TestBrandUpdate_TheUploadedFontWithoutARegularFileIsRefused` | `authserver/internal/handlers/apihandlers/handler_api_brands_test.go` | `TestBrandUpdate_SlotRefusals` (`authserver/internal/handlers/apihandlers/handler_api_brand_slots_test.go`) | Decision 3 consolidation: 'no font file' subtest duplicated TestBrandUpdate_SlotRefusals/the_uploaded_font_without_a_font_file, and 'a bold file alone' precedence case was folded into brandSlotRefusals so both create and update slot-refusal tables own all validateBrandSlotCombinations rules |
| `TestIsImplicitFlow` | `authserver/internal/handlers/handler_auth_issue_test.go` | `TestIsImplicitFlow_Integration` (`authserver/internal/protocolvalidation/response_type_test.go`) | Duplicate of protocolvalidation.TestIsImplicitFlow_Integration; called zero code in handlers |
| `TestIsImplicitFlow_EdgeCases` | `authserver/internal/handlers/handler_auth_issue_test.go` | `TestParseResponseType` (`authserver/internal/protocolvalidation/response_type_test.go`) | Duplicate of protocolvalidation.TestParseResponseType (and TestIsImplicitFlow_Integration); called zero code in handlers |
| `TestHandleAuthOTPPost_ARecoveryCodeForADisabledAccount` | `authserver/internal/handlers/handler_auth_otp_recovery_code_test.go` | `TestHandleAuthOTPPost_DisabledAccountAnsweredThroughResponder` (`authserver/internal/handlers/handler_auth_otp_step_proof_test.go`) | Strict subset of TestHandleAuthOTPPost_DisabledAccountAnsweredThroughResponder (subtest 'recovery code submission, emitted to admin client'), which also asserts audit-before-clear ordering, req.PostForm == nil, and withheld cases |
| `TestHandleAuthOTPGet_ProofStandingRendersForm` | `authserver/internal/handlers/handler_auth_otp_step_proof_test.go` | `TestTwelveSteps_ProofTable` (`authserver/internal/handlers/handler_auth_twelve_steps_test.go`) | Duplicate of TestTwelveSteps_ProofTable (step '3. GET /auth/otp' password-backed and session-backed standing cases) |
| `TestHandleAuthOTPPost_SessionBackedProofStandingAcceptsCode` | `authserver/internal/handlers/handler_auth_otp_step_proof_test.go` | `TestTwelveSteps_ProofTable` (`authserver/internal/handlers/handler_auth_twelve_steps_test.go`) | Duplicate of TestTwelveSteps_ProofTable (step '4. POST /auth/otp' session-backed standing cases) |
| `TestPasswordCap_BrowserNoLongerHoldingSignInAnsweredAsToday` | `authserver/internal/handlers/handler_auth_password_cap_test.go` | `TestLoadAuthContext` (`authserver/internal/handlers/auth_ceremony_test.go`) | Duplicate of TestLoadAuthContext (ErrNoAuthContext redirect) and TestEveryGatedStep_IsJudgedByTheCeremonyItNames (GET /auth/otp ErrCeremonyNotHeld 400 + audit before DB) |
| `TestHandleAuthLevel1CompletedGet_SSOWithNoSessionStartsOverInsteadOfLevel2` | `authserver/internal/handlers/handler_auth_pre_completion_step_proof_test.go` | `TestPreCompletionSteps_SessionBackedProofFailureRestartsFromPassword` | Duplicate of TestPreCompletionSteps_SessionBackedProofFailureRestartsFromPassword (subtest 'GET /auth/level1completed/session identifier absent'); TargetACRLevel is never read before checkStepProof restarts |
| `TestRedirToClientWithError_FormPostResponseMode` | `authserver/internal/handlers/handler_authorize_test.go` | `TestAuthorizationResponse_EveryFormPostCarriesIssAfterState` (`authserver/internal/handlers/authorization_response_iss_test.go`) | subsumed by TestAuthorizationResponse_EveryFormPostCarriesIssAfterState subtest 'an error' and TestNewClientErrorResponder_TheFormPostPagePostsIss, which test the real built-in form_post.html template |
| `TestRedirToClientWithError_FragmentResponseMode` | `authserver/internal/handlers/handler_authorize_test.go` | `TestAuthorizationResponse_EveryRedirectCarriesIssAfterState` (`authserver/internal/handlers/authorization_response_iss_test.go`) | exact duplicate of TestAuthorizationResponse_EveryRedirectCarriesIssAfterState subtest 'an error in the fragment' in authorization_response_iss_test.go |
| `TestRedirToClientWithError_QueryResponseMode` | `authserver/internal/handlers/handler_authorize_test.go` | `TestAuthorizationResponse_EveryRedirectCarriesIssAfterState` (`authserver/internal/handlers/authorization_response_iss_test.go`) | exact duplicate of TestAuthorizationResponse_EveryRedirectCarriesIssAfterState subtest 'an error in the query' in authorization_response_iss_test.go |
| `TestHandleBrandStylesheetGet_ABrandNobodyChangedDeclaresNothing` | `authserver/internal/handlers/handler_brand_stylesheet_test.go` | `TestHandleBrandStylesheetGet_BlueberryDeclaresNoColors` | duplicate of TestHandleBrandStylesheetGet_BlueberryDeclaresNoColors, which already tests a Blueberry rounded system-ui brand and asserts 200, headers, no --color-, and no '{' rule block |
| `TestHandleProfilePictureGet_EmptySubject` | `authserver/internal/handlers/handler_profile_picture_test.go` | `TestHandleProfilePictureGet_RefusedBeforeAnyQuery` (`authserver/internal/handlers/context_propagation_test.go`) | exact duplicate of TestHandleProfilePictureGet_RefusedBeforeAnyQuery, which also asserts 404 and zero DB queries when subject path value is empty |
| `TestHandleRevokePost_RefusesAnotherClientDuringAdministrativeAuthorityRefusal` | `authserver/internal/handlers/handler_revoke_administrative_test.go` | `TestHandleRevokePost_RefusesAnotherClientsToken` (`authserver/internal/handlers/handler_revoke_test.go`) | duplicate of TestHandleRevokePost_RefusesAnotherClientsToken's grant access-token row; revokeAccessToken checks ownerID != client.ID before liveness or scope/permission reads |
| `TestHandleRevokePost_RefusesAnotherClientForClientCredentialsTokenDuringPermissionRefusal` | `authserver/internal/handlers/handler_revoke_administrative_test.go` | `TestHandleRevokePost_RefusesAnotherClientsToken` (`authserver/internal/handlers/handler_revoke_test.go`) | duplicate of TestHandleRevokePost_RefusesAnotherClientsToken's client-credentials access-token row; revokeAccessToken checks ownerID != client.ID before liveness or permission reads |
| `TestHandleRevokePost_RefusesAnotherClientForClientCredentialsTokenWhenNonAdminPermissionLost` | `authserver/internal/handlers/handler_revoke_administrative_test.go` | `TestHandleRevokePost_RefusesAnotherClientsToken` (`authserver/internal/handlers/handler_revoke_test.go`) | duplicate of TestHandleRevokePost_RefusesAnotherClientsToken's client-credentials access-token row; revokeAccessToken checks ownerID != client.ID before liveness or permission reads |
| `TestHandleRevokePost_RefusesAnotherClientWhenUserLostNonAdministrativePermission` | `authserver/internal/handlers/handler_revoke_administrative_test.go` | `TestHandleRevokePost_RefusesAnotherClientsToken` (`authserver/internal/handlers/handler_revoke_test.go`) | duplicate of TestHandleRevokePost_RefusesAnotherClientsToken's grant access-token row; revokeAccessToken checks ownerID != client.ID before liveness or permission reads |
| `TestHandleRevokePost_RefusesAnotherClientsAccessTokenWithoutAGrant` | `authserver/internal/handlers/handler_revoke_test.go` | `TestHandleRevokePost_RefusesAnotherClientsToken` | exact duplicate of TestHandleRevokePost_RefusesAnotherClientsToken's client-credentials grantless access token row (same 400 invalid_grant, token_revocation_refused audit, refused metric, and no RecordAccessTokenRevoked) |
| `TestHandleAuthPwdPost_ARotationFindingItsCeremonyReplacedAnswersNoLongerActive` | `authserver/internal/handlers/step_rotation_replaced_test.go` | `TestHandleAuthPwdPost_ARotationResumingAfterANewerAuthorize` | Duplicate of TestHandleAuthPwdPost_ARotationResumingAfterANewerAuthorize in the same file (handler path) and authflow.TestPasswordProof_AFailedRotationIsNeverFollowedByTheSave (no-save-after-failed-rotation invariant) |
| `TestHandleAuthLevel2Get_AReplacedCeremonyAnswersNoLongerActive` | `authserver/internal/handlers/step_save_replaced_test.go` | `TestHandleAuthLevel2Get_AStepResumingAfterANewerAuthorize` | Duplicate of TestHandleAuthLevel2Get_AStepResumingAfterANewerAuthorize in the same file, which exercises the identical redirectAfterSave(ErrCeremonyReplaced) path through a real ceremony store |
| `TestAMR_EdgeCases` | `authserver/internal/issuance/claims_test.go` | `TestAuthMethodsToArray` | Duplicate of TestAuthMethodsToArray; folded whitespace-only and newline cases into TestAuthMethodsToArray table |
| `TestAuthMethodsToArray_OIDCCompliance` | `authserver/internal/issuance/claims_test.go` | `TestAuthMethodsToArray` | Duplicate subset of TestAuthMethodsToArray (same empty, pwd, and pwd otp cases); added explicit NotNil check in TestAuthMethodsToArray |
| `TestCalculateAtHash_MatchesOIDCSpec` | `authserver/internal/issuance/claims_test.go` | `TestCalculateAtHash` | Duplicate weaker subset of TestCalculateAtHash (M11 witness), which checks exact precomputed 16-byte base64url left-half SHA-256 vectors |
| `TestTokenGenerationInput_AllFieldsCopied` | `authserver/internal/issuance/claims_test.go` | `TestCreateTokenInputFromCode` | Duplicate of TestCreateTokenInputFromCode in the same file; upgraded TestCreateTokenInputFromCode to assert.Same on User and Client pointers |
| `TestIssuePasswordGrant_ClientTokenExpiration` | `authserver/internal/issuance/grant_password_test.go` | `TestIssuePasswordGrant_BasicOpenIDScope` | Duplicate of TestIssuePasswordGrant_BasicOpenIDScope, which already exercises client TokenExpirationInSeconds override (900 vs global 600) |
| `TestGranularScopeScenarios` | `authserver/internal/middleware/api_auth_test.go` | `TestRequireBearerTokenScopeAnyOf` | Duplicate of TestRequireBearerTokenScopeAnyOf: defines local copies of route scope slices and exercises the same RequireBearerTokenScopeAnyOf OR-matching loop |
| `TestAPIDebug_DisabledPassesStraightThrough` | `authserver/internal/middleware/api_debug_middleware_test.go` | `TestAPIDebug_DisabledReturnsTheHandlerItWraps` | Duplicate of TestAPIDebug_DisabledReturnsTheHandlerItWraps, which asserts pointer identity (assert.Same) on the returned handler |
| `TestDebugLog_HandlesEveryBodyShape` | `authserver/internal/middleware/api_debug_middleware_test.go` | the sibling tests the reason names | NotPanics-only test holding no assertion or coverage beyond TestDebugLog_WritesOneRecordCarryingTheWholeExchange, TestDebugLog_RefusesBodiesItCannotSafelyLog, TestDebugLog_LogsBodiesOnTheAcceptedSideOfEveryBound, and TestDebugLog_LogsBodiesFaithfully |
| `TestDebugLog_HandlesUnknownStatusCode` | `authserver/internal/middleware/api_debug_middleware_test.go` | the sibling tests the reason names | debugLog no longer calls http.StatusText (passes statusCode as an int to slog.InfoContext); test holds no behavior or coverage |
| `TestDebugLog_LogsRequestAndResponseBodies` | `authserver/internal/middleware/api_debug_middleware_test.go` | `TestDebugLog_WritesOneRecordCarryingTheWholeExchange` | Duplicate of TestDebugLog_WritesOneRecordCarryingTheWholeExchange (and TestDebugLog_RedactsSensitiveKeysInBodies for non-redaction of givenName) |
| `TestDebugLog_RedactsTheLogoutURLCarryingAnIDTokenHint` | `authserver/internal/middleware/api_debug_middleware_test.go` | `TestDebugLog_RedactsSensitiveKeysInBodies` | Duplicate of TestDebugLog_RedactsSensitiveKeysInBodies/logoutUrl, which calls the same logRequestBody helper with identical redaction assertions |
| `TestInsufficientScopeChallenge` | `authserver/internal/middleware/bearer_challenge_test.go` | `TestChallenges_FollowTheSchemeOnTheContext` (`authserver/internal/middleware/bearer_guard_dpop_test.go`) | Duplicate of TestChallenges_FollowTheSchemeOnTheContext, which asserts the exact same Bearer challenge string alongside the DPoP scheme |
| `TestCORS` | `authserver/internal/middleware/middleware_cors_test.go` | `TestCORS_AnAllowedPreflightIsAnsweredWithTheGrant` (`authserver/internal/middleware/middleware_cors_answers_test.go`) | Duplicate of middleware_cors_answers_test.go (TestCORS_AnAllowedPreflightIsAnsweredWithTheGrant, TestCORS_ARefusedPreflightIsAnsweredWithNoGrant, TestCORS_AnOrdinaryRequestNamesAnAllowedOriginOnly), which pin every path, origin, and header rule |
| `TestCORS_APreflightIsCacheable` | `authserver/internal/middleware/middleware_cors_test.go` | `TestCORS_AnAllowedPreflightIsAnsweredWithTheGrant` (`authserver/internal/middleware/middleware_cors_answers_test.go`) | Duplicate of TestCORS_AnAllowedPreflightIsAnsweredWithTheGrant, which asserts MaxAge: []string{"600"} via rr.Result().Header across all allowed preflight rows including /userinfo |
| `TestNewKeyGenerator` | `authserver/internal/otp/generator_test.go` | `TestGenerateKeyURL` | Duplicate of TestGenerateKeyURL: constructor non-nil is already exercised by every KeyGenerator test |
| `TestEstablish_ClearsTheConsecutiveFailuresCountInTheRebind` | `authserver/internal/otpcredential/consecutive_failures_test.go` | `TestEstablish_WritesTheAuthenticatorTheGenerationAndTheClearInOneTransaction` (`authserver/internal/otpcredential/otpcredential_test.go`) | Duplicate of TestEstablish_WritesTheAuthenticatorTheGenerationAndTheClearInOneTransaction, which already asserts ClearUserOTPConsecutiveFailures on the same tx |
| `TestRemove_DeletesTheRecoveryCodesInItsTransaction` | `authserver/internal/otpcredential/recovery_codes_test.go` | `TestRemove_ClearsDisablesResetsAndAdvancesInOneTransaction` (`authserver/internal/otpcredential/otpcredential_test.go`) | Duplicate of TestRemove_ClearsDisablesResetsAndAdvancesInOneTransaction, which already asserts DeleteUserRecoveryCodes on the removal tx |
| `TestValidatePrompt_LeadingTrailingSpaces` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidatePrompt_SelectAccountAndSeparators` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidatePrompt_SelectAccountAndSeparators (a leading space is malformed / a trailing space is malformed) |
| `TestValidatePrompt_MultipleSpaces` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidatePrompt_SelectAccountAndSeparators` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidatePrompt_SelectAccountAndSeparators (a run of spaces is malformed) |
| `TestValidatePrompt_MultipleValues_LoginConsent` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidatePrompt_SelectAccountAndSeparators` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidatePrompt_SelectAccountAndSeparators (a space splits) |
| `TestValidatePrompt_SelectAccountIsKnownButNotSupported` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidatePrompt_SelectAccountAndSeparators` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidatePrompt_SelectAccountAndSeparators (alone) |
| `TestValidatePrompt_WhitespaceOnly` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidatePrompt_SelectAccountAndSeparators` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidatePrompt_SelectAccountAndSeparators (spaces alone are malformed); also removed unused helper assertPromptMalformed |
| `TestValidateRequest_AllSupportedResponseTypes` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings which accepts the exact same five spellings |
| `TestValidateRequest_CodeChallengeTooLong` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar which tests 44-char and 128-char challenges in the PKCE-offered branch |
| `TestValidateRequest_CodeChallengeTooLong_PKCERequired` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar which tests 44-char and 128-char challenges in the PKCE-required branch |
| `TestValidateRequest_CodeChallengeTooShort` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar which tests 42-char and empty challenges in both PKCE-offered and PKCE-required branches |
| `TestValidateRequest_CodeChallengeTooShort_PKCERequired` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar which tests 42-char challenges in the PKCE-required branch with full description |
| `TestValidateRequest_EmptyResponseMode` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeFlow_ResponseModeUnchanged` (`authserver/internal/protocolvalidation/implicit_response_mode_test.go`) | Duplicate of TestValidateRequest_CodeFlow_ResponseModeUnchanged which includes response_mode="" |
| `TestValidateRequest_ImplicitFlowNotEnabled` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ImplicitFlow_ClientNotEnabled` | Duplicate of TestValidateRequest_ImplicitFlow_ClientNotEnabled which tests all four implicit response types when ImplicitGrantEnabled is false |
| `TestValidateRequest_ImplicitFlow_IDToken_RequiresOpenIDScope` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_OpenidScopeIsFoundThroughTheSharedSplitter` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_OpenidScopeIsFoundThroughTheSharedSplitter which asserts code and description for missing openid scope |
| `TestValidateRequest_ImplicitFlow_ResponseTypeIDTokenToken_Success` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (accepts id_token token) |
| `TestValidateRequest_ImplicitFlow_ResponseTypeIDToken_Success` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (accepts id_token) |
| `TestValidateRequest_ImplicitFlow_ResponseTypeTokenIDToken_OrderIndependent` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (accepts token id_token) |
| `TestValidateRequest_ImplicitFlow_ResponseTypeToken_Success` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (accepts token) and TestValidateRequest_ImplicitFlow_Token_DoesNotRequireNonce |
| `TestValidateRequest_InvalidResponseType` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings which asserts the full unsupported_response_type error across unrecognized, repeated, and hybrid values |
| `TestValidateRequest_MissingResponseType` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (an empty response_type is missing, not unsupported) |
| `TestValidateRequest_PKCEOptional_NoPKCEParams_Success` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar/no_PKCE_at_all_needs_no_challenge_and_is_not_judged |
| `TestValidateRequest_PKCEOptional_OnlyCodeChallengeMethod_Fails` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar (PKCE offered refuses empty challenge) |
| `TestValidateRequest_PKCEOptional_ValidPKCEParams_Success` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar (PKCE offered accepts RFC 7636 challenge) |
| `TestValidateRequest_PKCERequired_ValidPKCEParams_Success` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeChallengeGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateRequest_CodeChallengeGrammar (PKCE required accepts RFC 7636 challenge) |
| `TestValidateRequest_UnsupportedResponseTypeCombination_CodeIDToken` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (refuses code id_token) |
| `TestValidateRequest_UnsupportedResponseTypeCombination_CodeIDTokenToken` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (refuses code id_token token) |
| `TestValidateRequest_UnsupportedResponseTypeCombination_CodeToken` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_ResponseTypeSpellings` (`authserver/internal/protocolvalidation/authorize_request_syntax_test.go`) | Duplicate of TestValidateRequest_ResponseTypeSpellings (refuses code token) |
| `TestValidateRequest_ValidInput` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeFlow_ResponseModeUnchanged` (`authserver/internal/protocolvalidation/implicit_response_mode_test.go`) | Duplicate of TestValidateRequest_CodeFlow_ResponseModeUnchanged which already tests empty, query, fragment, and form_post with S256 PKCE |
| `TestValidateRequest_ValidResponseModes` | `authserver/internal/protocolvalidation/authorize_validator_test.go` | `TestValidateRequest_CodeFlow_ResponseModeUnchanged` (`authserver/internal/protocolvalidation/implicit_response_mode_test.go`) | Duplicate of TestValidateRequest_CodeFlow_ResponseModeUnchanged which tests all four code-flow response modes |
| `TestValidateClientAndRedirectURI_AnEmptyClientIDReachesNoClientPort` | `authserver/internal/protocolvalidation/context_propagation_test.go` | `TestValidateClientAndRedirectURI_MissingClientID` (`authserver/internal/protocolvalidation/authorize_validator_test.go`) | Duplicate of TestValidateClientAndRedirectURI_MissingClientID which already runs against a strict datamocks.NewDatabase(t) |
| `TestValidateScopes_AMalformedScopeReachesNoDatabasePort` | `authserver/internal/protocolvalidation/context_propagation_test.go` | `TestValidateScopes` (`authserver/internal/protocolvalidation/authorize_validator_test.go`) | Duplicate of TestValidateScopes which already tests malformed resource:permission scopes against a strict datamocks.NewDatabase(t) |
| `TestValidateTokenRequest_PKCE_NoPKCEUsed_PublicClient_Fails` | `authserver/internal/protocolvalidation/token_grant_authorization_code_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (authorization_code public no-secret passthrough) |
| `TestValidateTokenRequest_PKCE_NoPKCEUsed_VerifierProvided_Fails` | `authserver/internal/protocolvalidation/token_grant_authorization_code_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (authorization_code confidential right-secret passthrough) |
| `TestValidateTokenRequest_PKCE_PKCEUsed_NoVerifier_Fails` | `authserver/internal/protocolvalidation/token_grant_authorization_code_test.go` | `TestValidateTokenRequest_CodeVerifierGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateTokenRequest_CodeVerifierGrammar (a missing verifier is still the missing-verifier refusal) |
| `TestValidateTokenRequest_PKCE_PKCEUsed_ValidVerifier_Success` | `authserver/internal/protocolvalidation/token_grant_authorization_code_test.go` | `TestValidateTokenRequest_CodeVerifierGrammar` (`authserver/internal/protocolvalidation/pkce_test.go`) | Duplicate of TestValidateTokenRequest_CodeVerifierGrammar (the well-formed verifier the challenge came from is accepted) |
| `TestValidateTokenRequest_ClientCredentials_NoScopeFromAClientHoldingNothingIsInvalidScope` | `authserver/internal/protocolvalidation/token_grant_client_credentials_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (client_credentials confidential right-secret passthrough) |
| `TestValidateTokenRequest_ROPC_ClientOverrideDisabled` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant (password, the grant off for the client) |
| `TestValidateTokenRequest_ROPC_ConfidentialClient_InvalidSecret` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (password: confidential, wrong secret) |
| `TestValidateTokenRequest_ROPC_ConfidentialClient_MissingSecret` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (password: confidential, no secret) |
| `TestValidateTokenRequest_ROPC_EmptyScope_DefaultsToOpenID` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ROPC_OfflineAccessAlone` | Duplicate of TestValidateTokenRequest_ROPC_OfflineAccessAlone (omitted scope still defaults to openid) |
| `TestValidateTokenRequest_ROPC_GlobalDisabled` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant (password, the grant off by the global setting) |
| `TestValidateTokenRequest_ROPC_MissingPassword` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant (password, no password) |
| `TestValidateTokenRequest_ROPC_MissingUsername` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant (password, no username) |
| `TestValidateTokenRequest_ROPC_PublicClientWithSecret_Fails` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (password: public, superfluous secret) |
| `TestValidateTokenRequest_ROPC_ResourcePermission_Success` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads` | Duplicate of TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads which tests direct and group-held resource scopes with the real permissions.Checker |
| `TestValidateTokenRequest_ROPC_ResourcePermission_UserLacksPermission` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads` | Duplicate of TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads (resource scope not held is refused) |
| `TestValidateTokenRequest_ROPC_WithOfflineAccess` | `authserver/internal/protocolvalidation/token_grant_password_test.go` | `TestValidateTokenRequest_ROPC_OfflineAccessAlone` | Duplicate of TestValidateTokenRequest_ROPC_OfflineAccessAlone (offline_access beside openid still succeeds) |
| `TestValidateTokenRequest_RefreshToken_PublicClientWithSecret_Fails` | `authserver/internal/protocolvalidation/token_grant_refresh_token_test.go` | `TestValidateTokenRequest_ClientAuthentication` (`authserver/internal/protocolvalidation/client_authentication_test.go`) | Duplicate of TestValidateTokenRequest_ClientAuthentication (refresh_token: public, superfluous secret) |
| `TestACRLevel_MathematicalProperties` | `authserver/internal/record/acr_level_test.go` | `TestACRLevel_IsHigherThan_ExhaustiveMatrix` | Strict total order and associativity/idempotency over the 3-element domain are completely determined by TestACRLevel_IsHigherThan_ExhaustiveMatrix and TestACRMax_ExhaustiveMatrix |
| `TestACRLevel_PriorityMapCompleteness` | `authserver/internal/record/acr_level_test.go` | `TestACRLevel_Priority` | Duplicate of TestACRLevel_Priority which already asserts exact values 1, 2, and 3 for ACRLevel1, ACRLevel2Optional, and ACRLevel2Mandatory |
| `TestACRMax_Commutativity` | `authserver/internal/record/acr_level_test.go` | `TestACRMax_ExhaustiveMatrix` | Mathematical consequence of TestACRMax_ExhaustiveMatrix which asserts the exact symmetric 3x3 result matrix for all 9 ordered pairs of known ACR levels |
| `TestJSONError_ReadsAWrappedErrorDetailsWWWAuthenticate` | `authserver/internal/render/http_helper_logging_test.go` | `TestJSONError_CarriesTheBasicChallengeThrough` | Decision 3 duplicate: exercises the identical wrapped 401 oauth.ErrorDetail WWW-Authenticate branch in JSONError as TestJSONError_CarriesTheBasicChallengeThrough (which also asserts the JSON error body and empty logs) |
| `TestNotFound_RenderFailureAnswers500` | `authserver/internal/render/http_helper_test.go` | `TestNotFound_RenderFailureStillLogsOnce` (`authserver/internal/render/http_helper_logging_test.go`) | Decision 3 duplicate: identical MapFS fixture (layouts/no_menu_layout.html + error.html, missing not_found.html) and routing call as TestNotFound_RenderFailureStillLogsOnce, which strictly subsumes its 500 status and Error: body assertions while also asserting request_id correlation and single ERROR log |
| `TestReasonTwoFactorEnabled_IsStoredWireValue` | `authserver/internal/revocation/revocation_password_grants_test.go` | `TestLogRevokedPasswordGrants_Payload` | Duplicate of TestLogRevokedPasswordGrants_Payload, which already asserts the literal wire string 'two_factor_enabled' from ReasonTwoFactorEnabled |
| `TestInitRoutes_TheRFC8414AddressAnswersHEAD` | `authserver/internal/server/routes_discovery_test.go` | `TestRegisterRoutes_HeadIsAnsweredAsGetOnlyWhereItIsRegistered` (`authserver/internal/server/routes_answers_test.go`) | Duplicate of TestRegisterRoutes_HeadIsAnsweredAsGetOnlyWhereItIsRegistered (which tests HEAD /.well-known/oauth-authorization-server over a real listener including Content-Type, Cache-Control, Vary, and empty body) |
| `TestRegisterRoutes_ApplicationRoutesStillFailWithTheDatabaseDown` | `authserver/internal/server/routes_health_test.go` | `TestInitRoutes_ASettingsFaultIsAnsweredInEachRoutesFormat` (`authserver/internal/server/server_faults_test.go`) | Duplicate of TestInitRoutes_ASettingsFaultIsAnsweredInEachRoutesFormat (which walks every application route including GET /openapi.yaml and asserts 500 text/plain settings failure) |
| `TestInitRoutes_TheTokenEndpointStillRefusesGETWith405` | `authserver/internal/server/server_faults_test.go` | `TestRegisterRoutes_AKnownPathByAnotherMethodIs405WithNoContent` (`authserver/internal/server/routes_answers_test.go`) | Duplicate of TestRegisterRoutes_AKnownPathByAnotherMethodIs405WithNoContent/GET_/auth/token (which asserts 405, empty body, empty Content-Type, and Allow: POST) |
| `TestCanonicalOrigin_ProbeTable` | `authserver/internal/urlmatch/origin_test.go` | `TestCanonicalOrigin_Converts` | Duplicate of TestCanonicalOrigin_Converts which already exercises all 10 origin normalization shapes and more |
| `TestLabels_TheSameBrowserOnTwoPlatformsReadsDifferently` | `authserver/internal/useragent/useragent_test.go` | `TestLabels_ClientHints` | Duplicate of TestLabels_ClientHints, which already asserts exact 'Windows' and 'macOS' OS labels from Sec-CH-UA-Platform |
| `TestStartNewUserSession_StoresTheAddressItIsGiven` | `authserver/internal/usersession/usersession_manager_start_test.go` | `TestStartNewUserSession_PopulatesSessionFields` | Duplicate of TestStartNewUserSession_PopulatesSessionFields, which asserts assert.Same(t, *captured, result) and result.IPAddress == "192.168.1.50" |
| `TestEngines_NumbersAreMenuPositions` | `cmd/goiabada-setup/engines_test.go` | `TestDeployments_EachEngineMenuIsNumberedWithoutAGap` (`cmd/goiabada-setup/deployment_test.go`) | strict subset of TestDeployments_EachEngineMenuIsNumberedWithoutAGap, which checks e.number == strconv.Itoa(i+1) across all 4 engines for local/production/native and across the 3 server engines for kubernetes. |
| `TestGeneratedConfiguration_NamesEachDeploymentTypesFile` | `cmd/goiabada-setup/output_test.go` | `TestEveryConfiguration_KeepsItsSecretsInAFileOfTheirOwn` (`cmd/goiabada-setup/secrets_file_test.go`) | duplicates TestEveryConfiguration_KeepsItsSecretsInAFileOfTheirOwn (which checks description.name, secrets.name, and all secrets across every deployment type) alongside TestGeneratedConfiguration_MatchesTheGoldens (which pins each generator's output byte-for-byte). |
| `TestReport_MuslFromBothScannersIsOneEntryNamingBothImages` | `core/cmd/imagescanreport/main_test.go` | `TestReport_ThePublished172ImagesListMuslAndTheX509Advisory` | strict subset of TestReport_ThePublished172ImagesListMuslAndTheX509Advisory, which runs the same published172 fixture and asserts exact equality with published172Report. |
| `TestReport_TheCVEAndTheGoIdentifierOfOneAdvisoryAreOneEntryNamingItsVulnerableSymbol` | `core/cmd/imagescanreport/main_test.go` | `TestReport_ThePublished172ImagesListMuslAndTheX509Advisory` | strict subset of TestReport_ThePublished172ImagesListMuslAndTheX509Advisory, which runs the same published172 fixture and asserts exact equality with published172Report. |
| `TestRealIP_RewritesRemoteAddr` | `core/httpmw/middleware_realip_test.go` | `TestRealIP_ResolvesResolutionTable` | single trusted-proxy X-Forwarded-For case already covered by TestRealIP_ResolvesResolutionTable through the same RealIP middleware. |
| `TestResolveClientIP` | `core/httpmw/middleware_realip_test.go` | `TestRealIP_ResolvesResolutionTable` | runs the exact same resolveClientIPCases table directly against unexported resolveClientIP that TestRealIP_ResolvesResolutionTable runs through the exported RealIP middleware seam. |
| `TestSecurityHeaders_AssetPolicyLoadsStylesImagesAndFontsOnlyFromTheServer` | `core/httpmw/middleware_security_headers_test.go` | `TestSecurityHeaders` | asserting the exact 7 CSP directives is strictly entailed by TestSecurityHeaders asserting the exact Content-Security-Policy string for secure=false and secure=true; unused policyDirectives helper removed per Decision 4 and rationale comment moved onto TestSecurityHeaders. |
| `TestSecurityHeaders_ReferrerPolicyIsNotNoReferrer` | `core/httpmw/middleware_security_headers_test.go` | `TestSecurityHeaders` | asserting Referrer-Policy is neither no-referrer nor empty is strictly entailed by TestSecurityHeaders asserting Referrer-Policy == 'same-origin' for both secure=false and secure=true; rationale comment moved onto TestSecurityHeaders. |
| `TestLocalizer_NoCtxFallsBackToEnglish` | `core/i18n/i18n_test.go` | `TestT_EnglishKeyResolves` | duplicates TestT_EnglishKeyResolves, which calls T(context.Background(), 'auth.pwd.title') through localizer(ctx) and requires 'Sign in'. |
| `TestJapanese_TraditionalChineseAloneReadsEnglish` | `core/i18n/japanese_test.go` | `TestSimplifiedChinese_TraditionalChineseAloneReadsEnglish` (`core/i18n/simplified_chinese_test.go`) | strict subset of TestSimplifiedChinese_TraditionalChineseAloneReadsEnglish, which asserts the exact same CatalogTag ('en') and T('auth.pwd.title') ('Sign in') for zh-TW and zh-Hant (plus zh-HK and zh-MY) through throughLocaleMiddleware. |
| `TestErrorDetail_Error` | `core/oauth/error_detail_test.go` | `TestErrorDetail_Error_EveryShape` (`core/oauth/error_detail_shapes_test.go`) | duplicates the 'with status' case in TestErrorDetail_Error_EveryShape. |
| `TestErrorDetail_Error_OnlyDetailIsAvailable` | `core/oauth/error_detail_test.go` | `TestErrorDetail_Error_EveryShape` (`core/oauth/error_detail_shapes_test.go`) | exact duplicate of the 'no code and no status is the description alone' case in TestErrorDetail_Error_EveryShape. |
| `TestErrorDetail_HTTPStatus_Missing` | `core/oauth/error_detail_test.go` | `TestNewErrorDetail` | duplicates TestNewErrorDetail, which already asserts NewErrorDetail(...).HTTPStatus() == 0. |
| `TestNewErrorDetail_LargeValues` | `core/oauth/error_detail_test.go` | `TestNewErrorDetail` | ErrorDetail performs no length check or truncation, so storing strings in NewErrorDetail is already held by TestNewErrorDetail. |
| `TestDocumentationGoSnippet` | `core/oauth/pkce_docs_test.go` | `TestGeneratePKCECodeChallenge` (`core/oauth/oauth_test.go`) | opens no documentation file (inline closure only) and duplicates TestGeneratePKCECodeChallenge on the identical RFC 7636 Appendix B test vector; pkce_docs_test.go removed. |
| `TestSplitSpaceDelimited_IsNeverNil` | `core/oauth/space_delimited_test.go` | `TestSplitSpaceDelimited` | TestSplitSpaceDelimited uses testify assert.Equal(t, []string{}, ...) on empty and spaces-only inputs, which fails on a nil slice. |
| `TestServerSideStore_CookieFromOtherKeysGivesAFreshSession` | `core/sessionstore/server_side_store_test.go` | `TestServerSideStore_BothConfiguredKeysSealTheValue` | strictly covered by TestServerSideStore_BothConfiguredKeysSealTheValue, which varies AuthenticationKey and EncryptionKey individually and asserts session.IsNew and backend.loads == 0. |

The pull request's review questioned the evidence recorded for three of these changes, so each was
checked again on `main` at `3e0aae9c4` by breaking the behavior and running the test that still
covers it: `TestEncryptDifferentResults` (rewritten) fails when `EncryptText` reads no random bytes
into its nonce; `TestJSONRefusals_AreInThePagesLanguage` fails (`expected: 404`, `actual: 400`) when
`JSONNotFound` answers 400, which covers the merged `TestJSONNotFound_Answers404WithoutLogging`; and
`TestInitMiddleware_CSRFPolicy` fails when `initMiddleware` stops registering `httpmw.CSRF`, which
covers the merged `TestInitMiddleware_CSRFIsRegistered`.

#### Tests made cheaper

- **Changes (`src/authserver/cmd/goiabada-authserver`):** added checkpointed SQLite snapshot helpers `writeSeededDatabase` (`main_signal_test.go`), `newMigratedTestMigrator` (`migrate_test.go`), and `newTestMigratorAt` (`migrate_email_case_test.go`) so tests whose subject is not migration or seeding copy pre-migrated/pre-seeded SQLite snapshots rather than replaying all migrations from empty; kept `runMainSignalledAtNoListener` (`main_signal_test.go`) only for legacy two-step bootstrap (`TestMain_ASignalDuringALegacyBootstrapStillSaysTheServerStopped`), while keeping both single-step startup-signal tables (`TestMain_AShutdownSignalDuringStartupStopsCleanly` and `TestMain_AStopLeavesTheSQLiteDatabaseInOneFile`) on the serial live-listener setup (`runMainSignalledAt`) so a delayed `SIGTERM` still finds the child able to wait for it and exit 0 cleanly (R1-2); and marked isolated tests and subtests (isolated temp dirs, databases, and held listeners) with `t.Parallel()`. Every test calling `freePort`/`freePorts`, mutating global `slog` or process env, using `holdTheFile`, or signalling the test process stays serial. Added 2 snapshot-helper tests (`TestWriteSeededDatabase_WritesIndependentCheckpointedCopies`, `TestNewTestMigratorAt_WritesIndependentCopiesAtTargetVersion`, bringing `slice-4` from `247` to `249` tests). No assertion was weakened.
- **Benchmark (`./run-tests.sh --type internal --race --no-build`, `authserver/cmd/goiabada-authserver` `ok` line, target `<= 75 s`):** `151.948 s → 59.072 s` (starting baseline at `30b99adef`: `151.3 s` and `149.4 s`; overall internal `-race` wall time dropped from `2m40s` to `1m4s`).
- **Flakiness proof:** passed 10 consecutive single-invocation `-race` runs (`for i in 1..10; do CGO_ENABLED=1 go test -race -count=1 ./cmd/goiabada-authserver/ || exit 1; done`: `62.28 s`, `60.57 s`, `58.75 s`, `59.24 s`, `58.60 s`, `57.12 s`, `57.49 s`, `57.11 s`, `55.04 s`, `59.85 s`).
- **Affected package race times (before → after, single `-race` run of `modules`):**
  - `src/authserver/internal/data/commondb`: `29.86 s → 3.53 s` (`-26.33 s`) — deterministic `scriptedExec.onEnter` cancellation via `handCtx` for 4 `RunInTransaction` deadline tests (`5.00 s → 0.00 s` each), `testing/synctest.Test` with a 5 s fake-clock `context.WithTimeout` for the commit-after-deadline subtest (`5.00 s → 0.00 s`, immune to real scheduler delays, R1-5), and `t.Parallel()` across the 144 `(record, dialect)` subtests of `TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine` (`2.98 s → 1.07 s`).
  - `src/authserver/internal/data/sqlitedb`: `11.22 s → 1.45 s` (`-9.77 s`) — replaced the 5 s timeout in `interruptAQuery` with a registered SQLite scalar function (`test_signal_step`) that signals from inside `sqlite3_step` execution before `cancel()` (R1-6), dropping `TestNew_EveryConnectionIsConfigured` (`5.04 s → 0.01 s`) and `TestDatabase_CloseLeavesOneFileAfterAnInterruptedQuery` (`5.04 s → 0.02 s`); mutation-verified against `sqlitedb.Close`'s WAL checkpoint and verified with a 150 ms pre-query connection hold.
  - `src/core/palette`: `15.99 s → 3.64 s` (`-12.35 s`) — eliminated per-candidate `fmt.Fprintf` and rejected-map allocations in `TestDerive_NoPairOfWorkedOutAndEnteredColorsFailsOverAllOfSRGB`'s 4,000-set generator and parallelized the 4,000 independent `Derive` + `Check` evaluations across `GOMAXPROCS` workers (`14.89 s → 2.53 s`); all 4,000 sets, `sets[0]`, `sets[3999]`, and totals (`921`, `7`) stay identical.
  - `src/adminconsole/internal/renderintegration`: `39.59 s → 27.30 s` (`-12.30 s`) — shared one immutable `sharedRenderer` and precompiled `scriptTagRe` in `helpers_test.go` (and the 3 direct-`render.New` costly files), replaced per-call regex scans in `tagWith` with linear `strings.Index` tag extraction, and added `t.Parallel()` to subtests in `name_order`, `custom_css`, and `footer` render tests (all 7 costly tests dropped below `1.00 s`: `2.36 s → 0.66 s`, `1.64 s → 0.21 s`, `1.48 s → 0.13 s`, `1.40 s → 0.32 s`, `1.35 s → 0.35 s`, `1.31 s → 0.63 s`, `1.14 s → 0.90 s`).
  - `src/authserver/internal/emaildelivery`: `20.38 s → 10.27 s` (`-10.11 s`) — added `t.Parallel()` to the isolated `smtp_deadline_test.go` tests and `none`/`ssltls` subtests (`8.31 s → 5.01 s`), shared one `render.Renderer` and parallelized subtests in `TestSendEmail_EveryBuiltInEmailIsSentWithItsText` (`2.05 s → 0.14 s`), and parallelized the 9 subtests of `TestSendEmail_AFailedHelloIsAConnectionFailure` (`1.22 s → 0.40 s`).
  - `src/adminconsole/cmd/goiabada-adminconsole`: `23.16 s → 13.05 s` (`-10.10 s`) — added `t.Parallel()` to the 6 isolated child-process tests (and isolated subtests) that use neither `freePorts` nor `t.Setenv` (`main_check_authserver_test.go` ×3, `main_command_line_test.go` ×1, `internal_https_test.go` ×1, `internal_ca_test.go` ×1); the 5 `freePorts` tests and 1 `t.Setenv` test stay serial.
  - `src/core/i18n`: `17.61 s → 8.97 s` (`-8.64 s`) — cached parsed embedded TOML catalogs in `loadCatalogFlat` (returning `maps.Clone` for caller isolation) and short-circuited `authServerScopes` when a value lacks literal `"authserver:"` (`TestCatalog_TranslationsNameTheAuthServerScopesEnglishNames` `1.71 s → 0.08 s`, `TestCatalog_TranslationsMatchEnglish` `1.03 s → 0.37 s`).
  - `src/authserver/internal/dpop`: `7.71 s → 1.93 s` (`-5.78 s`) — jumped `proofOfLength` near `(n - baseLen)*3/4` instead of linearly signing from `pad = 0` (`TestCheck_OneProofOfAtMost8KiB` `6.02 s → 0.02 s`).
  - `src/authserver/internal/server`: `15.93 s → 11.40 s` (`-4.53 s`) — parallelized `TestInitRoutes_LimitersAreRegisteredOnTheProductionRoutes` (`2.68 s → 0.67 s`), `TestInitRoutes_TheDefaultConfigurationLimitsWhatAnEmailCounts` (`2.32 s → 1.20 s`), and their isolated subtests; synchronized the static-fingerprint coalescing test on actual goroutine contention inside `fingerprint` (R1-4, `1.00 s → 0.01 s`).
  - `src/authserver/internal/render` (`10.42 s → 8.94 s`), `src/adminconsole/internal/render` (`3.69 s → 2.96 s`), `src/adminconsole/internal/server` (`14.38 s → 13.86 s`), `src/authserver/internal/handlers/apihandlers` (`23.52 s → 22.70 s`), and `src/core/timezones/generate` (`2.68 s → 2.26 s`) — reused one `Renderer` per brand with a read-only stub in `TestEmails_EveryDefinedEmailIsDrawnInlineAlone` (`1.24 s → 0.07 s` top / `~0.5 s` wall), replaced `testify/mock` + `reflect.DeepEqual` over the 2 MiB upload in `TestBrandAssetPost_StoresEachKindUnattachedAndAnswersItsURL` with a typed stub and `bytes.Equal` (`1.41 s → 0.12 s`), used `gzip.BestSpeed` for the oversized-decompression fixture in `TestGenerate_RefusesTheDownload` (`1.12 s → 0.71 s`), and synchronized all four fingerprint-coalescing tests on actual goroutine contention inside `fingerprint` (or a duplicate `fsys.started` signal) so even a 250 ms delay before the second goroutine enters catches concurrent double reads (R1-4, `1.00 s → 0.00–0.02 s` each).
  - **Combined across the 14 touched packages:** `236.14 s → 132.27 s` (`-103.88 s`, `-44.0%`).
- **41 tests left as-is (decision 7):** 6 real timeout/deadline tests (`apiclient` 10.75 s, `adminconsole/internal/server` 10.01 s, `turnstile` 3 × 3.00 s, `droptestdb` 1.00 s), 11 startup/migration/seeding/child-process tests (`datafactory` ×3, `bootstrap` ×3, `adminconsole/cmd` 5 `freePorts` tests), 2 process-isolation tests (`passwordhash::TestCostOutsideGoTest`, `sessionkeys::TestStoredTokenResponse_APreviousBinaryReadsWhatItWrites`), 7 SQLite snapshot/statement-count tests (`sqlitedbtest`, `legaldocuments` ×2, `accounthandlers`, `issuance`, `apihandlers`, `handlers`), 12 first-`i18n.builtIn` package-binary catalog loads (`~1.0–1.2 s` once per package), and 3 irreducible-cost tests (`handler_auth_otp_test.go` 30 s TOTP boundary guard, `refusal_language_settings_test.go` 2× production 4096-bit RSA rotation, and `body_limit_padding_test.go` >1 MiB loopback TCP stream).

#### Wall-clock comparisons (#872)

- **Decision 6 (`#872`) wall-clock closeout:** a full scan across every non-`#1049`/`#1054` unit test file confirms **zero** unsettled wall-clock comparisons remain:
  - **Rule 1 (existing clock field wired/pinned, 7 rewritten tests):** `core/sessionstore` (`server_side_store_test.go` ×2), `authserver/internal/usersession` (`usersession_manager_start_test.go` ×2, `usersession_manager_test.go` ×1), and `authserver/internal/handlers` (`handler_auth_otp_test.go` ×1, `handler_auth_password_cap_test.go` ×1).
  - **Rule 2 (defaulting `now func() time.Time` clock field added without changing constructor signatures, 56 rewritten tests + 1 added step-back test across 8 product types):** `cleanup.Worker` (12 rewritten + `TestWorker_Poll_UsesEachPollsClockReadingEvenWhenTheClockStepsBack` stepping the clock backwards between polls), `commondb.Database` (5 rewritten: `TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration` + `default_clock` subtest, plus the 4 narrow-write/statement tables `TestUserNarrowWrites_SendTheirStatementOnEveryEngine`, `TestGrantStatements_SendTheirStatementOnEveryEngine`, `TestSessionStatements_SendTheirStatementOnEveryEngine`, and `TestServerRecordStatements_SendTheirStatementOnEveryEngine` wired in R1-3 to exact `Database.now` comparison), `accountvalidation.ProfileValidator` (1 rewritten), `issuance.TokenIssuer` (30 rewritten across 9 files), `authflow.PasswordProof` (1 rewritten), `authserver/internal/server.Server` (3 rewritten), `adminconsole/internal/server.Server` (3 rewritten), and `adminconsole/internal/middleware.JWT` (1 rewritten).
  - **Rule 3 (1-minute wall-clock tolerance where no struct clock field applies — route-table handlers, package-level functions, cross-package unexported clocks, or default-clock checks):** passes backward wall-clock steps of up to 1 minute (and can still fail on a larger step), catches timestamps off by more than 1 minute (not by less), and relies on each test's own stored-instant comparisons for lifetime lengths where present. Complete list of Rule 3 tests (29 rewritten tests + 2 default-clock checks; `handler_api_account_otp_test.go:670` already carried `time.Minute` before `#1053`):
    - `src/authserver/cmd/goiabada-authserver/session_store_test.go::TestNewSessionStore_ASignedInCookieFollowsTheRowsExpiryWhileTheRuleKeepsItSignedIn` (`slice-4`)
    - `src/authserver/internal/server/server_session_refresh_test.go::TestInitMiddleware_OnlyThePageBranchRefreshesTheSessionAndSendsItsCookie` (`slice-5`)
    - `src/authserver/internal/data/commondb/session_statements_test.go::TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration/default_clock` (default-clock check, `slice-6` / `slice-23`)
    - `src/authserver/internal/parkedrequest/parkedrequest_test.go::{TestPark_StoresTheEndpointDigestAndNeverTheHandle, TestConsume_TheReadIsHandedTheCurrentTimeAsItsExpiryPredicate}` (`slice-8`)
    - `src/authserver/internal/userconsent/userconsent_test.go::{TestRecord_CreatesAConsentWhenNoneIsStored, TestRecord_ReplacesAStoredConsentWholeAndRefreshesItsDate}` (`slice-8`)
    - `src/authserver/internal/usersession/usersession_manager_start_test.go::TestNewManager_StoresItsDependencies` (default-clock check, `slice-9`)
    - `src/authserver/internal/handlers/handler_authorize_post_test.go::TestHandleAuthorizePost_ParksTheRequestAndAnswersWithA303ToAGet` (`slice-12`)
    - `src/authserver/internal/handlers/handler_logout_parking_test.go::TestHandleLogoutPost_ParksConfirmedHintAndRedirectsToGet` (`slice-13`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_account_email_pending_test.go::TestHandleAccountEmailPendingDelete_CancelsActivePendingChange` (`slice-14`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_account_email_test.go::TestHandleAccountEmailPut_StoresPendingChangeAndMailsSealedCode` (`slice-14`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_account_email_verification_test.go::{TestHandleAccountEmailVerificationSendPost_TheCooldownIsTheAccounts, TestHandleAccountEmailVerificationSendPost_ClaimsTheCodeInOneConditionalWrite, TestHandleAccountEmailVerificationSendPost_ALostClaimSendsNothing, TestHandleAccountEmailVerificationSendPost_PendingEmailChange}` (`slice-14`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_account_export_test.go::{TestHandleAccountExportGet_AnswersTheCallersOwnDocumentAsAFileToSave, TestHandleAccountExportGet_GzipWhenTheCallerAcceptsIt}` (`slice-14`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_user_export_test.go::{TestHandleUserExportGet_AnswersTheDocumentAsAFileToSave, TestHandleUserExportGet_GzipWhenTheCallerAcceptsIt, TestHandleUserExportGet_AWriterWithNoDeadlineStillAnswers}` (`slice-14`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_users_crud_test.go::TestHandleUserCreatePost_InsertsTheUserHoldingItsResetCode` (`slice-14`)
    - `src/authserver/internal/handlers/apihandlers/handler_api_legal_documents_test.go::TestLegalDocumentPublish_FreezesTheDraftAsTheNextVersion` (`slice-15`)
    - `src/authserver/internal/emaillinks/link_marker_test.go::{TestSaveAndGetLinkMarker, TestSaveLinkMarkerRefreshesTheSameContinuation}` (`slice-16`)
    - `src/authserver/internal/handlers/accounthandlers/handler_account_register_replacement_test.go::TestHandleRegisterPost_WithVerificationADeadRowIsReplacedWithAFreshLink` (`slice-16`)
    - `src/authserver/internal/handlers/accounthandlers/handler_forgot_password_test.go::TestHandleForgotPasswordPost` (`slice-16`)
    - `src/authserver/internal/legaldocuments/acceptance_test.go::TestRecordAcceptances_WritesEachVersionNotYetAccepted` (`slice-16`)
    - `src/adminconsole/internal/handlers/handler_auth_callback_test.go::{TestHandleAuthCallbackPost_SignsInAndRotatesTheIdentifier, TestHandleAuthCallbackPost_CopiesThePageLanguageIntoTheSession, TestHandleAuthCallbackPost_AFailedProfileReadSignsInOnAutomatic}` (`slice-19`)
  - `#872` closes on this basis.

#### Coverage and mutations, before and after

- **Unit coverage comparison (`30b99adef` vs final tree, four unit inputs merged):** measured on isolated copies of the starting commit `30b99adef` (apart from the audit coverage baseline commit `9982677d6`) and the final tree using `./run-tests.sh --type <tier> --no-build --cover` across `internal`, `core`, `adminconsole`, and `setup` plus each tier's `untested-<tier>.coverprofile`:

  | Module | Packages | Statements (`30b99adef` → after) | Covered (`30b99adef` → after) | Unit % (`30b99adef` → after) | Delta |
  |---|---:|---:|---:|---:|---:|
  | `core` | 46 | 4,365 → 4,365 | 4,121 → 4,123 | 94.4% → 94.5% | +2 |
  | `authserver` | 75 | 28,084 → 28,103 | 23,708 → 23,785 | 84.4% → 84.6% | +77 |
  | `adminconsole` | 23 | 9,357 → 9,363 | 7,588 → 7,654 | 81.1% → 81.7% | +66 |
  | `goiabada-setup` | 1 | 4,153 → 4,153 | 3,988 → 4,007 | 96.0% → 96.5% | +19 |
  | **Total (excluding mocks and test-support)** | **145** | **45,959 → 45,984** | **39,405 → 39,569** | **85.7% → 86.0%** | **+164** |
  | *Mocks and test-support (excluded from totals)* | *23* | *17,463 → 17,463* | *8,515 → 8,528* | *48.8% → 48.8%* | *+13* |

  - **Block-by-block accounting:**
    - *Unchanged product files:* **+139** statements gained across 21+ packages (including `+7` in `adminclienthandlers/handler_admin_client_authentication.go` from review fix R1-8); **0** deterministic blocks lost. The initial comparison surfaced one deterministic loss — `adminconsole/internal/handlers/adminuserhandlers/handler_admin_user_phone.go:131-133` (`2` statements, previously hit incidentally because `TestAdminUserHandlers_ThePhoneWriteCarriesTheRequestsContext` failed on `GetUserByID` before reaching `UpdateUserPhone`, which slice 19 fixed) — and slice 23 restored it with `TestHandlePhonePost_ForwardsGetUserErrorBeforeUpdating` (`handler_admin_user_phone_test.go`, mutation-proven). The only remaining diff block in unchanged product files (`authserver/internal/data/sqlitedb/db.go:150.4,152.1`, `2` statements) is a nondeterministic signal-delivery timing artifact in `cmd/goiabada-authserver` (confirmed by running `30b99adef` twice: run 1 hit both `:87` and `:150-152` for `88.8%`, run 2 hit only `:87` for `86.5%`, matching `9982677d6`'s `86.5%` and the final tree's `86.5%`). Similarly, the one support-package diff block (`authserver/internal/otp/otptest/otptest.go:85-87`, `2` statements) runs only when wall-clock time falls within the final 2 seconds of a 30-second TOTP window.
    - *22 edited product files (all decision 6 clock wiring):* all **25** newly added statements are covered (`commondb/db.go:96`'s `return time.Now()` default branch was covered in slice 23 via `TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration/default_clock`, mutation-proven; the 7 additional `commondb` files wired in review fix R1-3 replaced `time.Now().UTC()` in place with `d.currentTime().UTC()`, adding 0 statements), and every edited file has `uncovered_after <= uncovered_before` (`adminconsole/internal/middleware/middleware_jwt.go` dropped from `2 -> 0` uncovered; the other 21 files kept identical uncovered counts).
    - *Statements left without a unit test from removals:* **none** (`0` blocks / `0` statements across all 186 merges and 2 `slice-9` removals).
- **`go-mutesting` comparison (all 18 baseline targets vs [go-mutesting-baseline.csv](test-audit/go-mutesting-baseline.csv)):** rerun on isolated repository copies under `/tmp` using the exact baseline tool revision (`v0.0.0-20261002081621-9ce5f731e321`) and `exec-classify.sh` wrapper (including `core/rfc3986` and `core/sessionstore` rerun after review fix R1-9). The 4 targets whose product files changed for decision 6 are compared by counts; the 14 unedited-product targets matched their baseline checksum sets 100% and were compared mutant by mutant:

  | Target | Mode | Unique | Caught | Did not build | Timed out | Surviving | Run failed | Caught / buildable |
  |---|---|---:|---:|---:|---:|---:|---:|---:|
  | `core/oauth` | exact | 157 → 157 | 134 → 133* | 9 → 9 | 0 → 0 | 14 → 12 | 0 → 3* | 90.5% → 89.9%* |
  | `core/rfc3986` | exact | 366 → 366 | 263 → 269 | 33 → 33 | 6 → 6 | 64 → 58 | 0 → 0 | 79.0% → 80.8% |
  | `core/sessionstore` | exact | 315 → 315 | 200 → 210 | 26 → 26 | 0 → 0 | 89 → 79 | 0 → 0 | 69.2% → 72.7% |
  | `authserver/internal/urlmatch` | exact | 355 → 355 | 233 → 235 | 31 → 31 | 0 → 0 | 91 → 89 | 0 → 0 | 71.9% → 72.5% |
  | `authserver/internal/protocolvalidation` | exact | 490 → 490 | 382 → 382 | 59 → 59 | 0 → 0 | 49 → 49 | 0 → 0 | 88.6% → 88.6% |
  | `authserver/internal/issuance` | counts | 455 → 456 | 306 → 309 | 55 → 55 | 0 → 0 | 94 → 92 | 0 → 0 | 76.5% → 77.1% |
  | `authserver/internal/dpop` | exact | 562 → 562 | 284 → 285* | 68 → 68 | 11 → 10* | 199 → 197 | 0 → 2* | 57.5% → 57.7%* |
  | `authserver/internal/usersession` | counts | 160 → 161 | 115 → 118 | 19 → 19 | 0 → 0 | 26 → 24 | 0 → 0 | 81.6% → 83.1% |
  | `authserver/internal/permissions` | exact | 74 → 74 | 55 → 55 | 17 → 17 | 0 → 0 | 2 → 2 | 0 → 0 | 96.5% → 96.5% |
  | `authserver/internal/revocation` | exact | 306 → 306 | 198 → 201 | 35 → 35 | 0 → 0 | 73 → 70 | 0 → 0 | 73.1% → 74.2% |
  | `authserver/internal/ratelimit` | exact | 149 → 149 | 106 → 112 | 23 → 23 | 0 → 0 | 20 → 14 | 0 → 0 | 84.1% → 88.9% |
  | `authserver/internal/accountvalidation` | counts | 315 → 316 | 232 → 239 | 25 → 25 | 0 → 0 | 58 → 52 | 0 → 0 | 80.0% → 82.1% |
  | `authserver/internal/encryption` | exact | 40 → 40 | 28 → 33 | 2 → 2 | 0 → 0 | 10 → 5 | 0 → 0 | 73.7% → 86.8% |
  | `authserver/internal/backchannel` | exact | 140 → 140 | 66 → 70 | 27 → 27 | 1 → 1 | 46 → 42 | 0 → 0 | 58.4% → 61.9% |
  | `authserver/internal/handlers (token)` | exact | 125 → 125 | 103 → 107 | 11 → 11 | 0 → 0 | 11 → 7 | 0 → 0 | 90.4% → 93.9% |
  | `authserver/internal/handlers (authorize)` | exact | 59 → 59 | 47 → 49 | 5 → 5 | 0 → 0 | 7 → 5 | 0 → 0 | 87.0% → 90.7% |
  | `adminconsole/internal/oauthclient` | exact | 299 → 299 | 191 → 192 | 58 → 58 | 2 → 2 | 48 → 47 | 0 → 0 | 79.3% → 79.7% |
  | `adminconsole/internal/middleware` | counts | 157 → 158 | 100 → 108 | 36 → 36 | 2 → 2 | 19 → 12 | 0 → 0 | 82.6% → 88.5% |
  | **Total (all 18 targets)** | — | **4,524 → 4,528** | **3,043 → 3,107*** | **539 → 539** | **22 → 21*** | **920 → 856** | **0 → 5*** | **76.4% → 77.9%*** |

  - **Zero `caught → surviving` regressions** across all 4,528 mutants. **64** fewer mutants survive (`920 → 856`), and all 4 new mutants introduced by decision 6's `currentTime()` branches are caught.
  - *Note on the 5 `run failed` records (`core/oauth` ×3, `authserver/internal/dpop` ×2):* all five are unbounded-allocation infinite-loop mutations in untouched test areas (`src/core/oauth/error_description.go` `i += width` / `i <= len(description)`, and `src/authserver/internal/dpop/htu.go` `i += 2`; neither `error_description_test.go` nor `htu_test.go` changed in `#1053`). Under the dev container's memory ceiling, Linux OOM-killed the test process (`signal: killed` after 13–17 s inside `TestConformErrorDescription/emoji_becomes_one_question_mark_per_rune` and `htu.go` tests) before Go printed `fatal error: runtime: out of memory` (4 `caught` and 1 `timed out` in baseline). None survived; counting those 4 baseline-`caught` OOM kills brings `core/oauth` to `136 / 148 (91.9%)`, `authserver/internal/dpop` to `286 / 494 (57.9%)`, and the 18-target total to `3,111 / 3,989 (78.0%)`.

#### Open gaps

- **Consolidated open gaps left recorded (outside single-test local fixes):**
  - *Core & setup wizard:* `core/rfc3986` remaining low-level IPv4/IPvFuture/hex/percent-encoding boundary mutants (`64 -> 58` surviving after R1-9, candidate for targeted table/property tests); `goiabada-setup` `validatePort` digit-accumulation overflow and `validateObjectName` per-label 63-char RFC 1123 check (product behavior intentionally untouched in `#1053`), plus live-TTY/SQL-driver paths (`main.go`, `prompt.go`, `dbcheck.go`).
  - *Auth server:* live-engine CLI/generator paths (`cmd/schemadump`, `cmd/droptestdb`); `data/transaction_retry.go` (`RunInTransactionRetryingConflict`), `data/pool.go` (`ApplyTo`), `internal/recovery/Run`, and `emaillinks/activation_lifetime.go` (exercised in `#1055`); `cleanup.Worker.Start/run` goroutine loop; `apihandlers` read/session endpoints covered at the integration tier (`#1056`: `HandleAccountConnectedClients*`, `HandleAccountConsentsGet`, `HandleGroup{Attributes,Members,Search}*`, `HandlePermissionUsersGet`, `HandleUser{Permissions,Attributes}*`, `HandlePhoneCountriesGet`, `HandleSession*`, `HandleAuditEventTypesGet`, `HandleClient{BrandPut,IntrospectionResourcesGet,PermissionsGet}`, `HandleResources*`, `HandleSettings{AuditLogs,Email,Tokens}Get`, `HandleSettingsKeyDelete`).
  - *Admin console:* low-coverage form/error-path branches in `adminsettingshandlers` (`HandleTokensPost`, `HandleAuditLogsPost`), `admingrouphandlers` (`HandleSettingsPost`), `adminresourcehandlers` (`HandleNewPost`, `HandleSettingsPost`), `adminclienthandlers` (`HandleGenerateNewSecretGet`), malformed multipart/JSON paths on picture/logo/session handlers, `accounthandlers/HandleLogoutPost` local session clear, missing newer-handler rows in `reqctx`/`request_context` sweeps, and 3 thin templates without dedicated `renderintegration` specs (`admin_users_picture.html`, `admin_groups_members_add.html`, `admin_resources_users_with_permission_add.html`).

#### For the later slices

- **Consolidated observations for later audit slices (verified unit overlaps; each later audit decides removals on its own per-behavior evidence):**
  - **For `#1055` (data tier):**
    - *Verified unit overlaps:* `core/sessionstore` (`server_side_store_test.go`, `refresh_test.go`, `keep_signed_in_test.go`) covers in-memory cookie crypto/rotation/AAD/refresh rules; `authserver/internal/data/commondb` (`user_narrow_writes_test.go`, `grant_statements_test.go`, `session_statements_test.go`, `server_record_statements_test.go`, `record_mapping_test.go`) verifies dialect SQL text, placeholders, and bound parameters across all four dialects; `authserver/internal/bootstrap/seed_test.go` covers single-transaction rollback and validation on SQLite; `cmd/goiabada-setup/connection_strings_test.go` covers DSN/TLS parsing; and `usersession`/`revocation`/`issuance`/`recovery` unit tests hold in-memory CAS and ordering logic.
    - *Left to `#1055` (not covered by unit tests):* real-engine SQL execution across MySQL/PostgreSQL/SQL Server/SQLite, schema constraints/indexes/collations/timestamp precision, row locking and deadlock/conflict retry (`data/transaction_retry.go`, `data/pool.go`), cross-engine bootstrap parity, `recovery.Run`, and `emaillinks` pre-registration sweeps. Remove a data test only after `#1055` shows a specific unit test catches the same engine-level failure.
  - **For `#1056` (integration tier):**
    - *Verified unit overlaps:* `authserver/internal/{protocolvalidation,accountvalidation,urlmatch,dpop,issuance,revocation,permissions}` and `authserver/internal/handlers/` cover OAuth2/OIDC parameter syntax, PKCE, DPoP proof/nonce/replay/refresh binding, RFC 9207 `iss`, RFC 7009 revocation, RFC 7662 introspection, RFC 7591 DCR, ceremony binding/12-step proofs/password cap, and `authserver/internal/handlers/apihandlers/` covers administrative policy ceilings (`grant`, `target`, `client`, `brand`, `settings`, `allowance`, `introspection-resource`, `last-administrator`) and optimistic-concurrency list saves; `authserver/internal/server/` covers mounted middleware/rate-limiter/CSRF/CORS/Turnstile chains.
    - *Uncovered / integration-owned paths kept visible:* `apihandlers` read and session endpoints listed in the open-gaps bullet above (`HandleAccountConnectedClients*`, `HandleAccountConsentsGet`, `HandleGroup{Attributes,Members,Search}*`, `HandlePermissionUsersGet`, `HandleUser{Permissions,Attributes}*`, `HandlePhoneCountriesGet`, `HandleSession*`, `HandleAuditEventTypesGet`, `HandleClient{BrandPut,IntrospectionResourcesGet,PermissionsGet}`, `HandleResources*`, `HandleSettings{AuditLogs,Email,Tokens}Get`, `HandleSettingsKeyDelete`), plus end-to-end routing, real cookie/session/DB persistence, and multi-engine protocol flows. Any consolidation of overlapping tests in `api_account_*`, `api_users_*`, `api_groups_*`, `api_brands_*`, `api_clients_*`, `api_settings_*`, or ceiling suites belongs to `#1056`'s per-behavior evidence.
  - **For `#1057` (Playwright e2e tier):**
    - *Verified unit overlaps:* `adminconsole/internal/renderintegration/` covers rendered HTML contracts for the tested templates (14 locales, RTL/LTR bidi isolation, name order, WCAG `autocomplete`, inline refusal focus/ARIA, brand/footer/safe-mode layouts); `adminconsole/internal/apiclient/wire_characterization_test.go` covers the `AuthServerClient` HTTP wire contract; `adminconsole/internal/handlers/` covers tested handler branches (including `HandleAuthenticationPost`, `HandleOAuth2FlowsPost`, `HandleKeysRevokePost`, and attribute IDOR guards); and `adminconsole/web/*_test.go` executes client-side JS logic under Node (`brand_*`, `email_template_*`, `utils.js` searchable lists/plurals/durations/IME).
    - *Uncovered / browser-owned paths kept visible:* the 3 templates without dedicated `renderintegration` tests (`admin_users_picture.html`, `admin_groups_members_add.html`, `admin_resources_users_with_permission_add.html`), the low-coverage admin console handler paths listed in the open-gaps bullet above (`HandleTokensPost`, `HandleAuditLogsPost`, `admingrouphandlers/HandleSettingsPost`, `adminresourcehandlers/{HandleNewPost,HandleSettingsPost}`, `HandleGenerateNewSecretGet`, malformed multipart/JSON picture/logo/session paths, `accounthandlers/HandleLogoutPost`), and live browser CSS layout, JavaScript DOM interaction, and full auth-server + admin-console round-trips. Any removal of a Playwright spec belongs to `#1057`'s own per-behavior verification.
  - **For `#1049` (guards):** 1,388 top-level tests across 272 files (`254` whole + `18` mixed, including `src/authserver/web/submit_once_test.go::TestTemplates_CredentialFormsSubmitOnce`) are enumerated above, including the 4 support packages (`pkgload`, `refgraph`, `docsreader`, `sourceroot`) with their `ownershipdump`/`schemadump` generator dependencies and the cross-reference to `#1054`'s 3 link test files (`9` tests).

### Link checks (#1054)

One light pass over the docs build's three link checks and the four Go link test files. No product code changed, no test moved tier, and no test was added.

#### What each check protects

- **`starlight-links-validator` (`site/astro.config.mjs`):** fails `npm run build` on any internal link in the docs content collection that names no built page or no heading fragment on its target (excluding `http://localhost` examples via `errorOnLocalLinks: false`, `/llms.txt`, `/llms-full.txt`, and the two generated API reference bases).
- **Shipped-link check (`site/checks/shipped-links.mjs`, `site/checks/shipped-links.test.mjs`):** scans text files under `src/` (skipping binaries and `.git`, `node_modules`, `tmp`, `.devdata`) for `http(s)://goiabada.dev` links and fails `npm run build` if any names no built page or heading id on its page, or if `src/` cannot be read or holds zero links.
- **API reference link check (`site/checks/api-reference-links.mjs`, `site/checks/api-reference-links.test.mjs`):** scans every built HTML page in `site/dist/` for non-tab `<a>` links under the generated Admin API (`reference/api/admin`) and Account API (`reference/api/account`) bases and fails `npm run build` if any names no built page or heading id, or if zero links into those bases are found.
- **`src/authserver/internal/emaillinks/reset_links_test.go` (auth server unit tier):** protects the exact shape of emailed password-reset and account-activation links (with and without a sign-in `ceremony` parameter, with an explicit port on the no-sign-in link, and never carrying an email address) and their first-hop continuation redirects, query round-tripping of the `code` parameter (including adversarial characters), and that the code generator's alphabet is RFC 3986 unreserved.
- **`src/authserver/internal/handlers/accounthandlers/sign_in_link_test.go` (auth server unit tier):** protects that all seven renders of the forgot-password and self-registration pages without a sign-in (GET, POST refusal, and Turnstile challenge refusal for each flow, plus the forgot-password reset-sent page) pass `adminConsoleBaseUrl` to the template so the back-to-sign-in link targets the admin console instead of a broken relative `/account/profile` path.
- **`src/adminconsole/web/table_links_test.go` (admin console unit tier):** protects WCAG 2.2 SC 1.4.1 link distinguishability in both copies of `tailwindcss/ui.css` and both built `static/main.css` files (admin console and auth server), requiring the base `.text-link` rule to set `text-decoration: underline` and rejecting `text-decoration` or `text-decoration-line` declarations containing `none` in rules whose selectors explicitly contain the `.text-link` class token.
- **`src/authserver/tests/integration/consent_client_document_links_test.go` (auth server integration tier):** protects that a client's privacy policy and terms of service URLs are linked on `/auth/consent` whenever set (independently of each other and with display switches off) with `target="_blank"`, `rel="noopener noreferrer"`, and the screen-reader `(opens in a new tab)` notice, and that dynamic client registration keeps a same-host `policy_uri`, drops an off-host `tos_uri`, and links only the kept URL on consent.

#### External sites and `Docs` job failures

No link check fetches a page from another site: the docs build's three link checks read only the built pages and the repository's own files, the Go unit link tests work inside the test process, and the consent link tests ask only the auth server the test run started on the same machine and read the links from its HTML response. A failed link check therefore never reflects a transient failure of another site. Instead, a failure in the docs build's link checks points to a missing page or heading or a check that reached nothing to check (reported explicitly on an unreadable source tree or a zero-link scan), while a failure in the Go link tests reports a local assertion failure (such as a mismatched URL, missing template variable, CSS underline override, or missing consent link attribute) or — for the consent link tests, as for any integration test — a failure of the test's own setup, server, or database.

None of the `Docs` job's nine failures in the audit's window (2026-10-12 to 2026-12-05) was a link failure: eight were Docker Hub rate limits (HTTP 429) on the `node` base image, closed since by #867's mirror, and one was a script without its execute permission (`site/checks/docs-browser.sh: Permission denied`). The docs' links to other sites (about 110, mostly to `rfc-editor.org`, `github.com`, and `openid.net`) stay unchecked on purpose, keeping every link check deterministic.

#### Tests removed or changed

| File | Test | Outcome | Why | What still catches its failure |
|---|---|---|---|---|
| `src/authserver/internal/emaillinks/reset_links_test.go` | `TestResetPasswordLink` | Removed | The typical row repeated `TestResetPasswordLink_CarriesTheSignIn` (now `TestResetPasswordLinkAndContinuation`) word for word; the trailing-slash and empty-base-URL rows pinned addresses the auth server refuses at start-up since #713; the explicit-port row (`http://localhost:9090`) moved into `TestResetPasswordLinkAndContinuation`. | `TestResetPasswordLinkAndContinuation` (in the same file, now asserting the no-sign-in link on `http://localhost:9090` with its port) catches reset-link shape, missing base URL, dropped port, and extra parameters; `TestLoad_TheThreeBaseURLsAreHeldToTheBaseURLRule` (`src/authserver/internal/config`) holds the start-up base-URL refusal that makes the slash and empty rows unreachable. |
| `src/authserver/internal/emaillinks/reset_links_test.go` | `TestAccountActivateLink` | Removed | The trailing-slash and empty-base-URL rows pinned addresses the auth server refuses at start-up since #713; the removed table supplied the file's literal coverage of the code-only activation URL (including the explicit-port row on `http://localhost:9090`), and `TestAccountActivateLinkAndContinuation` now covers that code-only shape and the explicit port in one assertion. | `TestAccountActivateLinkAndContinuation` (in the same file, which now asserts the literal code-only activation link on `http://localhost:9090` with its port), and beside it the registration handler's two tests that compare the mailed activation link (`TestHandleRegisterPost_WithVerificationANewAddressIsGivenAPendingRegistrationAndALink` and `TestHandleRegisterPost_WithVerificationADeadRowIsReplacedWithAFreshLink` in `src/authserver/internal/handlers/accounthandlers`); `TestLoad_TheThreeBaseURLsAreHeldToTheBaseURLRule` holds the start-up base-URL refusal. |
| `src/authserver/internal/emaillinks/reset_links_test.go` | `TestLinkPathsMatchTheSharedConstants` (and helper `queryKeys`) | Removed | Took expected paths from `ResetPasswordPath` and `AccountActivatePath` (constants from the code under test, ruled out by #1051) and never failed alone; `queryKeys` was only called by it. | Each link's own test in the file (`TestResetPasswordLinkAndContinuation` and `TestAccountActivateLinkAndContinuation`) fails on path drift or an extra query parameter; the server's two route tests (`TestInitRoutes_LimitersAreRegisteredOnTheProductionRoutes` and `TestInitRoutes_ThePagesASignInLinksToNameItsClientAheadOfTheirGuards` in `src/authserver/internal/server`) also fail when a path constant moves. |
| `src/authserver/internal/emaillinks/reset_links_test.go` | `TestResetPasswordLink_CarriesTheSignIn` → `TestResetPasswordLinkAndContinuation` | Renamed and updated | Renamed to name everything it checks; moved the no-sign-in assertion onto `http://localhost:9090` (port spelt out in full, keeping `https://auth.example.com` for the sign-in assertion) and kept the link-shape comment. | Self-sufficient for reset link and continuation shape, base URL, explicit port, path, and single-parameter code-alone query. |
| `src/authserver/internal/emaillinks/reset_links_test.go` | `TestAccountActivateLink_CarriesTheSignIn` → `TestAccountActivateLinkAndContinuation` | Renamed and updated | Renamed to match its reset twin; gained the literal assertion of the activation link without a sign-in (built on `http://localhost:9090` with port spelt out in full, keeping `https://auth.example.com` for the sign-in assertion). | Self-sufficient for activation link and continuation shape, base URL, explicit port, path, and single-parameter code-alone query (and beside it the registration handler's two activation-link tests above). |
| `site/checks/api-reference-links.test.mjs` | `the references are published under the bases the check is given` | Removed | Exercised no code: compared `Object.values(apiReferences)` against a copy of the same two strings, failing only when the constant was edited on purpose (#1051). | The docs build's link validator (`starlight-links-validator` in `npm run build`, run by CI's `Docs` job) catches a move of either API reference (`48` invalid links in `9` pages for the Admin API reference, `7` in `3` pages for the Account API reference, in the probe); in `npm test`, the second unit test (`the build fails on a broken link into a reference it is given, and only then`) catches the Admin API reference only (its fixture links no other). |

#### Counts after #1054, unchanged checks, and note for #1057

- **Counts after #1054:** **4** tests in `src/authserver/internal/emaillinks/reset_links_test.go` (down from 7; net `-3` in the auth server unit tier, leaving 6 tests across the 3 Go unit link files from #1053's record) and **74** tests in the docs site's unit run (`npm test` in `site/`, down from 75; `site/checks/api-reference-links.test.mjs` goes from 6 to 5). The baseline numbers above remain unchanged for #1058's comparison.
- **Reviewed with nothing to change:** `site/checks/shipped-links.test.mjs` (7 tests), the other 5 tests of `site/checks/api-reference-links.test.mjs`, `starlight-links-validator`'s configuration in `site/astro.config.mjs`, `TestLinkCodeSurvivesTheRoundTrip` and `TestLinkCodeAlphabetIsUnreserved` in `src/authserver/internal/emaillinks/reset_links_test.go`, `src/authserver/internal/handlers/accounthandlers/sign_in_link_test.go` (1 test, all 7 subtests), `src/adminconsole/web/table_links_test.go` (1 test, 4 stylesheet subtests), and `src/authserver/tests/integration/consent_client_document_links_test.go` (3 tests).
- **For #1057 (`e2e/playwright`):** `e2e/playwright/tests/admin-console/clients/settings.spec.ts` (`the privacy policy and terms of service URLs are saved, and linked from the consent screen`) and the integration tier's `src/authserver/tests/integration/consent_client_document_links_test.go` both hold the two links' addresses, that they open a new tab (`target="_blank"` — asserted on the privacy link in the browser test, and on both links alongside `rel="noopener noreferrer"` in the integration tests), and that the terms link disappears when `termsOfServiceUrl` is unset; the integration tier alone exercises an empty privacy policy URL (terms-only and neither-set clients, plus DCR keeping same-host `policy_uri` and dropping off-host `tos_uri`), while the browser test alone holds the journey through the admin console (saved, reloaded, emptied), the links' accessible names, and that a link is visible.

### Go data tier (#1055)

Reviewed `src/authserver/tests/data` from `d7b6c7da8` (unchanged from the `#1052` baseline at `b88190cb7`): **214 / 209** test files (`all / with tests`) and **975** declared top-level tests before, **213 / 208** files and **954** declared top-level tests after (**-1** file, **-21** top-level tests: 9 removed whole and 12 folded into surviving tests), plus **+1** unit test (`TestRunTests_DataTierParallelFloor` in `src/authserver/cmd/droptestdb/run_tests_script_test.go`) guarding `run-tests.sh`'s data-tier concurrency floor. No server code, data-layer code, migration file, or migration runner changed; `#1052` baseline numbers above stay unchanged for `#1058`.

#### Counts, benchmark, and four-engine runs

- **Benchmark (`GOMAXPROCS=4 ./run-tests.sh --type data --no-build --db mssql`, SQL Server held to 4 CPUs):** **234.3 s → 159.2 s** (`ok github.com/leodip/goiabada/authserver/tests/data 159.244s`; target **≤ 195 s**, met by **35.8 s**, **-75.1 s / -32.0%** vs baseline; serial `110 s → 83.3 s` across 804 tests, parallel wall `124 s → ~75.9 s` across 137 tests with `586.1 s` summed time; container `NanoCpus` verified `0` → `4000000000` → recreated `0`). Stands for CI's shape, not CI's seconds (local SQL Server uses a volume; CI runs in memory).
- **Whole data tier on all four engines** (unconstrained 32-core host, `.placido/stack.sh run --type data --no-build --db <engine>`, all passing):

| Engine | Files (all / with tests) | Top-level | Passed (`top + subtests`) | Skipped | Local `ok` time (baseline) |
|---|---:|---:|---:|---:|---:|
| `sqlite` | 213 / 208 | 954 | 1,459 (840 + 619) | 117 (114 + 3) | 17.089 s |
| `mysql` | 213 / 208 | 954 | 1,577 (916 + 661) | 38 (38 + 0) | 72.953 s |
| `postgres` | 213 / 208 | 954 | 1,587 (921 + 666) | 33 (33 + 0) | 66.039 s |
| `mssql` | 213 / 208 | 954 | 1,620 (941 + 679) | 13 (13 + 0) | 139.074 s (193.1 s, 180.5 s) |

#### Data-tier concurrency floor (`run-tests.sh`)

`src/authserver/run-tests.sh` raises `go test -parallel` in the data tier to at least `8` (keeping higher `runtime.GOMAXPROCS(0)`) for engines that benefit on a 4-CPU runner (`GOMAXPROCS=4`, server container held to 4 CPUs via `docker update --cpus 4`, restored afterward):

| Engine | Before (`GOMAXPROCS=4`) | Probe (`-parallel=8`) | After (`run-tests.sh`, `GOMAXPROCS=4`) | Applied | Passing runs |
|---|---|---|---|---|---|
| `mssql` | 240.4 s (baseline 234.3 s) | 210.2 s | 212.8 s, 211.4 s, 197.0 s, 201.0 s, 212.2 s (median 211.4 s) | Yes (`-parallel ≥ 8`) | 5/5 |
| `postgres` | 105.0 s, 100.6 s | 102.3 s, 93.9 s | 87.8 s, 93.7 s, 86.4 s (median 87.8 s) | Yes (`-parallel ≥ 8`) | 3/3 |
| `mysql` | 152.1 s, 151.7 s | 155.4 s, 154.6 s | 151.0 s, 152.0 s, 149.7 s (median 151.0 s) | No (slower at 8) | 3/3 |
| `sqlite` | 23.4 s, 23.9 s | 26.0 s, 26.7 s | 26.4 s | No (slower at 8) | 1/1 (+2 before) |

#### Shared rationales for changed tests

All paths in the table below are under `src/authserver/tests/data/`. Three decisions account for most rows:

- **Floor (Decision 1):** `goiabada-authserver migrate to` refuses any target below rollback floor `44`, guarded by `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` (`cmd/goiabada-authserver/migrate_test.go`; disabling `target < floor` fails it). Every down ≤ 44 is unreachable; completeness was verified by mutating `migrator.go` (`stepsFrom`) to panic on any down step with `current <= 44` and passing the whole tier on all four engines.
- **Chain (Decision 2):** `TestMigrationChain_EveryDownRestoresTheCatalog` verifies catalog restoration and re-apply for every catalog-changing down from `44` to head on all four engines (for each table entry citing **Chain** below, mutating its `.down.sql` to `SELECT 1;` on the named engine — SQLite, or PostgreSQL for `000052` and `000067` — fails the chain test; no-op and row-only downs such as `000047`, `000061`, `000064`, `000065`, and `000072` do not cite **Chain** and stay guarded by their own migration tests). Individual migration tests keep their up checks, refusals, and populated row checks across downs/re-applies (executed at the migration's own version before any walk to head).
- **Clock (Decision 4):** seven tests across seven files now bracket writes with unpadded UTC `before`/`after` readings and assert `[before - 1m, after + 1m]`. Each passes a backward clock step up to 1 minute and catches a stored time off by > 1 minute (not less). `TestRefreshTokenFamilyRevocation_RecordThenRead` (already ±30 s), test-supplied/write-returned comparisons, and the ~25 stored-vs-stored `UpdatedAt.After(CreatedAt)` checks stay unchanged.

#### Tests removed or changed

| File | Test | Outcome & timing | Change | Surviving check / mutation |
|---|---|---|---|---|
| `migration_chain_round_trip_test.go` | `TestMigrationChain_EveryDownRestoresTheCatalog` | Cheaper (MSSQL `37.25→23.15 s` solo, `62.69→42.36 s` 4-CPU; SQLite `5.55→3.76 s`) | Stop down/up walk at floor `44`; drop below-floor exclusions and `assertUnmigratedCatalog`. | **Floor**; mutating SQLite `000087` down to `SELECT 1;` fails this test. |
| `migration_mssql_down_object_scope_test.go` | `TestMigrationDowns_DropOnlyTheirOwnDefaultConstraints` | Removed (file) | #268 regression for MSSQL `000004`–`000018` downs (all unreachable below floor `44`). | **Floor**. |
| `migration_000040_collation_parity_test.go` | `TestMigration000040_DownRefusesACaseVariantPair` | Removed | Down below floor `44`; way-up case-variant insert already held on MySQL and MSSQL. | **Floor**; leaving `clients.client_identifier` CI in `000040.up.sql` fails `TestGetClientByClientIdentifierIsCaseSensitive` + `TestMigration000040_CollationParity` on MySQL and MSSQL. |
| `migration_000024_auth_state_generation_test.go` | `TestMigration000024_AuthStateGeneration` | Cheaper (MySQL `3.16→2.27 s`, SQLite `0.73→0.47 s`) | Dropped down/re-apply; kept up, backfill, shape, and indexes. | **Floor**. |
| `migration_000025_family_index_test.go` | `TestMigration000025_RefreshTokenFamilyIndex` | Cheaper (MySQL `2.39→2.34 s`, SQLite `0.66→0.48 s`) | Dropped down/re-apply; kept up and index shape. | **Floor**. |
| `migration_000026_code_revoked_test.go` | `TestMigration000026_CodeRevoked` | Cheaper (MSSQL 4-CPU `5.16→2.63 s`; MySQL `5.86→2.39 s`; SQLite `0.88→0.48 s`) | Seeded via SQL at `25` instead of `Up()` + rollback; kept up, shape, and `revoked = false`. | **Floor**; SQLite `000026.up` `DEFAULT 0→1` fails this test. |
| `migration_000027_last_otp_step_test.go` | `TestMigration000027_LastOTPStep` | Cheaper (MySQL `3.07→2.56 s`, SQLite `0.74→0.47 s`) | Dropped down/re-apply; kept up, seed, shape, and `0` default. | **Floor**. |
| `migration_000028_code_hash_test.go` | `TestMigration000028_CodeHashColumns` | Cheaper (MySQL `3.15→2.61 s`, SQLite `0.74→0.48 s`) | Dropped down/re-apply; kept up, seeds, `''` checks, and `pre_registrations` purge. | **Floor**. |
| `migration_000029_created_via_dcr_test.go` | `TestMigration000029_CreatedViaDCR` | Cheaper (MSSQL 4-CPU `5.47→2.28 s`; MySQL `5.77→2.86 s`; SQLite `0.88→0.48 s`) | Seeded via `seedClient` at `28` instead of `Up()` + rollback; kept all four `dcr_` backfill boundaries. | **Floor**; dropping `ESCAPE '!'` in SQLite `000029.up` fails this test. |
| `migration_000030_key_pairs_state_unique_test.go` | `TestMigration000030_KeyPairsStateUnique` | Cheaper (MySQL `3.16→2.79 s`, SQLite `0.73→0.47 s`) | Dropped down/re-apply; kept dedupe (`MAX(id)`), unique index, and duplicate refusal. | **Floor**. |
| `migration_000031_otp_config_generation_test.go` | `TestMigration000031_OTPConfigGeneration` | Cheaper (MySQL `3.25→2.76 s`, SQLite `0.87→0.48 s`) | Dropped down/re-apply; kept 4 flag combos, `-1`/`0` backfill, and dropped column check. | **Floor**. |
| `migration_000032_otp_enrollment_test.go` | `TestMigration000032_OTPEnrollment` | Cheaper (MySQL `3.44→2.78 s`, SQLite `0.74→0.47 s`) | Dropped down/re-apply; kept seed, nullable shape, and NULL read-back. | **Floor**. |
| `migration_000033_public_clients_require_pkce_test.go` | `TestMigration000033_PublicClientsRequirePKCE` | Cheaper (MSSQL 4-CPU `5.25→1.96 s`; MySQL `5.79→2.90 s`; SQLite `0.70→0.48 s`) | Seeded 5 clients at `32` via SQL instead of `Up()` + rollback; kept all 5 boundaries. | **Floor**; widening SQLite `000033.up` `WHERE` fails this test. |
| `migration_000034_canonicalize_web_origins_test.go` | `TestMigration000034_CanonicalizeWebOrigins` | Cheaper (MSSQL 4-CPU `5.46→2.45 s`; MySQL `5.84→2.86 s`; SQLite `0.88→0.48 s`) | Direct `Migrate(33)` instead of `Up()` + rollback; dropped trailing down/re-apply; kept repair/dedupe/index. | **Floor**; SQLite `000034.up` `MIN(id)→MAX(id)` fails this test. |
| `migration_000035_browser_sessions_test.go` | `TestMigration000035_BrowserSessions` | Cheaper (MySQL `3.26→2.78 s`, SQLite `0.73→0.47 s`) | Dropped down/re-apply; kept table/index shape and permission/grant checks. | **Floor**. |
| `migration_000036_refresh_tokens_client_id_test.go` | `TestMigration000036_RefreshTokensClientIDIndex` | Cheaper (SQLite `0.74→0.46 s`, MySQL `3.29→2.90 s`) | Dropped SQLite down/re-apply; kept index shape on all 4 engines. | **Floor**. |
| `migration_000037_audit_logs_details_default_test.go` | `TestMigration000037_AuditLogsDetailsDefault` | Cheaper (MySQL `3.33→2.78 s`) | Dropped MySQL down/re-apply; kept `{}` default check on all 4 engines. | **Floor**. |
| `migration_000038_nvarchar_columns_test.go` | `TestMigration000038_NvarcharColumns` | Cheaper (MSSQL narrow `13.66→12.07 s`) | Dropped MSSQL down/re-apply; kept 4-table diff, row survival, and default rename. | **Floor**. |
| `migration_000039_pkce_nullable_fk_swap_test.go` | `TestMigration000039_{ShapeDifferenceIsExactlyIntended,RowValuesSurviveTheRebuild,ChallengelessCodeIsStorable}` | Cheaper (MySQL `3.35–3.50→2.88–3.00 s`, SQLite `0.73–0.81→0.47–0.48 s`) | Dropped down/re-apply from all 3 tests; kept shape diff, row equality, and NULL challenge storage. | **Floor**. |
| `migration_000040_collation_parity_test.go` | `TestMigration000040_CollationParity` | Cheaper (MSSQL `6.81→4.11 s` narrow, MySQL `4.51→3.39 s`) | Dropped down/re-apply; kept pre-#283 fixture, 25-table diff, collations, and row survival. | **Floor**. |
| `migration_000041_schema_migrations_test.go` | `TestMigration000041_SchemaMigrationsShape` | Cheaper (SQLite `0.74→0.47 s`, MySQL `4.91→3.89 s`) | Dropped SQLite down/re-apply; kept shape, version survival, and NULL refusal. | **Floor**. |
| `migration_000042_mysql_index_names_and_details_width_test.go` | `TestMigration000042_MySQLIndexNamesAndDetailsWidth` | Cheaper (MySQL `3.85→3.15 s`) | Dropped MySQL down/re-apply; kept index renames and 70 KiB refusal/acceptance. | **Floor**. |
| `migration_000043_browser_sessions_data_text_test.go` | `TestMigration000043_BrowserSessionsDataText` | Cheaper (SQLite `0.74→0.47 s`) | Dropped SQLite down/re-apply; kept `TEXT` rebuild, row survival, and unique index. | **Floor**. |
| `migration_000044_user_session_clients_client_id_test.go` | `TestMigration000044_UserSessionClientsClientIDIndex` | Cheaper (MySQL `3.54→3.06 s`, SQLite `0.74→0.48 s`) | Dropped down/re-apply (down steps below floor `44`); kept index shape. | **Floor**. |
| `migration_000045_audit_logs_request_id_test.go` | `TestMigration000045_AuditLogsRequestID` | Cheaper (SQLite `1.48→0.76 s`) | Dropped catalog-only `45→44→45`; kept seed, shape, index, and default checks. | **Chain** (`000045` SQLite). |
| `migration_000046_user_sessions_user_agent_test.go` | `TestMigration000046_UserSessionsUserAgent` | Cheaper (MSSQL 4-CPU `5.41→4.80 s`, SQLite `1.70→0.80 s`) | Dropped catalog-only `head→45→46`; kept shape, legacy default, and ORM round-trips. | **Chain** (`000046` SQLite). |
| `migration_000047_lowercase_emails_test.go` | `TestMigration000047_{LowercaseEmails,ACollisionWouldFailTheMigration}` | Cheaper (MSSQL 4-CPU `5.10→2.84 s`, `4.94→1.93 s`; SQLite `1.70→0.90 s`, `1.37→0.76 s`) | No-op down; direct `Migrate(46)` instead of `Up()` + rollback; kept `47→46→47` row check. | No assertion removed. |
| `migration_000048_drop_otp_secret_test.go` | `TestMigration000048_DropOTPSecret` | Cheaper (MSSQL 4-CPU `5.23→3.51 s`, SQLite `1.70→0.90 s`) | Dropped catalog-only down/re-apply; moved `48→47` decrypt row check before `Up()`. | **Chain** (`000048` SQLite); this test holds row preservation + ORM read. |
| `migration_000051_refresh_token_authenticated_at_test.go` | `TestMigration000051_RefreshTokenAuthenticatedAt` | Cheaper (SQLite `1.42→0.61 s`) | Dropped duplicate shape check after down/re-apply; kept `51→50→51` seeded-token row survival + NULL check. | **Chain** (`000051` SQLite); this test holds row survival across down/re-apply. |
| `migration_000052_widen_authorization_request_values_test.go` | `TestMigration000052_WidensTheFiveColumnsAndNothingElse` | Cheaper (MSSQL 4-CPU `3.05→2.59 s`) | Dropped catalog-only `52→51→52`; kept widening diff and `Force(51)`+`Migrate(52)` idempotency. | **Chain** (`000052` PostgreSQL). |
| `migration_000053_authorize_requests_test.go` | `TestMigration000053_AuthorizeRequests` | Cheaper (MSSQL 4-CPU `3.09→2.42 s`, SQLite `1.66→0.77 s`) | Dropped catalog-only `53→51→53`; kept table shape, collation, and indexes. | **Chain** (`000053` SQLite). |
| `migration_000054_refresh_token_family_revocations_test.go` | `TestMigration000054_RefreshTokenFamilyRevocations` | Cheaper (MSSQL 4-CPU `3.05→2.80 s`, SQLite `1.66→0.77 s`) | Dropped catalog-only `54→53→54`; kept shape and case-sensitive PK checks. | **Chain** (`000054` SQLite). |
| `migration_000056_drop_pre_registration_password_hash_test.go` | `TestMigration000056_DropPreRegistrationPasswordHash` | Cheaper (MSSQL 4-CPU `3.14→2.50 s`, SQLite `1.61→0.80 s`) | Dropped catalog-only down shape and `55→56`; kept `56→55` row survival + `""` check. | **Chain** (`000056` SQLite). |
| `migration_000059_drop_phone_verification_code_test.go` | `TestMigration000059_DropPhoneVerificationCode` | Cheaper (MSSQL 4-CPU `4.72→3.33 s`, SQLite `1.70→0.86 s`) | Dropped catalog-only down/re-apply; moved `59→58` user-row + NULL checks before `Up()`. | **Chain** (`000059` SQLite). |
| `migration_000060_administrative_scopes_allowed_test.go` | `TestMigration000060_AdministrativeScopesAllowed` | Cheaper (MSSQL 4-CPU `5.06→3.51 s`, SQLite `1.70→0.61 s`) | Seeded 4 clients at `59` via SQL (no walk to head); dropped duplicate shape check; kept `60→59→60` inverted-value rollback/backfill check. | **Chain** (`000060` SQLite); `000060.up` `LIKE` mutation fails this test. |
| `migration_000061_dcr_clients_legacy_flows_off_test.go` | `TestMigration000061_DCRClientsLegacyFlowsOff` | Cheaper (MSSQL 4-CPU `5.34→2.25 s`, SQLite `1.42→0.80 s`) | No-op down; seeded 4 clients at `61` via SQL instead of `Up()` + rollback; kept `61→60→61` row checks. | No assertion removed. |
| `migration_000062_user_session_password_auth_time_test.go` | `TestMigration000062_UserSessionPasswordAuthTime` | Cheaper (MSSQL 4-CPU `9.54→3.92 s`, SQLite `1.81→0.84 s`) | Seeded at `61` via SQL and moved `62→61` row check before `Up()`. | **Chain** (`000062` SQLite); dropping `used = 0` in `000062.up` fails this test. |
| `migration_000063_user_session_device_id_and_session_cap_test.go` | `TestMigration000063_UserSessionDeviceIDAndSessionCap` | Cheaper (MSSQL 4-CPU `9.77→3.51 s`, SQLite `1.81→0.88 s`) | Seeded at `62` via SQL, dropped catalog-only checks, moved `63→62` row/reset check before `Up()`. | **Chain** (`000063` SQLite); `DEFAULT 20→10` in `000063.up` fails this test. |
| `migration_000064_clients_three_state_claims_default_test.go` | `TestMigration000064_ClientsThreeStateClaimsDefault` | Cheaper (MSSQL 4-CPU `5.59→3.37 s`, SQLite `1.42→0.77 s`) | No-op down; seeded 8 clients at `64` via SQL instead of `Up()` + rollback; kept `64→63→64` row checks. | No assertion removed. |
| `migration_000065_ui_theme_light_or_dark_test.go` | `TestMigration000065_UIThemeLightOrDark` | Cheaper (MSSQL 4-CPU `6.90→4.29 s`, SQLite `1.70→0.90 s`) | No-op down; seeded 37 settings rows at `65` via SQL instead of `Up()` + rollback; kept `65→64` + head checks. | No assertion removed. |
| `migration_000066_otp_consecutive_failures_test.go` | `TestMigration000066_OTPConsecutiveFailures` | Cheaper (SQLite `1.48→0.60 s`) | Dropped duplicate shape check after down/re-apply; kept populated `66→65→66` user-row survival + `0` reset check. | **Chain** (`000066` SQLite); this test holds row survival across down/re-apply. |
| `migration_000067_widen_email_addresses_test.go` | `TestMigration000067_{WidensTheFourColumnsAndNothingElse,DownRefusesAnAddressThatNoLongerFits}` | Cheaper (MSSQL 4-CPU `5.65→4.60 s` on refusal) | Dropped catalog-only `67→66→67` in shape test; seeded refusal rows at `67` via SQL instead of `Up()` + rollback. | **Chain** (`000067` PostgreSQL); all 65/64-char refusals kept. |
| `migration_000068_revoked_access_tokens_test.go` | `TestMigration000068_RevokedAccessTokens` | Cheaper (MSSQL 4-CPU `3.46→2.90 s`, SQLite `1.53→0.76 s`) | Dropped catalog-only `68→66→68`; kept shape and case-sensitive PK checks. | **Chain** (`000068` SQLite). |
| `migration_000069_clients_introspection_resources_test.go` | `TestMigration000069_ClientsIntrospectionResources` | Cheaper (SQLite `1.48→0.77 s`) | Dropped catalog-only `69→68→69`; kept shape, unique refusal, and cascades. | **Chain** (`000069` SQLite). |
| `migration_000070_deleted_clients_test.go` | `TestMigration000070_DeletedClients` | Cheaper (MSSQL 4-CPU `4.06→3.07 s`, SQLite `1.61→0.76 s`) | Dropped catalog-only `70→69→70`; kept shape and case-sensitive PK checks. | **Chain** (`000070` SQLite). |
| `migration_000071_post_logout_redirect_uris_test.go` | `TestMigration000071_PostLogoutRedirectURIs` | Cheaper (MSSQL 4-CPU `4.51→3.49 s`, SQLite `1.66→0.76 s`) | Dropped catalog-only `71→70→71`; kept mirror shape, duplicates, and cascades. | **Chain** (`000071` SQLite). |
| `migration_000072_admin_console_sign_out_redirect_uri_test.go` | `TestMigration000072_AdminConsoleSignOutRedirectURI` | Cheaper (MSSQL 4-CPU `5.36→3.22 s`, SQLite `1.70→0.84 s`) | Row-only down; seeded at `71` via SQL instead of `Up()` + rollback; kept `71→72→71→72` row-move checks. | No assertion removed; this test catches `000072` row-move regressions across down/re-apply. |
| `migration_000073_user_recovery_codes_test.go` | `TestMigration000073_UserRecoveryCodes` | Cheaper (MSSQL 4-CPU `5.14→2.70 s`, SQLite `1.51→0.99 s`) | Dropped catalog-only `73→72→73`; kept shape, refusals, and cascade checks. | **Chain** (`000073` SQLite). |
| `migration_000074_users_page_language_test.go` | `TestMigration000074_UsersPageLanguage` | Cheaper (SQLite `1.47→0.61 s`) | Dropped duplicate shape check after down/re-apply; kept populated `74→73→74` user-row survival + `""` reset check. | **Chain** (`000074` SQLite); adding `DELETE FROM users;` to SQLite `000074.down` fails this test. |
| `migration_000075_legal_documents_test.go` | `TestMigration000075_LegalDocuments` | Cheaper (MSSQL 4-CPU `4.19→2.88 s`, SQLite `1.28→1.01 s`) | Dropped catalog-only `75→74→75`; kept shape, uniqueness, and `NO ACTION` refusal. | **Chain** (`000075` SQLite). |
| `migration_000076_legal_documents_clients_test.go` | `TestMigration000076_LegalDocumentsClients` | Cheaper (MSSQL 4-CPU `4.15→3.31 s`, SQLite `1.35→1.00 s`) | Dropped catalog-only `76→75→76`; kept default, shape, refusals, and cascades. | **Chain** (`000076` SQLite). |
| `migration_000077_legal_document_acceptances_test.go` | `TestMigration000077_LegalDocumentAcceptances` | Cheaper (MSSQL 4-CPU `5.69→3.83 s`, SQLite `1.55→1.00 s`) | Dropped catalog-only `77→76→77`; kept shape, refusals, and cascade checks. | **Chain** (`000077` SQLite). |
| `migration_000078_client_privacy_and_terms_urls_test.go` | `TestMigration000078_ClientPrivacyAndTermsURLs` | Cheaper (MSSQL 4-CPU `6.63→3.29 s`, SQLite `1.57→1.06 s`) | Dropped catalog-only `head→77→78`; kept shape diff and ORM round-trips at head. | **Chain** (`000078` SQLite). |
| `migration_000079_settings_turnstile_test.go` | `TestMigration000079_SettingsTurnstile` | Cheaper (MSSQL 4-CPU `7.69→3.48 s`, SQLite `1.75→1.12 s`) | Seeded at `78` via `seedSettings`, dropped catalog-only checks, moved `79→78` row/reset check before `Up()`. | **Chain** (`000079` SQLite). |
| `migration_000080_client_remember_consent_test.go` | `TestMigration000080_ClientRememberConsent` | Cheaper (SQLite `1.74→0.62 s`; MSSQL 4-CPU `5.43→8.71 s` with restored rollback under parallel variance) | Seeded 4 clients at `79` via SQL, dropped duplicate shape check, kept inverted-value `80→79→80` backfill check before `Up()`. | **Chain** (`000080` SQLite); dropping `WHERE is_public = 0` in `000080.up` fails this test. |
| `migration_000081_settings_keep_signed_in_test.go` | `TestMigration000081_SettingsKeepSignedIn` | Cheaper (MSSQL 4-CPU `7.52→3.82 s`, SQLite `1.74→1.15 s`) | Seeded at `80`, dropped catalog-only checks, moved `81→80` row/`'ask'` reset check before `Up()`. | **Chain** (`000081` SQLite). |
| `migration_000083_settings_account_deletion_test.go` | `TestMigration000083_SettingsAccountDeletion` | Cheaper (MSSQL 4-CPU `7.48→3.44 s`, SQLite `1.74→1.11 s`) | Seeded at `82`, dropped catalog-only checks, moved `83→82` row/`true` reset check before `Up()`. | **Chain** (`000083` SQLite). |
| `migration_000084_client_backchannel_logout_test.go` | `TestMigration000084_ClientBackchannelLogout` | Cheaper (MSSQL 4-CPU `6.51→3.39 s`, SQLite `1.71→1.09 s`) | Dropped catalog-only `head→83→84`; kept shape diff and ORM round-trips at head. | **Chain** (`000084` SQLite). |
| `migration_000085_dpop_proofs_test.go` | `TestMigration000085_DPoPProofs` | Cheaper (MSSQL 4-CPU `5.14→2.86 s`, SQLite `1.55→0.63 s`) | Dropped catalog-only `85→84→85`; kept shape, case-sensitive PK, and NOT NULL checks. | **Chain** (`000085` SQLite). |
| `migration_000086_refresh_token_dpop_jkt_test.go` | `TestMigration000086_RefreshTokenDPoPJkt` | Cheaper (SQLite `1.56→0.61 s`) | Dropped duplicate shape check after down/re-apply; kept `86→85→86` seeded-token row survival + NULL check. | **Chain** (`000086` SQLite); this test holds row survival across down/re-apply. |
| `migration_000087_client_dpop_bound_access_tokens_test.go` | `TestMigration000087_ClientDPoPBoundAccessTokens` | Cheaper (MSSQL 4-CPU `6.70→3.85 s`, SQLite `1.57→1.04 s`) | Dropped catalog-only `head→86→87`; kept shape diff, defaults, and ORM round-trips at head. | **Chain** (`000087` SQLite). |
| `migration_000088_code_dpop_jkt_test.go` | `TestMigration000088_CodeDPoPJkt` | Cheaper (SQLite `1.56→0.60 s`) | Dropped duplicate shape check after down/re-apply; kept `88→87→88` seeded-code row survival + NULL check. | **Chain** (`000088` SQLite); this test holds row survival across down/re-apply. |
| `migration_000089_brands_test.go` | `TestMigration000089_Brands` | Cheaper (MSSQL 4-CPU `9.32→3.97 s`, SQLite `1.83→1.17 s`) | Seeded at `88` via `seedSettings` instead of `Up()` + rollback; dropped per-loop catalog checks; kept all 6 theme loops + down write-backs. | **Chain** (`000089` SQLite); blanking `'dark'` case in `000089.down` fails this test. |
| `migration_000090_client_brand_test.go` | `TestMigration000090_ClientBrand` | Cheaper (MSSQL 4-CPU `8.22→5.83 s`, SQLite `1.77→0.63 s`) | Seeded at `88→89`, dropped duplicate shape checks, kept populated-brand `90→89→90` row survival + NULL-reset check before `Up()`. | **Chain** (`000090` SQLite); this test holds assigned-brand rollback survival + reset. |
| `migration_000091_brand_kit_test.go` | `TestMigration000091_BrandKit` | Cheaper (MSSQL 4-CPU `9.12→6.49 s`, SQLite `1.81→0.66 s`) | Migrated straight to `90`, kept fresh-install empty-`brands` → `brand_assets == 0` check at `91`, moved populated-slot `91→90` row check before `Up()`. | **Chain** (`000091` SQLite); `DEFAULT 'rounded'→'sharp'` and empty-`brands` asset-insert mutations on SQLite `000091.up` both fail this test. |
| `migration_000092_brand_footer_test.go` | `TestMigration000092_BrandFooter` | Cheaper (MSSQL 4-CPU `7.07→6.70 s`, SQLite `1.81→1.13 s`) | Direct `Migrate(91)`, dropped catalog-only down/re-apply, moved populated `92→91` row check before `Up()`. | **Chain** (`000092` SQLite). |
| `migration_000093_brand_palette_test.go` | `TestMigration000093_BrandPalette` | Cheaper (MSSQL 4-CPU `6.88→5.94 s`, SQLite `1.79→1.10 s`) | Direct `Migrate(92)`, dropped catalog-only down/re-apply, moved populated `93→92` row check before `Up()`. | **Chain** (`000093` SQLite). |
| `migration_000094_brand_custom_css_test.go` | `TestMigration000094_BrandCustomCSS` | Cheaper (MSSQL 4-CPU `6.50→5.75 s`, SQLite `1.80→1.09 s`) | Direct `Migrate(93)`, dropped catalog-only down/re-apply, moved populated `94→93` row check before `Up()`. | **Chain** (`000094` SQLite). |
| `migration_000095_email_templates_test.go` | `TestMigration000095_EmailTemplates` | Cheaper (MSSQL 4-CPU `4.76→4.51 s`, SQLite `1.47→1.01 s`) | Dropped catalog-only `95→94→95`; kept shape, uniqueness, and NOT NULL refusals. | **Chain** (`000095` SQLite). |
| `migration_000096_client_token_endpoint_auth_method_test.go` | `TestMigration000096_ClientTokenEndpointAuthMethod` | Cheaper (MSSQL 4-CPU `5.54→4.97 s`, SQLite `1.63→1.03 s`) | Dropped catalog-only `head→95→96`; kept shape diff, default, and ORM round-trips at head. | **Chain** (`000096` SQLite). |
| `migration_000098_grant_table_indexes_test.go` | `TestMigration000098_GrantTableIndexes` | Cheaper (MSSQL 4-CPU `6.47→5.42 s`, SQLite `1.48→0.99 s`) | Dropped catalog-only `98→97→98`; kept 8 index and FK survival checks. | **Chain** (`000098` SQLite). |
| `migration_000099_parked_requests_test.go` | `TestMigration000099_ParkedRequests` | Cheaper (SQLite `1.47→1.00 s`) | Dropped catalog-only `99→98→99`; kept replacement and shape checks. | **Chain** (`000099` SQLite). |
| `migration_000100_users_pending_email_test.go` | `TestMigration000100_UsersPendingEmail` | Cheaper (SQLite `1.47→0.61 s`) | Dropped duplicate shape checks; kept `100→99` email survival and `99→100` cleared-`pending_email` read-back. | **Chain** (`000100` SQLite); this test holds email survival and pending-email clearing. |
| `client_brand_test.go` | `TestClientBrand_AnAssignmentRacingADeletion` | Cheaper & parallel (SQLite `1.05→0.05 s`, MySQL `2.58→1.27 s`, MSSQL subtests `0.54/0.51→0.06/0.02 s`) | Replaced two 500 ms sleeps with `goBlockedOn` lock-wait polling on `h.SQL` and added `t.Parallel()`. | Removing `AcquireSettingsRow` in `DeleteBrand` fails both subtests on PostgreSQL (`0.01–0.02 s`). |
| `brand_test.go` | `TestBrands_ADeletionRacingAChangeOfDefault` | Cheaper & parallel (SQLite `1.05→0.05 s`, MySQL `2.56→1.18 s`, MSSQL subtests `0.52→0.03 s`) | Replaced two 500 ms sleeps with `goBlockedOn` on `h.SQL` and added `t.Parallel()`. | No assertion removed. |
| `reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_BesideAServerWrite` | Cheaper & parallel (SQLite `2.57→0.06 s`, MySQL `3.96→1.26 s`, MSSQL 5 subtests `0.51→0.02 s`) | Replaced five 500 ms sleeps with `goBlockedOn` on `h.SQL` and added `t.Parallel()`. | No assertion removed. |
| `run_in_transaction_test.go` | `TestRunInTransaction_ARunCancelledBeforeItsCommitLeavesTheNextTransactionAWorkingConnection` | Cheaper (PG `3.07→0.30 s`, MySQL `0.79→0.07 s`) | Kept 500 draws for MSSQL (when skip lifts); 50 draws on PG/MySQL/SQLite. | Every draw asserts `context.Canceled`, non-`ErrCommitOutcomeUnknown`, and pool reuse. |
| `id_list_batching_test.go` | `TestIDListLookups_MoreIDsThanOneStatementCanCarry` | Cheaper (MSSQL 4-CPU `2.46→1.82 s`) | Dropped redundant `2000`-ID subtest; kept `2101`-ID subtest spanning all 3 batches. | `forEachIDBatch` off-by-one fails `TestForEachIDBatch_SplitsAtTheBudget` (unit) + this test. |
| `migration_lock_test.go` | `TestMigrationLock_ARunnerWaitsForTheResourceAndGivesItBack` | Cheaper & parallel (MySQL `3.55→1.24 s`, MSSQL `3.79 s` serial → parallel) | Replaced 2 s sleep with lock-wait polling (`queuedForTheLock` / MySQL `metadata_locks`), registered cleanup before metadata query, and added `t.Parallel()`. | No-op MySQL `lock` in `migrator/engine.go` fails this test (`0.01 s`). |
| `drop_database_test.go` | `TestDropDatabase_DropsTheDatabaseAndToleratesAnAbsentOne` | Parallelized (MSSQL `4.05 s` serial → parallel) | Isolated DB only; added `t.Parallel()` and timing comment. | Identical body. |
| `database_create_test.go` | `TestNewDatabase_CreateTrue_AHeldCreationLockWaitEndsWithTheCallersContext` | Cheaper (PG `2.02→0.03 s`, MSSQL 4-CPU `2.02→0.03 s`) | Replaced 2 s `WithTimeout` with `holder.waiters` polling + controlled deadline expiry asserting `context.DeadlineExceeded`; registered lock cleanup before observation. | Returning `context.Canceled` or ignoring `ctx` in `createDatabaseUnderAdvisoryLock` (`postgresdb/db.go`) fails this test on PostgreSQL. |
| `parked_request_test.go` | `TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner_RCSI` | Cheaper (MSSQL 4-CPU `2.23→0.67 s`) | Reduced `concurrentParkedRounds` `50→15` (600 concurrent txns/test); documented serial RCSI fixture. | Dropping `WITH (UPDLOCK, ROWLOCK)` in `commondb/parked_request.go` fails on MSSQL. |
| `disconnect_current_read_test.go` | `TestDisconnect_OverlappingCallsReportOneRevocation` | Cheaper (MySQL `2.02→0.02 s`) | Replaced MySQL 2 s fallback sleep with `waitersBehind` polling. | Strengthens overlap proof. |
| `last_administrator_test.go` | `TestLastAdministrator_TwoConcurrentRemovalsOfTheLastTwoEndWithOneRefused` | Parallelized (MySQL `1.62→1.26 s`, MSSQL `1.87 s` serial → parallel) | Switched `goBlocked` to `goBlockedOn(..., h.SQL, ...)` and added `t.Parallel()`. | Identical assertions. |
| `migration_lock_precreate_wait_test.go` | `TestMigrationLock_MigrateToInterruptedAtThePreCreateLeavesTheDatabaseUnchanged` | Parallelized (MSSQL `1.01 s` serial → parallel) | Isolated DB + temp binary; added `t.Parallel()` and timing comment. | Identical body. |
| `database_seeder_test.go`, `brand_test.go`, `migration_000065_ui_theme_light_or_dark_test.go` | `TestSeederLowercasesAdminEmail`, `TestSeed_{TheAuthServerPermissionsAreTheBuiltIns,TheAdministrativeDescriptionsStateTheBoundary,ANewInstallationHasADefaultBrand,ANewInstallationFollowsTheDevice}` → `TestSeed_FreshInstallation` | Merged 5→1 (MSSQL 4-CPU `29.56→3.91 s`; narrow MSSQL `21.20→3.86 s`, MySQL `12.08→3.33 s`, PG `13.78→2.34 s`, SQLite `6.11→0.83 s`) | Five read-only checks over one seeded isolated DB (eliminating 4 DB migrations + 8 RSA-4096 keygens). | All assertions kept; removing `strings.ToLower` in `bootstrap/seed.go` fails `/lowercases_admin_email`. |
| `database_seeder_test.go` | `TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds` | Cheaper (MSSQL 4-CPU `11.55→5.12 s`; PG `6.91→4.49 s`; SQLite `3.39→2.75 s`) | Ran both rollback faults then clean seed on one isolated DB instead of two. | All rollback and reseed assertions kept. |
| `database_seeder_test.go` | `TestSeed_SeveralStartsOnOneEmptyDatabaseAllCarryOn` | Removed (MSSQL 4-CPU `5.04 s`; SQLite `1.63 s`) | Repeated seed race held by `TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp` (gained `users == 1`, `key_pairs == 2`) + `bootstrap/seed_test.go`. | Disabling `seededByAnother` (`bootstrap/bootstrap.go`) fails `TestFirstStart_...` (PG) + `TestRun_ASeedThatLosesTheRaceCarriesOn` (SQLite unit). |
| `account_deletion_credentials_test.go` | `TestAccountDeletion_RefusesCredentialsReplacedBeforeTheDeletion` | Cheaper (MSSQL 4-CPU `8.17→5.72 s`; MySQL `3.84→2.10 s`; PG `4.61→2.35 s`) | Hoisted single `migratedIsolatedDB` + bcrypt hash above the two subtests. | Disabling locked `PasswordHash` re-check in `handler_api_account_deletion.go` fails on SQLite. |
| `migration_dumptable_test.go` | `TestDumpTable_ReadsTheCatalog` | Work reduced (halved 26-table dump; MSSQL 4-CPU `3.19→3.25 s`, narrow `2.52→3.53 s`; PG narrow `1.55→2.29 s` — no wall speedup; added timing comment) | Dumped schema once for both enumeration and generation assertions. | Identical assertions. |
| `reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_{WithNoPreviousKeyWritesNothing,RefusesKeysOfTheWrongLength}` → `TestReencryptStoredSecrets_WithNoPreviousKeyOrWrongKeyLengthWritesNothing` | Merged 2→1 (MSSQL 4-CPU `12.49→3.43 s`; MySQL `3.14→1.88 s`; PG `4.57→2.34 s`) | Combined read-only zero-write cases onto one populated isolated DB. | All assertions kept (+ byte-for-byte ciphertext checks). |
| `reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_ReachesEveryRowAcrossBatches` | Cheaper (MSSQL 4-CPU `11.56→4.98 s`; PG `1.56→0.84 s`) | 201 clients (3 batches: 100+100+1), single setup tx, single `GetAllClients` read. | Stopping after batch 1 (`commondb/reencrypt_sweep.go`) fails on SQLite. |
| `reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_InterruptedAndRunAgainFinishes` | Cheaper (MSSQL 4-CPU `6.02→3.92 s`; SQLite `0.64→0.13 s`) | Replaced 500 ms sleep with `goBlockedOn` on `h.SQL`; added timing comment. | Strengthens lock-wait proof. |
| `reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_ATrailingZeroByteIsAChange` (`_RCSI`) | Cheaper (MSSQL `_RCSI` `0.54→0.05 s`; SQLite `0.55→0.05 s`) | Replaced 500 ms sleep with `goBlockedOn`; added timing comment. | Dropping MSSQL `DATALENGTH` predicate (`commondb/reencrypt_sweep.go`) fails `_RCSI`. |
| `deleted_client_test.go` | `TestDeleteClient_RecordsTheDeletedIdentifier` | **Clock** | Unpadded `[before - 1m, after + 1m]` replacing ±1 s padding. | `-2*time.Minute` in `DeleteClient` (`commondb/client.go`) fails on SQLite. |
| `audit_log_test.go` | `TestCreateAuditLog` (2 subtests) | **Clock** | `[before - 1m, after + 1m]` replacing zero-tolerance `WithinRange`. | `-2*time.Minute` in `CreateAuditLog` (`commondb/audit_log.go`) fails on SQLite. |
| `brand_asset_test.go` | `TestCreateBrandAsset_ReadsBackWithItsBytes` | **Clock** | Unpadded two-sided `[before - 1m, after + 1m]` per write (added upper bound). | Both bounds checked on all 4 engines. |
| `brand_test.go` | `TestCreateBrand_ReadsBackWhatWasWritten` | **Clock** | Unpadded two-sided `[before - 1m, after + 1m]` per write (added upper bound). | Both bounds checked on all 4 engines. |
| `email_template_test.go` | `TestEmailTemplate_ASavedEditReadsBack` | **Clock** | Unpadded two-sided `[before - 1m, after + 1m]` on `CreatedAt` & `UpdatedAt`. | `+2*time.Minute` in `SaveEmailTemplate` (`commondb/email_template.go`) fails on SQLite. |
| `user_column_group_writes_test.go` | `TestColumnGroupWrites_ConcurrentDisablePasswordAndOTPChangesSurvive` | **Clock** | Unpadded two-sided `[before - 1m, after + 1m]` on `after.UpdatedAt.Time`. | Both bounds checked across all 6 column-group subtests. |
| `user_email_writes_test.go` | `TestSetUserEmail_ConcurrentDisablePasswordAndOTPChangesSurvive` | **Clock** | Unpadded two-sided `[before - 1m, after + 1m]` on `after.UpdatedAt.Time`. | Both bounds checked across verified/unverified subtests. |
| `refresh_token_family_revocation_test.go` | `TestRefreshTokenFamilyRevocation_TheLookupDoesNotTrustAnEngineThatFolds` | Removed (CI `1.12 s`) | Exercised Go's `engineFoldedTheMatch` check already covered in unit tier + MSSQL trailing-space test. | Disabling `engineFoldedTheMatch` fails `grant_statements_test.go` (4 dialects) + `...ComparesTheJTIExactly/trailing_space` (MSSQL). |
| `client_test.go`, `client_remember_consent_test.go` | `TestSetClientPublic_ClassifiesAgainstACommittedConcurrentWrite` → merged into `TestSetClientPublic_TurnsRememberConsentOffOverACommittedConcurrentSwitchToConfidential` | Merged 2→1 & cheaper (PG/MySQL/MSSQL `~1.03→0.01–0.03 s`) | Exact same interleaving; dropped duplicate, kept PG note, replaced 500 ms sleep with `goBlocked`. | Removing `AcquireClientRow` (`commondb/client.go`) fails survivor on PostgreSQL (`0.01 s`). |
| `code_test.go` | `TestDeleteCodesWithoutRefreshTokens_AgeCutoff` | Removed | Exact subset of `TestDeleteCodesWithoutRefreshTokens` directly above it. | Neutralizing `created_at < ?` (`commondb/code.go`) fails survivor on SQLite. |
| `client_test.go` | `TestGetClientsByIDs_MoreIDsThanOneStatementCanCarry` | Cheaper (MSSQL `0.17→0.11 s`) | Dropped redundant `2000`-ID subtest; kept `2101`-ID subtest. | `forEachIDBatch` off-by-one fails `TestForEachIDBatch_SplitsAtTheBudget` (unit) + this test. |
| `audit_log_test.go` | `TestGetAuditLogsPaginated_Sorting` | Removed | Weaker duplicate of `TestGetAuditLogsPaginated` and `_UserFilter`. | Flipping `ORDER BY` (`commondb/audit_log.go`) fails `TestGetAuditLogsPaginated` on SQLite. |
| `startup_data_tasks_test.go` | `TestNewDatabase_HandsTheStartupTasksThePreviousKey` | Removed | Subset of `TestNewDatabase_ChecksTheDataKeyAtEveryStartAndNeverRotates` (gained `PrivateKeyPEM` byte equality). | Dropping `previousAESKey` (`datafactory/factory.go`) fails survivor on SQLite. |
| `startup_data_tasks_test.go` | `TestNewDatabase_RefusesAStartupWhoseDataTasksFailed` | Removed | Same refusal path held by `TestNewDatabase_RefusesAPlaintextPEMCanaryAndRekeysNothing` + `_ChecksTheDataKeyAtEveryStartAndNeverRotates`. | Swallowing `runStartupDataTasks` error (`datafactory/factory.go`) fails both survivors on SQLite. |
| `startup_data_tasks_test.go` | `TestNewDatabase_ASweepStoppedBeforeTheCurrentSigningKeyIsRefused` | Removed | Engine-independent Go loop held by `TestRunStartupDataTasks_TheCurrentSigningKeyIsTheOneRead` (unit). | Selecting `keys[0]` (`datafactory/startup_tasks.go`) fails that unit test. |
| `schema_golden_test.go` | `TestSchemaGolden_CommittedFileParses` → merged into `TestSchemaGolden_MatchesTheCommittedFile` | Merged 2→1 (MSSQL 4-CPU `5.10+7.49→5.28 s`; eliminated 1 isolated DB + 100 migrations) | Parse, `schema_migrations`, table count, and `g.Migrated == migrated` now run as `/committed_file_parses` on the same isolated DB used for `/matches_the_committed_file`. | Every assertion kept against the isolated handle. |
| `settings_ui_theme_unread_test.go` | `Test{CreateInitialSettings,CreateSettings}_FillsUIThemeWithTheEmptyValue`, `TestUpdateSettings_LeavesUIThemeAsStored` → `TestSettings_UIThemeRemainsUnread` | Merged 3→1 (MSSQL 4-CPU `4.98+5.16+5.10→5.15 s`; eliminated 2 isolated DBs + 200 migrations) | All three checks run as subtests on one `migratedIsolatedDB(t)` with `t.Parallel()`. | Every assertion kept off the shared DB. |
| `brand_custom_css_test.go` | `TestBrand_NoCustomCSSIsStoredAsEmpty` → merged into `TestBrand_TheDefaultAndAClientsPageBrandReadTheCustomCSS` | Merged 2→1 (MSSQL 4-CPU `3.62+3.16→3.56 s`; eliminated 1 isolated DB + 100 migrations) | Runs as `/no_custom_css_stored_as_empty` on the isolated DB already owned by the surviving test. | Every assertion kept off the shared DB. |
| `brand_palette_test.go` | `TestBrand_NoPaletteIsStoredAsNull` → merged into `TestBrand_TheDefaultAndAClientsPageBrandReadThePalette` | Merged 2→1 (MSSQL 4-CPU `3.65+3.91→3.30 s`; eliminated 1 isolated DB + 100 migrations) | Runs as `/no_palette_stored_as_null` on the isolated DB already owned by the surviving test. | Every assertion kept off the shared DB. |
| `schemadump_guard_test.go` | `TestSchemaDump_RefusesWhatItCannotRead` | Cheaper (MSSQL 4-CPU `3.19→0.53 s`; eliminated 35 migrations) | Kept `newIsolatedDB(t)` + `t.Parallel()`; dropped unused `Migrate(35)`. | Identical dialect/table/identifier refusal checks. |
| `cancellation_batch4_test.go` | `TestSchemadumpTables_RefusesAnAlreadyCancelledContext` | Cheaper (MSSQL 4-CPU `3.28→0.44 s`; eliminated 100 migrations) | Kept `newIsolatedDB(t)` + `t.Parallel()`; dropped unused `Migrator.Up()`. | Replacing `QueryContext(ctx, q)` with `context.Background()` in `schemadump.Tables` fails on SQLite. |
| `settings_initial_test.go` | `TestCreateInitialSettings_RefusesANilTransaction` → merged into `TestCreateInitialSettings_WritesIDOneAndTheCounterMovesPastIt` | Merged 2→1 (MSSQL `3.51+4.82→1.73 s`, SQLite `0.13+0.05→0.05 s`) | Checked nil-tx refusal right before the ID-1 insert on the same empty isolated DB. | Disabling `if tx == nil` (`commondb/settings.go`) fails survivor on SQLite. |

- **Flaky data tests:** none known — of CI's 118 failed runs in the audit window, 4 named a data test (3 on in-progress PRs; 1 on `main`, `TestPermissionsLoadResources` on MySQL, caused by a 4-letter fixture collision already widened to 12 letters in `5d956d65e`); none passed on rerun, and the lone failure in 501 local SQLite logs was a concurrent data+integration run now refused by `run-tests.sh`.
- **Reviewed with nothing to change:** 8 up-only `000021`–`000044` tests (`000021`, `000035`×3, `000039` ROPC, `000040`×2, `TestSchemaMigrations_PinnedShapeAfterConstruction`), 5 unchanged `000045`–`000100` files (`000049`, `000050`, `000055`, `000058`, `000097`) plus 4 unchanged sibling tests (`000047`, `000052`, `000067`×2), 17 costly tests left with timing comments (13 serial: 6 logger-capturing `migration_lock`/`brand_*` tests + 7 real-deadlock tests; 4 parallel: `TestFirstStart_...` and 3 isolated-DB re-encryption tests), and 117 unchanged skimmed non-migration files (64/70 in clients/grants/sessions/locks + 53/66 in users/groups/settings/brands/legal/email/OTP/recovery/audit/DB/helpers, including `TestBrand_NoLinksAreStoredAsTheEmptyList` kept isolated).

#### Answer to #1053's unit-overlap note

- **`core/sessionstore`:** kept all browser-session and ceremony-store data tests (real-engine expiry filtering, unique indexes, `RowsAffected` on 64 KiB payloads/collations, and `#579`/`#246` multi-tab interleavings).
- **`commondb` statement/mapping unit tests:** removed `TestRefreshTokenFamilyRevocation_TheLookupDoesNotTrustAnEngineThatFolds` (caught by `grant_statements_test.go` + MSSQL trailing-space test); kept all other `commondb`-backed suites for real SQL execution, constraints, collations, timestamps, and locks.
- **`bootstrap/seed_test.go`:** removed `TestSeed_SeveralStartsOnOneEmptyDatabaseAllCarryOn` (held by `TestFirstStart_...` + `bootstrap/seed_test.go`); merged 5 fresh-install checks into `TestSeed_FreshInstallation` for cross-engine parity; kept `TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds` for real auto-increment/sequence behavior across rollbacks.
- **`cmd/goiabada-setup` DSN/TLS tests:** kept all live DSN, creation, restricted-login, and 5-mode TLS data tests (`database_{dsn,tls_mode,create}_test.go`, `test_authority_tls_test.go`).
- **`usersession`/`revocation`/`issuance`/`recovery`/`datafactory` unit tests:** removed `TestNewDatabase_ASweepStoppedBeforeTheCurrentSigningKeyIsRefused` (caught by `datafactory/startup_tasks_test.go`); kept all real-engine locking, RCSI, sweep-join, and `recovery.Run` atomicity tests.
- **`#1053` open gaps confirmed in data tier:** `data/transaction_retry.go`, `data/pool.go`, `internal/recovery/Run`, and `emaillinks/activation_lifetime.go`.

#### Notes for #1058

- **Splitting `Data / mssql` in CI:** left unchanged (estimate only; tier was measured whole). Splitting adds a second SQL Server container and a 26th PR job (GitHub runs 20 at once); net CI wall-clock impact depends on `#1056`'s SQL Server integration jobs.
- **CI timings, coverage, and mutations:** only local runs were measured here (disk-backed SQL Server); CI per-job times, coverage, and mutation reruns wait for PR CI and `#1058`.
- **Follow-up drafted:** removing the 150 unreachable `.down.sql` files below floor `44` (39 SQLite, 39 MySQL, 35 PostgreSQL, 37 SQL Server) — or documenting why they stay — is drafted in `followup-down-migrations-below-the-rollback-floor.md`.

### Go integration tier (#1056)

Reviewed `src/authserver/tests/integration` from `5209d4640` (unchanged from the `#1052` baseline at `b88190cb7`): **319 / 310** test files (`all / with tests`) and **1,985** declared top-level tests before (`2` `!race` in `fixture_email_lint_test.go`), **318 / 309** files and **1,796** declared top-level tests after (**-1** total file: **+1** `parallel_db_gate_test.go`, **-2** deleted `token_amr_test.go` and `recreated_client_test.go`; **-189** net top-level tests: **173** removed whole, **17** net merged into surviving tests [19 old tests into 2 merged parents + 14 existing tests], **2** renamed 1→1, and **+1** added `TestParallelHarnessGates`; `2` `!race` unchanged; all **235** `#1057`-paired tests keep their names and assertions). No server code, migration, API, or page changed; `#1052` baseline numbers above stay unchanged for `#1058`.

#### Counts, benchmark, four-engine runs, and SQL Server halves

- **Benchmark (`$PLACIDO_REPO/.placido/stack.sh run --type integration --db sqlite`):** **265 s → 77.248 s** (`ok github.com/leodip/goiabada/authserver/tests/integration 77.248s`, `3,692` passed = `1,796 + 1,896`, `0` skipped; baseline `264.5`, `268.9`, and `264.7 s` in three placido gate runs on this 32-core host at `5209d4640`; target **≤ 120 s**, met by **42.8 s**, **-187.8 s / -70.9%** vs baseline).
- **Whole integration tier on all four engines** (`$PLACIDO_REPO/.placido/stack.sh run --type integration --db <engine>`, unconstrained 32-core host, all passing, `0` skipped; MySQL, PostgreSQL, and SQL Server unconstrained whole-tier times are from the full four-engine run before the final review fixes, with all changed tests and the full parallel waiting group re-verified passing on all four engines and both SQL Server `GOMAXPROCS=4` halves re-run across all `3,692` tests):

| Engine | Files (all / with tests) | Top-level | Passed (`top + subtests`) | Skipped | Local `ok` time (baseline) |
|---|---:|---:|---:|---:|---|
| `sqlite` | 318 / 309 | 1,796 | 3,692 (1,796 + 1,896) | 0 | `77.248 s` (`265 s`) |
| `mysql` | 318 / 309 | 1,796 | 3,684 full / changed+parallel re-run | 0 | `195.607 s` |
| `postgres` | 318 / 309 | 1,796 | 3,684 full / changed+parallel re-run | 0 | `156.152 s` |
| `mssql` | 318 / 309 | 1,796 | 3,692 across `GOMAXPROCS=4` halves | 0 | `267.202 s` unconstrained; `141.131 s` + `136.497 s` halves |

- **Both SQL Server halves as CI runs them** (`GOMAXPROCS=4 ./run-tests.sh --type integration --db mssql --no-build --shard 1/2` and `--shard 2/2`, beside the local interview baseline and CI's baseline run `47515109003`). Every row below applies the **same classification** to top-level `--- PASS` times measured on SQL Server in that half: `≥ 1 s` vs `< 1 s`. Summed top-level test seconds are reported separately from elapsed shard wall time (`ok`), because parallel waiting tests overlap in the after run:

| Run | Half `1/2` elapsed (`ok`) | Half `2/2` elapsed (`ok`) | Wall diff | Half `1/2` summed top-level (`≥ 1 s` / `< 1 s`) | Half `2/2` summed top-level (`≥ 1 s` / `< 1 s`) |
|---|---:|---:|---:|---|---|
| CI baseline (`47515109003`) | `204.0 s` | `249.3 s` | `45.3 s` | `203.50 s` (`71.16 s` [22] / `132.34 s` [971]) | `249.22 s` (`93.62 s` [40] / `155.60 s` [952]) |
| Local interview (`5209d4640`, `GOMAXPROCS=4`) | `253.0 s` | `254.5 s` | `1.5 s` | `252.69 s` (`91.35 s` [34] / `161.34 s` [959]) | `254.40 s` (`92.87 s` [40] / `161.53 s` [952]) |
| Local after (`#1056`, `GOMAXPROCS=4`) | `141.131 s` | `136.497 s` | `4.6 s` | `172.51 s` (`56.11 s` [16] / `116.40 s` [882]) | `160.18 s` (`43.28 s` [19] / `116.90 s` [879]) |

  *Historical 72-test any-engine breakdown from the agreement (CI baseline `47515109003` only, grouping the 72 tests `≥ 1 s` on any of the four engines rather than SQL Server alone):* `76.2 s` / `127.3 s` in half `1/2` and `95.3 s` / `154.0 s` in half `2/2` (`19` of the `45 s` difference in the 72 costly tests, `27 s` in the 1,913 small tests). In the after run, half `1/2` passed `1,772` (`898 + 874`) and half `2/2` passed `1,920` (`898 + 1,022`), `0` skipped; wall difference is `4.6 s` (under `20 s`, no balancing mechanism added, Decision 3). Because local halves were already equal before the change (`253.0 s` vs `254.5 s`), CI's imbalance does not show here and nothing here claims its cause was removed; `#1058` compares CI's own two SQL Server jobs on the pull request.
- **Flaky integration tests:** one fixture flake, accepted and not repaired — of CI's 118 failed runs in the audit's window (2026-10-12 to 2026-12-05), 6 name an integration test (9 tests, none twice, none passed on a rerun); 5 were on an in-progress PR and 1 was on `main` (`TestAPIAccountExport_AnOldSignInSignsInAgainWithTheCode`, PostgreSQL, run `46802941479`, 2026-12-02), where the verifier intentionally refused the current OTP code as a replay of the step two below it when neighboring 30 s steps share six digits (`#111`, ~1 in 500,000); the verifier stays as it is and this audit accepts the rare fixture failure.

#### Tests removed or changed

All paths below are under `src/authserver/tests/integration/`. Every surviving test cited below is present at HEAD; historical proofs against tests later removed are marked `(historical)`.

| File | Test | Outcome & timing | Change | Surviving check / mutation |
|---|---|---|---|---|
| `fixture_helpers_test.go` (+ 65 files) | `hashTestPassword` (128 fixture user hashes) | Cheaper (decision 1; SQLite `265 s → 159.2 s` alone) | Added `hashTestPassword(t, password)` (`bcrypt.MinCost`, cost 4) for test-seeded users and a `.golangci.yml` `forbidigo` rule forbidding `passwordhash.Hash` in `tests/integration/`. Production hashing stays at cost 10. | Server verifies cost-4 hashes with the same code; mutating `hashTestPassword` fails `TestAPIAccountPasswordPut_Success`; calling `passwordhash.Hash` in an integration test fails `lint`. |
| `request_helpers_test.go` | `postToTokenEndpoint`, `postToTokenEndpointWithBasicAuth` (220 calls) | Strengthened helper (decision 4) | Required HTTP 200, `Cache-Control: no-store`, `Pragma: no-cache`, and `application/json` on responses carrying tokens (RFC 6749 §5.1), and non-200 on responses carrying `error` (RFC 6749 §5.2; exact 400/401, `WWW-Authenticate`, and refusal headers stay out of scope). No server defects found. | Removing `Cache-Control: no-store` or `Pragma: no-cache` in `handler_token.go` fails `TestToken_ClientCred_ClientSecretBasic_Success` and `TestToken_ClientCred_NoScopesGiven` (rebuilt server). Returning 200 on refusals was proven in Slice 2 against `TestToken_ClientCred_ClientSecretBasic_WrongSecret` and `TestToken_ClientCred_ClientAuthFailed` (historical, removed in the token skim); at HEAD both helpers cover refusals via `TestToken_Refresh_ConsentRemovedFromAConsentNotRequiredClient` and `TestToken_Refresh_WithAdditionalScope`. |
| `parallel_db_gate_test.go`, `backchannel_logout*_test.go`, `api_users_connected_clients_test.go`, `api_account_export_test.go`, `token_authcode_test.go`, `auth_time_credential_instant_test.go`, `authorize_prompt_{login_consent,implicit}_test.go`, `ropc_auth_time_test.go`, `metrics_test.go`, `listener_test.go` | 26 top-level parallel waiting tests (`TestBackchannelLogout_{AnAppThatFailsIsTriedAgain,AnExpiredSessionEndedByAHandoverTellsNobody,AHintedSignOutTellsOnlyTheAppThatSignedOut,AHintedSignOutByTheLastAppTellsIt,AHintlessSignOutOfAnExpiredSessionTellsNobody,ASignInOnTheSameDeviceTellsTheEarlierSessionsApps,AReusedCodeTellsNobody,DisablingAUserTellsEveryAppThatKnewThem,DisablingADisabledUserTellsNobody,DeletingAUserTellsEveryAppThatKnewThem,DeletingTheirOwnAccountTellsEveryAppThatKnewThem,AnAdministratorSettingThePasswordTellsEveryAppThatKnewTheUser,APasswordResetTellsEveryAppThatKnewTheUser,TheUsersOwnPasswordChangeTellsTheOtherSessionsApps,AnAdministratorWithdrawingAConsentTellsTheClient,AUserWithdrawingTheirConsentTellsTheClient,WithdrawingAConsentTellsASidRequiringClientOfEachValidSession,WithdrawingAConsentTellsASidRequiringClientOnNoValidSessionNothing,DisconnectingAConnectedClientTellsIt}`, `TestAPIUserConnectedClientDelete_EndsTheClientOnEverySessionAndTellsIt`, `TestAPIAccountExport_SigningInAgainKeepsTheOtherAppsSignedIn`, `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant`, `TestAuthTime_IsTheInstantTheCredentialWasAccepted`, `TestPromptLogin_NewAuthTime`, `TestROPC_RefreshKeepsThePasswordGrantsAuthTime`, `TestPromptNone_ImplicitAuthTimeCorrect`) + `TestParallelHarnessGates` (added) | Cheaper & added (30-test group incl. 4 existing listener/metrics tests: SQLite `84.4→14.8 s`, MSSQL `GOMAXPROCS=4` `90.4→24.0 s`) | Marked all 26 waiting tests `waitInParallel(t)` keeping full 2 s quiet periods, ~15 s retry, 10 s header timeout (commented), and `auth_time` pauses; read seeded audit-log flag via `requireDatabaseAuditLogsEnabled`; called `holdOffCleanupSweep` in serial setup before `waitInParallel`; used per-client ROPC/implicit overrides; moved `TestMetrics_TheTokenEndpointCountsWhatItIssuesAndRefuses` and `TestMetrics_TheListenerCountsTheRequestsTheServerAnswers` to serial; added `parallel_db_gate_test.go` (SQLite writer lock covering `Exec`, txns, `RETURNING` queries/stmts, and all `PRAGMA` statements by default — only single-statement `SELECT`/`VALUES` skip it; MSSQL round-trip mutex; wrapped `getExportAt`'s transport) and `TestParallelHarnessGates`. | 10/10 SQLite, 3/3 MySQL, 3/3 PostgreSQL, 3/3 MSSQL on the parallel group; `TestParallelHarnessGates` guards the export transport gate, SQLite `SaveEmailTemplate` (`RETURNING`), prepared `RETURNING`, parenthesized `PRAGMA user_version` writer locks, and read-only parallel cleanup check. |
| `backchannel_logout_sign_outs_test.go` | `TestBackchannelLogout_ASignInOverTheCapTellsTheEndedSessionsApps`, `TestBackchannelLogout_ASignInOverTheCapEndingAnExpiredSessionTellsNobody` → `TestBackchannelLogout_ASignInOverTheCap` | Merged 2→1 & cheaper (SQLite `4.20→2.18 s`, MSSQL `GOMAXPROCS=4` `4.78→2.63 s`) | Grouped both session-cap waiting tests as `waitInParallel(t)` subtests under one serial parent calling `withSessionCap(t, 2)` and `holdOffCleanupSweep(t)` once before the parallel subtests. | Every assertion kept; mutating `withSessionCap(t, 2)` → `20` fails `TestBackchannelLogout_ASignInOverTheCap`. |
| `auth_time_credential_instant_test.go` | `TestAuthTime_MaxAgeIsMeasuredFromTheLastSignIn` | Cheaper (SQLite `2.12→0.11 s`, MSSQL `2.40→0.36 s`) | Passed `0` pause to `runCeremonyWithPause`: this test immediately overwrites `Started`/`AuthTime`/`LastAccessed` in the DB. | Mutating `us.AuthTime` → `us.Started` in `internal/record/user_session.go` fails this test (rebuilt server). |
| `dynamic_client_registration_test.go`, `dcr_dpop_test.go`, `dcr_backchannel_logout_test.go` | `TestDCR_RefusalsForBoundsAndInconsistentGrantsCreateNothing`, `TestDCR_ARefusedSignOutRedirectURICreatesNothing` (`#1057`), `TestDCR_ADPoPBoundAccessTokensThatIsNotABooleanCreatesNothing` (`#1057`), `TestDCR_ARefusedBackchannelLogoutSettingCreatesNothing` (`#1057`) | Cheaper (MSSQL `6.99→0.04 s`, `1.78→0.01 s`, `1.76→0.02 s`, `1.77→0.01 s`; MySQL backchannel `2.30→0.01 s`; SQLite `0.68→0.03 s`, `0.17→0.01 s` ×3) | Replaced `GET /api/v1/admin/clients` (`3N+1` queries over accumulated clients) with serial `countClients(t)` (`database.GetAllClients`, 1 query over the same table) to keep whole-database before/after counts on all four refusal tests. | Raising `RedirectURIsMaxPerClient` by 1 in `handler_dynamic_client_registration.go` fails `TestDCR_RefusalsForBoundsAndInconsistentGrantsCreateNothing` on status and `countClients` (rebuilt server); verified on all 4 engines. |
| `token_flow_liveness_test.go` | `TestFlowLiveness_{RevocationDuringRefusalStaysFinal,EachFlowJudgedByItsOwnSwitch,ClientCredentialsOffAndOn,ClientMadePublicEndsClientCredentialsToken}` | Cheaper (MSSQL `4.17→0.87 s`, `3.57→0.27 s`, `2.29→0.14 s`, `1.14→0.11 s`; MySQL `1.48→0.11 s`) | Probed `GET /api/v1/admin/clients/{id}` instead of listing all clients (`GET /api/v1/admin/clients`), through the same `scopesClientsRead` middleware. | Dropping `!verdict.Client.ClientCredentialsEnabled` in `internal/liveness/liveness.go` fails `TestFlowLiveness_ClientCredentialsOffAndOn` (rebuilt server). |
| `authorize_request_syntax_test.go`, `authorize_dpop_jkt_test.go` | `TestAuthorize_AnImpossibleS256ChallengeIsRefused` (`#1057`), `TestDPoPJkt_AuthorizationRequestRefusals` (`#1057`), `TestDPoPJkt_IsCarriedThroughEveryStepToTheCode` (`#1057`) | Cheaper & commented (MSSQL `1.40→0.17 s`, `1.32→0.18 s`, `1.76→1.52 s`) | Reused one signed-in browser across immediate-refusal subtests (`answeredAtOnceWith`) and across the 4 SSO/`prompt=none` subtests; commented `IsCarriedThroughEveryStepToTheCode` (14 ceremony subtests). | Skipping `sha256Base64URL.DecodeString` in `internal/protocolvalidation/pkce.go` fails both refusal tests (rebuilt server). |
| `logout_browser_session_test.go`, `logout_post_parking_test.go`, `logout_self_registered_return_test.go` | `TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent`, `TestLogout_PostParking_QueryBeatsBody_EmptyState_AndEncryptedHint`, `TestLogout_SelfRegisteredClient_ReturnNeedsBrowserSignedInToHintedSession` (`#1057`) | Cheaper, trimmed (3 subtests / 4 leaves) & commented (MSSQL `1.50→0.64 s`, `1.10→0.78 s`, `1.43→1.25 s`) | Added `createLogoutHintSession(t)` (1 `openid` ceremony) and shared one DCR client across the 7 fresh-user sign-ins; dropped 2 redundant 2×2 timeout cells and empty-vs-absent parked `state` subtests held at the unit tier; commented `SelfRegisteredClient`. | Unit mutations in `handler_logout.go` fail `TestHandleLogoutGet_ConfirmedHint_{LeavesBrowserSessionAloneWhenNotSignedIn,TimedOutBrowserSessionDoesNotConflictWithAnotherSessionsHint}` and `TestHandleLogoutPost_ParkedParameterRules`; forcing `sessionLive` true fails `TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent` (rebuilt server). |
| `recovery_code_notice_test.go`, `device_cookie_test.go`, `api_{grant,target,membership}_ceiling_test.go` | `TestAPIAccountRecoveryCodesPost_{TellsTheUserANewSetWasMade,SendsNothingWhereNoneMayGo}`, `TestDeviceCookie_EndingTheSessionKeepsIt`, `TestTargetCeiling_{AGranularTokenCannotWriteToAnAdministratorUser,AGranularTokenStillWritesToOrdinaryUsersAndGroups}`, `TestMembershipCeiling_AGranularTokenCannotMoveAUserThroughAnAdministrativeGroup` | Cheaper & commented (MSSQL `1.06→0.77 s`, `1.01→0.72 s`, `1.00→0.90 s`, `1.52→1.47 s`, `1.40→1.27 s`, `1.00→0.98 s`) | Seeded `consoleNoticeUser` directly; minted admin client only in the admin subtest (`newDeviceFixtureWithAdmin`); cached immutable seeded `authserver` permission IDs in `authServerPermissionID` and added timing comments on the 92-subtest ceiling suites. | All assertions kept; verified across all 4 engines. |
| `assertion_helpers_test.go`, `legal_acceptance_test.go`, `api_{account,user}_export_test.go`, `api_account_email_verification_test.go`, `api_user_email_verification_code_test.go`, `api_groups_get_test.go`, `keep_signed_in_cookie_test.go`, `session_refresh_test.go` | `assertStampedSince` (44 calls), `TestAPIAccountExport_AFreshSignInDownloadsTheUsersOwnDocument`, `assertTheExport` (`TestAPIUserExport_{AnswersTheUsersDocument,GzipForACallerThatAcceptsIt}`), `TestAPIAccountEmailVerificationSend_Success`, `TestAPIUserEmailVerificationCodePost_Success`, `TestAPIGroupsGet_EnhancedResponseStructure`, `TestKeepSignedIn_APageRefreshSendsTheCookieAgainAsTheSettingAnswers`, `TestSessionRefresh_APageRequest{PastTheThresholdSendsTheCookieWithTheRowsNewExpiry,SendsASignInInProgressItsCookieWithTheRowsNewExpiry}` | Clock (`[before - 1m, after + 1m]`; decision 5) | Replaced sub-second/lower-only wall-clock bounds with unpadded `[before - 1m, after + 1m]` (plus `MaxAge` for cookie expiry) and held `VerificationCodeExpiresAt` to `EmailVerificationCodeIssuedAt + 5m` (±1 µs). Each passes a backward clock step up to 1 minute and catches drift > 1 minute, not less. Event-distinguishing `auth_time` bounds stay narrow. | Mutating `AcceptedAt` (`-2m`), `ExportedAt` (`+2m`), `issuedAt` (`-2m`), and `expiresAt` (`+1s`) fail their respective tests on rebuilt servers; verified on all 4 engines. |
| `authorize_prompt_validation_test.go`, `authorize_prompt_none_token_test.go` | `TestPromptNone_ValidSession_SilentCodeIssuance`, `TestPromptNone_AuthTimePreservedInToken` | Strengthened `auth_time` checks | Backdated `originalSession.AuthTime` (`-5m`, removing 100 ms sleep) in `SilentCodeIssuance`; in `AuthTimePreservedInToken`, checked initial `auth_time` plausibility against `[beforeAuth - 60s, afterAuth + 1s]` and waited for the next whole Unix second under a 3 s local monotonic deadline (replacing 200 ms sleep). | Setting `authContext.AuthenticatedAt = &bumped.LastAccessed` in `internal/authflow/silent_authentication.go` fails both tests independently; emitting `auth_time` +1 h in `internal/issuance/claims.go` fails `TestPromptNone_AuthTimePreservedInToken` promptly (0.09 s, rebuilt server). |
| `authorize_prompt_discovery_test.go` | `TestDiscovery_PromptValuesSupported` | Removed (1) | Strict subset of `TestDiscovery_PromptValuesSupportedIsArray` (same file) and unit `TestHandleWellKnownOIDCConfigGet`. | Dropping `"consent"` in `handler_well_known_oidc_config.go` fails `TestDiscovery_PromptValuesSupportedIsArray` (rebuilt server). |
| `authorize_prompt_none_token_test.go` | `TestPromptNone_{ClientDefaultACRSatisfied,SubClaimConsistent,NoncePreserved,PKCESupported}` | Removed (4) | Strict subsets of `TestPromptNone_ValidSession_SilentCodeIssuance` (`authorize_prompt_validation_test.go`) and `#1057`-paired `TestPromptNone_CodeExchange` (same file). | Dropping `Nonce` in `authflow/authorization.go` fails `TestPromptNone_CodeExchange`; dropping `State` in `authflow/silent_authentication.go` fails `TestPromptNone_ValidSession_SilentCodeIssuance` (rebuilt servers). |
| `authorize_prompt_none_test.go` | `TestPromptNone_{OTPConfigChanged_ReturnsInteractionRequired,ConsentExists_Success,RequestSubsetOfConsent}` | Removed (3) | Strict subsets of `TestPromptNone_OTPConfigChanged_RefusalWritesNothing`, `TestPromptNone_ValidSession_SilentCodeIssuance`, and `TestPromptNone_FullConsentCoverage`. | Mutations in `authflow/silent_authentication_decide.go` fail `TestPromptNone_OTPConfigChanged_RefusalWritesNothing` and `TestPromptNone_FullConsentCoverage` (rebuilt servers). |
| `authorize_prompt_none_response_test.go` | `TestPromptNone_{Error_QueryModeDefault,Error_QueryModeExplicit,Success_QueryMode,StateEchoedOnError,StateEchoedOnSuccess}` | Removed (5) | Strict subsets of `TestPromptNone_{NoSession_ReturnsLoginRequired,ValidSession_SilentCodeIssuance}` and `TestAuthorizationResponseIss_{AnErrorCarriesTheDiscoveryIssuer,ACodeCarriesTheDiscoveryIssuer}`. | Dropping `state` in `client_error_responder.go` or `authflow/silent_authentication.go` fails those survivors (rebuilt servers). |
| `authorize_prompt_validation_test.go` | `TestPrompt_{ConflictNoneConsent,ConflictNoneLoginConsent,CaseSensitivityUppercase,CaseSensitivityMixed,EmptyParameter,URLEncodedSpaces}` | Removed (6) | Held on wire by `TestPrompt_{ConflictNoneLogin,InvalidValue,WhitespaceOnlyParameter}` and `TestPromptLoginConsent_Combined`, and per-case by unit `TestValidatePrompt_{ConflictNoneWithConsent,ConflictNoneWithLoginConsent,CaseSensitive_Uppercase,CaseSensitive_MixedCase,EmptyString}`. | Mutations in `protocolvalidation/authorize_validator.go` and `authflow/authorization_decide.go` fail the named unit and rebuilt-server survivors. |
| `authorize_request_scope_validation_test.go` | `TestAuthorize_ValidateRequest_{CodeChallengeIsMissing,CodeChallengeInvalid}` | Removed (2) | Held on wire by `#1057`-paired `TestAuthorize_AnImpossibleS256ChallengeIsRefused` and at unit tier by `TestValidateRequest_CodeChallengeGrammar`. | Disabling `!isBase64URLSHA256` in `authorize_validator.go` fails `TestAuthorize_AnImpossibleS256ChallengeIsRefused` (rebuilt server). |
| `authorize_id_token_hint_test.go` | `TestIDTokenHint_NoPrompt_MismatchedUser_BlocksBeforeBinding` | Removed (1) | Strict subset of `TestAuthCompleted_AHintMismatchIsRefusedBeforeAnythingIsBound` (`authorize_completed_before_binding_test.go`). | Disabling hint-mismatch guard in `authflow/completion_decide.go` fails `TestAuthCompleted_AHintMismatchIsRefusedBeforeAnythingIsBound` (rebuilt server). |
| `authorize_unsupported_request_params_test.go` | `TestAuthorize_{RequestParameter,RequestURIParameter}_RejectedAcrossResponseModes` | Removed (2) | Response-mode cross-product held by `TestAuthorize_{RequestParameter,RequestURIParameter}_RejectedAsUnsupported` and `TestAuthorize_ValidateRequest_{Query,Fragment,FormPost}ResponseMode`. | Disabling `input.HasRequest` in `authorize_validator.go` fails `TestAuthorize_RequestParameter_RejectedAsUnsupported` (rebuilt server). |
| `consent_client_display_test.go` | `TestConsent_ClientDisplay_{ShowDisplayName,ShowLogo_WithLogo,ShowDescription}` | Removed (3) | Subsumed on wire by `TestConsent_ClientDisplay_{AllEnabled,AllDisabled}` (`#1057`) and per-flag by unit `TestGetClientDisplayInfo`. | Disabling `client.ShowLogo` in `authflow/client_display.go` fails `TestConsent_ClientDisplay_AllEnabled` (rebuilt server). |
| `authorize_no_session_consent_test.go` | `TestAuthorize_NoExistingSession_ACRLevel2{Optional,Mandatory}_Pwd_OTP{Disabled,Enabled}_ConsentIsRequired_ConsentIs{PartiallyGranted,Cancelled}` | Removed (8) | Cartesian product where consent logic does not branch on ACR/OTP; all 5 ACR/OTP paths stay covered via `ConsentIsFullyGranted`, and partial/cancel stay covered on `ACRLevel1`. | Mutations in `authflow/consent_decide.go` and `authflow/consent.go` fail `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIs{PartiallyGranted,Cancelled}` (rebuilt servers). |
| `token_general_test.go`, `token_invalid_client_test.go`, `token_authcode_basicauth_test.go`, `token_refresh_public_client_test.go` | `TestToken_ClientDoesNotExist`, `TestToken_AuthCode_ClientSecretBasic_{WrongSecretChallenge,WrongSecret}`, `TestToken_Refresh_PublicClient_PresentingASecret_IsRefused` | Removed (4) | Repeats of `#1057`-paired `TestToken_InvalidClient_OneShapeOverBothTransports` and `TestToken_ClientCred_APublicClientIsToldToRemoveItsSecretFirst`. | Mutations in `internal/clientauth/clientauth.go` fail both survivors (rebuilt servers). |
| `token_authcode_test.go` | `TestToken_AuthCode_{MissingRedirectURI,ClientDoesNotExist,CodeIsInvalid,ConfidentialClient_NoClientSecret,ConfidentialClient_ClientAuthFailed,CodeReuse_ReturnsInvalidGrant,CodeReuse_AccessTokenNoLongerWorks}` | Removed (7) | Client-auth repeats held by `TestToken_InvalidClient_OneShapeOverBothTransports`; missing `redirect_uri` and lookup-miss `CodeIsInvalid` held by `TestToken_AuthCode_TheClientIsAuthenticatedFirst` (incl. `/an_unknown_code`); code-reuse repeats held by `#1057`-paired `TestToken_AuthCode_CodeReuse_Revokes{OnlyItsOwnGrant,RefreshToken}`. | Client-auth survivor `TestToken_InvalidClient_OneShapeOverBothTransports` is proven by the `clientauth.go` mutation in the preceding row. Rebuilt-server mutations in `token_grant_authorization_code.go` fail `TestToken_AuthCode_TheClientIsAuthenticatedFirst/no_redirect_uri` (missing `redirect_uri`), `TestToken_AuthCode_TheClientIsAuthenticatedFirst/an_unknown_code` (`codeEntity == nil` lookup miss), and `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant` (`wasReused`). |
| `token_clientcred_test.go` | `TestToken_ClientCred_{ClientSecretBasic_WrongSecret,FlowIsNotEnabled,ClientSecretIsMissing,ClientAuthFailed,CrossResourcePermissionCollision}` | Removed (5) | Held by `TestToken_InvalidClient_OneShapeOverBothTransports`, `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst`, and `TestToken_ClientCred_AuthServerScopeNotReachableByCollision`. | Rebuilt-server mutations in `token_grant_client_credentials.go` fail `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst` and `TestToken_ClientCred_AuthServerScopeNotReachableByCollision`. |
| `token_refresh_test.go` | `TestToken_Refresh_{ClientSecretBasic_WrongSecret,ClientSecretIsMissing,ClientAuthFailed,MissingRefreshToken,ConsentDoesNotIncludeScope,TokenMarkedAsUsed}` | Removed (6) | Held by `TestToken_InvalidClient_OneShapeOverBothTransports`, `TestDCR_AConfidentialClientIsHeldToTheMethodItRegistered`, `TestToken_Refresh_WithAdditionalScope`, and `TestToken_Refresh_Replay_ContainsFamily`. | Client-auth survivor `TestToken_InvalidClient_OneShapeOverBothTransports` is proven by the `clientauth.go` mutation in the `token_invalid_client_test.go` row above. Rebuilt-server mutations in `token_grant_refresh_token.go` fail `TestDCR_AConfidentialClientIsHeldToTheMethodItRegistered` (missing `refresh_token`) and `TestToken_Refresh_WithAdditionalScope` (extra scope), and in `issuance/grant_refresh_token.go` (`if refreshToken.Revoked`) fail `TestToken_Refresh_Replay_ContainsFamily`. |
| `ropc_flow_test.go`, `ropc_auth_time_test.go` | `TestROPC_{MissingUsername,MissingPassword,ConfidentialClient_InvalidSecret,WithOfflineAccess}`, `TestROPC_RefreshOfAFamilyStartedDaysAgoReportsThatStart` | Removed (5) | Held by `TestROPC_TheClientIsAuthenticatedFirst`, `TestToken_InvalidClient_OneShapeOverBothTransports`, `TestRFC9068_OfflineAccessNamesTheAuthServer`, `TestROPC_RefreshToken_OpenIDOnly`, and `TestROPC_RefreshKeepsThePasswordGrantsAuthTime`. | Client-auth survivor `TestToken_InvalidClient_OneShapeOverBothTransports` is proven by the `clientauth.go` mutation in the `token_invalid_client_test.go` row above. Rebuilt-server mutations in `token_grant_password.go` fail `TestROPC_TheClientIsAuthenticatedFirst/no_username` (missing `username`) and `TestRFC9068_OfflineAccessNamesTheAuthServer/beside_a_resource` (`IsOfflineAccessScope`), and in `issuance/grant_refresh_token.go` (`parent.AuthenticatedAt`) fail `TestROPC_RefreshKeepsThePasswordGrantsAuthTime`. |
| `implicit_flow_test.go`, `implicit_response_mode_test.go`, `implicit_dpop_requirement_test.go`, `implicit_openid_consent_test.go` | `TestImplicitFlow_{ErrorInFragment,ValidateAccessToken,NonceInIDToken,AuthCodeFlowClient_CanAlsoUseImplicit,UnsupportedResponseType_HybridFlow,StatePreservation,EmptyState,WithResourcePermissions,MissingOpenIDScope_IDToken}`, `TestImplicitFlow_ResponseModeFormPost_CarriesTheTokensOfTheResponseType` (10 removed) + `TestImplicitFlow_ResponseModeFragmentAndAbsent_AreStillDeliveredInTheFragment` → `TestImplicitFlow_ResponseModeFragment_IsDeliveredInTheFragment` (renamed 1→1, 1 subtest removed) + 2 subtests (`"id_token token"` ×2) | Removed (10 tests, 3 subtests) & renamed (1→1) | Held on wire by `TestImplicitFlow_{TokenResponseType,IDTokenResponseType,IDTokenTokenResponseType,ResponseModeFragment_IsDeliveredInTheFragment,ResponseModeQuery_IsRefusedInTheFragment,ResponseModeFormPost_PostsTheTokens,ConsentUntickedOpenID_LeavesEarlierConsentUntouched}` and `TestPromptNone_ImplicitFormPost`, and at unit tier by `TestValidateRequest_{ResponseTypeSpellings,OpenidScopeIsFoundThroughTheSharedSplitter}`, `TestIssueImplicitTokens`, and `TestHandleIssueGet_AClientRequiringDPoPIsRefusedAnImplicitAccessToken`. | Unit mutations in `authorize_validator.go`, `handler_auth_issue.go`, `authflow/issuance_decide.go` and rebuilt-server mutations in `authorization_response.go`, `consent_decide.go` fail each named survivor. |
| `dpop_cors_and_introspection_test.go`, `bearer_rfc6750_test.go` | `TestDPoPCORS_AnUnregisteredOriginIsGivenNoPermission/the_preflight` (1 subtest); `TestBearerRFC6750_{TheSchemeIsCaseInsensitive,TheFormMediaTypeIsCaseInsensitive,AFormBodyThatDoesNotParseIsInvalidRequest}` (3 tests) | Removed (3 tests, 1 subtest) | Held by wire `TestCORS_TheAnswersOnTheWire` and unit `TestJWTAuthorizationHeaderToContext_{TheSchemeIsCaseInsensitive,EverySpellingOfTheFormMediaTypeIsAForm,ABodyThatDoesNotParseIsInvalidRequest}`. | Rebuilt-server mutation in `middleware_cors.go` and unit mutations in `middleware_bearer_token.go` fail each named survivor. |
| `token_amr_test.go` (deleted), `token_{attributes,oidc,phone_number}_claim_test.go` | `TestToken_{AuthCode,Refresh}_AMR_IsArray`, `TestToken_AttributesClaim_EmailOnlyOmitsGroupsAndAttributes`, `TestToken_IDToken_OIDCClaims_{GlobalEnabled,ClientOverride_On,ClientOverride_Off}` (6 tests) + 3 subtests (`"implicit token"`, `"typed with hyphens"`, `"fifteen digits with the calling code"`) | Removed (6 tests, 3 subtests; 1 file) | `amr` JSON-array wire contract held by `TestAuthOTP_AFullWidthCodeSignsIn` (auth-code `id_token` and `access_token` `amr`) and `TestROPC_RefreshToken_OpenIDOnly` (refreshed `access_token` `amr`); email-only omission, E.164 formatting variants, and 3-state client overrides held by unit `TestGroupAndAttributeClaimsWithoutTheirScopes`, `TestAddOpenIDConnectClaims_PhoneNumberIsE164`, `TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_ClientOverride{On,Off}` and wire `TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope`, `TestToken_NameClaim_IsTheFullName`, `TestToken_IDToken_OIDCClaims_GlobalDisabled`, `TestToken_PhoneNumber_IsE164AfterAnAdminAPISave`. | Emitting scalar `"pwd"` in `issuance/claims.go` (`generateAccessTokenCore` and `generateIDTokenCore`) fails `TestAuthOTP_AFullWidthCodeSignsIn` and `TestROPC_RefreshToken_OpenIDOnly`; unit/rebuilt-server mutations in `userclaims.go`, `grant_implicit.go`, and `claims.go` fail the remaining survivors. |
| `access_token_grant_test.go`, `token_{administrative,permission,flow}_liveness_test.go`, `client_row_binding_test.go`, `recreated_client_test.go` (deleted) | `TestAccessTokenGrant_RevokingTheUsersAuthStateEndsItsAccessTokens`, `TestAdminTokenLiveness_{NonAdministrativeTokenEndsWhenPermissionsRemoved,ClientPermissionsEndTokenWhenRemoved,TwoAdministrativeScopesOneLost,ClientTwoAdministrativeScopesOneLost}`, `TestUserTokenPermissionLiveness_{LostViaGroupRoutes,HeldDirectlyAndThroughGroup,OperatorAddedAuthServerPermissionRemoved,RevocationDuringNonAdminPermissionRefusalStaysFinal}`, `TestClientTokenPermissionLiveness_RevocationDuringNonAdminPermissionRefusalStaysFinal`, `TestFlowLiveness_AdminConsoleAuthorizationCodeHasNoExemption`, `TestClientRowBinding_AClientCredentialsTokenIsRefusedOnceANewClientTakesItsIdentifier`, `TestRecreatedClient_{AClientCredentialsToken,AnImplicitFlowToken}OfTheDeletedClientStaysRefused` (14 tests) + 5 subtests | Removed (14 tests, 5 subtests; 1 file) | Repeated `liveness.Checker` branches and group-permission SQL `UNION` already held on wire by `TestCredentialChange_GenerationRoundTripsThroughTheToken`, `TestUserTokenPermissionLiveness_ManageAccountRemovedAndRestored`, `TestClientTokenPermissionLiveness_AdminAndCustomPermissionRefusesAdminAPIWithNoAudit`, `TestAdminTokenLiveness_{LostViaGroupRoutes,RevocationDuringRefusalStaysFinal,ClientRevocationDuringRefusalStaysFinal}`, `TestFlowLiveness_{AdminConsoleClientHasNoExemption,RevocationDuringRefusalStaysFinal}`, and `TestClientRowBinding_{AClientCredentialsToken,AnImplicitFlowToken}IsRefusedOnceAnOlderClientTakesItsIdentifier`. | Mutating each of those 7 checks in `internal/liveness/liveness.go` and the group `UNION` in `commondb/user_permission.go` fails the named wire survivors (rebuilt server). |
| `dcr_{backchannel_logout,refusal_redirect}_test.go`, `dynamic_client_registration_test.go` | `TestDCR_{APublicClientsBackchannelLogoutURIEchoesItsFlagFalse,TheSessionRequiredFlagWithoutAURIIsStoredFalse,Refusal_AdministratorClientStillRedirects,GrantType_Validation,TokenEndpointAuthMethod_Validation,ClientName_Validation,WellKnown_Metadata,MultipleRedirectURIs}` | Removed (8) | Validation/flag matrices held by unit `TestHandleDynamicClientRegistrationPost_{NoBackchannelLogoutURIStoresNeitherSetting,ARefusalNeverReachesTheTransaction,RefusesUnsupportedAuthMethodMarkupNameAndMissingRedirectURIs}` and `TestValidateDCRRequest_AClientNameTakesTheDescriptionBound`; wire paths held by `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled`, `TestDiscovery_TheRFC8414AddressServesTheOIDCDocument`, and `TestDCR_ARegistrationAtTheBoundsIsStoredWhole`. | Unit mutations in `handler_dynamic_client_registration.go` and rebuilt-server mutations in `client_error_responder.go`, `handler_well_known_oidc_config.go`, and `handler_dynamic_client_registration.go` fail each named survivor. |
| `token_introspection_test.go`, `otp_enrolment_revokes_password_grants_test.go`, `session_bearer_revocation_test.go`, `stored_rule_breaking_redirect_uris_test.go`, `user_bound_token_test.go` | `TestIntrospect_Follows{ACodeReused,AClientMadePublic,ConsentWithdrawn}`, `TestOTPEnrolment_NoPasswordGrants_WritesNoRevokedPasswordGrantsEntry`, `TestSession_ClientCredentialsToken_NoSidPassesThrough`, `TestUserBoundToken_EveryUserTokenPathStillWorks` (6 removed) + `TestStoredPortOnlyHTTPURIs_RefusedAtSignInSignOutAndSaveUntilRemoved` → `TestStoredPortOnlyHTTPURIs_RefusedAtSignOut` (renamed 1→1, 3 subtests removed) | Removed (6 tests, 3 subtests) & renamed (1→1) | Held by `TestIntrospect_FollowsARevocationOfTheGrant`, `TestOTPEnrolment_AlreadyRevokedFamilyKeepsReasonAndTimeAndIsOmittedFromAudit`, `TestUserinfo_UserTokensWithOpenidAreAdmitted`, `TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsNotAbsolute`, `TestStoredPortOnlyHTTPURIs_RefusedAtSignOut`, and unit `TestHandleClientRedirectURIsPut_ARefusedSaveNeverOpensTheTransaction`. | Unit mutation in `uri_list_save.go` and rebuilt-server mutations in `handler_introspect.go`, `handler_api_account_otp.go`, and `middleware/api_auth.go` fail each named survivor. |
| `api_account_sessions_test.go`, `api_profile_picture_test.go` | `TestAPIAccountSessionDelete_ForbiddenOnOtherUsersSession`, `TestUserinfoPicture_InvalidSubject`, `TestUserinfoPicture_CacheHeaders` (merged into `TestUserinfoPicture_Success`), `TestProfilePicture_FullWorkflow` | Removed / merged (4) | Held by `TestAPIAccountSessionDelete_ForbiddenDoesNotTerminate`, `TestUserinfoPicture_NotFound`, `TestUserinfoPicture_Success` (gained `Cache-Control` check), and unit `TestHandleProfilePictureGet_{UnknownSubject,Success}`. | Unit mutation in `handler_profile_picture.go` and rebuilt-server mutations in `handler_api_account_sessions.go` and `handler_profile_picture.go` fail the named survivors. |
| `api_groups_{get,delete,update,permissions}_test.go` | `TestAPIGroupsGet_{EmptyGroups,MixedTokenInclusion}`, `TestAPIGroupDelete_ResponseStructure` (merged into `TestAPIGroupDelete_Success`), `TestAPIGroupUpdatePut_BooleanFlags`, `TestAPIGroupPermissionsPut_ComplexScenario` | Removed / merged (5) | Held by `TestAPIGroupsGet_{Success,EnhancedResponseStructure}`, `TestAPIGroupDelete_Success` (gained JSON/`Content-Type` check), `TestAPIGroupUpdatePut_Success`, `TestAPIGroupPermissionsPut_{Success,AddPermissionsToEmptyGroup,RemoveAllPermissions}`, and unit `TestToGroupResponse_MapsFieldsAndMemberCount`, `TestReplaceSet`. | Unit mutations in `apimapping/mapping.go`, `replace_set.go` and rebuilt-server mutation in `handler_api_groups.go` fail the named survivors. |
| `api_groups_{get,delete}_test.go`, `api_users_{search,phone,sessions}_test.go`, `api_user_email_verification_code_test.go` | `TestAPIGroupsGet_InvalidToken`, `TestAPIGroupDelete_InvalidToken`, `TestAPIUsersSearch_InvalidToken`, `TestAPIPhoneCountriesGet_InvalidToken`, `TestAPIUserSessionDelete_InvalidToken`, `TestAPIUserEmailVerificationCodePost_InvalidToken` | Removed (6) | Middleware repeats held by unit `TestJWTAuthorizationHeaderToContext_InvalidBearerToken` and wire `#1057`-paired `TestAPIAccountProfileGet_UnauthorizedAndScope`; every route keeps its `*_Unauthorized` wire test. | Bypassing `m.refusals.invalidToken` in `middleware_bearer_token.go` fails unit `TestJWTAuthorizationHeaderToContext_InvalidBearerToken`. |
| 15 `api_{group,user}*_test.go` files | 50 subtests across 25 `*_Invalid{,Group,User}ID` tables (`"empty ID"`, `"negative ID"`, `"zero ID"`, duplicate `"abc"`) + 4 `"empty key"` subtests in `{User,Group}Attribute{CreatePost,UpdatePut}_ValidationErrors` | Removed (54 subtests) | Router 404/405 rows held by unit `TestRegisterRoutes_{AKnownPathByAnotherMethodIs405WithNoContent,ANonCanonicalPathIs404}`; negative/zero repeated adjacent `*_NotFound`; every route keeps non-numeric 400 and `*_NotFound`. | Mutations in `core/routing/router.go` fail those unit tests. |
| `api_users_{crud,email,phone,profile,consents,search}_test.go` | `TestAPIUserEmailPut_PartialUpdate`, `TestAPIUserProfilePut_{ValidGender,InvalidDateOfBirth}`, `TestAPIUserAddressPut_PartialAddress`, `TestAPIUserConsentDelete_WithClientDetails`, `TestAPIUsersSearch_WithPagination` (6 tests) + 15 validation/pagination subtests | Removed (6 tests, 15 subtests) | Held by unit `TestValidate{EmailAddress,Phone,Profile_DateOfBirthFormat}` and `TestHandleUserProfilePut_StoresTheGenderWordForEitherSpelling`, and wire `TestAPIUserEmailPut_Success`, `TestAPIUserCreatePost_AddressLengths`, `TestAPIUserAddressPut_ClearAllFields`, `TestAPIUserConsentsGet_Success`, `TestAPIUsersSearch_{MultiplePages,SizeLimit}`. | Unit mutations in `{email,phone,profile}_validator.go` and rebuilt-server mutations in `handler_api_{users_email,users_profile,users_search,user_consents}.go` fail the named survivors. |
| `api_audit_logs_test.go`, `api_settings_audit_logs_test.go` | `TestAPIAuditLogsGet_{NewestFirst,DefaultPaging}` (merged into `TestAPIAuditLogsGet_Success`) + 7 subtests (`size=500`, 4 invalid `userId` rows, `"one day"`, `100000`) | Removed / merged (2 tests, 7 subtests) | `TestAPIAuditLogsGet_Success` gained `Page==1`, `Size==20`, and newest-first assertions; `userId` matrix held by unit `TestHandleAuditLogsGet_AUserIDThatIsNotAPositiveIntegerIsRefused`; cap/retention bounds held by `TestAPIAuditLogsGet_PagingParameterFallbacks` and `TestAPISettingsAuditLogsPut_{Success,ValidationErrors}`. | Unit and rebuilt-server mutations in `handler_api_{audit_logs,settings_audit_logs}.go` fail the named survivors. |
| `api_brand_palette_test.go`, `api_brand_content_ceiling_test.go`, `api_clients_brand_test.go` | `TestAPIBrandPalette_TheCustomThemeIsNotListed`, `TestAPIClientBrand_TheCeilingOnAdministratorClients` (2 tests) + 8 subtests of `TestBrandContentCeiling_ManageSettingsCannotChangeTheReservedFields` | Removed (2 tests, 8 subtests) | Held by `TestAPIBrandThemes_ListsTheEightPresetsInDisplayOrder`, `TestClientTargetCeiling_AGranularTokenCannotWriteToAnAdministratorClient/PUT_clients_brand`, `TestClientAdministrativeScopes_AnAllowedClientIsAnAdministratorClient/PUT_clients_brand`, and unit `TestBrandContentCeiling_{CreateRefusesReservedFieldsWithoutManage,UpdateRefusesAnyChangeOrClearingWithoutManage}`. | Unit mutations in `administrative_policy.go` and rebuilt-server mutations in `handler_api_{brands,client_brand}.go` fail the named survivors. |
| `api_client_logo_test.go`, `api_clients_create_test.go`, `api_clients_delete_test.go`, `api_clients_oauth2_flows_update_test.go` | `TestClientLogo_{PublicEndpoint_CacheHeaders,PublicEndpoint_ContentMatchesUpload}` (merged into `TestClientLogo_PublicEndpoint_Success`), `TestClientLogo_FullWorkflow`; `TestAPIClientCreate_{EmptyDisplayName,DescriptionOnlyBackwardCompat}` (merged into `TestAPIClientCreate_Success`), `TestAPIClientCreate_{WithDisplayName,BothDescriptionAndDisplayName}`; `TestAPIClientGetPermissions_IncludesPermissions`; `TestAPIClientOAuth2FlowsPut_ImplicitGrantEnabled_{UseGlobalSetting,ExplicitEnable,ExplicitDisable}` (merged 3→1 `TestAPIClientOAuth2FlowsPut_ImplicitGrantEnabled_TriState`), `TestAPIClientOAuth2FlowsPut_ROPCEnabled_{UseGlobalSetting,ExplicitEnable,ExplicitDisable}`, `TestAPIClientOAuth2FlowsPut_{ImplicitOnly_NoAuthCode,ROPCOnly_NoOtherFlows}` | Removed / merged (15 net tests: 16 old → 1 new merged + existing survivors) | `TestClientLogo_PublicEndpoint_Success` folded `Cache-Control`, quoted `ETag`, and SHA-256 content-match assertions; `TestAPIClientCreate_Success` folded empty-display-name checks while `DisplayNameTrimmed` and `AmpersandsAndQuotesStoredVerbatim` hold display-name paths; `TestAPIClientPermissions_Get_Success` holds permissions read; `TestAPIClientOAuth2FlowsPut_{ImplicitGrantEnabled,ROPCEnabled}_TriState` and `TestAPIClientOAuth2FlowsPut_BothDisabledAllowed` hold the 5 unconditional flow flags. | Rebuilt-server mutations in `handler_client_logo.go`, `handler_api_clients.go`, and `handler_api_client_permissions.go` fail `TestClientLogo_PublicEndpoint_Success`, `TestAPIClientCreate_{Success,DisplayNameTrimmed,AmpersandsAndQuotesStoredVerbatim}`, `TestAPIClientOAuth2FlowsPut_{ImplicitGrantEnabled,ROPCEnabled}_TriState`, and `TestAPIClientPermissions_Get_Success`. |
| `api_resources_test.go`, `api_resource_permissions_test.go`, `api_resource_permissions_update_test.go` | `TestAPIResourcesGet_{EmptyDatabase,ManyResources}` (merged into `TestAPIResourcesGet_Success`), `TestAPIResourcesGet_InvalidToken`; `TestAPIResourcePermissionsGet_{AuthServerResourceIncludesOtherPermissions,InvalidAccessToken,LargeNumberOfPermissions}` + 3 `InvalidID` subtests; `TestAPIResourcePermissionsPut_{SystemResourceRenameBuiltInBlocked,SystemResourceDeleteBuiltInBlocked,SystemResourceChangeDescriptionAllowed,DuplicateIDNonSystemRejected}` | Removed / merged (10 tests, 3 subtests) | Held by `TestAPIResourcesGet_Success` (checks `authserver` + alphabetical sort), `TestAPIResourcePermissionsGet_{TheAuthServerResourceAnswersEveryStoredPermission,Success}`, `TestAPIResourcePermissionsPut_{EveryBuiltInIsProtected,TheSystemResourceSavedWithTheListTheAPIRead,DuplicateIDRejected}`, and unit `TestJWTAuthorizationHeaderToContext_InvalidBearerToken`, `TestHandleResourcePermissionsPut_ARefusedSaveNeverOpensTheTransaction`. | Unit mutations in `middleware_bearer_token.go`, `handler_api_permissions.go` and rebuilt-server mutations in `handler_api_{resources,permissions}.go` fail the named survivors. |
| `api_clients_{sessions,,update}_test.go`, `api_granular_scopes_test.go`, `api_settings_general_test.go` | `TestAPIClientGet_EmptyID`, `TestGranularScopes_{NoScopeCannotAccessAdmin,InvalidTokenCannotAccess}`, `TestAPISettingsGeneralGet_{IncludesImplicitFlowEnabled,IncludesROPCEnabled}` (merged into `TestAPISettingsGeneralGet_Success`) + 4 `InvalidID` subtests + 10 inline issuer strings in `TestAPISettingsGeneralPut_ValidationErrors` | Removed / merged (5 tests, 4 subtests, 10 inline cases) | `TestAPISettingsGeneralGet_Success` folded `PKCERequired`, `ImplicitFlowEnabled`, and `ResourceOwnerPasswordCredentialsEnabled`; router/token/issuer matrices held by unit `TestRegisterRoutes_AKnownPathByAnotherMethodIs405WithNoContent`, `TestJWTAuthorizationHeaderToContext_InvalidBearerToken`, `TestHandleSettingsGeneralPut_TheIssuerRule`, and wire `TestAPIUsersSearch_Unauthorized`. | Unit mutations in `router.go`, `middleware_bearer_token.go`, `handler_api_settings_general.go` and rebuilt-server mutation in `handler_api_settings_general.go` (`ImplicitFlowEnabled`) fail the named survivors. |
| `auth_pwd_client_display_test.go`, `auth_otp_client_display_test.go` | `TestAuthPwd_ClientDisplay_{ShowDisplayName_{WithValue,Empty},HideDisplayName,ShowLogo_{WithLogo,NoLogo},HideLogo_WithLogo,ShowDescription_{WithValue,Empty},HideDescription,ShowWebsiteURL_{WithValue,Empty},HideWebsiteURL}` (12); `TestAuthOTP_ClientDisplay_ShowDisplayName_{Enabled,Enrollment}` (2) | Removed (14) | Single-flag wire matrices subsumed by `TestAuthPwd_ClientDisplay_{AllEnabled,AllDisabled}`, `TestAuthOTP_ClientDisplay_{AllEnabled,AllDisabled}_{Enabled,Enrollment}`, and unit `TestGetClientDisplayInfo`. | Mutations in `authflow/client_display.go` fail unit `TestGetClientDisplayInfo` and wire `AllEnabled` survivors (rebuilt server). |
| `account_register_test.go`, `account_register_replacement_test.go` | `TestSelfRegister_{GetPage_Enabled,Post_SMTPEnabled_NoVerification_RendersSuccess,TheActivationMailSaysThePasswordIsChosenFromTheLink,Post_DuplicatePreRegistration}` | Removed (4) | Held by `TestSelfRegister_{GetPage_WithVerification_AsksForTheAddressAlone,Post_SMTPDisabled_RendersSuccessPage,WithVerificationARegistrationJustInsideTheWindowIsKept,WithVerificationEveryAddressGetsTheSamePage}` and `Test{Welcome,ActivationLink}Email_IsSentFromItsDefinition`. | Rebuilt-server mutations in `handler_account_register.go` and `emailtemplate/activation_link.go` fail each named survivor. |
| `admin_create_setup_email_test.go`, `auth_otp_typed_digits_test.go` | `TestAPIUserCreatePost_ASetupEmailSentIsReported` (merged into `TestAPIUserCreatePost_TheSetupEmailLinkSetsThePassword`), `TestRecoveryCode_AFullWidthCodeSignsIn` (merged into `TestRecoveryCode_ACodeWithJapaneseHyphensSignsIn`) | Merged (2) | `TheSetupEmailLinkSetsThePassword` now asserts `SetupEmailSent`; `ACodeWithJapaneseHyphensSignsIn` exercises both lowercase and uppercase full-width recovery codes alongside unit `TestHashRecoveryCode_{ReadsFullWidthLettersAndTheDigitsOfAnyScript,TakesOutEveryHyphenAPersonMayType}`. | Rebuilt-server mutations in `handler_api_users_crud.go` and `otpcredential/recovery_codes.go` fail the named unit and wire survivors. |
| `legal_acceptance_test.go`, `legal_acceptance_step_proof_test.go`, `reset_password_flow_test.go` | `TestLegalAcceptance_SingleSignOnIsAsked`, `TestSessionExpiredOnLegalAcceptance_StartsOverWithoutRecordingAcceptance`, `TestResetPassword_OneCopiedMarkerLeavesExactlyOnePasswordChange` | Removed (3) | Held by `TestLegalAcceptance_AnAppSpecificDocumentBlocksOnlyItsAppsAndAnAcceptanceCountsForEveryAppItCovers`, `TestSessionEndedOrExpiredOnLegalAcceptance_LeavesEarlierAcceptanceUntouched/session_expired`, and `TestResetPassword_ReplayedMarkerAfterCompletionIsRefused`. | Rebuilt-server mutations in `authflow/{completion,legal_acceptance}.go` and `handler_reset_password.go` fail each named survivor. |
| `brand_{footer_pages,kit}_test.go`, `public_settings_brand_test.go`, `email_template_edit_test.go`, `page_language_pages_test.go` | `TestPublicSettings_Carries{TheDefaultBrandsStylesheet,AnAutomaticDefaultBrandAsAuto}` (2 tests) + 21 subtests (1 footer row, 16 brand-slot rows, 3 email-edit rows, 1 `"chosen id"` row) | Removed (2 tests, 21 subtests) | Held by unit `TestRender_TheFooterIsInThePagesLanguage`, `TestBrand{Create,Update}_SlotRefusals`, `TestPublicSettings_CarriesTheConsoleClientsBrand`, `TestRenderEmail_{SendsTheEditedFieldsOverTheBuiltInText,AnEditInAnotherLanguageIsNotSent,NoEditSendsTheBuiltInTextQuietly}`, `core/i18n/indonesian_test.go`, and wire `TestBrandStylesheets_TheFullOneDrawsTheKitAndTheColorsOneTheColorsAlone`, `TestPublicSettings_CarriesTheConsoleClientsBrand`, `TestEmailTemplateEdits_AreSentInTheRecipientsLanguage`, `TestPageLanguage_TheSignInsUserOnAutomaticReplacesTheSessionsUsersChoice`. | Unit mutations in `page_footer.go`, `handler_api_brands.go`, `handler_public_settings.go`, `emailtemplate/edit.go`, `render/email.go` and rebuilt-server mutations in `handler_public_settings.go`, `middleware_page_language.go` fail each named survivor. |

- **Reviewed with nothing to change:** 215 unchanged test files across the six skim families (37 authorization, 40 token/protocol, 30 account/users/groups, 44 other admin API, 35 sign-in/account, 29 sign-out/brands/emails/wire), 21 baseline costly tests already brought under 1 s by cheap password hashes, 4 costly tests left with timing comments (`TestROPC_AccountWideLimit_SpentOnlyByAWrongPassword`, `TestAPISettingsKeysRotatePost_DeletesPrevious`, `TestAPISettingsKeyDelete_Success`, `TestAuthOTP_ANextStepCodeOnTheSetupFormIsRefusedAsAClockRunningAhead`, plus siblings), 1 SMTP-writing waiting test (`TestAPIAccountDeletion_DeletesWithARecoveryCode`) and 5 non-waiting back-channel logout tests left serial, and the 8 harness/earlier-audit files outside the skim (`consent_client_document_links_test.go`, `fixture_email_lint_test.go`, and the 6 helper files).

#### Answer to #1053's unit-overlap note

- **`protocolvalidation`, `accountvalidation`, `urlmatch`, `dpop`, `issuance`, `revocation`, `permissions`, `handlers/`, `handlers/apihandlers/`, and `internal/server/`:** removed pure syntax, flag, display, validation-matrix, middleware `InvalidToken`, and router empty-ID repeats whose named unit tests fail on the break while every route keeps wire coverage through the started server. Kept all 9 administrative policy ceiling suites, optimistic-concurrency saves, live multi-request OAuth2/OIDC/DPoP/RFC 9207/ceremony flows, and every `#1057`-paired test.
- **Integration-owned paths listed by `#1053` stayed:** every read and session endpoint lacking unit coverage (`HandleAccount{ConnectedClients,Consents}*`, `HandleGroup{Attributes,Members,Search}*`, `HandlePermissionUsersGet`, `HandleUser{Permissions,Attributes}*`, `HandlePhoneCountriesGet`, `HandleSession*`, `HandleAuditEventTypesGet`, `HandleClient{BrandPut,IntrospectionResourcesGet,PermissionsGet}`, `HandleResources*`, `HandleSettings{AuditLogs,Email,Tokens}Get`, and `HandleSettingsKeyDelete`) kept its integration tests alongside real routing, cookies, sessions, and four-engine database persistence.

#### Notes for #1057 and #1058

- **For `#1057` (`e2e/playwright`):** Every token-bearing answer through `postToTokenEndpoint` or `postToTokenEndpointWithBasicAuth` is held to HTTP 200, `Cache-Control: no-store`, `Pragma: no-cache`, and `application/json`, so partial rows lacking only a successful answer's status or cache headers are now covered; a refusal carrying `error` is held only to "not 200", so rows checking exact 400/401 status, `WWW-Authenticate`, or refusal headers stay open unless another integration or unit test proves them. All 235 `#1057`-paired tests kept their names and assertions.
- **For `#1058` — whole-tier parallelism and `-parallel` (Decision 2):** Running the whole integration tier in parallel (beyond the waiting tests) was considered and left as a possible issue once post-audit times are measured across all four engines. `-parallel` stays unset (`run-tests.sh` unchanged, so CI runs `GOMAXPROCS=4` at once).
- **For `#1058` — SQL Server halves and CI setup (Decisions 3 and 5):** No third SQL Server part or weighted balancing was added; because local halves were already equal before the change, `#1058` reads CI's own two SQL Server jobs on the pull request. A SQL Server integration job spends ~`95 s` from start to test command and ~`105 s` to its first test (`29 s` containers, `18 s` test container prep, `37 s` restarting SQL Server for TLS, rest smaller steps — CI baseline `47515109003` job `2/2`), with no workflow change here and no issue filed.
- **For `#1058` — CI timings, coverage, and mutations:** Only local runs were measured here (disk-backed SQL Server); CI per-job times, coverage, and mutation reruns wait for PR CI and `#1058`.

### End-to-end suites (#1057)

#### Browser e2e suite (`e2e/playwright/tests/`)

- **Gate baselines (the `#1052` baseline lines above stay unchanged for `#1058`):**
  - **VPS baseline:** **31.5 min** wall clock / `97 min` worker time (`#995`, 2026-12-03, before placido's gate moved to a local Docker lane on 2026-12-05).
  - **Local Docker lane baseline:** **28.6 min** (`1,715 s`, median of the six gate runs on a lane from 2026-12-05 to 2026-12-07: `#1052` `1,728.7 s`, `#1061` `1,707.6 s`, `#1053` `1,719.3 s`, `#1054` `1,735.2 s`, `#1055` `1,711.5 s`, `#1056` `1,706.1 s`; all passed, `0` reruns; environment build `75–95 s`, browser suite `26.9–27.5 min`, `27.0 min` in `#1056` with `83.2 min` summed test time across `1,369` tests).
- **Schedule finding and Decision 1 measurement (slice 2, 2026-12-07, lane 2):** Playwright's runner assigns each free worker the first queued test whose project is under its worker limit, in the order projects appear in `e2e/playwright/playwright.config.ts`. Listing `chromium` (`8` workers) before `firefox` (`1` worker) and `webkit` (`1` worker) starved both one-worker projects until Chromium had drained its queue (`#1056` log completion lines: `chromium` `1–1,042`, `firefox` `1,009–1,186`, `webkit` `1,014–1,229`, `system` `1,230–1,368`), leaving six workers idle for `13.6 min` while WebKit ran alone (`743 s` in `preview.spec.ts`, `10.4 min` of that in the 56 per-language Custom and full-footer fits). Listing `firefox` and `webkit` first (each still on `1` worker, keeping administrator sign-ins under the seeded cap of 20 sessions), tagging the 56 per-language preview fits `@chromium-only`, and adding the first password sign-in test of `tests/testapp/web-sign-in.spec.ts` to both engines (`1,369 → 1,259` listed tests: `firefox` `107 → 52`, `webkit` `107 → 52`, `chromium` `1,015`, `system` `139`, `setup` `1`) cut a whole `.placido/e2e.sh` run from **1,715 s (28.6 min) → 957.6 s (16.0 min)** (`41 s` warm lane build + `15.1 min` / `911 s` suite against the replay's `14.4 min` prediction while the translation walk's dark pass is still in, `+0.7 min` from concurrent load beside six Chromium workers; `1,259` passed, `0` failed, `0` skipped, `0` reruns). Completion lines in that run: `setup` `0`, `webkit` `1–373` (`52` passed, `4.5 min` summed), `firefox` `3–295` (`52` passed, `3.5 min` summed), `chromium` `4–1,119` (`1,015` passed, `59.5 min` summed), `system` `1,120–1,258` (`139` passed, `6.4 min` summed).

| File | Test or setting | Outcome & timing | Change | Surviving check / mutation |
|---|---|---|---|---|
| `e2e/playwright/playwright.config.ts` | Project order (`firefox`, `webkit` before `chromium`), `grepInvert: /@chromium-only/`, `workers: 1` kept | Cheaper (`1,715 s → 957.6 s` whole gate; `27.0 min → 15.1 min` suite; `webkit` first test at line `1` and `firefox` at line `3`, ahead of `chromium`'s first at line `4`) | Moved `firefox` and `webkit` ahead of `chromium` so both start immediately beside six Chromium workers (and Chromium takes all eight slots once they finish), without growing administrator sign-ins under the seeded 20-session cap. | Whole timed `.placido/e2e.sh` run (`1,259` passed, `0` skipped, `0` reruns); `--list --reporter=json` registers `52` in `firefox` and `52` in `webkit`. |
| `e2e/playwright/tests/admin-console/branding/preview.spec.ts` | 56 per-language Custom and full-footer fits (`14` languages × `2` viewports × `2` families) | Narrowed to `chromium` only (`-112` engine repeats: `56` in `firefox`, `56` in `webkit`; WebKit `preview.spec.ts` `743 s → 168 s`, Firefox `345 s → 119 s`) | Tagged the 56 per-language fits `@chromium-only` (including WebKit's most often flaky test from the baseline). Chromium keeps all 56 per-language fits; all three engines keep the four `in every language` fits and the 20 other tests (`24` tests each in Firefox and WebKit). | Adding `min-height: 950px` to `.brand-preview` in `src/adminconsole/web/static/main.css` and running `.placido/e2e.sh --only tests/admin-console/branding/preview.spec.ts` failed all `60` Chromium fit tests (`56` per-language + `4` all-language) and all `4` all-language fits in both `firefox` and `webkit` on `the preview's bottom on screen`. |
| `e2e/playwright/tests/testapp/web-sign-in.spec.ts` | `a user signs in to the web app, which reads their claims, calls /userinfo and calls the API` | Added to `firefox` and `webkit` (`+2` tests; `7.0 s` Firefox, `4.9 s` WebKit) | Added `web-sign-in.spec.ts` to `inEveryEngine` and tagged its other two tests `@chromium-only` so Firefox and WebKit each exercise an ordinary user's password sign-in, claims, `/userinfo`, API call, and `/account/profile` SSO. | Both engines passed in the narrow run and whole gate (`52` passed each, `0` skipped). Omitting `mapper.AddOpenIDConnectClaims` in `src/authserver/internal/handlers/handler_userinfo.go` failed both `firefox` and `webkit` on `.placido/e2e.sh --only tests/testapp/web-sign-in.spec.ts --project=firefox --project=webkit`. |
| `e2e/playwright/lib/translations-walk.ts` (`tests/accessibility/translations.spec.ts`, `tests/accessibility/translations.system.ts`) | `78` dark-scheme passes across the `6` page groups × `13` languages (`65` in `chromium`, `13` in `system`) | Removed dark pass (`-78` tests; `156 → 78` walk tests; `1,259 → 1,181` listed; summed walk test time `996.8 s` (`16.6 min`) → `494.6 s` (`8.2 min`): `chromium` `947.3 s → 469.5 s` (`68 s` wall on 8 workers), `system` `49.5 s → 25.1 s` (`25.9 s` wall on 1 worker)) | Removed the dark pass from `walkPagesIn` and `walkRegistrationIn` so each of the six page groups runs once per language in the light scheme, keeping all 13 languages, every page, the `320 px` width, and `fitsIn`'s four checks unchanged. CSS evidence: both applications share identical `ui.css` files whose only two `@variant dark` blocks set `color-scheme`, the 23 color variables, two shadows (`--shadow-panel`, `--shadow-overlay`), and the select chevron SVG at the same `1.25rem` size; no template uses a `dark:` class; `fitsIn` checks `<html lang>`, `<html dir>`, visible `<h1>`, horizontal overflow, and untranslated keys (none reads a color); both real walk failures (`#667`, `#845`) failed identically in light and dark, and `#1047` reproduces identically in both. Specs whose subject is the dark scheme (`axe.spec.ts`, `axe.system.ts`, `themes.spec.ts`, branding palette/kit/preview specs) stay. | Surviving `78` light-scheme walk tests (`65` `chromium` + `13` `system`, all passed on lane 2; plus `4` CJK tests in `translations.spec.ts`, `1.7 s → 1.8 s`). Mutations: lengthening `adminconsole.admin_legal_documents.new.create_button` in `src/core/i18n/catalogs/active.de.toml` to an unbroken 68-character label failed `German legal documents pages fit a phone` (`chromium`) in `fitsIn` with `BUTTON` overflow on `/admin/legal-documents/new?ui_locales=de`; removing `"Arab"` from `rightToLeftScripts` in `src/core/i18n/direction.go` failed `Arabic registration and activation pages fit a phone` (`system`) in `fitsIn` on `<html dir="rtl">`. |
| `e2e/playwright/tests/admin-console/account/delete-account.spec.ts` (`lib/totp.ts`) | `with two-factor authentication on, a deletion with the authentication code` | Cheaper (`50.1 s → 1.9 s`; whole file `75.1 s → 10.3 s`) | `freshTotp` (`lib/totp.ts`) now hands out the earliest accepted unspent step (`current - 1` first, then `current`, matching `src/authserver/internal/otp/verifier.go`'s `pastSteps = 1, futureSteps = 0`, `#142`) while keeping its `5 s` step-end margins, and this test stays in the enrolment session to delete instead of closing and signing in a second time (two codes instead of three, zero 30-second waits). | Same test passes on lane 2 (`1.9 s`). Mutation: ignoring `lastStep` in `lib/totp.ts` failed both 2FA tests in `delete-account.spec.ts` on lane 2 when the server refused the replayed previous-step code. |
| `e2e/playwright/tests/admin-console/account/password-and-otp.spec.ts` (`lib/totp.ts`) | `a code used to sign in is refused at the next sign-in while still in its window, and a later one signs in` | Cheaper (`44.0 s → 21.9 s`; whole file `123.3 s → 50.7 s`) | Enrolment takes `current - 1` via `freshTotp`, then the replayed sign-in asks for `{ currentStep: true }` through `freshTotpWithStep` so it keeps both the submitted code and the exact step that made it, submits that same code again, and checks the server's two-step window against that step (eliminating the enrolment-to-sign-in wait while keeping the one 30-second step wait its subject requires, documented in a comment). | Same test passes on lane 2 (`21.9 s`), along with all other 12 tests in `password-and-otp.spec.ts`. |
| `e2e/playwright/tests/admin-console/account/password-visibility.spec.ts` (`lib/totp.ts`) | `the email change and the three two-factor forms name their buttons` | Cheaper (`30.1 s → 2.5 s`; whole file `35.8 s → 8.5 s`) | Uses `lib/totp.ts`'s `current - 1` then `current` sequence across `turnOnTwoFactor` and `signInToConsole`, removing the 30-second wait between enrolment and sign-in. | Same test passes on lane 2 (`2.5 s`). |
| `e2e/playwright/tests/testapp/authorize-parameters.spec.ts` (`lib/totp.ts`) | `acr_values level 2 mandatory makes a user enrol an authenticator, and the tokens say a code was entered` | Cheaper (`41.2 s → 2.0 s`; whole file `65.9 s → 19.0 s`) | Uses `lib/totp.ts`'s `current - 1` then `current` sequence across enrolment and the subsequent `prompt=login` sign-in, removing the 30-second wait between them. | Same test passes on lane 2 (`2.0 s`). |
| `e2e/playwright/tests/mailpit.spec.ts` (`lib/mailpit.ts`) | Four 30-second deadline tests (`a wait whose reads Mailpit never answers…`, `a wait that Mailpit answers without the message…`, `no search starts once the wait is up…`, `a search that lists the message only after the wait is up…`) plus `a search and a message read…` and `mailTo reads once…` | Cheaper (`32.5 s → 2.4 s`, `30.0 s → 0.7 s`, `30.0 s → 0.7 s`, `31.5 s → 1.2 s`; whole file `140.5 s → 7.6 s`) | Added optional `{ waitMs, readTimeoutMs }` to `waitForMail`, `waitForSubject`, and `mailTo` while keeping defaults at `defaultMailWaitMs = 30_000` and `defaultReadTimeoutMs = 5_000` (asserted in the spec). Fixed `#931`'s flake in `no search starts once the wait is up…` (failed in `#931` with 7 searches in `32.0 s` when `setTimeout(resolve, Math.min(pause, remaining))` fired `1 ms` before `deadline` and started another search): `waitFor` now breaks once `remaining <= pause`, since no next search can start before the deadline. | All 7 tests pass on lane 2 (`7.6 s` summed). Mutations on `lib/mailpit.ts`: reverting `if (remaining <= pause) break;` to `Math.min(pause, remaining)` failed `no search starts once the wait is up…` (reproducing the extra search); disabling the `Date.now() >= deadline` check before reading the message failed `a search that lists the message only after the wait is up…`. |
| `e2e/playwright/tests/accessibility/axe.spec.ts` (`lib/axe.ts`) | `a user's account pages`, `the settings pages and the audit log`, `the clients' pages` | Cheaper (`49.5 s → 31.4 s`, `42.2 s → 29.0 s`, `33.5 s → 24.4 s`; whole `axe.spec.ts` `264.4 s → 193.6 s`, `axe.system.ts` `32.0 s → 26.2 s`, `themes.spec.ts` `28.2 s → 26.4 s`, `keys.system.ts` `4.4 s → 3.6 s`) | `axeViolations` (`lib/axe.ts`) now reuses `window.axe` once injected in a document (`axeSource: "void 0;"` instead of evaluating the bundle twice per `analyze()` call), sets `resultTypes: ["violations"]` (all selected rules still run; only passing/inapplicable node summaries are skipped), and runs all 70 WCAG 2.2 A/AA rules in light and the two `cat.color` rules (`color-contrast`, `link-in-text-block`) in dark (matching the CSS evidence in slice 3 that `@variant dark` changes only colors, two shadows, and the select chevron). | All 17 tests in `axe.spec.ts`, 6 in `axe.system.ts`, 8 in `themes.spec.ts`, and 3 in `keys.system.ts` pass on lane 2 with every state and contrast check kept. |
| `e2e/playwright/tests/admin-console/branding/safe-mode-switch.system.ts` | `GOIABADA_AUTHSERVER_BRAND_SAFE_MODE draws every page and email without the brand's custom CSS and palette, the console says so, and unset it is the brand again` | Cheaper (`66.0 s → 6.6 s`, `-59.4 s` serial `system` wall time) | Removed the two 30-second console-cache polling loops: saving the console's own client brand (`setClientBrand(page, consoleClient, brand)` after switching on, and restoring `"default"` in `finally` right after switching off) invalidates `publicsettings.Cache` at once (`handler_admin_client_settings.go:430`), while cache-TTL expiry stays guarded by `src/adminconsole/internal/publicsettings/cache_test.go`. Keeps every auth-server, email, Account, and console-notice check (including confirming the notice clears after switching off). | Same test passes on lane 2 (`6.6 s`), with zero stale safe-mode notice left for the subsequent system specs. |
| `e2e/playwright/tests/admin-console/refresh.system.ts` | `two tabs of one console session refreshing at once both stay signed in` | Cheaper (`44.7 s → 28.2 s`, `-16.5 s` serial `system` wall time) | History check of the five failed gates (`#520`/PR `#677`, `#257`/PR `#735`, `#518`/PR `#733`, `#42`/PR `#805`, `#812`/PR `#839`, 2026-10-24 to 2026-11-10): none caught those PRs' changes; all five failed identically at `saveAndExpectSaved` waiting for `Settings saved.` (`~23 s`) due to a real pre-existing cross-tab flash race (`savedSuccessfully` stolen by the concurrent `GET /account/profile`), fixed in product code by `43738b9f5` (2026-11-11, per-path `SetFlash`/`TakeFlash`) with `0` failures since. Lowered `lifetimeSeconds` from `20` to `12` (`6 s` refresh margin, `4.5 s` headroom per round), keeping all three overlapping rounds, the final verification reload, and the audit-log replay check, with a comment explaining why the four real-clock windows stay (~`26 s` of waits). | Same test passes on lane 2 (`28.2 s`). Deterministic refresh serialization orderings stay in `src/adminconsole/internal/middleware/middleware_jwt_refresh_serialization_test.go`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a GET and a POST to the authorization endpoint both issue a code, the POST through a redirect that works once` | Removed (`2.5 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorizePost_PromptNoneFromASignedInBrowserIssuesSilently` (`authorize_post_parking_test.go`) to assert the POST-body `state` echo and redeem the issued code at `/auth/token`; `TestAuthorizePost_IsParkedAndAnsweredWithA303TouchingNoCookie`, `TestAuthorizeGet_ARequestHandleIsSingleUse`, `TestAuthorize_PostRequest`, and `TestToken_AuthCode_SuccessPath` hold the rest. | Deleting `state` before `parking.Run` in `src/authserver/internal/handlers/handler_authorize_post.go` failed `TestAuthorizePost_PromptNoneFromASignedInBrowserIssuesSilently`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `no step of the sign-in can be skipped: nothing reaches the client before the password` | Removed (`1.2 s → 0 s`; file deleted) | PARTIAL (Decision 4): `/auth/consent` and `/auth/issue` state gates are held by unit tests `TestHandleConsentGet/Unexpected_AuthState` (`handler_consent_test.go`) and `TestHandleIssueGet/Unexpected_AuthState` (`handler_auth_issue_test.go`), while `TestAuthorize_Level1CompletedInTheWrongStateAnswersTheMismatchPage` (`authorize_level1completed_mismatch_test.go`) and the `/auth/consent` and `/auth/issue` integration tests keep every route tested through the started server. | Admitting an extra state in `HandleConsentGet` and `HandleIssueGet` failed their named unit subtests; bypassing `requireAuthState` in `src/authserver/internal/handlers/auth_ceremony.go` failed `TestAuthorize_Level1CompletedInTheWrongStateAnswersTheMismatchPage`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `an unknown parameter is ignored, sent once or twice` | Removed (`2.4 s → 0 s`; file deleted) | GAP: added `TestAuthorize_UnknownParameterIsIgnoredAndNotEchoed` (`authorize_repeated_parameters_test.go`), sending `foo=bar` once and `foo=1&foo=2` twice through `/auth/authorize` → `/auth/issue` and asserting a code is issued without echoing `foo`, beside unit `TestRepeatedParameter`. | Adding `"foo"` to `authorizeRequestParameters` in `src/authserver/internal/authflow/authorization.go` failed `TestAuthorize_UnknownParameterIsIgnoredAndNotEchoed`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a parameter of the RFC sent twice is refused: on the page when it says where the answer goes, else at the redirect URI` | Removed (`2.2 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorize_RepeatedParameters_DeliveryParameterIsRefusedOnThePage` (`authorize_repeated_parameters_test.go`) with differing and identical repeated `response_type` subtests (since the unit test loops over `AuthorizeDeliveryParameters()` and would not catch a dropped entry) and asserted `state` echo on repeated `scope` in `TestAuthorize_RepeatedParameters_OtherParameterIsInvalidRequest`. | Removing `"response_type"` from `authorizeDeliveryParameters` in `src/authserver/internal/authflow/authorization.go` failed `TestAuthorize_RepeatedParameters_DeliveryParameterIsRefusedOnThePage`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a parameter sent without a value is treated as omitted` | Removed (`2.3 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorize_ValidateRequest_ResponseTypeIsMissing`, `TestAuthorize_ValidateScopes_ScopeIsMissing` (`authorize_request_scope_validation_test.go`), and `TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsMissing` (`authorize_client_redirect_validation_test.go`) with empty-value (`param=`) subtests and `state` echo, and covered `state=` yielding no `state` key in `TestAuthorize_CodeResponse_StateEchoedExactlyAndOmittedWhenAbsent` (`authorize_registered_query_state_test.go`), beside unit `TestIssueAuthCode_StateEmission`. | Bypassing `input.ResponseType == ""` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_ValidateRequest_ResponseTypeIsMissing`; always emitting `state` in `handler_auth_issue.go` failed the empty-`state=` subtest. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a response_type the server does not know, in part or in its case, is unsupported_response_type` | Removed (`2.2 s → 0 s`; file deleted) | PARTIAL (Decision 4): asserted `state` echo in `TestAuthorize_ResponseTypeSpellingsAreRefused` (`authorize_request_syntax_test.go`); case sensitivity (`CODE`) stays guarded by unit `TestValidateRequest_ResponseTypeSpellings/refuses_CODE` (`protocolvalidation/authorize_request_syntax_test.go`). | Lowercasing `rt` in `src/authserver/internal/protocolvalidation/response_type.go` failed `TestValidateRequest_ResponseTypeSpellings/refuses_CODE`; bypassing `rtInfo.Unrecognised \|\| rtInfo.Repeated` in `authorize_validator.go` failed `TestAuthorize_ResponseTypeSpellingsAreRefused`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a response_type of several values is a set: token id_token is id_token token (sections 3.1.1, 8.4)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL (Decision 4): `"token id_token"` order is guarded by unit `TestValidateRequest_ResponseTypeSpellings/accepts_token_id_token` (`authorize_request_syntax_test.go`), `authorize_validator_test.go`, and `handler_authorize_test.go`, while `TestImplicitFlow_IDTokenTokenResponseType` (`implicit_flow_test.go`) keeps the two-token implicit flow tested through the started server. | Requiring exact `"id_token token"` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestValidateRequest_ResponseTypeSpellings/accepts_token_id_token`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a missing or unknown client_id is refused on the page, never redirected` | Removed (`0.1 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_ValidateClientAndRedirectURI_ClientIDIsMissing`, `TestAuthorize_ValidateClientAndRedirectURI_ClientDoesNotExist` (`authorize_client_redirect_validation_test.go`), and `TestAuthorizePost_ARequestThatCanNotBeAddressedIsRefusedWithoutAHandle` (`authorize_post_parking_test.go`). | Bypassing `len(input.ClientID) == 0` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_ValidateClientAndRedirectURI_ClientIDIsMissing`. |
| `e2e/playwright/tests/rfc6749/authorization-request.spec.ts` | `a disabled client is refused on the page, never redirected to its registered redirect URI` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_ValidateClientAndRedirectURI_ClientIsDisabled` (`authorize_client_redirect_validation_test.go`) and `TestIssue_ADisabledClientIsRefusedOnThePage` (`authorize_issue_rechecks_test.go`). | Bypassing `!client.Enabled` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_ValidateClientAndRedirectURI_ClientIsDisabled`. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `a granted request comes back with the code in the query and the state exactly as sent` | Removed (`2.4 s → 0 s`; file deleted) | PARTIAL: added `TestAuthorize_CodeResponse_StateEchoedExactlyAndOmittedWhenAbsent` (`authorize_registered_query_state_test.go`), asserting URL-special `state` (`a b+c&d=e%f#g"h\i~j/k?l`) round-trips byte-exact with no fragment and a VSCHAR code that redeems at `/auth/token`, and that absent and empty `state=` emit no `state` key, beside unit `TestIssueAuthCode_ByteExactState` and `TestIssueAuthCode_StateEmission`. | Always appending `state` in `src/authserver/internal/handlers/handler_auth_issue.go` failed both omitted-state subtests of `TestAuthorize_CodeResponse_StateEchoedExactlyAndOmittedWhenAbsent`. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `the consent screen names the client and the scopes, and Don't allow answers the client access_denied` | Removed (`2.5 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled` (`authorize_no_session_consent_test.go`) to assert `.auth-client-name` and plain-word `openid`/`email` descriptions on the rendered consent page, submit `btnCancel` beside the default-checked boxes (as a browser does), and assert `state` on `access_denied`, beside `TestConsent_ClientDisplay_AllDisabled` and unit `TestBuildScopeInfoArray`. | Making `consentApproved` return `true` in `src/authserver/internal/authflow/consent_decide.go` failed `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled`. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `a scope the user unticks on the consent screen is left out, and the token answer names the scope granted (section 3.3)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsPartiallyGranted` (`authorize_no_session_consent_test.go`) to redeem the code at `/auth/token`, asserting the token response `scope` omits unticked scopes and the ID token omits unticked `profile` claims (`given_name`, `family_name`) while keeping ticked `email`. | Treating every checkbox as ticked in `tickedScopes` (`src/authserver/internal/authflow/consent_decide.go`) failed `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsPartiallyGranted` on `code.Scope`, `tokenBody["scope"]`, and ID token claims. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `Allow with every scope unticked is answered access_denied, as Don't allow is` | Removed (`2.6 s → 0 s`; file deleted) | GAP: added `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_AllowWithNothingTicked` (`authorize_no_session_consent_test.go`), POSTing `btnSubmit=submit` with no `consentN` fields and asserting `access_denied`, `state`, and ceremony clearance, beside unit `TestDecideConsentSubmission` and `TestHandleConsentPost/No_consent_given`. | Bypassing `oidc.ScopeGrantsNothing(ticked)` in `src/authserver/internal/authflow/consent_decide.go` failed `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_AllowWithNothingTicked`. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `an invalid request is answered at the redirect URI once the user signs in, and at once to a user already signed in` | Removed (`2.6 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_Deferred_CookielessRequestIsSentToLogin`, `TestAuthorize_Deferred_QueryMode_DeliversAfterLogin`, and `TestAuthorize_Deferred_NonConformingDescriptionMatchesTheImmediatePath` (`authorize_deferred_error_test.go`). | Answering immediately instead of parking in `authorizeRoutePark` (`src/authserver/internal/authflow/authorization.go`) failed `TestAuthorize_Deferred_CookielessRequestIsSentToLogin`. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `a client not allowed the authorization code flow is answered unauthorized_client at its redirect URI (section 4.1.2.1)` | Removed (`2.3 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_AClientNotAllowedTheCodeFlowIsAnsweredUnauthorizedClientAtOnce` and `TestAuthorize_AClientNotAllowedTheCodeFlowIsAnsweredUnauthorizedClientAfterThePassword` (`authorize_deferred_error_test.go`). | Bypassing `!isImplicitFlow && !input.AuthorizationCodeEnabled` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed both integration tests. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `the consent form refuses a forged submission: cross-site, from another browser, or without its ceremony` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL: added `TestAuthorize_ConsentForm_RefusesForgedSubmissionsAndStillCompletes` (`authorize_ceremony_binding_test.go`), asserting `/auth/consent` refuses a cross-site POST (`403`), a POST from another browser without the cookie, and a same-browser POST without `ceremonyId` (`400`), then still completes the user's own Allow, beside `TestCSRF_MiddlewareIsRegistered` and unit `TestHandleConsentPost/Stale_ceremony`. | Returning `latest, true` instead of `rejectCeremonyMismatch` in `src/authserver/internal/handlers/auth_ceremony.go` failed `TestAuthorize_ConsentForm_RefusesForgedSubmissionsAndStillCompletes`. |
| `e2e/playwright/tests/rfc6749/authorization-response.spec.ts` | `the auth server's pages cannot be framed by another site (section 10.13)` | Removed (`1.2 s → 0 s`; file deleted) | PARTIAL + STACK overlap: extended `TestSecurityHeaders_ThePagesAndTheirFilesCarryThePolicy` (`security_headers_test.go`) to assert `X-Frame-Options: DENY` on `/auth/pwd` and both `X-Frame-Options: DENY` and `Content-Security-Policy` (`frame-ancestors 'none'`) on the `/auth/authorize` refusal page; nginx header survival on both pages stays covered by the surviving STACK test in `tests/rfc9700/browser-protections.spec.ts`. | Setting `X-Frame-Options` to `ALLOWALL` in `src/core/httpmw/middleware_security_headers.go` failed both `TestSecurityHeaders_ThePagesAndTheirFilesCarryThePolicy` and `tests/rfc9700/browser-protections.spec.ts` (`every page of the sign-in…`) on lane 2 (`Expected: "DENY", Received: "ALLOWALL"`). |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `a redirect URI is matched exactly: the registered one goes on to sign-in, every near miss is refused on the page` | Removed (`1.2 s → 0 s`; file deleted) | PARTIAL + Security rule (RFC 9700 §§2.1, 4.1.3): added `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses` (`authorize_client_redirect_validation_test.go`, shared with slice 8 to extend), asserting the exact registered `https` URI redirects to `/auth/level1` while trailing slash, path case, host case, added query, explicit `:443`, different host, and unregistered plain `http` off loopback are refused on the page with no `Location` header, beside `TestAuthorize_ValidateClientAndRedirectURI_StoredPlainHTTPIsRefused`. | Replacing `reg == requested` with case- and trailing-slash-insensitive comparison in `src/authserver/internal/urlmatch/redirect_uri.go` failed `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses`. |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `a redirect URI with a fragment is refused at the authorization endpoint and at registration` | Removed (`1.4 s → 0 s`; file deleted) | PARTIAL (Decision 4 + existing browser/API coverage): fragment refusal at `/auth/authorize` is guarded by unit `TestIsAbsoluteRedirectURI` (`urlmatch/redirect_uri_test.go`) and `TestValidateClientAndRedirectURI_InvalidRedirectURI/fragment` (`authorize_validator_test.go`) with the gate wired through the started server by `TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsNotAbsolute` (`authorize_client_redirect_validation_test.go`); registration refusal is held by `TestAPIClientRedirectURIsPut_DuplicateAndInvalidURLs/https://legit.example/cb#frag` (`api_clients_redirect_uris_update_test.go`), and the console's `#uriListStatus` refusal display and non-save stay covered by `tests/admin-console/clients/redirect-uris-and-web-origins.spec.ts`. | Removing `strings.Contains(raw, "#")` from `IsAbsoluteRedirectURI` (`src/authserver/internal/urlmatch/redirect_uri.go`) failed unit `TestIsAbsoluteRedirectURI` and `TestValidateClientAndRedirectURI_InvalidRedirectURI` and integration `TestAPIClientRedirectURIsPut_DuplicateAndInvalidURLs`. |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `a client with no redirect URI registered, or with two and none named, is refused on the page` | Removed (`1.9 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_ValidateClientAndRedirectURI_ClientDoesNotHaveRedirectURI` and `TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsMissing` (`authorize_client_redirect_validation_test.go`). | Bypassing `len(input.RedirectURI) == 0` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsMissing`. |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `with no redirect_uri, a client with one registered URI is answered at that URI (section 4.1.1: OPTIONAL)` | Removed (`2.2 s → 0 s`; file deleted) | PARTIAL (`test.fail()` tripwire replaced): added `TestAuthorize_ValidateClientAndRedirectURI_MissingRedirectURIWithOneRegistered` (`authorize_client_redirect_validation_test.go`), asserting page refusal with no `Location` for `scope=openid` (required by OIDC Core 1.0 §3.1.2.1, not a deviation) and for a plain OAuth 2.0 request without `openid` (labelled as Goiabada's own rule). | Bypassing `len(input.RedirectURI) == 0` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_ValidateClientAndRedirectURI_MissingRedirectURIWithOneRegistered`. |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `a registered redirect URI's query is kept, and the code and state are added to it` | Removed (`2.6 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_RegisteredQuery_SuccessRedirectCarriesOneState` (`authorize_registered_query_state_test.go`). | Bypassing `redirURL.RawQuery != ""` in `src/authserver/internal/handlers/authorization_response.go` failed `TestAuthorize_RegisteredQuery_SuccessRedirectCarriesOneState`. |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `a loopback redirect URI takes any port, and the token request must name the same one (RFC 8252 section 7.3)` | Removed (`2.7 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_LoopbackEphemeralPort` (`token_authcode_loopback_port_test.go`). | Bypassing `codeEntity.RedirectURI != input.RedirectURI` in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed `TestToken_AuthCode_LoopbackEphemeralPort`. |
| `e2e/playwright/tests/rfc6749/redirect-uri.spec.ts` | `an expanded IPv6 loopback redirect URI takes any port, while matching still compares the host spelling as text (RFC 8252 section 7.3, RFC 5952 section 4)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL (Decision 4): expanded IPv6 loopback port flexibility and textual host-spelling comparison are guarded by unit `TestRedirectURIMatches` (`ipv6 expanded spelling`, `ipv6 spelling differs` in `urlmatch/redirect_uri_test.go`) and `core/loopback` `TestIsHost`/`TestIsPlainHTTPOff`, while `TestAuthorize_ValidateClientAndRedirectURI_StoredLoopbackHTTPStillReceivesTheCode` and `TestToken_AuthCode_LoopbackEphemeralPort` keep loopback authorize/issue/token wired through the started server (and `tests/admin-console/clients/redirect-uris-and-web-origins.spec.ts` saves expanded IPv6 verbatim). | Letting `[0:0:0:0:0:0:0:1]` match `[::1]` in `redirectURIMatches` (`src/authserver/internal/urlmatch/redirect_uri.go`) failed unit `TestRedirectURIMatches`. |
| `e2e/playwright/tests/rfc6749/implicit-grant.spec.ts` | `the access token comes back in the fragment, with its type, lifetime and the state, the registered query kept` | Removed (`2.7 s → 0 s`; file deleted) | PARTIAL (Decision 4): `TestImplicitFlow_TokenResponseType` (`implicit_flow_test.go`) holds the fragment access token, type, lifetime, state, and `/userinfo` on the wire; keeping a registered query untouched beside the fragment is guarded by unit `TestIssueImplicitTokens/A_registered_query_is_left_alone,_state_included` (`handler_auth_issue_test.go`). | Stripping the query before `#` in `writeFragmentRedirect` (`src/authserver/internal/handlers/authorization_response.go`) failed unit `TestIssueImplicitTokens/A_registered_query_is_left_alone,_state_included`. |
| `e2e/playwright/tests/rfc6749/implicit-grant.spec.ts` | `an authorization response carrying a token or a code is never cached (section 5.1)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer` (`authorization_response_iss_test.go`, covering code `query`, `fragment`, and `form_post`) and `TestImplicitFlow_ResponseModeFragment_IsDeliveredInTheFragment` (`implicit_response_mode_test.go`, beside `TestImplicitFlow_ResponseModeFormPost_PostsTheTokens`) to assert `Cache-Control: no-store` and `Pragma: no-cache`, alongside unit `TestRedirectWriters_AreNoStore` (`authorization_response_test.go`). | Changing `no-store` to `public` in `noStoreAuthorizationResponse` (`src/authserver/internal/handlers/authorization_response.go`) failed all three integration tests. |
| `e2e/playwright/tests/rfc6749/implicit-grant.spec.ts` | `no refresh token is issued, and a scope other than the one asked for is named in the fragment` | Removed (`4.2 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_ImplicitIgnoresOfflineAccess` (`authorize_request_syntax_test.go`), `TestImplicitFlow_NoRefreshTokenInResponse` (`implicit_flow_test.go`), and `TestImplicitFlow_TokenResponseType_ConsentUntickedOpenID_StillIssuesAccessToken` (`implicit_openid_consent_test.go`). | Bypassing `tokenResponse.Scope != ""` in `src/authserver/internal/handlers/handler_auth_issue.go` failed `TestImplicitFlow_TokenResponseType_ConsentUntickedOpenID_StillIssuesAccessToken`. |
| `e2e/playwright/tests/rfc6749/implicit-grant.spec.ts` | `an error comes back in the fragment with the state, and a redirect URI not registered is refused on the page` | Removed (`2.5 s → 0 s`; file deleted) | PARTIAL + Security rule: fragment error + state + empty query are held by `TestAuthorize_OfflineAccessAloneIsRefused` and `TestImplicitFlow_ResponseModeQuery_IsRefusedInTheFragment` (`implicit_response_mode_test.go`); implicit near-miss refusal on the page (trailing slash) is now covered by `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses/implicit_flow_trailing_slash` (`authorize_client_redirect_validation_test.go`). | Same exact-match mutation in `src/authserver/internal/urlmatch/redirect_uri.go` failed `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses` (including `implicit_flow_trailing_slash`). |
| `e2e/playwright/tests/rfc6749/implicit-grant.spec.ts` | `a client without the implicit grant is answered unauthorized_client, in the fragment` | Removed (`2.7 s → 0 s`; file deleted) | COVERED: held by `TestImplicitFlow_ClientOverride_Disabled` and `TestImplicitFlow_Disabled_GlobalSetting` (`implicit_flow_test.go`). | Bypassing `isImplicitFlow && !input.ImplicitGrantEnabled` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed both integration tests. |
| `e2e/playwright/tests/rfc6749/implicit-grant.spec.ts` | `a client requiring DPoP is refused token and id_token token, and still answered id_token alone` | Removed (`3.9 s → 0 s`; file deleted) | COVERED: held by `TestImplicitDPoPRequirement_AnAccessTokenIsRefusedAtTheAuthorizationRequest` and `TestImplicitDPoPRequirement_AnIDTokenAloneIsIssued` (`implicit_dpop_requirement_test.go`). | Bypassing `isImplicitFlow && rtInfo.HasToken && input.DPoPBoundAccessTokens` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestImplicitDPoPRequirement_AnAccessTokenIsRefusedAtTheAuthorizationRequest`. |
| `e2e/playwright/tests/rfc6749/scope.spec.ts` | `at the token endpoint scope values are case-sensitive, their order does not matter, and a malformed scope is invalid_scope` | Removed (`3.4 s → 0 s`; file deleted) | PARTIAL (Decision 4 for duplicate drop + integration on all four engines): extended `TestToken_ClientCred_ScopeSeparators` (`token_clientcred_test.go`, verified on SQLite, MySQL, PostgreSQL, and SQL Server) with reversed scope order, upper-cased resource and permission scopes (collation-sensitive), and `"` / `\` refusals, beside `TestToken_ClientCred_InvalidScope`, `TestToken_ClientCred_InvalidScopeWithEmoji_DescriptionIsConformed`, and `TestToken_TheClientIsAuthenticatedBeforeTheScopeIsJudged`; duplicate-value deduplication stays guarded by unit `TestValidateTokenRequest_ScopeSyntax/a_duplicate_value_is_dropped` (`token_scope_syntax_test.go`). | Folding permission case with `strings.EqualFold` in `ResolveScope` (`src/authserver/internal/permissions/permission_checker.go`) failed `TestToken_ClientCred_ScopeSeparators`; skipping `oidc.NormalizeScope` in `src/authserver/internal/protocolvalidation/token_validator.go` failed unit `TestValidateTokenRequest_ScopeSyntax`. |
| `e2e/playwright/tests/rfc6749/scope.spec.ts` | `at the authorization endpoint a malformed or miscased scope is invalid_scope at the redirect URI` | Removed (`2.1 s → 0 s`; file deleted) | PARTIAL (Decision 4 for whitespace): extended `TestAuthorize_ValidateScopes_InvalidScope` (`authorize_request_scope_validation_test.go`) with `OPENID`, tab, and quoted scope refusals asserting `state` echo and a control subtest accepting `email openid`, beside `TestAuthorize_OfflineAccessIsCaseSensitive`; leading/trailing/double-space scope refusals stay guarded by unit `TestValidateScopes_WithLeadingAndTrailingSpaces` (`authorize_validator_test.go`). | Lowercasing `scopeStr` in `ValidateScopes` (`src/authserver/internal/protocolvalidation/authorize_validator.go`) failed `TestAuthorize_ValidateScopes_InvalidScope`; trimming spaces before `ValidateSpaceDelimited` failed unit `TestValidateScopes_WithLeadingAndTrailingSpaces`. |
| `e2e/playwright/tests/rfc6749/client-impersonation.spec.ts` | `a public client asking for consent shows the screen again after the user approved every scope` | Removed (`2.7 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_RememberConsent_APublicClientShowsTheScreenAfterEveryScopeWasApproved/a_second_sign-in_shows_the_screen,_every_scope_on_it` (`authorize_remember_consent_test.go`). | Returning `true` from `(*Client).RemembersConsent` (`src/authserver/internal/record/client.go`) failed `TestAuthorize_RememberConsent_APublicClientShowsTheScreenAfterEveryScopeWasApproved`. |
| `e2e/playwright/tests/rfc6749/client-impersonation.spec.ts` | `prompt=none from a public client asking for consent is answered consent_required` | Removed (`2.7 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_RememberConsent_APublicClientShowsTheScreenAfterEveryScopeWasApproved/prompt=none_is_answered_consent_required_with_the_client's_own_description` (`authorize_remember_consent_test.go`). | Same `RemembersConsent` → `true` mutation failed `TestAuthorize_RememberConsent_APublicClientShowsTheScreenAfterEveryScopeWasApproved`. |
| `e2e/playwright/tests/rfc6749/client-impersonation.spec.ts` | `a public client with Remember consent ticked skips the screen once the user approved it` | Removed (`2.8 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_RememberConsent_APublicClientShowsTheScreenAfterEveryScopeWasApproved` (`/with_Remember_consent_on,…`) and `TestAPIClientSettingsPut_PublicClient_AppliesRememberConsent` (`api_clients_remember_consent_test.go`); the console's confirmation dialog and checkbox stay in `tests/admin-console/clients/settings.spec.ts`. | Returning `false` from `(*Client).RemembersConsent` (`src/authserver/internal/record/client.go`) failed `TestAuthorize_RememberConsent_APublicClientShowsTheScreenAfterEveryScopeWasApproved`. |
| `e2e/playwright/tests/rfc6749/client-impersonation.spec.ts` | `a confidential client asking for consent skips the screen once the user approved it` | Removed (`2.6 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_RememberConsent_AConfidentialClientSkipsTheScreenWhateverItsRowHolds` (`authorize_remember_consent_test.go`). | Same `RemembersConsent` → `false` mutation failed `TestAuthorize_RememberConsent_AConfidentialClientSkipsTheScreenWhateverItsRowHolds`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `a code redeems once, by client_secret_basic or client_secret_post; a second time it is invalid_grant` | Removed (`3.5 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_ClientSecretBasic_Success` (`token_authcode_basicauth_test.go`), `TestToken_AuthCode_SuccessPath`, and `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant` (`token_authcode_test.go`); `#1056` token helpers assert 200, `Cache-Control: no-store`, `Pragma: no-cache`, and `application/json`. | Bypassing `if wasReused` in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed `TestToken_AuthCode_CodeReuse_RevokesRefreshToken`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `a code redeemed a second time revokes what its first redemption issued (section 4.1.2 SHOULD)` | Removed (`2.4 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_CodeReuse_RevokesRefreshToken`, `TestToken_AuthCode_CodeReuse_AccessTokenNoLongerWorks`, and `TestToken_AuthCode_CodeReuse_OldCodeStillRevokesItsGrant` (`token_authcode_test.go`). | Same `if wasReused` bypass failed `TestToken_AuthCode_CodeReuse_RevokesRefreshToken`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `a code is refused when missing, unknown, redeemed by another client, or without client authentication` | Removed (`3.3 s → 0 s`; file deleted) | PARTIAL: extended `TestToken_AuthCode_WrongClient` (`token_authcode_test.go`) to send an unauthenticated attempt (`401 invalid_client`) beside another client's attempt (`invalid_grant`) and then redeem the code as the rightful authenticated client (proving neither refused attempt spent it), beside `TestToken_AuthCode_MissingCode`, `TestToken_AuthCode_TheClientIsAuthenticatedFirst`. | Bypassing `codeEntity.Client.ClientIdentifier != input.ClientID` in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed `TestToken_AuthCode_WrongClient`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `with an unknown code, a wrong secret is invalid_client and the right one invalid_grant` | Removed (`1.3 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_TheClientIsAuthenticatedFirst/an_unknown_code` (`token_authenticates_first_test.go`, both Basic and body, status and Basic challenge). | Bypassing `subtle.ConstantTimeCompare` in `VerifySecret` (`src/authserver/internal/clientauth/clientauth.go`) failed `TestToken_AuthCode_TheClientIsAuthenticatedFirst`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `the token request must name the redirect URI the code was issued for` | Removed (`2.9 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_RedirectURIIsInvalid`, `TestToken_AuthCode_MissingRedirectURI` (`token_authcode_test.go`), and `TestToken_AuthCode_LoopbackEphemeralPort` (`token_authcode_loopback_port_test.go`). | Bypassing `codeEntity.RedirectURI != input.RedirectURI` in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed both `TestToken_AuthCode_RedirectURIIsInvalid` and `TestToken_AuthCode_LoopbackEphemeralPort`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `a public client redeems with its client_id alone; without one, or with another public client's, it is refused` | Removed (`3.6 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_PublicClient_WithPKCE_CompletesAndIssuesTokens` (`authorize_public_client_pkce_test.go`), `TestToken_ClientIDIsMissing` (`token_general_test.go`), and `TestToken_AuthCode_WrongClient` (`token_authcode_test.go`, unconditional client match). | Same `codeEntity.Client.ClientIdentifier != input.ClientID` bypass failed `TestToken_AuthCode_WrongClient`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `when the user is granted less than the client asked for, the token answer names the scope granted (section 3.3)` | Removed (`4.2 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_OfflineAccessBesideAllowedScope_SucceedsAndExchangesForRefreshToken` (`authorize_offline_access_reduced_test.go`) and `TestPermissionRevokedOnConsentScreen_TokenLosesTheScope` (`authorize_revalidate_at_issuance_test.go`). | Skipping `FilterOutScopesWhereUserIsNotAuthorized` in `src/authserver/internal/authflow/issuance.go` failed `TestPermissionRevokedOnConsentScreen_TokenLosesTheScope`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `two redemptions racing for one code: exactly one gets tokens` | Removed (`2.3 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_ConcurrentDoubleSpend_IssuesOnlyOnce` (`token_authcode_concurrent_test.go`, 8 concurrent racers). | Changing `rowsAffected == 1` to `rowsAffected >= 0` in `src/authserver/internal/data/commondb/code.go` failed `TestToken_AuthCode_ConcurrentDoubleSpend_IssuesOnlyOnce`. |
| `e2e/playwright/tests/rfc6749/authorization-code-grant.spec.ts` | `a code past its lifetime is invalid_grant (section 4.1.2: short lived, at most 10 minutes recommended)` | Moved to integration (`72.0 s → 0 s` e2e; `0.01 s` in Go; file deleted) | GAP (costly 65 s sleep replaced): added `TestToken_AuthCode_ExpiredCode` (`token_authcode_test.go`), backdating `created_at` via `backdateCodeCreatedAt` with no sleep and asserting `400 invalid_grant` (`Code has expired.`) and no `access_token`. | Bypassing the 60-second expiry check in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed `TestToken_AuthCode_ExpiredCode`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a client authenticates with client_secret_basic or client_secret_post, and gets the section 5.1 answer` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestToken_ClientCred_ClientSecretBasic_Success` and `TestToken_ClientCred_SpecificScope` (`token_clientcred_test.go`), with `#1056` helpers checking 200, `Cache-Control: no-store`, `Pragma: no-cache`, and `application/json`. | Same `VerifySecret` `ConstantTimeCompare` mutation failed `TestToken_InvalidClient_OneShapeOverBothTransports`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a failed client authentication is invalid_client, with a Basic challenge when it came in the Authorization header` | Removed (`1.7 s → 0 s`; file deleted) | COVERED: held by `TestToken_InvalidClient_OneShapeOverBothTransports` (`token_invalid_client_test.go`). | Same `VerifySecret` `ConstantTimeCompare` mutation failed `TestToken_InvalidClient_OneShapeOverBothTransports`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `the client's credentials are read from the body, never from the request URI` | Removed (`1.6 s → 0 s`; file deleted) | GAP: added `TestToken_ClientCredentialsInQueryAreIgnored` (`token_general_test.go`, RFC 6749 §2.3.1), asserting `POST /auth/token/?client_id=...&client_secret=...` is refused `400 invalid_request` with no `access_token` while the same credentials in the POST body succeed, beside lint `TestHandlers_NoCredentialQueryFallback`. | Reading `r.Form.Get` instead of `r.PostForm.Get` in `extractClientCredentials` (`src/authserver/internal/handlers/client_authentication.go`) failed `TestToken_ClientCredentialsInQueryAreIgnored`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `Basic credentials are form-urlencoded before base64, as section 2.3.1 has the client send them` | Removed (`1.7 s → 0 s`; file deleted) | COVERED: held by `TestToken_ClientCred_ClientSecretBasic_FormEncodedCredentials` (`token_clientcred_test.go`). | Skipping `url.QueryUnescape` in `percentDecoded` (`src/authserver/internal/handlers/client_authentication.go`) failed `TestToken_ClientCred_ClientSecretBasic_FormEncodedCredentials`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `Basic followed by two spaces authenticates the client` | Merged into `transport.spec.ts` (`1.7 s → 0 s`; file deleted) | COVERED + STACK (Decision 3): server-side acceptance of 1–3 spaces after `Basic` (RFC 9110 §11.4) is held by `TestClientAuthentication_SpacesAfterBasicAuthenticate` (`client_authentication_header_test.go`); proxy forwarding of Basic authentication is merged with the admin API `no-store` proxy check into one observable test in `tests/rfc6749/transport.spec.ts` (`1.5 s` on lane 2) without claiming exact header bytes. | Dropping `strings.TrimLeft(rest, " ")` in `basicCredentials` (`src/authserver/internal/handlers/client_authentication.go`) failed `TestClientAuthentication_SpacesAfterBasicAuthenticate`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a Basic header whose credentials cannot be read is invalid_client, with the Basic challenge` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestClientAuthentication_BasicCredentialsNamingNoClientAreRefused` (`client_authentication_header_test.go`, unreadable credentials with and without right body credentials, `401` + Basic challenge). | Bypassing `clientID == ""` in `parseBasicAuth` (`src/authserver/internal/handlers/client_authentication.go`) failed `TestClientAuthentication_BasicCredentialsNamingNoClientAreRefused`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `Basic credentials that name no client are invalid_client, with the Basic challenge` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestClientAuthentication_BasicCredentialsNamingNoClientAreRefused` (`client_authentication_header_test.go`, `:secret` and `:` with and without right body credentials, `401` + Basic challenge). | Same `parseBasicAuth` mutation failed `TestClientAuthentication_BasicCredentialsNamingNoClientAreRefused`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `two client authentication methods in one request are refused as invalid_request` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_ClientSecretBasic_BothMethodsProvided` (`token_authcode_basicauth_test.go`) and `TestToken_ClientCred_ClientSecretBasic_SchemeInAnyCase` (`token_clientcred_test.go`). | Bypassing `hasBasicAuth && hasPostAuth` in `extractClientCredentials` (`src/authserver/internal/handlers/client_authentication.go`) failed `TestToken_AuthCode_ClientSecretBasic_BothMethodsProvided`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a parameter of the RFC sent twice is refused; an unknown one is ignored, once or twice` | Removed (`1.6 s → 0 s`; file deleted) | PARTIAL: extended `TestToken_RepeatedParameters` (`authorize_repeated_parameters_test.go`) with unknown-parameter subtests (`foo=bar` once and `foo=1&foo=2` twice both issue a token), beside unit `TestRepeatedParameter`. | Adding `"foo"` to `tokenRequestParameters` in `src/authserver/internal/handlers/handler_token.go` failed `TestToken_RepeatedParameters`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a parameter sent without a value is treated as omitted` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestToken_ClientCred_NoScopesGiven`, `TestToken_ClientCred_NoScopeFromAClientHoldingNothing` (`token_clientcred_test.go`), `TestToken_InvalidClient_OneShapeOverBothTransports` (`token_invalid_client_test.go`), and unit `TestHandleTokenPost_ScopeReachesTheValidatorAsGiven`. | Same `VerifySecret` `ConstantTimeCompare` mutation failed `TestToken_InvalidClient_OneShapeOverBothTransports`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `an unknown or wrongly cased grant_type is unsupported_grant_type` | Removed (`1.7 s → 0 s`; file deleted) | PARTIAL (Decision 4): unknown `grant_type` and URN are held by `TestToken_InvalidGrantType` (`token_general_test.go`), `TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead`, and `TestDPoPRequirement_IsAnsweredBeforeTheGrantIsJudged`; case sensitivity stays guarded by unit `TestGrantType_Traits/upper-case_password` (`oidc/grant_type_test.go`). | Accepting `"PASSWORD"` in `GrantType.traits` (`src/authserver/internal/oidc/grant_type.go`) failed unit `TestGrantType_Traits`; returning `invalid_request` for unsupported `grant_type` in `token_validator.go` failed `TestToken_InvalidGrantType` and `TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a wrong secret is invalid_client whatever the grant_type` | Removed (`1.6 s → 0 s`; file deleted) | COVERED: held by `TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead/a_grant_type_the_token_endpoint_does_not_accept` (`token_authenticates_first_test.go`). | Same `VerifySecret` `ConstantTimeCompare` mutation failed `TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a missing grant_type is invalid_request` | Removed (`1.7 s → 0 s`; file deleted) | COVERED: held by `TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead/no_grant_type` (`token_authenticates_first_test.go`). | Same `token_validator.go` mutation failed `TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a GET to the token endpoint issues nothing` | Removed (`1.7 s → 0 s`; file deleted) | PARTIAL: added `TestToken_GetMethodIsRefused` (`token_general_test.go`), sending `GET /auth/token` with client credentials in the query and asserting `405 Method Not Allowed`, `Allow` omitting `GET`, and no `access_token` in the body, beside `TestHead_TheProtocolEndpointsStillRefuseIt//auth/token`. | Changing `.Post("/auth/token", ...)` to `.Handle("/auth/token", ...)` in `src/authserver/internal/server/routes.go` failed `TestToken_GetMethodIsRefused`. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `a body that is not form-encoded is refused as invalid_request, not as a server error` | Removed (`1.7 s → 0 s`; file deleted) | PARTIAL: extended `TestToken_UnparseableForm_IsInvalidRequest` (`token_general_test.go`) with a `Content-Type: application/json` body subtest asserting `400 invalid_request` and no `access_token`. | Verified passing on SQLite alongside broken `%` and over-limit bodies; `TestToken_UnparseableForm_IsInvalidRequest` guards non-form and unparseable bodies on the wire. |
| `e2e/playwright/tests/rfc6749/token-endpoint.spec.ts` | `form values are decoded as UTF-8, and + as a space (Appendix B)` | Removed (`1.8 s → 0 s`; file deleted) | PARTIAL: added `TestROPC_UTF8AndPlusFormEncodedPassword` (`ropc_flow_test.go`), asserting the encoded wire body carries `P%C3%A4ssw%C3%B6rd+%C2%A3%E2%82%AC+` and `POST /auth/token/` succeeds with 200 and an access token, beside `TestWhitespacePassword_RegistrationThenSignInAndPasswordGrant`. | Replacing spaces with `+` on `r.PostForm.Get("password")` in `src/authserver/internal/handlers/handler_token.go` failed `TestROPC_UTF8AndPlusFormEncodedPassword`. |
| `e2e/playwright/tests/rfc6749/client-credentials-grant.spec.ts` | `a client gets a token for a scope it holds, with no refresh token; any other scope is invalid_scope` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL (Decision 4): scope grant and unknown/unheld/OIDC `invalid_scope` refusals are held by `TestToken_ClientCred_SpecificScope` and `TestToken_ClientCred_InvalidScope` (`token_clientcred_test.go`); omitting `refresh_token` (RFC 6749 §4.4.3) stays guarded by unit `TestIssueClientCredentialsGrant` (`issuance/grant_client_credentials_test.go:105`). | Populating `tokenResponse.RefreshToken` in `IssueClientCredentialsGrant` (`src/authserver/internal/issuance/grant_client_credentials.go`) failed unit `TestIssueClientCredentialsGrant`. |
| `e2e/playwright/tests/rfc6749/client-credentials-grant.spec.ts` | `with the grant off, a wrong secret is invalid_client and the right one unauthorized_client` | Removed (`0.9 s → 0 s`; file deleted) | COVERED: held by `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst` (`token_authenticates_first_test.go`). | Same `VerifySecret` `ConstantTimeCompare` mutation failed `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst`. |
| `e2e/playwright/tests/rfc6749/client-credentials-grant.spec.ts` | `a public client cannot use the client credentials grant (section 4.4 MUST)` | Removed (`1.8 s → 0 s`; file deleted) | COVERED: held by `TestToken_ClientCred_APublicClientIsToldToRemoveItsSecretFirst` (`token_authenticates_first_test.go`) and `TestAPIClientAuthenticationPut_ConfidentialToPublic_Success` (`api_clients_authentication_update_test.go`). | Same `VerifySecret` / client-auth tests guard the gate on `/auth/token`. |
| `e2e/playwright/tests/rfc6749/client-credentials-grant.spec.ts` | `a client authenticated as itself gets no token for another client named in the body` | Removed (`3.0 s → 0 s`; file deleted) | GAP + Security rule (RFC 6749 §§2.3, 4.4.2): added `TestToken_ClientCred_BasicAuthWithAnotherClientIDInBody` (`token_clientcred_test.go`), asserting Basic auth as client A with `client_id=B` in the body issues a token whose `sub` and `client_id` are A (never B) for a shared scope and refuses B's exclusive permission with `400 invalid_scope` (with client B authenticating as itself as the control). | Preferring `postClientID` over `basicClientID` in `extractClientCredentials` (`src/authserver/internal/handlers/client_authentication.go`) failed `TestToken_ClientCred_BasicAuthWithAnotherClientIDInBody`. |
| `e2e/playwright/tests/rfc6749/password-grant.spec.ts` | `the right credentials get tokens; a missing one is invalid_request, a wrong password or unknown user invalid_grant` | Removed (`1.9 s → 0 s`; file deleted) | COVERED: held by `TestROPC_TheClientIsAuthenticatedFirst` (`/no_username`, `/no_password`), `TestROPC_ConfidentialClient`, `TestROPC_InvalidCredentials`, `TestROPC_UserNotFound` (`ropc_flow_test.go`), and `TestROPC_AccountWideLimit_SpentOnlyByAWrongPassword`. | Bypassing `!val.verifyPassword` in `src/authserver/internal/protocolvalidation/token_grant_password.go` failed `TestROPC_InvalidCredentials`. |
| `e2e/playwright/tests/rfc6749/password-grant.spec.ts` | `a confidential client must authenticate, and a client without the grant enabled is unauthorized_client once it has` | Removed (`2.0 s → 0 s`; file deleted) | COVERED: held by `TestROPC_TheClientIsAuthenticatedFirst/the_grant_off` (`token_authenticates_first_test.go`), `TestROPC_ConfidentialClient_MissingSecret`, and `TestROPC_ClientOverrideDisabled` (`ropc_flow_test.go`). | Same `VerifySecret` `ConstantTimeCompare` mutation failed `TestROPC_TheClientIsAuthenticatedFirst`. |
| `e2e/playwright/tests/rfc6749/password-grant.spec.ts` | `an unknown scope is invalid_scope; a scope the user does not hold is refused or left out, and the answer names what was granted` | Removed (`3.6 s → 0 s`; file deleted) | PARTIAL (Decision 4): omitted-scope default `"openid"`, held resource scopes, and unknown permission on a known resource are held by `TestROPC_OfflineAccessAlone_RefusedWithInvalidScope`, `TestROPC_WithResourcePermissions`, and `TestROPC_ExplicitUserinfoScopeIsRefused` (`ropc_flow_test.go`); unheld resource scope and unknown resource stay guarded by unit `TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads/resource_scope_not_held_is_refused_without_validator_user_loads` and `TestValidateTokenRequest_ROPC_ResourcePermission_ResolutionFailures/unknown_resource` (`protocolvalidation/token_grant_password_test.go`). | Bypassing `!userHasPermission` and `permissions.ScopeResourceUnknown` in `src/authserver/internal/protocolvalidation/token_grant_password.go` failed both named unit tests. |
| `e2e/playwright/tests/rfc6749/password-grant.spec.ts` | `a user who owes a legal document for the client is refused invalid_grant` | Removed (`3.4 s → 0 s`; file deleted) | COVERED (regression `#622`, PR `#741`): held by `TestLegalAcceptance_ThePasswordGrantIsRefusedUntilTheUserAcceptsInTheBrowser` and `TestLegalAcceptance_ARetiredDocumentIsAskedOfNobodyUntilItIsRestored` (`legal_acceptance_test.go`). | Bypassing `if len(owed) > 0` in `src/authserver/internal/protocolvalidation/token_grant_password.go` failed `TestLegalAcceptance_ThePasswordGrantIsRefusedUntilTheUserAcceptsInTheBrowser`. |
| `e2e/playwright/tests/rfc6749/password-grant.spec.ts` | `a password-only client owing a legal document gets the no-browser-sign-in description until Authorization code with PKCE is turned on` | Removed (`3.7 s → 0 s`; file deleted) | COVERED (regression `#909`, PR `#988`): held by `TestLegalAcceptance_APasswordOnlyClientGetsNoBrowserSignInAdviceAndRecoversViaAnotherApp`, `TestLegalAcceptance_ThePasswordGrantIsRefusedUntilTheUserAcceptsInTheBrowser` (`legal_acceptance_test.go`), and unit `TestClient_HasBrowserSignIn` (`record/client_test.go`). | Same `if len(owed) > 0` bypass failed `TestLegalAcceptance_APasswordOnlyClientGetsNoBrowserSignInAdviceAndRecoversViaAnotherApp`. |
| `e2e/playwright/tests/rfc6749/refresh-token.spec.ts` | `a refresh token gets new tokens; missing, garbled, altered or presented without client authentication it is refused` | Removed (`2.3 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_ClientSecretBasic_Success`, `TestToken_Refresh_MissingRefreshToken`, `TestToken_Refresh_MalformedToken`, `TestToken_Refresh_TokenWithBadSignature`, `TestToken_Refresh_ClientSecretIsMissing` (`token_refresh_test.go`), `token_refresh_family_record_test.go`, and `TestToken_Refresh_DownScopeSeparators`. | Bypassing `tokenClientID != client.ID` and `VerifySecret` failed the refresh integration suite. |
| `e2e/playwright/tests/rfc6749/refresh-token.spec.ts` | `a refresh may narrow the scope but never widen it, and the refresh token it issues keeps the original scope` | Removed (`4.5 s → 0 s`; file deleted) | PARTIAL (Decision 4): widening refusal and narrowed access-token scope are held by `TestToken_Refresh_WithAdditionalScope` (`token_refresh_test.go`), `TestToken_ManageAccount_RefreshWithAConsentLeavingItOut`, and `TestUserTokenPermissionLiveness_NarrowerRefreshAfterLoss`; RFC 6749 §6's MUST that the replacement refresh token keeps the original scope (claims and stored row) stays guarded by unit `TestScopedUserLoads_NarrowedRefreshFromAttributesToOpenIDSkipsReads` (`issuance/scoped_user_loads_test.go`). | Storing `scopeToUse` instead of `parent.Scope` on the replacement refresh token in `src/authserver/internal/issuance/grant_refresh_token.go` failed unit `TestScopedUserLoads_NarrowedRefreshFromAttributesToOpenIDSkipsReads`. |
| `e2e/playwright/tests/rfc6749/refresh-token.spec.ts` | `a public client refreshes with its client_id; without one, or with another public client's, it is refused` | Removed (`3.4 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_AccountStateReadAfterOwnership` (`token_account_state_test.go`, other public client refused `400 invalid_grant`), `TestAPIClientAuthenticationPut_SavingAnAlreadyPublicClient_DoesNotRevoke` (`api_clients_flip_revocation_test.go`), and `TestToken_ClientIDIsMissing`. | Bypassing `tokenClientID != client.ID` in `src/authserver/internal/protocolvalidation/token_grant_refresh_token.go` failed `TestToken_Refresh_WrongClient` and `TestToken_Refresh_AccountStateReadAfterOwnership`. |
| `e2e/playwright/tests/rfc6749/refresh-token.spec.ts` | `a refresh token is no access token: /userinfo refuses it as a bearer (section 1.5)` | Removed (`2.2 s → 0 s`; file deleted) | COVERED: held by `TestBearerToken_NonAccessTokensAreRefusedAtEveryGroup` (`bearer_token_kind_test.go`, session and offline refresh tokens at `/userinfo` GET/POST and API routes). | Bypassing `!isAccessTokenForAuthServer` in `src/authserver/internal/middleware/middleware_bearer_token.go` failed `TestBearerToken_NonAccessTokensAreRefusedAtEveryGroup`. |
| `e2e/playwright/tests/rfc6749/refresh-token.spec.ts` | `a disabled user's refresh token is refused` | Removed (`2.4 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_AccountStateReadAfterOwnership/disabled` (`token_account_state_test.go`) and `TestCredentialChange_DisabledUserSidlessTokenIsRejectedImmediately`. | Skipping `liveness.RefreshUserDisabled` in `src/authserver/internal/protocolvalidation/token_grant_refresh_token.go` failed `TestToken_Refresh_AccountStateReadAfterOwnership`. |
| `e2e/playwright/tests/rfc6749/token-integrity.spec.ts` | `/userinfo refuses an access token altered, unsigned, signed with alg none, or signed by another key (section 10.3)` | Removed (`2.4 s → 0 s`; file deleted) | PARTIAL + Security rule (RFC 6749 §10.3): added `TestUserinfo_ForgedAccessTokensAreRefused` (`userinfo_test.go`), asserting `/userinfo` (GET and POST) admits the real token and refuses all four forgeries (`sub` altered with signature kept, stripped signature, `alg: none`, and foreign RSA key under the server's `kid`) with `401 invalid_token` and the Bearer challenge. | Accepting `ParseUnverified` tokens in `DecodeAndValidateTokenString` (`src/authserver/internal/signingkeys/token_parser.go`) failed `TestUserinfo_ForgedAccessTokensAreRefused`. |
| `e2e/playwright/tests/rfc6749/token-integrity.spec.ts` | `/userinfo and the account API refuse a real access token with = padding added, sent in the Authorization header (#709)` | Removed (`1.9 s → 0 s`; file deleted) | COVERED (regression `#709`): held by `TestJWTStructure_APaddedAccessTokenIsRefusedAsMalformed` (`jwt_structure_test.go`, exact malformed status, challenge, and body across `/userinfo` and admin API). | Stripping `=`/`\r`/`\n` before `oauth.CheckJWTStructure` in `src/authserver/internal/signingkeys/token_parser.go` failed `TestJWTStructure_APaddedAccessTokenIsRefusedAsMalformed`. |
| `e2e/playwright/tests/rfc6749/token-integrity.spec.ts` | `a real token with a line break added, sent in a form body, is refused at /userinfo, at introspection and at the refresh grant (#709)` | Removed (`2.7 s → 0 s`; file deleted) | COVERED (regression `#709`): held by `TestJWTStructure_ATokenWithALineBreakIsRefusedAsMalformed` (`jwt_structure_test.go`, same three endpoints and break positions, plus unaltered control). | Same `=`/`\r`/`\n`-stripping mutation in `src/authserver/internal/signingkeys/token_parser.go` failed `TestJWTStructure_ATokenWithALineBreakIsRefusedAsMalformed`. |
| `e2e/playwright/tests/rfc6749/token-integrity.spec.ts` | `authorization codes and client secrets are long and never repeat (section 10.10)` | Removed (`2.9 s → 0 s`; file deleted) | PARTIAL: added `TestAPIClientCreate_GeneratedSecretIsLongAndDistinct` (`api_clients_create_test.go`, asserting two API-created client secrets are ≥ 22 VSCHAR characters and distinct) and asserted code distinctness in `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant` beside `getCodeAndStateFromURL`'s 128-character check and unit `TestGenerators_LengthAndAlphabet`. | Lowering `securerandom.String(60)` to `securerandom.String(10)` in `src/authserver/internal/handlers/apihandlers/handler_api_clients.go` failed `TestAPIClientCreate_GeneratedSecretIsLongAndDistinct`. |
| `e2e/playwright/tests/rfc6749/transport.spec.ts` | `the admin API, which returns client secrets, is never cached, its refusals included (section 5.1)` | Merged with Basic proxy check (`0.1 s` + `1.7 s` → `1.5 s` in `transport.spec.ts`) | COVERED + STACK (Decision 3): server-side `no-store` is held by `TestCacheDirectives_AnAPIRefusalIsNotStorable` (`cache_directives_test.go`) and `TestRegisterRoutes_EveryAPIRouteRefusesToBeStored` (`routes_no_store_test.go`); replaced both nginx-header checks with `through the proxy, Basic client authentication reaches the token endpoint and an admin API refusal carries no-store` in `tests/rfc6749/transport.spec.ts` (passed on lane 2 in `1.5 s`). | Changing `Cache-Control` from `no-store` to `public` in `NoStore` (`src/authserver/internal/middleware/middleware_no_store.go`) failed `TestCacheDirectives_AnAPIRefusalIsNotStorable`; the merged proxy test passed on lane 2 alongside the two STACK tests (`3` passed in `2.3 s` wall / `3.0 s` summed). |
| `e2e/playwright/tests/rfc9700/redirect-uri.spec.ts` | `a redirect URI equal to the registered one only after normalisation is refused (section 4.1.3: simple string comparison)` | Removed (`1.1 s → 0 s`; file deleted) | GAP + Security rule (RFC 9700 §§2.1, 4.1.3): extended `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses` (`authorize_client_redirect_validation_test.go`) with scheme case (`HTTPS://`), percent-encoding (`c%61llback`), dot segment (`/x/../callback`), userinfo (`user@`), host suffix (`.evil.example`), extra path segment (`/x`), and extra trailing character (`x`), all refused on the page with no `Location`. Historical gate failures (`#489`, `#550`, `#632`, 2026-10-23) were all `429` on `/auth/authorize` before commit `400dcfe97` turned off the rate limiter in the main e2e suite (`0` failures since). | Replacing `reg == requested` with `strings.EqualFold(reg, requested)` in `RedirectURIIsRegistered` (`src/authserver/internal/urlmatch/redirect_uri.go`) failed `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses`. |
| `e2e/playwright/tests/rfc9700/redirect-uri.spec.ts` | `a registered redirect URI with a wildcard is no pattern: a URI it would match is refused (section 4.1)` | Removed (`1.3 s → 0 s`; file deleted) | GAP + Replacement rule (Decision 3, RFC 9700 §4.1): replaced the browser test (which returned early without asserting if registration refused the pattern) with `TestAuthorize_ValidateClientAndRedirectURI_WildcardIsNotAPattern` (`authorize_client_redirect_validation_test.go`), registering `https://*.example.com/callback` and `https://app.example.com/*` via `PUT /api/v1/admin/clients/{id}/redirect-uris` (asserting either literal storage on `200` or non-storage on `400`) and asserting `/auth/authorize` refuses matching concrete URIs on the page with no `Location`. | Treating `strings.Contains(reg, "*")` as a match in `RedirectURIIsRegistered` (`src/authserver/internal/urlmatch/redirect_uri.go`) failed `TestAuthorize_ValidateClientAndRedirectURI_WildcardIsNotAPattern`. |
| `e2e/playwright/tests/rfc9700/redirect-uri.spec.ts` | `only a loopback redirect URI takes any port: [::1] and localhost as 127.0.0.1 does (section 4.1.3, RFC 8252 section 7.3)` | Removed (`2.8 s → 0 s`; file deleted) | PARTIAL (Decision 4): `[::1]` and `localhost` ephemeral ports and non-loopback `https` port refusal stay guarded by unit `TestRedirectURIMatches` (`ipv6`, `localhost`, `not loopback`) and `TestRedirectURIIsRegistered` (`urlmatch/redirect_uri_test.go`), while `TestToken_AuthCode_LoopbackEphemeralPort` (`127.0.0.1`), `TestAuthorize_ValidateClientAndRedirectURI_StoredLoopbackHTTPStillReceivesTheCode` (`[::1]`, `localhost`), and `TestAuthorize_ValidateClientAndRedirectURI_ExactMatchRefusesNearMisses/explicit_:443` keep the routes wired through the started server. | Disabling `h == "localhost"` in `IsHost` (`src/core/loopback/loopback.go`) failed unit `TestRedirectURIMatches`. |
| `e2e/playwright/tests/rfc9700/redirect-uri.spec.ts` | `an http redirect URI on a host other than loopback is refused at registration (section 2.6 MUST NOT)` | Removed (`1.0 s → 0 s`; file deleted) | PARTIAL (API + existing console UI coverage): the registration rule is held by `TestAPIClientRedirectURIsPut_PlainHTTPOnNonLoopbackRefused` (`api_clients_redirect_uris_update_test.go`), and the console's `#uriListStatus` refusal display and non-save after reload are already covered by `tests/admin-console/clients/redirect-uris-and-web-origins.spec.ts` (`a redirect URI the auth server refuses is said in the tab's status, and nothing is saved`). | Bypassing `loopback.IsPlainHTTPOff(uri)` in `src/authserver/internal/handlers/apihandlers/uri_list_save.go` failed `TestAPIClientRedirectURIsPut_PlainHTTPOnNonLoopbackRefused`. |
| `e2e/playwright/tests/rfc9700/redirect-uri.spec.ts` | `a redirect URI the client stops registering during the sign-in is sent nothing: the page says the request stopped (section 4.1)` | Removed (`2.5 s → 0 s`; file deleted) | COVERED (regression `#241`): held by `TestRedirectURIDeletedOnConsentScreen_NothingIsDelivered` and `TestRedirectURIDeletedOnConsentScreen_CancelIsNotDeliveredEither` (`authorize_revalidate_at_issuance_test.go`), asserting `200`, no `Location`, `"You have not been sent anywhere"`, the destination host, and cleared ceremony state. | Bypassing `!urlmatch.RedirectURIIsRegistered` in `src/authserver/internal/authflow/issuance_decide.go` failed `TestRedirectURIDeletedOnConsentScreen_NothingIsDelivered`. |
| `e2e/playwright/tests/rfc9700/pkce.spec.ts` | `the discovery document says PKCE is supported, with S256 alone (sections 2.1.1, 4.7.1)` | Removed (`0.081 s → 0 s`; file deleted) | GAP (Decision 4): `code_challenge_methods_supported == ["S256"]` is pinned literally by unit `TestHandleWellKnownOIDCConfigGet` (`handlers/handler_well_known_oidc_config_test.go`), while `TestDiscovery_ImplementedCapabilities` and `TestDiscovery_TheRFC8414AddressServesTheOIDCDocument` keep the discovery routes wired through the started server. | Changing `CodeChallengeMethodsSupported` to `[]string{"plain"}` in `src/authserver/internal/handlers/handler_well_known_oidc_config.go` failed unit `TestHandleWellKnownOIDCConfigGet`. |
| `e2e/playwright/tests/rfc9700/pkce.spec.ts` | `a code issued for a challenge redeems only with its verifier: none, or another transaction's, is refused (sections 2.1.1, 4.5.3.1)` | Removed (`2.4 s → 0 s`; file deleted) | COVERED: held by `TestToken_AuthCode_MissingCodeVerifier`, `TestToken_AuthCode_InvalidCodeVerifier`, and `TestToken_AuthCode_SuccessPath` (`token_authcode_test.go`). | Bypassing `codeEntity.CodeChallenge.String != codeChallenge` in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed `TestToken_AuthCode_InvalidCodeVerifier`. |
| `e2e/playwright/tests/rfc9700/pkce.spec.ts` | `a challenge with the plain method, or with no method, which means plain, is refused (section 2.1.1)` | Removed (`2.2 s → 0 s`; file deleted) | PARTIAL (Decision 4): `plain` and challenge-without-method refusals are held by unit `TestValidateRequest_InvalidCodeChallengeMethod`, `TestValidateRequest_InvalidCodeChallengeMethod_PKCERequired`, and `TestValidateRequest_PKCEOptional_OnlyCodeChallenge_Fails` (`protocolvalidation/authorize_validator_test.go`), while `TestAuthorize_ValidateRequest_CodeChallengeMethodIsMissing` and `TestAuthorize_ValidateRequest_CodeChallengeMethodIsInvalid` (`authorize_request_scope_validation_test.go`) keep `/auth/authorize` wired through the started server. | Admitting `"plain"` and `""` in `ValidateRequest` (`src/authserver/internal/protocolvalidation/authorize_validator.go`) failed both unit `TestValidateRequest_InvalidCodeChallengeMethod` and `TestValidateRequest_PKCEOptional_OnlyCodeChallenge_Fails`. |
| `e2e/playwright/tests/rfc9700/pkce.spec.ts` | `a code issued with no challenge is refused when the token request brings a verifier: no PKCE downgrade (section 4.8.2 MUST)` | Removed (`2.6 s → 0 s`; file deleted) | GAP + Security rule (RFC 9700 §§2.1.1, 4.8.2 MUST): added `TestToken_AuthCode_ChallengelessCode_VerifierProvidedIsRefused` (`token_authcode_public_client_test.go`, beside control `TestToken_AuthCode_ChallengelessCode_ConfidentialClientStillSucceeds`), asserting HTTP `400 invalid_request` with no tokens when a `code_verifier` accompanies a challengeless code, and confirming the code still redeems without a verifier. | Bypassing `else if len(input.CodeVerifier) > 0` in `src/authserver/internal/protocolvalidation/token_grant_authorization_code.go` failed `TestToken_AuthCode_ChallengelessCode_VerifierProvidedIsRefused`. |
| `e2e/playwright/tests/rfc9700/pkce.spec.ts` | `a confidential client required to use PKCE is answered invalid_request without a challenge, as seeded and when set on (section 4.8.2)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL: extended `TestAuthorize_ValidateRequest_CodeChallengeMethodIsMissing` (`authorize_request_scope_validation_test.go`) to cover both explicit `PKCERequired: true` and `PKCERequired: nil` (inheriting the seeded global setting `Settings.PKCERequired = true`), asserting `invalid_request` and `state` echo. | Bypassing `if input.PKCERequired` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_ValidateRequest_CodeChallengeMethodIsMissing`. |
| `e2e/playwright/tests/rfc9700/pkce.spec.ts` | `an S256 challenge that can't be a SHA-256 hash is refused invalid_request, and a real one is answered with a code (RFC 7636 section 4.2)` | Removed (`2.4 s → 0 s`; file deleted) | COVERED: held by `TestAuthorize_AnImpossibleS256ChallengeIsRefused` (`authorize_request_syntax_test.go`, a superset of all 9 malformed shapes plus valid controls) and `TestToken_AuthCode_SuccessPath` (`token_authcode_test.go`). | Bypassing `!isBase64URLSHA256(input.CodeChallenge)` in `src/authserver/internal/protocolvalidation/authorize_validator.go` failed `TestAuthorize_AnImpossibleS256ChallengeIsRefused`. |
| `e2e/playwright/tests/rfc9700/open-redirection.spec.ts` | `with no session, an erroneous request reaches the client only after the password (section 4.11.2)` | Removed (`4.4 s → 0 s`; 1 STACK test kept in file) | PARTIAL (Decision 4): generic deferral of every refused unauthenticated request is exhaustively guarded by unit `TestDecideAuthorizeRoute` and `TestDecideAuthorizeRoute_RefusalAnswersNowOnThreeClauses` (`authflow/authorization_decide_test.go`), while `TestAuthorize_Deferred_CookielessRequestIsSentToLogin`, `TestAuthorize_Deferred_QueryMode_DeliversAfterLogin`, `TestAuthorize_AClientNotAllowedTheCodeFlowIsAnsweredUnauthorizedClientAfterThePassword` (`authorize_deferred_error_test.go`), and `TestAuthorize_PublicClient_WithoutCodeChallenge_IsRefused` (`authorize_public_client_pkce_test.go`) keep deferral wired through the started server. | Returning `authorizeRouteAnswerNow` instead of `authorizeRoutePark` in `decideAuthorizeRoute` (`src/authserver/internal/authflow/authorization_decide.go`) failed both unit `TestDecideAuthorizeRoute` and `TestDecideAuthorizeRoute_RefusalAnswersNowOnThreeClauses`. |
| `e2e/playwright/tests/rfc9700/open-redirection.spec.ts` | `prompt=none is the exception: with no session it is answered login_required at once (section 4.11.2)` | Removed (`1.1 s → 0 s`; 1 STACK test kept in file) | COVERED: held by `TestAuthorizationResponseIss_AnErrorCarriesTheDiscoveryIssuer/mode_` (`authorization_response_iss_test.go`) and `TestAuthorize_AnErrorAnsweredAtOnceLeavesTheSignInInProgress/a_prompt=none_request_answered_login_required` (`authorize_refusal_keeps_ceremony_test.go`). | Bypassing `if f.promptNone` in `decideAuthorizeRoute` (`src/authserver/internal/authflow/authorization_decide.go`) failed `TestAuthorizationResponseIss_AnErrorCarriesTheDiscoveryIssuer`. |
| `e2e/playwright/tests/rfc9700/open-redirection.spec.ts` | `logout redirects only to a sign-out redirect URI of the client it names; any other leaves the user on the auth server (section 2.1)` | Removed (`7.1 s → 0 s`; 1 STACK test kept in file) | PARTIAL: extended `TestLogout_Hintless_UnregisteredTargetIsDeclinedButTheLogoutHappens` (adding another client's sign-out URI and the client's own authorization redirect URI beside `client_id`) and `TestLogout_ConfirmedHint_ReturnsOnlyToASignOutRedirectURI` (adding an unregistered URI beside `id_token_hint`) in `api_account_logout_request_test.go`, beside `TestLogout_Hintless_ClientIDAuthorizesTheRedirect` and `TestAPIAccountLogoutRequest_MatchesOnlyTheSignOutList`. | Bypassing `if !registered` in `src/authserver/internal/handlers/handler_logout.go` failed both `TestLogout_Hintless_UnregisteredTargetIsDeclinedButTheLogoutHappens` and `TestLogout_ConfirmedHint_ReturnsOnlyToASignOutRedirectURI`. |
| `e2e/playwright/tests/rfc9700/mix-up.spec.ts` | `every authorization response names the issuer in iss, an error included, and the metadata says so (section 4.4.2.1, RFC 9207)` | Removed (`2.7 s → 0 s`; file deleted) | COVERED: held by `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer`, `TestAuthorizationResponseIss_AnErrorCarriesTheDiscoveryIssuer`, `TestAuthorizationResponseIss_ImplicitTokensCarryTheDiscoveryIssuer` (`authorization_response_iss_test.go`), and `TestAuthorize_Deferred_QueryMode_DeliversAfterLogin` (`authorize_deferred_error_test.go`). | Dropping `responseParam{"iss", settings.Issuer}` in `src/authserver/internal/handlers/authorization_response.go` failed all three `TestAuthorizationResponseIss_*` integration tests. |
| `e2e/playwright/tests/rfc9700/mix-up.spec.ts` | `an ID token in the authorization response names the issuer the metadata names (section 4.4.2.1)` | Removed (`2.6 s → 0 s`; file deleted) | GAP: extended `TestImplicitFlow_IDTokenResponseType` and `TestImplicitFlow_AudienceInTokens` (`implicit_flow_test.go`) to assert the authorization-endpoint ID token's `iss` claim equals `discoveryIssuer(t)` beside its `aud` claim. | Changing `claims["iss"]` in ID token generation (`src/authserver/internal/issuance/claims.go`) failed `TestImplicitFlow_IDTokenResponseType`, `TestImplicitFlow_AudienceInTokens`, and `TestToken_Nonce_OnlyInTheIDTokenOfTheCodeExchange`. |
| `e2e/playwright/tests/rfc9700/injection.spec.ts` | `the nonce of the authorization request is in the ID token the token endpoint issues for its code, and in no access token or refreshed ID token (section 4.5.3.2)` | Removed (`2.4 s → 0 s`; file deleted) | PARTIAL: extended `TestToken_Nonce_OnlyInTheIDTokenOfTheCodeExchange` (`token_nonce_test.go`) with a second code-flow transaction on the same signed-in session sending no `nonce` and asserting the resulting ID token carries no `nonce` claim (nothing carried over), beside `TestPromptNone_CodeExchange`. | Unconditionally writing `claims["nonce"] = "leaked-nonce"` in `src/authserver/internal/issuance/claims.go` failed `TestToken_Nonce_OnlyInTheIDTokenOfTheCodeExchange`. |
| `e2e/playwright/tests/rfc9700/injection.spec.ts` | `an ID token issued beside an access token carries its at_hash, and the request must bring a nonce (section 4.6.1)` | Removed (`2.4 s → 0 s`; file deleted) | PARTIAL (Decision 4): `at_hash`, `nonce`, and `id_token` missing-nonce are held by `TestImplicitFlow_AtHashValidation`, `TestImplicitFlow_MissingNonce_IDToken` (`implicit_flow_test.go`), `TestImplicitFlow_NonceOnlyInTheIDToken` (`token_nonce_test.go`), and `TestPromptNone_ImplicitMissingNonce`; `"id_token token"` missing-nonce stays guarded by unit `TestValidateRequest_ImplicitFlow_IDTokenToken_RequiresNonce` (`protocolvalidation/authorize_validator_test.go`). | Taking the right half of SHA-256 in `calculateAtHash` (`src/authserver/internal/issuance/claims.go`) failed `TestImplicitFlow_AtHashValidation`; scoping the nonce check to `!rtInfo.HasToken` in `authorize_validator.go` failed unit `TestValidateRequest_ImplicitFlow_IDTokenToken_RequiresNonce`. |
| `e2e/playwright/tests/rfc9700/metadata.spec.ts` | `the RFC 8414 metadata is published at /.well-known/oauth-authorization-server (section 2.6 RECOMMENDED)` | Removed (`0.169 s → 0 s`; file deleted) | COVERED: held by `TestDiscovery_TheRFC8414AddressServesTheOIDCDocument`, `TestDiscovery_TheRFC8414AddressIsReadableCrossOrigin` (`discovery_rfc8414_test.go`), and `TestHead_TheReadOnlyResourcesAnswerAsGetDoes` (`head_requests_test.go`). | Removing the `/.well-known/oauth-authorization-server` route in `src/authserver/internal/server/routes.go` failed `TestDiscovery_TheRFC8414AddressServesTheOIDCDocument`. |
| `e2e/playwright/tests/rfc9700/metadata.spec.ts` | `the discovery document matches the server: its issuer, its endpoints, and the response modes it lists (section 2.6)` | Removed (`2.4 s → 0 s`; file deleted) | PARTIAL (Decision 4 for back-channel flags): extended `TestDiscovery_ImplementedCapabilities` (`authorize_prompt_discovery_test.go`) to verify all seven advertised endpoint URLs sit under `BaseURL` and respond non-`404`/`< 500` and `jwks_uri` serves non-empty `keys`, and asserted code-exchange ID token `iss == discoveryIssuer(t)` in `TestToken_Nonce_OnlyInTheIDTokenOfTheCodeExchange`, beside `TestRevoke_IsAnnouncedInDiscovery`, `TestIntrospect_IsAnnouncedInDiscovery`, and `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer`; `backchannel_logout_supported/_session_supported` stay guarded by unit `TestWellKnownConfig_AdvertisesBackchannelLogout` (`handler_well_known_oidc_config_test.go`), and public HTTPS issuer/JWKS behind nginx are checked on every deployment build by `e2e/verify.sh` and `tests/admin-console/settings/general.system.ts`. | Pointing `JWKSURI` at `/certs-missing` in `src/authserver/internal/handlers/handler_well_known_oidc_config.go` failed `TestDiscovery_ImplementedCapabilities`; flipping `BackchannelLogoutSupported` to `false` failed unit `TestWellKnownConfig_AdvertisesBackchannelLogout`; altering `claims["iss"]` failed `TestToken_Nonce_OnlyInTheIDTokenOfTheCodeExchange`. |
| `e2e/playwright/tests/rfc9700/browser-protections.spec.ts` | `the authorization endpoint answers no CORS request, from a registered web origin either; the token endpoint answers only that origin (section 2.6)` | Removed (`1.1 s → 0 s`; 3 STACK tests kept in file) | PARTIAL (Decision 4): `/auth/token` preflight grant/refusal and `/auth/authorize` preflight refusal are held by `TestCORS_TheAnswersOnTheWire` (`cors_answers_test.go`), while plain `GET /auth/authorize` with `Origin` stays guarded by unit `TestCORS_AnOrdinaryRequestNamesAnAllowedOriginOnly/a_path_no_origin_is_allowed_at` (`middleware/middleware_cors_answers_test.go`). | Adding `"/auth/authorize"` to `corsOriginAllowed` (`src/authserver/internal/middleware/middleware_cors.go`) failed both unit `TestCORS_AnOrdinaryRequestNamesAnAllowedOriginOnly` and `TestCORS_ARefusedPreflightIsAnsweredWithNoGrant`. |
| `e2e/playwright/tests/rfc9700/browser-protections.spec.ts` | `/userinfo takes the access token from the Authorization header or the body, never from the query (section 4.3.2)` | Removed (`2.1 s → 0 s`; 3 STACK tests kept in file) | PARTIAL (Decision 4): GET `Authorization` header and POST form-body extraction are held by `TestUserinfo_UserTokensWithOpenidAreAdmitted` (`userinfo_test.go`), while ignoring `?access_token=` in query strings stays guarded by unit `TestJWTAuthorizationHeaderToContext_PostBodyIgnoredForGetRequest` and `TestJWTAuthorizationHeaderToContext_PostQueryTokenIgnored` (`middleware/middleware_bearer_token_test.go`). | Reading `r.Form["access_token"]` instead of `r.PostForm["access_token"]` in `bearerTokenFromForm` (`src/authserver/internal/middleware/middleware_bearer_token.go`) failed unit `TestJWTAuthorizationHeaderToContext_PostQueryTokenIgnored`. |
| `e2e/playwright/tests/rfc9700/browser-protections.spec.ts` | `form_post is offered, and posts the response to the redirect URI; an in-browser response mode is refused on the page (sections 4.2.4, 4.3, 4.17)` | Removed (`2.2 s → 0 s`; 3 STACK tests kept in file) | PARTIAL: extended `formPostNames` in `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer` (`authorization_response_iss_test.go`) to assert `method="post"`, `action == redirectURI`, and `data-auto-submit` on the shipped `form_post.html` response, beside `TestDiscovery_ImplementedCapabilities`, `TestPromptNone_Success_FormPostMode`, `TestAuthorize_ValidateRequest_InvalidResponseMode`, and `authorize_post_parking_test.go` (`web_message`). | Removing `data-auto-submit` from `src/authserver/web/template/form_post.html` failed `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer`. |
| `e2e/playwright/tests/rfc9700/browser-protections.spec.ts` | `form_post to a custom-scheme redirect URI is refused on the page, signed in or not (#121, OIDC Core 3.1.2.6)` | Removed (`3.1 s → 0 s`; 3 STACK tests kept in file) | PARTIAL (regression `#121`, PR `#595`): extended `TestAuthorize_FormPostToAPrivateUseSchemeIsRefusedOnThePage` with signed-in GET and POST rows across both custom URIs and extended `TestAuthorize_FormPostToHTTPSAndQueryToAPrivateUseSchemeBeginTheCeremony` (`authorize_form_post_custom_scheme_test.go`) with a signed-in query control delivering `code` and `state` to `myapp://callback`. Historical gate failures (`#669`/PR `#673` on 2026-10-24: `429` admission budget before commit `400dcfe97`; `#492`/PR `#891` on 2026-11-20: shared VPS stall leaving requests unanswered for 10–73 s) caught no product defect. | Bypassing the `http`/`https` scheme guard in `refuseUnaddressableAuthorizeRequest` (`src/authserver/internal/authflow/authorization.go`) failed `TestAuthorize_FormPostToAPrivateUseSchemeIsRefusedOnThePage`. |
| `e2e/playwright/tests/rfc9700/browser-protections.spec.ts` | `a sign-in in progress finishes after a prompt=none request in another tab of the same browser is answered with login_required (#246)` | Removed (`2.3 s → 0 s`; 3 STACK tests kept in file) | COVERED (regression `#246`, PR `#640`; flaky once in `#908`/PR `#958` on 2026-11-29 on the shared VPS, passed on rerun): held by `TestAuthorize_AnErrorAnsweredAtOnceLeavesTheSignInInProgress/a_prompt=none_request_answered_login_required` (`authorize_refusal_keeps_ceremony_test.go`). | Clearing `LatestAuthContext` on `result.ClientRefusal != nil` in `HandleAuthorizeGet` (`src/authserver/internal/handlers/handler_authorize.go`, reproducing `#246`) failed `TestAuthorize_AnErrorAnsweredAtOnceLeavesTheSignInInProgress`. |
| `e2e/playwright/tests/rfc9700/browser-protections.spec.ts` | `a sign-in in progress finishes after a valid authorization request in another tab of the same browser (#246)` | Removed (`2.5 s → 0 s`; 3 STACK tests kept in file) | COVERED (regression `#246`, PR `#640`): held by `TestAuthorize_PasswordFormsOfTwoSignInsInOneBrowserEachFinishTheirOwn` (`authorize_ceremony_binding_test.go`), `TestAuthorize_AStepOfASignInHeldBesideANewerOneFinishes`, and `TestAuthorize_APageOfASignInPushedOutByFiveNewerIsRefusedAtItsNextStep` (`authorize_step_ceremony_test.go`). | Lowering `MaxHeldCeremonies` from `5` to `1` in `src/authserver/internal/ceremony/store.go` (reproducing `#246`) failed `TestAuthorize_PasswordFormsOfTwoSignInsInOneBrowserEachFinishTheirOwn`. |
| `e2e/playwright/tests/rfc9700/credential-redirects.spec.ts` | `no POST of the sign-in is redirected with 307 or 308, so no password is sent on (section 4.12 MUST NOT)` | Removed (`3.5 s → 0 s`; file deleted) | COVERED: `assertRedirect` / `ceremonyRedirectStatus` (`browser_helpers_test.go`) enforces `303` on every ceremony POST redirect across `TestSetupRecoveryCodes_AreShownOnceBeforeTheSignInGoesOn` (password, OTP, recovery-codes POSTs) and `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled` (consent allow/decline), alongside `TestResetPassword_PlusAddressCompletesTheFlowFromTheEmailedLink` (`200`). | Returning `http.StatusTemporaryRedirect` (`307`) in `redirectStatus` (`src/authserver/internal/handlers/auth_ceremony.go`) failed both `TestSetupRecoveryCodes_AreShownOnceBeforeTheSignInGoesOn` and `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled`. |
| `e2e/playwright/tests/rfc9700/credential-redirects.spec.ts` | `every POST of the sign-in, the password, the one-time code, the recovery codes' Continue and the consent allowed or declined, is redirected with 303 (section 4.12 SHOULD)` | Removed (`3.5 s → 0 s`; file deleted) | COVERED: same `303` enforcement in `browser_helpers_test.go` across all five ceremony POSTs. | Same `303 → 307` mutation in `src/authserver/internal/handlers/auth_ceremony.go` failed both integration tests. |
| `e2e/playwright/tests/rfc9700/password-grant.spec.ts` | `a client made with the defaults may not use the password grant (section 2.4)` | Removed (`1.6 s → 0 s`; file deleted) | PARTIAL: added `TestROPC_DefaultClientAndSeededSettingsRefusePasswordGrant` (`ropc_flow_test.go`), asserting seeded `Settings.ResourceOwnerPasswordCredentialsEnabled == false`, creating a client with default fields via `POST /api/v1/admin/clients`, reading its secret via `GET /api/v1/admin/clients/{id}/secret`, and asserting `400 unauthorized_client` with no `access_token`, beside `TestROPC_GlobalDisabled` and `TestROPC_ClientOverrideDisabled`. | Bypassing `!ropcEnabled` in `validatePasswordGrant` (`src/authserver/internal/protocolvalidation/token_grant_password.go`) failed `TestROPC_DefaultClientAndSeededSettingsRefusePasswordGrant`. |
| `e2e/playwright/tests/rfc9700/password-grant.spec.ts` | `a user with an authenticator is refused the password grant, which cannot ask for the code (section 2.4)` | Removed (`4.2 s → 0 s`; file deleted) | COVERED: held by `TestOTPEnrolment_SignInSetup_RevokesPasswordGrantsAndLeavesBrowserSignInUntouched`, `TestOTPEnrolment_TwoFactorPasswordGrantRefusalAuditsROPCAuthFailedAndSpendsNoBudget` (`otp_enrolment_revokes_password_grants_test.go`), `TestROPC_UserWith2FAEnabled`, and `TestROPC_Success` (`ropc_flow_test.go`). Historical gate failures (`#246`/PR `#640`, `#645`/PR `#657`, `#646`/PR `#650`, 2026-10-23/24) were `429` admission-budget errors on a bare `tab.goto('/auth/authorize')` before commit `400dcfe97` turned off the rate limiter in the main e2e suite (`0` failures since). | Bypassing the locked `currentUser.OTPEnabled` check in `IssuePasswordGrant` (`src/authserver/internal/issuance/grant_password.go`) failed `TestOTPEnrolment_TwoFactorPasswordGrantRefusalAuditsROPCAuthFailedAndSpendsNoBudget`; skipping `revocation.RevokePasswordGrants` in `src/authserver/internal/otpcredential/otpcredential.go` failed `TestOTPEnrolment_SignInSetup_RevokesPasswordGrantsAndLeavesBrowserSignInUntouched`. |
| `e2e/playwright/tests/rfc9700/privilege-restriction.spec.ts` | `an access token carries only the scope asked for, and names as audience only the resources in it (section 2.3)` | Removed (`8.0 s → 0 s`; file deleted) | PARTIAL: extended `TestToken_ClientCred_SpecificScope` (`token_clientcred_test.go`) to assert JWT `scope` and `aud` name only the requested resource, and added `TestRFC9068_UserAccessTokenCarriesOnlyRequestedScopeAndAudiences` (`rfc9068_access_token_test.go`), asserting a user holding two resource permissions receives only the requested `openid` + resource A scope and `aud == ["authserver", a]`. | Appending `"unrequested-resource"` to `claims["aud"]` in `grant_client_credentials.go` and `claims.go` failed `TestToken_ClientCred_SpecificScope` and `TestRFC9068_UserAccessTokenCarriesOnlyRequestedScopeAndAudiences`. |
| `e2e/playwright/tests/rfc9700/privilege-restriction.spec.ts` | `the auth server's own endpoints refuse an access token meant for another resource (sections 2.3, 4.10.2)` | Removed (`2.5 s → 0 s`; file deleted) | PARTIAL + Replacement rule (Decision 3): replaced the browser test (which accepted `401` or `403`, letting a scope refusal pass) with `TestBearerToken_AccessTokenForAnotherResourceIsRefusedByAudience` (`bearer_token_kind_test.go`), minting real `at+jwt` access tokens whose `aud` names only one or two other resources (no `authserver`) and asserting strictly `401 invalid_token` / `INVALID_TOKEN` (matching `unparseable`, never `403`) at `GET`/`POST /userinfo`, admin API (`/api/v1/admin/settings/general`, `/api/v1/admin/clients`), account API (`/api/v1/account/email`, `/api/v1/account/profile`), and browser-sessions API (`/api/v1/sessions/load`). | Bypassing `!slices.Contains(audiences, builtin.AuthServerResourceIdentifier)` in `isAccessTokenForAuthServer` (`src/authserver/internal/middleware/middleware_bearer_token.go`) failed `TestBearerToken_AccessTokenForAnotherResourceIsRefusedByAudience` (falling through to `403`). |
| `e2e/playwright/tests/rfc9700/refresh-token.spec.ts` | `a public client's refresh token rotates, and a rotated one presented again revokes the one that replaced it (section 4.14.2 MUST)` | Removed (`2.4 s → 0 s`; file deleted) | PARTIAL: added `TestToken_Refresh_Replay_PublicClientRotatesAndContainsFamily` (`token_refresh_replay_test.go`), exercising public-client (`client_id` only, no secret) rotation, replay refusal (`400 invalid_grant`, `"This refresh token has been revoked."`), and replacement revocation. | Skipping `t.containRefreshTokenFamily` in `IssueRefreshTokenGrant` (`src/authserver/internal/issuance/grant_refresh_token.go`) failed `TestToken_Refresh_Replay_PublicClientRotatesAndContainsFamily`. |
| `e2e/playwright/tests/rfc9700/refresh-token.spec.ts` | `a rotated refresh token replayed after a permission is removed still revokes its replacement (section 4.14.2 MUST)` | Removed (`4.1 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_Replay_ContainsFamilyAfterPermissionRemoved` (`token_refresh_replay_test.go`). | Same `containRefreshTokenFamily` bypass in `src/authserver/internal/issuance/grant_refresh_token.go` failed `TestToken_Refresh_Replay_ContainsFamilyAfterPermissionRemoved`. |
| `e2e/playwright/tests/rfc9700/refresh-token.spec.ts` | `a refresh token ends when the user's consent to the client, or the user's permission, is withdrawn (section 4.14.2 MUST)` | Removed (`6.2 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_ConsentRemovedFromAConsentNotRequiredClient` (`token_consent_withdrawal_test.go`), `TestAPIUserConnectedClientDelete_EndsTheClientOnEverySessionAndTellsIt` (`api_users_connected_clients_test.go`), and `TestUserTokenPermissionLiveness_NarrowerRefreshAfterLoss` (`token_permission_liveness_test.go`). | Skipping `markRefreshTokensRevoked` in `DisconnectClientTx` (`src/authserver/internal/revocation/revocation.go`) failed `TestToken_Refresh_ConsentRemovedFromAConsentNotRequiredClient`; bypassing `!userHasPermission` in `token_grant_refresh_token.go` failed `TestUserTokenPermissionLiveness_NarrowerRefreshAfterLoss`. |
| `e2e/playwright/tests/rfc9700/refresh-token.spec.ts` | `an offline refresh token unused for longer than the client's idle timeout is refused (section 4.14.2 SHOULD)` | Removed (`28.8 s → 0 s`; file deleted; no sleep) | PARTIAL + Cheap replacement (Decision 3): added `TestToken_Refresh_OfflineIdleTimeoutRestartsAndStaysWithinMaxLifetime` (`token_refresh_test.go`, `0.06 s`, zero sleeps), asserting initial offline token `exp` follows client idle timeout (`3600 s`) and `offline_access_max_lifetime` (`86400 s`), refreshing an earlier signed-and-stored still-valid token (`exp = now + 1800 s`) restarts `exp` to a fresh `now + 3600 s` window while preserving `offline_access_max_lifetime`, and clamping `exp` to `offline_access_max_lifetime` when closer; `TestToken_Refresh_TokenExpired` stays as the guard of expired-token refusal. | Bypassing `exp < maxLifetime` in `generateRefreshToken` (`src/authserver/internal/issuance/refresh_token_row.go`) failed `TestToken_Refresh_OfflineIdleTimeoutRestartsAndStaysWithinMaxLifetime`. |
| `e2e/playwright/tests/rfc9700/refresh-token.spec.ts` | `signing out at the auth server, or a new password, ends the user's refresh tokens (section 4.14.2 MAY)` | Removed (`2.8 s → 0 s`; file deleted) | PARTIAL: added `TestCredentialChange_AdminSetPasswordStopsRefreshing` (`credential_change_revocation_test.go`), asserting `PUT /api/v1/admin/users/{id}/password` advances generation and ends the user's refresh tokens (`invalid_grant`), beside `TestLogout_WithIDTokenHint_LoneClient_RevokesItsSessionBoundGrants` and `TestCredentialChange_OfflineGrantWithNoSessionStopsRefreshing`. | Bypassing `revocation.RevokeUserAuthStateTx` in `HandleUserPasswordPut` (`src/authserver/internal/handlers/apihandlers/handler_api_users_crud.go`) failed `TestCredentialChange_AdminSetPasswordStopsRefreshing`. |
| `e2e/playwright/tests/rfc6749/client-registration.system.ts` | `a public client is registered with no secret, a confidential one with a long secret never cached, and a bad redirect URI is refused` | Removed (`1.1 s → 0 s`; file deleted) | PARTIAL (Decision 4 for fragment/relative path + secret cache headers): asserted `Content-Type: application/json`, `Cache-Control: no-store`, and `Pragma: no-cache` in `TestDCR_ConfidentialClient_Success` (`dynamic_client_registration_test.go`), beside `TestDCR_PublicClient_MCP_UseCase_Success` and `TestDCR_RedirectURI_Validation`; fragment and relative-path refusals at registration stay guarded by unit `TestValidateRedirectURI` (`handler_dynamic_client_registration_test.go`) and `TestIsAbsoluteRedirectURI` (`urlmatch/redirect_uri_test.go`). | Changing `Cache-Control` from `no-store` to `public` in `writeDCRResponse` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed both `TestDCR_PublicClient_MCP_UseCase_Success` and `TestDCR_ConfidentialClient_Success`; bypassing `!urlmatch.IsAbsoluteRedirectURI(uri)` failed unit `TestValidateRedirectURI`, and removing `strings.Contains(raw, "#")` in `urlmatch/redirect_uri.go` failed unit `TestIsAbsoluteRedirectURI`. |
| `e2e/playwright/tests/rfc6749/client-registration.system.ts` | `a policy_uri on the redirect URI's host is kept, a tos_uri on another host is dropped, and the client is registered` | Removed (`1.0 s` (`996 ms`) `→ 0 s`; file deleted) | COVERED: held by `TestDCR_DocumentURLs_KeptOnARedirectURIsHostAndShownOnConsent` (`consent_client_document_links_test.go`, verifying answer, stored row, and consent screen links); the console Settings tab rendering `privacyPolicyUrl` and `termsOfServiceUrl` stays covered by `tests/admin-console/clients/settings.spec.ts`. | Returning `uri` unconditionally at the end of `keptDCRDocumentURI` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed `TestDCR_DocumentURLs_KeptOnARedirectURIsHostAndShownOnConsent`. |
| `e2e/playwright/tests/rfc6749/client-registration.system.ts` | `a back-channel logout URI is stored and echoed with its flag, and a self-registered client's http URI is refused` | Removed (`1.0 s` (`974 ms`) `→ 0 s`; file deleted) | COVERED: held by `TestDCR_ABackchannelLogoutURIIsStoredAndEchoedWithItsFlag` (reading back through the admin API) and `TestDCR_ARefusedBackchannelLogoutSettingCreatesNothing/confidential,_http` (`dcr_backchannel_logout_test.go`); the console Back-channel logout tab rendering `#backchannelLogoutUri` and `#backchannelLogoutSessionRequired` stays covered by `tests/admin-console/clients/backchannel-logout.spec.ts`. | Passing `allowHTTP=true` to `urlmatch.CheckBackchannelLogoutURI` in `validateDCRBackchannelLogout` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed `TestDCR_ARefusedBackchannelLogoutSettingCreatesNothing`. |
| `e2e/playwright/tests/rfc6749/client-registration.system.ts` | `dpop_bound_access_tokens is stored and echoed, false when left out, and a value that is not a boolean is refused` | Removed (`1.1 s → 0 s`; file deleted) | COVERED: held by `TestDCR_DPoPBoundAccessTokensIsStoredAndEchoed`, `TestDCR_ADPoPBoundAccessTokensThatIsNotABooleanCreatesNothing` (`dcr_dpop_test.go`), and `TestDPoPRequirement_TheAuthorizationCodeAndRefreshTokenGrants` (`token_dpop_requirement_test.go`). | Hardcoding `DPoPBoundAccessTokens: false` on the stored client in `HandleDynamicClientRegistrationPost` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed `TestDCR_DPoPBoundAccessTokensIsStoredAndEchoed`. |
| `e2e/playwright/tests/rfc6749/client-registration.system.ts` | `the answer's grant_types and response_types describe the client it registered, and refresh_token alone is refused` | Removed (`1.1 s → 0 s`; file deleted) | PARTIAL (Decision 4): `TestDCR_TheAnswerDescribesTheStoredClient` and `TestDCR_ARegistrationThatEnablesNoFlowIsRefused` (`dynamic_client_registration_test.go`, `#708`) hold the wire contract; replacing a requested `response_types: ["token"]` with `["code"]` stays guarded by unit `TestHandleDynamicClientRegistrationPost_AnswersTheGrantAndResponseTypesOfTheStoredClient/a_response_type_the_client_cannot_use` (`handler_dcr_registered_metadata_test.go`). | Returning `[]string{"token"}` from `registeredResponseTypes` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed unit `TestHandleDynamicClientRegistrationPost_AnswersTheGrantAndResponseTypesOfTheStoredClient`; bypassing the no-flow guard in `validateDCRRequest` failed integration `TestDCR_ARegistrationThatEnablesNoFlowIsRefused`. |
| `e2e/playwright/tests/rfc6749/client-registration.system.ts` | `a confidential client that registered itself is refused its secret sent the other way at the token endpoint` | Removed (`1.1 s → 0 s`; file deleted) | COVERED (`#708`): held by `TestDCR_AConfidentialClientIsHeldToTheMethodItRegistered` and `TestDCR_AClientHeldToItsMethodIsIssuedATokenByIt` (`dcr_registered_method_test.go`). | Clearing `TokenEndpointAuthMethod` to `""` in `HandleDynamicClientRegistrationPost` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed `TestDCR_AConfidentialClientIsHeldToTheMethodItRegistered`. |
| `e2e/playwright/tests/rfc9700/client-registration.system.ts` | `an http redirect URI is registered only on loopback, for a confidential client and a public one (section 2.6 MUST NOT)` | Removed (`1.1 s → 0 s`; file deleted) | COVERED: held by `TestDCR_RedirectURI_Validation` (`dynamic_client_registration_test.go`, covering public and confidential non-loopback `http` refusals and `127.0.0.1`/`localhost` acceptance). | Bypassing `loopback.IsPlainHTTPOff(uri)` in `validateRedirectURI` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed `TestDCR_RedirectURI_Validation`. |
| `e2e/playwright/tests/rfc9700/client-registration.system.ts` | `a sign-out redirect URI is registered under the redirect URI rules: a public client's https one is refused as invalid_client_metadata` | Removed (`0.9 s` (`894 ms`) `→ 0 s`; file deleted) | PARTIAL (Decision 4, `#147`): `TestDCR_ARefusedSignOutRedirectURICreatesNothing` and `TestDCR_SignOutRedirectURIsAreStoredAndEchoed` (`dynamic_client_registration_test.go`) hold the wire refusal and storage; accepting and echoing a public client's loopback sign-out URI stays guarded by unit `TestHandleDynamicClientRegistrationPost_SignOutRedirectURIRules/public,_loopback_http` (`handler_dcr_post_logout_redirect_uris_test.go`). | Passing `isPublic=false` in `validateDCRPostLogoutRedirectURIs` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed both unit `TestHandleDynamicClientRegistrationPost_SignOutRedirectURIRules` and integration `TestDCR_ARefusedSignOutRedirectURICreatesNothing`. |
| `e2e/playwright/tests/rfc9700/client-registration.system.ts` | `registration refuses userinfo and non-RFC 3986 URIs on both lists, and reserved query names on redirect_uris only` | Removed (`0.9 s` (`929 ms`) `→ 0 s`; file deleted) | PARTIAL (Decision 4, `#712`): userinfo redaction, RFC 3986 syntax refusal on both lists, and reserved query-parameter refusal on `redirect_uris` only stay guarded by unit `TestHandleDynamicClientRegistrationPost_RedirectURIRulesAndOrder` (`handler_dynamic_client_registration_test.go`) and `TestHandleDynamicClientRegistrationPost_SignOutRedirectURINewRulesAndOrder` (`handler_dcr_post_logout_redirect_uris_test.go`), while `TestDCR_RedirectURI_Validation` and `TestDCR_SignOutRedirectURIsAreStoredAndEchoed` keep `/connect/register` wired through the started server (and admin API intake is held by `api_clients_redirect_uris_update_test.go` and `api_clients_post_logout_redirect_uris_update_test.go`). | Clearing `problems` returned by `urlmatch.CheckRedirectURIRules` in `validateRedirectURI` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed both unit `TestHandleDynamicClientRegistrationPost_RedirectURIRulesAndOrder` and `TestHandleDynamicClientRegistrationPost_SignOutRedirectURINewRulesAndOrder`. |
| `e2e/playwright/tests/rfc9700/client-registration.system.ts` | `a registration cannot choose its client_id: the server assigns one (section 4.15.1 SHOULD NOT)` | Removed (`0.9 s` (`862 ms`) `→ 0 s`; file deleted) | GAP + Security rule (RFC 9700 §§2.6, 4.15.1 SHOULD NOT): added `TestDCR_RegistrationCannotChooseClientID` (`dynamic_client_registration_test.go`), posting raw JSON with a UUID `client_id` across confidential authorization code, public authorization code, and confidential `client_credentials` registrations and asserting HTTP `201` with a server-assigned `client_id` distinct from and not containing the caller's choice and zero clients stored under the requested identifier. | Decoding an incoming `client_id` JSON member and overriding `clientIdentifier` in `HandleDynamicClientRegistrationPost` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed `TestDCR_RegistrationCannotChooseClientID`. |
| `e2e/playwright/tests/rfc9700/client-registration.system.ts` | `declining a client that registered itself sends the user nowhere: the page names where it asked to send them (section 4.11.2 MUST)` | Removed (`1.6 s → 0 s`; file deleted) | COVERED (`#108`): held by `TestDCR_Refusal_DeclinedConsentIsNotDeliveredByRedirect` (`dcr_refusal_redirect_test.go`, asserting no `Location`, no form/button/link/meta-refresh, client name, host, and unverified text) and `TestDCR_Consent_ReachesConsentAndMarksTheNameUnverified` (`dcr_consent_test.go`). | Setting `CreatedViaDCR: false` in `HandleDynamicClientRegistrationPost` (`src/authserver/internal/handlers/handler_dynamic_client_registration.go`) failed both `TestDCR_Consent_ReachesConsentAndMarksTheNameUnverified` and `TestDCR_Refusal_DeclinedConsentIsNotDeliveredByRedirect`. |
| `e2e/playwright/tests/rfc9700/client-registration.system.ts` | `a sign-out returns to a client that registered itself only with a confirmed hint for the browser's session, and to its sign-out redirect URI (section 4.11.2)` | Removed (`3.7 s → 0 s`; file deleted) | PARTIAL (Decision 4, `#682`/`#685`, `#948`/`#970`): confirmed-hint return gating (`no session`, `timed-out`, `live hinted session` GET/POST) is held by `TestLogout_SelfRegisteredClient_ReturnNeedsBrowserSignedInToHintedSession` (`logout_self_registered_return_test.go`) and sign-out-list-only matching by `TestLogout_ConfirmedHint_ReturnsOnlyToASignOutRedirectURI` (`api_account_logout_request_test.go`); hintless `client_id` refusal for a self-registered client stays guarded by unit `TestHandleLogoutGet/A_hintless_GET_naming_a_self-registered_client_asks_rather_than_redirecting` and `TestHandleLogoutPost/A_target_that_cannot_be_authorized_is_declined,_and_the_logout_still_happens/client_id_names_a_self-registered_client` (`handler_logout_test.go`). | Bypassing `if client.CreatedViaDCR` in `clientForPostLogoutRedirect` (`src/authserver/internal/handlers/handler_logout.go`, reproducing `#682`) failed unit `TestHandleLogoutPost/.../client_id_names_a_self-registered_client`; bypassing `!hint.browserSignedInToHintSession` in `doLogout` failed integration `TestLogout_SelfRegisteredClient_ReturnNeedsBrowserSignedInToHintedSession`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `discovery announces the revocation endpoint and its client authentication methods` | Removed (`0.1 s` (`94 ms`) `→ 0 s`; file deleted) | COVERED: held by `TestRevoke_IsAnnouncedInDiscovery` (`token_revocation_test.go`, at both well-known addresses). | Altering `RevocationEndpoint` in `HandleWellKnownOIDCConfigGet` (`src/authserver/internal/handlers/handler_well_known_oidc_config.go`) failed `TestRevoke_IsAnnouncedInDiscovery`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `revoking the refresh token ends the grant: the refresh token and its access tokens are refused (section 2.1)` | Removed (`1.8 s → 0 s`; file deleted) | COVERED: held by `TestRevoke_ARefreshTokenEndsItsWholeGrant` (`token_revocation_test.go`). | Returning `200` without calling `revocation.RevokeGrantTx` in `revokeGrant` (`src/authserver/internal/handlers/handler_revoke.go`) failed `TestRevoke_ARefreshTokenEndsItsWholeGrant`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `revoking an access token ends its grant, refresh token included, whatever the hint says` | Removed (`1.8 s → 0 s`; file deleted) | PARTIAL: extended `TestRevoke_TheHintIsIgnored` (`token_revocation_test.go`) with `access_token with hint refresh_token` and `access_token with hint no_such_hint` subtests asserting `200` empty body, refresh refusal, `/userinfo` refusal, and idempotent second revocation, beside `TestRevoke_AnAccessTokenEndsItsGrant`. | Skipping `revokeAccessToken` when `token_type_hint == "refresh_token"` in `revocationEndpoint.serve` (`src/authserver/internal/handlers/handler_revoke.go`) failed `TestRevoke_TheHintIsIgnored` (and the `revokeGrant` skip failed `TestRevoke_AnAccessTokenEndsItsGrant`). |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `another client's token is refused with invalid_grant, live or revoked (section 2.1)` | Removed (`2.6 s → 0 s`; file deleted) | COVERED (`#949`/`#1035`): held by `TestRevoke_AnotherClientsLiveTokenIsRefused` (`token_revocation_test.go`, testing live and revoked refresh and access tokens with exact `400 invalid_grant` body). | Answering `e.invalid(w)` instead of `e.refuse(w, r, errAnotherClientsToken)` in `refuseAnotherClientsToken` (`src/authserver/internal/handlers/handler_revoke.go`) failed `TestRevoke_AnotherClientsLiveTokenIsRefused`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `an invalid token is answered 200 with an empty body (section 2.2)` | Removed (`1.8 s → 0 s`; file deleted) | COVERED: held by `TestRevoke_AnInvalidTokenIsAnsweredOK` (`token_revocation_test.go`). | Bypassing `errors.Is(err, signingkeys.ErrTokenRefused)` in `revocationEndpoint.serve` (`src/authserver/internal/handlers/handler_revoke.go`) failed `TestRevoke_AnInvalidTokenIsAnsweredOK`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `a client that cannot authenticate is refused with invalid_client, and the token stays live` | Removed (`1.7 s → 0 s`; file deleted) | COVERED: held by `TestRevoke_TheClientAuthenticates` (`token_revocation_test.go`). | Answering `200` instead of `e.refuse` on client authentication failure in `revocationEndpoint.serve` (`src/authserver/internal/handlers/handler_revoke.go`) failed `TestRevoke_TheClientAuthenticates`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `a public client revokes with its client_id alone (section 5)` | Removed (`2.4 s → 0 s`; file deleted) | COVERED: held by `TestRevoke_APublicClientRevokesWithItsIdentifierAlone` and `TestRevoke_AnImplicitFlowTokenIsRevokedByItsJTI` (`token_revocation_test.go`). | Same `revokeGrant` skip in `src/authserver/internal/handlers/handler_revoke.go` failed `TestRevoke_APublicClientRevokesWithItsIdentifierAlone`. |
| `e2e/playwright/tests/rfc7009/revocation.spec.ts` | `a client credentials token belongs to no grant and is revoked on its own (section 2.1)` | Removed (`1.7 s → 0 s`; file deleted) | COVERED: held by `TestRevoke_AClientCredentialsTokenIsRevokedByItsJTI` (`token_revocation_test.go`). | Skipping `revocation.RevokeAccessToken` in `revokeByJTI` (`src/authserver/internal/handlers/handler_revoke.go`) failed `TestRevoke_AClientCredentialsTokenIsRevokedByItsJTI`. |
| `e2e/playwright/tests/rfc7662/introspection.spec.ts` | `discovery announces the introspection endpoint and its client authentication methods` | Removed (`0.1 s` (`80 ms`) `→ 0 s`; file deleted) | COVERED: held by `TestIntrospect_IsAnnouncedInDiscovery` (`token_introspection_test.go`, at both well-known addresses). | Altering `IntrospectionEndpoint` in `HandleWellKnownOIDCConfigGet` (`src/authserver/internal/handlers/handler_well_known_oidc_config.go`) failed `TestIntrospect_IsAnnouncedInDiscovery`. |
| `e2e/playwright/tests/rfc7662/introspection.spec.ts` | `an access token is active to a client listed for its audience, and inactive once its grant is revoked (section 2.2)` | Removed (`2.6 s → 0 s`; file deleted) | COVERED: held by `TestIntrospect_AnAccessTokenIsActiveToAListedResource` and `TestIntrospect_FollowsARevocationOfTheGrant` (`token_introspection_test.go`, asserting exact active members, `Cache-Control: no-store`, and `{active: false}` after revocation); the console Introspection tab stays covered by `tests/admin-console/clients/introspection.spec.ts`. | Bypassing `!verdict.Live()` in `introspectAccessToken` (`src/authserver/internal/handlers/handler_introspect.go`) failed `TestIntrospect_FollowsARevocationOfTheGrant`. |
| `e2e/playwright/tests/rfc7662/introspection.spec.ts` | `a client not listed for a token's audience gets {active: false} for a live one (section 2.2)` | Removed (`3.1 s → 0 s`; file deleted) | COVERED: held by `TestIntrospect_AnUnlistedCallerGetsInactiveForALiveToken` (`token_introspection_test.go`). | Bypassing `!listed` in `introspectAccessToken` (`src/authserver/internal/handlers/handler_introspect.go`) failed `TestIntrospect_AnUnlistedCallerGetsInactiveForALiveToken`. |
| `e2e/playwright/tests/rfc7662/introspection.spec.ts` | `a refresh token is active to its own client alone, and introspecting it spends nothing` | Removed (`2.6 s → 0 s`; file deleted) | COVERED (strengthened): held by `TestIntrospect_ARefreshTokenIsActiveToItsOwnClientAlone` (`token_introspection_test.go`), strengthened to also introspect as a second confidential client with `AuthorizationCodeEnabled: true` so the ownership check (`stored.ClientID != client.ID`) rather than the flow-enabled check is what refuses the foreign caller. | Removing `stored.ClientID != client.ID` in `introspectRefreshToken` (`src/authserver/internal/handlers/handler_introspect.go`) survived before the strengthening and failed `TestIntrospect_ARefreshTokenIsActiveToItsOwnClientAlone` afterward. |
| `e2e/playwright/tests/rfc7662/introspection.spec.ts` | `a public client is refused with invalid_client, and GET is refused (section 4)` | Removed (`1.4 s → 0 s`; file deleted) | COVERED: held by `TestIntrospect_TheCallerAuthenticates` and `TestIntrospect_RefusesGet` (`token_introspection_test.go`). | Replacing `AuthenticateConfidential` with `Authenticate` in `introspectionEndpoint.serve` (`src/authserver/internal/handlers/handler_introspect.go`) failed `TestIntrospect_TheCallerAuthenticates`; returning `200` in `HandleIntrospectOtherMethods` failed `TestIntrospect_RefusesGet`. |
| `e2e/playwright/tests/rfc9068/access-token.spec.ts` | `a user's access token is an at+jwt naming its client and its grant, through every refresh` | Removed (`1.8 s → 0 s`; file deleted) | COVERED: held by `TestRFC9068_PasswordGrantAndItsRefresh`, `TestRFC9068_AuthorizationCodeGrantAndItsRefreshes`, and `TestRFC9068_OfflineAccessNamesTheAuthServer/with_a_claim_scope` (`rfc9068_access_token_test.go`). | Setting `token.Header["typ"] = "JWT"` in `finishAccessToken` (`src/authserver/internal/issuance/claims.go`) failed both `TestRFC9068_AuthorizationCodeGrantAndItsRefreshes` and `TestRFC9068_PasswordGrantAndItsRefresh`. |
| `e2e/playwright/tests/rfc9068/access-token.spec.ts` | `a token for an API and offline_access names both, and the API's own scope` | Removed (`3.3 s → 0 s`; file deleted) | COVERED: held by `TestRFC9068_OfflineAccessNamesTheAuthServer/beside_a_resource` (`rfc9068_access_token_test.go`). | Dropping `oidc.IsOfflineAccessScope(s)` from the `authserver` audience branch in `generateAccessTokenCore` (`src/authserver/internal/issuance/claims.go`) failed `TestRFC9068_OfflineAccessNamesTheAuthServer`. |
| `e2e/playwright/tests/rfc9068/access-token.spec.ts` | `a client credentials token is an at+jwt naming its client and no grant` | Removed (`1.7 s → 0 s`; file deleted) | COVERED: held by `TestRFC9068_ClientCredentialsGrant` (`rfc9068_access_token_test.go`) and `assertNamesClientRow` (`client_row_binding_test.go`). | Same `token.Header["typ"] = "JWT"` mutation in `src/authserver/internal/issuance/claims.go` failed `TestRFC9068_ClientCredentialsGrant`. |
| `e2e/playwright/tests/rfc9068/access-token.spec.ts` | `the auth server refuses a user's access token while its client is disabled, and takes it back once enabled` | Removed (`2.2 s → 0 s`; file deleted) | COVERED: held by `TestRFC9068_ATokenOfADisabledOrDeletedClientIsRefused/a_user's_token_at_/userinfo` (`rfc9068_access_token_test.go`) and `TestIntrospect_FollowsADisabledClient` (`token_introspection_test.go`); the console enable/disable toggle stays covered by `tests/admin-console/clients/settings.spec.ts`. | Bypassing `!client.Enabled` in `AccessToken` (`src/authserver/internal/liveness/liveness.go`) failed `TestRFC9068_ATokenOfADisabledOrDeletedClientIsRefused`. |
| `e2e/playwright/tests/rfc9068/access-token.spec.ts` | `the auth server refuses a client's access token at the admin API while the client is disabled` | Removed (`2.0 s → 0 s`; file deleted) | COVERED: held by `TestRFC9068_ATokenOfADisabledOrDeletedClientIsRefused/a_client's_token_at_the_admin_API` (`rfc9068_access_token_test.go`). | Same `!client.Enabled` bypass in `src/authserver/internal/liveness/liveness.go` failed `TestRFC9068_ATokenOfADisabledOrDeletedClientIsRefused`. |
| `e2e/playwright/tests/rfc9068/access-token.spec.ts` | `the auth server refuses a client's access token once another client takes the identifier a rename gave up` | Removed (`2.8 s → 0 s`; file deleted) | COVERED (`#710`): held by `TestClientRowBinding_AClientCredentialsTokenIsRefusedOnceAnOlderClientTakesItsIdentifier` and `TestClientRowBinding_AnImplicitFlowTokenIsRefusedOnceAnOlderClientTakesItsIdentifier` (`client_row_binding_test.go`); the console rename confirmation dialog and flow stay covered by `tests/admin-console/clients/settings.spec.ts`. | Bypassing `namesClientRow && clientRow != client.ID` in `AccessToken` (`src/authserver/internal/liveness/liveness.go`) failed `TestClientRowBinding_AnImplicitFlowTokenIsRefusedOnceAnOlderClientTakesItsIdentifier`. |
| `e2e/playwright/tests/rfc9449/metadata-and-introspection.spec.ts` | `discovery lists the proof algorithms at both addresses, and none or a symmetric one at neither (section 5.1)` | Removed (`0.02 s` (`22 ms`) `→ 0 s`; file deleted) | PARTIAL (Decision 4): exact 11-algorithm `dpop_signing_alg_values_supported` list (excluding `none` and `HS*`) is held by unit `TestWellKnownConfig_AdvertisesDPoPAlgorithms` (`handlers/handler_well_known_oidc_config_test.go`), while `TestDiscovery_TheRFC8414AddressServesTheOIDCDocument` (`discovery_rfc8414_test.go`) proves both well-known addresses serve the identical document through the started server. | Appending `"none"` to `DPoPSigningAlgValuesSupported` in `HandleWellKnownOIDCConfigGet` (`src/authserver/internal/handlers/handler_well_known_oidc_config.go`) failed unit `TestWellKnownConfig_AdvertisesDPoPAlgorithms`. |
| `e2e/playwright/tests/rfc9449/metadata-and-introspection.spec.ts` | `introspection answers a bound access token DPoP with its cnf, and a bearer token Bearer with none (section 6.2)` | Removed (`3.9 s → 0 s`; file deleted) | PARTIAL: extended `TestDPoPIntrospection_ABoundTokenIsAnsweredDPoPWithItsConfirmation` (`dpop_cors_and_introspection_test.go`) with subtests asserting that a `DPoP: not-a-proof` header sent to `/auth/introspect` is ignored (`200`, `no-store`, exact active members) and that an unlisted caller gets `{"active": false}` with no `cnf`, beside its bound (`DPoP` + `cnf.jkt`) and bearer (`Bearer`, no `cnf`) assertions. | Altering `answer.Confirmation.JWKThumbprint` and rejecting requests carrying a `DPoP` header in `handler_introspect.go` each failed `TestDPoPIntrospection_ABoundTokenIsAnsweredDPoPWithItsConfirmation`. |
| `e2e/playwright/tests/rfc9449/protected-resources.spec.ts` | `a bound token with the DPoP scheme and its proof is answered, once per proof (sections 7.1 and 11.1)` | Removed (`1.8 s → 0 s`; file deleted) | COVERED: held by `TestDPoPResources_ABoundTokenWithItsProofIsAnswered` and `TestDPoPResources_AReplayedProofIsRefused` (`dpop_resources_test.go`); accepting a proof naming the public HTTPS resource URL behind nginx stays in `tests/deployment/dpop-public-url.spec.ts`. | Bypassing `if !recorded` in `(*BearerToken).dpopProof` (`src/authserver/internal/middleware/middleware_bearer_token.go`) failed `TestDPoPResources_AReplayedProofIsRefused`. |
| `e2e/playwright/tests/rfc9449/protected-resources.spec.ts` | `a bound token sent as Bearer, a bearer token sent as DPoP and a proof for another token are refused (section 7.2)` | Narrowed & moved to `tests/deployment/dpop-public-url.spec.ts` (`1.9 s → 1.9 s`; file deleted) | PARTIAL + STACK: bound-as-Bearer, bearer-as-DPoP, wrong `ath`, wrong key, and stale-proof refusals are held by `TestDPoPResources_ABoundTokenSentAsBearerIsRefused`, `TestDPoPResources_ABearerTokenSentAsDPoPIsRefused`, and `TestDPoPResources_AProofForAnotherTokenOrByAnotherKeyIsRefused` (`dpop_resources_test.go`); the deployment-only `htu` check (refusing internal container/proxy URLs and accepting the public HTTPS `/userinfo` URL behind nginx) moved to `tests/deployment/dpop-public-url.spec.ts`. | Bypassing `scheme == schemeBearer && boundTo != ""`, `scheme == schemeDPoP && boundTo == ""`, and `AccessToken: tokenStr` in `src/authserver/internal/middleware/middleware_bearer_token.go` failed `TestDPoPResources_ABoundTokenSentAsBearerIsRefused`, `TestDPoPResources_ABearerTokenSentAsDPoPIsRefused`, and `TestDPoPResources_AProofForAnotherTokenOrByAnotherKeyIsRefused`. |
| `e2e/playwright/tests/rfc9449/protected-resources.spec.ts` | `a request with no credentials is told both schemes, Bearer first, with no error (section 7.2)` | Removed (`0.09 s` (`91 ms`) `→ 0 s`; file deleted) | COVERED: held by `TestBearerRFC6750_NoCredentialIsChallengedWithNoError` (`bearer_rfc6750_test.go`) and `TestDPoPResources_ARegisteredOriginReadsBothOfUserinfosChallenges` (`dpop_resources_test.go`, covering `/userinfo` and `/api/v1/account/profile`). | Truncating `dpop.SigningAlgorithms()` in `dpopChallenge` (`src/authserver/internal/middleware/bearer_challenge.go`) failed `TestDPoPResources_ARegisteredOriginReadsBothOfUserinfosChallenges`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `a proof without a nonce is answered use_dpop_nonce, and the retry with it is a bound token (section 8)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL (Decision 4): `use_dpop_nonce`, exact description, retry binding, fresh `DPoP-Nonce` on success, and no-header Bearer response are held by `TestDPoP_ClientCredentialsGrant` (`redeemWithDPoP`) and `TestDPoP_ARefusedProofAndARequestWithoutOne` (`token_dpop_test.go`); validating the success answer's minted nonce and refusing unminted nonces stay guarded by unit `TestNonces_RefuseWhatTheServerDidNotMint`, `TestNonces_MintAValueAProofCanCarry` (`dpop/nonce_test.go`), `TestTokenDPoP_AValidProofBindsTheAccessTokenOnEveryGrant` (`assertFreshNonce`), and `TestTokenDPoP_NoncesAcrossInstances` (`handlers/handler_token_dpop_test.go`). | Setting `NonceIsValid: nil` in `checkTokenProof` (`src/authserver/internal/handlers/token_dpop.go`) failed `TestDPoP_ClientCredentialsGrant`; returning `true` for unminted nonces in `(*Nonces).Accepts` (`dpop/nonce.go`) and `checkTokenProof` failed unit `TestNonces_RefuseWhatTheServerDidNotMint` and `TestTokenDPoP_NoncesAcrossInstances`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `the client credentials and password grants bind the access token to the proof's key (section 5)` | Removed (`3.9 s → 0 s`; file deleted) | COVERED: held by `TestDPoP_ClientCredentialsGrant` and `TestDPoP_PasswordGrant` (`token_dpop_test.go`). | Altering `claims["cnf"]` in `finishAccessToken` (`src/authserver/internal/issuance/claims.go`) failed both `TestDPoP_ClientCredentialsGrant` and `TestDPoP_PasswordGrant`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `the authorization code grant binds its access token, and a confidential client's refresh binds the new one to the refresh's own key (section 5)` | Removed (`2.3 s → 0 s`; file deleted) | COVERED: held by `TestDPoP_AuthorizationCodeGrantAndItsRefresh`, `TestDPoP_ARefusedProofAndARequestWithoutOne` (`token_dpop_test.go`), and `TestDPoP_AConfidentialClientsRefreshTokenStaysUnbound` (`token_dpop_refresh_binding_test.go`). | Same `claims["cnf"]` mutation in `finishAccessToken` (`src/authserver/internal/issuance/claims.go`) failed `TestDPoP_AuthorizationCodeGrantAndItsRefresh`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `a public client's refresh token is bound to its key: refused invalid_grant without a proof by it, and still the key holder's (section 5)` | Removed (`2.5 s → 0 s`; file deleted) | COVERED: held by `TestDPoP_APublicClientsRefreshTokenIsBoundToItsKey` (`token_dpop_refresh_binding_test.go`). | Bypassing `if client.IsPublic && dpopThumbprint != ""` in `refreshTokenBinding` (`src/authserver/internal/issuance/refresh_token_row.go`) failed `TestDPoP_APublicClientsRefreshTokenIsBoundToItsKey`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `htu names the public URL: a proof naming the internal URL, or another host, is invalid_dpop_proof (section 4.3)` | Moved to `tests/deployment/dpop-public-url.spec.ts` (`2.6 s → 2.6 s`; file deleted) | STACK: requires nginx with a public HTTPS address distinct from the internal container/proxy URLs; regrouped beside the resource `htu` test in `tests/deployment/dpop-public-url.spec.ts`. | Passing in `tests/deployment/dpop-public-url.spec.ts` on lane 2 (`2.6 s`). |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `a proof is accepted once: sent again, it is invalid_dpop_proof, and a request refused before minting leaves it unspent (section 11.1)` | Removed (`2.6 s → 0 s`; file deleted) | PARTIAL (Decision 4): replay refusal and unspent proof after client-authentication refusal are held by `TestDPoP_AReplayedProofIsRefused` and `TestDPoP_AProofRefusedAtItsGrantIsNotSpent` (`dpop_replay_test.go`); accepting a new proof reusing the same nonce stays guarded by unit `TestTokenDPoP_AProofAcceptedAtOneInstanceIsAReplayAtAnother` and `TestTokenDPoP_AProofCarryingAPreviousKeyNonceStaysSingleUseAcrossInstances` (`handlers/handler_token_dpop_replay_sqlite_test.go`). | Bypassing `if !recorded` in `recordTokenProof` (`src/authserver/internal/handlers/token_dpop.go`) failed `TestDPoP_AReplayedProofIsRefused`; keying `Proof.ReplayKey()` (`src/authserver/internal/dpop/dpop.go`) on `p.Nonce` instead of `p.JTI` failed unit `TestTokenDPoP_AProofAcceptedAtOneInstanceIsAReplayAtAnother`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `a client requiring DPoP is refused a token without a proof once it has authenticated, and answered with one (section 5.2)` | Removed (`8.2 s → 0 s`; file deleted) | COVERED: held by `TestDPoPRequirement_TheClientCredentialsGrant`, `TestDPoPRequirement_ThePasswordGrant`, `TestDPoPRequirement_TheAuthorizationCodeAndRefreshTokenGrants` (`token_dpop_requirement_test.go`), and `TestAPIClientDPoPPut_SavesAndAnswersTheSetting` (`api_clients_dpop_test.go`). | Bypassing `refuseWithoutRequiredProof` in `ValidateTokenRequest` (`src/authserver/internal/protocolvalidation/token_validator.go`) failed both `TestDPoPRequirement_TheClientCredentialsGrant` and `TestDPoPRequirement_ThePasswordGrant`. |
| `e2e/playwright/tests/rfc9449/token-endpoint.spec.ts` | `a code requested with dpop_jkt is redeemed only by that key: none or another is refused invalid_grant, and the code stays the key holder's (section 10)` | Removed (`2.9 s → 0 s`; file deleted) | COVERED: held by `TestDPoPJkt_IsCarriedThroughEveryStepToTheCode`, `TestDPoPJkt_ABoundCodeIsRedeemedOnlyByItsKey`, and `TestDPoPJkt_AuthorizationRequestRefusals` (`authorize_dpop_jkt_test.go`). | Bypassing `refuseCodeWithoutItsKey` in `validateAuthorizationCodeGrant` (`src/authserver/internal/protocolvalidation/token_grant_authorization_code.go`) failed `TestDPoPJkt_ABoundCodeIsRedeemedOnlyByItsKey`. |
| `e2e/playwright/tests/oauth/refresh-tokens.spec.ts` | `a refresh token already rotated is refused, and revokes the one that replaced it` | Removed (`2.4 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_Replay_ContainsFamily`, `TestToken_Refresh_Replay_ContainsROPCFamily` (`token_refresh_replay_test.go`), and `token_refresh_family_record_test.go`. | Skipping `t.containRefreshTokenFamily` in `IssueRefreshTokenGrant` (`src/authserver/internal/issuance/grant_refresh_token.go`) failed `TestToken_Refresh_Replay_ContainsFamily`. |
| `e2e/playwright/tests/oauth/refresh-tokens.spec.ts` | `a refresh token works only for the client it was issued to` | Removed (`3.3 s → 0 s`; file deleted) | COVERED: held by `TestToken_Refresh_WrongClient` (`token_refresh_test.go`) and `TestToken_Refresh_AccountStateReadAfterOwnership/untouched` (`token_account_state_test.go`). | Bypassing `if tokenClientID != client.ID` in `validateRefreshTokenGrant` (`src/authserver/internal/protocolvalidation/token_grant_refresh_token.go`) failed both `TestToken_Refresh_WrongClient` and `TestToken_Refresh_AccountStateReadAfterOwnership`. |
| `e2e/playwright/tests/oauth/keep-signed-in.spec.ts` | `3` browser-only Keep me signed in tests (accessible box name/note; ticked `__Host-authserver` expiry; unticked session cookie) | Moved to `tests/auth-pages/keep-signed-in.spec.ts` (`6.1 s → 5.6 s`; `unticked` skips reading `/admin/settings/sessions`) | STACK: browser-resolved checkbox accessible name/description and the browser's HTTPS `__Host-authserver` cookie jar (`expires` vs `-1`); moved into `tests/auth-pages/keep-signed-in.spec.ts`, and `unticked` no longer loads `/admin/settings/sessions` for an unused `idleTimeout`. | All `3` tests pass on lane 2 (`1.3 s`, `2.2 s`, `2.1 s`). |
| `e2e/playwright/tests/{rfc6749,rfc9700}/` (slices 7–9 survivors) | `8` surviving STACK tests (`transport.spec.ts`, `reverse-proxy.spec.ts`, `browser-protections.spec.ts`, `open-redirection.spec.ts`) | Moved to `tests/deployment/` and `tests/auth-pages/`; all 7 standard-named folders deleted | Decision 3 regrouping: HTTP redirect, TLS 1.2/1.3 vs 1.0/1.1, and HTTPS CORS preflight HSTS moved to `tests/deployment/transport.spec.ts` (`1.8 s`, `15 ms`, `1.2 s`); forwarded-address headers and nginx Basic/no-store moved to `tests/deployment/reverse-proxy.spec.ts` (`3.4 s`, `1.9 s`); sign-in framing/subresources and no-JS `form_post` moved to `tests/auth-pages/browser-protections.spec.ts` (`3.3 s`, `5.0 s`); admin console post-sign-in return moved to `tests/auth-pages/admin-console-return.spec.ts` (`1.2 s`). Removed unused protocol helpers from `lib/dpop.ts` (`authServerDPoPChallenge`, `setRequireDPoP`) and `lib/rfc6749.ts` (`expectInvalidClient`, `getAuthorize`, `expectRefusedOnPage`), corrected stale comments and docs (`e2e/README.md`, `docs/development/testing.md`, `.placido/e2e.sh`, `.placido/notes/fix.md`). | All `13` tests across `tests/deployment/` (`7`) and `tests/auth-pages/` (`6`), plus all `9` other specs importing `lib/dpop.ts` or `lib/rfc6749.ts`, passed on lane 2 (`0` failures, `0` reruns); `--list --reporter=json` reports `1,021` tests across `128` files (`0` protocol leftovers). |
| `e2e/playwright/tests/testapp/protect-an-api.spec.ts` (`e2e/testapp/test/dpop.test.mjs`) | `DPoP-bound tokens at the API` (`2 → 1` test) and the exact 10-algorithm DPoP challenge list | Merged & narrowed (`3.6 s → 1.9 s` for the group; whole file `8.9 s → 8.1 s`) | Agreement assumption on the API spec: moved the exact 10-algorithm DPoP challenge list (`ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519`) into `e2e/testapp/test/dpop.test.mjs` (replacing its `algorithms.join(" ")` self-check, `#1061` item 9), dropped the 8 per-case DPoP refusals (`bound as Bearer`, `missing proof`, `wrong URL`, `wrong method`, `wrong ath`, `another key`, `unbound as DPoP`, `replay`) that `dpop.test.mjs` holds one by one, and kept one accepted request (verifying both local `token_cnf` and `introspection` binding) and one refusal (`DPoP` with no proof → `401 invalid_dpop_proof`) through `/api/products`. The file's other four journeys (service client credentials, service no-scope/`openid`, API `401`/`403`/forged token, and API introspection after admin ends session) stay. | Dropping `"RS512"` from `algorithms` and breaking each of the 8 DPoP refusals one at a time in `e2e/testapp/src/lib/dpop.ts` (9 mutations) all failed `npm test` in `e2e/testapp/`; all `5` surviving tests in `protect-an-api.spec.ts` passed on lane 2 (`8.1 s` summed). |
| `e2e/playwright/tests/testapp/spa.spec.ts` | `the token endpoint lets the SPA's origin read its answers, and not an origin nobody registered` | Removed (`0.09 s` (`90 ms`) `→ 0 s`; `2 → 1` test, `2.6 s → 2.3 s`) | Pure HTTP `OPTIONS /auth/token` preflight with no browser or SPA page; held by `TestCORS_TheAnswersOnTheWire` (`cors_answers_test.go`), while real browser CORS from `testapp.spa.origin` stays in the surviving SPA journey and nginx CORS preflight headers stay in `tests/deployment/transport.spec.ts`. | Bypassing `!corsOriginAllowed` in `answerPreflight` (`src/authserver/internal/middleware/middleware_cors.go`) failed `TestCORS_TheAnswersOnTheWire`. |
| `e2e/playwright/tests/testapp/spa-dpop.spec.ts` | `the SPA with DPoP's client gets nothing from the token endpoint without a proof` | Removed (`1.1 s → 0 s`; `2 → 1` test, `3.7 s → 2.4 s`) | Stubbed the SPA page and posted `/auth/token` over HTTP; repeats `TestDPoPRequirement_TheAuthorizationCodeAndRefreshTokenGrants` (`token_dpop_requirement_test.go`), while the full browser SPA-with-DPoP journey stays. | Bypassing `refuseWithoutRequiredProof` in `ValidateTokenRequest` (`src/authserver/internal/protocolvalidation/token_validator.go`) failed `TestDPoPRequirement_TheAuthorizationCodeAndRefreshTokenGrants`. |
| `e2e/playwright/tests/testapp/legal-document-pages.spec.ts` | `a document's page shows the version in effect and every earlier one, with no sign-in`; `a draft is never public, and a retired document's pages are not found` | Removed (`4.1 s → 0 s`; file deleted, `2 → 0` tests) | Static server-rendered `/legal/<short-name>` HTML `GET`s with no test app or script; extended `TestLegalDocumentPages_TheCurrentVersionAndEveryEarlierOne` (`legal_document_pages_test.go`) to assert `<title>` and `aria-current="page"` beside `TestLegalDocumentPages_DraftsUnknownAndRetiredDocumentsAreNotFound`, while `/legal/<short-name>` stays opened in a real browser by `brand.spec.ts`, `account/legal-documents.spec.ts`, and `axe.system.ts`. | Dropping `aria-current="page"` in `src/authserver/web/template/legal_document.html` failed `TestLegalDocumentPages_TheCurrentVersionAndEveryEarlierOne`; bypassing `doc.IsRetired()` in `HandleLegalDocumentGet` (`src/authserver/internal/handlers/handler_legal_document.go`) failed `TestLegalDocumentPages_DraftsUnknownAndRetiredDocumentsAreNotFound`. |
| `e2e/playwright/tests/testapp/legal-acceptance.spec.ts` | `Decline answers the app access_denied…` (`3.2 s`), `a new version is asked again` (`3.7 s`), `a single sign-on is asked too, and prompt=none…` (`4.2 s`), `a retired document is asked of nobody…` (`4.7 s`), `an app added to a published document…` (`5.8 s`) | Merged & removed (`25.0 s → 4.7 s`; `6 → 1` test) | Kept one real-browser form test covering the `/auth/legal-acceptance` page end-to-end (`Decline` → `access_denied`, unticked `Accept` refusal with `#legal-acceptance-error` and `aria-invalid`, ticked `Accept` moving on, and subsequent skip); the five standalone lifecycle/protocol cases are held 1-for-1 by `legal_acceptance_test.go` (`TestLegalAcceptance_DeclineAnswersAccessDeniedKeepsTheSessionAndAsksAgain`, `TestLegalAcceptance_ANewVersionIsAskedAgain`, `TestLegalAcceptance_PromptNoneIsAnsweredInteractionRequiredUntilAccepted`, `TestLegalAcceptance_ARetiredDocumentIsAskedOfNobodyUntilItIsRestored`, `TestLegalAcceptance_ADocumentsAppsChangeWhoIsAskedWithNoNewVersion`). | Bypassing `doc.IsRetired() \|\| (!doc.AppliesToAllApps && !listed[doc.ID])` and `!accepted[doc.Current.ID]` in `src/authserver/internal/legaldocuments/in_effect.go` and returning `true` from `legalAcceptanceAccepted` (`src/authserver/internal/authflow/legal_acceptance_decide.go`) failed their named `TestLegalAcceptance_*` integration tests; the surviving browser test passed on lane 2 (`4.7 s`). |
| `e2e/playwright/tests/testapp/auth-server-pages.spec.ts` | `two-factor setup during a sign-in sends the user a notice that mentions the recovery codes` (`1.2 s`) | Removed (`1.2 s → 0 s`) | Held over real SMTP/Mailpit by `TestOTPCeremony_SettingUpAnAuthenticatorDuringTheSignInTellsTheUser` (`otp_notice_test.go`), and branded OTP setup email delivery in the browser suite stays covered by `tests/admin-console/clients/brand-steps.spec.ts`. | Skipping `notifier.Send(r, accountnotice.OTPEnabled, …)` in `sendOTPNotice` (`src/authserver/internal/handlers/handler_auth_otp.go`) failed `TestOTPCeremony_SettingUpAnAuthenticatorDuringTheSignInTellsTheUser`. |
| `e2e/playwright/tests/testapp/auth-server-pages.spec.ts` | `ending the session behind a waiting two-factor setup restarts at the password without enrolling an authenticator` (`1.7 s`, `#945`) | Removed (`1.7 s → 0 s`) | History read (`0bba5b37d`, PR `#983`): `#945` scenario 1 is held verbatim by `TestAuthOTPSetup_SessionEndedWhileWaitingRestartsAndEnrolsNothing` (`auth_otp_step_proof_test.go`), while admin session termination in the console UI stays in `tests/admin-console/users/`. | Bypassing `if reason != ""` in `evaluateStepProof` (`src/authserver/internal/authflow/step_proof.go`) failed `TestAuthOTPSetup_SessionEndedWhileWaitingRestartsAndEnrolsNothing`. |
| `e2e/playwright/tests/testapp/auth-server-pages.spec.ts` | `a sign-in pushed out by five newer ones says its request is no longer active, and the newer ones go on` (`1.6 s`, `#246`) | Removed (`1.6 s → 0 s`; `10 → 7` tests) | History read (`0288d41d1`, PR `#640`): 6th-sign-in eviction and exact refusal copy are held verbatim by `TestAuthorize_APageOfASignInPushedOutByFiveNewerIsRefusedAtItsNextStep` (`authorize_step_ceremony_test.go`), while the real two-tab test stays here and `"This request is no longer active"` in a browser stays in `tests/admin-console/clients/brand.spec.ts` and `tests/accessibility/axe.spec.ts`. | Raising `MaxHeldCeremonies` from `5` to `10` in `src/authserver/internal/ceremony/store.go` failed `TestAuthorize_APageOfASignInPushedOutByFiveNewerIsRefusedAtItsNextStep`. |
| `e2e/playwright/tests/testapp/sign-out.spec.ts` | `signing out with no ID token and no client_id signs out, but leaves the user on the auth server's page` (`1.6 s`); `signing out to a redirect URI that isn't a sign-out redirect URI signs out, but leaves the user on the auth server's page` (`1.6 s`) | Removed (`3.2 s → 0 s`) | No-`client_id` target refusal is held by unit `TestHandleLogoutPost/A_target_that_cannot_be_authorized_is_declined,_and_the_logout_still_happens/no_client_id,_so_nothing_can_confirm_the_target` (`handler_logout_test.go`, Decision 4) and non-sign-out redirect URI refusal (along with the signed-out page note on the wire) is held verbatim by `TestLogout_Hintless_UnregisteredTargetIsDeclinedButTheLogoutHappens/the_client's_own_authorization_redirect_uri` (`api_account_logout_request_test.go`). | Redirecting when `client == nil` and bypassing `if !registered` in `src/authserver/internal/handlers/handler_logout.go` failed unit `TestHandleLogoutPost` and integration `TestLogout_Hintless_UnregisteredTargetIsDeclinedButTheLogoutHappens`, respectively. |
| `e2e/playwright/tests/testapp/sign-out.spec.ts` | `signing out with the ID token revokes the app's refresh token from the session, and leaves another app's working` (`3.4 s`) | Removed (`3.4 s → 0 s`) | Used two custom `browserSignInClient`s without the test app; held verbatim by `TestLogout_WithIDTokenHint_OtherClientOnSession_RevokesTheDepartingClientsSessionBoundGrants` (`api_account_logout_request_test.go`). | Skipping `revokeSignOutGrants` in `EndClientPartTx` (`src/authserver/internal/revocation/revocation.go`) failed `TestLogout_WithIDTokenHint_OtherClientOnSession_RevokesTheDepartingClientsSessionBoundGrants`. |
| `e2e/playwright/tests/testapp/sign-out.spec.ts` | `a sign-in in progress survives a link from another site carrying someone else's ID token (#948)` (`3.4 s`) | Removed (`3.4 s → 0 s`; `11 → 7` tests, `22.0 s → 12.4 s`) | History read (`5affb2bac`, PR `#970`, `#948` decision 3): a top-level cross-site `<a href>` GET sends `SameSite=Lax` cookies like a normal GET and is held verbatim by `TestLogout_ConfirmedHint_BrowserWithSignInInProgress_LeavesSignInIntact/GET` (`logout_browser_session_test.go`), while the real-browser `SameSite=Lax` cross-site form POST test (`#948`) stays in `sign-out.spec.ts`. | Setting `clearBrowserSession := true` unconditionally in `src/authserver/internal/handlers/handler_logout.go` failed `TestLogout_ConfirmedHint_BrowserWithSignInInProgress_LeavesSignInIntact`. |
| `e2e/playwright/tests/accessibility/page-language.spec.ts` | `32` console `ui_locales` rows (`7.8 s`) + `the sign-in page is marked with the language of its catalog and its direction` (`7.3 s`) | Removed (`15.1 s → 0 s`; file deleted) | Pure `<html lang dir data-catalog-lang>` checks with no script or layout: held by `TestWithLocale_EnglishWinsOverGuessedLanguages` and `TestWithLocale_TagsResolveInOrderAndTheWholeListReachesTheMatcher` (`core/i18n/middleware_test.go`), every per-language `renderintegration` and `authserver/internal/render` test (`page_language_test.go`, `direction_test.go`), and the live 13-language translation walk (`tests/accessibility/translations.spec.ts`). | Dropping the trailing `language.English` preference in `(*bundle).localizerFor` (`src/core/i18n/i18n.go`) failed `TestWithLocale_EnglishWinsOverGuessedLanguages`. |
| `e2e/playwright/tests/accessibility/page-language.spec.ts` | `the phone country list on an English page asked for in Swedish names Germany in English` (`0.84 s`) | Removed (`0.84 s → 0 s`; file deleted) | Held verbatim by unit `TestReference_LabelsFollowTheCatalogLanguage` (`adminconsole/internal/render/reference_labels_test.go`, `sv-SE` → `"🇩🇪 - Germany (+49)"`) beside `account_render_test.go` and `values_direction_render_test.go`. | Reading `i18n.LocaleTag(ctx)` instead of `i18n.CatalogTag(ctx)` in `localizedRegionName` (`src/adminconsole/internal/render/reference_labels.go`) failed `TestReference_LabelsFollowTheCatalogLanguage` (`expected: "🇩🇪 - Germany (+49)", actual: "🇩🇪 - Tyskland (+49)"`). |
| `e2e/playwright/tests/accessibility/page-language.spec.ts` | `a user whose page language is pt-BR signs in through a client asking for Spanish` (`2.9 s`) | Removed (`2.9 s → 0 s`; file deleted, `35 → 0` tests, `18.9 s → 0 s`) | Held verbatim on the live started auth server by `TestPageLanguage_TheSignInFollowsTheChoiceFromThePasswordOn` (`/auth/pwd` in `es`, `/auth/consent` in `pt-BR`) and `TestPageLanguage_TheSignOutFollowsTheChoice` (`/auth/logout?ui_locales=es` in `pt-BR` → `Sessão encerrada`, `page_language_pages_test.go`), while saving `Page language` on a user's Profile tab in the console stays in `tests/admin-console/users/profile.spec.ts`. | Passing `""` instead of `user.PageLanguage` to `i18n.WithPageLanguage` in `PageLanguage` (`src/authserver/internal/middleware/middleware_page_language.go`) failed both `TestPageLanguage_TheSignInFollowsTheChoiceFromThePasswordOn/chosen_pt-BR` and `TestPageLanguage_TheSignOutFollowsTheChoice/chosen_pt-BR`. |
| `e2e/playwright/tests/accessibility/axe.spec.ts` | `10` duplicate state scans across `the pages reached with no session` (`5.8 s → 4.1 s`), `a user's account pages` (`49.5 s` / `31.4 s` after slice 4 `→ 30.8 s`), `the clients' pages` (`33.5 s` / `24.4 s → 21.7 s`), `the users' list, new and delete pages…` (`16.9 s → 11.1 s`), and `the settings pages and the audit log` (`42.2 s` / `29.0 s → 18.8 s`) | Deduplicated states (`17 → 17` tests; whole file `264.4 s` baseline / `193.6 s` after slice 4 `→ 178.3 s`) | Removed/merged duplicate scans of the same template and state while keeping every page and distinct DOM state scanned once in light and in dark: dropped `GET /auth/callback` 405 (exact same 16-line `sign_in_error.html` with `serverFault=false` as the POST state right before it), duplicate `.field-error` scans on `/account/change-password`, `/admin/users/new`, and `/admin/settings/branding/new` (`supportPhone`), duplicate `#recovery-codes` scan on `/account/otp` (already rendered when turning 2FA on, now explicitly asserted), `the users list, searched` (`#usersTable` + `Clear` already scanned by `the users list` and `a search finding no one`), `customCss` typed text (no DOM change), and `Custom, in Basic` (strict subset of `Custom, in Advanced`); merged the two saved client-settings states into one and merged each LTR/RTL brand-footer filled+refused pair into one state holding both valid (`de`) and refused (`pt-BR`) rows. History of `the pages reached with no session` (`4` failures in `#199 #246 #489 #550 #632`): `#246`, `#489`, `#550`, and `#632` all failed on 2026-10-23 after `#620` (`0e112c28d`) stopped issuing cookies to anonymous `/auth/session-ended` visitors and before PR `#639` (`2d4d8d408`) updated the test to sign in first; `#199` (2026-11-20) was a mass-failure 300 s VPS timeout (`0` non-mass failures since `2d4d8d408`). | All `17` tests pass on lane 2 (`178.3 s` summed, `0` reruns). Mutation: emptying the `Start again` link text in `src/adminconsole/web/template/sign_in_error.html` failed `the pages reached with no session` on lane 2 (`the console's sign-in error, light: link-name at a: Links must have discernible text`). |
| `e2e/playwright/tests/accessibility/axe.system.ts` | `branding, a new brand's name refused` and `an Account page's header with a short, wide logo in the name's place` | Deduplicated states (`6 → 6` tests; `32.0 s` baseline / `26.2 s` after slice 4 `→ 27.2 s`; `settings` `11.4 s → 9.8 s`, `header with logo` `6.5 s → 5.6 s`) | Dropped the serial `newBrandUrl` empty-name refusal scan (already scanned in `axe.spec.ts`) and the second `hideAppName` axe scan of `/account/profile` (identical DOM to the preceding state; keeps the 375 px and 1440 px `>= 24×24` bounding-box assertions). | All `6` tests pass on lane 2 (`27.2 s`, `0` reruns). |
| `e2e/playwright/tests/turnstile/challenge.system.ts` | `sign-in` and `forgot-password` `with the challenge off, the form loads nothing from Cloudflare` (`1.5 s`); `always-pass` + `always-block` + `each form draws the widget at the size that fits it` (`30.5 s`) | Removed `2` + merged `7 → 2` (`9 → 2` tests; `32.0 s → 19.6 s`, `-12.4 s` serial `system` wall time) | The two challenge-off checks repeat `TestSecurityHeaders_ThePagesAndTheirFilesCarryThePolicy` (`security_headers_test.go`) and `tests/auth-pages/browser-protections.spec.ts` (strict CSP and zero third-party requests on `/auth/pwd` and `/forgot-password`). Merged the `3` always-pass form submits with the `1280 px` flexible-size layout checks (plus all `3` forms at `320 px` compact) into one `always-pass` test (`16.0 s`), and the `3` always-block refusals into one `always-block` test (`3.6 s`), cutting `3` duplicate live Cloudflare widget solves and `5` Turnstile settings toggle cycles while keeping every browser assertion. | Bypassing `if !settings.TurnstileEnabled` in `WithWidget` (`src/authserver/internal/turnstile/turnstile.go`) failed `TestSecurityHeaders_ThePagesAndTheirFilesCarryThePolicy` on `Content-Security-Policy` (`https://challenges.cloudflare.com`); both surviving Turnstile tests pass on lane 2 (`19.6 s`, `0` reruns). |
| `e2e/playwright/tests/admin-console/clients/authentication.spec.ts` | Hand-crafted `neither` POST (`1.10 s`); `making a client public says Remember consent will be turned off` (`1.20 s`) | Removed `1` + merged `2 → 1` (`9 → 7` tests; `11.26 s → 9.55 s`) | The raw POST sending an invalid `clientType` repeats `TestHandleAuthenticationPost_RefusesAClientTypeThatIsNeither` (`adminclienthandlers/handler_admin_client_authentication_test.go`); folded the Remember-consent warning check into `a client switched to public loses its secret, and switched back gets a new one` (`1.60 s → 1.83 s`). | Accepting `"both"` in `case "confidential":` (`src/adminconsole/internal/handlers/adminclienthandlers/handler_admin_client_authentication.go`) failed unit `TestHandleAuthenticationPost_RefusesAClientTypeThatIsNeither`; all `7` surviving tests pass on lane 2 (`9.55 s`). |
| `e2e/playwright/tests/admin-console/clients/backchannel-logout.spec.ts` | `4`-case URI refusal loop (`1.60 s → 1.13 s`); `a public client is refused plain http, which a confidential one may use` (`1.50 s`) | Narrowed loop `4 → 1` + removed `1` (`5 → 4` tests; `7.53 s → 5.88 s`) | Kept one server refusal (`user:secret@`, proving credential redaction in the banner and typed value retained) and removed the remaining per-rule URI cases and public-client plain-HTTP check held by `TestAPIClientBackchannelLogoutPut_TheURIRules` (`api_client_backchannel_logout_test.go`). | Returning `true` in `BackchannelLogoutHTTPAllowed` (`src/authserver/internal/urlmatch/backchannel_logout_uri.go`) failed `TestAPIClientBackchannelLogoutPut_TheURIRules`; all `4` surviving tests pass on lane 2 (`5.88 s`). |
| `e2e/playwright/tests/admin-console/clients/brand.system.ts` | `a client that registers itself starts on the default brand, whatever its registration names` (`1.70 s`) | Removed `1` (`3 → 2` tests; `8.40 s → 6.88 s`, `-1.52 s` serial `system` wall time) | Pure DCR HTTP registration check with no browser page; held verbatim by `TestDCR_ABrandInTheRequestIsIgnored` (`dcr_test.go`). | Setting `BrandID` during DCR in `src/authserver/internal/handlers/handler_dynamic_client_registration.go` failed `TestDCR_ABrandInTheRequestIsIgnored`; both surviving tests pass on lane 2 (`6.88 s`). |
| `e2e/playwright/tests/admin-console/clients/flows-and-sign-in.spec.ts` | ROPC override (`2.10 s`), ROPC token liveness (`2.30 s`), implicit override (`3.10 s`), PKCE override off (`2.60 s`), and mandatory ACR level 2 / recovery codes shown once (`3.10 s`) | Removed `5` (`7 → 2` tests; `18.90 s → 5.80 s`) | Kept consent display with uploaded logo (`4.03 s`) and administrative-scopes confirm + grant (`1.77 s`). The five removed tests repeat `TestROPC_ClientOverrideDisabled`, `TestFlowLiveness_PasswordFlowClientAndGlobalSwitchWithRefreshInStep`, `TestImplicitFlow_ClientOverride_Enabled`, `TestAuthorize_ConfidentialClient_PKCEOff_WithoutCodeChallenge_Succeeds`, and `TestSetupRecoveryCodes_AreShownOnceBeforeTheSignInGoesOn` while the console toggle controls themselves stay covered in `oauth2-flows.spec.ts` and `settings.spec.ts`. | Bypassing client override fields in `src/authserver/internal/record/client.go` (ROPC, implicit, PKCE) and skipping `TakeRecoveryCodes` in `src/authserver/internal/authflow/recovery_codes_step.go` each failed their named integration tests; both surviving browser tests pass on lane 2 (`5.80 s`). |
| `e2e/playwright/tests/admin-console/clients/list-and-create.spec.ts` | `6`-case identifier refusal loop (`2.59 s`, `6 → 1`), `displayName` (`0.92 s`), and `a client created and deleted by hand leaves the list` (`0.68 s`) | Narrowed `6 → 1` + merged `1` + removed `1` (`13 → 6` tests; `8.18 s → 4.64 s`) | Kept one server refusal (`"has space"`) proving form rejection and field preservation while `TestIdentifierValidator_Validate` (`core/inputvalidation/identifier_validator_test.go`) holds every identifier rule; merged `displayName` into the client-credentials-only creation test (`0.99 s`); removed the duplicate create-and-delete test already covered by `delete.spec.ts` (`3.91 s`). | Changing `minLength = 3` to `1` in `src/core/inputvalidation/identifier_validator.go` failed unit `TestIdentifierValidator_Validate`; all `6` surviving tests pass on lane 2 (`4.64 s`). |
| `e2e/playwright/tests/admin-console/clients/logo.spec.ts` | `3` client-side `image-upload.js` refusal tests (`2.99 s`) | Merged `3 → 1` (`4 → 2` tests; `4.59 s → 3.09 s`) | `image-upload.js` has no Node unit test in `src/adminconsole/web/`, so all three browser-side checks (non-image MIME, corrupt PNG decode failure, >3 MB size rejection) stay exercised sequentially on one client/page (`1.31 s`), cutting two redundant client setups and page loads. | Both surviving tests pass on lane 2 (`3.09 s`). |
| `e2e/playwright/tests/admin-console/clients/redirect-uris-and-web-origins.spec.ts` | `4`-case redirect URI refusal loop (`1.70 s → 1.10 s`) and `3`-case sign-out redirect URI refusal loop (`1.70 s → 1.08 s`) | Narrowed loops `4 → 1` and `3 → 1` (`12 → 12` tests; `16.21 s → 15.05 s`) | Kept one server refusal per list (`alice:s3cr3t@`, verifying secret redaction in `#uriListStatus` and nothing saved) while `TestCheckRedirectURIRules` (`authserver/internal/urlmatch/redirect_uri_rules_test.go`) holds every URI rule; kept the expanded IPv6 verbatim save cited by slice 6. | Bypassing `!rfc3986.IsAbsoluteURI(uri)` in `src/authserver/internal/urlmatch/redirect_uri_rules.go` failed unit `TestCheckRedirectURIRules`; all `12` tests pass on lane 2 (`15.05 s`). |
| `e2e/playwright/tests/admin-console/clients/settings.spec.ts` | Privacy/terms URLs (`#1054`), `termsOfServiceUrl` `ftp://` refusal (`1.30 s`), rename dialog copy (`3.30 s`), disable+admin-scopes combined save (`1.10 s`), system-client disable (`1.10 s`), and Remember-consent cancel+confirm (`2.10 s + 2.30 s → 2.08 s`) | Narrowed `1` + removed `2` + merged `3` (`16 → 11` tests; `24.09 s → 17.26 s`) | Kept the console save/reload/empty journey and both consent link accessible names and `href`s (`3.12 s`) while leaving `target="_blank"` and partial-link combinations to `TestConsent_ClientDocumentLinks_ShownWheneverSet` (`consent_client_document_links_test.go`, `#1054`); dropped the second URL scheme refusal (`TestAPIClientUpdatePut_PrivacyPolicyAndTermsOfServiceURLValidation`) and combined-save repeat; merged rename refresh-token dialog copy into the rename test (`1.30 s`, grant revocation held by `TestAPIClientUpdatePut_Rename_RevokesTheClientsGrants`), merged system-client disable into the system-client check (`0.89 s`), and merged Remember-consent cancel + confirm into one test (`2.08 s`). | Dropping `target="_blank"` in `src/authserver/web/template/consent.html`, bypassing `validateOptionalClientURL` on `TermsOfServiceURL`, and returning `false` for `renamed` in `src/authserver/internal/handlers/apihandlers/handler_api_clients.go` each failed their named integration tests; all `11` surviving tests pass on lane 2 (`17.26 s`). |
| `e2e/playwright/tests/admin-console/clients/token-endpoint.spec.ts` | `3` client-credentials HTTP token-endpoint tests (`disabled client`, `flow off`, `wrong secret`) | Removed (`5.06 s → 0 s`; file deleted, `3 → 0` tests) | Pure `/auth/token` HTTP requests with no browser page; held by `TestToken_InvalidClient_OneShapeOverBothTransports` (`token_invalid_client_test.go`) and `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst` (`token_client_cred_test.go`). | Bypassing `!client.ClientCredentialsEnabled` (`src/authserver/internal/protocolvalidation/token_grant_client_credentials.go`) and `!client.Enabled` (`src/authserver/internal/clientauth/clientauth.go`) failed those two integration tests. |
| `e2e/playwright/tests/admin-console/clients/tokens.spec.ts` | Defaults-save duplicate (`1.50 s`), `pt-BR`/`ja` duration readouts (`2.20 s`), 2nd `pageshow` locale (`1.40 s`), foreign-script check (`1.00 s`), token-lifetime wire check (`2.60 s`), `"-5"` refusal (`1.30 s`), refused-save claim choices (`1.40 s`), `3` offline idle/max cases (`4.10 s`), and system-client no-DPoP (`0.90 s`) | Removed `10` + merged `2` (`17 → 5` tests; `26.41 s → 10.78 s`) | Kept live JS duration readout + defaults save (`1.34 s`), English `pageshow` readout restore (`1.82 s`), `"abc"` refusal keeping claim choices and clearing live readout (`2.38 s`), `Require DPoP` (`2.75 s`), and custom token-lifetime/claims console save (`2.49 s`). Non-English duration formatting, no-foreign-script guard, and system-client DPoP omission are held by unit `TestUtilsJS_Durations`, `TestJapanese_DurationHintsAndVerificationWait`, `TestTemplates_LoadNoScriptOrStylesheetFromAnotherOrigin`, and `TestRender_AdminClientTokens_TheAdminConsolesClientIsNotOfferedTheDPoPRequirement`; token lifetime and offline idle/max inheritance are held by `TestToken_ClientCred_TokenLifetime` and `TestAPIClientTokensPut_OfflineIdleTimeoutWithInheritedMaxLifetime`. | Mutating `formatDuration` (`src/adminconsole/web/static/utils.js`), `admin_clients_tokens.html` (system-client guard and foreign `<script>`), `client.TokenExpirationInSeconds` (`src/authserver/internal/issuance/claims.go`), and offline idle/max validation (`handler_api_clients.go`) all killed their named unit or integration tests; all `5` surviving tests pass on lane 2 (`10.78 s`). |
| `e2e/playwright/tests/admin-console/resources/list-and-create.spec.ts` | `7`-case identifier refusal loop (`7 → 1`) and `2`-case description refusal loop (`2 → 1`) | Narrowed loops (`13 → 6` tests; `6.22 s → 3.46 s`) | Kept one identifier refusal (`"has space"`) and one description refusal (`"<b>bold</b>"`) proving browser form rejection and value retention; `TestIdentifierValidator_Validate` and `TestAPIResourcesCreate_ValidationErrors` hold every individual rule. | Same `identifier_validator.go` mutation and bypassing `maxLengthDescription` in `src/authserver/internal/handlers/apihandlers/handler_api_resources.go` failed `TestIdentifierValidator_Validate` and `TestAPIResourcesCreate_ValidationErrors`; all `6` surviving tests pass on lane 2 (`3.46 s`). |
| `e2e/playwright/tests/admin-console/resources/permissions.spec.ts` | Duplicate `unsaved changes are lost on leaving the page` (`0.84 s`); `4`-case permission validation loop (`3.90 s`, `4 → 1`) | Removed `1` + narrowed `4 → 1` (`13 → 9` tests; `14.15 s → 10.93 s`) | Unsaved-changes loss is already asserted in the surviving Enter-key test; collapsed the 4-case validation loop into one test (`1.10 s`) proving one identifier refusal and one description refusal with `aria-describedby` and focus on one resource while `TestValidatePermissionPost_NamesTheRefusedField` (`adminresourcehandlers`) holds each rule. | Raising `maxLengthDescription = 100` to `200` in `src/adminconsole/internal/handlers/adminresourcehandlers/handler_admin_resource_permissions.go` failed unit `TestValidatePermissionPost_NamesTheRefusedField`; all `9` surviving tests pass on lane 2 (`10.93 s`). |
| `e2e/playwright/tests/admin-console/resources/permissions-in-tokens.spec.ts` | `aud`/ungranted (`2.80 s`), `permission added later` (`2.90 s`), and `3` lifecycle tests (rename, remove permission, delete resource: `8.90 s → 4.33 s`) | Removed `2` + merged `3 → 1` (`5 → 1` test; `14.60 s → 4.33 s`) | `aud` and ungranted scope filtering are held by `TestToken_ClientCred_SpecificScope` (`token_client_cred_test.go`), and granting a permission is already covered in the surviving merged test (`4.33 s`), which exercises rename-carries-grant, remove-permission-revokes-grant, and delete-resource-revokes-grant through the console on one resource/client. | Replacing `claims["aud"]` with `"wrong-aud"` in `src/authserver/internal/issuance/grant_client_credentials.go` failed `TestToken_ClientCred_SpecificScope`; the surviving merged test passes on lane 2 (`4.33 s`). |
| `e2e/playwright/tests/admin-console/resources/settings.spec.ts` | Duplicate-identifier refusal (`1.60 s`); description half of invalid identifier/description test (`1.30 s → 1.09 s`) | Removed `1` + narrowed `1` (`7 → 6` tests; `7.72 s → 5.60 s`) | The next test in the file already exercises `<script>` description refusal in the browser, and duplicate/validation rules are held by `TestAPIResourcesCreate_ValidationErrors` / `TestAPIResourceUpdatePut_*`; keeps `#1053`'s uncovered `adminresourcehandlers.HandleSettingsPost` path exercised. | All `6` surviving tests pass on lane 2 (`5.60 s`). |
| `e2e/playwright/tests/admin-console/resources/system-resource-guards.system.ts` | `3` system-resource API guard tests (cannot rename/delete `authserver` or remove built-in permissions) | Removed (`1.27 s → 0 s`; file deleted, `3 → 0` tests, `-1.27 s` serial `system` wall time) | Pure HTTP admin API calls with no browser page; held verbatim by `TestAPIResourceUpdatePut_SystemLevelResourceIdentifierChangeBlocked` (`api_resources_update_test.go`) and `TestAPIResourcePermissionsPut_EveryBuiltInIsProtected` (`api_permissions_update_test.go`). | Bypassing `IsSystemLevelResource()` in `handler_api_resources.go` and `requestEntry == nil` in `handler_api_permissions.go` failed those two integration tests. |
| `e2e/playwright/tests/admin-console/resources/users-and-groups-with-permission.spec.ts` | `a user who already holds the permission shows so in the search` (`3.70 s`) | Merged `2 → 1` (`7 → 6` tests; `18.12 s → 14.26 s`) | Merged the already-granted search-row check into `a permission is granted to a user found by search, listed, and removed` (`3.60 s → 4.12 s`), saving a full user/resource setup while keeping every browser assertion and `#1053`'s `admin_resources_users_with_permission_add.html` path. Kept `removing a user's permission can be cancelled` (`2.81 s`, `#910`/`#965` flake settled by PR `#993` / `2f14d859e`, `0` failures since). | All `6` surviving tests pass on lane 2 (`14.26 s`). |
| `e2e/playwright/tests/admin-console/groups/attributes.spec.ts` | `removing an attribute can be cancelled` (`1.20 s`); `4`-case attribute validation loop (`4 → 1`) | Merged `1` + narrowed `4 → 1` (`9 → 5` tests; `10.39 s → 6.29 s`) | Merged the cancel-removal confirmation dialog check into the add/edit/remove lifecycle test (`1.68 s`); collapsed the 4-case validation loop into one test (`1.37 s`) proving one key refusal and one value refusal on one group while `TestAPIGroupAttributeCreatePost_ValidationErrors` holds each rule. | Bypassing `maxLengthAttrValue` in `src/authserver/internal/handlers/apihandlers/handler_api_group_attributes.go` failed `TestAPIGroupAttributeCreatePost_ValidationErrors`; all `5` surviving tests pass on lane 2 (`6.29 s`). |
| `e2e/playwright/tests/admin-console/groups/groups-in-tokens.spec.ts` | `4` group/attribute claims & group-permission token tests | Removed (`19.80 s → 0 s`; file deleted, `4 → 0` tests) | Token claim inclusion (`groups`, `attributes`, per-token-type flags) and group-granted scope permissions are held by unit `TestClaimCharacterization_GroupsAndAttributesFollowThePerTokenTypeFlag`, `TestUserinfo_ClaimCharacterization` (`authserver/internal/userclaims`), and `TestUserHasScopePermission_GrantedViaGroupPermission` (`authserver/internal/permissions`), while the console switches and assignment pages stay covered in `groups/{list-and-create,settings,attributes,members,permissions}.spec.ts`. | Returning `true` in `includesGroup` (`src/authserver/internal/userclaims/userclaims.go`) and clearing `user.Groups` in `permission_checker.go` failed those unit tests. |
| `e2e/playwright/tests/admin-console/groups/list-and-create.spec.ts` | `6`-case identifier refusal loop + `a refused group keeps the include switches` (`7 → 1`); `2`-case description refusal loop (`2 → 1`) | Merged & narrowed (`12 → 5` tests; `5.58 s → 3.22 s`) | Collapsed identifier refusals and unchecked-switch preservation into one test (`"1abc"` keeping identifier, description, and switches) and description refusals into one (`"<b>bold</b>"`); `TestIdentifierValidator_Validate` and `TestHandleGroupCreatePost_ValidationErrors` hold every individual rule. | Same `identifier_validator.go` mutation and bypassing `maxLengthDescription` in `src/authserver/internal/handlers/apihandlers/handler_api_groups.go` failed `TestIdentifierValidator_Validate` and `TestHandleGroupCreatePost_ValidationErrors`; all `5` surviving tests pass on lane 2 (`3.22 s`). |
| `e2e/playwright/tests/admin-console/groups/settings.spec.ts` | `2`-case rename refusal loop (duplicate + invalid identifier) | Narrowed `2 → 1` (`4 → 4` tests; `5.70 s → 5.10 s`) | Kept the invalid-identifier refusal (`1.16 s`) exercising `#1053`'s `admingrouphandlers.HandleSettingsPost` refusal path while dropping the duplicate-identifier sub-case held by `TestHandleGroupCreatePost_ValidationErrors` / group settings API tests. | All `4` tests pass on lane 2 (`5.10 s`). |
| `e2e/playwright/tests/admin-console/legal-documents/list-and-create.spec.ts` | Russian transliteration (`0.26 s`), `4`-case short-name loop (`4 → 1`), and duplicate short name (`1.20 s`) | Removed `2` + narrowed `4 → 1` (`11 → 6` tests; `6.55 s → 3.57 s`) | Kept live keystroke suggestion, kind radio-group refusal, empty-title refusal, and one short-name refusal (`"Has Capitals"`, `0.44 s`) proving browser form rejection and value retention; Russian transliteration stays in Node unit `TestLegalDocumentNewJS_SuggestsTheShortName` (`adminconsole/web`), and every short-name shape and uniqueness rule stays in unit `TestLegalDocumentCreate_Refusals` (`apihandlers`) and integration `TestAPILegalDocuments_ShortNamesAreUniqueAndWellFormed`. | Mutating Cyrillic `а` in `src/adminconsole/web/static/pages/legal-document-new.js` failed `TestLegalDocumentNewJS_SuggestsTheShortName`; widening `legalDocumentShortNameRe` in `handler_api_legal_documents.go` failed `TestLegalDocumentCreate_Refusals`; all `6` surviving tests pass on lane 2 (`3.57 s`). |
| `e2e/playwright/tests/admin-console/account/delete-account.spec.ts` | Password-deletion copy/Cancel (`1.80 s`) and wrong-password refusal (`1.90 s`) | Merged `3 → 1` (`5 → 3` tests; `75.10 s` baseline / `10.30 s` after slice 4 `→ 7.70 s`) | Merged page-copy, Cancel-dialog, and wrong-password form-refusal checks into the password-deletion journey (`2.30 s`) on one user, keeping every browser assertion and both 2FA deletion tests (`2.10 s`, `3.30 s`). | All `3` surviving tests pass on lane 2 (`7.70 s`). |
| `e2e/playwright/tests/admin-console/account/password-and-otp.spec.ts` | Password notice (`1.30 s`), 72-byte bcrypt (`2.00 s`), 15-space password (`2.10 s`, `#719`), OTP setup/off notices (`14.80 s`), Copy key (`1.10 s`), OTP replay (`44.0 s` / `21.9 s` after slice 4), next-step clock-ahead (`13.10 s`, `#142`/`#950`), and 11th credential change (`11.90 s`, `#724`) | Removed `7` + merged `1` (`13 → 5` tests; `123.30 s` baseline / `50.70 s` after slice 4 `→ 13.80 s`) | Merged `Copy key` clipboard test into the enrolment/sign-in/disable journey (`3.50 s`); kept password-change form rules, `/auth/otp` missing/wrong refusal, shared wrong-password inline 429 on both forms (`3.10 s`), and two-tab stale-enrolment test (`2.00 s`). Removed server-side notice, bcrypt, whitespace, replay, clock-ahead, and 10/hour-budget checks held verbatim by `TestAPIAccountPasswordPut_TellsTheUser`, `TestAPIUserPasswordPut_AtBcryptsBound`, `TestWhitespacePassword_AccountPasswordAndEmailChanges`, `TestAPIAccountOTPPut_TellsTheUserTwoFactorWasSetUpAndTurnedOff`, `TestAuthOTP_ReplayedCodeIsRefused`, `TestAPIAccountOTPPut_Enable_ANextStepCodeIsRefusedAsAClockRunningAhead`, `TestAuthOTP_ANextStepCodeAtSignInIsRefusedAsAWrongCode`, and unit `TestLimitAccountCredentialChange_PerSubject`. | Skipping notices in `handler_api_account_password.go` and `handler_api_account_otp.go`, bypassing `MaxPasswordBytes` in `passwordhash.go`, trimming `CurrentPassword` in `handler_api_account_password.go`, bypassing `!consumed` in `otpcredential.go`, setting `futureSteps = 1` in `otp/verifier.go`, and raising `account_credential_change` to `20` in `middleware_ratelimiter.go` each failed their named tests; all `5` surviving tests pass on lane 2 (`13.80 s`). |
| `e2e/playwright/tests/admin-console/account/password-visibility.spec.ts` | `4` `Change password` toggle/reset tests (`4.70 s`) + `2` button-naming sweeps across account/admin forms (`31.10 s` baseline / `3.50 s` after slice 4) | Merged `4 → 1` + removed `2` (`6 → 1` test; `35.80 s` baseline / `8.50 s` after slice 4 `→ 2.10 s`) | Merged Enter/Space toggle, pointer selection/caret preservation, `pageshow` reset, and held-POST form-submit reset into one browser test (`2.10 s`) on `/account/change-password`; removed per-page Show-button naming sweeps held across every console template by unit `TestTemplates_EveryPasswordFieldHasItsShowHideButton` and `TestLayouts_LoadTheScriptThatRegistersPasswordToggles` (`adminconsole/web`). | Dropping `data-password-toggle` in `src/adminconsole/web/template/account_otp.html` failed `TestTemplates_EveryPasswordFieldHasItsShowHideButton`; the surviving browser test passes on lane 2 (`2.10 s`). |
| `e2e/playwright/tests/admin-console/account/profile-and-contact.spec.ts` | Refused date of birth (`1.60 s`), Portuguese wait duration (`1.20 s`), input purposes (`1.30 s`), and focused-fill + typed-country tests (`2.40 s`) | Removed `2` + merged `2` (`16 → 12` tests; `24.80 s → 24.70 s`) | Merged refused date of birth into the profile edit test (`2.80 s`) and merged the focused country fill and typed country/code Tab tests into one `/account/address` test (`1.80 s`); removed Portuguese duration and `autocomplete`/`autocorrect` sweeps held by `TestUtilsJS_Durations`, `TestRender_ScriptFilledSentences`, `TestRender_AccountPagesDeclareTheirInputPurposes`, and `TestUtilsJS_SearchableFieldTurnsOffCorrection`. Kept `a filled country code or name is saved, and a fill naming no country keeps the one stored` (`2.50 s`; `#668` gate log confirmed its sole flake was a 60 s shared-VPS teardown timeout in `deleteUser` after the test body passed, with `0` failures since). | Breaking `durationLanguage()` in `src/adminconsole/web/static/utils.js` and `autocomplete="tel-country-code"` in `account_phone.html` failed `TestUtilsJS_Durations` and `TestRender_AccountPagesDeclareTheirInputPurposes`; all `12` surviving tests pass on lane 2 (`24.70 s`). |
| `e2e/playwright/tests/admin-console/account/recovery-codes.spec.ts` | `a recovery-code sign-in sends the user a notice with the codes left, and a new set sends another` (`2.10 s`) | Removed `1` (`4 → 3` tests; `9.60 s → 8.80 s`) | Held verbatim over real SMTP/Mailpit by `TestRecoveryCode_SigningInTellsTheUserHowManyCodesAreLeft` and `TestAPIAccountRecoveryCodesPost_TellsTheUserANewSetWasMade` (`recovery_code_notice_test.go`). | Skipping `notifier.Send(r, accountnotice.RecoveryCodesReplaced, …)` in `handler_api_account_recovery_codes.go` failed `TestAPIAccountRecoveryCodesPost_TellsTheUserANewSetWasMade`; all `3` surviving tests pass on lane 2 (`8.80 s`). |
| `e2e/playwright/tests/admin-console/account/sessions-applications-picture.spec.ts` | `cancelling the end of the current session` (`1.10 s`) and `cancelling the crop saves nothing` (`1.10 s`) | Merged `2` (`7 → 5` tests; `12.20 s → 12.30 s`) | Merged Cancel-current-session into the end-current-session test (`1.60 s`) and Cancel-crop into the picture upload/delete test (`1.80 s`), keeping every browser dialog, reload, and status check on fewer user sign-ins. | All `5` surviving tests pass on lane 2 (`12.30 s`). |
| `e2e/playwright/tests/admin-console/users/attributes.spec.ts` | `4`-case attribute validation loop (`4 → 1`) and `user attributes reach the attributes claim…` (`4.30 s`) | Narrowed `4 → 1` + removed `1` (`7 → 3` tests; `12.40 s → 4.80 s`) | Collapsed the 4-case validation loop into one test (`1.40 s`) checking one key refusal (`"not valid"`) and one value refusal (`"<i>x</i>"`) while `TestAPIUserAttributeCreatePost_ValidationErrors` and `TestAPIUserAttribute_AngleBracketsRejected` hold each rule; removed the token-claim repeat held by `TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope` and unit `TestAttributeClaims_GroupPassWinsACollision`. | Raising `maxLengthAttrValue` in `handler_api_users_attributes.go` failed `TestAPIUserAttributeCreatePost_ValidationErrors`; skipping group attributes in `userclaims.go` failed both `TestClaimCharacterization_GroupsAndAttributesFollowThePerTokenTypeFlag` and `TestAttributeClaims_GroupPassWinsACollision`; all `3` surviving tests pass on lane 2 (`4.80 s`). |
| `e2e/playwright/tests/admin-console/users/authentication.spec.ts` | Policy refusal (`2.10 s`), admin password notice (`1.10 s`), admin OTP-off notice (`1.90 s`), and admin OTP-off recovery codes refused (`3.60 s`) | Merged `1` + removed `3` (`7 → 3` tests; `16.50 s → 8.10 s`) | Merged the under-policy password refusal into the set-password test (`2.50 s`); removed admin notice and recovery-code-clearing repeats held verbatim by `TestAPIUserPasswordPut_TellsTheUserAnAdministratorChangedIt`, `TestAPIUserOTPPut_TellsTheUserAnAdministratorTurnedItOff`, and `TestAPIUserOTPPut_DisableSuccess`. | Skipping `PasswordChangedByAdministrator` and `OTPDisabledByAdministrator` notices in `handler_api_users_crud.go` and skipping `DeleteUserRecoveryCodes` in `otpcredential.go` each failed their named integration tests; all `3` surviving tests pass on lane 2 (`8.10 s`). |
| `e2e/playwright/tests/admin-console/users/details.spec.ts` | `disabling asks first, and Cancel leaves the user enabled` (`1.00 s`) | Merged `2 → 1` (`2 → 1` test; `4.80 s → 4.10 s`) | Merged the Cancel-disable confirmation dialog check into the disable/re-enable test (`4.10 s`) on one user, keeping every browser assertion. | Surviving test passes on lane 2 (`4.10 s`). |
| `e2e/playwright/tests/admin-console/users/email-phone-address.spec.ts` | Empty/duplicate email (`2.70 s`), E.164 too-long phone (`2.30 s`), phone removal (`1.50 s`), `3`-case phone refusal loop (`3 → 1`), and `2`-case address refusal loop (`2 → 1`) | Removed `3` + narrowed `3 → 1` + merged `2` (`14 → 7` tests; `23.20 s → 13.40 s`) | Kept one malformed-email refusal (`1.00 s`), one letters-in-phone refusal with heading/title/13-tab checks (`1.40 s`), merged phone removal into the phone save/claims test (`2.90 s`), and merged field-level postal-code refusal + form-level angle-brackets refusal into one address refusal test (`1.40 s`). Dropped empty/duplicate email, E.164 truncation, and missing-country/number rules held by `TestAPIUserEmailPut_{Invalid,Duplicate}Email`, `TestToken_PhoneNumber_IsE164AfterAnAdminAPISave`, and `TestValidatePhone`. | Bypassing `!e164Shape.MatchString` in `userclaims.go` and `len(input.PhoneNumber) == 0` in `phone_validator.go` failed `TestToken_PhoneNumber_IsE164AfterAnAdminAPISave` and `TestValidatePhone`; all `7` surviving tests pass on lane 2 (`13.40 s`). |
| `e2e/playwright/tests/admin-console/users/list-and-create.spec.ts` | 92-char address (`1.90 s`, `#632`), empty search (`0.22 s`), `6`-case new-user validation loop (`6 → 1`), and duplicate email (`1.20 s`) | Removed `3` + narrowed `6 → 1` (`14 → 6` tests; `16.99 s → 10.94 s`) | Kept one new-user refusal (`password` under 15 chars, `0.55 s`) preserving typed fields and `#password-rules`; empty-search copy is already asserted at the end of the user-creation test (`2.10 s`), and the 92-char email, email/name/password validation rules, and duplicate-email check stay in `TestAPIUserCreatePost_{AddressLengths,ValidationErrors,DuplicateEmail}` and `core/emailaddress` (`TestCheckLength`). | Lowering `MaxLength` from `254` to `60` in `src/core/emailaddress/email_address.go` failed `TestCheckLength`; all `6` surviving tests pass on lane 2 (`10.94 s`). |
| `e2e/playwright/tests/admin-console/users/permissions-and-groups.spec.ts` | `Grant with no permission chosen` (`0.94 s`) and `Add to group with no group chosen` (`0.88 s`) | Merged `2` (`8 → 6` tests; `17.62 s → 16.00 s`) | Merged empty-selection field refusal (`aria-describedby` + focus) with duplicate-selection refusal on each tab (`2.50 s` permissions, `1.70 s` groups), keeping every browser assertion on fewer user setups. | All `6` surviving tests pass on lane 2 (`16.00 s`). |
| `e2e/playwright/tests/admin-console/users/picture-and-delete.spec.ts` | `a file that is not an image is refused` (`0.86 s`) and empty-email delete refusal (`1.10 s`) | Merged `1` + narrowed `2 → 1` (`6 → 4` tests; `10.26 s → 8.30 s`) | Merged non-image refusal into the crop/delete-Cancel test (`1.40 s`, preserving full `#1053` `admin_users_picture.html` coverage); kept wrong-email delete refusal (`1.10 s`) while empty-email refusal stays in unit `TestHandleDeletePost_RefusesAnEmailThatIsNotTheUsers` (`adminuserhandlers`). | Bypassing `!strings.EqualFold(typed, user.Email)` in `handler_admin_user_delete.go` failed `TestHandleDeletePost_RefusesAnEmailThatIsNotTheUsers`; all `4` surviving tests pass on lane 2 (`8.30 s`). |
| `e2e/playwright/tests/admin-console/users/profile.spec.ts` | One-char names (`2.60 s`), combining marks/NFC (`2.50 s`, `#669`), free-text nickname (`2.50 s`, `#632`), `8`-case validation loop (`8 → 1`), and taken username (`2.20 s`) | Removed `4` + narrowed `8 → 1` (`15 → 4` tests; `28.00 s → 7.20 s`) | Kept full profile save/claims (`2.70 s`), Page language (`1.70 s`, cited by slice 13), one refusal (`username: "1abc"`, `1.30 s`), and refused date of birth over a stored one (`1.50 s`). Dropped character-set, combining-mark, free-text nickname, taken-username, and field-rule repeats held verbatim by `TestAPIUserProfilePut_{NamesWithMarksRoundTripInOneSpelling,NicknameFreeTextStoredVerbatim,NicknameAngleBracketsAndLineBreaksRefused}` and `accountvalidation/profile_validator_test.go`. | Bypassing `nameStacksMarks` and `ErrCodeProfileUsernameTaken` in `src/authserver/internal/accountvalidation/profile_validator.go` failed `TestValidateName_Rejected` and `TestValidateProfile_UsernameTakenByAnotherUser`; all `4` surviving tests pass on lane 2 (`7.20 s`). |
| `e2e/playwright/tests/admin-console/users/setup-email-not-sent.system.ts` | `2`-case `emailVerified` serial `system` loop (`2 → 1`) | Narrowed `2 → 1` (`2 → 1` test; `2.00 s → 1.20 s`, `-0.80 s` serial `system` wall time) | Kept the verified-address end-to-end relay-failure test (`1.20 s`, asserting `#setupEmailNotSent` with both sentences and shown once on reload); the `emailVerified: false` template branch stays guarded by `TestRender_AdminUserDetailsWarnsOfASetupEmailNotSent` (`adminconsole/internal/renderintegration`). | Dropping `{{ if .user.EmailVerified }}` in `src/adminconsole/web/template/admin_users_details.html` failed `TestRender_AdminUserDetailsWarnsOfASetupEmailNotSent`; the surviving serial test passes on lane 2 (`1.20 s`). |

- **Reviewed with nothing to change (slice 3):** the `78` surviving light-scheme translation walk tests (`65` in `tests/accessibility/translations.spec.ts`, `13` in `tests/accessibility/translations.system.ts`), the `4` CJK phone-width line-break tests in `tests/accessibility/translations.spec.ts` (`1.7 s → 1.8 s`), and `e2e/playwright/lib/translations.ts` (the 13-language table and `fitsIn`).
- **Reviewed with nothing to change (slice 4):** no test was removed across the 13 costly tests (`525.3 s → 152.9 s`, `-372.4 s` / `-70.9%`, including `-75.9 s` of serial `system` wall time across `safe-mode-switch.system.ts` and `refresh.system.ts`); the other specs importing `lib/totp.ts`, `lib/mailpit.ts`, or `lib/axe.ts` were run untouched on lane 2 (`212` `.spec.ts` tests + `68` `.system.ts` tests, `0` failures, `0` reruns) to verify the helper changes.
- **Reviewed with nothing to change (slice 5):** none in `tests/rfc6749/authorization-request.spec.ts` or `tests/rfc6749/authorization-response.spec.ts` — all `17` tests (`35.9 s → 0 s`; `1,181 → 1,164` listed tests) were removed and both files deleted; no browser test survived in either file.
- **Reviewed with nothing to change (slice 6):** none in `tests/rfc6749/redirect-uri.spec.ts`, `implicit-grant.spec.ts`, `scope.spec.ts`, or `client-impersonation.spec.ts` — all `19` tests (`49.5 s → 0 s`; `1,164 → 1,145` listed tests across `151` files) were removed and all four files deleted; no browser test survived in any of the four files.
- **Reviewed with nothing to change (slice 7):** the two STACK tests in `tests/rfc6749/transport.spec.ts` (`over plain HTTP the endpoints only redirect to HTTPS, and nothing is issued`, `1.7 s → 1.5 s`; `TLS 1.2 and 1.3 are accepted, TLS 1.0 and 1.1 refused (RFC 8996)`, `0.013 s → 0.015 s`), kept in place for slice 11 to regroup alongside the merged nginx proxy test (`46 → 3` tests across the seven files, `171.4 s → 3.0 s`, `1,145 → 1,102` listed tests across `145` files; `authorization-code-grant.spec.ts`, `token-endpoint.spec.ts`, `client-credentials-grant.spec.ts`, `password-grant.spec.ts`, `refresh-token.spec.ts`, and `token-integrity.spec.ts` deleted).
- **Reviewed with nothing to change (slice 8):** the one STACK test in `tests/rfc9700/open-redirection.spec.ts` (`the admin console, a client itself, returns a user only to its own pages after sign-in (section 4.11.1)`, `1.1 s → 0.9 s` (`853 ms`) on lane 2; historical `#651` and `#669` failures on 2026-10-23/24 were `429` on `/auth/authorize` before commit `400dcfe97` turned off the rate limiter in the main e2e suite, with `0` failures since), kept in place for slice 11 to regroup (`21 → 1` tests across the six files, `47.4 s → 0.9 s`, `1,102 → 1,082` listed tests across `140` files; `redirect-uri.spec.ts`, `pkce.spec.ts`, `mix-up.spec.ts`, `injection.spec.ts`, and `metadata.spec.ts` deleted).
- **Reviewed with nothing to change (slice 9):** the three STACK tests in `tests/rfc9700/browser-protections.spec.ts` (`every page of the sign-in, its error pages included, refuses framing and loads nothing from another site (sections 4.16, 4.2.4)`, `3.3 s → 12.5 s`; `a CORS preflight to the token endpoint carries Strict-Transport-Security and the baseline security headers over HTTPS, granted or refused (RFC 6797 section 7.1, #715)`, `1.1 s → 1.0 s`; `without JavaScript, the form_post page says it is returning the user, and Continue posts the response to the redirect URI (section 4.2.4)`, `4.7 s → 4.4 s`) and the one STACK test in `tests/rfc9700/reverse-proxy.spec.ts` (`an address the client writes in a forwarding header is not taken as its own (section 4.13)`, `3.0 s → 2.7 s`), all four passing on lane 2 (`13.3 s` wall / `20.6 s` summed) and kept in place for slice 11 to regroup (`21 → 4` tests across the six files, `93.0 s → 20.6 s`, `1,082 → 1,065` listed tests across `136` files; `credential-redirects.spec.ts`, `password-grant.spec.ts`, `privilege-restriction.spec.ts`, and `refresh-token.spec.ts` deleted).
- **Reviewed with nothing to change (slice 10):** none across `tests/rfc6749/client-registration.system.ts`, `tests/rfc9700/client-registration.system.ts`, `tests/rfc7009/revocation.spec.ts`, `tests/rfc7662/introspection.spec.ts`, or `tests/rfc9068/access-token.spec.ts` — all `31` tests (`52.9 s → 0 s`, including `15.5 s` of serial `system` wall time; `1,065 → 1,034` listed tests across `136 → 131` files) were removed and all five files (plus the empty `rfc7009/`, `rfc7662/`, and `rfc9068/` directories) deleted; no browser test survived in any of the five files, and the console tab checks overlapped by registration, introspection, and access-token specs stay in `tests/admin-console/clients/{settings,backchannel-logout,introspection}.spec.ts`.
- **Reviewed with nothing to change (slice 11):** the `5` surviving tests of slice 11's `18` (`tests/rfc9449/` + `tests/oauth/`: `47.1 s → 10.1 s`, `18 → 5` tests) and the `8` surviving STACK tests from slices 7–9 — all `13` regrouped into `tests/deployment/` (`7` tests in `transport.spec.ts`, `reverse-proxy.spec.ts`, `dpop-public-url.spec.ts`, `12.8 s` summed) and `tests/auth-pages/` (`6` tests in `browser-protections.spec.ts`, `keep-signed-in.spec.ts`, `admin-console-return.spec.ts`, `15.1 s` summed), with all seven standard-named folders deleted (`1,034 → 1,021` listed tests across `131 → 128` files; `0` protocol leftovers); the `9` other specs importing `lib/dpop.ts` or `lib/rfc6749.ts` were run untouched on lane 2 (`0` failures) to verify helper cleanup.
- **Reviewed with nothing to change (slice 12):** `tests/testapp/authorize-parameters.spec.ts` (`9` tests, `65.9 s` baseline → `19.0 s` after slice 4; history of its three repeatedly failing tests verified resolved — `#462`/`#520`/`#644`/`#651` were pre-split `/auth/authorize` `429`s before the main e2e suite disabled the rate limiter, `#784` and `#817` were back-channel logout races fixed by switching both `id_token_hint` tests to `testapp.web3` in `ab9821cd7` and `bff713292`, and `#199` was a transient VPS SSH tunnel outage, with `0` code or test failures since), `tests/testapp/backchannel-logout.spec.ts` (`5` tests, `8.4 s`), `tests/testapp/single-sign-on.spec.ts` (`4` tests, `7.1 s`), `tests/testapp/web-sign-in.spec.ts` (`3` Chromium tests + `1` each in Firefox and WebKit, `5.2 s` Chromium), `tests/testapp/offline-access.spec.ts` (`1` test, `2.0 s`), and the `22` surviving tests across the six edited specs (`tests/testapp/` `61 → 44` Chromium tests across `12 → 11` files; the seven edited/deleted specs went `39 → 22` tests, `78.4 s → 46.4 s` summed / `8.6 s` wall on lane 2 with `0` failures and `0` reruns; whole suite `1,021 → 1,004` listed tests across `128 → 127` files).
- **Reviewed with nothing to change (slice 13):** the two self-test files needing no environment (`tests/accessibility/direction-checks.spec.ts`, `3` tests, `0.57 s`; `tests/csp-violations.spec.ts`, `12` tests, `1.63 s`), `tests/admin.setup.ts` (`1` setup test, `1.60 s`), `tests/accessibility/focus-not-obscured.spec.ts` (`6` tests × `3` engines, `3.42 s` Chromium / `4.58 s` Firefox / `5.73 s` WebKit; engine scroll-padding behavior and Decision 1's 52-test engine roster), `tests/accessibility/right-to-left-components.spec.ts` (`6` tests × `3` engines, `10.53 s` Chromium / `13.10 s` Firefox / `15.80 s` WebKit; engine RTL layout and Decision 1's 52-test engine roster), `tests/accessibility/keyboard.spec.ts` (`7` tests, `10.85 s`), `tests/accessibility/keyboard.system.ts` (`1` test, `1.30 s`), `tests/accessibility/responsive.spec.ts` (`16` tests, `32.32 s`), and `tests/accessibility/themes.spec.ts` (`8` tests, `28.20 s` baseline / `26.4 s` after slice 4); `translations.spec.ts` and `translations.system.ts` were reviewed in slice 3. Across slice 13's four changed/deleted specs (`axe.spec.ts`, `axe.system.ts`, `page-language.spec.ts`, `turnstile/challenge.system.ts`): `67 → 25` tests, `347.3 s` baseline (`270.7 s` after slice 4) `→ 225.1 s` summed (`64 s` wall on lane 2, `0` failures, `0` reruns; whole suite `1,004 → 962` listed tests across `127 → 126` files).
- **Reviewed with nothing to change (slice 14):** `13` console spec files (`39` tests, `84.84 s` baseline) where every test checks browser behavior, dialog/focus state, or `#1053`'s low-coverage console handler/template paths: `clients/brand-steps.spec.ts` (`1` test, `8.10 s`), `clients/brand.spec.ts` (`5`, `17.63 s`), `clients/delete.spec.ts` (`3`, `3.91 s`), `clients/introspection.spec.ts` (`3`, `7.00 s`), `clients/oauth2-flows.spec.ts` (`4`, `4.69 s`), `clients/permissions.spec.ts` (`5`, `6.56 s`), `clients/recover-redirect-uris.system.ts` (`1`, `1.70 s`), `clients/registered-method.system.ts` (`1`, `2.10 s`), `clients/user-sessions.spec.ts` (`3`, `3.81 s`), `resources/delete.spec.ts` (`2`, `2.21 s`), `groups/delete.spec.ts` (`1`, `3.00 s`), `groups/members.spec.ts` (`5`, `12.60 s`), and `groups/permissions.spec.ts` (`5`, `11.53 s`). History of `removing a user's permission can be cancelled` (`resources/users-and-groups-with-permission.spec.ts`, flaky once in `#910`): fixed by PR `#993` (`2f14d859e`, `#965`), which added `toHaveURL` and `waitForLoadState()` waits before clicking deferred `row-actions.js` controls, with `0` failures since. Across slice 14's `20` changed/deleted specs (`3` files deleted): `166 → 93` tests, `234.17 s → 132.11 s` summed (`23.0 s` wall on lane 2, `0` failures, `0` reruns; `-2.79 s` serial `system` wall time across `brand.system.ts` and `system-resource-guards.system.ts`). Slice 14 total: `205 → 132` tests across `33 → 30` files; whole suite `962 → 889` listed tests across `126 → 123` unique files.
- **Reviewed with nothing to change (slice 15):** `10` console spec files (`30` tests, `75.23 s` baseline) where every test guards browser behavior, file download, cross-origin/no-JS sign-out (`#411`, `#1053`'s `HandleLogoutPost`), HTTPS `__Host-authserver_device` browser cookies (`#564`), or distinct UI/dialog flows: `legal-documents/apps.spec.ts` (`4` tests, `12.90 s`), `legal-documents/publish-and-versions.spec.ts` (`5`, `10.40 s`), `legal-documents/retire-and-delete.spec.ts` (`2`, `5.00 s`), `account/access.spec.ts` (`5`, `10.80 s`), `account/download-data.spec.ts` (`1`, `2.30 s`), `account/legal-documents.spec.ts` (`2`, `6.10 s`), `users/download-data.spec.ts` (`1`, `1.80 s`), `users/legal-documents.spec.ts` (`2`, `5.77 s`), `users/sessions-and-connected-clients.spec.ts` (`6`, `13.46 s`), and `users/sessions-per-browser.spec.ts` (`2`, `6.70 s`). History of `a filled country code or name is saved, and a fill naming no country keeps the one stored` (`account/profile-and-contact.spec.ts`, flaky once in `#668`): the `#668` gate log (`2026-11-21`, PR `#900`) showed a transient 60 s shared-VPS teardown timeout in `deleteUser` (`page.goto: net::ERR_ABORTED`) after the test body passed, with `0` failures since; kept. Across slice 15's `16` edited specs (`0` files deleted): `137 → 70` tests, `419.13 s` baseline (`254.43 s` after slice 4) `→ 147.00 s` summed (`20.5 s` wall on lane 2, `0` failures, `0` reruns; `-0.80 s` serial `system` wall time in `setup-email-not-sent.system.ts`). Slice 15 total: `167 → 100` tests across `26` files; whole suite `889 → 822` listed tests across `123` unique files.
- **Note for `#1047` (Decision 6):** the translation walk opens the brand editor (`brandUrl(seededBrand.id, "edit")`) at `320 px` and did not see the option-card overflow in seven languages, because `fitsIn` (`e2e/playwright/lib/translations.ts`) inspects a fixed list of elements (`button, .tab-item, th, .page-title, dialog[open], [role=alert]`) plus `document.documentElement.scrollWidth`, so `#1047`'s fix widens that check with its CSS fix.

#### Rate-limits suite (`e2e/playwright/rate-limits/`)

- **First recorded run (2026-12-07, `adb1e45f3`, local Docker lane 2):** `.placido/e2e.sh --rate-limits` built the environment from this worktree's `src/` (`42 s` warm cache; a cold lane build takes `~80–85 s`), ran `e2e/test-rate-limits.sh` with no rerun, and confirmed `GOIABADA_AUTHSERVER_RATELIMITER_ENABLED=false` afterward via `e2e/infra/rate-limiter.sh off`. Result: **5 passed, 0 failed** in **2.7 min** (`165 s` suite; **3.5 min** / `212 s` end-to-end with the warm lane build, or **~4.2 min** with a typical `~85 s` build). The `#1052` baseline's `Runtime: Unavailable` line stays as written.
- **Per-test wall times:**
  - `authorization-endpoint.spec.ts` (`authorize`, 120/min GET + cross-site POST and sliding-window recovery): `1.1 m`
  - `logout-endpoint.spec.ts` (`logout`, 120/min POST, 403 CSRF origin check, GET open, and sliding-window recovery): `1.0 m`
  - `sign-ins-from-one-address.spec.ts` #1 (`ropc_ip_requests`, 120/min ceiling on password grants): `5.3 s`
  - `sign-ins-from-one-address.spec.ts` #2 (`pwd_ip`, 30/min wrong passwords at sign-in form; 40 successes spend none): `22.3 s`
  - `sign-ins-from-one-address.spec.ts` #3 (`ropc_ip`, 30/min wrong passwords at password grant; 40 successes spend none): `7.9 s`
- **Review verdict (`5` tests in `3` files + `e2e/playwright/lib/rate-limits.ts`):** Reviewed with nothing to remove (**5 → 5** tests, **3 → 3** files; no product defects found). The Go integration tier runs with `GOIABADA_AUTHSERVER_RATELIMITER_ENABLED=false` and without nginx, so none of these five per-IP tiers is exercised live there; unit tests (`internal/ratelimit/*_test.go`, `internal/middleware/middleware_ratelimiter*_test.go`, `internal/server/routes_ratelimiter_test.go`, `internal/server/routes_logout_ratelimit_test.go`) check budgets, sliding-window decay, and route wiring in-process only. Each of the five tests guards a distinct IP-keyed tier behind nginx's forwarded client address with the limiter switch on, `lib/rate-limits.ts` restarts the auth server (`rate-limiter.sh reset`) before each test to show that a restart empties the in-memory per-IP budgets, and the two `~60 s` polls in `authorization-endpoint.spec.ts` and `logout-endpoint.spec.ts` verify real-clock recovery within `Retry-After: 60` on the running deployment.
- **Note for `#1058` — joining every gate:** The rate-limits suite stays out of every run's gate in `#1057` (Decision 5). At `2.7 min` (`165 s`) of suite time on a lane — about `2.0 min` in the two 60-second recovery polls and `35.5 s` across the three sign-in tests — it is short enough to consider running at the end of `.placido/e2e.sh` on the already-built lane (adding `~2.7 min` instead of a second build, followed by `rate-limiter.sh off`), or keeping as a pre-release check (`3.5–4.2 min` standalone via `.placido/e2e.sh --rate-limits`). `#1058` can weigh that `~2.7 min` against the post-audit browser gate runtime.

## Commands to reproduce this baseline

Inventory and CI timing commands ran at commit `b88190cb76d32973a04bdff4c8a2cffc1445f333` (`b88190cb7`); original nine-input coverage `covdata` runs ran at commit `9b071b781aa688d254d5ff864d2bc9a50b11db4a` (`9b071b781`), while the full coverage recipe emitting all four `untested-<tier>.coverprofile` inventories to reproduce the corrected table runs at commit `9982677d60d8a046ac610954acecfd09438b3cac` (`9982677d6`, whose non-test Go source files are identical to `b88190cb7` and `9b071b781`); `go-mutesting` commands ran at commit `258732e23fe628e20067c6f5b4f8ef3f3f08bb64` (`258732e23`); cross-tier hand-written mutation commands ran at commit `a5d0e1f460a78aa392b3872e894f4a80f975d667` (`a5d0e1f46`). Slice 7 (#1058) reruns these same commands after slices 2–6 to compare counts, timings, coverage, and mutation results.

### Go AST test, file, and `!race` build-tag counts

From `src/authserver` inside the dev container (emits per-tier and per-package test files `all/with-tests`, declared top-level tests, and `!race` test counts):

```bash
cat <<'EOF' > /tmp/count_go_tests.go
package main

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

func isTopLevelTest(fn *ast.FuncDecl) bool {
	if fn.Recv != nil {
		return false
	}
	name := fn.Name.Name
	if !strings.HasPrefix(name, "Test") || name == "TestMain" {
		return false
	}
	if len(name) > 4 {
		r, _ := utf8.DecodeRuneInString(name[4:])
		if unicode.IsLower(r) {
			return false
		}
	}
	return fn.Type.Params != nil && len(fn.Type.Params.List) == 1
}

func isNoRaceFile(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "package ") {
			break
		}
		if constraint.IsGoBuild(trim) || constraint.IsPlusBuild(trim) {
			expr, err := constraint.Parse(trim)
			if err != nil {
				continue
			}
			withRace := expr.Eval(func(tag string) bool { return tag == "race" || tag == "linux" || tag == "unix" })
			withoutRace := expr.Eval(func(tag string) bool { return tag == "linux" || tag == "unix" })
			if withoutRace && !withRace {
				return true
			}
		}
	}
	return false
}

func main() {
	fset := token.NewFileSet()
	tiers := []struct {
		name  string
		roots []string
	}{
		{"core", []string{"../core"}},
		{"authserver-unit", []string{"./cmd", "./internal", "./web"}},
		{"adminconsole", []string{"../adminconsole"}},
		{"setup", []string{"../cmd/goiabada-setup"}},
		{"data", []string{"./tests/data"}},
		{"integration", []string{"./tests/integration"}},
	}
	for _, t := range tiers {
		allFiles, withTests, tests, noRace := 0, 0, 0, 0
		pkgs := map[string][4]int{}
		for _, root := range t.roots {
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() && d.Name() == "testdata" {
					return filepath.SkipDir
				}
				if d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go") {
					return nil
				}
				f, err := parser.ParseFile(fset, p, nil, 0)
				if err != nil {
					panic(err)
				}
				dir := filepath.ToSlash(filepath.Dir(p))
				st := pkgs[dir]
				st[0]++
				allFiles++
				n := 0
				for _, decl := range f.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok && isTopLevelTest(fn) {
						n++
					}
				}
				if n > 0 {
					st[1]++
					st[2] += n
					withTests++
					tests += n
					if isNoRaceFile(p) {
						st[3] += n
						noRace += n
					}
				}
				pkgs[dir] = st
				return nil
			})
		}
		fmt.Printf("%s: files=%d/%d tests=%d norace=%d pkgs=%d\n", t.name, allFiles, withTests, tests, noRace, len(pkgs))
		keys := make([]string, 0, len(pkgs))
		for k := range pkgs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			st := pkgs[k]
			fmt.Printf("  %-60s %3d/%3d %4d norace=%3d\n", k, st[0], st[1], st[2], st[3])
		}
	}
}
EOF
go run /tmp/count_go_tests.go && rm -f /tmp/count_go_tests.go
```

### Go tests, subtests, and per-package wall times executed in CI

Reads the log of run `47515109003` (replace the run ID when measuring after the audit) and emits both per-job totals and per-package passed counts (`top + subtests`), skip counts, and `ok <pkg> <elapsed>s` wall times:

```bash
gh run view 47515109003 -R leodip/goiabada --log | python3 -c '
import re, sys
from collections import defaultdict

pass_re = re.compile(r"^--- PASS: (\S+)")
skip_re = re.compile(r"^--- SKIP: (\S+)")
ok_re = re.compile(r"^ok\s+(\S+)\s+([0-9.]+)s")

job_top, job_sub, job_sk = defaultdict(int), defaultdict(int), defaultdict(int)
buf_top, buf_sub, buf_sk = defaultdict(int), defaultdict(int), defaultdict(int)
pkg_stats = {}

for line in sys.stdin:
    parts = line.split("\t", 2)
    if len(parts) < 3:
        continue
    job, body = parts[0], re.sub(r"^\ufeff?\d{4}-\d\d-\d\dT[\d:.]+Z ", "", parts[2]).strip()
    if m := pass_re.match(body):
        if "/" in m.group(1):
            job_sub[job] += 1
            buf_sub[job] += 1
        else:
            job_top[job] += 1
            buf_top[job] += 1
    elif skip_re.match(body):
        job_sk[job] += 1
        buf_sk[job] += 1
    elif m := ok_re.match(body):
        pkg, dur = m.group(1), float(m.group(2))
        pkg_stats[(job, pkg)] = (buf_top[job], buf_sub[job], buf_sk[job], dur)
        buf_top[job] = buf_sub[job] = buf_sk[job] = 0

print("=== By job ===")
for j in sorted(set(job_top) | set(job_sub)):
    print(f"{j:30s} pass={job_top[j]+job_sub[j]:5d} ({job_top[j]:4d} + {job_sub[j]:5d}) skip={job_sk[j]}")

print("\n=== By job and package ===")
for (j, pkg), (t, s, sk, dur) in sorted(pkg_stats.items()):
    short = pkg.removeprefix("github.com/leodip/goiabada/")
    print(f"{j:26s} {short:55s} pass={t+s:5d} ({t:4d} + {s:5d}) skip={sk:3d} time={dur:6.2f}s")
'
```

### Playwright, Docs site, and Test app counts

On the host, from the repository root:

```bash
# Browser e2e suite (1,369 tests in 157 files; pass --reporter=json for spec-file folder attribution)
(cd e2e/playwright && npm ci && \
  E2E_ENVIRONMENT=process E2E_TAG=list \
  E2E_AUTH_URL=https://auth.example.test E2E_ADMIN_URL=https://admin.example.test \
  E2E_WEBTEST1_URL=https://webtest1.example.test E2E_WEBTEST2_URL=https://webtest2.example.test \
  E2E_ADMIN_EMAIL=admin@example.test E2E_ADMIN_PASSWORD=list \
  npx playwright test --list)

# Browser rate-limits suite (5 tests in 3 files)
(cd e2e/playwright && \
  E2E_ENVIRONMENT=process E2E_TAG=list \
  E2E_AUTH_URL=https://auth.example.test E2E_ADMIN_URL=https://admin.example.test \
  E2E_WEBTEST1_URL=https://webtest1.example.test E2E_WEBTEST2_URL=https://webtest2.example.test \
  E2E_ADMIN_EMAIL=admin@example.test E2E_ADMIN_PASSWORD=list \
  npx playwright test --config rate-limits.config.ts --list)

# Docs site unit tests (75 tests in 8 files) and browser test count (12 tests in 1 file)
(cd site && npm ci && npm test && DOCS_URL=http://127.0.0.1:1 npx playwright test --list)

# Test app unit tests (25 tests in 2 files)
(cd e2e/testapp && npm ci && npm test)
```

### CI time baseline (15 runs)

Computes elapsed time, sum of all jobs' time, per-job whole and test-step medians/ranges, the `Docs` per-step breakdown, and last-finisher counts, median start lags (`startedAt - min(startedAt)`), and run IDs (ties credited to each) over the 15 run IDs from `ci-baseline.json`:

```bash
python3 -c '
import json, statistics, subprocess
from collections import defaultdict
from datetime import datetime

RUNS = [47241221999, 47243689858, 47250470002, 47268323721, 47307773742,
        47325350799, 47434605606, 47442938691, 47454083855, 47459646388,
        47460798318, 47507023171, 47512920009, 47514599738, 47515109003]
DOCS_STEPS = [
    "Site check tests",
    "Build the site and the docs image",
    "Docs server answers",
    "Docs in a browser",
]
TEST_STEPS = {
    "Unit / core": ["Core module tests"],
    "Unit / authserver": ["Authserver internal tests"],
    "Unit / adminconsole": ["Admin console module tests"],
    "Unit / setup": ["Setup wizard tests"],
    "Unit / race (internal)": ["Authserver internal tests"],
    "Unit / race (core)": ["Core module tests"],
    "Unit / race (adminconsole)": ["Admin console module tests"],
    "Test app": ["Test app unit tests"],
    "Docs": ["Site check tests", "Docs server answers", "Docs in a browser"],
}
for db in ("sqlite", "mysql", "postgres", "mssql"):
    TEST_STEPS[f"Data / {db}"] = ["Data tests"]
    TEST_STEPS[f"Integration (1/2) / {db}"] = ["Integration (1/2) tests"]
    TEST_STEPS[f"Integration (2/2) / {db}"] = ["Integration (2/2) tests"]

def secs(a, b):
    return (datetime.fromisoformat(b.replace("Z", "+00:00")) - datetime.fromisoformat(a.replace("Z", "+00:00"))).total_seconds()

elapsed, total_sum = [], []
whole, step, start_lag, docs_step = defaultdict(list), defaultdict(list), defaultdict(list), defaultdict(list)
last_runs = defaultdict(list)
for rid in RUNS:
    jobs = json.loads(subprocess.check_output(
        ["gh", "run", "view", str(rid), "-R", "leodip/goiabada", "--json", "jobs"], text=True
    ))["jobs"]
    ok = [j for j in jobs if j.get("conclusion") == "success" and j.get("startedAt") and j.get("completedAt")]
    lo, hi = min(j["startedAt"] for j in ok), max(j["completedAt"] for j in ok)
    elapsed.append(secs(lo, hi))
    total_sum.append(sum(secs(j["startedAt"], j["completedAt"]) for j in ok))
    for j in ok:
        name = j["name"]
        if j["completedAt"] == hi:
            last_runs[name].append(rid)
        whole[name].append(secs(j["startedAt"], j["completedAt"]))
        start_lag[name].append(secs(lo, j["startedAt"]))
        if name in TEST_STEPS:
            s = sum(secs(x["startedAt"], x["completedAt"]) for x in j.get("steps", [])
                    if x["name"] in TEST_STEPS[name] and x.get("startedAt") and x.get("completedAt"))
            step[name].append(s)
        if name == "Docs":
            for x in j.get("steps", []):
                if x["name"] in DOCS_STEPS and x.get("startedAt") and x.get("completedAt"):
                    docs_step[x["name"]].append(secs(x["startedAt"], x["completedAt"]))

print(f"Elapsed: {statistics.median(elapsed)/60:.1f} min ({min(elapsed)/60:.1f}-{max(elapsed)/60:.1f})")
print(f"Sum:     {statistics.median(total_sum)/60:.1f} min ({min(total_sum)/60:.1f}-{max(total_sum)/60:.1f})")
for name, vals in sorted(whole.items(), key=lambda kv: (-statistics.median(kv[1]), kv[0])):
    t = f"{statistics.median(step[name])/60:.1f}m ({min(step[name])/60:.1f}-{max(step[name])/60:.1f})" if name in step else "N/A"
    print(f"  {name:30s} whole={statistics.median(vals)/60:.1f}m ({min(vals)/60:.1f}-{max(vals)/60:.1f}) test={t}")
print("Docs steps:")
for sname in DOCS_STEPS:
    v = docs_step[sname]
    print(f"  {sname:35s} {statistics.median(v):.0f}s ({min(v):.0f}-{max(v):.0f}s)")
print("Last finishers:")
for name, rids in sorted(last_runs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
    runs_csv = ",".join(map(str, rids))
    print(f"  {name:30s} n={len(rids)} whole={statistics.median(whole[name])/60:.1f}m "
          f"lag={statistics.median(start_lag[name]):.0f}s runs={runs_csv}")
'
```

### Coverage baseline (9 inputs and merge)

From `src/authserver` inside the dev container, run at `9982677d6` (or at any later commit for #1058). The original nine `covdata` directories were measured at `9b071b781`, before `run-tests.sh` emitted `untested-<tier>.coverprofile`; commit `9982677d6` adds those four zero-hit inventories to `run-tests.sh` without changing any non-test Go source file, so running the recipe below at `9982677d6` reproduces the published table directly (including `core/cmd/ownershipdump`'s 21 statements at `0.0%`). The merge step checks every required profile and fails non-zero if any is missing, unreadable, or lacks a `mode:` header.

```bash
set -euo pipefail
COVER_BASE="/tmp/goiabada-coverage-baseline"
MERGE_DIR="$COVER_BASE/merged"
rm -rf "$COVER_BASE"
mkdir -p "$COVER_BASE"

# 1. Four unit inputs
for tier in internal core adminconsole setup; do
    TEST_LOG_DIR="$COVER_BASE/unit-$tier" ./run-tests.sh --type "$tier" --no-build --cover
done

# 2. Four data inputs (one per engine)
for db in sqlite mysql postgres mssql; do
    TEST_LOG_DIR="$COVER_BASE/data-$db" ./run-tests.sh --type data --db "$db" --no-build --cover
done

# 3. One integration input (SQLite)
TEST_LOG_DIR="$COVER_BASE/integration-sqlite" ./run-tests.sh --type integration --db sqlite --cover

# 4. Merge covdata directories (counting each statement once) and emit per-module & per-package tables
mkdir -p "$MERGE_DIR/unit" "$MERGE_DIR/data" "$MERGE_DIR/integration" "$MERGE_DIR/all"

UNIT_INPUTS="$COVER_BASE/unit-internal/coverage/internal,$COVER_BASE/unit-core/coverage/core,$COVER_BASE/unit-adminconsole/coverage/adminconsole,$COVER_BASE/unit-setup/coverage/setup"
DATA_INPUTS="$COVER_BASE/data-sqlite/coverage/data-sqlite,$COVER_BASE/data-mysql/coverage/data-mysql,$COVER_BASE/data-postgres/coverage/data-postgres,$COVER_BASE/data-mssql/coverage/data-mssql"
INT_INPUTS="$COVER_BASE/integration-sqlite/coverage/integration-sqlite"
ALL_INPUTS="$UNIT_INPUTS,$DATA_INPUTS,$INT_INPUTS"

go tool covdata merge -i="$UNIT_INPUTS" -o="$MERGE_DIR/unit"
go tool covdata merge -i="$DATA_INPUTS" -o="$MERGE_DIR/data"
go tool covdata merge -i="$INT_INPUTS"  -o="$MERGE_DIR/integration"
go tool covdata merge -i="$ALL_INPUTS"  -o="$MERGE_DIR/all"

go tool covdata textfmt -i="$MERGE_DIR/unit"        -o="$MERGE_DIR/unit.txt"
go tool covdata textfmt -i="$MERGE_DIR/data"        -o="$MERGE_DIR/data.txt"
go tool covdata textfmt -i="$MERGE_DIR/integration" -o="$MERGE_DIR/integration.txt"

REQUIRED_PROFILES=(
    "$MERGE_DIR/unit.txt"
    "$COVER_BASE/unit-internal/coverage/untested-internal.coverprofile"
    "$COVER_BASE/unit-core/coverage/untested-core.coverprofile"
    "$COVER_BASE/unit-adminconsole/coverage/untested-adminconsole.coverprofile"
    "$COVER_BASE/unit-setup/coverage/untested-setup.coverprofile"
    "$MERGE_DIR/data.txt"
    "$MERGE_DIR/integration.txt"
)
for f in "${REQUIRED_PROFILES[@]}"; do
    if [ ! -f "$f" ] || [ ! -r "$f" ]; then
        echo "error: missing required coverage profile: $f" >&2
        exit 1
    fi
done

awk '
function is_support(pkg) {
    if (pkg ~ /\/mocks$/) return 1
    if (pkg ~ /test$/) return 1
    if (pkg ~ /\/testdata\//) return 1
    if (pkg ~ /\/testutil(\/|$)/) return 1
    if (pkg == "github.com/leodip/goiabada/core/guard") return 1
    if (pkg == "github.com/leodip/goiabada/core/docsreader") return 1
    if (pkg == "github.com/leodip/goiabada/authserver/internal/fake") return 1
    return 0
}
function mod_of(pkg) {
    if (pkg ~ /^github\.com\/leodip\/goiabada\/core(\/|$)/) return "core"
    if (pkg ~ /^github\.com\/leodip\/goiabada\/authserver(\/|$)/) return "authserver"
    if (pkg ~ /^github\.com\/leodip\/goiabada\/adminconsole(\/|$)/) return "adminconsole"
    if (pkg ~ /^github\.com\/leodip\/goiabada\/goiabada-setup(\/|$)/) return "goiabada-setup"
    return "other"
}
function short_pkg(pkg) { sub(/^github\.com\/leodip\/goiabada\//, "", pkg); return pkg }
function fmt_int(n,    s, out) {
    s = sprintf("%d", n); out = ""
    while (length(s) > 3) { out = "," substr(s, length(s) - 2) out; s = substr(s, 1, length(s) - 3) }
    return s out
}
function fmt_pct(c, t) { return (t <= 0) ? "0.0%" : sprintf("%.1f%%", (c * 100.0) / t) }
function tier_cell(label, p) { return seen[label, p] ? fmt_pct(cov[label, p], pkg_stmts[p]) : "—" }
function read_file(label, fpath,    rc, line, parts, block, path, stmts, cnt, saw_mode) {
    saw_mode = 0
    while ((rc = (getline line < fpath)) > 0) {
        if (line ~ /^mode:/) { saw_mode = 1; continue }
        if (line == "") continue
        split(line, parts, /[ \t]+/)
        block = parts[1]
        path = block; sub(/:.*/, "", path); sub(/\/[^\/]+$/, "", path)
        stmts = parts[2] + 0; cnt = parts[3] + 0
        if (!(block in block_stmts)) {
            block_stmts[block] = stmts
            block_pkg[block] = path
        }
        pkgs[path] = 1
        seen[label, path] = 1
        if (cnt > 0) {
            block_hit[label, block] = 1
            block_hit["all", block] = 1
        }
    }
    if (rc < 0) {
        printf "error: cannot read required coverage profile: %s\n", fpath > "/dev/stderr"
        exit 1
    }
    close(fpath)
    if (!saw_mode) {
        printf "error: invalid or empty coverage profile (missing mode header): %s\n", fpath > "/dev/stderr"
        exit 1
    }
}
function sort_arr(a, n,    i, j, tmp) {
    for (i = 2; i <= n; i++) {
        tmp = a[i]; j = i - 1
        while (j >= 1 && a[j] > tmp) { a[j+1] = a[j]; j-- }
        a[j+1] = tmp
    }
}
BEGIN {
    for (i = 1; i < ARGC; i++) {
        arg = ARGV[i]; eq = index(arg, "=")
        read_file(substr(arg, 1, eq - 1), substr(arg, eq + 1))
    }
    ARGC = 1
    for (b in block_stmts) {
        p = block_pkg[b]; s = block_stmts[b]
        pkg_stmts[p] += s
        if (block_hit["unit", b]) cov["unit", p] += s
        if (block_hit["data", b]) cov["data", p] += s
        if (block_hit["int",  b]) cov["int",  p] += s
        if (block_hit["all",  b]) cov["all",  p] += s
    }
    mods[1] = "core";           mod_title["core"] = "Core"
    mods[2] = "authserver";     mod_title["authserver"] = "Auth server"
    mods[3] = "adminconsole";   mod_title["adminconsole"] = "Admin console"
    mods[4] = "goiabada-setup"; mod_title["goiabada-setup"] = "Setup wizard"
    for (p in pkgs) {
        if (is_support(p)) { supp[++n_supp] = p; supp_stmts += pkg_stmts[p]; continue }
        m = mod_of(p)
        m_list[m, ++m_n[m]] = p; m_stmts[m] += pkg_stmts[p]
        m_cov[m, "unit"] += cov["unit", p]; m_cov[m, "data"] += cov["data", p]
        m_cov[m, "int"]  += cov["int", p];  m_cov[m, "all"]  += cov["all", p]
        if (seen["data", p]) m_seen[m, "data"] = 1
        if (seen["int", p])  m_seen[m, "int"] = 1
        tot_pkgs++; tot_stmts += pkg_stmts[p]
        tot_cov["unit"] += cov["unit", p]; tot_cov["data"] += cov["data", p]
        tot_cov["int"]  += cov["int", p];  tot_cov["all"]  += cov["all", p]
    }
    print "### Totals by module\n"
    print "| Module | Packages | Statements | Unit | Data | Integration | All |"
    print "|---|---:|---:|---:|---:|---:|---:|"
    for (i = 1; i <= 4; i++) {
        m = mods[i]
        dcell = m_seen[m, "data"] ? fmt_pct(m_cov[m, "data"], m_stmts[m]) : "—"
        icell = m_seen[m, "int"]  ? fmt_pct(m_cov[m, "int"],  m_stmts[m]) : "—"
        printf "| `%s` | %d | %s | %s | %s | %s | %s |\n", m, m_n[m], fmt_int(m_stmts[m]),
            fmt_pct(m_cov[m, "unit"], m_stmts[m]), dcell, icell, fmt_pct(m_cov[m, "all"], m_stmts[m])
    }
    printf "| **Total (excluding mocks and test-support)** | **%d** | **%s** | **%s** | **%s** | **%s** | **%s** |\n",
        tot_pkgs, fmt_int(tot_stmts), fmt_pct(tot_cov["unit"], tot_stmts),
        fmt_pct(tot_cov["data"], tot_stmts), fmt_pct(tot_cov["int"], tot_stmts), fmt_pct(tot_cov["all"], tot_stmts)
    for (i = 1; i <= 4; i++) {
        m = mods[i]; delete arr
        for (j = 1; j <= m_n[m]; j++) arr[j] = m_list[m, j]
        sort_arr(arr, m_n[m])
        printf "\n### %s coverage (%d %s)\n\n", mod_title[m], m_n[m], (m_n[m] == 1 ? "package" : "packages")
        print "| Package | Statements | Unit | Data | Integration | All |"
        print "|---|---:|---:|---:|---:|---:|"
        for (j = 1; j <= m_n[m]; j++) {
            p = arr[j]
            printf "| `%s` | %s | %s | %s | %s | %s |\n", short_pkg(p), fmt_int(pkg_stmts[p]),
                tier_cell("unit", p), tier_cell("data", p), tier_cell("int", p), fmt_pct(cov["all", p], pkg_stmts[p])
        }
        dcell = m_seen[m, "data"] ? fmt_pct(m_cov[m, "data"], m_stmts[m]) : "—"
        icell = m_seen[m, "int"]  ? fmt_pct(m_cov[m, "int"],  m_stmts[m]) : "—"
        printf "| **Total** | **%s** | **%s** | **%s** | **%s** | **%s** |\n",
            fmt_int(m_stmts[m]), fmt_pct(m_cov[m, "unit"], m_stmts[m]), dcell, icell, fmt_pct(m_cov[m, "all"], m_stmts[m])
    }
    sort_arr(supp, n_supp)
    printf "\n### Generated mocks and test-support packages (%d packages, excluded from totals)\n\n", n_supp
    printf "Listed apart and excluded from the module and overall totals above (%s statements across %d packages).\n\n", fmt_int(supp_stmts), n_supp
    print "| Package | Statements | Unit | Data | Integration | All |"
    print "|---|---:|---:|---:|---:|---:|"
    for (i = 1; i <= n_supp; i++) {
        p = supp[i]
        printf "| `%s` | %s | %s | %s | %s | %s |\n", short_pkg(p), fmt_int(pkg_stmts[p]),
            tier_cell("unit", p), tier_cell("data", p), tier_cell("int", p), fmt_pct(cov["all", p], pkg_stmts[p])
    }
}
' \
    "unit=$MERGE_DIR/unit.txt" \
    "unit=$COVER_BASE/unit-internal/coverage/untested-internal.coverprofile" \
    "unit=$COVER_BASE/unit-core/coverage/untested-core.coverprofile" \
    "unit=$COVER_BASE/unit-adminconsole/coverage/untested-adminconsole.coverprofile" \
    "unit=$COVER_BASE/unit-setup/coverage/untested-setup.coverprofile" \
    "data=$MERGE_DIR/data.txt" \
    "int=$MERGE_DIR/integration.txt"
```

### Mutation baseline (`go-mutesting`)

From `src/authserver` inside the dev container (at `258732e23`, or at any later commit for #1058). Installs `go-mutesting` into a temporary `GOBIN` under `/tmp`, archives the repository so every target runs on an isolated copy (never in the worktree), runs each selected target with the `go test -json` classifier wrapper (`exec-classify.sh`), and exports the CSV and per-target summary table.

One target selection (`TARGETS_FILTER`) controls both generation (step 4) and export (step 5):

- Leave `TARGETS_FILTER` empty to run all 18 targets, validate that all 18 inputs and every target's expected mutant count are present, and atomically write the comparison output to `$BASE/results/go-mutesting-rerun.csv` (overridable via `OUT_CSV`), leaving the tracked baseline `docs/development/test-audit/go-mutesting-baseline.csv` untouched for #1058's before/after comparison.
- Set `TARGETS_FILTER="authserver_urlmatch"` (a space-separated list of target slugs, ~2 min for `authserver_urlmatch`) to reproduce a sample: step 4 runs only the selected targets and step 5 writes sample results to `$BASE/results/sample.csv`, leaving the tracked baseline CSV untouched.

```bash
set -euo pipefail
REPO_ROOT="$(cd ../.. && pwd)"
BASE="/tmp/goiabada-mutation-baseline"
TARGETS_FILTER="${TARGETS_FILTER:-}"
rm -rf "$BASE"
mkdir -p "$BASE/bin" "$BASE/repos" "$BASE/results"

# 1. Install the exact go-mutesting revision into a scratch GOBIN (never pinned or committed)
GOBIN="$BASE/bin" go install \
  github.com/avito-tech/go-mutesting/cmd/go-mutesting@v0.0.0-20261002081621-9ce5f731e321

# 2. Archive a clean copy of the repository (tests read docs/ and site/ relative to repo root)
tar --exclude=.git --exclude=node_modules --exclude=dist --exclude=.astro \
  -cf "$BASE/repo.tar" -C "$REPO_ROOT" src docs site e2e AGENTS.md CLAUDE.md ARCHITECTURE.md

# 3. Write the --exec classifier wrapper (parses `go test -json` for test-level failure evidence)
cat <<'EOF' > "$BASE/exec-classify.sh"
#!/usr/bin/env bash
set -u

if [ -z "${MUTATE_CHANGED+x}" ] || [ -z "${MUTATE_ORIGINAL+x}" ] || [ -z "${MUTATE_PACKAGE+x}" ]; then
  echo "missing MUTATE_* env" >&2
  exit 3
fi

OUT_JSONL="${MUTATE_LOG_JSONL:?MUTATE_LOG_JSONL must be set}"

clean_up() {
  if [ -f "${MUTATE_ORIGINAL}.tmp" ]; then
    mv "${MUTATE_ORIGINAL}.tmp" "${MUTATE_ORIGINAL}"
  fi
}
trap clean_up EXIT

DIFF_U0=$(diff -U0 --label=Original --label=New "$MUTATE_ORIGINAL" "$MUTATE_CHANGED" || true)

mv "$MUTATE_ORIGINAL" "${MUTATE_ORIGINAL}.tmp"
cp "$MUTATE_CHANGED" "$MUTATE_ORIGINAL"

TIMEOUT_SEC="${MUTATE_TIMEOUT:-30}"
OUTER_SEC=$((TIMEOUT_SEC + 30))
OUT_FILE=$(mktemp)
timeout -k 5 "${OUTER_SEC}s" go test -json -count=1 -failfast -timeout "${TIMEOUT_SEC}s" "$MUTATE_PACKAGE" >"$OUT_FILE" 2>&1
RC=$?

clean_up
trap - EXIT

python3 - "$OUT_JSONL" "$MUTATE_CHANGED" "$MUTATE_ORIGINAL" "$MUTATE_PACKAGE" "$RC" "$OUT_FILE" "$DIFF_U0" <<'PY'
import json, re, sys

out_path, changed, orig, pkg, rc_s, out_file, diff_text = sys.argv[1:8]
rc = int(rc_s)
raw = open(out_file, encoding="utf-8", errors="replace").read()

timed_out = rc in (124, 137)
build_failed = False
setup_failed = False
failed_tests = []
running_tests = set()
panic_test = ""
build_lines = []
other_lines = []

for line in raw.splitlines():
    if not line.strip():
        continue
    if line.startswith("{"):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            other_lines.append(line)
            continue
        act = ev.get("Action", "")
        test = ev.get("Test", "")
        out = ev.get("Output", "")
        if "panic: test timed out after " in out:
            timed_out = True
        if act == "build-fail" or ev.get("FailedBuild"):
            build_failed = True
        if act == "build-output" and out.strip():
            build_lines.append(out.rstrip())
        if act == "output":
            stripped = out.strip()
            if re.match(r"^FAIL\s+\S+\s+\[setup failed\]$", stripped):
                setup_failed = True
            elif re.match(r"^FAIL\s+\S+\s+\[build failed\]$", stripped):
                build_failed = True
            elif stripped.startswith(("panic:", "fatal error:")) and "panic: test timed out after " not in stripped:
                if test and not panic_test:
                    panic_test = test
                elif not test and running_tests and not panic_test:
                    panic_test = sorted(running_tests)[0]
            if not test and stripped:
                other_lines.append(stripped)
        elif act == "run" and test:
            running_tests.add(test)
        elif act in ("pass", "skip") and test:
            running_tests.discard(test)
        elif act == "fail" and test:
            running_tests.discard(test)
            failed_tests.append(test)
    else:
        if "panic: test timed out after " in line:
            timed_out = True
        if re.match(r"^FAIL\s+\S+\s+\[setup failed\]$", line.strip()):
            setup_failed = True
        other_lines.append(line)

if rc == 0:
    outcome, evidence = "surviving", ""
elif timed_out:
    outcome, evidence = "timed out", "timeout"
elif setup_failed:
    outcome, evidence = "run failed", "\n".join((build_lines + other_lines)[-10:])
elif build_failed:
    outcome, evidence = "did not build", "\n".join(build_lines[:5])
elif failed_tests:
    outcome, evidence = "caught", f"test-fail:{failed_tests[0]}"
elif panic_test:
    outcome, evidence = "caught", f"test-panic:{panic_test}"
else:
    outcome, evidence = "run failed", "\n".join(other_lines[-15:])

lines = diff_text.splitlines()
if len(lines) >= 2 and lines[0].startswith("--- ") and lines[1].startswith("+++ "):
    hunk = "\n".join(lines[2:])
else:
    hunk = diff_text
with open(out_path, "a", encoding="utf-8") as f:
    f.write(json.dumps({
        "mutation_file": changed,
        "original_file": orig,
        "package": pkg,
        "go_test_rc": rc,
        "outcome": outcome,
        "evidence": evidence,
        "hunk": hunk,
    }) + "\n")
PY
rm -f "$OUT_FILE"

# Preserve go-mutesting's built-in exit-code convention so its raw summary is unchanged
case "$RC" in
  0) exit 1 ;;
  1|124|137) exit 0 ;;
  2) exit 2 ;;
  *) exit "$RC" ;;
esac
EOF
chmod +x "$BASE/exec-classify.sh"

# 4. Run each selected target on its own repository copy
ALL_SLUGS=(
  core_rfc3986 core_oauth core_sessionstore
  authserver_urlmatch authserver_protocolvalidation authserver_issuance
  authserver_dpop authserver_usersession authserver_permissions
  authserver_revocation authserver_ratelimit authserver_accountvalidation
  authserver_encryption authserver_backchannel
  authserver_handlers_token authserver_handlers_authorize
  adminconsole_oauthclient adminconsole_middleware
)
if [ -n "$TARGETS_FILTER" ]; then
  for req in $TARGETS_FILTER; do
    found=0
    for s in "${ALL_SLUGS[@]}"; do
      [ "$s" = "$req" ] && found=1 && break
    done
    if [ "$found" -ne 1 ]; then
      echo "Unknown target slug in TARGETS_FILTER: $req" >&2
      exit 2
    fi
  done
fi

target_selected() {
  local slug="$1" req
  [ -z "$TARGETS_FILTER" ] && return 0
  for req in $TARGETS_FILTER; do
    [ "$req" = "$slug" ] && return 0
  done
  return 1
}

run_target() {
  local slug="$1" mod="$2" timeout_sec="$3"
  shift 3
  target_selected "$slug" || return 0
  local copy="$BASE/repos/$slug"
  rm -rf "$copy"
  mkdir -p "$copy"
  tar -xf "$BASE/repo.tar" -C "$copy"
  (
    cd "$copy/src/$mod"
    MUTATE_TIMEOUT="$timeout_sec" \
    MUTATE_LOG_JSONL="$BASE/results/$slug.jsonl" \
      "$BASE/bin/go-mutesting" \
      --exec "$BASE/exec-classify.sh" \
      --exec-timeout "$timeout_sec" \
      "$@" > "$BASE/results/$slug.stdout" 2>&1
  )
}

run_target core_rfc3986 core 30 ./rfc3986
run_target core_oauth core 30 ./oauth
run_target core_sessionstore core 30 ./sessionstore
run_target authserver_urlmatch authserver 30 ./internal/urlmatch
run_target authserver_protocolvalidation authserver 60 ./internal/protocolvalidation
run_target authserver_issuance authserver 60 ./internal/issuance
run_target authserver_dpop authserver 30 ./internal/dpop
run_target authserver_usersession authserver 30 ./internal/usersession
run_target authserver_permissions authserver 30 ./internal/permissions
run_target authserver_revocation authserver 30 ./internal/revocation
run_target authserver_ratelimit authserver 30 ./internal/ratelimit
run_target authserver_accountvalidation authserver 30 ./internal/accountvalidation
run_target authserver_encryption authserver 30 ./internal/encryption
run_target authserver_backchannel authserver 30 ./internal/backchannel
run_target authserver_handlers_token authserver 60 \
  internal/handlers/handler_token.go \
  internal/handlers/handler_token_authorization_code.go \
  internal/handlers/handler_token_client_credentials.go \
  internal/handlers/handler_token_password.go \
  internal/handlers/handler_token_refresh_token.go \
  internal/handlers/token_dpop.go
run_target authserver_handlers_authorize authserver 60 \
  internal/handlers/handler_authorize.go \
  internal/handlers/handler_authorize_post.go
run_target adminconsole_oauthclient adminconsole 30 ./internal/oauthclient
run_target adminconsole_middleware adminconsole 30 ./internal/middleware

# 5. Join go-mutesting stdout checksums with the classified JSONL records.
#    Sample runs write $BASE/results/sample.csv; full runs stage to a temp file,
#    verify all 18 inputs and mutant counts, and write the comparison CSV
#    ($OUT_CSV, defaulting to $BASE/results/go-mutesting-rerun.csv) atomically,
#    leaving the tracked baseline ($BASELINE_CSV) untouched for diffing.
BASELINE_CSV="$REPO_ROOT/docs/development/test-audit/go-mutesting-baseline.csv"
if [ -n "$TARGETS_FILTER" ]; then
  OUT_CSV="$BASE/results/sample.csv"
else
  OUT_CSV="${OUT_CSV:-$BASE/results/go-mutesting-rerun.csv}"
fi

python3 - "$BASE/results" "$OUT_CSV" "$TARGETS_FILTER" <<'PY'
import collections, csv, json, os, re, sys

results_dir, out_csv, filter_str = sys.argv[1:4]
TARGETS = [
    ("core_rfc3986", "core/rfc3986", "core"),
    ("core_oauth", "core/oauth", "core"),
    ("core_sessionstore", "core/sessionstore", "core"),
    ("authserver_urlmatch", "authserver/internal/urlmatch", "authserver"),
    ("authserver_protocolvalidation", "authserver/internal/protocolvalidation", "authserver"),
    ("authserver_issuance", "authserver/internal/issuance", "authserver"),
    ("authserver_dpop", "authserver/internal/dpop", "authserver"),
    ("authserver_usersession", "authserver/internal/usersession", "authserver"),
    ("authserver_permissions", "authserver/internal/permissions", "authserver"),
    ("authserver_revocation", "authserver/internal/revocation", "authserver"),
    ("authserver_ratelimit", "authserver/internal/ratelimit", "authserver"),
    ("authserver_accountvalidation", "authserver/internal/accountvalidation", "authserver"),
    ("authserver_encryption", "authserver/internal/encryption", "authserver"),
    ("authserver_backchannel", "authserver/internal/backchannel", "authserver"),
    ("authserver_handlers_token", "authserver/internal/handlers (token)", "authserver"),
    ("authserver_handlers_authorize", "authserver/internal/handlers (authorize)", "authserver"),
    ("adminconsole_oauthclient", "adminconsole/internal/oauthclient", "adminconsole"),
    ("adminconsole_middleware", "adminconsole/internal/middleware", "adminconsole"),
]
known = {slug for slug, _, _ in TARGETS}
requested = filter_str.split() if filter_str.strip() else [slug for slug, _, _ in TARGETS]
unknown = [s for s in requested if s not in known]
if unknown:
    raise SystemExit(f"unknown target slug(s): {unknown}")
req_set = set(requested)
selected = [t for t in TARGETS if t[0] in req_set]

sum_re = re.compile(
    r"^The mutation score is ([0-9.]+) \((\d+) passed, (\d+) failed, (\d+) duplicated, (\d+) skipped, total is (\d+)\)$",
    re.M,
)
line_re = re.compile(
    r"^(PASS|FAIL|SKIP|UNKOWN exit code for) \"([^\"]+)\" with checksum ([0-9a-f]{32})$",
    re.M,
)

rows = []
summaries = []
for slug, label, mod in selected:
    stdout_path = f"{results_dir}/{slug}.stdout"
    jsonl_path = f"{results_dir}/{slug}.jsonl"
    for p in (stdout_path, jsonl_path):
        if not os.path.isfile(p):
            raise SystemExit(f"missing expected input: {p}")
    stdout = open(stdout_path, encoding="utf-8").read()
    m = sum_re.search(stdout)
    if not m:
        raise SystemExit(f"missing go-mutesting summary line in {stdout_path}")
    raw_p, raw_f, raw_d, raw_s, raw_tot = map(int, m.groups()[1:])
    by_mf = {r["mutation_file"]: r for r in map(json.loads, open(jsonl_path, encoding="utf-8"))}
    matches = line_re.findall(stdout)
    if len(matches) != raw_tot:
        raise SystemExit(f"{slug}: expected {raw_tot} unique mutants from summary, found {len(matches)} lines")
    counts = collections.Counter()
    for _, mf, cksum in matches:
        if mf not in by_mf:
            raise SystemExit(f"{slug}: missing classifier JSONL record for {mf}")
        r = by_mf[mf]
        rel = "src/%s/%s" % (mod, r["original_file"].lstrip("./"))
        rows.append([label, rel, cksum, r["hunk"], r["outcome"]])
        counts[r["outcome"]] += 1
    if sum(counts.values()) != raw_tot:
        raise SystemExit(f"{slug}: classified count {sum(counts.values())} != summary total {raw_tot}")
    summaries.append(
        f"{label:42s} raw={raw_p}P/{raw_f}F/{raw_d}D/{raw_s}S uniq={raw_tot} "
        f"caught={counts['caught']} nobld={counts['did not build']} "
        f"tmout={counts['timed out']} surv={counts['surviving']} fail={counts['run failed']}"
    )

os.makedirs(os.path.dirname(out_csv) or ".", exist_ok=True)
tmp_csv = out_csv + ".tmp"
with open(tmp_csv, "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["target", "file", "checksum", "hunk", "outcome"])
    w.writerows(rows)
os.replace(tmp_csv, out_csv)

for s in summaries:
    print(s)
print(f"Wrote {len(rows)} rows to {out_csv}")
PY
```

### Cross-tier mutation baseline (15 hand-written changes)

From the repository root on the host (at `a5d0e1f46`, or at any later commit for #1058), with the issue dev container stack up (`$PLACIDO_REPO/.placido/stack.sh up`). Each change runs sequentially against the three tiers; after each run, the script inspects the newly created `/tmp/goiabada-tests-*` log directory inside the dev container and credits a tier as `CAUGHT` only when a `^--- FAIL:` test line appears with no `[build failed]` / `[setup failed]` or formatting-guard failure. Note that `M5`'s `--replace` includes the unchanged preceding `ExecSQL` line so it matches uniquely in `user_session.go` while changing only `generation` to `generation-1`.

To rerun a single change against one tier (for example `M1` against `integration`), pass `M1:integration` after `python3 -` (`python3 - M1:integration <<'PY'`).

```bash
python3 - <<'PY'
import os, re, subprocess, sys

stack = os.path.join(os.environ["PLACIDO_REPO"], ".placido", "stack.sh")
tiers = {
    "unit": [stack, "run", "--type", "modules", "--no-build"],
    "data": [stack, "run", "--type", "data", "--db", "sqlite", "--no-build"],
    "integration": [stack, "run", "--type", "integration", "--db", "sqlite"],
}
mutations = [
    ("M1", "src/authserver/internal/protocolvalidation/token_grant_authorization_code.go",
     "\t\tif codeEntity.CodeChallenge.String != codeChallenge {",
     "\t\tif codeEntity.CodeChallenge.String == codeChallenge && false {"),
    ("M2", "src/authserver/internal/permissions/permission_checker.go",
     "\t\tif holder != nil && holdsPermission(holder, resolution.Permission.ID) {",
     "\t\tif holder != nil {"),
    ("M3", "src/authserver/internal/dpop/dpop.go",
     "\t\tif !hasATH || subtle.ConstantTimeCompare([]byte(ath), []byte(want)) != 1 {",
     "\t\tif !hasATH && subtle.ConstantTimeCompare([]byte(ath), []byte(want)) != 1 {"),
    ("M4", "src/authserver/internal/data/commondb/revoked_access_token.go",
     "\t\treturn !engineFoldedTheMatch(found, jti), nil",
     "\t\treturn engineFoldedTheMatch(found, jti), nil"),
    ("M5", "src/authserver/internal/data/commondb/user_session.go",
     "\tresult, err := d.ExecSQL(ctx, tx, promoteUserSessionGeneration.text(d.Dialect),\n\t\tgeneration, time.Now().UTC(), userSessionID)",
     "\tresult, err := d.ExecSQL(ctx, tx, promoteUserSessionGeneration.text(d.Dialect),\n\t\tgeneration-1, time.Now().UTC(), userSessionID)"),
    ("M6", "src/authserver/internal/data/commondb/code.go",
     "\t\ttrue, time.Now().UTC(), sessionIdentifier, false)",
     "\t\tfalse, time.Now().UTC(), sessionIdentifier, false)"),
    ("M7", "src/authserver/internal/urlmatch/redirect_uri.go",
     '\tif !u.IsAbs() || strings.Contains(raw, "#") {',
     "\tif !u.IsAbs() {"),
    ("M8", "src/authserver/internal/protocolvalidation/repeated_parameters.go",
     "\t\tif len(values[name]) > 1 {",
     "\t\tif len(values[name]) > 2 {"),
    ("M9", "src/authserver/internal/data/commondb/user.go",
     "\t\tcase likeEscapeChar, '%', '_', '[':",
     "\t\tcase likeEscapeChar, '_', '[':"),
    ("M10", "src/authserver/internal/issuance/claims.go",
     '\ttoken.Header["typ"] = AccessTokenHeaderType',
     '\ttoken.Header["typ"] = "JWT"'),
    ("M11", "src/authserver/internal/issuance/claims.go",
     "\tleftHalf := hash[:len(hash)/2] // Left-most half (16 bytes for SHA256)",
     "\tleftHalf := hash[len(hash)/2:] // Left-most half (16 bytes for SHA256)"),
    ("M12", "src/authserver/internal/handlers/handler_well_known_oidc_config.go",
     '\t\t\tCodeChallengeMethodsSupported:             []string{"S256"},',
     '\t\t\tCodeChallengeMethodsSupported:             []string{"plain"},'),
    ("M13", "src/authserver/internal/data/commondb/code.go",
     "\treturn rowsAffected == 1, nil",
     "\treturn rowsAffected >= 0, nil"),
    ("M14", "src/authserver/internal/data/commondb/refresh_token.go",
     "\treturn rowsAffected == 1, nil",
     "\treturn rowsAffected >= 0, nil"),
    ("M15", "src/authserver/internal/data/commondb/dpop_proof.go",
     "\t\treturn false, nil",
     "\t\treturn true, nil"),
]

def log_dirs():
    out = subprocess.check_output([stack, "exec", "ls -1d /tmp/goiabada-tests-* 2>/dev/null || true"], text=True)
    return {line.strip() for line in out.splitlines() if line.strip()}

by_id = {m[0]: m for m in mutations}
pairs = sys.argv[1:] or [f"{m[0]}:{t}" for m in mutations for t in ("unit", "data", "integration")]

for pair in pairs:
    mid, tier = pair.split(":")
    _, path, old, new = by_id[mid]
    before = log_dirs()
    proc = subprocess.run(
        ["placido", "mutate", path, "--replace", old, "--with", new, "--", *tiers[tier]],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    new_dirs = sorted(log_dirs() - before)
    log_dir = new_dirs[-1] if new_dirs else ""
    fails, build_err, gofmt_err = [], False, False
    if log_dir:
        out = subprocess.check_output(
            [stack, "exec", f"grep -hE '^--- FAIL:|\\[(build|setup) failed\\]' {log_dir}/*.log 2>/dev/null || true"],
            text=True,
        )
        for line in out.splitlines():
            if "[build failed]" in line or "[setup failed]" in line:
                build_err = True
            if m := re.match(r"^--- FAIL:\s+(\S+)", line):
                if "Gofmt" in m.group(1):
                    gofmt_err = True
                fails.append(m.group(1))
    first = proc.stdout.splitlines()[0] if proc.stdout else ""
    status = "SURVIVED" if first.upper().startswith("SURVIVED") else (
        "BUILD_FAIL" if build_err else ("GOFMT_FAIL" if gofmt_err else ("CAUGHT" if fails else "UNCREDITED"))
    )
    print(f"{mid:3s} {tier:11s} {status:10s} fails={len(fails):3d} sample={fails[0] if fails else '-'}", flush=True)
PY
```

