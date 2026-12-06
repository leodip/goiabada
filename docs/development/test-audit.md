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

Review of the four Go unit tiers (`src/core/...`, `src/authserver/{cmd,internal,web}`, `src/adminconsole/...`, and `src/cmd/goiabada-setup`), cut by area across 19 review slices (`slice-2` through `slice-20`), followed by two slices for costly tests (slices 21 and 22) and final baseline verification (slice 23).

#### Starting commit, record files, and method

- **Starting commit (apart from the audit baseline):** `30b99adefecbb83924447ee59f8ad24533439edf` (`30b99adef`). The suite inventory and CI timing baseline above remain at `b88190cb7` (`v1.13.0`), and the coverage baseline remains at `9982677d6`. Between `b88190cb7` and `30b99adef`, #1060 added 15 top-level tests to `src/authserver/cmd/droptestdb/run_tests_script_test.go` for `--cover`, bringing the four Go unit tiers from **8,340** declared top-level tests (1,505 files) to **8,355** declared top-level tests across **1,505** `*_test.go` files (1,451 declaring tests and 54 declaring zero top-level tests: shared helpers, fixtures, `TestMain`, and `//go:build race` / `!race` constant files).
- **Data files and checker:**
  - [unit-tests.csv](test-audit/unit-tests.csv): one row per top-level unit test declared at `30b99adef` plus any test added (`start_package,start_file,start_test,assigned_to,verdict,end_package,end_file,end_test,holds,reason,proof`). Verdicts are `pending` (before review), `kept`, `removed`, `merged`, `rewritten`, `renamed`, `added`, `left to #1049`, or `left to #1054`.
  - [unit-test-files.csv](test-audit/unit-test-files.csv): one line per unit test file, including the 54 files declaring zero tests (`file,tier,package,assigned_to,status,lines,declared_tests,guard_tests` plus per-file starting evidence: git history at `30b99adef`, CI failures from `ci-failures.csv`, plain and race top-level test times from baseline CI run `47515109003` and local runs at `30b99adef`, slowest race test `>= 1.00 s`, wall-clock bound candidates, and `.On(` mock expectation counts).
  - [check-unit-record.go](test-audit/check-unit-record.go): verifies the two CSV files against Go AST declarations parsed at `30b99adef` and in the working tree.
- **Starting per-file evidence summary (at `30b99adef`):** all 1,505 unit test files carry git history; **44** files appear in `ci-failures.csv` (**40** with at least one `fixed with product code` or `fixed in product code alone` run); **133** files contain at least one top-level test of `1.00 s` or more under `-race` (in baseline CI or local race runs); **39** files hold **97** variable-name wall-clock bound candidates (`(after|before|upper|lower)\w* :?= time.Now(`), serving as starting hints alongside full-file reading.
- **Review rules:**
  - *Guard boundary (decision 2):* decided by what each test does, not its filename. Tests opening repository files (Go source, templates, stylesheets, scripts' source, docs pages, workflows, configuration files) and asserting on text or structure — plus all of `src/core/guard`, guard rule tests over synthetic input, and the four support packages (`pkgload`, `refgraph`, `docsreader`, `sourceroot`) — are marked `left to #1049`. The three unit link test files stay `left to #1054`. Mixed files are split test by test in `unit-tests.csv` without moving files in the tree.
  - *Removals (decision 3):* a duplicate is removed or merged only after breaking the product code once with `placido mutate` for the exact failure/boundary the test protects and confirming both the removed test and the named surviving test fail on that change. A removal that held nothing (mock mirror, library behavior, unreachable path) records the criterion and any statements left with no unit test from a before/after tier coverage comparison. Narrow bug-regression tests record their issue and stay when nothing else reproduces the failure; tests that CI history shows failing on a real product bug stay.
  - *Local fixes and cleanup (decision 4):* weak tests of real behavior are rewritten in place to assert caller-observable behavior with independent expected values (and shown to fail on a broken line); misleading names are renamed; single-test gaps in #1051's five areas (authentication/authorization, stored data, untrusted input, external formats, concurrency) are closed in place, while larger gaps are recorded below. Unused test helpers, unexported dead product helpers, and unused mocks go with removals; exported symbols reachable by production code or requests are never removed (the test stays instead).
  - *Flaky wall-clock bounds (#872, decision 6):* the sequence that fails is: (1) the test reads the clock, (2) the code under test reads the clock and drops Go's monotonic reading (e.g., via `.UTC()`, truncation, storage, or serialization), (3) the host wall clock steps backwards (NTP or VM resync), and (4) the test reads the clock again and finds the code's timestamp later than its own bound. Each confirmed wall-clock test is settled in order: (1) use an existing clock field on the type under test and assert the exact instant; (2) add a defaulting clock field on a type built in its own package without changing constructor signatures (including `cleanup.Worker`, plus a test that steps the clock back between two polls); or (3) where neither applies (such as route-table handler functions), allow a one-minute tolerance and record the test under rule 3 (which tolerates backward steps up to one minute, catches errors over one minute, and relies on stored-instant comparisons for lifetime lengths). Tests whose values and bounds keep Go's monotonic reading are untouched.
  - *Costly tests (decision 7):* slice 21 parallelizes `src/authserver/cmd/goiabada-authserver` tests whose resources (DB file, ports held until child listen, temp dirs) are isolated, targeting at most **75 s** (down from the `30b99adef` baseline of **151.3 s** and **149.4 s** in `./run-tests.sh --type internal --race --no-build`) with 10 consecutive passing single-invocation `-race` runs and zero weakened assertions. Slice 22 settles every other non-#1049 test taking `>= 1 s` under `-race` across the three race tiers (`authserver`, `core`, `adminconsole`), never shortening whole-input statistical assertions or removing start-up, migration, shutdown, or timeout tests for cost.
  - *End verification (slice 23):* compares unit coverage block by block between a clean copy of `30b99adef` and the final tree, and compares `go-mutesting` targets whose packages' tests changed against the baseline (by counts where decision 6 edited the target's product file), restoring a test or explaining every loss.

#### Area assignments and starting counts

Every unit package — and every file inside `src/authserver/internal/handlers` and `src/authserver/internal/handlers/apihandlers` — is assigned to exactly one review slice (`slice-2` through `slice-20`), `#1049`, or `#1054`. Mixed files (18 files) are counted in their review slice's file and line totals, while their 32 guard tests are counted in `#1049`'s test total.

| Assignment | Area | Files (`30b99adef`) | Lines (`30b99adef`) | Tests (`30b99adef`) | Tests after #1053 |
|---|---|---:|---:|---:|---:|
| `slice-2` | Core (`src/core/...` outside `guard` and 4 support packages) | 106 | 22,711 | 709 | 696 |
| `slice-3` | Setup wizard (`src/cmd/goiabada-setup`) | 32 | 13,305 | 249 | 248 |
| `slice-4` | Auth server commands, embedded web files, and first start (`cmd/`, `web/`, `bootstrap`, `sessionkeys`, `rsakey`) | 36 | 13,632 | 247 | 249 |
| `slice-5` | Auth server server, configuration, and liveness (`server`, `config`, `liveness`) | 54 | 17,076 | 231 | 228 |
| `slice-6` | Auth server data layer, records, encryption, and cleanup worker (`data/...`, `record`, `encryption`, `cleanup`, `uuid`, `fake`, `testutil/mailpit`) | 75 | 19,361 | 405 | 400 |
| `slice-7` | Protocol and account validation (`protocolvalidation`, `accountvalidation`, `urlmatch`, `clientauth`, `idtokenhint`, `oidc`, `typedcode`) | 55 | 21,622 | 315 | 263 |
| `slice-8` | Tokens, keys, and credentials (`issuance`, `revocation`, `dpop`, `signingkeys`, `backchannel`, `permissions`, `userclaims`, `userconsent`, `otp*`, `parkedrequest`, `passwordhash`, `recovery`) | 72 | 25,227 | 501 | 500 |
| `slice-9` | Sessions, middleware, and rate limits (`middleware`, `ratelimit`, `sessionbackend`, `usersession`, `reqctx`, `turnstile`, `afterresponse`) | 69 | 22,092 | 412 | 403 |
| `slice-10` | Sign-in flow decisions, API shapes, and remaining auth server packages (`authflow`, `ceremony`, `apimapping`, `apiresponse`, `audit`, `useragent`, `usercreation`, `userexport`, `errcode`) | 40 | 15,091 | 257 | 243 |
| `slice-11` | Auth server handlers: sign-in steps (`handlers/` ceremony, `auth_level*`, `auth_pwd*`, `auth_otp*`, `auth_recovery*`, `auth_issue*`, `step_*`) | 35 | 23,475 | 198 | 189 |
| `slice-12` | Auth server handlers: authorize, completion, consent, and token (`handlers/` `authorize*`, `auth_completed*`, `consent*`, `token*`, `form_post*`, `client_authentication*`, `repeated_parameters`) | 43 | 21,898 | 181 | 182 |
| `slice-13` | Auth server handlers: logout, revocation, introspect, client registration, discovery, and rest (`handlers/`) | 45 | 16,093 | 248 | 244 |
| `slice-14` | Auth server API handlers: account API, users, groups, permissions, sessions, and grants (`apihandlers/`) | 56 | 21,311 | 382 | 378 |
| `slice-15` | Auth server API handlers: clients, resources, settings, brand, keys, audit, legal documents, and rest (`apihandlers/`) | 62 | 23,660 | 464 | 464 |
| `slice-16` | Auth server account pages, drawn pages, and emails (`accounthandlers`, `render`, `email*`, `legal*`, `brandasset`, `customcss`, `imageupload`) | 84 | 25,296 | 480 | 480 |
| `slice-17` | Admin console drawn pages (`adminconsole/internal/renderintegration`) | 80 | 19,429 | 446 | 446 |
| `slice-18` | Admin console render, web, server, and command (`render`, `web`, `server`, `cmd/goiabada-adminconsole`) | 105 | 20,822 | 359 | 352 |
| `slice-19` | Admin console handlers (`adminconsole/internal/handlers/...`, `handlertest`) | 130 | 27,066 | 508 | 502 |
| `slice-20` | Admin console API client, OAuth client, middleware, config, and rest (`apiclient`, `oauthclient`, `middleware`, `config`, `session*`, `publicsettings`, `pagination`, `noredirect`, `reqctx`, `upstreammetrics`) | 69 | 17,893 | 366 | 355 |
| `#1049` | Guards, guard rule tests, `src/core/guard`, and 4 guard support packages (254 whole files + 18 mixed files) | 254 | 82,301 | 1,388 | 1,388 (`#1049`) |
| `#1054` | Go unit link test files (3 files; cross-referenced below) | 3 | 424 | 9 | 9 (`#1054`) |
| **Total** | **All four Go unit tiers** (`1,504` files / `468,662` lines after `#1053`) | **1,505** | **469,785** | **8,355** | **8,219** |

Post-review counts for `slice-2` (`+1`), `slice-4` (`+2`), `slice-6` (`+1`), and `slice-19` (`+2`: one coverage-restoration test in slice 23 and `TestHandleAuthenticationPost_SavesBodySecretOnlyWithoutReadingStoredSecret` in review fix) include helper, coverage-restoration, and review-fix tests. Across all 8,407 rows in [unit-tests.csv](test-audit/unit-tests.csv): `6,589` kept, `186` merged, `2` removed, `177` rewritten, `4` renamed, `52` added, `1,388` left to `#1049`, and `9` left to `#1054` (net `-136` top-level tests; `1,247` files read, `1` file removed, `254` left to `#1049`, `3` left to `#1054`).

#### Checking the record against the tree

From the repository root on the host (where `git` can read commit `30b99adef` even inside a git worktree), run:

```bash
# During review slices (verifies start-commit and worktree AST bijection, file lines, and slice assignments):
go run docs/development/test-audit/check-unit-record.go

# Verify a single review slice has no pending tests or unread files remaining:
go run docs/development/test-audit/check-unit-record.go --slice slice-2

# Final check in slice 23 (rejects any remaining pending test or unread file):
go run docs/development/test-audit/check-unit-record.go --final
```

The command reads `30b99adef` directly via `git ls-tree` and `git cat-file --batch` and walks the current working tree across all four unit tiers (skipping `testdata/`), parsing every `*_test.go` with `go/parser` regardless of build tags — so OS-tagged tests such as `TestClassifyConnectionError_AWinsockRefusal` (`_windows_test.go`), `//go:build !race` tests, and zero-test `//go:build race` / `!race` constant files are all verified against `unit-tests.csv` and `unit-test-files.csv`.

[unit-tests.csv](test-audit/unit-tests.csv), [unit-test-files.csv](test-audit/unit-test-files.csv), and [check-unit-record.go](test-audit/check-unit-record.go) hold for the tree at #1053's merge commit, `3e0aae9c4`, where the program passes; later changes to unit tests are not entered in them (run on a later tree, the program reports both the rows whose test is gone or renamed and the new names with no row), and [#1054's section](#link-checks-1054) says what became of the nine tests they name.

#### Guards and support packages left to #1049

Under decision 2, **1,388** top-level tests across **272** files (**254** whole files and **18** mixed files) are left to #1049 and untouched by #1053:

- **Four support packages and their generator consumers:** `src/core/pkgload` (1 file, 40 tests), `src/core/internal/refgraph` (3 files, 60 tests), `src/core/docsreader` (1 file, 32 tests), and `src/core/sourceroot` (1 file, 4 tests) serve the guards and docs tests, and three of them also serve two committed-file generators: `src/core/cmd/ownershipdump` uses `sourceroot`, `refgraph`, and (through `refgraph`) `pkgload`, while `src/authserver/cmd/schemadump` uses `sourceroot`. Any verdict #1049 reaches on those tests also bears on those two generators.
- **Cross-reference to the three Go unit link test files left to #1054 (9 tests):** `src/adminconsole/web/table_links_test.go` (1 test: `TestUICSS_TextLinksAreUnderlinedInTables` — reads both copies of `tailwindcss/ui.css` and `static/main.css` like a stylesheet guard, yet keeps its single `left to #1054` verdict), `src/authserver/internal/emaillinks/reset_links_test.go` (7 tests), and `src/authserver/internal/handlers/accounthandlers/sign_in_link_test.go` (1 test). All three stay with #1054 and are not double-counted in #1049's total.
- **Boundary notes for #1053 behavior files:** `src/core/oauth/pkce_docs_test.go` (`TestDocumentationGoSnippet`) was named `*_docs_test.go` but opened no repository file (it compared an inline Go snippet to `GeneratePKCECodeChallenge`), so it was reviewed in `slice-2`, proven duplicate of `TestGeneratePKCECodeChallenge`, and removed. Conversely, render-integration tests in `src/adminconsole/internal/renderintegration` that draw real templates through `render.Renderer` and also include trailing `fs.ReadFile` checks on companion page scripts (`account_delete_render_test.go`, `account_render_test.go`, `admin_clients_render_test.go`, and callers of `assertListScriptSendsTheLoadedList`) stay in `slice-17` so their template rendering is reviewed here; only the pure script-source tests in `admin_settings_email_render_test.go` and `admin_settings_turnstile_render_test.go` are split into #1049.

| File | Scope | Tests left to #1049 | What each reads |
|---|---|---|
| `src/adminconsole/internal/apiclient/layout_test.go` | whole | **3:** `TestPackageFiles_OneFilePerResource`, `TestPackageFiles_MethodsSitWithTheirResource`, `TestPackageFiles_TestsFollowTheirMethod` | Go source and test files in src/adminconsole/internal/apiclient (directory layout and method-to-file placement) |
| `src/adminconsole/internal/config/deployment_variables_test.go` | whole | **4:** `TestKubernetesManifests_HandThisServerOnlyWhatItReads`, `TestKubernetesManifests_AnUnreadVariableFailsNamingTheFile`, `TestKubernetesManifests_AReferenceToAMissingConfigMapStops`, `TestKubernetesManifests_AWalkFindingNothingFails` | Kubernetes deployment YAML manifests (read variables vs container env) plus guard rule tests |
| `src/adminconsole/internal/config/environment_variables_docs_test.go` | whole | **5:** `TestEnvironmentVariablesDocs_TheTablesAreTheConsolesVariables`, `TestEnvironmentVariablesDocs_ATableDisagreeingWithTheCodeFails`, `TestEnvironmentVariablesDocs_ATableMatchingTheCodePasses`, `TestEnvironmentVariablesDocs_AMissingSectionStops`, `TestEnvironmentVariablesDocs_ASectionWithNoTableStops` | site/src/content/docs/reference/environment-variables.mdx (plus rule tests over synthetic fixtures) |
| `src/adminconsole/internal/config/internal_tls_docs_test.go` | whole | **1:** `TestInternalTLSDocs_NameOnlyVariablesTheConsoleReads` | site/src/content/docs/deploy/kubernetes/internal-tls.mdx |
| `src/adminconsole/internal/config/load_matrix_test.go` | mixed (2/15; rest in slice-20) | **2:** `TestConfigSource_EveryVariableAndFlagHasARow`, `TestFlagRegistrationsInSource` | TestConfigSource_EveryVariableAndFlagHasARow: Reads src/adminconsole/internal/config/config.go (env var regex and AST flag registrations) against configVariables table; TestFlagRegistrationsInSource: Rule test of flagRegistrationsInSource AST guard over synthetic Go source |
| `src/adminconsole/internal/config/monitoring_docs_test.go` | whole | **3:** `TestMonitoringDocs_NameOnlyVariablesTheConsoleReads`, `TestMonitoringDocs_AnUnreadVariableFails`, `TestMonitoringDocs_AMissingSectionStops` | site/src/content/docs/deploy/logs.mdx, site/src/content/docs/deploy/monitoring.mdx, site/src/content/docs/deploy/production-checklist.mdx, site/src/content/docs/troubleshooting/metrics-are-not-scraped.mdx (plus rule tests over synthetic fixtures) |
| `src/adminconsole/internal/config/secrets_docs_test.go` | whole | **7:** `TestSecretsDocs_NameOnlyVariablesTheServersRead`, `TestRotateSecretsDocs_EveryPlatformTellsEveryRotation`, `TestSecretsDocs_AnUnreadVariableFails`, `TestSecretsDocs_AMissingSectionStops`, `TestRotateSecretsDocs_APlatformMissingARotationFails`, `TestRotateSecretsDocs_EveryPlatformTellingEveryRotationPasses`, `TestRotateSecretsDocs_APageWithNoTabsStops` | site/src/content/docs/deploy/kubernetes/secrets.mdx, site/src/content/docs/deploy/rotate-secrets.mdx, site/src/content/docs/deploy/secrets.mdx, site/src/content/docs/deploy/upgrade-goiabada.mdx (plus rule tests over synthetic fixtures) |
| `src/adminconsole/internal/handlers/ajax_writer_lint_test.go` | whole | **1:** `TestHandlers_AjaxHandlersDoNotUsePageWriters` | Go source files under src/adminconsole/internal/handlers (verifies AJAX handlers do not call page writers) |
| `src/adminconsole/internal/handlers/api_error_forwarding_lint_test.go` | whole | **3:** `TestHandlers_APIClientErrorsReachTheClassifier`, `TestHandlers_BlindCatchRuleTable`, `TestHandlers_APIClientGuardRuleTable` | Go source files under src/adminconsole/internal/handlers (verifies API errors reach HandleAPIError* classifiers) plus rule tests |
| `src/adminconsole/internal/handlers/child_package_import_lint_test.go` | whole | **1:** `TestHandlers_ChildPackagesDoNotImportTheParent` | via guard.AssertNoParentImport |
| `src/adminconsole/internal/handlers/credential_read_lint_test.go` | whole | **1:** `TestHandlers_NoCredentialQueryFallback` | via guard.AssertNoCredentialQueryFallback |
| `src/adminconsole/internal/handlers/csrf_lint_test.go` | whole | **1:** `TestHandlers_NoCSRFFieldBind` | Go source files under src/adminconsole/internal/handlers (forbids manual csrfField map binds) |
| `src/adminconsole/internal/handlers/dead_interface_lint_test.go` | whole | **1:** `TestHandlers_NoDeadInterfaces` | via guard.AssertNoDeadInterfaces |
| `src/adminconsole/internal/handlers/error_binding_lint_test.go` | whole | **5:** `TestHandlers_ErrorBindingsCarryNoEnglishSentence`, `TestErrorBindings_FinderRuleTable`, `TestErrorBindings_TheGuardPassesATreeBindingTheCatalog`, `TestErrorBindings_TheGuardFailsOnAnEnglishSentence`, `TestErrorBindings_TheGuardIsFatalOnAWalkThatReachedNothing` | Go source files under src/adminconsole/internal/handlers (forbids literal English error sentences in template binds) plus rule tests |
| `src/adminconsole/internal/handlers/session_rotation_lint_test.go` | whole | **1:** `TestHandlers_SignInRotatesTheSessionIdentifier` | Go source files under src/adminconsole/internal/handlers (verifies sign-in callback rotates session identifier) |
| `src/adminconsole/internal/oauthclient/personal_data_docs_test.go` | whole | **5:** `TestPersonalDataPage_ListsExactlyTheAdminConsolesCookies`, `TestCookieNamesUnder_ReadsTheTableUnderItsHeadingAlone`, `TestCookieNamesUnder_AMissingHeadingIsAnError`, `TestCookieNamesUnder_AHeadingWithNoCookieTableIsAnError`, `TestCookieNamesUnder_ACellThatIsNotOneCodeSpanIsAnError` | site/src/content/docs/deploy/personal-data.mdx |
| `src/adminconsole/internal/publicsettings/docs_test.go` | whole | **1:** `TestDocs_TheConsolesClientSaysHowSoonABrandChangeShows` | site/src/content/docs/concepts/clients.mdx (admin console client brand-cache lifetime) |
| `src/adminconsole/internal/render/apiclient_edge_test.go` | whole | **7:** `TestApiclientEdge_NamesAPIErrorAndUserExportOnly`, `TestApiclientEdge_FinderReadsTheBindingAndNotTheSpelling`, `TestApiclientEdge_FailsOnANameBeyondAPIError`, `TestApiclientEdge_FailsOnADotOrBlankImport`, `TestApiclientEdge_PassesAPIErrorAlone`, `TestApiclientEdge_IsFatalOnAnEmptyRead`, `TestApiclientEdge_IsFatalWhenTheDirectoryIsGone` | Go source files in src/adminconsole/internal/render (apiclient import edge) plus guard rule tests |
| `src/adminconsole/internal/render/session_ended_script_drift_test.go` | whole | **1:** `TestSessionEndedScripts_EveryFetchSiteFollowsTheCode` | JavaScript files under src/adminconsole/web/static (session-ended fetch handling) |
| `src/adminconsole/internal/renderintegration/admin_settings_email_render_test.go` | mixed (2/12; rest in slice-17) | **2:** `TestRender_AdminSettingsEmailScriptWritesNoMarkup`, `TestRender_AdminSettingsEmailScriptTogglesTheEncryptionNotice` | TestRender_AdminSettingsEmailScriptWritesNoMarkup: Reads static/pages/admin-settings-email.js source text to forbid innerHTML/insertAdjacentHTML/outerHTML; TestRender_AdminSettingsEmailScriptTogglesTheEncryptionNotice: Reads static/pages/admin-settings-email.js source text to check encryption notice listener wiring |
| `src/adminconsole/internal/renderintegration/admin_settings_turnstile_render_test.go` | mixed (1/7; rest in slice-17) | **1:** `TestRender_AdminSettingsTurnstileScriptWritesNoMarkup` | TestRender_AdminSettingsTurnstileScriptWritesNoMarkup: Reads static/pages/admin-settings-turnstile.js source text to forbid innerHTML/insertAdjacentHTML/outerHTML |
| `src/adminconsole/internal/renderintegration/console_directions_docs_test.go` | whole | **6:** `TestDocs_DirectionsIntoTheConsoleNameWhatItDraws`, `TestDocs_DirectionsToLabelsTheConsoleLacksFail`, `TestDocs_ATabListOutOfOrderFails`, `TestDocs_DirectionsToLabelsTheConsoleDrawsPass`, `TestDocs_PagesGivingNoDirectionsStop`, `TestDocs_ATabListPageWithoutItsSentenceStops` | site/src/content/docs (plus rule tests over synthetic fixtures) |
| `src/adminconsole/internal/server/agentdocs_lint_test.go` | whole | **1:** `TestAgentDocsAreCurrent` | via guard.AssertAgentDocs |
| `src/adminconsole/internal/server/agreement_pointer_lint_test.go` | whole | **1:** `TestNoAgreementPointers` | via guard.AssertNoAgreementPointers |
| `src/adminconsole/internal/server/architecture_lint_test.go` | whole | **1:** `TestArchitectureBoundaryHolds` | via guard.AssertArchitecture |
| `src/adminconsole/internal/server/body_limit_test.go` | mixed (1/4; rest in slice-18) | **1:** `TestBodyLimitPolicy_TheUploadRowFollowsTheUploadPage` | TestBodyLimitPolicy_TheUploadRowFollowsTheUploadPage: Reads static/image-upload.js source text to hold uploadBodyLimit to maxSize |
| `src/adminconsole/internal/server/context_value_lint_test.go` | whole | **1:** `TestContextValuesThroughAccessors` | via guard.AssertContextValuesThroughAccessors |
| `src/adminconsole/internal/server/error_codes_doc_lint_test.go` | whole | **1:** `TestErrorCodeDocMatchesTheCatalog` | via guard.AssertErrorCodeDoc |
| `src/adminconsole/internal/server/errors_lint_test.go` | whole | **1:** `TestNoLegacyErrors` | via guard.AssertNoLegacyErrors |
| `src/adminconsole/internal/server/get_route_verb_lint_test.go` | whole | **6:** `TestInitRoutes_NoGetIsNamedForAStateChange`, `TestCamelWords_SplitsWholeWords`, `TestGetRouteVerbs_TheGuardPassesATreeOfReadOnlyGets`, `TestGetRouteVerbs_TheGuardFailsOnAGetNamedForAStateChange`, `TestGetRouteVerbs_TheGuardIsFatalOnAWalkThatReachedNothing`, `TestGetRouteVerbs_TheGuardRefusesEveryPromisedVerbInEitherRegistrationShape` | src/adminconsole/internal/server/routes.go via go/parser (forbids state-changing verb names on GET routes) plus rule tests |
| `src/adminconsole/internal/server/gofmt_lint_test.go` | whole | **1:** `TestGoSourcesAreGofmted` | via guard.AssertGofmted |
| `src/adminconsole/internal/server/literal_stack_secret_lint_test.go` | whole | **1:** `TestNoLiteralStackSecrets` | via guard.AssertNoLiteralStackSecrets |
| `src/adminconsole/internal/server/metrics_listener_test.go` | mixed (1/5; rest in slice-18) | **1:** `TestMetricsCatalog_TheAdminConsoleRegistryIsTheDocumentedOne` | TestMetricsCatalog_TheAdminConsoleRegistryIsTheDocumentedOne: Reads site/src/content/docs/deploy/monitoring.mdx via guard.AssertMetricsCatalog |
| `src/adminconsole/internal/server/mockery_pin_lint_test.go` | whole | **1:** `TestGeneratedMocksArePinned` | via guard.AssertGeneratedMocksArePinned |
| `src/adminconsole/internal/server/not_called_arity_lint_test.go` | whole | **1:** `TestNotCalledArity` | via guard.AssertNotCalledArity |
| `src/adminconsole/internal/server/shutdown_budget_test.go` | whole | **3:** `TestDeploymentFiles_GracePeriodsCoverTheShutdownBudget`, `TestDeploymentFiles_AShortGracePeriodFailsNamingTheFile`, `TestDeploymentFiles_AWalkFindingNothingFails` | Kubernetes/Compose deployment files (adminconsole shutdown grace period) plus guard rule tests |
| `src/adminconsole/internal/server/slog_lint_test.go` | whole | **3:** `TestSlogConvention`, `TestAuditLogContext`, `TestRequestPathContext` | via guard.AssertAuditLogContext, guard.AssertRequestPathContext, guard.AssertSlogConvention |
| `src/adminconsole/internal/server/stale_close_lint_test.go` | whole | **1:** `TestEachDeferredBodyCloseHoldsItsOwnResponse` | via guard.AssertNoStaleDeferredBodyCloses |
| `src/adminconsole/internal/server/symbol_ownership_lint_test.go` | whole | **1:** `TestCoreSymbolOwnershipHolds` | via guard.AssertSymbolOwnership |
| `src/adminconsole/web/arabic_letter_spacing_test.go` | whole | **1:** `TestUICSS_ArabicLettersAreNotSpaced` | src/adminconsole/web/tailwindcss/ui.css, src/authserver/web/tailwindcss/ui.css, and both static/main.css (Arabic letter-spacing rules) |
| `src/adminconsole/web/autocomplete_test.go` | whole | **2:** `TestTemplates_EveryPasswordFieldNamesItsAutocomplete`, `TestAutocompleteMatchers_ReadOnlyTheRealAttributes` | Embedded templates under src/adminconsole/web/template (password autocomplete attributes) plus matcher rule test |
| `src/adminconsole/web/brand_palette_script_test.go` | mixed (1/28; rest in slice-18) | **1:** `TestBrandPaletteJS_DeclaresNothingGlobal` | TestBrandPaletteJS_DeclaresNothingGlobal: Reads static/pages/brand-palette.js source text to forbid top-level declarations and require use strict |
| `src/adminconsole/web/brand_preview_script_test.go` | mixed (2/22; rest in slice-18) | **2:** `TestBrandPreviewJS_ShadowsAreUICSSs`, `TestBrandPreviewJS_TheSampleReadsTheKitsTokens` | TestBrandPreviewJS_ShadowsAreUICSSs: Reads src/adminconsole/web/tailwindcss/ui.css to match panel shadow tokens; TestBrandPreviewJS_TheSampleReadsTheKitsTokens: Reads src/adminconsole/web/tailwindcss/ui.css to check .brand-sample radius and font tokens |
| `src/adminconsole/web/dialog_answer_lint_test.go` | whole | **3:** `TestUtilsJS_DialogClosesBeforeItsAnswerRuns`, `TestDialogAnswer_TheRule`, `TestDialogAnswer_ASourceWithoutTheHelperIsNotRead` | Embedded static/utils.js (verifies showModalDialog and dialog answer wiring) plus rule tests |
| `src/adminconsole/web/dialog_markup_finder_test.go` | whole | *(0 tests — guard helper / `TestMain`)* | Guard helper: tokenizes embedded scripts for dialog_markup_lint_test.go and dialog_markup_rules_test.go |
| `src/adminconsole/web/dialog_markup_lint_test.go` | whole | **1:** `TestDialogMessages_MarkupOnlyThroughTheBuilder` | via guard.AssertNoHTMLSinks |
| `src/adminconsole/web/dialog_markup_rules_test.go` | whole | **5:** `TestDialogMessages_TheRefusedShapes`, `TestDialogMessages_TheAllowedShapes`, `TestDialogMessages_FailsOnAFault`, `TestDialogMessages_PassesOnACleanTree`, `TestDialogMessages_AWalkThatReachesNothingIsFatal` | Rule tests over synthetic fstest.MapFS fixtures for dialog_markup_lint_test.go's assertDialogMessages guard |
| `src/adminconsole/web/form_guard_lint_test.go` | whole | **4:** `TestFormGuard_EveryHeldFormIsTakenOver`, `TestFormGuard_PassesOnACleanTree`, `TestFormGuard_FailsOnAFault`, `TestFormGuard_AWalkThatReachesNothingIsFatal` | static/extra.js, static/form-guard.js, static/form-post.js, static/pages/ (+50 more) (plus rule tests over synthetic fixtures) |
| `src/adminconsole/web/header_scroll_offset_test.go` | whole | **2:** `TestUICSS_ScrollPaddingKeepsTheFocusClearOfTheHeader`, `TestAppHeader_DrawnByTheConsolesMenuLayoutAlone` | src/adminconsole/web/tailwindcss/ui.css, static/main.css, template/layouts/menu_layout.html, and src/authserver/web/template (scroll padding and app-header placement) |
| `src/adminconsole/web/html_sink_lint_test.go` | whole | **1:** `TestServedPages_HandNoDataToAnHTMLParser` | static/pages/legal-document-preview.js, static/utils.js, static/vendor, static/vendor/ |
| `src/adminconsole/web/japanese_phrase_break_test.go` | whole | **1:** `TestUICSS_JapaneseLabelsBreakBetweenPhrases` | Both copies of tailwindcss/ui.css and static/main.css (Japanese word-break rules) |
| `src/adminconsole/web/korean_word_break_test.go` | whole | **1:** `TestUICSS_KoreanTextBreaksAtSpaces` | Both copies of tailwindcss/ui.css and static/main.css (Korean word-break rules) |
| `src/adminconsole/web/ltr_block_alignment_test.go` | whole | **1:** `TestUICSS_LeftToRightBlocksLineUpWithTheirPage` | Both copies of tailwindcss/ui.css and static/main.css (LTR block alignment in RTL pages) |
| `src/adminconsole/web/password_toggle_test.go` | whole | **4:** `TestTemplates_EveryPasswordFieldHasItsShowHideButton`, `TestLayouts_LoadTheScriptThatRegistersPasswordToggles`, `TestClientAuthenticationJS_UsesTheSharedPasswordToggle`, `TestUICSS_HidesEdgesRevealControlBesideAShownButton` | Embedded templates under src/adminconsole/web/template, static/shell.js, static/pages/admin-clients-authentication.js, tailwindcss/ui.css, and static/main.css |
| `src/adminconsole/web/pointing_icons_test.go` | whole | **2:** `TestTemplates_IconsThatPointFlipInRightToLeft`, `TestUICSS_FlipInRTLMirrorsOnlyRightToLeft` | Embedded templates under src/adminconsole/web/template, both copies of tailwindcss/ui.css and static/main.css (flip-in-rtl icons) |
| `src/adminconsole/web/relative_time_break_test.go` | whole | **2:** `TestUICSS_ARelativeTimeKeepsItsWordsWhole`, `TestTemplates_ARelativeTimeIsDrawnInACellSince` | Embedded templates under src/adminconsole/web/template and both copies of tailwindcss/ui.css and static/main.css (.cell-since rules) |
| `src/adminconsole/web/script_button_lint_test.go` | whole | **8:** `TestScriptButtons_PlainAndNamed`, `TestScriptButtons_TheRule`, `TestScriptButtons_AWalkThatReachesNothingCountsNothing`, `TestScriptButtons_FailsOnAFault`, `TestScriptButtons_PassesOnACleanTree`, `TestScriptButtons_AWalkThatReachesNothingIsFatal`, `TestSearchForms_NeverSubmitNatively`, `TestSearchForms_TheRule` | static/pages/user-search.js, template/admin_groups_members_add.html, template/admin_resources_users_with_permission_add.html, template/bad.html (+2 more) (plus rule tests over synthetic fixtures) |
| `src/adminconsole/web/sign_out_script_lint_test.go` | whole | **3:** `TestUtilsJS_SubmitSignOutPostsTheSignOutForm`, `TestTemplates_TheSessionsPagesPostTheSignOutRatherThanNavigateToIt`, `TestTemplates_SignOutNavigationRecognisesTheShapesItRefuses` | static/, static/pages/user-sessions.js |
| `src/adminconsole/web/simplified_chinese_label_wrap_test.go` | whole | **1:** `TestUICSS_ChineseLabelsDoNotEndInOneCharacterAlone` | Both copies of tailwindcss/ui.css and static/main.css (Simplified Chinese label wrapping) |
| `src/adminconsole/web/static_lint_test.go` | whole | **7:** `TestUtilsJS_ErrorDescriptionReachesTheDialogAsText`, `TestUtilsJS_EscapeHTMLEscapes`, `TestImageUploadJS_ReadsErrorDescription`, `TestUtilsJS_ModalTitleFollowsTheStatus`, `TestUtilsJS_DialogMarkupEscapesEveryValue`, `TestUtilsJS_DialogMarkupBrandIsPrivate`, `TestStaticScripts_ParseWithinTheSyntaxCap` | Embedded scripts under src/adminconsole/web/static (static script lint, image-upload.js, utils.js, HTML sinks, script syntax) |
| `src/adminconsole/web/tab_bar_test.go` | whole | **1:** `TestUICSS_AWrappedTabBreaksItsText` | Both copies of tailwindcss/ui.css and static/main.css (wrapped tab-bar text break) |
| `src/adminconsole/web/table_label_colon_test.go` | whole | **1:** `TestUICSS_StackedTableLabelsEndInEachLanguagesColon` | Both copies of tailwindcss/ui.css and static/main.css (stacked table label colon rules) |
| `src/adminconsole/web/table_label_isolate_test.go` | whole | **1:** `TestUICSS_AStackedTablesLabelIsIsolatedFromItsValue` | Both copies of tailwindcss/ui.css and static/main.css (stacked table label bidi isolation) |
| `src/adminconsole/web/template_lint_test.go` | whole | **7:** `TestTemplates_NoHTMLInTitle`, `TestTemplates_NoCSRFField`, `TestTemplates_NewTabLinksSaySo`, `TestTemplates_AreWellFormed`, `TestPages_NameOnlyClassesMainCSSDraws`, `TestMainCSS_NamesNoPhysicalSide`, `TestTemplates_KeepTheStylingContract` | static/main.css |
| `src/adminconsole/web/template_text_font_test.go` | whole | **1:** `TestUICSS_RightToLeftTemplateTextIsNotMonospace` | Both copies of tailwindcss/ui.css, static/main.css, and template/admin_settings_email_template.html (RTL template text font) |
| `src/adminconsole/web/utils_searchable_test.go` | mixed (3/4; rest in slice-18) | **3:** `TestUtilsJS_SearchableListsReadThePurposeAndCallingCode`, `TestUtilsJS_SearchableFilterFoldsWithSearchableText`, `TestUtilsJS_SearchableFieldTurnsOffCorrection` | Pure source-text guards reading static/utils.js and template/account_phone.html without executing JS (reclassified from slice-18 under decision 2) |
| `src/adminconsole/web/vendored_rules_test.go` | whole | **3:** `TestVendoredLibraries_AdmitsAPinnedTree`, `TestVendoredLibraries_RefusesEachMismatch`, `TestVendoredLibraries_IsFatalOverNothing` | Rule tests over synthetic MapFS and versions.yaml fixtures for vendored_test.go's assertVendoredLibraries guard |
| `src/adminconsole/web/vendored_test.go` | whole | **4:** `TestTemplates_LoadNoScriptOrStylesheetFromAnotherOrigin`, `TestMainCSS_HoldsEveryClassTheCatalogsWrite`, `TestVendoredLibraries_AreTheFilesVersionsYAMLPins`, `TestUICSS_IsTheAuthServersCopy` | Embedded templates, i18n catalogs vs static/main.css, src/authserver/versions.yaml vs static/vendor SHA-256s, and both copies of tailwindcss/ui.css |
| `src/authserver/cmd/goiabada-authserver/healthcheck_docs_test.go` | whole | **1:** `TestComposePage_HealthChecksSayWhatTheCommandReads` | site/src/content/docs/deploy/docker-compose.mdx |
| `src/authserver/cmd/goiabada-authserver/recover_docs_test.go` | whole | **4:** `TestLockedOutPage_TheRecoveryNamesTheFlagsTheUsageSpells`, `TestDeployPages_TheRecoveryRunsInEachDeploymentShape`, `TestLockedOutPage_TheTurnstileEscapeRunsInEachDeploymentShape`, `TestLockedOutPage_TheAdminConsoleURIsRecoveryRunsInEachDeploymentShape` | site/src/content/docs/deploy/docker-compose.mdx, site/src/content/docs/deploy/kubernetes/overview.mdx, site/src/content/docs/deploy/native-binaries.mdx, site/src/content/docs/guides/require-a-turnstile-challenge.mdx (+3 more) |
| `src/authserver/cmd/goiabada-authserver/reencrypt_docs_test.go` | whole | **5:** `TestRotateSecretsPage_TheAESKeyRunsReencryptInEachDeploymentShape`, `TestRotateSecretsPage_TheAESKeyRotatesThroughRestartsAlone`, `TestRotateSecretsPage_TheSampleKeyRotationStopsEveryAuthServerFirst`, `TestKubernetesSecretsPage_TheSealedAESKeyGoesInAsThePreviousKeyBeforeTheSwap`, `TestDataKeyDocs_EveryPageMovingTheDataNamesReencrypt` | site/src/content/docs/deploy/kubernetes/secrets.mdx, site/src/content/docs/deploy/native-binaries.mdx, site/src/content/docs/deploy/rotate-secrets.mdx, site/src/content/docs/deploy/secrets.mdx (+2 more) |
| `src/authserver/cmd/goiabada-authserver/release_workflow_test.go` | whole | **6:** `TestReleaseWorkflow_TheDraftNamesTheDigests`, `TestReleaseWorkflow_TheWizardIsBuiltWithTheDigests`, `TestReleaseWorkflow_TheRealWizardIsBuiltWithTheDigestsTheImagesJobPushed`, `TestReleaseWorkflow_TheRealDraftNamesTheDigestsTheImagesJobPushed`, `TestReleaseWorkflow_TheDraftIsCreatedWithTheReferencesAboveTheGeneratedNotes`, `TestReleaseWorkflow_TheDraftIsNotCreatedWithoutBothDigests` | .github/workflows/release.yml (wizard digest args and draft release notes) plus workflow parser rule tests |
| `src/authserver/cmd/goiabada-authserver/upgrade_docs_test.go` | whole | **4:** `TestUpgradePage_TheRollbackIsWhatMigrateDoes`, `TestUpgradePage_TheNativeRollbackRunsAsTheService`, `TestUpgradePage_APinnedDeploymentChangesTheTagAndTheDigestTogether`, `TestUpgradePage_ThePinningSectionNamesTheFormsTheReleaseSpells` | site/src/content/docs/deploy/native-binaries.mdx, site/src/content/docs/deploy/upgrade-goiabada.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/audit/events_catalog_lint_test.go` | whole | **14:** `TestAuditCatalog_MatchesTheDeclarations`, `TestAuditCatalog_TheGuardFailsOnADeclarationMissingFromTheCatalog`, `TestAuditCatalog_TheGuardFailsOnACatalogEntryThatIsNotDeclared`, `TestAuditCatalog_TheGuardPassesAMatchingPair`, `TestAuditCatalog_TheGuardIsFatalWhenItParsesNoDeclarations`, `TestAuditCatalog_TheGuardIsFatalWhenItParsesNoCatalog`, `TestAuditCatalog_TheGuardFailsWhenTheFileAndTheBinaryDisagree`, `TestAuditCatalog_TheParserKeepsDigitsWhole`, `TestAuditCatalog_ACatalogEntryThatIsNotAnIdentifierIsReportedAsWritten`, `TestAuditCatalog_TheGuardFailsOnADeclarationOutsideTheCatalogFile`, `TestAuditCatalog_TheSiblingScanPassesAPackageWhoseOtherFilesDeclareNoEvents`, `TestAuditCatalog_TheSiblingScanReadsTheRestOfThePackage`, `TestAuditCatalog_TheSiblingScanReadsEveryProductionFileAndNotJustTheFirst`, `TestAuditCatalog_TheGuardFailsOnAnEventNameDeclaredWithVar` | Go source files in src/authserver/internal/audit (holds EventTypes catalog to declared audit event constants) plus rule tests |
| `src/authserver/internal/authflow/authorization_parking_test.go` | mixed (1/2; rest in slice-10) | **1:** `TestAuthorizeParkedParameters_CoverEveryRead` | TestAuthorizeParkedParameters_CoverEveryRead: Parses src/authserver/internal/authflow/authorization.go via go/parser to check authorizeParkedParameters covers every read |
| `src/authserver/internal/authflow/authorization_test.go` | mixed (1/4; rest in slice-10) | **1:** `TestAuthorizeRequestParameters_EveryReadIsListed` | TestAuthorizeRequestParameters_EveryReadIsListed: Parses src/authserver/internal/authflow/authorization.go via go/parser to check authorizeRequestParameters covers every read |
| `src/authserver/internal/authflow/completion_plan_lint_test.go` | whole | **5:** `TestCompletionPlanModes_BuiltOnlyByTheirConstructors`, `TestCompletionPlanModes_TheFinderTellsAConstructorFromAnyOtherSite`, `TestCompletionPlanModes_TheGuardFailsOnALiteralOutsideItsConstructor`, `TestCompletionPlanModes_TheGuardPassesModesBuiltByTheirConstructors`, `TestCompletionPlanModes_TheGuardIsFatalOnAnEmptyRead` | Go source files under src/authserver/internal/authflow (holds CompletionPlan mode values to their constructors) plus rule tests |
| `src/authserver/internal/authflow/concept_docs_test.go` | whole | **12:** `TestConceptDocs_TheSilentChecksAreTheCodesRefusalsInOrder`, `TestConceptDocs_TheSignInTableIsWhatTheCeremonyEndsWith`, `TestConceptDocs_ASilentChecksTableOutOfOrderFails`, `TestConceptDocs_ASilentChecksTableMissingARefusalFails`, `TestConceptDocs_ASilentChecksTableWithAnExtraRowFails`, `TestConceptDocs_ASilentChecksTableAgreeingWithTheCodePasses`, `TestConceptDocs_ASilentChecksTableWithoutItsColumnsStops`, `TestConceptDocs_AMissingSilentChecksSectionStops`, `TestConceptDocs_ASignInTableDisagreeingWithTheCodeFails`, `TestConceptDocs_ASignInTableNamingARowTwiceFails`, `TestConceptDocs_ASignInTableAgreeingWithTheCodePasses`, `TestConceptDocs_ASignInSectionWithNoTableStops` | site/src/content/docs/concepts/acr-and-amr.mdx, site/src/content/docs/concepts/prompt.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/authflow/consent_docs_test.go` | whole | **5:** `TestConceptDocs_TheConsentTableIsWhenTheCodeShowsTheScreen`, `TestConceptDocs_AConsentTableDisagreeingWithTheCodeFails`, `TestConceptDocs_AConsentTableAgreeingWithTheCodePasses`, `TestConceptDocs_AConsentTableWithoutItsColumnsStops`, `TestConceptDocs_AMissingConsentSectionStops` | site/src/content/docs/concepts/clients.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/authflow/import_lint_test.go` | whole | **6:** `TestAuthflow_ReachesNoHTTP`, `TestAuthflow_ReachesNoHTTP_TheFinderTellsARefusedImportFromALookAlike`, `TestAuthflow_ReachesNoHTTP_TheGuardFailsOnARefusedImport`, `TestAuthflow_ReachesNoHTTP_TheGuardFailsOnTheCoreRequestPackages`, `TestAuthflow_ReachesNoHTTP_TheGuardPassesAPackageOffHTTP`, `TestAuthflow_ReachesNoHTTP_TheGuardIsFatalOnAnEmptyRead` | Go source files under src/authserver/internal/authflow (forbids net/http and reqctx imports) plus rule tests |
| `src/authserver/internal/authflow/manage_account_consent_docs_test.go` | whole | **5:** `TestConceptDocs_TheConsentSectionSaysWhoIsAskedForManageAccount`, `TestConceptDocs_TheSilentConsentChecksNameManageAccount`, `TestConceptDocs_ASilentCheckNotNamingTheScopeFails`, `TestConceptDocs_ASilentCheckNamingTheScopePasses`, `TestConceptDocs_ASilentChecksTableWithoutItsCheckColumnStops` | via guard.AssertSectionSays (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/bootstrap/defaults_docs_test.go` | whole | **7:** `TestConceptDocs_TheDefaultsAreWhatTheSeedWrites`, `TestConceptDocs_ADefaultsTableDisagreeingWithTheSeedFails`, `TestConceptDocs_ADefaultsTableAgreeingWithTheSeedPasses`, `TestConceptDocs_ADefaultOfSeveralWordsIsReadWhole`, `TestConceptDocs_AMissingDefaultsSectionStops`, `TestConceptDocs_ADefaultsRowMissingACellStops`, `TestConceptDocs_ADefaultsSectionWithNoTableStops` | site/src/content/docs/concepts/password-policy.mdx, site/src/content/docs/concepts/refresh-tokens.mdx, site/src/content/docs/concepts/self-registration.mdx, site/src/content/docs/concepts/sessions.mdx (+1 more) (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/ceremony/request_field_write_lint_test.go` | whole | **11:** `TestRequestFields_WrittenOnlyAtAuthorize`, `TestRequestFieldWrites_Finder_RefusesEveryWriteFormAndNoRead`, `TestRequestFieldWrites_Guard_FailsOnAWrite`, `TestRequestFieldWrites_Guard_PassesTheWriterAndTheReads`, `TestRequestFieldWrites_Finder_ReadsAFileOnlyOneBuildSelects`, `TestRequestFieldWrites_Finder_KeepsTwoFilesThatMapToTheSameLine`, `TestRequestFieldWrites_Finder_ReportsAFileThatImportsCAtItsOwnLine`, `TestRequestFieldWrites_Guard_IsFatalOnAPackageThatDoesNotCompile`, `TestRequestFieldWrites_Guard_IsFatalOnAnEmptyRead`, `TestRequestFieldWrites_Guard_IsFatalWithoutAnAuthContext`, `TestRequestFieldWrites_Guard_IsFatalOnAnUndeclaredName` | Go source files under src/authserver/internal (forbids mutating authorize request fields outside authorize) plus rule tests |
| `src/authserver/internal/cleanup/clock_skew_allowance_lint_test.go` | whole | **4:** `TestWorker_RevokedAccessTokenSweepAndDPoPReplaysShareOneClockSkewDefinition`, `TestClockSkewGuard_PassingTree`, `TestClockSkewGuard_FailingTrees`, `TestClockSkewGuard_EmptyWalkFatals` | Go source files under src/authserver/internal/cleanup and dpop (holds revoked-token and DPoP sweeps to shared clock-skew constant) plus rule tests |
| `src/authserver/internal/config/db_tls_docs_test.go` | whole | **3:** `TestDocs_NameEveryRefusedLibpqVariable`, `TestDocs_TheDatabaseTransportNamesTheSettings`, `TestDocs_PreferSaysWhatSQLServerEncrypts` | site/src/content/docs/deploy/database.mdx, site/src/content/docs/deploy/production-checklist.mdx, site/src/content/docs/reference/security.mdx, site/src/content/docs/troubleshooting/postgresql-tls-variables.mdx |
| `src/authserver/internal/config/deployment_variables_test.go` | whole | **4:** `TestKubernetesManifests_HandThisServerOnlyWhatItReads`, `TestKubernetesManifests_AnUnreadVariableFailsNamingTheFile`, `TestKubernetesManifests_AReferenceToAMissingConfigMapStops`, `TestKubernetesManifests_AWalkFindingNothingFails` | Kubernetes deployment YAML manifests (read variables vs container env) plus guard rule tests |
| `src/authserver/internal/config/environment_variables_docs_test.go` | whole | **5:** `TestEnvironmentVariablesDocs_TheTablesAreTheServersVariables`, `TestEnvironmentVariablesDocs_ATableDisagreeingWithTheCodeFails`, `TestEnvironmentVariablesDocs_ATableMatchingTheCodePasses`, `TestEnvironmentVariablesDocs_AMissingSectionStops`, `TestEnvironmentVariablesDocs_ASectionWithNoTableStops` | site/src/content/docs/reference/environment-variables.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/config/internal_tls_docs_test.go` | whole | **1:** `TestInternalTLSDocs_NameOnlyVariablesTheServerReads` | site/src/content/docs/deploy/kubernetes/internal-tls.mdx |
| `src/authserver/internal/config/load_matrix_test.go` | mixed (2/23; rest in slice-5) | **2:** `TestConfigSource_EveryVariableAndFlagHasARow`, `TestFlagRegistrationsInSource` | TestConfigSource_EveryVariableAndFlagHasARow: Reads src/authserver/internal/config/config.go (env var regex and AST flag registrations) against configVariables table; TestFlagRegistrationsInSource: Rule test of flagRegistrationsInSource AST guard over synthetic Go source |
| `src/authserver/internal/config/logs_docs_test.go` | whole | **3:** `TestLogsPage_EveryRecordItNamesIsWrittenAtItsLevel`, `TestLogsPage_ARecordWrittenNowhereOrAtAnotherLevelFails`, `TestLogsPage_APageWithoutTheTableStops` | src/httpmw/logger.go, src/httpmw/logger_test.go (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/config/monitoring_docs_test.go` | whole | **3:** `TestMonitoringDocs_NameOnlyVariablesTheServerReads`, `TestMonitoringDocs_AnUnreadVariableFails`, `TestMonitoringDocs_AMissingSectionStops` | site/src/content/docs/deploy/logs.mdx, site/src/content/docs/deploy/monitoring.mdx, site/src/content/docs/deploy/production-checklist.mdx, site/src/content/docs/troubleshooting/metrics-are-not-scraped.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/config/secrets_docs_test.go` | whole | **18:** `TestSecretsDocs_NameOnlyVariablesTheServersRead`, `TestRotateSecretsDocs_EveryPlatformTellsEveryRotation`, `TestKubernetesDocs_TheSecretContractIsWhatTheManifestsRead`, `TestSecretsDocs_AnUnreadVariableFails`, `TestSecretsDocs_AMissingSectionStops`, `TestRotateSecretsDocs_APlatformMissingARotationFails`, `TestRotateSecretsDocs_EveryPlatformTellingEveryRotationPasses`, `TestRotateSecretsDocs_APageWithNoTabsStops`, `TestKubernetesDocs_ADriftedContractFails`, `TestKubernetesDocs_AMatchingContractPasses`, `TestKubernetesDocs_AMountedSecretIsHeldByItsItems`, `TestKubernetesDocs_AKeyTwoRowsNameIsRefused`, `TestKubernetesDocs_ARowMissingACellIsRefused`, `TestKubernetesDocs_AContractWithNoTableStops`, `TestKubernetesDocs_TheCommandsNameOnlyKeysTheManifestsRead`, `TestKubernetesDocs_ACommandNamingAKeyNoManifestReadsFails`, `TestKubernetesDocs_CommandsNamingKeysTheManifestsReadPass`, `TestKubernetesDocs_PagesWithNoSecretCommandStop` | site/src/content/docs/deploy/kubernetes/gateway-and-certificates.mdx, site/src/content/docs/deploy/kubernetes/secrets.mdx, site/src/content/docs/deploy/rotate-secrets.mdx, site/src/content/docs/deploy/secrets.mdx (+5 more) (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/data/begin_transaction_lint_test.go` | whole | **5:** `TestNoBareBeginTransaction`, `TestNoBareBeginTransaction_TheCheckerTellsACallFromADeclaration`, `TestNoBareBeginTransaction_TheGuardFailsOnABareCall`, `TestNoBareBeginTransaction_TheGuardPassesTheHelper`, `TestNoBareBeginTransaction_TheGuardIsFatalOnAnEmptyWalk` | Go source files under src/authserver (forbids bare BeginTransaction calls outside RunInTransaction) plus rule tests |
| `src/authserver/internal/data/benign_sentinel_lint_test.go` | whole | **5:** `TestNoErrorsIsOnABenignMigratorSentinel`, `TestNoErrorsIsOnABenignMigratorSentinel_TheCheckerReadsTheTarget`, `TestNoErrorsIsOnABenignMigratorSentinel_TheGuardFailsOnAMatch`, `TestNoErrorsIsOnABenignMigratorSentinel_TheGuardPassesTheHelper`, `TestNoErrorsIsOnABenignMigratorSentinel_TheGuardIsFatalOnAnEmptyWalk` | Go source files under src/authserver (forbids errors.Is checks on benign migrator sentinels) plus rule tests |
| `src/authserver/internal/data/commondb/dialect_override_lint_test.go` | whole | **1:** `TestDatabase_NoSelfCallToAnOverriddenMethod` | Go source files under src/authserver/internal/data/{commondb,mysqldb,postgresdb,mssqldb,sqlitedb} (forbids self-calls to dialect-overridden methods) |
| `src/authserver/internal/data/commondb/reencrypt_sweep_test.go` | mixed (1/5; rest in slice-6) | **1:** `TestAESProtectedColumns_NameEveryEncryptedColumnOfTheSchema` | TestAESProtectedColumns_NameEveryEncryptedColumnOfTheSchema: Reads src/authserver/internal/data/sqlitedb/schema.golden to verify aesProtectedColumns lists every *_encrypted column |
| `src/authserver/internal/data/commondb/statement_test.go` | mixed (5/8; rest in slice-6) | **5:** `TestStatements_EveryEngineHasItsVersion`, `TestStatements_TheCheckerTellsAWholeLiteralFromAShortOne`, `TestStatements_TheGuardFailsOnAMissingVersion`, `TestStatements_TheGuardPassesAWholeStatement`, `TestStatements_TheGuardIsFatalOnAWalkThatFoundNoLiteral` | TestStatements_EveryEngineHasItsVersion: Walks and parses Go files in src/authserver/internal/data/commondb via go/parser to require all four engine keys on statement/columnList literals; TestStatements_TheCheckerTellsAWholeLiteralFromAShortOne: Rule test of findMissingVersions AST guard over synthetic Go fixtures; TestStatements_TheGuardFailsOnAMissingVersion: Rule test of assertEveryEngineHasItsVersion guard reporting on missing engine; TestStatements_TheGuardPassesAWholeStatement: Rule test of assertEveryEngineHasItsVersion guard reporting on valid statement; TestStatements_TheGuardIsFatalOnAWalkThatFoundNoLiteral: Rule test of assertEveryEngineHasItsVersion guard fatal check on empty walk |
| `src/authserver/internal/data/datafactory/tls_docs_test.go` | whole | **3:** `TestDatabasePage_WhereTheDatabaseSitsIsTheTwoSettings`, `TestDatabaseConnectPage_NamesTheTLSRefusals`, `TestX509Refusal_ReadsTheCertificatesWordsAlone` | site/src/content/docs/deploy/database.mdx, site/src/content/docs/troubleshooting/database-tls-connection-fails.mdx |
| `src/authserver/internal/data/datafactory/troubleshooting_docs_test.go` | whole | **3:** `TestReadonlyDatabasePage_QuotesWhatAStartAnswers`, `TestMigrationLockPage_QuotesTheRecordsAndTheRefusals`, `TestDatabaseConnectPage_NamesEveryEnginesConnectionFailure` | site/src/content/docs/troubleshooting/attempt-to-write-a-readonly-database.mdx, site/src/content/docs/troubleshooting/waiting-for-the-migration-lock-or-marked-dirty.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/data/datafactory/upgrade_docs_test.go` | whole | **3:** `TestUpgradePage_TheSchemaRecordsAreWhatAStartWrites`, `TestUpgradeRecordsTable_ARecordTwoRowsNameIsRefused`, `TestUpgradeRecordsTable_ARowMissingACellIsRefused` | site/src/content/docs/deploy/upgrade-goiabada.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/data/id_list_bound_lint_test.go` | whole | **5:** `TestIDListsAreBoundedByOneStatement`, `TestIDListsAreBounded_TheCheckerTellsABatchedLookupFromAnUnboundedOne`, `TestIDListsAreBounded_TheGuardFailsOnAnUnboundedLookup`, `TestIDListsAreBounded_TheGuardPassesABatchedLookup`, `TestIDListsAreBounded_TheGuardIsFatalOnAWalkThatFoundNoInList` | Go source files under src/authserver/internal/data (holds ID-list queries to bounded batch statements) plus rule tests |
| `src/authserver/internal/data/migration_rules_test.go` | whole | **10:** `TestMigrationScanner_ReadsTheLexicalFormsTheTreeUses`, `TestMigrationScanner_MasksValueAndNameText`, `TestMigrationScanner_SplitsDeclarationsAtTheTopLevelOnly`, `TestMigrationRules_AcceptAGreenTreeAndRefuseOneBrokenThing`, `TestMigrationDirectories_ComparedInBothDirections`, `TestMigrationPins_AreTheParityVocabulary`, `TestMigrationContentRules_BindToOneColumnOrOneTable`, `TestMigrationContentRules_ApplyOnlyAboveTheirCutoff`, `TestMigrationNullabilityRule_HasNoCutoff`, `TestMigrationGoldenVersion_HoldsEachGoldenToItsOwnHighestNumber` | Rule tests over synthetic in-memory migration trees for migration_source_lint_test.go |
| `src/authserver/internal/data/migration_source_lint_test.go` | whole | **2:** `TestMigrationSource_TheFourCommittedDirectories`, `TestMigrationCutoffs_AreTight` | Four migration directories src/authserver/internal/data/{sqlite,mysql,postgres,mssql}db/migrations (SQL migration structure and cutoffs) |
| `src/authserver/internal/data/page_offset_lint_test.go` | whole | **6:** `TestNoHandRolledPageOffset`, `TestNoHandRolledPageOffset_TheCheckerMatchesTheShapeAndNotTheSpelling`, `TestNoHandRolledPageOffset_TheGuardFailsOnArithmetic`, `TestNoHandRolledPageOffset_TheGuardPassesTheHelper`, `TestNoHandRolledPageOffset_TheGuardIsFatalOnAnEmptyWalk`, `TestNoHandRolledPageOffset_AScopeThatIsNotThereIsFatalToo` | Go source files under src/authserver (forbids hand-rolled pagination offset arithmetic) plus rule tests |
| `src/authserver/internal/data/schema_parity_cases_test.go` | whole | **3:** `TestCheckParity_ReportsEveryDisagreementAndOnlyThose`, `TestParityCanonicalType_MapsSpellingAndKeepsFacts`, `TestParityCanonicalDefault_StripsWrappingAndNothingElse` | Rule tests over synthetic schema dumps for schema_parity_golden_test.go |
| `src/authserver/internal/data/schema_parity_golden_test.go` | whole | **2:** `TestSchemaParity_TheFourCommittedGoldenFiles`, `TestSchemaParity_AllowlistRefusesATwoEngineDivergence` | Four committed schema.golden files (src/authserver/internal/data/{sqlite,mysql,postgres,mssql}db/schema.golden) plus allowlist rule test |
| `src/authserver/internal/data/schema_parity_test.go` | whole | *(0 tests — guard helper / `TestMain`)* | Guard helper: cross-engine schema parity checker for schema_parity_golden_test.go and schema_parity_cases_test.go |
| `src/authserver/internal/data/sql_context_lint_test.go` | whole | **5:** `TestSQLCallsTakeAContext`, `TestSQLCallsTakeAContext_TheCheckerTellsTheShapesApart`, `TestSQLCallsTakeAContext_TheGuardFailsOnABareCall`, `TestSQLCallsTakeAContext_TheGuardPassesTheContextForms`, `TestSQLCallsTakeAContext_TheGuardIsFatalOnAnEmptyWalk` | Go source files under src/authserver/internal/data (requires context-aware SQL calls) plus rule tests |
| `src/authserver/internal/data/transaction_pass_through_lint_test.go` | whole | **4:** `TestNoEscapedTransactions`, `TestNoEscapedTransactions_TheGuardFailsOnADroppedTransaction`, `TestNoEscapedTransactions_TheGuardPassesTheShapesItMustAdmit`, `TestNoEscapedTransactions_TheGuardIsFatalOnAnEmptyWalk` | Go source files under src/authserver/internal/data (forbids dropping tx parameter inside transaction helpers) plus rule tests |
| `src/authserver/internal/data/update_user_lint_test.go` | whole | **8:** `TestNoWholeRowUserSave`, `TestNoWholeRowUserSave_TheExemptionListStaysEmpty`, `TestNoWholeRowUserSave_TheCheckerTellsACallFromADeclaration`, `TestNoWholeRowUserSave_TheGuardFailsOnAnUnlistedCall`, `TestNoWholeRowUserSave_TheGuardPassesNarrowWritesAndListedSites`, `TestNoWholeRowUserSave_TheGuardFailsOnAStaleExemption`, `TestNoWholeRowUserSave_TheGuardFailsOnAnExemptionWithNoReason`, `TestNoWholeRowUserSave_TheGuardIsFatalOnAnEmptyWalk` | Go source files under src/authserver (forbids whole-row UpdateUser calls outside allowlist) plus rule tests |
| `src/authserver/internal/errcode/errcode_test.go` | whole | **1:** `TestKeys_EachNamesASentenceOfTheEnglishCatalog` | src/authserver/internal/errcode/errcode.go via go/parser (every constant maps to an English i18n catalog entry) |
| `src/authserver/internal/handlers/accounthandlers/reset_password_docs_test.go` | whole | **1:** `TestResetPasswordDocs_AResetFromASignInCarriesItOn` | site/src/content/docs/concepts/password-recovery.mdx |
| `src/authserver/internal/handlers/apihandlers/administrative_docs_test.go` | whole | **12:** `TestAdministrativeDocs_TheBuiltInPermissionTableIsTheSeedAndThePolicy`, `TestAdministrativeDocs_NameWhatTheModelRestsOn`, `TestAdministrativeDocs_TheConsoleLockoutRecoveryRequestsManage`, `TestAdministrativeDocs_TheLastAdministratorSectionQuotesTheRefusal`, `TestAdministrativeDocs_TheRefusalSectionQuotesTheDescription`, `TestAdministrativeDocs_ARecoveryRequestingAGranularScopeFails`, `TestAdministrativeDocs_ARecoveryRequestingNoScopeStops`, `TestAdministrativeDocs_ATableDisagreeingWithTheCodeFails`, `TestAdministrativeDocs_ASectionNamingTheWrongNamesFails`, `TestAdministrativeDocs_TheDetailsColumnIsNotReadForEvents`, `TestAdministrativeDocs_AMissingSectionStops`, `TestAdministrativeDocs_ASectionWithNoTableStops` | site/src/content/docs/concepts/audit-log.mdx, site/src/content/docs/concepts/resources-and-permissions.mdx, site/src/content/docs/reference/api/administrators.mdx, site/src/content/docs/reference/api/authentication.mdx (+3 more) (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/handlers/apihandlers/administrative_scopes_docs_test.go` | whole | **4:** `TestAdministrativeScopesDocs_NameWhatTheAllowanceRestsOn`, `TestAdministrativeScopesDocs_TheClientsPageNamesTheSwitchAndTheRefusal`, `TestAdministrativeScopesDocs_TheEndpointPagesQuoteTheRefusal`, `TestAdministrativeScopesDocs_TheAccountAPISetupUsesAUserToken` | site/src/content/docs/concepts/clients.mdx, site/src/content/docs/reference/endpoints/authorize.mdx, site/src/content/docs/reference/endpoints/token.mdx |
| `src/authserver/internal/handlers/apihandlers/api_english_refusal_lint_test.go` | whole | **9:** `TestAPIRefusals_EnglishOnlyForTheMachineOnlyClasses`, `TestAPIRefusals_CollectorRuleTable`, `TestAPIRefusals_TheGuardPassesASurfaceThatMatchesItsTable`, `TestAPIRefusals_TheGuardFailsOnAnEnglishRefusal`, `TestAPIRefusals_TheGuardFailsOnATableEntryNothingWrites`, `TestAPIRefusals_TheGuardFailsOnAnEntryNamingNoClass`, `TestAPIRefusals_TheGuardFailsOnARefusalItCannotRead`, `TestAPIRefusals_TheGuardIsFatalWhenTheWalkReachesNothing`, `TestAPIRefusals_TheFileFloorIsBelowTheRealSurface` | Go source files under src/authserver/internal/handlers/apihandlers (holds machine-only API refusals to English) plus rule tests |
| `src/authserver/internal/handlers/apihandlers/api_error_code_lint_test.go` | whole | **8:** `TestAPIErrorCodes_MatchTheSurvivorTable`, `TestAPIErrorCodes_CollectorRuleTable`, `TestAPIErrorCodes_TheGuardPassesASurfaceThatMatchesItsTable`, `TestAPIErrorCodes_TheGuardFailsOnACodeOutsideTheTable`, `TestAPIErrorCodes_TheGuardFailsOnATableEntryNothingWrites`, `TestAPIErrorCodes_TheGuardFailsOnACodePositionItCannotRead`, `TestAPIErrorCodes_TheGuardIsFatalBelowTheFileFloor`, `TestAPIErrorCodes_TheFileFloorIsBelowTheRealSurface` | Go source files under src/authserver/internal/handlers/apihandlers (holds emitted error_code strings to apiErrorCodes survivor table) plus rule tests |
| `src/authserver/internal/handlers/apihandlers/api_error_code_table_test.go` | whole | *(0 tests — guard helper / `TestMain`)* | Guard helper: apiErrorCodes survivor table read by api_error_code_lint_test.go and API docs tests |
| `src/authserver/internal/handlers/apihandlers/api_page_writer_lint_test.go` | whole | **1:** `TestAPIHandlers_DoNotRenderPages` | Go source files under src/authserver/internal/handlers/apihandlers (forbids calling page renderers in API handlers) |
| `src/authserver/internal/handlers/apihandlers/audit_events_docs_test.go` | whole | **6:** `TestAuditLogDocs_TheCatalogIsTheAuditPackages`, `TestAuditLogDocs_TheAlertSectionNamesTheAttackSignals`, `TestAuditLogDocs_ACatalogDisagreeingWithTheCodeFails`, `TestAuditLogDocs_ACatalogMatchingTheCodePasses`, `TestAuditLogDocs_AMissingSectionStops`, `TestAuditLogDocs_ASectionWithNoTableStops` | site/src/content/docs/operations/audit-logs.mdx via docsreader (event catalog and alert signals) plus rule tests |
| `src/authserver/internal/handlers/apihandlers/audit_keys_docs_test.go` | whole | **7:** `TestAuditLogDocs_TheKeyCatalogIsWhatTheAuthServerWrites`, `TestAuditLogDocs_TheKeyWalkReachesEveryAuditLogCall`, `TestAuditLogDocs_AKeyCatalogMatchingThePayloadsPasses`, `TestAuditLogDocs_AKeyCatalogDisagreeingWithThePayloadsFails`, `TestAuditLogDocs_AKeyCatalogWithNoSectionStops`, `TestAuditLogDocs_AKeyCatalogWithNoTableStops`, `TestAuditLogDocs_AKeyWalkReachingNoAuditLogCallStops` | src/authserver, src/authserver/internal/fixture/ (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/handlers/apihandlers/brand_docs_test.go` | whole | **15:** `TestBrandDocs_TheGuideIsCustomizeThePagesAndEmails`, `TestBrandDocs_TheStepOpensBranding`, `TestBrandDocs_TheThemesAppearancesAndSeededBrandAreTheCodes`, `TestBrandDocs_TheClientsPageSaysHowABrandIsAssigned`, `TestBrandDocs_TheConsolesClientDrawsTheConsole`, `TestBrandDocs_TheGlossarySaysAClientHasABrand`, `TestBrandDocs_TheLogoutReferenceSaysWhichBrandItsPagesTake`, `TestBrandDocs_TheKitNamesTheEditorsFieldsAndChoices`, `TestBrandDocs_TheKitStatesEachKindsLimits`, `TestBrandDocs_TheUploadOperationsNameEachKindsTypes`, `TestBrandDocs_TheKitSaysTheAPIsTwoStepsAndWhereItIsDrawn`, `TestBrandDocs_TheSecurityPageNamesTheFontGrant`, `TestBrandDocs_TheScopesPagePutsBrandFilesInSettings`, `TestBrandDocs_TheCustomCSSSectionStatesTheFieldAndTheRules`, `TestBrandDocs_TheAuditLogsBrandEventsNameTheCustomCSSSizeAndDigest` | site/src/content/docs/concepts/glossary.mdx, site/src/content/docs/guides/customize-the-pages-and-emails.mdx, site/src/content/docs/reference/endpoints/logout.mdx, site/src/content/docs/reference/security.mdx |
| `src/authserver/internal/handlers/apihandlers/brand_email_docs_test.go` | whole | **3:** `TestBrandEmailDocs_TheGuideSaysWhatAnEmailTakesFromItsBrand`, `TestBrandEmailDocs_TheGuideSaysWhichBrandAnEmailTakes`, `TestBrandEmailDocs_TheStepsAndTheGlossaryLinkTheSection` | via guard.AssertSectionSays |
| `src/authserver/internal/handlers/apihandlers/brand_footer_docs_test.go` | whole | **8:** `TestBrandFooterDocs_TheGuideNamesTheEditorsFieldsAndLimits`, `TestBrandFooterDocs_TheGuideSaysWhereAndHowTheFooterIsDrawn`, `TestBrandFooterDocs_TheGuideGivesTheAPIsMembers`, `TestBrandFooterDocs_TheGuidesStepsMentionTheFooter`, `TestBrandFooterDocs_TheGlossarysBrandHoldsTheFooter`, `TestBrandFooterDocs_TheConsolesClientSaysWhereItsFooterIsDrawn`, `TestBrandFooterDocs_TheAuditLogsBrandEventsNameTheFooter`, `TestBrandFooterDocs_ALegalDocumentCanBeAFooterLink` | site/src/content/docs/concepts/audit-log.mdx, site/src/content/docs/guides/publish-legal-documents.mdx |
| `src/authserver/internal/handlers/apihandlers/brand_palette_docs_test.go` | whole | **9:** `TestBrandPaletteDocs_TheThemesSentenceOffersCustom`, `TestBrandPaletteDocs_TheGuideNamesTheColorsSection`, `TestBrandPaletteDocs_TheGuideTablesEveryColorByLabelAndToken`, `TestBrandPaletteDocs_TheGuideSaysWhatAWarningMeans`, `TestBrandPaletteDocs_TheGuideWarnsAboutAnUnreadableConsole`, `TestBrandPaletteDocs_TheGuideGivesTheAPIsMembers`, `TestBrandPaletteDocs_TheOwnColorsPointerLeadsToCustomPalettes`, `TestBrandPaletteDocs_TheGlossarysBrandHoldsACustomPalette`, `TestBrandPaletteDocs_TheAuditLogsBrandEventsNameThePalettesMode` | via guard.AssertSectionSays |
| `src/authserver/internal/handlers/apihandlers/email_template_docs_test.go` | whole | **7:** `TestEmailTemplateDocs_TheGuideSaysWhereTheEditorIsAndWhatItDoes`, `TestEmailTemplateDocs_TheFormatSaysWhatABodyTakesAndTheLimits`, `TestEmailTemplateDocs_PlaceholdersDescribesEachPlaceholderAndItsRules`, `TestEmailTemplateDocs_EachEmailsRowListsItsPlaceholders`, `TestEmailTemplateDocs_TheAPISectionNamesEachOperationAndItsScopes`, `TestEmailTemplateDocs_TheOtherSectionsAndTheGlossaryLinkIt`, `TestEmailTemplateDocs_TheOpenAPILanguageEnumsAreTheBuiltInLanguages` | site/src/content/docs/deploy/personal-data.mdx |
| `src/authserver/internal/handlers/apihandlers/error_codes_docs_test.go` | whole | **5:** `TestErrorCodesDocs_TheCatalogIsTheSurvivorTable`, `TestErrorCodesDocs_ACatalogDisagreeingWithTheCodeFails`, `TestErrorCodesDocs_ACatalogMatchingTheCodePasses`, `TestErrorCodesDocs_AMissingSectionStops`, `TestErrorCodesDocs_ASectionWithNoTableStops` | site/src/content/docs/reference/api/errors.mdx via docsreader (error code catalog vs apiErrorCodes) plus rule tests |
| `src/authserver/internal/handlers/apihandlers/manage_account_docs_test.go` | whole | **4:** `TestManageAccountDocs_TheScopesPageSaysWhoGetsIt`, `TestManageAccountDocs_TheAccountAPISetupSaysTheUserConsentsOnce`, `TestManageAccountDocs_TheAuthenticationPageNamesTheThreeWays`, `TestManageAccountDocs_TheAdministrativeScopesSectionLeavesConsentToItsSection` | via guard.AssertSectionSays |
| `src/authserver/internal/handlers/apihandlers/settings_email_docs_test.go` | whole | **5:** `TestSettingsEmailDocs_TheCensusReachesEveryMessage`, `TestSettingsEmailDocs_OpenAPIListsEveryFailureMessage`, `TestSettingsEmailDocs_AResponseGivenByReferenceHasNoDescription`, `TestSettingsEmailDocs_ThePatternReadsOnlyListedMessages`, `TestOpenAPIDocs_AnOperationWithNoDescriptionFails` | src/authserver/web/openapi.yaml (email settings endpoint operation and 400/error descriptions) plus rule tests |
| `src/authserver/internal/handlers/apihandlers/settings_general_docs_test.go` | whole | **2:** `TestSettingsGeneralDocs_TheAppNameSchemaAdmitsWhatTheSaveAccepts`, `TestSettingsGeneralDocs_TheIssuerSchemaAdmitsWhatTheSaveAccepts` | src/authserver/web/openapi.yaml (UpdateSettingsGeneralRequest appName/issuer schema bounds vs save validation) |
| `src/authserver/internal/handlers/child_package_import_lint_test.go` | whole | **1:** `TestHandlers_ChildPackagesDoNotImportTheParent` | via guard.AssertNoParentImport |
| `src/authserver/internal/handlers/credential_read_lint_test.go` | whole | **1:** `TestHandlers_NoCredentialQueryFallback` | via guard.AssertNoCredentialQueryFallback |
| `src/authserver/internal/handlers/dead_interface_lint_test.go` | whole | **1:** `TestHandlers_NoDeadInterfaces` | via guard.AssertNoDeadInterfaces |
| `src/authserver/internal/handlers/endpoint_docs_test.go` | whole | **15:** `TestEndpointDocs_TheDiscoveryTableIsTheDocumentsFields`, `TestEndpointDocs_ADiscoveryTableDisagreeingWithTheCodeFails`, `TestEndpointDocs_ADiscoveryTableAgreeingWithTheCodePasses`, `TestEndpointDocs_AMissingDiscoverySectionStops`, `TestEndpointDocs_ADiscoveryTableWithoutItsFieldColumnStops`, `TestEndpointDocs_TheImageSectionsQuoteTheirCacheControl`, `TestEndpointDocs_TheUserInfoProcedureChecksTheSubjectFirst`, `TestEndpointDocs_TheRegistrationRequestTableIsTheFieldsItReads`, `TestEndpointDocs_TheRegistrationAnswerTableIsTheAnswersFields`, `TestEndpointDocs_TheRegistrationErrorTableIsWhatTheHandlerAnswers`, `TestEndpointDocs_TheHintHeaderTableIsTheHeaderEncryptWrites`, `TestEndpointDocs_AValueTableDisagreeingWithTheCodeFails`, `TestEndpointDocs_AValueTableAgreeingWithTheCodePasses`, `TestEndpointDocs_AMissingValueTableSectionStops`, `TestEndpointDocs_AValueTableWithoutItsValueColumnStops` | site/src/content/docs/reference/endpoints/discovery-and-jwks.mdx, site/src/content/docs/reference/endpoints/dynamic-client-registration.mdx, site/src/content/docs/reference/endpoints/logo-and-picture.mdx, site/src/content/docs/reference/endpoints/logout.mdx (+1 more) (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/handlers/guide_docs_test.go` | whole | **9:** `TestGuideDocs_ASessionAtTheLevelIsReusedWithoutACode`, `TestGuideDocs_ALostAuthenticatorIsSetUpAgainAtLevel3`, `TestGuideDocs_PromptLoginAsksForTheCodeAgain`, `TestGuideDocs_TheRegistrationExampleIsWhatTheHandlerAnswers`, `TestGuideDocs_ARegistrationExampleDisagreeingWithTheAnswerFails`, `TestGuideDocs_ARegistrationExampleAgreeingWithTheAnswerPasses`, `TestGuideDocs_AMissingRegistrationSectionStops`, `TestGuideDocs_ARegistrationSectionWithNoAnswerStops`, `TestGuideDocs_ARegistrationExampleInsideAnotherFenceIsNotRead` | site/src/content/docs/guides/let-clients-register-themselves-dcr.mdx, site/src/content/docs/guides/require-two-factor-authentication.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/handlers/legacy_flow_docs_test.go` | whole | **5:** `TestLegacyFlowDocs_TheImplicitAnswerTableIsWhatTheResponseCarries`, `TestLegacyFlowDocs_TheROPCErrorTableIsWhatTheGrantAnswers`, `TestLegacyFlowDocs_AParameterTableDisagreeingWithTheCodeFails`, `TestLegacyFlowDocs_AParameterTableAgreeingWithTheCodePasses`, `TestLegacyFlowDocs_AParameterTableWithoutItsColumnStops` | site/src/content/docs/legacy-flows/implicit.mdx, site/src/content/docs/legacy-flows/ropc.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/handlers/personal_data_docs_test.go` | whole | **5:** `TestPersonalDataPage_ListsExactlyTheAuthServersCookies`, `TestCookieNamesUnder_ReadsTheTableUnderItsHeadingAlone`, `TestCookieNamesUnder_AMissingHeadingIsAnError`, `TestCookieNamesUnder_AHeadingWithNoCookieTableIsAnError`, `TestCookieNamesUnder_ACellThatIsNotOneCodeSpanIsAnError` | site/src/content/docs/deploy/personal-data.mdx |
| `src/authserver/internal/handlers/personal_data_links_docs_test.go` | whole | **5:** `TestPersonalDataLinks_EveryDecisionPointLinksToTheGuide`, `TestPersonalDataLinks_PlacesMissingTheirLinkFail`, `TestPersonalDataLinks_PlacesWithTheirLinkPass`, `TestPersonalDataLinks_ALinkToASectionThePageLacksFails`, `TestPersonalDataLinks_AMissingPlaceStops` | site/src/content/docs/about/privacy.mdx, site/src/content/docs/concepts/sessions.mdx, site/src/content/docs/deploy/production-checklist.mdx, site/src/content/docs/guides/publish-legal-documents.mdx (+1 more) (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/handlers/repeated_parameters_test.go` | mixed (3/7; rest in slice-12) | **3:** `TestTokenRequestParameters_EveryReadIsListed`, `TestRevokeRequestParameters_EveryReadIsListed`, `TestIntrospectRequestParameters_EveryReadIsListed` | TestTokenRequestParameters_EveryReadIsListed: Parses handler_token.go and client_authentication.go via go/parser to verify tokenRequestParameters; TestRevokeRequestParameters_EveryReadIsListed: Parses handler_revoke.go and client_authentication.go via go/parser to verify revokeRequestParameters; TestIntrospectRequestParameters_EveryReadIsListed: Parses handler_introspect.go and client_authentication.go via go/parser to verify introspectRequestParameters |
| `src/authserver/internal/handlers/security_docs_test.go` | whole | **2:** `TestSecurityDocs_TheHeadersTableIsWhatTheMiddlewareSets`, `TestSecurityDocs_AHeadersTableDisagreeingWithTheMiddlewareFails` | site/src/content/docs/reference/security.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/issuance/guide_docs_test.go` | whole | **7:** `TestGuideDocs_TheWebAppsIDTokenIsWhatTheSignInIssues`, `TestGuideDocs_TheServicesTokenIsWhatTheGrantIssues`, `TestGuideDocs_AnExampleTokenDisagreeingWithTheGrantFails`, `TestGuideDocs_AnExampleTokenAgreeingWithTheGrantPasses`, `TestGuideDocs_AMissingTokenSectionStops`, `TestGuideDocs_ATokenSectionWithNoExampleStops`, `TestGuideDocs_AnExampleInsideAnotherFenceIsNotTheSectionsExample` | site/src/content/docs/guides/add-sign-in-to-a-web-app.mdx, site/src/content/docs/guides/protect-an-api.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/legalmarkdown/trusted_html_lint_test.go` | whole | **5:** `TestTrustedHTML_OnlyTheRendererAndTheBuildStamp`, `TestTrustedHTML_TheFinderReadsEveryShape`, `TestTrustedHTML_TheGuardFailsOnAUse`, `TestTrustedHTML_TheGuardPassesACleanTree`, `TestTrustedHTML_TheGuardIsFatalWhenItWalksNothing` | Go source files across modules (restricts template.HTML conversions to legalmarkdown renderer and build stamp) plus rule tests |
| `src/authserver/internal/middleware/bearer_refusal_language_lint_test.go` | whole | **9:** `TestBearerRefusals_EnglishOnly`, `TestBearerRefusals_CollectorRuleTable`, `TestBearerRefusals_TheGuardPassesASurfaceThatMatchesItsTable`, `TestBearerRefusals_TheGuardFailsOnASentenceOutsideTheTable`, `TestBearerRefusals_TheGuardFailsOnATranslatedRefusal`, `TestBearerRefusals_TheGuardFailsOnATableEntryNothingWrites`, `TestBearerRefusals_TheGuardIsFatalWhenTheWalkReachesNothing`, `TestBearerRefusals_TheGuardIsFatalWithoutTheAPIWriter`, `TestBearerRefusals_TheFileFloorIsBelowTheRealSurface` | Go source files under src/authserver/internal/middleware (holds bearer guard refusals to English) plus rule tests |
| `src/authserver/internal/protocolvalidation/manage_account_consent_docs_test.go` | whole | **5:** `TestManageAccountRefreshDocs_ThePagesGiveTheRefusals`, `TestManageAccountRefreshDocs_APageMissingAnAnswerFails`, `TestManageAccountRefreshDocs_APageGivingTheAnswersPasses`, `TestManageAccountRefreshDocs_ARowInAFencedExampleIsNoRow`, `TestManageAccountRefreshDocs_AMissingSectionStops` | site/src/content/docs/concepts/refresh-tokens.mdx, site/src/content/docs/reference/endpoints/token.mdx, site/src/content/docs/troubleshooting/this-refresh-token-has-been-revoked.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/record/import_lint_test.go` | whole | **1:** `TestRecord_ImportsNothingButValuesAndTheStandardLibrary` | via guard.AssertImportsOnly |
| `src/authserver/internal/server/admin_route_classification_lint_test.go` | whole | **20:** `TestAdminRoutes_EveryWriteRouteIsClassified`, `TestAdminRouteClassification_Guard_PassesATreeItClassifies`, `TestAdminRouteClassification_Guard_FailsOnAnUnclassifiedWriteRoute`, `TestAdminRouteClassification_Guard_FailsOnAnUnclassifiedWriteThroughAReturnedGroupRouter`, `TestAdminRouteClassification_Guard_ReadsTheAdminGroupsOwnRoute`, `TestAdminRouteClassification_Guard_FailsOnAnUnclassifiedWriteThroughAGroupRouterABranchWraps`, `TestAdminRouteClassification_Guard_FailsOnARouteThroughARouterTheWalkCannotTell`, `TestAdminRouteClassification_Guard_FailsOnARouteWhosePrefixDependsOnTheBranch`, `TestAdminRouteClassification_Guard_FailsOnAnUnclassifiedReadApplyingACeiling`, `TestAdminRouteClassification_Guard_FailsOnAWriteRouteWhoseHandlerAppliesNoCeilingItsRowNames`, `TestAdminRouteClassification_Guard_FailsOnACeilingWhoseAnswerIsNotRefusedOn`, `TestAdminRouteClassification_Guard_FailsOnACeilingAppliedAfterAWrite`, `TestAdminRouteClassification_Guard_PassesACeilingAppliedOnceItsTransactionRolledBack`, `TestAdminRouteClassification_Guard_FailsOnACeilingAfterATransactionThatMayHaveCommitted`, `TestAdminRouteClassification_Guard_FailsOnARowNamingOtherCeilingsThanTheHandlerApplies`, `TestAdminRouteClassification_Guard_FailsOnAStaleRow`, `TestAdminRouteClassification_Guard_FailsOnAMalformedRow`, `TestAdminRouteClassification_Guard_FailsOnAnUnlistedCeiling`, `TestAdminRouteClassification_Guard_FailsOnAHandlerTheWalkCannotRead`, `TestAdminRouteClassification_Guard_IsFatalOnAnEmptyRead` | src/authserver/internal/server/routes.go and apihandlers/administrative.go (every admin write route classified) plus rule tests |
| `src/authserver/internal/server/agentdocs_lint_test.go` | whole | **1:** `TestAgentDocsAreCurrent` | via guard.AssertAgentDocs |
| `src/authserver/internal/server/agreement_pointer_lint_test.go` | whole | **1:** `TestNoAgreementPointers` | via guard.AssertNoAgreementPointers |
| `src/authserver/internal/server/architecture_lint_test.go` | whole | **1:** `TestArchitectureBoundaryHolds` | via guard.AssertArchitecture |
| `src/authserver/internal/server/context_value_lint_test.go` | whole | **1:** `TestContextValuesThroughAccessors` | via guard.AssertContextValuesThroughAccessors |
| `src/authserver/internal/server/discarded_error_lint_test.go` | whole | **19:** `TestDiscardedErrors_NoneInTheAuthServer`, `TestDiscardedErrors_Finder_MatchesTheObjectCalled`, `TestDiscardedErrors_Guard_FailsOnADiscard`, `TestDiscardedErrors_Guard_FailsOnADiscardedCipherError`, `TestDiscardedErrors_Guard_FailsOnACipherMethodThroughAnInterfaceTheCipherImplements`, `TestDiscardedErrors_Guard_PassesAMethodThroughAnInterfaceTheCipherDoesNotImplement`, `TestDiscardedErrors_Guard_PassesAMethodThroughAnInterfaceEmbeddingOneTheCipherImplements`, `TestDiscardedErrors_Guard_PassesAKeptError`, `TestDiscardedErrors_Finder_ReadsAFileOnlyOneBuildSelects`, `TestDiscardedErrors_Finder_KeepsTwoFilesThatMapToTheSameLine`, `TestDiscardedErrors_Finder_ReportsAFileThatImportsCAtItsOwnLine`, `TestDiscardedErrors_Guard_RefusesACallWhoseFunctionItCannotName`, `TestDiscardedErrors_Finder_PassesABlankThatHoldsNoError`, `TestDiscardedErrors_Guard_IsFatalOnAPackageThatDoesNotCompile`, `TestDiscardedErrors_Guard_IsFatalOnAnEmptyRead`, `TestDiscardedErrors_EveryListedFunctionReturnsAnError`, `TestDiscardedErrors_ListCheck_ReportsEachEntryThatGuardsNothing`, `TestDiscardedErrors_ListCheck_AcceptsAnEntryOnlyOneBuildDeclares`, `TestDiscardedErrors_ListCheck_ReportsAMethodABuildHasOnlyByEmbedding` | Go source files under src/authserver (forbids discarded errors on sensitive calls) plus rule tests |
| `src/authserver/internal/server/error_codes_doc_lint_test.go` | whole | **1:** `TestErrorCodeDocMatchesTheCatalog` | via guard.AssertErrorCodeDoc |
| `src/authserver/internal/server/errors_lint_test.go` | whole | **1:** `TestNoLegacyErrors` | via guard.AssertNoLegacyErrors |
| `src/authserver/internal/server/gofmt_lint_test.go` | whole | **1:** `TestGoSourcesAreGofmted` | via guard.AssertGofmted |
| `src/authserver/internal/server/http_listener_docs_test.go` | whole | **6:** `TestHTTPListenerDocs_TheRulesHomeIsWhatTheListenerAnswers`, `TestHTTPListenerDocs_EveryPlaceLinksToTheRule`, `TestHTTPListenerDocs_AHomeMissingTheListenersAnswersFails`, `TestHTTPListenerDocs_AHomeStatingTheListenersAnswersPasses`, `TestHTTPListenerDocs_PlacesNotLinkingToTheRuleFail`, `TestHTTPListenerDocs_AMissingPlaceStops` | site/src/content/docs/deploy/native-binaries.mdx, site/src/content/docs/deploy/production-checklist.mdx, site/src/content/docs/deploy/reverse-proxy.mdx, site/src/content/docs/reference/environment-variables.mdx (+1 more) (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/server/literal_stack_secret_lint_test.go` | whole | **1:** `TestNoLiteralStackSecrets` | via guard.AssertNoLiteralStackSecrets |
| `src/authserver/internal/server/metrics_listener_test.go` | mixed (1/5; rest in slice-5) | **1:** `TestMetricsCatalog_TheAuthServerRegistryIsTheDocumentedOne` | TestMetricsCatalog_TheAuthServerRegistryIsTheDocumentedOne: Reads site/src/content/docs/deploy/monitoring.mdx via guard.AssertMetricsCatalog |
| `src/authserver/internal/server/mockery_pin_lint_test.go` | whole | **1:** `TestGeneratedMocksArePinned` | via guard.AssertGeneratedMocksArePinned |
| `src/authserver/internal/server/not_called_arity_lint_test.go` | whole | **1:** `TestNotCalledArity` | via guard.AssertNotCalledArity |
| `src/authserver/internal/server/openapi_connected_clients_test.go` | whole | **1:** `TestOpenAPI_ConnectedClientConsentAcceptsNull` | src/authserver/web/openapi.yaml (ConnectedClientResponse.consent nullable schema) |
| `src/authserver/internal/server/openapi_contract_lint_test.go` | whole | **79:** `TestOpenAPI_DeclaresEveryStatusTheHandlersEmit`, `TestOpenAPI_DeclaresNoStatusTheHandlersCannotEmit`, `TestOpenAPI_DescribesEveryAPIRoute`, `TestOpenAPI_ReadsEveryRoutePath`, `TestRoutePaths_AnUnreadablePathFails`, `TestRoutePaths_StaleTableEntryFails`, `TestRoutePaths_ReadablePathsPass`, `TestRoutePaths_ARouterWhosePrefixDependsOnTheBranchFails`, `TestRoutePaths_ARouterTheWalkCannotTellFails`, `TestRoutePaths_AWalkThatReachedNoRegistrationStops`, `TestOpenAPI_NamesPathParametersAsTheRoutesDo`, `TestPathParameterNames_ASpecNamingAParameterOtherwiseFails`, `TestPathParameterNames_ASpecNamingEveryParameterAsTheRoutesPasses`, `TestPathParameterNames_AJoinThatMatchedNoRouteStops`, `TestOpenAPI_GivesEachOperationItsOwnID`, `TestOperationIDs_AnIDTwoOperationsCarryFails`, `TestOperationIDs_EachOperationWithItsOwnIDPasses`, `TestOperationIDs_ASpecWithNoOperationStops`, `TestAPIHandlers_WriteStatusesAsConstants`, `TestStatusesAsConstants_AComputedStatusFails`, `TestStatusesAsConstants_ConstantStatusesPass`, `TestStatusesAsConstants_AWalkThatReachedNoWriterStops`, `TestHandlerStatuses_AStatusReachedThroughASamePackageCallIsSeen`, `TestHandlerStatuses_AResolverThatFollowedNoCallStops`, `TestRouteChains_EachMiddlewaresStatusesAreReadThroughItsCalls`, `TestRouteStatuses_AStatusTheChainWritesThatTheSpecLacksFails`, `TestRouteStatuses_AStatusAGroupsRouterOrARedirectWritesThatTheSpecLacksFails`, `TestRouteStatuses_ASpecDeclaringEveryStatusTheRoutesWritePasses`, `TestRouteStatuses_AJoinThatMatchedNoRouteStops`, `TestRouteStatuses_ADeclared401NeitherTheHandlerNorTheChainWritesFails`, `TestRouteChains_AMiddlewareTheLintCannotReadFails`, `TestRouteChains_AResolverThatReadNoMiddlewareStops`, `TestRouteChains_AResolverThatFollowedNoCallStops`, `TestRouteChains_AUseOnAnotherRouterCoversNoneOfTheGroupsRoutes`, `TestRouteChains_ARootRoutersUseCoversItsRoutesAndGroups`, `TestRouteChains_ARouterReassignedBetweenRegistrationsIsReadAsEachSeesIt`, `TestRouteChains_AFieldIsReadFromTheValueTheConstructorReturns`, `TestRouteChains_AMethodIsReadForEachBindingOfItsReceiver`, `TestRouteChains_AStatusAMiddlewareOnlyComparesIsNotWritten`, `TestRouteChains_ARouterAssignedInsideABlockFails`, `TestRouteChains_AConstructorWhoseReturnTheLintCannotReadFails`, `TestRouteChains_ABareReturnOfANamedResultIsRead`, `TestRouteChains_ABareReturnOfANamedResultTheLintCannotReadFails`, `TestRouteChains_AnUnresolvedUseLeavesOnlyItsOwnFunctionsRoutesUnread`, `TestRouteChains_ARouterABlockDeclaresLeavesTheOuterOneAsItWas`, `TestRouteChains_ARouteLandsUnderThePrefixOfTheRouterItIsRegisteredThrough`, `TestRouteChains_AMethodNamedAsASharedWriterIsReadFromItsBody`, `TestRouteChains_AMountedLocalIsReadAsTheDeclarationItRefersTo`, `TestRouteChains_AFieldTheConstructorAssignsIsReadAsAssigned`, `TestRouteChains_AFieldTheConstructorAssignsFromALocalIsReadAsThatLocal`, `TestRouteChains_AFieldFilledByAConstructorOfThePackageIsReadAsItsValue`, `TestRouteChains_AFieldFilledByAnUnreadHelperOnlyMattersWhereTheWalkReachesThroughIt`, `TestRouteChains_ARouterAssignedInsideABlockKeepsThePrefixBothValuesShare`, `TestRouteChains_AGroupsRootRouteIsNamedByItsPrefix`, `TestRouteChains_AUseInsideABlockLeavesTheRoutesAfterItUnread`, `TestRouteChains_AUseInsideAPlainBlockCoversTheRoutesAfterIt`, `TestRouteChains_ALocalHidesAHelperOnlyWithinItsScope`, `TestRouteChains_AFieldALiteralFillsWithALocalIsReadAsThatLocal`, `TestRouteChains_AFieldALocalFillsFromAnotherPackageIsNotFollowed`, `TestRouteChains_AFieldALocalFactoryFillsIsReported`, `TestRouteChains_AFieldAFunctionLiteralFillsIsReadAsWhatItReturns`, `TestRouteChains_ALocalABlockDeclaresIsAnotherVariable`, `TestRouteChains_AFieldAnImportedCallFillsIsReadByItsDeclaredResult`, `TestRouteChains_AFieldOfATypeOutsideThePackageIsReadWhateverFilledIt`, `TestRouteChains_AnImportIsReadInTheFileThatSpellsIt`, `TestRouteChains_ALocalThatShadowsTheReceiverIsNotReadWithItsBinding`, `TestRouteChains_ARouteThroughARouterTheWalkCannotTellFails`, `TestRouteChains_AMethodReachedThroughANestedFieldIsRead`, `TestOpenAPI_ResponseRefsResolve`, `TestOpenAPI_EveryRefResolves`, `TestOpenAPI_SchemaPropertiesMatchTheAPIStructs`, `TestOpenAPI_ResponseRequirednessMatchesOmitempty`, `TestOpenAPI_APIFiveHundredsAreTheJSONEnvelope`, `TestOpenAPI_RequestSchemasPublishNoUnenforcedEnum`, `TestDeclaresEnum_TheFormsAClosedSetCanTake`, `TestEnumSites_NamesTheSchemaAndItsProperties`, `TestUnrecordedRequestEnums_ReportsUnrecordedSitesAndStaleEntries`, `TestStaleUntypedResponseRequired_ReportsDeadEntries`, `TestReportStaleUntypedResponseRequired_FailsEachDeadEntryOfTheRealDocument` | src/authserver/web/openapi.yaml, routes.go, handlers, middleware, and core/api structs (OpenAPI contract parity) plus rule tests |
| `src/authserver/internal/server/openapi_error_envelope_lint_test.go` | whole | **6:** `TestOpenAPI_ErrorResponseDeclaresOnlyWhatTheWritersSend`, `TestOpenAPI_AnErrorFieldNoWriterSendsFails`, `TestOpenAPI_ErrorFieldsTheWritersSendPass`, `TestOpenAPI_AnErrorEnvelopeCheckWithNoWriterStops`, `TestOpenAPI_AnErrorEnvelopeCheckWithNoSchemaStops`, `TestOpenAPI_AnErrorEnvelopeCheckWithNoStructStops` | src/authserver/web/openapi.yaml (error envelope schemas) plus rule tests |
| `src/authserver/internal/server/rate_limits_docs_test.go` | whole | **8:** `TestRateLimitsDocs_TheTableIsTheLimitersTiers`, `TestRateLimitsDocs_ATableDisagreeingWithTheCodeFails`, `TestRateLimitsDocs_ATableMatchingTheCodePasses`, `TestRateLimitsDocs_AMissingSectionStops`, `TestRateLimitsDocs_ASectionWithNoTableStops`, `TestRateLimitsDocs_NoTiersStops`, `TestRateLimiterSourceTiers_ReadsTheConstructorAndTheLimitMethods`, `TestRateLimiterSourceTiers_RefusesWhatItCannotRead` | site/src/content/docs/reference/environment-variables.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/server/security_docs_test.go` | whole | **6:** `TestSecurityDocs_TheCSRFTableIsThePolicysPaths`, `TestSecurityDocs_ACSRFTableDisagreeingWithThePolicyFails`, `TestSecurityDocs_ACSRFTableAgreeingWithThePolicyPasses`, `TestSecurityDocs_AMissingCSRFSectionStops`, `TestSecurityDocs_ACSRFSectionWithNoTableStops`, `TestSecurityDocs_NoExemptPathsStops` | site/src/content/docs/reference/security.mdx (plus rule tests over synthetic fixtures) |
| `src/authserver/internal/server/shutdown_budget_test.go` | whole | **5:** `TestDeploymentFiles_GracePeriodsCoverTheShutdownBudget`, `TestRunTests_CoverStopTimeoutCoversTheShutdownBudget`, `TestRunTests_AShortOrMissingCoverStopTimeoutFails`, `TestDeploymentFiles_AShortGracePeriodFailsNamingTheFile`, `TestDeploymentFiles_AWalkFindingNothingFails` | Kubernetes/Compose deployment files and src/authserver/run-tests.sh (shutdown grace period and --cover stop timeout) plus guard rule tests |
| `src/authserver/internal/server/slog_lint_test.go` | whole | **3:** `TestSlogConvention`, `TestAuditLogContext`, `TestRequestPathContext` | via guard.AssertAuditLogContext, guard.AssertRequestPathContext, guard.AssertSlogConvention |
| `src/authserver/internal/server/stale_close_lint_test.go` | whole | **1:** `TestEachDeferredBodyCloseHoldsItsOwnResponse` | via guard.AssertNoStaleDeferredBodyCloses |
| `src/authserver/internal/server/symbol_ownership_lint_test.go` | whole | **1:** `TestCoreSymbolOwnershipHolds` | via guard.AssertSymbolOwnership |
| `src/authserver/internal/server/turnstile_docs_test.go` | whole | **2:** `TestTurnstileDocs_TheFormsAreTheRoutesTheChallengeGuards`, `TestTurnstileDocs_ThePagesNameTheOriginTheFormsAdmit` | site/src/content/docs/guides/require-a-turnstile-challenge.mdx, site/src/content/docs/reference/security.mdx |
| `src/authserver/internal/userclaims/userclaims_test.go` | mixed (2/19; rest in slice-8) | **2:** `TestAddOpenIDConnectClaims_TheDocsGiveThePhoneNumberFormat`, `TestAddOpenIDConnectClaims_ProfileIsTheAdminConsolesProfilePage` | TestAddOpenIDConnectClaims_TheDocsGiveThePhoneNumberFormat: Reads site/src/content/docs/concepts/scopes.mdx and reference/endpoints/userinfo.mdx for phone_number format docs; TestAddOpenIDConnectClaims_ProfileIsTheAdminConsolesProfilePage: Reads site/src/content/docs/concepts/scopes.mdx and reference/endpoints/userinfo.mdx for profile claim docs |
| `src/authserver/web/autocomplete_test.go` | whole | **2:** `TestTemplates_EveryPasswordFieldNamesItsAutocomplete`, `TestAutocompleteMatchers_ReadOnlyTheRealAttributes` | Embedded templates under src/authserver/web/template (password autocomplete attributes) plus matcher rule test |
| `src/authserver/web/footer_classes_test.go` | whole | **1:** `TestUICSS_CardFooterParagraphHasItsOwnRule` | src/authserver/web/tailwindcss/ui.css and static/main.css (card footer paragraph rule) |
| `src/authserver/web/html_sink_lint_test.go` | whole | **1:** `TestServedPages_HandNoDataToAnHTMLParser` | via guard.AssertNoHTMLSinks |
| `src/authserver/web/password_toggle_test.go` | whole | **3:** `TestTemplates_EveryPasswordFieldHasItsShowHideButton`, `TestLayouts_LoadTheScriptThatRegistersPasswordToggles`, `TestMainCSS_HidesEdgesRevealControlBesideAShownButton` | Embedded templates under src/authserver/web/template and static/main.css (password show/hide buttons and Edge reveal control) |
| `src/authserver/web/static_lint_test.go` | whole | **3:** `TestUtilsJS_EveryFunctionIsReachedFromATemplate`, `TestLayouts_JSBootstrapHasAReader`, `TestStaticScripts_ParseWithinTheSyntaxCap` | Embedded scripts under src/authserver/web/static (static script lint, utils.js submitOnce, HTML sinks, script syntax) |
| `src/authserver/web/submit_once_test.go` | whole | **1:** `TestTemplates_CredentialFormsSubmitOnce` | Embedded templates (`template/auth_pwd.html`, `template/auth_otp.html`, `template/auth_otp_enrollment.html`, `template/auth_otp_recovery_code.html`, `template/layouts/auth_layout.html`) and `static/utils.js` (lexical checks for `data-submit-once` form attribute, script tag, and `submitOnce` listener registration) |
| `src/authserver/web/template_lint_test.go` | whole | **7:** `TestTemplates_NoHTMLInTitle`, `TestTemplates_NoCSRFField`, `TestTemplates_NewTabLinksSaySo`, `TestTemplates_AreWellFormed`, `TestPages_NameOnlyClassesMainCSSDraws`, `TestMainCSS_NamesNoPhysicalSide`, `TestTemplates_KeepTheStylingContract` | static/main.css, template/layouts/email_layout.html |
| `src/authserver/web/theme_contrast_test.go` | mixed (2/4; rest in slice-4) | **2:** `TestThemeContrast_EveryPairMeetsWCAGAA`, `TestThemeContrast_BlueberryIsBothCopiesOfUICSS` | TestThemeContrast_EveryPairMeetsWCAGAA: Reads src/authserver/web/tailwindcss/ui.css color tokens and checks every built-in theme against them and WCAG contrast; TestThemeContrast_BlueberryIsBothCopiesOfUICSS: Reads both copies of tailwindcss/ui.css and asserts Blueberry preset matches every light and dark color token |
| `src/authserver/web/vendored_test.go` | whole | **2:** `TestTemplates_LoadNoScriptOrStylesheetFromAnotherOrigin`, `TestMainCSS_HoldsEveryClassTheCatalogsWrite` | Embedded templates under src/authserver/web/template and i18n catalogs vs static/main.css |
| `src/cmd/goiabada-setup/compose_test.go` | mixed (1/8; rest in slice-3) | **1:** `TestDevelopmentStacks_RunTheGeneratedDatabaseImages` | TestDevelopmentStacks_RunTheGeneratedDatabaseImages: Reads src/.devcontainer/docker-compose.yml, .github/workflows/check.yml, and .github/mirror/images to match generated database images |
| `src/cmd/goiabada-setup/db_ca_docs_test.go` | whole | **1:** `TestKubernetesDocs_SayWhereTheDatabaseCALivesAndHowToChangeIt` | site/src/content/docs/deploy/kubernetes/overview.mdx, site/src/content/docs/deploy/kubernetes/security.mdx |
| `src/cmd/goiabada-setup/docs_test.go` | whole | **10:** `TestSetupWizardDocs_TheFlagTableIsTheWizardsFlags`, `TestFlagTable_FindsWhatDisagreesInBothDirections`, `TestFlagTable_PassesWhenTheyAgree`, `TestFlagTable_AMissingSectionOrTableStops`, `TestFlagTable_ARowNamingNoFlagStops`, `TestSetupWizardDocs_TheQuestionsTableIsTheWizardsQuestions`, `TestSetupWizardDocs_URLRowsStateBaseURLAndLoopbackRules`, `TestQuestionTable_FindsWhatDisagreesInBothDirections`, `TestQuestionTable_PassesWhenTheyAgree`, `TestQuestionTable_AMissingSectionOrTableStops` | site/src/content/docs/deploy/setup-wizard.mdx via docsreader (flag table, questions table, URL rules) plus guard rule tests |
| `src/cmd/goiabada-setup/gitops_docs_test.go` | whole | **6:** `TestGitOpsDocs_EveryPatchChangesEveryGeneratedManifest`, `TestGitOpsDocs_TheToolsApplyTheEnvironmentsDirectory`, `TestGitOpsFindings_FindAPatchThatMatchesNothing`, `TestGitOpsFindings_FindAPatchOfAContainerTheManifestDoesNotRun`, `TestGitOpsFindings_FindAVariableTheServerDoesNotRead`, `TestGitOpsFindings_AVariableIsReadByTheServersThePageNames` | site/src/content/docs/deploy/kubernetes/gitops.mdx, site/src/content/docs/reference/environment-variables.mdx |
| `src/cmd/goiabada-setup/internal_tls_docs_test.go` | whole | **7:** `TestInternalTLSDocs_TheKustomizationPatchesEveryGeneratedManifest`, `TestInternalTLSFindings_FindWhatAManifestChangeLeftUnpatched`, `TestInternalTLSFindings_FindWhatAPageChangeBroke`, `TestInternalTLSFindings_AcceptAFileMountedOnItsOwn`, `TestInternalTLSFindings_ARenamedConfigMapStopsTheBuild`, `TestInternalTLSGuide_ABlockWithNoPlaceStopsTheReader`, `TestInternalTLSGuide_ReadsATitledBlock` | site/src/content/docs/deploy/kubernetes/internal-tls.mdx |
| `src/cmd/goiabada-setup/kustomization_docs_test.go` | whole | **1:** `TestKustomizationDocs_EveryPatchChangesEveryGeneratedManifest` | site/src/content/docs/deploy/kubernetes/high-availability.mdx, site/src/content/docs/deploy/kubernetes/probes-and-shutdown.mdx |
| `src/cmd/goiabada-setup/native_archive_test.go` | whole | **1:** `TestNativeInstructions_UnpackTheArchiveAReleasePublishes` | src/build/build-binaries.sh (zip archive naming contract against native instructions) |
| `src/cmd/goiabada-setup/rotation_docs_test.go` | whole | **2:** `TestRotateSecretsPage_OnlyTheSampleKeyRotationChangesWhatTheManifestSets`, `TestKubernetesSecretsPage_TheGitOpsParagraphSuspendsOnlyForTheSampleKey` | site/src/content/docs/deploy/kubernetes/secrets.mdx, site/src/content/docs/deploy/rotate-secrets.mdx |
| `src/core/api/layout_test.go` | whole | **1:** `TestPackageFiles_OneFilePerResource` | Directory entries of src/core/api (one file per resource layout guard) |
| `src/core/docsreader/docsreader_test.go` | whole | **32:** `TestSectionText_ADeeperHeadingIsPartOfTheSection`, `TestSectionText_AHeadingInsideAFenceOpensNothing`, `TestSectionText_AHeadingInsideAFenceEndsNothing`, `TestSectionText_AHeadingInsideAnyFenceOpensNothing`, `TestSectionText_AMissingSectionReadsNothing`, `TestSectionText_AnEmptyHeadingReadsTheWholePage`, `TestTables_HeadersDelimitersAndDataRows`, `TestTables_EachDataRowSaysItsLine`, `TestTables_ARowOfATableWithNoHeaderSaysItsLine`, `TestTables_ARowAfterAFencedBlockSaysItsPageLine`, `TestTables_AnEscapedPipeStaysInItsCell`, `TestCells_EveryBackslashReadsTheCharacterAfterIt`, `TestTables_ARowOfEmptyCellsIsData`, `TestTables_ARowOfDashesBelowTheDelimiterIsData`, `TestTables_AFenceLineEndsATable`, `TestTables_AFenceClosesOnlyOnABareRunOfItsCharacterAtLeastAsLong`, `TestTables_ARunOfTwoOpensNoFence`, `TestTables_ARowNoDelimiterFollowsIsData`, `TestTableColumns_PicksTheNamedColumnsInTheAskedOrder`, `TestTableColumns_AShortRowHasEmptyCells`, `TestTableColumns_AMissingHeaderIsAnErrorNamingIt`, `TestRows_FlattensEveryTablesDataRows`, `TestSection_ReadsThePageAndNamesWhatItCannotRead`, `TestBlankColumn_EmptiesEachDataCellOfTheColumn`, `TestBlankColumn_EmptiesTheColumnInEveryTableThatHasIt`, `TestBlankColumn_TheColumnIsTheFirstHeaderCellEqualToTheHeader`, `TestBlankColumn_AnEscapedPipeStaysInItsCell`, `TestBlankColumn_AFencedPipeLineIsKeptAndIsNoRow`, `TestBlankColumn_ATableWithNoDelimiterRowIsKeptAsWritten`, `TestBlankColumn_ATextNoTableHasTheColumnInComesBackByteForByte`, `TestBlankColumn_AShortRowIsKeptAsWritten`, `TestBlankColumn_ReadsBackAsTheSameTablesWithTheColumnEmpty` | Support package tests: Markdown docs section/table reader (used by docs tests) |
| `src/core/guard/about_docs_test.go` | whole | **6:** `TestContributingPage_TheTierTableIsEveryTypeRunTestsAccepts`, `TestContributingPage_NamesEveryRegenerator`, `TestContributingPage_NamesTheScreenshotsCommand`, `TestContributingPage_TheDevelopmentValuesAreTheDevContainers`, `TestLicensePage_ShowsTheLicenseFile`, `TestAboutDocs_TheReaders` | site/src/content/docs/about/contributing.mdx, site/src/content/docs/about/license.mdx, and referenced repo paths (e2e/screenshots.sh, src/ scripts) |
| `src/core/guard/agentdocs_lint_test.go` | whole | **1:** `TestAgentDocsAreCurrent` | AGENTS.md, CLAUDE.md, docs/development/authentication.md, and auth_context.go via guard.AssertAgentDocs |
| `src/core/guard/agentdocs_test.go` | whole | **9:** `TestAgentDocs_TheRuleTable`, `TestAgentDocs_AMissingAgentsFileFails`, `TestAgentDocs_TheGuardFailsOnADivergedCopy`, `TestAgentDocs_TheGuardFailsOnAStateMissingFromTheRoster`, `TestAgentDocs_TheGuardFailsOnAStateDeclaredWithVar`, `TestAgentDocs_TheGuardPassesCanonicalInstructions`, `TestAgentDocs_TheGuardReportsAnUnreadableDocument`, `TestAgentDocs_EntryBudgetsAndReferences`, `TestAgentDocs_MissingInputsReportInsteadOfPassingVacuously` | AGENTS.md, AGENTS.md is 10241 bytes; limit is 10240 bytes, AGENTS.md is 201 lines; limit is 200 lines, AGENTS.md must link to  (+7 more) (plus rule tests over synthetic fixtures) |
| `src/core/guard/agreement_pointer_lint_test.go` | whole | **1:** `TestNoAgreementPointers` | Repository files via guard.AssertNoAgreementPointers (forbids stale agreement references) |
| `src/core/guard/agreement_pointer_rules_test.go` | whole | **4:** `TestAgreementPointers_TheRuleTable`, `TestAgreementPointers_AStatingTreeReportsNothing`, `TestAgreementPointers_APointingTreeFails`, `TestAgreementPointers_AnEmptyWalkIsFatal` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/architecture_lint_test.go` | whole | **1:** `TestArchitectureBoundaryHolds` | Go module go.mod files, packages, and main binaries via guard.AssertArchitecture |
| `src/core/guard/architecture_rules_test.go` | whole | **28:** `TestArchitecture_ModuleDirection`, `TestArchitecture_KernelPurity`, `TestArchitecture_ProcessIsolation`, `TestArchitecture_DeadPackage`, `TestArchitecture_ForeignClosure`, `TestArchitecture_TestCode`, `TestArchitecture_TableHygiene`, `TestArchitecture_Exceptions`, `TestArchitecture_ImportsAreReadFromTheAst`, `TestArchitecture_DocParsing`, `TestArchitecture_DocParsingRejects`, `TestArchitecture_NoIssueSpellings`, `TestArchitecture_TheRealTreeIsHeldByItsExceptions`, `TestArchitecture_TheRealTreeReachesEveryForeignModuleItDeclares`, `TestArchitecture_TheRealShippedMainsAreWalked`, `TestArchitecture_TheGuardPassesATreeItsTablesDescribe`, `TestArchitecture_TheGuardFailsOnAPackageTheTableDoesNotName`, `TestArchitecture_TheGuardFailsOnAForbiddenModuleEdge`, `TestArchitecture_TheGuardFailsOnAStaleExceptionRow`, `TestArchitecture_TheGuardFailsOnTestCodeInAShippedBinary`, `TestArchitecture_TheGuardFailsOnTestCodeBehindAThirdPartyModule`, `TestArchitecture_TheGuardReadsADependencyAtTheReleaseArchitectureLevels`, `TestArchitecture_TheGuardReportsAPackageTheGoCommandCannotLoad`, `TestArchitecture_TheGuardIsFatalWithNoShippedMain`, `TestArchitecture_TheGuardFailsWithOneShippedMainMissing`, `TestArchitecture_TheGuardIsFatalWithNoArchitectureDoc`, `TestArchitecture_TheGuardIsFatalOnAnEmptyGraph`, `TestArchitecture_TheGuardIsFatalWithAModuleMissing` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/audit_context_lint_test.go` | whole | **5:** `TestAuditLogContext_TheRule`, `TestAuditLogContext_TheTreeItself`, `TestAuditLogContext_TheGuardFailsOnABackgroundContext`, `TestAuditLogContext_TheGuardPassesARequestContext`, `TestAuditLogContext_TheGuardIsFatalOnAnEmptyWalk` | Go source files across modules via guard.AssertAuditLogContext (forbids background context on request-path audit logs) plus rule tests |
| `src/core/guard/base_registry_test.go` | whole | **7:** `TestBaseRegistry_TheDockerfilesDefaultToDockerHubAndOnlyChecksBuildsPassTheMirror`, `TestBaseRegistry_Reporting`, `TestBaseRegistry_DockerfileFindings`, `TestBaseRegistry_BuildFindings`, `TestCheckWorkflow_TheDocsJobWaitsForVersionsAndRunsTheDocsImagesNode`, `TestCheckWorkflow_DocsJobFindings`, `TestVersionManagerUpdate_WritesThePinsIntoTheBaseRegistryFromLines` | Dockerfile, e2e/testapp/Dockerfile, src/authserver/versions.yaml, src/build/Dockerfile-adminconsole (+4 more) (plus rule tests over synthetic fixtures) |
| `src/core/guard/check_mirror_test.go` | whole | **5:** `TestCheckWorkflow_PullsOnlyFromTheMirrorAndLogsInNowhere`, `TestReleaseWorkflow_LogsInBeforeBuildx`, `TestWorkflowGuards_Reporting`, `TestCheckWorkflow_RegistryFindings`, `TestReleaseWorkflow_RegistryFindings` | .github/workflows/release.yml (plus rule tests over synthetic fixtures) |
| `src/core/guard/child_import_rules_test.go` | whole | **6:** `TestNoParentImport_ReadsImportsAndNotText`, `TestNoParentImport_FailsOnTheEdge`, `TestNoParentImport_PassesACleanTree`, `TestNoParentImport_IsFatalOnAnEmptyRead`, `TestNoParentImport_IsFatalOnNoChildren`, `TestNoParentImport_IsFatalWhenADirectoryIsGone` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/class_drawn_rules_test.go` | whole | **4:** `TestClassesAreDrawn_TheGuardReportsEveryClassWithNoRule`, `TestClassesAreDrawn_TheGuardPassesAPageNamingOnlyDrawnClasses`, `TestClassesAreDrawn_TheOutOfScopeListOnlyExempts`, `TestClassesAreDrawn_AWalkThatReachesNothingIsFatal` | Synthetic MapFS fixtures (rule tests of guard.AssertClassDrawn) |
| `src/core/guard/context_value_rules_test.go` | whole | **13:** `TestContextValues_ThePassingTreeReportsNothing`, `TestContextValues_TheRuleTable`, `TestContextValues_AnUnexemptedPrivateKeyIsRefused`, `TestContextValues_ExemptionsAndTheAccessorAreHeldBothWays`, `TestContextValues_TheReportingHalfFailsOnARawRead`, `TestContextValues_TheReportingHalfReportsExemptionProblems`, `TestContextValues_TheReportingHalfPassesTheCleanTree`, `TestContextValues_AFileOnlyOneBuildSelectsIsRead`, `TestContextValues_ALineDirectiveDoesNotMoveASiteIntoTheAccessor`, `TestContextValues_AFileThatImportsCIsJudgedByItsOwnPath`, `TestContextValues_APackageThatDoesNotCompileIsFatal`, `TestContextValues_AWalkThatReachedNothingIsFatal`, `TestContextValues_AModuleWithNoGoModIsFatal` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/credential_read_rules_test.go` | whole | **12:** `TestNoCredentialQueryFallback_TheAccessorTable`, `TestNoCredentialQueryFallback_TheReplacementIsNamed`, `TestNoCredentialQueryFallback_TheNameIsAnchoredOnBothSides`, `TestNoCredentialQueryFallback_AConstantNameIsMatchedAsWritten`, `TestNoCredentialQueryFallback_TestSourcesAreNotWalked`, `TestNoCredentialQueryFallback_EveryNamedDirectoryIsAFloor`, `TestNoCredentialQueryFallback_OverlappingDirectoriesReportOnce`, `TestNoCredentialQueryFallback_TheListIsThePolicy`, `TestNoCredentialQueryFallback_TheGuardFailsOnAMergedRead`, `TestNoCredentialQueryFallback_TheGuardPassesABodyOnlyRead`, `TestNoCredentialQueryFallback_ADirectoryThatCoveredNothingIsAnError`, `TestNoCredentialQueryFallback_NoDirectoriesAndAnEmptyRootIsFatal` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/data_sources_check_test.go` | whole | **3:** `TestDataSourcesCheck_ReadsEachGeneratorsPin`, `TestDataSourcesCheck_ReadsThePasswordListsTheGeneratorFetches`, `TestDataSourcesCheck_ReadsAGitHubCommit` | src/authserver/version-manager.sh and data generator pins (data-sources freshness check) |
| `src/core/guard/dead_interface_rules_test.go` | whole | **18:** `TestNoDeadInterfaces_TheRuleTable`, `TestNoDeadInterfaces_AWalkThatReachesNoFilesIsNotAPass`, `TestNoDeadInterfaces_ADotImportIsAnOrdinaryReference`, `TestNoDeadInterfaces_AnExternalTestIsNotThePackageItsPathSpells`, `TestNoDeadInterfaces_ReportsTheDeclarationsOwnFileAndLine`, `TestNoDeadInterfaces_DeclarationsOutsideTheGuardedDirsAreNotHeld`, `TestNoDeadInterfaces_ADirectoryTheWildcardSkipsIsRefused`, `TestNoDeadInterfaces_ADirectoryBelowTestdataIsRefused`, `TestNoDeadInterfaces_RequestingTestdataItselfStaysASkip`, `TestNoDeadInterfaces_RequestingAParentOfTestdataStaysASkip`, `TestNoDeadInterfaces_ADirectoryPrefixedWithTestdataIsNotRefused`, `TestNoDeadInterfaces_ANameAboveTheModulesRootIsNotRefused`, `TestNoDeadInterfaces_TheGuardFailsOnADeadInterface`, `TestNoDeadInterfaces_TheGuardPassesALiveOne`, `TestNoDeadInterfaces_TheGuardIsFatalOnAnEmptyWalk`, `TestNoDeadInterfaces_ABuildSelectingNoPackageIsAnEmptyWalk`, `TestNoDeadInterfaces_AModuleSelectingNoPackageDoesNotStopTheOthers`, `TestNoDeadInterfaces_TheGuardIsFatalOnAPackageThatDoesNotCompile` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/docs_image_test.go` | whole | **11:** `TestDocsScript_IsExecutable`, `TestDocsScript_IssueScenario_EitherOrder`, `TestDocsScript_LatestReadsMainAtRunsTurn`, `TestDocsScript_PrereleaseGetsVersionedImage`, `TestDocsScript_RefusedTagsBuildAndPushNothing`, `TestDocsScript_LatestIgnoresBadTagInEnvironment`, `TestDocsScript_FailedBuildPushesNothing`, `TestDocsScript_UnreadableMainFailsBeforeBuild`, `TestDocsScript_FailedPushFailsRunWithoutSummary`, `TestDocsScript_FixtureIgnoresParentGitSigningConfig`, `TestDocsScript_UsageErrors` | .github/docs/docs.sh, Dockerfile (plus rule tests over synthetic fixtures) |
| `src/core/guard/docs_workflow_test.go` | whole | **3:** `TestDocsWorkflow_WiringAndConcurrency`, `TestDocsWorkflow_Reporting`, `TestDocsWorkflow_Findings` | .github/workflows/docs.yml, src/authserver/web/openapi.yaml (plus rule tests over synthetic fixtures) |
| `src/core/guard/e2e_mirror_test.go` | whole | **5:** `TestE2EServer_BuildsFromTheMirrorAndPullsMailpitFromIt`, `TestE2EServer_Reporting`, `TestVersionManagerUpdate_WritesThePinsIntoTheE2EServersBuilds`, `TestE2EServer_ScriptFindings`, `TestE2EServer_DockerfileAndMailpitFindings` | e2e/infra/lib.sh, e2e/infra/remote-prepare.sh, e2e/infra/remote-testapp.sh, e2e/testapp/Dockerfile (+2 more) (plus rule tests over synthetic fixtures) |
| `src/core/guard/e2e_tunnel_test.go` | whole | **3:** `TestE2ELib_EveryConnectionCarriesTheKeepalives`, `TestE2ELib_KeepTunnelOpensTheTunnelAgainOnItsPortUntilKilled`, `TestE2ELib_KeepTunnelEndsAtOnceWhenKilledBetweenTries` | e2e/lib/tunnel.sh (SSH keepalives and tunnel restart/signal behavior against stubbed ssh) |
| `src/core/guard/error_codes_doc_lint_test.go` | whole | **1:** `TestErrorCodeDocMatchesTheCatalog` | src/core/i18n catalogs and error code docs via guard.AssertErrorCodeDoc |
| `src/core/guard/error_codes_doc_rules_test.go` | whole | **10:** `TestCheckErrorCodeDoc_AcceptsADocumentThatMatchesTheCatalog`, `TestCheckErrorCodeDoc_MissingRow`, `TestCheckErrorCodeDoc_DriftedMessage`, `TestCheckErrorCodeDoc_ARenderedPlaceholderIsDrift`, `TestCheckErrorCodeDoc_DuplicateRow`, `TestCheckErrorCodeDoc_RowNamingAKeyTheCatalogDoesNotHave`, `TestCheckErrorCodeDoc_KeysOutsideTheOwnedFamilies`, `TestCheckErrorCodeDoc_MeaninglessComparisonsAreErrors`, `TestAssertErrorCodeDoc_ReportingHalf`, `TestCheckErrorCodeDoc_TheCommittedDocumentMatchesTheCatalog` | Synthetic fixtures and src/core/i18n/error_codes.md (rule tests of guard.AssertErrorCodeDoc) |
| `src/core/guard/errors_lint_test.go` | whole | **6:** `TestNoLegacyErrors_TheRuleTable`, `TestNoLegacyErrors_TheTreeItself`, `TestNoLegacyErrors_TheGuardFailsOnALegacyConstruction`, `TestNoLegacyErrors_TheGuardPassesAnErrsConstruction`, `TestNoLegacyErrors_TheGuardIsFatalOnAnEmptyWalk`, `TestNoLegacyErrors_TheGuardIsFatalWhenANamedDirectoryHoldsNothing` | Go source files across modules via guard.AssertNoLegacyErrors (forbids pkg/errors / legacy error constructors) plus rule tests |
| `src/core/guard/generated_source_rules_test.go` | whole | **7:** `TestGeneratedSource_ASoundRenderingPasses`, `TestGeneratedSource_AnUnusedImportFails`, `TestGeneratedSource_AFieldTheTypeLacksFails`, `TestGeneratedSource_TheCopyOnDiskIsIgnored`, `TestGeneratedSource_TestFilesAreNotRead`, `TestGeneratedSource_ARenderingThatDoesNotParseFails`, `TestGeneratedSource_ADirectoryWithNoOtherGoFileIsFatal` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/gofmt_lint_test.go` | whole | **1:** `TestGoSourcesAreGofmted` | All Go source files across src/ via guard.AssertGofmted |
| `src/core/guard/gofmt_rules_test.go` | whole | **6:** `TestGofmt_TheRuleTable`, `TestGofmt_ACleanTreeReportsNothing`, `TestGofmt_AnUnformattedTreeFails`, `TestGofmt_AWalkThatReachesNoFilesIsNotAPass`, `TestGofmt_ATreeOfOnlyUnparseableFilesIsAnEmptyWalk`, `TestGofmt_AMissingRootIsFatalRatherThanEmpty` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/guard_in_tests_lint_test.go` | whole | **1:** `TestSetupWizard_NoTestItReachesImportsCoreGuard` | Go test files reached from src/cmd/goiabada-setup via guard.AssertNoGuardInTestsReachedFrom |
| `src/core/guard/guard_in_tests_rules_test.go` | whole | **6:** `TestGuardInTests_ReadsWhatTheModuleReaches`, `TestGuardInTests_TheChainIsTheShortest`, `TestGuardInTests_FailsOnALeak`, `TestGuardInTests_PassesACleanTree`, `TestGuardInTests_IsFatalOnAnEmptyWalk`, `TestGuardInTests_IsFatalWhenTheGraphCannotBeRead` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/guard_shape_docs_test.go` | whole | **2:** `TestGuardsGuide_GuardShapeIsTheRuleWithoutARoster`, `TestAgentDocs_StateTheGuardThreshold` | AGENTS.md, docs/development/guards.md |
| `src/core/guard/guard_test.go` | whole | **7:** `TestRun_RecordsEveryErrorfInOrder`, `TestRun_AGuardThatReportsNothingHasNotFailed`, `TestRun_FatalfStopsTheGuardWhereItStands`, `TestRun_FatalfRunsTheGuardsDefers`, `TestRun_ErrorsBeforeAFatalfAreBothKept`, `TestRun_APanicIsReRaisedOnTheCallersGoroutine`, `TestRun_TextOmitsAFatalThatWasNeverReached` | Unit tests of core/guard's own Reporter and Run harness |
| `src/core/guard/html_sink_rules_test.go` | whole | **5:** `TestHTMLSinks_TheRefusedShapes`, `TestHTMLSinks_TheAllowedShapes`, `TestHTMLSinks_FailsOnASinkAndOnAStaleAllowance`, `TestHTMLSinks_PassesWhenEverySiteIsAllowed`, `TestHTMLSinks_AWalkThatReachesNothingIsFatal` | Synthetic MapFS fixtures (rule tests of guard.AssertNoHTMLSinks) |
| `src/core/guard/image_scan_workflow_test.go` | whole | **3:** `TestImageScanWorkflow_TrackingIssueLookup`, `TestImageScanWorkflow_Reporting`, `TestImageScanWorkflow_Findings` | .github/workflows/image-scan.yml (plus rule tests over synthetic fixtures) |
| `src/core/guard/import_binding_test.go` | whole | **4:** `TestImportBinding_TheRuleTable`, `TestImportBinding_EveryWatchedPackageIsNamedAsTheTableSays`, `TestImportBinding_EveryInTreeWatchedPathCarriesItsDirectory`, `TestDeclaredPackageName_ReadsOnlyAFileTheGoCommandBuilds` | Unit tests of core/guard's shared bindImports resolver over synthetic fixtures and in-tree paths |
| `src/core/guard/imports_only_lint_test.go` | whole | **9:** `TestAdminPassword_ImportsNothingButErrsTheBlocklistAndTheStandardLibrary`, `TestBaseURL_ImportsNothingButErrsRFC3986AndTheStandardLibrary`, `TestDNSLabel_ImportsNothingButErrsAndTheStandardLibrary`, `TestDocsReader_ImportsNothingButErrsAndTheStandardLibrary`, `TestEmailAddress_ImportsNothingButErrsDNSLabelAndTheStandardLibrary`, `TestIssuerLength_ImportsNothingButErrsAndTheStandardLibrary`, `TestLoopback_ImportsNothingButTheStandardLibrary`, `TestPasswordBlocklist_ImportsNothingButTheStandardLibrary`, `TestRFC3986_ImportsNothingButTheStandardLibrary` | Go package import graphs of core utility packages via guard.AssertImportsOnly |
| `src/core/guard/imports_only_rules_test.go` | whole | **6:** `TestImportsOnly_ReadsTheImportsAndNotTheSpelling`, `TestImportsOnly_FailsOnACapability`, `TestImportsOnly_NamesTheStandardLibraryAloneForAnEmptyList`, `TestImportsOnly_PassesTheAllowedSet`, `TestImportsOnly_IsFatalOnAnEmptyRead`, `TestImportsOnly_IsFatalWhenTheDirectoryIsGone` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/literal_stack_secret_lint_test.go` | whole | **1:** `TestNoLiteralStackSecrets` | Repository source, docs, and config files via guard.AssertNoLiteralStackSecrets |
| `src/core/guard/literal_stack_secret_rules_test.go` | whole | **7:** `TestLiteralStackSecrets_TheRuleTable`, `TestLiteralStackSecrets_AnEnvironmentDrawnTreeReportsNothing`, `TestLiteralStackSecrets_ALiteralTreeFails`, `TestLiteralStackSecrets_AnUnreadableGitignoreStopsTheWalk`, `TestLiteralStackSecrets_AnEmptyWalkIsFatal`, `TestLiteralStackSecrets_ATrackedEnvFileIsReadWhateverItsGitignoreSays`, `TestLiteralStackSecrets_AGitThatCannotAnswerIsFatalOnlyWhereRequired` | Synthetic repository fixtures (rule tests of guard.AssertNoLiteralStackSecrets) |
| `src/core/guard/mailpit_pin_test.go` | whole | **9:** `TestMailpitCheck_TheNewestReleaseIsSuggestedOnlyOnceThreeDaysOld`, `TestMailpitCheck_TheCommandReportsANewerReleaseOnlyOnceThreeDaysOld`, `TestMailpitUpdate_WritesThePinIntoTheComposeFilesAndTheE2EDefault`, `TestMailpitUpdate_TheCommandWritesANewPinIntoEveryFile`, `TestMailpitUpdate_TheCommandFailsWhenAFileCannotTakeThePin`, `TestMailpitUpdate_AnUntaggedOrOtherTagIsPinned`, `TestMailpitUpdate_AFileThatNamesNoMailpitImageFails`, `TestCheckWorkflow_MailpitServicesRunThePinAndNotForTheDataTier`, `TestMailpitPin_TheComposeFilesAndTheE2EDefaultRunThePin` | .github/workflows/check.yml, e2e/infra/lib.sh, e2e/screenshots.yml, src/.devcontainer/docker-compose.yml (+5 more) (plus rule tests over synthetic fixtures) |
| `src/core/guard/main_test.go` | whole | *(0 tests — guard helper / `TestMain`)* | TestMain cleanup harness for core/guard tests |
| `src/core/guard/markup_rules_test.go` | whole | **13:** `TestWellFormedTemplates_TheRuleTable`, `TestWellFormedTemplates_EachBlockIsCheckedOnItsOwn`, `TestWellFormedTemplates_APageIsReadAsServed`, `TestWellFormedTemplates_ConditionsFollowIntoNamedTemplatesCalledWithThePagesData`, `TestWellFormedTemplates_TheBindingsAreTheHandlersCalls`, `TestWellFormedTemplates_AMonospaceValueAPartialWritesIsReadAsServed`, `TestWellFormedTemplates_MonospaceIsReadFromTheStylesheet`, `TestWellFormedTemplates_AMonospaceSelectorTheGuardCannotReadIsReported`, `TestWellFormedTemplates_AStylesheetDrawingNothingInMonospaceIsFatal`, `TestWellFormedTemplates_TheGuardFailsOnATreeThatBreaksARule`, `TestWellFormedTemplates_TheGuardPassesACleanTree`, `TestWellFormedTemplates_FieldErrorRulesScope`, `TestWellFormedTemplates_AWalkThatReachesNothingIsFatal` | Synthetic template fixtures (rule tests of core/guard markup finders) |
| `src/core/guard/metrics_catalog_rules_test.go` | whole | **10:** `TestCheckMetricsCatalog_AcceptsAPageThatMatchesTheRegistry`, `TestCheckMetricsCatalog_AFamilyWithNoRow`, `TestCheckMetricsCatalog_ARowWithNoFamily`, `TestCheckMetricsCatalog_AFindingNamesItsRowsPageLine`, `TestCheckMetricsCatalog_LabelDrift`, `TestCheckMetricsCatalog_TwoRowsForOneMetric`, `TestCheckMetricsCatalog_MeaninglessComparisonsAreErrors`, `TestAssertMetricsCatalog_ReportingHalf`, `TestAssertMetricsCatalog_TheCommittedFixturePasses`, `TestMetricsCatalogFixture_IsTheRuleTestsPage` | src/core/guard/testdata/metrics_catalog.mdx (plus rule tests over synthetic fixtures) |
| `src/core/guard/metrics_queries_rules_test.go` | whole | **4:** `TestMonitoringPage_QueriesNameOnlyWhatTheCatalogDeclares`, `TestMetricsQueries_APageThatSelectsWhatTheFamiliesCarryPasses`, `TestMetricsQueries_AQueryThatCannotMatchFails`, `TestMetricsQueries_APageWithNothingToCompareStops` | site/src/content/docs/deploy/monitoring.mdx |
| `src/core/guard/mirror_test.go` | whole | **23:** `TestMirrorList_FollowsVersionsYAML`, `TestMirrorList_TheCommittedListIsEightTagsInSevenPackages`, `TestMirrorList_APinVersionsYAMLLacksFails`, `TestMirrorCopy_AnEmptyMirrorGetsEveryTagAtUpstreamsDigest`, `TestMirrorCopy_ATagWhoseDigestMatchesIsNotCopied`, `TestMirrorCopy_DockerHubIsAskedOnlyForDigests`, `TestMirrorCopy_TheTokensAreOnNoCommandLine`, `TestMirrorCopy_UpstreamMovingDuringACopyLeavesUpstreamsDigest`, `TestMirrorCopy_RefreshesOneAfterAnotherCopyEachDigestOnce`, `TestMirrorCopy_AMirrorThatNeverHoldsUpstreamsDigestFailsAfterThreeCopies`, `TestMirrorCopy_WithoutDockerHubCredentialsItAsksNothing`, `TestMirrorCopy_AFailedCopyFailsTheRunAfterTheOthers`, `TestMirrorMissing_AllEightPresentPasses`, `TestMirrorMissing_EachMissingTagIsNamedWithWhatToDo`, `TestMirrorMissing_AStalledRequestFailsItsTagAndTheOthersAreStillAsked`, `TestMirrorPublic_EveryTagReadAnonymouslyPasses`, `TestMirrorPublic_ASinglePlatformImageIsReadThroughItsManifest`, `TestMirrorPublic_APackageNotPublicIsNamedOnceWithHowToMakeItPublic`, `TestMirrorPublic_OnlyARefusalIsTakenForAPackageNotPublic`, `TestMirrorPublic_AStalledRequestFailsItsTagAndTheOthersAreStillRead`, `TestMirrorWorkflow_TriggersAndPermissions`, `TestMirrorWorkflow_CopiesRunOneAtATimeAcrossBranches`, `TestMirrorWorkflow_ConcurrencyFindings` | .github/mirror/images, .github/mirror/mirror.sh, .github/workflows/mirror.yml, src/authserver/versions.yaml (+1 more) (plus rule tests over synthetic fixtures) |
| `src/core/guard/mockery_pin_lint_test.go` | whole | **1:** `TestGeneratedMocksArePinned` | Generated mocks and src/authserver/versions.yaml via guard.AssertGeneratedMocksArePinned |
| `src/core/guard/mockery_pin_rules_test.go` | whole | **10:** `TestMockeryPin_TheRuleTable`, `TestMockeryPin_APinnedTreeReportsNothing`, `TestMockeryPin_AStaleMockFails`, `TestMockeryPin_AHeaderThatNamesNoVersionFails`, `TestMockeryPin_AHeaderNamingTheWrongVersionFails`, `TestMockeryPin_AWalkThatReachesNoMockFails`, `TestMockeryPin_AnEmptyHeaderFileIsFatal`, `TestMockeryPin_MissingInputsAreFatal`, `TestMockeryPin_ReadingThePin`, `TestMockeryPin_TheRealVersionsFileParses` | versions.yaml (plus rule tests over synthetic fixtures) |
| `src/core/guard/not_called_arity_lint_test.go` | whole | **1:** `TestNotCalledArity` | Go test files across modules via guard.AssertNotCalledArity |
| `src/core/guard/not_called_arity_rules_test.go` | whole | **16:** `TestRequiredVersions_ReadsBothRequireFormsWithTheirComments`, `TestNotCalledArity_TheRuleTable`, `TestNotCalledArity_AWalkThatReachesNoAssertionIsNotAPass`, `TestNotCalledArity_ADirectoryTheWildcardSkipsIsRefused`, `TestNotCalledArity_ADirectoryBelowTestdataIsRefused`, `TestNotCalledArity_ALineDirectiveDoesNotTakeAFileOutOfTheWalk`, `TestNotCalledArity_SitesOutsideTheWalkedDirsAreNotHeld`, `TestNotCalledArity_TheGuardFailsOnAVacuousAssertion`, `TestNotCalledArity_TheGuardPassesAnAssertionCarryingItsRealArity`, `TestNotCalledArity_TheGuardIsFatalOnAnEmptyWalk`, `TestNotCalledArity_ABuildSelectingNoPackageIsAnEmptyWalk`, `TestNotCalledArity_AModuleSelectingNoPackageDoesNotStopTheOthers`, `TestNotCalledArity_TheGuardReportsAMethodNamedThroughAVariable`, `TestNotCalledArity_TheGuardIsFatalOnAPackageThatDoesNotCompile`, `TestNotCalledArity_TestifySeesACallItsMatchersLineUpWith`, `TestNotCalledArity_TestifyMissesACallItsMatchersDoNotLineUpWith` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/npm_release_age_check_test.go` | whole | **9:** `TestNpmReleaseAgeCheck_AReleaseExactlyThreeDaysOldIsSuggested`, `TestNpmReleaseAgeCheck_ASecondShortOfThreeDaysIsNotEnough`, `TestNpmReleaseAgeCheck_APrereleaseIsIgnored`, `TestNpmReleaseAgeCheck_AnUnpublishedVersionIsIgnored`, `TestNpmReleaseAgeCheck_VersionsCompareByNumber`, `TestNpmReleaseAgeCheck_APackageWithOneVersion`, `TestNpmReleaseAgeCheck_NothingOldEnoughSuggestsNothing`, `TestNpmReleaseAgeCheck_AnAnswerThatIsNotJSONFails`, `TestNpmCompatibleTarget_KeepsTheMajorAndUnderOneTheMinor` | src/authserver/version-manager.sh npm release-age filter (against stubbed registry responses) |
| `src/core/guard/openapi_client_check_test.go` | whole | **2:** `TestOpenAPIClientCheck_CIsLintJobAndTheLintTierRunTheScript`, `TestOpenAPIClientCheck_TheDocsNameTheGeneratorAndItsSuffix` | site/src/content/docs/reference/api/authentication.mdx |
| `src/core/guard/physical_side_rules_test.go` | whole | **4:** `TestNoPhysicalSides_TheGuardReportsEveryPhysicalSide`, `TestNoPhysicalSides_TheGuardPassesALogicalStylesheet`, `TestNoPhysicalSides_TheAllowlistOnlyExempts`, `TestNoPhysicalSides_AStylesheetItCannotReadOrThatDeclaresNothingIsFatal` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/release_age_check_test.go` | whole | **12:** `TestReleaseAgeCheck_TheNewestReleaseYoungerThanThreeDaysIsPassedOver`, `TestReleaseAgeCheck_TheNewestReleaseThreeDaysOldIsSuggested`, `TestReleaseAgeCheck_AReleaseExactlyThreeDaysOldIsSuggested`, `TestReleaseAgeCheck_ASecondShortOfThreeDaysIsNotEnough`, `TestReleaseAgeCheck_ThePublicationTimeCountsNotTheTagDate`, `TestReleaseAgeCheck_APrereleaseIsIgnored`, `TestReleaseAgeCheck_ADraftIsIgnored`, `TestReleaseAgeCheck_AnOldEnoughReleaseAheadOfTheOthersIsSuggested`, `TestReleaseAgeCheck_ATagThatIsNoVersionIsIgnored`, `TestReleaseAgeCheck_NothingOldEnoughSuggestsNothing`, `TestReleaseAgeCheck_FieldsInAnotherOrderSuggestNothing`, `TestReleaseAgeCheck_GrypesNewestReleaseIsSuggestedOnlyOnceThreeDaysOld` | src/authserver/version-manager.sh GitHub release-age filter for Trivy/Grype (against stubbed responses) |
| `src/core/guard/release_age_sources_test.go` | whole | **15:** `TestSettledGoVersion_TheNewestOldEnoughCandidateWins`, `TestSettledGoVersion_ACandidateExactlyAtTheCutoffCounts`, `TestSettledGoVersion_NothingOldEnoughKeepsTheFallback`, `TestSettledGoVersion_ACandidateWithoutATimeIsPassedOver`, `TestHoldYoungGoModules_AModuleThatCannotBeListedFails`, `TestHoldYoungGoModules_AModuleWithNoRequirementsHoldsNothing`, `TestKeepCoreRequirement_AModuleThatReplacesCoreRequiresItAgain`, `TestKeepCoreRequirement_CoreIsLeftAlone`, `TestNodeSettledLTS_AnLTSReleaseThreeDaysOldIsSuggested`, `TestNodeSettledLTS_AYoungerOneIsPassedOver`, `TestNodeSettledLTS_ACurrentReleaseIsIgnored`, `TestGoproxyInfoFields`, `TestTakeNowFlag_DropsTheAgeToZero`, `TestTakeNowFlag_RefusesAnythingElse`, `TestReleasedTooRecently` | src/authserver/version-manager.sh RELEASE_MIN_AGE_DAYS source rules for Go/tools |
| `src/core/guard/release_binary_scan_test.go` | whole | **4:** `TestBinaryScan_TheRealBuildValidationScansEveryReleaseBinary`, `TestBinaryScan_Workflow`, `TestBinaryScan_Govulncheck`, `TestBinaryScan_Script` | .github/workflows/check.yml (plus rule tests over synthetic fixtures) |
| `src/core/guard/release_build_rules_test.go` | whole | **11:** `TestReleaseBuilds_GoBuildCommands`, `TestReleaseBuilds_BuildPlatforms`, `TestReleaseBuilds_StampTargets`, `TestReleaseBuilds_Check`, `TestReleaseBuilds_Stamps`, `TestReleaseBuilds_CrossCompile`, `TestReleaseBuilds_TheRealReleaseBuildsSetProduction`, `TestReleaseBuilds_TheRealImagesCrossCompile`, `TestReleaseBuilds_TheRealStampsNameVariables`, `TestReleaseBuilds_WizardMakefile`, `TestReleaseBuilds_TheRealWizardMakefileDelegates` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/release_cache_filter_test.go` | whole | **3:** `TestReleaseBuilds_TheRealImageBuildsRerunTheRefresh`, `TestReleaseBuilds_CacheFilter`, `TestWorkflowRunScripts` | .github/workflows/check.yml, Dockerfile-adminconsole, Dockerfile-authserver, src/build/build-docker-images.sh (plus rule tests over synthetic fixtures) |
| `src/core/guard/release_final_stage_test.go` | whole | **3:** `TestReleaseDockerfiles_TheImagesAreScratch`, `TestFinalStageFindings`, `TestReleaseImages_TheAuthServerAddsItsTwoFolders` | Release Dockerfiles and smoke-test-images.sh (scratch final stage and authserver folders) plus rule tests |
| `src/core/guard/release_image_docs_test.go` | whole | **8:** `TestComposePage_WhatTheImagesContain`, `TestComposePage_HealthChecks`, `TestComposePage_WhatTheFilesRunNamesTheCheck`, `TestComposePage_DebuggingWithoutAShell`, `TestKubernetesOverview_DebuggingWithoutAShell`, `TestSitePages_RunTheDebuggingSectionsBusyBox`, `TestBusyboxRunFindings`, `TestUpgradePage_TheImagesGiveDockerTheStartPeriod` | site/src/content/docs, site/src/content/docs/deploy/docker-compose.mdx, site/src/content/docs/deploy/kubernetes/overview.mdx, site/src/content/docs/deploy/upgrade-goiabada.mdx (plus rule tests over synthetic fixtures) |
| `src/core/guard/request_context_lint_test.go` | whole | **6:** `TestRequestPathContext_TheRule`, `TestRequestPathContext_EveryOwnerExists`, `TestRequestPathContext_TheTreeItself`, `TestRequestPathContext_TheGuardFailsOnABackgroundContext`, `TestRequestPathContext_TheGuardPassesARequestContext`, `TestRequestPathContext_TheGuardIsFatalOnAnEmptyWalk` | Go source files across modules via guard.AssertRequestPathContext (request-path context propagation) plus rule tests |
| `src/core/guard/runner_jobs_test.go` | whole | **2:** `TestCheckWorkflow_TheModuleTiersRunOnTheRunner`, `TestCheckWorkflow_RunnerJobFindings` | .github/workflows/check.yml |
| `src/core/guard/screenshots_command_test.go` | whole | **13:** `TestScreenshotsCommand_TheFixturesImagesArePNGs`, `TestScreenshotsCommand_WritesEveryImageTheCaptureLists`, `TestScreenshotsCommand_LeavesNoCheckerBehind`, `TestScreenshotsCommand_WritesANewImage`, `TestScreenshotsCommand_AFailureLeavesTheCommittedImages`, `TestScreenshotsCommand_AnInterruptDuringTheReplacementsPutsTheImagesBack`, `TestScreenshotsCommand_TheHostRefusesWhatIsNotARegularFile`, `TestScreenshotsCommand_AFailureAfterTheRemovalShowsTheServerLogs`, `TestScreenshotsCommand_ACopyNotPutBackIsKept`, `TestScreenshotsCommand_ARetryKeepsAnEarlierRunsCopy`, `TestScreenshotsCommand_ACopyNotDeletedAfterTheReplacementsIsAWarning`, `TestScreenshotsCommand_AStagingFolderNotDeletedAfterTheReplacementsIsAWarning`, `TestScreenshotsCommand_AnInterruptAfterTheReplacementsIsAWarning` | e2e/screenshots.sh (screenshot capture/write/cleanup behavior against stubbed environment) |
| `src/core/guard/script_syntax_rules_test.go` | whole | **6:** `TestScriptSyntax_TheCapTable`, `TestScriptSyntax_AcornIsThePinnedRelease`, `TestScriptSyntax_TheGuardFailsOnATreeThatBreaksTheCap`, `TestScriptSyntax_TheGuardPassesACleanTree`, `TestScriptSyntax_AWalkThatReachesNothingIsFatal`, `TestScriptSyntax_NodeNotOnThePathIsFatal` | Synthetic script fixtures (rule tests of guard.AssertValidScriptSyntax) |
| `src/core/guard/section_says_rules_test.go` | whole | **4:** `TestAssertSectionSays_ATextTheSectionDoesNotSayFailsNamingIt`, `TestAssertSectionSays_ATextTheSectionMustNotSayFailsNamingIt`, `TestAssertSectionSays_ASectionSayingWhatItShouldPasses`, `TestAssertSectionSays_AMissingSectionStopsNamingIt` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/site_screenshots_test.go` | whole | **6:** `TestSiteScreenshots_EveryOneThePagesShowExists`, `TestSiteScreenshots_EveryOneAmongTheAssetsIsOneTheCommandWrites`, `TestSiteScreenshots_EveryOneTheCommandWritesIsShown`, `TestSiteScreenshots_TheChecksFail`, `TestSiteScreenshots_EachIsNamedForWhatItShows`, `TestSiteScreenshots_TheReader` | e2e/playwright/screenshots/images.json, site/src/assets, site/src/assets/screenshot-a.png, site/src/assets/screenshot-bare.png (+10 more) |
| `src/core/guard/slog_lint_test.go` | whole | **10:** `TestSlogConvention_TheRuleTable`, `TestSlogConvention_TheForwarderTable`, `TestSlogConvention_TheTreeItself`, `TestSlogConvention_EverySpreadSiteExists`, `TestSlogConvention_EveryPlainSiteExists`, `TestSlogConvention_EveryNoRequestDirExists`, `TestSlogConvention_TheGuardFailsOnARefusedMessage`, `TestSlogConvention_TheGuardPassesAConformingRecord`, `TestSlogConvention_TheGuardIsFatalOnAnEmptyWalk`, `TestSlogConvention_AMissingGolangciConfigIsReportedThroughTheGuard` | Go source files and .golangci.yml via guard.AssertSlogConvention (logging message/attribute rules) plus rule tests |
| `src/core/guard/sqlite_libc_pin_test.go` | whole | **2:** `TestSqliteLibcVersion_TheSelectedSqlitesOwnRequirementWins`, `TestSqliteLibcVersion_AVersionWithNoLibcRequirementPrintsNothing` | src/authserver/version-manager.sh modernc.org/libc pin resolution |
| `src/core/guard/stale_close_lint_test.go` | whole | **1:** `TestEachDeferredBodyCloseHoldsItsOwnResponse` | Go source and test files across modules via guard.AssertNoStaleDeferredBodyCloses |
| `src/core/guard/stale_close_rules_test.go` | whole | **4:** `TestStaleClose_TheRuleTable`, `TestStaleClose_ACleanTreeReportsNothing`, `TestStaleClose_AStaleTreeFails`, `TestStaleClose_AnEmptyTreeStopsTheGuard` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/styling_contract_rules_test.go` | whole | **4:** `TestStylingContract_TheGuardReportsEveryBrokenPromise`, `TestStylingContract_TheGuardPassesATreeKeepingEveryPromise`, `TestStylingContract_AWalkThatReachesNothingIsFatal`, `TestStylingContract_AVariableIsDeclaredWhereAStylesheetSetsIt` | Synthetic template/CSS fixtures (rule tests of guard.AssertStylingContract) |
| `src/core/guard/symbol_ownership_lint_test.go` | whole | **1:** `TestCoreSymbolOwnershipHolds` | src/core/OWNERSHIP.md and core package reference graph via guard.AssertSymbolOwnership |
| `src/core/guard/symbol_ownership_rules_test.go` | whole | **7:** `TestSymbolOwnership_ReportingHalfPasses`, `TestSymbolOwnership_ReportingHalfReports`, `TestSymbolOwnership_ACensusThatCannotBeReadIsFatal`, `TestSymbolOwnership_TheWalkThatReachedNothing`, `TestSymbolOwnership_TheWalkThatFoundNoPackage`, `TestSymbolOwnership_TheWalkThatFoundNoReference`, `TestSymbolOwnership_APackageThatDoesNotCompileIsFatal` | synthetic fixtures (rule tests of guard finder/reporter) |
| `src/core/guard/template_rules_test.go` | whole | **10:** `TestTemplates_TheTitleTable`, `TestTemplates_TheCSRFFieldTable`, `TestTemplates_TheNewTabTable`, `TestTemplates_TheWalkReachesEveryHTMLFileAndNothingElse`, `TestTemplates_AWalkThatReachesNothingIsVisible`, `TestTemplates_AMissingRootIsAnError`, `TestTemplates_TheGuardsFailOnATreeThatBreaksEachRule`, `TestTemplates_TheGuardsPassACleanTree`, `TestTemplates_AWalkThatReachesNothingFailsEveryGuard`, `TestTemplates_AMissingRootIsFatalRatherThanEmpty` | Synthetic template fixtures (rule tests of guard.AssertWellFormedTemplates and title/CSRF/new-tab guards) |
| `src/core/guard/workflow_script_mode_test.go` | whole | **2:** `TestWorkflowScripts_TheRealRunStepsRunExecutableFiles`, `TestWorkflowScripts_Findings` | .github/actions/*/action.yaml, .github/actions/*/action.yml, .github/workflows/*.yaml, .github/workflows/*.yml (+6 more) (plus rule tests over synthetic fixtures) |
| `src/core/guard/workflow_yaml_test.go` | whole | *(0 tests — guard helper / `TestMain`)* | Guard helper: shared YAML workflow reader for core/guard workflow tests |
| `src/core/httpmw/credential_read_lint_test.go` | whole | **1:** `TestMiddleware_NoCredentialQueryFallback` | via guard.AssertNoCredentialQueryFallback |
| `src/core/i18n/errors_docs_test.go` | whole | **6:** `TestErrorsDocs_TheTranslatedExampleIsWhatTheServerAnswers`, `TestErrorsDocs_ATranslatedExampleWithAnotherCodeOrSentenceFails`, `TestErrorsDocs_ATranslatedExampleOfAnUntranslatableSentenceFails`, `TestErrorsDocs_ATranslatedExampleTheCatalogRendersPasses`, `TestErrorsDocs_APageWithNoTranslatedExampleStops`, `TestErrorsDocs_AMissingPageStopsTheCheck` | site/src/content/docs/reference/api/errors.mdx (plus rule tests over synthetic fixtures) |
| `src/core/i18n/page_language_docs_test.go` | whole | **10:** `TestPageLanguageDocs_TheGuideSaysThePageLanguageComesFirst`, `TestPageLanguageDocs_TheGuideNamesTheBuiltInLanguages`, `TestPageLanguageDocs_TheGuideSaysTraditionalChineseReadsEnglish`, `TestPageLanguageDocs_TheUILocalesRowsSayThePageLanguageWins`, `TestPageLanguageDocs_TheScopesPageSaysLocaleIsTheLanguageAndRegion`, `TestPageLanguageDocs_ARowNotSayingTheTextFails`, `TestPageLanguageDocs_ARowSayingTheTextPasses`, `TestPageLanguageDocs_AMissingRowStops`, `TestPageLanguageDocs_TextsOutOfOrderFail`, `TestPageLanguageDocs_TextsInOrderPass` | site/src/content/docs/concepts/scopes.mdx, site/src/content/docs/guides/customize-the-pages-and-emails.mdx, site/src/content/docs/reference/endpoints/authorize.mdx, site/src/content/docs/reference/endpoints/logout.mdx (plus rule tests over synthetic fixtures) |
| `src/core/internal/refgraph/graph_test.go` | whole | **2:** `TestImportGraph_ModuleIdentityIsReadFromGoMod`, `TestImportGraph_ResolvesTheFourModulesTheRootIsFoundBy` | Support package tests: Go package reference graph (used by guards and core/cmd/ownershipdump) |
| `src/core/internal/refgraph/helpers_test.go` | whole | *(0 tests — guard helper / `TestMain`)* | Support package tests: Go package reference graph (used by guards and core/cmd/ownershipdump) |
| `src/core/internal/refgraph/symbol_ownership_test.go` | whole | **58:** `TestSymbolOwnership_TheBaselineTreeResolves`, `TestSymbolOwnership_AConstInheritsItsType`, `TestSymbolOwnership_AValueKeepsItsTypeFromEveryReleaseBuild`, `TestSymbolOwnership_AConstTypedByConversionIsReachable`, `TestSymbolOwnership_AConversionInAnInitializerIsTheDeclaredType`, `TestSymbolOwnership_ASymbolWithNoRow`, `TestSymbolOwnership_ARowForASymbolThatIsGone`, `TestSymbolOwnership_ADuplicateRow`, `TestSymbolOwnership_ARowClaimingLessThanTheTreeBacks`, `TestSymbolOwnership_AnAssertedRowForASymbolTheTreeJustifies`, `TestSymbolOwnership_AComputedRowTheTreeDoesNotBack`, `TestSymbolOwnership_AWordThatIsNoneOfTheSeven`, `TestSymbolOwnership_CircularEvidenceJustifiesNothing`, `TestSymbolOwnership_ACircularPackageAcceptsMovingRows`, `TestSymbolOwnership_OneReferenceFromEachApplicationEndsTheAssertion`, `TestSymbolOwnership_AGenericMethodRidesWithItsReceiver`, `TestSymbolOwnership_AShadowedNameDoesNotJustifyItsNamesake`, `TestSymbolOwnership_ADotImportIsAReference`, `TestSymbolOwnership_OneNameInAValueSpecDoesNotVouchForItsSiblings`, `TestSymbolOwnership_ATupleValuedSpecReachesThroughItsOneCall`, `TestSymbolOwnership_AnOmittedConstSpecRepeatsTheExpressionAboveIt`, `TestSymbolOwnership_AnInheritedExpressionListIsStillPositional`, `TestSymbolOwnership_AVarOmittingItsValuesInheritsNothing`, `TestSymbolOwnership_AnOmittedConstSpecInheritsItsTypeSlotToo`, `TestSymbolOwnership_AnInheritedTypeSlotIsResetByTheNextList`, `TestSymbolOwnership_AValueSpecTypeSlotIsPartOfItsDeclaration`, `TestSymbolOwnership_AValueDoesNotVouchForItsOwnTypeSlot`, `TestSymbolOwnership_AGenericTypeSlotIsStillTheValuesOwnType`, `TestSymbolOwnership_AMultiArgumentGenericTypeSlotIsStillTheValuesOwnType`, `TestSymbolOwnership_ACompositeLiteralHeadIsTheDeclaredType`, `TestSymbolOwnership_ATypeAssertionHeadIsTheDeclaredType`, `TestSymbolOwnership_TheBoolOfACommaOkAssertionStillNamesTheType`, `TestSymbolOwnership_AnIndependentUseOfTheDeclaredTypeIsStillAReference`, `TestSymbolOwnership_ATypeParameterConstraintIsPartOfTheDeclaration`, `TestSymbolOwnership_ADeclarationWithNoBodyIsWalked`, `TestSymbolOwnership_AnAssertedRowWithNoNote`, `TestSymbolOwnership_AMovingRowNamingNoIssue`, `TestSymbolOwnership_ATestSupportRowAProductionReferenceContradicts`, `TestSymbolOwnership_ATestSupportRowNothingNames`, `TestSymbolOwnership_AnInternalTestNamingASymbolIsEvidence`, `TestSymbolOwnership_ItsOwnPackageNamingATestSupportSymbolIsEvidence`, `TestSymbolOwnership_AnExternalTestNamingASymbolIsEvidence`, `TestSymbolOwnership_ATestOnlyDeclarationIsNoEvidenceForItsNamesake`, `TestSymbolOwnership_AnImportedDeclarationAfterATestFileLineDirectiveIsStillEvidence`, `TestSymbolOwnership_ALineDirectiveDoesNotMoveATestReference`, `TestSymbolOwnership_ATestSupportRowAnUnlinkedProductionFileNames`, `TestSymbolOwnership_ATestSupportRowALinkedImportContradicts`, `TestSymbolOwnership_ATestSupportRowAnotherPlatformsFileContradicts`, `TestSymbolOwnership_ATestSupportRowLinkedAndNamedInDifferentBuildsPasses`, `TestCheckOwnership_CountsWhatTheCensusReached`, `TestCheckOwnership_ReportsWhatTheChecksFind`, `TestSymbolOwnership_ADocumentWithNoTable`, `TestCheckOwnership_ADocumentThatCannotBeReadIsAnError`, `TestCheckOwnership_APackageThatDoesNotCompileIsAnError`, `TestRenderSymbolOwnership_WritesTheComputedRowsAndKeepsTheAssertedOnes`, `TestRenderSymbolOwnership_RefusesToInventAJustification`, `TestRenderSymbolOwnership_IsIdempotent`, `TestRenderSymbolOwnership_APackageThatDoesNotCompileIsAnError` | Support package tests: Go package reference graph (used by guards and core/cmd/ownershipdump) |
| `src/core/localzone/localzone_docs_test.go` | whole | **1:** `TestEnvironmentVariablesPage_TheTimeZoneSectionNamesTheVariableInstallReads` | site/src/content/docs/reference/environment-variables.mdx |
| `src/core/logging/request_target_docs_test.go` | whole | **3:** `TestLogsPage_ListsExactlyTheQueryParametersWhoseValueIsKept`, `TestKeptQueryParamsOnPage_ReadsTheMarkedLineAlone`, `TestKeptQueryParamsOnPage_AMissingLineIsAnError` | site/src/content/docs/deploy/logs.mdx |
| `src/core/pkgload/load_test.go` | whole | **40:** `TestReleasePlatforms_AreTheFivePairsAReleaseShips`, `TestReleasePlatforms_ACallerCannotChangeTheDeclaration`, `TestReleaseBuilds_AreOneReleaseBuildPerPlatformWithoutTests`, `TestPlatform_StringIsTheGoOSSlashGoARCHPair`, `TestLoad_AReleaseBuildSetsProductionAndTurnsCgoOff`, `TestLoad_AReleaseBuildHoldsTheArchitectureLevelsAtTheirDefaults`, `TestLoad_AReleaseBuildSelectsItsOwnPlatformsFiles`, `TestLoad_TheDefaultBuildLeavesProductionOffAndCgoToTheEnvironment`, `TestLoad_ATestBuildCarriesTheTestFiles`, `TestLoad_ReturnsEveryPackageOfTheModuleTypeChecked`, `TestLoad_APackageThatDoesNotCompileIsAnErrorNamingIt`, `TestLoad_AnImportTheGoCommandCannotFindIsAnErrorNamingThePackage`, `TestLoad_ASyntaxErrorIsAnErrorNamingThePackage`, `TestLoad_TwoBrokenPackagesReportTheFirstByPath`, `TestLoad_AModuleWithNoPackagesIsToldApart`, `TestLoad_ABuildThatSelectsNoFileIsToldApart`, `TestLoad_ADirectoryThatIsNoModuleIsAFailedLoadAndNotAnEmptyOne`, `TestLoad_AnImportOfAPackageTheWildcardSkipsIsAnError`, `TestLoad_AnImportOfANestedModuleIsNoError`, `TestLoad_EachBuildOfAModuleIsLoadedOnce`, `TestLoad_TheSameModuleThroughAnotherPathIsLoadedOnce`, `TestLoad_APackageDriverTheEnvironmentNamesIsNotUsed`, `TestLoad_AFailedLoadIsRememberedToo`, `TestLoadBuilds_KeepsEachBuildsPackagesApartInBuildOrder`, `TestLoadBuilds_HoldsEveryDirsPackagesInDirOrder`, `TestLoadBuilds_ABuildThatSelectsNoPackageAddsNothing`, `TestLoadBuilds_ReturnsTheFirstErrorInBuildOrder`, `TestLoadBuilds_OrdersErrorsByBuildBeforeDir`, `TestPosition_IsThePhysicalPositionInAFileOfThePackagesOwn`, `TestPosition_IsTheOriginalFileInOneCgoGenerated`, `TestMakeLoadable_TheFixtureTreeDoesNotLoadWithoutIt`, `TestMakeLoadable_GivesEveryModuleAGoVersionAndTheOthersLocally`, `TestMakeLoadable_KeepsAGoLineTheFixtureWrote`, `TestMakeLoadable_AModuleWithNoGoLineTakesTheOneAnotherWrote`, `TestMakeLoadable_GoLinesTheFixtureWroteThatDifferAreAnError`, `TestMakeLoadable_RequiresAVersionedModuleAtItsMajorAndQuotesADirectoryWithASpace`, `TestMakeLoadable_ReadsAModuleDeclaredInABlock`, `TestMakeLoadable_LeavesAGopkgInPathThatNamesNoMajorToTheGoCommand`, `TestMakeLoadable_ATreeWithNoModuleIsAnError`, `TestMakeLoadable_AGoModWithNoModuleLineIsAnError` | Support package tests: package loader (used by guards, docs tests, and core/cmd/ownershipdump via refgraph) |
| `src/core/sourceroot/root_test.go` | whole | **4:** `TestSourceRoot_FindsTheDirectoryHoldingEveryModule`, `TestSourceRoot_AnAscentThatFindsNothingIsAnError`, `TestSourceRoot_EachOfTheFourModulesIsRequired`, `TestModuleDirs_EachCallIsItsOwnCopy` | Support package tests: repository/source root finder (used by guards, docs tests, core/cmd/ownershipdump, and authserver/cmd/schemadump) |
| `src/core/stylingcontract/stylingcontract_docs_test.go` | whole | **3:** `TestStylingContractPage_ListsTheVariables`, `TestStylingContractPage_ListsEveryGroupsPages`, `TestStylingContractPage_ListsEveryGroupsHookClassesAndWhereTheyAreDrawn` | site/src/content/docs/reference/styling-contract.mdx |

#### Summary of findings, open gaps, uncovered statements, and cross-tier observations

Completed across slices 2–23, verified by statement-by-statement unit coverage comparison against `30b99adef` and `go-mutesting` rerun comparison against `go-mutesting-baseline.csv` in `slice-23` below.

##### `slice-2` — Core (`src/core/...`)

- **Counts:** 106 files -> 105 files (`src/core/oauth/pkce_docs_test.go` deleted); 709 top-level tests -> 696 (`684` kept, `15` merged, `9` rewritten, `1` renamed, `2` added including slice 22's `TestLoadCatalogFlat_ReturnsIndependentCopies`). Zero tests in `slice-2` use `testify/mock` after rewriting `TestCookieReset`.
- **Merges (15 proven duplicates, decision 3):**
  - `src/core/cmd/imagescanreport/main_test.go`: `TestReport_MuslFromBothScannersIsOneEntryNamingBothImages` and `TestReport_TheCVEAndTheGoIdentifierOfOneAdvisoryAreOneEntryNamingItsVulnerableSymbol` -> `TestReport_ThePublished172ImagesListMuslAndTheX509Advisory`.
  - `src/core/httpmw/middleware_realip_test.go`: `TestResolveClientIP` and `TestRealIP_RewritesRemoteAddr` -> `TestRealIP_ResolvesResolutionTable`.
  - `src/core/httpmw/middleware_security_headers_test.go`: `TestSecurityHeaders_ReferrerPolicyIsNotNoReferrer` and `TestSecurityHeaders_AssetPolicyLoadsStylesImagesAndFontsOnlyFromTheServer` -> `TestSecurityHeaders` (preserving rationale comments on `TestSecurityHeaders` and deleting the now-unused `policyDirectives` helper).
  - `src/core/i18n/japanese_test.go`: `TestJapanese_TraditionalChineseAloneReadsEnglish` -> `TestSimplifiedChinese_TraditionalChineseAloneReadsEnglish`.
  - `src/core/i18n/i18n_test.go`: `TestLocalizer_NoCtxFallsBackToEnglish` -> `TestT_EnglishKeyResolves`.
  - `src/core/oauth/pkce_docs_test.go`: `TestDocumentationGoSnippet` -> `TestGeneratePKCECodeChallenge` (file deleted).
  - `src/core/oauth/error_detail_test.go`: `TestErrorDetail_Error` and `TestErrorDetail_Error_OnlyDetailIsAvailable` -> `TestErrorDetail_Error_EveryShape`; `TestErrorDetail_HTTPStatus_Missing` and `TestNewErrorDetail_LargeValues` -> `TestNewErrorDetail`.
  - `src/core/oauth/space_delimited_test.go`: `TestSplitSpaceDelimited_IsNeverNil` -> `TestSplitSpaceDelimited`.
  - `src/core/sessionstore/server_side_store_test.go`: `TestServerSideStore_CookieFromOtherKeysGivesAFreshSession` -> `TestServerSideStore_BothConfiguredKeysSealTheValue`.
- **Rewrites, rename, gap closures, and #872 clock fixes (decisions 4 and 6):**
  - `TestSecurityHeaders` (`src/core/httpmw/middleware_security_headers_test.go`): replaced product constant `strictTransportSecurityValue` with independent literal `"max-age=31536000; includeSubDomains"`.
  - `TestCookieReset` (`src/core/httpmw/middleware_cookie_reset_test.go`): replaced `sessionstoremocks.Store` (`mock.Anything`/`AssertExpectations`) with a real `ServerSideStore` over an in-package counting/failing `Backend` (plus a non-`cookieNamer` stub subtest keeping `deleteStaleCookies`'s `namer == nil` guard covered), asserting observable per-request cache priming and memoized storage error pass-through.
  - `TestErrorDetail_Is` (`src/core/oauth/error_detail_is_test.go`): removed 1 duplicate table row (`"a differing description does not match"`, identical to `"the client-disabled sentinel is not the user-disabled one"`).
  - `TestCheckJWTStructure_RefusesWhatIsNotACompactJWS` (`src/core/oauth/jwt_structure_test.go`): added `"a header that is JSON null"` and `"a payload length no encoding makes"` cases, killing two surviving RFC 7515/7519 validation mutants from the `go-mutesting` baseline.
  - `TestServerSideStore_DeletionCookieCarriesWhatADeletionNeeds` (`src/core/sessionstore/server_side_store_test.go`): replaced assertions against `store.options.*` and `cookie.Expires.Before(time.Now())` (which missed zero `time.Time{}`) with independent literals (`"/"`, `true`, `http.SameSiteLaxMode`, `time.Unix(0, 0).UTC()`).
  - `TestServerSideStore_FreshSessionIsNotTouched` and `TestServerSideStore_PersistentCookieFollowsTheRowsExpiry` (`src/core/sessionstore/server_side_store_test.go`): applied decision 6 rule 1 (#872) using `ServerSideStore`'s existing `now` clock field to remove wall-clock `time.Now()` comparisons and `assert.InDelta(..., 5)`, and added the sub-second remaining lifetime floor (`500ms -> MaxAge 1`) closing the surviving `cookieMaxAge` floor mutant.
  - `TestRefreshing_ACookieWrittenDirectlyOnTheResponseSuppressesTheRefreshedCookie` (`src/core/sessionstore/refresh_test.go`, added): closed the surviving `wroteCookie` mutant in `refresh.go:87` where a handler writes a session cookie directly without changing the backend row.
  - `TestRefreshing_TheCookieGoesOutWithTheHeadersHoweverTheyAreSent` (`src/core/sessionstore/refresh_test.go`, rewritten in review fix R1-9): added `"switching protocols"` (`http.StatusSwitchingProtocols` / `101`), killing the surviving `refresh.go:110` 101-exclusion boundary mutant so `core/sessionstore` drops from `80` to `79` surviving mutants (`200 -> 210` caught).
  - `TestIsAbsoluteURI` (`src/core/rfc3986/rfc3986_test.go`, rewritten in review fix R1-9): added six RFC 3986 §3.1/§2.1 boundary rows (`"A:example"`, `"Z:example"`, `"a:example"`, `"z:example"`, `"https://app.example/%aF"`, and rejected `"a_:/cb"`), killing 6 surviving baseline mutants in `rfc3986.go` (`263 -> 269` caught, `64 -> 58` surviving).
  - `TestCaptureSlog_ARecordLoggedWithChisRequestIDCarriesIt` -> `TestCaptureSlog_ARecordLoggedWithARequestIDCarriesIt` (`src/core/logging/logtest/slog_capture_test.go`): renamed to match `requestid.NewContext` after chi's removal.
- **Open gaps and surviving baseline mutants left recorded:**
  - `core/rfc3986` (`64 -> 58` surviving mutants): remaining survivors are low-level IPv4-octet/IPvFuture/hex-digit/percent-encoding loop-step mutants (e.g., `i += 2` vs `i += 1`, remaining single-character bounds, and `IPvFuture` sub-condition branches); closing them all systematically would benefit from a targeted table/property expansion rather than a single test.
  - `core/sessionstore` (`89 -> 79` surviving mutants): `valuesAreAuthenticated`'s `value == nil` guard (`server_side_store.go:854`) is unreachable through `Save`/`ChangeAndSave` because `encoding/gob` rejects `nil` map values before authentication checks; non-101 1xx status-code range boundaries (`99`/`100`/`199`) and non-error-path log/constant-size mutants remain low-risk.
- **Uncovered statements from removals:** none — every removed test was proven duplicate against a surviving test, and `TestCookieReset` kept a non-`cookieNamer` subtest for `deleteStaleCookies`.
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Verified unit overlap: `core/sessionstore` unit tests cover in-memory encryption, key rotation, AAD/domain separation, cookie attributes, refresh deferral, conditional retry/cleanup, and the HTTP/HTTPS cutover matrix; real SQL/HTTP backend persistence, locking, and wire envelopes stay with data and integration tiers (`#1055`, `#1056`), which decide any overlap removal on their own per-behavior evidence.
  - Verified unit overlap: `core/oauth` unit tests cover RFC 7636 PKCE, RFC 6749 error conformance/details, RFC 7515/7519 compact JWS structure, and space-delimited parameter grammar; endpoint wiring stays with higher tiers, which decide any consolidation on their own evidence.
  - Seven slow `core/i18n` tests (1.6s–6.55s in CI race due to repeated TOML catalog loading) are left to slice 22 (decision 7); `TestDerive_NoPairOfWorkedOutAndEnteredColorsFailsOverAllOfSRGB` (48.29s) stays whole per decision 7.

##### `slice-3` — Setup wizard (`src/cmd/goiabada-setup`)

- **Counts:** 32 files -> 32 files (31 declaring tests plus the `config_test.go` helper file; `compose_test.go` also holds 1 guard test left to `#1049`); 249 top-level tests -> 248 (`240` kept, `2` merged, `7` rewritten, `1` added). Zero tests use `testify/mock`, and zero tests compare wall-clock timestamps under decision 6 (`#872`; `dbcheck_test.go:436` checks a monotonic `context.WithTimeout` deadline with `time.Until`).
- **Merges (2 proven duplicates, decision 3):**
  - `src/cmd/goiabada-setup/engines_test.go`: `TestEngines_NumbersAreMenuPositions` -> `TestDeployments_EachEngineMenuIsNumberedWithoutAGap` (`src/cmd/goiabada-setup/deployment_test.go`), removing the unused `strconv` import.
  - `src/cmd/goiabada-setup/output_test.go`: `TestGeneratedConfiguration_NamesEachDeploymentTypesFile` -> `TestEveryConfiguration_KeepsItsSecretsInAFileOfTheirOwn` (`src/cmd/goiabada-setup/secrets_file_test.go`), removing the unused `strings` import.
- **Rewrites and gap closures (decision 4):**
  - `TestGeneratePassword_SixteenLettersAndDigitsOfThreeClasses` and `TestGenerateSecret_LettersAndDigitsOfTheLengthAsked` (`src/cmd/goiabada-setup/secrets_test.go`): replaced product constants `generatedPasswordLength` and `generatedAlphabet` with independent literals (`16` and `"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"`).
  - `TestWizard_AsksTheTLSMode` and `TestWizard_TheClientCertificateAndHostNameFlagsAnswerTheQuestions` (`src/cmd/goiabada-setup/dbtls_wizard_test.go`): replaced product-constant assertions (`tlsModeDescription("verify-full", "postgres")+verifyFullOverrideMenuNote` and `verifyFullOverrideDescription`) with independent literals.
  - `TestAnswers_RefusesAFileItCouldMisread` (`src/cmd/goiabada-setup/answers_test.go`): added 3 untrusted-input cases (invalid YAML syntax, non-scalar YAML key `[a]: b`, and oversized `>1 MiB` answers file), raising `readAnswers` coverage from `87.8%` to `95.1%`.
  - `TestVerifyChainOnly_ChecksTheChainAndNotTheHost` (`src/cmd/goiabada-setup/dbtls_test.go`): added a 2-certificate intermediate-CA chain case closing the uncovered `cs.PeerCertificates[1:]` intermediate pool in `verifyChainOnly` (`dbtls.go:265`, now `100.0%`).
  - `TestReadCAFile_KeepsTheCertificatesAlone` (`src/cmd/goiabada-setup/dbtls_wizard_test.go`): added a corrupt `CERTIFICATE` PEM block beside the valid CA and a corrupt-only refusal check, closing `x509.ParseCertificate` rejection in `pemCertificates` (`dbtls.go:129`, now `100.0%`).
  - `TestValidateNamesAndPort` (`src/cmd/goiabada-setup/validate_test.go`, added): added boundary and refusal tests for `validateNamespace`, `validateObjectName`, `validateDatabaseName`, and `validatePort` (all four now `100.0%`).
- **Open gaps left recorded:**
  - `validatePort` (`src/cmd/goiabada-setup/validate.go:222`) accumulates digits into `int` without overflow checking (a 20+ digit string can wrap into `1..65535`), and `validateObjectName` (`validate.go:268`) checks total 253-character length and non-empty dot parts without checking per-label 63-character RFC 1123 limits; both are left untouched here because #1053 changes no product behavior.
  - `main.go` (`main`/`run`), `prompt.go` (`newPrompter`/`newTerminalPrompter`), and `dbcheck.go` (`sqlConn.count` and non-MySQL branches of `openSQL`) require a live TTY or real SQL driver connections; `readClientCertificate`'s half-pair guard (`dbtls.go:188`) is pre-checked by `clientCertificateFromFlags` in `wizard.go:1484`.
- **Uncovered statements from removals:** none — both removed tests were proven duplicates against surviving tests with zero lost coverage blocks, and module statement coverage rose from `96.1%` to `96.5%`.
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - `src/cmd/goiabada-setup` has no `-race` CI job and runs whole in ~3.5 s locally (4.8 s in baseline CI), so no test in this module requires slice 22 timing work.
  - `testdata/connection-strings.json` and `TestConnectionStrings_TheDriverReadsTheCaseBack` pin DSN and TLS semantics across MySQL, PostgreSQL, and SQL Server drivers in parity with the auth server's data-layer DSN tests (#1055).

##### `slice-4` — Auth server commands, embedded web files, and first start (`cmd/`, `web/`, `bootstrap`, `sessionkeys`, `rsakey`)

- **Counts:** 36 files -> 36 files (34 declaring tests plus 2 zero-test helper files `src/authserver/internal/bootstrap/data_cipher_test.go` and `src/authserver/web/static_source_test.go`; `src/authserver/web/submit_once_test.go` [1 guard test] and `src/authserver/web/theme_contrast_test.go` [2 guard tests] are left to `#1049`); 247 top-level tests -> 247 (249 after slice 21's 2 snapshot-helper tests: `240` kept, `7` rewritten, `2` added, `0` removed/merged). Only `src/authserver/internal/bootstrap/run_test.go` uses `datamocks.NewDatabase(t)` (4 `IsEmpty` stubs guarding against unintended writes while asserting observable outcome, error, log, and filesystem state).
- **Removals / merges (decision 3):** none — two near-duplicate candidates (`TestRun_NeitherModeConfigured_LeavesTheDatabaseEmpty` in `bootstrap/seed_test.go` and `TestMigrateTo_SkipsANeverMigratedDatabase` in `cmd/goiabada-authserver/migrate_email_case_test.go`) both failed in 3 CI runs on real product bugs (`ci_product_bug_runs = 3`) and stay per decision 3.
- **Rewrites, gap closures, and #872 clock fix (decisions 4 and 6):**
  - `TestNewSessionStore_ASignedInCookieFollowsTheRowsExpiryWhileTheRuleKeepsItSignedIn` (`src/authserver/cmd/goiabada-authserver/session_store_test.go`, decision 6 rule 3 / `#872`): widened `assert.InDelta(t, 3600, cookie.MaxAge, 5)` to `60` seconds because `sessiontest.MemoryBackend.Create` and `ServerSideStore.cookieMaxAge` both read `time.Now().UTC()` (dropping Go's monotonic clock) and neither unexported clock is injectable from `package main`. Under rule 3, the test tolerates backward wall-clock steps up to 1 minute and catches expiry wiring errors larger than 1 minute (e.g., switching `PersistentCookie` to `BrowserSessionCookie`).
  - `TestLogSessionKeysRefused_APreviousPairIsARotationMistake` and `TestLogSessionKeysRefused_ACurrentKeyWithNoBootstrapFileNamesTheVariables` (`src/authserver/cmd/goiabada-authserver/startup_records_test.go`): replaced product-variable assertions against `sessionKeysPrevious` and `sessionKeysRequired` with independent literal slices (`GOIABADA_AUTHSERVER_SESSION_{AUTHENTICATION,ENCRYPTION}_KEY[_PREVIOUS]`) so edits to those slices in `main.go` fail the tests.
  - `TestMain_RefusesAStrayArgumentBeforeOpeningAnything` (`src/authserver/cmd/goiabada-authserver/main_process_test.go`): replaced the self-referential expected stderr computed from `dispatch([]string{"migrat"})` with the independent literal refusal message.
  - `TestRun_AUniqueViolationOnADatabaseStillEmptyIsRefused` (`src/authserver/internal/bootstrap/seed_test.go`): added a `"re-check fails"` subtest where the second `IsEmpty` call returns `(false, err)` after `data.ErrUniqueViolation`, closing the previously untested `err != nil` half of `seededByAnother` (`bootstrap.go:169`) that the test's own comment claimed to cover.
  - `TestParseReencryptArgs` and `TestReencryptCommand_RefusesAUsageMistakeBeforeOpeningAnything` (`src/authserver/cmd/goiabada-authserver/reencrypt_test.go`): added malformed database flag (`--db-tls-mode=strict`) and malformed database TLS (`--db-type=postgres --db-tls-mode=require --db-tls-ca-file=...`) cases closing the uncovered `config.CheckDatabaseFlags` (`reencrypt.go:93-95`) and `config.CheckDatabaseTLS` (`reencrypt.go:109-112`) refusals (both functions now `100.0%`).
- **Open gaps left recorded:**
  - `src/authserver/cmd/schemadump/main.go` (`15.5%` unit coverage): `dumpOne`, `open`, `reportDrop`, `scratchName`, `writeAtomically`, and engine config builders require live MySQL/PostgreSQL/SQL Server instances; `withOverrides` (`64.7%`) does not unit-test `HOST`/`USERNAME`/`PORT` overrides of this developer generator tool.
  - `src/authserver/cmd/droptestdb/main.go` (`54.5%`): `main()` and the live-server drop functions require running MySQL/PostgreSQL/SQL Server instances.
  - `src/authserver/internal/bootstrap/seed.go` (`stageBootstrapEnvFile` `52.6%`) and `src/authserver/internal/rsakey/rsakey.go` (`83.3%`): remaining uncovered lines are defensive OS I/O or `x509.MarshalPKIXPublicKey`/`json.MarshalIndent` failure paths.
- **Uncovered statements from removals:** none (no tests removed; coverage rose in `cmd/goiabada-authserver/reencrypt.go` and `internal/bootstrap/bootstrap.go` gained branch protection on `err != nil`).
- **Cross-tier observations (for #1055, #1056, #1057) and slices 21–22:**
  - `src/authserver/cmd/goiabada-authserver` holds the auth server unit tier's long-pole runtime (~150 s under `-race`, ~44 s plain), left to slice 21 (decision 7 part 1) for safe parallelization and DB-setup optimization; every test uses isolated temp SQLite files, while `freePort`/`freePorts` currently release ports before child bind and will need the port-holding treatment decision 7 specifies.
  - `src/authserver/internal/bootstrap/seed_test.go` (`19.79 s` CI race, `8.84 s` local race, with `TestRun_RefusesAnUnusableAdminPasswordInBothModes` at `3.65 s` CI) and `src/authserver/cmd/droptestdb/run_tests_script_test.go` (`8.82 s` CI race) + `run_tests_script_linux_test.go` (`1.01 s` CI race) have `>= 1 s` race tests left to slice 22 (decision 7 part 2).
  - Verified overlap for `#1055`: `bootstrap/seed_test.go` covers single-transaction rollback, concurrent seed races, and admin email/password/app-name rules on SQLite. Cross-engine transaction/rollback parity on MySQL, PostgreSQL, and SQL Server stays in `tests/data/database_seeder_test.go`, and any removal of a data test stays with `#1055`'s own per-behavior evidence.

##### `slice-5` — Auth server server, configuration, and liveness (`server`, `config`, `liveness`)

- **Counts:** 54 files -> 54 files (all 54 declare tests; `src/authserver/internal/config/load_matrix_test.go` holds 2 guard tests and `src/authserver/internal/server/metrics_listener_test.go` holds 1 guard test, all 3 left to `#1049`); 231 top-level tests -> 228 (`213` kept, `4` merged, `14` rewritten, `1` added). All 7 `internal/liveness` test files and 26 `internal/server` test files use `datamocks.NewDatabase(t)` to stub narrow database reads while asserting observable HTTP responses, status/headers, liveness verdicts, and short-circuiting against extra reads.
- **Merges (4 proven duplicates, decision 3) and duplicate subtest trims:**
  - `src/authserver/internal/config/load_matrix_test.go`: `TestLoad_RefusesTheAdminConsolesOwnFlags` -> `TestLoad_RegistersExactlyTheAuthServerFlags` (which checks the exact registered flag set in both directions alongside `TestFlagLists_AgreeWithTheTable`).
  - `src/authserver/internal/server/routes_discovery_test.go`: `TestInitRoutes_TheRFC8414AddressAnswersHEAD` -> `TestRegisterRoutes_HeadIsAnsweredAsGetOnlyWhereItIsRegistered` (`routes_head_test.go`, which exercises `HEAD /.well-known/oauth-authorization-server` over a real listener with headers and empty body).
  - `src/authserver/internal/server/routes_health_test.go`: `TestRegisterRoutes_ApplicationRoutesStillFailWithTheDatabaseDown` -> `TestInitRoutes_ASettingsFaultIsAnsweredInEachRoutesFormat` (`server_faults_test.go`, which walks every application route including `GET /openapi.yaml` under a settings fault).
  - `src/authserver/internal/server/server_faults_test.go`: `TestInitRoutes_TheTokenEndpointStillRefusesGETWith405` -> `TestRegisterRoutes_AKnownPathByAnotherMethodIs405WithNoContent/GET_/auth/token` (`routes_method_not_allowed_test.go`, which asserts `405`, empty body, empty `Content-Type`, and `Allow: POST`).
  - Duplicate subtest/table trims (all proven by `placido mutate` against the surviving tests): removed 6 duplicate rows from `TestLoad_LogSettings` (`src/authserver/internal/config/config_test.go`, held by `TestLoad_Defaults`, `TestLoad_FromTheEnvironment`, and `TestLoad_FlagBeatsTheEnvironment`, plus the now-unused `args` parameter on `loadLogSettings`) and 7 exact duplicate subtests across 3 tests in `src/authserver/internal/liveness/administrative_test.go` (held by `user_permissions_test.go` and `client_permissions_test.go`, removing the unused `errors` import).
- **Rewrites, gap closures, and #872 clock fixes (decisions 4 and 6):**
  - `TestLoad_RefusesLibpqsTLSVariablesOnPostgres` (`src/authserver/internal/config/db_tls_test.go`), `TestLoad_TheUploadSizeMustBePositive` (`src/authserver/internal/config/load_matrix_test.go`), and `TestRateLimiterConfigWarnings` / `TestEmitRateLimiterConfigWarnings` (`src/authserver/internal/server/ratelimiter_warnings_test.go`): replaced product constants (`libpqTLSSettings`, `MaxProfilePictureMaxSizeBytes`, `warnRateLimiterNoProxyTrust`, `warnRateLimiterSingleHopTrust`) with independent literals so edits to the product values fail the tests.
  - `TestLoad_ThePoolSettingsAreHeldToTheirRanges` (`src/authserver/internal/config/load_matrix_test.go`) and `TestLoad_TheSMTPEHLOName` (`src/authserver/internal/config/smtp_ehlo_name_test.go`): added untrusted-input rows (`-db-max-idle-conns=five` and `[x_400:c=gb]`) closing `optionalIntFlag.Set` (`config.go:545`, now `100.0%`) and `isGeneralAddressLiteral` tag validation (`config.go:1020`, now `100.0%`), raising `internal/config` coverage from `99.0%` to `99.5%`.
  - `TestAccessTokenOwner` (`src/authserver/internal/liveness/liveness_test.go`, added): closed `0.0%` unit coverage on exported `liveness.AccessTokenOwner` (`liveness.go:184-215`, now `100.0%`), raising `internal/liveness` coverage from `91.6%` to `99.0%`.
  - `TestRegisterRoutes_TheStaticFilesTheFaviconAndHealth` (`src/authserver/internal/server/routes_answers_test.go`) and `TestRegisterRoutes_AStaticFileByItsCurrentFingerprintIsKeptForAYear` / `TestRegisterRoutes_AStaticFileByAnyOtherURLIsKeptForFiveMinutes` (`src/authserver/internal/server/routes_static_cache_test.go`, decision 6 rule 2 / `#872`): added defaulting clock field `Server.now` (with `currentTime()` defaulting to `time.Now`) in `src/authserver/internal/server/server.go` so `serveStaticFiles` writes `Expires` from `s.currentTime()`, and rewrote all three tests to inject a fixed clock and assert exact `Expires` instants.
  - `TestInitMiddleware_OnlyThePageBranchRefreshesTheSessionAndSendsItsCookie` (`src/authserver/internal/server/server_session_refresh_test.go`, decision 6 rule 3 / `#872`): widened `assert.InDelta(..., 2)` to `60` seconds because `sessiontest.MemoryBackend.Touch` and `ServerSideStore.cookieMaxAge` both read `time.Now().UTC()` via unexported clocks outside `package server`. Under rule 3, the test tolerates backward wall-clock steps up to 1 minute and catches session-refresh or lifetime wiring errors larger than 1 minute. (Other timestamp uses in slice 5 — including `routes_token_dpop_nonce_test.go`, whose `dpop.Nonces.Accepts` allows `nonceClockSkew = 1 minute` — were verified not vulnerable to `#872`.)
- **Open gaps left recorded:**
  - `src/authserver/internal/config/config.go` (`99.5%`): remaining uncovered lines are defensive OS/PEM failure paths in `readDatabaseTLSRoots` (`96.6%`) and `readDatabaseTLSClientCertificate` (`97.8%`).
  - `src/authserver/internal/liveness/liveness.go` (`99.0%`): remaining uncovered lines are defensive branches in `signedClientRow` (`88.9%`) and `permissionScopes` (`90.9%`, duplicate-scope `continue`).
  - `src/authserver/internal/server/server.go`: `Start` (`76.7%`, live HTTPS/metrics listener startup), `httpsOrigin` (`83.3%`), `stopBackgroundWork` (`80.0%`), `serveAndDrain` (`96.4%`), `staticEntryOf` (`87.5%`), and `fingerprint` (`92.3%`) keep rare startup/OS-error branches uncovered in unit tests.
- **Uncovered statements from removals:** none — every removed test and trimmed duplicate subtest was proven duplicate against a surviving test, and coverage increased in both `internal/config` (`99.0%` -> `99.5%`) and `internal/liveness` (`91.6%` -> `99.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Verified unit overlap: `internal/server` unit tests exercise the HTTP middleware chain, route-table registration, `HEAD`/`405`, `Cache-Control`/`Expires`, CSRF, CORS, body limits, Turnstile, DPoP nonce, and mounted rate-limiter behavior over real listeners; end-to-end persistence and multi-request protocol flows stay with `#1056`, which decides any overlap removal on its own per-behavior evidence.
  - Five `internal/server` tests take `>= 1 s` under `-race` and are left to slice 22 (decision 7): `TestInitRoutes_LimitersAreRegisteredOnTheProductionRoutes` (`routes_ratelimiter_test.go`, `5.09 s` CI race / `10.79 s` file CI race, `26.24 s` CI plain), `TestTurnstileChallenge_ARefusedSignInRedrawsTheFormAndSpendsNothing` (`routes_turnstile_test.go`, `2.28 s` CI race), `TestBodyLimitPadding_DynamicClientRegistration` (`body_limit_padding_test.go`, `2.27 s` CI race), `TestLogoutRateLimiter_MountedChain` (`routes_logout_ratelimit_test.go`, `1.83 s` CI race), and `TestServeStaticFiles_ConcurrentFirstRequestsReadAFileOnceForItsFingerprint` (`static_fingerprints_test.go`, `1.00 s` local race from a 1-second wait).

##### `slice-6` — Auth server data layer, records, encryption, and cleanup worker (`data/...`, `record`, `encryption`, `cleanup`, `uuid`, `fake`, `testutil/mailpit`)

- **Counts:** 75 files -> 75 files (72 declare tests, 3 are shared test-helper files with 0 declared tests: `commondb/scripted_driver_test.go`, `datafactory/unprivileged_unix_test.go`, and `datafactory/unprivileged_other_test.go`; mixed files `commondb/reencrypt_sweep_test.go` [1 guard test] and `commondb/statement_test.go` [5 guard tests] keep their 6 guard tests left to `#1049`); 405 top-level tests -> 400 (`376` kept, `9` merged, `20` rewritten, `4` added, including slice 22's `TestScriptedExec_OnEnterEndsContextBeforeWait`). All 9 `internal/cleanup` files use `datamocks.NewDatabase(t)` to verify exact sweep ordering, cutoffs, error continuation, cancellation boundaries, and metrics against the narrow `backgroundWorkerDatabase` port; the `internal/data/...` files test dialect-specific SQL rendering, transaction retry/cancellation, migrations, TLS verification, schema goldens, and SQLite WAL close behavior directly.
- **Merges (9 proven duplicates, decision 3):**
  - `src/authserver/internal/cleanup/background_worker_test.go`: `TestWorker_Poll_ReapsParkedRequestsEvenWhenTheClaimIsLost`, `TestWorker_Poll_ReapsRateLimitCountersEvenWhenTheClaimIsLost`, and `src/authserver/internal/cleanup/background_worker_dpop_proof_sweep_test.go::TestWorker_Poll_ReapsDPoPProofsEvenWhenTheClaimIsLost` -> `TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost` (which already asserted all four per-poll sweeps `.Once()` when the claim is lost; also removed now-unused `expectPollReaps` helper in `background_worker_dpop_proof_sweep_test.go`).
  - `src/authserver/internal/cleanup/background_worker_test.go`: `TestWorker_Poll_BrowserSessionReapFailureStillReapsParkedRequests` -> `TestWorker_Poll_ReapFailureDoesNotStopTheClaim` (identical setup and mock expectations).
  - `src/authserver/internal/cleanup/context_propagation_test.go`: `TestWorker_Poll_LostClaimReachesNoSweepPort` -> `TestWorker_Poll_ReapsUnderTheWorkersContext` (strict mock `datamocks.NewDatabase(t)` already rejects any unexpected claimed sweep call when `TryClaimCleanupRun` returns false).
  - `src/authserver/internal/data/commondb/pagination_test.go`: `TestPageOffset_SaturationIsPastTheEndOfAnyTable` -> `TestPageOffset_Table` (which already asserts exact equality to `math.MaxInt/pageSize*pageSize` for sizes 10, 20, and 200 alongside `TestPageOffset_IsTheProductUntilItCannotBe`).
  - `src/authserver/internal/record/acr_level_test.go`: `TestACRMax_Commutativity` -> `TestACRMax_ExhaustiveMatrix`, `TestACRLevel_MathematicalProperties` -> `TestACRLevel_IsHigherThan_ExhaustiveMatrix`, and `TestACRLevel_PriorityMapCompleteness` -> `TestACRLevel_Priority` (all three properties over the 3-element domain are completely determined by the surviving exhaustive matrix and exact-priority tests).
- **Rewrites, gap closures, and #872 clock fixes (decisions 4 and 6):**
  - `cleanup.Worker` clock injection (decision 6 rule 2 / `#872`): added defaulting clock field `Worker.now` (`currentTime()` returning `time.Now()` when nil) in `src/authserver/internal/cleanup/background_worker.go` across all 12 timestamp/duration reads (preserving `record.InstanceClockSkewAllowance` inside `DeleteExpiredRevokedAccessTokens`'s argument for `#1049`'s clock-skew guard). Rewrote all 12 wall-clock tests across 7 files (`background_worker_test.go` [6], `background_worker_brand_asset_sweep_test.go`, `background_worker_dpop_proof_sweep_test.go`, `background_worker_metrics_test.go`, `background_worker_pending_email_sweep_test.go`, `background_worker_pre_registration_sweep_test.go`, `background_worker_revoked_access_token_sweep_test.go`) to inject a non-UTC or stepped clock, remove the 20 ms `time.Sleep` in `TestWorker_PerformTask_AFullRunIsCountedCompletedAndTimed`, and assert exact UTC instants and elapsed duration (`2.25 s`). Added `TestWorker_Poll_UsesEachPollsClockReadingEvenWhenTheClockStepsBack` (`background_worker_test.go`) explicitly verifying backward wall-clock steps across polls.
  - `commondb.Database` clock injection (decision 6 rule 2 / `#872`): added defaulting clock field `Database.now` (`currentTime()` returning `time.Now()` when nil) in `src/authserver/internal/data/commondb/db.go`, wired `DeleteIdleSessions`, `DeleteExpiredSessions` (`user_session.go`), and all timestamp-producing narrow-write/statement methods exercised by the four dialect statement tables (`code.go`, `refresh_token.go`, `refresh_token_family.go`, `settings.go`, `pre_registration.go`, `key_pair.go`, `user_session.go`, `user.go`) to `d.currentTime().UTC()`. Rewrote `TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration` (`session_statements_test.go`) and `assertNarrowWriteOn` / `renderValue` (`user_narrow_writes_test.go`, driving `TestUserNarrowWrites_SendTheirStatementOnEveryEngine`, `TestGrantStatements_SendTheirStatementOnEveryEngine`, `TestSessionStatements_SendTheirStatementOnEveryEngine`, and `TestServerRecordStatements_SendTheirStatementOnEveryEngine`) to pin `db.now` to a fixed instant (`2004-05-06T07:08:09Z` for narrow writes) and assert exact UTC instant equality rather than a wall-clock window. Only the explicit `default_clock` subtest of `TestSessionStatements_TheCleanupsCutOffAtTheClockLessTheDuration` uses a wall-clock check.
  - `src/authserver/internal/encryption/encryption_test.go` (decision 4, crypto mutation baseline): rewrote `TestInvalidKey` (passing a full-length ciphertext and asserting the 32-byte key-length error across 0/16/24/31/33-byte keys), `TestDecryptInvalidText` (testing nil/empty `"encrypted text is empty"`, 1-byte and 11-byte `"encrypted text is too short"`, exact 12-byte nonce `"message authentication failed"`, and tampered ciphertext), and `TestEncryptDifferentResults` (checking both `EncryptText` errors and round-tripping both ciphertexts), closing all 5 real surviving baseline mutants in `encryption.go:55,56,60,77` (the other 5 in `go-mutesting-baseline.csv` are unreachable stdlib `aes.NewCipher`/`cipher.NewGCM`/`rand.Reader` error branches).
  - `TestUser_OTPAuthenticatorDisabled` (`src/authserver/internal/record/user_test.go`, added, decision 4): closed `0.0%` unit coverage on `record.User.OTPAuthenticatorDisabled` (`user.go:165`, NIST SP 800-63B 100-failure threshold), raising `internal/record` coverage from `68.4%` to `69.0%`.
  - `TestTLSMode` (`src/authserver/internal/data/tls_chain_test.go`, added, decision 4): closed `0.0%` unit coverage on `data.TLSModes`, `TLSMode.Known`, `TLSMode.ChecksCertificate`, and `TLSMode.OrPrefer` (`tls_mode.go`), raising `internal/data` coverage from `46.7%` to `73.3%`.
- **Open gaps left recorded:**
  - `src/authserver/internal/data/transaction_retry.go` (`RunInTransactionRetryingConflict`) and `src/authserver/internal/data/pool.go` (`ApplyTo`) remain at `0.0%` unit coverage (both are exercised by data/integration tiers and callers).
  - `src/authserver/internal/record` (`69.0%`): uncovered helpers remain in `settings.go` (`IsSelfRegistrationAvailable`), `brand*.go`, `legal_document.go`, `email_template.go`, and `keep_signed_in.go`.
  - `src/authserver/internal/cleanup/background_worker.go` (`87.4%`): `Start` and `run` (goroutine startup delay and 5-minute ticker loop) remain uncovered in unit tests.
  - `src/authserver/internal/data/{commondb,mssqldb,mysqldb,postgresdb,sqlitedb}`: live engine query/DDL execution paths are intentionally held by the four-engine data tier (`#1055`).
- **Uncovered statements from removals:** none — every removed test was proven duplicate against a surviving test at `0d94a1b8d`, and unit coverage stayed flat or increased across every touched package (`cleanup` `87.1%` -> `87.4%`, `encryption` `91.9%` -> `91.9%`, `record` `68.4%` -> `69.0%`, `data` `46.7%` -> `73.3%`, `commondb` `55.0%` -> `55.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Verified unit overlap: `commondb` statement and record-mapping unit tests verify SQL text, dialect placeholders, column lists, and bound parameters across all four engines (`sqlite`, `mysql`, `postgres`, `mssql`); real-engine execution, constraint enforcement, locking, conflict retry (`data/transaction_retry.go`, `data/pool.go`), and collation/timestamp semantics stay with the data tier (`#1055`), which decides any overlap removal on its own per-behavior evidence.
  - Six slice-6 tests take `>= 1 s` under `-race` and are left to slice 22 (decision 7): `TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine` (`commondb/record_mapping_test.go`, `4.90 s` CI race), `TestRunInTransaction_ACommitOnADoneContextLeavesTheRollbackToDatabaseSQL` (`commondb/run_in_transaction_cancel_commit_test.go`, `5.01 s` local race), `TestRunInTransaction_ACancellationInsideARerunJoinsTheDeadlockItWasRerunFor` and sibling `bodyDeadline = 5s` tests (`commondb/run_in_transaction_test.go`, `5.00 s` local race), `TestNewDatabase_WritesTheNoMigrationRecordOnlyWhenNothingRan` (`datafactory/factory_test.go`, `4.89 s` CI race), `TestDatabase_CloseLeavesOneFileAfterAnInterruptedQuery` (`sqlitedb/db_test.go`, `5.05 s` local race), and `TestNewMigrated_EachCopyIsAtTheHeadAndItsOwn` (`sqlitedb/sqlitedbtest/sqlitedbtest_test.go`, `4.06 s` CI race).

##### `slice-7` — Protocol and account validation (`protocolvalidation`, `accountvalidation`, `urlmatch`, `clientauth`, `idtokenhint`, `oidc`, `typedcode`)

- **Counts:** 55 files -> 55 files (52 declare tests, 3 are shared helper/build-tag files with 0 declared tests: `protocolvalidation/data_cipher_test.go`, `protocolvalidation/testdummyhash_norace_test.go`, and `protocolvalidation/testdummyhash_race_test.go`; 0 guard tests); 315 top-level tests -> 263 (`251` kept, `59` merged, `4` rewritten, `1` renamed, `7` added).
- **Merges (59 proven duplicates, decision 3):**
  - `src/authserver/internal/accountvalidation/password_validator_test.go` (4): `TestPasswordValidator_ContainsLowerCase`, `TestPasswordValidator_ContainsUpperCase`, `TestPasswordValidator_ContainsNumber`, `TestPasswordValidator_ContainsSpecialChar` -> `TestPasswordValidator_ValidatePassword`.
  - `src/authserver/internal/accountvalidation/email_validator_test.go` (2): `TestValidateEmailChange_AMalformedAddressReachesNoRead` -> `TestValidateEmailChange_RejectedBeforeAnyLookup`; `TestSubjectResolutionIsConsistentAcrossValidators` -> `TestValidateEmailChange_UnresolvableSubjectReturnsError` (and `TestValidateProfile_UnresolvableSubjectReturnsError`).
  - `src/authserver/internal/accountvalidation/profile_validator_test.go` (5): `TestValidateProfile_DateOfBirthInTheFuture`, `TestValidateProfile_DateOfBirthTodayIsAccepted`, `TestValidateProfile_DateOfBirthLocalTodayIsAccepted`, `TestValidateProfile_DateOfBirthYesterdayIsAccepted` -> `TestValidateProfile_DateOfBirthTimezoneToleranceBoundary`; `TestValidateProfile_DateOfBirthWellInThePastIsAccepted` -> `TestValidateProfile_DateOfBirthFormat`.
  - `src/authserver/internal/urlmatch/origin_test.go` (1): `TestCanonicalOrigin_ProbeTable` -> `TestCanonicalOrigin_Converts`.
  - `src/authserver/internal/protocolvalidation/context_propagation_test.go` (2): `TestValidateScopes_AMalformedScopeReachesNoDatabasePort` -> `TestValidateScopes` (`authorize_validator_test.go`); `TestValidateClientAndRedirectURI_AnEmptyClientIDReachesNoClientPort` -> `TestValidateClientAndRedirectURI_MissingClientID` (`authorize_validator_test.go`).
  - `src/authserver/internal/protocolvalidation/authorize_validator_test.go` (28): 11 response-type tests (`InvalidResponseType`, `MissingResponseType`, `ImplicitFlow_ResponseTypeToken_Success`, `_ResponseTypeIDToken_Success`, `_ResponseTypeIDTokenToken_Success`, `_ResponseTypeTokenIDToken_OrderIndependent`, `AllSupportedResponseTypes`, `UnsupportedResponseTypeCombination_CodeToken`, `_CodeIDToken`, `_CodeIDTokenToken`) -> `TestValidateRequest_ResponseTypeSpellings` (`authorize_request_syntax_test.go`); `TestValidateRequest_ImplicitFlowNotEnabled` -> `TestValidateRequest_ImplicitFlow_ClientNotEnabled`; `TestValidateRequest_ImplicitFlow_IDToken_RequiresOpenIDScope` -> `TestValidateRequest_OpenidScopeIsFoundThroughTheSharedSplitter` (`authorize_request_syntax_test.go`); 8 PKCE challenge tests (`CodeChallengeTooShort`, `_TooShort_PKCERequired`, `CodeChallengeTooLong`, `_TooLong_PKCERequired`, `PKCEOptional_NoPKCEParams_Success`, `_ValidPKCEParams_Success`, `_OnlyCodeChallengeMethod_Fails`, `PKCERequired_ValidPKCEParams_Success`) -> `TestValidateRequest_CodeChallengeGrammar` (`pkce_test.go`); 3 code-flow response-mode tests (`ValidInput`, `EmptyResponseMode`, `ValidResponseModes`) -> `TestValidateRequest_CodeFlow_ResponseModeUnchanged` (`implicit_response_mode_test.go`); 5 prompt tests (`WhitespaceOnly`, `MultipleValues_LoginConsent`, `MultipleSpaces`, `LeadingTrailingSpaces`, `SelectAccountIsKnownButNotSupported`) -> `TestValidatePrompt_SelectAccountAndSeparators` (`authorize_request_syntax_test.go`), also removing the now-unused helper `assertPromptMalformed`.
  - `src/authserver/internal/protocolvalidation/token_grant_authorization_code_test.go` (4): `TestValidateTokenRequest_PKCE_NoPKCEUsed_VerifierProvided_Fails`, `TestValidateTokenRequest_PKCE_NoPKCEUsed_PublicClient_Fails` -> `TestValidateTokenRequest_ClientAuthentication` (`client_authentication_test.go`); `TestValidateTokenRequest_PKCE_PKCEUsed_ValidVerifier_Success`, `TestValidateTokenRequest_PKCE_PKCEUsed_NoVerifier_Fails` -> `TestValidateTokenRequest_CodeVerifierGrammar` (`pkce_test.go`). Kept `TestValidateTokenRequest_PKCE_PKCEUsed_WrongVerifier_Fails` as the recorded `M1` cross-tier baseline witness.
  - `src/authserver/internal/protocolvalidation/token_grant_password_test.go` (11): `GlobalDisabled`, `ClientOverrideDisabled`, `MissingUsername`, `MissingPassword` -> `TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant` (`client_authentication_test.go`); `PublicClientWithSecret_Fails`, `ConfidentialClient_MissingSecret`, `ConfidentialClient_InvalidSecret` -> `TestValidateTokenRequest_ClientAuthentication` (`client_authentication_test.go`); `EmptyScope_DefaultsToOpenID`, `WithOfflineAccess` -> `TestValidateTokenRequest_ROPC_OfflineAccessAlone`; `ResourcePermission_Success`, `ResourcePermission_UserLacksPermission` -> `TestValidateTokenRequest_ROPC_SkipsUserPermissionAndGroupLoads`.
  - `src/authserver/internal/protocolvalidation/token_grant_refresh_token_test.go` (1) and `token_grant_client_credentials_test.go` (1): `TestValidateTokenRequest_RefreshToken_PublicClientWithSecret_Fails` and `TestValidateTokenRequest_ClientCredentials_NoScopeFromAClientHoldingNothingIsInvalidScope` -> `TestValidateTokenRequest_ClientAuthentication` (`client_authentication_test.go`).
- **Rewrites, rename, gap closures, and #872 clock fix (decisions 4 and 6):**
  - `TestAsTokenGrant_ARefusalIsANilInterface` (`src/authserver/internal/protocolvalidation/token_validator_test.go`, rewritten): replaced `assert.Nil(t, grant)` — which inspects through the interface and survived a mutation returning a typed-nil `(*AuthorizationCodeGrant)(nil)` — with a direct `if grant != nil` check matching the test's own comment.
  - `TestDeriveKey` (`src/authserver/internal/idtokenhint/idtokenhint_test.go`, rewritten): added independent FIPS 180-4 SHA-256 hex vectors for `"abc"` and `""` (before rewrite, salting `clientSecret` inside `DeriveKey` survived).
  - `TestValidateRequest_TheCodeFlowsEnablement` (`src/authserver/internal/protocolvalidation/authorize_validator_test.go`, rewritten): added an independent literal expectation beside `AuthorizationCodeNotSupportedErrorMsg`.
  - `TestValidatePrompt_ConflictLoginNone_OrderMatters` -> `TestValidatePrompt_ConflictLoginNone_OrderIndependent` (`src/authserver/internal/protocolvalidation/authorize_validator_test.go`, renamed): matched the test's asserted order-independent conflict check.
  - `ProfileValidator` clock injection (decision 6 rule 2 / `#872`): added defaulting clock field `ProfileValidator.now` (`currentTime()` returning `time.Now()` when nil) in `src/authserver/internal/accountvalidation/profile_validator.go`, wired the date-of-birth future check to `val.currentTime().UTC()`, and rewrote `TestValidateProfile_DateOfBirthTimezoneToleranceBoundary` (`profile_validator_test.go`) to pin fixed non-UTC clocks (`UTC-3` and `UTC+14` across UTC midnight) so the boundary is exercised deterministically at every hour without reading the wall clock. Other `time.Now()` uses in slice 7 (`protocolvalidation/token_grant_authorization_code.go`, `token_grant_refresh_token.go`, and their fixtures) use wide static offsets (`-2m`/`-10m`, `-25h`/`-48h`, `+/-1h`/`+/-24h`) rather than bounding code-produced instants and are not vulnerable to `#872`.
  - Seven single-test gap closures (decision 4): `TestValidateAppName` (`accountvalidation/angle_brackets_validator_test.go`, closed `0.0%` coverage and all 6 surviving baseline mutants in `app_name_validator.go`), `TestNormalizeName` (`accountvalidation/profile_validator_test.go`, closed `0.0%` coverage on `NormalizeName`), `TestBasicCredentialRefusals` (`clientauth/clientauth_test.go`, closed `0.0%` coverage on `UnreadableBasicCredentials`, `BasicCredentialsNamingNoClient`, and `ClientDoesNotExist`), `TestDCRBooleanFlags_RefuseNonBooleans` (`oidc/dcr_wire_test.go`, closed `0.0%` coverage on `NotABooleanError.Error()` and partial coverage on `readNonNullBool`), `TestIssuerValidation` (`oidc/oidc_test.go`, closed `0.0%` coverage on `oidc/issuer.go`), `TestProtocolRefusalHelpers` (`protocolvalidation/token_validator_test.go`, closed `0.0%` coverage on `challenge.go`, `unparseable_request.go`, and wrapped refusal `.Error()` methods), and `TestBackchannelLogoutHTTPAllowed` (`urlmatch/backchannel_logout_uri_test.go`, closed `0.0%` coverage and surviving baseline mutants on `BackchannelLogoutHTTPAllowed`).
- **Open gaps left recorded:**
  - `src/authserver/internal/accountvalidation` (`99.6%`): only `domainLabelFormatError.Error()` (`email_validator.go:48`) remains uncovered in unit tests.
  - `src/authserver/internal/idtokenhint` (`93.9%`): remaining uncovered lines are defensive `aes.NewCipher`/`cipher.NewGCM`/`rand.Reader` error paths in `Encrypt`/`idTokenHintGCM` and rare header-decode branches.
  - `src/authserver/internal/oidc` (`96.2%`): remaining uncovered lines are defensive JSON syntax-error fallback in `readNonNullBool` (`dcr.go`), unreachable `url.Parse` error in `IssuerHasValidURLShape` (`issuer.go`), and overflow edge in `ParseMaxAge` (`max_age.go`).
  - `src/authserver/internal/protocolvalidation` (`97.4%`) and `src/authserver/internal/urlmatch` (`97.5%`): remaining uncovered lines are defensive database-error propagation branches in grant validators and unreachable fallback guards in `isCanonicalHost`/`stripPortRaw`/`HasHTTPUserinfo`.
- **Uncovered statements from removals:** none — every removed test was proven duplicate at `adc505bec`, and unit coverage stayed flat or rose across every package (`accountvalidation` `95.7%` -> `99.6%`, `clientauth` `95.3%` -> `100.0%`, `idtokenhint` `93.9%` -> `93.9%`, `oidc` `67.5%` -> `96.2%`, `protocolvalidation` `96.5%` -> `97.4%`, `typedcode` `100.0%` -> `100.0%`, `urlmatch` `97.0%` -> `97.5%`; combined `97.6%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Cross-tier mutation baseline lines `M1` (`token_grant_authorization_code.go`), `M7` (`urlmatch/redirect_uri.go`), and `M8` (`repeated_parameters.go`) and their guarding unit tests remain intact.
  - Verified unit overlap: slice-7 unit tests cover parameter-syntax, PKCE, DPoP-binding, scope/permission, client-authentication ordering, JWE decryption, and profile/email/password validation matrices; HTTP transport wiring, persistence, and end-to-end token issuance/redemption flows stay with `#1056`, which decides any overlap removal on its own per-behavior evidence.
  - Three slice-7 tests take `>= 1 s` under `-race` and are left to slice 22 (decision 7): `TestValidateAddress` (`accountvalidation/address_validator_test.go`, `1.26 s` CI race), `TestDecrypt_DiagnosticsAreBounded` (`idtokenhint/idtokenhint_test.go`, `1.73 s` CI race), and `TestValidateClientAndRedirectURI_MissingClientID` (`protocolvalidation/authorize_validator_test.go`, `1.48 s` CI race, first-test i18n catalog load).

##### `slice-8` — Tokens, keys, and credentials (`issuance`, `revocation`, `dpop`, `signingkeys`, `backchannel`, `permissions`, `userclaims`, `userconsent`, `otp*`, `parkedrequest`, `passwordhash`, `recovery`)

- **Counts:** 72 files -> 72 files (65 declare tests, 7 are shared helper/build-tag files with 0 declared tests: `dpop/fixtures_test.go`, `issuance/data_cipher_test.go`, `issuance/issuer_test.go`, `otpcredential/data_cipher_test.go`, `passwordhash/racecost_test_norace_test.go`, `passwordhash/racecost_test_race_test.go`, and `signingkeys/data_cipher_test.go`; `userclaims/userclaims_test.go` also holds 2 guard tests left to `#1049`); 501 top-level tests -> 500 (`453` kept, `9` merged, `39` rewritten, `8` added).
- **Merges (9 proven duplicates at `f1746e648`, decision 3):**
  - `src/authserver/internal/otp/generator_test.go` (1): `TestNewKeyGenerator` -> `TestGenerateKeyURL`.
  - `src/authserver/internal/otpcredential/consecutive_failures_test.go` (1) and `recovery_codes_test.go` (1): `TestEstablish_ClearsTheConsecutiveFailuresCountInTheRebind` -> `TestEstablish_WritesTheAuthenticatorTheGenerationAndTheClearInOneTransaction` (`otpcredential_test.go`); `TestRemove_DeletesTheRecoveryCodesInItsTransaction` -> `TestRemove_ClearsDisablesResetsAndAdvancesInOneTransaction` (`otpcredential_test.go`).
  - `src/authserver/internal/revocation/revocation_password_grants_test.go` (1): `TestReasonTwoFactorEnabled_IsStoredWireValue` -> `TestLogRevokedPasswordGrants_Payload`.
  - `src/authserver/internal/issuance/claims_test.go` (4) and `grant_password_test.go` (1): `TestCalculateAtHash_MatchesOIDCSpec` -> `TestCalculateAtHash` (preserving `M11`); `TestAuthMethodsToArray_OIDCCompliance` and `TestAMR_EdgeCases` (folded whitespace/newline rows) -> `TestAuthMethodsToArray`; `TestTokenGenerationInput_AllFieldsCopied` (upgraded pointer checks to `assert.Same`) -> `TestCreateTokenInputFromCode`; `TestIssuePasswordGrant_ClientTokenExpiration` -> `TestIssuePasswordGrant_BasicOpenIDScope`.
- **Rewrites, gap closures, and #872 clock fixes (decisions 4 and 6):**
  - `TestUserHasScopePermission_CarriesTheCallersContextToEveryRead` and `TestFilterOutScopesWhereUserIsNotAuthorized_CarriesTheCallersContextAndSkipsOIDCScopes` (`src/authserver/internal/permissions/permission_checker_test.go`, rewritten): tightened `GroupsLoadPermissions`, `GetResourceByResourceIdentifier`, and `GetPermissionsByResourceID` mock expectations from `mock.Anything` to `callersContext` so every read proves context propagation.
  - `TestIssueImplicitTx_BothTokens` (`src/authserver/internal/issuance/grant_implicit_test.go`, rewritten): replaced tautological `tokenIssuer.calculateAtHash(response.AccessToken)` expectation with an independent OIDC Core §3.2.2.10 SHA-256 left-half base64url calculation.
  - `TestIssuePasswordGrant_WithResourcePermissions` and `TestIssuePasswordGrant_WithGroups` (`src/authserver/internal/issuance/grant_password_test.go`, rewritten): replaced silent-skip `if ok` on `aud` array assertion with `require.True(t, ok)` and added `assert.NotContains(t, groups, "users")` matching the test's own comment for `IncludeInIDToken=false`.
  - `TokenIssuer` clock injection (decision 6 rule 2 / `#872`): added defaulting clock field `TokenIssuer.now` (`currentTime()` returning `time.Now().UTC()` when nil) in `src/authserver/internal/issuance/issuer.go`, wired all six `time.Now().UTC()` sites (`grant_authorization_code.go`, `grant_client_credentials.go`, `grant_implicit.go`, `grant_password.go`, `grant_refresh_token.go`) through `t.currentTime()`, replaced wall-clock helpers `assertTimeClaimWithinRange` and `assertCountdown` in `issuer_test.go` with `fixedIssuanceNow`, `pinIssuerClock`, `assertTimeClaimEqual`, and `verifyAndDecodeTokenAt`, and rewrote all 30 wall-clock-bounding tests across 9 `issuance` test files (`access_token_dpop_test.go`, `access_token_grants_test.go`, `claims_test.go`, `grant_authorization_code_test.go`, `grant_client_credentials_test.go`, `grant_password_auth_time_test.go`, `grant_password_offline_lifetimes_test.go`, `grant_refresh_token_test.go`, `refresh_token_row_test.go`) to assert exact timestamps.
  - Package-level wall-clock tolerances (decision 6 rule 3 / `#872`): relaxed strict before/after wall-clock bounds to symmetric `+/-1 minute` tolerance in four tests over package-level functions reading `time.Now().UTC()`: `TestPark_StoresTheEndpointDigestAndNeverTheHandle` and `TestConsume_TheReadIsHandedTheCurrentTimeAsItsExpiryPredicate` (`src/authserver/internal/parkedrequest/parkedrequest_test.go`) and `TestRecord_CreatesAConsentWhenNoneIsStored` and `TestRecord_ReplacesAStoredConsentWholeAndRefreshesItsDate` (`src/authserver/internal/userconsent/userconsent_test.go`). Each still fails on a 2-minute timestamp offset mutation.
  - Eight single-test gap closures (decision 4): `TestSessionDeliveries` (`backchannel/sender_test.go`, closed `0.0%` coverage and baseline surviving mutants on `delivery.go`), `TestRequestPath` (`dpop/check_test.go`, closed `0.0%` coverage on `dpop.RequestPath`), `TestAccessTokenThumbprint` (`issuance/token_type_test.go`, closed `0.0%` coverage on `AccessTokenThumbprint`), `TestUseRecoveryCode` and `TestReplaceRecoveryCodes` (`otpcredential/recovery_codes_test.go`, closed `0.0%` coverage on recovery-code consumption and replacement), `TestLiveUnder` (`revocation/revocation_logout_deliveries_test.go`), `TestRevokeUserAuthStateTx` (`revocation/revocation_test.go`, closed `0.0%` coverage and surviving baseline mutants), and `TestLogRevokedClientGrantsAndTerminatedSession_Payload` (`revocation/revocation_test.go`, closed `0.0%` coverage on both audit loggers).
- **Open gaps left recorded:**
  - `src/authserver/internal/recovery` (`32.9%`): `Run` is split intentionally between unit tests (`recovery_test.go`, holding the CAS/lock/deadlock-rerun seams) and real-database execution in `src/authserver/tests/data/recovery_test.go` (`#1055`).
  - `src/authserver/internal/dpop/dpoptest` (`82.0%`) and `src/authserver/internal/otp/otptest` (`90.5%`): remaining uncovered branches are `t.Fatalf`/key-generation error guards inside test-helper packages.
  - `src/authserver/internal/issuance` (`95.0%`), `backchannel` (`94.6%`), `dpop` (`94.3%`), `revocation` (`93.1%`), `otpcredential` (`92.9%`), `passwordhash` (`93.8%`), `otp` (`96.6%`), `parkedrequest` (`97.5%`), and `signingkeys` (`98.4%`): remaining uncovered lines are defensive crypto/DB-error propagation and rare fallback branches.
- **Uncovered statements from removals:** none — every removed test was proven duplicate at `f1746e648`, and unit coverage stayed flat or rose across every package (`backchannel` `87.2%` -> `94.6%`, `dpop` `92.1%` -> `94.3%`, `dpop/dpoptest` `82.0%` -> `82.0%`, `issuance` `94.5%` -> `95.0%`, `otp` `96.6%` -> `96.6%`, `otp/otptest` `90.5%` -> `90.5%`, `otpcredential` `71.6%` -> `92.9%`, `parkedrequest` `97.5%` -> `97.5%`, `passwordhash` `93.8%` -> `93.8%`, `permissions` `100.0%` -> `100.0%`, `recovery` `32.9%` -> `32.9%`, `revocation` `90.1%` -> `93.1%`, `signingkeys` `98.4%` -> `98.4%`, `userclaims` `100.0%` -> `100.0%`, `userconsent` `100.0%` -> `100.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Cross-tier mutation baseline lines `M2` (`permissions/permission_checker.go`), `M3` (`dpop/dpop.go`), `M10` (`issuance/claims.go`), `M11` (`issuance/claims.go`), and `M14` (`data/commondb/refresh_token.go`, witnessed by `TestRefreshTokenBinding_ConcurrentRotationsNeverLeaveAnUnboundTokenInABoundFamily`) and their guarding unit tests remain intact.
  - Verified unit overlap: slice-8 unit tests cover token claim/header/lifetime matrices, DPoP proof/nonce/replay verification, signing-key rotation/parsing, OTP/recovery-code cryptography, backchannel logout SSRF/retry policy, and revocation transaction ordering; real-database locking/uniqueness semantics (including `recovery.Run` end-to-end persistence) and HTTP endpoint wiring stay with `#1055` and `#1056`, which decide any overlap removal on their own per-behavior evidence.
  - Four slice-8 tests take `>= 1 s` under `-race` and are left to slice 22 (decision 7): `TestSend_StatusClasses` (`backchannel/sender_test.go`, `2.03 s` CI race), `TestCheck_OneProofOfAtMost8KiB` (`dpop/check_test.go`, `10.27 s` CI race), `TestRefreshTokenBinding_APublicClientsFirstTokenIsBoundAndEveryRotationCopiesIt` (`issuance/grant_refresh_token_dpop_sqlite_test.go`, `4.81 s` CI race), and `TestCostOutsideGoTest` (`passwordhash/passwordhash_test.go`, `2.58 s` CI race).

##### `slice-9` — Sessions, middleware, and rate limits (`middleware`, `ratelimit`, `sessionbackend`, `usersession`, `reqctx`, `turnstile`, `afterresponse`)

- **Counts:** 69 files -> 69 files (all 69 declare tests; 0 guard tests); 412 top-level tests -> 403 (`390` kept, `8` merged, `2` removed, `12` rewritten, `1` added).
- **Merges (8 proven duplicates at `d251d77ba`, decision 3):**
  - `src/authserver/internal/middleware/api_auth_test.go` (1): `TestGranularScopeScenarios` -> `TestRequireBearerTokenScopeAnyOf`.
  - `src/authserver/internal/middleware/api_debug_middleware_test.go` (3): `TestAPIDebug_DisabledPassesStraightThrough` -> `TestAPIDebug_DisabledReturnsTheHandlerItWraps`; `TestDebugLog_LogsRequestAndResponseBodies` -> `TestDebugLog_WritesOneRecordCarryingTheWholeExchange` (plus `TestDebugLog_RedactsSensitiveKeysInBodies` for non-redaction of `givenName`); `TestDebugLog_RedactsTheLogoutURLCarryingAnIDTokenHint` -> `TestDebugLog_RedactsSensitiveKeysInBodies` (`logoutUrl` row).
  - `src/authserver/internal/middleware/bearer_challenge_test.go` (1): `TestInsufficientScopeChallenge` -> `TestChallenges_FollowTheSchemeOnTheContext` (`bearer_guard_dpop_test.go`).
  - `src/authserver/internal/middleware/middleware_cors_test.go` (2): `TestCORS` and `TestCORS_APreflightIsCacheable` -> `TestCORS_AnAllowedPreflightIsAnsweredWithTheGrant` (alongside `TestCORS_ARefusedPreflightIsAnsweredWithNoGrant` and `TestCORS_AnOrdinaryRequestNamesAnAllowedOriginOnly` in `middleware_cors_answers_test.go`).
  - `src/authserver/internal/usersession/usersession_manager_start_test.go` (1): `TestStartNewUserSession_StoresTheAddressItIsGiven` -> `TestStartNewUserSession_PopulatesSessionFields`.
- **Removals holding nothing (2, decision 3):**
  - `src/authserver/internal/middleware/api_debug_middleware_test.go` (2): `TestDebugLog_HandlesEveryBodyShape` (`NotPanics`-only over shapes already verified with output assertions in `WritesOneRecordCarryingTheWholeExchange`, `RefusesBodiesItCannotSafelyLog`, `LogsBodiesOnTheAcceptedSideOfEveryBound`, and `LogsBodiesFaithfully`) and `TestDebugLog_HandlesUnknownStatusCode` (`NotPanics`-only against a retired `http.StatusText` path `debugLog` no longer calls). Coverage diff of `./internal/middleware` before vs after removing both lost `0` blocks / `0` statements (`97.5%` unchanged).
- **Rewrites, gap closure, and #872 clock fixes (decisions 4 and 6):**
  - `TestRequireValidSession_ReadsTheUserUnderTheRequestsContext` (`src/authserver/internal/middleware/api_auth_test.go`, rewritten): tightened `GetUserSessionBySessionIdentifier` mock expectation from `mock.Anything` to `theRequestsContext` so every DB read in the test proves request-context propagation.
  - Four `ratelimit` baseline-mutant hardenings (rewritten): `TestCanonicalizeIP` (`ip_test.go`, added odd-4th-hextet IPv6 `2001:db8:1:3:4:5:6:7` -> `2001:db8:1:3::` killing the surviving `/64 -> /63` mutant); `TestLimiter_NewCappedPanicsOnNonPositiveCap` (`cap_test.go`, added `maxKeys=1` boundary subtest killing surviving `maxKeys <= 0 -> <= 1` and `s.maxKeys > 0 -> > 1` mutants); `TestSharedFailureLimiter_AWindowThatKeepsMovingIsAFault` (`shared_test.go`, replaced self-referential product constant `maxPlacements` with independent literal `3`, killing surviving `maxPlacements = 3 -> 4/2` mutants); `TestAccountLimiter_ABackstopStoreFailureRefundsTheTightSlot` (`shared_test.go`, added failed-refund subtest asserting `errs.Join(err, releaseErr)`, closing `account.go:80` to `100.0%` and killing its surviving baseline mutant).
  - Two `usersession` baseline-mutant hardenings (rewritten): `TestBindUserSession_ReplaceWithoutAPasswordInstantIsRefused` and `TestStartNewUserSession_RefusesAMissingPasswordInstant` (`usersession_manager_bind_test.go`, added zero-`time.Time` subcases beside `nil`, killing surviving `PasswordAuthTime.IsZero() -> false` mutants at `usersession_manager.go:211` and `:516`).
  - `usersession.Manager` clock wiring (decision 6 rule 1 / `#872`): added defaulting helper `Manager.currentTime()` (returning `u.now().UTC()` when non-nil, else `time.Now().UTC()`) in `src/authserver/internal/usersession/usersession_manager.go` and wired `HasValidUserSession`, `StartNewUserSession`, and `bindUserSession` through it. Rewrote `TestStartNewUserSession_PopulatesSessionFields` (pinning a fixed non-UTC clock to assert exact UTC equality on `Started` and `LastAccessed`), `TestStartNewUserSession_AuthTimeIsTheCapturedCredentialInstant` (`usersession_manager_start_test.go`, pinning a fixed UTC clock and deriving `credentialAcceptedAt` from it), and `TestBumpUserSession_ClientTracking` (`usersession_manager_test.go`, pinning `manager.now` in `Existing client updates LastAccessed`). Left `TestNewManager_StoresItsDependencies` (`usersession_manager_start_test.go`, rewritten under decision 6 rules 1 and 3) on the real default clock and relaxed `!got.Before(before)` — which stripped Go's monotonic reading via `.UTC()` — to `assert.WithinDuration(t, before, got, time.Minute)` so a backward wall-clock step cannot flake while a stale clock still fails.
  - Other `time.Now()` readings checked and left untouched (decision 6): `TestSharedFailureLimiter_TheRefundOutlivesTheRequestsCancellation` (`ratelimit/shared_test.go:466`, `clock_candidates=1`) compares `before := time.Now()` against `context.WithTimeout`'s deadline (`shared.go:173`), both keeping Go's monotonic clock; `turnstile_test.go` and `middleware_ratelimiter_test.go` use monotonic elapsed/deadline checks; `api_auth*_test.go` use wide static offsets (`-1h`/`-5m`/`-100h`).
  - Single-test gap closure and isolation update (decision 4): added `TestReqctx_SafeMode` and updated `present()` / `TestReqctx_EachWriterSetsOnlyItsOwnValue` (`src/authserver/internal/reqctx/reqctx_test.go`, rewritten) for `brandSafeMode`, closing `0.0%` coverage on `KeepSafeMode`, `SafeMode`, `KeepPageSafeMode`, `PageSafeMode`, `WithBrandSafeMode`, and `BrandSafeMode` and raising `reqctx` from `81.5%` to `100.0%`.
- **Open gaps left recorded:**
  - `src/authserver/internal/middleware` (`97.5%`): remaining uncovered lines are defensive `default` refusal/type-switch guards in `api_auth.go` (`98.4%`), `api_debug_middleware.go` (`redact`/`bodyForLog`/`captureRequestBody`), `middleware_bearer_token.go` (form/media-type edge branches), and `middleware_ratelimiter.go` (defensive bucket/audit fallback branches).
  - `src/authserver/internal/ratelimit` (`99.4%`): only the `l == nil` nil-receiver guard in `Limiter.MaxKeys` (`limiter.go:105`) remains uncovered.
  - `src/authserver/internal/sessionbackend` (`97.9%`), `turnstile` (`96.7%`), and `usersession` (`97.0%`): remaining uncovered lines are defensive error-propagation and fallback branches (`Create`/`expiryFor` in `backend_db.go`, request-build/body-read error guards in `turnstile.go`, and `AcquireUserSessionRow`/`GetCommittedUserSessionClients` error returns in `usersession_manager.go`).
- **Uncovered statements from removals:** none — all 8 merges were proven duplicates at `d251d77ba`, both removals lost `0` statements, and unit coverage stayed flat or rose across every package (`afterresponse` `100.0%` -> `100.0%`, `middleware` `97.5%` -> `97.5%`, `ratelimit` `98.8%` -> `99.4%`, `reqctx` `81.5%` -> `100.0%`, `sessionbackend` `97.9%` -> `97.9%`, `turnstile` `96.7%` -> `96.7%`, `usersession` `97.0%` -> `97.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-9 packages contain no cross-tier baseline mutation lines (`M1`–`M15`); `middleware/middleware_bearer_token_test.go` (`ci_failure_runs=1, ci_product_bug_runs=0`) kept all its tests.
  - Verified unit overlap: slice-9 unit tests cover bearer/DPoP/step-up/scope/CORS/debug-redaction/rate-limit-tier/session-cap/stale-bind matrices; real-DB row locking/transactions (`usersession`, `sessionbackend`, shared rate-limit store) and mounted router/HTTP stack wiring stay with `#1055` and `#1056`, which decide any overlap removal on their own per-behavior evidence.
  - Two slice-9 files hold tests taking `>= 1 s` under `-race` and are left to slice 22 (decision 7): `src/authserver/internal/turnstile/turnstile_test.go` (`10.27 s` plain / `10.33 s` race across three real 3-second timeout tests, led by `TestCheck_TheWaitForASlotAndTheCallShareTheThreeSeconds` at `3.03 s` CI race) and `src/authserver/internal/middleware/middleware_page_language_arabic_test.go` (`TestArabic_AKnownUsersPageLanguageWinsOverTheRequest`, `1.27 s` CI race, first-test i18n catalog load).

##### `slice-10` — Sign-in flow decisions, API shapes, and remaining auth server packages (`authflow`, `ceremony`, `apimapping`, `apiresponse`, `audit`, `useragent`, `usercreation`, `userexport`, `errcode`)

- **Counts:** 40 files -> 40 files (38 declare tests; 2 build-tagged constant files `testdummyhash_*_test.go` declare 0 tests; 2 guard tests in `authflow` are left to `#1049`; `errcode/errcode_test.go` is left whole to `#1049`); 257 slice-10 top-level tests -> 243 (`235` kept, `15` merged, `0` removed, `7` rewritten, `1` added).
- **Merges (15 proven duplicates at `9038e5d26`, decision 3):**
  - `src/authserver/internal/apimapping/mapping_test.go` (4): `TestToUserResponse_InvalidNullTimesBecomeNil` -> `TestWireJSON_UserFamily` (`wire_json_test.go`, `NULL timestamps`); `TestListMappers_NilSliceBehaviorDiffersByType` -> `TestWireJSON_ListMapperNilShapes` (`wire_json_test.go`, updating its comment); `TestToUserSessionResponse_ZeroTimesBecomeNil` -> `TestWireJSON_UserSessionFamily` (`wire_json_test.go`, `UserSessionResponse, zero times become null`); `TestUserSessionResponses_PublishUserAgentWhenEmpty` -> `TestWireJSON_UserSessionFamily` (`wire_json_test.go`).
  - `src/authserver/internal/apiresponse/apiresponse_test.go` (1): `TestWriteInternalServerError_RepeatsTheWebSurfaceSentence` -> `TestWriteInternalServerError_AnswersOneCodeAndLogsOnce`.
  - `src/authserver/internal/audit/audit_test.go` (5) & `context_propagation_test.go` (1): `TestLogger_DBPersistence_Disabled` and `TestLogger_Log_DatabasePersistenceOffReachesNoInsertPort` -> `TestLoggerDisabled`; `TestLogger_ConsoleEnabledDBDisabled` -> `TestLogger_ConsoleRecordCarriesTheEventAndTheDetails`; `TestLogger_DBPersistence_CreateError` and `TestLogger_DBPersistence_JSONMarshalError` -> `TestLogger_EveryRecordCarriesTheRequestID`; `TestLogger_BothConsoleAndDB` -> `TestLogger_TheRowCarriesTheRequestIDTheLogCarries`.
  - `src/authserver/internal/ceremony/auth_context_test.go` (3): `TestHasPromptValue_SingleValue_None` -> `TestHasPromptValue_SingleValue_Match`; `TestHasPromptValue_MultipleValues_LoginConsent` and `TestHasPromptValue_MultipleValues_ConsentLogin` -> `TestHasPromptValue_SharedSeparators`.
  - `src/authserver/internal/useragent/useragent_test.go` (1): `TestLabels_TheSameBrowserOnTwoPlatformsReadsDifferently` -> `TestLabels_ClientHints`.
- **Rewrites, gap closure, and #872 clock fix (decisions 4 and 6):**
  - `TestToUserConsentResponse_OmitsClientDetailsWhenClientNotLoaded` (`src/authserver/internal/apimapping/mapping_test.go`, rewritten): populated stale `ClientIdentifier` and `Description` on `record.Client{ID: 0}` and asserted `ClientName` empty as well, so removing `if consent.Client.ID != 0` now fails the test instead of passing trivially on an empty struct.
  - `TestToClientResponse_MapsFields` (`src/authserver/internal/apimapping/mapping_test.go`, rewritten): replaced self-referential `client.IsSystemLevelClient()` expectation with independent literal `assert.False(t, resp.IsSystemLevelClient)`.
  - `TestGetClientDisplayInfo` (`src/authserver/internal/authflow/client_display_test.go`, rewritten): captured slog with `logtest.CaptureSlog(t)` in the `ClientHasLogo returns error` subtest to assert the `WARN` level, message, `client_identifier`, and `error` attributes the subtest name claims.
  - `authflow.PasswordProof` clock wiring (decision 6 rule 2 / `#872`): added defaulting `now func() time.Time` field to `PasswordProof` in `src/authserver/internal/authflow/password.go` and wired `Record` through `nowUTC(o.now)` with no constructor signature change. Rewrote `TestPasswordProof_RecordsThePasswordRotatesAndThenSaves` (`src/authserver/internal/authflow/password_proof_test.go`, `clock_candidates=1`) to pin a fixed non-UTC clock and assert exact UTC `AuthenticatedAt` and `PasswordVerifiedAt`, eliminating the wall-clock `!Before(before.Truncate(time.Second))` comparison. Checked `authflow/completion_keep_signed_in_order_test.go` and `ceremony/auth_context_test.go` and confirmed their `time.Now()` uses are fixture inputs never bounded against a code clock read.
  - Three `usercreation` transaction-identity strengthenings (`src/authserver/internal/usercreation/user_creator_test.go`, rewritten): tightened `CreateUser` and `CreateUserPermission` expectations from `mock.Anything` to `txSentinel` (and pre-transaction `expectAccountPermissionLookup` calls to `(*sql.Tx)(nil)`) in `TestCreator_CreateUser_WritesTheUserAndItsAccountPermissionInOneTransaction`, `TestCreator_CreateUser_AFailedUserInsertReachesTheHelperAndWritesNoPermission`, and `TestCreator_CreateUser_TheBodyIsSafeToRerun` so dropping the transaction fails all three.
  - Single-test gap closure (decision 4): added `TestSignInUserID` in `src/authserver/internal/ceremony/store_test.go`, covering `Store.SignInUserID` (`0.0%` -> `100.0%` across the unit tier; `ceremony` package coverage `97.6%` -> `98.8%`).
- **Open gaps left recorded:**
  - Across the full unit tier (`./internal/handlers/...` included), combined statement coverage of all eight slice-10 packages is `98.2%` (`audit` `100.0%`, `ceremony` `98.8%` package-local). Remaining uncovered lines are defensive/unreachable error guards (`apiresponse.WriteErrorAt` unreachable JSON-encode error on two strings; `userexport.withoutKeys` defensive re-marshal error; `ceremony/store.go` defensive CAS/decode error branches; `useragent` unreachable defensive bounds in `parseNumber`/`parseByteSequence`/`fromUserAgent`; `usercreation` DB error propagation on `GetResourceByResourceIdentifier`/`GetPermissionsByResourceID`/`CreateUserPermission`; `apimapping` minor edge branches in `ToBrandColors`/`ToAccountConnectedClientResponse`/`toWebOriginResponses`/`redirectURIProblemMessage`; and `authflow` error-propagation branches in `legal_acceptance.go`/`otp.go`/`completion.go` and the 3 sealed-interface marker methods `completionPlan()`).
- **Uncovered statements from removals:** none — all 15 merges were proven duplicates at `9038e5d26`, and package-local unit coverage stayed flat or rose across every package (`apimapping` `67.9%` -> `67.9%`, `apiresponse` `92.3%` -> `92.3%`, `audit` `100.0%` -> `100.0%`, `authflow` `37.3%` -> `37.4%`, `ceremony` `97.6%` -> `98.8%`, `useragent` `98.7%` -> `98.7%`, `usercreation` `90.5%` -> `90.5%`, `userexport` `35.4%` -> `35.4%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-10 packages contain no `go-mutesting` baseline targets, no cross-tier baseline mutation lines (`M1`–`M15`), and `0` CI failure runs.
  - Verified unit overlap: slice-10 unit tests cover wire-JSON schemas, RFC 9651 Client Hints parsing, pure authorization/completion/consent/issuance/silent/legal-acceptance decision tables, ceremony CAS/LRU/rotation invariants, and audit redaction/detachment; real-DB persistence/locking and mounted HTTP route wiring stay with `#1055` and `#1056`, which decide any overlap removal on their own per-behavior evidence.
  - One slice-10 test takes `>= 1 s` under CI `-race` and is left to slice 22 (decision 7): `TestToPasswordRulesResponse_EachPolicysRules` (`src/authserver/internal/apimapping/password_rules_test.go`, `1.32 s` CI race, first-test i18n catalog load).

##### `slice-11` — Auth server handlers: sign-in steps (`handlers/` ceremony, `auth_level*`, `auth_pwd*`, `auth_otp*`, `auth_recovery*`, `auth_issue*`, `step_*`)

- **Counts:** 35 files -> 35 files (32 declare tests; 3 helper files `ceremony_handler_builders_test.go`, `credential_failures_test.go`, and `otp_write_transactions_test.go` declare 0 tests; 0 guard tests); 198 slice-11 top-level tests -> 189 (`185` kept, `9` merged, `0` removed, `4` rewritten, `0` added).
- **Merges (9 proven duplicates at `e7ef77be7`, decision 3):**
  - `src/authserver/internal/handlers/handler_auth_issue_test.go` (2): `TestIsImplicitFlow` -> `TestIsImplicitFlow_Integration` (`src/authserver/internal/protocolvalidation/response_type_test.go`); `TestIsImplicitFlow_EdgeCases` -> `TestParseResponseType` (`src/authserver/internal/protocolvalidation/response_type_test.go`). Neither called any code in `handlers`, and removing them dropped the unused `protocolvalidation` import from `handler_auth_issue_test.go`.
  - `src/authserver/internal/handlers/step_save_replaced_test.go` (1): `TestHandleAuthLevel2Get_AReplacedCeremonyAnswersNoLongerActive` -> `TestHandleAuthLevel2Get_AStepResumingAfterANewerAuthorize`.
  - `src/authserver/internal/handlers/step_rotation_replaced_test.go` (1): `TestHandleAuthPwdPost_ARotationFindingItsCeremonyReplacedAnswersNoLongerActive` -> `TestHandleAuthPwdPost_ARotationResumingAfterANewerAuthorize` (with the no-save-after-failed-rotation invariant owned by `authflow.TestPasswordProof_AFailedRotationIsNeverFollowedByTheSave`).
  - `src/authserver/internal/handlers/handler_auth_otp_recovery_code_test.go` (1): `TestHandleAuthOTPPost_ARecoveryCodeForADisabledAccount` -> `TestHandleAuthOTPPost_DisabledAccountAnsweredThroughResponder` (`handler_auth_otp_step_proof_test.go`, `recovery code submission, emitted to admin client`).
  - `src/authserver/internal/handlers/handler_auth_pre_completion_step_proof_test.go` (1): `TestHandleAuthLevel1CompletedGet_SSOWithNoSessionStartsOverInsteadOfLevel2` -> `TestPreCompletionSteps_SessionBackedProofFailureRestartsFromPassword` (`GET /auth/level1completed/session identifier absent`).
  - `src/authserver/internal/handlers/handler_auth_otp_step_proof_test.go` (2): `TestHandleAuthOTPGet_ProofStandingRendersForm` -> `TestTwelveSteps_ProofTable` (`handler_auth_twelve_steps_test.go`, `3. GET /auth/otp`); `TestHandleAuthOTPPost_SessionBackedProofStandingAcceptsCode` -> `TestTwelveSteps_ProofTable` (`handler_auth_twelve_steps_test.go`, `4. POST /auth/otp`).
  - `src/authserver/internal/handlers/handler_auth_password_cap_test.go` (1): `TestPasswordCap_BrowserNoLongerHoldingSignInAnsweredAsToday` -> `TestLoadAuthContext` (`auth_ceremony_test.go`, `ErrNoAuthContext` redirect) and `TestEveryGatedStep_IsJudgedByTheCeremonyItNames` (`step_ceremony_binding_test.go`, `GET /auth/otp` `ErrCeremonyNotHeld` 400 + audit).
- **Rewrites and #872 clock fixes (decisions 4 and 6):**
  - `TestHandleIssueGet_ImplicitAmbientSessionVanished` (`src/authserver/internal/handlers/handler_auth_issue_test.go`, rewritten): fixed stale camelCase slog attribute names (`"sessionUserId"`/`"ceremonyUserId"` -> `"session_user_id"`/`"ceremony_user_id"`) in `assertWarnedSessionGone`, so leaking snake_case user IDs on the session-gone warning now fails the test instead of passing trivially.
  - `TestHandleAuthLevel1CompletedGet` (`src/authserver/internal/handlers/handler_auth_level1_test.go`, rewritten): removed dead-field duplicate subtest `"Foreign session does not decide step-up"` (unused `sessionACRLevel`/`otpConfigChanged` fields and stale comment claiming `HasValidUserSession` was stubbed) and collapsed the unused `sessionACRLevel` loop in `"A ceremony that verified the password counts no session (#537)"`.
  - `TestHandleAuthOTPPost` (`src/authserver/internal/handlers/handler_auth_otp_test.go`, rewritten, decision 6 rule 1 / `#872`): pinned `fixedNow` through `authOTPPostDeps.now` in `"Replayed OTP code is refused for enabled OTP"` and `"Replayed OTP code is refused while enrolling"` to assert exact `step == fixedStep` instead of wall-clock `expectedStep +/- 1` (off-by-one step logging now fails); trimmed three weaker duplicate subtests (`"User not found"`, `"User disabled"`, `"User account is disabled"`) subsumed by `TestHandleAuthOTPPost_UserMissingAnswers500` and `TestHandleAuthOTPPost_DisabledAccountAnsweredThroughResponder`.
  - `TestPasswordCap_ExpiredPasswordRestartsAtPreCompletionStepsAndCompleted` (`src/authserver/internal/handlers/handler_auth_password_cap_test.go`, rewritten, decision 6 rule 1 / `#872`): wired `now func() time.Time` through `preCompletionProofFixture` and `otpProofFixture` (forwarding to existing `authflow.*.WithNow` hooks with no production code change) and pinned `fixedNow` across all subtests, eliminating the 1-second wall-clock boundary `time.Now().UTC().Add(-30*time.Minute - time.Second)` against live `time.Now()`.
- **Open gaps left recorded:**
  - Every function in `auth_ceremony.go`, `auth_redirect_blocked.go`, `browser_session.go`, `client_error_responder.go`, `handler_auth_issue.go`, `handler_auth_level1.go`, `handler_auth_level2.go`, `handler_auth_pwd.go`, and `handler_auth_recovery_codes.go` (`HandleAuthRecoveryCodesPost`) is at `100.0%` statement coverage. Only two defensive template-render error-propagation lines remain uncovered across all slice-11 handler files: `handler_auth_otp.go:167` (`HandleAuthOTPPost` `96.9%`, `renderRecoveryRefusal` `RenderTemplate` error -> `InternalServerError`) and `handler_auth_recovery_codes.go:61` (`HandleAuthRecoveryCodesGet` `95.5%`, `RenderTemplate` error -> `InternalServerError`).
- **Uncovered statements from removals:** none — all 9 merges were proven duplicates at `e7ef77be7`, and `src/authserver/internal/handlers` statement coverage stayed unchanged at `94.9%` with every slice-11 handler file's coverage unchanged.
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-11 handler files contain no `go-mutesting` baseline targets (the handlers targets cover `authorize` and `token`, in slice 12), no cross-tier baseline mutation lines (`M1`–`M15`), and `0` CI failure runs.
  - Verified unit overlap: slice-11 unit tests cover ceremony binding, replaced-ceremony handling across save/clear/rotate, the 12-step x 2-proof-mode x 9-condition proof matrix, 30-minute password cap boundaries, OTP replay/lockout/recovery-code/notice flows, and issuance live rechecks; real cookie/session/DB persistence and browser redirects across routes stay with `#1056` and `#1057`, which decide any overlap removal on their own per-behavior evidence.
  - Three slice-11 files hold tests taking `>= 1 s` under CI `-race` and are left to slice 22 (decision 7): `auth_ceremony_test.go` (`TestRequireAuthState`, `1.71 s` CI race), `handler_auth_otp_test.go` (`TestHandleAuthOTPPost_SpendsTheLimiterBudgetOnFailuresOnly`, `1.67 s` CI race; file total `3.01 s` CI race / `1.11 s` local race), and `handler_auth_pwd_test.go` (`TestHandleAuthPwdPost_SpendsTheLimiterBudgetOnFailuresOnly`, `2.38 s` CI race; file total `2.91 s` CI race / `1.25 s` local race).

##### `slice-12` — Auth server handlers: authorize, completion, consent, and token (`handlers/` `authorize*`, `auth_completed*`, `consent*`, `token*`, `form_post*`, `client_authentication*`, `repeated_parameters`)

- **Counts:** 43 files -> 43 files (all 43 declare tests; 3 guard tests in `repeated_parameters_test.go` left to `#1049`); 181 slice-12 top-level tests -> 182 (`175` kept, `3` merged, `0` removed, `3` rewritten, `4` added).
- **Merges (3 proven duplicates at `3ed03a7cf`, decision 3):**
  - `src/authserver/internal/handlers/handler_authorize_test.go` (3): `TestRedirToClientWithError_QueryResponseMode` -> `TestAuthorizationResponse_EveryRedirectCarriesIssAfterState` (`authorization_response_iss_test.go`, `an error in the query`); `TestRedirToClientWithError_FragmentResponseMode` -> `TestAuthorizationResponse_EveryRedirectCarriesIssAfterState` (`authorization_response_iss_test.go`, `an error in the fragment`); `TestRedirToClientWithError_FormPostResponseMode` -> `TestAuthorizationResponse_EveryFormPostCarriesIssAfterState` (`authorization_response_iss_test.go`, `an error`, and `TestNewClientErrorResponder_TheFormPostPagePostsIss`, both exercising the real built-in `form_post.html` template rather than a custom `fstest.MapFS`).
- **Rewrites, gap closures, and #872 clock fix (decisions 4 and 6):**
  - `TestHandleAuthorizePost_ParksTheRequestAndAnswersWithA303ToAGet` (`src/authserver/internal/handlers/handler_authorize_post_test.go`, rewritten, decision 6 rule 3 / `#872`): replaced the wall-clock lower bound `!Before(before.Add(parkedrequest.Lifetime))` with a 1-minute tolerance either side of `before`/`after` (matching `parkedrequest_test.go:76-79`), because `parkedrequest.Park` is a package-level function reading `time.Now().UTC()`.
  - `TestHandleAuthorizeGet_IDTokenHint` (`src/authserver/internal/handlers/handler_authorize_test.go`, rewritten): collapsed the verbatim duplicate subtest `"SSO with id_token_hint matching session user - proceeds normally"` into the single matching subtest `"proceeds without checking expiry"` (both exercised identical mock stubs passing `validateExpiration=false`).
  - `TestHandleConsentPost` (`src/authserver/internal/handlers/handler_consent_test.go`, rewritten): dropped the duplicate table row `"11 scopes, index 1 denied"` from `Exact-key consent selection` (identical to loop iteration `denied=1`, `"11 scopes, only index 1 denied"`, both failing on prefix-match mutation at `3ed03a7cf`).
  - Comment-only accuracy fix (kept as `kept`, not counted as a behavioral rewrite): corrected the stale copy-pasted comment in `TestHandleAuthCompletedGet` (`src/authserver/internal/handlers/handler_auth_completed_test.go:1669`) claiming `"pwd otp"` where the ceremony's `AuthMethods` is `"pwd"`.
  - Four single-test gap closures (decision 4, killing all 6 behavioral surviving mutants in the slice-12 `go-mutesting` baseline):
    - `TestTokenDPoP_AnUnparseableFormIsRefusedInvalidRequest` (`src/authserver/internal/handlers/handler_token_dpop_test.go`, added): covers the uncovered `ParseForm` failure path under a `DPoP` header (`handler_token.go:62-64`, killing 2 surviving mutants and raising `HandleTokenPost` statement coverage from `94.9%` to `100.0%`).
    - `TestTokenDPoPNonce_MarksEveryDPoPAnswerNoStore` (`src/authserver/internal/handlers/handler_token_dpop_test.go`, added): drives `TokenDPoPNonce` over a bare `429` handler that sets no cache headers itself so RFC 9449 s.8.2 `Cache-Control: no-store` and `Pragma: no-cache` on `token_dpop.go:62-63` (2 surviving mutants) are pinned directly.
    - `TestHandleAuthorizeGet_TheRefusalPageHonoursUILocalesFromAParkedRequest` (`src/authserver/internal/handlers/handler_authorize_post_test.go`, added): verifies GET refusal pages honor `ui_locales` carried in a parked request (`handler_authorize.go:64`, 1 surviving mutant).
    - `TestAuthorize_APageRefusalOnceTheClientIsKnownKeepsItsBrand` (`src/authserver/internal/handlers/handler_authorize_brand_test.go`, added): verifies GET and POST authorize refusal pages use the client's brand once known and the default brand before (`handler_authorize.go:157`, 1 surviving mutant).
- **Open gaps left recorded:**
  - Every function in `client_authentication.go`, `client_error_responder.go`, `handler_auth_completed.go`, `handler_authorize.go`, `handler_authorize_post.go`, `handler_consent.go`, `handler_token.go`, `handler_token_authorization_code.go`, `handler_token_client_credentials.go`, `handler_token_password.go`, and `handler_token_refresh_token.go` is at `100.0%` statement coverage. Remaining uncovered lines are defensive/unreachable guards in `authorization_response.go` (`writeAuthorizationResponse` `91.7%`, `writeQueryRedirect` `83.3%`, `parsedFormPost.template` `90.0%`, `newFormPostPage` `75.0%`) and `token_dpop.go` (`TokenProofs.now` `66.7%` default `time.Now()`, `checkTokenProof` `90.0%` unexpected-error default arm, `recordTokenProof` `92.3%` unreachable `!ok` on an already-accepted nonce).
- **Uncovered statements from removals:** none — all 3 merges were proven duplicates at `3ed03a7cf`, and `src/authserver/internal/handlers` statement coverage rose from `94.9%` to `95.0%` (`HandleTokenPost` `94.9%` -> `100.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - `go-mutesting` baseline covered 8 slice-12 handler files (184 mutants: 150 caught, 16 did not build, 18 surviving). All 6 behavioral surviving mutants are now killed by the 4 added tests above. The remaining 12 surviving mutants are non-actionable: 5 arithmetic/shift mutations on `r.ParseMultipartForm(32 << 20)` (`handler_authorize.go:123`), 1 equivalent `errors.As` check already matched at line 285 (`handler_token.go:345`), 1 unreachable defensive expiry-lookup error (`token_dpop.go:124`), and 5 operational `slog.WarnContext`/`slog.DebugContext` log calls (`handler_token_password.go:40,54`, `handler_token_refresh_token.go:122`, `token_dpop.go:92,127`).
  - Slice-12 handler files hold no cross-tier baseline mutation lines (`M1`–`M15`). `handler_token_dpop_replay_sqlite_test.go` has `ci_failure_runs=2` (both product-bug runs) and all 6 SQLite DPoP replay tests were kept intact (decision 3).
  - Verified unit overlap: slice-12 unit tests cover authorization/token parameter syntax and bounds, RFC 9207 `iss`, RFC 9449 DPoP nonces/replay/refresh binding, RFC 9700 s.4.11.2 deferral/redirect-blocked gates, POST parking, consent exact-key parsing, completion session-bind/rotation/keep-signed-in, and token grant/replay/audit/metrics/refusal contracts; real HTTP routing, cookies, and multi-engine DB persistence stay with `#1056` and `#1057`, which decide any overlap removal on their own per-behavior evidence.
  - Zero slice-12 tests take `>= 1 s` under CI or local `-race` (slowest is `< 0.6 s`), so slice 12 leaves no slow-test candidates for slice 22.

##### `slice-13` — Auth server handlers: logout, revocation, introspect, client registration, discovery, and rest (`handlers/`)

- **Counts:** 45 files -> 45 files (41 declare tests; 4 shared helper files declare 0 tests: `config_values_test.go`, `data_cipher_test.go`, `revocation_stubs_test.go`, `session_settings_test.go`); 248 slice-13 top-level tests -> 244 (`237` kept, `7` merged, `0` removed, `4` rewritten, `3` added).
- **Merges (7 proven duplicates at `d24d27052`, decision 3):**
  - `src/authserver/internal/handlers/handler_profile_picture_test.go` (1): `TestHandleProfilePictureGet_EmptySubject` -> `TestHandleProfilePictureGet_RefusedBeforeAnyQuery` (`context_propagation_test.go`).
  - `src/authserver/internal/handlers/handler_brand_stylesheet_test.go` (1): `TestHandleBrandStylesheetGet_ABrandNobodyChangedDeclaresNothing` -> `TestHandleBrandStylesheetGet_BlueberryDeclaresNoColors` (`handler_brand_stylesheet_test.go`).
  - `src/authserver/internal/handlers/handler_revoke_test.go` (1) and `handler_revoke_administrative_test.go` (4): `TestHandleRevokePost_RefusesAnotherClientsAccessTokenWithoutAGrant`, `TestHandleRevokePost_RefusesAnotherClientDuringAdministrativeAuthorityRefusal`, `TestHandleRevokePost_RefusesAnotherClientForClientCredentialsTokenDuringPermissionRefusal`, `TestHandleRevokePost_RefusesAnotherClientWhenUserLostNonAdministrativePermission`, and `TestHandleRevokePost_RefusesAnotherClientForClientCredentialsTokenWhenNonAdminPermissionLost` -> `TestHandleRevokePost_RefusesAnotherClientsToken` (`handler_revoke_test.go`), because `revokeAccessToken` checks `ownerID != client.ID` before liveness or scope/permission reads.
- **Rewrites, gap closures, and #872 clock fix (decisions 4 and 6):**
  - `TestHandleLogoutPost_ParksConfirmedHintAndRedirectsToGet` (`src/authserver/internal/handlers/handler_logout_parking_test.go`, rewritten, decision 6 rule 3 / `#872`): replaced the strict wall-clock lower bound `!Before(before.Add(parkedrequest.Lifetime))` with a symmetric 1-minute tolerance around `before`/`after` (matching `handler_authorize_post_test.go` and `parkedrequest_test.go`), because `parkedrequest.Park` is a package-level function reading `time.Now().UTC()`.
  - `TestHandleRevokePost_RefusesAnotherClientsToken` (`src/authserver/internal/handlers/handler_revoke_test.go`, rewritten): removed 8 verbatim duplicate table rows left after `#949` moved foreign-client ownership ahead of state reads, keeping all 5 distinct token shapes (password-grant refresh, code-descended refresh, grant access, client-credentials access, and implicit access).
  - `TestHandleRevokePost_RevokesGrantlessTokensWhenIssuingFlowDisabled` (`src/authserver/internal/handlers/handler_revoke_flow_test.go`, rewritten): removed the verbatim duplicate foreign-client subtest `"disabled client's token presented by another enabled client meets 400 invalid_grant with nothing revoked"` and retained its `AssertNotCalled(RecordAccessTokenRevoked)` check on the surviving sibling subtest.
  - `TestHandleUserInfoGetPost` (`src/authserver/internal/handlers/handler_userinfo_test.go`, rewritten): replaced `personname.FullName(...)` expected values in two subtests with independent literals `"Test Middle User"` and `"Test User"`.
  - Three single-test gap closures (decision 4):
    - `TestHandleIntrospectOtherMethods_Answers405WithAllowPostAndNoStore` (`src/authserver/internal/handlers/handler_introspect_test.go`, added): covers `HandleIntrospectOtherMethods` (`handler_introspect.go:365-372`, raising coverage from `0.0%` to `100.0%`, pinning RFC 7662 s.4 405, `Allow: POST`, `Cache-Control: no-store`, `Pragma: no-cache`, and empty body).
    - `TestHandleLogoutPost_LiveSessionRunsBackchannelDeliveryUnderRowLock` (`src/authserver/internal/handlers/handler_logout_test.go`, added): covers `endLiveUserSession` (`handler_logout.go:1166-1195`, raising `deleteWholeUserSession` from `92.9%` to `100.0%` and `endLiveUserSession` from `0.0%` to `85.0%`), verifying row-lock acquisition inside `RunInTransaction`, post-commit back-channel delivery recorded in the shared ordered `events` slice (`"commit", "audit-delete", "send"`), zero deliveries when `DeleteUserSession` fails inside the transaction, already-gone session no-op, and pre-transaction user-lookup 500.
    - `TestHandleDynamicClientRegistrationPost_RefusesUnsupportedAuthMethodMarkupNameAndMissingRedirectURIs` (`src/authserver/internal/handlers/handler_dynamic_client_registration_test.go`, added): covers the 3 uncovered untrusted-input refusal branches in `validateDCRRequest` (`86.7%` -> `100.0%`) and `validateDCRRedirectURIs` (`75.0%` -> `100.0%`).
- **Open gaps left recorded:**
  - Remaining uncovered statements in slice-13 files are minor DB-error/render-error/defensive branches: `handler_certs.go` (`HandleCertsGet` `90.2%`), `handler_client_logo.go` (`HandleClientLogoGet` `94.7%` — logo-fetch DB error), `handler_profile_picture.go` (`HandleProfilePictureGet` `91.7%` — picture-fetch DB error), `handler_dynamic_client_registration.go` (`HandleDynamicClientRegistrationPost` `95.8%`, `keptDCRDocumentURI` `91.7%`, `writeDCRError` `85.7%`), `handler_introspect.go` (`serve` `95.7%`, `tokenAudiences` `87.5%`), `handler_revoke.go` (`serve` `95.3%`, `revokeRefreshToken` `87.5%`), `handler_legal_acceptance.go` (`answerLegalAcceptance` `83.3%`), `handler_legal_document.go` (`HandleLegalDocumentGet` `89.8%`), and `handler_logout.go` (`hintState.String` `0.0%` debug stringer, `endLiveUserSession` `85.0%` lock/delivery error arms, plus render/parse error branches in `HandleLogoutGet`/`HandleLogoutPost`/`doLogout`). `password_challenge.go` (`RequirePasswordChallenge`) shows `0.0%` under `handlers` alone because it is exercised from `internal/server/routes_turnstile_test.go`.
- **Uncovered statements from removals:** none — all 7 merges were proven duplicates at `d24d27052`, and `src/authserver/internal/handlers` statement coverage rose from `95.0%` to `96.2%`.
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-13 handler files hold no `go-mutesting` baseline targets and `0` CI failure runs. Cross-tier baseline mutation line `M12` (`handler_well_known_oidc_config.go`, `CodeChallengeMethodsSupported`) and its sole unit-tier witness `TestHandleWellKnownOIDCConfigGet` remain intact.
  - Verified unit overlap: slice-13 unit tests cover RFC 7662 introspection (claims, DPoP `cnf.jkt`, resource-list gating, refresh liveness, 405 non-POST, 500 faults), RFC 7009 revocation (foreign-client ownership before state reads, per-owner refusal audit bounding, grant/JTI revocation, 503 faults), RFC 7591 DCR (URI/syntax/bounds/backchannel/post-logout/document-URL rules, transactional atomicity), OIDC discovery and JWKS, brand assets/stylesheets/safe-mode, public settings leak allowlists, userinfo scope/claim mapping, legal document rendering, and RP-initiated logout (hint classification, parking, browser-session liveness, back-channel delivery); real routing, HTTP cookies, and multi-engine DB persistence stay with `#1056` and `#1057`, which decide any overlap removal on their own per-behavior evidence.
  - One slice-13 file holds a test taking `>= 1 s` under CI and local `-race` and is left to slice 22 (decision 7): `handler_legal_document_statement_count_sqlite_test.go` (`TestHandleLegalDocumentGet_StatementCountDoesNotGrowWithDocumentsOrVersions`, `5.31 s` CI race / `2.56 s` local race, due to seeding two migrated SQLite databases with ~99 KB markdown padding per version across 20 versions).

##### `slice-14` — Auth server API handlers: account API, users, groups, permissions, sessions, and grants (`apihandlers/`)

- **Counts:** 56 files -> 56 files (55 declare tests; 1 shared helper file declares 0 tests: `last_administrator_harness_test.go`); 382 slice-14 top-level tests -> 378 (`363` kept, `5` merged, `0` removed, `14` rewritten, `1` added).
- **Merges (5 proven duplicates at `5eaa0da4e`, decision 3):**
  - `src/authserver/internal/handlers/apihandlers/handler_api_account_profile_picture_test.go` (4): `TestHandleAccountProfilePictureGet_NoToken`, `TestHandleAccountProfilePictureGet_EmptySub`, `TestHandleAccountProfilePicturePost_NoToken`, and `TestHandleAccountProfilePictureDelete_NoToken` -> `TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault` (`handler_api_account_caller_test.go`), which already invokes all three handlers with no validated token and an empty subject under the same `assertWiringFault` helper and strict mocks. Removed the unused `logtest` import from `handler_api_account_profile_picture_test.go`.
  - `src/authserver/internal/handlers/apihandlers/handler_api_account_logout_test.go` (1): `TestHandleAccountLogoutRequestPost_AMissingSessionIsStill401` -> `TestHandleAccountLogoutRequestPost_Every401CarriesBothChallenges` (`a sid naming no session`, `handler_api_account_logout_test.go`), which uses the same strict mock (forbidding `UserSessionLoadClients`), calls `requireRefused` (401 `INVALID_SESSION` + empty slog capture), and also verifies both Bearer and DPoP `WWW-Authenticate` challenges.
- **Rewrites, gap closure, and `#872` clock fixes (decisions 4 and 6):**
  - `TestAccountHandlers_ACallerWithoutATokenOrSubjectIsAWiringFault` (`src/authserver/internal/handlers/apihandlers/handler_api_account_caller_test.go`, rewritten, decision 4): expanded the account-API handler table from 19 to all 26 `/api/v1/account` handlers in `routes.go`, closing the auth wiring-fault gap on the 7 newer handlers (`HandleAccountConnectedClientsGet`, `HandleAccountConnectedClientDelete`, `HandleAccountDeletionPost`, `HandleAccountExportGet`, `HandleAccountLegalDocumentAcceptancesGet`, `HandleAccountRecoveryCodesGet`, `HandleAccountRecoveryCodesPost`).
  - `TestHandleUserConsentDelete_A404TellsNobody` (`src/authserver/internal/handlers/apihandlers/handler_api_user_consents_test.go`, rewritten, decision 4): replaced `adminConsentDeleteRaced` (whose stubbed client lacked `BackchannelLogoutURI`, so `DisconnectClientTx` collected zero deliveries regardless) with a client carrying `BackchannelLogoutURI` and `GetUserByID` (matching `TestHandleAccountConsentDelete_A404TellsNobody`), and added `auditLogger.AssertNotCalled`.
  - One single-test gap closure (decision 4):
    - `TestOpenEmailVerificationCode_RefusesEmptyAndMalformedPendingPayloads` (`src/authserver/internal/handlers/apihandlers/email_verification_code_test.go`, added): covers bare codes, sealed pending round-trips, empty plaintext, and all four malformed `pending:` shapes (bare prefix, missing newline, empty address, empty code), raising `openEmailVerificationCode` coverage from `88.9%` to `100.0%`.
  - Twelve `#872` wall-clock bound fixes under decision 6 rule 3 (1-minute wall-clock slack on route-table handler functions reading `time.Now().UTC()` or serializing `exportedAt` to RFC3339):
    - `TestHandleAccountEmailPendingDelete_CancelsActivePendingChange` (`handler_api_account_email_pending_test.go`): widened `capturedLapsedBefore` bounds around `before/after.Add(-24*time.Hour)` by 1 minute each way.
    - `TestHandleAccountEmailPut_StoresPendingChangeAndMailsSealedCode` (`handler_api_account_email_test.go`): moved `priorIssuedAt` to `before.Add(-2*time.Minute)` (still inside the 5-minute cooldown) and widened `storedIssuedAt` bounds around `before`/`after` by 1 minute each way while keeping `storedIssuedAt.After(priorIssuedAt)`.
    - `TestHandleAccountEmailVerificationSendPost_ClaimsTheCodeInOneConditionalWrite` (`handler_api_account_email_verification_test.go`): widened `assert.WithinRange` on `issuedAt` by 1 minute around `before`/`after` while keeping the exact `issuedAt.Add(-5*time.Minute) == issuedNotAfter` check.
    - `TestHandleAccountEmailVerificationSendPost_TheCooldownIsTheAccounts`, `TestHandleAccountEmailVerificationSendPost_ALostClaimSendsNothing`, and `TestHandleAccountEmailVerificationSendPost_PendingEmailChange` (`handler_api_account_email_verification_test.go`): added 60-second wall-clock slack in `assertWaitLeft` and shifted the two 4-minute-old cooldown fixtures to 2 minutes old (180 s left) so a 1-minute step in either direction stays inside cooldown and bounds.
    - `TestHandleAccountExportGet_AnswersTheCallersOwnDocumentAsAFileToSave`, `TestHandleAccountExportGet_GzipWhenTheCallerAcceptsIt`, `TestHandleUserExportGet_AnswersTheDocumentAsAFileToSave`, `TestHandleUserExportGet_GzipWhenTheCallerAcceptsIt`, and `TestHandleUserExportGet_AWriterWithNoDeadlineStillAnswers` (`handler_api_account_export_test.go`, `handler_api_user_export_test.go`): widened `assertTheFixtureDocument`'s RFC3339 `exportedAt` bounds by 1 minute each way and captured `before`/`after` around `ServeHTTP` in `AWriterWithNoDeadlineStillAnswers`.
    - `TestHandleUserCreatePost_InsertsTheUserHoldingItsResetCode` (`handler_api_users_crud_test.go`): widened `ForgotPasswordCodeIssuedAt` bounds around `before`/`after` by 1 minute each way.
    - Traced and left untouched per decision 6: `TestHandleUserExportGet_LiftsTheWriteDeadlineToFiveMinutes` and `TestHandleAccountExportGet_LiftsTheWriteDeadlineToFiveMinutes` (`extendWriteDeadline` uses `time.Now().Add(timeout)`, preserving Go's monotonic clock reading), and `handler_api_account_otp_test.go:670` (already uses `assert.WithinDuration(..., time.Minute)`).
- **Open gaps left recorded:**
  - Slice-14 product endpoints with `0.0%` or partial unit-tier coverage are primarily covered at the integration and data tiers (left uncovered in unit tests rather than duplicating integration suites): `HandleAccountConnectedClientsGet`/`HandleAccountConnectedClientDelete` (`api_account_connected_clients_test.go`, `backchannel_logout_disconnect_test.go`, `tests/data/disconnect_current_read_test.go`; now covered for wiring-fault checks via `handler_api_account_caller_test.go`), `HandleAccountConsentsGet` (`api_account_consents_test.go`), `HandleGroupAttributesGet`/`HandleGroupAttributeGet` (`api_groups_attributes_test.go`), `HandleGroupMembersGet` (`api_group_members_test.go`), `HandleGroupsSearchGet` (`api_groups_search_annotated_test.go`), `HandlePermissionUsersGet` (`api_permission_users_test.go`), `HandleUserPermissionsGet` (`api_users_permissions_test.go`, `api_granular_scopes_test.go`), `HandleUserAttributesGet`/`HandleUserAttributeGet` (`api_users_attributes_test.go`), `HandlePhoneCountriesGet` (`api_granular_scopes_test.go`), and `handler_api_sessions.go` (`HandleSessionLoadPost`/`Create`/`Update`/`Touch`/`Delete`, browser-session store API). Remaining uncovered statements in tested slice-14 handlers are thin DB-error forwarding, JSON decode, and path-parameter validation arms.
- **Uncovered statements from removals:** none — all 5 merges were proven duplicates at `5eaa0da4e`; block-by-block coverage comparison across `src/authserver/internal/handlers/apihandlers` shows `0` lost blocks and `11` gained blocks (overall package coverage rose from `76.1%` to `76.2%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-14 files hold no `go-mutesting` baseline targets, no cross-tier `M1`–`M15` lines, and `0` CI failure runs.
  - Verified unit overlap vs uncovered paths: slice-14 unit tests cover administrative policy ceilings (grant, membership, permission-description, and last-administrator locks), transactional grant/permission/group list saves with optimistic-concurrency `loaded*Ids` checks and deadlock retry, narrow user column-group saves, self-service email change/pending/verification sealing and races, OTP enrollment/enable/disable CAS and typed-digit normalization, account deletion order/rechecks/back-channel logout, account/admin user data export assembly/gzip/secret stripping, and localized API refusals. The read and session endpoints listed in the open-gaps bullet above (`HandleAccountConnectedClients*`, `HandleAccountConsentsGet`, `HandleGroup{Attributes,Members,Search}*`, `HandlePermissionUsersGet`, `HandleUser{Permissions,Attributes}*`, `HandlePhoneCountriesGet`, `handler_api_sessions.go`), plus route/middleware wiring, real SQL queries, and multi-engine transactions, stay with `#1056` (which decides any consolidation of overlapping `api_account_*`, `api_users_*`, `api_groups_*`, and `api_grant_ceiling_test.go` tests on its own per-behavior evidence).
  - One slice-14 test takes `>= 1 s` under CI `-race` and is left to slice 22 (decision 7): `TestHandleAccountPasswordPut_TellsTheUserAfterTheResponse` in `handler_api_account_password_notice_test.go` (`1.31 s` CI race; file total `1.67 s` CI race / `0.72 s` local race, due to repeated bcrypt hashing across recipient/language subtests).

##### `slice-15` — Auth server API handlers: clients, resources, settings, brand, keys, audit, legal documents, and rest (`apihandlers/`)

- **Counts:** 62 files -> 62 files (60 declare tests; 2 shared helper files declare 0 tests: `config_values_test.go`, `data_cipher_test.go`); 464 slice-15 top-level tests -> 464 (`459` kept, `2` merged, `0` removed, `3` rewritten, `2` added).
- **Merges (2 proven duplicates/consolidations at `83e7ffddd`, decision 3):**
  - `src/authserver/internal/handlers/apihandlers/handler_api_brands_test.go` (2): `TestBrandCreate_TheUploadedFontWithoutARegularFileIsRefused` -> `TestBrandCreate_SlotRefusals` (`the uploaded font without a font file`, `handler_api_brand_slots_test.go`), which sends the identical `validBrandBody()` with `font: "uploaded"` and asserts `400 handler.brand.uploaded_font_regular_required` with zero `CreateBrand` calls; and `TestBrandUpdate_TheUploadedFontWithoutARegularFileIsRefused` -> `TestBrandUpdate_SlotRefusals` (`handler_api_brand_slots_test.go`), whose `"no font file"` subtest duplicated `the uploaded font without a font file` and whose `"a bold file alone"` precedence case was folded into `brandSlotRefusals` so both create and update slot-refusal tables own every `validateBrandSlotCombinations` rule.
- **Rewrites, gap closures, and `#872` clock fixes (decisions 4 and 6):**
  - `TestBrandCreate_SlotRefusals` and `TestBrandUpdate_SlotRefusals` (`src/authserver/internal/handlers/apihandlers/handler_api_brand_slots_test.go`, rewritten, decisions 3 and 4): added `"the uploaded font with a bold file alone"` to `brandSlotRefusals` when absorbing the two standalone uploaded-font tests, covering the `uploaded_font_regular_required` over `bold_font_regular_required` precedence check on both create and update.
  - Two single-test authentication/authorization gap closures (decision 4):
    - `TestClientAdministrativeScopesPut_EveryCallerBelowManageIsRefused` (`src/authserver/internal/handlers/apihandlers/handler_api_client_administrative_scopes_test.go`, added): tests `HandleClientAdministrativeScopesPut` refusing `authserver:manage-clients`, combined granular scopes, and unauthenticated requests (both switching on and off) with `403 MANAGE_SCOPE_REQUIRED`, `WWW-Authenticate` challenge, zero writes, and one target-ceiling `administrator_change_refused` audit entry; raises `allowanceCeilingAllows` statement coverage from `50.0%` to `100.0%`.
    - `TestHandleClientIntrospectionResourcesPut_GranularCallerAddingAuthServerIsRefused` (`src/authserver/internal/handlers/apihandlers/handler_api_client_introspection_resources_test.go`, added): tests `HandleClientIntrospectionResourcesPut` refusing a granular caller adding the `authserver` resource under the grant ceiling (`403 MANAGE_SCOPE_REQUIRED`, `resource_ids` audited, zero writes) while letting an already-expected `authserver` entry pass the grant ceiling to the target ceiling; raises `introspectionResourceCeilingAllows` coverage from `72.7%` to `100.0%` and `refuseAdministratorChange` from `94.1%` to `100.0%`.
  - One `#872` wall-clock bound fix under decision 6 rule 3:
    - `TestLegalDocumentPublish_FreezesTheDraftAsTheNextVersion` (`src/authserver/internal/handlers/apihandlers/handler_api_legal_documents_test.go`, rewritten): `HandleLegalDocumentPublishPost` is a route-table handler stamping `PublishedAt` with `time.Now().UTC()`; captured `before` and `after` around `serveLegal(...)` and replaced the strict `before.Truncate(time.Second)` lower bound with a 1-minute tolerance on both sides (`before.Add(-time.Minute)` and `after.Add(time.Minute)`).
    - Traced and left untouched: all other `time.Now()` uses across slice-15 files are fixture timestamps (`audit_address_digest_test.go`, `handler_api_legal_document_apps_test.go`, `handler_api_legal_documents_test.go`) or a current-year body-absence check (`handler_api_settings_email_test_email_test.go:111`), not wall-clock bounds.
- **Open gaps left recorded:**
  - Slice-15 product endpoints with `0.0%` or partial unit-tier coverage are primarily exercised by integration suites (recorded here rather than duplicating integration suites): `HandleAuditEventTypesGet` (`api_audit_event_types_test.go`), `HandleClientBrandPut` (`34.7%` unit; `api_clients_brand_test.go`, `client_brand_*_test.go`), `HandleClientIntrospectionResourcesGet` (`api_client_introspection_resources_test.go`), `HandleClientPermissionsGet` (`api_clients_permissions_test.go`), `HandleResourcesGet`/`HandleResourceGet`/`HandleResourceDelete` (`api_resources_*_test.go`, `api_granular_scopes_test.go`), `HandleSettingsAuditLogsGet`/`HandleSettingsEmailGet`/`HandleSettingsTokensGet` (`api_settings_*_test.go`, `api_granular_scopes_test.go`), and `HandleSettingsKeyDelete` (`64.0%` unit; `api_settings_keys_test.go`). Remaining uncovered statements in tested slice-15 handlers are thin DB-error forwarding, JSON decode, and path-parameter validation arms.
- **Uncovered statements from removals:** none — both merges were proven duplicates/consolidations at `83e7ffddd`; block-by-block coverage comparison across `src/authserver/internal/handlers/apihandlers` shows `0` lost blocks and `7` gained blocks (overall package statement coverage rose from `76.2%` to `76.3%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-15 files hold no `go-mutesting` baseline targets, no cross-tier `M1`–`M15` lines, and `0` CI failure runs.
  - Verified unit overlap vs uncovered paths: slice-15 unit tests cover administrative policy ceilings (target, client target, client credentials, brand content, settings, allowance, and introspection-resource ceilings, plus DPoP challenge scheme selection), locked settings-section saves and deadlock-retry semantics, client identifier rename/revocation and authentication-mode invariants, client URI list saves (`replaceSet`/`sameSet`/optimistic concurrency/RFC 3986 validation/save-back rules), brand assets/slots/palette/footer/custom-CSS validation and audit redaction, email template editing/preview/test-send localization, legal document lifecycle/apps/acceptances/N+1 SQLite statement counts, NIST password enforcement, and bilingual API refusal localization. The endpoints listed in the open-gaps bullet above (`HandleAuditEventTypesGet`, `HandleClientBrandPut`, `HandleClientIntrospectionResourcesGet`, `HandleClientPermissionsGet`, `HandleResources*`, `HandleSettings{AuditLogs,Email,Tokens}Get`, `HandleSettingsKeyDelete`), plus real routing, middleware, and multi-engine persistence, stay with `#1056` (which decides any consolidation of overlapping `api_brands_*`, `api_clients_*`, `api_settings_*`, `api_client_target_ceiling_test.go`, `api_brand_content_ceiling_test.go`, and `api_email_template_preview_test.go` tests on its own per-behavior evidence).
  - Four slice-15 tests take `>= 1 s` under CI and local `-race` and are left to slice 22 (decision 7): `TestBrandAssetPost_StoresEachKindUnattachedAndAnswersItsURL` in `handler_api_brand_assets_test.go` (`5.45 s` CI race; file total `6.89 s` CI / `1.89 s` local), `TestHandleLegalDocumentsGet_StatementCountDoesNotGrowWithDocumentsOrVersions` in `handler_api_legal_documents_statement_count_sqlite_test.go` (`3.50 s` CI race; file total `3.83 s` CI / `2.58 s` local), `TestHandleSettingsKeysRotatePost_InternalError` in `handler_api_settings_keys_test.go` (`1.64 s` CI race; file total `5.68 s` CI / `2.04 s` local), and `TestSettingsKeysRefusals_AreInTheRequestsLanguage` in `refusal_language_settings_test.go` (`3.68 s` CI race; file total `3.83 s` CI / `1.22 s` local).

##### `slice-16` — Auth server account pages, drawn pages, and emails (`accounthandlers`, `render`, `email*`, `legal*`, `brandasset`, `customcss`, `imageupload`)

- **Counts:** 84 files -> 84 files (77 declare tests; 7 shared helper files declare 0 tests: `emaildelivery/data_cipher_test.go`, `emaildelivery/smtp_fake_test.go`, `accounthandlers/config_values_test.go`, `accounthandlers/data_cipher_test.go`, `accounthandlers/legal_documents_fakes_test.go`, `accounthandlers/link_marker_helpers_test.go`, `accounthandlers/revocation_stubs_test.go`); 480 slice-16 top-level tests -> 480 (`473` kept, `2` merged, `0` removed, `5` rewritten, `2` added).
- **Merges (2 proven duplicates at `06938b42a`, decision 3):**
  - `src/authserver/internal/render/http_helper_test.go` (1): `TestNotFound_RenderFailureAnswers500` -> `TestNotFound_RenderFailureStillLogsOnce` (`src/authserver/internal/render/http_helper_logging_test.go`), which constructs the identical `MapFS` fixture (`layouts/no_menu_layout.html` + `error.html`, missing `not_found.html`), serves `NotFound` through `requestid.Middleware`, and strictly subsumes the `500` status and `"Error:"` body assertions while also asserting `request_id` correlation and the single `ERROR` log record.
  - `src/authserver/internal/render/http_helper_logging_test.go` (1): `TestJSONError_ReadsAWrappedErrorDetailsWWWAuthenticate` -> `TestJSONError_CarriesTheBasicChallengeThrough` (`src/authserver/internal/render/http_helper_logging_test.go`), which exercises the identical wrapped `401` `*oauth.ErrorDetail` + `WWW-Authenticate` branch in `JSONError` while also asserting the JSON body and empty logs.
- **Rewrites, gap closures, and `#872` clock fixes (decisions 4 and 6):**
  - Two single-test authentication/security gap closures (decision 4):
    - `TestHandleResetPasswordPost_CarriesOnTheSignInTheLinkNamed` (`src/authserver/internal/handlers/accounthandlers/handler_account_continues_sign_in_test.go`, added): tests `HandleResetPasswordPost` carrying on a held sign-in via `carryOnReset` with the post-revocation `AuthStateGeneration` (`result.NewGeneration`, not the stale generation from `replaced`), auditing `EventAuthSuccessPwd`, clearing the link marker, and refusing to carry on when the locked account row is disabled (`!replaced.Enabled`); raises `carryOnReset` coverage from `83.3%` to `100.0%`.
    - `TestRequireChallenge_EnforcesTurnstileFromPostBodyOnly` (`src/authserver/internal/handlers/accounthandlers/handler_account_register_legal_documents_test.go`, added): tests `RequireRegistrationChallenge`, `RequireForgotPasswordChallenge`, and `requireChallenge` passing through when Turnstile is off or non-refusing (`Passed`, `Unavailable`, `Misconfigured`), reading `turnstile.ResponseField` exclusively from `r.PostFormValue` (ignoring query-string tokens), and redrawing `/forgot_password.html` with the typed email and `turnstileSiteKey` on refusal; raises `RequireForgotPasswordChallenge` (`0.0%`), `RequireRegistrationChallenge`, and `requireChallenge` (`63.6%`) to `100.0%` and overall `accounthandlers` statement coverage from `88.1%` to `88.8%`.
  - Five `#872` wall-clock bound fixes under decision 6 rule 3 (package-level functions and route-table handlers stamping `time.Now().UTC()` with no struct clock field):
    - `TestRecordAcceptances_WritesEachVersionNotYetAccepted` (`src/authserver/internal/legaldocuments/acceptance_test.go`, rewritten): captured `after := time.Now().UTC()` and replaced the strict `before` lower bound with `[before.Add(-time.Minute), after.Add(time.Minute)]`.
    - `TestSaveAndGetLinkMarker` and `TestSaveLinkMarkerRefreshesTheSameContinuation` (`src/authserver/internal/emaillinks/link_marker_test.go`, rewritten): captured `after` where absent and widened strict `before/after + linkMarkerLifetime` bounds to `[before+linkMarkerLifetime-time.Minute, after+linkMarkerLifetime+time.Minute]`.
    - `TestHandleRegisterPost_WithVerificationADeadRowIsReplacedWithAFreshLink` (`src/authserver/internal/handlers/accounthandlers/handler_account_register_replacement_test.go`, rewritten): captured `after` after `h.jobs.runAll(...)` and required `issuedAt` within `[before.Add(-time.Minute), after.Add(time.Minute)]`.
    - `TestHandleForgotPasswordPost` (`Success path, email is sent`, `src/authserver/internal/handlers/accounthandlers/handler_forgot_password_test.go`, rewritten): captured `after` after `jobs.runAll(...)` and replaced `before.Add(-time.Second)` with `[before.Add(-time.Minute), after.Add(time.Minute)]`.
    - Traced and left untouched: all other `time.Now()` / `time.Since()` uses in slice-16 files are monotonic elapsed-duration checks (`emaildelivery/smtp_deadline_test.go`, `emaildelivery/starttls_if_available_test.go`, `emaildelivery/email_sender_test.go`) or static fixture timestamps (`emaillinks/link_marker_test.go`, `accounthandlers/*`), not wall-clock bounds.
- **Open gaps left recorded:**
  - `emaillinks/activation_lifetime.go` (`PreRegistrationDeadBefore`, `IsPreRegistrationDead`, `0.0%` in unit tier) is already exercised against real SQLite/DB sweeps in `src/authserver/tests/data/pre_registration_test.go` (`#1055`).
  - `render/asset_fingerprint.go:NewAssetURLs` (`0.0%` in unit tier) is a thin wiring wrapper over `assetFingerprints` (covered in `asset_fingerprint_test.go`); remaining uncovered statements in `customcss` (scientific-notation CSS tokenizer edge cases), `emaildelivery` (rare write/boundary faults), `emailtemplate` (debug `Dump`/`Kind` helpers), `imageupload` (corrupt animation frames), `legalmarkdown`, `accounthandlers`, and `render` are thin error-forwarding or non-security edge branches.
- **Uncovered statements from removals:** none — both merges in `src/authserver/internal/render` were proven duplicates at `06938b42a`; block-by-block coverage comparison across `src/authserver/internal/render` shows `0` lost blocks (`94.4%` unchanged), and `src/authserver/internal/handlers/accounthandlers` rose from `88.1%` to `88.8%`.
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-16 files hold no `go-mutesting` baseline targets and no cross-tier `M1`–`M15` lines. Two files have historical CI failures that caught real product bugs: `emaildelivery/smtp_deadline_test.go` (`2` CI runs, `1` product bug: `TestSendEmail_ACancelledCallerEndsTheSend`, `TestSendEmail_AStalledWriteEndsAtTheCommandLimit`) and `handlers/accounthandlers/handler_account_activate_sqlite_test.go` (`3` CI runs, `3` product bugs: `TestHandleActivateGet_ExpiredLink_OnSQLite`, `TestHandleActivatePost_OnSQLite`).
  - Verified unit overlap: slice-16 unit tests cover account registration/activation/forgot-password/reset-password ceremony continuation, link-marker single-use and session interleaving, Turnstile POST-body enforcement, SMTP encryption/AUTH/deadline/redaction/multipart plain-text rules, all 19 built-in emails across all built-in languages and RTL bidi isolation, page/email branding/safe-mode/footer rendering, legal document acceptance/owed/in-effect queries (with SQLite N+1 statement-count guards), custom CSS safety, and brand asset/image upload validation. `emaillinks/activation_lifetime.go`, end-to-end wiring, real middleware/sessions, and multi-engine persistence stay with `#1055`, `#1056`, and `#1057`, which decide any overlap removal on their own per-behavior evidence.
  - Nineteen slice-16 files reach `>= 1.00 s` under CI or local `-race` and are left to slice 22 (decision 7), led by `emaildelivery/smtp_deadline_test.go` (`TestSendEmail_ASlowButSteadyBodyIsNotCutByTheCommandLimit` `17.83 s` CI race; file `23.04 s` CI / `13.37 s` local), `legaldocuments/statement_count_sqlite_test.go` (`TestOwed_StatementCountDoesNotGrowWithDocumentsOrVersions` `5.00 s` CI race; file `6.58 s` CI / `4.38 s` local), `accounthandlers/handler_account_activate_sqlite_test.go` (`TestHandleActivateGet_ExpiredLink_OnSQLite` `4.80 s` CI race; file `4.98 s` CI / `2.59 s` local), `emaildelivery/plain_text_test.go` (`TestSendEmail_EveryBuiltInEmailIsSentWithItsText` `2.96 s` CI race; file `4.25 s` CI / `2.83 s` local), `render/email_guard_test.go` (`3.46 s` CI / `1.18 s` local), `render/arabic_test.go` (`2.98 s` CI / `1.50 s` local), `render/email_direction_test.go` (`2.75 s` CI / `0.81 s` local), `render/values_direction_test.go` (`2.45 s` CI / `0.86 s` local), `imageupload/brand_kinds_test.go` (`2.41 s` CI / `1.02 s` local), `accounthandlers/handler_account_activate_test.go` (`2.35 s` CI / `0.72 s` local), `emailtemplate/builtin_test.go` (`2.33 s` CI / `1.41 s` local), `render/email_button_test.go` (`1.85 s` CI / `0.67 s` local), `brandasset/brandasset_test.go` (`1.77 s` CI / `1.01 s` local), `emaildelivery/starttls_if_available_test.go` (`1.60 s` CI / `1.52 s` local), `imageupload/imageupload_test.go` (`1.50 s` CI / `0.50 s` local), `emaildelivery/send_failure_test.go` (`1.45 s` CI / `1.44 s` local), `render/korean_test.go` (`1.13 s` CI / `0.37 s` local), `render/direction_test.go` (`1.11 s` CI / `0.59 s` local), and `render/asset_fingerprint_test.go` (`1.00 s` CI / `1.00 s` local).

##### `slice-17` — Admin console drawn pages (`adminconsole/internal/renderintegration`)

- **Counts:** 80 files -> 80 files (79 declare tests; `helpers_test.go` declares 0 tests; 2 mixed files also carry 3 static-script guards already `left to #1049`, and `console_directions_docs_test.go` is already `left to #1049`); 446 slice-17 top-level tests -> 446 (`444` kept, `2` merged, `0` removed, `0` rewritten, `2` added). Zero guard reclassifications were needed.
- **Merges (2 proven duplicates at `a60fc7193`, decision 3):**
  - `src/adminconsole/internal/renderintegration/account_delete_render_test.go` (1): `TestRender_AccountDelete_ARefusalMarksItsField` -> `TestRender_AccountDelete_FocusesRefusedFieldAndKeepsNoFieldFocus` (`src/adminconsole/internal/renderintegration/account_refusal_render_test.go`), which drives the real `accounthandlers.HandleDeleteAccountPost` handler across the same `password`, `otp`, `recoveryCode`, and no-field refusal branches while asserting every same marker (`#delete-error`, `notice-danger`, inline `<p class="field-error">`, `aria-invalid="true"`, `aria-describedby`, single `autofocus`) plus empty `#password` and the disabled-2FA fallback arms.
  - `src/adminconsole/internal/renderintegration/admin_users_render_test.go` (1): `TestRender_AdminUserDetailsRefusedFocusesEnabled` -> `TestRender_AdminUserDetails_Refusal` (`src/adminconsole/internal/renderintegration/admin_users_refusal_render_test.go`), which drives the real `adminuserhandlers.HandleDetailsPost` handler (`LAST_ADMINISTRATOR`) and asserts `aria-invalid="true"` and `autofocus` on `#enabledDisabled` plus `aria-describedby`, inline `<span class="field-error">`, `checked` state, single `autofocus`, and no top danger notice.
- **Gap closures and `#872` clock audit (decisions 4 and 6):**
  - Two single-test untrusted-input and authorization template gap closures (decision 4):
    - `TestRender_AdminUserAttributes` (`src/adminconsole/internal/renderintegration/admin_users_render_test.go`, added): drives `adminuserhandlers.HandleAttributesGet` through the real renderer for `/admin_users_attributes.html` (previously untested anywhere in the repository), verifying `api.UserAttributeResponse` rows, token tags (`Access token`, `ID token`, `Neither`), URL-escaped untrusted `query` forwarding into add/edit links, HTML-escaped keys/values and `data-confirm` confirmation copy, and the empty-state arm.
    - `TestRender_AdminResourceGroupsWithPermission` (`src/adminconsole/internal/renderintegration/admin_groups_resources_render_test.go`, added): drives `adminresourcehandlers.HandleGroupsWithPermissionGet` through the real renderer for `/admin_resources_groups_with_permission.html` (previously untested anywhere in the repository), verifying selected permission state, granted vs ungranted row tags and `Grant`/`Remove` button `hidden` gating, HTML-escaped group descriptions and removal confirmation copy, and both empty-groups and no-permissions arms.
  - Zero `#872` wall-clock bound tests exist in slice-17 (`clock_candidates=0`); the only `time.Now().UTC()` uses are eight locale relative-time session rendering tests (`arabic_test.go`, `hindi_test.go`, `japanese_test.go`, `korean_test.go`, `polish_test.go`, `russian_test.go`, `simplified_chinese_test.go`, `account_render_test.go`) anchored with generous margins (`30 s`, `30 m`, `12 h`) to exercise `RelativeTime` formatting rather than bounding code-written timestamps.
- **Open gaps left recorded:**
  - Three remaining thin page templates under `src/adminconsole/web/template/` still have no dedicated `renderintegration` test: `admin_users_picture.html`, `admin_groups_members_add.html`, and `admin_resources_users_with_permission_add.html`. Each is a single-purpose page whose handler behavior is covered in `slice-19` (`adminconsole/internal/handlers/...`).
- **Uncovered statements from removals:** none — `src/adminconsole/internal/renderintegration` contains only `doc.go` (`0` executable statements), and both merged duplicates exercised templates (`account_delete.html`, `admin_users_details.html`) through synthetic bind maps that are strictly subsumed by the surviving handler-backed tests.
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-17 files hold no `go-mutesting` baseline targets, no cross-tier `M1`–`M15` lines, `0` `.On(` mock calls, and `0` historical CI failure runs.
  - Verified unit overlap vs uncovered paths: slice-17 covers real-template + real-funcmap + real-i18n-catalog rendering for the tested templates across all 14 locales, RTL/LTR bidi isolation (`<bdi>`, `Isolate`), name order, WCAG input-purpose `autocomplete` attributes, inline refusal focus/ARIA contracts, stored-identity preservation on refused saves, brand kit/footer/safe-mode layout rendering, and escaped JSON script bootstrapping. The 3 templates without dedicated `renderintegration` specs (`admin_users_picture.html`, `admin_groups_members_add.html`, `admin_resources_users_with_permission_add.html`), live browser interaction, client-side JavaScript DOM execution, and auth-server round-trips stay with `#1057`, which decides any spec removal on its own per-behavior evidence.
  - Twenty-two slice-17 files reach `>= 1.00 s` under CI `-race` (12 also `>= 1.00 s` locally) and are left to slice 22 (decision 7), led by `values_direction_render_test.go` (`TestRender_EveryConsolePagesTitleIsolatesTheAppsName` `3.19 s` CI race; file `7.69 s` CI / `3.98 s` local), `admin_settings_branding_palette_render_test.go` (`TestRender_AdminSettingsBrandingColorsSectionShowsTheRowsOfItsMode` `3.26 s` CI race; file `6.75 s` CI / `3.13 s` local), `name_order_render_test.go` (`TestRender_NameForms_ARefusedNameTakesTheFocusInEitherOrder` `4.89 s` CI race; file `6.34 s` CI / `3.14 s` local), `admin_settings_branding_render_test.go` (`3.98 s` CI / `1.93 s` local), `admin_settings_branding_custom_css_render_test.go` (`TestRender_AdminSettingsBrandingFormDrawsTheCustomCSSFieldInEachLanguage` `2.92 s` CI race; file `3.75 s` CI / `1.74 s` local), `admin_settings_branding_footer_render_test.go` (`TestRender_AdminSettingsBrandingFormMarksTheRefusedFooterInput` `2.71 s` CI race; file `3.52 s` CI / `1.70 s` local), `admin_clients_backchannel_logout_render_test.go` (`TestRender_AdminClientBackchannelLogout_InEveryLocale` `2.53 s` CI race; file `3.37 s` CI / `1.53 s` local), `account_render_test.go` (`3.06 s` CI / `1.37 s` local), `example_values_direction_render_test.go` (`TestRender_AHintsExampleReadsLeftToRightInArabic` `1.35 s` CI race; file `2.46 s` CI / `1.19 s` local), `account_refusal_render_test.go` (`TestRender_AccountProfile_RefusedFieldsAndNoField` `1.49 s` CI race; file `2.16 s` CI / `1.06 s` local), `japanese_test.go` (`2.13 s` CI / `1.11 s` local), `admin_users_refusal_render_test.go` (`TestRender_AdminUserProfile_RefusedFieldsAndNoField` `1.26 s` CI race; file `1.92 s` CI / `1.01 s` local), `admin_values_direction_render_test.go` (`TestRender_EveryValueAnAdminPageShowsIsMarkedByItsDirection` `1.34 s` CI race; file `1.92 s` CI / `0.96 s` local), `admin_settings_email_render_test.go` (`1.88 s` CI / `0.92 s` local), `admin_clients_authentication_render_test.go` (`TestRender_AdminClientAuthentication_TheMethodLineIsInEveryLanguage` `1.34 s` CI race; file `1.71 s` CI / `0.72 s` local), `admin_settings_branding_warnings_render_test.go` (`1.55 s` CI / `0.74 s` local), `admin_settings_general_render_test.go` (`1.29 s` CI / `0.59 s` local), `account_delete_render_test.go` (`1.23 s` CI / `0.49 s` local), `admin_clients_settings_render_test.go` (`1.22 s` CI / `0.57 s` local), `admin_legal_documents_render_test.go` (`1.08 s` CI / `0.51 s` local), `account_input_purpose_render_test.go` (`1.07 s` CI / `0.38 s` local), and `brand_kit_layout_render_test.go` (`1.07 s` CI / `0.53 s` local). Most of this runtime comes from calling `render.New(web.TemplateFS(), web.StaticFS())` repeatedly inside per-locale / per-page loops rather than sharing a read-only renderer instance — a prime candidate for slice 22.

##### `slice-18` — Admin console render, web, server, and command (`render`, `web`, `server`, `cmd/goiabada-adminconsole`)

- **Counts:** 105 files -> 105 files (102 declare tests; 3 shared helper files declare 0 tests: `server/session_store_test.go`, `server/signed_in_console_test.go`, `web/static_source_test.go`; 5 mixed files carry 8 guard tests `left to #1049`: `server/body_limit_test.go` [1], `server/metrics_listener_test.go` [1], `web/brand_palette_script_test.go` [1], `web/brand_preview_script_test.go` [2], and newly reclassified `web/utils_searchable_test.go` [3]); 359 slice-18 top-level tests (after reclassifying 3 missed guard tests to `#1049`) -> 352 (`347` kept, `9` merged, `0` removed, `3` rewritten, `2` added).
- **Reclassifications to `#1049` (3 missed guard tests in 1 mixed file, decision 2):**
  - `src/adminconsole/web/utils_searchable_test.go`: `TestUtilsJS_SearchableListsReadThePurposeAndCallingCode`, `TestUtilsJS_SearchableFilterFoldsWithSearchableText`, and `TestUtilsJS_SearchableFieldTurnsOffCorrection` read `static/utils.js` and `template/account_phone.html` source text with `strings.Contains` without running Node, while `TestUtilsJS_SearchableListsMatch` executes `utils.js` under Node and stays in `slice-18`. Updated `unit-test-files.csv` (`guard_tests=3`) and the `#1049` list above (`1,384 -> 1,387` tests across `271` files: `253` whole + `18` mixed).
- **Merges (9 proven duplicates at `95c9a7ef6`, decision 3):**
  - `src/adminconsole/internal/render/http_helper_test.go` (1): `TestNotFound_RenderFailureAnswers500` -> `TestNotFound_RenderFailureStillLogsOnce` (`src/adminconsole/internal/render/http_helper_logging_test.go`), which constructs the identical `MapFS` fixture (`layouts/no_menu_layout.html` + `error.html`, missing `not_found.html`), drives `NotFound` through `requestid.Middleware`, and strictly subsumes the `500` status and `"Error:"` body assertions while also asserting `request_id` correlation and the single `ERROR` log record.
  - `src/adminconsole/internal/render/api_error_helper_test.go` (3): `TestJSONNotFound_Answers404WithoutLogging`, `TestJSONBadRequestBody_Answers400WithoutLogging`, and `TestJSONConflict_Answers409WithoutLogging` -> `TestJSONRefusals_AreInThePagesLanguage` (same file), whose `with no language` subtests strictly subsume all three (`*oauth.ErrorDetail`, HTTP `404`/`400`/`409`, exact error codes `not_found`/`invalid_request_body`/`concurrent_update`) while also asserting exact localized English and `pt-BR` sentences.
  - `src/adminconsole/internal/server/server_csrf_test.go` (1): `TestInitMiddleware_CSRFIsRegistered` -> `TestInitMiddleware_CSRFPolicy` (same file), which builds the identical `Server` through `initMiddleware()`, drives the same cross-site `POST /admin/clients` (`403` + `error.csrf_refused`) and same-origin control (`200`, strictly stronger than `!= 403`), and tests all exempt and unmounted routes.
  - `src/adminconsole/web/` (4): `TestUtilsJS_SearchableStatusCountsTheMatchesInHindi` (`hindi_duration_test.go`), `TestUtilsJS_SearchableStatusCountsTheMatchesInKorean` (`korean_duration_test.go`), `TestUtilsJS_SearchableStatusCountsTheMatchesInSimplifiedChinese` (`simplified_chinese_duration_test.go`), and `TestUtilsJS_SearchableStatusCountsTheMatchesInJapanese` (`utils_plural_test.go`) -> `TestUtilsJS_SearchableStatusCountsTheMatches` (`utils_plural_test.go`), which already exercises `makeSearchable` across all 14 built-in languages at counts `0, 1, 2, 4, 5, 22` (covering every CLDR plural category for `hi`, `ko`, `zh-Hans`, and `ja`, with count `11` also checked by `TestUtilsJS_PluralCategoryFollowsThePagesCatalogTag`). The Russian and Arabic per-language status tests were kept because they uniquely exercise turning counts absent from `{0, 1, 2, 4, 5, 22}` (Russian `11`/`21`/`25`, Arabic `3`/`11`/`100`).
- **Rewrites, gap closures, and `#872` clock fixes (decisions 4 and 6):**
  - Two single-test gap closures in `src/adminconsole/internal/render` (decision 4):
    - `TestServeExport_AndLiftExportWriteDeadline` (`src/adminconsole/internal/render/http_helper_test.go`, added): covers `ServeExport` (pass-through headers under `Cache-Control: no-store`, omission of empty optional headers, always closing `export.Body`, and warning on truncated stream copy) and `LiftExportWriteDeadline` (setting a write deadline, staying silent on `http.ErrNotSupported`, and warning on other errors); raises `export.go` statement coverage in `internal/render` from `0.0%` to `100.0%`.
    - `TestAddURLParam_AppendsTypedParamsAndRedactsUnsupportedTypes` (`src/adminconsole/internal/render/template_funcs_test.go`, added): covers `addURLParam` (encoded `int`/`bool`/`string`/`float64` query params, malformed-URL warning and passthrough) and `convertToString` (`#320 decision 3`: unsupported type logs only its Go type name and never the raw value); raises `addURLParam` and `convertToString` coverage in `internal/render` from `0.0%` to `100.0%`.
  - Three `#872` wall-clock bound fixes under decision 6 rule 2 (mirroring slice 5's `0d94a1b8d` pattern on `authserver/internal/server`):
    - Added defaulting `now func() time.Time` field and `currentTime()` helper on `Server` (`src/adminconsole/internal/server/server.go`, used by `serveStaticFiles` for `Expires`) and rewrote `TestRegisterRoutes_TheStaticFilesTheFaviconAndHealth` (`routes_answers_test.go`) and both tests in `routes_static_cache_test.go` (`TestRegisterRoutes_AStaticFileByItsCurrentFingerprintIsKeptForAYear`, `TestRegisterRoutes_AStaticFileByAnyOtherURLIsKeptForFiveMinutes`) to inject a fixed `s.now` clock and assert exact `Expires` instants instead of `time.Now()` `WithinRange` windows.
    - Traced and left untouched: all other `time.Now()` / `time.Since()` uses across slice-18 files are static fixture timestamps (`internal_ca_test.go`, `internal_https_test.go`, `signed_in_console_test.go`, `template_funcs_test.go`) or monotonic deadlines/elapsed durations (`http_listener_test.go`, `listener_test.go`), not wall-clock bounds.
- **Open gaps left recorded:**
  - `internal/render` helpers `IsScriptRequest`, `PageFooter`/`footerOf`, `PageLanguageOptions`/`SelectedPageLanguage`, `PasswordRulesHint`, and `SubmittedDateOfBirth` show `0.0%` inside `go test ./internal/render` alone because their callers live in `handlers`, `middleware`, and `renderintegration`; cross-package coverage across `src/adminconsole/...` already reaches `100.0%` on each of them (`95.4%` overall for `internal/render`). Remaining uncovered statements in `cmd/goiabada-adminconsole` (`90.3%`), `internal/render` (`88.0%` standalone), `internal/server` (`96.9%`), and `web/embed_fs.go` are thin OS/startup wiring or defensive error arms.
- **Uncovered statements from removals:** none — all 9 merges were proven duplicates at `95c9a7ef6`; standalone package statement coverage rose in `internal/render` (`82.5% -> 88.0%`) and held steady in `cmd/goiabada-adminconsole` (`90.3%`), `internal/server` (`96.9%`), and `web` (`25.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-18 files hold no `go-mutesting` baseline targets and no cross-tier `M1`–`M15` lines. Two files have historical CI failures that caught real product bugs and were kept (decision 3): `cmd/goiabada-adminconsole/main_metrics_test.go` (`3` CI runs, `3` product bugs) and `internal/server/routes_answers_test.go` (`1` CI run, `1` product bug).
  - Verified unit overlap: slice-18 covers adminconsole process/CLI startup, internal CA trust propagation, middleware ordering (request ID, logger redaction, metrics, recovery, slash-strip, body limits, CSRF policy, security headers, static bypass), HTTP/HTTPS/metrics listener lifecycles and graceful draining, static-asset fingerprinting and cache headers, render error classifiers/fallbacks/export streaming/locale formatting, and pure client-side JS logic under Node (brand palette/preview/footer, email template editor/preview, searchable selects, IME composition, duration/plural/bidi formatting, form guard). Live browser DOM/CSS layout and auth-server flows stay with `#1057`, which decides any spec removal on its own per-behavior evidence.
  - Fifteen slice-18 files reach `>= 1.00 s` under CI or local `-race` and are left to slice 22 (decision 7): `internal/server/listener_test.go` (`10.01 s` CI / `10.01 s` local — real 10 s `ReadHeaderTimeout`), `cmd/goiabada-adminconsole/internal_ca_test.go` (`8.33 s` / `5.41 s`), `cmd/goiabada-adminconsole/main_check_authserver_test.go` (`7.96 s` / `7.54 s`), `cmd/goiabada-adminconsole/main_metrics_test.go` (`4.59 s` / `3.73 s`), `web/brand_palette_script_test.go` (`3.30 s` / `2.16 s`), `cmd/goiabada-adminconsole/main_command_line_test.go` (`2.72 s` / `2.46 s`), `cmd/goiabada-adminconsole/internal_https_test.go` (`2.25 s` / `1.57 s`), `web/brand_preview_script_test.go` (`1.73 s` / `1.14 s`), `internal/server/http_listener_test.go` (`1.70 s` / `0.75 s`), `web/brand_preview_messages_script_test.go` (`1.68 s` / `1.09 s`), `internal/render/api_error_helper_test.go` (`1.28 s` / `0.78 s`), `web/arabic_duration_test.go` (`1.24 s` / `0.72 s`), `internal/server/static_fingerprints_test.go` (`1.08 s` / `1.04 s`), `cmd/goiabada-adminconsole/main_client_check_test.go` (`1.06 s` / `1.04 s`), and `internal/render/asset_fingerprint_test.go` (`1.00 s` / `1.00 s`). Note that start-up, shutdown, and timeout tests (`listener_test.go`, `http_listener_test.go`, `cmd/` process tests) are never removed for runtime cost.

##### `slice-19` — Admin console handlers (`adminconsole/internal/handlers/...`, `handlertest`)

- **Counts:** 130 files -> 130 files (123 declare tests; 7 shared helper/constant files declare 0 tests: six `base_url_test.go` files and `adminclienthandlers/session_store_test.go`; 8 `*_lint_test.go` files in `internal/handlers` carrying 14 guard tests are already `left to #1049`); 508 slice-19 top-level tests -> 502 (`479` kept, `12` merged, `0` removed, `15` rewritten, `2` renamed, `6` added including slice 23's `TestHandlePhonePost_ForwardsGetUserErrorBeforeUpdating` and review-fix `TestHandleAuthenticationPost_SavesBodySecretOnlyWithoutReadingStoredSecret`; `0` reclassified to `#1049`).
- **Merges (12 proven duplicates at `ca21a5ef7`, decision 3) and 1 duplicate table row:**
  - `src/adminconsole/internal/handlers/accounthandlers` (3):
    - `handler_account_email_test.go`: `TestHandleEmailPost_RedirectsToEmailVerificationWhenChangingAddress` -> `TestHandleEmailPost_SendsTheCurrentPasswordFromTheFormBody` (same new-email redirect branch; surviving test already asserts 302 `baseURL/account/email-verification` plus forwarded request fields).
    - `handler_account_otp_test.go`: `TestHandleOTPPost_AlreadyEnabledReloadsRatherThanRedrawing` -> `TestHandleOTPPost_AStaleFormNeverSwitchesTheOtherWay` (row 1 hits the identical `OTP_ALREADY_ENABLED` reload branch and asserts a strict superset), and `TestHandleOTPPost_ADisableRefusalStillDrawsTheCount` -> `TestHandleOTPPost_DisableErrorFetchesNoEnrollment` (folded `recoveryCodesRemaining=4` and no-`recoveryCodesError` checks into the identical disable-refusal path before removal).
  - `src/adminconsole/internal/handlers/adminclienthandlers` (1):
    - `handler_admin_client_backchannel_logout_test.go`: `TestHandleBackchannelLogoutGet_ResolvesTheSignInFlows` -> `TestHandleBackchannelLogoutGet_ChoosesTheTabState` (subsumes all 5 `usesARedirectFlow` combinations plus `CanClearBackchannelLogout` and `BackchannelLogoutURI`).
  - `src/adminconsole/internal/handlers/admingrouphandlers` (1 + 1 row):
    - `last_administrator_test.go`: `TestHandlePermissionsPost_TheLastAdministratorRefusalReachesTheBrowser` -> `handler_admin_group_permissions_test.go::TestHandlePermissionsPost_AConflictReachesTheBrowser` (same `render.HandleAPIErrorJSON` 409 branch on `HandlePermissionsPost`, which does not branch on `apiErr.Code`). Also removed the duplicate `HandlePermissionsGet` table row in `handler_admin_group_request_context_test.go`.
  - `src/adminconsole/internal/handlers/adminresourcehandlers` (1):
    - `handler_admin_resource_permissions_save_test.go`: `TestHandlePermissionsPost_AConflictReachesTheBrowser` -> `handler_admin_resource_permissions_forwarding_test.go::TestResourcePermissionsPost_ForwardsTheAPIsStatus` (row 3 tests the identical 409 JSON conflict path through `render.New` and also asserts `Success` is omitted).
  - `src/adminconsole/internal/handlers/adminsettingshandlers` (3):
    - `handler_admin_settings_audit_logs_page_test.go`: `TestHandleAuditLogViewerGet_TheEventFilterSurvivesTheSecondQuery` -> `TestHandleAuditLogViewerGet_TheRequestIDFilterSurvivesTheSecondQuery` (same clamped second `GetAuditLogsPaginated` call; surviving test asserts both `events` and `requestIDs`).
    - `handler_admin_settings_branding_warnings_test.go`: `TestHandleBrandNewPost_AFailingPaletteGoesBackToTheList` -> `handler_admin_settings_branding_test.go::TestHandleBrandNewPost_CreatesTheBrandAndGoesBackToTheList` (`HandleBrandNewPost` does no contrast check, ignores `CreateBrand`'s response, and takes no session store; its 302 redirect and custom-palette payload are already held by `branding_test.go` and `branding_palette_test.go`).
    - `handler_admin_settings_email_template_preview_test.go`: `TestHandleEmailTemplatePreviewFramePost_OtherAnswersKeepTheConsolesHeaders` -> `src/adminconsole/internal/server/server_security_headers_test.go::TestInitMiddleware_EveryAnswerCarriesTheSecurityHeaders` (wrapped a no-op handler in `httpmw.SecurityHeaders` without invoking any `adminsettingshandlers` code; removed unused `consoleDefaultPolicy`).
  - `src/adminconsole/internal/handlers/adminuserhandlers` (3):
    - `handler_admin_user_attributes_ajax_test.go`: `TestUserConnectedClients_MalformedBodyAnswers400AsJSON` -> `handler_admin_user_connected_clients_test.go::TestHandleConnectedClientsDisconnectPost_ABodyNamingNoClientIsRefused` (surviving test covers all 3 shapes plus zero/negative/fractional/legacy-key bodies through the real JSON writer and asserts nothing was disconnected; also cleaned up 2 dead panic stubs on `attributesAPIClient`).
    - `last_administrator_test.go`: `TestHandlePermissionsPost_TheLastAdministratorRefusalReachesTheBrowser` -> `handler_admin_user_permissions_test.go::TestHandlePermissionsPost_AConflictReachesTheBrowser` and `TestHandleGroupsPost_TheLastAdministratorRefusalReachesTheBrowser` -> `handler_admin_user_groups_test.go::TestHandleGroupsPost_AConflictReachesTheBrowser` (same code-agnostic `render.HandleAPIErrorJSON` 409 paths; cleaned up dead stubs and helper).
- **Rewrites, renames, gap closures, and `#872` clock fixes (decisions 4 and 6):**
  - Three `#872` wall-clock bound fixes under decision 6 rule 3 in `src/adminconsole/internal/handlers/handler_auth_callback_test.go`:
    - `HandleAuthCallbackPost` is a route-table handler function stamping `JWTExpiresAt` via `oauthclient.ExpiresAt(&stored, time.Now())` (`int64` Unix seconds, dropping Go's monotonic reading). Widened `assertSignedInWithPageLanguage` to a symmetric `+/-1 minute` tolerance around `before`/`after` across `TestHandleAuthCallbackPost_SignsInAndRotatesTheIdentifier`, `TestHandleAuthCallbackPost_CopiesThePageLanguageIntoTheSession`, and `TestHandleAuthCallbackPost_AFailedProfileReadSignsInOnAutomatic` (still kills a `-2*time.Minute` offset mutation at `ca21a5ef7`).
    - Traced and confirmed safe (untouched): `accounthandlers/handler_account_data_test.go::TestHandleDataPost_LiftsTheWriteDeadlineToFiveMinutes` and `adminuserhandlers/handler_admin_user_export_test.go::TestHandleExportPost_LiftsTheWriteDeadlineToFiveMinutes` compare `render.LiftExportWriteDeadline`'s `time.Now().Add(5*time.Minute)` directly against `before.Add(5*time.Minute)` / `after.Add(5*time.Minute)` — all three keep Go's monotonic reading unchanged. All other `time` uses in slice-19 are static `time.Date(...)` fixtures or `?t=` prefix checks.
  - Twelve behavioral/assertion rewrites (each mutation-proven at `ca21a5ef7`, decision 4):
    - `accounthandlers/handler_account_delete_test.go::TestHandleDeleteAccountPost_AnyOtherRefusalIsNotDrawnOnTheForm`: replaced `.Maybe()` on `InternalServerError`/`RenderTemplate` (which allowed a silent no-op to pass) with `InternalServerError.Once()` asserting `tc.refusal.Code` and forbidding `RenderTemplate`.
    - `accounthandlers/handler_account_email_test.go::TestHandleEmailPost_WithSMTPOffClearsErrorFieldAndKeepsPendingEmail`: switched from `SMTP_NOT_ENABLED` (which already mapped to empty `errorField`) to `AUTHENTICATION_FAILED` so the `!settings.SMTPEnabled { errorField = "" }` guard is actually exercised; `TestHandleEmailPost_StaysOnEmailPageWhenSubmittingCurrentAddress`: dropped the dead session store never passed to `HandleEmailPost` and asserted empty response cookies beside the 302 redirect.
    - `accounthandlers/handler_account_request_context_test.go::TestAccountHandlers_ThePictureHandlersCarryTheRequestsContext`: added the missing `HandleProfilePicturePost` multipart subtest beside `HandleProfilePictureDelete`.
    - `adminuserhandlers/handler_admin_user_request_context_test.go::TestAdminUserHandlers_ThePhoneWriteCarriesTheRequestsContext`: replaced `ctxRecordingAPIClient` (which failed on `GetUserByID` before reaching `UpdateUserPhone`) with `phoneWriteCtxAPIClient` so both `GetUserByID` and `UpdateUserPhone` are verified to carry `r.Context()`.
    - `adminclienthandlers/handler_admin_client_settings_test.go::{TestHandleSettingsPost_IgnoresTheSwitchInTheQuery, TestHandleSettingsPost_IgnoresTheBrandInTheQuery}` and `handler_admin_client_tokens_test.go::TestHandleTokensPost_IgnoresTheDPoPSwitchInTheQuery`: asserted `httpHelper.err == nil`, `302`, and `settingsWrites == 1` / `tokensWrites == 1` so early failures cannot pass vacuously.
    - `adminclienthandlers/handler_admin_client_introspection_test.go::TestHandleIntrospectionPost_ASavedListAnswersSuccess`: asserted the `savedSuccessfully` session flash via `store.Get` as promised by the test comment.
    - `adminresourcehandlers/handler_admin_resource_permissions_test.go::{TestValidatePermissionPost_DescriptionAngleBrackets, TestValidatePermissionPost_TheIdentifierIsValidatedRaw, TestValidatePermissionPost_AWrappedRefusalStillReachesTheForm}`: replaced `i18n.NewLocalizedError(...).Localize(context.Background())` self-mirror expectations with independent English string literals.
  - Two renames (decision 4):
    - `adminuserhandlers/handler_admin_user_details_flash_test.go`: `TestHandleDetailsGet_TheTwoNoticesAreIndependentAndEachShowsOnce` -> `TestHandleDetailsGet_TheThreeNoticesAreIndependentAndEachShowsOnce` (verifies three notices: `savedSuccessfully`, `userCreated`, `setupEmailNotSent`).
    - `adminsettingshandlers/handler_admin_settings_branding_test.go`: `TestHandleBrandingGet_ATheConsoleDoesNotKnowIsNamedByItsKey` -> `TestHandleBrandingGet_AThemeTheConsoleDoesNotKnowIsNamedByItsKey` (typo).
  - Four single-test security/authorization/untrusted-input gap closures in existing files (each mutation-proven at `ca21a5ef7`, decision 4):
    - `adminuserhandlers/handler_admin_user_attributes_ajax_test.go::TestHandleAttributesEdit_RefusesAnAttributeOwnedByAnotherUser` (added): covers `attribute == nil || attribute.UserID != user.ID` cross-user IDOR guard on both `HandleAttributesEditGet` and `HandleAttributesEditPost`, verifying `NotFound` and zero `UpdateUserAttribute` calls.
    - `admingrouphandlers/handler_admin_group_binds_test.go::TestHandleAttributesEdit_RefusesAnAttributeOwnedByAnotherGroup` (added): covers `currentAttribute == nil || currentAttribute.GroupID != group.ID` cross-group IDOR guard on both `HandleAttributesEditGet` and `HandleAttributesEditPost`, verifying `NotFound` and zero `UpdateGroupAttribute` calls.
    - `adminclienthandlers/handler_admin_client_settings_test.go::TestHandleOAuth2FlowsPost_EnforcesPublicClientFlowsAndTriStateOverrides` (added): covers `HandleOAuth2FlowsPost` public-client `ClientCredentialsEnabled = false` suppression, tri-state PKCE/Implicit/ROPC mapping (`on`/`off`/`global`), `savedSuccessfully` flash, and `consoleBaseURL` redirect.
    - `adminsettingshandlers/handler_admin_settings_keys_test.go::TestHandleKeysRevokePost_ValidatesIDAndForwardsRefusals` (added): covers `HandleKeysRevokePost` malformed JSON / missing or non-numeric `id` (`400 invalid_request_body` without calling `DeleteSettingsKey`), valid deletion (`200 {"Success":true}`), and API refusal JSON forwarding.
    - `adminclienthandlers/handler_admin_client_authentication_test.go::TestHandleAuthenticationPost_SavesBodySecretOnlyWithoutReadingStoredSecret` (added in review fix, R1-8): covers successful `HandleAuthenticationPost` saves reading `clientSecret` strictly via `r.PostFormValue` (ignoring URL query placeholders), skipping `GetClientSecret` so no spurious `viewed_client_secret` audit occurs, persisting the `savedSuccessfully` flash, and redirecting `302` under `consoleBaseURL`.
- **Open gaps left recorded:**
  - `handlers/handler_auth_callback.go:HandleAuthCallbackWrongMethod`, `handlers/handler_not_found.go:HandleNotFoundGet`, `handlertest/request.go:WithLocale`, and `adminsettingshandlers/{Edited,Invalid,EventSegments}` show `0.0%` inside their own package run alone because they are exercised at `100.0%` by cross-package tests in `internal/server`, `internal/renderintegration`, and sibling handler packages (`HandleEmailTemplatesGet` reaches `83.3%` via `renderintegration`).
  - Remaining low-coverage handler paths left recorded for future follow-ups: `adminsettingshandlers/HandleTokensPost` (duration validation & OIDC claim checkboxes) and `HandleAuditLogsPost` (retention save & refusal); `admingrouphandlers/HandleSettingsPost` and `adminresourcehandlers/{HandleNewPost,HandleSettingsPost}` (form save & `consoleBaseURL` redirects); `adminclienthandlers/HandleGenerateNewSecretGet` (`25%` cross-package); malformed multipart/JSON input checks on `adminuserhandlers/{HandleProfilePicturePost,HandleProfilePictureDelete,HandleSessionsPost}`, `adminclienthandlers/{HandleLogoPost,HandleLogoDelete}`, and `accounthandlers/HandleSessionsEndSessionPost`; `accounthandlers/HandleLogoutPost` local session clearing; and missing newer-handler rows in the per-package `reqctx` and `request_context` sweeps (`accounthandlers`: `HandleDataPost`, `HandleDeleteAccountGet/Post`, `HandleLegalDocumentsGet`; `adminclienthandlers`: `HandleLegalDocumentsGet`; `adminsettingshandlers`: all 8 email template handlers and `HandleAuditLogsPost`; `adminuserhandlers`: `HandleExportPost`, `HandleLegalDocumentsGet`; `adminresourcehandlers`: 8 handlers omitted from `request_context_test.go`).
- **Uncovered statements from removals:** none — all 12 merges were proven duplicates at `ca21a5ef7`; standalone package statement coverage rose in `adminclienthandlers` (`66.3% -> 67.8%`), `admingrouphandlers` (`56.4% -> 58.3%`), `adminsettingshandlers` (`80.0% -> 80.4%`), and `adminuserhandlers` (`64.1% -> 64.9%`), and held steady in `handlertest` (`94.8%`), `handlers` (`91.8%`), `accounthandlers` (`83.0%`), `adminlegaldocumenthandlers` (`77.6%`), and `adminresourcehandlers` (`68.7%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-19 files hold no `go-mutesting` baseline targets, no cross-tier `M1`–`M15` lines, and `0` historical CI failure runs.
  - Verified unit overlap vs uncovered paths: slice-19 covers the tested admin console HTTP handler contracts (OAuth2 sign-in callback, session-ended cross-site protection and cookieless no-write invariants, account self-service boundary, step-up and export streaming, CSRF/body-only credential & checkbox reading including `HandleAuthenticationPost`, optimistic-concurrency `expected*` list pass-through, localized form/JSON refusal forwarding, URL-escaped list-position redirects, and cross-entity attribute IDOR guards). The low-coverage handler paths listed in the open-gaps bullet above (`HandleTokensPost`, `HandleAuditLogsPost`, `admingrouphandlers/HandleSettingsPost`, `adminresourcehandlers/{HandleNewPost,HandleSettingsPost}`, `HandleGenerateNewSecretGet`, malformed multipart/JSON picture/logo/session paths, `accounthandlers/HandleLogoutPost`), plus live browser + auth-server flows, stay with `#1057`, which decides any spec removal on its own per-behavior evidence.
  - Eight slice-19 files reach `>= 1.00 s` under CI `-race` (all `0.76 s`–`0.92 s` locally) and are left to slice 22 (decision 7): `accounthandlers/handler_account_admin_api_test.go` (`1.22 s` CI / `0.92 s` local), `adminresourcehandlers/handler_admin_resource_permissions_forwarding_test.go` (`1.21 s` / `0.85 s`), `adminsettingshandlers/handler_admin_settings_audit_logs_page_test.go` (`1.18 s` / `0.80 s`), `handlers/handler_admin_get_permissions_test.go` (`1.16 s` / `0.81 s`), `adminclienthandlers/handler_admin_client_authentication_test.go` (`1.15 s` / `0.82 s`), `admingrouphandlers/handler_admin_group_refusal_language_test.go` (`1.11 s` / `0.82 s`), `adminlegaldocumenthandlers/handler_admin_legal_documents_test.go` (`1.02 s` / `0.82 s`), and `adminuserhandlers/handler_admin_user_attributes_ajax_test.go` (`1.00 s` / `0.76 s`). Each is simply the first test in its package to trigger `i18n`'s `sync.Once` loading of all 14 embedded TOML catalogs under `-race` (~0.8–1.2 s once per package binary).

##### `slice-20` — Admin console API client, OAuth client, middleware, config, and rest (`apiclient`, `oauthclient`, `middleware`, `config`, `session*`, `publicsettings`, `pagination`, `noredirect`, `reqctx`, `upstreammetrics`)

- **Counts:** 69 files -> 69 files (67 declare tests; 2 shared helper/table files declare 0 tests: `apiclient/wire_characterization_table_test.go` and `middleware/stub_error_renderer_test.go`; 1 mixed file `config/load_matrix_test.go` carries 2 guard tests already `left to #1049`; 12 whole `*_lint_test.go`/`*_docs_test.go`/`layout_test.go` files in these packages are already `left to #1049`); 366 slice-20 top-level tests -> 355 (`345` kept, `14` merged, `0` removed, `7` rewritten, `3` added; `0` reclassified to `#1049`).
- **Merges (14 proven duplicates at `e9d24f283`, decision 3) and 6 duplicate table rows:**
  - `src/adminconsole/internal/apiclient` (2):
    - `audit_logs_test.go`: `TestGetAuditEventTypes_RequestsTheCatalogAndCarriesTheToken` -> `wire_characterization_test.go::TestAuthServerClient_EveryMethodPutsTheSameRequestOnTheWire` (`GetAuditEventTypes` row in `wire_characterization_table_test.go`, widened in review fix R1-1 to serve two distinct events `["created_user","deleted_user"]` and compare the complete ordered `AuditEventTypes` slice alongside verb, path, bearer token, and headers; `TestGetAuditEventTypes_ARefusalIsAnError` stays because its 500 plain-text row is the package's non-JSON `parseAPIError` test).
    - `executor_test.go`: `TestExecutor_AnOversizedAnswerIsNotAnAPIError` -> `TestExecutor_ABodyOneByteOverTheCeilingIsRefusedAndNeverDecoded` (folded `assert.NotErrorAs(t, err, &apiErr)` into the identical `maxAPIResponseBytes+1` test; also updated the stale "three calls" comment on `TestExecutor_TheCallsThatSendMailOutlastTenSeconds` to "five calls").
  - `src/adminconsole/internal/config` (2 + 6 duplicate rows):
    - `load_matrix_test.go`: `TestLoad_RefusesTheAuthServersOwnFlags` -> `TestLoad_RegistersExactlyTheAdminConsoleFlags` (exact twin of slice 5's merge in `authserver/internal/config`; `RegistersExactly` rejects any unexpected registered flag while `TestFlagLists_AgreeWithTheTable` holds `adminConsoleFlags` and `refusedFlags` disjoint).
    - `internal_ca_test.go`: `TestLoad_NamesTheInternalCAFileBesideEveryMalformedVariable` -> `base_url_test.go::TestLoad_NamesMalformedBaseURLBesideOtherMalformedValues` (sets the identical `LISTEN_PORT_HTTP="90 91"` and missing `INTERNAL_CA_FILE` alongside malformed base URLs and asserts the exact combined semicolon-joined line).
    - `config_test.go::TestLoad_LogSettings` (rewritten, exact twin of slice 5): removed 6 duplicate rows (defaults, env level/format, flag level/format, both at once) already held by `TestLoad_Defaults`, `TestLoad_FromTheEnvironment`, and `TestLoad_FlagBeatsTheEnvironment`, keeping the 2 unique rows (unrecognised value carried through unchanged, explicitly empty string preserved rather than defaulted) and dropping the unused `args` parameter on `loadLogSettings`.
  - `src/adminconsole/internal/middleware` (7):
    - `middleware_jwt_test.go`: `TestSessionHandler_InvalidSession` and `TestRequiresScope_RedirectError` -> `middleware_jwt_error_page_test.go::TestJWT_ServerErrorsRenderThePageAndKeepTheCauseOutOfTheResponse` (`the_session_cannot_be_read` and `the_redirect_to_the_authorize_endpoint_fails`, which strictly subsume the 500 checks by also asserting `errorRenderer.InternalServerError` invocation and cause redaction); `TestRequiresScope_Unauthenticated` -> `middleware_jwt_signin_test.go::TestRequiresScope_BoundsTheReturnTargetItStoresForTheSignIn`; `TestRequiresScope_NoJWTInfo` -> `middleware_jwt_test.go::TestRequiresScope_ReturnsToTheBaseURLPlusPathAndQuery` (updated comment on `TestRequiresScope_AScriptsRequestWithoutASignInIsToldItEnded`); `TestBuildScopeString_Consistency`, `TestBuildScopeString_LargeInput`, and `TestBuildScopeString_SpecialCharacters` -> `TestBuildScopeString` (folded the special-characters row into `TestBuildScopeString` and replaced order-hiding re-sorting with exact sorted-string equality).
  - `src/adminconsole/internal/oauthclient` (3):
    - `token_client_bounds_test.go`: `TestTokenClient_AcceptsABodyUnderTheCap` -> `TestTokenClient_AcceptsABodyOfExactlyTheCap` (same three grants tested right at the exact inclusive `MaxTokenResponseBytes` boundary).
    - `token_parser_jwks_test.go`: `TestJWKSTokenParser_RejectsTokenSignedByUnpublishedKey` -> `token_parser_id_token_test.go::TestDecodeAndValidateStoredIDToken` (`forged_is_refused,_not_as_foreign`, which tests the identical unpublished-key forgery rejection on `DecodeAndValidateStoredIDToken` and also asserts not `ErrForeignToken`), and `TestRefreshJWKS_AcceptsADocumentUnderTheCap` -> `TestJWKSTokenParser_RefreshJWKSStoresKeys` (same single-key `refreshJWKS` decode without redundant 2048-bit RSA generation; the boundary remains held by `TestRefreshJWKS_AcceptsADocumentOfExactlyTheCap`).
- **Rewrites, gap closures, and `#872` clock fixes (decisions 4 and 6):**
  - One `#872` wall-clock bound fix under decision 6 rule 2 in `src/adminconsole/internal/middleware`:
    - Added defaulting `now func() time.Time` field and `currentTime()` helper on `JWT` (`src/adminconsole/internal/middleware/middleware_jwt.go`, used at lines 208, 403, and 466 without changing `NewJWT`'s signature) and rewrote `middleware_jwt_session_test.go::TestSessionHandler_ARefreshIsValidatedThenStored` to pin `m.now` to a fixed instant and assert exact `expiresAt == fixedNow.Unix()+tc.wantLifetime` instead of a wall-clock `[before, after]` Unix-second window. (Because `middleware_jwt.go` changed, `slice-23` compares `adminconsole/internal/middleware`'s `go-mutesting` results by counts, as anticipated by the agreement.)
    - Traced and confirmed safe (untouched): `oauthclient/token_client_bounds_test.go` (`before`/`after`/`outbound.deadline` all retain Go's monotonic reading through `context.WithTimeout` and `WithinRange`), `apiclient/users_test.go::TestAuthServerClient_GetUserExportHasFiveMinutes` (monotonic `started`/`deadline` under `WithinDuration`), and all remaining `time.Now()` / `time.Since()` / `time.Until()` calls across slice-20 (monotonic elapsed checks or static fixtures).
  - Additional rewrites (mutation-proven, decision 4):
    - `apiclient/executor_test.go::TestExecutor_ABodyOneByteOverTheCeilingIsRefusedAndNeverDecoded` (folded `NotErrorAs(*APIError)`), `config/config_test.go::TestLoad_LogSettings` (trimmed 6 duplicate rows), `middleware/middleware_jwt_test.go::TestBuildScopeString` (exact sorted-string assertion + special-characters row), `oauthclient/token_client_test.go::TestTokenClient_ARefusalNeverCarriesTheRawBody` (added `"JSON whose error_description is not a string"` row, killing the baseline surviving `go-mutesting` mutant at `token_client.go:116` where clearing `answer.Error` on `json.Unmarshal` error was untested), and `sessionkeys/sessionkeys_test.go::TestSessionKeys_AreStoredData` (pinned `SafeMode == "SafeMode"`, the one constant added in `#816` missing from the test).
  - Three single-test gap closures (mutation-proven, decision 4):
    - `middleware/middleware_safe_mode_test.go::TestSafeMode_SessionStoreErrorsRenderErrorPageAndAlreadySafeSkipsSave` (added): covers `sessions.Get` failure (500 + `errorRenderer` + `next` skipped), `sessions.Save` failure (500 + `errorRenderer` + `next` skipped), and `asked && !kept` (already-safe session with `?goiabada_safe_mode=true` writes nothing); kills all 5 surviving baseline mutants in `middleware_safe_mode.go` and brings `SafeMode` coverage `76.5% -> 100.0%`.
    - `middleware/middleware_jwt_session_test.go::TestSessionHandler_RefreshSaveFailureSignsOutAndStopsOnClearSaveFailure` (added): covers `m.sessionStore.Save` failing after a successful refresh (`middleware_jwt.go:469`) both when the follow-up `clearTokens` save succeeds (warn log, sign-out, continue unauthenticated) and when `clearTokens` save also fails (`middleware_jwt.go:344`: 500 error page, stop chain); brings `adminconsole/internal/middleware` standalone coverage `97.5% -> 100.0%`.
    - `reqctx/reqctx_test.go::TestReqctx_SafeModeRoundTripAndKeyIsolation` (added): covers `SafeModeFrom` false on empty context, `WithSafeMode` true/false round-trip, and key isolation from `JWTInfo` and `Settings`; brings `adminconsole/internal/reqctx` standalone coverage `66.7% -> 100.0%`.
- **Open gaps left recorded:**
  - `config/LoadAuthServerCheck` (`0.0%` standalone, `100.0%` cross-package via `cmd/goiabada-adminconsole`), `oauthclient/NewAuthServerHTTPClient` and `publicsettings/NewClient` `rootCAs != nil` TLS transport wiring (`50.0%` standalone, `100.0%` cross-package via `cmd/goiabada-adminconsole`), and `apiclient` (`97.3%` standalone), `publicsettings` (`91.4%` standalone / `98.3%` cross-package), and `sessionbackend` (`87.3%` standalone / `92.4%` cross-package) defensive request-construction / transport error paths.
  - Remaining baseline `go-mutesting` surviving mutants in `adminconsole/internal/oauthclient` (`48 -> 47`) and `adminconsole/internal/middleware` (`19 -> 12`) are largely equivalent mutations (defensive nil-client fallbacks, log-message branches, and arithmetic boundary equivalents), verified in `slice-23` below.
- **Uncovered statements from removals:** none — all 14 merges were proven duplicates at `e9d24f283`; standalone statement coverage rose in `internal/middleware` (`97.5% -> 100.0%`) and `internal/reqctx` (`66.7% -> 100.0%`), and held steady across all other nine packages (`apiclient` `97.3%`, `config` `93.3%`, `noredirect` `100.0%`, `oauthclient` `99.0%`, `pagination` `100.0%`, `publicsettings` `91.4%`, `sessionbackend` `87.3%`, `sessionkeys` `100.0%`, `upstreammetrics` `100.0%`).
- **Cross-tier observations (for #1055, #1056, #1057) and slice 22:**
  - Slice-20 holds **two** `go-mutesting` baseline targets (`adminconsole/internal/oauthclient` and `adminconsole/internal/middleware`), `0` cross-tier `M1`–`M15` lines, and `0` historical CI failure runs.
  - Slice-20 thoroughly owns the admin console's wire and security infrastructure: every `AuthServerClient` wire contract, body-size ceiling, redirect refusal, deadline, and query redaction; `TokenClient` HTTP Basic auth, RFC 6749 error conformance, single-use grant detachment, and response caps; `JWKSTokenParser` strict RS256/JWK/OIDC Core 12.2 validation, cache age, and coalesced refetching; `JWT` middleware refresh serialization, session fixation/sign-out/foreign-session handling, `RequiresScope` script-vs-navigation behavior, `PageLanguage`, and `SafeMode`; `config.Load` flag/env/CA/URL matrix; `publicsettings.Cache` singleflight + invalidation; `sessionbackend.HTTPBackend` retries and 401 refresh; `sessionkeys` gob rollback compatibility; `pagination` overflow bounds; `noredirect`; `reqctx`; and `upstreammetrics`.
  - Five slice-20 files reach `>= 1.00 s` under CI `-race` and are left to slice 22 (decision 7): `oauthclient/token_parser_strict_test.go` (`1.85 s` CI / `0.41 s` local; `TestIDToken_AcceptsTheAuthServersJWKS` `1.42 s` CI — 4096-bit RSA key generation), `apiclient/account_test.go` (`1.63 s` / `0.83 s` — first `i18n` catalog load in `apiclient`), `apiclient/executor_test.go` (`1.28 s` / `0.45 s` at baseline; now also includes `TestExecutor_TheCallsThatSendMailOutlastTenSeconds` waiting `10.75 s` for real 10 s vs 50 s deadlines, never removed for cost), `middleware/middleware_jwt_error_page_test.go` (`1.04 s` / `0.76 s` — first `i18n` catalog load in `middleware`), and `sessionkeys/token_response_test.go` (`1.03 s` / `1.01 s` — `TestStoredTokenResponse_APreviousBinaryReadsWhatItWrites` child re-exec).

##### `slice-21` — Parallelize auth server command tests (decision 7, benchmark)

- **Changes (`src/authserver/cmd/goiabada-authserver`):** added checkpointed SQLite snapshot helpers `writeSeededDatabase` (`main_signal_test.go`), `newMigratedTestMigrator` (`migrate_test.go`), and `newTestMigratorAt` (`migrate_email_case_test.go`) so tests whose subject is not migration or seeding copy pre-migrated/pre-seeded SQLite snapshots rather than replaying all migrations from empty; kept `runMainSignalledAtNoListener` (`main_signal_test.go`) only for legacy two-step bootstrap (`TestMain_ASignalDuringALegacyBootstrapStillSaysTheServerStopped`), while keeping both single-step startup-signal tables (`TestMain_AShutdownSignalDuringStartupStopsCleanly` and `TestMain_AStopLeavesTheSQLiteDatabaseInOneFile`) on the serial live-listener setup (`runMainSignalledAt`) so a delayed `SIGTERM` still finds the child able to wait for it and exit 0 cleanly (R1-2); and marked isolated tests and subtests (isolated temp dirs, databases, and held listeners) with `t.Parallel()`. Every test calling `freePort`/`freePorts`, mutating global `slog` or process env, using `holdTheFile`, or signalling the test process stays serial. Added 2 snapshot-helper tests (`TestWriteSeededDatabase_WritesIndependentCheckpointedCopies`, `TestNewTestMigratorAt_WritesIndependentCopiesAtTargetVersion`, bringing `slice-4` from `247` to `249` tests). No assertion was weakened.
- **Benchmark (`./run-tests.sh --type internal --race --no-build`, `authserver/cmd/goiabada-authserver` `ok` line, target `<= 75 s`):** `151.948 s → 59.072 s` (starting baseline at `30b99adef`: `151.3 s` and `149.4 s`; overall internal `-race` wall time dropped from `2m40s` to `1m4s`).
- **Flakiness proof:** passed 10 consecutive single-invocation `-race` runs (`for i in 1..10; do CGO_ENABLED=1 go test -race -count=1 ./cmd/goiabada-authserver/ || exit 1; done`: `62.28 s`, `60.57 s`, `58.75 s`, `59.24 s`, `58.60 s`, `57.12 s`, `57.49 s`, `57.11 s`, `55.04 s`, `59.85 s`).

##### `slice-22` — Settle the other costly tests (decision 7)

- **Basis:** full `-race` run of the three tiers CI runs under the detector (`./run-tests.sh --type modules --race --no-build` covering `internal`, `core`, and `adminconsole`) at `f62cd499a` (after slices 2–21). Out of **146** top-level tests `>= 1.00 s` plus **1** test whose parallel subtests took `10.75 s` (`TestExecutor_TheCallsThatSendMailOutlastTenSeconds`), **45** belong to `#1049`, **0** to `#1054`, and **23** to `src/authserver/cmd/goiabada-authserver` (settled in slice 21), leaving **79** in-scope tests across 32 packages.
- **Outcomes (all 79 recorded row-by-row in `unit-tests.csv`):** **38** made cheaper without weakening any assertion, **41** left as-is, **0** removed (and **2** helper tests added for new test-support behavior: `commondb::TestScriptedExec_OnEnterEndsContextBeforeWait` and `core/i18n::TestLoadCatalogFlat_ReturnsIndependentCopies`).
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

##### `slice-23` — Final baseline verification, `#872` closeout, and consolidated summary

- **Record check (`--final`):** `go run docs/development/test-audit/check-unit-record.go --final` passes cleanly:
  `OK: start(30b99adef)=1505 files/8355 tests, end=1504 files/8219 tests; record=8407 test rows, 1505 file lines` (`added=52`, `kept=6589`, `left to #1049=1388`, `left to #1054=9`, `merged=186`, `removed=2`, `renamed=4`, `rewritten=177`; files: `left to #1049=254`, `left to #1054=3`, `read=1247`, `removed=1`).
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
- **Consolidated open gaps left recorded (outside single-test local fixes):**
  - *Core & setup wizard:* `core/rfc3986` remaining low-level IPv4/IPvFuture/hex/percent-encoding boundary mutants (`64 -> 58` surviving after R1-9, candidate for targeted table/property tests); `goiabada-setup` `validatePort` digit-accumulation overflow and `validateObjectName` per-label 63-char RFC 1123 check (product behavior intentionally untouched in `#1053`), plus live-TTY/SQL-driver paths (`main.go`, `prompt.go`, `dbcheck.go`).
  - *Auth server:* live-engine CLI/generator paths (`cmd/schemadump`, `cmd/droptestdb`); `data/transaction_retry.go` (`RunInTransactionRetryingConflict`), `data/pool.go` (`ApplyTo`), `internal/recovery/Run`, and `emaillinks/activation_lifetime.go` (exercised in `#1055`); `cleanup.Worker.Start/run` goroutine loop; `apihandlers` read/session endpoints covered at the integration tier (`#1056`: `HandleAccountConnectedClients*`, `HandleAccountConsentsGet`, `HandleGroup{Attributes,Members,Search}*`, `HandlePermissionUsersGet`, `HandleUser{Permissions,Attributes}*`, `HandlePhoneCountriesGet`, `HandleSession*`, `HandleAuditEventTypesGet`, `HandleClient{BrandPut,IntrospectionResourcesGet,PermissionsGet}`, `HandleResources*`, `HandleSettings{AuditLogs,Email,Tokens}Get`, `HandleSettingsKeyDelete`).
  - *Admin console:* low-coverage form/error-path branches in `adminsettingshandlers` (`HandleTokensPost`, `HandleAuditLogsPost`), `admingrouphandlers` (`HandleSettingsPost`), `adminresourcehandlers` (`HandleNewPost`, `HandleSettingsPost`), `adminclienthandlers` (`HandleGenerateNewSecretGet`), malformed multipart/JSON paths on picture/logo/session handlers, `accounthandlers/HandleLogoutPost` local session clear, missing newer-handler rows in `reqctx`/`request_context` sweeps, and 3 thin templates without dedicated `renderintegration` specs (`admin_users_picture.html`, `admin_groups_members_add.html`, `admin_resources_users_with_permission_add.html`).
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

- **Counts after #1054:** **4** tests in `src/authserver/internal/emaillinks/reset_links_test.go` (down from 7; net `-3` in the auth server unit tier, leaving 6 tests across the 3 Go unit link files from #1053's record) and **74** tests in the docs site's unit run (`npm test` in `site/`, down from 75; `site/checks/api-reference-links.test.mjs` goes from 6 to 5). The baseline numbers above, [unit-tests.csv](test-audit/unit-tests.csv), [unit-test-files.csv](test-audit/unit-test-files.csv), and [check-unit-record.go](test-audit/check-unit-record.go) remain unchanged for #1058's comparison.
- **Reviewed with nothing to change:** `site/checks/shipped-links.test.mjs` (7 tests), the other 5 tests of `site/checks/api-reference-links.test.mjs`, `starlight-links-validator`'s configuration in `site/astro.config.mjs`, `TestLinkCodeSurvivesTheRoundTrip` and `TestLinkCodeAlphabetIsUnreserved` in `src/authserver/internal/emaillinks/reset_links_test.go`, `src/authserver/internal/handlers/accounthandlers/sign_in_link_test.go` (1 test, all 7 subtests), `src/adminconsole/web/table_links_test.go` (1 test, 4 stylesheet subtests), and `src/authserver/tests/integration/consent_client_document_links_test.go` (3 tests).
- **For #1057 (`e2e/playwright`):** `e2e/playwright/tests/admin-console/clients/settings.spec.ts` (`the privacy policy and terms of service URLs are saved, and linked from the consent screen`) and the integration tier's `src/authserver/tests/integration/consent_client_document_links_test.go` both hold the two links' addresses, that they open a new tab (`target="_blank"` — asserted on the privacy link in the browser test, and on both links alongside `rel="noopener noreferrer"` in the integration tests), and that the terms link disappears when `termsOfServiceUrl` is unset; the integration tier alone exercises an empty privacy policy URL (terms-only and neither-set clients, plus DCR keeping same-host `policy_uri` and dropping off-host `tos_uri`), while the browser test alone holds the journey through the admin console (saved, reloaded, emptied), the links' accessible names, and that a link is visible.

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

