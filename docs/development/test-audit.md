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

