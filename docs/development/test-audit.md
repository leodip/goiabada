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

Reviewed `src/authserver/tests/integration` from `5209d4640` (unchanged from the `#1052` baseline at `b88190cb7`): **319 / 310** test files (`all / with tests`) and **1,985** declared top-level tests before (`2` `!race` in `fixture_email_lint_test.go`), **318 / 308** files and **1,794** declared top-level tests after (**-1** total file: **+1** helper file `parallel_db_gate_test.go`, **-2** deleted test files `token_amr_test.go` and `recreated_client_test.go`; **-191** top-level tests: **174** removed whole and **17** merged into surviving tests; `2` `!race` unchanged; all **235** `#1057`-paired tests keep their names and assertions). No server code, migration, API, or page changed; `#1052` baseline numbers above stay unchanged for `#1058`.

#### Counts, benchmark, four-engine runs, and SQL Server halves

- **Benchmark (`$PLACIDO_REPO/.placido/stack.sh run --type integration --db sqlite`):** **265 s → 74.912 s** (`ok github.com/leodip/goiabada/authserver/tests/integration 74.912s`; baseline `264.5`, `268.9`, and `264.7 s` in three placido gate runs on this 32-core host at `5209d4640`; target **≤ 120 s**, met by **45.1 s**, **-190.1 s / -71.7%** vs baseline).
- **Whole integration tier on all four engines** (unconstrained 32-core host, `$PLACIDO_REPO/.placido/stack.sh run --type integration --db <engine>`, one at a time, all passing):

| Engine | Files (all / with tests) | Top-level | Passed (`top + subtests`) | Skipped | Local `ok` time (baseline) |
|---|---:|---:|---:|---:|---|
| `sqlite` | 318 / 308 | 1,794 | 3,684 (1,794 + 1,890) | 0 | `74.912 s` (`265 s`) |
| `mysql` | 318 / 308 | 1,794 | 3,684 (1,794 + 1,890) | 0 | `195.607 s` |
| `postgres` | 318 / 308 | 1,794 | 3,684 (1,794 + 1,890) | 0 | `156.152 s` |
| `mssql` | 318 / 308 | 1,794 | 3,684 (1,794 + 1,890) | 0 | `267.202 s` |

- **Both SQL Server halves as CI runs them** (`GOMAXPROCS=4 ./run-tests.sh --type integration --db mssql --no-build --shard 1/2` and `--shard 2/2`, beside the interview's local `GOMAXPROCS=4` baseline and CI's baseline run `47515109003`; each half's top-level test seconds are split into tests `≥ 1 s` and `< 1 s`):

| Run | Half `1/2` `ok` | Half `2/2` `ok` | Difference | Half `1/2` subtotals (`≥ 1 s` / `< 1 s`) | Half `2/2` subtotals (`≥ 1 s` / `< 1 s`) |
|---|---:|---:|---:|---|---|
| CI baseline (`47515109003`) | `204.0 s` | `249.3 s` | `45.3 s` | `76.2 s` / `127.3 s` (72 costly across both halves; 1,913 small) | `95.3 s` / `154.0 s` (`19` of `45 s` in costly, `27` in small) |
| Local interview (`5209d4640`, `GOMAXPROCS=4`) | `253.0 s` | `254.5 s` | `1.5 s` | — | — |
| Local after (`#1056`, `GOMAXPROCS=4`) | `148.563 s` | `136.492 s` | `12.1 s` | `47.34 s` (17 tests) / `118.50 s` (880 tests) | `47.21 s` (16 tests) / `116.52 s` (881 tests) |

  In the after runs, half `1/2` ran `1,780` passed (`897 + 883`) and half `2/2` ran `1,904` passed (`897 + 1,007`), `0` skipped; summed top-level seconds (`165.84 s` in `1/2`, `163.73 s` in `2/2`) exceed wall time because the parallel waiting tests overlap, and the `12.1 s` wall difference is under `20 s` with both subtotals nearly equal (no balancing mechanism added, Decision 3). On this computer the two halves were already equal before the change (`253.0 s` vs `254.5 s`), so CI's imbalance does not show here and nothing here claims its cause was removed; the comparison that counts is CI's own two SQL Server integration jobs on the pull request, which `#1058` reads.
- **Flaky integration tests:** one fixture flake, accepted and not repaired — of CI's 118 failed runs in the audit's window (2026-10-12 to 2026-12-05), 6 name an integration test (9 tests, none twice, none passed on a rerun); 5 were on the pull request still building the test or its code, and the 1 on `main` (`TestAPIAccountExport_AnOldSignInSignsInAgainWithTheCode` on PostgreSQL in run `46802941479`, 2026-12-02) was the verifier refusing the current one-time code as a replay of the step two below it, which it does on purpose when neighboring 30-second steps give the same six digits (`#111`, about 1 sign-in in 500,000); the verifier stays as it is, and the test's fixture, which signs in twice with codes of neighboring steps, can fail this way again on an unchanged tree, a rare failure this audit accepts.

#### Tests removed or changed

All paths in the table below are under `src/authserver/tests/integration/`.

| File | Test | Outcome & timing | Change | Surviving check / mutation |
|---|---|---|---|---|
| `fixture_helpers_test.go` (+ 65 files) | `hashTestPassword` (128 fixture user hashes) | Cheaper (SQLite whole tier `269.790 s → 159.187 s`; PostgreSQL whole tier passing at `279.476 s`; baseline `265 s`, target `≤ 120 s`) | Added `hashTestPassword(t, password)` using `bcrypt.MinCost` (cost 4) and replaced all 128 direct `passwordhash.Hash` fixture calls; added `.golangci.yml` `forbidigo` rule forbidding `passwordhash.Hash` in `src/authserver/tests/integration/` alone. Server code and `internal/passwordhash` stay unchanged at cost 10. | Server verifies cost-4 hashes with the same code (mutating `hashTestPassword` to hash `password+"x"` fails `TestAPIAccountPasswordPut_Success` at `POST /auth/pwd`); calling `passwordhash.Hash` in an integration test fails `lint` (`forbidigo`). |
| `request_helpers_test.go` | `postToTokenEndpoint`, `postToTokenEndpointWithBasicAuth` (220 calls) | Strengthened helper (SQLite whole tier `161.121 s → 157.641 s`; MySQL/PostgreSQL/MSSQL sample `^Test(Token\|AuthTime\|APIGroups)` passing at `21.292 s` / `19.113 s` / `27.677 s`; no server defects found) | Required HTTP 200, `Cache-Control` containing `no-store`, `Pragma` containing `no-cache`, and `Content-Type` media type `application/json` on every response carrying `access_token`, `id_token`, or `refresh_token` (RFC 6749 section 5.1); required non-200 status on responses carrying `error` (RFC 6749 section 5.2, deliberately not holding exact 400/401 status, `WWW-Authenticate`, or refusal headers); added status and body to `postToTokenEndpointWithBasicAuth`'s non-JSON failure message. | Removing `Cache-Control: no-store` or `Pragma: no-cache` in `internal/handlers/handler_token.go` fails `TestToken_ClientCred_ClientSecretBasic_Success` and `TestToken_ClientCred_NoScopesGiven` on a rebuilt server; answering refusals with 200 fails `TestToken_ClientCred_ClientSecretBasic_WrongSecret` and `TestToken_ClientCred_ClientAuthFailed`. |
| `backchannel_logout*_test.go`, `api_users_connected_clients_test.go`, `api_account_export_test.go`, `token_authcode_test.go`, `auth_time_credential_instant_test.go`, `authorize_prompt_{login_consent,implicit}_test.go`, `ropc_auth_time_test.go`, `metrics_test.go`, `listener_test.go`, `parallel_db_gate_test.go` | 26 top-level parallel waiting tests (`TestBackchannelLogout_{AnAppThatFailsIsTriedAgain, AnExpiredSessionEndedByAHandoverTellsNobody, AHintedSignOutTellsOnlyTheAppThatSignedOut, AHintedSignOutByTheLastAppTellsIt, AHintlessSignOutOfAnExpiredSessionTellsNobody, ASignInOnTheSameDeviceTellsTheEarlierSessionsApps, AReusedCodeTellsNobody, DisablingAUserTellsEveryAppThatKnewThem, DisablingADisabledUserTellsNobody, DeletingAUserTellsEveryAppThatKnewThem, DeletingTheirOwnAccountTellsEveryAppThatKnewThem, AnAdministratorSettingThePasswordTellsEveryAppThatKnewTheUser, APasswordResetTellsEveryAppThatKnewTheUser, TheUsersOwnPasswordChangeTellsTheOtherSessionsApps, AnAdministratorWithdrawingAConsentTellsTheClient, AUserWithdrawingTheirConsentTellsTheClient, WithdrawingAConsentTellsASidRequiringClientOfEachValidSession, WithdrawingAConsentTellsASidRequiringClientOnNoValidSessionNothing, DisconnectingAConnectedClientTellsIt}`, `TestAPIUserConnectedClientDelete_EndsTheClientOnEverySessionAndTellsIt`, `TestAPIAccountExport_SigningInAgainKeepsTheOtherAppsSignedIn`, `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant`, `TestAuthTime_IsTheInstantTheCredentialWasAccepted`, `TestPromptLogin_NewAuthTime`, `TestROPC_RefreshKeepsThePasswordGrantsAuthTime`, `TestPromptNone_ImplicitAuthTimeCorrect`) | Cheaper (30-test top-level parallel group incl. 4 existing listener/metrics tests: SQLite `84.352 s → 14.797 s`, MSSQL default `89.442 s → 19.891 s`, MSSQL `GOMAXPROCS=4` `90.429 s → 23.994 s`; SQLite whole tier `159.241 s → 82.321 s`, target `≤ 120 s`) | Marked all 26 waiting tests `waitInParallel(t)` (plus parallel subtests in the two `deadSessionCases` tests), keeping every 2 s quiet period, real ~15 s retry, real 10 s header timeout (both commented), 2 s `browserPause`, and 1.1 s `auth_time` sleep intact; replaced `requireDatabaseAuditLogs` writes with read-only `requireDatabaseAuditLogsEnabled` after `t.Parallel()`; used per-client ROPC/implicit overrides instead of global settings writes; scoped `disconnectedClientEntries` by `userId`; called `holdOffCleanupSweep` in `deadSessionCases`; moved `TestMetrics_TheTokenEndpointCountsWhatItIssuesAndRefuses` and `TestMetrics_TheListenerCountsTheRequestsTheServerAnswers` to serial because parallel tests share their counters; added `parallel_db_gate_test.go` for SQLite two-process WAL writes and SQL Server non-RCSI `StartNewUserSession` round-trips. All 3 `#1057`-paired waiting tests kept their exact names and assertions. | 10/10 SQLite (`16.7–19.3 s`), 3/3 MySQL (`16.8–19.1 s`), 3/3 PostgreSQL (`16.9–18.7 s`), 3/3 MSSQL (`20.2–22.6 s`), plus whole SQLite tier (`82.321 s`). Mutating `implicitEnabled := true` → `false` in `TestPromptNone_ImplicitAuthTimeCorrect` fails the test (proving no leaked global implicit setting). |
| `backchannel_logout_sign_outs_test.go` | `TestBackchannelLogout_ASignInOverTheCapTellsTheEndedSessionsApps`, `TestBackchannelLogout_ASignInOverTheCapEndingAnExpiredSessionTellsNobody` → `TestBackchannelLogout_ASignInOverTheCap` (`/tells_the_ended_sessions_apps`, `/ending_an_expired_session_tells_nobody`) | Merged 2→1 & cheaper (SQLite `4.204 s → 2.182 s`, MSSQL default `4.755 s → 2.689 s`, MSSQL `GOMAXPROCS=4` `4.784 s → 2.627 s`) | Grouped the two waiting session-cap tests as `waitInParallel(t)` subtests under one serial parent that calls `withSessionCap(t, 2)` once and restores the row after both finish (added `holdOffCleanupSweep` in the expired-session subtest; neither test is in `#1057`'s pairing). | Every assertion kept; mutating `withSessionCap(t, 2)` → `20` in the parent fails `TestBackchannelLogout_ASignInOverTheCap`. |
| `auth_time_credential_instant_test.go` | `TestAuthTime_MaxAgeIsMeasuredFromTheLastSignIn` | Cheaper (SQLite `2.120 s → 0.114 s`, MSSQL `2.401 s → 0.363 s`; baseline CI MSSQL half `2/2`) | Parameterized `runCeremonyWithPause(..., pause)` and passed `0` here instead of `browserPause` (2 s): this test only used the ceremony to obtain a `sid` before `ageSession` immediately overwrote `Started`, `AuthTime`, and `LastAccessed` in the database, never reading the ceremony's timestamps. | Every assertion kept; mutating `authenticatedAt := us.AuthTime` → `us.Started` in `internal/record/user_session.go` fails this test on a rebuilt server. |
| `dynamic_client_registration_test.go`, `dcr_dpop_test.go`, `dcr_backchannel_logout_test.go` | `TestDCR_RefusalsForBoundsAndInconsistentGrantsCreateNothing` (CI MSSQL `2/2`), `TestDCR_ARefusedSignOutRedirectURICreatesNothing` (CI MSSQL `2/2`, `#1057`-paired), `TestDCR_ADPoPBoundAccessTokensThatIsNotABooleanCreatesNothing` (CI MSSQL `2/2`, `#1057`-paired), `TestDCR_ARefusedBackchannelLogoutSettingCreatesNothing` (CI MySQL-only `1.05 s`, `#1057`-paired) | Cheaper (MSSQL halves: `6.99→0.04 s`, `1.78→0.01 s`, `1.76→0.02 s`, `1.77→0.01 s`; MySQL half `2/2` for backchannel: `2.30→0.01 s`; SQLite whole tier: `0.68→0.03 s`, `0.17→0.01 s`, `0.17→0.01 s`, `0.16→0.01 s`) | Replaced `countClientsThroughTheAdminAPI` (`GET /api/v1/admin/clients`, which runs `3N+1` child-table queries over every client left by earlier tests) with serial `countClients(t)` over `database.GetAllClients` (1 query over the exact same client table); removed unused `countClientsThroughTheAdminAPI` and redundant `createAdminClientWithToken` calls. | Every assertion and `#1057`-paired name kept; raising `RedirectURIsMaxPerClient` by 1 in `handler_dynamic_client_registration.go` fails `TestDCR_RefusalsForBoundsAndInconsistentGrantsCreateNothing` on a rebuilt server (both status and `countClients`). |
| `token_flow_liveness_test.go` | `TestFlowLiveness_RevocationDuringRefusalStaysFinal` (CI MSSQL `2/2`), `TestFlowLiveness_EachFlowJudgedByItsOwnSwitch` (CI MSSQL `2/2`), `TestFlowLiveness_ClientCredentialsOffAndOn` (CI MSSQL `2/2`), `TestFlowLiveness_ClientMadePublicEndsClientCredentialsToken` (newly ≥ 1 s on local MSSQL) | Cheaper (MSSQL halves: `4.17→0.87 s`, `3.57→0.27 s`, `2.29→0.14 s`, `1.14→0.11 s`; MySQL half `2/2` for `ClientMadePublic`: `1.48→0.11 s`; SQLite whole tier: `0.51→0.19 s`, `0.39→0.07 s`, `0.26→0.03 s`, `0.13→0.02 s`) | Switched liveness probes from `GET /api/v1/admin/clients` (`3N+1` queries across all accumulated clients) to `GET /api/v1/admin/clients/{id}` (single client, guarded by the identical `scopesClientsRead` bearer middleware). | Every assertion kept; dropping `!verdict.Client.ClientCredentialsEnabled` in `internal/liveness/liveness.go` fails `TestFlowLiveness_ClientCredentialsOffAndOn` at `GET /api/v1/admin/clients/{id}` on a rebuilt server. |
| `authorize_request_syntax_test.go`, `authorize_dpop_jkt_test.go` | `TestAuthorize_AnImpossibleS256ChallengeIsRefused` (`#1057`-paired), `TestDPoPJkt_AuthorizationRequestRefusals` (`#1057`-paired) | Cheaper (MSSQL halves: `1.40→0.17 s`, `1.32→0.18 s`; MySQL half `2/2` for `DPoPJkt`: `0.87→0.15 s`; SQLite whole tier: `0.17→0.03 s`, `0.15→0.03 s`) | Added `answeredAtOnceWith(t, browser, url)` and reused one signed-in browser across the 15 S256 refusal subtests and 14 `dpop_jkt` refusal subtests instead of running a full sign-in ceremony per refusal (immediate error redirects leave the session untouched). | Every subtest, assertion, and `#1057`-paired name kept; skipping `sha256Base64URL.DecodeString` in `internal/protocolvalidation/pkce.go` fails both tests on a rebuilt server. |
| `authorize_dpop_jkt_test.go` | `TestDPoPJkt_IsCarriedThroughEveryStepToTheCode` (`#1057`-paired) | Cheaper & commented (MSSQL half `2/2`: `1.76→1.52 s`; MySQL half `2/2`: `1.08→0.95 s`; SQLite: `0.19→0.18 s`) | Reused one `createSessionWithACRLevel1` browser across the 4 SSO and `prompt=none` subtests (saving 3 full password sign-ins) and added a timing comment for the 14 remaining end-to-end ceremony subtests across all 7 paths. | Every subtest, assertion, and `#1057`-paired name kept. |
| `logout_browser_session_test.go`, `logout_post_parking_test.go`, `logout_self_registered_return_test.go` | `TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent` (CI MSSQL `2/2`), `TestLogout_PostParking_QueryBeatsBody_EmptyState_AndEncryptedHint` (CI MSSQL `2/2`), `TestLogout_SelfRegisteredClient_ReturnNeedsBrowserSignedInToHintedSession` (CI MSSQL `2/2`, `#1057`-paired) | Cheaper & commented where still > 1 s on MSSQL (MSSQL half `1/2`: `1.50→1.13 s`, `1.10→0.78 s`, `1.43→1.25 s`; SQLite: `0.26→0.16 s`, `0.22→0.14 s`, `0.29→0.24 s`) | Added `createLogoutHintSession(t)` (one `openid` ceremony yielding a session-bound `id_token` with `sid`) replacing paired `createOfflineGrant` + `sessionBoundGrantOnSameSession` (2 ceremonies + consent screen) in all three tests; reused one DCR client across the 7 fresh-user sign-ins in `SelfRegisteredClient` (`registerSelfRegisteredLogoutClient`); added timing comments to the two still > 1 s on MSSQL. | Every subtest, assertion, and `#1057`-paired name kept; verified across all 4 engines. |
| `recovery_code_notice_test.go` | `TestAPIAccountRecoveryCodesPost_TellsTheUserANewSetWasMade`, `TestAPIAccountRecoveryCodesPost_SendsNothingWhereNoneMayGo` (CI MSSQL `2/2`) | Cheaper (MSSQL halves: `1.06→0.77 s`, `1.01→0.72 s`; MySQL half `2/2` for `SendsNothing`: `0.72→0.46 s`; SQLite: `0.38→0.30 s`, `0.27→0.17 s`) | Added `consoleNoticeUser` creating the user directly in the DB before `consoleAccessToken`, eliminating 3 thrown-away `passwordNoticeUser` full sign-in ceremonies and test clients per test. | Every assertion kept; verified across all 4 engines. |
| `device_cookie_test.go` | `TestDeviceCookie_EndingTheSessionKeepsIt` (CI MSSQL `2/2`) | Cheaper (MSSQL half `1/2`: `1.00→0.90 s`; SQLite: `0.17→0.12 s`) | Added `newDeviceFixtureWithAdmin` so only the admin-API subtest mints an admin client/token, and skipped token exchange and `manage-account` consent setup in the two subtests that do not read tokens. | Every assertion kept; verified across all 4 engines. |
| `api_grant_ceiling_test.go`, `api_target_ceiling_test.go`, `api_membership_ceiling_test.go` | `TestTargetCeiling_AGranularTokenCannotWriteToAnAdministratorUser`, `TestTargetCeiling_AGranularTokenStillWritesToOrdinaryUsersAndGroups`, `TestMembershipCeiling_AGranularTokenCannotMoveAUserThroughAnAdministrativeGroup` (all 3 newly ≥ 1 s on local MSSQL) | Cheaper & commented (MSSQL halves: `1.52→1.47 s`, `4.99 s` checkpoint / `1.40 s` solo → `1.27 s`, `1.00→0.98 s`; SQLite: `0.15→0.15 s`, `0.15→0.15 s`, `0.11→0.11 s`) | Cached immutable seeded built-in `authserver` permission IDs in `authServerPermissionID` (eliminating ~300 redundant SQL lookups across the 92 ceiling subtests) and added timing comments explaining the 42 / 26 / 24 live route + audit-log subtests. | Every assertion kept; verified across all 4 engines. |
| `assertion_helpers_test.go`, `legal_acceptance_test.go` (+ `authorize_existing_session_test.go`, `authorize_no_session_consent_test.go`, `authorize_no_session_no_consent_test.go`, `fixture_helpers_test.go`) | `assertStampedSince` (44 calls across 31 tests + 3 session fixtures, incl. `TestLegalAcceptance_ASignInWithADocumentOwedLandsOnTheStepAndAcceptRecordsTheVersion`) | Clock (`[started - 1m, after + 1m]`) | Widened `assertStampedSince` from ±1 µs to unpadded `[started - 1m, after + 1m]` and dropped `legal_acceptance_test.go`'s `-1 s` padding on `started`. | Mutating `AcceptedAt: now` → `now.Add(-2*time.Minute)` in `internal/legaldocuments/acceptance.go` fails `TestLegalAcceptance_ASignInWithADocumentOwedLandsOnTheStepAndAcceptRecordsTheVersion` on a rebuilt server; verified on all 4 engines. |
| `api_account_export_test.go` | `TestAPIAccountExport_AFreshSignInDownloadsTheUsersOwnDocument` | Clock (`[before - 1m, after + 1m]`) | Bracketed `getAccountExport` with unpadded `before`/`after` and replaced lower-only `before.Truncate(time.Second)` check on `document.ExportedAt` with `[before - 1m, after + 1m]`. | Mutating `ExportedAt` `+2m` in `internal/userexport/userexport.go` fails this test at the upper bound on a rebuilt server; verified on all 4 engines. |
| `api_user_export_test.go` | `assertTheExport` (`TestAPIUserExport_AnswersTheUsersDocument`, `TestAPIUserExport_GzipForACallerThatAcceptsIt`) | Clock (`[before - 1m, after + 1m]`) | Bracketed `getUserExport` with unpadded `before`/`after` and replaced `WithinDuration(before, 1m)` + lower `before.Truncate(time.Second)` with `[before - 1m, after + 1m]`. | Mutating `ExportedAt` `+2m` in `internal/userexport/userexport.go` fails `TestAPIUserExport_AnswersTheUsersDocument` on a rebuilt server; verified on all 4 engines. |
| `api_account_email_verification_test.go` | `TestAPIAccountEmailVerificationSend_Success` | Clock (`[before - 1m, after + 1m]`) | Widened `EmailVerificationCodeIssuedAt` from `[before - 1µs, after + 1µs]` to `[before - 1m, after + 1m]`. | Verified on all 4 engines. |
| `api_user_email_verification_code_test.go` | `TestAPIUserEmailVerificationCodePost_Success` | Clock (`[before - 1m, after + 1m]` + stored-vs-wire ±1 µs) | Widened `EmailVerificationCodeIssuedAt` from ±1 µs to `[before - 1m, after + 1m]`; changed `VerificationCodeExpiresAt` from clock-bounded `[before + 5m, after + 5m]` to `EmailVerificationCodeIssuedAt + 5m` within 1 µs (column/wire precision). | Mutating `issuedAt` `-2m` and `expiresAt` `+1s` in `internal/handlers/apihandlers/handler_api_user_email_verification_code.go` both fail this test on a rebuilt server; verified on all 4 engines. |
| `ropc_auth_time_test.go` | `TestROPC_RefreshOfAFamilyStartedDaysAgoReportsThatStart` | Clock (`[before - 1m, after + 1m]`) | Bracketed `f.refresh` with unpadded `before`/`after` and replaced lower-only `iat >= before` (Unix seconds, 0 slack) with `WithinRange` `[before - 1m, after + 1m]`. | Still distinguishes `iat` (refresh) from `auth_time` (`72 h` earlier); verified on all 4 engines. |
| `api_groups_get_test.go` | `TestAPIGroupsGet_EnhancedResponseStructure` | Clock (`[before - 1m, after + 1m]`) | Bracketed `CreateGroup` with unpadded `before`/`after` and replaced lower-only `After(now - 1m)` on `CreatedAt`/`UpdatedAt` with two-sided `[before - 1m, after + 1m]`. | Verified on all 4 engines. |
| `keep_signed_in_cookie_test.go`, `session_refresh_test.go` | `TestKeepSignedIn_APageRefreshSendsTheCookieAgainAsTheSettingAnswers`, `TestSessionRefresh_APageRequestPastTheThresholdSendsTheCookieWithTheRowsNewExpiry`, `TestSessionRefresh_APageRequestSendsASignInInProgressItsCookieWithTheRowsNewExpiry` | Clock (`[before + MaxAge - 1m, after + MaxAge + 1m]`) | Bracketed the page GET with unpadded `before`/`after` and replaced `InDelta(time.Until(row.ExpiresAt).Seconds(), MaxAge, 3)` with `WithinRange(row.ExpiresAt, before + MaxAge - 1m, after + MaxAge + 1m)`. | Verified on all 4 engines. |
| `authorize_prompt_discovery_test.go` | `TestDiscovery_PromptValuesSupported` | Removed (1) | Strict subset of `TestDiscovery_PromptValuesSupportedIsArray` (same file, same route, additionally asserting the raw JSON array and exact `["none","login","consent"]` elements) and unit `TestHandleWellKnownOIDCConfigGet`. | Dropping `"consent"` from `PromptValuesSupported` in `internal/handlers/handler_well_known_oidc_config.go` fails `TestDiscovery_PromptValuesSupportedIsArray` on a rebuilt server. |
| `authorize_prompt_none_token_test.go` | `TestPromptNone_ClientDefaultACRSatisfied`, `TestPromptNone_SubClaimConsistent`, `TestPromptNone_NoncePreserved`, `TestPromptNone_PKCESupported` | Removed (4) | `ClientDefaultACRSatisfied` is a strict subset of `TestPromptNone_ValidSession_SilentCodeIssuance` (`authorize_prompt_validation_test.go`); `SubClaimConsistent`, `NoncePreserved`, and `PKCESupported` are strict subsets of `#1057`-paired `TestPromptNone_CodeExchange` (same file, which exchanges a `prompt=none` code with a new PKCE pair and asserts `access_token`, `id_token`, `nonce`, and `sub == user.Subject`). | Dropping `Nonce` in `internal/authflow/authorization.go` fails `TestPromptNone_CodeExchange`; dropping `State` in `internal/authflow/silent_authentication.go` fails `TestPromptNone_ValidSession_SilentCodeIssuance` (both on rebuilt servers). |
| `authorize_prompt_none_test.go` | `TestPromptNone_OTPConfigChanged_ReturnsInteractionRequired`, `TestPromptNone_ConsentExists_Success`, `TestPromptNone_RequestSubsetOfConsent` | Removed (3) | `OTPConfigChanged_ReturnsInteractionRequired` (`#242`) is a strict subset of `TestPromptNone_OTPConfigChanged_RefusalWritesNothing` (same file, same `level2_optional` setup and first request, plus second request and unchanged-counter check; explanatory comment preserved on the survivor); `ConsentExists_Success` uses `ConsentRequired: false` and repeats `TestPromptNone_ValidSession_SilentCodeIssuance`; `RequestSubsetOfConsent` repeats `TestPromptNone_FullConsentCoverage` (which already requests strict subset `"openid profile"` of stored `"openid profile email"`). | Ignoring `ceremony.StepUpOTPConfigChanged` in `internal/authflow/silent_authentication_decide.go` fails `TestPromptNone_OTPConfigChanged_RefusalWritesNothing`; inverting `!userconsent.Covers` in `silent_authentication_decide.go` fails `TestPromptNone_FullConsentCoverage` (both on rebuilt servers). |
| `authorize_prompt_none_response_test.go` | `TestPromptNone_Error_QueryModeDefault`, `TestPromptNone_Error_QueryModeExplicit`, `TestPromptNone_Success_QueryMode`, `TestPromptNone_StateEchoedOnError`, `TestPromptNone_StateEchoedOnSuccess` | Removed (5) | Strict subsets of `TestPromptNone_NoSession_ReturnsLoginRequired` and `TestPromptNone_ValidSession_SilentCodeIssuance` (`authorize_prompt_validation_test.go`) and `TestAuthorizationResponseIss_AnErrorCarriesTheDiscoveryIssuer` / `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer` (`authorization_response_iss_test.go`, covering default and explicit `query` modes with `error`/`code` and `state`). Fragment, `form_post` (`#1057`-paired), and `NoStateInRequest` stay. | Dropping `state` on client errors in `internal/handlers/client_error_responder.go` fails `TestPromptNone_NoSession_ReturnsLoginRequired` and `TestAuthorizationResponseIss_AnErrorCarriesTheDiscoveryIssuer`; dropping `state` on silent success in `internal/authflow/silent_authentication.go` fails `TestPromptNone_ValidSession_SilentCodeIssuance` and `TestAuthorizationResponseIss_ACodeCarriesTheDiscoveryIssuer` (both on rebuilt servers). |
| `authorize_prompt_validation_test.go` | `TestPrompt_ConflictNoneConsent`, `TestPrompt_ConflictNoneLoginConsent`, `TestPrompt_CaseSensitivityUppercase`, `TestPrompt_CaseSensitivityMixed`, `TestPrompt_EmptyParameter`, `TestPrompt_URLEncodedSpaces` | Removed (6) | Conflict variants hit the same `hasNone && len(values) > 1` branch held on the wire by `TestPrompt_ConflictNoneLogin` and per-case by unit `TestValidatePrompt_ConflictNoneWith{Consent,LoginConsent}`; case variants hit the same `!validValues[v]` branch held on the wire by `TestPrompt_InvalidValue` and per-case by unit `TestValidatePrompt_CaseSensitive_{Uppercase,MixedCase}`; `EmptyParameter` is held on the wire by `TestPrompt_WhitespaceOnlyParameter/an_empty_prompt_is_absent` and unit `TestValidatePrompt_EmptyString`; `URLEncodedSpaces` (`prompt=login%20consent`) is a strict subset of `TestPromptLoginConsent_Combined` (`authorize_prompt_login_consent_test.go`). | Disabling `hasNone && len(values) > 1` or lowercasing `validValues[v]` in `internal/protocolvalidation/authorize_validator.go` fails the unit `TestValidatePrompt_*` survivors; refusing empty `prompt` fails `TestPrompt_WhitespaceOnlyParameter`; disabling `f.promptLogin` in `internal/authflow/authorization_decide.go` fails `TestPromptLoginConsent_Combined` on a rebuilt server. |
| `authorize_request_scope_validation_test.go` | `TestAuthorize_ValidateRequest_CodeChallengeIsMissing`, `TestAuthorize_ValidateRequest_CodeChallengeInvalid` | Removed (2) | Both hit the single `if !isBase64URLSHA256(input.CodeChallenge)` branch held on the wire by `#1057`-paired `TestAuthorize_AnImpossibleS256ChallengeIsRefused` (`authorize_request_syntax_test.go`, covering 42-char, 128-char, and 13 other invalid forms) and at the unit tier by `TestValidateRequest_CodeChallengeGrammar` (`internal/protocolvalidation/pkce_test.go`, covering empty string and both PKCE branches). | Disabling `!isBase64URLSHA256(input.CodeChallenge)` in `internal/protocolvalidation/authorize_validator.go` fails `TestAuthorize_AnImpossibleS256ChallengeIsRefused` on a rebuilt server. |
| `authorize_id_token_hint_test.go` | `TestIDTokenHint_NoPrompt_MismatchedUser_BlocksBeforeBinding` | Removed (1) | Strict subset of `TestAuthCompleted_AHintMismatchIsRefusedBeforeAnythingIsBound` (`authorize_completed_before_binding_test.go`), which runs the same prompt-less mismatched-user flow and additionally asserts `login_required`, exact description, `state`, and that no session or consent was bound. | Disabling the hint-mismatch guard in `internal/authflow/completion_decide.go` fails `TestAuthCompleted_AHintMismatchIsRefusedBeforeAnythingIsBound` on a rebuilt server. |
| `authorize_unsupported_request_params_test.go` | `TestAuthorize_RequestParameter_RejectedAcrossResponseModes`, `TestAuthorize_RequestURIParameter_RejectedAcrossResponseModes` | Removed (2) | Pure cross-product over `response_mode`: `ValidateUnsupportedRequestParameters` returns a `ClientRefusal` routed through `HandleAuthorizeGet`'s single `redirToClientWithError` path, already held for `request`/`request_uri` in default mode by `TestAuthorize_RequestParameter_RejectedAsUnsupported` and `TestAuthorize_RequestURIParameter_RejectedAsUnsupported` (same file) and across `query`/`fragment`/`form_post` by `TestAuthorize_ValidateRequest_{Query,Fragment,FormPost}ResponseMode` and `TestAuthorizationResponseIss_AnErrorCarriesTheDiscoveryIssuer`. | Disabling `input.HasRequest` in `internal/protocolvalidation/authorize_validator.go` fails `TestAuthorize_RequestParameter_RejectedAsUnsupported` on a rebuilt server. |
| `consent_client_display_test.go` | `TestConsent_ClientDisplay_ShowDisplayName`, `TestConsent_ClientDisplay_ShowLogo_WithLogo`, `TestConsent_ClientDisplay_ShowDescription` | Removed (3) | Single-flag wire runs subsumed by `TestConsent_ClientDisplay_AllEnabled` and `#1057`-paired `TestConsent_ClientDisplay_AllDisabled` (same file, rendering all four display elements enabled and disabled on `/auth/consent`), with every individual flag and fallback held at the unit tier by `TestGetClientDisplayInfo` (`internal/authflow/client_display_test.go`), `TestClient_NameForUsers`, and `TestClient_DescriptionForUsers` (`internal/record/client_test.go`). | Disabling `client.ShowLogo` in `internal/authflow/client_display.go` fails `TestConsent_ClientDisplay_AllEnabled` on a rebuilt server. |
| `authorize_no_session_consent_test.go` | `TestAuthorize_NoExistingSession_ACRLevel2{Optional,Mandatory}_Pwd_OTP{Disabled,Enabled}_ConsentIsRequired_ConsentIs{PartiallyGranted,Cancelled}` (8 tests) | Removed (8) | Pure Cartesian product of ACR/OTP setup × consent decision: `ConsentPrompt.Run` and `ConsentSubmission.Run` (`internal/authflow/consent.go`) do not branch on `ACRLevel` or `OTPEnabled`. All 5 ACR/OTP paths stay covered through `/auth/consent` by their 5 `ConsentIsFullyGranted` tests (same file), while partial consent, cancel (`#1057`-paired, with `#141` replay check), and 11-scope positional checkboxes (`#79`) stay covered on `ACRLevel1`. | Always ticking checkboxes in `internal/authflow/consent_decide.go` fails `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsPartiallyGranted`; changing cancel's `access_denied` code in `internal/authflow/consent.go` fails `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled` (both on rebuilt servers). |
| `token_general_test.go`, `token_invalid_client_test.go`, `token_authcode_basicauth_test.go`, `token_refresh_public_client_test.go` | `TestToken_ClientDoesNotExist`, `TestToken_AuthCode_ClientSecretBasic_WrongSecretChallenge`, `TestToken_AuthCode_ClientSecretBasic_WrongSecret`, `TestToken_Refresh_PublicClient_PresentingASecret_IsRefused` | Removed (4) | Strict repeats of `#1057`-paired `TestToken_InvalidClient_OneShapeOverBothTransports` (`token_invalid_client_test.go`, holding 401, `WWW-Authenticate: Basic`, and `invalid_client` across both transports for unknown client, missing secret, and wrong secret) and `TestToken_ClientCred_APublicClientIsToldToRemoveItsSecretFirst` (`token_authenticates_first_test.go`, hitting the shared `clientauth.AuthenticateClient` public-client-with-secret check). | Disabling `subtle.ConstantTimeCompare` in `internal/clientauth/clientauth.go` fails `TestToken_InvalidClient_OneShapeOverBothTransports`; disabling `len(presentedSecret) > 0` fails `TestToken_ClientCred_APublicClientIsToldToRemoveItsSecretFirst` (both on rebuilt servers). |
| `token_authcode_test.go` | `TestToken_AuthCode_MissingRedirectURI`, `_ClientDoesNotExist`, `_CodeIsInvalid`, `_ConfidentialClient_NoClientSecret`, `_ConfidentialClient_ClientAuthFailed`, `_CodeReuse_ReturnsInvalidGrant`, `_CodeReuse_AccessTokenNoLongerWorks` | Removed (7) | Client-auth and missing-`redirect_uri` repeats of `TestToken_InvalidClient_OneShapeOverBothTransports` and `TestToken_AuthCode_TheClientIsAuthenticatedFirst` (`token_authenticates_first_test.go`); invalid-code repeat of `#1057`-paired `TestToken_AuthCode_WrongClient`; code-reuse repeats of `#1057`-paired `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant` and `_RevokesRefreshToken` (same file). | Disabling `len(input.RedirectURI) == 0` in `internal/protocolvalidation/token_grant_authorization_code.go` fails `TestToken_AuthCode_TheClientIsAuthenticatedFirst`; disabling `if wasReused` fails `TestToken_AuthCode_CodeReuse_RevokesOnlyItsOwnGrant` (both on rebuilt servers). |
| `token_clientcred_test.go` | `TestToken_ClientCred_ClientSecretBasic_WrongSecret`, `_FlowIsNotEnabled`, `_ClientSecretIsMissing`, `_ClientAuthFailed`, `_CrossResourcePermissionCollision` | Removed (5) | Client-auth repeats of `TestToken_InvalidClient_OneShapeOverBothTransports`; flow-disabled repeat of `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst` (`token_authenticates_first_test.go`); collision repeat of `TestToken_ClientCred_AuthServerScopeNotReachableByCollision` (`token_administrative_scope_test.go`). | Disabling `!client.ClientCredentialsEnabled` in `internal/protocolvalidation/token_grant_client_credentials.go` fails `TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst`; matching `PermissionIdentifier` instead of `ID` fails `TestToken_ClientCred_AuthServerScopeNotReachableByCollision` (both on rebuilt servers). |
| `token_refresh_test.go` | `TestToken_Refresh_ClientSecretBasic_WrongSecret`, `_ClientSecretIsMissing`, `_ClientAuthFailed`, `_MissingRefreshToken`, `_ConsentDoesNotIncludeScope`, `_TokenMarkedAsUsed` | Removed (6) | Client-auth repeats of `TestToken_InvalidClient_OneShapeOverBothTransports`; missing-token repeat of `TestDCR_AConfidentialClientIsHeldToTheMethodItRegistered` (`dcr_registered_method_test.go`); extra-scope repeat of `TestToken_Refresh_WithAdditionalScope` (same file); used-token repeat of `TestToken_Refresh_Replay_RevokesTokenFamily` (`token_refresh_replay_test.go`). | Disabling `len(input.RefreshToken) == 0` in `internal/protocolvalidation/token_grant_refresh_token.go` fails `TestDCR_AConfidentialClientIsHeldToTheMethodItRegistered`; disabling `!slices.Contains(scopesFromOriginal, inputScopeStr)` fails `TestToken_Refresh_WithAdditionalScope` (both on rebuilt servers). |
| `ropc_flow_test.go`, `ropc_auth_time_test.go` | `TestROPC_MissingUsername`, `_MissingPassword`, `_ConfidentialClient_InvalidSecret`, `_WithOfflineAccess`; `TestROPC_RefreshOfAFamilyStartedDaysAgoReportsThatStart` | Removed (5) | Missing-username/password repeats of `TestROPC_TheClientIsAuthenticatedFirst` (`token_authenticates_first_test.go`); bad-secret repeat of `TestToken_InvalidClient_OneShapeOverBothTransports`; `offline_access` repeat of `TestRFC9068_OfflineAccessNamesTheAuthServer` (`rfc9068_access_token_test.go`) and `TestROPC_RefreshToken_OpenIDOnly` (same file); backdated-`auth_time` repeat of `TestROPC_RefreshKeepsThePasswordGrantsAuthTime` (same file). | Disabling `len(input.Username) == 0` in `internal/protocolvalidation/token_grant_password.go` fails `TestROPC_TheClientIsAuthenticatedFirst`; dropping `IsOfflineAccessScope` fails `TestRFC9068_OfflineAccessNamesTheAuthServer`; replacing `parent.AuthenticatedAt.Time` with `now` in `internal/issuance/grant_refresh_token.go` fails `TestROPC_RefreshKeepsThePasswordGrantsAuthTime` (all on rebuilt servers). |
| `implicit_flow_test.go`, `implicit_response_mode_test.go`, `implicit_dpop_requirement_test.go`, `implicit_openid_consent_test.go` | `TestImplicitFlow_{ErrorInFragment,ValidateAccessToken,NonceInIDToken,AuthCodeFlowClient_CanAlsoUseImplicit,UnsupportedResponseType_HybridFlow,StatePreservation,EmptyState,WithResourcePermissions,MissingOpenIDScope_IDToken}`, `TestImplicitFlow_ResponseModeFormPost_CarriesTheTokensOfTheResponseType` (10 tests) + 3 subtests (`"response_mode="`, `"id_token token"` ×2) | Removed (10 tests, 3 subtests) | Repeats of surviving `TestImplicitFlow_{TokenResponseType,IDTokenResponseType,IDTokenTokenResponseType,ResponseModeQuery_IsRefusedInTheFragment,ResponseModeFormPost_PostsTheTokens,ConsentUntickedOpenID_LeavesEarlierConsentUntouched}`, `TestPromptNone_ImplicitFormPost`, and unit `TestValidateRequest_ResponseTypeSpellings`, `TestValidateRequest_OpenidScopeIsFoundThroughTheSharedSplitter`, `TestIssueImplicitTokens`, `TestHandleIssueGet_AClientRequiringDPoPIsRefusedAnImplicitAccessToken`. | Unit mutations on `authorize_validator.go`, `handler_auth_issue.go`, and `authflow/issuance_decide.go` fail those 4 unit tests; returning `"query"` in `handlers/authorization_response.go` fails `TestImplicitFlow_TokenResponseType` and `_ResponseModeQuery_IsRefusedInTheFragment`; narrowing `rtInfo.HasIDToken` in `authflow/consent_decide.go` fails `TestImplicitFlow_ConsentUntickedOpenID_LeavesEarlierConsentUntouched` (on rebuilt servers). |
| `dpop_cors_and_introspection_test.go` | `TestDPoPCORS_AnUnregisteredOriginIsGivenNoPermission/the_preflight` | Removed (1 subtest) | Strict repeat of `TestCORS_TheAnswersOnTheWire/a_preflight_from_an_unregistered_origin_asking_for_the_DPoP_header_is_refused` (`cors_test.go`); the live-POST subtest stays. | Returning `exists || true` in `internal/middleware/middleware_cors.go` fails `TestCORS_TheAnswersOnTheWire` on a rebuilt server. |
| `bearer_rfc6750_test.go` | `TestBearerRFC6750_TheSchemeIsCaseInsensitive`, `_TheFormMediaTypeIsCaseInsensitive`, `_AFormBodyThatDoesNotParseIsInvalidRequest` | Removed (3) | Pure middleware parsing rules already held case-for-case at the unit tier by `TestJWTAuthorizationHeaderToContext_{TheSchemeIsCaseInsensitive,EverySpellingOfTheFormMediaTypeIsAForm,ABodyThatDoesNotParseIsInvalidRequest}` (`internal/middleware/middleware_bearer_token_test.go`); the three wire-contract tests stay. | Mutating `strings.EqualFold`, `strings.ToLower(mediaType)`, and `r.ParseForm()` in `internal/middleware/middleware_bearer_token.go` fails all 3 unit tests. |
| `token_amr_test.go` (deleted), `token_attributes_claim_test.go`, `token_oidc_claims_test.go`, `token_phone_number_claim_test.go` | `TestToken_{AuthCode,Refresh}_AMR_IsArray`, `TestToken_AttributesClaim_EmailOnlyOmitsGroupsAndAttributes`, `TestToken_IDToken_OIDCClaims_{GlobalEnabled,ClientOverride_On,ClientOverride_Off}` (6 tests) + 3 subtests (`"implicit token"` row, `"typed with hyphens"`, `"fifteen digits with the calling code"`) | Removed (6 tests, 3 subtests; 1 file deleted) | `amr` array wire contract is held by `TestROPC_RefreshToken_OpenIDOnly` and `TestAuthOTP_TypedDigitsAreAccepted`; email-only omission, E.164 formatting variants, and 3-state client overrides are held by unit `TestGroupAndAttributeClaimsWithoutTheirScopes`, `TestAddOpenIDConnectClaims_PhoneNumberIsE164`, `TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_ClientOverride{On,Off}` and wire `TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope` (5 flows incl. `implicit id_token token`), `TestToken_NameClaim_IsTheFullName`, `TestToken_IDToken_OIDCClaims_GlobalDisabled`, `TestToken_PhoneNumber_IsE164AfterAnAdminAPISave` (2 subtests). | Unit mutations in `userclaims/userclaims.go` and `issuance/claims.go` fail all 3 unit tests; scalar `"pwd"` in `issuance/claims.go` fails `TestROPC_RefreshToken_OpenIDOnly`; passing `nil` scopes to `LoadGroupsAndAttributes` in `issuance/grant_implicit.go` fails `TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope/implicit_id_token_token`; inverting `includeOpenIDConnectClaimsInIDToken` fails `TestToken_NameClaim_IsTheFullName` (all on rebuilt servers). |
| `access_token_grant_test.go`, `token_administrative_liveness_test.go`, `token_permission_liveness_test.go`, `token_flow_liveness_test.go`, `client_row_binding_test.go`, `recreated_client_test.go` (deleted) | `TestAccessTokenGrant_RevokingTheUsersAuthStateEndsItsAccessTokens`; `TestAdminTokenLiveness_{NonAdministrativeTokenEndsWhenPermissionsRemoved,ClientPermissionsEndTokenWhenRemoved,TwoAdministrativeScopesOneLost,ClientTwoAdministrativeScopesOneLost}`; `TestUserTokenPermissionLiveness_{LostViaGroupRoutes,HeldDirectlyAndThroughGroup,OperatorAddedAuthServerPermissionRemoved,RevocationDuringNonAdminPermissionRefusalStaysFinal}`, `TestClientTokenPermissionLiveness_RevocationDuringNonAdminPermissionRefusalStaysFinal`; `TestFlowLiveness_AdminConsoleAuthorizationCodeHasNoExemption`; `TestClientRowBinding_AClientCredentialsTokenIsRefusedOnceANewClientTakesItsIdentifier`; `TestRecreatedClient_{AClientCredentialsToken,AnImplicitFlowToken}OfTheDeletedClientStaysRefused` (14 tests) + 5 subtests (`"operator-added authserver permission removed"`, 4 flow-revocation subtests) | Removed (14 tests, 5 subtests; 1 file deleted) | Every removed test or subtest repeated the same `liveness.Checker` branch (`auth_state_generation`, `PermissionNotHeld`, group-permission SQL `UNION`, `Revocable()` on `PermissionNotHeld`/`FlowDisabled`, `ClientCredentialsEnabled`, or `client_row` mismatch) already held on the wire by `TestCredentialChange_GenerationRoundTripsThroughTheToken`, `TestUserTokenPermissionLiveness_ManageAccountRemovedAndRestored`, `TestClientTokenPermissionLiveness_AdminAndCustomPermissionRefusesAdminAPIWithNoAudit`, `TestAdminTokenLiveness_{LostViaGroupRoutes,RevocationDuringRefusalStaysFinal,ClientRevocationDuringRefusalStaysFinal}`, `TestFlowLiveness_{AdminConsoleClientHasNoExemption,RevocationDuringRefusalStaysFinal}`, and `TestClientRowBinding_{AClientCredentialsToken,AnImplicitFlowToken}IsRefusedOnceAnOlderClientTakesItsIdentifier`. | Mutating each of those 7 checks in `internal/liveness/liveness.go` and the SQLite group `UNION` in `internal/data/commondb/user_permission.go` fails the named surviving integration tests on rebuilt servers. |
| `dcr_backchannel_logout_test.go`, `dcr_refusal_redirect_test.go`, `dynamic_client_registration_test.go` | `TestDCR_APublicClientsBackchannelLogoutURIEchoesItsFlagFalse`, `TestDCR_TheSessionRequiredFlagWithoutAURIIsStoredFalse`, `TestDCR_Refusal_AdministratorClientStillRedirects`, `TestDCR_{GrantType_Validation,TokenEndpointAuthMethod_Validation,ClientName_Validation,WellKnown_Metadata,MultipleRedirectURIs,RefusalsForBoundsAndInconsistentGrantsCreateNothing}` | Removed (9) | Validation-rule and flag-coercion matrices are held at the unit tier by `TestHandleDynamicClientRegistrationPost_{NoBackchannelLogoutURIStoresNeitherSetting,ARefusalNeverReachesTheTransaction,RefusesUnsupportedAuthMethodMarkupNameAndMissingRedirectURIs}` and `TestValidateDCRRequest_AClientNameTakesTheDescriptionBound`; non-DCR redirect, discovery `registration_endpoint`, and multi-URI persistence are held on the wire by `TestAuthorize_NoExistingSession_ACRLevel1_Pwd_ConsentIsRequired_ConsentIsCancelled`, `TestDiscovery_TheRFC8414AddressServesTheOIDCDocument`, and `TestDCR_ARegistrationAtTheBoundsIsStoredWhole`. | Unit mutations on `handler_dynamic_client_registration.go` fail all 4 unit tests; forcing `CreatedViaDCR` refusal in `client_error_responder.go`, hiding `registration_endpoint` in `handler_well_known_oidc_config.go`, and breaking after 1 URI in `handler_dynamic_client_registration.go` fail the 3 wire survivors on rebuilt servers. |
| `token_introspection_test.go`, `otp_enrolment_revokes_password_grants_test.go`, `session_bearer_revocation_test.go`, `stored_rule_breaking_redirect_uris_test.go`, `user_bound_token_test.go` | `TestIntrospect_FollowsA{CodeReused,ClientMadePublic,ConsentWithdrawn}`, `TestOTPEnrolment_NoPasswordGrants_WritesNoRevokedPasswordGrantsEntry`, `TestSession_ClientCredentialsToken_NoSidPassesThrough`, `TestUserBoundToken_EveryUserTokenPathStillWorks` (6 tests) + 3 subtests of `TestStoredPortOnlyHTTPURIs_RefusedAtSignInSignOutAndSaveUntilRemoved` | Removed (6 tests, 3 subtests) | `Introspect` repeats the same `if !verdict.Live()` gate held by `TestIntrospect_FollowsARevocationOfTheGrant` (keeping distinct session-ended and credential-change tests); OTP no-grants repeat held by `TestOTPEnrolment_AlreadyRevokedFamilyKeepsReasonAndTimeAndIsOmittedFromAudit`; client-credentials-no-`sid` repeat held by `TestToken_ClientCred_AdminAPI*` and `TestUserinfo_UserTokensWithOpenidAreAdmitted`; port-only save/sign-in repeats held by unit `TestHandleClientRedirectURIsPut_ARefusedSaveNeverOpensTheTransaction` and wire `TestAuthorize_ClientRedirectURI*` (keeping sign-out post-logout refusal); user-token-paths repeat held across all user-flow tests and `TestUserinfo_UserTokensWithOpenidAreAdmitted`. | Mutating `handler_introspect.go` (`!verdict.Live()`), `handler_api_account_otp.go` (`len(RevokedRefreshTokenJTIs) > 0`), `middleware/api_auth.go` (`auth_time` vs `sid`), and `apihandlers/uri_list_save.go` (`IsAbsoluteRedirectURI`) fails each named survivor (unit/rebuilt server). |
| `api_account_sessions_test.go` | `TestAPIAccountSessionDelete_ForbiddenOnOtherUsersSession` | Removed (1) | Strict subset of `TestAPIAccountSessionDelete_ForbiddenDoesNotTerminate` (same file, which asserts 403 plus unchanged session and still-working victim offline grant) and `TestAPIAccountSessionDelete_AnotherUsersDeadSessionIsForbidden` (plus unit `TestHandleAccountSessionDelete_ForbiddenDoesNotTerminate`). | Dropping `us.UserID != user.ID` in `internal/handlers/apihandlers/handler_api_account_sessions.go` fails `TestAPIAccountSessionDelete_ForbiddenDoesNotTerminate` on a rebuilt server. |
| `api_profile_picture_test.go` | `TestUserinfoPicture_InvalidSubject`, `TestUserinfoPicture_CacheHeaders` (merged into `TestUserinfoPicture_Success`), `TestProfilePicture_FullWorkflow` | Removed / merged (3) | `InvalidSubject` asserted vague `400 \|\| 404` on the same `user == nil` lookup held by `TestUserinfoPicture_NotFound` and unit `TestHandleProfilePictureGet_UnknownSubject` (`HandleProfilePictureGet` does not parse UUIDs); `CacheHeaders` folded its exact `Cache-Control: no-store, no-cache, must-revalidate` assertion into `TestUserinfoPicture_Success` (and unit `TestHandleProfilePictureGet_Success`); `FullWorkflow` concatenated steps already covered by the individual account and `/userinfo/picture` tests. | Returning `http.StatusOK` for `user == nil` in `internal/handlers/handler_profile_picture.go` fails unit `TestHandleProfilePictureGet_UnknownSubject`; changing `Cache-Control` to `"public"` fails `TestUserinfoPicture_Success` on a rebuilt server. |
| `api_groups_get_test.go`, `api_groups_delete_test.go`, `api_groups_update_test.go`, `api_groups_permissions_test.go` | `TestAPIGroupsGet_{EmptyGroups,MixedTokenInclusion}`, `TestAPIGroupDelete_ResponseStructure` (merged into `TestAPIGroupDelete_Success`), `TestAPIGroupUpdatePut_BooleanFlags`, `TestAPIGroupPermissionsPut_ComplexScenario` | Removed / merged (5) | `EmptyGroups` did not empty groups and repeated `TestAPIGroupsGet_Success`; `MixedTokenInclusion` and `BooleanFlags` repeated boolean flag DTO/update paths held by `TestAPIGroupsGet_Success`, `TestAPIGroupsGet_EnhancedResponseStructure`, `TestAPIGroupUpdatePut_Success`, and unit `TestToGroupResponse_MapsFieldsAndMemberCount`; `ResponseStructure` folded its JSON/`Content-Type` check into `TestAPIGroupDelete_Success`; `ComplexScenario` repeated `replaceSet` add/remove/keep already held by `TestAPIGroupPermissionsPut_{Success,AddPermissionsToEmptyGroup,RemoveAllPermissions}` and unit `TestReplaceSet`. | Inverting `IncludeInAccessToken` in `internal/apimapping/mapping.go` fails unit `TestToGroupResponse_MapsFieldsAndMemberCount`; inverting `group.IncludeInAccessToken` in `internal/handlers/apihandlers/handler_api_groups.go` fails `TestAPIGroupUpdatePut_Success` on a rebuilt server; disabling unwanted-key removal in `internal/handlers/apihandlers/replace_set.go` fails unit `TestReplaceSet`. |
| `api_groups_get_test.go`, `api_groups_delete_test.go`, `api_users_search_test.go`, `api_users_phone_test.go`, `api_users_sessions_test.go`, `api_user_email_verification_code_test.go` | `TestAPIGroupsGet_InvalidToken`, `TestAPIGroupDelete_InvalidToken`, `TestAPIUsersSearch_InvalidToken`, `TestAPIPhoneCountriesGet_InvalidToken`, `TestAPIUserSessionDelete_InvalidToken`, `TestAPIUserEmailVerificationCodePost_InvalidToken` | Removed (6) | Middleware bearer-token validation repeats across six routes under `/api/v1/admin`: each route keeps its `*_Unauthorized` wire guard test, while invalid-token rejection is held at the unit tier by `TestJWTAuthorizationHeaderToContext_InvalidBearerToken` (`internal/middleware/middleware_bearer_token_test.go`) and on the wire by `#1057`-paired `TestAPIAccountProfileGet_UnauthorizedAndScope` and `bearer_rfc6750_test.go`. | Bypassing `m.refusals.invalidToken` on decode error in `internal/middleware/middleware_bearer_token.go` fails unit `TestJWTAuthorizationHeaderToContext_InvalidBearerToken`. |
| `api_group_members_test.go`, `api_groups_attributes_test.go`, `api_groups_delete_test.go`, `api_groups_permissions_test.go`, `api_groups_single_test.go`, `api_groups_update_test.go`, `api_user_groups_get_test.go`, `api_user_groups_update_test.go`, `api_users_attributes_test.go`, `api_users_consents_test.go`, `api_users_crud_test.go`, `api_users_email_test.go`, `api_users_phone_test.go`, `api_users_profile_test.go`, `api_users_sessions_test.go` | 50 subtests across 25 `*_Invalid{,Group,User}ID` tables (`"empty ID"`, `"negative ID"`, `"zero ID"`, duplicate `"abc"`) + 4 identical `"empty key"` subtests in `{User,Group}Attribute{CreatePost,UpdatePut}_ValidationErrors` | Removed (54 subtests) | `"empty ID"` exercised router-level empty-segment 404, trailing-slash stripping, or 405 rather than handler ID parsing (the `#649` router-churn rows, held once by `internal/server/routes_answers_test.go`); `"negative ID"`/`"zero ID"` repeated the adjacent `*_NotFound` test's `row == nil` 404 path; `"abc"` duplicated `"invalid"` in `TestAPIUserDelete_InvalidID`; `"empty key"` serialized identically to `"missing key"`. Every route keeps its non-numeric 400 row and `*_NotFound` 404 test. | Changing 405 to 404 and not-found to 400 in `src/core/routing/router.go` fails unit `TestRegisterRoutes_AKnownPathByAnotherMethodIs405WithNoContent` and `TestRegisterRoutes_ANonCanonicalPathIs404`. |
| `api_users_crud_test.go`, `api_users_email_test.go`, `api_users_phone_test.go`, `api_users_profile_test.go`, `api_users_consents_test.go`, `api_users_search_test.go` | `TestAPIUserEmailPut_PartialUpdate`, `TestAPIUserProfilePut_{ValidGender,InvalidDateOfBirth}`, `TestAPIUserAddressPut_PartialAddress`, `TestAPIUserConsentDelete_WithClientDetails`, `TestAPIUsersSearch_WithPagination` (6 tests) + 15 subtests (`"email too long"` in `CreatePost_ValidationErrors`, 5 syntax rows in `EmailPut_InvalidEmail`, 5 rows in `PhonePut_ValidationErrors`, 4 rows in `UsersSearch_InvalidParameters`) | Removed (6 tests, 15 subtests) | `PartialUpdate` repeated `TestAPIUserEmailPut_Success`; `"email too long"` repeated `TestAPIUserCreatePost_AddressLengths/255_characters_is_refused`; email syntax, phone rules, 6 gender spellings, and DOB format are held at the unit tier by `TestValidateEmailAddress`, `TestValidatePhone`, `TestHandleUserProfilePut_StoresTheGenderWordForEitherSpelling`, and `TestValidateProfile_DateOfBirthFormat` while each route keeps wire success and refusal rows; `PartialAddress` repeated `Success` + `ClearAllFields`; `WithClientDetails` concatenated `ConsentsGet_Success`, `ConsentDelete_Success`, and `ConsentsGet_EmptyConsents`; `WithPagination` and 4 `InvalidParameters` rows repeated `MultiplePages`, `SizeLimit` (`200`/`201`), and the surviving zero/non-numeric boundary rows. | Unit mutations in `email_validator.go`, `phone_validator.go`, and `profile_validator.go` fail those 4 unit tests; rebuilt-server mutations in `handler_api_users_email.go` (`EmailVerified`), `handler_api_users_profile.go` (`AddressLine1` clearing), `handler_api_users_search.go` (`s <= 500`, ignoring `page`), and `handler_api_user_consents.go` (skipping `UserConsentsLoadClients`) fail `TestAPIUserEmailPut_Success`, `TestAPIUserAddressPut_ClearAllFields`, `TestAPIUsersSearch_{SizeLimit,MultiplePages}`, and `TestAPIUserConsentsGet_Success`. |
| `api_audit_logs_test.go`, `api_settings_audit_logs_test.go` | `TestAPIAuditLogsGet_{NewestFirst,DefaultPaging}` (merged into `TestAPIAuditLogsGet_Success`) + 7 subtests (`"size above the cap falls back to the default"` `size=500`, 4 invalid `userId` rows `""`/`"-4"`/`"4.0"`/`"99999999999999999999"`; `"one day"` and `"retention far above the maximum"` `100000`) | Removed / merged (2 tests, 7 subtests) | Both history-churn files had mechanical repo-wide churn only, plus clear repeats: `NewestFirst` and `DefaultPaging` folded their `Page==1`, `Size==20`, and newest-first order assertions into `TestAPIAuditLogsGet_Success`; `size=500` repeated `size=201`; invalid `userId` matrix is held at the unit tier by `TestHandleAuditLogsGet_AUserIDThatIsNotAPositiveIntegerIsRefused` (wire keeps `"abc"` and `"0"`); `"one day"` repeated `TestAPISettingsAuditLogsPut_Success` (`45`) and `100000` repeated `3651`. | Mutating `err != nil \|\| id <= 0` in `handler_api_audit_logs.go` fails unit `TestHandleAuditLogsGet_AUserIDThatIsNotAPositiveIntegerIsRefused`; mutating `size := 20` → `10` and `s <= 200` → `500` in `handler_api_audit_logs.go` fails `TestAPIAuditLogsGet_{Success,PagingParameterFallbacks}` on rebuilt servers; mutating `req.AuditLogRetentionDays > maxRetentionDays` → `100000` in `handler_api_settings_audit_logs.go` fails `TestAPISettingsAuditLogsPut_ValidationErrors` on a rebuilt server. |
| `api_brand_palette_test.go`, `api_brand_content_ceiling_test.go`, `api_clients_brand_test.go` | `TestAPIBrandPalette_TheCustomThemeIsNotListed`, `TestAPIClientBrand_TheCeilingOnAdministratorClients` (2 tests) + 8 subtests of `TestBrandContentCeiling_ManageSettingsCannotChangeTheReservedFields` (2 `support_contact` create sub-variants, 6 update sub-variants) | Removed (2 tests, 8 subtests) | `TheCustomThemeIsNotListed` is a strict subset of `TestAPIBrandThemes_ListsTheEightPresetsInDisplayOrder` (`api_brands_test.go`, asserting the exact 8 preset keys); `TheCeilingOnAdministratorClients` repeated `PUT clients brand` already in `clientTargetCeilingRoutes` (`api_client_target_ceiling_test.go` and `api_client_administrative_scopes_test.go`); the 8 brand-content sub-variants are held by unit `TestBrandContentCeiling_{CreateRefusesAnyReservedField,UpdateRefusesAnyChangeToReservedFields}` (`administrative_policy.go`), while the wire test keeps all three reserved field groups across create, update, multi-field, clear, name-clash, and pre-write validation. | Unit mutations in `internal/handlers/apihandlers/administrative_policy.go` (dropping `SupportURL`/`SupportPhone` or `Label`/`Labels` checks) fail both unit brand-content tests; appending `"custom"` in `handler_api_brands.go` fails `TestAPIBrandThemes_ListsTheEightPresetsInDisplayOrder` and bypassing `clientTargetCeilingAllows` in `handler_api_client_brand.go` fails `TestClientTargetCeiling_AGranularTokenCannotWriteToAnAdministratorClient/PUT_clients_brand` and `TestClientAdministrativeScopes_AnAllowedClientIsAnAdministratorClient/PUT_clients_brand` (on rebuilt servers). |
| `api_client_logo_test.go`, `api_clients_create_test.go`, `api_clients_delete_test.go`, `api_clients_oauth2_flows_update_test.go` | `TestClientLogo_{PublicEndpoint_CacheHeaders,PublicEndpoint_ContentMatchesUpload}` (merged into `TestClientLogo_PublicEndpoint_Success`), `TestClientLogo_FullWorkflow`; `TestAPIClientCreate_{EmptyDisplayName,DescriptionOnlyBackwardCompat}` (merged into `TestAPIClientCreate_Success`), `TestAPIClientCreate_{WithDisplayName,BothDescriptionAndDisplayName}`; `TestAPIClientGetPermissions_IncludesPermissions`; `TestAPIClientOAuth2FlowsPut_ImplicitGrantEnabled_{UseGlobalSetting,ExplicitEnable,ExplicitDisable}` (merged 3→1 `TriState`), `_ROPCEnabled_{UseGlobalSetting,ExplicitEnable,ExplicitDisable}`, `_ImplicitOnly_NoAuthCode`, `_ROPCOnly_NoOtherFlows` | Removed / merged (15 net tests) | `PublicEndpoint_Success` folded `Cache-Control`, quoted `ETag`, and SHA-256 content-match assertions while `FullWorkflow` concatenated existing individual logo tests; `Create` merged empty-display-name checks into `Success` while `WithDisplayName` and `BothDescriptionAndDisplayName` repeated `DisplayNameTrimmed` and `AmpersandsAndQuotesStoredVerbatim` (keeping `#1057`-paired `InsufficientScope`); `GetPermissions_IncludesPermissions` duplicated `TestAPIClientPermissions_Get_Success` (`api_client_permissions_test.go`); `HandleClientOAuth2FlowsPut` copies the 5 flags unconditionally, so the 3 single-state ROPC tests were strict subsets of `ROPCEnabled_TriState`, the 3 implicit tests merged into `ImplicitGrantEnabled_TriState`, and the `*Only` tests repeated `BothDisabledAllowed` + the tri-state tests. | Rebuilt-server mutations in `handler_client_logo.go` (`Cache-Control`), `handler_api_clients.go` (`ShowDisplayName: trimmedDisplayName == ""`; dropping `ImplicitGrantEnabled`/`ResourceOwnerPasswordCredentialsEnabled` assignment), and `handler_api_client_permissions.go` (skipping `ClientLoadPermissions`) fail `TestClientLogo_PublicEndpoint_Success`, `TestAPIClientCreate_{Success,DisplayNameTrimmed,AmpersandsAndQuotesStoredVerbatim}`, `TestAPIClientOAuth2FlowsPut_{ImplicitGrantEnabled,ROPCEnabled}_TriState`, and `TestAPIClientPermissions_Get_Success`. |
| `api_resources_test.go`, `api_resource_permissions_test.go`, `api_resource_permissions_update_test.go` | `TestAPIResourcesGet_{EmptyDatabase,ManyResources}` (merged into `TestAPIResourcesGet_Success`), `TestAPIResourcesGet_InvalidToken`; `TestAPIResourcePermissionsGet_{AuthServerResourceIncludesOtherPermissions,InvalidAccessToken,LargeNumberOfPermissions}` + 3 subtests (`"empty ID"`, `"negative ID"`, `"zero ID"`); `TestAPIResourcePermissionsPut_{SystemResourceRenameBuiltInBlocked,SystemResourceDeleteBuiltInBlocked,SystemResourceChangeDescriptionAllowed,DuplicateIDNonSystemRejected}` | Removed / merged (10 tests, 3 subtests) | `ResourcesGet_Success` creates `"zebra-..."` before `"alpha-..."` and checks `authserver` presence and alphabetical sort; `AuthServerResourceIncludesOtherPermissions` repeated `TheAuthServerResourceAnswersEveryStoredPermission`; `LargeNumberOfPermissions` repeated `Success` (no cap); `InvalidToken`/`InvalidAccessToken` repeated middleware token rejection held by unit `TestJWTAuthorizationHeaderToContext_InvalidBearerToken` (each route keeps `*_Unauthorized`); `SystemResource{Rename,Delete}BuiltInBlocked` and `ChangeDescriptionAllowed` repeated `EveryBuiltInIsProtected` and `TheSystemResourceSavedWithTheListTheAPIRead` (same file) plus unit `TestHandleResourcePermissionsPut_ARefusedSaveNeverOpensTheTransaction`; `DuplicateIDNonSystemRejected` hit the same unconditional `seenIDs` check held by `DuplicateIDRejected`. | Unit mutations in `middleware_bearer_token.go` and `handler_api_permissions.go` (`requestEntry == nil`) fail those unit tests; rebuilt-server mutations in `handler_api_resources.go` (reversing sort) and `handler_api_permissions.go` (disabling `seenIDs`) fail `TestAPIResourcesGet_Success` and `TestAPIResourcePermissionsPut_DuplicateIDRejected`. |
| `api_clients_sessions_test.go`, `api_clients_test.go`, `api_clients_update_test.go`, `api_granular_scopes_test.go`, `api_settings_general_test.go` | `TestAPIClientGet_EmptyID`, `TestGranularScopes_{NoScopeCannotAccessAdmin,InvalidTokenCannotAccess}`, `TestAPISettingsGeneralGet_{IncludesImplicitFlowEnabled,IncludesROPCEnabled}` (merged into `TestAPISettingsGeneralGet_Success`) + 4 `*_InvalidID` subtests (`"negative"`/`"negative ID"`/`"empty"`) + 10 inline issuer strings in `TestAPISettingsGeneralPut_ValidationErrors` | Removed / merged (5 tests, 4 subtests, 10 inline cases) | `EmptyID` and `"empty"`/`"negative"` subtests repeated router 405/trailing-slash handling (`src/core/routing/router.go`) and adjacent `*_NotFound` tests (each route keeps its non-numeric 400 check); `GranularScopes_{NoScope,InvalidToken}` repeated `TestAPIUsersSearch_Unauthorized` and unit `TestJWTAuthorizationHeaderToContext_InvalidBearerToken`; `SettingsGeneralGet_Success` folded `PKCERequired`, `ImplicitFlowEnabled`, and `ResourceOwnerPasswordCredentialsEnabled`; the 34-case issuer grammar table is held by unit `TestHandleSettingsGeneralPut_TheIssuerRule` while wire `ValidationErrors` keeps 2 representative refusals. | Unit mutations in `src/core/routing/router.go` (405→404), `middleware_bearer_token.go`, and `handler_api_settings_general.go` (`needsUnchangedException := false`) fail `TestRegisterRoutes_AKnownPathByAnotherMethodIs405WithNoContent`, `TestJWTAuthorizationHeaderToContext_InvalidBearerToken`, and `TestHandleSettingsGeneralPut_TheIssuerRule`; inverting `ImplicitFlowEnabled` in `handler_api_settings_general.go` fails `TestAPISettingsGeneralGet_Success` on a rebuilt server. |
| `auth_pwd_client_display_test.go`, `auth_otp_client_display_test.go` | `TestAuthPwd_ClientDisplay_{ShowDisplayName_{WithValue,Empty},HideDisplayName,ShowLogo_{WithLogo,NoLogo},HideLogo_WithLogo,ShowDescription_{WithValue,Empty},HideDescription,ShowWebsiteURL_{WithValue,Empty},HideWebsiteURL}` (12 tests); `TestAuthOTP_ClientDisplay_ShowDisplayName_{Enabled,Enrollment}` (2 tests) | Removed (14) | Single-flag and empty-fallback wire matrices subsumed by `TestAuthPwd_ClientDisplay_{AllEnabled,AllDisabled}` and `TestAuthOTP_ClientDisplay_{AllEnabled,AllDisabled}_{Enabled,Enrollment}` (same pattern as Slice 6's `consent_client_display_test.go`), while every individual flag and empty-value fallback is held at the unit tier by `TestGetClientDisplayInfo` (`internal/authflow/client_display_test.go`). | Dropping `&& client.DisplayName != ""` in `internal/authflow/client_display.go` fails unit `TestGetClientDisplayInfo`; forcing `if false` on the display-name check in `client_display.go` fails `TestAuthPwd_ClientDisplay_AllEnabled` and `TestAuthOTP_ClientDisplay_AllEnabled_{Enabled,Enrollment}` on a rebuilt server. |
| `account_register_test.go`, `account_register_replacement_test.go` | `TestSelfRegister_{GetPage_Enabled,Post_SMTPEnabled_NoVerification_RendersSuccess,TheActivationMailSaysThePasswordIsChosenFromTheLink,Post_DuplicatePreRegistration}` (4 tests) | Removed (4) | `GetPage_Enabled` is subsumed by `TestSelfRegister_GetPage_WithVerification_AsksForTheAddressAlone` and `TestSelfRegister_Post_SMTPDisabled_RendersSuccessPage`; `Post_SMTPEnabled_NoVerification_RendersSuccess` did not configure Mailpit or check mail (its welcome-email branch is held over real Mailpit by `TestWelcomeEmail_IsSentFromItsDefinition` in `registration_emails_definition_test.go`); `TheActivationMailSaysThePasswordIsChosenFromTheLink` is subsumed by `TestActivationLinkEmail_IsSentFromItsDefinition` (`registration_emails_definition_test.go`); `Post_DuplicatePreRegistration` hit the same `livePreRegistration != nil` branch held by `TestSelfRegister_WithVerificationARegistrationJustInsideTheWindowIsKept` (folded `pending.ID == after.ID` into `account_register_replacement_test.go`) and `TestSelfRegister_WithVerificationEveryAddressGetsTheSamePage` (`account_register_verification_test.go`). | Rebuilt-server mutations in `handler_account_register.go` (`IsSelfRegistrationAvailable()`, `settings.SMTPEnabled`, `livePreRegistration != nil`) and `internal/emailtemplate/activation_link.go` (activation-mail body copy) fail `TestSelfRegister_GetPage_WithVerification_AsksForTheAddressAlone`, `TestWelcomeEmail_IsSentFromItsDefinition`, `TestSelfRegister_WithVerification{ARegistrationJustInsideTheWindowIsKept,EveryAddressGetsTheSamePage}`, and `TestActivationLinkEmail_IsSentFromItsDefinition`. |
| `admin_create_setup_email_test.go`, `auth_otp_typed_digits_test.go` | `TestAPIUserCreatePost_ASetupEmailSentIsReported` (merged into `TestAPIUserCreatePost_TheSetupEmailLinkSetsThePassword`); `TestRecoveryCode_AFullWidthCodeSignsIn` (merged into `TestRecoveryCode_ACodeWithJapaneseHyphensSignsIn`) | Merged (2) | `TheSetupEmailLinkSetsThePassword` now also asserts `created.SetupEmailSent != nil && *created.SetupEmailSent`; `ACodeWithJapaneseHyphensSignsIn` now uppercases the second full-width recovery-code iteration so both lowercase and uppercase full-width recovery codes plus Japanese hyphens stay verified on the wire alongside unit `TestHashRecoveryCode_{ReadsFullWidthLettersAndTheDigitsOfAnyScript,TakesOutEveryHyphenAPersonMayType}`. | Dropping `response.SetupEmailSent = &sent` in `handler_api_users_crud.go` fails `TestAPIUserCreatePost_TheSetupEmailLinkSetsThePassword` on a rebuilt server; narrowing `typedcode.DigitsAndLatin(code)` to `typedcode.Digits(code)` in `internal/otpcredential/recovery_codes.go` fails unit `TestHashRecoveryCode_ReadsFullWidthLettersAndTheDigitsOfAnyScript` and wire `TestRecoveryCode_ACodeWithJapaneseHyphensSignsIn` on a rebuilt server. |
| `legal_acceptance_test.go`, `legal_acceptance_step_proof_test.go`, `reset_password_flow_test.go` | `TestLegalAcceptance_SingleSignOnIsAsked`, `TestSessionExpiredOnLegalAcceptance_StartsOverWithoutRecordingAcceptance`, `TestResetPassword_OneCopiedMarkerLeavesExactlyOnePasswordChange` | Removed (3) | `SingleSignOnIsAsked` is a strict subset of `TestLegalAcceptance_AnAppSpecificDocumentBlocksOnlyItsAppsAndAnAcceptanceCountsForEveryAppItCovers` (same file); `SessionExpiredOnLegalAcceptance_StartsOverWithoutRecordingAcceptance` repeated `TestSessionEndedOrExpiredOnLegalAcceptance_LeavesEarlierAcceptanceUntouched/session_expired` (same file, same `LegalAcceptance.Submit` → `checkBoundStepProof` expired-session path); `OneCopiedMarkerLeavesExactlyOnePasswordChange` sequentially replayed a captured cookie + `continuationId`, repeating `TestResetPassword_ReplayedMarkerAfterCompletionIsRefused` (same file). | Rebuilt-server mutations in `internal/authflow/completion.go` (`len(owed) > 0`), `internal/authflow/legal_acceptance.go` (`Submit` `proof.Restart` `NextStep`), and `internal/handlers/accounthandlers/handler_reset_password.go` (`resolveResetPasswordMarker` `rejection != ""`) fail `TestLegalAcceptance_AnAppSpecificDocumentBlocksOnlyItsAppsAndAnAcceptanceCountsForEveryAppItCovers`, `TestSessionEndedOrExpiredOnLegalAcceptance_LeavesEarlierAcceptanceUntouched`, and `TestResetPassword_ReplayedMarkerAfterCompletionIsRefused`. |
| `brand_footer_pages_test.go`, `brand_kit_test.go`, `public_settings_brand_test.go` | `TestPublicSettings_CarriesTheDefaultBrandsStylesheet`, `TestPublicSettings_CarriesAnAutomaticDefaultBrandAsAuto` (2 tests) + 17 subtests (`"the not-found page, in Indonesian"` in `TestPages_TheDefaultBrandsFooterIsDrawnUnderTheCard`; 8 slot-refusal rows × create/update in `TestAPIBrands_SlotRefusals`) | Removed (2 tests, 17 subtests) | `CarriesTheDefaultBrandsStylesheet` is subsumed by `TestBrandStylesheets_TheFullOneDrawsTheKitAndTheColorsOneTheColorsAlone` (`brand_stylesheets_test.go`), `TestPublicSettings_CarriesTheConsoleClientsBrand` (same file), and unit `TestPublicSettings_CarriesTheConsoleClientsBrand`; `CarriesAnAutomaticDefaultBrandAsAuto` is held by unit `TestPublicSettings_CarriesTheConsoleClientsBrand/an_automatic_brand_on_Blueberry`; `"the not-found page, in Indonesian"` repeated `"the not-found page, in German"` on `/no-such-page-footer` while `id-ID` footer resolution is held by unit `TestRender_TheFooterIsInThePagesLanguage`; the 8 brand-slot refusal rows are held case-for-case by unit `TestBrand{Create,Update}_SlotRefusals` while the wire test keeps 1 `matchBrandSlots` and 1 `validateBrandSlotCombinations` refusal on both create and update. | Unit mutations in `internal/render/page_footer.go` (`FooterLinkLabel`), `internal/handlers/apihandlers/handler_api_brands.go` (`asset.Kind == rule.kind` and `BoldFontAssetID` combination), and `internal/handlers/handler_public_settings.go` (`BrandAppearanceAuto`) fail `TestRender_TheFooterIsInThePagesLanguage`, `TestBrand{Create,Update}_SlotRefusals`, and `TestPublicSettings_CarriesTheConsoleClientsBrand`; dropping `baseURL` on `StylesheetURL` in `handler_public_settings.go` fails `TestPublicSettings_CarriesTheConsoleClientsBrand` and `TestBrandStylesheets_TheFullOneDrawsTheKitAndTheColorsOneTheColorsAlone` on a rebuilt server. |
| `email_template_edit_test.go`, `page_language_pages_test.go` | 4 subtests (`"an edit of the subject alone..."`, `"an edit in another language..."`, `"an edit removed..."` in `TestEmailTemplateEdits_AreSentInTheRecipientsLanguage`; `"chosen id"` in `TestPageLanguage_TheSignInsUserOnAutomaticReplacesTheSessionsUsersChoice`) | Removed (4 subtests) | The three email-edit subtests are held case-for-case at the unit tier by `TestRenderEmail_{SendsTheEditedFieldsOverTheBuiltInText,AnEditInAnotherLanguageIsNotSent,NoEditSendsTheBuiltInTextQuietly}` (`internal/render/email_edit_test.go`) plus data-tier `DeleteEmailTemplate`, while the wire test keeps a full applied edit and an invalid-edit fallback over real DB + Mailpit; `"chosen id"` duplicated the `"chosen de"` control row while Indonesian page language is held by unit `src/core/i18n/indonesian_test.go` and `internal/render/indonesian_test.go`. | Unit mutations in `internal/emailtemplate/edit.go` (`edit.Body.Valid`) and `internal/render/email.go` (`GetEmailTemplate` language) fail `TestRenderEmail_{SendsTheEditedFieldsOverTheBuiltInText,AnEditInAnotherLanguageIsNotSent}`; clearing `user.PageLanguage` in `internal/middleware/middleware_page_language.go` fails `TestPageLanguage_TheSignInsUserOnAutomaticReplacesTheSessionsUsersChoice` on a rebuilt server. |
| `logout_browser_session_test.go`, `logout_post_parking_test.go` | 3 subtests (2 Cartesian cells of `TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent`, bringing it from `1.13 s → 0.64 s` on MSSQL and `0.16 s → 0.07 s` on SQLite; `"empty state stays apart from absent state"` — 2 sub-subtests — in `TestLogout_PostParking_QueryBeatsBody_EmptyState_AndEncryptedHint`) | Removed (3 subtests / 4 leaves) | `TimedOutSessionRowStillPresent` keeps both timeout rules and both hint targets (`own` past idle timeout, `another` past max lifetime) on the wire while the full 2×2 matrix is held by unit `TestHandleLogoutGet_ConfirmedHint_{LeavesBrowserSessionAloneWhenNotSignedIn,TimedOutBrowserSessionDoesNotConflictWithAnotherSessionsHint}`; empty vs absent `state` preservation across parking is held by unit `TestHandleLogoutPost_ParkedParameterRules/empty_state_is_stored_apart_from_absent_state` and `TestHandleLogoutGet_ConsumesHandleAndRunsSignOut`. | Unit mutations in `internal/handlers/handler_logout.go` (`UserSessionMaxLifetimeInSeconds`, `UserSessionIdleTimeoutInSeconds`, and `p.statePresent`) fail those unit tests; forcing `sessionLive` to `true` in `handler_logout.go` fails `TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent` on a rebuilt server. |

- **Slice 11 sign-out, brands, emails and the wire skim (36 files reviewed; 2 tests and 24 subtests — 25 leaf subtests — removed across 7 files, 0 `#1057`-paired tests altered):** 29 files reviewed with nothing else to change (`audit_log_user_columns_test.go`, `audit_typed_address_test.go`, `backchannel_logout_disconnect_test.go`, `backchannel_logout_self_registered_test.go`, `backchannel_logout_sign_outs_test.go`, `backchannel_logout_test.go`, `backchannel_logout_user_wide_test.go`, `brand_pages_test.go`, `brand_palette_stylesheets_test.go`, `brand_safe_mode_test.go`, `brand_stylesheets_test.go`, `cache_directives_test.go`, `client_brand_account_pages_test.go`, `client_brand_pages_test.go`, `client_brand_sign_out_pages_test.go`, `client_brand_steps_test.go`, `cors_answers_test.go`, `cors_trailing_slash_test.go`, `csrf_origin_test.go`, `email_brand_test.go`, `email_text_test.go`, `head_requests_test.go`, `listener_test.go`, `logout_plain_http_target_test.go`, `logout_self_registered_return_test.go`, `metrics_test.go`, `page_language_profile_saves_test.go`, `security_headers_test.go`, `settings_helpers_rule_test.go`). Narrow 4-engine runs of all changed and surviving tests across the 7 edited files plus cross-file survivor `brand_stylesheets_test.go` and 6 related logout tests (29 matched top-level tests): SQLite `1.893 s`, MySQL `5.637 s`, PostgreSQL `4.791 s`, MSSQL `8.469 s`. Slice 11 Benchmark: SQLite whole tier `77.385 s → 77.293 s` (baseline `265 s`, target `≤ 120 s`).

- **Slice 10 sign-in pages and account flows skim (44 files reviewed; 23 tests removed across 9 files — 2 merged into surviving tests, 0 `#1057`-paired tests altered):** 35 files reviewed with nothing else to change (`account_forms_turnstile_test.go`, `account_register_continues_sign_in_test.go`, `account_register_verification_test.go`, `admin_deletion_notice_test.go`, `auth_otp_clock_ahead_test.go`, `auth_otp_consecutive_failures_test.go`, `auth_otp_enrolment_secret_test.go`, `auth_otp_removal_test.go`, `auth_otp_replay_test.go`, `auth_otp_reprompt_test.go`, `auth_otp_setup_recovery_codes_test.go`, `auth_otp_step_proof_test.go`, `auth_pwd_turnstile_test.go`, `auth_pwd_ui_locales_test.go`, `auth_recovery_code_test.go`, `auth_recovery_codes_step_proof_test.go`, `auth_time_credential_instant_test.go`, `browser_session_test.go`, `device_cookie_test.go`, `keep_signed_in_box_test.go`, `keep_signed_in_cookie_test.go`, `legal_acceptance_compositions_test.go`, `legal_document_pages_test.go`, `otp_notice_test.go`, `password_policy_nist_test.go`, `password_replaced_notice_test.go`, `password_reset_link_email_test.go`, `recover_admin_console_uris_test.go`, `recovery_code_notice_test.go`, `registration_emails_definition_test.go`, `reset_password_continues_sign_in_test.go`, `reset_password_email_change_test.go`, `session_cap_test.go`, `session_deletion_test.go`, `whitespace_password_test.go`). Narrow 4-engine runs of all changed and surviving tests across the 9 edited files plus 3 cross-file survivors (59 matched top-level tests): SQLite `3.632 s`, MySQL `7.020 s`, PostgreSQL `6.239 s`, MSSQL `9.894 s`. Slice 10 Benchmark: SQLite whole tier `80.234 s → 79.015 s` (baseline `265 s`, target `≤ 120 s`).

- **Slice 9 rest of the admin API skim (61 files reviewed; 34 net tests, 22 subtests, and 10 inline cases removed across 17 files — 12 tests merged into surviving tests, 0 `#1057`-paired tests altered):** 44 files reviewed with nothing else to change (`api_audit_event_types_test.go`, `api_brand_assets_test.go`, `api_brand_custom_css_test.go`, `api_brand_footer_test.go`, `api_brands_test.go`, `api_client_administrative_scopes_test.go`, `api_client_introspection_resources_test.go`, `api_client_permissions_test.go`, `api_client_target_ceiling_test.go`, `api_clients_authentication_update_test.go`, `api_clients_backchannel_logout_test.go`, `api_clients_detail_secret_test.go`, `api_clients_document_urls_test.go`, `api_clients_dpop_test.go`, `api_clients_flip_revocation_test.go`, `api_clients_post_logout_redirect_uris_update_test.go`, `api_clients_redirect_uris_update_test.go`, `api_clients_remember_consent_test.go`, `api_clients_rename_revocation_test.go`, `api_clients_token_endpoint_auth_method_test.go`, `api_clients_tokens_update_test.go`, `api_clients_web_origins_update_test.go`, `api_email_template_preview_test.go`, `api_email_templates_indonesian_test.go`, `api_email_templates_test.go`, `api_grant_ceiling_test.go`, `api_legal_document_acceptances_test.go`, `api_legal_document_apps_test.go`, `api_legal_documents_test.go`, `api_permission_description_ceiling_test.go`, `api_resources_create_test.go`, `api_resources_delete_test.go`, `api_resources_get_update_test.go`, `api_sessions_read_surface_test.go`, `api_sessions_test.go`, `api_settings_ceiling_test.go`, `api_settings_concurrent_saves_test.go`, `api_settings_email_test.go`, `api_settings_keys_test.go`, `api_settings_sessions_test.go`, `api_settings_tokens_test.go`, `api_settings_turnstile_test.go`, `api_settings_ui_theme_retired_test.go`, `api_target_ceiling_test.go`). Narrow 4-engine runs of all changed and surviving tests across the 17 edited files plus 4 cross-file survivors (163 matched top-level tests): SQLite `2.035 s`, MySQL `7.560 s`, PostgreSQL `5.727 s`, MSSQL `10.233 s`. Slice 9 Benchmark: SQLite whole tier `81.327 s → 77.985 s` (baseline `265 s`, target `≤ 120 s`).

- **Slice 8 account, users and groups APIs skim (50 files reviewed; 21 tests and 69 subtests removed across 20 files — 2 merged into surviving tests, 0 `#1057`-paired tests altered):** 30 files reviewed with nothing else to change (`api_account_address_test.go`, `api_account_connected_clients_test.go`, `api_account_consents_test.go`, `api_account_deletion_test.go`, `api_account_email_concurrency_test.go`, `api_account_email_pending_test.go`, `api_account_email_test.go`, `api_account_email_verification_test.go`, `api_account_export_test.go`, `api_account_logout_request_test.go`, `api_account_otp_test.go`, `api_account_padded_subject_test.go`, `api_account_password_notice_test.go`, `api_account_password_test.go`, `api_account_phone_test.go`, `api_account_profile_test.go`, `api_account_recovery_codes_test.go`, `api_administrative_permission_changed_test.go`, `api_groups_create_test.go`, `api_groups_search_annotated_test.go`, `api_last_administrator_test.go`, `api_membership_ceiling_test.go`, `api_permission_users_test.go`, `api_profile_page_language_test.go`, `api_refusal_language_test.go`, `api_user_export_test.go`, `api_users_auth_test.go`, `api_users_connected_clients_test.go`, `api_users_permissions_test.go`, `api_users_search_annotate_permission_test.go`). Narrow 4-engine runs of all changed and surviving tests across the 20 edited files (257 matched top-level tests): SQLite `2.967 s`, MySQL `8.180 s`, PostgreSQL `6.944 s`, MSSQL `12.302 s`. Slice 8 Benchmark: SQLite whole tier `77.909 s → 83.552 s` (baseline `265 s`, target `≤ 120 s`).

- **Slice 7 token and protocol-endpoint skim (73 files reviewed; 75 tests and 15 subtests removed across 33 files — 2 files deleted, 0 `#1057`-paired tests altered):** 40 files reviewed with nothing else to change (`bearer_token_kind_test.go`, `client_authentication_header_test.go`, `credential_change_revocation_test.go`, `dcr_consent_test.go`, `dcr_dpop_test.go`, `dcr_registered_method_test.go`, `discovery_rfc8414_test.go`, `dpop_replay_test.go`, `dpop_resources_refusal_test.go`, `dpop_resources_test.go`, `jwt_structure_test.go`, `rfc9068_access_token_test.go`, `ropc_account_limit_test.go`, `scope_offline_access_case_test.go`, `session_refresh_test.go`, `token_account_state_test.go`, `token_administrative_scope_test.go`, `token_authcode_concurrent_test.go`, `token_authcode_loopback_port_test.go`, `token_authcode_public_client_test.go`, `token_authcode_swept_session_test.go`, `token_authenticates_first_test.go`, `token_client_id_exact_test.go`, `token_consent_withdrawal_test.go`, `token_dpop_refresh_binding_test.go`, `token_dpop_requirement_test.go`, `token_dpop_test.go`, `token_helpers_test.go`, `token_manage_account_consent_test.go`, `token_nonce_test.go`, `token_offline_access_alone_test.go`, `token_profile_claim_test.go`, `token_refresh_concurrent_test.go`, `token_refresh_family_record_test.go`, `token_refresh_issuer_test.go`, `token_refresh_replay_test.go`, `token_refresh_ropc_two_factor_test.go`, `token_revocation_test.go`, `token_updated_at_claim_test.go`, `userinfo_test.go`). Narrow 4-engine runs of all changed and surviving token and protocol-endpoint tests (246 matched top-level tests): SQLite `10.319 s`, MySQL `29.757 s`, PostgreSQL `24.732 s`, MSSQL `49.455 s`. Slice 7 Benchmark: SQLite whole tier `84.778 s → 79.176 s` (baseline `265 s`, target `≤ 120 s`).

- **Slice 6 authorization-request skim (47 files reviewed; 35 tests removed across 10 files, 0 `#1057`-paired tests altered):** 37 files reviewed with nothing else to change (`authorization_response_iss_test.go`, `authorize_acr_snapshot_test.go`, `authorize_administrative_scope_test.go`, `authorize_ceremony_binding_test.go`, `authorize_client_redirect_validation_test.go`, `authorize_completed_before_binding_test.go`, `authorize_completed_refusal_replay_test.go`, `authorize_consent_single_row_test.go`, `authorize_cross_user_session_test.go`, `authorize_deferred_error_test.go`, `authorize_dpop_jkt_test.go`, `authorize_existing_session_test.go`, `authorize_form_post_custom_scheme_test.go`, `authorize_issue_rechecks_test.go`, `authorize_level1completed_mismatch_test.go`, `authorize_manage_account_consent_test.go`, `authorize_no_session_no_consent_test.go`, `authorize_offline_access_reduced_test.go`, `authorize_parameter_bounds_test.go`, `authorize_post_parking_test.go`, `authorize_post_test.go`, `authorize_prompt_helpers_test.go`, `authorize_prompt_implicit_test.go`, `authorize_prompt_login_consent_test.go`, `authorize_public_client_pkce_test.go`, `authorize_refusal_keeps_ceremony_test.go`, `authorize_registered_query_state_test.go`, `authorize_remember_consent_test.go`, `authorize_repeated_parameters_test.go`, `authorize_request_syntax_test.go`, `authorize_restart_discards_attempt_test.go`, `authorize_revalidate_at_issuance_test.go`, `authorize_step_ceremony_test.go`, `ceremony_redirect_status_test.go`, `issue_unearned_level_test.go`, `pkce_helpers_test.go`, `prompt_login_reauthentication_test.go`). Narrow 4-engine runs of all changed and surviving authorization-request tests: SQLite `3.310 s`, MySQL `10.765 s`, PostgreSQL `7.978 s`, MSSQL `14.204 s`. Slice 6 Benchmark: SQLite whole tier `81.879 s → 81.020 s` (baseline `265 s`, target `≤ 120 s`).

- **Clock rule (Decision 5, `#872`):** every changed test above brackets the action with unpadded UTC `before`/`after` readings and asserts `[before - 1m, after + 1m]` (plus `MaxAge` for `row.ExpiresAt`), so each passes a backward clock step of up to a minute and catches a stored or wire time off by more than a minute, not by less (and `TestAPIUserEmailVerificationCodePost_Success` holds `VerificationCodeExpiresAt` to `EmailVerificationCodeIssuedAt + 5m` within 1 µs, independent of the clock). Left unchanged: tests already allowing a minute (`account_register_replacement_test.go`, `api_account_export_test.go` `auth_time` checks, `api_sessions_test.go`), the 30 s allowance on a logout token's `iat` (`backchannel_logout_test.go`), comparisons of two stored/wire times or of a stored time against a test-supplied/write-returned value, and event-distinguishing `auth_time` bounds (`auth_time_credential_instant_test.go`, `TestPromptNone_ImplicitAuthTimeCorrect` in `authorize_prompt_implicit_test.go`). Narrow 4-engine runs of all changed tests (50 matched top-level tests): SQLite `4.335 s`, MySQL `8.511 s`, PostgreSQL `7.480 s`, MSSQL `11.604 s`. Slice 5 Benchmark: SQLite whole tier `82.232 s → 82.769 s` (baseline `265 s`, target `≤ 120 s`).

- **Accounting of the 72 baseline costly tests (`probe/costly-tests.txt`, 19 s of CI's 45 s MSSQL half-2/2 difference came from the baseline `2/2` subset marked above, not its cause):** **31** settled by Slice 3 (26 parallelized, 2 merged into `TestBackchannelLogout_ASignInOverTheCap`, `TestListener_DropsAPartialHeaderBlock` kept parallel + commented, `TestAuthTime_MaxAgeIsMeasuredFromTheLastSignIn` dropped unused 2 s pause, `TestAPIAccountDeletion_DeletesWithARecoveryCode` kept serial + commented); **16** made cheaper in Slice 4 (rows above, plus 4 newly ≥ 1 s local MSSQL tests made cheaper); **4** read with nothing to change beyond a timing comment (`TestROPC_AccountWideLimit_SpentOnlyByAWrongPassword` [CI MSSQL `2/2`, `#1057`-paired, MSSQL `2.34 s` / SQLite `0.26 s`: 210 sequential `/auth/token/` requests for the server's fixed 100/h account-wide budget], `TestAPISettingsKeysRotatePost_DeletesPrevious` [CI MSSQL `2/2`, MSSQL `1.32 s` / SQLite `0.78 s`] and `TestAPISettingsKeyDelete_Success` [MSSQL `0.20 s` / SQLite `0.40 s`] for server RSA-4096 keygen, and `TestAuthOTP_ANextStepCodeOnTheSetupFormIsRefusedAsAClockRunningAhead` [CI MSSQL `2/2`, MSSQL `0.26 s` / SQLite `0.05 s`] for `otptest.NextStepCode`'s 2 s step-boundary wait; the same comments were added to newly ≥ 1 s siblings `TestAPISettingsKeysRotatePost_Success` [MSSQL `1.61 s` → `0.25 s`] and `TestAuthOTP_ANextStepCodeAtSignInIsRefusedAsAWrongCode` [MSSQL `1.93 s` → `0.17 s`], while newly ≥ 1 s `TestAPIUserExport_ARefusedExportRecordsNothing` [baseline MSSQL `2/2` `1.32 s` during a disk checkpoint] ran in `0.30 s` solo and `0.19 s` in the after half with nothing to change); and **21** already brought under 1 s by Slice 1's cheap password hashes with nothing further to change (`TestAPIAccountEmailVerification_RollingUpgradeEqualAddressVerifiesAsCurrent` [`0.39 s` MSSQL / `0.20 s` SQLite], `TestUserBoundToken_EveryUserTokenPathStillWorks` [`0.67`/`0.15 s`], `TestAPIAccountExport_AConsoleAtLevel1StillAsksForTheCode` [`0.35`/`0.05 s`], `TestPendingEmailChange_SignInClaimsUserinfoAndRecoveryUseCurrentAddress` [`0.82`/`0.31 s`], `TestToken_AttributesClaim_EmailOnlyOmitsGroupsAndAttributes` [`0.69`/`0.15 s`], `TestAPIAccountExport_AnotherClientsTokenIsRefused` [`0.47`/`0.25 s`], `TestUserinfo_UserTokensWithOpenidAreAdmitted` [`0.61`/`0.15 s`, `#1057`-paired], `TestAPIAccountOTPPut_TellsTheUserTwoFactorWasSetUpAndTurnedOff` [`0.77`/`0.36 s`], `TestOTPEnrolment_TwoFactorPasswordGrantRefusalAuditsROPCAuthFailedAndSpendsNoBudget` [`0.40`/`0.09 s`], `TestOTPEnrolment_AlreadyRevokedFamilyKeepsReasonAndTimeAndIsOmittedFromAudit` [`0.78`/`0.19 s`], `TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope` [`0.70`/`0.15 s`], `TestPageLanguage_TheSignInsUserOnAutomaticReplacesTheSessionsUsersChoice` [`0.53`/`0.06 s`], `TestOTPEnrolment_AccountAPI_RevokesPasswordGrantsAndLeavesBrowserSignInUntouched` [`0.74`/`0.17 s`], `TestLogout_WithEncryptedIDTokenHint_LogsTheUserOut` [`0.25`/`0.04 s`], `TestAuthorize_RepeatedParameters_OtherParameterIsInvalidRequest` [`0.66`/`0.08 s`], `TestPageLanguage_TheResetLinksUserOnAutomaticReplacesTheSessionsUsersChoice` [`0.65`/`0.33 s`], `TestAPIUserProfilePut_NicknameFreeTextStoredVerbatim` [`0.66`/`0.13 s`], `TestAdminTokenLiveness_LostViaGroupRoutes` [`0.86`/`0.17 s`], `TestBackchannelLogout_ASelfRegisteredClientIsNotSentToAnInternalAddress` [`0.87`/`0.41 s`], `TestAPIAccountOTPPut_SendsNoNoticeToAnUnverifiedAddress` [`0.61`/`0.18 s`], `TestAPIAdminEmailOperations_DiscardPendingEmailChange` [`0.56`/`0.10 s`]). Slice 4 Benchmark: SQLite whole tier `85.134 s → 84.567 s` (baseline `265 s`, target `≤ 120 s`); MSSQL `GOMAXPROCS=4` halves `170.471 s → 148.234 s` (`1/2`) and `164.279 s → 155.804 s` (`2/2`, `-30.7 s` combined).
- **Waiting tests left serial:** `TestAPIAccountDeletion_DeletesWithARecoveryCode` (`api_account_deletion_test.go`, `1.20 s`) keeps its 1 s wait after the deletion email arrives to assert no recovery-code notice was sent beside it, and stays serial with a comment because `useMailpitSMTP` writes `SMTPEnabled = true` on the shared settings row (off in the seed) with no other waiting test needing SMTP on. The 5 non-waiting back-channel logout tests (`TestBackchannelLogout_{AUserEndingTheirSessionTellsItsApps, AnAdministratorEndingASessionTellsItsApps, AnotherUserSigningInOnTheBrowserTellsThePreviousUsersApps, AHintlessSignOutTellsEveryAppOnTheSession, ASelfRegisteredClientIsNotSentToAnInternalAddress}`, `0.06–0.43 s` on SQLite) stay serial because they do not wait (and two assert exact `+1` growth on global delivery metrics). `TestMetrics_TheTokenEndpointCountsWhatItIssuesAndRefuses` (`0.01 s`) and `TestMetrics_TheListenerCountsTheRequestsTheServerAnswers` (`0.01 s`) moved to serial so parallel tests cannot satisfy their `>= 1` counter-growth assertions.
- **Files outside the six skim families (8 files, untouched by skims):** `consent_client_document_links_test.go` (3 tests, reviewed in `#1054`), `fixture_email_lint_test.go` (2 `!race` tests, `#1049`), and the 6 harness/helper files (`assertion_helpers_test.go`, `browser_helpers_test.go`, `fixture_helpers_test.go`, `integration_test.go`, `request_helpers_test.go`, `settings_helpers_test.go`), plus `parallel_db_gate_test.go` added in Slice 3.

#### Answer to #1053's unit-overlap note

- **`protocolvalidation`, `accountvalidation`, `urlmatch`, `dpop`, `issuance`, `revocation`, `permissions`, and `handlers/` (OAuth2/OIDC parameter syntax, PKCE, DPoP, RFC 9207 `iss`, RFC 7009 revocation, RFC 7662 introspection, RFC 7591 DCR, ceremony binding/12-step proofs/password cap):** removed pure syntax, flag, and validation-matrix repeats whose named unit tests fail on the break while each endpoint keeps wire coverage — `prompt` conflict/case/empty variants and PKCE S256 syntax duplicates (Slice 6); implicit response-type/scope/DPoP-requirement/form-post repeats, token client-auth/missing-parameter/code-reuse/liveness/introspection/DCR validation matrices, `amr`/OIDC-claim/E.164 phone-formatting variants, and port-only URI save repeats (Slice 7); email/phone/gender/DOB validation matrices (Slice 8); `auth_pwd`/`auth_otp` single-flag display matrices and full-width recovery-code repeats (Slice 10); email-template edit field/language variants, Indonesian page-language duplicate, confirmed-hint 2×2 timeout matrix cells, and empty-vs-absent parked `state` repeats (Slice 11). Kept live multi-request OAuth2/OIDC flows, RFC 9207 `iss` wire checks, DPoP replay/refresh-binding/resource checks, RFC 7009 revocation, ceremony binding/step-proof/password-cap flows, and every `#1057`-paired test.
- **`handlers/apihandlers/` (administrative policy ceilings and optimistic-concurrency list saves):** removed redundant `brand_content_ceiling` create/update sub-variants, duplicate `PUT clients brand` ceiling test, duplicate `SystemResource` built-in protection tests, `userId` non-positive integer matrix rows, and the 34-case issuer grammar loop (Slice 9), plus redundant `replaceSet`/boolean-flag/empty-key/invalid-ID repeats (Slice 8), where the unit tests hold those matrices. Kept all 9 ceiling suites and the optimistic-concurrency list/settings save tests through the started server.
- **`internal/server/` (mounted middleware, rate-limiter, CSRF, CORS, Turnstile chains):** removed middleware-level invalid-token repeats across 6 admin API routes (Slice 8), 2 resource routes and `api_granular_scopes_test.go` (Slice 9), 3 RFC 6750 bearer parsing tests and 1 DPoP CORS preflight repeat (Slice 7), and empty-ID router-404/405 rows (Slices 8–9), where `middleware_bearer_token_test.go`, `cors_test.go`, and `core/routing/router.go` unit tests hold them. Kept live wire tests for middleware ordering, CSRF, CORS, rate limiting (`ropc_account_limit_test.go`), Turnstile, security/cache headers, and bearer token authentication (`*_Unauthorized` on every route).
- **Integration-owned paths listed by `#1053` stayed:** every read and session endpoint `#1053` listed as lacking unit coverage keeps its integration tests — `HandleAccountConnectedClients*` (`api_account_connected_clients_test.go`), `HandleAccountConsentsGet` (`api_account_consents_test.go`), `HandleGroup{Attributes,Members,Search}*` (`api_groups_attributes_test.go`, `api_group_members_test.go`, `api_groups_search_annotated_test.go`), `HandlePermissionUsersGet` (`api_permission_users_test.go`), `HandleUser{Permissions,Attributes}*` (`api_users_permissions_test.go`, `api_users_attributes_test.go`), `HandlePhoneCountriesGet` (`TestAPIPhoneCountriesGet_{Success,Unauthorized}` in `api_users_phone_test.go`), `HandleSession*` (`api_sessions_test.go`, `api_sessions_read_surface_test.go`, `api_account_sessions_test.go`, `api_users_sessions_test.go`, `api_clients_sessions_test.go`), `HandleAuditEventTypesGet` (`api_audit_event_types_test.go`), `HandleClient{BrandPut,IntrospectionResourcesGet,PermissionsGet}` (`api_clients_brand_test.go`, `api_client_introspection_resources_test.go`, `api_client_permissions_test.go`), `HandleResources*` (`api_resources*.go`, `api_resource_permissions*.go`), `HandleSettings{AuditLogs,Email,Tokens}Get` (`api_settings_{audit_logs,email,tokens}_test.go`), and `HandleSettingsKeyDelete` (`TestAPISettingsKeyDelete_{Success,ValidationAndUnauthorized}` in `api_settings_keys_test.go`) — together with end-to-end routing, real cookie/session/database persistence, and multi-engine protocol flows.

#### Notes for #1057 and #1058

- **For `#1057` (`e2e/playwright`):** Every response carrying a token (`access_token`, `id_token`, or `refresh_token`) through `postToTokenEndpoint` or `postToTokenEndpointWithBasicAuth` is now held to HTTP 200, `Cache-Control: no-store`, `Pragma: no-cache`, and `Content-Type: application/json`, so `#1057`'s "partial" rows that lacked only a successful answer's status or cache headers can be read again; a refusal carrying `error` is held only to "not 200", so a row whose browser test checks a refusal's exact status, `WWW-Authenticate` challenge, or refusal headers stays open unless another integration or unit test of that refusal already proves them (the token handler's unit tests hold 401 and the Basic challenge for a wrong Basic secret, for one). All 235 `#1057`-paired integration tests kept their names and assertions.
- **For `#1058` — whole-tier parallelism (Decision 2):** Running the whole integration tier in parallel (beyond the waiting tests) was considered and left as a possible issue of its own once the remaining post-audit times can be measured across all four engines.
- **For `#1058` — `-parallel` concurrency (Decision 2):** `-parallel` for the integration tier stays unset (`run-tests.sh` unchanged), so Go runs `GOMAXPROCS` tests at once (four at a time in CI's jobs).
- **For `#1058` — SQL Server halves and balancing (Decision 3):** A third SQL Server part and dealing the halves by weight were left out; because the halves were already equal on this computer before the change, `#1058` reads CI's own two SQL Server integration jobs on the pull request.
- **For `#1058` — SQL Server CI job setup time (Decision 5):** An integration job on SQL Server spends about `95 s` from its start to the test command and about `105 s` to its first Go test (`29 s` starting containers, `18 s` preparing the test container, `37 s` restarting SQL Server to serve TLS, the rest in smaller steps — from baseline CI run `47515109003`'s job `2/2`: job start `11:35:08`, test command `11:36:43`, first test `11:36:53`), with no workflow change here and no issue filed.
- **For `#1058` — CI timings, coverage, and mutations:** Only local runs were measured here (disk-backed SQL Server); CI per-job times, coverage, and mutation reruns wait for PR CI and `#1058`.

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

