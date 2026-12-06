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

The data tier (`src/authserver/tests/data`), reviewed from `d7b6c7da8` (unchanged from the `#1052`
baseline at `b88190cb7`): **214 / 209** test files (`all / with tests`) and **975** declared
top-level tests before, **213 / 208** test files and **959** declared top-level tests after
(**-1** file, **-16** top-level tests: 9 removed whole and 7 folded via merges into surviving
tests), plus **+1** unit test (`TestRunTests_DataTierParallelFloor` in
`src/authserver/cmd/droptestdb/run_tests_script_test.go`, auth server unit tier) guarding
`run-tests.sh`'s data-tier concurrency floor. No server code, data-layer code, migration file, or
migration runner changed; the `#1052` baseline inventory numbers above stay unchanged for `#1058`.

#### Counts after #1055, benchmark, and four-engine runs

- **Benchmark (SQL Server held to 4 CPUs, `GOMAXPROCS=4 ./run-tests.sh --type data --no-build --db mssql`):**
  **234.3 s → 162.5 s** (`ok github.com/leodip/goiabada/authserver/tests/data 162.513s`; target
  **≤ 195 s**, met by **32.5 s**, **-71.8 s** / **-30.6%** vs baseline). Serial time fell from
  `110 s` to `78.7 s` (812 serial tests), parallel wall time fell from `124 s` to `~83.8 s` (134
  parallel tests, `503.7 s` summed test time), and `TestMigrationChain_EveryDownRestoresTheCatalog`
  ran in `25.55 s` (container `NanoCpus` verified `0` before, `4000000000` during the hold, and
  recreated back to `0` afterward). This benchmark stands for CI's shape, not CI's seconds (this
  computer keeps SQL Server's files on a volume, whereas CI keeps them in memory); claims about CI
  wait for CI's own runs on the pull request and `#1058`.
- **Whole data tier on all four engines** (measured one at a time via
  `.placido/stack.sh run --type data --no-build --db <engine>` on the unconstrained 32-core host;
  all four passed):

| Engine | Test files (all / with tests) | Declared top-level | Passed (`top + subtests`) | Skipped | Local `ok` time (baseline) |
|---|---:|---:|---:|---:|---:|
| `sqlite` | 213 / 208 | 959 | 1,457 (845 + 612) | 117 (114 top + 3 subtests) | 17.007 s |
| `mysql` | 213 / 208 | 959 | 1,575 (921 + 654) | 38 (38 top) | 69.006 s |
| `postgres` | 213 / 208 | 959 | 1,585 (926 + 659) | 33 (33 top) | 64.883 s |
| `mssql` | 213 / 208 | 959 | 1,618 (946 + 672) | 13 (13 top) | 152.511 s (193.1 s, 180.5 s) |

#### Data-tier concurrency floor (`run-tests.sh`)

`src/authserver/run-tests.sh` raises `go test -parallel` in the data tier to at least `8` (using Go's `runtime.GOMAXPROCS(0)` when higher) for engines that benefit on a four-core runner. Measured per engine with `GOMAXPROCS=4` (`./run-tests.sh --type data --no-build --db <engine>`) and each server container held to 4 CPUs via `docker update --cpus 4` (restored to unlimited afterward):

| Engine | Before (`GOMAXPROCS=4`) | Probe (`-parallel=8`) | After (`run-tests.sh`, `GOMAXPROCS=4`) | Applied | Consecutive passing runs |
|---|---|---|---|---|---|
| `mssql` | 240.4 s (agreement baseline: 234.3 s) | 210.2 s (agreement probe) | 212.8 s, 211.4 s, 197.0 s, 201.0 s, 212.2 s (median 211.4 s) | Yes (`-parallel` ≥ 8) | 5/5 |
| `postgres` | 105.0 s, 100.6 s | 102.3 s, 93.9 s | 87.8 s, 93.7 s, 86.4 s (median 87.8 s) | Yes (`-parallel` ≥ 8) | 3/3 |
| `mysql` | 152.1 s, 151.7 s | 155.4 s, 154.6 s | 151.0 s, 152.0 s, 149.7 s (median 151.0 s) | No (kept default; slower at 8) | 3/3 |
| `sqlite` | 23.4 s, 23.9 s | 26.0 s, 26.7 s | 26.4 s | No (kept default; slower at 8) | 1/1 (+2 before) |

#### Tests removed or changed

| File | Test | Outcome | Why | What still catches its failure |
|---|---|---|---|---|
| `src/authserver/tests/data/migration_chain_round_trip_test.go` | `TestMigrationChain_EveryDownRestoresTheCatalog` | Made cheaper (SQL Server `37.25 s` → `23.15 s` alone, `62.69 s` → `42.36 s` in the 4-CPU tier run; SQLite `5.55 s` → `3.76 s` alone) | Stopped the down/up round trip at the rollback floor (version `44`, mirroring `rollbackFloor` in `src/authserver/cmd/goiabada-authserver/migrate.go`), since `goiabada-authserver migrate to <version>` refuses any target below `44` and no operator can run a down migration below it; removed the two below-floor exclusions (`schema_migrations` below `000041` on SQLite and SQL Server's collation mask below `000040`) and `assertUnmigratedCatalog`. Every up migration (`000001` to head) stays walked on every engine, and every version from `44` up is compared on the way down and back up. | `TestMigrationChain_EveryDownRestoresTheCatalog` itself fails when a down above the floor is made a no-op (mutating SQLite `000087`'s down to `SELECT 1;`); `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` (`src/authserver/cmd/goiabada-authserver/migrate_test.go`) fails when the floor check is removed, holding every down below `44` unreachable. |
| `src/authserver/tests/data/migration_mssql_down_object_scope_test.go` | `TestMigrationDowns_DropOnlyTheirOwnDefaultConstraints` | Removed (whole file) | Regression test from #268's review (`8cab62866`) for eight SQL Server down migrations (`000004`, `000006`, `000009`, `000010`, `000013`, `000016`, `000017`, `000018`) whose `sys.default_constraints` lookup filtered by table name and could drop defaults on same-named tables in another schema. None of those eight downs can be reached any more because `migrate to` refuses any target below `rollbackFloor` (`44`). | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` (`src/authserver/cmd/goiabada-authserver/migrate_test.go`) guards the floor refusal that makes `000004`–`000018` downs unreachable (verified by disabling `target < floor` in `migrate.go`). |
| `src/authserver/tests/data/migration_000040_collation_parity_test.go` | `TestMigration000040_DownRefusesACaseVariantPair` | Removed | Tested `000040`'s down refusing a case-variant `client_identifier` pair and rolling back cleanly; `000040` is below `rollbackFloor` (`44`), so no operator can run its down. Its way-up check (inserting two clients differing only in case after `000040`) is already held by the surviving checks on both MySQL and SQL Server. | For the down refusal: `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000040`'s down unreachable. For the way-up case-sensitivity check (verified apart from the down): leaving `clients` unconverted in MySQL `000040_collation_parity.up.sql` fails both `TestGetClientByClientIdentifierIsCaseSensitive` (`client_test.go`, Error 1062 duplicate entry) and `TestMigration000040_CollationParity` (`clients.client_identifier` collation); on SQL Server, leaving `clients.client_identifier` at `Latin1_General_100_CI_AI_SC_UTF8` in `000040_collation_parity.up.sql` fails both `TestGetClientByClientIdentifierIsCaseSensitive` (Msg 2601 duplicate key) and `TestMigration000040_CollationParity`, and omitting the `ALTER COLUMN [client_identifier]` statement fails `TestMigration000040_CollationParity` on its pre-#283 fixture. |
| `src/authserver/tests/data/migration_000024_auth_state_generation_test.go` | `TestMigration000024_AuthStateGeneration` | Made cheaper (MySQL `3.16 s` → `2.27 s`, SQLite `0.73 s` → `0.47 s` in matched narrow run) | Removed the down/re-apply leg for `000024` (below rollback floor `44`); kept pre-migration user seed, apply, generation `0` backfill, NOT NULL/default checks on all four tables, and index checks. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000024`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000025_family_index_test.go` | `TestMigration000025_RefreshTokenFamilyIndex` | Made cheaper (MySQL `2.39 s` → `2.34 s`, SQLite `0.66 s` → `0.48 s` in matched narrow run) | Removed the down/re-apply leg for `000025` (below rollback floor `44`); kept polarity control, absence at `000024`, apply, and non-unique column shape assertions. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000025`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000026_code_revoked_test.go` | `TestMigration000026_CodeRevoked` | Made cheaper (SQL Server `5.16 s` → `2.63 s` in 4-CPU tier, `11.89 s` → `8.00 s` narrow; MySQL `5.86 s` → `2.39 s`; SQLite `0.88 s` → `0.48 s`) | Rebuilt to go up only: replaced migrating to head, seeding via ORM, and rolling back to `000025` with direct SQL seeding of a client, user, and code at `000025`, then applying `000026` once and asserting shape and `revoked = false`. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000026`'s down unreachable; mutating SQLite `000026_add_code_revoked.up.sql` from `DEFAULT 0` to `DEFAULT 1` fails this test. |
| `src/authserver/tests/data/migration_000027_last_otp_step_test.go` | `TestMigration000027_LastOTPStep` | Made cheaper (MySQL `3.07 s` → `2.56 s`, SQLite `0.74 s` → `0.47 s` in matched narrow run) | Removed the down/re-apply leg for `000027` (below rollback floor `44`); kept absence at `000026`, pre-migration user seed, apply, shape, and `last_otp_step = 0` check. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000027`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000028_code_hash_test.go` | `TestMigration000028_CodeHashColumns` | Made cheaper (MySQL `3.15 s` → `2.61 s`, SQLite `0.74 s` → `0.48 s` in matched narrow run) | Removed the down/re-apply leg for `000028` (below rollback floor `44`); kept pre-migration user and duplicate pre-registration seeds, apply, shape, dormant `''` checks, and `pre_registrations` purge check. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000028`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000029_created_via_dcr_test.go` | `TestMigration000029_CreatedViaDCR` | Made cheaper (SQL Server `5.47 s` → `2.28 s` in 4-CPU tier; MySQL `5.77 s` → `2.86 s`; SQLite `0.88 s` → `0.48 s`) | Rebuilt to go up only: replaced migrating to head, seeding via ORM, and rolling back to `000028` with `seedClient` at `000028`, then applying `000029` once and asserting shape and all four `dcr_` prefix backfill boundaries. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000029`'s down unreachable; dropping `ESCAPE '!'` in SQLite `000029_add_client_created_via_dcr.up.sql` fails this test. |
| `src/authserver/tests/data/migration_000030_key_pairs_state_unique_test.go` | `TestMigration000030_KeyPairsStateUnique` | Made cheaper (MySQL `3.16 s` → `2.79 s`, SQLite `0.73 s` → `0.47 s` in matched narrow run) | Removed the down/re-apply leg for `000030` (below rollback floor `44`); kept control index, absence at `000029`, duplicate key-pair sweep (`MAX(id)`), unique index shape, and duplicate insert refusal. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000030`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000031_otp_config_generation_test.go` | `TestMigration000031_OTPConfigGeneration` | Made cheaper (MySQL `3.25 s` → `2.76 s`, SQLite `0.87 s` → `0.48 s` in matched narrow run) | Removed the down/re-apply leg for `000031` (below rollback floor `44`); kept absence/presence checks, four user/session flag combinations, apply, `-1`/`0` backfill checks, shape, and dropped-column check. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000031`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000032_otp_enrollment_test.go` | `TestMigration000032_OTPEnrollment` | Made cheaper (MySQL `3.44 s` → `2.78 s`, SQLite `0.74 s` → `0.47 s` in matched narrow run) | Removed the down/re-apply leg for `000032` (below rollback floor `44`); kept absence at `000031`, pre-migration user seed, apply, nullable shape, and NULL-value checks. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000032`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000033_public_clients_require_pkce_test.go` | `TestMigration000033_PublicClientsRequirePKCE` | Made cheaper (SQL Server `5.25 s` → `1.96 s` in 4-CPU tier, `10.65 s` → `5.69 s` narrow; MySQL `5.79 s` → `2.90 s`; SQLite `0.70 s` → `0.48 s`) | Rebuilt to go up only: replaced migrating to head, seeding via ORM, and rolling back to `000032` with seeding the five clients via `seedClient` + `UPDATE` at `000032`, asserting seeded values, applying `000033`, and asserting all five boundaries. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000033`'s down unreachable; widening SQLite `000033_public_clients_require_pkce.up.sql` to `WHERE is_public = 1 OR pkce_required IS NULL` fails this test. |
| `src/authserver/tests/data/migration_000034_canonicalize_web_origins_test.go` | `TestMigration000034_CanonicalizeWebOrigins` | Made cheaper (SQL Server `5.46 s` → `2.45 s` in 4-CPU tier, `9.39 s` → `5.13 s` narrow; MySQL `5.84 s` → `2.86 s`; SQLite `0.88 s` → `0.48 s`) | Rebuilt to go up only: replaced `Up()` + roll-back to `000033` with direct `Migrate(33)` (the seeds already used SQL) and removed the trailing down/re-apply leg; kept all repair/delete cases, `MIN(id)` dedupe, and unique index shape and enforcement. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000034`'s down unreachable; changing `MIN(id)` to `MAX(id)` in SQLite `000034_canonicalize_web_origins.up.sql` fails this test. |
| `src/authserver/tests/data/migration_000035_browser_sessions_test.go` | `TestMigration000035_BrowserSessions` | Made cheaper (MySQL `3.26 s` → `2.78 s`, SQLite `0.73 s` → `0.47 s` in matched narrow run) | Removed the down/re-apply leg for `000035` (below rollback floor `44`); kept table absence, installation fixture, apply, table/index shape, permission/grant checks, and `client_credentials_enabled`. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000035`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000036_refresh_tokens_client_id_test.go` | `TestMigration000036_RefreshTokensClientIDIndex` | Made cheaper (SQLite `0.74 s` → `0.46 s`, MySQL `3.29 s` → `2.90 s` in matched narrow run) | Removed the SQLite down/re-apply leg for `000036` (below rollback floor `44`); kept control index, absence on SQLite at `000035`, apply, and non-unique column shape check across all four engines. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000036`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000037_audit_logs_details_default_test.go` | `TestMigration000037_AuditLogsDetailsDefault` | Made cheaper (MySQL `3.33 s` → `2.78 s` in matched narrow run) | Removed the MySQL down/re-apply leg for `000037` (below rollback floor `44`); kept before-state absence/omission check, apply, and `{}` default behavior check across all four engines. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000037`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000038_nvarchar_columns_test.go` | `TestMigration000038_NvarcharColumns` | Made cheaper (SQL Server `000038`-only down/re-apply removed; group narrow run `13.66 s` → `12.07 s`) | Removed the SQL Server down/re-apply leg for `000038` (below rollback floor `44`); kept before/after type and nullability checks, exhaustive four-table diff, seeded row preservation, and default constraint rename check. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000038`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000039_pkce_nullable_fk_swap_test.go` | `TestMigration000039_ShapeDifferenceIsExactlyIntended` | Made cheaper (MySQL `3.50 s` → `3.00 s`, SQLite `0.73 s` → `0.47 s` in matched narrow run) | Removed the down/re-apply leg for `000039` (below rollback floor `44`); kept exact intended shape diff and final shape assertions on all four engines. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000039`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000039_pkce_nullable_fk_swap_test.go` | `TestMigration000039_RowValuesSurviveTheRebuild` | Made cheaper (MySQL `3.35 s` → `2.88 s`, SQLite `0.81 s` → `0.48 s` in matched narrow run) | Removed the down/re-apply leg for `000039` (below rollback floor `44`); kept pre-migration seeding of codes and both refresh-token shapes, apply, and whole-struct equality check. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000039`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000039_pkce_nullable_fk_swap_test.go` | `TestMigration000039_ChallengelessCodeIsStorable` | Made cheaper (MySQL `3.39 s` → `2.99 s`, SQLite `0.73 s` → `0.48 s` in matched narrow run) | Removed the down/re-apply leg for `000039` (below rollback floor `44`); kept pre-migration refusal on SQLite, apply, and NULL challenge storage assertions. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000039`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000040_collation_parity_test.go` | `TestMigration000040_CollationParity` | Made cheaper (SQL Server `6.81 s` → `4.11 s` narrow, `7.42 s` → `7.22 s` 4-CPU tier; MySQL `4.51 s` → `3.39 s`) | Removed the down/re-apply leg for `000040` (below rollback floor `44`); kept pre-#283 fixture, before/after full-catalog collation sweeps, database default check, exhaustive 25-table diff, renamed defaults check, and row preservation. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000040`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000041_schema_migrations_test.go` | `TestMigration000041_SchemaMigrationsShape` | Made cheaper (SQLite `0.74 s` → `0.47 s`, MySQL `4.91 s` → `3.89 s` in matched narrow run) | Removed the SQLite down/re-apply leg (and pre-rollback row cleanup) for `000041` (below rollback floor `44`); kept driver-shape fixture, apply, pinned shape, version survival, and NULL refusal checks. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000041`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000042_mysql_index_names_and_details_width_test.go` | `TestMigration000042_MySQLIndexNamesAndDetailsWidth` | Made cheaper (MySQL `3.85 s` → `3.15 s` in matched narrow run) | Removed the MySQL down/re-apply leg (and pre-rollback audit-log delete) for `000042` (below rollback floor `44`); kept before-state index and 70 KiB refusal checks, apply, renamed indexes, widened column shape, and 70 KiB insert acceptance. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000042`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000043_browser_sessions_data_text_test.go` | `TestMigration000043_BrowserSessionsDataText` | Made cheaper (SQLite `0.74 s` → `0.47 s` in matched narrow run) | Removed the SQLite down/re-apply leg for `000043` (below rollback floor `44`); kept `longtext` fixture, row seed, apply, `TEXT` shape, full table/index/FK equality, `AUTOINCREMENT`, row survival, and unique index enforcement. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000043`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000044_user_session_clients_client_id_test.go` | `TestMigration000044_UserSessionClientsClientIDIndex` | Made cheaper (MySQL `3.54 s` → `3.06 s`, SQLite `0.74 s` → `0.48 s` in matched narrow run) | Removed the down/re-apply leg for `000044` (at rollback floor `44`, whose down steps below `44` and is unreachable); kept control index, absence/old-name before check, apply, and non-unique column shape check. | `TestMigrateTo_RefusesATargetBelowTheRollbackFloor` holds `000044`'s down unreachable; this test holds the way up. |
| `src/authserver/tests/data/migration_000045_audit_logs_request_id_test.go` | `TestMigration000045_AuditLogsRequestID` | Made cheaper (SQLite `1.48 s` → `0.76 s` narrow; 4-CPU SQL Server `2.89 s` → `3.48 s`) | Removed the catalog-only down/re-apply leg (`45 → 44 → 45`); kept pre-migration audit log seed, NOT NULL/default check, index shape, and omitting-insert default check. | Mutating SQLite `000045_audit_logs_request_id.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000046_user_sessions_user_agent_test.go` | `TestMigration000046_UserSessionsUserAgent` | Made cheaper (4-CPU SQL Server `5.41 s` → `4.80 s`; SQLite `1.70 s` → `0.80 s` narrow) | Removed the catalog-only down/re-apply leg from head (`head → 45 → 46`); kept column absence/shape, legacy row default, and 512-byte ASCII and 4-byte-rune ORM round-trips at head. | Mutating SQLite `000046_user_sessions_user_agent.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000047_lowercase_emails_test.go` | `TestMigration000047_LowercaseEmails`, `TestMigration000047_ACollisionWouldFailTheMigration` | Made cheaper (4-CPU SQL Server `5.10 s` → `2.84 s` and `4.94 s` → `1.93 s`; SQLite `1.70 s` → `0.90 s` and `1.37 s` → `0.76 s` narrow) | No-op down on every engine (no catalog roll-back to remove; row check across `47 → 46 → 47` stays); replaced the initial `Up()` + roll-back to `46` with direct `Migrate(46)` in both tests since both already seed with SQL. | No assertion removed; both tests still exercise the pre-flight, `LOWER()` parity table, `idx_email` uniqueness, and the `47 → 46 → 47` no-op down row check. |
| `src/authserver/tests/data/migration_000048_drop_otp_secret_test.go` | `TestMigration000048_DropOTPSecret` | Made cheaper (4-CPU SQL Server `5.23 s` → `3.51 s`; SQLite `1.70 s` → `0.90 s` narrow) | Removed the catalog-only down/re-apply assertions and moved the `48 → 47` roll-back (kept to assert `otp_secret_encrypted` still decrypts across down) before `Up()` to head, eliminating the 53-step roll-back from head. | Mutating SQLite `000048_drop_users_otp_secret.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; this test holds the way up, encrypted seed preservation across down, and ORM read at head. |
| `src/authserver/tests/data/migration_000051_refresh_token_authenticated_at_test.go` | `TestMigration000051_RefreshTokenAuthenticatedAt` | Made cheaper (4-CPU SQL Server `2.47 s` → `2.24 s`; SQLite `1.42 s` → `0.76 s` narrow) | Removed the catalog-only down/re-apply leg (`51 → 50 → 51`); kept absence at `50`, pre-migration ROPC token seed, nullable shape, and NULL read-back. | Mutating SQLite `000051_add_refresh_token_authenticated_at.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000052_widen_authorization_request_values_test.go` | `TestMigration000052_WidensTheFiveColumnsAndNothingElse` | Made cheaper (4-CPU SQL Server `3.05 s` → `2.59 s`; skipped on SQLite) | Removed the catalog-only down/re-apply leg (`52 → 51 → 52`); kept whole-table widening diff and `Force(51)` + `Migrate(52)` up idempotency (`TestMigration000052_UpRollsBackALateFailure` untouched). | Mutating PostgreSQL `000052_widen_authorization_request_values.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000053_authorize_requests_test.go` | `TestMigration000053_AuthorizeRequests` | Made cheaper (4-CPU SQL Server `3.09 s` → `2.42 s`; SQLite `1.66 s` → `0.77 s` narrow) | Removed the catalog-only down/re-apply leg (`53 → 51 → 53`); kept table absence, shape, collation, and index checks. | Mutating SQLite `000053_authorize_requests.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000054_refresh_token_family_revocations_test.go` | `TestMigration000054_RefreshTokenFamilyRevocations` | Made cheaper (4-CPU SQL Server `3.05 s` → `2.80 s`; SQLite `1.66 s` → `0.77 s` narrow) | Removed the catalog-only down/re-apply leg (`54 → 53 → 54`); kept table absence, shape, and case-sensitive primary-key behavior checks. | Mutating SQLite `000054_refresh_token_family_revocations.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000056_drop_pre_registration_password_hash_test.go` | `TestMigration000056_DropPreRegistrationPasswordHash` | Made cheaper (4-CPU SQL Server `3.14 s` → `2.50 s`; SQLite `1.61 s` → `0.80 s` narrow) | Kept the `56 → 55` roll-back for its row checks (`password_hash == ""` and row survival) and removed the catalog-only down shape check and `55 → 56` re-apply. | Mutating SQLite `000056_drop_pre_registrations_password_hash.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000059_drop_phone_verification_code_test.go` | `TestMigration000059_DropPhoneVerificationCode` | Made cheaper (4-CPU SQL Server `4.72 s` → `3.33 s`; SQLite `1.70 s` → `0.86 s` narrow) | Removed the catalog-only down/re-apply assertions and moved the `59 → 58` roll-back (kept to assert both restored columns read NULL and the user row survives) before `Up()` to head, eliminating the 42-step roll-back from head. | Mutating SQLite `000059_drop_users_phone_verification_code.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000060_administrative_scopes_allowed_test.go` | `TestMigration000060_AdministrativeScopesAllowed` | Made cheaper (4-CPU SQL Server `5.06 s` → `2.43 s`; SQLite `1.70 s` → `0.76 s` narrow) | Seeded the four clients directly at `59` via `seedClient` instead of walking `Up()` to head and rolling back 41 migrations, and removed the catalog-only down/re-apply leg; kept exact shape diff and all four backfill cases. | Mutating SQLite `000060_add_client_administrative_scopes_allowed.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; widening `WHERE client_identifier = 'admin-console-client'` to `LIKE 'admin-console-client%'` in `000060`'s up fails this test. |
| `src/authserver/tests/data/migration_000061_dcr_clients_legacy_flows_off_test.go` | `TestMigration000061_DCRClientsLegacyFlowsOff` | Made cheaper (4-CPU SQL Server `5.34 s` → `2.25 s`; SQLite `1.42 s` → `0.80 s` narrow) | No-op down on every engine (no catalog roll-back to remove; row check across `61 → 60` stays); migrated straight to `61` and seeded the four clients via `seedClient` + `UPDATE` instead of `Up()` + rolling back 40 migrations from head. | No assertion removed; all four clients' pre-down preservation and `60 → 61` backfill assertions stay intact. |
| `src/authserver/tests/data/migration_000062_user_session_password_auth_time_test.go` | `TestMigration000062_UserSessionPasswordAuthTime` | Made cheaper (4-CPU SQL Server `9.54 s` → `3.92 s`; SQLite `1.81 s` → `0.84 s` narrow) | Seeded pre-migration user, client, sessions, associations, and codes at `61` via SQL and moved the `62 → 61` roll-back (kept for the session-kept row check) before `Up()` to head, eliminating both 39-step roll-backs from head. | Mutating SQLite `000062_add_user_session_password_auth_time.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; dropping `used = 0` in `000062`'s up fails this test. |
| `src/authserver/tests/data/migration_000063_user_session_device_id_and_session_cap_test.go` | `TestMigration000063_UserSessionDeviceIDAndSessionCap` | Made cheaper (4-CPU SQL Server `9.77 s` → `3.51 s`; SQLite `1.81 s` → `0.88 s` narrow) | Seeded pre-migration user, settings (`seedSettings`), and session at `62` via SQL, removed catalog-only down/re-apply assertions, and moved the `63 → 62` roll-back (kept for the rows-kept check and post-reapply default reset) before `Up()` to head, eliminating both 38-step roll-backs from head. | Mutating SQLite `000063_add_user_session_device_id_and_session_cap.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; changing `DEFAULT 20` to `DEFAULT 10` in `000063`'s up fails this test. |
| `src/authserver/tests/data/migration_000064_clients_three_state_claims_default_test.go` | `TestMigration000064_ClientsThreeStateClaimsDefault` | Made cheaper (4-CPU SQL Server `5.59 s` → `3.37 s`; SQLite `1.42 s` → `0.77 s` narrow) | No-op down on every engine (no catalog roll-back to remove; row check across `64 → 63` stays); migrated straight to `64` and seeded the eight clients via `seedClient` + `UPDATE` instead of `Up()` + rolling back 37 migrations from head. | No assertion removed; all eight clients' pre-down preservation and `63 → 64` backfill assertions stay intact. |
| `src/authserver/tests/data/migration_000065_ui_theme_light_or_dark_test.go` | `TestMigration000065_UIThemeLightOrDark` | Made cheaper (4-CPU SQL Server `6.90 s` → `4.29 s`; SQLite `1.70 s` → `0.90 s` narrow) | No-op down on every engine (no catalog roll-back to remove; row check across `65 → 64` and head-start check stay); migrated straight to `65` and seeded the 37 settings rows via `seedSettings` + `setUIThemeUnread` instead of `Up()` + rolling back 36 migrations from head (`TestSeed_ANewInstallationFollowsTheDevice` untouched). | No assertion removed; all 37 theme mappings, the `65 → 64` no-op down check, and the post-upgrade automatic-theme check at head stay intact. |
| `src/authserver/tests/data/migration_000066_otp_consecutive_failures_test.go` | `TestMigration000066_OTPConsecutiveFailures` | Made cheaper (SQLite `1.48 s` → `0.77 s` narrow; 4-CPU SQL Server `2.95 s` → `2.95 s`) | Removed the catalog-only down/re-apply leg (`66 → 65 → 66`); kept absence at `65`, pre-migration user seed, NOT NULL/default `0` shape, and `0` read-back. | Mutating SQLite `000066_otp_consecutive_failures.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000067_widen_email_addresses_test.go` | `TestMigration000067_WidensTheFourColumnsAndNothingElse`, `TestMigration000067_DownRefusesAnAddressThatNoLongerFits` | Made cheaper (4-CPU SQL Server `3.25 s` → `3.74 s` and `5.65 s` → `4.60 s`; skipped on SQLite) | Removed the catalog-only down/re-apply leg (`67 → 66 → 67`) from `WidensTheFourColumnsAndNothingElse` (kept `Force(66)` + `Migrate(67)` up idempotency) and seeded `DownRefusesAnAddressThatNoLongerFits`'s three rows at `67` via SQL instead of `Up()` + rolling back 33 migrations from head (kept every 65-char refusal, recovery, and 64-char down check; `TestEmailAddressColumns_StoreTheLongestAddress` and `TestMigration000067_UpRollsBackALateFailure` untouched). | Mutating PostgreSQL `000067_widen_email_addresses.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000068_revoked_access_tokens_test.go` | `TestMigration000068_RevokedAccessTokens` | Made cheaper (4-CPU SQL Server `3.46 s` → `2.90 s`; SQLite `1.53 s` → `0.76 s` narrow) | Removed the catalog-only down/re-apply leg (`68 → 66 → 68`); kept table absence, shape, and case-sensitive primary-key behavior checks. | Mutating SQLite `000068_revoked_access_tokens.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000069_clients_introspection_resources_test.go` | `TestMigration000069_ClientsIntrospectionResources` | Made cheaper (SQLite `1.48 s` → `0.77 s` narrow; 4-CPU SQL Server `3.28 s` → `3.33 s`) | Removed the catalog-only down/re-apply leg (`69 → 68 → 69`); kept table absence, shape, unique-pair refusal, and both `ON DELETE CASCADE` checks. | Mutating SQLite `000069_clients_introspection_resources.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000070_deleted_clients_test.go` | `TestMigration000070_DeletedClients` | Made cheaper (4-CPU SQL Server `4.06 s` → `3.07 s`; SQLite `1.61 s` → `0.76 s` narrow) | Removed the catalog-only down/re-apply leg (`70 → 69 → 70`); kept table absence, shape, and case-sensitive primary-key behavior checks. | Mutating SQLite `000070_deleted_clients.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000071_post_logout_redirect_uris_test.go` | `TestMigration000071_PostLogoutRedirectURIs` | Made cheaper (4-CPU SQL Server `4.51 s` → `3.49 s`; SQLite `1.66 s` → `0.76 s` narrow) | Removed the catalog-only down/re-apply leg (`71 → 70 → 71`); kept table absence, mirror shape against `redirect_uris`, duplicate acceptance, and cascade checks. | Mutating SQLite `000071_post_logout_redirect_uris.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000072_admin_console_sign_out_redirect_uri_test.go` | `TestMigration000072_AdminConsoleSignOutRedirectURI` | Made cheaper (4-CPU SQL Server `5.36 s` → `3.22 s`; SQLite `1.70 s` → `0.84 s` narrow) | Row-only down (no catalog roll-back to remove; all `71 → 72 → 71 → 72` row-move checks stay); migrated straight to `71` and seeded the two clients and redirect URIs via SQL instead of `Up()` + rolling back 29 migrations from head. | No assertion removed; all move, non-move, down-restore, and re-apply row assertions stay intact. |
| `src/authserver/tests/data/migration_000073_user_recovery_codes_test.go` | `TestMigration000073_UserRecoveryCodes` | Made cheaper (4-CPU SQL Server `5.14 s` → `2.70 s`; SQLite `1.51 s` → `0.99 s` narrow) | Removed the catalog-only down/re-apply leg (`73 → 72 → 73`); kept table absence, shape, unique/case-sensitive/FK/NOT NULL refusals, and `ON DELETE CASCADE` checks. | Mutating SQLite `000073_user_recovery_codes.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000074_users_page_language_test.go` | `TestMigration000074_UsersPageLanguage` | Made cheaper (4-CPU SQL Server `4.88 s` → `2.97 s`; SQLite `1.47 s` → `1.00 s` narrow) | Removed the catalog-only down/re-apply leg (`74 → 73 → 74`); kept column absence at `73`, pre-migration user seed, shape/collation/default check, and empty-string read-back. | Mutating SQLite `000074_users_page_language.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000075_legal_documents_test.go` | `TestMigration000075_LegalDocuments` | Made cheaper (4-CPU SQL Server `4.19 s` → `2.88 s`; SQLite `1.28 s` → `1.01 s` narrow) | Removed the catalog-only down/re-apply leg (`75 → 74 → 75`); kept table absence, both tables' shapes/collations/indexes/FK, uniqueness, and `NO ACTION` delete refusal checks. | Mutating SQLite `000075_legal_documents.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000076_legal_documents_clients_test.go` | `TestMigration000076_LegalDocumentsClients` | Made cheaper (4-CPU SQL Server `4.15 s` → `3.31 s`; SQLite `1.35 s` → `1.00 s` narrow) | Removed the catalog-only down/re-apply leg (`76 → 75 → 76`); kept pre-migration document seed and default `true` check, column/table shape, unique/FK refusals, and both `ON DELETE CASCADE` checks. | Mutating SQLite `000076_legal_documents_clients.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000077_legal_document_acceptances_test.go` | `TestMigration000077_LegalDocumentAcceptances` | Made cheaper (4-CPU SQL Server `5.69 s` → `3.83 s`; SQLite `1.55 s` → `1.00 s` narrow) | Removed the catalog-only down/re-apply leg (`77 → 76 → 77`); kept table absence, shape, unique/FK/NOT NULL refusals, `NO ACTION` version delete refusal, and user `ON DELETE CASCADE` checks. | Mutating SQLite `000077_legal_document_acceptances.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000078_client_privacy_and_terms_urls_test.go` | `TestMigration000078_ClientPrivacyAndTermsURLs` | Made cheaper (4-CPU SQL Server `6.63 s` → `3.29 s`; SQLite `1.57 s` → `1.06 s` narrow) | Removed the catalog-only down/re-apply leg from head (`head → 77 → 78`); kept column absence/shape diff and `CreateClient`/`GetClientByID`/`UpdateClient` round-trips at head. | Mutating SQLite `000078_client_privacy_and_terms_urls.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000079_settings_turnstile_test.go` | `TestMigration000079_SettingsTurnstile` | Made cheaper (4-CPU SQL Server `7.69 s` → `3.48 s`; SQLite `1.75 s` → `1.12 s` narrow) | Seeded pre-migration settings at `78` via `seedSettings`, removed catalog-only down/re-apply assertions, and moved the `79 → 78` roll-back (kept for the settings-row-kept check and post-reapply default reset) before `Up()` to head, eliminating both 22-step roll-backs from head; kept ORM round-trips at head. | Mutating SQLite `000079_settings_turnstile.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000080_client_remember_consent_test.go` | `TestMigration000080_ClientRememberConsent` | Made cheaper (4-CPU SQL Server `7.44 s` → `3.64 s`; SQLite `1.74 s` → `1.03 s` narrow) | Seeded pre-migration clients directly at `79` via SQL instead of walking `Up()` to head and rolling back 21 migrations, and removed the catalog-only down/re-apply leg; kept exact shape diff, backfill assertions, and omitting-insert default read at head. | Mutating SQLite `000080_client_remember_consent.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; dropping `WHERE is_public = 0` in `000080`'s up fails this test. |
| `src/authserver/tests/data/migration_000081_settings_keep_signed_in_test.go` | `TestMigration000081_SettingsKeepSignedIn` | Made cheaper (4-CPU SQL Server `7.52 s` → `3.82 s`; SQLite `1.74 s` → `1.15 s` narrow) | Seeded pre-migration settings at `80` via `seedSettings`, removed catalog-only down/re-apply assertions, and moved the `81 → 80` roll-back (kept for the settings-row-kept check and post-reapply `'ask'` reset) before `Up()` to head, eliminating both 20-step roll-backs from head; kept ORM round-trips at head. | Mutating SQLite `000081_settings_keep_signed_in.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000083_settings_account_deletion_test.go` | `TestMigration000083_SettingsAccountDeletion` | Made cheaper (4-CPU SQL Server `7.48 s` → `3.44 s`; SQLite `1.74 s` → `1.11 s` narrow) | Seeded pre-migration settings at `82` via `seedSettings`, removed catalog-only down/re-apply assertions, and moved the `83 → 82` roll-back (kept for the settings-row-kept check and post-reapply `true` reset) before `Up()` to head, eliminating both 18-step roll-backs from head; kept ORM round-trips at head. | Mutating SQLite `000083_settings_account_deletion.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000084_client_backchannel_logout_test.go` | `TestMigration000084_ClientBackchannelLogout` | Made cheaper (4-CPU SQL Server `6.51 s` → `3.39 s`; SQLite `1.71 s` → `1.09 s` narrow) | Removed the catalog-only down/re-apply leg from head (`head → 83 → 84`); kept column absence/shape diff and `CreateClient`/`GetClientByID`/`UpdateClient`/`SetClientBackchannelLogout` round-trips at head. | Mutating SQLite `000084_client_backchannel_logout.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000085_dpop_proofs_test.go` | `TestMigration000085_DPoPProofs` | Made cheaper (4-CPU SQL Server `5.14 s` → `2.86 s`; SQLite `1.55 s` → `0.63 s` narrow) | Removed the catalog-only down/re-apply leg (`85 → 84 → 85`); kept table absence, shape, primary-key case-sensitivity/duplicate refusal, and NOT NULL refusal checks. | Mutating SQLite `000085_dpop_proofs.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000086_refresh_token_dpop_jkt_test.go` | `TestMigration000086_RefreshTokenDPoPJkt` | Made cheaper (4-CPU SQL Server `5.10 s` → `2.90 s`; SQLite `1.56 s` → `0.99 s` narrow) | Removed the catalog-only down/re-apply leg (`86 → 85 → 86`); kept column absence at `85`, pre-migration refresh token seed, nullable shape diff, and NULL read-back. | Mutating SQLite `000086_refresh_token_dpop_jkt.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000087_client_dpop_bound_access_tokens_test.go` | `TestMigration000087_ClientDPoPBoundAccessTokens` | Made cheaper (4-CPU SQL Server `6.70 s` → `3.85 s`; SQLite `1.57 s` → `1.04 s` narrow) | Removed the catalog-only down/re-apply leg from head (`head → 86 → 87`); kept column absence/shape diff, pre-migration and omitting-insert client defaults, and all client reader/`UpdateClient`/`SetClientDPoPBoundAccessTokens` round-trips at head. | Mutating SQLite `000087_client_dpop_bound_access_tokens.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000088_code_dpop_jkt_test.go` | `TestMigration000088_CodeDPoPJkt` | Made cheaper (4-CPU SQL Server `6.16 s` → `2.95 s`; SQLite `1.56 s` → `1.01 s` narrow) | Removed the catalog-only down/re-apply leg (`88 → 87 → 88`); kept column absence at `87`, pre-migration code seed, nullable shape diff, and NULL read-back. | Mutating SQLite `000088_code_dpop_jkt.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000089_brands_test.go` | `TestMigration000089_Brands` | Made cheaper (4-CPU SQL Server `9.32 s` → `3.97 s`; SQLite `1.83 s` → `1.17 s` narrow) | Migrated straight to `88`/`89` and seeded settings row `1` at `88` via `seedSettings` instead of `migratedIsolatedDB` + rolling back 12 migrations from head; removed per-iteration catalog-only down checks and the final catalog-only re-apply; kept empty-DB check, all six `ui_theme` backfill/write-back loops, edited-appearance down write-back, unique/FK refusals, and rolling-upgrade save checks. | Mutating SQLite `000089_brands.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; blanking `WHEN 'dark' THEN 'dark'` in `000089`'s down fails this test. |
| `src/authserver/tests/data/migration_000090_client_brand_test.go` | `TestMigration000090_ClientBrand` | Made cheaper (4-CPU SQL Server `8.22 s` → `3.56 s`; SQLite `1.77 s` → `1.11 s` narrow) | Migrated straight to `88` → `seedSettings` → `89` → `90` instead of `brandsIsolatedDB` + rolling back 11 migrations from head and a mid-test `Up()` + roll-back, and removed the catalog-only down/re-apply leg (`90 → 89 → 90`); kept shape diff, rolling-upgrade save, FK refusals, and head `GetClientByClientIdentifier`/`GetClientPageBrand` reads. | Mutating SQLite `000090_client_brand.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000091_brand_kit_test.go` | `TestMigration000091_BrandKit` | Made cheaper (4-CPU SQL Server `9.12 s` → `4.70 s`; SQLite `1.81 s` → `1.14 s` narrow) | Migrated straight to `90`, removed catalog-only down/re-apply assertions, and moved the populated-slot `91 → 90` roll-back (kept for the brands-kept row check across down) before a single `Up()` to head, eliminating three head-to-`90`/`91` roll-backs; kept shape diff, six-slot FK refusals, SQL defaults check, and head `GetBrandByID` reads. | Mutating SQLite `000091_brand_kit.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`; changing `DEFAULT 'rounded'` to `DEFAULT 'sharp'` in `000091`'s up fails this test. |
| `src/authserver/tests/data/migration_000092_brand_footer_test.go` | `TestMigration000092_BrandFooter` | Made cheaper (4-CPU SQL Server `7.07 s` → `6.70 s`; SQLite `1.81 s` → `1.13 s` narrow) | Migrated straight to `91`, removed catalog-only down/re-apply assertions, and moved the populated-columns `92 → 91` roll-back (kept for the brands-kept row check across down) before a single `Up()` to head, eliminating three head-to-`91`/`92` roll-backs; kept shape diff, SQL default checks, and head `GetBrandByID` reads. | Mutating SQLite `000092_brand_footer.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000093_brand_palette_test.go` | `TestMigration000093_BrandPalette` | Made cheaper (4-CPU SQL Server `6.88 s` → `5.94 s`; SQLite `1.79 s` → `1.10 s` narrow) | Migrated straight to `92`, removed catalog-only down/re-apply assertions, and moved the populated-palette `93 → 92` roll-back (kept for the brands-kept row check across down) before a single `Up()` to head, eliminating three head-to-`92`/`93` roll-backs; kept shape diff, SQL NULL checks, and head `GetBrandByID` reads. | Mutating SQLite `000093_brand_palette.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000094_brand_custom_css_test.go` | `TestMigration000094_BrandCustomCSS` | Made cheaper (4-CPU SQL Server `6.50 s` → `5.75 s`; SQLite `1.80 s` → `1.09 s` narrow) | Migrated straight to `93`, removed catalog-only down/re-apply assertions, and moved the populated-CSS `94 → 93` roll-back (kept for the brands-kept row check across down) before a single `Up()` to head, eliminating three head-to-`93`/`94` roll-backs; kept shape diff, SQL empty-string checks, and head `GetBrandByID` reads. | Mutating SQLite `000094_brand_custom_css.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000095_email_templates_test.go` | `TestMigration000095_EmailTemplates` | Made cheaper (4-CPU SQL Server `4.76 s` → `4.51 s`; SQLite `1.47 s` → `1.01 s` narrow) | Removed the catalog-only down/re-apply leg (`95 → 94 → 95`); kept table absence, shape/collation/index checks, and case-sensitive uniqueness and NOT NULL refusal checks. | Mutating SQLite `000095_email_templates.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000096_client_token_endpoint_auth_method_test.go` | `TestMigration000096_ClientTokenEndpointAuthMethod` | Made cheaper (4-CPU SQL Server `5.54 s` → `4.97 s`; SQLite `1.63 s` → `1.03 s` narrow) | Removed the catalog-only down/re-apply leg from head (`head → 95 → 96`); kept column absence/shape diff, pre-migration default check, and all client reader/`UpdateClient`/`SetClientPublic` round-trips at head. | Mutating SQLite `000096_client_token_endpoint_auth_method.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000098_grant_table_indexes_test.go` | `TestMigration000098_GrantTableIndexes` | Made cheaper (4-CPU SQL Server `6.47 s` → `5.42 s`; SQLite `1.48 s` → `0.99 s` narrow) | Removed the catalog-only down/re-apply leg (`98 → 97 → 98`); kept polarity control, absence/MySQL old-name checks, apply, and all eight non-unique index and FK survival checks. | Mutating SQLite `000098_grant_table_indexes.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000099_parked_requests_test.go` | `TestMigration000099_ParkedRequests` | Made cheaper (SQLite `1.47 s` → `1.00 s` narrow; 4-CPU SQL Server `5.07 s` → `5.53 s`) | Removed the catalog-only down/re-apply leg (`99 → 98 → 99`); kept table replacement check and `parked_requests` column/collation/index shape checks. | Mutating SQLite `000099_parked_requests.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/migration_000100_users_pending_email_test.go` | `TestMigration000100_UsersPendingEmail` | Made cheaper (SQLite `1.47 s` → `1.03 s` narrow; 4-CPU SQL Server `4.89 s` → `5.38 s`) | Kept the `100 → 99` roll-back for its row check (leaving `users.email` untouched across down) and removed the catalog-only down column check and `99 → 100` re-apply; kept column absence/shape/no-index checks, pre-migration NULL check, and shared-pending-email acceptance. | Mutating SQLite `000100_users_pending_email.down.sql` to `SELECT 1;` fails `TestMigrationChain_EveryDownRestoresTheCatalog`. |
| `src/authserver/tests/data/client_brand_test.go` | `TestClientBrand_AnAssignmentRacingADeletion` | Made cheaper & parallelized (1-at-a-time: SQLite `1.05 s` → `0.05 s`, MySQL `2.58 s` → `1.27 s`; SQL Server subtests `0.54 s` + `0.51 s` → `0.06 s` + `0.02 s`; 12-test matched wall time: SQLite `4.80 s` → `0.22 s`, PostgreSQL `16.66 s` → `2.19 s`, MySQL `18.76 s` → `3.93 s`, SQL Server `29.94 s` → `11.39 s`) | Replaced both 500 ms `awaitBlocked` sleeps with positive lock-wait polling on the isolated database's own pool (`goBlockedOn`: engine lock-wait views on PostgreSQL/MySQL/SQL Server, `sql.DB.Stats().WaitCount` on SQLite) and added `t.Parallel()` now that no elapsed-time assertion or shared handle remains. | Removing `AcquireSettingsRow` from `DeleteBrand` (`commondb/brand.go`) fails both subtests of `TestClientBrand_AnAssignmentRacingADeletion` on PostgreSQL (`0.01–0.02 s`). |
| `src/authserver/tests/data/brand_test.go` | `TestBrands_ADeletionRacingAChangeOfDefault` | Made cheaper & parallelized (1-at-a-time: SQLite `1.05 s` → `0.05 s`, MySQL `2.56 s` → `1.18 s`; SQL Server subtests `0.52 s` + `0.52 s` → `0.03 s` + `0.03 s`) | Replaced both 500 ms `awaitBlocked` sleeps with `goBlockedOn` against `h.SQL` and added `t.Parallel()` now that no elapsed-time assertion or shared handle remains. | No assertion removed; positive engine/pool lock-wait polling strengthens the blocking check. |
| `src/authserver/tests/data/reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_BesideAServerWrite` | Made cheaper & parallelized (1-at-a-time: SQLite `2.57 s` → `0.06 s`, MySQL `3.96 s` → `1.26 s`; SQL Server five holding-row subtests `0.51–0.52 s` each → `0.01–0.02 s` each) | Replaced the five 500 ms sleeps in `sweepAgainstTheHeldRow` with `goBlockedOn` against `h.SQL` and added `t.Parallel()` beside the file's other isolated-DB re-encryption tests. | No assertion removed; positive engine/pool lock-wait polling strengthens the blocking check. |
| `src/authserver/tests/data/run_in_transaction_test.go` | `TestRunInTransaction_ARunCancelledBeforeItsCommitLeavesTheNextTransactionAWorkingConnection` | Made cheaper (PostgreSQL `3.07 s` → `0.30 s`, MySQL `0.79 s` → `0.07 s`, SQLite `0.03 s` → `0.00 s` in matched 12-test run) | Kept 500 iterations for SQL Server (ready when `go-mssqldb#486` lifts the skip, where the caller-goroutine rollback race hit 1–2% of runs) and ran 50 iterations on PostgreSQL, MySQL, and SQLite where commit cancellation and pool reuse do not need 500 draws. | Every iteration still asserts `context.Canceled`, non-`ErrCommitOutcomeUnknown`, and immediate reuse of the next transaction on all three active engines. |
| `src/authserver/tests/data/id_list_batching_test.go` | `TestIDListLookups_MoreIDsThanOneStatementCanCarry` | Made cheaper (4-CPU SQL Server `2.46 s` → `1.82 s`; matched 12-test SQL Server `2.55 s` → `1.90 s`) | Dropped the redundant `2000`-length ("exact multiple of the batch size") subtest across all 15 lookups; kept the `2101`-length test (`positions: [0, 1500, 2100]`) covering all three batches including the final slot and exceeding SQL Server's 2,100-parameter ceiling. | Mutating `forEachIDBatch` (`commondb/id_lists.go`) from `start < len(unique)` to `start+maxIDsPerStatement < len(unique)` fails `TestForEachIDBatch_SplitsAtTheBudget` (including its `an_exact_multiple_of_the_budget` case); this test still catches any lookup passing the unbatched slice or dropping the final batch. |
| `src/authserver/tests/data/migration_lock_test.go` | `TestMigrationLock_ARunnerWaitsForTheResourceAndGivesItBack` | Made cheaper & parallelized (1-at-a-time MySQL `3.55 s` → `1.24 s`; 4-CPU SQL Server `3.79 s` → `3.15 s` parallel, 0 s serial) | Replaced the fixed 2 s `migrationLockHoldBudget` sleep with positive lock-wait polling (`queuedForTheLock` on PostgreSQL/SQL Server and `performance_schema.metadata_locks` `PENDING` on this isolated database's `GET_LOCK` resource on MySQL) and added `t.Parallel()`. | Mutating MySQL's `lock` in `src/authserver/internal/data/migrator/engine.go` to return `nil` without waiting fails `TestMigrationLock_ARunnerWaitsForTheResourceAndGivesItBack` on MySQL (`0.01 s`). |
| `src/authserver/tests/data/drop_database_test.go` | `TestDropDatabase_DropsTheDatabaseAndToleratesAnAbsentOne` | Parallelized (4-CPU SQL Server `4.05 s` serial → `3.55 s` parallel, 0 s serial) | Owns its own uniquely named database and touches no shared database, global logger, or elapsed-time assertion; added `t.Parallel()` and a timing comment for SQL Server's ~3–4 s create/drop. | No assertion removed; identical test body running in parallel with the other isolated-DB tests. |
| `src/authserver/tests/data/database_create_test.go` | `TestNewDatabase_CreateTrue_AHeldCreationLockWaitEndsWithTheCallersContext` | Made cheaper (PostgreSQL `2.02 s` → `0.03 s`, SQL Server `2.02 s` → `0.02 s` in matched 12-test run and 4-CPU SQL Server tier) | Replaced the fixed 2 s `context.WithTimeout` wait with positive lock-wait polling on the maintenance connection behind `holdCreationLock`'s session, then cancelled the context and asserted `context.Canceled` and non-creation. Stays serial because `holdCreationLock` holds SQL Server's global `CreateDatabaseResource`. | Mutating `createDatabaseUnderAdvisoryLock` (`postgresdb/db.go`) to pass `context.Background()` instead of `ctx` to `pg_advisory_lock` fails `TestNewDatabase_CreateTrue_AHeldCreationLockWaitEndsWithTheCallersContext` on PostgreSQL (`10.03 s` timeout). |
| `src/authserver/tests/data/parked_request_test.go` | `TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner_RCSI` | Made cheaper (4-CPU SQL Server `2.23 s` → `0.67 s`; matched 12-test subtests `0.81 s` + `0.84 s` → `0.30 s` + `0.28 s`) | Reduced `concurrentParkedRounds` from `50` to `15` (still 20 concurrent consumers × 15 rounds × 2 endpoints = 600 concurrent transactions per test) and documented why it stays serial (shared `rcsiDatabase` fixture). | Removing `WITH (UPDLOCK, ROWLOCK)` from SQL Server's `selectLiveParkedRequest` (`commondb/parked_request.go`) fails `TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner` on SQL Server with 34 deadlock reruns and 1 failed call. |
| `src/authserver/tests/data/disconnect_current_read_test.go` | `TestDisconnect_OverlappingCallsReportOneRevocation` | Made cheaper (MySQL `2.02 s` → `0.02 s` in matched 12-test run) | Replaced the fixed 2 s `time.After` fallback in `afterTokenRead` on MySQL with `waitersBehind(identify(t, tx))` polling beside `case done := <-second:`, releasing the first disconnect as soon as InnoDB reports the second queued behind it. | No assertion removed; strengthens MySQL's overlap proof by confirming the second disconnect queued behind the first before returning from the hook. |
| `src/authserver/tests/data/last_administrator_test.go` | `TestLastAdministrator_TwoConcurrentRemovalsOfTheLastTwoEndWithOneRefused` | Parallelized (1-at-a-time MySQL `1.62 s` → `1.26 s`; 4-CPU SQL Server `1.87 s` serial → parallel, 0 s serial) | Switched `goBlocked` to `goBlockedOn(t, ..., h.SQL, holder, ...)` so the lock-wait poll no longer touches the shared `database` handle, and added `t.Parallel()`. | No assertion removed; polls the same engine lock-wait view against this test's own isolated database pool. |
| `src/authserver/tests/data/migration_lock_precreate_wait_test.go` | `TestMigrationLock_MigrateToInterruptedAtThePreCreateLeavesTheDatabaseUnchanged` | Parallelized (4-CPU SQL Server `1.01 s` serial → `1.31 s` parallel, 0 s serial) | Uses `newIsolatedDB`, its own `t.TempDir()` binary, and a per-database migration lock with no shared database, global logger, or elapsed-time assertion; added `t.Parallel()` and a timing comment. | No assertion removed; identical test body running in parallel with the other isolated-DB tests. |
| `src/authserver/tests/data/database_seeder_test.go`, `brand_test.go`, `migration_000065_ui_theme_light_or_dark_test.go` | `TestSeederLowercasesAdminEmail`, `TestSeed_TheAuthServerPermissionsAreTheBuiltIns`, `TestSeed_TheAdministrativeDescriptionsStateTheBoundary`, `TestSeed_ANewInstallationHasADefaultBrand`, `TestSeed_ANewInstallationFollowsTheDevice` → `TestSeed_FreshInstallation` | Merged (5 → 1; 4-CPU SQL Server sum `29.56 s` → `3.91 s`; matched narrow: SQL Server `21.20 s` → `3.86 s`, MySQL `12.08 s` → `3.33 s`, PostgreSQL `13.78 s` → `2.34 s`, SQLite `6.11 s` → `0.83 s`) | All five ran `migratedIsolatedDB` + `bootstrap.Run` and then performed only read-only assertions on the freshly seeded state; merged into five subtests over one isolated database seeded with `"Admin@Example.com"`, eliminating four isolated-DB creations, migrations, and pairs of 4096-bit RSA key generations. | Every assertion from all five tests is kept verbatim in its subtest; removing `strings.ToLower` in `bootstrap/seed.go` fails `TestSeed_FreshInstallation/lowercases_admin_email` on SQLite. |
| `src/authserver/tests/data/database_seeder_test.go` | `TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds` | Made cheaper (4-CPU SQL Server `11.55 s` → `5.12 s`; matched narrow: SQL Server `10.20 s` → `7.40 s`, PostgreSQL `6.91 s` → `4.49 s`, SQLite `3.39 s` → `2.75 s`) | Ran both rollback faults (`after the settings insert executed`, `at the commit`) in order and then the clean seed on one isolated database instead of creating two isolated databases and running two separate clean reseeds (one DB + one migration + three `bootstrap.Run` calls instead of two DBs + two migrations + four `bootstrap.Run` calls). | Every assertion is kept: both faults assert `Refused`, empty DB, and zero row counts before the next attempt, and the clean seed asserts `settings` id `1`, `IsEmpty == false`, and the admin console client after both rollbacks. |
| `src/authserver/tests/data/database_seeder_test.go` | `TestSeed_SeveralStartsOnOneEmptyDatabaseAllCarryOn` | Removed (4-CPU SQL Server `5.04 s`; matched narrow: SQL Server `6.35 s`, MySQL `2.74 s`, PostgreSQL `3.05 s`, SQLite `1.63 s`) | Repeated the three-way `checkEmptinessTogether` + `bootstrap.Run` seed race already run by `TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp` on PostgreSQL, MySQL, and SQL Server (which gained its `users == 1` and `key_pairs == 2` count assertions) and by `TestRun_ASeedThatLosesTheRaceCarriesOn` on real SQLite in `internal/bootstrap/seed_test.go`. | Disabling `seededByAnother` (`!errors.Is(seedErr, data.ErrUniqueViolation)` → `true` in `src/authserver/internal/bootstrap/bootstrap.go`) fails `TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp` on PostgreSQL and `TestRun_ASeedThatLosesTheRaceCarriesOn` on SQLite. |
| `src/authserver/tests/data/account_deletion_credentials_test.go` | `TestAccountDeletion_RefusesCredentialsReplacedBeforeTheDeletion` | Made cheaper (4-CPU SQL Server `8.17 s` → `5.72 s`; matched narrow: SQL Server `9.96 s` → `5.86 s`, MySQL `3.84 s` → `2.10 s`, PostgreSQL `4.61 s` → `2.35 s`, SQLite `0.51 s` → `0.26 s`) | Hoisted `migratedIsolatedDB`, the `authserver:manage` resource/permission setup, and the initial bcrypt hash once outside the two-case loop so both subtests share this test's single isolated database (each creating its own user) instead of creating and migrating two databases. | No assertion removed; disabling the locked `PasswordHash` re-check in `apihandlers/handler_api_account_deletion.go` fails `TestAccountDeletion_RefusesCredentialsReplacedBeforeTheDeletion` on SQLite. |
| `src/authserver/tests/data/migration_dumptable_test.go` | `TestDumpTable_ReadsTheCatalog` | Made cheaper (eliminated second full 26-table `dumpSchema` call; 4-CPU SQL Server `3.19 s` → `3.25 s`, matched narrow: SQL Server `2.52 s` → `3.53 s`, PostgreSQL `1.55 s` → `2.29 s` under parallel `CREATE DATABASE` variance) | Called `dumpSchema(t, h)` once and handed that snapshot to both `assertEnumerationReachesEveryTable` and `assertGenerationProjection` instead of dumping all 26 tables twice; added a timing comment for the remaining `newIsolatedDB` + `Migrate(35)` + catalog dump cost. | No assertion removed; every column, index, FK, default-name, enumeration, generation, collation, and origin assertion stays intact. |
| `src/authserver/tests/data/reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_WithNoPreviousKeyWritesNothing`, `TestReencryptStoredSecrets_RefusesKeysOfTheWrongLength` → `TestReencryptStoredSecrets_WithNoPreviousKeyOrWrongKeyLengthWritesNothing` | Merged (2 → 1; 4-CPU SQL Server sum `12.49 s` → `3.43 s`; matched narrow: SQL Server `7.90 s` → `4.68 s`, MySQL `3.14 s` → `1.88 s`, PostgreSQL `4.57 s` → `2.34 s`) | Both populated an isolated database with `storeNine` and ran read-only `ReencryptStoredSecrets` calls asserting zero writes; merged into four read-only subtests over one isolated database, eliminating one isolated DB creation and migration. | Every assertion from both tests is kept (and wrong-length key subtests now check byte-for-byte equality on both `underNew` and `underOld` as well as `assertNineOpen`). |
| `src/authserver/tests/data/reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_ReachesEveryRowAcrossBatches` | Made cheaper (4-CPU SQL Server `11.56 s` → `4.98 s`; matched narrow: SQL Server `4.71 s` → `3.62 s`, MySQL `2.12 s` → `2.14 s`, PostgreSQL `1.56 s` → `0.84 s`) | Used `201` clients (still three batches of `100`: `100 + 100 + 1`, crossing two batch boundaries), inserted setup rows in one `RunInTransaction` instead of 250 autocommitted transactions, and verified all 201 decrypted secrets with one `GetAllClients` read instead of 250 `GetClientByID` round-trips. | Stopping batch paging after the first batch (`after = batch[len(batch)-1].id` → `return nil` in `commondb/reencrypt_sweep.go`) fails `TestReencryptStoredSecrets_ReachesEveryRowAcrossBatches` on SQLite. |
| `src/authserver/tests/data/reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_InterruptedAndRunAgainFinishes` | Made cheaper (4-CPU SQL Server `6.02 s` → `3.92 s`; matched narrow: SQL Server `3.65 s` → `2.86 s`, MySQL `2.03 s` → `1.87 s`, SQLite `0.64 s` → `0.13 s`) | Replaced the fixed 500 ms `time.After` sleep with positive lock-wait polling (`goBlockedOn` against `h.SQL`) before cancelling the sweep context, and added a timing comment for `migratedIsolatedDB`. | No assertion removed; positive engine/pool lock-wait polling strengthens proof that the sweep reached the held row lock before cancellation. |
| `src/authserver/tests/data/reencrypt_stored_secrets_test.go` | `TestReencryptStoredSecrets_ATrailingZeroByteIsAChange` (and `_RCSI`) | Made cheaper (4-CPU SQL Server `_RCSI` `0.54 s` → `0.05 s`; matched narrow: SQL Server `4.19 s` → `3.15 s` and `_RCSI` `2.32 s` → `1.85 s`, MySQL `2.07 s` → `1.75 s`, SQLite `0.55 s` → `0.05 s`) | Replaced the fixed 500 ms `time.After` sleep in `runTrailingZeroByteIsAChange` with positive lock-wait polling (`goBlockedOn` against `h.SQL` / `rcsiDatabase(t).primary.DB`), and added a timing comment for `migratedIsolatedDB`. | Removing SQL Server's `DATALENGTH` predicate in `storedSecretIfUnchanged` (`commondb/reencrypt_sweep.go`) fails `TestReencryptStoredSecrets_ATrailingZeroByteIsAChange_RCSI` on SQL Server. |
| `src/authserver/tests/data/deleted_client_test.go` | `TestDeleteClient_RecordsTheDeletedIdentifier` | Wall-clock bound changed (Decision 4) | Replaced padded `before := time.Now().UTC().Add(-time.Second)` / `after := time.Now().UTC().Add(time.Second)` and `After`/`Before` with unpadded `before := time.Now().UTC()` / `after := time.Now().UTC()` and `>= before - 1m` / `<= after + 1m`. The 1-minute bound passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Mutating `time.Now()` to `time.Now().Add(-2*time.Minute)` in `DeleteClient` (`commondb/client.go`) fails `TestDeleteClient_RecordsTheDeletedIdentifier` on SQLite. |
| `src/authserver/tests/data/refresh_token_family_revocation_test.go` | `TestRefreshTokenFamilyRevocation_TheLookupDoesNotTrustAnEngineThatFolds` | Removed (matched narrow SQLite `0.07 s`; CI baseline `1.12 s`) | Built an isolated SQLite database migrated to version `54` and swapped the table to `COLLATE NOCASE` solely to exercise Go's `engineFoldedTheMatch` check in `IsRefreshTokenFamilyRevoked`. That Go check is already tested on all four dialects in the unit tier (`#1053` overlap) and on a real folding engine by `TestRefreshTokenFamilyRevocation_TheLookupComparesTheJTIExactly` on SQL Server (trailing-space padding). | Returning `true, nil` instead of `!engineFoldedTheMatch(found, firstRefreshTokenJTI), nil` in `commondb/refresh_token_family.go` fails both `TestGrantStatements_SendTheirStatementOnEveryEngine/IsRefreshTokenFamilyRevoked_when_the_engine_folded_the_match` (`internal/data/commondb/grant_statements_test.go`, all four dialects) and `TestRefreshTokenFamilyRevocation_TheLookupComparesTheJTIExactly/trailing_space` on SQL Server. |
| `src/authserver/tests/data/client_test.go`, `client_remember_consent_test.go` | `TestSetClientPublic_ClassifiesAgainstACommittedConcurrentWrite` → merged into `TestSetClientPublic_TurnsRememberConsentOffOverACommittedConcurrentSwitchToConfidential` | Merged & made cheaper (matched narrow pair: PostgreSQL `0.51 s + 0.51 s` → `0.02 s`, MySQL `0.51 s + 0.51 s` → `0.01 s`, SQL Server `0.52 s + 0.53 s` → `0.03 s`) | Both ran the exact same two-transaction interleaving (`client` starts public, `other` switches it to confidential uncommitted, `saver` calls `SetClientPublic`, `other` commits, assert `becamePublic == true` and `stored.IsPublic == true`); `client_remember_consent_test.go` also asserts `stored.RememberConsent == false`. Removed the duplicate in `client_test.go`, carried its PostgreSQL `READ COMMITTED` acquisition note onto the surviving test, and replaced the surviving test's fixed 500 ms sleep with positive lock-wait polling (`goBlocked`). | Removing `AcquireClientRow` from `SetClientPublic` (`commondb/client.go`) fails `TestSetClientPublic_TurnsRememberConsentOffOverACommittedConcurrentSwitchToConfidential` on PostgreSQL (`0.01 s`, returned without waiting behind the uncommitted writer). |
| `src/authserver/tests/data/code_test.go` | `TestDeleteCodesWithoutRefreshTokens_AgeCutoff` | Removed | Exact subset of `TestDeleteCodesWithoutRefreshTokens` directly above it, which already creates the same `usedNoToken` row, sweeps with `time.Now().UTC().Add(-5*time.Minute)` and asserts survival, then sweeps with `time.Now().UTC().Add(time.Hour)` and asserts deletion. | Neutralizing `created_at < ?` (`(1=1 OR created_at < ?)`) in SQLite's `deleteCodesWithoutRefreshTokens` (`commondb/code.go`) fails `TestDeleteCodesWithoutRefreshTokens` on SQLite. |
| `src/authserver/tests/data/client_test.go` | `TestGetClientsByIDs_MoreIDsThanOneStatementCanCarry` (`an_exact_multiple_of_the_batch_size` subtest) | Made cheaper (matched narrow SQL Server `0.17 s` → `0.11 s`) | Dropped the redundant `2000`-length ("exact multiple of the batch size") subtest, matching Slice 6's `id_list_batching_test.go` change; kept the `2101`-length subtest (`positions: [0, 1500, 2100]`) covering all three batches including the final slot and exceeding SQL Server's 2,100-parameter ceiling. | Mutating `forEachIDBatch` (`commondb/id_lists.go`) from `start < len(unique)` to `start+maxIDsPerStatement < len(unique)` fails both `TestForEachIDBatch_SplitsAtTheBudget` (unit, including `an_exact_multiple_of_the_budget`) and `TestGetClientsByIDs_MoreIDsThanOneStatementCanCarry` on SQLite (`Expected 3 clients, got 2`). |
| `src/authserver/tests/data/cancellation_batch4_test.go` | `TestSchemadumpTables_RefusesAnAlreadyCancelledContext` | Made cheaper (matched narrow: SQL Server `1.81 s` → `0.00 s`, MySQL `1.55 s` → `0.00 s`, PostgreSQL `0.90 s` → `0.00 s`, SQLite `0.05 s` → `0.00 s`) | Created and migrated a whole isolated database (`newIsolatedDB` + `Migrator.Up`) only to pass an already-cancelled context to `schemadump.Tables`, which rejects before issuing any table read. Switched to the shared `rawHandle()` (without `t.Parallel()`). | Replacing `db.QueryContext(ctx, q)` with `db.QueryContext(context.Background(), q)` in `schemadump.Tables` (`internal/data/schemadump/dump.go`) fails `TestSchemadumpTables_RefusesAnAlreadyCancelledContext` on SQLite. |
| `src/authserver/tests/data/audit_log_test.go` | `TestCreateAuditLog` (two subtests: `Success - Create audit log`, `Success - CreatedAt overridden`) | Wall-clock bound changed (Decision 4) | Replaced zero-tolerance `assert.WithinRange(t, auditLog.CreatedAt, before, after)` on UTC wall-clock readings with `before.Add(-time.Minute)` and `after.Add(time.Minute)`. The 1-minute bound passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Mutating `auditLog.CreatedAt = time.Now().UTC()` to `time.Now().UTC().Add(-2 * time.Minute)` in `CreateAuditLog` (`commondb/audit_log.go`) fails `TestCreateAuditLog` on SQLite. |
| `src/authserver/tests/data/brand_asset_test.go` | `TestCreateBrandAsset_ReadsBackWithItsBytes` | Wall-clock bound changed (Decision 4) | Replaced the pre-padded lower-only `before := time.Now().UTC().Add(-time.Minute)` outside the loop with unpadded `before := time.Now().UTC()` / `after := time.Now().UTC()` around each `CreateBrandAsset` and a two-sided ±1-minute bound (`>= before - 1m` and `<= after + 1m`). Passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Both bounds checked on all four engines; upper bound now rejects future-skewed timestamps. |
| `src/authserver/tests/data/brand_test.go` | `TestCreateBrand_ReadsBackWhatWasWritten` | Wall-clock bound changed (Decision 4) | Replaced the pre-padded lower-only `before := time.Now().UTC().Add(-time.Minute)` outside the loop with unpadded `before := time.Now().UTC()` / `after := time.Now().UTC()` around each `CreateBrand` and a two-sided ±1-minute bound (`>= before - 1m` and `<= after + 1m`). Passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Both bounds checked on all four engines; upper bound now rejects future-skewed timestamps. |
| `src/authserver/tests/data/email_template_test.go` | `TestEmailTemplate_ASavedEditReadsBack` (`CreatedAt` and `UpdatedAt`) | Wall-clock bound changed (Decision 4) | Replaced the 1-second-padded lower-only `before := time.Now().UTC().Add(-time.Second)` with unpadded `before := time.Now().UTC()` / `after := time.Now().UTC()` around `saveEmailTemplate` and two-sided ±1-minute bounds on both `got.CreatedAt.Time` and `got.UpdatedAt.Time`. Passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Mutating `now := time.Now().UTC()` to `time.Now().UTC().Add(2 * time.Minute)` in `SaveEmailTemplate` (`commondb/email_template.go`) fails `TestEmailTemplate_ASavedEditReadsBack` on SQLite. |
| `src/authserver/tests/data/user_column_group_writes_test.go` | `TestColumnGroupWrites_ConcurrentDisablePasswordAndOTPChangesSurvive` | Wall-clock bound changed (Decision 4) | Replaced the lower-only truncated `beforeSave := time.Now().UTC().Truncate(time.Second)` with unpadded `beforeSave := time.Now().UTC()` / `afterSave := time.Now().UTC()` around `w.write` and a two-sided ±1-minute bound on `after.UpdatedAt.Time` (leaving the microsecond comparison between `read.UpdatedAt` and `after.UpdatedAt` unchanged). Passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Both bounds checked on all four engines across all six column-group subtests. |
| `src/authserver/tests/data/user_email_writes_test.go` | `TestSetUserEmail_ConcurrentDisablePasswordAndOTPChangesSurvive` | Wall-clock bound changed (Decision 4) | Replaced the lower-only truncated `beforeSave := time.Now().UTC().Truncate(time.Second)` with unpadded `beforeSave := time.Now().UTC()` / `afterSave := time.Now().UTC()` around `SetUserEmail` and a two-sided ±1-minute bound on `after.UpdatedAt.Time` (leaving the microsecond comparison between `read.UpdatedAt` and `after.UpdatedAt` unchanged). Passes a backward clock step of up to a minute and catches a stored time off by more than a minute (not by less). | Both bounds checked on all four engines across both verified/unverified subtests. |
| `src/authserver/tests/data/audit_log_test.go` | `TestGetAuditLogsPaginated_Sorting` | Removed | Strictly weaker duplicate of `TestGetAuditLogsPaginated` directly above it (which asserts `logs[0].AuditEvent == "data_update"` is first) and `TestGetAuditLogsPaginated_UserFilter` (which asserts exact newest-first ID order across pages); only checked that `event_5` appeared anywhere in the first 10 rows. | Flipping SQLite's `selectAuditLogsPage` (`commondb/audit_log.go`) from `ORDER BY created_at DESC, id DESC` to `ORDER BY created_at ASC, id ASC` fails `TestGetAuditLogsPaginated` on SQLite. |
| `src/authserver/tests/data/startup_data_tasks_test.go` | `TestNewDatabase_HandsTheStartupTasksThePreviousKey` | Removed (matched narrow SQLite `0.05 s`) | Exact subset of `TestNewDatabase_ChecksTheDataKeyAtEveryStartAndNeverRotates` in the same file, which already tests `NewDatabase(newKey, nil)` refusal, `NewDatabase(newKey, oldKey)` acceptance without rewriting, and now also checks byte-for-byte equality on `PrivateKeyPEM`. | Dropping `previousAESKey` (`runStartupDataTasks(ctx, database, aesKey, nil)`) in `datafactory/factory.go` fails `TestNewDatabase_ChecksTheDataKeyAtEveryStartAndNeverRotates` on SQLite. |
| `src/authserver/tests/data/startup_data_tasks_test.go` | `TestNewDatabase_RefusesAStartupWhoseDataTasksFailed` | Removed (matched narrow SQLite `0.05 s`) | Originally added in `#353` when no other data test reached `NewDatabase`'s `runStartupDataTasks` error return; `TestNewDatabase_RefusesAPlaintextPEMCanaryAndRekeysNothing` and `TestNewDatabase_ChecksTheDataKeyAtEveryStartAndNeverRotates` now both exercise that exact refusal path and assert `opened == nil` and the error. | Replacing `return nil, err` with `opened = true; return database, nil` after `runStartupDataTasks` in `datafactory/factory.go` fails both `TestNewDatabase_RefusesAPlaintextPEMCanaryAndRekeysNothing` and `TestNewDatabase_ChecksTheDataKeyAtEveryStartAndNeverRotates` on SQLite. |
| `src/authserver/tests/data/startup_data_tasks_test.go` | `TestNewDatabase_ASweepStoppedBeforeTheCurrentSigningKeyIsRefused` | Removed (matched narrow SQLite `0.09 s`) | Built two throwaway migrated SQLite databases solely to check the engine-independent Go loop in `runStartupDataTasks` that selects the `current` signing key regardless of row order; `TestRunStartupDataTasks_TheCurrentSigningKeyIsTheOneRead` (`internal/data/datafactory/startup_tasks_test.go`, unit tier `#1053` overlap) already tests all three permutations (`first`, `last`, `between`) with real AES-GCM encryption, and `key_pair_test.go` tests `GetAllSigningKeys` on all four engines. | Selecting `keys[0]` instead of matching `k.State == record.KeyStateCurrent.String()` in `datafactory/startup_tasks.go` fails `TestRunStartupDataTasks_TheCurrentSigningKeyIsTheOneRead` in the auth server unit tier. |
| `src/authserver/tests/data/schema_golden_test.go` | `TestSchemaGolden_CommittedFileParses` | Made cheaper (matched narrow: SQL Server `5.25 s` → `0.00 s`, SQLite `0.37 s` → `0.00 s`) | Created and migrated a whole second isolated database just to read `schemadump.MigratedVersion`; switched to the shared `rawHandle()` (migrated to head by `TestMain`, without `t.Parallel()`), keeping every parse, `schema_migrations`, table-count, and `g.Migrated == migrated` assertion intact. | Every assertion stays intact (`TestSchemaGolden_MatchesTheCommittedFile` also compares the freshly migrated isolated database's encoded `migrated=` header byte for byte). |
| `src/authserver/tests/data/schemadump_guard_test.go` | `TestSchemaDump_RefusesWhatItCannotRead` | Made cheaper (matched narrow: SQL Server `1.79 s` → `0.01 s`, SQLite `0.28 s` → `0.00 s`) | Created an isolated database and migrated it to version `35` only to call `DumpTable`/`Tables` with unrecognized dialects, a nonexistent table, and an invalid identifier (none reading any real table); switched to the shared `rawHandle()` (without `t.Parallel()`). | No assertion removed; every dialect, nonexistent-table, and identifier refusal runs against the real engine handle. |
| `src/authserver/tests/data/brand_custom_css_test.go` | `TestBrand_NoCustomCSSIsStoredAsEmpty` | Made cheaper (matched narrow: SQL Server `5.09 s` → `0.01 s`, SQLite `0.18 s` → `0.00 s`) | Created and migrated an isolated database only to insert one brand and assert `custom_css = ''`; switched to the shared `database` and `rawHandle()` with a unique brand name (without `t.Parallel()`). | No assertion removed. |
| `src/authserver/tests/data/brand_footer_test.go` | `TestBrand_NoLinksAreStoredAsTheEmptyList` | Made cheaper (matched narrow: SQL Server `4.51 s` → `0.00 s`, SQLite `0.32 s` → `0.00 s`) | Created and migrated an isolated database only to insert one brand and assert `footer_links == "[]"`; switched to the shared `database` and `rawHandle()` with a unique brand name (without `t.Parallel()`). | No assertion removed. |
| `src/authserver/tests/data/brand_palette_test.go` | `TestBrand_NoPaletteIsStoredAsNull` | Made cheaper (matched narrow: SQL Server `3.86 s` → `0.01 s`, SQLite `0.26 s` → `0.00 s`) | Created and migrated an isolated database only to insert one brand and check `palette IS NULL` / JSON text / `IS NULL` across create and updates; switched to the shared `database` and `rawHandle()` with a unique brand name (without `t.Parallel()`). | No assertion removed. |
| `src/authserver/tests/data/settings_ui_theme_unread_test.go` | `TestUpdateSettings_LeavesUIThemeAsStored`, `TestCreateSettings_FillsUIThemeWithTheEmptyValue` | Made cheaper (matched narrow: SQL Server `2.68 s` → `0.01 s` and `4.21 s` → `0.00 s`; SQLite `0.09 s` → `0.00 s` and `0.22 s` → `0.00 s`) | Created two isolated databases even though both insert their own settings row via `CreateSettings` (never touching shared row `1`, just like `settings_test.go`) and read/write `ui_theme` by `settings.ID`; switched both to the shared `database` and `rawHandle()` (without `t.Parallel()`, keeping `TestCreateInitialSettings_FillsUIThemeWithTheEmptyValue` isolated). | No assertion removed. |
| `src/authserver/tests/data/settings_initial_test.go` | `TestCreateInitialSettings_RefusesANilTransaction` → merged into `TestCreateInitialSettings_WritesIDOneAndTheCounterMovesPastIt` | Merged & made cheaper (matched narrow pair: SQL Server `3.51 s + 4.82 s` → `1.73 s`, SQLite `0.13 s + 0.05 s` → `0.05 s`) | Created a separate isolated database only to assert `CreateInitialSettings(ctx, nil, ...)` fails and leaves ID `1` absent; moved that check directly before the ID-`1` insert in `TestCreateInitialSettings_WritesIDOneAndTheCounterMovesPastIt` while the isolated database's `settings` table is still empty. | Disabling `if tx == nil` in `CreateInitialSettings` (`commondb/settings.go`) fails `TestCreateInitialSettings_WritesIDOneAndTheCounterMovesPastIt` on SQLite. |

- **Below-floor down completeness check (passed on all four engines):** mutating `src/authserver/internal/data/migrator/migrator.go` (`stepsFrom`) via `placido mutate` to panic on any down step (`up: false`) with `current <= 44` and running the whole data tier on `sqlite`, `postgres`, `mysql`, and `mssql` passed on all four engines (runner restored afterward). No test anywhere in `src/authserver/tests/data` runs a down migration at or below version `44`.
- **Flaky data tests:** no data test is known to be flaky — of CI's 118 failed runs in the audit's window, four name a data test, three on the pull request still building it and one on `main` (`TestPermissionsLoadResources` on MySQL, run `41303383250`) caused by two random four-letter fixture names colliding, since widened to twelve letters in the test helper (commit `5d956d65e`), so nothing is left to repair; none passed on a rerun, and of 501 local SQLite data runs logged by placido, the lone failure was a concurrent data and integration run in one container, which `run-tests.sh` now refuses.
- **Wall-clock bounds (Decision 4):** seven tests across seven files (`TestDeleteClient_RecordsTheDeletedIdentifier` in `deleted_client_test.go`, `TestCreateAuditLog` in `audit_log_test.go`, `TestCreateBrandAsset_ReadsBackWithItsBytes` in `brand_asset_test.go`, `TestCreateBrand_ReadsBackWhatWasWritten` in `brand_test.go`, `TestEmailTemplate_ASavedEditReadsBack` in `email_template_test.go`, `TestColumnGroupWrites_ConcurrentDisablePasswordAndOTPChangesSurvive` in `user_column_group_writes_test.go`, and `TestSetUserEmail_ConcurrentDisablePasswordAndOTPChangesSurvive` in `user_email_writes_test.go`) now read unpadded UTC wall-clock times around each write and require the stored timestamp to lie within `[before - 1m, after + 1m]`. Each such test passes a backward clock step of up to a minute and catches a stored time off by more than a minute, not by less. `TestRefreshTokenFamilyRevocation_RecordThenRead` (`refresh_token_family_revocation_test.go`, already within 30 s on both sides), test-supplied or write-returned timestamp comparisons, and the ~25 stored-vs-stored `UpdatedAt.After(CreatedAt)` comparisons stay unchanged.
- **Reviewed with nothing to change (migrations `000021`–`000044`, 8 tests already up-only):** `TestMigration000021_CountryData` (re-applies `000021`'s up via `Force(20)` + `Migrate(21)` for restart-safety, with no down), `TestMigration000035_GuardedInsertsAreIdempotent`, `TestMigration000035_StripsWiderGrantsFromTheAdminConsoleClient`, `TestMigration000035_StripsBrowserSessionsGrantsFromEveryOtherPrincipal`, `TestMigration000039_RopcTokenBlocksUserDelete`, `TestMigration000040_UpRollsBackALateFailure`, `TestMigration000040_PreCreatedDatabaseIsFullyCollated`, and `TestSchemaMigrations_PinnedShapeAfterConstruction`.
- **Reviewed with nothing to change (migrations `000045`–`000072`, 4 unchanged files plus 5 unchanged sibling tests):** `migration_000049_widen_client_urls_test.go` (`TestMigration000049_UpRollsBackALateFailure`, up-only), `migration_000050_delete_userinfo_permission_test.go` (3 tests, row-only down, never walks to head), `migration_000055_one_row_per_consent_and_session_client_test.go` (`TestMigration000055_OneRowPerConsentAndSessionClient`, roll-back and re-apply check swept rows and gap duplicates, never walks to head), and `migration_000058_administrative_permission_descriptions_test.go` (3 tests, row-only down, never walks to head); unchanged sibling tests in changed files: `TestNewDatabase_RefusesAnEmailCaseCollisionAtStartup` (`000047`), `TestMigration000052_UpRollsBackALateFailure` (`000052`), `TestSeed_ANewInstallationFollowsTheDevice` (`000065`, merged into `TestSeed_FreshInstallation` in Slice 7), `TestEmailAddressColumns_StoreTheLongestAddress` and `TestMigration000067_UpRollsBackALateFailure` (`000067`). Migrations `000047`, `000061`, `000064`, and `000065` have no-op downs on every engine and `000072` has a row-only down: none had a catalog roll-back to remove, and their rows above reflect only stopping them from walking to head and rolling back from it.
- **Reviewed with nothing to change (migrations `000073`–`000100`, 1 unchanged file):** `migration_000097_lower_unearned_acr_level_test.go` (`TestMigration000097_LowerUnearnedACRLevel`, no-op down on every engine, roll-back and re-apply check only rows and live grants/sessions, never walks to head).
- **Reviewed with nothing to change beyond timing comments (costly one-at-a-time tests, 13 tests left as-is):** `TestMigrationLock_AStartQueuedBehindTheLockWaitsPastTenSecondsAndSaysSo` (waits 12 s past MySQL's old 10 s give-up on purpose; captures global logger), `TestMigrationLock_AStartWithTheLockFreeSaysNothingAboutWaiting`, `TestMigrationLock_AStartQueuedBehindAnotherPodsMigrationSaysSoTwice`, `TestMigrationLock_StartsTogetherOnAnEmptyDatabaseAllSucceed`, `TestBrand_AStoredLinksValueThatDoesNotParseReadsAsNone`, and `TestBrand_AStoredPaletteThatDoesNotParseReadsAsNone` (capture global logger via `logtest.CaptureSlog` and migrate an isolated database), plus seven shared-database real-deadlock regression tests whose time is PostgreSQL's 1 s `deadlock_timeout` and/or SQL Server's 5 s deadlock monitor interval (`TestRefreshRotation_ASessionRevocationBetweenTheClaimAndTheInsertEndsTheNewAccessToken`, `TestRefreshRotation_AClientMadePublicBetweenTheClaimAndTheInsertLeavesAChildThatCannotBeRedeemed`, `TestDeadlockRetry_DeleteUserAgainstCredentialSweep`, `TestDeadlockRetry_DeleteClientAgainstTermination`, `TestDeadlockRetry_CredentialSweepAgainstIssuance`, `TestLogoutRecipients_ADisableAndASessionBindResolveTheirPostgreSQLDeadlock`, and `TestRunInTransaction_ARealDeadlockIsRerunAndBothPartiesFinish`).
- **Reviewed with nothing to change beyond timing comments (costly parallel tests, 5 tests left as-is):** `TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp` (gained `users == 1` and `key_pairs == 2` count assertions carried over from the removed `TestSeed_SeveralStartsOnOneEmptyDatabaseAllCarryOn`; creates an isolated DB and races three `NewDatabase` + `bootstrap.Run` replicas), `TestSchemaGolden_MatchesTheCommittedFile` (creates and migrates an isolated DB to head, dumps the full catalog, and compares against `schema.golden`), and three isolated-DB re-encryption sweep tests whose cost is `migratedIsolatedDB` (`TestReencryptStoredSecrets_PhaseMatrix`, `TestReencryptStoredSecrets_LeavesSettingsAESEncryptionKeyAlone`, and `TestReencryptStoredSecrets_ASettingsSaveKeepsACredentialTheSweepRepaired`).
- **Reviewed with nothing to change (clients, grants, sessions, keys, permissions, locks, and helpers — 64 unchanged files out of 70 skimmed in Slice 8):** skimmed all 70 non-migration data test files for clients, codes, refresh tokens, DPoP proofs, revoked access tokens, parked requests, rate-limit counters, browser/user sessions, consents, sign-out/logout/disconnect, issuance/password-grant/replay ordering, key pairs, resources, permissions, cancellation, batching, unique constraints, unknown IDs, RCSI, and deadlocks, checked every wall-clock comparison under Decision 4 (leaving `refresh_token_family_revocation_test.go`'s 30 s bound, test-supplied/write-returned time comparisons, and stored-vs-stored `UpdatedAt.After(CreatedAt)` checks unchanged), and cross-checked `#1053`'s unit-test overlap note (`core/sessionstore`, `commondb` statement/mapping tests, and `usersession`/`revocation`/`issuance` unit tests — keeping every test that depends on real SQL engines, constraints, collations, row locks, RCSI, deadlocks, or struct-tag-independent column updates). Beyond the six entries above, the other 64 files had nothing to change.
- **Reviewed with nothing to change (users, groups, settings, brands, legal documents, email, OTP, recovery, audit log, database/startup/transactions, and migration lock/helpers — 52 unchanged files out of 66 skimmed in Slice 9):** skimmed the remaining 66 non-migration data test files covering users (CRUD, attributes, groups, permissions, permission scopes, profile pictures, recovery codes, locking reads, deletion/disable waits, column-group/email/OTP writes, account deletion), groups, settings, brands, legal documents (documents, clients, acceptances, lifecycle), email templates and verification writes, pre-registrations, OTP enrollment/generation/claims/consecutive failures, CLI recovery (`recovery_*`), audit logs, database creation/DSN/TLS/pool/drop/seeding/re-encryption/startup/transactions, and the migration lock and schema helpers, applied Decision 4 across every wall-clock comparison (leaving test-supplied/write-returned time comparisons and stored-vs-stored `UpdatedAt.After(CreatedAt)` checks unchanged), and cross-checked `#1053`'s unit-test overlap note (`commondb` narrow-write/server-record/mapping tests, `bootstrap/seed_test.go`, `goiabada-setup/connection_strings_test.go`, `datafactory/startup_tasks_test.go`, and `recovery` unit tests — keeping every test that depends on real SQL engines, constraints, collations, TLS/DSN handshakes, locking reads, transactions, or cross-engine parity). Beyond the 14 changed files recorded above, the other 52 files had nothing to change.

#### Answer to #1053's unit-overlap note

Each unit overlap named under `#1053`'s **For `#1055`** note was checked during the skim (removing a data test only when a unit test was shown to catch the same failure):

- **`core/sessionstore` (`server_side_store_test.go`, `refresh_test.go`, `keep_signed_in_test.go`):** kept all browser-session and ceremony-store data tests (`browser_session_test.go`, `browser_session_conditional_test.go`, `ceremony_store_interleaving_test.go`). Unit tests cover in-memory cookie crypto, rotation, AAD, and refresh rules, whereas the data tier verifies real-engine `expires_at > now` filtering, owner-isolation unique indexes, `RowsAffected` semantics on `UpdateBrowserSessionDataIfUnchanged` and conditional delete across real text types and collations (including 64 KiB payloads and case sensitivity), and the `#579`/`#246` multi-tab ceremony interleavings over `sessionbackend.NewAuthServerBackend(database)`.
- **`authserver/internal/data/commondb` (`user_narrow_writes_test.go`, `grant_statements_test.go`, `session_statements_test.go`, `server_record_statements_test.go`, `record_mapping_test.go`):** removed one data test (`TestRefreshTokenFamilyRevocation_TheLookupDoesNotTrustAnEngineThatFolds` in `refresh_token_family_revocation_test.go`), whose sole subject was Go's `engineFoldedTheMatch` guard already caught across all four dialects by `TestGrantStatements_SendTheirStatementOnEveryEngine/IsRefreshTokenFamilyRevoked_when_the_engine_folded_the_match` (`grant_statements_test.go`) and on real SQL Server by `TestRefreshTokenFamilyRevocation_TheLookupComparesTheJTIExactly/trailing_space`. Kept all other `commondb`-backed data tests (`user_column_group_writes_test.go`, `user_email_writes_test.go`, grant/session/server-record CRUD and locking suites) because SQL-text unit tests cannot observe real-engine execution, constraints, collations, timestamp precision, row locks, or concurrent column-group preservation.
- **`authserver/internal/bootstrap/seed_test.go`:** removed `TestSeed_SeveralStartsOnOneEmptyDatabaseAllCarryOn` (`database_seeder_test.go`) because the seed race is already held by `TestFirstStart_SeveralReplicasOnOneEmptyDatabaseAllComeUp` on PostgreSQL/MySQL/SQL Server (with its `users` and `key_pairs` assertions carried over) and by `TestRun_ASeedThatLosesTheRaceCarriesOn` on SQLite in `bootstrap/seed_test.go`. Merged five read-only fresh-installation checks into `TestSeed_FreshInstallation` (kept on all four engines for cross-engine collation and schema parity), and kept `TestSeed_AFailedFirstSeedLeavesNothingAndTheNextSeeds` (cheapened to one isolated DB) because MySQL/PostgreSQL/SQL Server auto-increment/sequence counters advance across rolled-back `CreateInitialSettings` calls, which SQLite unit tests do not show.
- **`cmd/goiabada-setup` DSN/TLS tests (named in `#1053` as `connection_strings_test.go`; implemented across `dbcheck_test.go`, `dbtls_test.go`, `engines_test.go`, and engine unit tests):** kept all live connection, creation, DSN-escaping, and TLS-mode data tests (`database_dsn_test.go`, `database_tls_mode_test.go`, `test_authority_tls_test.go`, `database_create_test.go`), because unit tests only parse or format DSN strings and TLS options, whereas the data tier dials live MySQL, PostgreSQL, and SQL Server servers with awkward passwords/database names, restricted server logins, and all five TLS modes (`disable`, `prefer`, `require`, `verify-ca`, `verify-full`) against the test CA and IP addresses.
- **`usersession`, `revocation`, `issuance`, `recovery`, and `datafactory` unit tests:** removed `TestNewDatabase_ASweepStoppedBeforeTheCurrentSigningKeyIsRefused` (`startup_data_tasks_test.go`), whose engine-independent `current`-key selection loop is already caught across all three row orders by `TestRunStartupDataTasks_TheCurrentSigningKeyIsTheOneRead` (`internal/data/datafactory/startup_tasks_test.go`), while `key_pair_test.go` covers `GetAllSigningKeys` on all four engines. Kept all real-engine concurrency, ordering, and recovery data tests (`issuance_ordering_test.go`, `session_termination_test.go`, `user_session_lowering_test.go`, `recovery_test.go`, `recovery_nist_test.go`, `recovery_admin_console_uris_test.go`, `refresh_rotation_family_test.go`, `disconnect_current_read_test.go`, `logout_recipients_current_test.go`, `password_grant_*_test.go`, `code_issuance_rename_ordering_test.go`), which verify real row locks (`AcquireUserRow`, `AcquireUserSessionRow`, `AcquireManagePermissionRow`), SQL Server RCSI, post-delete sweep joins against real foreign keys, and `recovery.Run` atomicity on all four engines.
- **Paths `#1053`'s open gaps left to `#1055`:** confirmed exercised in the data tier across engines — `data/transaction_retry.go` (`run_in_transaction_test.go`, `deadlock_pairs_test.go`), `data/pool.go` (`connection_pool_test.go`), `internal/recovery/Run` (`recovery_test.go`, `recovery_nist_test.go`, `recovery_admin_console_uris_test.go`), and `emaillinks/activation_lifetime.go` (`pre_registration_test.go`).

#### Notes for #1058

- **Splitting the SQL Server data job in CI:** considered and left unchanged, as an estimate rather than a measurement (the data tier was only ever run whole here). Splitting `Data / mssql` into two jobs would cost a second SQL Server service container and add a 26th job on a ready pull request, where GitHub runs 20 jobs at once; whether it would shorten overall CI wall-clock time depends on where `#1056` leaves the SQL Server integration jobs.
- **CI timings, coverage, and mutation verification:** this slice measured only local times (the four unconstrained engines and the 4-CPU SQL Server benchmark on a disk volume); CI's own per-job times (where SQL Server runs in memory), statement coverage, and mutation reruns wait for CI's runs on the pull request and `#1058`.
- **Product follow-up drafted:** removing the 150 unreachable `.down.sql` files below rollback floor `44` (39 SQLite, 39 MySQL, 35 PostgreSQL, 37 SQL Server) — or documenting why they stay — was left out of `#1055` because nothing shipped by the servers changes here, and drafted as a follow-up (`followup-down-migrations-below-the-rollback-floor.md`).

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

