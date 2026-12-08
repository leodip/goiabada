# Goiabada docs site

The source of [goiabada.dev](https://goiabada.dev), built with [Astro](https://astro.build) and
[Starlight](https://starlight.astro.build). Pages are Markdown and MDX files in
`src/content/docs/`; a file's path there is its URL. The sidebar is in `astro.config.mjs`.

Every page follows [`STYLE.md`](STYLE.md): the voice, the shape of a page, how the sidebar is
organized, and the [glossary](src/content/docs/concepts/glossary.mdx) that gives each concept
its one name.

## Build and preview

Build the site on your own machine, with the Node.js version `Dockerfile` builds it with. The
devcontainer has no npm.

```sh
cd site
npm ci
npm run dev       # live preview at http://localhost:4321
npm run build     # the published site, in dist/, with every check below
npm run preview   # serves dist/ as built
npm test          # the tests of the site's own checks
```

To show a release version in the footer and in `/llms.txt` and `/llms-full.txt`, set `DOCS_VERSION`
(without a leading `v`, for example `DOCS_VERSION=1.13.0 npm run build`). Set
`DOCS_LATER_CHANGES=true` as well when the build is past that release's commit, so the footer reads
"Goiabada 1.13.0 and later changes" and the llms files read "These docs describe Goiabada 1.13.0
and later changes.". Leaving `DOCS_VERSION` unset or empty omits the footer line and the llms
sentence.

## The API reference

The Admin API and Account API reference under `/reference/api/admin/` and
`/reference/api/account/` is generated from the auth server's
`src/authserver/web/openapi.yaml`, the document it serves at `/openapi.yaml`, by
[`starlight-openapi`](https://github.com/HiDeoo/starlight-openapi). To change what an operation's
page says, change its description in `openapi.yaml`: that's the one home of every per-operation
fact, so the reference and `/openapi.yaml` never disagree.

Before rendering, `checks/api-reference.mjs` splits the spec into the two APIs, the Account API
grouped by resource, and leaves out the internal Browser Sessions operations. An operation it
can't place fails the build: add its path or resource there. Authentication, scopes, administrators
and errors are handwritten pages beside the generated ones, in `src/content/docs/reference/api/`.

## What fails the build

`npm run build` fails, and so does the docs image's build, when:

- **An internal link is broken:** a link to a page that does not exist, or to a fragment no
  heading on its page produces. `starlight-links-validator` checks this. Links to
  `http://localhost` are examples of a local install and are not checked.
- **A link into the generated API reference names nothing:** the links validator can't see the
  generated pages, so `checks/api-reference-links.mjs` checks every link into them against the
  built pages instead, a fragment against the headings on its page.
- **An operation in `openapi.yaml` has no place in the API reference:** see above.
- **A link in shipped code names nothing:** every `https://goiabada.dev` link under the
  repository's `src/` (server messages, the setup wizard's generated files, templates) must name
  a page the build published, and a fragment on it must name a heading on that page. When you move
  a page or reword a heading, update those links in the same change. This check is ours, in
  `checks/shipped-links.mjs`, run from `checks/build-checks.mjs` once the pages are written.
- **The llms files disagree with the pages or the release version:** the build writes `/llms.txt`,
  the [llmstxt.org](https://llmstxt.org) index of every page with its title, URL and description,
  and `/llms-full.txt`, every page's content as Markdown headed by its title and URL, from the
  pages it has just written, leaving out the 404 page, Starlight's footer, and the footer's
  version/Privacy row. When `DOCS_VERSION` is set, both files state the release once ("These docs
  describe Goiabada `<version>`." or "These docs describe Goiabada `<version>` and later
  changes."): after the title and summary in `llms.txt`, and as the first line before the first
  page's entry in `llms-full.txt`; both omit it when `DOCS_VERSION` is unset or empty. It then
  reads them back and fails when either file's head disagrees with the release version (missing,
  reworded, misplaced or duplicated in `llms.txt`, anything other than the exact sentence before
  the first entry in `llms-full.txt`, or present—or any text before the first entry in
  `llms-full.txt`—when no version was given), when a page is missing from either file, an entry
  names no page, or an entry lacks text its page renders. This step is ours, in `checks/llms.mjs`.
  The project title and summary that head `llms.txt` are in `astro.config.mjs`, and its sections
  follow the sidebar.
- **A page or stylesheet loads anything from another site:** a script, a stylesheet, a preload,
  modulepreload, prefetch, preconnect or dns-prefetch link, an icon or manifest, an image or
  `srcset` candidate, a frame, media or an embedded object, or a CSS `url()` or `@import` in a
  built stylesheet, a `<style>` element or a `style` attribute, naming another origin. Serve it
  from the site instead. Links that load nothing, such as `canonical`, `sitemap` and `<a href>`,
  are allowed, and so are `data:` URLs. Google's tag passes because the consent prompt's script adds
  it after Accept, and the check doesn't read scripts.
- **A page lacks the consent prompt or the footer's links:** every page, the 404 page included,
  must load the consent prompt's script and carry a Privacy link to `/about/privacy/` and the
  Cookie settings button. Both come from the `Footer` override in `src/components/Footer.astro`,
  so a page that doesn't render Starlight's footer fails. So does moving the Privacy page without
  updating the link.
- **The release version variables are malformed, or a page disagrees with them:** `DOCS_VERSION`
  must be empty or unset, or shaped `<major>.<minor>.<patch>` with an optional `-prerelease` part
  of letters, digits, dots and hyphens (the Release workflow's tag shape with the leading `v`
  removed). `DOCS_LATER_CHANGES` must be `true`, `false`, empty or unset, and cannot be `true`
  without `DOCS_VERSION`. When `DOCS_VERSION` is set, every page, the 404 page included, must carry
  the exact footer line ("Goiabada `<version>`" linked to that release's tag on GitHub, followed by
  " and later changes" when `DOCS_LATER_CHANGES=true`), first in the footer row beside the Privacy
  navigation and marked `data-pagefind-ignore`. When `DOCS_VERSION` is unset or empty, no page may
  carry a footer release line.
- **A page's Content-Security-Policy is missing, misplaced or incomplete, or a page has an inline
  event handler:** the build's last step writes into every page a
  `<meta http-equiv="Content-Security-Policy">` as the first element of its `<head>`, with the
  directives in `checks/csp.mjs` and the SHA-256 hashes of that page's inline scripts and `<style>`
  elements, so the browser runs what the build produced and nothing injected later. It then reads
  every page back, and fails when the policy is not the head's first element or leaves out an
  inline script or style element, or when a page has an `onclick`-style attribute, which no hash
  allows: use a script instead. Inline `style` attributes are allowed. A policy that long would
  push the page's `<meta charset>` past the first 1024 bytes, where HTML requires it, so the step
  takes it out and starts the page with a UTF-8 byte order mark instead; the check fails a page
  whose charset declaration ends later, or that declares no encoding. No step may change a page
  after this one, or its hashes go stale.

These last four checks are ours, in `checks/privacy.mjs`, `checks/release.mjs` and `checks/csp.mjs`,
run from `checks/build-checks.mjs`.

`npm test` runs the checks' tests on small fixtures with Node's built-in test runner.

## The docs image

The image serves the built site with nginx. It is built from the repository root, because the
build reads `src/`:

```sh
docker build -f site/Dockerfile -t goiabada-docs .
site/checks/docs-image.sh goiabada-docs
```

To show a release line in the image's footer and llms files, pass `--build-arg
docsVersion=<version>` (without a leading `v`) and optionally `--build-arg
docsLaterChanges=true`, which `Dockerfile` hands to the site's build as `DOCS_VERSION` and
`DOCS_LATER_CHANGES`. Leaving both unset builds without a release line.

`checks/docs-image.sh` starts the image and verifies nginx's HTTP responses:

- **Routing:** pages return 200, pages requested without a trailing slash return a relative 301
  with the slash, and unknown paths return 404 with the site's 404 page (including its search and
  sidebar). Conditional requests to a 301 or 404 keep that status. The 404 page's text is in
  `src/content/docs/404.md`.
- **Headers and caching:** text responses carry `charset=utf-8`, and every response carries
  `X-Frame-Options`, `X-Content-Type-Options`, and one `Cache-Control` header. Content-hashed
  files under `/_astro/` and Pagefind's hash-named index pieces carry
  `public, max-age=31536000, immutable` on 200, 206, and 304 responses. Every other response
  carries `no-cache` with no `Expires` header, including pages, fixed-address search files,
  unrecognized Pagefind piece names, `/favicon.ico`, text files, redirects, 404s, 412s, and 416s.
  Both identity and gzip variants of the search loader preserve their `Vary` and `ETag` headers on
  304 revalidation.
- **Images:** the About page's photo is a content-hashed `.webp` under `/_astro/`. Every other
  site image is hashed under `/_astro/` too, leaving `/favicon.ico` as the only fixed-address
  image.

## The site in a browser

`checks/docs-browser.sh` starts a docs image and opens it in Chromium with
[Playwright](https://playwright.dev), from `browser/`:

```sh
(cd site && npx playwright install chromium)   # once for each Playwright version
site/checks/docs-browser.sh goiabada-docs
```

It fails on any Content-Security-Policy violation while it opens the home page, a page with code
blocks and tabs, an Admin API operation page and the Privacy page, searches each, switches its
theme and, on the home page, enlarges a screenshot. It also fails when anything reaches Google
before the visitor accepts Analytics, when Google's tag isn't requested after Accept, or when
anything is sent after the visitor withdraws from Cookie settings or rejects, or from a browser
sending Global Privacy Control. It checks that the prompt's Accept and Reject sit side by side on
a wide screen and a phone, and that the consent buttons' text has at least 4.5:1 contrast in both
themes, under the pointer too. When `DOCS_VERSION` is set in the environment (with optional
`DOCS_LATER_CHANGES=true`), it also checks that the home page's footer shows that release line with
its link beside the Privacy navigation and not inside it, on a wide screen and at a phone width,
and that searching for the version finds nothing; with neither set, it checks that no release line
is shown. Google's requests are answered with a stand-in, so a run sends
nothing to Analytics. These are what a dependency update can break without failing the build:
search stopping, code losing its colours, Analytics refused after Accept. After a failure,
`npx playwright show-report` in `site/` opens the traces.

`@playwright/test` is pinned to the e2e suite's version.

## CI

CI's Check workflow runs the checks' tests, builds the docs image with sample version arguments
(`docsVersion=0.0.0-check` and `docsLaterChanges=true`), checks the image's answers, runs the
browser tests with the same `DOCS_VERSION` and `DOCS_LATER_CHANGES` values to verify the release
line end to end, and uploads the browser tests' report when they fail. The Docs workflow builds
and pushes `docs-<version>` on every published release (prereleases included, passing that tag's
version with `docsLaterChanges=false`) and refreshes `docs-latest` from `main`'s current head on
every published release, manual dispatch, or docs change on `main` (`site/` or
`src/authserver/web/openapi.yaml`). For `docs-latest`, it asks GitHub's API for the latest
published release with the job's read-only token, resolves that release's tag on `origin` to its
commit, passes that version with `docsLaterChanges=false` when `main`'s head is that commit or
`docsLaterChanges=true` otherwise, and fails before building or pushing if the release or its tag
is malformed or cannot be read.
