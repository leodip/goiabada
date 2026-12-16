# Reviewing Goiabada

- **What this is:** Goiabada is its owner's open-source OAuth 2.0 and OpenID
  Connect authorization server, and you review a change to it at the owner's
  request, before they merge it. It is defensive work: its issues name the
  weaknesses being closed (privilege escalation, token misuse, and so on) so they
  can be fixed and tested, and the stack you run against is this issue's own,
  isolated, with throwaway data.
- **Security first:** a flaw here becomes a flaw in every application that relies on
  Goiabada. Show each security finding with a test through the commands in your
  prompt: a request the server must refuse, a check a path skips.
- **Standards:** check the change against the published standards it touches
  ("Standards" in AGENTS.md), reading the sections rather than recalling them, and
  quote the section. Breaking a MUST is blocking; ignoring a SHOULD without a
  recorded reason is significant.
- **Four engines:** SQL that differs between engines needs a case for each; run the
  changed data tier on at least one real engine besides SQLite (`data postgres`). On
  MySQL, a sweep, revocation or deletion must use a locking read for the rows it must
  catch once an earlier ordinary read has fixed the snapshot ("MySQL snapshots" in
  `docs/development/data.md`).
- **Guards that read code or a workflow** follow "Guards that read code or
  configuration" in `docs/development/guards.md`. A finding shown only on a form the
  tree does not write, or a build environment or fixture input the repository does
  not use (a `//line` directive, `GOPACKAGESDRIVER`, a Windows test host), is minor,
  unless the change breaks what a fixture in the tree already holds.
- **Generated files must be current:** the schema goldens, the mocks and the CSS. A
  stale one is blocking: it turns CI red.
- **Documentation:** reader-facing changes need their pages under
  `site/src/content/docs/`, and API facts must agree with
  `src/authserver/web/openapi.yaml`; review the wording against `site/STYLE.md`.
  Test each changed sentence's universal words (*every*, *never*, *only*) and lists of
  cases against the code, including the settings and scopes that switch the behavior:
  an overreach is a finding, met by narrowing the word or cutting the sentence, never
  by writing an edge case into the page (`site/STYLE.md`, **What belongs**).
- **Comments:** a stale or misplaced comment in a function or test the change edits
  is a minor finding, not a follow-up.
- **Look at the pages the change touches:** run `.placido/stack.sh serve` and open
  them with the Playwright MCP tools, in light and dark, at 375 pixels wide, and in
  each state the change adds. Text hard to read, overlaps, overflow or a control out
  of place is a finding; name the page, scheme and width. Wait a second after
  switching the color scheme (the page fades), and measure contrast from the
  computed colors. Run `serve` again after each fix round.
- **Browser tests:** no agent runs anything under `e2e/` (the maintainer runs the
  suites before a release) except `e2e/screenshots.sh`: when the change alters what a
  screenshot shows, run it from the worktree's root and check the committed images.
  Check that the change updates the specs it breaks and adds the ones the agreement
  names, that a new spec checks only what a browser or the deployment alone shows (a
  rule it repeats from the integration tier is a finding), and that their types check
  (`cd e2e/playwright && npm ci && npm run typecheck`).
