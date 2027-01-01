# UI development

Change templates, static scripts and translations using the existing design system.

Paths in backticks are relative to the repository root unless a module directory is named. Read the
sections relevant to the change; [AGENTS.md](../../AGENTS.md) lists the common commands.

Both servers draw their pages with `ui.css`, Goiabada's design tokens and components, and Tailwind
utilities for layout (#617). The file is one copy in each application's `web/tailwindcss/`, which
`TestUICSS_IsTheAuthServersCopy` holds byte-identical; edit one, copy it over the other, and
regenerate both `main.css`. Every class a page names should have a rule in the served `main.css`:
the lint tier's Tailwind regeneration check alone does not verify class names (a misspelt or
leftover class regenerates cleanly and draws nothing), so outside the styling contract—where
`AssertStylingContract` separately checks that a qualifying template still draws each promised
hook—only review or a browser test catches one.

A change to the sign-in page, the account Phone page, the users list or the console's menus retakes
the docs home page's and README's screenshots in the same change: run `e2e/screenshots.sh` from the
repository root, on the host with Docker (#534), and commit the images it writes. It needs no VPS;
the [e2e README](../../e2e/README.md#screenshots) says what it starts and how to add an image.

- **Themes**: a page is drawn in a brand (#810): its appearance, `auto` (each
  visitor's device decides), `light` or `dark`, and its theme, one of the eight presets in
  `authserver/internal/brandthemes` or `custom`, the brand's own palette (#815). The layouts write `data-theme` for light and dark alone, and
  link the brand's stylesheet after `main.css`: the auth server's pages by
  `brandthemes.StylesheetPath`, the console's by the `stylesheetUrl` `/api/public/settings` answers,
  which the console never builds. An auth server page takes the brand of the client its request
  names in `reqctx.PageClient`, its own or the default, and every other page the default (#812):
  `middleware.PageClient` puts an empty one on every page request, `middleware.SignInPageClient`
  names the client of the sign-in a step's request names on the step routes, ahead of their guards
  and limiters, and `/auth/authorize` names its client once the request reaches the client check.
  `middleware.LinkedSignInPageClient` does the same on forgot password, registration, activation,
  password reset and the legal document pages, from the well-formed `ceremony` parameter of their
  URL on a GET and a POST alike, while the browser holds that sign-in; the password page's links to
  the first two carry it, the activation and reset links mailed from them carry it through their
  first hop, and a refused reset link's Request a new link carries it back to forgot password.
  `middleware.AccountCardPageClient` names the client that launched an Account card, with its safe
  mode, from the URL's flow id; a card opened from the Account Hub names none.
  `/auth/logout` names the client of a confirmed hint or, with no hint, `client_id`, and none for a
  rejected hint; its declining link carries that `client_id` to `/auth/logout/declined`, which
  names it for the look alone. The no-longer-active page forgets it. `render.RequestPageBrand` reads it for both layouts and the
  form_post page. Every console page takes the brand of the console's own client, its own or the
  default, which `/api/public/settings` answers through `render.ClientPageBrand`. The console drops
  its cached copy when its client's Brand select is saved and on every Branding write, so its pages
  change at once; a change made through the admin API alone reaches them when the cache expires. A page with no readable brand links none and is drawn automatic in the built-in
  colors. A brand has two stylesheets (#813 decision 9): the full one, which the auth server's pages
  link, and the colors-only one at `brandthemes.ColorsStylesheetRoute`, which
  `/api/public/settings` names as `colorsStylesheetUrl`. Both set the 23 `--color-*` tokens, the
  dark ones under the two selectors `ui.css`'s dark variant uses, so a change to that variant
  changes `stylesheetCSS` too. A custom brand's two stylesheets set its stored palette's 23 colors
  of each mode as a preset's are (`brandthemes.ColorsStylesheet`), built on each request with no
  color math: a basic palette's other 19 are worked out once, at the save, and stored, so a page
  draws exactly what the warnings describe (#815 decision 1). A stored palette missing a token or
  holding a value that is not `#rrggbb` names no stylesheet and is logged, as an unknown theme is,
  so no value reaches a stylesheet unless it is a color. All four stylesheet routes (full,
  colors-only, and their two safe-mode twins) answer only a request naming the brand's id and the
  stylesheet's current twelve-digit lower-case hex fingerprint in `v` (compared in constant time,
  kept for a year); a missing, repeated or malformed `v` is refused with a no-store `404` before
  storage is read, and a stale or non-matching `v`, or a stored brand for which the requested
  stylesheet cannot be built (logged as an error—for example, a custom brand with no whole palette
  on the two ordinary routes, while the safe-mode routes read no palette and still draw it in
  Blueberry), gets that same `404` (#946 decision 4). When a page is drawn with a stale stylesheet
  link—while a brand is being saved, during a rolling upgrade, or on the console while its cached
  `/api/public/settings` copy has not yet expired—a browser that already holds a fresh cached copy
  keeps using it; when the fetch reaches the server and gets `404`, that page view draws in the
  built-in colors, corners and font until its next load. The full one then sets the tokens the brand's corners and system
  family change, `--radius-control`, `--radius-panel` and `--font-sans`, and none for rounded and
  System UI, which are `ui.css`'s. A box that may hold more than one line is rounded by
  `--radius-box`, `--radius-control` capped at 1rem, so pill corners round a single-line control
  fully and leave such a box's content unclipped; draw a new multi-line component with it. The
  radii and family lists are `core/brandkit`'s, which the console's editor sample draws from too.
  The full one also draws the kit's files, read from the brand's six asset slots without their
  bytes (`brandasset.ReadSlots`): the uploaded font as `brandkit.UploadedFontFamily`, one
  `@font-face` per file with `font-display: swap`, followed by System UI, and the background image
  on `.auth-page`, the card pages' box around their `<main>` (`.auth-main`) and their footer, over
  the theme's background color at the brand's fit.
  A card page draws the brand's logo in `.auth-logo` above the app name (the auth server's two
  layouts and `form_post.html`, the console's `partials/brand_logo.html`), the dark logo on a
  dark page and in a `<picture>` switching to it under `prefers-color-scheme: dark` on an automatic
  one, and its alt is empty while the name shows as text
  and the app name while `hideAppName` hides it, so a screen reader says the name once. A page
  whose brand has a favicon links it as `icon` and `apple-touch-icon` and drops `favicon.ico` and
  the manifest. The console tells an admin page, one whose `menu` template calls `admin_menu`
  (`render.drawsAdminMenu`), from an end-user page: an admin page links `colorsStylesheetUrl` and
  keeps Goiabada's icons, and every other console page (home and every card page) links
  `stylesheetUrl` and the brand's favicon. Both draw the logo, in the header's and the sidebar's
  link to home on a menu page.
  Blueberry's declares no colors, since `ui.css` holds its values, which
  `TestThemeContrast_BlueberryIsBothCopiesOfUICSS` keeps equal to its preset; a token added to
  `ui.css` is added to every preset, to `core/palette`'s `Tokens` and `Derive`, and to the brand
  editor's Colors groups and their catalog labels. A color is a token, `bg-surface`,
  `text-ink-muted`, `border-line`, never a raw value, and every pair a component draws text, a
  boundary or the focus ring in is in `core/palette`'s shared list (`palette.Pairs`), once, at its
  minimum: 4.5:1 for text (WCAG 2.2 SC 1.4.3) and 3:1 for a boundary or the focus ring (SC 1.4.11).
  `TestThemeContrast_EveryPairMeetsWCAGAA` holds every preset to the list in both modes, and High
  contrast's text to 7:1 besides. A custom brand's `contrastWarnings` and the editor's live list are
  `palette.Check` against the same list, for the modes the appearance draws, so a pair added for a
  new component reaches every saved brand's warnings without a save.
  `TestThemeContrast_BasicPaletteRebuildsTheBuiltInThemes` rebuilds each preset but High contrast
  from its four colors with `palette.Derive` and holds the result to no failing pair and to within
  0.05 in OKLab of the hand-made colors, so a change to the derivation is measured against them.
- **Outside the card**: the card is opaque, and the brand's background image sits behind it
  (#813 decision 6). What is drawn outside the card, today the brand's footer (#814), is small
  `text-ink-muted` and link text straight on the page's `bg-canvas`, and sits on its own opaque
  panel in `bg-surface` only while the brand has a background image, whatever its fit and whether
  or not the image loads (`.brand-footer-panel`): an uploaded image's colors are unknown, so text on
  it, or on a translucent layer over it, has no contrast a test can hold, while both backgrounds
  are pairs `TestThemeContrast_EveryPairMeetsWCAGAA` checks. Draw nothing else outside the card
  without one of those two backgrounds. The footer is the page's `footer` landmark after `main`
  (`.auth-main`), straight under the card: the links in a `ul`, then "Need help?" and the contact
  in a `p`, each link underlined and a 24-pixel target, wrapping rather than clipping. The auth
  server's two layouts and `form_post.html` draw it from `render.FooterOf`, bound as `brandFooter`
  only for a brand with links or a contact, so a brand with neither is drawn as it was;
  `form_post.html`, parsed without template functions, takes its words in its data. The console
  draws it from the public settings' brand on every end-user card page through the `brand_footer`
  partial, under the card with the panel included from `hasBackground`; an
  admin page binds no `brandFooter`. Each link's label is picked by `brandkit.FooterLinkLabel`
  for the catalog the page's `lang` names, the support address linked through
  `brandkit.MailtoAddress`.
- **Brand preview**: the brand editor (`admin_settings_branding_brand.html`) is two panes (#811),
  `brand-editor`: the form, and outside it the `brand-preview`, held in view beside the form from
  75rem and below it in a narrower window. The `brand_sample` partial draws a refused sign-in, once
  per mode, with the auth server's card components and, wherever the sign-in page has one, its own
  message; its fields, buttons and link are spans, and each sample is `inert`, `aria-hidden` and
  drawn `hidden`. Each sample holds two views (#815 decision 10), named by `data-brand-sample-view`:
  the sign-in card with the footer under it, and the Messages card (`brand-sample-messages`), which
  draws the positive, caution and note notices with a link in the last two, a hovered link row, a
  selected item, a focused field, and the primary and danger buttons at rest and hovered, so
  between them the two views draw all 23 colors. Nothing in an inert sample can be hovered or
  focused, so `brand-sample-hover` and `brand-sample-focus` mark those states and `ui.css` draws
  them as the components' `:hover` and `:focus-visible`; a change to either rule changes both. The
  Sign-in/Messages switch (`brandPreviewView`) sits on the heading's line, outside the form, for
  every theme and appearance, and the Messages card is no taller than the sign-in one.
  `static/pages/brand-preview.js` reads every theme's palettes from the
  `brand-palettes` data block, sets the chosen theme's 23 tokens, the mode's `--shadow-panel` and
  `color-scheme` on each sample alone through the CSSOM (never a `style` attribute or the page's
  root), on every input and `pageshow`. The appearance decides what shows: Light or Dark its one
  sample with the Light/Dark switch hidden, Automatic (or no appearance it knows) the switch and
  the sample it names, and one `data-brand-preview-note` sentence saying which applies; the
  template draws the switch and sentences for the form's appearance. The switch on the heading's
  line, the sentences sharing one paragraph, the column's width and close spacing keep the whole
  preview on a 1280×800 screen beneath the header in every built-in language;
  `preview.spec.ts` measures it at 1280×800 and 1440×900, so check it there after adding to the
  preview. The script also redraws the
  three Appearance cards' swatches in the chosen theme: each `data-appearance-swatch` names its
  modes, one SVG each in order, and `brand_swatch`'s shapes name their tokens in `data-fill` and
  `data-stroke`; the theme cards' swatches keep their own theme. A form holding a theme the list
  lacks is previewed in the first listed one. Custom is drawn from the Colors section's fields, each
  a token itself, so an entered color shows at once with no request; a value that is not `#rrggbb`
  is never set on a sample, which keeps the color it was drawn in. Editing a Colors field puts the
  switch on that field's mode under Automatic, and the Custom card's swatch draws the palette being
  edited. The script keeps its own copy
  of `ui.css`'s two panel shadows, which must stay equal when either changes, and
  `brand_preview_script_test.go` runs it under Node against a stand-in of the editor. The samples'
  colors are the theme's, under a forced palette too; the editor's own controls are held to the
  page's contrast requirement. The samples take the kit as the form holds it too (#813): the
  corners' radius tokens, the family's `--font-sans`, each fit's background layout and the two
  font files' weights from the `brand-kit-styles` data block, which the page writes from `core/brandkit`, so a sample never draws
  a shape, family or fit the saved brand would draw otherwise; Rounded and System UI are handed
  nothing and keep the console's tokens. `ui.css` reads `--radius-box` and the font on
  `.brand-sample`, as `:root` does on a page. The files come from each slot's two hidden fields,
  its asset's id and URL, which `static/pages/brand-assets.js` fills as a file is uploaded to the
  console's route of its kind and empties on Remove; Save names the held ids in their slots. The
  sample draws the logo of its mode, the background at its fit and the uploaded font, whose
  `@font-face` rules the script writes as the auth server's stylesheet does into a stylesheet the
  page adopts: a `FontFace` cannot leave the weight automatic, so a variable font would be pinned to
  400. The favicon is a thumbnail beside its field. Under its card the sample draws the footer from
  the form's footer fields (#814 decision 12), as `FooterOf` would: each row's label in the
  language of the console page, the phone number without its separators, "Support page" for the
  URL and the panel while a background is held, with the links as spans since the sample is inert.
  To keep the preview on a 1280×800 screen with a logo, the app name and a footer of three links
  and the whole contact in it, in WebKit too, the sample's card takes closer padding and spacing
  and caps its logo at 2rem, and then the whole sample is drawn at `zoom: 0.9`, which keeps every
  length the brand sets in proportion; none of the parts #811 lists is left out to make room. A
  footer with very long values may still wrap past the screen. The footer fields are the form's
  last and the footer the sample's last, so the part being edited is the part kept in view.
- **Colors section**: picking the Custom card shows `brand-palette` under the theme cards (#815
  decisions 7 and 8): Basic and Advanced (`paletteMode`), and a row per color with a Light and a
  Dark cell, each a color well beside the text field the form submits, `palette-<mode>-<token>`.
  The wells and Copy colors from need the script and are drawn hidden; everything else works with
  scripts off. Basic shows the four rows of `palette.BasicTokens`, Advanced all 23 in four groups
  with their token names. Both columns are always submitted, and the one the appearance does not
  draw is hidden with a line saying its colors are kept, except while one of its fields holds a
  value that is not a color: it then stays shown with a line saying its colors must be valid, and
  the server applies the same rule when it redraws a refused form, so a refusal is never on a
  hidden field. A refused color field draws the server's refusal alone in its `field-error`
  paragraph (`data-server-error`) until edited, when `brand-palette.js` hands back to the live
  check's sentence while the value is not a color and hides it once it is (#845 decision 6). `static/pages/brand-palette.js` keeps the section in step with the form, and posts
  it to the console's `/admin/settings/branding/palette-check` (`HandleBrandPaletteCheckPost`),
  which answers each mode's 23 colors and the failing pairs from `core/palette`, the code the auth
  server saves with (#815 decision 6). Never copy the color math into a script: two languages'
  floating point need not agree at a contrast threshold, and the preview would list pairs the save
  does not. A typed edit waits for a pause, a choice asks at once, and only the answer to the
  latest request is drawn; a basic palette's answer fills the other 19 fields and fires `input` on
  the section, which `brand-preview.js` draws. When the route cannot be reached the count line says
  the colors could not be checked, and the save is unaffected. The list at the section's foot
  (`palette-warnings`) is a count line, the one `role="status"` part, so an edit announces the
  count and not the list, over an item per pair with a swatch of the pair. After a save the server
  draws it from the brand's `contrastWarnings`, and the saved notice links to it. The script notes
  the form a list describes, the one the page was drawn with (`defaultValue`, `defaultChecked`)
  when the server drew a list, then each answer's; on load and on `pageshow` it asks at once for a
  custom form that is not that one, a refused form or one a browser restored. A basic palette is
  sent as one, as its save works it out, unless its other 19 are known to be worked out from its
  four as they stand: a saved basic palette's while its four are the ones drawn, or an answer's.
  Then the check sends the 23 fields as they stand and draws only the list, so a saved basic
  palette's stored worked-out colors are kept. A refused form's other 19 are never known, since
  an edit the check could not reach leaves them worked out from earlier colors.
  `brand_palette_script_test.go` runs the script under Node. Page text about the check says what it
  establishes, which pairs meet the two minimums, and never that a palette or a page meets WCAG
  (decision 11).
- **Components**: `page-header` with `page-eyebrow`, `page-title`, `page-lead` and `page-actions`;
  `panel`, `panel-body` (several, each under a `panel-title`, for a panel in sections),
  `panel-footer`; `button`, with `-primary` for a form's one main action, `-danger`, `-quiet`,
  `-sm`, `-icon` and `-block`; `field`, holding `field-label`, a `control`, `field-hint` and
  `field-error`; `input-row` for a control and the button acting on it; `choice`,
  `option-card` (whose content column is clamped to the card and whose `.choice-label` breaks
  inside a word as a last resort when a name is wider than the card), in an `option-grid` where
  cards reflow to their container's width at a 12rem column minimum, `check-list` of
  `check-row`; `detail-list`, a `dl` of a record's facts; `notice`
  with `-danger`, `-positive`, `-caution` or `-note`; `tag`; `table-scroll` around a `data-table`;
  `row-description` (with `-secondary` under an identifier in the same cell) for table-row
  descriptions, drawn through the shared `row_description` partial (`render.SplitRowDescription`)
  and `utils.js`'s matching `rowDescription(value, recordLabel, variant)` helper (#1202 decision
  8): CRLF, lone CR and LF each count as one break and blank lines count as lines; descriptions of
  up to three logical lines render directly in a bare `<bdi class="whitespace-pre-line">` with no
  disclosure control; longer descriptions keep the first three lines in `.row-description-preview`
  and put the remaining lines once inside a native `<details class="row-description-details">`
  whose `<summary class="row-description-summary">` meets the 24-pixel target size, toggles
  localized `js.row_description.show_more` / `js.row_description.show_less` copy without JavaScript
  and names the record via `sr-only`, sitting in flow content outside links and labels so stacked
  tables render no stray separator; both `<bdi>` portions carry the whole description's
  first-strong direction (`render.FirstStrongDirection` / `firstStrongDirection`) so direction
  stays consistent even when the first strong character follows the split, while details,
  confirmations, full hints, previews and public/account descriptions stay unbounded;
  `tab-bar` and `tab-item`, one underlined row while the tabs fit and rows of pills where they do
  not, which `shell.js` decides, so a bar never scrolls sideways; `pager`; `dialog`; `empty-state`;
  `spinner`; `text-link`. The auth server's card adds `auth-title`, `auth-lead`, `auth-status` with
  a `status-icon` (`-danger`, `-positive`, `-caution`, `-note`), `auth-actions` for two answers side
  by side, `auth-steps`, `auth-qr`, `secret-key` with `secret-key-row`, `code-hint`, `auth-address`,
  `auth-section-title`, `identity-row` and `link-list` of `link-row`; the console's pages without a
  menu (home, the error pages, sign-out) draw the same card. Under it, `brand-footer` (with
  `-panel` over a background image) holds `brand-footer-links`
  and `brand-footer-contact` of `brand-footer-link`s. A form's group among several of its kind is a
  `footer-link` fieldset, whose per-language labels sit in `footer-languages` (`footer-language-row`s). An uploaded image is an `image-upload`
  with an `image-preview` (`-square` for a logo), cropped in the `crop_dialog` partial: a
  `crop-area` the cropper draws in, and `crop-controls` whose `crop-slider`s do what dragging does,
  so a crop needs neither a pointer nor a drag. The auth server's `account-picture` card vendors
  the same pinned `cropperjs` bundle under `src/authserver/web/static/vendor/cropperjs/` (checked
  against `versions.yaml` by `vendored_test.go` and excluded from `html_sink_lint_test.go` via
  `withoutVendored`) and drives it progressively from `static/account-picture.js` (reading all
  localized strings from `data-*` attributes and submitting the cropped image through the native
  multipart form so JS-off upload stays intact) (#1276).
  A `check-row` wraps its checkbox in a native `<label class="check-row" for="…">` matching the
  input's `id`, preserving the full row as a click target, hover and dimming, and sets
  `aria-labelledby` on the input to the unique `id` of its visible label element alone (usually
  `.choice-label`), even on a plain row without a hint, so the accessible name holds only the label
  text rather than repeating a hint or extra detail (#1130). Associate any hint or secondary detail
  (a `field-hint` or `code-hint`) once through `aria-describedby` when present, and omit both the
  hint element and `aria-describedby` when a row has no description (such as a plain row or a list
  item whose description is empty). When a row also carries a refusal or warning (`field-error`, a
  form refusal notice such as `legal-acceptance-error`, or an inline warning), list its `id` before
  the hint or version `id` in `aria-describedby` and mark a refused box `aria-invalid="true"`. When
  a row's label is a link (such as a legal document title opening in a new tab), point
  `aria-labelledby` to the isolated title element inside the link rather than the link itself, so
  the link keeps its own `sr-only` new-tab announcement and opens independently of the wrapping
  label.
- **Styling contract**: what CSS written for the pages can rely on from release to release (#816,
  #1277), published on the docs' Styling contract page, which `stylingcontract_docs_test.go` holds
  to the lists in `core/stylingcontract`: 28 variables, a `data-page` value per page and 39 hook
  classes, each promised on the server whose pages draw it. Every auth server page (including the
  Account Hub and cards, beginning `account-`) and every console card page (home, account launch,
  verification, the error pages and sign-out, beginning `console-`) defines
  `{{define "data-page"}}<value>{{end}}` beside its title, one value per template whatever state it
  is drawn in. The renderers read it through `stylingcontract.PageName` and bind `dataPage`, which
  all four layouts write on `<body>`; `form_post.html`, parsed alone, writes its own. The admin
  pages and `settings_unavailable.html` define none and carry none. `core/guard.AssertStylingContract`
  holds both servers' templates to the lists in their unit tiers, so a new end-user page needs a
  value added to the list and to the reference page, and removing or renaming a listed variable,
  value or hook class, or no longer drawing a hook class on a server it is promised on, needs the
  list, the page and the release notes changed with it. Tailwind utilities and a class one page draws
  are never promised.
- **Direction**: every document either server draws states the direction it is read in beside its
  language, `dir` beside `lang` on `<html>`, both from the same tag (#936): the layouts write
  `lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"`, `form_post.html` and
  `settings_unavailable.html`, parsed without template functions, write the `Lang` and `Dir` their
  data carries, and the email layout writes `.emailLang` and `.emailDir`, the language the email's
  text is written in and its direction. `i18n.Direction` answers `rtl` for a tag whose script is
  written right to left (`ar`, `ar-EG`, `he`, `fa`, `ur`, `pa-PK`, `az-Arab`) and `ltr` for every
  other: Arabic is the one built-in language read right to left. A page is drawn right to left in a
  test by asking for Arabic (see the [test guide](testing.md)).
- **Sides**: a page mirrors in a right-to-left language, so `ui.css` and the templates name the
  start and end of a line, never its left or right (#936): `margin-inline-start`,
  `padding-inline`, `inset-inline-end`, `border-inline-start`, `text-align: start`, and the
  utilities `ms-*`, `ps-*`, `pe-*` and `text-end` rather than `ml-*`, `pl-*`, `pr-*` and
  `text-right`. A four-value box shorthand whose right and left differ is written as its block and
  inline halves (`padding-block: 0.5rem; padding-inline: 1.25rem 0.75rem`). A side with no logical
  form inside the browser floor (`background-position`, a `translateX`, `float`) is a pair of
  rules, one under `:where([dir="ltr"])` and one under `:where([dir="rtl"])`, declaring the same
  property: the select's chevron, the console's closed drawer and the brand
  preview's legends are written so. `:where()` keeps the rule's specificity what it was, so a
  later rule, the forced-colors block or a brand's custom CSS still overrides it; the pair follows
  the page's `dir`, not an element's own, since `:dir()` is outside the floor. The console's shell
  follows from these: the sidebar and its drawer stand at the start, the header's end controls and
  the user menu's panel at the end, and the current page's marker on each link's start side.
  `TestMainCSS_NamesNoPhysicalSide` holds each server's served `main.css` to it (see the
  [guards guide](guards.md#physical-side-guard)).
- **Icons and pictures that point**: an icon that points sideways carries `flip-in-rtl`, which
  `ui.css` mirrors under `:where([dir="rtl"])`, so back points right and next left in a
  right-to-left page (#936): the back link above a record's title, the pager's previous and next
  arrows, the chevron at the end of a row link and the sign-out arrow, and `brand_swatch`'s picture
  of a page, so a theme card shows the page as its reader sees it. An icon that depicts a thing
  carries none: a check mark, a warning, the down chevron, the spinner, the Rotate keys arrows,
  which show a turn. The class goes on each icon, not on a place, so a check mark later put in a
  back link is not flipped. Keep `flip-in-rtl` on every back or next chevron, sign-out arrow and
  the theme picture as a convention, and omit it from every other icon. A picture keeps its own left
  and right: the crop dialog's `crop-area`
  and its left-right slider are `dir="ltr"`, so the cropper draws its frame on the picture and the
  thumb moved left moves the crop left; its zoom, up-down, width and height sliders, its labels and
  its buttons follow the page.
- **Sentences and their values**: a catalog sentence isolates the values it interpolates by itself,
  and only when its catalog is right to left (#936): `i18n.T`, `TCount` and
  `LocalizedError.Localize` wrap each non-empty string value in U+2068 FIRST STRONG ISOLATE when it
  holds a right-to-left letter, so a name in Arabic keeps its own direction, or in U+2066
  LEFT-TO-RIGHT ISOLATE otherwise, so an address, a URL or a phone number holds together left to
  right, each closed by U+2069 POP DIRECTIONAL ISOLATE. A number is substituted as it is. No call
  site marks a value, and a new message is covered by being one. The console's `tFormat` (and
  `tCount` through it) and `dialogMarkupFormat` apply the same rule to a script's values, reading
  the page's `dir`; `dialogMarkupFormat` wraps a value after escaping it. In a left-to-right
  catalog, every built-in one but Arabic's, the output is byte for byte what the values make without the rule,
  on pages and in the admin API's `error_description`; an `error_description` answered from a
  right-to-left catalog carries the invisible characters. A value a template writes outside a
  sentence where markup cannot go, in a `<title>` or an attribute, is written
  `{{ Isolate $.ctx .value }}`, which both servers' templates can call and which applies the same
  rule. When a template must wrap one interpolated value in its own markup (such as
  `<span class="font-mono"><bdi dir="ltr">` around an attribute key in a heading) while letting each
  language place it in natural word order, it calls the console's `TSplit` helper on a single-slot
  catalog entry carrying one dotted `{{.param}}` placeholder (with optional ASCII whitespace inside
  the braces, matching the catalog checker): `TSplit` returns plain-text `Before` and `After`
  fragments with no `template.HTML` so `html/template` escapes every piece and the markup stays in
  the template for the markup and CSS guards. If the entry has no matching slot, `TSplit` falls back
  to placing the raw text in `Before` (appending a space when non-empty and not already ending in
  whitespace) and an empty `After`, so the styled value is never dropped. `TestT_EveryBuiltInCatalogSubstitutesValuesAsGiven`
  holds every built-in catalog's messages to their unchanged output, and
  `TestUtilsJS_SentencesIsolateTheirValues` the two script formatters to the rule.
- **Values a page shows or takes**: a template marks each value by its direction (#936 decisions 3
  and 4). Every page of both servers and `form_post.html` is marked so. A value left to right by
  nature (an email address, a URL, a username, a client, group or resource identifier, a scope, an
  attribute key, a user's subject or id, a one-time, recovery or secret code, a request id, a key
  id or key text, an IP address, an audit event name, a hex color, a hostname, a phone number, a
  version, a formatted date, the custom CSS) reads left to right wherever it appears: a field
  taking one carries `dir="ltr"` (`type="email"`, a URL, phone, date or code field, hidden or not),
  a monospace element showing one carries `dir="ltr"` itself (`auth-address`, `secret-key`,
  `code-hint`, an inline `<code>`, a box a script fills), and one inside other text, a heading, a
  link, a list item or a table cell, a monospace cell included, is wrapped in `<bdi dir="ltr">`,
  so its cell or line stays aligned with the page. A block's own `dir="ltr"` also makes its left
  edge the start it aligns to, so `auth-address`, `secret-key` and `code-hint` are aligned by a
  rule for each direction (#667): right on a right-to-left page, where the lines around them
  start, so a scope's identifier stays under its description, and left otherwise; an address
  centered under its lead stays centered. Keep that pair of rules when adding or changing
  left-to-right blocks. The rows a page script adds (the redirect URIs,
  web origins, permissions, groups, introspection resources and user search results) are built
  the same way, through `utils.js`'s `isolatedText(value, dir)`, and the brand sample's footer
  labels in a `<bdi>`; `TestPageScripts_TheRowsTheyAddMarkTheirValuesByDirection` holds them.
  Free text in any script (an app's, a client's or a brand's name, a person's name, a
  description, a legal document's title, a footer link's label, a device) is wrapped in a bare
  `<bdi>`, which gives it the direction of its first strong letter and leaves its line aligned
  with the page; a block of it, a legal document's text, carries `dir="auto"`, and so do the
  monospace places holding free text: a version's label, the legal document editor and its
  source, and the audit log's raw details. A field taking free text carries no `dir` and follows
  the page. Text in a named language other than the page's carries that language's `lang` and
  `dir="{{ DirectionOf .tag }}"` (#936 decision 6): the email template editor's subject, button
  label and body, its preview's subject and plain-text part, all in the edited language whatever
  the console's, and each footer link label of a language in the brand editor. The editor's body
  and plain-text preview, `template-text`, draw in the monospace font, which sets placeholders and
  markup apart, and in the sans font when their language is read right to left, since a monospace
  font gives each joined letter of Arabic a cell of its own (#667); keep that right-to-left sans
  override when changing `template-text`'s font. In a `<title>`, an attribute or an
  `<option>`, which hold no markup, a value is written `{{ Isolate $.ctx .value }}`; the console's phone-country and
  timezone labels isolate their calling code, zone id and zone comments the same way, and a
  searchable select matches its options with those isolate characters left out. `form_post.html`, which
  has no template functions, takes the app's name isolated as `.page.IsolatedAppName`. A plain
  number is not marked. `TestRender_EveryValueAPageShowsOrTakesIsMarkedByItsDirection` holds each
  auth server page's values to their marking in every built-in language and right to left, and
  `TestRender_EveryValueAConsolePageShowsOrTakesIsMarkedByItsDirection` and
  `TestRender_EveryValueAnAdminPageShowsIsMarkedByItsDirection` the console's. An example a
  sentence gives of such a value, a date of birth or a phone number, is the sentence's value and
  never text of the catalog (#667): after an Arabic word a number's digits are read as Arabic
  numbers, which a hyphen or a space does not hold together, so `1980-12-22` drew as `22-12-1980`
  and a phone number's groups in reverse. The date is passed as it is; a phone number, which each
  language chooses, is a catalog key of its own passed through `T`. A refusal, built before its
  reader's language is known, passes the key as an `i18n.Key`, which is rendered from the catalog
  the refusal is rendered in: the support phone's refusal gives the hint's example so.
  `TestRender_AHintsExampleReadsLeftToRightInArabic` holds the hints, and
  `TestBrandFooter_ThePhoneRefusalGivesTheHintsExampleAsItsValue` the refusal. A code token with
  punctuation at its edge, such as `https://`, `/userinfo`, `@import` or `url()`, reverses that
  punctuation when Arabic words stand beside it, so the Arabic names a scheme or a function by
  name (`المخطط https`, `الدالة url`), puts a Latin word before a lone path (`الـ endpoint
  /userinfo`), and takes a token that must keep its punctuation as the sentence's value, which a
  refusal can pass too since it is the same in every language.
  `TestRender_ACodeTokenReadsTheRightWayRoundInArabic` and
  `TestBrand_ARefusalNamingCodeReadsTheRightWayRoundInArabic` hold them on the pages they draw, and
  `TestCatalog_RightToLeftLiteralsReadAsWritten` and `TestBuiltIns_RightToLeftLiteralsReadAsWritten`
  hold every catalog and email text read right to left, outside its placeholders: no number whose
  groups a hyphen, a plus or a space joins, or with a sign, after right-to-left text, and no slash
  or `@` beginning a token, or scheme's colon or function's brackets ending one, beside it. A
  stacked table's label
  (`td[data-label]::before`) is isolated from the cell's value, so a label in Latin letters, such
  as Clients, keeps its place at the cell's start before a number.
- **Arabic letters**: Arabic letters join, and spacing between them breaks the joins, so no Arabic
  text is letter-spaced (#667 decision 12): the three rules that space their letters,
  `.page-title`, `.auth-title` and `.nav-section`, are set back to `letter-spacing: normal` on text
  whose own language is Arabic by one `:where(…):lang(ar)` rule after them, beside the rules for
  Japanese, Chinese and Korean; add any new letter-spaced rule to that reset as a convention. A box
  that hides what overflows it, such as the user menu's name, keeps a
  line height that holds the marks a name written with its vowels stacks above and below the
  line; the menu's name draws مُحَمَّد whole.
- **Markup**: `core/guard.AssertWellFormedTemplates` holds every template (including the email
  layout) branch by branch to element balance (every element a branch opens closes in that branch,
  in order; void elements are never closed and `/>` closes only inside SVG), no duplicate
  attributes on an element (including through a branch inside its start tag), and an `<html>`
  writing `lang` and `dir` each as a single value action, never a literal or a branch choosing
  between literals (#617, #645, #936). The remaining markup rules stay as conventions:
  - Quote every attribute value, and avoid nesting a browser repairs (such as a block inside `<p>`,
    a `<form>` inside a `<form>`, or a link or button inside another); no guard checks these.
  - Write no inline executable `<script>`, `on…` attribute or `javascript:` URL (the
    Content-Security-Policy refuses them in the browser), and write valid JSON in every branch of
    an inline data script (console render tests check data scripts such as the signing keys and
    catalog bootstrap; `AssertScriptSyntax` reads only static `.js` files).
  - Call only templates that the page, its layout or a partial defines (`html/template` fails the
    render of a page that calls an undefined one, so render tests see it on the pages they render).
  - Keep every control labeled, every image with `alt`, every link and button named, every id
    reference valid, one `<h1>`, no skipped heading levels, no positive `tabindex`, and literal
    ids never repeated inside a `{{range}}` or declared twice where both can render. The e2e axe
    suite runs axe's WCAG 2.2 A/AA rules in light mode (and its two color rules in dark) over the
    pages and states its accessibility specs walk, leaving out the console's settings-unavailable
    page; one `<h1>`, heading order and positive `tabindex` are axe best-practice rules outside
    that set.
  - Mark left-to-right inputs and monospace text by direction: a field of type or input mode
    `email`, `url` or `tel`, or whose `autocomplete` takes a `one-time-code`, carries `dir="ltr"`,
    and an element `main.css` draws in a monospace font (`code`, `pre`, `kbd`, `samp`, `font-mono`,
    `cell-mono`, `control-mono` and the other monospace classes) states a direction, on itself or
    on the elements holding its text (an email or an identifier in a heading, a link or a line is
    likewise marked by hand). The auth server's and console's values-direction render tests sample
    these on real email fields and monospace values.
  - A link that opens a new tab says so to assistive technology (WCAG technique G201, #814
    decision 13): `target="_blank"` with `rel="noopener noreferrer"`, and
    `<span class="sr-only"> {{ T $.ctx "common.link.opens_in_new_tab" }}</span>` after its text,
    inside the link, so it is part of the link's name and nothing visible moves. `form_post.html`
    carries the text in its data, as `$.page.NewTabNotice`.
- **Scripts and styles**: no executable script in a template, no `on…` attribute, no
  `javascript:` URL, no `<style>` element and no `style` attribute. The browser enforces it: the
  auth server sends `Content-Security-Policy: script-src 'self'; style-src 'self'; img-src 'self'
  data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
  (`core/httpmw.SecurityHeaders`), which refuses inline code, `eval`, inline styles,
  `<object>`/`<embed>`, `<base>`, and any stylesheet, image or font from another site, so a page
  needing any of them breaks rather than being given a nonce, a hash or an exception. The console
  sends the same policy with the auth server's public origin, from `GOIABADA_AUTHSERVER_BASEURL`,
  beside `'self'` in `style-src`, `img-src` and `font-src`, for the brand's stylesheets, pictures
  and font, the client logos and the user pictures it loads from there (#816 decision 5). A
  script sets a style through the CSSOM (`element.style`, a constructed stylesheet), which the
  policy admits; never with `setAttribute("style", …)` or a script-made `<style>`, which it
  refuses. An image the page makes itself, such as the QR code or the picture being cropped, is a
  `data:` URL. The one origin admitted beside `'self'`
  is Cloudflare's, for the Turnstile challenge (#642): while it is on, the auth server's sign-in,
  forgot-password and registration forms carry its widget, and each response drawing one of them
  through `turnstile.WithWidget` adds the constant `https://challenges.cloudflare.com` to
  `script-src` (`core/httpmw.SetContentSecurityPolicy`). Every other page, those three with the
  challenge off, and an error page replacing one of them, keep the policy above, as does every
  console response but the email template preview's frame (Email templates, below). Page
  behaviour lives in static files, `static/utils.js`, the console's `static/shell.js` and
  `static/pages/<page>.js`, attached with `addEventListener`. A template hands a script data in a
  JSON data block, `<script type="application/json" id="…">{{ . }}</script>`, or in `data-`
  attributes, and text by message ID: through `T`, except the console's `js.*` strings, which carry
  client-side placeholders and go through `i18n.Raw` in `JSBootstrap`. A sentence holding a value
  only the browser knows, such as the global setting's in the
  token tab's hint, is a `js.*` string filled by `tFormat`, which isolates the value by its own
  letters on a right-to-left page; never a `T` sentence with a token for the script to replace,
  which the server isolates left to right as a Latin value (#667 decision 17). ES2020 at most, with
  no build step, for the declared floor: Chrome and Edge 111, Safari 16.4, Firefox 128.
  `core/guard.AssertScriptSyntax` parses every static script with acorn under Node, both pinned in
  `versions.yaml`, so each module's unit tier needs `node` on the path, as the dev container and the
  test jobs have it. The auth server's pages work with JavaScript off, except those three forms while the challenge
  is on, whose submission needs the token the widget's script writes; the console says it needs it.
  In both servers a button marked `data-password-toggle` shows and hides the password field its
  `aria-controls` names (each `utils.js`'s `passwordToggle`), and with JavaScript off it never shows.
  In the console a script answers an action in a live region the page draws empty, through
  `showNotice`, not in a dialog, its failures too (`sendAjaxRequest`'s `statusRegion`); a removal
  asks first in a `modal_dialog` of type `confirm`, whose second button names the action; a button
  marked `data-copy-target` copies, a page script may call `passwordToggle` on a show/hide button it
  reaches by id for the controller that shows its field, a long `select` marked `data-searchable`
  becomes a `combobox` that filters as the person types, the select kept hidden to post the value,
  its field taking the select's `autocomplete` (`off` where it has none), turning `autocorrect` off, since a keyboard's
  correction fires the input event Firefox's fill does, and committing a browser's fill to the select,
  by option value, case aside, then by name, flag aside, or for `tel-country-code` by the one
  option whose `data-calling-code` it is, a fill naming nothing in a field without the focus
  putting the choice back, and leaving the field keeping the option its text names, a duration
  field built with `partials/duration_field.html` (`[data-duration-field]`) renders an exact
  whole-number amount beside a fixed visible unit linked via `aria-describedby` and a single hidden
  `<base>Unit` input matching it before enhancement so early or scriptless submissions store
  precisely what is shown; once `utils.js`'s `setUpDurationFields` runs, it hides the fixed label,
  removes its id from `aria-describedby`, enables the native unit `<select>` (`seconds`, `minutes`,
  `hours`, `days`, `weeks`, and 30-day `months`), keeps the single hidden unit input synced
  (preserving pairs on `pageshow`), converts valid amounts exactly in either direction without
  changing duration, keeps the original amount and unit with a polite field-level explanation
  naming both units when a target unit cannot represent the value, lets a blank input choose any
  unit, keeps malformed drafts for correction, lets keyboard arrow navigation skip across
  incompatible options (such as days to months past weeks) without moving focus or submitting,
  formats chosen-unit range feedback from the shared `core/durationbounds.All` bounds, and hands
  server refusals back cleanly on edit (`static/pages/admin-settings-sessions.js` pairs with those
  controls on Sessions to update the polite mode, inactive-group, and equal-limits hints on mode
  switches, edits, `durationchange`, and `pageshow` without disabling or modifying inputs; #1204
  decisions 4 and 6–8), and a form marked
  `data-confirm-dialog` asks before a save whose consequences need saying, every one in one
  `modal_dialog` of type `confirm_change`, each from a control marked `data-confirm` against the
  value stored when the page was drawn (`data-stored-value`, `data-stored-checked`), as `shell.js`
  wires them; a form a script saves calls `confirmChanges`. To keep a form whose submission a
  script takes over from being sent before its deferred script runs—either a browser-posted asking
  form (`form[method=post][data-confirm-dialog]`) or a form whose submission a page script takes
  over to send the request itself (`form[data-script-submit]`)—`static/form-guard.js` is loaded
  first in `menu_layout.html`'s `<head>`, without `defer` or `async`, and stops its submission in
  capture until the script taking it over (`setUpSaveConfirmations` for asking forms, or the page's
  own script for `data-script-submit` forms) has wired it and called `markFormReady(form)` (#995).
  Once the guard has run, an early click or Enter does nothing and keeps what was typed, and a form
  whose deferred script never arrives is never sent; the guard decides from the form's own markup,
  never from a list of pages or ids. A form a script only sends by calling `submit()` (the sign-out
  page's `data-auto-submit` form and the email template editor's `#previewFrameForm`) or only
  watches (such as `#emailTemplateForm`'s unsaved-changes guard or `brand-assets.js`'s upload hold)
  is not held. Keep that pairing in both directions as a convention—any layout drawing a held form
  loads `static/form-guard.js` first in `<head>` without `defer` or `async`, and any held form is
  taken over by a script its page loads, since an untaken held form stops every submit event;
  `form_guard_script_test.go` tests `form-guard.js`, `utils.js` and the takeover page scripts under
  Node, and `early-submit.spec.ts` exercises early submissions in the browser. A script that shows something following
  a control's value shows it again on `pageshow`, since a browser restoring the form, as on Back,
  fires no change, and a script asking the server about a choice drops an answer to any request but
  its latest, a failure included, through `sendAjaxRequest`'s `current`; one asking the server to
  validate values applies the values it sent, never the fields as they are when the answer arrives,
  and drops the answer once the person has typed past them. A row's own action, a removal or an
  addition saved at once, is a button marked `data-action-url`, which `static/pages/row-actions.js`
  posts, asking first when the button carries `data-confirm`; a search that finds users to add is
  `#userSearchForm`, which `static/pages/user-search.js` turns into a search as the person types and
  never lets submit.
- **Emails**: an email is not a page, and the rules above for styles do not apply to it; these do
  (#817). It is drawn in the brand of the page it was sent from: the renderer reads
  `render.RequestPageBrand` from the request the email is rendered with, so an email sent from a
  sign-in's pages takes that client's brand and safe mode, one sent from a client-launched Account
  card the launching client's brand and safe mode, one sent through the account API the
  brand of the client its access token names (`middleware.TokenPageClient`) and the operator's
  safe mode alone, and one sent elsewhere the default, and binds `emailFrame` (`render.EmailFrame`), which `layouts/email_layout.html` writes inline. Many
  clients drop a style sheet, a `<style>` element and a class, and none resolves a CSS variable, so
  an email links nothing, holds no `<style>` and no class, names no `var(`, and writes every value
  in a `style` attribute on the element it styles, from `emailFrame`: the area behind the card, the
  card, its text, the app name and each link a body holds, `style="color: {{ .emailFrame.Link }};"`.
  Its colors are the brand's 23 tokens of one mode (`brandthemes.ModeColors`, `SafeModeColors` in
  safe mode), each used for what a page uses it for, so the contrast checks of the themes and a
  custom palette's warnings cover it: the dark palette for a dark brand and the light one for a
  light or automatic one, which the email declares in its `color-scheme` meta, with no rule
  following the device, since most clients ignore `prefers-color-scheme`. A length is in pixels,
  the card's corner `0`, `12px` or `24px` for square, rounded and pill, and the font list is
  `brandkit`'s with its names unquoted, since `html/template` refuses a quote in a style value and
  `template.CSS` is a trusted type the auth server does not use; an uploaded font is drawn in
  System UI. The layout is tables, which every client lays out. `main.css` never draws an email,
  so the auth server's `input.css` keeps the email layout out of Tailwind's scan. The logo, the dark one for a dark
  brand, is linked by an absolute URL under the base URL (`render.Renderer.WithBaseURL`), with
  width and height attributes within 64 by 424 pixels, and takes a page's alt rule. A brand that
  cannot be read is drawn in Blueberry's light colors with the app name as text, and the fault is
  logged. The brand's footer links and support contact are drawn under the card from
  `emailFrame.Footer`, which is `render.FooterOf`, the page's footer, in the language of the
  email's catalog, in the muted ink with each link in the brand's color, and nil for a brand with
  neither; the values are apart by a middle dot hidden from assistive technology, since a client may
  drop a margin. An email whose point is one action, the password reset, activation, setup and
  welcome emails, draws it as a button above its URL, which stays as a link to copy: a table whose
  cell carries the brand's color as `bgcolor` and inline, since a client may drop a link's padding,
  around a link in `OnBrand`, rounded as a page's control (`0`, `8px` or `9999px`). No other link is
  a button. The verification code is drawn in `CodeFamily`, main.css's `--font-mono` unquoted,
  larger, in a `Subtle` box rounded as a page's multi-line box. Both are drawn by
  `internal/emailtemplate` (below). An email carries its direction as mail clients honor it
  (#936 decision 5): the layout writes `.emailDir` on `<html>` and again on each of its tables,
  since webmail clients discard `<html>` and `<body>`, and aligns the card's text by `.emailAlign`,
  `right` in a right-to-left email and `left` otherwise, the physical side, since Outlook for
  Windows, Yahoo and AOL ignore `text-align: start`. In a right-to-left email, each value the body
  or the layout writes (the name, the app name, the link, the expiry, a code in a sentence, the
  footer's link labels, address and number) is wrapped in `<span dir="ltr">`, or `<span dir="rtl">`
  when it holds a right-to-left letter, decided on the server by `i18n.ValueDirection`, the layout
  calling it as `ValueDir`; a link's span goes around its `<a>`, since `dir` on `<a>` is buggy in
  Outlook for Windows, and the boxed code is `dir="ltr"`. `<bdi>` is not used: Gmail, Outlook and
  Yahoo do not support it. The codes left, a number, is not wrapped, as `T` leaves a number. The
  subject, which holds no markup, wraps each value in `i18n.IsolateValue`'s isolate characters
  instead. A left-to-right email, every built-in one but Arabic's, gains `dir="ltr"` on `<html>`
  and its tables and nothing else. `TestRenderEmail_ALeftToRightEmailGainsItsDirectionOnItsTablesAndNothingElse`
  holds every built-in email in every language to that; the `TestRenderEmail_ARightToLeft*` tests
  send one in Arabic through the exported `RenderEmail`, and `TestRender_ARightToLeft*` in
  `internal/emailtemplate` render an Arabic body directly.
  `TestEmails_EveryDefinedEmailIsDrawnInlineAlone` holds every built-in email, in every language, to
  these rules. There is no text template: the sender (`emaildelivery`) works every message's
  plain-text part out of the HTML, from `<main>` and then the `<footer>` outside it, so the logo and
  the app name above the body stay out of it. A block element is a paragraph and `<br>` a line
  break; a link is its URL, or its label then `<URL>` when they differ. A `<span>` or `<p>` of
  `dir` `ltr` or `rtl`, a value a right-to-left email sets apart, is isolated by its letters with
  `i18n.IsolateValue`, as the subject's values are; in an email whose `<html>` is right to left a
  link's URL, or its `<URL>` after a label, is isolated too, and a span holding a link with a
  right-to-left label isolates the label and the `<URL>` apart. The button's table carries
  `data-email-button`, which the sender leaves out, the URL under it being in the text already.
- **Email templates**: every email is sent from its built-in definition, and has no template file and
  no catalog message (#818). Its definition in `internal/emailtemplate`
  holds its identifier, the placeholders it offers and requires, and its subject, button label and
  body in each built-in language; `render.Renderer.RenderEmail` matches the recipient's language
  against those languages (`emailtemplate.Language`, English for any other), renders the body inside
  `layouts/email_layout.html` with the frame above, and writes the subject as the `<title>`. The
  body is a small Markdown set: paragraphs, a single newline as a line break, bold, italic, links,
  bulleted and numbered lists. goldmark parses it with every other parser left out, so a heading, a
  quote, a table, code, an image or raw HTML shows as typed, and `format.go` draws it, not goldmark's
  renderer: every link inline in `emailFrame.Link`, and one to an address other than `http`, `https`,
  `mailto` or `tel` as its text alone. A placeholder is `{{name}}`, its value written as text,
  escaped; `\{{` writes the braces. `{{link}}` alone is the URL as a link to itself, or the whole
  destination of a link, never part of one; `{{button}}` alone on its line draws the button above,
  labelled with the button label, which is plain text; `{{code}}` alone in its paragraph draws the
  box above, and is text elsewhere. `{{name}}` is
  `emailtemplate.RecipientName`, the address for a user with none, `{{expiry}}` a lifetime in
  the email's language, its unit's name the one of the count's plural category, chosen by
  `i18n.PluralCategory` among a name per category the language's whole counts reach, and
  `{{codes_left}}` a number, which the recovery code notice words alike for any count.
  `Email.Check` gives the refusals: a name the email does not offer, a required one the body
  does not draw (`{{button}}` does not draw the link), the link or the button in the
  subject, the button not alone, a placeholder in a destination, a body with nothing to read
  besides the button, and the limits of a field: a subject blank, past 200 characters or on two
  lines, a button label blank or past 60 (or present on an email with no button), a body past
  20,000. Each send reads the email's edit in the recipient's language through the renderer's
  `WithEmailTemplates` reader, with no cache, and `Email.TextToSend` lays its fields over the
  built-in text; while `Email.Check` refuses that text, or the read fails, the email goes out with
  the built-in text of the language, all of it, and the renderer logs a warning (an error for the
  read) naming the email, the language and the rules broken, never the text. The start logs the
  same warning for each invalid stored edit. Its output is the auth server's second guarded `template.HTML`, which
  `legalmarkdown/trusted_html_lint_test.go` holds. `TestBuiltIns_EveryTextPassesItsOwnRules` holds
  every built-in text to its email's rules in each built-in language, and
  `TestEmails_EveryDefinedEmailIsDrawnInlineAlone` to the inline rules above. A change to the
  placeholders an email offers or requires can make an administrator's edit of it invalid, so it
  needs a release-notes line. The console's Email templates tab, under Admin, Email, lists the
  emails in its own groups, with their names and when each is sent in its catalogs under
  `adminconsole.email_templates.email.<identifier>`, so an email added to the auth server needs
  its row in `emailTemplateGroups` and its two messages. Its editor is one language of one email,
  opened from the list in the built-in language matching the console's catalog, and it is the
  console's one page that asks before discarding text not saved (`email-template-editor.js`):
  choosing another language or following a scripted step-up challenge asks first in its
  `discardChanges` dialog (confirming suppresses the browser prompt), and leaving any other way
  lets the browser ask, unless a save or a confirmed Reset is what leaves. Beside the form,
  `email-template-preview.js`
  asks the console's JSON preview for the subject and the plain-text part as the text changes,
  saying a refusal where the preview is and keeping the last good preview; only after an answer
  does it load the email into a sandboxed frame through a hidden form posting the same text to
  `…/preview-frame`. That route is the console's one framed answer (#818 decision 11): it draws
  the email from the text through the admin API, never from markup the browser sends, and
  replaces the console's headers with `X-Frame-Options: SAMEORIGIN` and
  `default-src 'none'; style-src-attr 'unsafe-inline'; img-src <auth server origin>; base-uri
  'none'; form-action 'none'; frame-ancestors 'self'; sandbox`, and puts `<base target="_blank">`
  in the email's head, so its links open a window the sandbox refuses. Send test email posts the
  same text, the brand chosen for the preview and the typed address to `…/send-test`, from the
  page's script, its button disabled while SMTP is off.
- **Accessibility**: WCAG 2.2 AA on every page, in every state, appearance and theme. A page- or
  form-level error is a `notice-danger` with `role="alert"` (a refusal about a console field is a
  `field-error` under the field, below), a success a `notice-positive` with `role="status"`; a table
  wider than its place scrolls inside `table-scroll`, a labelled region with `tabindex="0"`; an icon
  is `aria-hidden="true"`, and a button showing one alone carries `sr-only` text; targets are at
  least 24 pixels. The console's sticky header is `--app-header-height` tall, and
  `html:has(.app-header)` reserves that height plus 1.25rem as `scroll-padding-top`, so Tab,
  `focus()`, `scrollIntoView` and in-page links leave the element, focus ring included, below the
  header (SC 2.4.11). The gap is that wide because WebKit lines up a text field's caret, not its box,
  with the edge; change the header's height only through the property, and give anything else
  pinned over the page a scroll offset of its own. The same rule reserves `8rem` as
  `scroll-padding-bottom`, so Safari, which scrolls a focused field only just into view, keeps a
  refused one-line field's message in view too (#845 decision 5). `focus-not-obscured.spec.ts`
  checks both in Chromium, Firefox and WebKit. A field collecting the person's own data declares its purpose
  (SC 1.3.5) with a token the HTML Standard allows on its control (Autofill, 4.10.19.7.1), and a
  control a script draws in place of another keeps the purpose of the one it replaces; a page about
  another user declares none, since autofill would fill in the administrator's own data. Every
  password field, in both servers, carries `spellcheck="false"`, `autocapitalize="none"` and
  `autocorrect="off"`, so a shown password reaches no spell-check service and no keyboard rewrites
  it (HTML Standard 6.8.5, 6.8.7, 6.8.8), and sits in an `input-row` beside its show/hide button: a
  `button type="button"`, drawn `hidden` so it never shows without JavaScript, marked
  `data-password-toggle`, with `aria-controls` naming the field. Its visible word is
  `adminconsole.password_toggle.show` in the console and `common.password_toggle.show` in the auth
  server, and, in `data-hide-label`, `hide`; its name, in `aria-label`
  and `data-hide-name`, is the `show_<kind>` and `hide_<kind>` pair of the field's kind, such as
  "Show new password", which contains the visible word in every catalog (SC 2.5.3); and
  `data-shown-status` and `data-hidden-status` carry the words the script writes into the
  `role="status"` region it adds beside the field. The name changes with the state, so the button
  has no `aria-pressed`. `ui.css` hides Edge's own reveal control beside a shown button.
  For form refusals, the auth server's sign-in and registration cards keep a `notice-danger`
  (`role="alert"`) above their fields, with a refused field marked `aria-invalid="true"` and
  naming the notice in its `aria-describedby` under the same `{{if .error}}` the notice renders
  under (#845 decision 2); all nine `#1281` self-service form cards (`account_password.html`,
  `account_email.html`, `account_email_verification.html`, `account_otp.html`,
  `account_delete.html`, `account_profile.html`, `account_phone.html`, `account_address.html`, and
  `account_picture.html`, #1294) draw a refusal about a field inline as a `field-error` directly
  under that field (`aria-invalid="true"`, `aria-describedby` listing `<field>-error` before any
  hint; `account-picture.js` uses the same `#picture-error` slot for script-detected file refusals
  and announces them through a pre-mounted `sr-only` `role="alert"` region) and reserve the top
  `notice-danger` (`role="alert"`) for refusals that name no field, with `account_delete.html`,
  `account_profile.html`, `account_phone.html`, `account_address.html`, and `account_picture.html`
  also adding `autofocus` on the refused control.
  In the admin console, a refusal about a field is drawn
  once, directly under that field (or its options or upload row) with class `field-error` and
  `id="<field>-error"` (leaving the element type to the surrounding markup — for example, `<p>`
  under a control or group, or `<span>` inside a `check-row` `<label>`), not in a top notice and
  not as an alert of its own (#845 decisions 1–4, 15). The refused field
  takes `autofocus` and `aria-invalid="true"`, and names its message first in `aria-describedby`,
  before any help, so a screen reader announces the sentence once with the field (SC 3.3.1); a
  refusal about no field stays a `notice-danger` (`role="alert"`) at the top of the form, and
  warnings about what is already stored (`notice-caution`, such as an invalid stored email template,
  a client's back-channel logout URI or a user's two-factor caution) keep their look and
  descriptions (#845 decision 11). A form that hides a refused field opens or shows it (such as a
  footer link's refused language row or an unused palette column), and the message stays until
  the next save, except that removing a refused language row takes its message, its invalid mark
  and the message's name in `aria-describedby` with it, leaving the shared hint (#956).
  For any console field, nothing of the field sits between its control and its message, whether
  drawn by the server or shown by a script: a field with help under its control reads label,
  control, message (`field-error`), help (`field-hint`); help that sits above a control (the Custom
  CSS) stays above it, and instructions shared by several fields (such as the line above a footer
  link's language labels) may precede them (#845 decisions 4 and 15).
  A group (`<fieldset>`, `role="group"` or `role="radiogroup"`) owns one message (`<group>-error`),
  named first in the group's `aria-describedby` (#845 decision 12): an option group (option cards or
  radios) reads heading, any group help above the options, the options, the message, then any help
  under the options (the palette's Basic/Advanced choice reads heading, options, message, help),
  with each option marked `aria-invalid="true"` and keeping its own hint and the first taking
  `autofocus`; a brand's upload slot puts its message under the upload row, names it from the
  slot's `<fieldset>`, focuses Upload, carries no `aria-invalid`, and keeps its own `role="status"`
  line for a file refused on upload; and a group with two refusable parts (the background image and
  its fit) puts each part's message under that part.
  Where a field has a live check of its own (a palette color field or a duration field's readout),
  a refused page shows the server's sentence alone at the refused field until the person edits it,
  when the live check takes over as usual, while other fields keep their own live messages and
  readouts (#845 decisions 6 and 14).
  Known visibility limit, accepted (#845 decision 13): in any browser and window size, the message
  can fall below the screen's edge when the browser scrolled down to the focused control and the
  message sits far from it, under a tall text area (Custom CSS, an email template's body, a legal
  document's draft), an option group or an upload slot. Measured on the real brand editor: under
  Custom CSS the message is on screen in Chromium and Firefox and off screen in WebKit at 1280×800
  and 390×844; with `scroll-padding-bottom: 8rem` in WebKit at 1280×800, the message under the
  one-line support email is whole on screen while under Custom CSS it is not (`focus-not-obscured.spec.ts`
  checks a one-line field's message at its window in all three engines). Inferred from an isolated
  layout check, not measured on the real forms: at 390×844 the message under a nine-option group or
  a 20-row text area falls below the edge in every engine; Safari on a phone with its keyboard open
  was not measured.
  A handler whose form has several fields says which in `errorField`: in the console it reads it
  off the admin API's error code through `render.ErrorField`, or, for the API's `VALIDATION_ERROR`,
  which names no field, the first required field sent blank through `render.ErrorFieldOrBlank`; in
  the auth server's account cards it reads `errorField` off the domain error's catalog code through
  the `accountcardhandlers` error-field maps (mirroring the console's `render` maps for profile,
  phone, and address). A
  refusal about one member of a list item carries the admin API's `error_field` (see the
  conventions guide), which `render.ErrorPointer` reads into reference tokens and the handler maps
  to the input's id, such as `footerLinks-1-url`.
  By convention, every console template (leaving the auth server's cards and inert
  `aria-hidden="true"` illustrations such as the brand preview outside them) follows three
  field-error rules (#845 decision 8): no interactive control or group is described by a
  `notice-danger` that can render with it (a stored-data `notice-caution` may describe one);
  nothing is marked `aria-invalid="true"` without a `field-error` visible on that branch (neither
  carrying `hidden` itself nor inside a container hidden on it; or, on a non-refusal stored-data
  warning path, a visible `notice-caution`) describing it in the same branch (an enclosing group's
  description counting for its invalid radio or checkbox options), and every `field-error` is named
  by its control or enclosing group's `aria-describedby` on the branches where it is not hidden
  (excluding buttons and radio options as owners, which covers upload slots with nothing marked
  invalid); and no `field-hint` drawn under a control or under a group's controls comes before its
  `field-error`, while help above a control and shared instructions before several fields are
  allowed. Render tests sample these rules (such as the user-form refusal test checking a refused
  password field's visible error, its reference and its order before the hint), and axe checks
  WCAG 2.2 A/AA accessibility over the pages and states its specs walk; no template guard enforces
  them across every branch.
- **Page patterns**: every page is one of a few shapes, built the same way each time, and the first
  page of each shape is its reference. A list (`admin_users.html`): the page header with the main
  action, a GET search form if the list searches, a `data-table-stack` table whose first cell links
  to the record and whose last holds the row's other actions as links, a `notice` or `empty-state`
  for nothing found, and the paginator only past one page. A settings form
  (`admin_settings_sessions.html`): eyebrow, title and lead, one `panel` holding the notices at its
  top and the fields in a `form-grid`, each field's help visible under it, and Save in the
  `panel-footer`; a longer one (`admin_settings_general.html`) in sections, each a `panel-body`
  under a `panel-title`, and the settings a switch governs hidden while it is off rather than
  disabled (`admin_settings_email.html`). When a settings page also holds a section with a stricter
  write ability (`admin_settings_general.html`'s **New users**, gated on `new-user-defaults.write`
  and posting to `/admin/settings/new-user-defaults`), it sits in its own `panel` with its own
  form, Save button and notices, while the primary form declares its own `action` so a redraw of
  one form never redirects the other's submit. Its success and conflict answers redirect to the page
  at `#formNewUserDefaults` so their notices open in view at the bottom of the page, while its form
  `action` carries no fragment because a page opened at a fragment skips `autofocus`. On a refusal
  redraw that has no control to focus (a refused list with no choices left, or a refusal about no
  field), its message takes `tabindex="-1"` and `autofocus` so it takes focus and opens in view. An
  action on the whole page that changes what is stored
  (`admin_settings_keys.html`, Rotate keys) is a form posted from `page-actions`, asked first in a
  `confirm_change` dialog, which answers with the page again. A choice among a few options
  (`admin_settings_branding_brand.html`, its appearance): `option-card`s in a fieldset with a legend; several of many
  (`consent.html`): a `check-list` of `check-row`s in a fieldset with a legend. A confirmation that
  deletes or removes says so on its buttons: "Cancel", and the action in `button-danger`. On the
  auth server, a form (`auth_pwd.html`): the title, an `auth-lead` saying what the page asks when
  the title does not, the notice at the top of the form, the fields, and one `button-block` primary
  button — except the post-authentication cookie question (`auth_keep_signed_in.html`), which offers
  two equal full-width `button button-block` buttons (`Yes` and `No`) with no `button-primary` and
  neither button autofocused (#1167); a page that reports (`auth_error.html`): an `auth-status` with a `status-icon` in the
  outcome's tone, the title and the icon centered, the message start-aligned, an address it names in
  an `auth-address`, and at most one action, a `button-block`. A list whose rows a person ends or
  revokes (`admin_users_sessions.html`): each row's button asks in a `confirm` dialog with the
  row's own sentence in `data-confirm`; ending the current session returns `IsCurrentSession` and
  submits sign-out, while ending any other session replaces the button with a `tag` saying so and
  moves focus to that tag while the page's live region announces it too; a row added the same way
  from a search (`admin_groups_members_add.html`) acts at once, with
  no dialog, since one Remove undoes it. `admin_users_sessions.html`
  (not `admin_clients_usersessions.html`) also draws `partials/remembered_browsers_section.html`
  beside `#live-sessions`, linked near the top to `#remembered-browsers` and back to `#live-sessions`
  (#1170 decision 7): `SessionDevice` localizes synthesized session categories across both console
  sessions pages and the auth server's `account_sessions.html` (#1048, #1170 decision 8), while `RememberedBrowserName`, `RememberedBrowserOS` and
  `RememberedBrowserLabel` format approximate browser and OS labels with localized unknown fallbacks
  and `<bdi>` / RTL isolation. A transient remembered-browser read failure degrades only that section
  to a localized `notice-danger` with a Retry button (`data-remembered-browsers-retry`) while keeping
  live-session actions available, whereas authentication, authorization and missing-resource responses
  (`render.IsPageStopAPIError`) route through `render.HandleAPIError`. Forget and Forget all controls,
  the Actions column, status region and dialogs are omitted when empty, read-only or blocked by
  `callerCan.change`; separate CSRF-protected POST routes take the canonical 32-character lowercase
  hex `managementId` in the JSON body (rejected before calling the API client) or invoke bulk
  `forget-all` explicitly. `static/pages/remembered-browsers.js` confirms each action in a `confirm`
  dialog naming the browser label and remembered date (or all), prevents double submission while a
  request is in flight, removes affected rows and unhides the server-rendered empty state after the
  last row or bulk removal, manages focus without stealing it when moved elsewhere, preserves controls
  for retry on failure, and announces status in `#remembered-browsers-status`. A home of destinations (the console's `index.html`): a
  `link-list`. A record with tabs (`admin_clients_settings.html`): a header linking back to the list
  in the eyebrow, the record's identifier as the title, the `tab-bar`, one partial per kind of
  record (`client_header`, `user_header`, `group_header`, `resource_header`, `role_header`,
  `legal_document_header`), then each tab one
  `panel`, its sections `panel-body`s under a `panel-title`, its yes or no settings a `check-list`
  whose rows say what each does, and Save in the `panel-footer`. A create form
  (`admin_clients_new.html`): the same back link, title and lead, one `panel`, and Cancel beside the
  create action. A delete confirmation page (`admin_clients_delete.html`, and `account_delete.html`
  on the auth server): a lead saying what the deletion takes with it, the record or account
  identifier in a `detail-list`, its identifier typed to confirm, and Cancel beside the action in
  `button-danger`. A list edited in the page and saved whole
  (`admin_clients_redirect_uris.html`): a field and its Add in an `input-row`, refused at the field,
  the rows drawn as stored, each with a Remove naming its row, a change announced, and Save sending
  the list beside the list as drawn; where a row's Edit loads it into those fields
  (`admin_resources_permissions.html`), the row is marked `data-editing` while the edit lasts, its
  Edit giving way to a `tag` saying so. A short list of items with several fields each, saved
  with its form (the brand editor's footer links, #814 decision 11, #956): as many fixed rows as
  the list's cap, each a `footer-link` fieldset whose legend numbers it and whose fields are named
  `<list>-<index>-<field>`. An empty row is no item, the items keep the rows' order with the
  empty ones skipped, and a refused form is drawn again in that order. Where each item also holds
  a long set of optional fields that most items leave empty (such as a label per built-in
  language), the server draws those rows reduced — on view only while a row holds a non-blank
  value or is the refused field, and hidden otherwise — with a picker of the hidden rows' choices
  beside Add (kept in the page and hidden while no row is hidden), a refusal under the picker,
  and a status region. A page script (`static/pages/brand-footer-languages.js`) adds a chosen
  row and focuses its input, refuses Add with nothing chosen at the picker, removes a row by
  emptying its input, clearing any refusal, hiding the row, returning its choice in order,
  firing a bubbling `input` event, moving focus to the next shown Remove, else the previous,
  else the picker, and announcing the removal, and shows again on `pageshow` any hidden row the
  browser restored a non-blank value into. A gated tab whose
  editing form is off while a stored value remains (`admin_clients_backchannel_logout.html`): one
  `panel` holding a `notice-caution`, the stored value as read-only text in a `detail-list`, and one
  removal action in `button-danger` in the `panel-footer`, asked first in a `confirm` dialog. A
  confirmation-before-a-save page (`admin_roles_permissions_confirm.html`,
  `admin_settings_sign_in_methods_confirm.html` and
  `admin_settings_remember_browser_confirm.html`): a back link to the settings page or tab, title
  and lead, one `panel` in `panel-body` sections holding any refusal `notice-danger` at the top,
  the planned changes and affected facts in a `detail-list` (with any paged impact list under its
  own section and paginator), hidden inputs carrying the draft identifier and expected values
  checked on submit, and a quiet Cancel link returning to the page as stored beside Confirm in the
  `panel-footer`. All three features share opaque draft ID generation, expiry pruning, newest-N
  bounding and verified-subject change cleanup through `adminconsole/internal/confirmationdraft`
  and `sessionkeys.ConfirmationDraftKeys`, while keeping separate session keys and budgets: role
  permissions keeps its scripted redirect to a GET confirmation route carrying `draft` in the query
  string with `button-primary` on Confirm, whereas Remembered browsers and Sign-in methods render
  their review directly in the response to their settings `POST` with no script or redirect, submit
  the draft ID only in their `/confirm` POST body (never in URLs or logs), consume the draft before
  use, re-read stored settings before writing to catch drift and offer a fresh review or return to
  the fresh form, and redirect back with a `role="status"` expired-draft notice when a 30-minute
  draft expires or is unavailable (#1173 decisions 3 and 5, #1110 decisions 8 and 9). Remembered
  browsers uses `button-danger` on Confirm for irreversible disable or shorten transitions, while
  Sign-in methods (`admin_settings_sign_in_methods.html`, placed immediately after General in the
  Settings sidebar under `settings.read` with `settings.write` editing and protected POSTs) saves
  directly in one click when no new warning is introduced, uses `button-primary` on Confirm with an
  Edit button (`intent=edit`) beside Cancel on its review page when `core/signinmethodadvice.NewWarnings`
  detects a new warning, renders the password-only hint as a quiet `field-hint` and warnings as
  `notice-caution` (`role="status"`) with a non-color prefix, shows linked fallbacks without
  separate checkboxes, keeps configured unavailable choices visible and removable while disabling
  unchecked unavailable choices, shows Move up / Move down only when a level has multiple enabled
  choices (redrawing without writing via posted body values only), and follows the API's
  `error_field` via `core/signinmethodadvice.LevelFromFieldPointer` to focus the refused level's
  first available control or its `field-error` message when none exists (#1110 decisions 8, 9 and
  13). On localized form refusals, Remembered browsers
  preserves submitted `enabled` and `lifetimeDays` values on their own fields, and New client and
  Client settings preserve submitted `allowRememberedBrowser` values while drawing the client
  saved-state summary exclusively from the stored client, `globalSettings.rememberBrowserEnabled`
  and `globalSettings.rememberBrowserBlockedByPolicy` (which covers both deployment sign-in method
  restrictions and the built-in `admin-console-client` entry-verification restriction, showing one
  localized policy blocker in both editor and reader views when true without revealing the
  verification mode, and preserving today's display when omitted by an older server, #1110
  decision 10);
  when a save triggers a step-up challenge, unsaved inputs and pending drafts are discarded on the
  redirect to canonical GET (#1173 decisions 2, 4 and 5). A new
  shape gets its reference page and a line here when its first page is built.
- **Wording**: the glossary's terms (`site/src/content/docs/concepts/glossary.mdx`): sign in and
  sign out, client, one-time code, two-factor authentication, auth server. Client and application
  are one thing with a name per reader. Wherever an administrator or a developer reads, the
  console's admin pages, the admin API's messages and the docs, it is a client, which is OAuth's
  word and the API's. Wherever the person signing in reads, the auth server's pages (including its
  account pages), it is an application, since that person never registered one; a page
  quoting such a screen quotes it as it reads. No page calls it both, though a parameter's name,
  such as `client_id`, stays as it is. On an administrator's page "app" names a kind of software,
  such as a single-page app or a mobile app, and never a client: a sentence about what uses a client
  says that ("anything that signs in with this client"). Every sentence is true when it is read, its
  tense included: a question asked before an action says what will happen ("The key will be
  deleted"), a notice after it what was done, and help about standing behaviour the present.
  Sentence case; a button says what it does ("Save", "New user"); a page title reads "Page – app
  name".
  For writing catalog and built-in email text in any language — the two surfaces, the four
  terminology tiers, the per-language table, counted keys, relative times, list and sentence
  separators, colons and typography — read the [translation guide](i18n.md). In templates and
  code: choose counted forms through `i18n.TCount` or the console's `TCount` template function
  (never `count == 1`), and in console scripts through `tCount` (`Intl.PluralRules` for the page's
  catalog tag over the families in `jsBootstrapCountedKeys` handed over by `JSBootstrap`); draw the
  `Since` template function as the whole text of a `cell-since` span (whose `word-break: keep-all`
  stops a break between two Chinese, Japanese or Korean characters); join conditional or counted
  plain-text sentences with `i18n.JoinSentences` and write `common.sentence_separator` in templates
  between a sentence or colon-ended label and following text or a link on the same line; and let
  `formatDuration` read its words from the browser's CLDR data for the page's catalog tag asking
  for Western digits by name, which a tag such as `ar-EG` does not default to. All built-in
  catalogs change together.

## Sign-in method entries

Register a level-1 method with its own `Step` and an `EntryPartial` named `sign_in_<id>`
under the auth server's `web/template/partials`. The renderer compiles the calls into
`sign_in_entries` when parsing `auth_pwd.html`. Use ordinary escaped template fields.
Keep the shared identifier (wire name `email`, label and type from the identity settings),
ceremony marker, notices and footer on the page. A block supplies only its own controls.
The password block also holds its Turnstile widget.

- A single method keeps its dedicated page and state. The single password submit button
  stays unnamed. With several methods the page is one form, usable without JavaScript.
  Give each block one submit button with the method in its text, `name="method"`,
  the registered ID as its value and the step path as its `formaction`. Give every other
  button `type="button"`. Use an end-user `auth.*` translation for each label.
- Source and visual order both follow the operator's order. Native Enter submits through
  the first submit button even from a later block's field. Its name, value and action apply
  just as on a click. Put Password first for Enter to sign in with a password.
  Keep `data-submit-once` on the form so the named submitter stays enabled.
- Gate the submission on the method state or `level1_choice`, check the named button with
  `acceptEntry` and recheck the client policy. Read only the shared identifier and the
  selected method's fields from the body. Ignore other credentials entirely, including
  for logging, auditing and failure budgets. Give the same refusal for an unknown account
  and a missing credential or account prerequisite.
- At level 2 draw `level2_choices` in its own POST form after the credential form, including
  after a refusal. The code field keeps its default Verify button. Switching sends only
  `ceremonyId` and `method`. The one-time display of newly issued recovery codes has no switch.

## Admin route abilities

Admin pages and helpers do not check raw scope strings directly; both the auth server's Admin API
and the console read the single ability table in `src/core/abilities`.

- **Declaring routes**: every route under `/admin` in `src/adminconsole/internal/server/routes.go`
  is registered through `admin.require(needs(...))` (with `.uses(...)` for optional abilities its
  handler may call conditionally) or `admin.landing(baseURL)` for `GET /admin`. `Needs` is enforced
  before the handler runs (`middleware.JWT.RequiresAbilities`), reading held abilities from the
  token response's granted scope through `abilities.FromScope` (OR over scope sets, AND within each
  set). The `/admin` group mounts `abilities.ReferenceRead` so anonymous probes start sign-in
  without writing a browser-session row and non-administrators cannot probe `/admin/*`.
- **Sign-in scopes**: `oauthclient.SignInScope` computes the authorization scope from the
  request's cached `/api/public/settings` (`adminConsoleScopes` plus `openid`, `email`, `profile`,
  and `authserver:manage-account`, or `authserver:manage` plus those four when the auth server
  lists none) and never adds route scopes. Both ordinary sign-in (`middleware.JWT`) and reactive
  step-up (`render.PrepareStepUp`, shared by `render.HandleStepUpRedirect` and
  `render.HandleStepUpJSON`) call it per request.
- **API client annotations and guards**: every Admin API method on `apiclient.AuthServerClient`
  names its required ability(ies) in `src/adminconsole/internal/apiclient/abilities.go`; Account
  API methods name none. `TestAdminRoutes_EveryAdminRouteDeclaresAbilities` refuses any undeclared
  `/admin` route or missing menu GET, and
  `TestAdminRoutes_EveryHandlersAPIPortMatchesItsRoutesDeclaration` verifies statically that no
  admin handler's narrowed `apiClient` interface reaches an Admin API method outside its route's
  `Needs` or `Uses`.
- **Menu, landing, and templates**: `render.PageAccess` records the declared GET routes to drive
  three things from one source: `canOpenAdmin` (whether the home page and user menu show
  **Administration**, linking to `/admin`; signed-in visitors without admin access are redirected
  from `/` to the auth server's Account Hub when enabled or `/unauthorized` otherwise), `adminMenu`
  (showing only open entries and omitting empty lists and the Settings heading when none of its
  entries open), and `GET /admin`'s redirect to the first open page in menu order. The user menu
  launches the auth server's 13 account cards via `POST /auth/account/{card}` (gating **Delete
  your account** on `accountDeletionEnabled`) rather than serving retired console `/account/*` pages
  (#1277). Templates check individual abilities with `{{ Can $.ctx "ability-name" }}`, which errors
  on an unknown ability name rather than silently returning false.

## Drawing for a reader

A page that opens for a read-only administrator (or an administrator stopped by an API ceiling) is
drawn from the same template as for a writer rather than a duplicate view:

- **Controls and notices**: omit write actions (Save, Add, Remove, Delete, Create, upload, rotate)
  when the caller cannot perform them, and draw read-only values without editable inputs. When the
  caller holds the general write ability for a section but the Admin API reports `callerCan.change`
  is false on a specific record (for example, an administrator account a narrower administrator
  cannot change), draw the page read-only with a notice explaining why it cannot be changed.
  Groups carry three distinct `callerCan` actions (#1120 decision 11): `callerCan.change` gates
  settings, attributes and user membership (including the user's **Groups** picker);
  `callerCan.changeHoldings` gates group **Permissions**, group **Roles**, the role's **Groups**
  controls and the resource's **Groups with permission** controls; and `callerCan.delete` gates the
  group list's **Delete** link and the delete page. When `callerCan.change` is true while
  `callerCan.changeHoldings` or `callerCan.delete` is false, draw the `group_client_members_notice`
  partial naming `authserver:manage-clients` rather than `manage_only_notice`.
- **Reading `callerCan` beside related reads**: sub-resource tabs (such as a user's attributes,
  sessions, groups, roles or permissions) read the parent record's envelope (`GetUser`, `GetGroup`,
  `GetRole`, `GetClient`, `GetBrand`) beside the sub-resource read so they receive `callerCan`
  (and `globalSettings` on `GetClient`) from the API rather than re-deriving ceiling rules in the
  console. List and picker views that judge multiple groups (such as the groups list, the user's
  **Groups** tab and the role's **Add groups** search) read `GetGroups` so each row carries its
  batch `callerCan` without per-row detail calls. **General → New users** renders the selected
  role and group identifiers from `GetSettingsNewUserDefaults` (`settings.read`) alone for every
  reader, and fetches `GetRoles` and `GetGroups` — filtering by `eligibleForNewUserDefaults`
  independently of `callerCan` — only when the caller holds `new-user-defaults.write`, with
  `roles.read` and `groups.read` declared in `Uses` on every route that can render or redraw
  General (#1122 decisions 12 and 13).
- **Saving without overwriting undrawn fields**: when a form omits a field the caller cannot
  change, the POST handler preserves the stored value (or sends only the fields the caller was
  shown) instead of letting an absent form value zero out the stored setting.
- **Cross-links**: links from one admin page to another section or tool (such as cross-entity
  links or settings shortcuts) are gated on the ability that opens the destination so a reader is
  not offered dead links.

## Refusals and signing in again

A partial administrator can meet an access refusal either at the console's own route declaration
or at the Admin API (when a grant changed since sign-in or a stale form hits an administrative
ceiling). Both are answered as refusals rather than as server errors (#1127 decisions 18–20):

- **Shared API error classifiers**: `render.HandleAPIError`, `render.HandleAPIErrorWithCallback`
  and `render.HandleAPIErrorJSON` recognize `403 INSUFFICIENT_SCOPE`, `403 MANAGE_SCOPE_REQUIRED` and
  `403 SELF_CHANGE_REQUIRES_ACCOUNT` (leaving any other 403 on the 500 path):
  - on a page read (`HandleAPIError`), the browser redirects to `/unauthorized` carrying the
    bounded console path in `return_to`;
  - on a form submission (`HandleAPIErrorWithCallback`), the form is redrawn with the console's
    localized refusal sentence (`adminconsole.refusal.insufficient_scope`,
    `adminconsole.refusal.manage_scope_required` or `adminconsole.refusal.self_change_requires_account`) while keeping what was typed (except passwords,
    which are never written back, a user's Enabled switch, which shows the stored state, and
    Remembered browsers when a confirmation detects concurrent drift that no longer needs review,
    which shows the fresh stored settings);
  - on a script request (`HandleAPIErrorJSON`), the console answers `403` JSON with
    `insufficient_scope`, `manage_scope_required` or `self_change_requires_account` and the localized sentence.
- **Route-declaration refusals**: `middleware.JWT.RequiresAbilities` and `RequiresAccess` answer
  an authenticated page script (`X-Requested-With: XMLHttpRequest`) with the `403`
  `insufficient_scope` JSON refusal (`render.ForbiddenError`), while a script whose session holds
  no tokens still gets `session_ended`. An authenticated page navigation redirects to
  `/unauthorized` carrying the bounded console path (up to `render.MaxReturnPathLen` bytes,
  console-only, rejecting external URLs, backslashes, dot segments, `/auth/*`, and
  `/unauthorized`).
- **Unauthorized page and Sign in again**: `/unauthorized` renders 403 (`data-page`
  `console-unauthorized`) with **Sign in again** beside **Go to the home page** and **Sign out to
  use another account**. **Sign in again** posts `return_to` to `POST /auth/sign-in-again` under
  the origin check, drops only the console's own session, and re-authorizes with that validated
  path (or `/` when absent or invalid).
- **Landing after sign-in, step-up returns, and refused tokens**: `HandleAuthCallbackPost` checks
  the sealed return target's origin and bounds/safety (requiring `render.SafeStepUpReturnTarget`
  for step-up handshakes, while ordinary handshakes keep same-origin paths within
  `render.MaxReturnPathLen` including non-leading repeated slashes, falling back to `/` on any
  unsafe or oversize target), then resolves it against the newly granted scope and
  `render.PageAccess.CanOpenPath`: when the target does not
  open, the browser lands on `/admin` if some admin page opens, and on `/unauthorized` otherwise,
  never looping. Step-up handshakes seal `sessionkeys.ExpectedSubject` in the handshake cookie only
  and verify the returned ID token's `sub`, rendering a localized 400 refusal without altering the
  console session when the subject is missing or differs; cancellation and state mismatch also leave
  the console session untouched (#1171 decision 5). The callback runs outside the session preload
  and JWT middleware. It checks the sealed handshake and posted state before reading the session
  with `GetFresh`, so a refused sign-in neither extends the idle deadline nor refreshes tokens
  (#1208). On GET pages returning with `?signed_in_again=1`,
  `menu_layout.html` draws a shared localized retry-guidance notice (`adminconsole.step_up.signed_in_again`), and
  `render.HandleStepUpRedirect` offers Continue and Cancel before navigation, stopping a
  repeated GET challenge with a manual retry. Cancel on a challenged GET goes home so the
  same read cannot immediately prompt again. The layout offers verification before a protected
  edit. The dismissible notice explains that verification can wait until prompted.
  A live entry challenge can require a code even on a recent sign-in.
  Notices also cover reads and advance verification, so only users with unsaved
  edits are asked to re-enter them. The authentication tab reads a stored secret only on an explicit
  Show or Copy POST. Copy starts a clipboard write during the click and supplies the
  text when the read succeeds. An unnamed field allows a manual copy if the browser
  refuses the write. Only a generated replacement participates in form submission.
  Every protected admin
  write (including `adminuserhandlers.HandleSessionsForgetRememberedBrowserPost` and
  `HandleSessionsForgetAllRememberedBrowsersPost`, which check `render.IsStepUpRequired(err)` ahead
  of `render.HandleAPIErrorJSON` and return to `/admin/users/{userId}/sessions` without replaying
  the POST; #1170 decision 11) and the two sensitive admin reads (`GetClientSecret`, `GetUserExport`)
  map to a canonical local `GET` page derived from route parameters alone (action-only routes map to
  their owning `GET` page, brand asset uploads to `/admin/settings/branding`, and
  `POST /admin/roles/{id}/permissions/confirm`, `POST /admin/settings/sign-in-methods/confirm`
  (and `POST /admin/settings/sign-in-methods`), and `POST /admin/settings/remember-browser/confirm`
  (as well as `POST /admin/settings/remember-browser` on step-up) discard pending confirmation
  drafts and unsaved inputs and return to `/admin/roles/{id}/permissions`,
  `/admin/settings/sign-in-methods` or
  `/admin/settings/remember-browser` so the administrator deliberately retries after signing in
  again; `render.SafeStepUpReturnPath` rejects all submission-only and
  confirmation paths). Multi-call form saves (`HandleSettingsPost`, `HandleTokensPost`,
  `HandleAuthenticationPost`) return immediately on the first step-up refusal without running
  follow-on writes or partial-success redraws, and holder-role saves handle step-up before
  `render.HandleHolderRolesSaveError`. For scripted JSON and upload routes,
  `render.HandleStepUpJSON` sets the same sealed handshake cookie
  and answers `403` JSON with `error="step_up_required"`, localized `error_description`
  (the reason for verification) and `redirectUrl`; `utils.js`'s `sendAjaxRequest`,
  `image-upload.js`, and `pages/brand-assets.js` recognize that exact status and code via
  `isStepUpRequired`/`goToStepUp`, ask for confirmation before navigating to the validated `http(s)`
  `redirectUrl` without firing success callbacks or replaying, and fail visibly if `redirectUrl` is
  unusable (`pages/brand-palette.js` leaves the unsaved form untouched) (#1171 decision 6). When a
  token is refused (`401 invalid_token`), the API error classifiers clear the refused token set
  on that request, checking first for a newer set under the refresh lock. The redirect or
  `utils.js`'s `goToSessionEnded` carries the console page path (the page itself, or the form's
  or script's page) to `/auth/session-ended`. That GET leaves a signed-in session alone, even
  when the browser sends no fetch metadata. For a session without tokens it saves the safe path
  beside the one-time notice so the next sign-in from home returns there by GET without replaying
  a submission. If the row has expired, the redirect carries the notice and path in the query
  without creating a session. The home page script marks that query notice seen so reloading
  keeps the link and drops the notice (#620, #1208).

