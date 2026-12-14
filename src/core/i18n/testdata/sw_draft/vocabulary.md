# Swahili (`sw` — Kiswahili) shared translation vocabulary and batch plan

Drafting reference shared across slices 3–6 for issue #1182. Removed in slice 7 when the final
`src/core/i18n/catalogs/active.sw.toml` and built-in email definitions are assembled and the
summary is moved into the catalog header and `docs/development/i18n.md`.

Fluent Swahili review of authentication terminology has not happened yet and remains requested
before release.

## Register, script and typography

- **Language & script**: Standard Kiswahili (`sw`), Latin script, left to right (`ltr`).
- **Address & tone**: Clear, respectful, direct singular instructions (`wewe`; singular
  imperatives such as *Ingia*, *Ondoka*, *Hifadhi*, *Ghairi*, *Endelea*, *Thibitisha*, *Chagua*,
  *Weka*). Sentence case for headings, labels and buttons.
- **Punctuation**: Ordinary ASCII colon `:` with no space before `:`, `?`, `!`, or `;`. Straight
  apostrophe `'` and straight double quotes `"` around quoted interface labels.
- **Separators**:
  - `common.list_separator`: `", "`
  - `common.sentence_separator`: `" "`
- **Names**: `common.name_order` = `"given_first"`.

## Dates, numbers, plurals and durations

- **Digits**: Western digits (`0`–`9`).
- **Numeric date and time**: `common.datetime.layout` = `"02/01/2006, 15:04"` (day/month/year,
  comma and space, 24-hour clock; e.g., `14/12/2026, 18:05`).
- **Long date**: `common.long_date.format` = `"{{.day}} {{.month}} {{.year}}"` (e.g.,
  `14 Desemba 2026`), with localized months: `Januari`, `Februari`, `Machi`, `Aprili`, `Mei`,
  `Juni`, `Julai`, `Agosti`, `Septemba`, `Oktoba`, `Novemba`, `Desemba`.
- **Relative times (`common.since.*`)**: Whole phrases with `U+00A0` NO-BREAK SPACE throughout:
  - `just_now`: `sasa\u00a0hivi`
  - `second`: `sekunde\u00a0{{.count}}\u00a0iliyopita` (`one`) / `sekunde\u00a0{{.count}}\u00a0zilizopita` (`other`)
  - `minute`: `dakika\u00a0{{.count}}\u00a0iliyopita` (`one`) / `dakika\u00a0{{.count}}\u00a0zilizopita` (`other`)
  - `hour`: `saa\u00a0{{.count}}\u00a0iliyopita` (`one`) / `saa\u00a0{{.count}}\u00a0zilizopita` (`other`)
  - `day`: `siku\u00a0{{.count}}\u00a0iliyopita` (`one`) / `siku\u00a0{{.count}}\u00a0zilizopita` (`other`)
- **CLDR plural categories**: `one` (for 1) and `other` (for 0 and all counts > 1). Every counted
  form includes `{{.count}}` (Go) or `{{count}}` (JS).
- **Durations**: Unit before number (`sekunde N`, `dakika N`, `saa N`, `siku N`; e.g., `dakika 5`,
  `saa 24`, `saa 1`).
- **Clock-time disambiguation in emails**: Because *saa 1* can mean 7:00 on a Swahili clock, every
  email sentence carrying `{{expiry}}` explicitly frames it as a length of time with *muda wa*
  (e.g., *baada ya muda wa {{expiry}}*, *kwa muda wa {{expiry}}*).

## Terminology tiers

### Tier 1 — Keep in English verbatim (Surface B)

Keep all `docs/development/i18n.md` Tier 1 OAuth2/OIDC flow phrases, specific token types, core
protocol nouns and verbatim literals (`authorization code flow`, `Authorization code with PKCE`,
`client credentials flow`, `implicit flow`, `Resource Owner Password Credentials (ROPC)`, `PKCE`,
`OAuth2`, `OAuth 2.1`, `OpenID Connect`, `Access token`, `ID token`, `Refresh token`,
`Logout token`, `DPoP`, `Scope`/`Scopes`, `Claim`/`Claims`, `Issuer`, `Subject` for OIDC `sub`,
`Redirect URI`, `Back-channel logout`, `Client secret`, `Endpoint`, `loopback`, `ACR`,
`OpenID Connect Discovery`, and all protocol/code/standards/API literals).

### Tier 2 — Swahili's own words (Surface B)

| English | Swahili | Notes |
|---|---|---|
| Client (admin) | `mteja` / `wateja` | Never Latin `client` outside Tier 1 phrases/literals |
| Token (standalone) | `tokeni` (sg./pl.) | Never standalone English `token` outside Tier 1 / `response_type` literal |
| Introspection | `ukaguzi wa tokeni` | Kept distinct from Audit log |
| Web origin | `asili ya wavuti` / `asili za wavuti` | |

### Tier 3 — Consistent localized admin / infrastructure terms

| English | Swahili |
|---|---|
| Auth server | `seva ya uthibitishaji` |
| Admin console | `dashibodi ya usimamizi` |
| Signing keys | `funguo za kutia saini` (sg. `ufunguo wa kutia saini`) |
| Rotate keys | `zungusha funguo` |
| Audit log / Audit logging | `kumbukumbu ya ukaguzi` / `uandikaji wa kumbukumbu ya ukaguzi` |
| Safe mode | `hali salama` |
| Branding / Brand | `utambulisho wa chapa` / `chapa` |
| Password policy | `sera ya nenosiri` |
| Sessions | `vipindi` (sg. `kipindi`) |
| Groups | `vikundi` (sg. `kikundi`) |
| Users | `watumiaji` (sg. `mtumiaji`) |
| Resources | `rasilimali` |
| Permissions | `ruhusa` |
| Roles | `majukumu` (sg. `jukumu`) |
| Attributes | `sifa` |
| Legal documents | `nyaraka za kisheria` (sg. `waraka wa kisheria`) |
| Email templates | `violezo vya barua pepe` (sg. `kiolezo cha barua pepe`) |
| Email subject | `mada` |
| Placeholders | `vishikilia nafasi` (sg. `kishikilia nafasi`) |
| Consent | `idhini` |
| Public / Confidential | `wa umma` / `wa siri` (standalone: `Umma` / `Siri`) |
| Administrator | `msimamizi` / `wasimamizi` |
| OAuth2 flows (tab/heading) | `Mitiririko ya OAuth2` (individual flow names stay Tier 1 English) |
| Sign-out redirect URI(s) | `Redirect URI ya kuondoka` / `Redirect URIs za kuondoka` |
| Default brand | `Chapa chaguo-msingi` |
| Default ACR level / Level 1–3 | `Ngazi chaguo-msingi ya ACR` / `Ngazi ya 1`, `Ngazi ya 2`, `Ngazi ya 3` |
| Role presets (User support / Access manager) | `Usaidizi wa watumiaji` / `Msimamizi wa ufikiaji` |
| Applies to (legal documents tab/heading) | `Inatumika kwa` |
| Rotate secrets guide | `Mwongozo wa kuzungusha siri` |
| Self-registered client | `mteja aliyejisajili mwenyewe` (tag: `Alijisajili mwenyewe`) |
| Holder (table column / prose) | `Mmiliki` (pl. `wamiliki`) |
| Direct (permission route / holder) | `Moja kwa moja` |
| Attribute key / Value | `Ufunguo` / `Thamani` |
| Edit attribute (Decision 6 heading/title) | `Hariri sifa` (followed by attribute key) |
| New-user defaults | `chaguo-msingi za watumiaji wapya` |
| Built-in (permission tag) / System (tag) | `Iliyojengwa ndani` / `Mfumo` |
| Short name (legal document) | `Jina fupi` |
| Retire / Retired / Restore (legal document) | `Sitisha` / `Umesitishwa` / `Rejesha` |
| Appearance / Theme / Palette | `Mwonekano` / `Mandhari` / `Mpangilio wa rangi` |
| Custom CSS / Uploaded font / Favicon | `CSS maalum` / `Fonti iliyopakiwa` / `Aikoni ya kichupo` |
| Footer links / Support contact | `Viungo vya chini ya ukurasa` / `Mawasiliano ya msaada` |
| Revoke (key / access) | `Batilisha` |
| Retention / Request ID | `Muda wa uhifadhi` / `Kitambulisho cha ombi` |
| Encryption / Port / Challenge (Turnstile) | `Usimbaji fiche` / `Mlango` / `Kaguzi` |

### Tier 4 — Surface A (Public / End-User & all 19 emails)

| English | Swahili |
|---|---|
| Sign in / sign-in | `Ingia` / `kuingia` |
| Sign out / sign-out | `Ondoka` / `kuondoka` |
| Stay signed in on this browser? | `Uendelee kuwa umeingia kwenye kivinjari hiki?` |
| Password | `nenosiri` (pl. `manenosiri`) |
| Email / Email address | `barua pepe` / `anwani ya barua pepe` |
| Username | `jina la mtumiaji` |
| Account | `akaunti` |
| Two-factor authentication | `uthibitishaji wa hatua mbili` |
| Authenticator app | `programu ya uthibitishaji` |
| One-time code (authenticator) | `msimbo wa matumizi moja` (pl. `misimbo ya matumizi moja`) |
| Email verification code | `msimbo wa uthibitishaji wa barua pepe` |
| Recovery code | `msimbo wa kurejesha akaunti` (pl. `misimbo ya kurejesha akaunti`) |
| Password manager | `kidhibiti cha manenosiri` |
| Application (Surface A) | `programu` (never `mteja`) |
| Disconnect | `Tenganisha` |
| End session | `Maliza kipindi` |
| Remembered browser / Forget | `kivinjari kilichokumbukwa` (pl. `vivinjari vilivyokumbukwa`) / `Sahau` |
| Allow access / Allow / Don't allow | `Ruhusu ufikiaji` / `Ruhusu` / `Usiruhusu` |
| Spam folder | `folda ya barua taka` |
| QR code | `msimbo wa QR` |
| Forgot your password? | `Umesahau nenosiri?` |
| Show / Hide (password toggles) | `Onyesha` / `Ficha` (`Inaonyeshwa` / `Imefichwa`) |
| Not set (blank option) | `Haijawekwa` |
| Device categories | `Kompyuta`, `Simu`, `Kompyuta kibao`, `Haijulikani` |
| Opens in a new tab | `(inafunguka kwenye kichupo kipya)` |
| Email greeting | `Habari {{name}},` (or `Habari,` when unnamed) |
| Email closing | `Kwa heshima,\n{{app_name}}` |

## Four-batch key partition (slices 3–6)

All keys of `active.en.toml` are partitioned by prefix across four draft TOML files under
`src/core/i18n/testdata/sw_draft/`, enforced by `src/core/i18n/sw_draft_test.go`:

- **Batch 3 (`batch3_public_account.toml`)**: `common.*`, `password_rules.*`, `auth.*`,
  `consent.*`, `logout_consent.*`, `logout_declined.*`, `logged_out.*`, `auth_error.*`,
  `auth_redirect_blocked.*`, `form_post.*`, `account.*`, `forgot_password.*`, `reset_password.*`,
  `error.*`, `not_found.*`, `legal_documents.*`, `legal_acceptance.*`, `adminconsole.account.*`,
  `adminconsole.account_deleted.*`, `adminconsole.image_crop.*`, `adminconsole.logout_confirm.*`,
  `adminconsole.logout_form_post.*`, `adminconsole.session_ended.*`, `validator.*`, `js.*`,
  `handler.login.*`, `handler.challenge.*`, `handler.email.*`, `handler.password.*`,
  `handler.otp.*`, `handler.image_upload.*`, `handler.email_verification.*`, `handler.account.*`,
  `handler.account_otp.*`, `handler.account_deletion.*`, `handler.account_logout.*`.
- **Batch 4 (`batch4_console_clients_email.toml`, slice 4)**: `adminconsole.menu.*`,
  `adminconsole.layout.*`, `adminconsole.tabs.*`, `adminconsole.paginator.*`,
  `adminconsole.password_toggle.*`, `adminconsole.account_menu.*`, `adminconsole.admin_menu.*`,
  `adminconsole.email_tabs.*`, `adminconsole.email_templates.*`, `adminconsole.client_tabs.*`,
  `adminconsole.group_tabs.*`, `adminconsole.role_tabs.*`, `adminconsole.legal_document_tabs.*`,
  `adminconsole.resource_tabs.*`, `adminconsole.user_tabs.*`, `adminconsole.user_header.*`,
  `adminconsole.error.*`, `adminconsole.sign_in_error.*`, `adminconsole.step_up.*`,
  `adminconsole.refusal.*`, `adminconsole.admin_common.*`, `adminconsole.not_found.*`,
  `adminconsole.method_not_allowed.*`, `adminconsole.unauthorized.*`, `adminconsole.welcome.*`,
  `adminconsole.admin_clients.*`, `handler.client.*`, `handler.client_*`,
  `handler.email_template.*`.
- **Batch 5 (`batch5_users_groups_roles_resources.toml`, slice 5)**: `adminconsole.admin_users.*`,
  `adminconsole.permission_routes.*`, `adminconsole.holders.*`, `adminconsole.admin_roles.*`,
  `adminconsole.admin_groups.*`, `adminconsole.admin_resources.*`, `handler.admin_user_groups.*`,
  `handler.admin_resource_permissions.*`, `handler.attribute.*`, `handler.administrators.*`,
  `handler.group.*`, `handler.resource.*`, `handler.permission.*`, `handler.role.*`,
  `handler.role_*`, `handler.group_*`, `handler.user.*`, `handler.user_groups.*`.
- **Batch 6 (`batch6_settings_branding_remaining.toml`, slice 6)**:
  `adminconsole.admin_legal_documents.*`, `adminconsole.admin_settings.*`,
  `adminconsole.admin_branding.*`, `adminconsole.remember_browser.*`, `handler.settings_*`,
  `handler.list_save.*`, `handler.brand_asset.*`, `handler.legal_document.*`, `handler.brand.*`,
  `handler.smtp.*`, `handler.new_user_defaults.*`.
