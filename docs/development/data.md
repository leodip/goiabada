# Database changes

Change SQL, migrations and transactional writes across SQLite, MySQL, PostgreSQL and SQL Server.

Paths in backticks are relative to the repository root unless a module directory is named. Read the
sections relevant to the change; [AGENTS.md](../../AGENTS.md) lists the common commands.

## Database Pattern

`data.Database` (`src/authserver/internal/data/database.go`) is the composition interface. The four
engine adapters embed `commondb.Database`; common resource files hold each engine's SQL side by
side. An adapter overrides only operations that need it. A call on `commondb.Database`'s own
receiver cannot dispatch to an adapter override, so common methods do not call an overridden
method on their own receiver.
- All methods accept `ctx context.Context` then `tx *sql.Tx` (nil = no transaction); the context
  reaches `BeginTx`, `QueryContext` and `ExecContext` (#386)
- Every statement is plain SQL in each engine's own form, with no query builder: a `statement`
  (`commondb/statement.go`) holds its SQLite, MySQL, PostgreSQL and SQL Server text side by side in
  the shared implementation's file for its resource, and the handle's `Dialect` field
  (`data.Dialect`) picks the version that runs, so the text in the source is the text the engine
  receives. Every `statement` and `columnList` literal keys all four engines with non-empty text;
  an IN list is written by `inList`, inside `forEachIDBatch` (#644). The sole exception is a
  mixed-kind page lookup (`GetPermissionUserAndGroupHoldersPaginated`) that binds two separately
  keyed, distinct ID lists in one statement when their combined count fits `maxIDsPerStatement`
  and falls back to `forEachIDBatch` per kind above it, because passing both lists through the
  integer-only helper would deduplicate equal numeric IDs across kinds (#1121)
- Each record's read column list and whole-row INSERT and UPDATE are written out per engine in
  `commondb/`, with a shared explicit scan function. The `db`, `fieldtag` and `fieldopt` tags stay
  on the records as the column contract: a `dont-update` column is protected by its absence from the
  UPDATE's text, and `TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine` holds the SQL to the
  tags on all four engines through the scripted driver (#644)
- Nothing above the data layer takes the whole interface: each handler, middleware and service
  declares an unexported port beside the function that takes it, naming only what that file calls
  (#386)
- Schema in `src/authserver/internal/data/sqlitedb/schema.golden` (generated; see [Schema golden
  files](#schema-golden-files))
- Migrations are applied by Goiabada's own runner in `src/authserver/internal/data/migrator/`, built
  per engine by each `NewMigrator()`. On PostgreSQL (`stepTx`), each migration step runs in one
  transaction covering the lock-ownership check, version recheck, migration file, and clean
  `schema_migrations` update, so a failed PostgreSQL migration rolls back whole and leaves the
  database clean at the prior version rather than marked dirty; PostgreSQL migration files must not
  open their own `BEGIN`/`COMMIT` transactions (#1319), and `migration_rules_test.go` refuses one
  that does. SQLite runs each file in a transaction of its own, between separate dirty and clean
  marker writes, while MySQL and SQL Server run files bare and check lock ownership before marking
  dirty. All three server engines refuse re-entrant migration lock acquisition with
  `migrator.ErrMigrationLockNotHeld` in the same statement that takes the lock. On MySQL and SQL
  Server, the pre-step lock check and the bare migration file can still run on different sessions
  behind a transaction-mode pooler, so transaction-mode poolers remain unsupported.

**Supported**: SQLite, MySQL, PostgreSQL, SQL Server

## Transactions

Open every transaction through `RunInTransaction`; golangci-lint's `forbidigo` refuses both
`BeginTransaction` in production code outside `commondb/db.go` and `database/sql`'s own `Begin`
and `BeginTx` outside `commondb/db.go` and the migrator (non-context `database/sql` calls are
refused in all production code by `noctx`). The common implementation in
`src/authserver/internal/data/commondb/db.go` makes at most three attempts when the engine aborts a
transaction as a deadlock victim, including a deadlock reported at commit. Keep attempt-local state
inside the callback, return failures, and write the response and external effects after it succeeds.
Audit events describe the committed outcome.

A statement with no transaction around it is a transaction of its own, and the same file reruns it
after a deadlock in the same way (`rerunningVictim`): `ExecSQL`, `queryOne`, `queryAll` and the
inserts do. On SQL Server a plain read can be the victim. One that finds its row through a secondary
index holds the index's entry while it waits for the row, and a delete holds the row while it waits
for the entry, so reading a browser session while another tab's sign-in rotated it answered a 500
(`TestBrowserSession_ReadsDoNotDeadlockWithARemoval`). Write a new getter through `queryOne` or
`queryAll`, which also read a result to its end: SQL Server can report that a statement was rolled
back after it has sent rows. A getter that calls `QuerySQL` and scans the rows itself is not rerun
outside a transaction, and has to read its result to the end and check `rows.Err()` itself.

**MySQL snapshots.** Under InnoDB's REPEATABLE READ, a transaction's first ordinary read fixes the
snapshot that every later ordinary read in it answers. PostgreSQL and SQL Server read at READ
COMMITTED, each statement seeing what was committed when it began. SQLite in WAL mode keeps a
transaction's first snapshot too, but its pool has one connection, so no other transaction of the
server commits while one runs. So a write that must see rows another transaction may commit while it
runs, such as a sweep, a revocation or a deletion, either makes no ordinary read before it holds its
lock, or reads those rows with a locking read (a `…ForUpdate` method, or `FOR SHARE` on MySQL). Its
data test commits the competing row while the write waits, and runs on MySQL (#796, #135). The
operations below hold this today.

Preserve the row locks that make security decisions atomic:

- A self-service or handover termination (`revocation.TerminateUserSessionTx`) takes the session row
  first: it deletes it, or, for a session whose apps it tells, takes it with `AcquireUserSessionRow`
  and reads the apps before the deletion cascades them away. An administrative termination
  (`HandleUserSessionDelete` through `revocation.TerminateUserSessionWithHooksTx`) reads the
  user's subject outside as today, then takes `AcquireManagePermissionRow` first on every attempt
  for every caller, takes the session row with `AcquireUserSessionRow` even when there is no
  subject (so MySQL's snapshot is not fixed before the session wait), and for callers below
  `authserver:manage` re-checks the owning user's target ceiling with no user-row lock before
  reading logout recipients or deleting and sweeping (#1135 decision 6). Issuance takes that
  session row before inserting its code or signing implicit tokens in the same transaction, so
  neither slips past a termination's sweep before its commit (#139), and a sign-in adding an app
  to the session is either read by the termination or finds the session gone (#784). The
  termination reads the apps with `GetCommittedUserSessionClients`, which takes `FOR SHARE` on
  MySQL, so it sees the app that sign-in added (see "MySQL snapshots" above). It enumerates the
  session's refresh tokens with `GetRefreshTokensBySessionIdentifier`, which takes `FOR UPDATE` on
  MySQL over `refresh_tokens` and `codes`, so an administrative termination whose policy check
  fixed InnoDB's snapshot still sweeps an offline grant committed before the deletion (#1135).
  A credential change and a user's deletion that tell apps take each of the user's session rows
  this way, in id order, after the user's row: the deletion takes it with `GetUserByIDForUpdate`.
- The response to a reused authorization code (`revocation.RevokeOnAuthCodeReuseTx`) takes no
  session row: it reads only the tokens descended from that code (`GetRefreshTokensByCodeID`),
  records that grant's family revoked and revokes its tokens inside
  `RunInTransactionRetryingConflict`, touching no session. When it overlaps a termination of the same
  session, both can read the family record absent and collide on its key, and the loser's retry
  resolves the conflict (`replay_ordering_test.go`, #949 decision 7).
- On MySQL, both deletions of a user, the administrator's and the account's own, and the
  administrator's disable make no ordinary read before they hold the user's row: the sessions and
  refresh tokens they read after the wait must include what a sign-in committed during it (#796).
  They open with the administrators' lock, `AcquireManagePermissionRow`, whose read of its row is
  `FOR SHARE` on MySQL for this reason, then take the user's row with `GetUserByIDForUpdate` before
  reading the user's grants. On PostgreSQL the disable's lookup also makes it wait for a sign-in
  inserting a session, which holds a key-share lock on the user's row, so it ends that session too.
- **Lock order under the administrators' lock (#1116 decision 15).** Admin API writes that make or
  unmake an administrator — user, group, client and role permission saves, role updates and
  deletions, giving or taking roles on users, groups and clients (both list saves and single-holder
  routes), switching a client's administrative-scopes allowance or Trusted First-Party flag
  (`SetClientTrustedFirstParty`, `000120_client_trusted_first_party`, `dont-update` on
  `UpdateClient`, #1278), moving user or client group members
  by either route, deleting a group, deleting a client, and the last-administrator guarded writes —
  take `AcquireManagePermissionRow` as their transaction's first statement. Adding a group member
  (`HandleGroupMemberAddPost`, `HandleGroupClientMemberAddPost`) and giving a role to one holder
  (`HandleRoleUserAddPost`, `HandleRoleGroupAddPost`, `HandleRoleClientAddPost`) check existing
  assignment and insert under that lock so two overlapping adds serialize. Admin API writes that
  re-read their administrative ceilings or client-member scope guard inside their transaction for
  callers below `authserver:manage` — saving a group's details, permissions, and attribute
  creation, update and deletion, giving or taking roles, changing or deleting a role, moving user
  or client group members (both routes), deleting a group, a user's password, OTP removal,
  recovery-code removal, email,
  enabled switch, deletion, profile, address, phone, email verification code issuance, attribute
  creation, update and deletion, profile picture upload and removal, session termination,
  remembered-browser forgetting, consent withdrawal and connected-client removal, and a client's
  settings, token settings, brand, DPoP, back-channel logout, logo upload and removal, permissions,
  redirect URIs, sign-out redirect URIs, account return URIs, web origins, introspection resources, authentication,
  OAuth2 flows and deletion — take
  `AcquireManagePermissionRow` first, then take the user's row (`GetUserByIDForUpdate`), the
  settings row (`AcquireSettingsRow` ahead of `GetClientByIDForUpdate` for brand assignment), or
  the client's row (`AcquireClientRow`, or `GetClientByIDForUpdate` for introspection resources)
  where the write touches or locks that row, before any ordinary read, and
  then re-read what their ceilings and client-member count guard depend on (#1120 decision 9: a
  client join beating a users-only group permission save refuses the permission save
  `403 INSUFFICIENT_SCOPE`; the reverse order allows an authorized join after an ordinary grant and
  refuses a granular join `403 MANAGE_SCOPE_REQUIRED` after an administrative grant). For a user's
  profile, address, phone and email verification code issuance, every caller (including
  `authserver:manage`) takes `AcquireManagePermissionRow` then `GetUserByIDForUpdate` on every
  attempt. `authserver:manage` skips the target-policy reads except when issuing an email
  verification code while selective verification is due. For a user's attributes
  (create, update and delete), profile picture upload and removal and a group's attributes (create,
  update and delete), every caller (including `authserver:manage`) takes
  `AcquireManagePermissionRow` first with no extra parent-row lock, checks user or group holdings
  by the owning target's ID on child-addressed attribute updates and deletes, decides picture
  creation or replacement on the same transaction, and skips target-policy reads for
  `authserver:manage` (#1135 decisions 2 and 3). For a group's details
  (`PUT /api/v1/admin/groups/{id}`), every caller (including `authserver:manage`) takes
  `AcquireManagePermissionRow` first on every attempt, reloads the group with `GetGroupByID` on the
  transaction (returning `404 NOT_FOUND` without audit if it disappeared), re-checks the group
  target ceiling for callers below `authserver:manage` ahead of disclosing conflicts while
  `authserver:manage` skips target-policy reads, compares all four `expectedSettings` fields
  (`groupIdentifier`, `description`, `includeInIdToken`, `includeInAccessToken`) byte-for-byte
  against the locked row (answering `409 CONCURRENT_UPDATE` without leaking current values or
  writing anything on mismatch), checks `GetGroupByGroupIdentifier` on the transaction before
  `UpdateGroup` (mapping `data.ErrUniqueViolation` to `400 handler.group.identifier_in_use`), and
  rebuilds the update onto the freshly locked row on every retry (`group_settings_overlap_test.go`,
  #1135 decisions 2 and 3, #1202 decision 6). For a client's
  settings (`PUT /api/v1/admin/clients/{id}`) and token settings
  (`PUT /api/v1/admin/clients/{id}/tokens`), every caller (including `authserver:manage`) takes
  `AcquireManagePermissionRow` first and `AcquireClientRow` second on every attempt inside the
  shared client writer (and rename transaction for settings), re-reads the client under those locks
  (returning `404 NOT_FOUND` without audit if it disappeared), and re-checks the client's target
  ceiling for callers below `authserver:manage` ahead of any `defaultAcrLevel` check, identifier checks or writes while
  `authserver:manage` skips target-policy reads (#1135 decisions 2, 3 and 5). For a client's DPoP
  (`PUT /api/v1/admin/clients/{id}/dpop`) and back-channel logout
  (`PUT /api/v1/admin/clients/{id}/backchannel-logout`) settings, every caller (including
  `authserver:manage`) takes `AcquireManagePermissionRow` first and `AcquireClientRow` second on
  every attempt, re-reads the client with `GetClientByID` (returning `404 NOT_FOUND` without audit
  if it disappeared), and for callers below `authserver:manage` re-checks the client's target
  ceiling ahead of the write — and for back-channel logout, ahead of the locked-row HTTP,
  URI-ceiling and RFC 3986 checks — while `authserver:manage` skips target-policy reads (#1135
  decisions 2, 3, 4 and 5). For a client's brand assignment
  (`PUT /api/v1/admin/clients/{id}/brand`), every caller (including `authserver:manage`) takes
  `AcquireManagePermissionRow` first, `AcquireSettingsRow` on settings row 1 second (the same
  singleton `DeleteBrand` locks, preserving settings-before-clients order and leaving MySQL's
  snapshot unfixed across the wait), and `GetClientByIDForUpdate` third before any ordinary read
  (returning `404 NOT_FOUND` without audit if it disappeared and leaving `clients.updated_at`
  untouched on an unchanged assignment), then callers below `authserver:manage` re-check the
  client's target ceiling ahead of `SetClientBrand` (which reacquires the already-held settings
  lock) while `authserver:manage` skips target-policy reads (#1135 decisions 2, 3, 5 and 12). For
  a client's logo upload and removal (`POST`/`DELETE /api/v1/admin/clients/{id}/logo`), permissions
  (`PUT /api/v1/admin/clients/{id}/permissions`), redirect URIs
  (`PUT /api/v1/admin/clients/{id}/redirect-uris`), sign-out redirect URIs
  (`PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris`), account return URIs
  (`PUT /api/v1/admin/clients/{id}/account-return-uris`) and web origins
  (`PUT /api/v1/admin/clients/{id}/web-origins`), every caller (including `authserver:manage`) takes
  `AcquireManagePermissionRow` first on every attempt, reloads the client via `GetClientByID`
  (returning `404 NOT_FOUND` without audit if it disappeared), and for callers below
  `authserver:manage` re-checks the client's target ceiling ahead of deciding logo creation versus
  replacement or reading the stored list (so a promotion refusal takes priority over a stale list
  conflict), while `authserver:manage` skips target-policy reads (#1135 decisions 2, 3, 4 and 5).
  For a client's introspection resources
  (`PUT /api/v1/admin/clients/{id}/introspection-resources`), every caller (including
  `authserver:manage`) takes `AcquireManagePermissionRow` first and `GetClientByIDForUpdate` second
  before any ordinary read on every attempt (returning `404 NOT_FOUND` without audit if it
  disappeared), callers below `authserver:manage` re-check the client's target ceiling ahead of
  reading the stored list while `authserver:manage` skips target-policy reads, the locked client's
  `IsPublic` is checked before any addition, and `AcquireClientRow` runs under that lock only when
  inserting resources so `clients.updated_at` moves only on additions (#1135 decisions 2, 3, 4, 5
  and 13). For
  administrative session termination (`HandleUserSessionDelete` via
  `revocation.TerminateUserSessionWithHooksTx`), every caller reads the user's subject outside as
  today, then on every attempt takes `AcquireManagePermissionRow` first, `AcquireUserSessionRow`
  second (even without a subject) and no user-row lock, re-checking the owning user's target
  ceiling before recipient reads or destructive work for callers below `authserver:manage`; for
  administrative consent withdrawal (`HandleUserConsentDelete`) and connected-client removal
  (`HandleUserConnectedClientDelete`), both via `revocation.DisconnectClientWithHooksTx`, every
  caller takes `AcquireManagePermissionRow` first on every attempt with no user-row lock and
  callers below `authserver:manage` re-check the owning user's target ceiling before collecting
  recipients, deleting any consent or sweeping grants, even when no consent exists, while
  `authserver:manage` skips target-policy reads (#1135 decision 6). Under the same
  `AcquireManagePermissionRow` lock, role and group permission saves (`HandleRolePermissionsPut`,
  `HandleGroupPermissionsPut`) and both directions of group role assignment
  (`HandleGroupRolesPut`, `HandleRoleGroupAddPost`) also check `IsRoleInNewUserDefaults` (covering
  direct rows in `new_user_default_roles` and roles held by groups in `new_user_default_groups`) or
  `IsGroupInNewUserDefaults` for every caller including `authserver:manage`, refusing to add an
  administrative permission or assign an administrative role to a selected default (#1122 decisions
  10 and 11). Saving new-user defaults (`HandleSettingsNewUserDefaultsPut`) takes the same exclusive
  `AcquireManagePermissionRow` first, compares both `expectedRoleIds` and `expectedGroupIds`
  against current storage before validating requested targets, verifies non-administrative
  eligibility via `administrativeRoles` and `administrativeGroups` under the lock for every caller
  including `authserver:manage`, and replaces both join tables atomically (#1122 decisions 8, 9 and
  11). Reading new-user defaults (`HandleSettingsNewUserDefaultsGet`) runs in a transaction that
  takes `AcquireManagePermissionRowForShare` first, so locking `READ COMMITTED` engines (SQL Server)
  cannot interleave roles and groups across a concurrent save
  (`new_user_defaults_save_race_test.go`). Account creation (`usercreation.Creator.CreateUser` and
  `CreateUserInTransaction`) takes the shared administrators' lock,
  `AcquireManagePermissionRowForShare`, as the first statement of every transaction attempt — before
  activation's account-permission reads can fix a MySQL snapshot — and then inserts the user row,
  `authserver:manage-account`, and calls `ApplyNewUserDefaults` to insert direct `users_roles` and
  `users_groups` rows from the live `new_user_default_roles` and `new_user_default_groups` tables
  joined to surviving `roles` and `groups` (#1122 decisions 4 and 5).
  `AcquireManagePermissionRowForShare` uses `FOR SHARE` on MySQL and `FOR SHARE OF permissions` on
  PostgreSQL (not `FOR KEY SHARE`, which permits non-key updates), `WITH (REPEATABLEREAD, ROWLOCK)`
  on SQL Server (selecting the non-indexed `updated_at` column so the query touches the clustered
  index row that `AcquireManagePermissionRow` locks exclusively rather than stopping at the covering
  `idx_permission_identifier_resource` index, holding the shared lock to transaction end even under
  RCSI), and a plain read on SQLite's single connection: concurrent account creations overlap on
  multi-connection engines while serializing against exclusive `AcquireManagePermissionRow` holders
  such as defaults saves and role or group deletions (`manage_permission_lock_test.go`,
  `new_user_defaults_creation_race_test.go`, `new_user_defaults_save_race_test.go`).
  Keeping `AcquireManagePermissionRow` ahead of the user's, session's, settings or client's row
  holds one lock order across these writes (matching the deletions and the disable above) and, on
  MySQL, leaves the snapshot unfixed until the required locks are held (`ceiling_race_test.go`,
  `role_race_test.go`, `client_brand_test.go`).
- A disconnect (`revocation.DisconnectClientTx` for self-service;
  `revocation.DisconnectClientWithHooksTx` for administrative consent withdrawal and
  connected-client removal, which takes `AcquireManagePermissionRow` and re-checks the user target
  ceiling for callers below `authserver:manage` before collecting recipients) reads the client and
  the user's sessions before it sweeps, which on MySQL fixes the snapshot. So it reads the consent
  it deletes with
  `GetConsentByUserIDAndClientIDForUpdate`, and `GetRefreshTokensByUserIDAndClientID` is a
  `FOR UPDATE` read on MySQL, of the tokens and the codes it joins through: a grant or a consent
  committed after the first read is ended too. It and the hinted sign-out flip tokens with
  `MarkRefreshTokenAsRevoked` and report only the rows they moved, so two overlapping calls never
  both report one token (#135, `disconnect_current_read_test.go`).
- Refresh rotation takes the user's row first (`AcquireUserRow`), as credential changes do through
  their write and generation increment. A rotation cannot stamp a child from a token a revocation
  already moved past, and the revocation's sweep cannot miss that child (#131).
- Level-2 evidence is rechecked under the user's row (`signinmethods.Level2Evidence.Recheck`) before
  binding it to a session or issuing it. Authenticator removal takes that row first, advances
  `Level2Generation` (`users.otp_config_generation`), and lowers sessions in the same transaction
  (`LowerUserSessions`), so a removed level-2 method's evidence cannot subsequently be bound or
  issued (#542, #1109).
- A credential change that emails the user reads the user's row with `GetUserByIDForUpdate` in the
  change's own transaction and addresses the notice to that row, not to a read from before it
  (#724). A password write and a new set of recovery codes read it first; the authenticator's
  establish, removal and disabling count read it after their write to that row; a recovery code's
  claim takes it first, the order a removal and a new set take the user's row and the codes in.

There is no additional global lock order. Concurrent transactions on the same account can still
deadlock on MySQL, PostgreSQL or SQL Server; the loser rolls back and is retried. Add a test that
forces a suspected deadlock and proves the retry resolves it, rather than changing the locking
policy to hide it (#301). A change is justified only when a test shows the retry does not resolve
it — exhaustion, callers losing all three attempts, where each rerun victim rejoins the same
cycle. A deadlock the retry resolves is not that evidence. These cases have shown that exhaustion,
all on SQL Server:

- **Lock order on parked requests (#890):** `GetParkedRequestByEndpointAndHandleHash` carries
  `WITH (UPDLOCK, ROWLOCK)` on SQL Server because competing consumers of one handle otherwise hold
  shared locks on the handle index against the winner's `DELETE` by id and rejoin the cycle on
  retry (210 of 6000 calls at 20 consumers lost all three attempts, and CI's concurrent authorize
  test saw a 500, whereas 6 consumers' 12 deadlocks had all resolved on retry). The other three
  engines keep the plain read. `parked_request_test.go`'s
  `TestParkedRequest_ConcurrentConsumersHaveExactlyOneWinner` (and its `_RCSI` counterpart on SQL
  Server) holds the claim to the stronger guarantee that lock gives: one winner, no error and no
  rerun of any consumer's transaction body, while
  `TestParkedRequest_TwoOverlappingConsumersHaveExactlyOneWinner` shows on SQL Server that the
  second read waits before the first consumer deletes.
- **Index access path on session reads (#1071):** under SQL Server's default locking READ
  COMMITTED (`READ_COMMITTED_SNAPSHOT` off), unrelated users signing in at once exhausted all three
  attempts (190 of 200 sign-ins failed at 20 users × 10 rounds) because the sign-in inserts its new
  `user_sessions` and `user_session_clients` rows and then reads the user's sessions and any
  removed session's apps; on a small table SQL Server scanned past other users' uncommitted rows
  and formed deadlock cycles, and a bind of a second app to an existing session and the batch read
  of several sessions' apps met the same wait. The answer is an index access path, not a lock
  order: on SQL Server, the user-ID session read (`GetUserSessionsByUserID`), the session-ID app
  reads (`GetUserSessionClientsByUserSessionID`, `GetCommittedUserSessionClients` and
  `GetUserSessionClientsByUserSessionIDs`), and the association-ID batch read
  (`GetUserSessionsClientByIDs`, which shares the `IN`-list prefix) carry `WITH (FORCESEEK)` so
  each seeks its index (`idx_user_sessions_user_id` on `user_id`,
  `idx_user_session_clients_user_session_id_client_id` on `(user_session_id, client_id)`, or the
  `user_session_clients` primary key on `id`) instead of scanning past other users' uncommitted
  rows, while transaction isolation and the explicit row locks above still govern what it sees.
  Other reads of these tables, such as `GetUserSessionClientByID` and the per-app session list,
  remain unhinted, and the other three engines stay unchanged. `session_concurrent_reads_test.go`'s
  `TestSessionReads_DoNotWaitOnAnotherUsersUncommittedSignIn` holds one user's sign-in after its
  inserts on SQL Server and shows another user's same-device sign-in and a bind to another user's
  session each finish before a short deadline in one transaction attempt, and
  `GetUserSessionClientsByUserSessionIDs` returns the apps of distinct committed sessions before
  the deadline.
- **Lock order on one user's sign-ins:** the index access path above keeps different users apart,
  but one user's sign-ins still met: each wrote its session and then read all of the user's,
  waiting on the others' uncommitted rows, and the victims rejoined the cycle on retry (28 of 32
  sign-ins failed in bursts of 8, and 4 of 6 in bursts of 3). `startNewUserSession` takes the
  user's row before it writes, on every engine and whatever the sign-in proved, so one user's
  sign-ins take turns, in the `users` → `user_sessions` order credential changes use, and each
  counts the sessions committed before it against the cap. #301 had removed that lock as one that
  only prevented rare deadlocks. Reading the sessions before the insert instead, with no lock, is
  not enough: a sign-in replacing the browser's own session holds that row when it reads, and 12 of
  16 such sign-ins still failed. On SQL Server `AcquireUserRow` reads the row `WITH (UPDLOCK,
  ROWLOCK)` rather than updating it: issuing a code holds its session's row and then checks the
  code's foreign key on the user's, which an exclusive lock blocks, so a sign-in waiting to read
  that session deadlocked with it (8 of 48 console sign-ins failed in bursts of 8). An update lock
  lets the check through, as `FOR NO KEY UPDATE` does on PostgreSQL. On MySQL the check waits, so a
  sign-in replacing or removing the session a code is being issued for can still deadlock with the
  issuance; the retry resolves it, so MySQL's lock stays
  (`TestSignIn_ReplacingASessionBeingIssuedACode`). `session_concurrent_reads_test.go` also shows
  the second sign-in waiting before it writes (`TestSignIn_OneUsersConcurrentSignInsTakeTurns`) and
  a code issued to the same user while a sign-in waits for its session
  (`TestSignIn_DoesNotDeadlockWithACodeBeingIssuedToTheSameUser`), each in one transaction attempt.

SQLite's pool has one connection and cannot deadlock this way.

A commit failure other than a classified deadlock is never retried: the server may have committed
before the failure reached the caller. It carries `data.ErrCommitOutcomeUnknown`; the refresh
rotation endpoint answers 409 `ROTATION_OUTCOME_UNKNOWN`. Cancellation before the driver is asked
to commit rolls back without that tag. Cancellation while COMMIT is in flight carries it, even
when the driver returns the context's own error, as pgx and go-mssqldb do (#371).

## Multi-row writes and list saves

A request that writes more than one row validates the whole request first, bounds and duplicates
included, so a refusal writes nothing; then writes in one `RunInTransaction` whose body reads what
it needs on the transaction, returns each failure through `errs.Wrap` and writes no response, since
a deadlock victim's body is rerun; then answers, audit events after the commit. A save replacing a
whole list is the common case: a client's redirect URIs, sign-out redirect
URIs, account return URIs, web origins and introspection resources, user, group, client, role and resource permissions, a
user's and a client's groups, a user's, a group's and a client's roles, new-user default roles and
groups (`PUT /api/v1/admin/settings/new-user-defaults`, carrying both `expectedRoleIds` and
`expectedGroupIds` and comparing both under `AcquireManagePermissionRow` before checking target
existence), a legal document's apps, and a role's
visible clients (when `PUT /api/v1/admin/roles/{id}` supplies visibility settings; omitting all
four visibility fields — `visibleToAllClients`, `clientIds`, `expectedVisibleToAllClients` and
`expectedClientIds` — leaves the stored visibility untouched). Each requires the list as its caller
loaded it (`expectedRedirectURIs`, `expectedPostLogoutRedirectURIs`, `expectedAccountReturnURIs` and their siblings; absent or `null` is a 400, `[]` means an empty
list was loaded), reads the stored rows on the transaction, and answers 409 `CONCURRENT_UPDATE` with
nothing written when they differ from it as a set; otherwise, the set-based list saves apply
`replaceSet`'s plan, which deletes every row whose key is not wanted and every extra copy of one
that is, so a historical duplicate left by an earlier version or seeded directly is repaired by the
next save, while resource permissions (`handler_api_permissions.go`) build their own
create/update/delete plan from the stored rows by ID. A unique-key violation (`data.ErrUniqueViolation`) answers the same 409 through the one failure writer
`writeListSaveFailure`, kept as a defensive conflict mapping for locked list saves (on a role update,
`AcquireManagePermissionRow` and the target ceiling recheck run first, then `expectedRoleIdentifier`
is compared case-sensitively against the locked row, then `expectedDescription` is compared without
trimming against the locked row when replacing description — omitting both `description` and
`expectedDescription` leaves the stored description untouched — then each supplied token switch
(`includeInIdToken`/`expectedIncludeInIdToken` and
`includeInAccessToken`/`expectedIncludeInAccessToken`; omitting both halves of a switch leaves it
untouched) is compared against the locked row, then `expectedVisibleToAllClients`
and `expectedClientIds` are checked together against the locked row and its visible-client rows when
replacing visibility, and only after all supplied expectations pass does `GetRoleByRoleIdentifier`
run on the transaction before any mutation; a stale `expectedRoleIdentifier`,
`expectedDescription`, `expectedIncludeInIdToken`, `expectedIncludeInAccessToken`,
`expectedVisibleToAllClients` or `expectedClientIds` answers
`409 CONCURRENT_UPDATE` before any name-in-use refusal, while a fresh collision or `UpdateRole`'s
own unique-key race on `role_identifier` against `CreateRole` stays
`400 handler.role.identifier_in_use`, separate from any `roles_visible_clients` unique-key failure).
List saves guarded by the administrators' lock (user, group, client and role permissions, user and
client groups, user, group and client roles, new-user default roles and groups, role visible
clients, and a client's redirect URIs, sign-out redirect URIs, account return URIs, web origins and introspection
resources) take `AcquireManagePermissionRow` first, so concurrent saves serialize: an otherwise
permitted save whose expected set differs on reread after an earlier save commits returns
`409 CONCURRENT_UPDATE` with nothing written (a first save that left the stored set unchanged or
only repaired duplicates leaves the expected set current), as the data tier's `list_save_test.go`
shows for redirect URIs on MySQL, PostgreSQL and SQL Server (#1135 decision 2); a legal document's
apps serialize under `AcquireLegalDocumentRow`; and resource permissions serialize per resource
under `GetResourceByIDForUpdate` — preceded by `AcquireManagePermissionRow` on every attempt for
the `authserver` resource so the administrators'-lock-before-resource order holds on MySQL (where
`AcquireManagePermissionRow` locks `authserver:manage` exclusively and joins `authserver`
`FOR SHARE`), and taking `GetResourceByIDForUpdate` first without the administrators' lock on all
other resources so distinct resources remain independent (`HandleResourcePermissionsPut` uses its
pre-transaction lookup only to choose that lock order, verifies the locked resource before relying
on its identity or applying policy, never acquires `AcquireManagePermissionRow` after
`GetResourceByIDForUpdate`, compares the full `expectedPermissions` list including exact
descriptions against the locked rows, and checks built-in restrictions, permission ownership,
identifier availability and the administrative description ceiling on the locked state;
`resource_permissions_overlap_test.go`, #1202 decision 11). A row lock is for one row read, decided on and written
back with a security consequence, which today means #245's public/confidential switch
(`AcquireClientRow`), #710's change of a client's identifier (`AcquireClientRow`):
`SetClientIdentifier`, the column's one writer after creation, reads the identifier with
`GetClientByIDForUpdate` and writes only one that differs byte for byte, reporting whether it did,
so an unchanged identifier leaves the row and its `updated_at` alone, and the settings save decides
the identifier checks it owes against the row it read under it, and on that answer revokes the
client's grants in the same transaction, through `revocation.RevokeClientGrantsTx`; `UpdateClient`
leaves the column alone (`dont-update`), and `client_identifier_test.go` shows two renames meeting
on every engine and on SQL Server with READ_COMMITTED_SNAPSHOT on (`rcsi_test.go`'s fixture). The
initial password grant reads the user with `GetUserByIDForUpdate` (matching `IssueAuthCode`'s
users-before-clients lock order, so it and `otpcredential.Establish` serialize on the user's row;
`otpcredential.Establish` routes through `revocation.RevokePasswordGrantsTx` (which runs in
`data.RunInTransactionRetryingConflict` and revokes the user's password-grant grants across clients
in the same transaction, #949 decisions 5 and 8, #1109 decision 7,
`password_grant_otp_ordering_test.go`) and then reads the client with `GetClientByIDForUpdate`, a
locking read that writes nothing, before it inserts its first refresh token, so it and a rename
serialize on the row (`password_grant_rename_ordering_test.go`). Authorization-code redemption
(`IssueAuthorizationCodeGrant`) keeps `MarkCodeAsUsed` committed separately, then opens
`RunInTransaction`, reads the user with `GetUserByIDForUpdate` (checking enabled state before
`auth_state_generation` against the code's snapshot), and keeps that user row lock through
inserting the first refresh token (and any session-bound `user_sessions` lookup), matching account
revocation's `users` → `user_sessions` → `refresh_tokens` lock order so an in-flight exchange and
a concurrent credential change or disable serialize without deadlocking
(`auth_code_revocation_test.go` shows both orders on every engine and overlapping waits on MySQL,
PostgreSQL and SQL Server, #1220). Code issuance reads its client's row again with
`GetClientByIDForShare` before inserting the code, a shared lock that a rename or a deletion waits
for and that waits for theirs, and refuses when the identifier is no longer the one it looked up
(`code_issuance_rename_ordering_test.go`); on MySQL, PostgreSQL and SQL Server two issuances' reads
of one client's row do not wait for each other, and on SQLite the read is plain, its one connection
running one transaction at a time. A client's deletion (`DeleteClient`) takes no row ahead of its
statements (#301), and reads the identifier it records in `deleted_clients` with
`GetClientByIDForUpdate` just before its DELETE, which takes that row anyway: a rename committed
meanwhile is waited for, and the deletion records the identifier the row held when it was deleted,
not one it gave up. Holding the row, it sweeps the client's refresh tokens again, since an initial
password grant it waited for has committed a token its first sweep could not see
(`deleted_client_test.go` shows both orders against a rename, and
`password_grant_rename_ordering_test.go`'s `TestDeleteClientOrdering_AgainstInitialPasswordGrant`
both orders against a password grant, on MySQL, PostgreSQL and SQL Server, and again with
READ_COMMITTED_SNAPSHOT on),
#139's issuance (`AcquireUserSessionRow`), #131's refresh rotation
(`AcquireUserRow`), #542's session writes (`AcquireUserSessionRow`, including #1172 decision 7's
in-transaction `PromoteUserSessionLevel2Generation` inside `BindUserSession` so proof, client
association and `otp_config_generation` commit or roll back atomically under the locked session row,
with a same-transaction existence check on MySQL when an idempotent promotion reports zero changed
rows) and level-2 evidence rechecks (`AcquireUserRow`), #407's settings section saves (`AcquireSettingsRow`), each of which reads
the settings row again under it and writes its own section onto what it read, through
`apihandlers.saveSettingsSection`, so a save of another section committed meanwhile is not written
back over (#428), #810's change of default brand and brand deletion (`AcquireSettingsRow`), which
read the settings row's `default_brand_id` under it: `MakeBrandDefault` then reads the brand and
writes the pointer, and `DeleteBrand` refuses the brand the pointer names, so a deletion racing a
change of default never leaves the pointer on a deleted brand, and the data tier's `brand_test.go`
shows each order on every engine; `UpdateSettings`, which the section saves write through, leaves
the pointer alone (`dont-update`), #812's client brand (`AcquireSettingsRow`): `HandleClientBrandPut`
takes `AcquireManagePermissionRow`, `AcquireSettingsRow` (settings row 1), and
`GetClientByIDForUpdate` before any ordinary read — keeping settings ahead of clients, leaving
MySQL's snapshot unfixed across the wait, returning `404 NOT_FOUND` if the client disappeared, and
leaving `clients.updated_at` untouched on an unchanged assignment — and re-checks the client target
ceiling for callers below `authserver:manage` before calling `SetClientBrand` (#1135 decision 12).
`SetClientBrand` reacquires (or directly acquires) the settings lock, reads the brand under it and
writes `clients.brand_id`, and `DeleteBrand` puts the brand's clients back on the default under it
before deleting, answering how many it moved, so an assignment racing a deletion is either moved and
counted or refused as a brand that does not exist, which `client_brand_test.go` shows in each order
on every engine (including the Admin API handler racing a deletion and repeated handler assignments
leaving `updated_at` unchanged); `UpdateClient` leaves the column alone (`dont-update`), #946's brand content update (`GetBrandByIDForUpdate`): `HandleBrandUpdatePut`
takes the brand's row in its transaction and, for a token without `authserver:manage`, compares
the normalized footer links, support contact and custom CSS against that locked row before
`UpdateBrand`, rolling back with nothing saved when an administrator changed them meanwhile
(`brand_locking_read_test.go` shows the locking read on every engine), #1202's resource settings
update (`GetResourceByIDForUpdate`): `HandleResourceUpdatePut` takes `GetResourceByIDForUpdate` as
the first statement of every transaction attempt without touching the administrators' lock or any
permission row (leaving MySQL's snapshot unfixed across the wait and returning `404 NOT_FOUND`
without audit if the resource disappeared), refuses a system-level identifier rename on the locked
row before comparing `expectedSettings` (`resourceIdentifier` and `description`) byte-for-byte
against it (answering `409 CONCURRENT_UPDATE` without leaking current values or writing anything on
mismatch), then checks resource and client identifier collisions on the transaction before
`UpdateResource` (mapping `data.ErrUniqueViolation` to `400 handler.resource.identifier_in_use`)
and rebuilds the update onto the freshly locked row on every retry
(`resource_settings_overlap_test.go` shows the locking read and overlapping saves on every engine,
including SQL Server with READ_COMMITTED_SNAPSHOT on; `HandleResourcePermissionsPut` shares
`GetResourceByIDForUpdate` — preceded by `AcquireManagePermissionRow` on `authserver` — so
permission saves serialize per resource and with Resource Settings without deadlock, as
`resource_permissions_overlap_test.go` shows across engines, including MySQL overlap with a group
settings update holding `AcquireManagePermissionRow`, #1202 decision 11), and #622's legal document lifecycle writes
(`AcquireLegalDocumentRow`): a draft
save, publish, retire, restore, delete and a change of apps each read the document again under its
row and decide on that, so a publish clears only the draft it froze, a save cannot rename a document
published meanwhile or undo a retirement, and the data tier's `legal_document_lifecycle_test.go`
shows each order on every engine. One list save also locks the client row for that reason: every
save of a client's introspection resources takes `AcquireManagePermissionRow` first and locks and
reads the client with `GetClientByIDForUpdate` before any ordinary read, re-checks the client
target ceiling ahead of reading the list for callers below `authserver:manage`, refuses an addition
when the locked row is public (because making a client public takes that row first and clears the
list in the same transaction), and calls `AcquireClientRow` under that lock only when inserting
resources so `clients.updated_at` moves only on additions (#676, #1135 decision 13).

**Client section saves under the client row lock (#1157).** All four client section saves —
general settings (`HandleClientUpdatePut`), OAuth2 flows (`HandleClientOAuth2FlowsPut`), tokens
(`HandleClientTokensPut`) via `saveClientNotOwningAuthenticationMode`, and authentication
(`HandleClientAuthenticationPut`) via `saveClientAuthentication` — persist through `UpdateClient`
without overwriting concurrent edits committed in other sections:

- **Lock order:** Under `RunInTransaction` (or `revocation.RevokeClientGrantsTx` for general
  settings and public authentication saves), general settings and tokens take
  `AcquireManagePermissionRow` first and `AcquireClientRow` second on every attempt for every caller
  (including `authserver:manage`), returning `404 NOT_FOUND` without audit if the client
  disappeared, while callers below `authserver:manage` re-check `checkClientTargetCeilingTx` ahead
  of any `defaultAcrLevel` check, identifier checks or writes and `authserver:manage` skips
  target-policy reads (#1135 decisions 2, 3 and 5). OAuth2 flows and authentication for callers
  below `authserver:manage` take `AcquireManagePermissionRow` before `AcquireClientRow`. General
  settings, OAuth2 flows, tokens and confidential authentication acquire `AcquireClientRow` before
  any ordinary transaction read so MySQL snapshots stay unfixed until the row is held, then load the
  locked row with `GetClientByID` and run any required in-transaction ceiling check
  (`checkClientTargetCeilingTx` for general settings, tokens and OAuth2 flows;
  `checkClientCredentialsCeilingTx` for confidential authentication). Public authentication for
  callers below `authserver:manage` takes `AcquireManagePermissionRow` then `AcquireClientRow`,
  reads the locked row and runs `checkClientTargetCeilingTx` before `SetClientPublic`; every public
  authentication save then runs `SetClientPublic` (which acquires the client row before any ordinary
  read and classifies the confidential-to-public transition, clearing `remember_consent` and
  `token_endpoint_auth_method` only on an actual transition) and
  `DeleteClientIntrospectionResourcesByClientID`, and reads the locked row with `GetClientByID`
  after `SetClientPublic` and before `UpdateClient`.
- **Per-attempt build and field ownership:** Each attempt clones the locked row and applies only
  the section's immutable validated inputs (`clientSettingsSave` for identifier, description,
  website/privacy/terms URLs, display name, enabled, consent required, optional Remember consent,
  four display switches, applicable `defaultAcrLevel` and optional `allowRememberedBrowser` and `disabledSignInMethods`, where
  omitted or `null` preserves the locked row's choice; `clientOAuth2FlowsSave` for authorization
  code, client credentials and nullable PKCE, implicit and ROPC overrides; `clientTokensSave` for
  token lifetime, offline idle/max lifetimes and both claim-inclusion settings;
  `clientAuthenticationSave` for public/confidential mode and newly encrypted secret, or clearing
  the secret when public), then applies `ApplyPublicClientInvariants()` against the resulting mode
  before `UpdateClient`. Secrets come only from the locked row (on non-authentication saves) or the
  newly encrypted input (on confidential authentication saves), are cleared on public saves
  (including already-public saves), and stay out of the reply. Unowned columns — including
  `dont-update` columns such as `brand_id`, `dpop_bound_access_tokens`, back-channel logout
  settings, `token_endpoint_auth_method`, `administrative_scopes_allowed` and
  `trusted_first_party` — come from the locked row and are returned in the
  response. Main general-settings saves (`PUT /api/v1/admin/clients/{id}`) compare all 18
  `expectedSettings` fields (including `isPublic` and `authorizationCodeEnabled`) by value, preserving
  exact strings and method order,
  against the locked row after the target ceiling and locked `defaultAcrLevel` applicability checks
  and before identifier checks, rename grant revocation, or writes, answering `409 CONCURRENT_UPDATE`
  without leaking current values on mismatch (#1202 decision 6). Two concurrent saves to the OAuth2
  flows, token settings, or authentication sections remain last-writer-wins.
- **Section checks and narrow writes:** On general settings, a submitted nonblank `defaultAcrLevel`
  is rechecked against the locked row's `AuthorizationCodeEnabled` before `expectedSettings`
  comparison, identifier checks or writes and rolls back with
  `400 handler.client.default_acr_not_applicable` when off (an omitted or whitespace-only level keeps
  the locked row's level). Next, `expectedSettings` is compared byte-for-byte against the locked row
  and rolls back with `409 CONCURRENT_UPDATE` on any mismatch before identifier checks, rename grant
  revocation, or writes (#1202 decision 6). Identifier checks, `SetClientIdentifier`
  (which alone decides whether to revoke grants in the same transaction) and
  `SetClientRememberConsent` (decided against the locked mode and the expected mode) run
  before `UpdateClient`. On confidential authentication, `SetClientRememberConsent(..., true)` runs
  under the lock before `UpdateClient`; on public authentication, `SetClientPublic` (which alone
  decides whether to revoke grants in the same transaction) and
  `DeleteClientIntrospectionResourcesByClientID` run before reading the locked row and calling
  `UpdateClient`. In every case `UpdateClient` is the final write setting `updated_at`, so
  `updatedAt` in the reply carries the timestamp supplied to that final write (with storage
  subject to database precision).
- **Retry isolation:** Deadlock and unique-violation retries rebuild from immutable section inputs
  onto each attempt's freshly locked row and publish the committed client, rename or
  public-transition flag and revocation outcome only on completion, so an aborted attempt leaks no
  fields, forced public invariants, timestamps or revocation audits into a retry.
  `client_section_overlap_test.go` proves deterministic cross-section overlap across all four
  sections and the locked ACR refusal on all four engines, beside `client_test.go`'s
  `TestAcquireClientRow_MakesALaterReadSeeAConcurrentCommit`.

**Remembered-browser policy saves and atomic entry effects (#1168, #1169, #1170).**
`HandleSettingsRememberBrowserPut` persists `remember_browser_enabled` and
`remember_browser_lifetime_days` through `apihandlers.saveSettingsSectionInTx`, taking
`AcquireSettingsRow` before reading and updating the row so concurrent saves of other sections
survive, running `rememberedbrowser.ApplyPolicyTransitionTx` in that same database transaction so
policy writes and remembered-browser storage effects commit or roll back together (with no
after-commit revocation window), resetting captured transition state on every deadlock retry, and
emitting `updated_remember_browser_settings` once after commit with the committed attempt's locked
`old` and `new` values plus, via `rememberedbrowser.LogPolicyTransition`, one global
`remembered_browser_forgotten` (`policy_disabled`) or `remembered_browser_expiry_shortened`
(`policy_shortened`) summary (with no `user_id`) only when the committed attempt actually deleted
rows or capped deadlines:

- Switching `remember_browser_enabled` off physically deletes all `remembered_browsers` rows
  (leaving `user_sessions` untouched) so a later re-enable cannot revive them.
- Shortening `remember_browser_lifetime_days` while enabled permanently caps every surviving entry's
  deadline to the lesser of its existing deadline and its original creation time plus the new
  lifetime in elapsed 24-hour days.
- Increasing `remember_browser_lifetime_days`, re-enabling, or saving while already disabled issues
  no write to `remembered_browsers` and never extends or revives an entry.
- A client-level `allow_remembered_browser` change on `HandleClientUpdatePut` (under
  `AcquireManagePermissionRow` then `AcquireClientRow`) affects only that client's eligibility.

## Sign-in names and email collection

Migration 000116 stores absent names as SQL NULL and uniquely indexes the lowercase
`username_key`. SQL Server filters both unique indexes to non-NULL keys. All writers of
`username` must write its key in the same statement. Read absent names into empty strings
at the record boundary and preserve NULL-aware comparisons in pending email writes.

Before crossing 000116, `datafactory.MigrationPreflight` checks every nonempty username
for shape, case collisions and disagreement with the engine's lowercase result on the
locked migration connection. A downgrade requires email sign-in, required collection
and addresses on every account, including disabled ones. Both checks precede dirty markers.

Identifier changes and enablement take the administrators' lock when applicable, then
the existing user for update and settings for share. Creation and pending registrations
check the current settings before inserting. A policy switch locks the actor when present,
takes settings exclusively, checks current counts and then locks the console client if
needed. Expire lapsed addresses before opening that transaction. Never clear a live address
to make a switch succeed. Recheck required names on enablement, since disabled accounts
can lack a name. The permanent subject stays intact.

## Deployment sign-in methods

Migration `000114` adds non-null unbounded text columns `sign_in_methods_level_1` and
`sign_in_methods_level_2` on `settings` across SQLite (`TEXT`), MySQL (`longtext` with expression
default), PostgreSQL (`TEXT`) and SQL Server (`NVARCHAR(MAX)` with the case- and accent-sensitive
UTF-8 collation and named default constraints), backfilling existing rows and seeding fresh
installations with `["pwd"]` and `["otp"]` (#1110 decision 2). Its `.down.sql` drops only those two
columns. Both columns carry raw JSON text on `record.Settings` and are persisted through whole-row
`CreateSettings`, `CreateInitialSettings` and `UpdateSettings` without `dont-update`, so unrelated
settings-section saves under `AcquireSettingsRow` preserve both columns byte for byte and reads
never rewrite stored text. All consumers parse stored values through `signinmethods.Registry.ParsePolicy`
/ `ResolvePolicy`, which retains the first legal occurrence in order, treats malformed, `null`,
wrongly shaped or non-string-bearing data as an empty affected list, logs bounded Warn attributes
(`level` and closed `reason`) without raw values, keeps configured-but-unavailable choices visible
while excluding them from `Usable`, and reports `invalid_stored_methods` and `no_usable_method`
diagnostics.

Migration `000115` adds `clients.disabled_sign_in_methods`, a non-null JSON array stored as
text. Existing and new clients start with `[]`. The client settings save owns this list.
The `expectedSettings` baseline includes the ordered IDs, so a stale edit cannot silently
restore an exclusion. When an older caller omits both lists, the server compares an empty
list against the locked row. Stored exclusions cause a conflict. Replacing the list always
requires an explicit baseline, even for an empty list. Saves changing exclusions take the administrators' lock, the acting
user's row for a user-bound console-client change, the settings row for share and then the
client row. They check both levels and the mandatory setup route under those locks.
The exclusive settings lock serializes deployment replacements against those saves. A
deployment replacement checks all clients and reports the first blocked client by ID and level.
Both paths check the saving administrator's ability to return through the console under its
narrowed policy. `recover --reset-sign-in-methods` also clears the built-in console client's
exclusions in the same transaction, leaving other clients unchanged (#1111).

**Recovery reset and shared change auditing (#1110 decisions 7 and 14, #1277).** `recovery.Run`
accepts `ResetSignInMethods` (`recover --reset-sign-in-methods`) alone, beside `--disable-turnstile`
or `--register-admin-console-uris`, or beside named-user actions in the same transaction. Turnstile
and sign-in-method recovery share one `AcquireSettingsRow` lock, one fresh `GetSettingsByID` read
and at most one `UpdateSettings` write, preserving every unrelated settings column and leaving
users, sessions, remembered browsers and tokens untouched when neither `--email` nor `--username`
is given. When
`RegisterAdminConsoleURIs` is set, `Run` takes `AcquireManagePermissionRow` alongside `GrantManage`
(before `AcquireSettingsRow`), and `runWithoutUser` takes `AcquireManagePermissionRow` first before
`applySettingsRecovery`, keeping the documented lock order (`AcquireManagePermissionRow` ->
`AcquireSettingsRow`) and leaving MySQL's snapshot unfixed across the wait; `registerAdminConsoleURIs`
adds any missing callback redirect URI, post-logout redirect URI, and Account return URI for
`admin-console-client` under that caller-held lock. Startup seeding
(`recovery.EnsureAdminConsoleAccountReturnURI`) likewise runs in its own `RunInTransaction`, taking
`AcquireManagePermissionRow` first before reading the client and Account return URIs on `tx`,
validating the candidate with `urlmatch.RedirectURIListAccountReturn`, and auditing
`EventUpdatedAccountReturnURIs` after commit. Change detection (`signinmethods.Registry.DetectPolicyChange`) compares locked `Configured` lists against
the target `LevelPolicy` and marks repairs whenever `InvalidLevels` is non-empty, counting
additions, removals (including unavailable configured choices), reorders and repairs while
ignoring pure JSON formatting differences. On a committed change only (resetting captured state on
deadlock retries and emitting nothing on true no-ops, refusals or rollbacks), both recovery and
the Admin API emit `updated_sign_in_methods_settings` through `signinmethods.LogPolicyChange` with
`old` and `new` (`level1` and `level2` arrays, plus `old.invalid_levels` only on repairs),
`actor_source` (`administrator`, `client` or `recovery_command`), and `logged_in_user` or
`command` (`goiabada-authserver recover`) without `user_id` or raw stored text.

**Admin API replacement locking (`HandleSettingsSignInMethodsPut`, #1110 decision 4).** `PUT
/api/v1/admin/settings/sign-in-methods` runs inside the shared retryable settings section save
(`saveSettingsSectionWithTxHooks`). For a verified client-credentials grant it acquires
`AcquireSettingsRow`, reloads `GetSettingsByID`, validates `ValidatePolicy` against the locked row,
and writes only `sign_in_methods_level_1` and `sign_in_methods_level_2`. For a user-bound token it
acquires locks in strict order on every attempt before relying on snapshots: acting user
(`GetUserByIDForUpdate`), settings (`AcquireSettingsRow` + `GetSettingsByID`), and the built-in
`admin-console-client` (`GetClientByIDForPolicyShare`, revalidating `client_identifier` on every
attempt). Identity revalidation, `ValidatePolicy`, `ValidateAdminSignInAccess`, and
`DetectPolicyChange` all evaluate fresh locked rows on every deadlock retry, emitting
`updated_sign_in_methods_settings` after commit only for the committing attempt when a change,
reorder or repair occurred.

## Stored secrets and the re-encryption sweep

Every stored secret is ciphertext under the data key: the columns in `commondb`'s
`aesProtectedColumns` and `key_pairs.private_key_pem`. A new encrypted column joins that list, or
the sweep never moves it. `ReencryptStoredSecrets` moves them to the current key while auth servers
serve (#492 decisions 4 to 6). It reads each column in batches of 100 rows after the last id read,
with no transaction across a table, and writes each value with an `UPDATE` that names the bytes it
read, so a value a server replaced or cleared meanwhile is left as the server wrote it. SQL Server's
`UPDATE` also compares `DATALENGTH`, since its binary comparison ignores trailing zero bytes. A
write that misses reads the row again and decides on what it now holds. Each write is a transaction
of its own, through `runInTransactionSettlingWhateverTheStop`, which shares `RunInTransaction`'s
deadlock reruns and `data.ErrCommitOutcomeUnknown`: the `UPDATE` runs under the run's context, so a
stop ends its lock wait, and is rolled back when it fails, since a driver can answer a cancellation
after the statement took effect; one that succeeded is begun and committed under a context the stop
does not reach. The run's count, and its audit
event, are then what the database holds. A value neither key opens is handed to the caller as the
sweep reaches it, never collected. The signing keys go last, and the current one last of all. The
legacy `settings.aes_encryption_key` column is not a stored secret and stays off
`aesProtectedColumns`: the sweep leaves it as it is, which the data tier's
`TestReencryptStoredSecrets_LeavesSettingsAESEncryptionKeyAlone` holds (#897).

That is correct only while every server write keeps one rule: **a stored secret is written only as
ciphertext just sealed by the data cipher, or as read under that row's lock in the same
transaction.** Bytes read without the lock, at the start of a request or before a dial or a call to
another service, are never written back. Re-read them under the lock, as the client saves do after
`AcquireClientRow`, or open them and seal them again, as the email and Turnstile settings saves do
for a kept credential (`sealKeptSecretAgain`). A kept credential neither key opens cannot be sealed
again, so those saves decide under the lock (`keptUnreadableSecret`): the row still holding the
bytes read keeps them, and other bytes are kept only when the row names this save's host or site
key; otherwise the save is refused, never writing the stale bytes over them. A write conditional on stored ciphertext misses when
the sweep sealed the value again in between. `TryVerifyUserEmail` is the one such write: the email
verification handler re-reads the row after a miss and writes once more when its pending code
opens to the code it compared. The data tier's `reencrypt_stored_secrets_test.go` runs the sweep
against each of these writers, in each order, on every engine.

## Brand assets

A brand asset's row (`brand_assets`) never changes after its upload, and nothing but the cleanup
worker's sweep deletes one (#813 decision 2). A brand names an asset in each of its six slots by a
nullable foreign key with no cascade, so replacing, emptying or deleting a brand only leaves the
asset unattached; `DeleteUnattachedBrandAssets` then deletes, in one statement on the claimed run,
every asset no slot names that is older than a day. No lock orders the sweep and a brand write. A
Save attaching an old unattached asset while the sweep runs makes the slot's foreign key refuse the
sweep's delete, which fails that run's step and is logged; the next run deletes the rest. A brand
write checks its slots' assets before it writes, so a sweep deleting one in between fails the write
on the same foreign key. The handler then reads the slots' assets again and answers the slot whose
asset is gone with that slot's refusal; a write that fails while every asset is still stored stays a
500. Reading a brand for a page reads
its assets with `GetBrandAssetsByIDs`, which leaves out the bytes; only the public asset route reads
them, with `GetBrandAssetByID`.

## A brand's footer links and contact

A brand's footer links are one `footer_links` text column holding the whole list as JSON
(`record.BrandFooterLinks`, `[]` for none), not a table (#814 decision 8): at most three, always
read and written whole with their brand and in order, and never looked up by a URL or a label, so
the footer is written in the brand's own `UPDATE` (after `GetBrandByIDForUpdate` on a PUT, which
holds the row for #946's reserved-field comparison), a page's brand read adds no query, and a
brand's deletion or a new built-in language needs nothing more. The engine cannot check the text, so every value is
validated before it is written (`apihandlers.validateBrandFooter`), and a read holds the stored text
to `record.ParseBrandFooterLinks`: a value that does not parse, or a link with no URL or no label,
reads as no links and is logged at Warn, and the page is still drawn. The support contact is three
plain columns, `support_email`, `support_url` and `support_phone`, `''` when unset. A list matched
item by item, as redirect URIs are on every sign-in, takes its own table and a list save instead.

## A brand's custom palette

A brand on the theme `custom` holds its palette in one nullable `palette` text column, as JSON
(`record.BrandPalette`): its mode, `basic` or `advanced`, and the 23 colors of each of the two
modes, `NULL` for a brand on a built-in theme (#815 decision 3). It is stored whole for the footer
links' reasons: read and written with its brand, never looked up by a color, so a page's brand read
stays one row. Both modes' 23 colors are stored whatever the mode, a basic palette's other 19 as
`palette.Derive` worked them out at the save, so what a page draws and what a warning describes is
what the row holds, and a later change to the derivation reaches a brand only when it is saved
again (decision 1). The engine cannot check the text, so `CreateBrand` and `UpdateBrand` refuse a
palette that is not exactly the 23 tokens of each mode, each `#rrggbb`, and a read holds the stored
text to the same shape: a value that does not parse reads as no palette and is logged at Warn, and
the brand is then drawn as one with an unknown theme. A palette is held to its shape, never to its
contrast: a failing pair never stops a write.

## A brand's custom CSS

A brand's custom CSS is one `custom_css` text column, `''` for none (#816 decision 4), read and
written whole with its brand for the footer links' reasons. It is unbounded on every engine: the
admin API bounds it to 65,536 bytes. The rules it is held to are the admin API's alone
(`apihandlers.validateBrandCustomCSS`, which runs `customcss.Check`): the data layer stores and
reads the text as given and checks nothing, so a value written to the row by hand reaches the
brand's full stylesheet unchecked.

## Email template edits

An administrator's edit of one email in one language is one row of `email_templates`, unique on
`email_template` and `language` (#818 decision 7). Each of `subject`, `button_label` and `body` is
`NULL` for a field left as the built-in text, and a row holds at least one of them:
`SaveEmailTemplate` refuses an edit with none, whose row the caller deletes with
`DeleteEmailTemplate` instead, which answers whether there was one. Nothing about an edit's validity
is stored. The save is one insert-or-replace statement per engine (`ON CONFLICT` on SQLite and
PostgreSQL, `ON DUPLICATE KEY UPDATE` on MySQL, `MERGE` under `HOLDLOCK` on SQL Server), so two
saves of one email and language leave the last one's edit and neither is refused as a second row;
the data tier's `email_template_test.go` shows two overlapping first saves on every engine. Two
first saves can deadlock each other on MySQL and SQL Server, so the caller saves inside
`RunInTransaction`. The record mapping test reads the statement through its `upsert` hook. The data
layer stores any email and language it is given, refusing only an empty one, one ending in a space
and one that is not ASCII, which the engines' `=` would fold onto another row; holding them to the
built-in emails and the built-in languages is the caller's.

## Legal document versions

A published legal document version (`legal_document_versions`) never changes after it is inserted
(`CreateLegalDocumentVersion`): there is no update statement (#622 decision 1). Its `markdown`
column is unbounded on every engine (the admin API bounds it to 100,000 UTF-16 code units), so
only `GetLegalDocumentVersion` (one version by document id and version number) selects and scans
it (#747 decisions 2 and 3). The three list reads — `GetLegalDocumentVersionsByLegalDocumentID`
(oldest first), `GetCurrentLegalDocumentVersionsByLegalDocumentIDs` and
`GetLegalDocumentVersionsByIDs` — omit `markdown` and return `record.LegalDocumentVersion` with
`Markdown` left empty; `TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine` holds those
three reads to omitting `markdown` on every engine. The two readers that show a version's
Markdown — the public legal document page (`HandleLegalDocumentGet`) and the admin API's
single-version endpoint (`HandleLegalDocumentVersionGet`) — load it through
`GetLegalDocumentVersion` one version at a time. A document's unpublished draft
(`legal_documents.draft_markdown`) is still read with `record.LegalDocument`, because
`UpdateLegalDocument` writes `draft_markdown` back from the record.

## Remembered browsers

Remembered-browser sign-in opt-in, skip, and reuse, along with management APIs, console management
UI, policy transitions, personal-data downloads, and user-wide revocation purges, are all active
over HTTPS (#1169 decisions 1, 3 and 7, #1170, #1173 decision 1). Migration
`000111` adds `remembered_browsers` and the nullable `user_sessions.remembered_browser_management_id`
column on all four engines with a paired `.down.sql` that removes only the table and column while
preserving existing `user_sessions` rows. Version `000110` holds #1168's policy migration: never
deploy `000111` without `000110`, because a database already at `000111` skips an earlier migration
added afterwards.

- **Table shape and cascade:** `remembered_browsers` holds a numeric primary key (`id`), an owning
  `user_id` foreign key with `ON DELETE CASCADE`, a globally unique `secret_hash` (64 lowercase
  ASCII hex characters, the SHA-256 of the canonical cookie secret text; `idx_remembered_browsers_secret_hash`),
  a separate globally unique `management_id` (32 lowercase ASCII hex characters encoding 16 random
  bytes; `idx_remembered_browsers_management_id`), bounded display labels `browser_name` (256 bytes)
  and `browser_os` (64 bytes) matching `useragent.Labels`, UTC microsecond `created_at`, nullable
  `last_used_at` and `expires_at`, and both user generation snapshots (`auth_state_generation`,
  `otp_config_generation`). `idx_remembered_browsers_user_id_created_at_id` indexes
  `(user_id, created_at, id)` and `idx_remembered_browsers_expires_at` indexes `expires_at`. No raw
  user agent, device ID, fingerprint, or IP address is stored. Because `secret_hash` is a SHA-256
  digest rather than AES ciphertext, it stays off `aesProtectedColumns`.
- **Private digest storage and safe reads:** `record.RememberedBrowserSecretHash` keeps digest bytes
  unexported, redacts to `[redacted]` across formatting and `slog`, refuses text/JSON/gob
  marshaling, and implements `driver.Valuer` for SQL binding. `record.RememberedBrowser` omits
  `secret_hash`, and every read (`GetRememberedBrowserByID`, `GetRememberedBrowserByManagementID`,
  `GetRememberedBrowserBySecretHash`, `GetRememberedBrowserBySecretHashForUpdate`,
  `GetRememberedBrowsersByUserID`, `GetRememberedBrowsersByUserIDForUpdate`) selects only the ten
  safe columns (`TestRecordMapping_EveryRecordMatchesItsTagsOnEveryEngine` holds all four engines
  to this).
  Owner list reads order rows newest creation first, then highest numeric key on ties
  (`ORDER BY created_at DESC, id DESC`), matching `idx_remembered_browsers_user_id_created_at_id`.
  Noncanonical `management_id` lookups return `(nil, nil)` before touching the database; SQL Server
  also checks `DATALENGTH` on `management_id` and `secret_hash` lookups to defeat trailing-space
  padding.
- **Lock order and shared policy reads:** Participating remembered-browser operations take only the
  locks they need in one order (#1169 decisions 7 and 10): existing administrator permission lock
  when applicable (`AcquireManagePermissionRow` for Admin writes, or
  `AcquireManagePermissionRowForShare` for self-service Account forget writes) → involved users in
  ascending ID order
  (`GetUserByIDForUpdate`, even when no level-2 evidence is carried) → settings
  (`GetSettingsByIDForShare`) → client (`GetClientByIDForPolicyShare`) → exact entry or owner set
  (`GetRememberedBrowserBySecretHashForUpdate`, `GetRememberedBrowsersByUserIDForUpdate`, or
  delete) → replaced or reused session (`AcquireUserSessionRow`). `rememberedbrowser.AcquireLocksTx`
  performs the users → settings → client acquisition inside the caller's transaction, deduplicating
  and sorting user IDs ascending and rechecking any claimed `Level2Evidence` against the locked user row
  before taking settings or client locks; when `SettingsID > 0` and `Level2Evidence.Claimed` is true,
  it also re-resolves the active sign-in policy from the locked settings row (`ResolveUsablePolicy`)
  and rechecks `Level2Evidence.StandsForWithPolicy` before taking the client lock (returning
  `signinmethods.ErrUnusablePolicy` or `signinmethods.ErrLevel2EvidenceStale` on policy drift, #1110
  decision 1). Sign-in callers (`usersession` opt-in/skip/reuse binds and marked optional code
  issuance) likewise re-resolve `locks.Settings` for usability and fresh level-1 proof acceptance
  (`ErrFreshProofDisallowed`) while management forget APIs pass `Level2Evidence.Claimed == false`
  so forgetting entries stays available during policy repair. Both `GetSettingsByIDForShare` and
  `GetClientByIDForPolicyShare` take transaction-held non-mutating shared locks (`FOR SHARE` on
  MySQL and PostgreSQL, `WITH (REPEATABLEREAD, ROWLOCK)` on SQL Server, plain read on SQLite):
  concurrent shared readers do not wait for each other, `settings.updated_at` and
  `clients.updated_at` stay unchanged, exclusive writers (`AcquireSettingsRow`/`UpdateSettings`,
  `AcquireClientRow`/`UpdateClient`, `SetClientIdentifier`, `DeleteClient`) block through commit
  even under SQL Server `READ_COMMITTED_SNAPSHOT`, and MySQL's `REPEATABLE READ` snapshot stays
  unfixed across waits so later reads see commits made during the wait
  (`remembered_browser_locks_test.go`). Ordinary authorization code issuance keeps
  `GetClientByIDForShare` (`FOR KEY SHARE` on PostgreSQL) so it does not wait behind non-key client
  saves. Policy saves take the exclusive settings lock (`AcquireSettingsRow`) and modify
  `remembered_browsers` without taking user locks.
- **Opt-in confirmation, #1172 dual-owner locking, and level-2 recheck before mutation:** Before
  opening a participating opt-in transaction, `rememberedbrowser.DiscoverPredecessorHint` reads any
  presented cookie digest outside locks only as a hint. At the start of each transaction attempt in
  #1172 (before ordinary reads or session locks), the caller passes `hint.LockUserIDs(userID)` and
  its `Level2Evidence` to `AcquireLocksTx`, locking both owners in ascending ID order when replacing
  across accounts and failing with `signinmethods.ErrLevel2EvidenceStale` before locking settings,
  client, entries, or sessions if the signing-in user's level-2 credential was removed or replaced. Next,
  still before any replaced or reused session lock (`AcquireUserSessionRow`), the caller invokes
  `rememberedbrowser.AcquireOptInEntriesTx`, which locks any recognized predecessor row via
  `GetRememberedBrowserBySecretHashForUpdate` (`FOR UPDATE` on MySQL and PostgreSQL,
  `WITH (UPDLOCK, ROWLOCK)` plus `DATALENGTH` on SQL Server, plain `SELECT` on SQLite) and the new
  owner's rows via `GetRememberedBrowsersByUserIDForUpdate` so a waiting transaction sees concurrent
  forgets, rotations, and shortened expiries even on MySQL `REPEATABLE READ` and SQL Server
  `READ_COMMITTED_SNAPSHOT`. Only after all waits pass (including any `AcquireUserSessionRow` wait)
  does the caller sample time once and call `rememberedbrowser.ConfirmOptInTx` in the same
  transaction as its session write. `ConfirmOptInTx` requires `locks.Settings` and `locks.Client`,
  derives the current policy and client permission from those locked rows (with request-level policy
  and client flags acting only as further restrictions), revalidates password proof freshness
  against `ceremony.Level1ProofMaxAge` and the locked predecessor, calculates stale pruning, cap
  eviction (`created_at ASC, id ASC`, never `last_used_at`, leaving at most
  `MaxActiveEntriesPerUser` (10) active rows), and deadlines against that post-wait instant before
  making any database mutation, declining with zero deletes and zero inserts if the predecessor
  disappeared, changed identity, or expired during a wait, and otherwise rotating, pruning,
  evicting, and inserting atomically with the caller's session write (`remembered_browser_optin_test.go`).
  `usersession.Manager.StartNewUserSessionWithOptIn` and `BindUserSessionWithOptIn` implement this
  composition in `internal/usersession/remember_browser_optin.go`, acquiring `AcquireLocksTx` →
  `AcquireOptInEntriesTx` → `AcquireUserSessionRow` before sampling time once and committing the
  remembered-browser mutation alongside session creation or reuse (including
  `PromoteUserSessionLevel2Generation` on reuse), rolling back both on stale or failed binds and
  discarding transient candidates on retries, errors, or uncertain commits
  (`remembered_browser_session_bind_test.go`). If a post-commit browser save fails after the binding
  transaction committed, `rememberedbrowser.CleanupUnissuedEntry` runs a separate owner-locked
  transaction deleting only `(userID, newManagementID)` while leaving previously committed removals
  effective.
- **Skip confirmation, #1172 ordered acquisition in `StartNewUserSession` and `bindUserSession`,
  and monotonic post-save last use:** `rememberedbrowser.SelectSkipCandidate` performs read-only
  selection (`GetRememberedBrowserBySecretHash`, `GetUserByID`) and returns an opaque,
  non-authorizing `SkipReference` without locking or writing. At the start of every participating
  `StartNewUserSession` and `bindUserSession` attempt in #1172 — before any ordinary read or
  `AcquireUserSessionRow` — the caller acquires `users` (`GetUserByIDForUpdate`, even without
  `Level2Evidence`) → `settings` (`GetSettingsByIDForShare`) → `client` (`GetClientByIDForPolicyShare`)
  via `AcquireLocksTx`, then locks the exact entry row via `AcquireEntryLockTx`
  (`GetRememberedBrowserBySecretHashForUpdate`), and only then acquires any replaced or reused
  session row via `AcquireUserSessionRow`. Keeping all reads before `AcquireUserSessionRow` as
  current locking reads prevents an early MySQL snapshot and keeps entry locks ahead of session
  locks; after any session lock wait completes, the caller samples the clock and runs
  `ConfirmNewSkipTx` (binding new sessions via `CreateUserSession` or existing owned sessions via
  `BindSessionAssociationTx`, refusing stale or foreign sessions) or `ConfirmSkipReuseTx` (matching
  a live owned marked session, active entry, and cookie without touching `last_used_at`) inside the
  same transaction — both requiring `locks.Settings` and `locks.Client` and deriving current policy
  and client permission from those locked rows (with request-level inputs acting only as further
  restrictions) — so confirmation and binding commit or roll back together
  (`remembered_browser_skip_test.go`). `usersession.Manager.StartNewUserSessionWithSkip` and
  `BindUserSessionWithSkip` implement new-skip composition in
  `internal/usersession/remember_browser_skip.go`, acquiring `AcquireLocksTx` →
  `AcquireEntryLockTx` → `AcquireUserSessionRow` before checking `staleAuthentication`, sampling
  time once, running locked `PurposeNewSkip` and `ConfirmNewSkipTx`, and rolling back with
  `ErrRememberedBrowserSkipDeclined` (and discarded `NewSkipResult`) on any decline or
  `BindSessionAssociationTx` refusal, while committing `ceremony.CanonicalRememberedBrowserMethods`,
  `PromoteUserSessionLevel2Generation`, and exact `remembered_browser_management_id` atomically on
  confirmation (`remembered_browser_session_bind_test.go`). For interactive and silent SSO reuse of marked
  optional sessions (`#1172 decision 6`), `usersession.Manager.BindUserSessionWithReuse`
  (`internal/usersession/remember_browser_reuse.go`) acquires the same lock order
  (`AcquireLocksTx` → `AcquireEntryLockTx` → `AcquireUserSessionRow` →
  `GetUserSessionBySessionIdentifier`), samples the clock once after all waits, verifies session
  validity, enabled user, `auth_state_generation`, `#538` `staleAuthentication` against
  `AdoptedAuthTime`, `ConfirmSkipReuseTx`, and `PurposeReuse`, and updates only `LastAccessed`,
  `IPAddress`, and `user_session_clients` without modifying session proof, association, or
  `remembered_browsers` (`remembered_browser_reuse_test.go`, verified across all four engines
  including SQL Server RCSI). After the binding transaction commits and the browser
  session save succeeds for a confirmed new skip, `PublishSkipLastUse` runs
  `RecordRememberedBrowserLastUsedAt` in a separate transaction: one conditional `UPDATE` matching
  `user_id`, exact `management_id` (plus `DATALENGTH` on SQL Server), and
  `(last_used_at IS NULL OR last_used_at < ?)` on MySQL, PostgreSQL, and SQL Server, and an
  in-transaction read-then-update at UTC microsecond precision on SQLite. Because `last_used_at`
  advances only monotonically without touching `expires_at` or inserting rows, out-of-order reports
  never regress it and a concurrent or earlier forget never resurrects the row.
- **Marked optional code issuance lock order (`CodeIssuer.IssueAuthCode`, #1172 decision 8):**
  Ordinary and level 1 authorization codes keep their existing lock sequence (`Level2Evidence.RecheckWithRegistry`
  under the request's active policy → `AcquireUserSessionRow` → `GetClientByClientIdentifier` →
  `GetClientByIDForShare` → `CreateCode`), and implicit issuance keeps `Level2Evidence.RecheckWithPolicy`
  (or `RecheckWithRegistry`) → `AcquireUserSessionRow` without adding settings locks (#1110 decision 1).
  When issuing a `level2_optional` code carrying `remembered_browser`, `CodeIssuer.IssueAuthCode`
  requires a non-nil `RememberedBrowserIssuanceCheck` and exact
  `ceremony.IsCanonicalRememberedBrowserMethods` (failing closed with
  `ErrIssuingRememberedBrowserDenied` if absent or non-canonical) and acquires locks in decision 5's
  order before any ordinary read: `AcquireLocksTx` (`GetUserByIDForUpdate` with any `Level2Evidence`
  recheck → `GetSettingsByIDForShare` with locked policy re-resolution → `GetClientByIDForPolicyShare`,
  which also serializes against `#866` client renames and deletions so `locks.Client == nil` or
  identifier drift returns `ErrIssuingClientGone`) → locked usability and `FreshLevel1ProofAllowed`
  check on `locks.Settings` → `AcquireEntryLockTx` (`GetRememberedBrowserBySecretHashForUpdate`) →
  `AcquireUserSessionRow` → `GetUserSessionBySessionIdentifier` (the first ordinary read, after all
  waits). It then samples the clock once, checks user enabled and session ownership/validity/
  `AuthStateGeneration`, runs `ConfirmSkipReuseTx` (no `max_age` or password cap, no `last_used_at`
  write) and the caller's locked policy evaluator (`PurposeIssueBoundSkip` for fresh bound skips,
  `PurposeReuse` for adopted SSO), and inserts the code using the already-locked client row only
  when both confirm (`remembered_browser_code_issuance_test.go`, verified across all four engines
  including SQL Server RCSI).
- **Owner-scoped revocation and management API locking (#1169 decision 7, #1170 decision 3):**
  `DeleteRememberedBrowserByUserIDAndManagementID` rejects noncanonical management IDs before
  touching the database, compares `DATALENGTH` on SQL Server, and reports whether a row was
  deleted; `DeleteRememberedBrowsersByUserID` deletes every row for the owner and returns the
  deleted count. `rememberedbrowser.ForgetTx` requires `AcquiredLocks` from `AcquireLocksTx`
  (refusing an unlocked owner) and physically deletes matching rows (active and stale alike)
  without locking or terminating `user_sessions`, returning safe committed change outcomes
  (`remembered_browser_manage_test.go`). The Account (`accountops/remembered_browsers.go`) and Admin
  forget handlers (`handler_api_remembered_browsers.go`) take the administrators' permission lock
  first on every attempt — `AcquireManagePermissionRowForShare` for self-service Account writes
  (serializing against concurrent permission/role/group edits while allowing unrelated account
  callers to run concurrently) and `AcquireManagePermissionRow` for Admin writes (even for
  `authserver:manage`) — followed by `rememberedbrowser.AcquireLocksTx` before any ordinary read, so
  MySQL `REPEATABLE READ` and SQL Server `READ_COMMITTED_SNAPSHOT` see commits made during waits:
  API callers lock involved users in ascending ID order, shared `settings`, and shared `client`,
  re-evaluate live token authority via `liveness.AccessTokenTx`, verify owner existence and match,
  and recheck `checkUserTargetCeilingTx` for Admin callers below `authserver:manage`; browser
  forget operations from the auth server's account pages (`accountops.ForgetRememberedBrowser` and
  `ForgetAllRememberedBrowsers`, `tokenCheck == nil`) lock only the owner and shared `settings`
  (`ClientID == 0`, no client-row lock), verify owner existence and match, and skip the bearer-token
  recheck. Only then do they call `rememberedbrowser.ForgetTx` without touching sessions
  (`remembered_browser_forget_race_test.go`).
- **User-wide revocation, authenticator removal, account deletion, and operator recovery purges (#1170 decision 4):**
  `revocation.RevokeUserAuthState` calls `DeleteRememberedBrowsersByUserID` in the same transaction
  immediately after `IncrementUserAuthStateGeneration` and before reading or mutating `user_sessions`
  and `refresh_tokens`, preserving the `users` → `remembered_browsers` → `user_sessions` →
  `refresh_tokens` lock order across password change, password reset, admin password set, account
  disable, general user-wide revocation, and operator recovery. Likewise, `otpcredential.Remove` and
  `otpcredential.RemoveTx` call `DeleteRememberedBrowsersByUserID` in the same transaction right
  after `IncrementUserLevel2Generation` and before `LowerUserSessions`, preserving
  `users` → `remembered_browsers` → `user_sessions` (and `manage permission` → `users` →
  `remembered_browsers` → `user_sessions` for non-manage Admin removals) and returning the deleted
  count in `RemoveResult.ForgottenRememberedBrowserCount`. `accountops.DeleteAccount` (reached from
  `POST /account/delete`) and `HandleUserDelete` likewise call `DeleteRememberedBrowsersByUserID` inside their deletion
  transaction under the held `manage permission` → `users` locks, before `revocation.UserWideDeliveries`
  reads `user_sessions` and before `DeleteUser` deletes sessions, refresh tokens, and cascades
  remaining children, preserving `DeleteUser`'s `ON DELETE CASCADE` and rolling back both the purge
  and `DeleteUser` atomically on purge failure, `DeleteUser` failure, or `errLastAdministrator`.
  When `recovery.Run` combines `RemoveOTP` on an enrolled user, `otpcredential.RemoveTx` performs
  that pre-lowering purge under the held user row lock and `recovery.Run` sums its deleted count
  with `RevokeUserAuthState`'s into one `recovery_command` summary, resetting captured state on
  every deadlock retry. A purge failure rolls back the credential write, generation advance,
  recovery-code deletion, session changes, or user deletion atomically; generation checks remain
  authoritative, `otpcredential.Establish` and automatic authenticator lockout
  (`otpcredential.VerifyStored`) never purge `remembered_browsers`, and the 12-hour cleanup sweep
  remains as a safety net for natural expiry, automatic authenticator lockout, and rows invalidated
  out of band.
- **Atomic policy transitions:** `DeleteAllRememberedBrowsers`
  and `CapRememberedBrowserExpiries` require a caller-owned transaction and run under the exclusive
  settings row lock (`AcquireSettingsRow`) without taking user locks (#1169 decisions 1, 4 and 7).
  `CapRememberedBrowserExpiries` runs one bulk `UPDATE` over timezone-naive UTC microsecond columns
  on MySQL (`DATE_ADD(created_at, INTERVAL ? DAY)`), PostgreSQL
  (`created_at + ($1 * INTERVAL '24 hours')`), and SQL Server (`DATEADD(day, @p1, created_at)`),
  matching only rows where `expires_at` exceeds the new cap; on SQLite's single connection it reads
  `(id, created_at, expires_at)` inside the transaction and writes exact UTC microsecond `time.Time`
  values so SQLite's datetime functions cannot drop subsecond precision.
  `rememberedbrowser.ApplyPolicyTransitionTx` takes the locked old and new `Policy` (each validated
  to 1–90 elapsed 24-hour days) inside `HandleSettingsRememberBrowserPut`'s `AcquireSettingsRow`
  transaction (`saveSettingsSectionInTx`) so the settings write and its remembered-browser effects
  commit or roll back atomically: switching off deletes all rows while leaving `user_sessions`
  untouched; shortening while enabled permanently caps each row's `expires_at` to
  `min(expires_at, created_at + newDays*24h)` without ever increasing an earlier deadline;
  increasing, re-enabling, saving while already disabled, and unrelated settings saves issue no
  write and cannot revive entries; and only effective row changes populate a non-empty
  `ChangeReason` and count in `PolicyTransitionResult`, which `HandleSettingsRememberBrowserPut`
  resets per retry attempt and publishes after commit through `rememberedbrowser.LogPolicyTransition`
  (`remembered_browser_policy_test.go`, `handler_api_settings_remember_browser_test.go`,
  `api_settings_remember_browser_test.go`).
- **Sanitized database errors:** Remembered-browser writes, reads, and session-association writes
  pass SQL failures through `sanitizeRememberedBrowserError`, stripping raw driver text (including
  duplicate-key values echoed by MySQL and SQL Server and PostgreSQL `PgError.Detail`) while
  preserving `data.ErrUniqueViolation`, `RunInTransaction` deadlock retries, `context.Canceled`,
  `context.DeadlineExceeded`, and `sql.ErrTxDone` classification; generic database operations keep
  their existing error wrapping unchanged.
- **Session association snapshot:** `user_sessions.remembered_browser_management_id` is a nullable
  32-character snapshot with no foreign key or cascade so forgetting a remembered browser never
  locks sessions and avoids SQL Server multi-path cascades; earlier sessions start `NULL`, deleting
  a session leaves `remembered_browsers` intact, and dangling references grant nothing.
  `RememberedBrowserManagementID` is tagged `dont-update` on `record.UserSession` so generic
  `UpdateUserSession` leaves it untouched, and it stays out of API responses, exports, and audit
  logs. After creation, only the transaction-required, owner-scoped narrow writers
  `SetUserSessionRememberedBrowserManagementID` and `ClearUserSessionRememberedBrowserManagementID`
  (with a same-transaction existence check on MySQL when an idempotent write reports zero changed
  rows) and level-2 removal lowering (`LowerUserSessions`) modify it. On all four
  engines, `LowerUserSessions` takes the registry-derived `remainingAuthMethods` and
  `reachableACRLevel` (`level2_optional` or `level1`) from `signinmethods.Level2RemovalLoweringTarget`,
  and clears `remembered_browser_management_id = NULL` in the same single-statement `UPDATE` that
  resets `auth_methods` to `remainingAuthMethods`, lowers `level2_mandatory` (and `level2_optional`
  when `reachableACRLevel` is `level1`) to `reachableACRLevel`, and resets `auth_time` to
  `password_auth_time` on every session of the user that does not already match or still carries an
  association, while leaving unaffected sessions, other users' sessions, and
  `remembered_browsers` rows untouched (`#1172 decision 7`, `#1109`, `user_session_lowering_test.go`,
  `session_statements_test.go`).
- **Claimed cleanup sweep:** `DeleteExpiredOrInvalidatedRememberedBrowsers` runs on the claimed
  12-hour cleanup run (`cleanup.Worker`) before the settings read (#1169 decision 8). It deletes
  rows expired at UTC microsecond precision (`expires_at <= now`, equality is expired) or whose
  owning user no longer exists, is disabled, lacks an enrolled TOTP authenticator with a non-empty
  encrypted secret, has an authenticator disabled by consecutive failures
  (`otp_consecutive_failures >= record.OTPConsecutiveFailureLimit`), or has moved past the row's
  `auth_state_generation` or `otp_config_generation` snapshot, matching `EvaluateEntryActive` and
  leaving `user_sessions` (including dangling `remembered_browser_management_id` snapshots) and
  rows refused only by an individual client untouched. MySQL (`OCTET_LENGTH`), PostgreSQL
  (`OCTET_LENGTH`), and SQL Server (`DATALENGTH`) execute one `DELETE`; on SQLite's single
  connection, invalidated rows are deleted via SQL and remaining `(id, expires_at)` rows are
  compared at UTC microsecond precision in Go before batched deletion by `id` so SQLite text
  timestamp formatting cannot misorder exact or subsecond cutoffs. Errors pass through
  `sanitizeRememberedBrowserError` (`remembered_browser_sweep_test.go`).

## Schema golden files

Each engine's fully migrated catalog is recorded in
`src/authserver/internal/data/<engine>db/schema.golden`, and the data tier compares a freshly
migrated database against the file for the engine it is running on. A migration therefore has one
more step: `cd src/authserver && go run ./cmd/schemadump` inside the dev container, which
regenerates all four files at once, and commit them. Skip it and CI goes red on every database job.

## Index names

A new index over one column is named `idx_<table>_<column>` on every engine. Existing indexes
keep their names, such as `idx_email` and `idx_state`. MySQL's initial schema declares an inline
`fk_*` key for each foreign key, since InnoDB requires an index over a foreign key's columns. A
migration that adds that index on the other three engines renames MySQL's key to the same `idx_`
name with `ALTER TABLE ... RENAME INDEX`, in a migration of the same number, as `000044` and
`000098` do. The migration then lands on all four engines and carries no `-- parity:` line.

## Migration source rules

The authserver internal tier runs `TestMigrationSource_TheFourCommittedDirectories` in
`src/authserver/internal/data`, which holds the four `migrations/` directories to the rules
decidable from the text alone: naming, pairing against `migrator.RollbackFloor` (`000109`; every
migration above the floor requires a `.down.sql`, every `.down.sql` requires its `.up.sql`, and no
`.down.sql` is allowed at or below the floor), one number meaning one change, the collation pins on
MySQL and SQL Server, a named `CONSTRAINT` on every added SQL Server `DEFAULT` and a spelled-out
`NULL` or `NOT NULL` on every `ALTER COLUMN`, and each `schema.golden`'s recorded version. A
migration landing on fewer than four engines therefore owes a `-- parity: <engines> only. <why>`
line in every up.sql carrying it, and a `.down.sql` above the floor with no statement in it owes
`-- Migration NNNNNN down: intentional no-op.` A migration that SQLite carries above the floor also
extends the version chain spelled out in `TestMigrateTo_StepsDownToTheRollbackFloor`
(`src/authserver/cmd/goiabada-authserver/migrate_test.go`).

Moving `migrator.RollbackFloor` up requires choosing a version all four engines carry, updating
`migrator.RollbackFloor` in `src/authserver/internal/data/migrator/migrator.go`, deleting the
`.down.sql` files that fall at or below it on all four engines, and bringing the rollback floor
number in the upgrade guide (`site/src/content/docs/deploy/upgrade-goiabada.mdx`), this guide,
the two example versions in `src/authserver/cmd/goiabada-authserver/migrate.go`, the migration
headers that fall at or below the floor, and `TestMigrateTo_StepsDownToTheRollbackFloor` into line.
