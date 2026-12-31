package datafactory

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/identity"
)

// LowercaseEmailsVersion is migration 000047, which brings every stored users.email down to its
// lowercase form. The pre-flight below is about that one migration, so the number is here rather
// than derived: a later migration renumbering this one would have to move the check with it.
const LowercaseEmailsVersion = 47

// emailCaseScanner is the one read the email-case pre-flight makes. MigrationPreflight adapts
// ScanEmailCaseOn to this port on the migration runner's connection (#438).
type emailCaseScanner interface {
	ScanEmailCase(ctx context.Context) ([]record.EmailCaseRow, error)
}

// CheckEmailCaseBeforeMigrating refuses an upgrade that crosses migration 000047 when the stored
// addresses hold something that migration cannot resolve, and leaves the database untouched when
// it does: not migrated, not dirty, schema_migrations unchanged (#351 decision 16).
//
// WHY REFUSING RATHER THAN REPAIRING. The repair this replaced picked a survivor out of a case
// collision, disabled the other rows and destroyed their credentials, at startup, with nobody
// asking. A collision cannot pre-exist on MySQL or SQL Server, whose UNIQUE idx_email held a
// folding collation until 000040 relaxed it, and on SQLite and PostgreSQL a colliding row already
// cannot sign in because both have compared byte-wise all along. So the machinery only ever acted
// on rows that were already broken, and the honest answer is to stop and say which ones.
//
// WHY BEFORE MIGRATING RATHER THAN LETTING 000047 FAIL. On MySQL, SQL Server and SQLite the
// migrator writes a dirty marker before each file runs and clears it after, and a dirty database
// refuses to start with DirtyError (PostgreSQL runs each step in a transaction and rolls a failed
// step back cleanly). The migrate subcommand has no force verb, so recovery on the
// non-transactional engines would mean hand-editing schema_migrations in SQL. Checking before
// anything is written means that state never occurs.
//
// THE VERSIONS ARE PARAMETERS, not something read off a migrator in here, so that each skip is
// policy a test can drive rather than a state only a real database can produce. recorded is what
// schema_migrations holds, migrator.NilVersion when it holds nothing; target is where the caller
// is about to step to.
//
// It skips, returning nil without reading anything, when:
//
//   - recorded is NilVersion. A database that has never been migrated has no users table, so
//     there is nothing to read and nothing 000047 can collide with.
//   - recorded is at or above 000047. The migration has already run; it does not run twice.
//   - target is below 000047. The step does not cross it, which covers `migrate version`, every
//     downward step, and an upward step that stops short.
//
// Otherwise it reads the table once and refuses on either hazard, naming every offending row.
//
// It does NOT make the migration unable to fail, and cannot: it is a scan, and another process
// still serving traffic can insert the lowercase twin of a legacy address between this read and
// 000047's UPDATE. #351 decision 18 answered that with downtime and a release note rather than
// machinery, so an upgrade across 000047 wants traffic stopped first.
func CheckEmailCaseBeforeMigrating(ctx context.Context, database emailCaseScanner, recorded int, target int) error {
	if recorded == migrator.NilVersion || recorded >= LowercaseEmailsVersion {
		return nil
	}
	if target < LowercaseEmailsVersion {
		return nil
	}

	rows, err := database.ScanEmailCase(ctx)
	if err != nil {
		return errs.Wrap(err, "unable to read stored email addresses before migrating")
	}

	collisions := findEmailCaseCollisions(rows)
	unreachable := findEnginesLowerDisagreements(rows)
	if len(collisions) == 0 && len(unreachable) == 0 {
		return nil
	}

	return errs.New(describeEmailCaseHazards(collisions, unreachable))
}

// findEmailCaseCollisions groups the rows by their Go lowercase form and returns every group
// holding more than one row, each group sorted by id and the groups sorted by address.
//
// Go's strings.ToLower decides the grouping, not the engine's, because the collision that
// matters is the one 000047's UPDATE would create: two rows whose repaired values are equal are
// two rows the UNIQUE index cannot both hold afterwards.
func findEmailCaseCollisions(rows []record.EmailCaseRow) [][]record.EmailCaseRow {
	byLowered := map[string][]record.EmailCaseRow{}
	for _, row := range rows {
		lowered := strings.ToLower(row.Email)
		byLowered[lowered] = append(byLowered[lowered], row)
	}

	lowered := make([]string, 0, len(byLowered))
	for key, group := range byLowered {
		if len(group) > 1 {
			lowered = append(lowered, key)
		}
	}
	sort.Strings(lowered)

	groups := make([][]record.EmailCaseRow, 0, len(lowered))
	for _, key := range lowered {
		group := byLowered[key]
		sort.Slice(group, func(i, j int) bool { return group[i].ID < group[j].ID })
		groups = append(groups, group)
	}
	return groups
}

// findEnginesLowerDisagreements returns the rows migration 000047 will not repair even though Go
// says they need repairing: the engine's own LOWER() left something strings.ToLower would have
// reduced, so `WHERE email <> LOWER(email)` either does not select the row or selects it and
// writes a value that is still not the form a credential path looks up.
//
// Engine-agnostic on purpose. SQLite is the widest instance, mapping ASCII only through
// modernc.org/sqlite, and SQL Server leaves U+1E9E and U+212A unchanged at the collation 000040
// installs; MySQL and PostgreSQL agree with Go on both. Written as a comparison rather than as a
// character list, it also covers whatever a future engine, driver or collation does.
func findEnginesLowerDisagreements(rows []record.EmailCaseRow) []record.EmailCaseRow {
	var found []record.EmailCaseRow
	for _, row := range rows {
		if row.EngineLowered != strings.ToLower(row.Email) {
			found = append(found, row)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	return found
}

// describeEmailCaseHazards writes the one message an operator gets. It names every offending row
// by id and address and says what to do about it, because this refusal stops a deployment and
// the alternative is an operator who knows only that the server will not start.
//
// Every row rather than the first: two collisions are two separate hand fixes, and a message
// naming one of them turns a single outage into two.
func describeEmailCaseHazards(collisions [][]record.EmailCaseRow, unreachable []record.EmailCaseRow) string {
	var b strings.Builder

	fmt.Fprintf(&b,
		"refusing to migrate: schema version %06d lowercases every stored email address, and the "+
			"users table holds rows it cannot resolve. Nothing has been migrated and the database is "+
			"not dirty. Fix the rows below and start again.", LowercaseEmailsVersion)

	if len(collisions) > 0 {
		b.WriteString("\n\ntwo or more accounts differ only by case, so lowercasing them would " +
			"collide on the UNIQUE index idx_email. Decide which account keeps the address and " +
			"change or delete the others; this server will not choose for you:")
		for _, group := range collisions {
			fmt.Fprintf(&b, "\n  %q is held by:", strings.ToLower(group[0].Email))
			for _, row := range group {
				fmt.Fprintf(&b, "\n    users.id=%d email=%q", row.ID, row.Email)
			}
		}
	}

	if len(unreachable) > 0 {
		b.WriteString("\n\nthis database engine's own LOWER() does not reduce these addresses the " +
			"way Goiabada does, so the migration would report success and leave them unreachable by " +
			"every sign-in path. Lowercase them by hand, then start again:")
		for _, row := range unreachable {
			fmt.Fprintf(&b, "\n  users.id=%d email=%q, engine LOWER() gives %q, Goiabada needs %q",
				row.ID, row.Email, row.EngineLowered, strings.ToLower(row.Email))
		}
	}

	return b.String()
}

// emailCaseOnConn is the pre-flight's read on the migration runner's connection.
type emailCaseOnConn interface {
	ScanEmailCaseOn(ctx context.Context, conn *sql.Conn) ([]record.EmailCaseRow, error)
}

// connEmailCaseScanner is an emailCaseOnConn bound to one connection, which is the emailCaseScanner
// CheckEmailCaseBeforeMigrating reads through.
type connEmailCaseScanner struct {
	database emailCaseOnConn
	conn     *sql.Conn
}

func (s connEmailCaseScanner) ScanEmailCase(ctx context.Context) ([]record.EmailCaseRow, error) {
	return s.database.ScanEmailCaseOn(ctx, s.conn)
}

// MigrationPreflight checks the planned upgrade or rollback on the connection
// holding the migration lock, both at startup and in the migrate command.
//
// It ran before the migration, outside the lock, until several replicas starting at once on an
// empty database showed why it cannot: one read the version while another was part way up the
// chain, then read a users table that a file was still creating, and its start failed until a
// restart found the schema settled (#542 decision 2). Under the lock the version it reads is clean,
// since the runner refuses a dirty one first, and no other process is moving the schema.
func MigrationPreflight(database emailCaseOnConn) migrator.BeforeMigrating {
	return func(ctx context.Context, conn *sql.Conn, recorded, target int) error {
		if err := CheckEmailCaseBeforeMigrating(ctx, connEmailCaseScanner{database: database, conn: conn}, recorded, target); err != nil {
			return err
		}
		return checkIdentifiers(ctx, conn, recorded, target)
	}
}

const identifierVersion = 116

// Check both directions before the first dirty marker. All reads use the
// migration connection, which on SQLite is the only connection in the pool.
func checkIdentifiers(ctx context.Context, conn *sql.Conn, current, target int) error {
	if current >= identifierVersion && target < identifierVersion {
		var n int64
		err := conn.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM settings WHERE sign_in_identifier <> 'email' OR email_collection <> 'required') + (SELECT COUNT(*) FROM users WHERE email IS NULL OR email = '')`).Scan(&n)
		if err != nil {
			return errs.Wrap(err, "checking sign-in identifier rollback")
		}
		if n != 0 {
			return errs.New("before downgrading, switch to email sign-in and give every user an email address, including disabled users")
		}
		return nil
	}
	if current == migrator.NilVersion || current >= identifierVersion || target < identifierVersion {
		return nil
	}
	rows, err := conn.QueryContext(ctx, `SELECT id, username, LOWER(username) FROM users ORDER BY id`)
	if err != nil {
		return errs.Wrap(err, "checking usernames before migration")
	}
	defer func() { _ = rows.Close() }()
	seen := make(map[string]int64)
	var conflicts []string
	for rows.Next() {
		var id int64
		var name, lower string
		if err := rows.Scan(&id, &name, &lower); err != nil {
			return errs.Wrap(err, "reading usernames before migration")
		}
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if !identity.ValidUsername(name) || lower != key {
			conflicts = append(conflicts, fmt.Sprintf("invalid or inconsistently folded username on users.id=%d", id))
		}
		if first, ok := seen[key]; ok {
			conflicts = append(conflicts, fmt.Sprintf("colliding usernames on users.id=%d and users.id=%d", first, id))
		} else {
			seen[key] = id
		}
	}
	if err := rows.Err(); err != nil {
		return errs.Wrap(err, "checking username rows")
	}
	if len(conflicts) > 0 {
		return errs.Errorf("refusing to migrate: correct these usernames before upgrading: %s", strings.Join(conflicts, ", "))
	}
	return nil
}
