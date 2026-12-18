package data_test

// The cross-engine comparison pointed at the four files that are actually committed (#284,
// seam 3, goals 2 and 3). schema_parity_test.go is the machinery and
// schema_parity_cases_test.go exercises it against synthetic shapes; this is the one place
// the real schema is judged.
//
// It runs in the modules tier with no database, on every CI job rather than only the four
// database ones, because the golden files are the whole input. What makes that trustworthy
// is the other half of the pair: the data tier regenerates each file from a freshly migrated
// database of its own engine and fails if the committed bytes differ, so a file that has
// drifted from the schema it describes is caught there, and everything here is a claim about
// the schema rather than about the files.
//
// The allowlist below is the written record goal 3 asks for: every place the four engines
// deliberately differ, why, and how many places the rule excuses. A rule with no count goes
// on excusing whatever grows under it, which is how a missing length that was a mistake ends
// up indistinguishable from the eighty-nine that were not.

import (
	"os"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/require"
)

// TestSchemaParity_TheFourCommittedGoldenFiles is #284's goal 2: the four engines build one
// schema, modulo the allowlist.
//
// A failure here is one of three things and the message says which. An unexcused divergence
// is a migration that built something different on one engine, and it is the finding this
// whole change exists to produce. A rule whose count or digest has moved is an idiom that
// has spread, or one place accepted under it being corrected while another appeared; either
// way somebody has to look before the number is updated. A rule excusing what another rule
// already excuses makes both counts meaningless and is refused rather than resolved by
// declaration order.
func TestSchemaParity_TheFourCommittedGoldenFiles(t *testing.T) {
	dumps := map[data.Dialect]schemadump.Schema{}
	for _, d := range parityDialects {
		path, err := schemadump.GoldenPath(d)
		require.NoErrorf(t, err, "locate the %s golden file", d)

		committed, err := os.ReadFile(path)
		require.NoErrorf(t, err, "read %s", path)

		// g.Migrated is deliberately not read here. The four numbers legitimately differ,
		// postgres 39, mssql 40, mysql 42, sqlite 43 at the time of writing, because a
		// migration is free to land on fewer than four engines. checkParity takes
		// map[Dialect]Schema, so the comparison cannot see it even by accident; holding the
		// number to the migrations on disk is the source lint's job (#288).
		g, err := schemadump.Parse(committed)
		require.NoErrorf(t, err, "parse %s", path)
		require.Equalf(t, d, g.Dialect, "%s records the engine it is committed for", path)
		dumps[d] = g.Schema
	}

	problems := checkParity(dumps, parityAllowlist())
	if len(problems) == 0 {
		return
	}
	t.Fatalf("the four engines do not build the same schema:\n\n%s\n\n"+
		"Every entry above is either an idiom that belongs on the allowlist in this file, with "+
		"its reason and its count, or a migration to write. #284 decision 6 says a divergence is "+
		"fixed on the branch that found it and never recorded as a known defect.\n"+
		"If the golden files themselves are stale, regenerate them with:\n"+
		"  cd src/authserver && go run ./cmd/schemadump",
		strings.Join(problems, "\n\n"))
}

// parityAllowlist is every place the four engines are deliberately allowed to differ.
//
// Thirteen rules covering 589 places. It is few rules and many instances on purpose: a
// difference in VOCABULARY, TEXT against varchar(256) against nvarchar(256), or the four
// collation names, is a mapping in canonicalType and canonicalCollation and never a rule
// here. What reaches this list is what survives canonicalisation, which is a real difference
// in what the column accepts or in what the engine built, kept because levelling it would
// cost more than it buys.
//
// Every predicate is written so exactly one rule matches a given divergence. Two rules
// matching is a failure rather than a first-match win, because a divergence quietly landing
// under whichever rule was declared first makes both counts mean nothing.
func parityAllowlist() []parityRule {
	return []parityRule{
		{
			Name: "sqlite: a datetime carries no declared fractional-second precision",
			Why: "SQLite has no datetime type at all. The migrations declare DATETIME and it is " +
				"stored as whatever the driver writes, which is the same microsecond text the " +
				"other three keep in datetime(6). Declaring a precision there would be a lie " +
				"about a type SQLite does not enforce.",
			Count:  119,
			Digest: "032be44e9f1efe05",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisType && oddOneOut(d, data.SQLite) &&
					d.Says[data.SQLite] == "datetime(no declared precision)" &&
					strings.HasPrefix(d.Says[data.MySQL], "datetime(")
			},
		},
		{
			Name: "sqlite: a string column carries no declared length",
			Why: "SQLite declares TEXT and applies no length limit whatever the declaration says, " +
				"so a width there would be documentation the engine ignores. The other three " +
				"enforce theirs, which is why this is recorded as a difference rather than " +
				"folded onto unbounded: SQLite really does store a value SQL Server would refuse.",
			Count:  155,
			Digest: "54085f7a9366f26e",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisType && oddOneOut(d, data.SQLite) &&
					d.Says[data.SQLite] == "string(no declared length)" &&
					strings.HasPrefix(d.Says[data.MySQL], "string(")
			},
		},
		{
			Name: "mysql: an id column is bigint unsigned where the other three are signed",
			Why: "The initial MySQL migration declared every primary key bigint unsigned and the " +
				"other three declared theirs signed. It is a real difference in the range the " +
				"column accepts, and it is one-directional: every value the signed three can " +
				"hold fits here. Changing it would rebuild every table and its foreign keys " +
				"to buy nothing an installation can observe.",
			Count:  111,
			Digest: "289c3637b86a8c16",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisType && oddOneOut(d, data.MySQL) &&
					d.Says[data.MySQL] == "uint64" && d.Says[data.SQLite] == "int64"
			},
		},
		{
			Name: "sqlite: a boolean is declared numeric",
			Why: "SQLite has no boolean type and stores 0 and 1 whatever the column is declared " +
				"as. The migrations spelled some of these NUMERIC and some INTEGER, which the " +
				"catalog reports verbatim; both accept exactly what the data layer writes.",
			Count:  27,
			Digest: "7eca50a7a315f163",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisType && oddOneOut(d, data.SQLite) &&
					d.Says[data.SQLite] == "numeric" && d.Says[data.MySQL] == "bool"
			},
		},
		{
			Name: "sqlite: a boolean is declared INTEGER",
			Why: "The other spelling of the rule above, kept apart from it so the two counts move " +
				"independently: a column changing from one to the other is a migration somebody " +
				"wrote, and a single rule covering both would absorb it silently.",
			Count:  11,
			Digest: "035e7590db34c34d",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisType && oddOneOut(d, data.SQLite) &&
					d.Says[data.SQLite] == "int64" && d.Says[data.MySQL] == "bool"
			},
		},
		{
			Name: "sqlite: a 32-bit integer is declared INTEGER, which is 64-bit",
			Why: "SQLite stores every integer in up to 8 bytes and its INTEGER declaration says " +
				"nothing about width. The columns are counters and enumerations the data layer " +
				"writes as Go ints, so the narrower declaration on the other three is the " +
				"binding one and SQLite accepts everything it can produce.",
			Count:  16,
			Digest: "2769d64e43a15dfc",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisType && oddOneOut(d, data.SQLite) &&
					d.Says[data.SQLite] == "int64" && d.Says[data.MySQL] == "int32"
			},
		},
		{
			Name: "sqlite: no index object behind a rowid primary key",
			Why: "Every table declares its key integer PRIMARY KEY AUTOINCREMENT, which SQLite " +
				"makes an alias for the rowid rather than a separate index, so its catalog " +
				"reports no index at all where the other three report one per primary key. The " +
				"uniqueness is enforced identically; only the object is absent. A composite " +
				"primary key would produce an index here, and the schema has none.",
			Count:  48,
			Digest: "e825af0c57c8e580",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisIndex && oddOneOut(d, data.SQLite) &&
					d.Object == "unique index(id)" && d.Says[data.SQLite] == "absent"
			},
		},
		{
			Name: "mysql: InnoDB indexes every foreign key and the other three do not",
			Why: "InnoDB requires an index over a foreign key's columns and creates one when the " +
				"migration does not, so MySQL carries an index the other three were never asked " +
				"for. Adding the same indexes elsewhere is a performance change with its own " +
				"risk and its own measurement, which #282 deferred and #284 keeps out of scope. " +
				"Places leave this rule when a read needs them: #139 needed " +
				"user_session_clients(client_id) indexed on the other three, for a read " +
				"DeleteClient now makes, so 000044 creates it there and renames MySQL's " +
				"fk_user_session_clients_client to match; #944 needed both columns of the four " +
				"grant tables (users_permissions, users_groups, groups_permissions, " +
				"clients_permissions) indexed on the other three for access-token liveness " +
				"checks, so 000098 creates those eight there and renames MySQL's eight fk_* " +
				"indexes to match.",
			Count:  10,
			Digest: "ca574c7aaa935094",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisIndex && oddOneOut(d, data.MySQL) &&
					d.Says[data.MySQL] == "present" && d.Says[data.SQLite] == "absent"
			},
		},
		{
			Name: "sqlite: the rowid primary key reports as nullable",
			Why: "pragma_table_info reports notnull=0 for an INTEGER PRIMARY KEY because SQLite " +
				"substitutes a generated rowid for a NULL rather than refusing it. No NULL is " +
				"ever stored, so the column behaves exactly like the NOT NULL the other three " +
				"declare; the catalog is describing how the value arrives, not what it accepts.",
			Count:  48,
			Digest: "fff1f6ea853a15f2",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisNullable && oddOneOut(d, data.SQLite) &&
					d.Object == "id" && d.Says[data.SQLite] == "nullable"
			},
		},
		{
			Name: "postgres: BIGSERIAL leaves a nextval() default the other three do not have",
			Why: "BIGSERIAL is sugar for a sequence plus a default that draws from it, so " +
				"PostgreSQL numbers its keys through a default where MySQL uses AUTO_INCREMENT, " +
				"SQL Server uses IDENTITY and SQLite uses AUTOINCREMENT. The property that " +
				"matters, that the engine numbers the column, is compared on its own axis and " +
				"agrees on all four; what is left here is where each engine keeps it.",
			Count:  48,
			Digest: "9dff06803aaeb9dd",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.Postgres) &&
					strings.HasPrefix(d.Says[data.Postgres], `default "nextval(`) &&
					d.Says[data.SQLite] == "no default"
			},
		},
		{
			Name: "mysql: audit_logs.details records its default with a charset introducer",
			Why: "MySQL refuses a literal default on a LONGTEXT column, so 000037 had to write it " +
				"as an expression, and MySQL stamps an expression default with the DDL " +
				"connection's character set. The catalog reads _utf8mb4'{}' where the other " +
				"three read '{}'. Same effect, different recorded text, and nothing exercises " +
				"the default on any engine because every insert supplies a value.",
			Count:  1,
			Digest: "3dcfa8347268e73a",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.MySQL) &&
					d.Table == "audit_logs" && d.Object == "details" &&
					strings.Contains(d.Says[data.MySQL], "_utf8mb4")
			},
		},
		{
			Name:  "mysql: clients.disabled_sign_in_methods records its default with a charset introducer",
			Why:   "Migration 000115 uses the LONGTEXT expression default ('[]'). MySQL records the charset alongside the same empty array.",
			Count: 1, Digest: "fc41d650a6c7a75d",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.MySQL) &&
					d.Table == "clients" && d.Object == "disabled_sign_in_methods" &&
					strings.Contains(d.Says[data.MySQL], "_utf8mb4")
			},
		},
		{
			Name: "mysql: brands.footer_links records its default with a charset introducer",
			Why: "The rule above, for the second LONGTEXT column with a default: 000092 writes " +
				"the empty list of links as the expression ('[]') for the same reason, and the " +
				"catalog reads _utf8mb4'[]' where the other three read '[]'. Kept apart from it so " +
				"the two counts move independently. The default only fills the brands that " +
				"predate the column; every insert supplies a value.",
			Count:  1,
			Digest: "61b79fb0ba77e180",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.MySQL) &&
					d.Table == "brands" && d.Object == "footer_links" &&
					strings.Contains(d.Says[data.MySQL], "_utf8mb4")
			},
		},
		{
			Name: "mysql: brands.custom_css records its default with a charset introducer",
			Why: "The rule above, for the third LONGTEXT column with a default: 000094 writes " +
				"no CSS as the expression ('') for the same reason, and the catalog reads " +
				"_utf8mb4'' where the other three read ''. Kept apart so the counts move " +
				"independently. The default only fills the brands that predate the column; " +
				"every insert supplies a value.",
			Count:  1,
			Digest: "149c312a661d6fa8",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.MySQL) &&
					d.Table == "brands" && d.Object == "custom_css" &&
					strings.Contains(d.Says[data.MySQL], "_utf8mb4")
			},
		},
		{
			Name: "mysql: settings.sign_in_methods_level_1 records its default with a charset introducer",
			Why: "The rule above, for the fourth LONGTEXT column with a default: 000114 writes " +
				"the default level-1 list as the expression ('[\"pwd\"]') for the same reason, and " +
				"the catalog reads _utf8mb4'[\"pwd\"]' where the other three read '[\"pwd\"]'. Kept " +
				"apart so the counts move independently.",
			Count:  1,
			Digest: "6b3ab10031395879",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.MySQL) &&
					d.Table == "settings" && d.Object == "sign_in_methods_level_1" &&
					strings.Contains(d.Says[data.MySQL], "_utf8mb4")
			},
		},
		{
			Name: "mysql: settings.sign_in_methods_level_2 records its default with a charset introducer",
			Why: "The rule above, for the fifth LONGTEXT column with a default: 000114 writes " +
				"the default level-2 list as the expression ('[\"otp\"]') for the same reason, and " +
				"the catalog reads _utf8mb4'[\"otp\"]' where the other three read '[\"otp\"]'. Kept " +
				"apart so the counts move independently.",
			Count:  1,
			Digest: "36cfac2614fe2ad9",
			Excuses: func(d parityDivergence) bool {
				return d.Axis == parityAxisDefault && oddOneOut(d, data.MySQL) &&
					d.Table == "settings" && d.Object == "sign_in_methods_level_2" &&
					strings.Contains(d.Says[data.MySQL], "_utf8mb4")
			},
		},
	}
}

// TestSchemaParity_AllowlistRefusesATwoEngineDivergence pins the boundary every rule above
// rests on: a rule excuses one engine's idiom, and stops excusing anything the moment a
// second engine drifts onto the same answer.
//
// The fixture is the defect this stage found, restored: audit_logs.details declared TEXT on
// MySQL capped it at 64 KiB while SQLite declared no length and the other two were
// unbounded. Two engines out of line rather than one, and no rule may excuse it, because the
// SQLite reading and the MySQL reading are the same words for two entirely different facts.
// Migration 000042 is what fixed it; this is what would have caught it.
func TestSchemaParity_AllowlistRefusesATwoEngineDivergence(t *testing.T) {
	before := parityDivergence{
		Table: "audit_logs", Object: "details", Axis: parityAxisType,
		Says: map[data.Dialect]string{
			data.SQLite:   "string(no declared length)",
			data.MySQL:    "string(65535)",
			data.Postgres: "string(unbounded)",
			data.MSSQL:    "string(unbounded)",
		},
	}
	_, unexcused, conflicts := applyAllowlist([]parityDivergence{before}, parityAllowlist())
	require.Empty(t, conflicts, "the fixture must not be excused twice either")
	require.Len(t, unexcused, 1,
		"MySQL's 64 KiB ceiling was a defect and no allowlist rule may cover it: %v", unexcused)

	// The same divergence after 000042, where MySQL agrees with the two unbounded engines
	// and SQLite's undeclared length is the only idiom left. That one IS excused, which is
	// what says the rule above is refusing the second odd engine rather than the shape.
	after := before
	after.Says = map[data.Dialect]string{
		data.SQLite:   "string(no declared length)",
		data.MySQL:    "string(unbounded)",
		data.Postgres: "string(unbounded)",
		data.MSSQL:    "string(unbounded)",
	}
	_, unexcused, conflicts = applyAllowlist([]parityDivergence{after}, parityAllowlist())
	require.Empty(t, conflicts)
	require.Emptyf(t, unexcused,
		"after 000042 only SQLite is out of line, which the missing-length rule covers")
}

// oddOneOut reports whether want is the only engine giving a different answer, which is the
// shape every rule above is written for: three engines agreeing and one idiom.
//
// Rules ask this rather than naming the three agreeing answers one by one, so a second engine
// drifting onto the odd one's answer stops being excused instead of being absorbed. That is
// not hypothetical: audit_logs.details had SQLite declaring no length, MySQL capped at 64 KiB
// and the other two unbounded, which is two odd ones out and a defect that #284 fixed rather
// than allowlisted (migration 000042).
func oddOneOut(d parityDivergence, want data.Dialect) bool {
	var others []string
	for _, dialect := range parityDialects {
		if dialect == want {
			continue
		}
		others = append(others, d.Says[dialect])
	}
	for _, s := range others {
		if s != others[0] || s == d.Says[want] {
			return false
		}
	}
	return true
}
