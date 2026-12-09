package commondb

import (
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/stretchr/testify/assert"
)

// TestStatement_TextIsTheDialectsOwnVersion pins which field each dialect reads, so a swap in the
// switch is caught here rather than by the one engine it sends the wrong text to.
func TestStatement_TextIsTheDialectsOwnVersion(t *testing.T) {
	s := statement{sqlite: "on sqlite", mysql: "on mysql", postgres: "on postgres", mssql: "on mssql"}
	assert.Equal(t, "on sqlite", s.text(data.SQLite))
	assert.Equal(t, "on mysql", s.text(data.MySQL))
	assert.Equal(t, "on postgres", s.text(data.Postgres))
	assert.Equal(t, "on mssql", s.text(data.MSSQL))
	assert.Empty(t, s.text(data.Dialect("oracle")), "an unknown engine is sent nothing it could run")

	l := columnList{sqlite: "a", mysql: "`b`", postgres: `"c"`, mssql: `"d"`}
	assert.Equal(t, "`b`", l.text(data.MySQL))
	assert.Equal(t, `"d"`, l.text(data.MSSQL))
}

// TestInList_WritesEachEnginesPlaceholders is the IN-list helper against each engine's style,
// written out here rather than computed: `?` on SQLite and MySQL, `$n` on PostgreSQL and `@pn` on
// SQL Server, numbered from the first argument the list binds.
func TestInList_WritesEachEnginesPlaceholders(t *testing.T) {
	assert.Equal(t, "id IN (?, ?, ?)", inList(data.SQLite, "id", 1, 3))
	assert.Equal(t, "id IN (?, ?, ?)", inList(data.MySQL, "id", 1, 3))
	assert.Equal(t, "id IN ($1, $2, $3)", inList(data.Postgres, "id", 1, 3))
	assert.Equal(t, "id IN (@p1, @p2, @p3)", inList(data.MSSQL, "id", 1, 3))

	assert.Equal(t, "user_id IN ($3, $4)", inList(data.Postgres, "user_id", 3, 2),
		"a list after two other arguments numbers from the third")
	assert.Equal(t, "user_id IN (@p3, @p4)", inList(data.MSSQL, "user_id", 3, 2))
	assert.Equal(t, "user_id IN (?, ?)", inList(data.MySQL, "user_id", 3, 2),
		"an unnumbered placeholder is the same wherever it sits")
	assert.Equal(t, "id IN ($1)", inList(data.Postgres, "id", 1, 1))
}

// TestInList_AnEmptyListMatchesNothing: `IN ()` is a syntax error on every engine, so an empty
// list is a predicate no row satisfies.
func TestInList_AnEmptyListMatchesNothing(t *testing.T) {
	for _, dialect := range allDialects {
		assert.Equal(t, "0 = 1", inList(dialect, "id", 1, 0), string(dialect))
	}
}
