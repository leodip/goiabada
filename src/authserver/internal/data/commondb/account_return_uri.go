package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// accountReturnURIColumns is the client_account_return_uris table as scanAccountReturnURI reads it.
var accountReturnURIColumns = columnList{
	sqlite:   "id, created_at, uri, client_id",
	mysql:    "id, created_at, uri, client_id",
	postgres: "id, created_at, uri, client_id",
	mssql:    "id, created_at, uri, client_id",
}

// scanAccountReturnURI reads one row selected with accountReturnURIColumns.
func scanAccountReturnURI(row rowScanner, accountReturnURI *record.AccountReturnURI) error {
	return row.Scan(
		&accountReturnURI.ID,
		&accountReturnURI.CreatedAt,
		&accountReturnURI.URI,
		&accountReturnURI.ClientID,
	)
}

var insertAccountReturnURI = statement{
	sqlite:   "INSERT INTO client_account_return_uris (created_at, uri, client_id) VALUES (?, ?, ?)",
	mysql:    "INSERT INTO client_account_return_uris (created_at, uri, client_id) VALUES (?, ?, ?)",
	postgres: "INSERT INTO client_account_return_uris (created_at, uri, client_id) VALUES ($1, $2, $3) RETURNING id",
	mssql:    "INSERT INTO client_account_return_uris (created_at, uri, client_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3)",
}

var selectAccountReturnURIsByClientID = statement{
	sqlite:   "SELECT " + accountReturnURIColumns.sqlite + " FROM client_account_return_uris WHERE client_id = ?",
	mysql:    "SELECT " + accountReturnURIColumns.mysql + " FROM client_account_return_uris WHERE client_id = ?",
	postgres: "SELECT " + accountReturnURIColumns.postgres + " FROM client_account_return_uris WHERE client_id = $1",
	mssql:    "SELECT " + accountReturnURIColumns.mssql + " FROM client_account_return_uris WHERE client_id = @p1",
}

var deleteAccountReturnURI = statement{
	sqlite:   "DELETE FROM client_account_return_uris WHERE id = ?",
	mysql:    "DELETE FROM client_account_return_uris WHERE id = ?",
	postgres: "DELETE FROM client_account_return_uris WHERE id = $1",
	mssql:    "DELETE FROM client_account_return_uris WHERE id = @p1",
}

func (d *Database) CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error {
	if accountReturnURI.ClientID == 0 {
		return errs.New("client id must be greater than 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := accountReturnURI.CreatedAt
	accountReturnURI.CreatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertAccountReturnURI, "accountReturnURI",
		accountReturnURI.CreatedAt, accountReturnURI.URI, accountReturnURI.ClientID)
	if err != nil {
		accountReturnURI.CreatedAt = originalCreatedAt
		return err
	}

	accountReturnURI.ID = id
	return nil
}

func (d *Database) GetAccountReturnURIsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.AccountReturnURI, error) {
	return queryAll(ctx, d, tx, []record.AccountReturnURI{}, selectAccountReturnURIsByClientID.text(d.Dialect),
		[]any{clientID}, scanAccountReturnURI, "accountReturnURI")
}

func (d *Database) DeleteAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURIID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteAccountReturnURI.text(d.Dialect), accountReturnURIID)
	if err != nil {
		return errs.Wrap(err, "unable to delete accountReturnURI")
	}

	return nil
}
