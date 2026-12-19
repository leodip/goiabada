package record

import "database/sql"

// AccountReturnURI is one of a client's Account return URIs: an address an authserver-hosted
// single-card account screen may send the browser back to after completion or cancellation (#1275).
// Kept apart from RedirectURI (so authorization codes can never target settings pages) and from
// PostLogoutRedirectURI. Its uri column is as wide as redirect_uris.uri, so RedirectURIMaxBytes
// and RedirectURIsMaxPerClient bound its saves too.
type AccountReturnURI struct {
	ID        int64        `db:"id" fieldtag:"pk"`
	CreatedAt sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	URI       string       `db:"uri"`
	ClientID  int64        `db:"client_id"`
}
