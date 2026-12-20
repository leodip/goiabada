package integration

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The settings row (settings.id = 1) is one row every test on this server shares. The server reads
// it on every request, so a value a test leaves there is the value every later test runs against:
// before #433 the general settings tests left global PKCE off and the issuer rewritten for the
// rest of the tier, and a test that assumed the seeded session lifetime failed or passed depending
// on which files had run first. So a test that changes the row, through the admin API or directly,
// calls restoreSettings or changeSettings before its first change, and TestMain refuses a run that
// ends with the row different from how it began.

// restoreSettings reads the settings row and registers a cleanup that writes it back when the test
// ends, however it ends, and answers a copy the test may change and write. Call it before the first
// change, and in the parent of any subtests that change the row, since a cleanup runs once its test
// and every subtest of it are done. Cleanups run last-registered first, so a test that calls it
// twice ends with the row it found at the first call.
//
// last_cleanup_at is left as the cleanup finds it: the background worker claims its runs through
// that column (Database.TryClaimCleanupRun), so it is the server's, not the test's, to write, and
// UpdateSettings never writes it (it is dont-update, #407), so writing the snapshot back cannot
// move a claim made meanwhile.
func restoreSettings(t *testing.T) *record.Settings {
	t.Helper()

	found, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	require.NotNil(t, found)

	snapshot := *found
	snapshot.SMTPPasswordEncrypted = bytes.Clone(found.SMTPPasswordEncrypted)
	snapshot.TurnstileSecretKeyEncrypted = bytes.Clone(found.TurnstileSecretKeyEncrypted)

	t.Cleanup(func() {
		assert.NoError(t, database.UpdateSettings(context.Background(), nil, &snapshot),
			"unable to restore the settings row")
	})

	return found
}

// changeSettings is restoreSettings followed by one direct write: edit changes the copy, the copy
// is written, and the row as written is answered.
func changeSettings(t *testing.T, edit func(settings *record.Settings)) *record.Settings {
	t.Helper()

	settings := restoreSettings(t)
	edit(settings)
	require.NoError(t, database.UpdateSettings(context.Background(), nil, settings))
	return settings
}

// settingsColumnsNoTestOwns are the fields settingsChanges skips: the key, the two timestamps the
// seeder and UpdateSettings write, the column the background worker claims its runs through, and
// the legacy key column. Two of them UpdateSettings never writes, being dont-update: last_cleanup_at,
// which TryClaimCleanupRun alone writes (#407), and the legacy key column.
var settingsColumnsNoTestOwns = map[string]bool{
	"ID":                     true,
	"CreatedAt":              true,
	"UpdatedAt":              true,
	"LastCleanupAt":          true,
	"AESEncryptionKeyLegacy": true,
}

// settingsChanges answers one line per field that differs between two reads of the settings row,
// skipping settingsColumnsNoTestOwns. It walks the struct rather than naming fields, so a column
// added later is compared without anyone remembering to list it here. A byte slice is compared by
// content, since a driver may read an empty blob back as nil, and is not printed, since the ones
// there are the encrypted SMTP password and Turnstile secret key.
func settingsChanges(before, after *record.Settings) []string {
	beforeValue, afterValue := reflect.ValueOf(*before), reflect.ValueOf(*after)
	fields := beforeValue.Type()

	var changes []string
	for i := range fields.NumField() {
		name := fields.Field(i).Name
		if settingsColumnsNoTestOwns[name] {
			continue
		}
		was, is := beforeValue.Field(i).Interface(), afterValue.Field(i).Interface()
		if wasBytes, ok := was.([]byte); ok {
			if !bytes.Equal(wasBytes, is.([]byte)) {
				changes = append(changes, name+" changed")
			}
			continue
		}
		if !reflect.DeepEqual(was, is) {
			changes = append(changes, fmt.Sprintf("%s was %v, is %v", name, was, is))
		}
	}
	return changes
}

// accountDeletionOf is a general settings save's accountDeletionEnabled, which the PUT requires
// (#783 decision 5).
func accountDeletionOf(enabled bool) *bool {
	return &enabled
}

// accountHubOf is a general settings save's accountHubEnabled, which the PUT requires (#1276).
func accountHubOf(enabled bool) *bool {
	return &enabled
}
