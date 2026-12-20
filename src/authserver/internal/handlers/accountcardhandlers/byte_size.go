package accountcardhandlers

import (
	"context"
	"strconv"

	"github.com/leodip/goiabada/core/i18n"
)

const (
	defaultProfilePictureMaxSizeBytes int64 = 3 * 1024 * 1024

	kibBytes int64 = 1 << 10
	mibBytes int64 = 1 << 20
	gibBytes int64 = 1 << 30

	keyDecimalSeparator = "common.decimal_separator"
	keyFileSizeB        = "common.file_size.b"
	keyFileSizeKB       = "common.file_size.kb"
	keyFileSizeMB       = "common.file_size.mb"
	keyFileSizeGB       = "common.file_size.gb"
)

func (d *Deps) profilePictureMaxSizeBytes() int64 {
	if d.ProfilePictureMaxSizeBytes > 0 {
		return d.ProfilePictureMaxSizeBytes
	}
	return defaultProfilePictureMaxSizeBytes
}

// formatByteSize formats a byte count using binary (1024-based) thresholds and
// the active locale's unit convention and decimal separator. Fractional values
// are truncated to one decimal place (with trailing ".0" omitted) so the
// displayed cap never exceeds the enforced byte limit.
func formatByteSize(ctx context.Context, bytes int64) string {
	if bytes < 0 {
		bytes = 0
	}
	if bytes < kibBytes {
		return i18n.T(ctx, keyFileSizeB, map[string]any{"value": bytes})
	}

	var unit int64
	var key string
	switch {
	case bytes < mibBytes:
		unit, key = kibBytes, keyFileSizeKB
	case bytes < gibBytes:
		unit, key = mibBytes, keyFileSizeMB
	default:
		unit, key = gibBytes, keyFileSizeGB
	}

	whole := bytes / unit
	tenths := (bytes % unit) * 10 / unit
	if tenths == 0 {
		// Pass exact integers as int64 so right-to-left catalogs keep plain
		// numbers un-isolated per i18n.T's rule.
		return i18n.T(ctx, key, map[string]any{"value": whole})
	}

	sep := i18n.T(ctx, keyDecimalSeparator)
	if sep == keyDecimalSeparator {
		sep = "."
	}
	val := strconv.FormatInt(whole, 10) + sep + strconv.Itoa(int(tenths))
	return i18n.T(ctx, key, map[string]any{"value": val})
}
