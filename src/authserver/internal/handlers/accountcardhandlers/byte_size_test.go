package accountcardhandlers

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestFormatByteSize(t *testing.T) {
	en := i18n.WithLocale(context.Background(), true, "en")

	for _, tc := range []struct {
		name  string
		bytes int64
		want  string
	}{
		{"negative clamped to zero", -5, "0 B"},
		{"zero", 0, "0 B"},
		{"one byte", 1, "1 B"},
		{"sub-kib", 512, "512 B"},
		{"max bytes before kib", 1023, "1023 B"},
		{"exact 1 kib", 1024, "1 KB"},
		{"just above 1 kib trims .0", 1025, "1 KB"},
		{"fractional kib", 1536, "1.5 KB"},
		{"512 kib", 512 * 1024, "512 KB"},
		{"max kib before mib truncates", 1024*1024 - 1, "1023.9 KB"},
		{"exact 1 mib", 1024 * 1024, "1 MB"},
		{"fractional mib", 1536 * 1024, "1.5 MB"},
		{"default 3 mib", 3 * 1024 * 1024, "3 MB"},
		{"decimal 5000000 truncates instead of rounding up", 5_000_000, "4.7 MB"},
		{"5 mib", 5 * 1024 * 1024, "5 MB"},
		{"exact 1 gib", 1024 * 1024 * 1024, "1 GB"},
		{"fractional gib", 1536 * 1024 * 1024, "1.5 GB"},
		{"max configured upload size has no overflow or sci notation", config.MaxProfilePictureMaxSizeBytes, "8589934591.9 GB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, formatByteSize(en, tc.bytes))
		})
	}
}

func TestFormatByteSize_Locales(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lang  string
		bytes int64
		want  string
	}{
		{"german uses comma decimal separator", "de", 1536 * 1024, "1,5 MB"},
		{"swahili places unit before value", "sw", 3 * 1024 * 1024, "MB 3"},
		{"arabic keeps whole number un-isolated with arabic unit", "ar", 3 * 1024 * 1024, "3 ميغابايت"},
		{"korean joins value and unit without space", "ko", 3 * 1024 * 1024, "3MB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := i18n.WithLocale(context.Background(), true, tc.lang)
			assert.Equal(t, tc.want, formatByteSize(ctx, tc.bytes))
		})
	}
}
