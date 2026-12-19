package render

import (
	"context"

	"github.com/leodip/goiabada/core/displayfmt"
)

func refCountry(ctx context.Context, alpha2, fallback string) string {
	return displayfmt.RefCountry(ctx, alpha2, fallback)
}

func refPhoneCountry(ctx context.Context, emoji, alpha2, callingCode, fallback string) string {
	return displayfmt.RefPhoneCountry(ctx, emoji, alpha2, callingCode, fallback)
}

func refTimezone(ctx context.Context, zoneID, countryCode, countryName, comments string) string {
	return displayfmt.RefTimezone(ctx, zoneID, countryCode, countryName, comments)
}
