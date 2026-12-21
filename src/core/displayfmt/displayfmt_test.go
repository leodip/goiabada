package displayfmt_test

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/displayfmt"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestDisplayFmt_TimeAndSince(t *testing.T) {
	instant := time.Date(2026, 9, 14, 21, 3, 7, 0, time.UTC)
	en := i18n.WithLocale(context.Background(), false, "en")
	pt := i18n.WithLocale(context.Background(), false, "pt-BR")

	assert.Empty(t, displayfmt.FormatDateTime(en, nil))
	assert.Equal(t, "09/14/2026 9:03 PM", displayfmt.FormatDateTime(en, &instant))
	assert.Equal(t, "14/09/2026 21:03", displayfmt.FormatDateTime(pt, &instant))
	assert.Equal(t, "2026-09-14 21:03", displayfmt.FormatDateTimeIn("common.datetime.layout", instant))
	assert.Equal(t, "14 September 2026", displayfmt.FormatLongDate(en, &instant))
	assert.Equal(t, "14 de setembro de 2026", displayfmt.FormatLongDate(pt, &instant))

	then := instant.Add(-3 * time.Hour)
	assert.Equal(t, "3\u00a0hours\u00a0ago", displayfmt.FormatSince(en, &then, instant))
	future := instant.Add(5 * time.Second)
	assert.Equal(t, "just\u00a0now", displayfmt.FormatSince(en, &future, instant))
}

func TestDisplayFmt_SessionRememberedBrowserAndScopes(t *testing.T) {
	en := i18n.WithLocale(context.Background(), false, "en")
	assert.Equal(t, "Firefox Desktop Linux", displayfmt.SessionDevice(en, "Firefox", "Desktop", "Linux"))
	assert.Equal(t, "Unknown", displayfmt.SessionDevice(en, "Unknown", "unknown", ""))
	assert.Equal(t, "Unknown browser", displayfmt.RememberedBrowserName(en, "Unknown"))
	assert.Equal(t, "Unknown OS", displayfmt.RememberedBrowserOS(en, ""))
	assert.Equal(t, "Chrome (macOS)", displayfmt.RememberedBrowserLabel(en, "Chrome", "macOS"))
	assert.Equal(t, []displayfmt.ScopeWord{
		{Scope: "openid", Description: "Identify you by an ID unique to your account"},
		{Scope: "authserver:manage-account", Description: "Manage your profile for you: change your profile, phone, address and picture, see the legal documents you accepted, and check whether you have recovery codes."},
		{Scope: "billing:read", Description: "Permission read on resource billing"},
		{Scope: "custom", Description: ""},
	}, displayfmt.ScopeList(en, "openid authserver:manage-account billing:read custom"))
	assert.Equal(t, []displayfmt.ScopeWord{
		{Scope: "authserver:manage-account", Description: "Manage your account for you: change your profile, phone, address and picture, see and sign out your sessions, view and forget your remembered browsers, and see and disconnect the applications connected to your account. With a recent sign-in, it can also change your email, sign-in name, password, two-factor authentication and recovery codes, and download your account data."},
	}, displayfmt.ScopeList(en, "authserver:manage-account", true))
}
