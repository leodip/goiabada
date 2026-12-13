package render

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionDevice(t *testing.T) {
	const (
		lri = "\u2066"
		fsi = "\u2068"
		pdi = "\u2069"
	)

	inLang := func(tag string) context.Context {
		return i18n.WithLocale(context.Background(), true, tag)
	}

	tests := []struct {
		name       string
		lang       string
		deviceName string
		deviceType string
		deviceOS   string
		want       string
	}{
		{"en desktop", "en", "Chrome 120", "Desktop", "Linux", "Chrome 120 Desktop Linux"},
		{"en mobile", "en", "Safari 17", "Mobile", "iOS", "Safari 17 Mobile iOS"},
		{"en tablet", "en", "Safari 17", "Tablet", "iOS", "Safari 17 Tablet iOS"},
		{"en unknown category", "en", "curl 8.5.0", "unknown", "", "curl 8.5.0 Unknown"},
		{"en unknown name with desktop", "en", "Unknown", "Desktop", "Linux", "Unknown Desktop Linux"},
		{"en both unknown fallbacks", "en", "Unknown", "unknown", "", "Unknown"},
		{"en both unknown with os", "en", "Unknown", "unknown", "Linux", "Unknown Linux"},
		{"pt-BR desktop", "pt-BR", "Chrome 120", "Desktop", "Linux", "Chrome 120 Computador Linux"},
		{"pt-BR mobile", "pt-BR", "Safari 17", "Mobile", "iOS", "Safari 17 Dispositivo móvel iOS"},
		{"pt-BR tablet", "pt-BR", "Safari 17", "Tablet", "iOS", "Safari 17 Tablet iOS"},
		{"pt-BR unknown category", "pt-BR", "curl 8.5.0", "unknown", "", "curl 8.5.0 Desconhecido"},
		{"ja desktop", "ja", "Firefox", "Desktop", "Linux", "Firefox デスクトップ Linux"},
		{"ja mobile", "ja", "Safari", "Mobile", "iOS", "Safari モバイル iOS"},
		{"ja tablet", "ja", "Safari", "Tablet", "iOS", "Safari タブレット iOS"},
		{"ja unknown name", "ja", "Unknown", "Desktop", "Windows", "不明 デスクトップ Windows"},
		{"ja both unknown", "ja", "Unknown", "unknown", "", "不明"},
		{"unfamiliar stored type kept intact", "ja", "Chrome 120", "SmartTV", "Linux", "Chrome 120 SmartTV Linux"},
		{"lowercase desktop treated as unfamiliar", "ja", "Chrome 120", "desktop", "Linux", "Chrome 120 desktop Linux"},
		{"non-exact Unknown name kept intact", "ja", "Unknown Browser", "Desktop", "Linux", "Unknown Browser デスクトップ Linux"},
		{"lowercase unknown name kept intact", "ja", "unknown", "Desktop", "Linux", "unknown デスクトップ Linux"},
		{"empty type and os omit extra spaces", "ja", "Chrome 120", "", "", "Chrome 120"},
		{"empty name and os", "ja", "", "Tablet", "", "タブレット"},
		{"all empty stays empty", "ja", "", "", "", ""},
		{"whitespace-only fields omitted", "ja", "   ", "\t", " ", ""},
		{"ar isolates raw latin parts around translated category", "ar", "Chrome 120", "Desktop", "Linux (x64)", lri + "Chrome 120" + pdi + " سطح المكتب " + lri + "Linux (x64)" + pdi},
		{"ar isolates unfamiliar stored type", "ar", "Chrome 120", "SmartTV", "FreeBSD", lri + "Chrome 120" + pdi + " " + lri + "SmartTV" + pdi + " " + lri + "FreeBSD" + pdi},
		{"ar uses FSI for raw arabic brand", "ar", "متصفح (v2)", "Desktop", "Linux", fsi + "متصفح (v2)" + pdi + " سطح المكتب " + lri + "Linux" + pdi},
		{"ar unknown name and category stay un-isolated", "ar", "Unknown", "unknown", "", "غير معروف"},
		{"ar unknown name with raw os", "ar", "Unknown", "Desktop", "Linux", "غير معروف سطح المكتب " + lri + "Linux" + pdi},
		{"ar hostile markup stays raw for html/template escaping", "ar", "<script>x</script>", "Desktop", "Linux", lri + "<script>x</script>" + pdi + " سطح المكتب " + lri + "Linux" + pdi},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, SessionDevice(inLang(tc.lang), tc.deviceName, tc.deviceType, tc.deviceOS))
		})
	}
}

func TestSessionDeviceFuncMap(t *testing.T) {
	fn, ok := templateFuncMap["SessionDevice"].(func(context.Context, string, string, string) string)
	require.True(t, ok, `templateFuncMap["SessionDevice"] must be func(context.Context, string, string, string) string`)

	ctx := i18n.WithLocale(context.Background(), true, "ja")
	assert.Equal(t, "Firefox デスクトップ Linux", fn(ctx, "Firefox", "Desktop", "Linux"))
}
