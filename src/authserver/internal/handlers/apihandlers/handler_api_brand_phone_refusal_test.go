package apihandlers

import (
	"net/http"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// The support phone's refusal shows an example number in English. Written into an Arabic sentence
// as text, its digits would follow the Arabic word before them and be read as Arabic numbers, which
// the spaces between its groups do not hold together, so "+44 20 7946 0958" would draw its groups in
// reverse with its plus sign at the wrong end (#667 slice 8). A refusal's text cannot isolate a value
// in the reader's own language, so the Arabic sentence names no example: the hint under the field,
// which the console shows beside the refusal, gives one, isolated left to right. English reads as it
// did.
func TestBrandFooter_ThePhoneRefusalWritesNoNumberIntoArabic(t *testing.T) {
	for _, c := range []struct{ language, want string }{
		{"en", "Enter the support phone number in international format: + and the country code, then the number, " +
			"at most 15 digits in all, such as +44 20 7946 0958."},
		{"ar", "يرجى إدخال رقم هاتف الدعم بالتنسيق الدولي: علامة + ورمز الدولة، ثم الرقم، بحد أقصى 15 رقمًا إجمالًا."},
	} {
		t.Run(c.language, func(t *testing.T) {
			req := brandRequest(t, http.MethodPost, withContact("supportPhone", "555 0100"))
			req = req.WithContext(i18n.WithLocale(req.Context(), true, c.language))

			status, answer := serveBrand(HandleBrandCreatePost(datamocks.NewDatabase(t), handlersmocks.NewAuditLogger(t), brandBaseURL), req)

			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "handler.brand.support_phone_invalid", errorCode(answer))
			assert.Equal(t, c.want, answer["error_description"])
		})
	}
}
