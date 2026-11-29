package apihandlers

import (
	"net/http"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// The support phone's refusal gives an example number, the one the hint under the field gives in
// the reader's language, as the sentence's value. Written into an Arabic sentence as text, its
// digits would follow the Arabic word before them and be read as Arabic numbers, which the spaces
// between its groups do not hold together, so "+44 20 7946 0958" would draw its groups in reverse
// with its plus sign at the wrong end (#667). As a value, the Arabic sentence isolates it left to
// right, as the hint does, and English reads as it did. Korean's gives Korean's example, as its
// hint does.
func TestBrandFooter_ThePhoneRefusalGivesTheHintsExampleAsItsValue(t *testing.T) {
	for _, c := range []struct{ language, want string }{
		{"en", "Enter the support phone number in international format: + and the country code, then the number, " +
			"at most 15 digits in all, such as +44 20 7946 0958."},
		{"ar", "يرجى إدخال رقم هاتف الدعم بالتنسيق الدولي: علامة + ورمز الدولة، ثم الرقم، بحد أقصى 15 رقمًا إجمالًا، مثل " +
			"\u2066+44 20 7946 0958\u2069."},
		{"ko", "지원 전화번호를 국제 형식으로 입력하세요. +와 국가 번호 다음에 번호를 쓰며, 모두 합쳐 최대 15자리입니다(예: +82 2 1234 5678)."},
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
