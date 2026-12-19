package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/personname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sign-in page asked for in Korean, through ui_locales or the browser, by Chrome's Korean list,
// by a regional tag of North Korea, or listed after a language Goiabada does not ship, is drawn in
// Korean with its refusal. Japanese listed before Korean reads Japanese (#664).
func TestKorean_SignInPageUsesQueryOrKoreanHeader(t *testing.T) {
	korean := struct{ lang, title, email, password, no string }{"ko", "로그인", "이메일 주소", "비밀번호", "인증에 실패했습니다."}
	japanese := struct{ lang, title, email, password, no string }{"ja", "ログイン", "メールアドレス", "パスワード", "認証に失敗しました。"}
	for _, tc := range []struct {
		target, accept string
		want           struct{ lang, title, email, password, no string }
	}{
		{"/auth/pwd?ui_locales=ko", "en", korean},
		{"/auth/pwd?ui_locales=ko-KR", "en", korean},
		{"/auth/pwd", "ko-KR", korean},
		{"/auth/pwd", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7", korean},
		{"/auth/pwd", "ko-KP", korean},
		{"/auth/pwd", "sv-SE,ko;q=0.9", korean},
		{"/auth/pwd", "ja,ko;q=0.9", japanese},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
			req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
			buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
				"layouts/auth_layout.html", "auth_pwd.html", map[string]interface{}{
					"error": i18n.NewLocalizedError(i18n.ErrCodeLoginAuthFailed, nil).Localize(req.Context()),
				})
			require.NoError(t, err)
			assert.Contains(t, buf.String(), `<html lang="`+tc.want.lang+`"`)
			assert.Contains(t, buf.String(), `>`+tc.want.title+`</h1>`)
			assert.Contains(t, buf.String(), `>`+tc.want.title+`</button>`)
			assert.Contains(t, buf.String(), `for="email">`+tc.want.email+`</label>`)
			assert.Contains(t, buf.String(), `for="password">`+tc.want.password+`</label>`)
			assert.Contains(t, buf.String(), tc.want.no)
		})
	}
}

// Every email, sent from its built-in definition (#818), follows a recipient reading Korean, in its
// own tag and in ko-KR and ko-KP: the subject, the language the email is marked with, and a
// sentence of the body, the activation link's and the verification code's saying how long they
// last with the number joined to its unit, and the recovery code notice's giving the codes left
// with their counter.
func TestKorean_EveryDefinedEmailFollowsTheRecipient(t *testing.T) {
	assertDefinedEmailsFollowTheRecipient(t, []string{"ko", "ko-KR", "ko-KP"}, "ko", []definedEmail{
		{emailtemplate.ActivationLink, "계정을 활성화하세요", "이 링크는 5분 후에 만료됩니다."},
		{emailtemplate.RegistrationExistingAccount, "이미 계정이 있습니다", "이 주소에는 이미 계정이 있으므로 새 계정은 만들어지지 않았습니다."},
		{emailtemplate.Welcome, "환영합니다!", "축하합니다! 계정이 만들어졌습니다."},
		{emailtemplate.VerificationCode, "이메일 주소 확인 - 코드 482915", "이 코드는 5분 후에 만료됩니다."},
		{emailtemplate.NewUserSetup, "Acme Portal - 새 계정의 비밀번호를 만드세요", "아래 링크를 클릭하여 비밀번호를 만들 수 있습니다."},
		{emailtemplate.TestEmail, "Acme Portal - 테스트 이메일", "Acme Portal에서 보낸 테스트 이메일입니다."},
		{emailtemplate.UsernameChanged, "사용자 이름이 변경되었습니다", "즉시 관리자에게 문의하세요."},
		{emailtemplate.EmailAddressChanged, "이메일 주소가 변경되었습니다", "Acme Portal 계정의 이메일 주소가 변경되었습니다."},
		{emailtemplate.PasswordChanged, "비밀번호가 변경되었습니다", "다른 사람이 계정을 사용하고 있을 수 있습니다."},
		{emailtemplate.PasswordChangedByAdministrator, "관리자가 비밀번호를 변경했습니다", "관리자가 Acme Portal 계정의 비밀번호를 변경했습니다."},
		{emailtemplate.PasswordReset, "비밀번호가 재설정되었습니다", "다른 사람이 이메일을 읽고 계정을 사용할 수 있는 상황일 수 있습니다."},
		{emailtemplate.OTPEnabled, "인증 앱이 설정되었습니다", "계정에 인증 앱이 설정되었습니다."},
		{emailtemplate.OTPDisabled, "인증 앱이 삭제되었습니다", "계정에서 인증 앱이 삭제되었습니다."},
		{emailtemplate.OTPDisabledByAdministrator, "관리자가 인증 앱을 삭제했습니다", "계정에서 인증 앱을 삭제했습니다."},
		{emailtemplate.RecoveryCodeUsed, "로그인에 복구 코드가 사용되었습니다", "사용하지 않은 복구 코드가 3개 남아 있습니다."},
		{emailtemplate.RecoveryCodesCreated, "복구 코드가 생성되었습니다", "계정의 복구 코드 세트가 생성되었습니다."},
		{emailtemplate.RecoveryCodesRemoved, "복구 코드가 삭제되었습니다", "계정에서 복구 코드가 삭제되었습니다. 이 코드로는 더 이상 로그인할 수 없습니다."},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "관리자가 복구 코드를 삭제했습니다", "계정에서 복구 코드를 삭제했습니다. 이 코드로는 더 이상 로그인할 수 없습니다."},
		{emailtemplate.RecoveryCodesLockout, "복구 코드 사용이 중지되었습니다", "계정의 복구 코드 사용이 중지되었습니다. 올바른 복구 코드도 더 이상 사용할 수 없습니다."},
		{emailtemplate.RecoveryCodesReplaced, "복구 코드가 교체되었습니다", "이전 복구 코드는 사용 여부와 관계없이 더 이상 사용할 수 없습니다."},
		{emailtemplate.OTPLockout, "잘못된 코드가 여러 번 입력되어 인증 앱이 사용 중지되었습니다", "다른 로그인 방법이 있다면 그 방법으로 로그인하거나 복구 코드로 로그인하세요."},
		{emailtemplate.AccountDeleted, "계정이 삭제되었습니다", "다른 사람이 비밀번호를 알고 있었던 것입니다."},
		{emailtemplate.AccountDeletedByAdministrator, "관리자가 계정을 삭제했습니다", "관리자가 Acme Portal 계정을 삭제했습니다."},
		{emailtemplate.PasswordResetLink, "비밀번호 재설정", "아래 링크를 클릭하여 비밀번호를 재설정할 수 있습니다."},
	})
}

// A recipient whose page language is Automatic and whose Language and region is ko, ko-KR or ko-KP
// gets the Korean email, whatever the sender's request read. A recipient named 김 and 민준 is greeted
// "김민준 님, 안녕하세요.", family name first with no space and 님 apart, alone in the first
// paragraph; one with no name is greeted by the address the email is sent to before 님. {{expiry}}
// is joined to its unit, and "감사합니다." closes the email on its own line above the app name, in
// one paragraph (#664 decisions 3 and 5). The activation link, which offers no name, opens
// "안녕하세요.".
func TestKorean_ARecipientIsGreetedByNameWithTheExpiryJoined(t *testing.T) {
	recipients := []struct{ name, greeting string }{
		{personname.FullName("민준", "", "김"), "김민준 님, 안녕하세요."},
		{emailtemplate.RecipientName("", "kim@example.com"), "kim@example.com 님, 안녕하세요."},
	}
	for _, locale := range []string{"ko", "ko-KR", "ko-KP"} {
		for _, recipient := range recipients {
			for _, tc := range []struct {
				expiry time.Duration
				unit   string
			}{
				{5 * time.Minute, "5분"},
				{30 * time.Minute, "30분"},
				{time.Hour, "1시간"},
				{24 * time.Hour, "24시간"},
			} {
				for _, email := range []struct {
					email             *emailtemplate.Email
					subject, greeting string
					sentence          string
				}{
					{emailtemplate.ActivationLink, "계정을 활성화하세요", "안녕하세요.", "이 링크는 " + tc.unit + " 후에 만료됩니다."},
					{emailtemplate.PasswordResetLink, "비밀번호 재설정", recipient.greeting, "이 링크는 " + tc.unit + " 후에 만료됩니다."},
					{emailtemplate.VerificationCode, "이메일 주소 확인 - 코드 482915", recipient.greeting, "이 코드는 " + tc.unit + " 후에 만료됩니다."},
					{emailtemplate.NewUserSetup, "Acme Portal - 새 계정의 비밀번호를 만드세요", recipient.greeting, "이 링크는 " + tc.unit + " 동안 유효합니다."},
				} {
					t.Run(locale+"/"+recipient.greeting+"/"+email.email.ID+"/"+tc.expiry.String(), func(t *testing.T) {
						ctx := reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"})
						sender := httptest.NewRequest(http.MethodPost, "/forgot-password?ui_locales=de", nil).WithContext(ctx)
						sender.Header.Set("Accept-Language", "it")
						ctx = i18n.WithRecipientLanguage(i18n.ResolveRequestLocale(ctx, sender), "", locale)
						values := definitionValues
						values.Name = recipient.name
						values.Expiry = tc.expiry

						message, err := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL).
							RenderEmail(sender.WithContext(ctx), email.email, values)
						require.NoError(t, err)

						assert.Equal(t, email.subject, message.Subject)
						doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
						require.NoError(t, err)
						lang, _ := doc.Find("html").Attr("lang")
						assert.Equal(t, "ko", lang)
						paragraphs := doc.Find("main p")
						require.Positive(t, paragraphs.Length())
						assert.Equal(t, email.greeting, strings.TrimSpace(paragraphs.First().Text()), "the greeting is the first paragraph, alone")
						closing := paragraphs.Last()
						assert.Equal(t, "감사합니다.\nAcme Portal", strings.TrimSpace(closing.Text()), "감사합니다. closes the email above the app name")
						assert.Equal(t, 1, closing.Find("br").Length(), "the app name is on its own line")
						body := doc.Find("main").Text()
						assert.Contains(t, body, email.sentence)
						assert.NotContains(t, body, "민준 김")
						assert.NotContains(t, message.HTML, "{{")
					})
				}
			}
		}
	}
}

// Each bold sentence of a Korean email is drawn bold, with no asterisk left in the email (#664).
func TestKorean_BoldSentencesAreDrawnBold(t *testing.T) {
	for _, tc := range []struct {
		email *emailtemplate.Email
		bold  string
	}{
		{emailtemplate.NewUserSetup, "이 링크는 5분 동안 유효합니다. 링크가 만료되었다면 관리자에게 문의하세요. 관리자가 비밀번호를 설정하거나, 로그인 페이지에서 새 링크를 요청할 수 있게 해 드립니다."},
		{emailtemplate.PasswordResetLink, "비밀번호 재설정을 요청하지 않으셨다면 이 이메일을 무시하세요."},
		{emailtemplate.EmailAddressChanged, "직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.PasswordChanged, "직접 변경하지 않으셨다면 다른 사람이 계정을 사용하고 있을 수 있습니다."},
		{emailtemplate.PasswordChangedByAdministrator, "알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		{emailtemplate.PasswordReset, "직접 재설정하지 않으셨다면 다른 사람이 이메일을 읽고 계정을 사용할 수 있는 상황일 수 있습니다."},
		{emailtemplate.OTPEnabled, "직접 설정하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.OTPDisabled, "직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.OTPDisabledByAdministrator, "알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		{emailtemplate.RecoveryCodeUsed, "본인이 아니라면 다른 사람이 비밀번호를 알고 있으며 복구 코드도 가지고 있을 수 있습니다."},
		{emailtemplate.RecoveryCodesCreated, "알고 계신 내용이 아니라면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.RecoveryCodesRemoved, "알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "알고 계신 내용이 아니라면 관리자에게 문의하세요."},
		{emailtemplate.RecoveryCodesLockout, "알고 계신 내용이 아니라면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.RecoveryCodesReplaced, "직접 만들지 않으셨다면 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.OTPLockout, "이 코드는 비밀번호를 입력한 뒤에만 입력할 수 있으므로, 다른 사람이 비밀번호를 알고 있을 수 있습니다."},
		{emailtemplate.AccountDeleted, "직접 변경하지 않으셨다면 다른 사람이 비밀번호를 알고 있었던 것입니다."},
	} {
		t.Run(tc.email.ID, func(t *testing.T) {
			message := renderDefinition(t, tc.email, "ko-KR", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			var drawn []string
			doc.Find("main strong").Each(func(_ int, s *goquery.Selection) { drawn = append(drawn, s.Text()) })
			assert.Equal(t, []string{tc.bold}, drawn)
			assert.NotContains(t, doc.Find("main").Text(), "**")
		})
	}
}

// Every built-in email but the test email closes "감사합니다." on its own line with the app name on the
// next, in one paragraph, as English closes "Best regards," above it; the test email does not close
// (#664 decision 3).
func TestKorean_EveryEmailButTheTestEmailClosesWithThanks(t *testing.T) {
	for _, email := range emailtemplate.BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			message := renderDefinition(t, email, "ko-KR", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			last := strings.TrimSpace(doc.Find("main p").Last().Text())
			if email == emailtemplate.TestEmail {
				assert.NotContains(t, doc.Find("main").Text(), "감사합니다.")
				return
			}
			assert.Equal(t, "감사합니다.\nAcme Portal", last)
		})
	}
}

// The email layout writes every style inline, so the declaration that breaks a Korean line at a
// space alone is written on the cell that holds the body, for a Korean email alone: a recipient
// reading ko, ko-KR or ko-KP, and the email template editor's preview of the Korean text, whatever
// the administrator reads. An email in any other language carries no word-break at all, since
// keep-all would stop a Japanese or Chinese line from breaking anywhere; the cell keeps the
// overflow-wrap it has today, in every language (#664 decision 7).
func TestKorean_AKoreanEmailsBodyBreaksAtSpaces(t *testing.T) {
	bodyCell := func(t *testing.T, html string) map[string]string {
		t.Helper()
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
		require.NoError(t, err)
		cell := doc.Find("main").Parent()
		require.Equal(t, "td", goquery.NodeName(cell), "the body is held by a cell")
		return styleOf(cell)
	}

	for _, locale := range []string{"ko", "ko-KR", "ko-KP", "en", "ar", "ar-EG", "de", "es", "fr", "hi", "hi-IN", "id", "it", "ja", "pl", "pt-BR", "ru", "sw", "sw-KE", "zh-Hans", "sv"} {
		t.Run(locale, func(t *testing.T) {
			style := bodyCell(t, renderDefinition(t, emailtemplate.PasswordResetLink, locale, nil).HTML)
			want, korean := "", strings.HasPrefix(locale, "ko")
			if korean {
				want = "keep-all"
			}
			assert.Equal(t, want, style["word-break"])
			assert.Equal(t, "anywhere", style["overflow-wrap"])
		})
	}

	t.Run("the preview of the Korean text", func(t *testing.T) {
		ctx := i18n.WithLocale(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}), true, "en")
		req := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
		renderer := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL)
		for lang, want := range map[string]string{"ko": "keep-all", "ja": "", "en": ""} {
			message, err := renderer.RenderEmailSample(req, emailtemplate.PasswordResetLink, lang,
				emailtemplate.PasswordResetLink.BuiltIn[lang], definitionValues, nil)
			require.NoError(t, err)
			assert.Equal(t, want, bodyCell(t, message.HTML)["word-break"], lang)
		}
	})
}
