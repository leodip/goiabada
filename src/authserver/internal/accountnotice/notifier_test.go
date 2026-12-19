package accountnotice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type spyNoticeRenderer struct {
	inner  Renderer
	emails []*emailtemplate.Email
}

func (s *spyNoticeRenderer) RenderEmail(r *http.Request, email *emailtemplate.Email, values emailtemplate.Values) (emailtemplate.Message, error) {
	s.emails = append(s.emails, email)
	return s.inner.RenderEmail(r, email, values)
}

type recordingNoticeSender struct {
	sent []*emaildelivery.SendEmailInput
}

func (s *recordingNoticeSender) SendEmail(_ context.Context, _ emaildelivery.SMTPConfig, input *emaildelivery.SendEmailInput) (emaildelivery.SendResult, error) {
	s.sent = append(s.sent, input)
	return emaildelivery.SendResult{}, nil
}

type inlineNoticeJobs struct {
	classes []afterresponse.Class
}

func (j *inlineNoticeJobs) Go(ctx context.Context, class afterresponse.Class, job func(ctx context.Context)) {
	j.classes = append(j.classes, class)
	job(ctx)
}

func TestNotifier_AccountNotices(t *testing.T) {
	smtpSettings := &record.Settings{
		AppName:       "Acme Portal",
		SMTPEnabled:   true,
		SMTPHost:      "smtp.example.com",
		SMTPPort:      587,
		SMTPFromEmail: "noreply@example.com",
	}

	t.Run("UsernameChanged resolves emailtemplate.UsernameChanged and mails verified address without disclosing usernames", func(t *testing.T) {
		renderer := &spyNoticeRenderer{inner: render.New(web.TemplateFS(), web.StaticFS(), nil)}
		sender := &recordingNoticeSender{}
		jobs := &inlineNoticeJobs{}
		notifier := New(renderer, sender, jobs)

		req := httptest.NewRequest(http.MethodPut, "/api/v1/account/username", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), smtpSettings))

		oldUser := &record.User{
			ID:            7,
			Email:         "ana@example.com",
			EmailVerified: true,
			Username:      "old_handle_secret",
			GivenName:     "Ana",
			FamilyName:    "Silva",
			Locale:        "en",
		}
		notifier.Send(req, UsernameChanged, To(oldUser))

		require.Equal(t, []afterresponse.Class{afterresponse.ClassSecurityNotice}, jobs.classes)
		require.Len(t, renderer.emails, 1)
		assert.Same(t, emailtemplate.UsernameChanged, renderer.emails[0])
		require.Len(t, sender.sent, 1)
		assert.Equal(t, "ana@example.com", sender.sent[0].To)
		assert.Equal(t, "Your sign-in username changed", sender.sent[0].Subject)
		assert.Contains(t, sender.sent[0].HTMLBody, "Hello Ana Silva,")
		assert.NotContains(t, sender.sent[0].Subject+sender.sent[0].HTMLBody, "old_handle_secret")
		assert.NotContains(t, sender.sent[0].Subject+sender.sent[0].HTMLBody, "new_handle_secret")
	})

	t.Run("recovery code lockout uses the recipient language and security budget", func(t *testing.T) {
		sender, jobs := &recordingNoticeSender{}, &inlineNoticeJobs{}
		notifier := New(render.New(web.TemplateFS(), web.StaticFS(), nil), sender, jobs)
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), smtpSettings))
		notifier.Send(req, RecoveryCodesLockout, Recipient{Email: "ana@example.com", EmailVerified: true, PageLanguage: "fr", Locale: "en"})
		require.Equal(t, []afterresponse.Class{afterresponse.ClassSecurityNotice}, jobs.classes)
		require.Len(t, sender.sent, 1)
		assert.Equal(t, "Vos codes de récupération ont été bloqués", sender.sent[0].Subject)
	})

	t.Run("empty email suppresses delivery even when SMTP is enabled", func(t *testing.T) {
		for _, verified := range []bool{false, true} {
			renderer := &spyNoticeRenderer{inner: render.New(web.TemplateFS(), web.StaticFS(), nil)}
			sender := &recordingNoticeSender{}
			jobs := &inlineNoticeJobs{}
			notifier := New(renderer, sender, jobs)

			req := httptest.NewRequest(http.MethodPut, "/api/v1/account/username", nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), smtpSettings))

			notifier.Send(req, UsernameChanged, Recipient{
				UserID:        7,
				Email:         "",
				EmailVerified: verified,
				Name:          "Ana Silva",
			})

			assert.Empty(t, jobs.classes)
			assert.Empty(t, renderer.emails)
			assert.Empty(t, sender.sent)
		}
	})
}
