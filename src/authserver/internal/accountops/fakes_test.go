package accountops

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/stretchr/testify/require"
)

type recordedAudit struct {
	event   string
	details map[string]interface{}
}

type fakeAuditLogger struct {
	events []recordedAudit
}

func (f *fakeAuditLogger) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	f.events = append(f.events, recordedAudit{event: auditEvent, details: details})
}

type recordedNotice struct {
	notice accountnotice.Notice
	to     accountnotice.Recipient
}

type fakeAccountNotifier struct {
	sent []recordedNotice
}

func (f *fakeAccountNotifier) Send(notice accountnotice.Notice, to accountnotice.Recipient) {
	f.sent = append(f.sent, recordedNotice{notice: notice, to: to})
}

type fakeEmailRenderer struct {
	msg emailtemplate.Message
	err error
}

func (f *fakeEmailRenderer) RenderEmail(_ context.Context, _ *emailtemplate.Email, _ emailtemplate.Values) (emailtemplate.Message, error) {
	if f.err != nil {
		return emailtemplate.Message{}, f.err
	}
	if f.msg.Subject == "" && f.msg.HTML == "" {
		return emailtemplate.Message{Subject: "Verify", HTML: "<p>code</p>"}, nil
	}
	return f.msg, nil
}

type fakeEmailSender struct {
	sent []*emaildelivery.SendEmailInput
	err  error
}

func (f *fakeEmailSender) SendEmail(_ context.Context, _ emaildelivery.SMTPConfig, input *emaildelivery.SendEmailInput) (emaildelivery.SendResult, error) {
	if f.err != nil {
		return emaildelivery.SendResult{}, f.err
	}
	f.sent = append(f.sent, input)
	return emaildelivery.SendResult{}, nil
}

type fakeLogoutSender struct {
	issuer     string
	deliveries []backchannel.Delivery
	calls      int
}

func (f *fakeLogoutSender) Send(_ context.Context, issuer string, deliveries []backchannel.Delivery) {
	f.calls++
	f.issuer = issuer
	f.deliveries = deliveries
}

type fakeFailureRecorder struct {
	count int
}

func (f *fakeFailureRecorder) RecordCredentialFailure() {
	f.count++
}

type fakeOTPGenerator struct {
	keyURL string
	err    error
}

func (f *fakeOTPGenerator) GenerateKeyURL(_, _ string) (string, error) {
	return f.keyURL, f.err
}

func newTestDataCipher(t *testing.T) *encryption.DataCipher {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := encryption.NewDataCipher(key)
	require.NoError(t, err)
	return c
}
