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

// The sign-in page asked for in Swahili through ui_locales or Accept-Language, including Kenya,
// Tanzania, Uganda and DR Congo regional tags, is drawn in standard Kiswahili left to right with
// its refusal. Japanese or English listed first wins, and Swedish alone falls back to English
// (#1182 decision 2).
func TestSwahili_SignInPageUsesQueryOrSwahiliHeader(t *testing.T) {
	type page struct{ lang, title, button, email, password, no string }
	swahili := page{"sw", "Ingia", "Ingia", "Barua pepe", "Nenosiri", "Uthibitishaji umeshindwa."}
	japanese := page{"ja", "ログイン", "ログイン", "メールアドレス", "パスワード", "認証に失敗しました。"}
	english := page{"en", "Sign in", "Sign in", "Email", "Password", "Authentication failed."}
	for _, tc := range []struct {
		target, accept string
		want           page
	}{
		{"/auth/pwd?ui_locales=sw", "en", swahili},
		{"/auth/pwd?ui_locales=sw-KE", "en", swahili},
		{"/auth/pwd?ui_locales=sw-TZ", "en", swahili},
		{"/auth/pwd?ui_locales=sw-UG", "en", swahili},
		{"/auth/pwd?ui_locales=sw-CD", "en", swahili},
		{"/auth/pwd", "sw", swahili},
		{"/auth/pwd", "sw-KE", swahili},
		{"/auth/pwd", "sw-TZ", swahili},
		{"/auth/pwd", "sw-UG", swahili},
		{"/auth/pwd", "sw-CD", swahili},
		{"/auth/pwd", "sw-KE,sw;q=0.9,en-US;q=0.8,en;q=0.7", swahili},
		{"/auth/pwd", "sv-SE,sw;q=0.9", swahili},
		{"/auth/pwd", "ja,sw;q=0.9", japanese},
		{"/auth/pwd", "en-KE,en;q=0.9,sw;q=0.8", english},
		{"/auth/pwd", "sv", english},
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
			assert.Contains(t, buf.String(), `<html lang="`+tc.want.lang+`" dir="ltr"`)
			assert.Contains(t, buf.String(), `>`+tc.want.title+`</h1>`)
			assert.Contains(t, buf.String(), `>`+tc.want.button+`</button>`)
			assert.Contains(t, buf.String(), `for="email">`+tc.want.email+`</label>`)
			assert.Contains(t, buf.String(), `for="password">`+tc.want.password+`</label>`)
			assert.Contains(t, buf.String(), tc.want.no)
		})
	}
}

// Every email, sent from its built-in definition, follows a recipient reading Swahili across all
// five tags (sw, sw-KE, sw-TZ, sw-UG, sw-CD): subject, lang="sw" dir="ltr", unit-first duration
// phrased as a length of time, distinct code names and recovery count wording (#1182 decisions 2–4).
func TestSwahili_EveryDefinedEmailFollowsTheRecipient(t *testing.T) {
	assertDefinedEmailsFollowTheRecipient(t, []string{"sw", "sw-KE", "sw-TZ", "sw-UG", "sw-CD"}, "sw", []definedEmail{
		{emailtemplate.ActivationLink, "Wezesha akaunti yako", "Muda wa kutumia kiungo hiki utaisha ndani ya dakika 5."},
		{emailtemplate.RegistrationExistingAccount, "Tayari una akaunti", "Anwani hii tayari ina akaunti, kwa hivyo hakuna akaunti mpya iliyofunguliwa."},
		{emailtemplate.Welcome, "Karibu!", "Hongera! Akaunti yako imefunguliwa."},
		{emailtemplate.VerificationCode, "Uthibitishaji wa barua pepe - msimbo 482915", "Huu ni msimbo wako wa uthibitishaji wa barua pepe:"},
		{emailtemplate.NewUserSetup, "Acme Portal - tengeneza nenosiri la akaunti yako mpya", "Unaweza kutengeneza nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
		{emailtemplate.TestEmail, "Acme Portal - barua pepe ya majaribio", "Hii ni barua pepe ya majaribio kutoka Acme Portal."},
		{emailtemplate.UsernameChanged, "Jina lako la mtumiaji limebadilishwa", "Habari Ana,"},
		{emailtemplate.EmailAddressChanged, "Anwani yako ya barua pepe imebadilishwa", "Anwani ya barua pepe ya akaunti yako ya Acme Portal imebadilishwa"},
		{emailtemplate.PasswordChanged, "Nenosiri lako limebadilishwa", "Nenosiri la akaunti yako ya Acme Portal limebadilishwa kutoka kwenye mipangilio ya akaunti yako."},
		{emailtemplate.PasswordChangedByAdministrator, "Msimamizi amebadilisha nenosiri lako", "Msimamizi amebadilisha nenosiri la akaunti yako ya Acme Portal."},
		{emailtemplate.PasswordReset, "Nenosiri lako limewekwa upya", "Nenosiri la akaunti yako ya Acme Portal limewekwa upya kwa kutumia kiungo kilichotumwa kwenye anwani hii ya barua pepe."},
		{emailtemplate.OTPEnabled, "Programu ya uthibitishaji imewekwa", "Programu ya uthibitishaji imewekwa kwenye akaunti yako ya"},
		{emailtemplate.OTPDisabled, "Programu yako ya uthibitishaji imeondolewa", "Programu ya uthibitishaji imeondolewa kwenye akaunti yako ya"},
		{emailtemplate.OTPDisabledByAdministrator, "Msimamizi ameondoa programu yako ya uthibitishaji", "Msimamizi ameondoa programu ya uthibitishaji kwenye akaunti yako ya"},
		{emailtemplate.RecoveryCodeUsed, "Msimbo wa kurejesha akaunti umetumika kuingia", "Misimbo ya kurejesha akaunti ambayo haijatumika iliyobaki: 3."},
		{emailtemplate.RecoveryCodesCreated, "Misimbo yako ya kurejesha akaunti imeundwa", "Seti ya misimbo ya kurejesha akaunti imeundwa kwa ajili ya akaunti yako ya"},
		{emailtemplate.RecoveryCodesRemoved, "Misimbo yako ya kurejesha akaunti imeondolewa", "Misimbo ya kurejesha akaunti imeondolewa kwenye akaunti yako ya"},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "Msimamizi ameondoa misimbo yako ya kurejesha akaunti", "Msimamizi ameondoa misimbo ya kurejesha akaunti kwenye akaunti yako ya"},
		{emailtemplate.RecoveryCodesLockout, "Misimbo yako ya kurejesha akaunti imezimwa", "Baada ya majaribio 100 mfululizo kushindikana, misimbo ya kurejesha akaunti yako ya"},
		{emailtemplate.RecoveryCodesReplaced, "Misimbo yako ya kurejesha akaunti imebadilishwa", "Misimbo yako ya awali ya kurejesha akaunti haifanyi kazi tena, iwe ilitumika au la."},
		{emailtemplate.OTPLockout, "Programu yako ya uthibitishaji imezimwa baada ya misimbo mingi isiyo sahihi", "Ingia kwa njia nyingine ya kuingia ikiwa unayo, au utumie msimbo wa kurejesha akaunti."},
		{emailtemplate.AccountDeleted, "Akaunti yako imefutwa", "mtu mwingine alijua nenosiri lako."},
		{emailtemplate.AccountDeletedByAdministrator, "Msimamizi amefuta akaunti yako", "Msimamizi amefuta akaunti yako ya Acme Portal. Huwezi tena kuingia nayo."},
		{emailtemplate.PasswordResetLink, "Weka upya nenosiri", "Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
	})
}

// A Swahili recipient receives unit-first durations ("dakika 1", "dakika 5", "dakika 24", "saa 1",
// "saa 5", "saa 24") framed as elapsed time ("ndani ya ..." in activation, password reset and
// verification emails, and "kwa muda wa ..." in the new-user setup email), greeted given name first
// and signed "Kwa heshima,\nAcme Portal" (#1182 decisions 3 and 4, #1194).
func TestSwahili_ARecipientGetsUnitFirstDurationsFramedAsLengthOfTime(t *testing.T) {
	recipients := []struct{ name, greeting string }{
		{personname.FullName("Amina", "", "Hassan"), "Habari Amina Hassan,"},
		{emailtemplate.RecipientName("", "amina@example.com"), "Habari amina@example.com,"},
	}
	for _, locale := range []string{"sw", "sw-KE", "sw-CD"} {
		for _, recipient := range recipients {
			for _, tc := range []struct {
				expiry time.Duration
				unit   string
			}{
				{time.Minute, "dakika 1"},
				{5 * time.Minute, "dakika 5"},
				{24 * time.Minute, "dakika 24"},
				{time.Hour, "saa 1"},
				{5 * time.Hour, "saa 5"},
				{24 * time.Hour, "saa 24"},
			} {
				for _, email := range []struct {
					email             *emailtemplate.Email
					subject, greeting string
					sentence          string
				}{
					{emailtemplate.ActivationLink, "Wezesha akaunti yako", "Habari,", "Muda wa kutumia kiungo hiki utaisha ndani ya " + tc.unit + "."},
					{emailtemplate.PasswordResetLink, "Weka upya nenosiri", recipient.greeting, "Muda wa kutumia kiungo hiki utaisha ndani ya " + tc.unit + "."},
					{emailtemplate.VerificationCode, "Uthibitishaji wa barua pepe - msimbo 482915", recipient.greeting, "Muda wa kutumia msimbo huu utaisha ndani ya " + tc.unit + "."},
					{emailtemplate.NewUserSetup, "Acme Portal - tengeneza nenosiri la akaunti yako mpya", recipient.greeting, "Kiungo hiki kinatumika kwa muda wa " + tc.unit + "."},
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
						assert.Equal(t, "sw", doc.Find("html").AttrOr("lang", ""))
						assert.Equal(t, "ltr", doc.Find("html").AttrOr("dir", ""))
						paragraphs := doc.Find("main p")
						require.Positive(t, paragraphs.Length())
						assert.Equal(t, email.greeting, strings.TrimSpace(paragraphs.First().Text()))
						closing := paragraphs.Last()
						assert.Equal(t, "Kwa heshima,\nAcme Portal", strings.TrimSpace(closing.Text()))
						assert.Equal(t, 1, closing.Find("br").Length())
						body := doc.Find("main").Text()
						assert.Contains(t, body, email.sentence)
						assert.NotContains(t, body, "Hassan Amina")
						assert.NotContains(t, message.HTML, "{{")
					})
				}
			}
		}
	}
}

// Each bold warning sentence of a Swahili email is drawn bold, with no asterisk left in the email.
func TestSwahili_BoldSentencesAreDrawnBold(t *testing.T) {
	for _, tc := range []struct {
		email *emailtemplate.Email
		bold  string
	}{
		{emailtemplate.NewUserSetup, "Kiungo hiki kinatumika kwa muda wa dakika 5. Ikiwa muda wake umekwisha, wasiliana na msimamizi wako ambaye anaweza kukuwekea nenosiri au kukuruhusu kuomba kiungo kipya kutoka kwenye ukurasa wa kuingia."},
		{emailtemplate.PasswordResetLink, "Ikiwa hukuomba kuweka upya nenosiri, puuza ujumbe huu."},
		{emailtemplate.EmailAddressChanged, "Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
		{emailtemplate.PasswordChanged, "Ikiwa hukufanya hivyo, huenda mtu mwingine anatumia akaunti yako."},
		{emailtemplate.PasswordChangedByAdministrator, "Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
		{emailtemplate.PasswordReset, "Ikiwa hukufanya hivyo, huenda mtu mwingine anaweza kusoma barua pepe yako na kutumia akaunti yako."},
		{emailtemplate.OTPEnabled, "Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
		{emailtemplate.OTPDisabled, "Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
		{emailtemplate.OTPDisabledByAdministrator, "Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
		{emailtemplate.RecoveryCodeUsed, "Ikiwa hukuwa wewe, huenda mtu mwingine anajua nenosiri lako na ana misimbo yako ya kurejesha akaunti."},
		{emailtemplate.RecoveryCodesCreated, "Ikiwa hukutarajia hili, huenda mtu mwingine anajua nenosiri lako."},
		{emailtemplate.RecoveryCodesRemoved, "Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "Ikiwa hukutarajia hili, wasiliana na msimamizi wako."},
		{emailtemplate.RecoveryCodesLockout, "Ikiwa hukutarajia hili, huenda mtu mwingine anajua nenosiri lako."},
		{emailtemplate.RecoveryCodesReplaced, "Ikiwa hukufanya hivyo, huenda mtu mwingine anajua nenosiri lako."},
		{emailtemplate.OTPLockout, "Misimbo hiyo iliweza kuingizwa baada ya nenosiri lako pekee, kwa hivyo huenda mtu mwingine analijua."},
		{emailtemplate.AccountDeleted, "Ikiwa hukufanya hivyo, mtu mwingine alijua nenosiri lako."},
	} {
		t.Run(tc.email.ID, func(t *testing.T) {
			message := renderDefinition(t, tc.email, "sw-KE", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			var drawn []string
			doc.Find("main strong").Each(func(_ int, s *goquery.Selection) { drawn = append(drawn, s.Text()) })
			assert.Equal(t, []string{tc.bold}, drawn)
			assert.NotContains(t, doc.Find("main").Text(), "*")
		})
	}
}
