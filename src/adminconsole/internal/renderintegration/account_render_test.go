package renderintegration

import (
	"context"
	"html"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/countries"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/locales"
	"github.com/leodip/goiabada/core/phonecountries"
	"github.com/leodip/goiabada/core/timezones"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRender_AccountPhone(t *testing.T) {
	bind := map[string]interface{}{
		"selectedPhoneCountryUniqueId": "",
		"phoneNumber":                  "",
		"phoneCountries": []phonecountries.PhoneCountry{
			{UniqueID: "BRA_0", Alpha2: "BR", Emoji: "🇧🇷", CallingCode: "+55", Name: "🇧🇷 - Brazil (+55)"},
			{UniqueID: "ITA_0", Alpha2: "IT", Emoji: "🇮🇹", CallingCode: "+39", Name: "🇮🇹 - Italy (+39)"},
		},
		"savedSuccessfully": false,
	}
	out := renderMenuPage(t, "/account_phone.html", bind)
	// html/template escapes "+" to "&#43;", so assert on the emoji + localized
	// country name (the part the phone-500 bug and the CLDR work affect).
	assert.Contains(t, out, "🇧🇷 - Brasil") // RefPhoneCountry: CLDR-localized name
	assert.Contains(t, out, "🇮🇹 - Itália") // RefPhoneCountry: CLDR-localized name
}

// numberFieldHintRe captures what a phone page renders between its number input and the next
// form control, which is where the hint under the number field belongs.
var numberFieldHintRe = regexp.MustCompile(`(?s)<input[^>]*\sname="phoneNumber"[^>]*>(.*?)<(?:input|button|select)\b`)

// Both phone pages tell the user, under the number field, to type the number as it is dialled from
// another country, after the country code: phone_number is the calling code followed by what was
// typed, so a habitual trunk 0 (the UK's 07700 900123) would become a claim no one can dial (#563
// decision 6).
func TestRender_PhonePagesHintHowToTypeTheNumber(t *testing.T) {
	hints := map[string]string{
		"en":    "Enter the number as it's dialled from another country, after the country code.",
		"pt-BR": "Digite o número como é discado de outro país, depois do código do país.",
	}
	for _, page := range []string{"/account_phone.html", "/admin_users_phone.html"} {
		for locale, hint := range hints {
			t.Run(page+" "+locale, func(t *testing.T) {
				out := renderMenuPageIn(t, page, map[string]interface{}{
					"user":                         &api.UserResponse{ID: 7, Email: "someone@example.com"},
					"callerCan":                    api.UserCallerCanResponse{Change: true},
					"selectedPhoneCountryUniqueId": "PRT_0",
					"phoneNumber":                  "912 345 678",
					"phoneNumberVerified":          false,
					"phoneCountries":               phonecountries.All(),
					"page":                         "1",
					"query":                        "",
					"savedSuccessfully":            false,
				}, locale, true)

				m := numberFieldHintRe.FindStringSubmatch(out)
				require.NotNil(t, m, "no form control follows the number field")
				assert.Contains(t, html.UnescapeString(m[1]), hint, "the hint is not under the number field")
			})
		}
	}
}

// The account menu marks Phone as the page the user is on at /account/phone, and at no other path.
func TestRender_AccountMenuMarksThePhonePage(t *testing.T) {
	phoneLinkRe := regexp.MustCompile(`<a class="nav-link" href="/account/phone"([^>]*)>`)
	bind := map[string]interface{}{
		"selectedPhoneCountryUniqueId": "",
		"phoneNumber":                  "",
		"phoneCountries":               phonecountries.All(),
		"savedSuccessfully":            false,
	}

	for _, tc := range []struct {
		path   string
		marked bool
	}{
		{"/account/phone", true},
		{"/account/address", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			m := phoneLinkRe.FindStringSubmatch(renderMenuPageAt(t, tc.path, "/account_phone.html", bind))
			require.NotNil(t, m, "the account menu has no Phone link")
			assert.Equal(t, tc.marked, strings.Contains(m[1], `aria-current="page"`), "the link marked as the current page")
		})
	}
}

func TestRender_AccountAddress(t *testing.T) {
	bind := map[string]interface{}{
		"user": &api.UserResponse{},
		"address": map[string]interface{}{
			"AddressLine": "", "AddressLocality": "", "AddressRegion": "",
			"AddressPostalCode": "", "AddressCountry": "BR",
		},
		"countries":         countries.All(),
		"savedSuccessfully": false,
	}
	out := renderMenuPage(t, "/account_address.html", bind)
	assert.Contains(t, out, "Itália") // RefCountry: CLDR-localized name
	assert.Contains(t, out, "México")
}

func TestRender_AccountProfile(t *testing.T) {
	bind := map[string]interface{}{
		"user":              &api.UserResponse{},
		"timezones":         timezones.All(),
		"locales":           locales.All(),
		"savedSuccessfully": false,
	}
	out := renderMenuPage(t, "/account_profile.html", bind)
	assert.Contains(t, out, "português (Brasil) (Portuguese (Brazil))") // LocaleLabel
	assert.Contains(t, out, "Estados Unidos")                           // RefTimezone country portion localized
}

// localeSelectRe captures the Language and region select's body on both editable profile pages.
var localeSelectRe = regexp.MustCompile(`(?s)<select[^>]*\bid="locale"[^>]*>(.*?)</select>`)

// Both profile pages label each locale from locales.Locale.Name, so a template left on a removed
// field fails here on either page rather than on the one TestRender_AccountProfile reads (#432).
// A stored sw-CD selects the exact bilingual option in Language and region (#1195).
func TestRender_ProfilePagesLabelLocalesByName(t *testing.T) {
	for _, page := range []string{"/account_profile.html", "/admin_users_profile.html"} {
		t.Run(page, func(t *testing.T) {
			out := renderMenuPage(t, page, map[string]interface{}{
				"user":              &api.UserResponse{ID: 7, Locale: "sw-CD"},
				"callerCan":         api.UserCallerCanResponse{Change: true},
				"timezones":         timezones.All(),
				"locales":           locales.All(),
				"page":              "1",
				"query":             "",
				"savedSuccessfully": false,
			})

			assert.Contains(t, out, "português (Brasil) (Portuguese (Brazil))")
			m := localeSelectRe.FindStringSubmatch(out)
			require.NotNil(t, m, "the Language and region select is drawn")
			assert.Contains(t, m[1], `<option value="sw-CD" selected>sw-CD – Kiswahili (Kongo - Kinshasa) (Swahili (Congo - Kinshasa))</option>`)
		})
	}
}

// zoneOptionRe matches a zone picker option, capturing its value and whether it is selected. The
// blank option carries no "___", so it is not one.
var zoneOptionRe = regexp.MustCompile(`<option value="([^"]*___[^"]*)"\s*(selected)?>`)

// A profile stores its zone as the (country name, zone) pair the picker posts, and one zone ID is
// listed under several countries. So the page must select the row the stored pair names, and not
// the first row carrying the zone: a user stored as Sweden/Europe/Berlin reopens on Sweden, though
// Denmark and Germany list the same zone ahead of it, on both profile pages (#432).
func TestRender_ProfilePagesSelectTheStoredZoneRow(t *testing.T) {
	user := &api.UserResponse{ID: 7, ZoneInfoCountryName: "Sweden", ZoneInfo: "Europe/Berlin"}

	for _, page := range []string{"/account_profile.html", "/admin_users_profile.html"} {
		t.Run(page, func(t *testing.T) {
			out := renderMenuPage(t, page, map[string]interface{}{
				"user":              user,
				"callerCan":         api.UserCallerCanResponse{Change: true},
				"timezones":         timezones.All(),
				"locales":           locales.All(),
				"page":              "1",
				"query":             "",
				"savedSuccessfully": false,
			})

			var values, selected []string
			for _, m := range zoneOptionRe.FindAllStringSubmatch(out, -1) {
				value := html.UnescapeString(m[1])
				values = append(values, value)
				if m[2] != "" {
					selected = append(selected, value)
				}
			}
			require.Len(t, values, len(timezones.All()), "one option per zone row")
			assert.Contains(t, values, "Germany___Europe/Berlin", "the row sharing the zone is offered")
			assert.Equal(t, []string{"Sweden___Europe/Berlin"}, selected)
		})
	}
}

// The enrolment form shows the QR code and the seed, and carries neither back as a hidden input.
//
// Both halves need HTML to see, which is why they are here rather than in the handler's own tests:
// a mocked RenderTemplate is handed a bind map, and a bind map cannot tell you whether a value was
// drawn for the user to scan or planted in a form for the browser to post back.
//
// The hidden inputs are what #247 removed. They put the TOTP shared secret and an image encoding it
// into the submitted body of every enrolment attempt, on a page that then let the server enrol
// whatever came back. The visible <img> and <pre> stay: those are what the user scans and types.
func TestRender_AccountOTP_Enrollment(t *testing.T) {
	const secretKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	out := renderMenuPage(t, "/account_otp.html", map[string]interface{}{
		"otpEnabled":  false,
		"base64Image": "aW1hZ2UtYnl0ZXM=",
		"secretKey":   secretKey,
		"error":       "OTP code is required.",
	})

	assert.Contains(t, out, "data:image/png;base64,aW1hZ2UtYnl0ZXM=", "the QR code must be shown")
	assert.Contains(t, out, secretKey, "and the seed, for a user who cannot scan it")
	assert.Contains(t, out, `name="otp"`)
	assert.Contains(t, out, `name="password"`)
	assert.Contains(t, out, `name="otpAction" value="enable"`,
		"the form says it enables, so a stale one cannot be read as a disable (#562 decision 8)")
	assert.NotContains(t, out, `value="disable"`)

	assert.NotContains(t, out, `type="hidden"`,
		"the enrolment form must post nothing the user did not type")
	assert.NotContains(t, out, `name="secretKey"`)
	assert.NotContains(t, out, `name="base64Image"`)
}

// The enabled state carries neither, whatever the bind map happens to hold: a user with an
// authenticator is not enrolling, and the page is a disable form.
func TestRender_AccountOTP_Enabled(t *testing.T) {
	out := renderMenuPage(t, "/account_otp.html", map[string]interface{}{
		"otpEnabled": true,
		"error":      "Authentication failed. Check your password and try again.",
	})

	assert.NotContains(t, out, "data:image/png;base64,")
	assert.NotContains(t, out, `name="otp"`)
	assert.Contains(t, out, `name="password"`)
	assert.Contains(t, out, `name="otpAction" value="disable"`,
		"the form says it disables, so a stale one cannot be read as an enrolment (#562 decision 8)")
	assert.NotContains(t, out, `value="enable"`)
}

// Right after two-factor authentication is turned on, the page shows the set of recovery codes,
// each on its own line, with the instruction to save them and the Copy button that copies the list
// (#257 decision 8). The codes are text only: none of them is in a form, so nothing posts them back.
func TestRender_AccountOTP_TheNewSetOfRecoveryCodes(t *testing.T) {
	codes := []string{"7kq2-m9xh-4trw-b3np-j6vd-egac", "0123-4567-89ab-cdef-ghjk-mnpq"}

	out := renderMenuPageIn(t, "/account_otp.html", map[string]interface{}{
		"otpEnabled":    true,
		"recoveryCodes": codes,
	}, "en", true)

	assert.Contains(t, out, "Save your recovery codes")
	assert.Contains(t, out, "They are not shown again.")
	assert.Contains(t, out, `<li>7kq2-m9xh-4trw-b3np-j6vd-egac</li>`)
	assert.Contains(t, out, `<li>0123-4567-89ab-cdef-ghjk-mnpq</li>`)
	assert.Contains(t, out, `data-copy-target="recovery-codes"`, "the Copy button copies the list")
	assert.Contains(t, out, `id="recovery-codes"`)
	assert.Contains(t, out, `name="otpAction" value="disable"`, "the page is still the account's own")
	assert.NotContains(t, out, `value="7kq2`, "no code is a form value")

	without := renderMenuPageIn(t, "/account_otp.html", map[string]interface{}{"otpEnabled": true}, "en", true)
	assert.NotContains(t, without, "Save your recovery codes", "drawn afresh, the page shows no set")
	assert.NotContains(t, without, `id="recovery-codes"`)
	assert.NotContains(t, without, `name="otpAction" value="recovery-codes"`)
	assert.Contains(t, out, `class="text-link" href="/account/recovery-codes"`)
}

func recoverySet(remaining int) api.AccountRecoveryCodesResponse {
	return api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: remaining}
}

func TestRender_AccountRecoveryCodes(t *testing.T) {
	counts := []struct {
		remaining int
		want      string
	}{
		{7, "7 of your 10 recovery codes are unused."},
		{1, "1 of your 10 recovery codes is unused."},
		{0, "You have no unused recovery codes."},
	}
	for _, tc := range counts {
		out := renderMenuPageIn(t, "/account_recovery_codes.html", map[string]interface{}{
			"status": recoverySet(tc.remaining),
		}, "en", true)
		assert.Contains(t, out, tc.want)
	}

	out := renderMenuPageIn(t, "/account_recovery_codes.html", map[string]interface{}{
		"status": recoverySet(4),
	}, "en", true)
	assert.Contains(t, out, `<h1 class="page-title">Recovery codes</h1>`)
	assert.Contains(t, out, `name="action" value="generate"`)
	assert.Contains(t, out, `data-confirm-dialog="deleteRecoveryCodes"`)
	assert.Contains(t, out, `id="deleteRecoveryCodes_modalDialog"`)
	assert.Contains(t, out, `name="action" value="delete"`)
	assert.Contains(t, out, ">Generate new recovery codes<")
	assert.Contains(t, out, `id="recovery-codes-password" type="password" name="password" autocomplete="current-password" spellcheck="false" autocapitalize="none" autocorrect="off"`)
	assert.Contains(t, out, `data-password-toggle aria-controls="recovery-codes-password" aria-label="Show password" data-hide-name="Hide password" data-hide-label="Hide" data-shown-status="Shown" data-hidden-status="Hidden" hidden>Show</button>`,
		"the field's show/hide button is drawn hidden, named after its field")
	assert.Contains(t, out, `data-confirm-dialog="confirmRecoveryCodes"`)
	assert.Contains(t, out, `data-confirm-always="Your current recovery codes stop working as soon as you get new ones, including any you saved or printed."`)
	assert.Contains(t, out, `id="confirmRecoveryCodes_modalDialog"`)
	assert.NotContains(t, out, `id="recovery-codes-password-error"`)

	refused := renderMenuPageIn(t, "/account_recovery_codes.html", map[string]interface{}{
		"status":             recoverySet(4),
		"recoveryCodesError": "That password isn't right. Try again.",
	}, "en", true)
	assert.NotContains(t, refused, `notice-danger`)
	assert.Contains(t, refused, `<p class="field-error" id="recovery-codes-password-error">That password isn&#39;t right. Try again.</p>`)
	assert.Contains(t, refused, `id="recovery-codes-password" type="password" name="password" autocomplete="current-password" spellcheck="false" autocapitalize="none" autocorrect="off" aria-invalid="true" aria-describedby="recovery-codes-password-error" autofocus`)
	assert.NotContains(t, refused, `id="delete-codes-password-error"`, "the delete form was not the one refused")

	for _, tc := range []struct {
		status       api.AccountRecoveryCodesResponse
		want, absent string
	}{
		{api.AccountRecoveryCodesResponse{}, "Recovery codes are created when you set up", `name="password"`},
		{api.AccountRecoveryCodesResponse{Eligible: true}, "Generate recovery codes", `value="delete"`},
		{api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 8, LockedOut: true}, "disabled after too many failed attempts", `id="recovery-codes"`},
	} {
		out := renderMenuPageIn(t, "/account_recovery_codes.html", map[string]interface{}{"status": tc.status}, "en", true)
		assert.Contains(t, out, tc.want)
		assert.NotContains(t, out, tc.absent)
	}
	for _, locale := range []string{"en", "pt-BR", "es", "fr", "de", "it", "id", "pl", "ru", "sw", "hi", "ar", "ja", "ko", "zh-Hans"} {
		out := renderMenuPageIn(t, "/account_recovery_codes.html", map[string]interface{}{"status": recoverySet(10), "recoveryCodes": []string{"abcd-1234"}}, locale, true)
		assert.Contains(t, out, "<li>abcd-1234</li>")
		assert.NotContains(t, out, `value="abcd-1234"`)
		if locale != "en" {
			assert.NotContains(t, out, "Generate new recovery codes")
			assert.NotContains(t, out, "Delete recovery codes")
		}
	}
}

// Returning to Change password or Two-factor authentication after step-up (?signed_in_again=1)
// shows the localized retry banner, keeps every password and OTP input empty, shows no spurious
// success or recovery codes, and retains the recovery-codes confirmation dialog (#1171 decisions 5
// and 9).
func TestRender_AccountCredentials_StepUpReturnShowsNoticeEmptyFieldsAndConfirmation(t *testing.T) {
	const retryBanner = "You've signed in again. If you had unsaved changes, re-enter them and save."

	t.Run("change password return", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/account/change-password?signed_in_again=1",
			"/layouts/menu_layout.html", "/account_change_password.html",
			map[string]interface{}{"savedSuccessfully": false}, nil, "en", deletionOn(true)))

		assert.Contains(t, out, retryBanner)
		assert.NotContains(t, out, "Your password has been updated.")
		for _, id := range []string{"currentPassword", "newPassword", "newPasswordConfirmation"} {
			assert.NotContains(t, inputRe(id).FindString(out), `value=`, "%s must be empty on return", id)
		}
	})

	t.Run("recovery codes return retains confirmation dialog and empty password fields", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/account/recovery-codes?signed_in_again=1",
			"/layouts/menu_layout.html", "/account_recovery_codes.html",
			map[string]interface{}{"status": recoverySet(1)}, nil, "en", deletionOn(true)))

		assert.Contains(t, out, retryBanner)
		assert.Contains(t, out, "1 of your 10 recovery codes is unused.")
		assert.NotContains(t, out, `id="recovery-codes"`, "no recovery codes shown without fresh explicit POST")
		assert.Contains(t, out, `data-confirm-dialog="confirmRecoveryCodes"`)
		assert.Contains(t, out, `id="confirmRecoveryCodes_modalDialog"`)
		for _, id := range []string{"delete-codes-password", "recovery-codes-password"} {
			assert.NotContains(t, inputRe(id).FindString(out), `value=`, "%s must be empty on return", id)
		}
	})

	t.Run("otp enrollment return keeps password and code fields empty", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/account/otp?signed_in_again=1",
			"/layouts/menu_layout.html", "/account_otp.html",
			map[string]interface{}{
				"otpEnabled":  false,
				"base64Image": "aW1hZ2UtYnl0ZXM=",
				"secretKey":   "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
			}, nil, "en", deletionOn(true)))

		assert.Contains(t, out, retryBanner)
		assert.Contains(t, out, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
		for _, id := range []string{"password", "otp"} {
			assert.NotContains(t, inputRe(id).FindString(out), `value=`, "%s must be empty on return", id)
		}
	})
}

// Returning to Account Email, Email verification, or Delete account after step-up
// (?signed_in_again=1) shows the localized retry banner, keeps secret and confirmation fields
// empty, shows no spurious success notice, and preserves Delete account's confirmation dialog
// (#1171 decisions 5 and 9).
func TestRender_AccountEmailAndDelete_StepUpReturnShowsNoticeEmptyFieldsAndConfirmation(t *testing.T) {
	const retryBanner = "You've signed in again. If you had unsaved changes, re-enter them and save."

	t.Run("email return", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/account/email?signed_in_again=1",
			"/layouts/menu_layout.html", "/account_email.html",
			map[string]interface{}{
				"accountEmail":      "current@example.com",
				"email":             "current@example.com",
				"emailVerified":     true,
				"emailConfirmation": "",
				"smtpEnabled":       true,
			}, nil, "en", deletionOn(true)))

		assert.Contains(t, out, retryBanner)
		assert.NotContains(t, out, "Email change cancelled.")
		assert.Contains(t, inputRe("email").FindString(out), `value="current@example.com"`)
		assert.Contains(t, inputRe("emailConfirmation").FindString(out), `value=""`)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `value=`)
	})

	t.Run("email verification return", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/account/email-verification?signed_in_again=1",
			"/layouts/menu_layout.html", "/account_email_verification.html",
			map[string]interface{}{
				"email":         "current@example.com",
				"emailVerified": true,
				"pendingEmail":  "pending@example.com",
				"smtpEnabled":   true,
			}, nil, "en", deletionOn(true)))

		assert.Contains(t, out, retryBanner)
		assert.NotContains(t, out, "Email changed.")
		assert.NotContains(t, out, "Email address verified.")
		assert.NotContains(t, out, "Email change cancelled.")
		assert.Contains(t, out, "pending@example.com")
		assert.Contains(t, out, `data-send-verification`)
		assert.Contains(t, out, `action="/account/email-cancel-pending"`)
		assert.Contains(t, inputRe("verificationCode").FindString(out), `value=""`)
	})

	t.Run("delete account return retains confirmation dialog and empty credential fields", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/account/delete?signed_in_again=1",
			"/layouts/menu_layout.html", "/account_delete.html",
			map[string]interface{}{
				"otpEnabled":        true,
				"recoveryAvailable": true, "useRecoveryCode": false,
			}, nil, "en", deletionOn(true)))

		assert.Contains(t, out, retryBanner)
		assert.Contains(t, out, `data-confirm-dialog="confirmDeletion"`)
		assert.Contains(t, out, `id="confirmDeletion_modalDialog"`)
		for _, id := range []string{"password", "otp", "recoveryCode"} {
			assert.NotContains(t, inputRe(id).FindString(out), `value=`, "%s must be empty on return", id)
		}
	})
}

// The Device cell's tooltip, on all three session pages at once.
//
// The raw User-Agent is attacker-chosen: it is a request header copied into the row verbatim, so
// the one thing that needs proving about showing it is that it stays an attribute value. A header
// carrying a quote and an angle bracket is what would break out of title="..." if the cell were
// ever built by concatenation or marked safe, and only rendered HTML can see that (#281 decision 6).
//
// The three pages are one case because they carry one edit between them: the same <td>, in three
// files, and a tooltip added to two of the three is the shape this guards against.
func TestRender_SessionPagesTooltipTheRawUserAgent(t *testing.T) {
	const header = `Mozilla/5.0 "odd" <build>`
	const escaped = `Mozilla/5.0 &#34;odd&#34; &lt;build&gt;`

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "account",
			page: "/account_user_sessions.html",
			bind: map[string]interface{}{
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, DeviceName: "Chrome 120", DeviceType: "Desktop",
					DeviceOS: "Linux", UserAgent: header,
				}},
			},
		},
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, DeviceName: "Chrome 120", DeviceType: "Desktop",
					DeviceOS: "Linux", UserAgent: header,
				}},
				"page":  "1",
				"query": "",
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{{
					UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com",
					DeviceName: "Chrome 120", DeviceType: "Desktop",
					DeviceOS: "Linux", UserAgent: header,
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			// The tooltip is on the Device cell, which is also what carries the labels.
			assert.Regexpf(t, `<td(?: [a-z-]+="[^"]*")* title="`+regexp.QuoteMeta(escaped)+`">\s*(?:<bdi>)?Chrome 120 Computador Linux`, out,
				"%s: the Device cell carries no User-Agent tooltip", tc.page)

			// And the header never reaches the page as markup. Counting the escaped form is
			// what says so: one occurrence, and no unescaped one anywhere.
			assert.Equal(t, 1, strings.Count(out, escaped),
				"the header belongs in the tooltip and nowhere else")
			assert.NotContains(t, out, header,
				"the raw header must never reach the page unescaped")
		})
	}
}

// The two timestamp cells of the three session pages, in pt-BR, byte for byte.
//
// Decision 3 of #373 chose a catalog-held numeric layout over Go's RFC1123, which carries English
// month and weekday names under every locale, and a whole translated phrase over a Go duration
// string with a translated suffix glued to it ("72h30m0s atrás"). Both regressions render
// something that merely looks wrong rather than breaking, so the cell is asserted exactly: the
// layout literal below is the pin, and the RFC1123 form of the same instant is asserted absent.
func TestRender_SessionPagesLocalizeTheTimestampCells(t *testing.T) {
	// Relative to now, because the second line of each cell is how long ago the instant was. Both
	// offsets sit half an hour and half a minute clear of their unit boundary, so neither phrase
	// can change while the case runs.
	now := time.Now().UTC()
	started := now.Add(-72*time.Hour - 30*time.Minute)
	lastAccessed := now.Add(-5*time.Minute - 30*time.Second)

	// pt-BR's layout, written out here rather than read from the catalog: this literal is what a
	// layout regressing to RFC1123, or to en's 01/02/2006 3:04 PM, is held against.
	const layout = "02/01/2006 15:04"
	// Each page's cells are a list's, labelled for the stacked cards, the phrase beneath the
	// instant.
	// Each page shows each date left to right in a <bdi dir="ltr"> (#936 decision 3).
	cell := func(date, since string) string {
		date = `<bdi dir="ltr">` + date + `</bdi>`
		return `">` + date + "<span class=\"cell-secondary cell-since\">" + since + "</span></td>"
	}

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "account",
			page: "/account_user_sessions.html",
			bind: map[string]interface{}{
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, Started: &started, LastAccessed: &lastAccessed,
				}},
			},
		},
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, Started: &started, LastAccessed: &lastAccessed,
				}},
				"page":  "1",
				"query": "",
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{{
					UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com",
					Started: &started, LastAccessed: &lastAccessed,
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Containsf(t, out, cell(started.Format(layout), "há\u00a03\u00a0dias"), "%s: the Started cell is not localized", tc.page)
			assert.Containsf(t, out, cell(lastAccessed.Format(layout), "há\u00a05\u00a0minutos"),
				"%s: the Last accessed cell is not localized", tc.page)

			assert.NotContains(t, out, started.Format(time.RFC1123),
				"RFC1123 names the month and weekday in English under every locale")
			assert.NotContains(t, out, "atrás",
				"the relative phrase is one translated string now, not a number with a suffix after it")
		})
	}
}

// A session whose instants are absent renders two empty cells rather than year 1 or a 2026-year
// relative phrase. The client-sessions page is the one that can meet this: its rows come from a
// list endpoint, and a row decoded from a payload written before those columns existed carries nil
// (#373).
func TestRender_SessionPagesRenderAMissingInstantAsBlank(t *testing.T) {
	out := renderMenuPage(t, "/admin_clients_usersessions.html", map[string]interface{}{
		"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
		"sessions": []adminclienthandlers.SessionInfo{{
			UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com",
		}},
	})

	assert.Regexp(t, `<td(?: [a-z:-]+="[^"]*")*><span class="cell-secondary cell-since"></span></td>`, out,
		"a nil instant must render an empty cell")
	assert.NotContains(t, out, "0001", "year 1 is what a zero instant renders as")
}

// The End session buttons of the three sessions pages, the account's, a user's and a client's, which
// carry what their dialog says rather than handing it to a function: data-dialog names the dialog, the one for the
// device in use whose button says it signs out, and data-confirm the sentence, the device label in it
// escaped for the attribute. The script, which ends the session through the route the page's status
// region names, shows that sentence as the dialog's plain message, which is drawn as text (#120,
// #281).
func TestRender_SessionListsAskWithTheirOwnSentence(t *testing.T) {
	const markup = `<script>alert(1)</script>`
	for _, tc := range []struct {
		name   string
		page   string
		bind   map[string]interface{}
		endURL string
	}{
		{
			name: "account",
			page: "/account_user_sessions.html",
			bind: map[string]interface{}{
				"sessions": []render.SessionInfo{
					{UserSessionID: 1, DeviceName: markup, DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "curl/8.5.0", IsCurrent: true},
					{UserSessionID: 2, DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", UserAgent: "curl/8.5.0"},
				},
			},
			endURL: "/account/sessions",
		},
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "admin@example.com"},
				"callerCan": api.UserCallerCanResponse{Change: true},
				"sessions": []render.SessionInfo{
					{UserSessionID: 1, DeviceName: markup, DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "curl/8.5.0", IsCurrent: true},
					{UserSessionID: 2, DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", UserAgent: "curl/8.5.0"},
				},
				"page":  "1",
				"query": "",
			},
			endURL: "/admin/users/7/sessions",
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{
					{UserSessionID: 1, UserID: 7, UserEmail: "admin@example.com", DeviceName: markup, DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "curl/8.5.0", IsCurrent: true, OwnerCanChange: true},
					{UserSessionID: 2, UserID: 8, UserEmail: "someone@example.com", DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", UserAgent: "curl/8.5.0", OwnerCanChange: true},
				},
			},
			endURL: "/admin/clients/3/user-sessions/delete",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.NotContains(t, out, markup, "the device label must never reach the page as markup")
			assert.Regexp(t, `data-end-session="1" data-dialog="endCurrentSession" data-confirm="[^"]*&lt;script&gt;alert\(1\)&lt;/script&gt; Computador Linux`, out,
				"the device in use asks in its own dialog, its label escaped and localized in the sentence")
			assert.Regexp(t, `data-end-session="2" data-dialog="endSession" data-confirm="[^"]*Firefox 128 Computador Windows`, out)
			assert.Contains(t, out, `Firefox 128 Computador Windows</span></button>`,
				"the accessible button name carries the localized device label")
			assert.Contains(t, out, `id="endSession_modalDialog"`)
			assert.Contains(t, out, `id="endCurrentSession_modalDialog"`)
			assert.Regexp(t, `id="endCurrentSession_btnModal2" class="button button-danger">Encerrar sessão e sair</button>`, out,
				"ending the session in use says it signs out")
			assert.Contains(t, out, `id="sessions-status" role="status" data-end-url="`+tc.endURL+`"`,
				"the status region names the route the session is ended through")
		})
	}

	script, err := fs.ReadFile(web.StaticFS(), "pages/user-sessions.js")
	require.NoError(t, err)
	assert.Contains(t, string(script), `showModalDialog(button.dataset.dialog, sessionsStatus.dataset.confirmTitle, button.dataset.confirm,`,
		"the sentence reaches the dialog as its plain message, which is drawn as text")
	assert.Contains(t, string(script), `url: status.dataset.endUrl,`,
		"the session is ended through the route the page names")
}

// Decision 7 (#1170): Account → Sessions and a selected user's Sessions tab share one server-rendered
// Remembered browsers section beside live sessions, with top/back links, independent load-error retry
// leaving live sessions intact, and no remembered-browser list on client pages.
func TestRender_RememberedBrowsersSectionBasics(t *testing.T) {
	t.Run("account empty and jump links", func(t *testing.T) {
		out := renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{
			"sessions": []render.SessionInfo{
				{UserSessionID: 1, DeviceName: "Chrome 131", DeviceType: "Desktop", DeviceOS: "Linux"},
			},
		}, "en", false)

		assert.Contains(t, out, `href="#remembered-browsers"`)
		assert.Contains(t, out, `id="live-sessions"`)
		assert.Contains(t, out, `id="remembered-browsers"`)
		assert.Contains(t, out, `href="#live-sessions"`)
		assert.Contains(t, out, `You have no remembered browsers.`)
		assert.NotContains(t, out, `data-forget-all-remembered-browsers`)
		assert.NotContains(t, out, `id="rememberedBrowsersTable"`)
	})

	t.Run("admin user empty and jump links", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_users_sessions.html", map[string]interface{}{
			"user":      &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"sessions": []render.SessionInfo{
				{UserSessionID: 1, DeviceName: "Chrome 131", DeviceType: "Desktop", DeviceOS: "Linux"},
			},
			"page":  "1",
			"query": "",
		}, "en", true)

		assert.Contains(t, out, `href="#remembered-browsers"`)
		assert.Contains(t, out, `id="live-sessions"`)
		assert.Contains(t, out, `id="remembered-browsers"`)
		assert.Contains(t, out, `href="#live-sessions"`)
		assert.Contains(t, out, `This user has no remembered browsers.`)
		assert.NotContains(t, out, `data-forget-all-remembered-browsers`)
		assert.NotContains(t, out, `id="rememberedBrowsersTable"`)
	})

	t.Run("load error keeps live sessions and offers retry", func(t *testing.T) {
		out := renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{
			"sessions": []render.SessionInfo{
				{UserSessionID: 1, DeviceName: "Chrome 131", DeviceType: "Desktop", DeviceOS: "Linux"},
			},
			"rememberedBrowsersLoadError": true,
		}, "en", false)

		assert.Contains(t, out, `data-end-session="1"`)
		assert.Contains(t, out, `id="remembered-browsers-error"`)
		assert.Contains(t, out, `data-remembered-browsers-retry`)
		assert.NotContains(t, out, `data-forget-all-remembered-browsers`)
	})

	t.Run("client sessions page has no remembered browsers section", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_clients_usersessions.html", map[string]interface{}{
			"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
		}, "en", true)

		assert.NotContains(t, out, `remembered-browsers`)
		assert.NotContains(t, out, `remembered-browsers.js`)
	})

	t.Run("populated lists escape hostile labels, distinguish duplicates by date, show Never and localized timestamps", func(t *testing.T) {
		const (
			markup = `<script>alert(1)</script>`
			id1    = "0123456789abcdef0123456789abcdef"
			id2    = "fedcba9876543210fedcba9876543210"
			id3    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		)
		now := time.Now().UTC()
		created1 := now.Add(-48*time.Hour - 15*time.Minute)
		created2 := now.Add(-24*time.Hour - 15*time.Minute)
		lastUsed := now.Add(-10*time.Minute - 30*time.Second)
		expires := now.Add(28 * 24 * time.Hour)

		browsers := []render.RememberedBrowserInfo{
			{ManagementID: id1, BrowserName: markup, BrowserOS: "Linux", CreatedAt: created1, LastUsedAt: &lastUsed, ExpiresAt: expires},
			{ManagementID: id2, BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created1, LastUsedAt: nil, ExpiresAt: expires},
			{ManagementID: id3, BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created2, LastUsedAt: nil, ExpiresAt: expires},
		}

		for _, tc := range []struct {
			name         string
			page         string
			admin        bool
			forgetURL    string
			forgetAllURL string
			bind         map[string]interface{}
		}{
			{
				name:         "account",
				page:         "/account_user_sessions.html",
				admin:        false,
				forgetURL:    "/account/sessions/remembered-browsers/forget",
				forgetAllURL: "/account/sessions/remembered-browsers/forget-all",
				bind:         map[string]interface{}{"rememberedBrowsers": browsers},
			},
			{
				name:         "admin user",
				page:         "/admin_users_sessions.html",
				admin:        true,
				forgetURL:    "/admin/users/7/sessions/remembered-browsers/forget",
				forgetAllURL: "/admin/users/7/sessions/remembered-browsers/forget-all",
				bind: map[string]interface{}{
					"user":               &api.UserResponse{ID: 7, Email: "alice@example.com"},
					"callerCan":          api.UserCallerCanResponse{Change: true},
					"rememberedBrowsers": browsers,
					"page":               "1",
					"query":              "",
				},
			},
		} {
			t.Run(tc.name+" (en)", func(t *testing.T) {
				out := renderMenuPageIn(t, tc.page, tc.bind, "en", tc.admin)

				assert.NotContains(t, out, markup, "hostile browser label must never render unescaped")
				assert.Contains(t, out, `<bdi>&lt;script&gt;alert(1)&lt;/script&gt;</bdi>`)
				assert.Contains(t, out, `data-forget-url="`+tc.forgetURL+`"`)
				assert.Contains(t, out, `data-forget-all-url="`+tc.forgetAllURL+`"`)
				assert.Contains(t, out, `id="forget-all-remembered-browsers"`)
				assert.Contains(t, out, `id="forgetRememberedBrowser_modalDialog"`)
				assert.Contains(t, out, `id="forgetAllRememberedBrowsers_modalDialog"`)
				assert.Contains(t, out, `Never</td>`, "nil LastUsedAt renders Never")

				// Duplicate labels ("Chrome 131 (macOS)") carry their distinct remembered dates in
				// both confirmation messages and accessible button names.
				date1 := created1.Format("01/02/2006 3:04 PM")
				date2 := created2.Format("01/02/2006 3:04 PM")
				assert.Contains(t, out, `data-forget-remembered-browser="`+id2+`" data-dialog="forgetRememberedBrowser" data-confirm="Forget Chrome 131 (macOS) remembered on `+date1+`?`)
				assert.Contains(t, out, `data-forget-remembered-browser="`+id3+`" data-dialog="forgetRememberedBrowser" data-confirm="Forget Chrome 131 (macOS) remembered on `+date2+`?`)
				assert.Contains(t, out, `Forget<span class="sr-only"> Chrome 131 (macOS), `+date1+`</span></button>`)
				assert.Contains(t, out, `Forget<span class="sr-only"> Chrome 131 (macOS), `+date2+`</span></button>`)
				assert.Contains(t, out, `<div class="panel" id="remembered-browsers-empty" hidden>`)
			})

			t.Run(tc.name+" (pt-BR timestamps)", func(t *testing.T) {
				out := renderMenuPage(t, tc.page, tc.bind)
				const layout = "02/01/2006 15:04"
				assert.Contains(t, out, `<bdi dir="ltr">`+created1.Format(layout)+`</bdi><span class="cell-secondary cell-since">há`+"\u00a0"+`2`+"\u00a0"+`dias</span></td>`)
				assert.Contains(t, out, `<bdi dir="ltr">`+lastUsed.Format(layout)+`</bdi><span class="cell-secondary cell-since">há`+"\u00a0"+`10`+"\u00a0"+`minutos</span></td>`)
				assert.Contains(t, out, `<bdi dir="ltr">`+expires.Format(layout)+`</bdi></td>`)
				assert.Contains(t, out, `Nunca</td>`)
			})
		}
	})

	t.Run("unknown fallbacks in ja and ar", func(t *testing.T) {
		created := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
		expires := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
		bind := map[string]interface{}{
			"rememberedBrowsers": []render.RememberedBrowserInfo{
				{ManagementID: "0123456789abcdef0123456789abcdef", BrowserName: "", BrowserOS: "Unknown", CreatedAt: created, ExpiresAt: expires},
				{ManagementID: "fedcba9876543210fedcba9876543210", BrowserName: "Unknown Browser", BrowserOS: "SmartOS", CreatedAt: created, ExpiresAt: expires},
			},
		}

		ja := renderMenuPageIn(t, "/account_user_sessions.html", bind, "ja", false)
		assert.Contains(t, ja, `<bdi>不明なブラウザー</bdi>`)
		assert.Contains(t, ja, `<span class="cell-secondary"><bdi>不明な OS</bdi></span>`)
		assert.Contains(t, ja, `<bdi>Unknown Browser</bdi>`)
		assert.Contains(t, ja, `<span class="cell-secondary"><bdi>SmartOS</bdi></span>`)
		assert.Contains(t, ja, `忘却<span class="sr-only"> 不明なブラウザー（不明な OS）、2026/09/16 10:00</span></button>`)

		ar := renderMenuPageIn(t, "/account_user_sessions.html", bind, "ar", false)
		assert.Contains(t, ar, `<bdi>متصفح غير معروف</bdi>`)
		assert.Contains(t, ar, `<span class="cell-secondary"><bdi>نظام تشغيل غير معروف</bdi></span>`)
		assert.Contains(t, ar, `أبدًا</td>`)
	})

	t.Run("admin reader and target-ceiling restrictions omit forget controls", func(t *testing.T) {
		created := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
		expires := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
		browsers := []render.RememberedBrowserInfo{
			{ManagementID: "0123456789abcdef0123456789abcdef", BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created, ExpiresAt: expires},
		}

		// Blocked by target ceiling: holds users.support (support-users) but callerCan.Change=false.
		settings := &api.PublicSettingsResponse{AppName: "Test"}
		ceiling := renderPageWithScope(t, sharedRenderer, "/admin/users/7/sessions", "/layouts/menu_layout.html", "/admin_users_sessions.html", map[string]interface{}{
			"user":               &api.UserResponse{ID: 7, Email: "admin2@example.com"},
			"callerCan":          api.UserCallerCanResponse{Change: false},
			"rememberedBrowsers": browsers,
			"page":               "1",
			"query":              "",
		}, nil, "openid authserver:support-users", "en", settings)
		assert.Contains(t, ceiling, `id="rememberedBrowsersTable"`)
		assert.Contains(t, ceiling, `<bdi>Chrome 131</bdi>`)
		assert.NotContains(t, ceiling, `data-forget-remembered-browser`)
		assert.NotContains(t, ceiling, `data-forget-all-remembered-browsers`)
		assert.NotContains(t, ceiling, `id="remembered-browsers-status"`)
		assert.NotContains(t, ceiling, `id="forgetRememberedBrowser_modalDialog"`)
		assert.NotContains(t, ceiling, `remembered-browsers.js`)

		// Read-only administrator: read-users lacks users.support even with callerCan.Change=true.
		readOnly := renderPageWithScope(t, sharedRenderer, "/admin/users/7/sessions", "/layouts/menu_layout.html", "/admin_users_sessions.html", map[string]interface{}{
			"user":               &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"callerCan":          api.UserCallerCanResponse{Change: true},
			"rememberedBrowsers": browsers,
			"page":               "1",
			"query":              "",
		}, nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, readOnly, `id="rememberedBrowsersTable"`)
		assert.NotContains(t, readOnly, `data-forget-remembered-browser`)
		assert.NotContains(t, readOnly, `data-forget-all-remembered-browsers`)
		assert.NotContains(t, readOnly, `remembered-browsers.js`)

		// Read-only administrator still gets remembered-browsers.js when load fails so Retry works.
		readOnlyErr := renderPageWithScope(t, sharedRenderer, "/admin/users/7/sessions", "/layouts/menu_layout.html", "/admin_users_sessions.html", map[string]interface{}{
			"user":                        &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"callerCan":                   api.UserCallerCanResponse{Change: true},
			"rememberedBrowsersLoadError": true,
			"page":                        "1",
			"query":                       "",
		}, nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, readOnlyErr, `data-remembered-browsers-retry`)
		assert.Contains(t, readOnlyErr, `remembered-browsers.js`)
	})
}

// Decision 8 (#1107): all three sessions pages mark a kept session with a discreet "Kept signed
// in" label beside its device, as text and not color alone, following the "This device" marker.
// An unticked session carries no such label, and a session that is both current and kept carries
// both markers.
func TestRender_SessionPagesMarkKeptSignedInSessions(t *testing.T) {
	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "account",
			page: "/account_user_sessions.html",
			bind: map[string]interface{}{
				"sessions": []render.SessionInfo{
					{UserSessionID: 1, DeviceName: "Chrome 130", DeviceType: "Desktop", DeviceOS: "Linux", IsCurrent: true, KeptSignedIn: true},
					{UserSessionID: 2, DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", KeptSignedIn: true},
					{UserSessionID: 3, DeviceName: "Safari 17", DeviceType: "Mobile", DeviceOS: "iOS"},
				},
			},
		},
		{
			name: "admin user",
			page: "/admin_users_sessions.html",
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"sessions": []render.SessionInfo{
					{UserSessionID: 1, DeviceName: "Chrome 130", DeviceType: "Desktop", DeviceOS: "Linux", IsCurrent: true, KeptSignedIn: true},
					{UserSessionID: 2, DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", KeptSignedIn: true},
					{UserSessionID: 3, DeviceName: "Safari 17", DeviceType: "Mobile", DeviceOS: "iOS"},
				},
				"page":  "1",
				"query": "",
			},
		},
		{
			name: "admin client",
			page: "/admin_clients_usersessions.html",
			bind: map[string]interface{}{
				"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
				"sessions": []adminclienthandlers.SessionInfo{
					{UserSessionID: 1, UserID: 7, UserEmail: "someone@example.com", DeviceName: "Chrome 130", DeviceType: "Desktop", DeviceOS: "Linux", IsCurrent: true, KeptSignedIn: true},
					{UserSessionID: 2, UserID: 8, UserEmail: "other@example.com", DeviceName: "Firefox 128", DeviceType: "Desktop", DeviceOS: "Windows", KeptSignedIn: true},
					{UserSessionID: 3, UserID: 9, UserEmail: "third@example.com", DeviceName: "Safari 17", DeviceType: "Mobile", DeviceOS: "iOS"},
				},
			},
		},
	} {
		t.Run(tc.name+" (en)", func(t *testing.T) {
			out := renderMenuPageIn(t, tc.page, tc.bind, "en", false)

			assert.Equal(t, 2, strings.Count(out, `<span class="tag ms-1">Kept signed in</span>`),
				"%s: only the two kept sessions carry the Kept signed in label", tc.page)
			assert.Regexp(t, `<bdi>Chrome 130 Desktop Linux</bdi>\s*<span class="tag tag-note ms-1">This device</span>\s*<span class="tag ms-1">Kept signed in</span>`, out,
				"%s: a current kept session renders Kept signed in after This device", tc.page)
			assert.Regexp(t, `<bdi>Firefox 128 Desktop Windows</bdi>\s*<span class="tag ms-1">Kept signed in</span>`, out,
				"%s: a non-current kept session renders Kept signed in beside its device", tc.page)
			assert.Regexp(t, `<bdi>Safari 17 Mobile iOS</bdi>\s*</td>`, out,
				"%s: an unticked session renders no marker beside its device", tc.page)
		})

		t.Run(tc.name+" (pt-BR)", func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Equal(t, 2, strings.Count(out, `<span class="tag ms-1">Mantido conectado</span>`),
				"%s: the Kept signed in label is localized in pt-BR", tc.page)
			assert.Regexp(t, `<bdi>Chrome 130 Computador Linux</bdi>`, out)
			assert.Regexp(t, `<bdi>Safari 17 Dispositivo móvel iOS</bdi>`, out)
		})
	}
}

// Decision 8 (#1048, #1170): all three sessions pages share one console formatter that localizes
// the parser's synthesized device categories ("Desktop", "Mobile", "Tablet", "unknown") and its
// "Unknown" name fallback across the Device cell, End session confirmation and accessible button
// name, while keeping real browser/OS names, unfamiliar stored strings, empty fields and the raw
// User-Agent tooltip intact.
func TestRender_SessionPagesLocalizeDeviceCategories(t *testing.T) {
	type sessionFixture struct {
		id         int64
		name       string
		deviceType string
		os         string
		ua         string
	}
	fixtures := []sessionFixture{
		{id: 1, name: "Chrome 120", deviceType: "Desktop", os: "Linux", ua: "Mozilla/5.0 (X11; Linux)"},
		{id: 2, name: "Safari 17", deviceType: "Mobile", os: "iOS", ua: "Mozilla/5.0 (iPhone)"},
		{id: 3, name: "Safari 17", deviceType: "Tablet", os: "iOS", ua: "Mozilla/5.0 (iPad)"},
		{id: 4, name: "curl 8.5.0", deviceType: "unknown", os: "", ua: "curl/8.5.0"},
		{id: 5, name: "Unknown", deviceType: "Desktop", os: "Linux", ua: "(comment)"},
		{id: 6, name: "Unknown", deviceType: "unknown", os: "", ua: ""},
		{id: 7, name: "Unknown Browser", deviceType: "SmartTV", os: "FreeBSD", ua: "SmartTV/1.0"},
		{id: 8, name: "Chrome 120", deviceType: "", os: "", ua: "Chrome/120"},
		{id: 9, name: "", deviceType: "", os: "", ua: ""},
	}

	makeRenderSessions := func() []render.SessionInfo {
		out := make([]render.SessionInfo, 0, len(fixtures))
		for _, f := range fixtures {
			out = append(out, render.SessionInfo{
				UserSessionID: f.id,
				DeviceName:    f.name,
				DeviceType:    f.deviceType,
				DeviceOS:      f.os,
				UserAgent:     f.ua,
			})
		}
		return out
	}
	makeClientSessions := func() []adminclienthandlers.SessionInfo {
		out := make([]adminclienthandlers.SessionInfo, 0, len(fixtures))
		for _, f := range fixtures {
			out = append(out, adminclienthandlers.SessionInfo{
				UserSessionID:  f.id,
				UserID:         7,
				UserEmail:      "alice@example.com",
				DeviceName:     f.name,
				DeviceType:     f.deviceType,
				DeviceOS:       f.os,
				UserAgent:      f.ua,
				OwnerCanChange: true,
			})
		}
		return out
	}

	pages := []struct {
		name  string
		page  string
		admin bool
		bind  func() map[string]interface{}
	}{
		{
			name:  "account",
			page:  "/account_user_sessions.html",
			admin: false,
			bind: func() map[string]interface{} {
				return map[string]interface{}{"sessions": makeRenderSessions()}
			},
		},
		{
			name:  "admin user",
			page:  "/admin_users_sessions.html",
			admin: true,
			bind: func() map[string]interface{} {
				return map[string]interface{}{
					"user":      &api.UserResponse{ID: 7, Email: "alice@example.com"},
					"callerCan": api.UserCallerCanResponse{Change: true},
					"sessions":  makeRenderSessions(),
					"page":      "1",
					"query":     "",
				}
			},
		},
		{
			name:  "admin client",
			page:  "/admin_clients_usersessions.html",
			admin: true,
			bind: func() map[string]interface{} {
				return map[string]interface{}{
					"client":   &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
					"sessions": makeClientSessions(),
				}
			},
		},
	}

	for _, p := range pages {
		t.Run(p.name+" (ja)", func(t *testing.T) {
			out := renderMenuPageIn(t, p.page, p.bind(), "ja", p.admin)

			wantCells := []string{
				`<bdi>Chrome 120 デスクトップ Linux</bdi>`,
				`<bdi>Safari 17 モバイル iOS</bdi>`,
				`<bdi>Safari 17 タブレット iOS</bdi>`,
				`<bdi>curl 8.5.0 不明</bdi>`,
				`<bdi>不明 デスクトップ Linux</bdi>`,
				`<bdi>不明</bdi>`,
				`<bdi>Unknown Browser SmartTV FreeBSD</bdi>`,
				`<bdi>Chrome 120</bdi>`,
				`<bdi></bdi>`,
			}
			for _, cell := range wantCells {
				assert.Contains(t, out, cell)
			}

			// Confirmation sentences and accessible names carry the same localized labels.
			assert.Regexp(t, `data-end-session="3"[^>]*data-confirm="[^"]*Safari 17 タブレット iOS`, out)
			assert.Contains(t, out, `Safari 17 タブレット iOS</span></button>`)
			assert.Regexp(t, `data-end-session="4"[^>]*data-confirm="[^"]*curl 8\.5\.0 不明`, out)
			assert.Contains(t, out, `curl 8.5.0 不明</span></button>`)
			assert.Regexp(t, `data-end-session="6"[^>]*data-confirm="[^"]*不明`, out)
			assert.NotContains(t, out, `不明 不明`, "both unknown fallbacks must not duplicate the word")
			assert.Regexp(t, `data-end-session="7"[^>]*data-confirm="[^"]*Unknown Browser SmartTV FreeBSD`, out)

			// Raw User-Agent tooltips stay intact and LTR emits no isolate characters.
			assert.Contains(t, out, `title="Mozilla/5.0 (iPad)"`)
			assert.NotContains(t, out, consoleLRI)
			assert.NotContains(t, out, consoleFSI)
		})

		t.Run(p.name+" (ar)", func(t *testing.T) {
			out := renderMenuPageIn(t, p.page, p.bind(), "ar", p.admin)

			// Raw parts are isolated in RTL; translated Arabic categories stay in the page's text,
			// and <bdi dir="rtl"> keeps the cell order aligned with the RTL confirmation dialog.
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Chrome 120`+consolePDI+` سطح المكتب `+consoleLRI+`Linux`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Safari 17`+consolePDI+` جوال `+consoleLRI+`iOS`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Safari 17`+consolePDI+` جهاز لوحي `+consoleLRI+`iOS`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`curl 8.5.0`+consolePDI+` غير معروف</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">غير معروف سطح المكتب `+consoleLRI+`Linux`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">غير معروف</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Unknown Browser`+consolePDI+` `+consoleLRI+`SmartTV`+consolePDI+` `+consoleLRI+`FreeBSD`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `<bdi dir="rtl">`+consoleLRI+`Chrome 120`+consolePDI+`</bdi>`)
			assert.Contains(t, out, `title="`+consoleLRI+`Mozilla/5.0 (iPad)`+consolePDI+`"`)
		})
	}
}

// The account Applications page's and the user's Connected clients tab's Disconnect buttons, held
// as the sessions pages' are: the sentence, the client's name in it escaped, rides in
// data-confirm, and row-actions.js shows it as the dialog's plain message, then posts the body the
// button names to the route it names.
func TestRender_ConnectedClientPagesAskWithTheirOwnSentence(t *testing.T) {
	const markup = `<b>web-app</b>`
	for _, tc := range []struct {
		name   string
		page   string
		bind   map[string]interface{}
		action string
		dialog string
	}{
		{
			name: "account",
			page: "/account_applications.html",
			bind: map[string]interface{}{
				"clients": []render.ConnectedClientInfo{{ClientID: 4, Client: "web-app", ClientName: markup, GrantScope: "openid"}},
			},
			action: `data-action-url="/account/applications" data-action-body="{&#34;clientId&#34;:4}"`,
			dialog: "disconnectClient",
		},
		{
			name: "admin user",
			page: "/admin_users_connected_clients.html",
			bind: map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"callerCan": api.UserCallerCanResponse{Change: true},
				"clients":   []render.ConnectedClientInfo{{ClientID: 4, Client: markup, GrantScope: "openid"}},
				"page":      "1",
				"query":     "",
			},
			action: `data-action-url="/admin/users/7/connected-clients" data-action-body="{&#34;clientId&#34;:4}"`,
			dialog: "disconnectClient",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.NotContains(t, out, markup, "the client's name must never reach the page as markup")
			assert.Contains(t, out, tc.action, "the button names the route and what it ends")
			assert.Regexp(t, `data-dialog="`+tc.dialog+`"[^>]*data-confirm="[^"]*&lt;b&gt;web-app&lt;/b&gt;`, out)
			assert.Contains(t, out, `id="`+tc.dialog+`_modalDialog"`)
			assert.Contains(t, out, `id="row-actions-status" role="status"`)
		})
	}

	script, err := fs.ReadFile(web.StaticFS(), "pages/row-actions.js")
	require.NoError(t, err)
	assert.Contains(t, string(script), `showModalDialog(button.dataset.dialog, title, button.dataset.confirm, null,`,
		"the sentence reaches the dialog as its plain message, which is drawn as text")
	assert.Contains(t, string(script), `bodyData: button.dataset.actionBody || null,`)
}

// The account Applications page and the user's Connected clients tab, which are two of decision
// 8's seven other dates (#373), as the two consent pages they replaced (#135 decision 7). Each rendered
// GrantedAt as an English RFC1123 string its handler had already formatted -- "Wed, 16 Sep 2026
// 12:00:00 UTC" beside Portuguese column headings -- and each now binds the instant and lets the
// page format it. They are one case because they are one edit made twice, in two packages, and a
// fix applied to the account page alone is the shape this guards against.
func TestRender_ConsentPagesLocalizeTheGrantedAtCell(t *testing.T) {
	granted := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
		cell string
	}{
		{
			name: "account",
			page: "/account_applications.html",
			cell: `<td class="sm:whitespace-nowrap" data-label="Consentimento"><bdi dir="ltr">16/09/2026 12:00</bdi></td>`,
			bind: map[string]interface{}{
				"clients": []render.ConnectedClientInfo{{
					ClientID: 1, Client: "web-app", ClientDescription: "The web app",
					HasConsent: true, GrantedAt: &granted, ConsentScope: "openid profile",
				}},
			},
		},
		{
			name: "admin user",
			page: "/admin_users_connected_clients.html",
			cell: `<td class="sm:whitespace-nowrap" data-label="Consentimento"><bdi dir="ltr">16/09/2026 12:00</bdi></td>`,
			bind: map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "someone@example.com"},
				"clients": []render.ConnectedClientInfo{{
					ClientID: 1, Client: "web-app", ClientDescription: "The web app",
					HasConsent: true, GrantedAt: &granted, ConsentScope: "openid profile",
				}},
				"page":              "1",
				"query":             "",
				"savedSuccessfully": false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Containsf(t, out, tc.cell, "%s: the granted-at cell is not localized", tc.page)
			assert.NotContainsf(t, out, granted.Format(time.RFC1123),
				"%s: RFC1123 names the month and weekday in English under every locale", tc.page)
		})
	}
}

// The account pages name each application as the consent screen did, by its name rather than its
// identifier, and mark a name the application gave itself, as that screen does (#108). The admin
// pages keep the identifier, which is what an administrator knows a client by.
func TestRender_AccountPagesNameApplicationsAsTheConsentScreenDid(t *testing.T) {
	consents := renderMenuPage(t, "/account_applications.html", map[string]interface{}{
		"clients": []render.ConnectedClientInfo{
			{ClientID: 1, Client: "portal", ClientName: "Customer portal", ClientDescription: "Orders and invoices",
				HasConsent: true, ConsentScope: "openid"},
			{ClientID: 2, Client: "dcr_a3f9", ClientName: "Payroll Portal", ClientNameUnverified: true, GrantScope: "openid"},
		},
	})
	assert.Contains(t, consents, `<span class="font-semibold"><bdi>Customer portal</bdi></span>`)
	assert.Contains(t, consents, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Orders and invoices</bdi></div>`)
	assert.Contains(t, consents, `<span class="font-semibold"><bdi>Payroll Portal</bdi></span>`+"\n"+
		`          <span class="tag tag-caution ms-1">Não verificado</span>`)
	assert.Contains(t, consents, `<span class="cell-secondary">Este aplicativo se registrou sozinho e não foi verificado.</span>`)
	assert.NotContains(t, consents, "dcr_a3f9")
	assert.Equal(t, 1, strings.Count(consents, "Não verificado"), "only the unverified name is marked")

	sessions := renderMenuPage(t, "/account_user_sessions.html", map[string]interface{}{
		"sessions": []render.SessionInfo{{
			UserSessionID: 1, DeviceName: "Firefox", DeviceType: "Desktop", DeviceOS: "Linux",
			Clients:     []string{"portal", "dcr_a3f9"},
			ClientNames: []render.ClientName{{Name: "Customer portal"}, {Name: "Payroll Portal", Unverified: true}},
		}},
	})
	assert.Contains(t, sessions, `<li><bdi>Customer portal</bdi></li><li><bdi>Payroll Portal</bdi><span class="tag tag-caution ms-1">Não verificado</span></li>`)
	assert.NotContains(t, sessions, "dcr_a3f9")
}

// A consent whose grantedAt is absent renders an empty cell rather than year 1, and not as a
// client that was never asked: there is a consent. The column is NOT NULL in the database, so this
// is the shape of a response the console cannot date rather than of an ungranted consent (#350),
// and the guard that used to stand in front of the Format call is now the formatter's own nil
// answer (#373).
func TestRender_ApplicationsPageRendersAMissingGrantedAtAsBlank(t *testing.T) {
	out := renderMenuPage(t, "/account_applications.html", map[string]interface{}{
		"clients": []render.ConnectedClientInfo{{
			ClientID: 1, Client: "web-app", HasConsent: true, ConsentScope: "openid",
		}},
	})

	assert.Contains(t, out, `<td class="sm:whitespace-nowrap" data-label="Consentimento"></td>`, "a nil instant must render an empty cell")
	assert.NotContains(t, out, "0001", "year 1 is what a zero instant renders as")
	assert.NotContains(t, out, "Não solicitado", "a consent with no date was still asked for")
}

// Decision 8's exclusion, kept deliberately (#373). The dateOfBirth input is not a date the page
// shows a reader: it is a form value the server parses back with a "2006-01-02" layout, so
// localizing it would break the round trip on the next save -- silently, for pt-BR, since
// "02/01/2026" parses as neither. The two inputs look like an oversight to anyone sweeping the
// console for unlocalized dates, and this case is what stops that sweep "finishing the job".
func TestRender_ProfilePagesKeepTheDateOfBirthMachineFormat(t *testing.T) {
	born := time.Date(1990, 1, 2, 0, 0, 0, 0, time.UTC)
	user := &api.UserResponse{ID: 7, Email: "someone@example.com", BirthDate: &born}

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "account",
			page: "/account_profile.html",
			bind: map[string]interface{}{
				"user":              user,
				"timezones":         timezones.All(),
				"locales":           locales.All(),
				"savedSuccessfully": false,
			},
		},
		{
			name: "admin user",
			page: "/admin_users_profile.html",
			bind: map[string]interface{}{
				"user":              user,
				"callerCan":         api.UserCallerCanResponse{Change: true},
				"timezones":         timezones.All(),
				"locales":           locales.All(),
				"page":              "1",
				"query":             "",
				"savedSuccessfully": false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, tc.page, tc.bind)

			assert.Containsf(t, out, `value="1990-01-02"`,
				"%s: the dateOfBirth input must stay the machine format the server parses back", tc.page)
			assert.NotContainsf(t, out, `value="02/01/1990"`,
				"%s: the catalog layout here would break the form's round trip", tc.page)
		})
	}
}

// Seam 4 for the logout form binding (#350 decision 2). The only seam that reads the real template
// through the real layout, and so the only one that can see the page a browser would receive.
//
// What it asserts is what the browser would submit and where: one POST form, an action equal to the
// endpoint the API named with nothing appended to it, a hidden input per parameter, and the hook
// that submits it. The action matters most. Building the same parameters into a query string here
// would leave every other case in this package green while restoring exactly the leak this mode
// closes, because the id_token_hint would be back in a top-level navigation's URL.
//
// Where it stops: no browser executes here, so that the submission actually fires is the code gate's
// to confirm. This case sees the hook declared, not run.
func TestRender_AccountLogoutFormPost(t *testing.T) {
	// The host deliberately does not start "auth.": rawKeyRe in helpers_test.go reads
	// "auth.example.com" as a leaked catalog key, which is a property of the fixture and not of the
	// page.
	const endpoint = "https://op.example.com/auth/logout"
	params := map[string]string{
		"id_token_hint":            "eyJhbGciOiJSUzI1NiJ9.e30.sig",
		"post_logout_redirect_uri": "https://console.example.com/",
		"state":                    "a-state",
	}

	out := renderWithLayout(t, "/layouts/no_menu_layout.html", "/account_logout_form_post.html",
		map[string]interface{}{"endpoint": endpoint, "params": params})

	assert.Equal(t, 1, strings.Count(out, "<form "), "exactly one form, so document.forms is unambiguous")
	assert.Contains(t, out, `method="post"`, "the whole point of this page is the POST binding")
	assert.Contains(t, out, `action="`+endpoint+`"`,
		"the action is the endpoint the API named, with nothing appended")

	for name, value := range params {
		assert.Containsf(t, out, `name="`+name+`" value="`+value+`"`,
			"%s must reach the form as a hidden input", name)
	}

	// The hint reaches the page exactly once, in the field it belongs in. A second occurrence would
	// be it in a URL: an action, a link or a script, which is the leak this mode exists to close.
	assert.Equal(t, 1, strings.Count(out, params["id_token_hint"]),
		"the id_token_hint appears only as a form field, never in a URL")
	assert.NotContains(t, out, endpoint+"?", "nothing may turn the endpoint back into a query string")

	// form-post.js submits every form marked data-auto-submit as soon as the page is parsed.
	assert.Contains(t, out, `data-auto-submit>`, "the form submits itself; without the hook the visitor waits on the page")
	assert.Contains(t, out, `<script src="/static/form-post.js?v=`, "the page loads the script that submits it")
	script, err := fs.ReadFile(web.StaticFS(), "form-post.js")
	require.NoError(t, err)
	assert.Contains(t, string(script), `document.querySelectorAll("form[data-auto-submit]")`)
	assert.Contains(t, string(script), `form.submit();`)
	assert.Regexp(t, `(?s)<button class="[^"]*" type="submit">[^<]+</button>\s*</form>`, out,
		"a browser without JavaScript still needs a way through: the form's own button")
}

// The sign-out confirmation (#411), through the real template and layout: the GET renders this
// page and changes nothing, so its form is what signs out, and only as a POST, which the origin
// check guards. A form that sent GET would land on this page again and nobody could sign out.
// The layout loads its own scripts, so this asserts what the page's own markup offers, which needs
// none of them: a plain submit and a plain link.
func TestRender_AccountLogoutConfirm(t *testing.T) {
	for _, locale := range []string{"en", "pt-BR"} {
		t.Run(locale, func(t *testing.T) {
			out := renderPage(t, "/layouts/no_menu_layout.html", "/account_logout_confirm.html", nil, nil, locale, true)
			ctx := i18n.WithLocale(context.Background(), true, locale)

			assert.Equal(t, 1, strings.Count(out, "<form "), "exactly one form")
			assert.Contains(t, out, `<form method="post" action="/auth/logout" `,
				"the sign-out is the POST the origin check guards")
			assert.Regexp(t, `(?s)<form method="post" action="/auth/logout"[^>]*>.*<button class="[^"]*" type="submit">`+
				regexp.QuoteMeta(html.EscapeString(i18n.T(ctx, "adminconsole.menu.logout")))+`</button>\s*</div>\s*</form>`, out,
				"a plain submit inside the form, which needs no JavaScript")
			assert.Regexp(t, `<a class="button" href="/">`+regexp.QuoteMeta(html.EscapeString(i18n.T(ctx, "adminconsole.logout_confirm.cancel")))+`</a>`, out,
				"staying signed in goes home and changes nothing")
			assert.Contains(t, out, html.EscapeString(i18n.T(ctx, "adminconsole.logout_confirm.heading")))
			assert.Contains(t, out, html.EscapeString(i18n.T(ctx, "adminconsole.logout_confirm.message")))
		})
	}
}

func TestRender_AccountMenu_HidesEmailLinksWhenCollectionNone(t *testing.T) {
	bind := map[string]interface{}{
		"user":              &api.UserResponse{ID: 7, Username: "alice"},
		"timezones":         timezones.All(),
		"locales":           locales.All(),
		"savedSuccessfully": false,
	}

	noneSettings := &api.PublicSettingsResponse{
		AppName:          "Test",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "none",
	}
	noneOut := renderPageWith(t, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", bind, nil, "en", noneSettings)
	assert.Contains(t, noneOut, `href="/account/profile"`)
	assert.NotContains(t, noneOut, `href="/account/email"`)
	assert.NotContains(t, noneOut, `href="/account/email-verification"`)

	optionalSettings := &api.PublicSettingsResponse{
		AppName:          "Test",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "optional",
	}
	optionalOut := renderPageWith(t, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", bind, nil, "en", optionalSettings)
	assert.Contains(t, optionalOut, `href="/account/email"`)
	assert.Contains(t, optionalOut, `href="/account/email-verification"`)
}
