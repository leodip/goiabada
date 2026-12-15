package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// japaneseCounts are the counts a Japanese counted phrase is read at: Japanese has one form, so 1,
// 2 and 11 read alike, each with a half-width space between the number and the Japanese after it.
var japaneseCounts = []int{1, 2, 11}

// A console page asked for in Japanese, through ui_locales or the browser, or listed after
// Swedish, is drawn in Japanese (#662).
func TestJapanese_AdminPageUsesQueryOrJapaneseHeader(t *testing.T) {
	for _, tc := range []struct{ target, accept string }{
		{"/admin/clients?ui_locales=ja", "en"},
		{"/admin/clients", "ja-JP"},
		{"/admin/clients", "sv-SE,ja;q=0.8"},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := handlertest.Request(http.MethodGet, tc.target,
				withFullAdminJWT(),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
			req.Header.Set("Accept-Language", tc.accept)
			req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
			w := httptest.NewRecorder()
			err := render.New(web.TemplateFS(), web.StaticFS()).RenderTemplate(w, req,
				"layouts/menu_layout.html", "admin_clients.html", map[string]interface{}{})
			require.NoError(t, err)
			assert.Contains(t, w.Body.String(), `<html lang="ja"`)
			assert.Contains(t, w.Body.String(), `data-catalog-lang="ja"`)
			assert.Contains(t, w.Body.String(), "新しいクライアント")
			assert.Contains(t, w.Body.String(), "クライアントはまだありません。")
		})
	}
}

func TestJapanese_ConsoleRefusalIsRenderedOnItsForm(t *testing.T) {
	req := handlertest.Request(http.MethodPost, "/admin/resources/7/delete",
		handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithLocale("ja-JP"),
		handlertest.WithForm(url.Values{"resourceIdentifier": {"shipping"}}))
	w := httptest.NewRecorder()
	adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), resourceToDelete{}, nil, "https://console.example.test").ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `lang="ja"`)
	assert.Contains(t, html.UnescapeString(w.Body.String()), "このリソースの識別子と一致しません。上に表示されているとおりに入力してください。")
	assert.Contains(t, w.Body.String(), `aria-invalid="true"`)
}

// The account's sessions page in Japanese: each instant year/month/day on a 24-hour clock, and how
// long ago it was in Japanese's one form, at 1, 2 and 11.
func TestJapanese_TheSessionsPageDrawsDatesAndRelativeTimes(t *testing.T) {
	// Each offset sits half a unit clear of its boundary, so no phrase changes while the case runs.
	now := time.Now().UTC()
	var sessions []render.SessionInfo
	var cells []string
	for i, tc := range []struct {
		count         int
		started, last string
	}{
		{1, "1\u00a0日前", "1\u00a0分前"},
		{2, "2\u00a0日前", "2\u00a0分前"},
		{11, "11\u00a0日前", "11\u00a0分前"},
	} {
		started := now.Add(-time.Duration(tc.count)*24*time.Hour - 12*time.Hour)
		last := now.Add(-time.Duration(tc.count)*time.Minute - 30*time.Second)
		sessions = append(sessions, render.SessionInfo{UserSessionID: int64(i + 1), Started: &started, LastAccessed: &last})
		cells = append(cells,
			`"><bdi dir="ltr">`+started.Format("2006/01/02 15:04")+`</bdi><span class="cell-secondary cell-since">`+tc.started+`</span></td>`,
			`"><bdi dir="ltr">`+last.Format("2006/01/02 15:04")+`</bdi><span class="cell-secondary cell-since">`+tc.last+`</span></td>`)
	}

	out := renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{"sessions": sessions}, "ja", true)

	for _, cell := range cells {
		assert.Contains(t, out, cell)
	}
}

// The account's two-factor page in Japanese says how many recovery codes are unused, and that none
// are in a sentence of its own.
func TestJapanese_TheRecoveryCodesSectionCountsTheUnusedCodes(t *testing.T) {
	for _, tc := range []struct {
		remaining int
		want      string
	}{
		{1, "10 個のリカバリーコードのうち、1 個が未使用です。"},
		{2, "10 個のリカバリーコードのうち、2 個が未使用です。"},
		{10, "10 個のリカバリーコードのうち、10 個が未使用です。"},
		{0, "未使用のリカバリーコードがありません。認証アプリを紛失してもログインできるよう、新しいセットを取得してください。"},
	} {
		t.Run(strconv.Itoa(tc.remaining), func(t *testing.T) {
			out := renderMenuPageIn(t, "/account_otp.html", map[string]interface{}{
				"otpEnabled":             true,
				"recoveryCodesRemaining": tc.remaining,
			}, "ja", true)
			assert.Contains(t, out, tc.want)
		})
	}
}

// japaneseBrands is the auth server's brands as the brand list and a brand's deletion read them: a
// brand per count, failing that many contrast pairs and drawn for that many clients, and the
// default brand.
type japaneseBrands struct{}

func (japaneseBrands) GetAllBrands(context.Context, string) ([]api.BrandResponse, error) {
	brands := []api.BrandResponse{{ID: 100, Name: "標準", Appearance: "auto", Theme: "blueberry", IsDefault: true}}
	for _, count := range japaneseCounts {
		brand, _ := japaneseBrands{}.GetBrandByID(context.Background(), "", int64(count))
		brands = append(brands, *brand)
	}
	return brands, nil
}

func (japaneseBrands) GetBrandByID(_ context.Context, _ string, brandID int64) (*api.BrandResponse, error) {
	warnings := make([]api.BrandContrastWarning, brandID)
	for i := range warnings {
		warnings[i] = api.BrandContrastWarning{Mode: "light", Foreground: "text", Background: "surface", Ratio: 3, Minimum: 4.5}
	}
	return &api.BrandResponse{ID: brandID, Name: "ブランド " + strconv.FormatInt(brandID, 10), Appearance: "light",
		Theme: "plum", ClientCount: int(brandID), ContrastWarnings: warnings}, nil
}

func (japaneseBrands) DeleteBrand(context.Context, string, int64) error { return nil }

// The brand list in Japanese marks each brand with how many of its pairs are below the contrast
// minimum.
func TestJapanese_TheBrandListCountsTheFailingPairs(t *testing.T) {
	req := handlertest.Request(http.MethodGet, "/admin/settings/branding", handlertest.WithAccessToken(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ja-JP"))
	w := httptest.NewRecorder()
	adminsettingshandlers.HandleBrandingGet(render.New(web.TemplateFS(), web.StaticFS()), japaneseBrands{}).ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	out := w.Body.String()
	assert.Contains(t, out, `lang="ja"`)
	for _, want := range []string{
		"1 組がコントラストの最小値未満",
		"2 組がコントラストの最小値未満",
		"11 組がコントラストの最小値未満",
	} {
		assert.Contains(t, out, `<span class="tag tag-caution ms-1">`+want+`</span>`)
	}
}

// A brand's deletion in Japanese says how many clients use it, and that the default brand takes its
// place, in a sentence that names no plural, so it reads right for one client as for eleven.
func TestJapanese_ABrandsDeletionCountsItsClients(t *testing.T) {
	for _, count := range japaneseCounts {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			id := strconv.Itoa(count)
			req := handlertest.Request(http.MethodGet, "/admin/settings/branding/"+id+"/delete", handlertest.WithAccessToken(),
				handlertest.WithPathValue("brandId", id),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ja-JP"))
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandDeleteGet(render.New(web.TemplateFS(), web.StaticFS()), japaneseBrands{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">このブランドは削除されます。`+
				id+` 個のクライアントがこのブランドを使用しています。削除後は、デフォルトのブランド「標準」が使用されます。</p>`)
			assert.NotContains(t, out, "これら", "no plural pronoun for a count that may be one")
		})
	}
}

// A custom brand's editor in Japanese, drawn again after a save, says how many clients use the
// brand, how many of its pairs are below their minimum, and in the saved notice how many pairs
// fail.
func TestJapanese_ABrandsEditorCountsItsClientsAndFailingPairs(t *testing.T) {
	const wcag = "これらの色で表示されるテキストと境界線は、WCAG 2.2 レベル AA のコントラストを満たしません。"
	for _, count := range japaneseCounts {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			id := strconv.Itoa(count)
			path := "/admin/settings/branding/" + id + "/edit"
			store := newRenderSessionStore(t)
			// The save's redirect leaves the saved flash for the brand's page, as HandleBrandPost does.
			saving := handlertest.Request(http.MethodPost, path)
			sess, err := store.Get(saving, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			sess.SetFlash(path, "savedSuccessfully", "true")
			saved := httptest.NewRecorder()
			require.NoError(t, store.Save(saving, saved, sess))

			req := handlertest.Request(http.MethodGet, path, fullAdminJWT(), handlertest.WithPathValue("brandId", id),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("ja-JP"))
			for _, cookie := range saved.Result().Cookies() {
				req.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			adminsettingshandlers.HandleBrandGet(render.New(web.TemplateFS(), web.StaticFS()), store, russianCustomBrand{}).ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			out := html.UnescapeString(w.Body.String())
			assert.Contains(t, out, `<p class="page-lead">クライアントの「設定」タブでこのブランドを選ぶと、そのクライアントのページがこのブランドで表示されます。`+
				id+` 個のクライアントがこのブランドを使用しています。</p>`)
			assert.Contains(t, out, `id="paletteWarningsCount" role="status">`+id+` 組が最小値を下回っています。`+wcag+`</p>`)
			assert.Contains(t, out, `<p>ブランドを保存しました。カラーの組み合わせのうち `+id+` 組がコントラストの最小値を下回っています。`+
				`<a class="text-link" href="#palette-warnings">組み合わせを表示</a></p>`)
		})
	}
}

// Japanese writes no space after 。 when sentences, notices or confirmation dialog bodies follow
// one another on the same line (#931).
func TestJapanese_SentenceJoinsLeaveNoGapAfterFullStop(t *testing.T) {
	t.Run("sessions intro", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_user_sessions.html", map[string]interface{}{}, "ja", true))
		assert.Contains(t, out,
			`<p class="page-lead">ログインしたデバイスごとにセッションがあり、アプリケーションごとにログインしなくても複数のアプリケーションを利用できます。心当たりのないデバイスがある場合は、そのセッションを終了してください。</p>`)
	})

	t.Run("default brand editor lead", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_branding_brand.html", map[string]interface{}{
			"isNew":           false,
			"storedBrand":     api.BrandResponse{ID: 1, Name: "標準", Appearance: "auto", Theme: "blueberry", IsDefault: true},
			"brand":           adminsettingshandlers.BrandForm{Name: "標準", Appearance: "auto", Theme: "blueberry"},
			"brandThemes":     renderThemes,
			"appearanceTheme": renderThemes[0],
			"clientsNote":     "2 個のクライアントがこのブランドを使用しています。",
		}, "ja", true))
		assert.Contains(t, out,
			`<p class="page-lead">これはデフォルトのブランドです。独自のブランドを持たないクライアントのページと、どのクライアントにも属さないページは、このブランドで表示されます。2 個のクライアントがこのブランドを使用しています。</p>`)
	})

	t.Run("setup email warning", func(t *testing.T) {
		const fixed = "設定用のメールを送信できなかったため、ユーザーはまだログインできません。「認証」タブでユーザーのパスワードを設定してください。"
		const forgot = "または、メールが送信できるようになったら、ログインページで「パスワードをお忘れですか？」を選択するようユーザーに依頼してください。"

		renderWarning := func(emailVerified bool) string {
			return html.UnescapeString(renderMenuPageIn(t, "/admin_users_details.html", map[string]interface{}{
				"user":              &api.UserResponse{ID: 7, Email: "jane@example.com", EmailVerified: emailVerified},
				"setupEmailNotSent": true,
			}, "ja", true))
		}

		assert.Contains(t, renderWarning(false), "<p>"+fixed+"</p>")
		assert.Contains(t, renderWarning(true), "<p>"+fixed+forgot+"</p>")
	})

	t.Run("send test email notice", func(t *testing.T) {
		const sent = "ana@example.com にテストメールを送信しました。"
		const unencrypted = "暗号化されずに送信されました。SMTP サーバーが STARTTLS を提供していないか、TLS へのアップグレードに失敗しました。理由は認証サーバーのログで確認できます。"

		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
			"smtpEnabled": true, "sentTo": "ana@example.com", "sentUnencrypted": true,
		}, "ja", true))
		assert.Contains(t, out, `<p class="break-words">`+sent+unencrypted+`</p>`)

		encrypted := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
			"smtpEnabled": true, "sentTo": "ana@example.com", "sentUnencrypted": false,
		}, "ja", true))
		assert.Contains(t, encrypted, `<p class="break-words">`+sent+`</p>`)
	})

	t.Run("rotate keys confirmation dialog", func(t *testing.T) {
		const body = "次の鍵が現在の鍵になって新しいトークンすべてに署名し、現在の鍵は前の鍵になり、新しい次の鍵が作成されます。"
		const deletesPrevious = "既存の前の鍵は削除されるため、その鍵で署名されたトークンは検証できなくなります。"

		withPrev := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_keys.html", map[string]interface{}{
			"hasPreviousKey": true,
		}, "ja", true))
		assert.Contains(t, withPrev, `data-confirm-always="`+body+deletesPrevious+`"`)

		withoutPrev := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_keys.html", map[string]interface{}{
			"hasPreviousKey": false,
		}, "ja", true))
		assert.Contains(t, withoutPrev, `data-confirm-always="`+body+`"`)
	})

	t.Run("legal document restore and retire confirmation dialogs", func(t *testing.T) {
		const restoreBody = "廃止前の状態のまま、バージョン 2 で再び有効になります。"
		const restoreMustAccept = "そのバージョンに同意したユーザーには、再度同意は求められません。"
		const retireBody = "この文書は無効になります。リンクしているすべてのページから外れ、公開ページは存在しないと応答します。バージョンは保持され、後で復元できます。"
		const retireMustAccept = "ユーザーに同意が求められなくなります。ユーザーが同意した記録は保持されます。"

		retired := legalDocumentAt(7, "terms", "must_accept", "利用規約", 2)
		retired.Retired = true
		restoreOut := html.UnescapeString(renderMenuPageIn(t, "/admin_legal_documents_versions.html", map[string]interface{}{
			"doc": retired,
		}, "ja", true))
		assert.Contains(t, restoreOut, `data-confirm-always="`+restoreBody+restoreMustAccept+`"`)

		active := legalDocumentAt(7, "terms", "must_accept", "利用規約", 2)
		retireOut := html.UnescapeString(renderMenuPageIn(t, "/admin_legal_documents_versions.html", map[string]interface{}{
			"doc": active,
		}, "ja", true))
		assert.Contains(t, retireOut, `data-confirm-always="`+retireBody+retireMustAccept+`"`)
	})
}

// The brand preview's description and appearance note form one paragraph: Japanese and Simplified
// Chinese emit no space between the description and whichever note is visible (initially or after
// brand-preview.js switches appearance by toggling hidden on [data-brand-preview-note]), while
// English keeps a single space (#931).
func TestJapanese_BrandPreviewAppearanceNoteJoinsWithSentenceSeparator(t *testing.T) {
	previewNoteParagraph := regexp.MustCompile(`(?s)<p class="field-hint">.*?</p>`)
	noteSpan := regexp.MustCompile(`<span data-brand-preview-note="(auto|light|dark)"( hidden)?>([^<]*)</span>`)
	hiddenSpan := regexp.MustCompile(`<span[^>]* hidden>[^<]*</span>`)
	htmlTag := regexp.MustCompile(`<[^>]+>`)
	htmlSpace := regexp.MustCompile(`[\t\n\f\r ]+`)

	// visibleText computes the paragraph's visible text as a browser lays it out: hidden spans are
	// omitted, remaining tags are stripped, and runs of ASCII whitespace collapse to a single space.
	visibleText := func(p string) string {
		withoutHidden := hiddenSpan.ReplaceAllString(p, "")
		return strings.TrimSpace(htmlSpace.ReplaceAllString(htmlTag.ReplaceAllString(withoutHidden, ""), " "))
	}
	// switchAppearance applies brand-preview.js's toggle (note.hidden = note.dataset.brandPreviewNote !== appearance)
	// directly to the rendered paragraph HTML so any stray whitespace between the note spans surfaces.
	switchAppearance := func(p, target string) string {
		return noteSpan.ReplaceAllStringFunc(p, func(span string) string {
			m := noteSpan.FindStringSubmatch(span)
			hidden := " hidden"
			if m[1] == target {
				hidden = ""
			}
			return `<span data-brand-preview-note="` + m[1] + `"` + hidden + `>` + m[3] + `</span>`
		})
	}

	appearances := []string{"auto", "light", "dark"}
	for _, langCase := range []struct {
		name, lang string
		want       map[string]string
	}{
		{
			name: "Japanese",
			lang: "ja",
			want: map[string]string{
				"auto":  "現在のフォームの内容で、このブランドのページを表示した例です。ブランドは保存するまで変更されません。訪問者には、デバイスに合わせてライトまたはダークで表示されます。",
				"light": "現在のフォームの内容で、このブランドのページを表示した例です。ブランドは保存するまで変更されません。このブランドは常にライトです。",
				"dark":  "現在のフォームの内容で、このブランドのページを表示した例です。ブランドは保存するまで変更されません。このブランドは常にダークです。",
			},
		},
		{
			name: "Simplified Chinese",
			lang: "zh-Hans",
			want: map[string]string{
				"auto":  "按表单当前内容显示此品牌的页面示例。只有保存后，品牌才会改变。访问者看到的是浅色还是深色，取决于他们的设备。",
				"light": "按表单当前内容显示此品牌的页面示例。只有保存后，品牌才会改变。此品牌始终为浅色。",
				"dark":  "按表单当前内容显示此品牌的页面示例。只有保存后，品牌才会改变。此品牌始终为深色。",
			},
		},
		{
			name: "English control",
			lang: "en",
			want: map[string]string{
				"auto":  "Samples of pages in this brand, as the form stands now. The brand changes only when you save. Visitors see it light or dark, following their device.",
				"light": "Samples of pages in this brand, as the form stands now. The brand changes only when you save. This brand is always light.",
				"dark":  "Samples of pages in this brand, as the form stands now. The brand changes only when you save. This brand is always dark.",
			},
		},
	} {
		t.Run(langCase.name, func(t *testing.T) {
			for _, initial := range appearances {
				t.Run("initial="+initial, func(t *testing.T) {
					out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_branding_brand.html", map[string]interface{}{
						"isNew":           false,
						"storedBrand":     api.BrandResponse{ID: 1, Name: "Default", Appearance: initial, Theme: "blueberry", IsDefault: true},
						"brand":           adminsettingshandlers.BrandForm{Name: "Default", Appearance: initial, Theme: "blueberry"},
						"brandThemes":     renderThemes,
						"appearanceTheme": renderThemes[0],
					}, langCase.lang, true))
					previewStart := strings.Index(out, `<section class="brand-preview"`)
					require.Positive(t, previewStart)
					p := previewNoteParagraph.FindString(out[previewStart:])
					require.NotEmpty(t, p)

					// Initial render.
					assert.Equal(t, langCase.want[initial], visibleText(p))
					// After client-side appearance switches to every choice.
					for _, target := range appearances {
						assert.Equal(t, langCase.want[target], visibleText(switchAppearance(p, target)),
							"after switching from %s to %s", initial, target)
					}
				})
			}
		})
	}
}

// Japanese writes no space after 。 or ： before a link that follows on the same line (#931
// decision 4).
func TestJapanese_LinksAfterSentencesLeaveNoGapAfterPunctuation(t *testing.T) {
	t.Run("email verification no email notice", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email_verification.html", map[string]interface{}{}, "ja", true))
		assert.Contains(t, out,
			`<p>アカウントにメールアドレスが登録されていません。<a class="text-link" href="/account/email">追加する</a></p>`)
	})

	t.Run("client legacy flows hint", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_clients_oauth2_flows.html", map[string]interface{}{
			"client": struct {
				ClientID                                      int64
				ClientIdentifier                              string
				IsPublic                                      bool
				AuthorizationCodeEnabled                      bool
				ClientCredentialsEnabled                      bool
				IsSystemLevelClient                           bool
				PKCERequired                                  *bool
				GlobalPKCERequired                            bool
				ImplicitGrantEnabled                          *bool
				GlobalImplicitFlowEnabled                     bool
				ResourceOwnerPasswordCredentialsEnabled       *bool
				GlobalResourceOwnerPasswordCredentialsEnabled bool
			}{ClientID: 7, ClientIdentifier: "portal"},
		}, "ja", true))
		assert.Contains(t, out,
			`<p class="field-hint mt-1">authorization code flow を使用できないソフトウェアの場合にのみオンにしてください。<a class="text-link" href="/admin/settings/general">グローバル設定</a></p>`)
	})

	t.Run("client tokens lead", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_clients_tokens.html", map[string]interface{}{
			"client":    storedTokensClient(),
			"settings":  adminclienthandlers.ClientTokensFrom(storedTokensClient()),
			"global":    &api.SettingsTokensResponse{},
			"callerCan": api.ClientCallerCanResponse{Change: true},
		}, "ja", true))
		assert.Contains(t, out,
			`<p class="text-ink-muted"><span id="tokensZeroHint">これらの設定は、グローバル設定の代わりにこのクライアントに適用されます。期間を 0 にするとグローバル設定を使用します。</span><a class="text-link" href="/admin/settings/tokens">グローバルのトークン設定</a></p>`)
	})

	t.Run("audit log viewer not stored notice", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
			"auditLogsInDatabase": false,
			"pageResult":          adminsettingshandlers.AuditLogsPageResult{},
		}, "ja", true))
		assert.Contains(t, out,
			`<p>認証サーバーは監査イベントをデータベースに保存していないため、新しいイベントはここに表示されません。監査ログの記録の設定で保存をオンにしてください：<a class="text-link" href="/admin/settings/audit-logs">監査ログの記録</a></p>`)
	})

	t.Run("brand list emails note", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_branding.html", map[string]interface{}{}, "ja", true))
		assert.Contains(t, out,
			`<p class="mb-6" id="brandingEmailsNote">メールもこれらのブランドで表示されます。各メールは送信元のページのブランド、またはデフォルトのブランドで表示されます。メールの内容はメールテンプレートで設定します。<a class="text-link" href="/admin/settings/email/templates">メールテンプレートへ</a></p>`)
	})

	t.Run("send test email smtp disabled notice", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_email_sendtest.html", map[string]interface{}{}, "ja", false))
		assert.Contains(t, out,
			`<p>メールの送信はオフになっています。テストメールを送信するには、メールの送信をオンにして SMTP サーバーを設定してください：<a class="text-link" href="/admin/settings/email">構成</a></p>`)
	})

	t.Run("email template editor send test smtp disabled notice", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_email_template.html", map[string]interface{}{
			"email": "password_reset_link", "known": true, "language": "ja", "hasButton": true,
			"form":     adminsettingshandlers.EmailTemplateText{Subject: "リセット", ButtonLabel: "リセット", Body: "本文"},
			"pagePath": "/admin/settings/email/templates/password_reset_link/ja",
		}, "ja", false))
		assert.Contains(t, out,
			`<p class="field-hint" id="sendTestOff">メールの送信はオフになっています。テストメールを送信するには、メールの送信をオンにして SMTP サーバーを設定してください：<a class="text-link" href="/admin/settings/email">構成</a></p>`)
	})

	t.Run("email templates list branding note", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_email_templates.html", map[string]interface{}{}, "ja", true))
		assert.Contains(t, out,
			`<p>メールの見た目（色、ロゴ、フッター）は、メールの表示に使われるブランドに従います。<a class="text-link" href="/admin/settings/branding">ブランディングへ移動</a></p>`)
	})

	t.Run("general settings self registration email warning", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsGeneral{
				AppName: "Test", PasswordPolicy: "nist",
				SelfRegistrationEnabled:                   true,
				SelfRegistrationRequiresEmailVerification: true,
				PKCERequired:                              true,
			},
			"storedSettings": adminsettingshandlers.SettingsGeneral{},
		}, "ja", false))
		assert.Contains(t, out,
			`<p>メールが設定されていないため、誰も登録できません。メールを設定するか、メールアドレスの確認を必須にしないでください。<a class="text-link" href="/admin/settings/email">メール設定</a></p>`)
	})

	t.Run("brand preview sample notices", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_branding_brand.html", map[string]interface{}{
			"isNew":           false,
			"storedBrand":     api.BrandResponse{ID: 1, Name: "標準", Appearance: "auto", Theme: "blueberry", IsDefault: true},
			"brand":           adminsettingshandlers.BrandForm{Name: "標準", Appearance: "auto", Theme: "blueberry"},
			"brandThemes":     renderThemes,
			"appearanceTheme": renderThemes[0],
		}, "ja", true))
		assert.Contains(t, out, `<p>パスワードの期限が間近です。<span class="text-link">変更する</span></p>`)
		assert.Contains(t, out, `<p>利用規約が変更されました。<span class="text-link">確認する</span></p>`)
	})
}

// Japanese writes no space after a label ending in ： before text or a value that follows on the
// same line (#931 decision 5).
func TestJapanese_ColonEndedLabelsLeaveNoGapAfterColon(t *testing.T) {
	t.Run("error page request ID", func(t *testing.T) {
		out := renderPage(t, "/layouts/no_menu_layout.html", "/error.html", map[string]interface{}{
			"requestId": "req-ja-error",
		}, nil, "ja", true)
		assert.Contains(t, out,
			`<p class="text-sm text-ink-muted">リクエスト ID：<code class="break-all font-mono text-ink" dir="ltr">req-ja-error</code></p>`)
	})

	t.Run("sign-in error page request ID", func(t *testing.T) {
		out := renderPage(t, "/layouts/no_menu_layout.html", "/sign_in_error.html", map[string]interface{}{
			"titleKey":    "adminconsole.sign_in_error.failed.title",
			"messageKey":  "adminconsole.sign_in_error.exchange.body",
			"serverFault": true,
			"requestId":   "req-ja-signin",
		}, nil, "ja", true)
		assert.Contains(t, out,
			`<p class="text-sm text-ink-muted">原因は、次のリクエスト ID でサーバーログに記録されています：<code class="break-all font-mono text-ink" dir="ltr">req-ja-signin</code></p>`)
	})

	t.Run("settings unavailable page request ID", func(t *testing.T) {
		router := routing.New()
		router.Use(requestid.Middleware)
		router.Get("/", func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(i18n.WithLocale(r.Context(), true, "ja"))
			render.New(web.TemplateFS(), web.StaticFS()).SettingsUnavailable(w, r,
				"adminconsole.error.settings_unavailable_title", "adminconsole.error.settings_unavailable")
		})
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Request-Id", "req-ja-settings")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Contains(t, w.Body.String(),
			`<p class="text-sm text-ink-muted">リクエスト ID：<code class="break-all font-mono text-ink" dir="ltr">req-ja-settings</code></p>`)
	})

	t.Run("signing keys public key dialog key identifier", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_keys.html", map[string]interface{}{}, "ja", true)
		assert.Contains(t, out,
			`<p class="text-ink-muted">鍵 ID：<span class="font-mono break-all text-ink" id="publicKeyDialogKeyId" dir="ltr"></span></p>`)
	})

	t.Run("account data included label", func(t *testing.T) {
		out := renderMenuPageIn(t, "/account_data.html", map[string]interface{}{}, "ja", true)
		assert.Contains(t, out,
			`<p><strong>含まれるもの：</strong>プロフィールと連絡先。グループと権限、およびアプリケーションに提供できる属性。アプリケーションに与えた同意。セッション。記憶されたブラウザー。アカウントに引き続きアクセスできるアプリケーション（ログイン時の IP アドレスとブラウザーを含む）。同意した法的文書。プロフィール画像。アカウントに関する監査ログのエントリー。管理者が行った変更は、管理者の名前を伏せてその旨が記載されます。</p>`)
	})

	t.Run("account delete deleted and kept labels", func(t *testing.T) {
		out := renderMenuPageIn(t, "/account_delete.html", map[string]interface{}{}, "ja", true)
		assert.Contains(t, out,
			`<p><strong>削除されるもの：</strong>プロフィール、メールアドレス、電話番号、住所。パスワード、認証アプリの設定、リカバリーコード。プロフィール画像。グループ、権限、属性。アプリケーションに与えた同意。記憶されたブラウザー。セッション（すべての場所でログアウトされ、アプリケーションはアカウントにアクセスできなくなります）。</p>`)
		assert.Contains(t, out,
			`<p><strong>削除されないもの：</strong>アカウントに関する監査ログのエントリー（メールアドレスではなく ID でアカウントを示し、組織の保持期間が過ぎると削除されます）。サーバーログ（IP アドレスが含まれる場合があります）。本日より前に作成されたバックアップ（置き換えられるまで）。アプリケーションがすでに受け取ったあなたの情報（名前やメールアドレスなど）。保持している情報の削除は、各アプリケーションに依頼してください。</p>`)
	})
}

// The home page's cards are titled in Japanese, administration as 管理.
func TestJapanese_TheHomePageCards(t *testing.T) {
	out := renderPage(t, "/layouts/no_menu_layout.html", "/index.html", map[string]interface{}{
		"AuthServerBaseURL": "https://auth.example",
		"AccountLink":       "/account/profile",
		"AdminLink":         "/admin/clients",
	}, nil, "ja", true)
	assert.Contains(t, out, `<span class="link-row-title">管理</span>`)
	assert.Contains(t, out, `<span class="link-row-title">あなたのアカウント</span>`)
}

// The audit log viewer's three row labels write Japanese's full-width colon with no space after
// it, while the Request ID filter field keeps its bare label (#931 decision 8).
func TestJapanese_AuditLogViewerRowLabelsUseFullWidthColonWithNoGap(t *testing.T) {
	at := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	entry := api.AuditLogResponse{
		ID:             1,
		CreatedAt:      at,
		AuditEvent:     "updated_user_profile",
		Details:        `{}`,
		RequestID:      "req-ja-1",
		UserID:         int64Ptr(42),
		LoggedInUserID: int64Ptr(7),
	}
	out := renderMenuPageIn(t, "/admin_settings_audit_log_viewer.html", map[string]interface{}{
		"pageResult": adminsettingshandlers.AuditLogsPageResult{
			AuditLogs: []api.AuditLogResponse{entry},
			Rows:      []adminsettingshandlers.AuditLogRow{{AuditLogResponse: entry, DetailsParsed: true}},
			Total:     1, Page: 1, PageSize: 20,
		},
		"paginator":           pagination.New(1, 20, 1, 5),
		"paginatorLink":       "/admin/settings/audit-log-viewer",
		"auditLogsInDatabase": true,
	}, "ja", true)

	assert.Contains(t, out, `<label class="field-label" for="requestIdFilter">リクエスト ID</label>`)
	assert.Contains(t, out, `<span class="mt-0.5 block text-sm text-ink-muted">リクエスト ID：<a class="text-link inline-block max-w-full font-mono wrap-anywhere" dir="ltr" href="/admin/settings/audit-log-viewer?requestId=req-ja-1">req-ja-1<span class="sr-only"> – このリクエストのイベントをすべて表示</span></a></span>`)
	assert.Contains(t, out, `<span class="mt-0.5 block text-sm text-ink-muted">ユーザー：<a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=42">42<span class="sr-only"> – このユーザーに関するイベントと、このユーザーによるイベントをすべて表示</span></a></span>`)
	assert.Contains(t, out, `<span class="mt-0.5 block text-sm text-ink-muted">実行者：<a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=7">7<span class="sr-only"> – このユーザーに関するイベントと、このユーザーによるイベントをすべて表示</span></a></span>`)
}

// Screen-reader-only row names join their two values with Japanese's ideographic comma rather than
// a Latin comma (#931 decision 9).
func TestJapanese_ScreenReaderButtonNamesUseIdeographicComma(t *testing.T) {
	t.Run("client sessions end buttons", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_clients_usersessions.html", map[string]interface{}{
			"client": &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
			"sessions": []adminclienthandlers.SessionInfo{
				{
					UserSessionID: 1, UserID: 7, UserEmail: "alice@example.com",
					DeviceName: "Firefox", DeviceType: "Desktop", DeviceOS: "Linux",
					IsCurrent: true, OwnerCanChange: true,
				},
				{
					UserSessionID: 2, UserID: 8, UserEmail: "bob@example.com",
					DeviceName: "Safari", DeviceType: "Mobile", DeviceOS: "iOS",
					IsCurrent: false, OwnerCanChange: true,
				},
			},
		}, "ja", true)

		assert.Contains(t, out, `data-dialog="endCurrentSession"`)
		assert.Contains(t, out, `>セッションを終了<span class="sr-only"> alice@example.com、Firefox デスクトップ Linux</span></button>`)
		assert.Contains(t, out, `data-dialog="endSession"`)
		assert.Contains(t, out, `>セッションを終了<span class="sr-only"> bob@example.com、Safari モバイル iOS</span></button>`)
	})

	t.Run("user legal documents view text link", func(t *testing.T) {
		accepted := time.Date(2026, 10, 21, 14, 5, 0, 0, time.UTC)
		out := renderMenuPageIn(t, "/admin_users_legal_documents.html", map[string]interface{}{
			"user": &api.UserResponse{ID: 5, Email: "alice@example.com"},
			"acceptances": []api.LegalDocumentAcceptanceResponse{
				{ID: 3, AcceptedAt: &accepted, LegalDocumentID: 7, ShortName: "terms", Version: 2, Title: "利用規約"},
			},
		}, "ja", true)

		assert.Contains(t, out, `href="/admin/legal-documents/7/versions/2">本文を表示<span class="sr-only"> 利用規約、バージョン 2</span></a>`)
	})
}
