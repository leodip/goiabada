package i18n

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"
)

type stubUILocalesReader struct {
	locales []string
}

func (s *stubUILocalesReader) UILocales(_ *http.Request) []string {
	return s.locales
}

func TestSanitizeUILocales(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"one tag", "pt-BR", []string{"pt-BR"}},
		{"three tags", "pt-BR es en", []string{"pt-BR", "es", "en"}},
		{"case preserved", "PT-br ZH-Hans-CN", []string{"PT-br", "ZH-Hans-CN"}},
		{"garbage only", "!!!! garbage \U0001F608", nil},
		{"garbage dropped, others kept", "pt-BR garbage es", []string{"pt-BR", "es"}},

		// ui_locales is held to the grammar every space-delimited parameter is (#244): one space
		// between each two tags and none at either end. A value that breaks it is read as no
		// ui_locales, not refused, because OIDC Core 1.0 3.1.2.1 says an error "SHOULD NOT result"
		// from the locales asked for. Each of these used to be read as the tags inside it.
		{"spaces alone", "   ", nil},
		{"a run of two spaces", "pt-BR  es", nil},
		{"a leading space", " pt-BR es", nil},
		{"a trailing space", "pt-BR ", nil},
		{"garbage with a trailing space", "!!!! garbage \U0001F608 ", nil},

		// No character but the space separates, so two tags joined by any other one are a single
		// entry no locale has, and the BCP 47 filter drops it whole. A tab, a newline, a form feed
		// and a carriage return used to separate; a no-break space, a next-line character and a
		// vertical tab did not. The escapes are spelled out so no editor can turn one into a space.
		{"a tab joins two tags", "pt-BR\tes", nil},
		{"a newline joins two tags", "pt-BR\nes", nil},
		{"a form feed joins two tags", "pt-BR\fes", nil},
		{"a carriage return joins two tags", "pt-BR\res", nil},
		{"a no-break space joins two tags", "pt-BR\u00a0es", nil},
		{"a next-line character joins two tags", "pt-BR\u0085es", nil},
		{"a vertical tab joins two tags", "pt-BR\ves", nil},
		{"the joined entry is dropped, the next tag kept", "pt-BR\u00a0es en", []string{"en"}},

		// Nothing is trimmed: a tag padded with any of them is not that tag. The edge trim used to
		// admit both of these as "pt-BR".
		{"a no-break space after a tag", "pt-BR\u00a0", nil},
		{"a tab before a tag", "\tpt-BR es", []string{"es"}},

		// A one-character subtag is a singleton, which RFC 5646 2.1 uses to start an extension
		// or a private-use sequence. Both of these are well-formed preferences the matcher reads
		// as German; the old regex filter used to drop them whole (#717).
		{"a private-use sequence is kept", "de-x-acme", []string{"de-x-acme"}},
		{"a Unicode extension is kept", "de-u-co-phonebk", []string{"de-u-co-phonebk"}},
		{"extensions survive beside a plain tag", "de-u-co-phonebk fr", []string{"de-u-co-phonebk", "fr"}},

		// Other ASCII tags that language.Parse accepts without a syntax error are kept,
		// including standalone private-use, grandfathered tags, unknown subtags reported as
		// language.ValueError, one-character private-use subtags, numeric-singleton extensions,
		// and UN M.49 numeric region subtags (#717).
		{"standalone private-use tag", "x-acme", []string{"x-acme"}},
		{"grandfathered tag", "i-klingon", []string{"i-klingon"}},
		{"unknown language subtag reported as ValueError", "zz", []string{"zz"}},
		{"one-character private-use subtag", "de-x-a", []string{"de-x-a"}},
		{"numeric singleton extension", "de-0-foo", []string{"de-0-foo"}},
		{"UN M.49 numeric region subtag", "es-419", []string{"es-419"}},

		// Ill-formed singleton sequences and underscore separators must be dropped (#717).
		{"dangling private-use singleton", "de-x", nil},
		{"dangling Unicode extension singleton", "de-u", nil},
		{"dangling numeric singleton", "en-1", nil},
		{"dangling singleton after region", "pt-BR-x", nil},
		{"consecutive singletons", "de-a-b", nil},
		{"one-character non-x extension subtag", "de-u-a", nil},
		{"empty u extension before t extension", "de-u-t-en", nil},
		{"empty u extension before private-use", "de-u-x-acme", nil},
		{"underscore separator rejected", "en_US", nil},
		{"unknown subtag with dangling singleton", "zz-x", nil},
		{"dangling singleton dropped, valid sibling kept", "de-x fr", []string{"fr"}},

		// Empty subtags, leading/trailing dashes, and bare single letters must be dropped.
		{"trailing dash", "de-", nil},
		{"empty subtag between dashes", "de--x", nil},
		{"leading dash", "-de", nil},
		{"trailing dash after singleton", "de-x-", nil},
		{"bare single letter", "a", nil},
		{"trailing dash dropped, valid sibling kept", "de- fr", []string{"fr"}},

		// Entries longer than maxUILocaleBytes are skipped before parsing so they cannot
		// trigger quadratic work in language.Parse or block shorter following tags.
		{"overlong hyphen run dropped", "de" + strings.Repeat("-", 60000), nil},
		{"overlong hyphen run skipped, following tag kept", "de" + strings.Repeat("-", 60000) + " fr", []string{"fr"}},
		{"overlong valid tag skipped, following tag kept", "de-x-" + strings.Repeat("a-", 125) + "ab fr", []string{"fr"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := SanitizeUILocales(c.in)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestIsWellFormedBCP47Tag_LengthBounds(t *testing.T) {
	assert.False(t, isWellFormedBCP47Tag(""))

	atLimit := "de-x-" + strings.Repeat("a-", 125) + "a"
	require.Len(t, atLimit, maxUILocaleBytes)
	_, err := language.Parse(atLimit)
	require.NoError(t, err)
	assert.True(t, isWellFormedBCP47Tag(atLimit))
	assert.Equal(t, []string{atLimit}, SanitizeUILocales(atLimit))

	overLimit := "de-x-" + strings.Repeat("a-", 125) + "ab"
	require.Len(t, overLimit, maxUILocaleBytes+1)
	_, err = language.Parse(overLimit)
	require.NoError(t, err, "language.Parse accepts this tag; the length guard must reject it")
	assert.False(t, isWellFormedBCP47Tag(overLimit))
	assert.Nil(t, SanitizeUILocales(overLimit))
	assert.Equal(t, []string{"fr"}, SanitizeUILocales(overLimit+" fr"))

	longValid := "de-x-" + strings.Repeat("a-", 130) + "a"
	require.Greater(t, len(longValid), maxUILocaleBytes)
	_, err = language.Parse(longValid)
	require.NoError(t, err, "language.Parse accepts this tag; the length guard must reject it")
	assert.False(t, isWellFormedBCP47Tag(longValid))
}

// TestSanitizeUILocales_ExtensionsReachTheMatcher is the point of the filter: a tag it keeps
// still has to resolve. A singleton subtag starts an extension or a private-use sequence
// (RFC 5646 2.1), and the matcher reads both of these as German rather than falling back to
// English, which is what dropped tags used to do (#717).
func TestSanitizeUILocales_ExtensionsReachTheMatcher(t *testing.T) {
	for _, tag := range []string{"de-u-co-phonebk", "de-x-acme"} {
		t.Run(tag, func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, SanitizeUILocales(tag)...)
			assert.Equal(t, "de", CatalogTag(ctx))
			assert.Equal(t, "Anmelden", T(ctx, "auth.pwd.title"))
		})
	}
}

func TestSanitizeUILocales_TagCountCap(t *testing.T) {
	// Build 12 valid tags; expect first 10 retained.
	tags := []string{"en", "es", "pt", "fr", "de", "it", "ja", "ko", "zh", "ru", "ar", "nl"}
	got := SanitizeUILocales(strings.Join(tags, " "))
	assert.Equal(t, tags[:maxUILocaleTags], got)
}

func TestSanitizeUILocales_ByteCap(t *testing.T) {
	// Build a tag list whose summed bytes cross the 256-byte cap.
	var b strings.Builder
	for i := 0; i < 50; i++ {
		// Each tag is "en-AAAAAAAA" (11 bytes); 50 of them = 550 bytes of tag content.
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("en-AAAAAAAA")
	}
	got := SanitizeUILocales(b.String())
	assert.LessOrEqual(t, len(got), maxUILocaleTags, "result must respect tag-count cap")
	used := 0
	for _, tg := range got {
		used += len(tg)
	}
	assert.LessOrEqual(t, used, maxUILocaleBytes, "result must respect byte cap")
}

func TestLocale_QueryParamWins(t *testing.T) {
	mw := Locale(nil)
	req := httptest.NewRequest("GET", "/auth/authorize?ui_locales=pt-BR", nil)
	req.Header.Set("Accept-Language", "nl-NL")
	rr := httptest.NewRecorder()

	var seen string
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = T(r.Context(), "auth.pwd.title")
		assert.True(t, hasExplicitIntent(r.Context()))
	})).ServeHTTP(rr, req)
	assert.Equal(t, "Entrar", seen)
}

// The middleware runs on every request of both processes before any handler, so it is where the
// shared grammar reaches ui_locales first (#244): a query whose tags are separated by one space is an
// explicit preference, and one whose tags are separated by a tab, or by two spaces, carries no usable
// tag and falls through to Accept-Language.
func TestLocale_UILocalesUsesTheSharedGrammar(t *testing.T) {
	mw := Locale(nil)

	run := func(query string) (title string, explicit bool) {
		req := httptest.NewRequest("GET", "/auth/authorize?ui_locales="+query, nil)
		req.Header.Set("Accept-Language", "nl-NL")
		rr := httptest.NewRecorder()
		mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			title = T(r.Context(), "auth.pwd.title")
			explicit = hasExplicitIntent(r.Context())
		})).ServeHTTP(rr, req)
		return title, explicit
	}

	title, explicit := run("pt-BR%20es")
	assert.Equal(t, "Entrar", title)
	assert.True(t, explicit, "one space separates the two tags, so ui_locales is a stated preference")

	for _, query := range []string{"pt-BR%09es", "pt-BR%20%20es", "pt-BR%C2%A0es"} {
		title, explicit = run(query)
		assert.NotEqual(t, "Entrar", title, "%v carries no usable tag", query)
		assert.False(t, explicit, "%v: no usable tag, so ui_locales states no preference", query)
	}
}

// Ill-formed ui_locales values are ignored rather than attached as an explicit English locale,
// so the request falls back to Accept-Language without marking explicit intent (#717).
func TestLocale_MalformedUILocalesFallsBackToAcceptLanguage(t *testing.T) {
	mw := Locale(nil)

	for _, raw := range []string{"de-x", "de-u", "pt-BR-x", "de-a-b", "de-u-a", "en_US"} {
		t.Run(raw, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/authorize?ui_locales="+raw, nil)
			req.Header.Set("Accept-Language", "pt-BR")
			rr := httptest.NewRecorder()

			var title, catalog string
			var explicit bool
			mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				title = T(r.Context(), "auth.pwd.title")
				catalog = CatalogTag(r.Context())
				explicit = hasExplicitIntent(r.Context())
			})).ServeHTTP(rr, req)

			assert.Equal(t, "Entrar", title)
			assert.Equal(t, "pt-BR", catalog)
			assert.False(t, explicit, "malformed ui_locales must not set explicit intent")
		})
	}

	t.Run("well-formed extension wins over Accept-Language", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/auth/authorize?ui_locales=de-u-co-phonebk", nil)
		req.Header.Set("Accept-Language", "pt-BR")
		rr := httptest.NewRecorder()

		var title, catalog string
		var explicit bool
		mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			title = T(r.Context(), "auth.pwd.title")
			catalog = CatalogTag(r.Context())
			explicit = hasExplicitIntent(r.Context())
		})).ServeHTTP(rr, req)

		assert.Equal(t, "Anmelden", title)
		assert.Equal(t, "de", catalog)
		assert.True(t, explicit)
	})
}

func TestLocale_UILocalesReaderWinsOverHeader(t *testing.T) {
	mw := Locale(&stubUILocalesReader{locales: []string{"pt-BR"}})
	req := httptest.NewRequest("GET", "/auth/pwd", nil)
	req.Header.Set("Accept-Language", "nl-NL")
	rr := httptest.NewRecorder()

	var seen string
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = T(r.Context(), "auth.pwd.title")
		assert.True(t, hasExplicitIntent(r.Context()))
	})).ServeHTTP(rr, req)
	assert.Equal(t, "Entrar", seen)
}

func TestLocale_EmptyUILocalesFallsBackToHeader(t *testing.T) {
	mw := Locale(&stubUILocalesReader{})
	req := httptest.NewRequest("GET", "/auth/pwd", nil)
	req.Header.Set("Accept-Language", "pt-BR")
	rr := httptest.NewRecorder()

	var seen string
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = T(r.Context(), "auth.pwd.title")
		assert.False(t, hasExplicitIntent(r.Context()))
	})).ServeHTTP(rr, req)
	assert.Equal(t, "Entrar", seen)
}

func TestLocale_AcceptLanguageFallback(t *testing.T) {
	// No query or in-flight UI locales, just Accept-Language. pt-BR should resolve.
	mw := Locale(nil)
	req := httptest.NewRequest("GET", "/auth/pwd", nil)
	req.Header.Set("Accept-Language", "pt-BR,en;q=0.9")
	rr := httptest.NewRecorder()

	var seen string
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = T(r.Context(), "auth.pwd.title")
		assert.False(t, hasExplicitIntent(r.Context()), "Accept-Language is not explicit intent")
	})).ServeHTTP(rr, req)
	assert.Equal(t, "Entrar", seen)
}

func TestLocale_EnglishFallback(t *testing.T) {
	// No signals → English.
	mw := Locale(nil)
	req := httptest.NewRequest("GET", "/auth/pwd", nil)
	rr := httptest.NewRecorder()

	var seen string
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = T(r.Context(), "auth.pwd.title")
		assert.False(t, hasExplicitIntent(r.Context()))
	})).ServeHTTP(rr, req)
	assert.Equal(t, "Sign in", seen)
}

func TestLocale_DoesNotConsumePostBody(t *testing.T) {
	// Locale must NOT call r.ParseForm — it would interfere
	// with the authorize handler's own form parsing on POST.
	body := strings.NewReader("ui_locales=pt-BR&client_id=x")
	req := httptest.NewRequest("POST", "/auth/authorize", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	mw := Locale(nil)
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reading the body inside the handler should still work — the
		// middleware did not consume it.
		assert.Equal(t, "pt-BR", r.FormValue("ui_locales"))
	})).ServeHTTP(rr, req)
}

// WithLocale is the whole of core/i18n's locale-setting surface, so these cases
// own both halves of it: the primitive's own rules, and the three helpers it
// replaced, each against the expression that replaced it (#385).

func TestWithLocale_TagsResolveInOrderAndTheWholeListReachesTheMatcher(t *testing.T) {
	// "nl pt-BR" is the shape an RP's ui_locales arrives in. nl has no catalog,
	// so the answer is pt-BR only because every usable tag reaches the matcher:
	// resolving usable[0] alone would answer English and silently discard the
	// RP's second choice.
	ctx := WithLocale(context.Background(), true, "nl", "pt-BR")
	assert.Equal(t, "Entrar", T(ctx, "auth.pwd.title"))
	assert.Equal(t, "nl", LocaleTag(ctx), "the recorded tag is the first usable one, not the matched one")
}

func TestWithLocale_EmptyTagIsSkippedRatherThanEndingTheSearch(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "", "pt-BR")
	assert.Equal(t, "Entrar", T(ctx, "auth.pwd.title"))
	assert.Equal(t, "pt-BR", LocaleTag(ctx))

	// Whitespace is not a tag either. The translator cannot show this on its
	// own — the matcher discards an unparseable preference, so it lands on
	// pt-BR whether or not the tag was skipped — but the recorded tag can:
	// skipping records pt-BR, not the whitespace.
	ctx = WithLocale(context.Background(), true, "   ", "pt-BR")
	assert.Equal(t, "Entrar", T(ctx, "auth.pwd.title"))
	assert.Equal(t, "pt-BR", LocaleTag(ctx))
}

func TestWithLocale_NoUsableTagReturnsTheContextUnchanged(t *testing.T) {
	// The edge that preserves RefineLocalizerWithUserLocale's no-op: a user
	// with no stored locale must keep the localizer the request already has,
	// not be moved to English.
	base := WithLocale(context.Background(), true, "pt-BR")
	for _, tags := range [][]string{nil, {}, {""}, {"", "  "}} {
		// explicit true on purpose: a non-explicit call would be turned back
		// by the intent guard above, which would answer this case for the
		// wrong reason and hide a tag that was wrongly judged usable.
		got := WithLocale(base, true, tags...)
		assert.Equal(t, base, got, "tags %q must return ctx identically", tags)
		assert.Equal(t, "Entrar", T(got, "auth.pwd.title"))
		assert.Equal(t, "pt-BR", LocaleTag(got))
	}
}

func TestWithLocale_NonExplicitDefersToExplicitIntentAndExplicitAlwaysWins(t *testing.T) {
	explicit := WithLocale(context.Background(), true, "pt-BR")
	require.True(t, hasExplicitIntent(explicit))

	kept := WithLocale(explicit, false, "en")
	assert.Equal(t, "Entrar", T(kept, "auth.pwd.title"),
		"a non-explicit call must not clobber a locale the request asked for")

	won := WithLocale(explicit, true, "en")
	assert.Equal(t, "Sign in", T(won, "auth.pwd.title"), "an explicit call always wins")

	// A non-explicit locale is not itself protected.
	tentative := WithLocale(context.Background(), false, "pt-BR")
	require.False(t, hasExplicitIntent(tentative))
	assert.Equal(t, "Sign in", T(WithLocale(tentative, false, "en"), "auth.pwd.title"))
}

func TestWithLocale_TrailingEnglishIsTheEmptyLocaleArm(t *testing.T) {
	// WithLocale(ctx, true, locale, "en") is what replaced EmailContext, and
	// this is the arm that made the old helper two branches: an empty
	// recipient locale renders English rather than the locale of whoever
	// triggered the send.
	ctx := WithLocale(WithLocale(context.Background(), true, "pt-BR"), true, "", "en")
	assert.Equal(t, "Sign in", T(ctx, "auth.pwd.title"))
	assert.Equal(t, "en", LocaleTag(ctx))

	// And a recipient who does have one still gets it.
	ctx = WithLocale(context.Background(), true, "pt-BR", "en")
	assert.Equal(t, "Entrar", T(ctx, "auth.pwd.title"))
	assert.Equal(t, "pt-BR", LocaleTag(ctx))
}

func TestWithLocale_ReplacesRefineLocalizerWithUserLocale(t *testing.T) {
	// r = r.WithContext(i18n.WithLocale(r.Context(), false, user.Locale)),
	// at handler_auth_pwd.go once the password has been checked.
	inner := throughLocaleMiddleware(t, httptest.NewRequest("GET", "/", nil))

	refined := inner.WithContext(WithLocale(inner.Context(), false, "pt-BR"))
	assert.Equal(t, "Entrar", T(refined.Context(), "auth.pwd.title"))
	assert.Equal(t, "Sign in", T(inner.Context(), "auth.pwd.title"),
		"contexts are immutable: the original must be untouched")

	// An empty stored locale changes nothing.
	assert.Equal(t, inner.Context(), WithLocale(inner.Context(), false, ""))

	// And an explicit ?ui_locales suppresses the override.
	explicit := throughLocaleMiddleware(t, httptest.NewRequest("GET", "/auth/pwd?ui_locales=pt-BR", nil))
	assert.Equal(t, "Entrar", T(WithLocale(explicit.Context(), false, "en"), "auth.pwd.title"))
}

func TestWithLocale_ReplacesRefineLocalizerWithUILocales(t *testing.T) {
	// r = r.WithContext(i18n.WithLocale(r.Context(), true, uiLocales...)),
	// at handler_authorize.go and refineLogoutLocale, where uiLocales is a
	// SanitizeUILocales list.
	req := httptest.NewRequest("GET", "/", nil)
	refined := req.WithContext(WithLocale(req.Context(), true, SanitizeUILocales("pt-BR")...))
	assert.NotSame(t, req, refined)
	assert.True(t, hasExplicitIntent(refined.Context()))
	assert.Equal(t, "Entrar", T(refined.Context(), "auth.pwd.title"))

	// An absent parameter sanitizes to nothing and must stay a no-op.
	assert.Equal(t, req.Context(), WithLocale(req.Context(), true, SanitizeUILocales("")...))
}

func TestWithLocale_ReplacesEmailContext(t *testing.T) {
	// emailReq := r.WithContext(i18n.WithLocale(r.Context(), true, user.Locale, "en")),
	// at the five email-send sites. The request's own locale is the admin's;
	// the email is the recipient's, so the call overrides rather than defers.
	admin := throughLocaleMiddleware(t, httptest.NewRequest("GET", "/api/v1/admin/users?ui_locales=pt-BR", nil))
	require.True(t, hasExplicitIntent(admin.Context()))

	assert.Equal(t, "Sign in", T(WithLocale(admin.Context(), true, "en", "en"), "auth.pwd.title"),
		"the recipient's locale must win over the sending admin's explicit one")
	assert.Equal(t, "Entrar", T(WithLocale(admin.Context(), true, "pt-BR", "en"), "auth.pwd.title"))
	assert.Equal(t, "Sign in", T(WithLocale(admin.Context(), true, "", "en"), "auth.pwd.title"),
		"a recipient with no stored locale reads English, not the admin's")
}

func TestWithLocale_NilContextIsTolerated(t *testing.T) {
	// EmailContext documented this for a background worker with no request.
	//nolint:staticcheck // SA1012: the nil tolerance is the behaviour under test.
	ctx := WithLocale(nil, true, "pt-BR")
	require.NotNil(t, ctx)
	assert.Equal(t, "Entrar", T(ctx, "auth.pwd.title"))
}

// throughLocaleMiddleware runs the global locale middleware over req and returns
// the request it handed down, which is the baseline every refinement starts from.
func throughLocaleMiddleware(t *testing.T, req *http.Request) *http.Request {
	t.Helper()

	var inner *http.Request
	Locale(nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		inner = r
	})).ServeHTTP(httptest.NewRecorder(), req)
	require.NotNil(t, inner)
	return inner
}

// TestResolveRequestLocale covers the exported resolution a middleware answering
// ahead of Locale uses for its own response. Same three signals as the
// middleware, minus the AuthContext step, which has no reader to consult.
//
// The rows are the ones a rejection actually meets: an operator following a link
// with ?ui_locales, a browser announcing a language, and a request that says
// nothing.
func TestResolveRequestLocale(t *testing.T) {
	tests := []struct {
		name           string
		target         string
		acceptLanguage string
		want           string
	}{
		{"ui_locales wins over the header", "/auth/pwd?ui_locales=pt-BR", "nl-NL", "Entrar"},
		{"Accept-Language is honoured", "/auth/pwd", "pt-BR,en;q=0.9", "Entrar"},
		{"nothing to go on falls back to English", "/auth/pwd", "", "Sign in"},
		{"an unsupported language falls back to English", "/auth/pwd", "nl-NL", "Sign in"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.target, nil)
			if tt.acceptLanguage != "" {
				req.Header.Set("Accept-Language", tt.acceptLanguage)
			}

			ctx := ResolveRequestLocale(req.Context(), req)

			assert.Equal(t, tt.want, T(ctx, "auth.pwd.title"))
		})
	}
}

// The context it returns is the caller's own: it is for the one response being
// written, and handing it to the next handler is not what it is for. This pins
// that it does not mutate the request, so a caller that forgets to use the return
// value gets English rather than a silently localized chain.
func TestResolveRequestLocale_LeavesTheRequestUntouched(t *testing.T) {
	req := httptest.NewRequest("GET", "/auth/pwd", nil)
	req.Header.Set("Accept-Language", "pt-BR")

	_ = ResolveRequestLocale(req.Context(), req)

	assert.Equal(t, "Sign in", T(req.Context(), "auth.pwd.title"))
}

func TestLocaleTag_FromContext(t *testing.T) {
	assert.Equal(t, "en", LocaleTag(context.Background()))
	ctx := attachLocale(context.Background(), nil, "pt-BR", false, false)
	assert.Equal(t, "pt-BR", LocaleTag(ctx))
	ctx2 := attachLocale(context.Background(), nil, "en-US,en;q=0.9", false, false)
	// primaryTag splits on comma/semicolon.
	assert.Equal(t, "en-US", LocaleTag(ctx2))
}

// TestCatalogTag_NamesTheCatalogTheRequestRendersIn: CatalogTag answers the catalog the localizer
// renders from, which is what the admin console names to the auth server, and not the first
// preference LocaleTag answers. The preference-list rows render the console in pt-BR while
// their first preference has no catalog: forwarding that preference would get the API's answer
// in English on a Portuguese page (#559).
func TestCatalogTag_NamesTheCatalogTheRequestRendersIn(t *testing.T) {
	tests := []struct {
		name           string
		target         string
		acceptLanguage string
		want           string
	}{
		{"a catalog asked for by name", "/", "pt-BR", "pt-BR"},
		{"a list led by a catalog", "/", "pt-BR,pt;q=0.9,en;q=0.8", "pt-BR"},
		{"a first preference with no catalog", "/", "nl-BE,nl;q=0.9,pt-BR;q=0.8", "pt-BR"},
		{"a later preference at a lower quality", "/", "sv-SE, pt-BR;q=0.5", "pt-BR"},
		{"a language matched to its regional catalog", "/", "pt-PT", "pt-BR"},
		{"a language with no catalog", "/", "sv", "en"},
		{"a regional English", "/", "en-US,en;q=0.9", "en"},
		{"nothing to go on", "/", "", "en"},
		{"ui_locales over the header", "/?ui_locales=pt-BR", "de", "pt-BR"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.target, nil)
			if tt.acceptLanguage != "" {
				req.Header.Set("Accept-Language", tt.acceptLanguage)
			}

			var got string
			Locale(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = CatalogTag(r.Context())
			})).ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, tt.want, got)
		})
	}
}

// A refinement through WithLocale moves the catalog with it, and a context that went through no
// locale step at all, a background job's, renders English and says so.
func TestCatalogTag_FollowsWithLocaleAndDefaultsToEnglish(t *testing.T) {
	assert.Equal(t, "en", CatalogTag(context.Background()))
	//nolint:staticcheck // SA1012: the nil tolerance is the behaviour under test, as LocaleTag's is.
	assert.Equal(t, "en", CatalogTag(nil))

	refined := WithLocale(context.Background(), false, "nl", "pt-BR")
	assert.Equal(t, "pt-BR", CatalogTag(refined))
	assert.Equal(t, "nl", LocaleTag(refined), "LocaleTag still answers the first preference")
}

// A language with no built-in catalog reads English, never a guessed neighbour: WithLocale prefers
// English to a guessed language, keeps a regional variant on its language, and still honours a
// listed second choice (#658).
func TestWithLocale_EnglishWinsOverGuessedLanguages(t *testing.T) {
	for _, tag := range []string{"uk", "sr", "bg", "ba", "be", "kk", "ky", "fa", "nl", "zh-TW", "zh-HK", "zh-MO", "zh-Hant", "zh-MY", "zh-US", "gl", "eu", "ca", "gsw", "lb", "oc", "co", "ms", "jv", "su", "mr", "gu", "sa", "ne", "bho", "hi-Latn", "ar-Latn", "ur", "ps", "ckb", "ug", "he", "arz", "ary"} {
		t.Run(tag, func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, tag)
			assert.Equal(t, "en", CatalogTag(ctx))
			assert.Equal(t, "Sign in", T(ctx, "auth.pwd.title"))
			assert.Equal(t, tag, LocaleTag(ctx), "the requested locale is still recorded for email copies")
		})
	}
	for _, tc := range []struct {
		tags []string
		want string
	}{
		{[]string{"es-MX"}, "es"}, {[]string{"es-419"}, "es"}, {[]string{"es-AR"}, "es"},
		{[]string{"de-CH"}, "de"}, {[]string{"de-AT"}, "de"}, {[]string{"fr-CA"}, "fr"}, {[]string{"it-CH"}, "it"},
		{[]string{"pt-PT"}, "pt-BR"},
		{[]string{"in"}, "id"}, {[]string{"id-ID"}, "id"}, {[]string{"ms", "id"}, "id"}, {[]string{"ms,id;q=0.8"}, "id"},
		{[]string{"ru-RU"}, "ru"}, {[]string{"ru-KZ"}, "ru"}, {[]string{"ru-UA"}, "ru"}, {[]string{"uk", "ru"}, "ru"}, {[]string{"uk,ru;q=0.8"}, "ru"},
		// Japanese reads Japanese, regional or listed after Swedish, which alone reads English.
		{[]string{"ja"}, "ja"}, {[]string{"ja-JP"}, "ja"}, {[]string{"sv", "ja"}, "ja"}, {[]string{"sv-SE,ja;q=0.8"}, "ja"},
		// Korean reads Korean, regional or first, and Japanese listed first still reads Japanese.
		{[]string{"ko"}, "ko"}, {[]string{"ko-KR"}, "ko"}, {[]string{"ko-KP"}, "ko"}, {[]string{"ko", "ja"}, "ko"}, {[]string{"ja", "ko"}, "ja"},
		// Hindi reads Hindi, regional or first, and Japanese listed first still reads Japanese;
		// Marathi, Gujarati, Sanskrit, Nepali, Bhojpuri and romanized Hindi alone read English, above.
		{[]string{"hi"}, "hi"}, {[]string{"hi-IN"}, "hi"}, {[]string{"hi", "ja"}, "hi"}, {[]string{"ja", "hi"}, "ja"},
		// Arabic reads Arabic, regional or first, and Japanese listed first still reads Japanese;
		// Persian, Arabic in Latin letters, Urdu, Pashto, Central Kurdish, Uyghur, Hebrew and the
		// colloquial Egyptian and Moroccan tags alone read English, above.
		{[]string{"ar"}, "ar"}, {[]string{"ar-EG"}, "ar"}, {[]string{"ar", "ja"}, "ar"}, {[]string{"ja", "ar"}, "ja"},
		// Swahili reads standard Kiswahili across its regional tags, and Japanese listed first still reads Japanese.
		{[]string{"sw"}, "sw"}, {[]string{"sw-KE"}, "sw"}, {[]string{"sw-TZ"}, "sw"}, {[]string{"sw-UG"}, "sw"}, {[]string{"sw-CD"}, "sw"},
		{[]string{"sw", "ja"}, "sw"}, {[]string{"ja", "sw"}, "ja"},
		// Traditional Chinese alone reads English, above, but a request that lists any Chinese after
		// it, as Chrome set to Chinese (Taiwan) does, reads Simplified Chinese, and so does a
		// Simplified tag of a region the matcher counts as Traditional (#663 decision 3).
		{[]string{"zh-TW,zh;q=0.9"}, "zh-Hans"}, {[]string{"zh-HK,zh;q=0.9"}, "zh-Hans"}, {[]string{"zh-TW,zh-CN;q=0.9"}, "zh-Hans"},
		{[]string{"zh-TW", "zh"}, "zh-Hans"}, {[]string{"zh-Hans-MY"}, "zh-Hans"},
		{[]string{"uk", "de"}, "de"}, {[]string{"gl", "es"}, "es"},
		{[]string{"uk,de;q=0.8"}, "de"}, {[]string{"gl,es-MX;q=0.8"}, "es"},
		{[]string{"es;q=0,en;q=0.5"}, "en"},
	} {
		t.Run(strings.Join(tc.tags, " "), func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, tc.tags...)
			assert.Equal(t, tc.want, CatalogTag(ctx))
		})
	}
}
