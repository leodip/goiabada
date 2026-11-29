package i18n

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// placeholderPattern is the one shape a catalog's T placeholders take, {{.name}}.
var placeholderPattern = regexp.MustCompile(`\{\{\.([A-Za-z_]+)\}\}`)

// Every built-in catalog but Arabic is left to right, so T's output for every one of their messages
// is what it was before right-to-left catalogs isolated their values: the catalog's text with each {{.name}}
// replaced by its value as given, a right-to-left name and a left-to-right address alike, with no
// isolate character anywhere (#936 decision 2). Arabic, read right to left, isolates them, as the
// isolation tests hold. The expected text is made by plain string
// replacement on the raw catalog value, not by text/template, which is what T runs.
func TestT_EveryBuiltInCatalogSubstitutesValuesAsGiven(t *testing.T) {
	values := []string{"user@example.com", "ليلى", "+1 555 0100"}
	english := builtIn().messages[builtIn().tags[0]]
	tags := CatalogTags()
	if len(tags) < 14 {
		t.Fatalf("CatalogTags() = %v, want the fourteen built-in catalogs", tags)
	}
	checked := 0
	for _, tag := range tags {
		if tag == "ar" {
			continue
		}
		ctx := WithPageLanguage(context.Background(), tag)
		if Direction(CatalogTag(ctx)) != "ltr" {
			t.Fatalf("catalog %s renders from %s, which is not left to right", tag, CatalogTag(ctx))
		}
		for key := range english {
			raw := Raw(ctx, key)
			names := placeholderPattern.FindAllStringSubmatch(raw, -1)
			if len(names) == 0 || strings.Count(raw, "{{") != len(names) {
				continue
			}
			for _, value := range values {
				data := map[string]any{}
				want := raw
				for _, n := range names {
					data[n[1]] = value
					want = strings.ReplaceAll(want, n[0], value)
				}
				if got := T(ctx, key, data); got != want {
					t.Errorf("%s %s with %q: got %q, want %q", tag, key, value, got, want)
				}
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("no catalog message with a placeholder was checked")
	}
}
