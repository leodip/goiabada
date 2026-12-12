package render

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

func inEnglish(ctx context.Context) context.Context {
	return i18n.WithLocale(ctx, true, "en")
}

func findAllElements(root *html.Node, match func(*html.Node) bool) []*html.Node {
	var found []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && match(n) {
			found = append(found, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return found
}

func countElementsWithID(root *html.Node, id string) int {
	return len(findAllElements(root, func(n *html.Node) bool {
		return hasAttr(n, "id") && attrVal(n, "id") == id
	}))
}

func hasClass(n *html.Node, want string) bool {
	return slices.Contains(strings.Fields(attrVal(n, "class")), want)
}

func normalizedText(n *html.Node) string {
	return strings.Join(strings.Fields(textContent(n)), " ")
}

// Each consent checkbox keeps its wrapping check-row label, uses its translated explanation alone
// as its accessible name via aria-labelledby, and associates its left-to-right scope identifier as
// its accessible description via aria-describedby (#1130 decision 2).
func TestConsentPage_CheckboxesNameExplanationAndDescribeScope(t *testing.T) {
	scopes := []map[string]interface{}{
		{"Scope": "openid", "Description": "Verify your identity"},
		{"Scope": "backend-svc:read-product", "Description": "Read products"},
	}
	bind := map[string]interface{}{
		"ceremonyId":        "ceremony-123",
		"showClientSection": true,
		"clientName":        "Shop App",
		"clientDescription": "Orders and invoices (beta)",
		"clientWebsiteUrl":  "https://shop.example/",
		"scopes":            scopes,
	}

	for _, tc := range []struct {
		name     string
		language func(context.Context) context.Context
	}{
		{"English", inEnglish},
		{"Arabic", inArabic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := drawValuesPage(t, tc.language, "Acme Portal", "/layouts/auth_layout.html", "/consent.html", bind, nil)
			doc, err := html.Parse(strings.NewReader(page))
			require.NoError(t, err)

			form := findElement(doc, func(n *html.Node) bool {
				return n.DataAtom == atom.Form && attrVal(n, "method") == "post"
			})
			require.NotNil(t, form, "consent form must render")

			boxes := findAllElements(form, func(n *html.Node) bool {
				return n.DataAtom == atom.Input && attrVal(n, "type") == "checkbox"
			})
			require.Len(t, boxes, len(scopes))

			seenLabelIDs := map[string]bool{}
			seenDescIDs := map[string]bool{}

			for i, scope := range scopes {
				box := boxes[i]
				boxID := attrVal(box, "id")
				wantID := "consent" + strconv.Itoa(i)
				assert.Equal(t, wantID, boxID)
				assert.Equal(t, wantID, attrVal(box, "name"))
				assert.True(t, hasAttr(box, "checked"), "consent checkbox %s stays checked by default", boxID)
				assert.False(t, hasAttr(box, "aria-invalid"), "consent checkbox %s carries no aria-invalid", boxID)
				assert.Equal(t, 1, countElementsWithID(doc, boxID), "checkbox id %s must be unique", boxID)

				lbl := ancestorElement(box, atom.Label)
				require.NotNil(t, lbl, "checkbox %s must sit inside a native label", boxID)
				assert.True(t, hasClass(lbl, "check-row"), "wrapping label for %s must carry check-row", boxID)
				assert.Equal(t, boxID, attrVal(lbl, "for"))
				matchingLabels := findAllElements(doc, func(n *html.Node) bool {
					return n.DataAtom == atom.Label && attrVal(n, "for") == boxID
				})
				assert.Len(t, matchingLabels, 1, "one label targets %s", boxID)

				labelledBy := strings.Fields(attrVal(box, "aria-labelledby"))
				require.Len(t, labelledBy, 1, "checkbox %s must have a single aria-labelledby target", boxID)
				labelID := labelledBy[0]
				assert.False(t, seenLabelIDs[labelID], "label target id %s must differ across rows", labelID)
				seenLabelIDs[labelID] = true
				assert.Equal(t, 1, countElementsWithID(doc, labelID), "label target id %s must be unique in page", labelID)

				labelTarget := findElement(lbl, func(n *html.Node) bool {
					return hasAttr(n, "id") && attrVal(n, "id") == labelID
				})
				require.NotNil(t, labelTarget, "label target %s must sit inside check-row for %s", labelID, boxID)
				assert.True(t, hasClass(labelTarget, "choice-label"))
				assert.Equal(t, scope["Description"], normalizedText(labelTarget))

				describedBy := strings.Fields(attrVal(box, "aria-describedby"))
				require.Len(t, describedBy, 1, "checkbox %s must have a single aria-describedby target", boxID)
				descID := describedBy[0]
				assert.False(t, seenDescIDs[descID], "description target id %s must differ across rows", descID)
				seenDescIDs[descID] = true
				assert.Equal(t, 1, countElementsWithID(doc, descID), "description target id %s must be unique in page", descID)

				descTarget := findElement(lbl, func(n *html.Node) bool {
					return hasAttr(n, "id") && attrVal(n, "id") == descID
				})
				require.NotNil(t, descTarget, "description target %s must sit inside check-row for %s", descID, boxID)
				assert.True(t, hasClass(descTarget, "code-hint"))
				assert.Equal(t, "ltr", attrVal(descTarget, "dir"), "scope identifier must keep dir=ltr")
				assert.Equal(t, scope["Scope"], normalizedText(descTarget))
			}
		})
	}
}

// Each legal acceptance checkbox keeps its wrapping check-row label, names only the isolated
// document title inside the link (leaving the new-tab notice on the link alone), and describes
// itself with its localized version—preceded by the form refusal notice on unticked boxes when a
// submission was refused (#1130 decision 3).
func TestLegalAcceptancePage_CheckboxesNameTitleAndDescribeVersionAndRefusal(t *testing.T) {
	type docSpec struct {
		versionID     int
		shortName     string
		title         string
		versionNumber int
		ticked        bool
		wantInvalid   bool
		wantVersion   string
	}

	for _, tc := range []struct {
		name           string
		language       func(context.Context) context.Context
		unticked       bool
		changed        bool
		wantErrorText  string
		wantNewTabText string
		docs           []docSpec
	}{
		{
			name:           "initial display",
			language:       inEnglish,
			unticked:       false,
			changed:        false,
			wantNewTabText: "(opens in a new tab)",
			docs: []docSpec{
				{versionID: 31, shortName: "terms", title: "Terms of Service (2025)", versionNumber: 3, ticked: false, wantInvalid: false, wantVersion: "Version 3"},
				{versionID: 42, shortName: "privacy", title: "Privacy Policy (2026)", versionNumber: 1, ticked: false, wantInvalid: false, wantVersion: "Version 1"},
			},
		},
		{
			name:           "changed-document redraw keeps version alone and alert separate",
			language:       inEnglish,
			unticked:       false,
			changed:        true,
			wantNewTabText: "(opens in a new tab)",
			docs: []docSpec{
				{versionID: 31, shortName: "terms", title: "Terms of Service (2025)", versionNumber: 3, ticked: false, wantInvalid: false, wantVersion: "Version 3"},
				{versionID: 42, shortName: "privacy", title: "Privacy Policy (2026)", versionNumber: 2, ticked: false, wantInvalid: false, wantVersion: "Version 2"},
			},
		},
		{
			name:           "mixed ticked and unticked refusal puts refusal before version only on unticked box",
			language:       inEnglish,
			unticked:       true,
			changed:        false,
			wantErrorText:  "Tick the box beside every document to accept them, or decline.",
			wantNewTabText: "(opens in a new tab)",
			docs: []docSpec{
				{versionID: 31, shortName: "terms", title: "Terms of Service (2025)", versionNumber: 3, ticked: true, wantInvalid: false, wantVersion: "Version 3"},
				{versionID: 42, shortName: "privacy", title: "Privacy Policy (2026)", versionNumber: 1, ticked: false, wantInvalid: true, wantVersion: "Version 1"},
			},
		},
		{
			name:           "Arabic localized version and refusal order",
			language:       inArabic,
			unticked:       true,
			changed:        false,
			wantErrorText:  "يرجى تحديد المربع المجاور لكل مستند لقبول المستندات، أو الرفض.",
			wantNewTabText: "(يفتح في علامة تبويب جديدة)",
			docs: []docSpec{
				{versionID: 31, shortName: "terms", title: "Terms of Service (2025)", versionNumber: 3, ticked: false, wantInvalid: true, wantVersion: "الإصدار 3"},
				{versionID: 42, shortName: "privacy", title: "Privacy Policy (2026)", versionNumber: 1, ticked: true, wantInvalid: false, wantVersion: "الإصدار 1"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docData := make([]map[string]interface{}, len(tc.docs))
			wantShownVersions := make([]string, len(tc.docs))
			for i, d := range tc.docs {
				docData[i] = map[string]interface{}{
					"VersionID":     d.versionID,
					"ShortName":     d.shortName,
					"Title":         d.title,
					"VersionNumber": d.versionNumber,
					"Ticked":        d.ticked,
				}
				wantShownVersions[i] = strconv.Itoa(d.versionID)
			}
			bind := map[string]interface{}{
				"ceremonyId": "ceremony-456",
				"clientName": "Shop App",
				"documents":  docData,
				"unticked":   tc.unticked,
				"changed":    tc.changed,
			}

			page := drawValuesPage(t, tc.language, "Acme Portal", "/layouts/auth_layout.html", "/legal_acceptance.html", bind, nil)
			doc, err := html.Parse(strings.NewReader(page))
			require.NoError(t, err)

			form := findElement(doc, func(n *html.Node) bool {
				return n.DataAtom == atom.Form && attrVal(n, "method") == "post"
			})
			require.NotNil(t, form, "legal acceptance form must render")

			// Hidden shownVersion inputs preserve every submitted version ID in order.
			shownInputs := findAllElements(form, func(n *html.Node) bool {
				return n.DataAtom == atom.Input && attrVal(n, "type") == "hidden" && attrVal(n, "name") == "shownVersion"
			})
			gotShownVersions := make([]string, len(shownInputs))
			for i, in := range shownInputs {
				gotShownVersions[i] = attrVal(in, "value")
			}
			assert.Equal(t, wantShownVersions, gotShownVersions)

			changedAlert := findElement(form, func(n *html.Node) bool {
				return hasAttr(n, "id") && attrVal(n, "id") == "legal-acceptance-changed"
			})
			if tc.changed {
				require.NotNil(t, changedAlert)
				assert.Equal(t, "alert", attrVal(changedAlert, "role"))
			} else {
				assert.Nil(t, changedAlert)
			}

			errorAlert := findElement(form, func(n *html.Node) bool {
				return hasAttr(n, "id") && attrVal(n, "id") == "legal-acceptance-error"
			})
			if tc.unticked {
				require.NotNil(t, errorAlert)
				assert.Equal(t, "alert", attrVal(errorAlert, "role"))
				assert.Equal(t, 1, countElementsWithID(doc, "legal-acceptance-error"))
				assert.Equal(t, tc.wantErrorText, normalizedText(errorAlert))
			} else {
				assert.Nil(t, errorAlert)
			}

			boxes := findAllElements(form, func(n *html.Node) bool {
				return n.DataAtom == atom.Input && attrVal(n, "type") == "checkbox"
			})
			require.Len(t, boxes, len(tc.docs))

			seenTitleIDs := map[string]bool{}
			seenVersionIDs := map[string]bool{}

			for i, d := range tc.docs {
				box := boxes[i]
				boxID := attrVal(box, "id")
				wantID := "legalDocument" + strconv.Itoa(i)
				assert.Equal(t, wantID, boxID)
				assert.Equal(t, "legalDocument", attrVal(box, "name"))
				assert.Equal(t, strconv.Itoa(d.versionID), attrVal(box, "value"))
				assert.Equal(t, d.ticked, hasAttr(box, "checked"), "checked state for %s", boxID)
				assert.Equal(t, 1, countElementsWithID(doc, boxID), "checkbox id %s must be unique", boxID)

				if d.wantInvalid {
					assert.Equal(t, "true", attrVal(box, "aria-invalid"), "unticked refused checkbox %s must be invalid", boxID)
				} else {
					assert.False(t, hasAttr(box, "aria-invalid"), "checkbox %s must not carry aria-invalid", boxID)
				}

				lbl := ancestorElement(box, atom.Label)
				require.NotNil(t, lbl, "checkbox %s must sit inside a native label", boxID)
				assert.True(t, hasClass(lbl, "check-row"))
				assert.Equal(t, boxID, attrVal(lbl, "for"))
				matchingLabels := findAllElements(doc, func(n *html.Node) bool {
					return n.DataAtom == atom.Label && attrVal(n, "for") == boxID
				})
				assert.Len(t, matchingLabels, 1, "one label targets %s", boxID)

				// aria-labelledby targets the isolated <bdi> title inside the link, excluding the
				// link's own sr-only new-tab announcement.
				labelledBy := strings.Fields(attrVal(box, "aria-labelledby"))
				require.Len(t, labelledBy, 1, "checkbox %s must have a single aria-labelledby target", boxID)
				titleID := labelledBy[0]
				assert.False(t, seenTitleIDs[titleID], "title target id %s must differ across rows", titleID)
				seenTitleIDs[titleID] = true
				assert.Equal(t, 1, countElementsWithID(doc, titleID), "title target id %s must be unique in page", titleID)

				link := findElement(lbl, func(n *html.Node) bool {
					return n.DataAtom == atom.A
				})
				require.NotNil(t, link, "document link must sit inside check-row for %s", boxID)
				assert.Equal(t, "/legal/"+d.shortName+"?ceremony=ceremony-456", attrVal(link, "href"))
				assert.Equal(t, "_blank", attrVal(link, "target"))
				assert.Equal(t, "noopener", attrVal(link, "rel"))

				titleTarget := findElement(link, func(n *html.Node) bool {
					return hasAttr(n, "id") && attrVal(n, "id") == titleID
				})
				require.NotNil(t, titleTarget, "title target %s must sit inside the document link", titleID)
				assert.Equal(t, atom.Bdi, titleTarget.DataAtom, "title target must be the bare <bdi> element")
				assert.False(t, hasAttr(titleTarget, "dir"), "title <bdi> must carry no dir attribute")
				assert.Equal(t, d.title, normalizedText(titleTarget))
				assert.NotContains(t, textContent(titleTarget), tc.wantNewTabText)

				// The link itself retains the title and the sr-only new-tab notice outside the title target.
				srOnly := findElement(link, func(n *html.Node) bool {
					return n.DataAtom == atom.Span && hasClass(n, "sr-only")
				})
				require.NotNil(t, srOnly, "document link must keep its sr-only new-tab notice")
				assert.Equal(t, tc.wantNewTabText, normalizedText(srOnly))
				assert.Nil(t, findElement(titleTarget, func(n *html.Node) bool {
					return hasClass(n, "sr-only")
				}), "sr-only notice must stay outside the title target")
				assert.Equal(t, d.title+" "+tc.wantNewTabText, normalizedText(link))

				// aria-describedby orders legal-acceptance-error before the version only on unticked
				// boxes of a refused submission; otherwise it references the version alone.
				describedBy := strings.Fields(attrVal(box, "aria-describedby"))
				var versionID string
				if d.wantInvalid {
					require.Len(t, describedBy, 2, "invalid checkbox %s must list refusal then version", boxID)
					assert.Equal(t, "legal-acceptance-error", describedBy[0], "refusal must come before version on %s", boxID)
					assert.Nil(t, findElement(lbl, func(n *html.Node) bool {
						return hasAttr(n, "id") && attrVal(n, "id") == "legal-acceptance-error"
					}), "refusal alert must stay outside the check-row label")
					versionID = describedBy[1]
				} else {
					require.Len(t, describedBy, 1, "valid checkbox %s must reference only its version", boxID)
					assert.NotEqual(t, "legal-acceptance-error", describedBy[0])
					versionID = describedBy[0]
				}

				assert.False(t, seenVersionIDs[versionID], "version target id %s must differ across rows", versionID)
				seenVersionIDs[versionID] = true
				assert.Equal(t, 1, countElementsWithID(doc, versionID), "version target id %s must be unique in page", versionID)

				versionTarget := findElement(lbl, func(n *html.Node) bool {
					return hasAttr(n, "id") && attrVal(n, "id") == versionID
				})
				require.NotNil(t, versionTarget, "version target %s must sit inside check-row for %s", versionID, boxID)
				assert.True(t, hasClass(versionTarget, "code-hint"))
				assert.Equal(t, "auto", attrVal(versionTarget, "dir"), "localized version must keep dir=auto")
				assert.Equal(t, d.wantVersion, normalizedText(versionTarget))
			}
		})
	}
}
