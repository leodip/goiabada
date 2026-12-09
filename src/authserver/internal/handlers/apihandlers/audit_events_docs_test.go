package apihandlers

// The audit log page's event catalog, held to the audit package's (#519 decision 6).
//
// The audit log page is where an operator reading an entry learns what its event means, and where
// an alert rule is written from. audit.EventTypes is the catalog of events the auth server writes,
// the list the viewer's filter is filled from, kept by hand beside the declarations in events.go.
// This holds the page's tables to that list in both directions: an event added to audit.EventTypes
// without its row fails, and so does a row naming an event not in audit.EventTypes.
//
// It reads files and nothing else.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/core/docsreader"
	"github.com/leodip/goiabada/core/guard"
)

// auditLogPage is the audit log docs page, relative to the repository root.
const auditLogPage = "site/src/content/docs/concepts/audit-log.mdx"

// docSection is one section of a page: from its heading line to the next heading of the same level
// or above, headings inside a code fence not counting.
type docSection struct{ page, heading string }

// The sections of the audit log page the checks read.
var (
	auditEventsSection = docSection{auditLogPage, "## Every event"}
	auditAlertSection  = docSection{auditLogPage, "## Events to alert on"}
)

// docAuditEvent matches backticked underscore-separated snake_case names in the alert section;
// single-word events such as logout are matched only by docAuditEventCell in the catalog table.
var docAuditEvent = regexp.MustCompile("`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")

// docAuditEventCell is a table cell holding one backticked snake_case event and nothing else. An
// event may be one word, as logout is.
var docAuditEventCell = regexp.MustCompile("^`([a-z][a-z0-9]*(?:_[a-z0-9]+)*)`$")

// docNames is one check of a section's names: every name pattern captures in it is in live, and
// every name in want appears.
type docNames struct {
	section docSection
	pattern *regexp.Regexp
	// kind names what pattern reads, in a failure.
	kind string
	live map[string]bool
	want []string
	// skipColumn is the header of a table column whose data cells pattern does not read. The alert
	// section's Details column names payload keys, which are spelled in snake_case as the events
	// are, so read with the events' pattern they would be taken for events.
	skipColumn string
}

func TestAuditLogDocs_TheCatalogIsTheAuditPackages(t *testing.T) {
	assertAuditEventCatalog(t, filepath.Dir(guard.SourceRoot(t)), auditEventsSection, audit.EventTypes())
}

// Every event named in the alert section is in audit.EventTypes, and the five events that signal
// an attack on a credential or a grant — each attesting a replay or a guessing run the server
// refused — are named there.
func TestAuditLogDocs_TheAlertSectionNamesTheAttackSignals(t *testing.T) {
	events := make(map[string]bool)
	for _, event := range audit.EventTypes() {
		events[event] = true
	}

	assertDocNames(t, filepath.Dir(guard.SourceRoot(t)), []docNames{{
		section: auditAlertSection,
		pattern: docAuditEvent, kind: "audit event", live: events,
		skipColumn: "Details",
		want: []string{
			audit.EventRefreshTokenReplayDetected, audit.EventAuthCodeReuseDetected,
			audit.EventOTPCodeReplayDetected, audit.EventOTPAuthenticatorDisabled,
			audit.EventRateLimitExceeded,
		},
	}})
}

func TestAuditLogDocs_ACatalogDisagreeingWithTheCodeFails(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/audit.mdx", "## Every event\n\n"+
		"### Sign-in\n\n"+
		"| Event | Meaning |\n"+
		"|---|---|\n"+
		"| `auth_failed_pwd` | A password was refused. |\n"+
		"| `retired_event` | Gone from the code. |\n\n"+
		"### Clients\n\n"+
		"| Event | Meaning |\n"+
		"|---|---|\n"+
		"| `auth_failed_pwd` | Listed twice. |\n"+
		"| `created_client` | |\n"+
		"| deleted_client | Not backticked. |\n"+
		"| `logout` | A user signed out. | extra |\n\n"+
		"## Next\n\n| `viewed_client_secret` | Outside the section. |\n")

	report := guard.Run(func(r guard.Reporter) {
		assertAuditEventCatalog(r, root, docSection{"site/audit.mdx", "## Every event"},
			[]string{"auth_failed_pwd", "created_client", "deleted_client", "logout", "viewed_client_secret"})
	})

	if report.Stopped {
		t.Fatalf("the check stopped rather than reporting: %s", report.Fatal)
	}
	want := []string{
		"site/audit.mdx: ## Every event lists retired_event, which is not in audit.EventTypes",
		"site/audit.mdx: ## Every event lists auth_failed_pwd twice",
		"site/audit.mdx: ## Every event gives created_client no meaning",
		`site/audit.mdx: ## Every event has a row whose event is not one backticked snake_case event: "deleted_client"`,
		`site/audit.mdx: ## Every event has a row of 3 cells, want event and meaning: ["` + "`logout`" + `" "A user signed out." "extra"]`,
		"site/audit.mdx: ## Every event does not list deleted_client",
		"site/audit.mdx: ## Every event does not list logout",
		"site/audit.mdx: ## Every event does not list viewed_client_secret",
	}
	if !slices.Equal(report.Errors, want) {
		t.Errorf("failures\n%q\nwant\n%q", report.Errors, want)
	}
}

func TestAuditLogDocs_ACatalogMatchingTheCodePasses(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/audit.mdx", "## Every event\n\n"+
		"### Sign-in\n\n"+
		"| Event | Meaning |\n"+
		"|---|---|\n"+
		"| `auth_failed_pwd` | A password was refused. |\n"+
		"| `logout` | A user signed out. |\n\n"+
		"### Clients\n\n"+
		"| Event | Meaning |\n"+
		"|---|---|\n"+
		"| `created_client` | An administrator created a client. |\n\n"+
		"## Next\n\nText.\n")

	report := guard.Run(func(r guard.Reporter) {
		assertAuditEventCatalog(r, root, docSection{"site/audit.mdx", "## Every event"},
			[]string{"auth_failed_pwd", "created_client", "logout"})
	})

	if report.Stopped || len(report.Errors) > 0 {
		t.Errorf("a catalog matching the code failed: %+v", report)
	}
}

func TestAuditLogDocs_AMissingSectionStops(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/audit.mdx", "## Events\n\n"+
		"| Event | Meaning |\n|---|---|\n| `logout` | A user signed out. |\n")

	report := guard.Run(func(r guard.Reporter) {
		assertAuditEventCatalog(r, root, docSection{"site/audit.mdx", "## Every event"}, []string{"logout"})
	})

	if !report.Stopped || !strings.Contains(report.Fatal, "## Every event") {
		t.Errorf("a page without the section did not stop the check naming it: %+v", report)
	}
}

func TestAuditLogDocs_ASectionWithNoTableStops(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/audit.mdx", "## Every event\n\n- `logout`: a user signed out.\n")

	report := guard.Run(func(r guard.Reporter) {
		assertAuditEventCatalog(r, root, docSection{"site/audit.mdx", "## Every event"}, []string{"logout"})
	})

	if !report.Stopped || !strings.Contains(report.Fatal, "no table") {
		t.Errorf("a section without its table did not stop the check: %+v", report)
	}
}

func TestAuditLogDocs_ASectionNamingTheWrongNamesFails(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/audit.mdx", "## Events to alert on\n\n"+
		"| `administrator_change_refused` | refused |\n"+
		"| `administrator_changed` | misspelt |\n\n"+
		"```text\n# not a heading\n`still_inside`\n```\n\n"+
		"### A subsection is still the section\n\n`nested_event`\n\n"+
		"## Next\n\n`viewed_client_secret`\n")

	report := guard.Run(func(r guard.Reporter) {
		assertDocNames(r, root, []docNames{{
			section: docSection{"site/audit.mdx", "## Events to alert on"},
			pattern: docAuditEvent, kind: "audit event",
			live: map[string]bool{"administrator_change_refused": true, "still_inside": true, "viewed_client_secret": true},
			want: []string{"administrator_change_refused", "viewed_client_secret"},
		}})
	})

	if report.Stopped {
		t.Fatalf("the check stopped rather than reporting: %s", report.Fatal)
	}
	want := []string{
		"site/audit.mdx: ## Events to alert on names the audit event administrator_changed, which the code does not hold",
		"site/audit.mdx: ## Events to alert on names the audit event nested_event, which the code does not hold",
		"site/audit.mdx: ## Events to alert on does not name the audit event viewed_client_secret",
	}
	if !slices.Equal(report.Errors, want) {
		t.Errorf("failures\n%q\nwant\n%q", report.Errors, want)
	}
}

// The Details column of an alert table names payload keys, spelled in snake_case as the events
// are, so the events' check leaves that column out and reads every other cell and every line
// outside a table; a table with no Details column is read whole.
func TestAuditLogDocs_TheDetailsColumnIsNotReadForEvents(t *testing.T) {
	t.Run("unknown names outside Details fail", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeDocFixture(t, root, "site/audit.mdx", "## Events to alert on\n\n"+
			"| Event | Written when | Details |\n"+
			"|---|---|---|\n"+
			"| `viewed_client_secret` | beside `administrator_changed` | `client_id` and `logged_in_user` |\n\n"+
			"Prose names `granted_ids`.\n\n"+
			"| Event | Why it matters |\n"+
			"|---|---|\n"+
			"| `rate_limit_exceeded` | keyed by `user_id` |\n")

		report := guard.Run(func(r guard.Reporter) {
			assertDocNames(r, root, []docNames{{
				section: docSection{"site/audit.mdx", "## Events to alert on"},
				pattern: docAuditEvent, kind: "audit event",
				live: map[string]bool{"viewed_client_secret": true, "rate_limit_exceeded": true},
				want: []string{"viewed_client_secret", "rate_limit_exceeded"}, skipColumn: "Details",
			}})
		})

		if report.Stopped {
			t.Fatalf("the check stopped rather than reporting: %s", report.Fatal)
		}
		want := []string{
			"site/audit.mdx: ## Events to alert on names the audit event administrator_changed, which the code does not hold",
			"site/audit.mdx: ## Events to alert on names the audit event granted_ids, which the code does not hold",
			"site/audit.mdx: ## Events to alert on names the audit event user_id, which the code does not hold",
		}
		if !slices.Equal(report.Errors, want) {
			t.Errorf("failures\n%q\nwant\n%q", report.Errors, want)
		}
	})

	t.Run("live events outside Details and payload keys only in Details pass", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeDocFixture(t, root, "site/audit.mdx", "## Events to alert on\n\n"+
			"| Event | Written when | Details |\n"+
			"|---|---|---|\n"+
			"| `viewed_client_secret` | beside `rate_limit_exceeded` | `client_id` and `logged_in_user` |\n\n"+
			"Prose names `viewed_client_secret`.\n\n"+
			"| Event | Why it matters |\n"+
			"|---|---|\n"+
			"| `rate_limit_exceeded` | follows `viewed_client_secret` |\n")

		report := guard.Run(func(r guard.Reporter) {
			assertDocNames(r, root, []docNames{{
				section: docSection{"site/audit.mdx", "## Events to alert on"},
				pattern: docAuditEvent, kind: "audit event",
				live: map[string]bool{"viewed_client_secret": true, "rate_limit_exceeded": true},
				want: []string{"viewed_client_secret", "rate_limit_exceeded"}, skipColumn: "Details",
			}})
		})

		if report.Stopped || len(report.Errors) > 0 {
			t.Errorf("a clean alert section with payload keys only in Details failed: %+v", report)
		}
	})
}

func TestAuditLogDocs_AMissingNamesSectionStops(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/audit.mdx", "## Events worth alerting on\n\n`viewed_client_secret`\n")

	report := guard.Run(func(r guard.Reporter) {
		assertDocNames(r, root, []docNames{{
			section: docSection{"site/audit.mdx", "## Events to alert on"},
			pattern: docAuditEvent, kind: "audit event",
			live: map[string]bool{"viewed_client_secret": true}, want: []string{"viewed_client_secret"},
		}})
	})

	if !report.Stopped || !strings.Contains(report.Fatal, "## Events to alert on") {
		t.Errorf("a page without the section did not stop the check naming it: %+v", report)
	}
}

// assertAuditEventCatalog is the reporting half of the catalog's check: one failure per finding of
// auditEventCatalogFindings; a stop for a section not found or holding no table, since a check that
// read no row proves nothing.
func assertAuditEventCatalog(r guard.Reporter, root string, section docSection, events []string) {
	r.Helper()
	findings, err := auditEventCatalogFindings(root, section, events)
	if err != nil {
		r.Fatalf("%v", err)
		return
	}
	for _, finding := range findings {
		r.Errorf("%s", finding)
	}
}

// auditEventCatalogFindings reads every table in section, one row per event with its meaning, and
// returns one finding per row whose event is not in audit.EventTypes, lists an event a second time,
// or gives it no meaning, and then one per event in events with no row. It returns an error, and
// no findings, for a section not found or holding no table.
func auditEventCatalogFindings(root string, section docSection, events []string) ([]string, error) {
	text, err := docsreader.Section(root, section.page, section.heading)
	if err != nil {
		return nil, err
	}
	rows := docsreader.Rows(text)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: %s holds no table of the audit events", section.page, section.heading)
	}

	where := section.page + ": " + section.heading
	var findings []string
	listed := make(map[string]bool)
	for _, cells := range rows {
		if len(cells) != 2 {
			findings = append(findings, fmt.Sprintf("%s has a row of %d cells, want event and meaning: %q",
				where, len(cells), cells))
			continue
		}
		match := docAuditEventCell.FindStringSubmatch(cells[0])
		if match == nil {
			findings = append(findings, fmt.Sprintf("%s has a row whose event is not one backticked snake_case event: %q",
				where, cells[0]))
			continue
		}
		event := match[1]
		switch {
		case !slices.Contains(events, event):
			findings = append(findings, where+" lists "+event+", which is not in audit.EventTypes")
		case listed[event]:
			findings = append(findings, where+" lists "+event+" twice")
		case cells[1] == "":
			findings = append(findings, where+" gives "+event+" no meaning")
		}
		listed[event] = true
	}
	for _, event := range events {
		if !listed[event] {
			findings = append(findings, where+" does not list "+event)
		}
	}
	return findings, nil
}

// assertDocNames is the reporting half of the name checks: one failure per name a section uses that
// the code does not hold, and per name the model rests on that it leaves out; a stop for a section
// not found.
func assertDocNames(r guard.Reporter, root string, checks []docNames) {
	r.Helper()
	for _, check := range checks {
		text, err := docsreader.Section(root, check.section.page, check.section.heading)
		if err != nil {
			r.Fatalf("%v", err)
			return
		}
		assertNamesIn(r, text, check)
	}
}

// assertNamesIn runs one docNames check against the Markdown section text read by assertDocNames,
// blanking skipColumn first when set, then reporting any captured name absent from live and any
// required name in want that never appears.
func assertNamesIn(r guard.Reporter, text string, check docNames) {
	r.Helper()
	if check.skipColumn != "" {
		text = docsreader.BlankColumn(text, check.skipColumn)
	}
	named := make(map[string]bool)
	for _, match := range check.pattern.FindAllStringSubmatch(text, -1) {
		name := match[1]
		if named[name] {
			continue
		}
		named[name] = true
		if !check.live[name] {
			r.Errorf("%s: %s names the %s %s, which the code does not hold",
				check.section.page, check.section.heading, check.kind, name)
		}
	}
	for _, name := range check.want {
		if !named[name] {
			r.Errorf("%s: %s does not name the %s %s", check.section.page, check.section.heading, check.kind, name)
		}
	}
}

// writeDocFixture writes content to root/name, creating its directory.
func writeDocFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}
