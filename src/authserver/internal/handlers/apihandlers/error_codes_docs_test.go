package apihandlers

// The API reference's error-code catalog, held to apiErrorCodes (#519 decision 6).
//
// The errors page is where an integrator learns which error_code values the admin and account API
// can answer and what each one means. apiErrorCodes below is kept by hand beside this check; this
// holds the page's table to that set in both directions, so a code added to apiErrorCodes without
// its row fails, and so does a row naming a code not in apiErrorCodes.
//
// It reads files and nothing else.

import (
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/docsreader"
	"github.com/leodip/goiabada/core/guard"
)

// apiErrorCodes lists every error_code the admin and account API answers, and who acts on it.
// "Category" means no caller routes on it and the HTTP status carries the meaning; it is the
// answer decision 18 flattened the spellings into.
//
// This table is kept by hand: a handler that starts answering a new code needs a row here and on
// the errors page, and retiring a code removes both.
var apiErrorCodes = map[string]string{
	// The three generic conditions decision 18 settled.
	"VALIDATION_ERROR":     "category: a rejected value, 400. The console's render.ErrorFieldOrBlank marks the first required field sent empty on it.",
	"INVALID_REQUEST_BODY": "category: a body that will not parse, 400.",
	"NOT_FOUND":            "category: an absent entity, 404.",

	// Codes a Trusted First-Party Account API integrator routes on, beyond VALIDATION_ERROR above.
	"PASSWORD_FIELD_NOT_ACCEPTED":          "400 on Tier-2b Account API mutations: the request sent password or currentPassword (even null), which these endpoints no longer accept now that confirmation uses RFC 9470 fresh sign-in (#1278).",
	"INVALID_OTP_CODE":                     "400 on PUT /api/v1/account/otp: the authenticator code is malformed or does not match the pending enrollment.",
	"OTP_CODE_REQUIRED":                    "400 on PUT /api/v1/account/otp: enabling two-factor authentication requires an authenticator code.",
	"OTP_ENROLLMENT_NOT_PENDING":           "400 on PUT /api/v1/account/otp: no pending authenticator enrollment exists or it expired.",
	"OTP_CLOCK_AHEAD":                      "400 on PUT /api/v1/account/otp: the submitted setup code matches the next 30-second step (#142).",
	"SECRET_KEY_NOT_ACCEPTED":              "400 on PUT /api/v1/account/otp: secretKey is not accepted; fetch a server-issued enrollment first (#247).",
	"OTP_ALREADY_ENABLED":                  "400 on GET /api/v1/account/otp/enrollment and PUT /api/v1/account/otp: two-factor authentication is already enabled.",
	"TWO_FACTOR_NOT_ENABLED":               "400 on POST /api/v1/account/recovery-codes: two-factor authentication must be enabled before generating recovery codes.",
	"OTP_NOT_ENABLED":                      "400 on PUT /api/v1/account/otp and PUT /api/v1/admin/users/{id}/otp: two-factor authentication is not enabled.",
	"RECOVERY_CODES_NOT_FOUND":             "400 on DELETE /api/v1/account/recovery-codes and DELETE /api/v1/admin/users/{id}/recovery-codes: no recovery codes exist to remove.",
	"INVALID_OR_EXPIRED_VERIFICATION_CODE": "400 on POST /api/v1/account/email/verification: the email verification code is wrong or expired.",

	// Conditions an integrator can act on, distinguishable from a plain rejected value. #279 kept
	// these codes live for that reason, and they are documented in openapi.yaml.
	"EMAIL_ALREADY_EXISTS":    "409 on createUser: the address is taken, so the caller picks another.",
	"USERNAME_REQUIRED":       "400 when the account needs a username to sign in.",
	"USERNAME_INVALID":        "400 when the username has an invalid length or character.",
	"USERNAME_ALREADY_EXISTS": "409 when another account holds the name regardless of case.",
	"EMAIL_TOO_LONG":          "400: the address exceeds the column, so the caller shortens it.",
	"VALUE_TOO_LONG":          "400: an attribute value exceeds the column.",
	"FILE_TOO_LARGE":          "400 on an upload: the caller re-encodes smaller.",
	"NO_FILE":                 "400 on an upload: the multipart part is missing.",
	"CONCURRENT_UPDATE":       "409 on a list save, group settings update, resource settings update, main client settings update, role update, the account's email change and code send, the administrator's email verification code generation, and an OTP enable or disable: the stored record, list or account changed after it was loaded, or another save added the same value at the same moment, so nothing was written and the caller reads it again and retries (#428, #404, #471, #1151, #1202).",
	"SMTP_NOT_ENABLED":        "400 on the test email and the email verification code's send and check: SMTP is off, so the caller turns it on first.",
	"SEND_FAILED":             "400 on the test email: it could not be sent, and error_description says what to check.",
	"LAST_ADMINISTRATOR":      "409 on the writes that can remove a holder of authserver:manage: the change would leave no enabled user holding it, so the caller grants it to another user first (#402, #1116).",
	"ROLE_HOLDERS_CHANGED":    "409 on saving a role's permissions or deleting a role: the role's direct holder counts changed after they were loaded, so nothing was written and the body carries the current userCount, groupCount and clientCount (#1116 decision 17).",
	"ROLE_REACH_CHANGED":      "409 on saving a role's permissions when adding an administrative permission: who the role reaches changed after the reach fingerprint was loaded, so nothing was written (#1116 decision 18).",

	// Authentication and authorization. A caller distinguishes "send a token", "the token is not
	// good enough" and "the session is gone", and retries differently for each.
	// ACCESS_TOKEN_REQUIRED, INVALID_REQUEST, INVALID_TOKEN, INVALID_DPOP_PROOF, USER_CONTEXT_REQUIRED,
	// INSUFFICIENT_SCOPE, CLIENT_NOT_ALLOWED and INSUFFICIENT_USER_AUTHENTICATION are the bearer
	// middleware's; the rest are handlers'. An account handler reached without the token or subject
	// that middleware guarantees answers the 500, not a 401 of its own (#522 decision 4).
	"ACCESS_TOKEN_REQUIRED":            "401: no bearer token, so the caller obtains one.",
	"INVALID_REQUEST":                  "400: the bearer token was sent by two methods at once, or its access_token parameter twice: RFC 6750 section 3.1's invalid_request.",
	"INVALID_TOKEN":                    "401: the bearer token did not validate.",
	"INVALID_DPOP_PROOF":               "401: the token was sent with the DPoP scheme and its DPoP proof is missing, invalid or used before, so the caller sends a fresh proof (RFC 9449 section 7.1, #42).",
	"INVALID_SESSION":                  "401: the session behind the token is gone.",
	"USER_CONTEXT_REQUIRED":            "403: the endpoint needs a user, and the token carries none.",
	"INSUFFICIENT_SCOPE":               "403: the token's scopes do not cover the route.",
	"CLIENT_NOT_ALLOWED":               "403 from RequireTrustedFirstPartyClient (Tier-2 Account API routes, #1278) or RequireAdminConsoleClient (POST /api/v1/sessions/verification-policy): the token's client is not permitted to call this endpoint.",
	"ADMIN_ACCOUNT_NOT_ALLOWED":        "403 from RefuseAdministratorAccountAPI on Tier-2 Account API routes: the acting user holds an administrative permission and must manage these settings directly on authserver (#1278).",
	"INSUFFICIENT_USER_AUTHENTICATION": "401 from RequireRecentAuthentication or RequireNoRememberedBrowser, RFC 9470 section 3's step-up refusal: the token's sign-in is too old, below the route's level, marked remembered_browser in amr, or carries malformed amr, so the caller obtains a new grant with the challenge's acr_values and max_age (#782, #1171).",
	"FORBIDDEN":                        "403: the caller may not act on this resource.",
	"MANAGE_SCOPE_REQUIRED":            "403 from the administrative policy: the request acts on an administrator or an administrative permission, which only authserver:manage may do, so no granular scope will ever be enough (#402).",
	"SELF_CHANGE_REQUIRES_ACCOUNT":     "403 when an administrator tries to change their own email, sign-in username, password, OTP or recovery codes through Users.",

	// Key rotation, kept by decision 7 where every other 500-adjacent code went: a caller acts on
	// each, and openapi.yaml documents them.
	"ROTATION_IN_PROGRESS":     "409 on rotateKeys: another rotation won the race and this call rotated nothing, so the caller does not retry.",
	"ROTATION_OUTCOME_UNKNOWN": "409 on rotateKeys: the commit that would end the rotation failed for a reason other than a deadlock, so its outcome is unknown and the caller inspects the key set before retrying.",
	"KEY_SET_INCOMPLETE":       "500 on rotateKeys: the key set is not in a rotatable state.",

	// Written outside a handler, by something in front of one.
	"INTERNAL_SERVER_ERROR": "category: every 500 on this surface, decision 7.",
	"TOO_MANY_REQUESTS":     "429 from the auth server's rate limiter: the caller waits and retries.",
}

// apiErrorsPage is the API errors docs page, relative to the repository root.
const apiErrorsPage = "site/src/content/docs/reference/api/errors.mdx"

// errorCodesSection is the section of the errors page that holds the catalog.
var errorCodesSection = docSection{apiErrorsPage, "## Error codes"}

// docErrorCodeCell is a table cell holding one backticked UPPER_SNAKE code and nothing else. A
// code may be one word, as FORBIDDEN is.
var docErrorCodeCell = regexp.MustCompile("^`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)`$")

func TestErrorCodesDocs_TheCatalogIsTheSurvivorTable(t *testing.T) {
	assertErrorCodeCatalog(t, filepath.Dir(guard.SourceRoot(t)), errorCodesSection,
		slices.Sorted(maps.Keys(apiErrorCodes)))
}

func TestErrorCodesDocs_ACatalogDisagreeingWithTheCodeFails(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/errors.mdx", "## Error codes\n\n"+
		"| Code | Status | Meaning |\n"+
		"|---|---|---|\n"+
		"| `NOT_FOUND` | `404` | Nothing has that id. |\n"+
		"| `RETIRED_CODE` | `400` | Gone from the API. |\n"+
		"| `NOT_FOUND` | `404` | Listed twice. |\n"+
		"| `VALIDATION_ERROR` | `400` | |\n"+
		"| INVALID_TOKEN | `401` | Not backticked. |\n"+
		"| `TOO_MANY_REQUESTS` | A limit was reached. |\n\n"+
		"## Next\n\n| `INVALID_REQUEST_BODY` | `400` | Outside the section. |\n")

	report := guard.Run(func(r guard.Reporter) {
		assertErrorCodeCatalog(r, root, docSection{"site/errors.mdx", "## Error codes"},
			[]string{"INVALID_REQUEST_BODY", "INVALID_TOKEN", "NOT_FOUND", "TOO_MANY_REQUESTS", "VALIDATION_ERROR"})
	})

	if report.Stopped {
		t.Fatalf("the check stopped rather than reporting: %s", report.Fatal)
	}
	want := []string{
		"site/errors.mdx: ## Error codes lists RETIRED_CODE, which is not in apiErrorCodes",
		"site/errors.mdx: ## Error codes lists NOT_FOUND twice",
		"site/errors.mdx: ## Error codes gives VALIDATION_ERROR no meaning",
		`site/errors.mdx: ## Error codes has a row whose code is not one backticked UPPER_SNAKE code: "INVALID_TOKEN"`,
		`site/errors.mdx: ## Error codes has a row of 2 cells, want code, status and meaning: ["` + "`TOO_MANY_REQUESTS`" + `" "A limit was reached."]`,
		"site/errors.mdx: ## Error codes does not list INVALID_REQUEST_BODY",
		"site/errors.mdx: ## Error codes does not list INVALID_TOKEN",
		"site/errors.mdx: ## Error codes does not list TOO_MANY_REQUESTS",
	}
	if !slices.Equal(report.Errors, want) {
		t.Errorf("failures\n%q\nwant\n%q", report.Errors, want)
	}
}

func TestErrorCodesDocs_ACatalogMatchingTheCodePasses(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/errors.mdx", "## Error codes\n\n"+
		"| Code | Status | Meaning |\n"+
		"|---|---|---|\n"+
		"| `NOT_FOUND` | `404` | Nothing has that id. |\n"+
		"| `FORBIDDEN` | `403` | It belongs to another user. |\n"+
		"| `VALIDATION_ERROR` | `400` | A value was refused. |\n\n"+
		"## Next\n\nText.\n")

	report := guard.Run(func(r guard.Reporter) {
		assertErrorCodeCatalog(r, root, docSection{"site/errors.mdx", "## Error codes"},
			[]string{"FORBIDDEN", "NOT_FOUND", "VALIDATION_ERROR"})
	})

	if report.Stopped || len(report.Errors) > 0 {
		t.Errorf("a catalog matching the code failed: %+v", report)
	}
}

func TestErrorCodesDocs_AMissingSectionStops(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/errors.mdx", "## Codes\n\n"+
		"| Code | Status | Meaning |\n|---|---|---|\n| `NOT_FOUND` | `404` | Nothing has that id. |\n")

	report := guard.Run(func(r guard.Reporter) {
		assertErrorCodeCatalog(r, root, docSection{"site/errors.mdx", "## Error codes"}, []string{"NOT_FOUND"})
	})

	if !report.Stopped || !strings.Contains(report.Fatal, "## Error codes") {
		t.Errorf("a page without the section did not stop the check naming it: %+v", report)
	}
}

func TestErrorCodesDocs_ASectionWithNoTableStops(t *testing.T) {
	root := t.TempDir()
	writeDocFixture(t, root, "site/errors.mdx", "## Error codes\n\n- `NOT_FOUND`: `404`, nothing has that id.\n")

	report := guard.Run(func(r guard.Reporter) {
		assertErrorCodeCatalog(r, root, docSection{"site/errors.mdx", "## Error codes"}, []string{"NOT_FOUND"})
	})

	if !report.Stopped || !strings.Contains(report.Fatal, "no table") {
		t.Errorf("a section without its table did not stop the check: %+v", report)
	}
}

// assertErrorCodeCatalog is the reporting half of the catalog's check: one failure per finding of
// errorCodeCatalogFindings; a stop for a section not found or holding no table, since a check that
// read no row proves nothing.
func assertErrorCodeCatalog(r guard.Reporter, root string, section docSection, codes []string) {
	r.Helper()
	findings, err := errorCodeCatalogFindings(root, section, codes)
	if err != nil {
		r.Fatalf("%v", err)
		return
	}
	for _, finding := range findings {
		r.Errorf("%s", finding)
	}
}

// errorCodeCatalogFindings reads the first table in section, one row per code with its status and
// its meaning, and returns one finding per row whose code is not in apiErrorCodes, lists a code a
// second time, or gives it no meaning, and then one per code in codes with no row. It returns an
// error, and no findings, for a section not found or holding no table.
func errorCodeCatalogFindings(root string, section docSection, codes []string) ([]string, error) {
	text, err := docsreader.Section(root, section.page, section.heading)
	if err != nil {
		return nil, err
	}
	rows := docsreader.Rows(text)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: %s holds no table of the error codes", section.page, section.heading)
	}

	where := section.page + ": " + section.heading
	var findings []string
	listed := make(map[string]bool)
	for _, cells := range rows {
		if len(cells) != 3 {
			findings = append(findings, fmt.Sprintf("%s has a row of %d cells, want code, status and meaning: %q",
				where, len(cells), cells))
			continue
		}
		match := docErrorCodeCell.FindStringSubmatch(cells[0])
		if match == nil {
			findings = append(findings, fmt.Sprintf("%s has a row whose code is not one backticked UPPER_SNAKE code: %q",
				where, cells[0]))
			continue
		}
		code := match[1]
		switch {
		case !slices.Contains(codes, code):
			findings = append(findings, where+" lists "+code+", which is not in apiErrorCodes")
		case listed[code]:
			findings = append(findings, where+" lists "+code+" twice")
		case cells[2] == "":
			findings = append(findings, where+" gives "+code+" no meaning")
		}
		listed[code] = true
	}
	for _, code := range codes {
		if !listed[code] {
			findings = append(findings, where+" does not list "+code)
		}
	}
	return findings, nil
}
