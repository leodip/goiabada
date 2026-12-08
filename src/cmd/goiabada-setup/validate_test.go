package main

import (
	"strings"
	"testing"
)

// hostOf is the URL's host alone: the scheme, a port, a path and a trailing slash each reached the
// Ingress host while it was the URL with its scheme trimmed (#430).
func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"https://auth.example.com":                "auth.example.com",
		"https://auth.example.com/":               "auth.example.com",
		"https://auth.example.com:8443":           "auth.example.com",
		"https://auth.example.com:8443/base/path": "auth.example.com",
		"http://auth.example.com":                 "auth.example.com",
		"https://10.0.0.5:8443/x":                 "10.0.0.5",
		"https://[::1]:9090":                      "::1",
	}
	for url, want := range cases {
		if got := hostOf(url); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", url, got, want)
		}
	}
}

// The default admin console URL and email are the auth host's parent with admin in front, and
// there are none for a host without a parent. The last two labels defaulted
// https://auth.example.co.uk to https://admin.co.uk (#430). Its path never goes with it, and an https
// URL's port only for Kubernetes, whose Gateway serves both hosts on one HTTPS port (#686 section 3).
func TestDefaultAdminURLAndEmail(t *testing.T) {
	cases := []struct{ auth, admin, email string }{
		{"https://auth.example.com", "https://admin.example.com", "admin@example.com"},
		{"https://auth.acme.io", "https://admin.acme.io", "admin@acme.io"},
		{"https://example.com", "https://admin.example.com", "admin@example.com"},
		{"https://auth.example.co.uk", "https://admin.example.co.uk", "admin@example.co.uk"},
		{"https://auth.eu.acme.com", "https://admin.eu.acme.com", "admin@eu.acme.com"},
		{"https://auth.example.com:8443/x", "https://admin.example.com", "admin@example.com"},
		{"https://auth.example.xn--p1ai", "https://admin.example.xn--p1ai", ""},
		{"https://auth.example.a", "https://admin.example.a", ""},
		{"https://auth.example.1", "https://admin.example.1", ""},
		{"https://10.0.0.5", "", ""},
		{"https://[::1]:9090", "", ""},
		{"https://localhost", "", ""},
	}
	for _, tc := range cases {
		admin, derived := defaultAdminURL(tc.auth, false)
		if admin != tc.admin || derived != (tc.admin != "") {
			t.Errorf("defaultAdminURL(%q) = %q, %v; want %q, %v", tc.auth, admin, derived, tc.admin, tc.admin != "")
		}
		if email := defaultAdminEmailFor(tc.auth); email != tc.email {
			t.Errorf("defaultAdminEmailFor(%q) = %q, want %q", tc.auth, email, tc.email)
		}
	}
}

// The mismatch warning compares parents, so the pair the sibling rule derives never warns, and a
// host without a parent is compared as itself.
func TestSiteOf_TheMismatchComparison(t *testing.T) {
	cases := []struct {
		auth, admin string
		differ      bool
	}{
		{"https://auth.example.com", "https://admin.example.com", false},
		{"https://auth.example.co.uk", "https://admin.example.co.uk", false},
		{"https://auth.example.co.uk", "https://admin.other.co.uk", true},
		{"https://auth.acme.io", "https://console.acme.io", false},
		{"https://auth.acme.io", "https://admin.acme.com", true},
		{"https://example.com", "https://admin.example.com", false},
		{"https://10.0.0.5", "https://10.0.0.5:8443", false},
		{"https://10.0.0.5", "https://10.0.0.6", true},
		{"https://localhost:9090", "https://admin.example.com", true},
		{"http://[::1]:9090", "http://[::1]:9091", false},
		{"https://[2001:db8::1]", "https://[2001:db8::2]", true},
	}
	for _, tc := range cases {
		if differ := siteOf(tc.auth) != siteOf(tc.admin); differ != tc.differ {
			t.Errorf("%s against %s: differ = %v (%q, %q), want %v", tc.auth, tc.admin, differ, siteOf(tc.auth), siteOf(tc.admin), tc.differ)
		}
	}
}

// A Kubernetes host is a precise Gateway API Hostname: lowercase RFC 1123 labels of 1 to 63
// characters, at most 253 in all, and never an IP address (#430).
func TestValidateListenerHostname(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := strings.Repeat(label63+".", 3) + strings.Repeat("b", 61)
	for _, host := range []string{
		"auth.example.com", "a.b", "goiabada", "auth-1.example.com", "1auth.example.com",
		label63 + ".example.com", name253,
	} {
		if err := validateListenerHostname(host); err != nil {
			t.Errorf("validateListenerHostname(%q) = %v, want accepted", host, err)
		}
	}
	for host, want := range map[string]string{
		"10.0.0.5":                     "is an IP address",
		"::1":                          "is an IP address",
		"Auth.example.com":             "has 'A'",
		"auth.EXAMPLE.com":             "has 'E'",
		"auth_1.example.com":           "invalid character '_'",
		"auth..example.com":            "label cannot be empty",
		"":                             "hostname cannot be empty",
		label63 + "a.example.com":      "label too long (max 63 characters)",
		name253 + "b":                  "hostname too long (max 253 characters)",
		"-auth.example.com":            "label cannot start or end with '-'",
		"auth-.example.com":            "label cannot start or end with '-'",
		"auth.example.com.":            "label cannot be empty",
		"*.example.com":                "invalid character '*'",
		"auth.example.com:8443":        "invalid character ':'",
		"auth.example.com/admin/path1": "invalid character '/'",
	} {
		err := validateListenerHostname(host)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validateListenerHostname(%q) = %v, want an error containing %q", host, err, want)
		}
	}
}

// validateURL parses the URL first and holds it to core/baseurl's rule (so user info, queries,
// fragments and trailing slashes are refused and the scheme is matched in any case), accepts an IP
// literal (bracketed IPv6 included) and checks any other host label by label, and holds any port
// to 1..65535 without leading zeros (#713 decision 10).
func TestValidateURL(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	for _, url := range []string{
		"https://auth.example.com", "https://auth.example.com:8443/base/path",
		"http://localhost:9090", "https://10.0.0.5", "https://Auth.Example.com", "https://auth.example.com:65535",
		"https://" + label63 + ".example.com",
		"http://[::1]:9090", "https://[::1]:9090", "https://[2001:db8::1]:8443", "https://[2001:db8::1]",
		"HTTPS://auth.example.com", "Https://auth.example.com:8443/tenant", "HTTP://[::1]:9090",
		"https://auth.example.com/tenant%2F",
	} {
		if err := validateURL(url); err != nil {
			t.Errorf("validateURL(%q) = %v, want accepted", url, err)
		}
	}
	for url, want := range map[string]string{
		"https://auth.example.com/":              `it ends in a trailing slash, remove the trailing "/"`,
		"https://auth.example.com/tenant/":       `it ends in a trailing slash, remove the trailing "/"`,
		"https://auth.example/?tenant=x":         `it has a query, remove the "?" and everything after it`,
		"https://auth.example.com?":              `it has a query, remove the "?" and everything after it`,
		"https://auth.example/#frag":             `it has a fragment, remove the "#" and everything after it`,
		"https://auth.example.com#":              `it has a fragment, remove the "#" and everything after it`,
		"https://user:pass@auth.example.com":     `it has user info, remove the user info before "@"`,
		"https://auth.example.com:x@evil.com/":   `it has user info, remove the user info before "@"`,
		"https://auth.example.com:x:y@evil.com/": `it has user info, remove the user info before "@"`,
		"https://auth.example.com:abc":           "it is not a valid http or https URL",
		"https://auth.example.com:02000":         "URL port 02000 is not a port from 1 to 65535",
		"https://auth.example.com:65536":         "URL port 65536 is not a port from 1 to 65535",
		"https://auth.example.com:0":             "URL port 0 is not a port from 1 to 65535",
		"https://auth.example.com/%zz":           "it is not a valid http or https URL",
		"https://%61uth.example":                 "it is not a valid http or https URL",
		"https://[v1.x]":                         "it is not a valid http or https URL",
		"https://[fe80::1%25eth0]":               "it is not a valid http or https URL",
		"ftp://auth.example.com":                 "its scheme must be http or https",
		"auth.example.com":                       "it is not a valid http or https URL",
		"https://auth_example.com":               "invalid character '_'",
		"https://auth..example.com":              "label cannot be empty",
		"https://auth.-bad.example":              "label cannot start or end with '-'",
		"https://auth.bad-.example":              "label cannot start or end with '-'",
		"https://" + label63 + "a.example":       "label too long (max 63 characters)",
		"":                                       "it is empty, set an http or https URL",
	} {
		err := validateURL(url)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validateURL(%q) = %v, want an error containing %q", url, err, want)
		}
	}
}

// For Kubernetes the default admin console URL keeps an https auth server URL's port, its HTTPS
// port, and nothing else's: 443 is no port to keep, and an http URL's port is its HTTP one.
func TestDefaultAdminURL_KeepsTheHTTPSPortForKubernetes(t *testing.T) {
	for auth, want := range map[string]string{
		"https://auth.example.com:8443/x": "https://admin.example.com:8443",
		"HTTPS://auth.example.com:8443/x": "https://admin.example.com:8443",
		"https://auth.example.com:443/x":  "https://admin.example.com",
		"Https://auth.example.com:443/x":  "https://admin.example.com",
		"https://auth.example.com":        "https://admin.example.com",
		"http://auth.example.com:8080":    "https://admin.example.com",
	} {
		if admin, _ := defaultAdminURL(auth, true); admin != want {
			t.Errorf("defaultAdminURL(%q, true) = %q, want %q", auth, admin, want)
		}
	}
}

// The database host is what GOIABADA_DB_HOST accepts: a hostname, or an IP literal, IPv6 bare or
// bracketed. Anything else is still refused by the hostname rule (#430).
func TestValidateDatabaseHost(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := strings.Repeat(label63+".", 3) + strings.Repeat("b", 61)
	for _, host := range []string{
		"db.example.com", "Db-1.Example.COM", "localhost", "postgres-service", "10.0.0.5",
		"::1", "[::1]", "2001:db8::5", "[2001:db8::5]", "::ffff:10.0.0.5",
		label63 + ".example.com", name253,
	} {
		if err := validateDatabaseHost(host); err != nil {
			t.Errorf("validateDatabaseHost(%q) = %v, want accepted", host, err)
		}
	}
	for _, host := range []string{
		"", "[::1", "::1]", "[[::1]]", "::g", "[db.example.com]", "db_example", "db example.com",
		"fe80::1%eth0", "-db.example.com", "db.example.com.",
		"auth..example.com", "auth.-bad.example", "auth.bad-.example",
		label63 + "a.example", name253 + "b",
	} {
		if err := validateDatabaseHost(host); err == nil {
			t.Errorf("validateDatabaseHost(%q) accepted, want refused", host)
		}
	}
}

// emailOfLength builds a well-formed email address of exactly n ASCII characters (n >= 70):
// a 64-character local part and a domain of RFC 1123 labels of at most 63 characters ending in .com.
func emailOfLength(n int) string {
	remaining := n - 64 - len("@.com")
	var labels []string
	for remaining > 63 {
		labels = append(labels, strings.Repeat("d", 61))
		remaining -= 62
	}
	labels = append(labels, strings.Repeat("d", remaining), "com")
	return strings.Repeat("a", 64) + "@" + strings.Join(labels, ".")
}

// validateEmail applies the shared email format rule and its 254-character bound so the wizard
// writes no address the first start or the account forms refuse (#713 decision 11).
func TestValidateEmail(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	email254 := emailOfLength(254)
	email255 := emailOfLength(255)
	if len(email254) != 254 || len(email255) != 255 {
		t.Fatalf("fixture lengths = %d, %d; want 254, 255", len(email254), len(email255))
	}

	for _, email := range []string{
		"admin@example.com",
		"User.Name+Tag_1%2-3@Sub-1.Example.COM",
		strings.Repeat("a", 64) + "@example.com",
		"user@" + label63 + ".com",
		email254,
	} {
		if err := validateEmail(email); err != nil {
			t.Errorf("validateEmail(%q) = %v, want accepted", email, err)
		}
	}

	for email, want := range map[string]string{
		"":                                       "it is empty",
		"admin":                                  "it must contain '@'",
		"a@b@example.com":                        "it must contain only one '@'",
		"@example.com":                           "it must have text before '@'",
		"user@":                                  "it must have text after '@'",
		"admin@localhost":                        "its domain must contain '.'",
		"user@.example.com":                      "label cannot be empty",
		"user@-example.com":                      "label cannot start or end with '-'",
		"user@example-.com":                      "label cannot start or end with '-'",
		"user@" + label63 + "b.com":              "label too long (max 63 characters)",
		"a b@example.com":                        "its local part contains an invalid character",
		"a..b@example.com":                       "its local part cannot contain consecutive dots",
		".user@example.com":                      "its local part cannot start or end with '.'",
		"user.@example.com":                      "its local part cannot start or end with '.'",
		strings.Repeat("a", 65) + "@example.com": "its local part is longer than 64 characters",
		"user@example.c":                         "its domain must end in a label of two or more ASCII letters",
		"user@host.1":                            "its domain must end in a label of two or more ASCII letters",
		"user@10.0.0.5":                          "its domain must end in a label of two or more ASCII letters",
		email255:                                 "it is 255 characters long, and an email address allows at most 254 characters",
	} {
		err := validateEmail(email)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validateEmail(%q) = %v, want error containing %q", email, err, want)
		}
	}
}

// validateNamespace, validateObjectName, validateDatabaseName and validatePort refuse empty,
// overlong, out-of-range and malformed values at their exact boundaries before anything is written
// to a manifest, Compose file or environment file.
func TestValidateNamesAndPort(t *testing.T) {
	t.Run("validateNamespace", func(t *testing.T) {
		for _, ns := range []string{"goiabada", "a", "0", "1ns", "123", "team-1", "a" + strings.Repeat("b", 62)} {
			if err := validateNamespace(ns); err != nil {
				t.Errorf("validateNamespace(%q) = %v, want accepted", ns, err)
			}
		}
		for ns, want := range map[string]string{
			"":                            "namespace cannot be empty",
			"a" + strings.Repeat("b", 63): "namespace too long (max 63 characters)",
			"Upper":                       "invalid character 'U'",
			"my_ns":                       "invalid character '_'",
			"a.b":                         "invalid character '.'",
			"café":                        "invalid character 'é'",
			"-ns":                         "namespace cannot start with '-'",
			"ns-":                         "namespace cannot end with '-'",
		} {
			if err := validateNamespace(ns); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("validateNamespace(%q) = %v, want error containing %q", ns, err, want)
			}
		}
	})

	t.Run("validateObjectName", func(t *testing.T) {
		name253 := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
		for _, name := range []string{
			"a", "eg", "123", "goiabada-tls-auth", "1-issuer", "cert.example.com",
			strings.Repeat("a", 64), strings.Repeat("a", 253), name253,
		} {
			if err := validateObjectName(name); err != nil {
				t.Errorf("validateObjectName(%q) = %v, want accepted", name, err)
			}
		}
		for name, want := range map[string]string{
			"":                "the name cannot be empty",
			name253 + "x":     "is too long (max 253 characters)",
			"a..b":            "has an empty part between dots",
			".leading":        "has an empty part between dots",
			"trailing.":       "has an empty part between dots",
			"BadName":         "has 'B'",
			"bad_name":        "has '_'",
			"café":            "has 'é'",
			"good\n":          "has '\n'",
			"example.com/bar": "has '/'",
			"-bad":            "starting or ending with '-'",
			"bad-":            "starting or ending with '-'",
			"good.-bad":       "starting or ending with '-'",
		} {
			if err := validateObjectName(name); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("validateObjectName(%q) = %v, want error containing %q", name, err, want)
			}
		}
	})

	t.Run("validateDatabaseName", func(t *testing.T) {
		for _, name := range []string{"goiabada", "Goiabada_1", "_internal", "a" + strings.Repeat("b", 62)} {
			if err := validateDatabaseName(name); err != nil {
				t.Errorf("validateDatabaseName(%q) = %v, want accepted", name, err)
			}
		}
		for name, want := range map[string]string{
			"":                            "database name cannot be empty",
			"a" + strings.Repeat("b", 63): "database name too long (max 63 characters)",
			"my-db":                       "invalid character '-'",
			"1db":                         "database name must start with a letter",
		} {
			if err := validateDatabaseName(name); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("validateDatabaseName(%q) = %v, want error containing %q", name, err, want)
			}
		}
	})

	t.Run("validatePort", func(t *testing.T) {
		for _, port := range []string{"1", "5432", "65535"} {
			if err := validatePort(port); err != nil {
				t.Errorf("validatePort(%q) = %v, want accepted", port, err)
			}
		}
		for port, want := range map[string]string{
			"":         "port cannot be empty",
			"http":     "port must be a number",
			"-1":       "port must be a number",
			"65536abc": "port must be a number",
			"0":        "port must be between 1 and 65535",
			"65536":    "port must be between 1 and 65535",
			"655350":   "port must be between 1 and 65535",
			// Values above 65535 must be refused even when they overflow int:
			// 2^64+80 wraps to 80 on 64-bit, and 2^32+80 wraps to 80 on 32-bit.
			"18446744073709551696": "port must be between 1 and 65535",
			"4294967376":           "port must be between 1 and 65535",
			"99999999999999999999": "port must be between 1 and 65535",
		} {
			if err := validatePort(port); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("validatePort(%q) = %v, want error containing %q", port, err, want)
			}
		}
	})
}
