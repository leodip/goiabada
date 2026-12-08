package main

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/leodip/goiabada/core/baseurl"
	"github.com/leodip/goiabada/core/dnslabel"
	"github.com/leodip/goiabada/core/emailaddress"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hostport"
)

// checkWritable refuses a value no generated file can carry: one that is not valid UTF-8, which a
// YAML stream cannot hold (YAML 1.2.2, section 5.1), and one holding NUL, which no process
// environment can. Every other value is written exactly as given, through quote.go (#430).
func checkWritable(value string) error {
	if !utf8.ValidString(value) {
		return errs.New("it is not valid UTF-8")
	}
	if strings.ContainsRune(value, 0) {
		return errs.New("it contains a NUL character")
	}
	return nil
}

// validateURL parses the URL first and holds it to core/baseurl's rule (refusing user info,
// queries, fragments, trailing slashes and non-URIs, and matching the scheme in any case),
// accepts an IP literal (bracketed IPv6 included) and checks any other host label by label, and
// holds any port to 1..65535 written without leading zeros (#713 decision 10, #686 section 3).
func validateURL(urlStr string) error {
	if err := baseurl.Check(urlStr); err != nil {
		return err
	}
	u, err := url.Parse(urlStr)
	if err != nil {
		return errs.New("it is not a valid http or https URL")
	}
	if host := u.Hostname(); net.ParseIP(host) == nil {
		if err := validateHostname(host); err != nil {
			return err
		}
	}
	// A port is one a client can dial, written as a plain number: url.Parse takes any digits, and
	// 02000 reached a Kubernetes manifest as YAML's octal 1024 (#686 section 3).
	if port := u.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 || port[0] == '0' {
			return errs.Errorf("URL port %s is not a port from 1 to 65535 written without leading zeros", port)
		}
	}
	return nil
}

// clusterInternalHost reports whether host has the shape of a name only a Kubernetes cluster's DNS
// answers: a Service's short name, which has no dot, a name ending in .svc, or one under the default
// cluster domain, cluster.local, such as postgres.db.svc.cluster.local. It's a reading of the name,
// not a lookup: a cluster with another domain isn't recognised, and its hosts are tested as before.
// .svc in the middle of a name isn't enough, since db.svc.example.com can be public. An IP address
// never is.
func clusterInternalHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	return !strings.Contains(h, ".") || strings.HasSuffix(h, ".svc") || strings.HasSuffix(h, ".cluster.local")
}

// hostOf is the host of a URL validateURL accepted, without its port or path: what a Kubernetes
// host and a certificate name, and so the default admin URL too, are about. Trimming the scheme
// alone put paths and :8443 into the Ingress (#430).
func hostOf(urlStr string) string {
	u, err := url.Parse(urlStr)
	if err != nil {
		return "" // unreachable for a URL validateURL accepted, which refuses one url.Parse does not
	}
	return u.Hostname()
}

// httpsPortOf is the port an https URL names, empty for none, for 443, the scheme's own, and for
// a URL that isn't https, whose port is no HTTPS port.
func httpsPortOf(urlStr string) string {
	u, err := url.Parse(urlStr)
	if err != nil || u.Scheme != "https" || u.Port() == "443" {
		return ""
	}
	return u.Port()
}

// parentDomain is the domain a host sits in: the host minus its first label when it has three or
// more, and the host itself when it has two. An IP literal or a single-label host has none. Taking
// the last two labels made https://auth.example.co.uk default the admin console to
// https://admin.co.uk; the parent keeps the admin console a sibling of the auth server (#430).
func parentDomain(host string) (string, bool) {
	if host == "" || net.ParseIP(host) != nil {
		return "", false
	}
	labels := strings.Split(host, ".")
	switch len(labels) {
	case 1:
		return "", false
	case 2:
		return host, true
	default:
		return strings.Join(labels[1:], "."), true
	}
}

// defaultAdminURL is the admin console URL offered for an auth server URL, https://admin. plus
// the auth host's parent, and false when the host has no parent to offer one from.
func defaultAdminURL(authServerURL string, keepPort bool) (string, bool) {
	parent, ok := parentDomain(hostOf(authServerURL))
	if !ok {
		return "", false
	}
	// With keepPort, for Kubernetes, an https auth server URL's port goes with it: a Gateway serves
	// both hosts on one HTTPS port, and the wizard refuses URLs naming two. Elsewhere a proxy may
	// serve each host on a port of its own (#686 section 3).
	if port := httpsPortOf(authServerURL); keepPort && port != "" {
		return "https://admin." + parent + ":" + port, true
	}
	return "https://admin." + parent, true
}

// defaultAdminEmailFor is the admin email offered for an auth server URL, admin@ plus the auth
// host's parent, and "" when it has no parent or when that derived address does not pass the
// shared email rule (for example, a host whose final label is punycode or one letter) (#713).
func defaultAdminEmailFor(authServerURL string) string {
	parent, ok := parentDomain(hostOf(authServerURL))
	if !ok {
		return ""
	}
	candidate := "admin@" + parent
	if validateEmail(candidate) != nil {
		return ""
	}
	return candidate
}

// siteOf is what the domain-mismatch warning compares for a URL: its host's parent, or the host
// itself when it has none, so two different IP addresses still differ.
func siteOf(urlStr string) string {
	host := hostOf(urlStr)
	if parent, ok := parentDomain(host); ok {
		return parent
	}
	return host
}

// validateListenerHostname holds a Kubernetes host to what a Gateway listener's hostname may be,
// a precise Hostname of Gateway API v1.6.1 (apis/v1/shared_types.go): "the RFC 1123 definition of
// a hostname" except that "IPs are not allowed", every label "lower case alphanumeric characters
// or '-'", starting and ending with an alphanumeric, at most 253 characters. The shared RFC 1123
// hostname and label checks come from validateHostname (core/dnslabel); this adds only the
// Kubernetes-specific IP refusal and lowercase restriction. The API server refuses any other, so
// the manifest would not apply (#430, #713).
func validateListenerHostname(host string) error {
	if net.ParseIP(host) != nil {
		return errs.Errorf("%s is an IP address, and a Kubernetes host must be a domain name", host)
	}
	if err := validateHostname(host); err != nil {
		return errs.Wrapf(err, "host %s is not a valid Kubernetes host", host)
	}
	for _, c := range host {
		if c >= 'A' && c <= 'Z' {
			return errs.Errorf("host %s has '%c', and a Kubernetes host is lowercase a-z, 0-9 and '-'", host, c)
		}
	}
	return nil
}

// isASCIIAlphaNum reports whether c is an ASCII letter or digit.
func isASCIIAlphaNum(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// isASCIILowerAlphaNum reports whether c is a lowercase ASCII letter or digit.
func isASCIILowerAlphaNum(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// validateDatabaseHost accepts what the auth server's GOIABADA_DB_HOST does: a hostname, or an IP
// literal, an IPv6 one bare or in brackets, since the server and the connection check both join it
// to the port through hostport.Join. validateHostname alone refused every IPv6 host (#430).
func validateDatabaseHost(host string) error {
	if net.ParseIP(hostport.Unbracket(host)) != nil {
		return nil
	}
	return validateHostname(host)
}

// validateHostname checks a host name label by label under RFC 1123 section 2.1 (core/dnslabel):
// at most 253 characters, no empty label, each label 1 to 63 ASCII letters, digits and hyphens
// starting and ending with a letter or digit (#713 decision 7).
func validateHostname(hostname string) error {
	if hostname == "" {
		return errs.Errorf("hostname cannot be empty")
	}
	if len(hostname) > 253 {
		return errs.Errorf("hostname too long (max 253 characters)")
	}
	for _, label := range strings.Split(hostname, ".") {
		if err := dnslabel.Check(label); err != nil {
			return err
		}
	}
	return nil
}

// validateEmail holds an admin email to the shared email format rule and its 254-character bound
// (core/emailaddress), so the wizard writes no address the first start or the account forms refuse
// (#713 decision 11).
func validateEmail(email string) error {
	if err := emailaddress.CheckFormat(email); err != nil {
		return err
	}
	return emailaddress.CheckLength(email)
}

func validatePort(port string) error {
	if port == "" {
		return errs.Errorf("port cannot be empty")
	}
	portNum := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return errs.Errorf("port must be a number")
		}
		// Stop accumulating once past 65535 so a long string cannot wrap back
		// into 1-65535, while still checking every remaining rune is a digit.
		if portNum <= 65535 {
			portNum = portNum*10 + int(c-'0')
		}
	}
	if portNum < 1 || portNum > 65535 {
		return errs.Errorf("port must be between 1 and 65535")
	}
	return nil
}

// validateNamespace holds each of the four namespace answers (the deployment's, the Gateway's, the
// routing proxies' and the metrics scraper's) to Kubernetes's DNS label (RFC 1123 section 2.1,
// k8s.io/apimachinery/pkg/util/validation.IsDNS1123Label, verified against Kubernetes v1.37): 1 to
// 63 characters of lowercase a-z, 0-9 and '-', starting and ending with a letter or digit.
func validateNamespace(ns string) error {
	if ns == "" {
		return errs.Errorf("namespace cannot be empty")
	}
	if len(ns) > 63 {
		return errs.Errorf("namespace too long (max 63 characters)")
	}
	for i, c := range ns {
		if !isASCIILowerAlphaNum(c) && c != '-' {
			return errs.Errorf("invalid character '%c' at position %d (only lowercase a-z, 0-9, '-' allowed)", c, i)
		}
	}
	if ns[0] == '-' {
		return errs.Errorf("namespace cannot start with '-'")
	}
	if ns[len(ns)-1] == '-' {
		return errs.Errorf("namespace cannot end with '-'")
	}
	return nil
}

// validateObjectName holds a name the manifest refers to another object (or Gateway listener) by
// to Kubernetes's DNS subdomain name: 1 to 253 characters (from Kubernetes's own validation,
// k8s.io/apimachinery/pkg/util/validation.IsDNS1123Subdomain), dot-separated parts of lowercase
// a-z, 0-9 and '-', each starting and ending with a letter or digit, with no limit on one part's
// length.
//
// Every target these nine places name must itself follow that DNS subdomain name rule: a
// GatewayClass, a Gateway, a Gateway's two HTTPS listeners, an IngressClass, a cert-manager
// Issuer or ClusterIssuer, two TLS Secrets and an image pull Secret. What each destination field
// itself checks is a separate contract, verified against Kubernetes v1.37, Gateway API v1.6.1 and
// cert-manager v1.21.2; none is stricter:
//   - DNS subdomain name: HTTPRoute spec.parentRefs[].sectionName (two listeners) and Ingress
//     spec.ingressClassName (IngressClass);
//   - DNS subdomain name when not empty: Ingress spec.tls[].secretName (two TLS Secrets, never
//     empty here);
//   - length 1 to 253 alone (no pattern): Gateway spec.gatewayClassName (GatewayClass), HTTPRoute
//     spec.parentRefs[].name (Gateway) and Gateway spec.listeners[].tls.certificateRefs[].name
//     (two TLS Secrets);
//   - nothing: the cert-manager issuer annotation (Issuer or ClusterIssuer) and Pod
//     spec.imagePullSecrets[].name (image pull Secret).
func validateObjectName(name string) error {
	if name == "" {
		return errs.Errorf("the name cannot be empty")
	}
	if len(name) > 253 {
		return errs.Errorf("%s is too long (max 253 characters)", name)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return errs.Errorf("%s has an empty part between dots", name)
		}
		for _, c := range label {
			if !isASCIILowerAlphaNum(c) && c != '-' {
				return errs.Errorf("%s has '%c', and a Kubernetes name is lowercase a-z, 0-9, '-' and '.'", name, c)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errs.Errorf("%s has a part starting or ending with '-'", name)
		}
	}
	return nil
}

func validateDatabaseName(name string) error {
	if name == "" {
		return errs.Errorf("database name cannot be empty")
	}
	if len(name) > 63 {
		return errs.Errorf("database name too long (max 63 characters)")
	}
	for i, c := range name {
		if !isASCIIAlphaNum(c) && c != '_' {
			return errs.Errorf("invalid character '%c' at position %d (only a-z, A-Z, 0-9, '_' allowed)", c, i)
		}
	}
	if name[0] >= '0' && name[0] <= '9' {
		return errs.Errorf("database name must start with a letter")
	}
	return nil
}
