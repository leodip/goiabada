package data_test

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/tlstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerifyCA holds verify-ca's check, for the drivers that have none of their own, to what the
// mode says: the server's certificate chain must lead to the roots and be valid now, and the host
// name is checked only against the system's roots, which anyone's certificate for their own host
// leads to. Each case is a real handshake against a chain made in the test, with the driver's own
// verification off, as the check is installed.
func TestVerifyCA(t *testing.T) {
	const host = "db.example.com"
	system := tlstest.SystemAuthority(t)
	ours := tlstest.NewAuthority(t, "ours")
	theirs := tlstest.NewAuthority(t, "theirs")
	oursIntermediate := ours.Intermediate(t, "ours, intermediate")

	const (
		accept = iota
		refuseUnknownAuthority
		refuseInvalidCert
		refuseExpiredCert
		refuseHostName
	)
	tests := []struct {
		name   string
		roots  *x509.CertPool
		server tls.Certificate
		want   int
		// dialled is the host the handshake names, host itself when empty: another one is a driver
		// following the server's redirect.
		dialled string
		// configured is the host the check is given, host itself when empty.
		configured string
	}{
		{name: "our authority's certificate for the host dialled", roots: ours.Pool(), server: ours.Issue(t, host), want: accept},
		{name: "our authority's certificate for another host", roots: ours.Pool(), server: ours.Issue(t, "other.example.com"), want: accept},
		{name: "our authority's certificate for an IP address", roots: ours.Pool(), server: ours.Issue(t, "192.0.2.10"), want: accept},
		{name: "our intermediate's certificate, the intermediate presented", roots: ours.Pool(), server: oursIntermediate.Issue(t, host), want: accept},
		{name: "another authority's certificate for the host dialled", roots: ours.Pool(), server: theirs.Issue(t, host), want: refuseUnknownAuthority},
		{name: "our authority's client certificate", roots: ours.Pool(), server: ours.IssueClient(t, host), want: refuseInvalidCert},
		{name: "our authority's certificate, with the system's roots", server: ours.Issue(t, host), want: refuseUnknownAuthority},
		{name: "a system authority's certificate for the host dialled", server: system.Issue(t, host), want: accept},
		{name: "a system authority's certificate for another host", server: system.Issue(t, "other.example.com"), want: refuseHostName},
		{name: "a system authority's certificate for the IP address dialled", server: system.Issue(t, "192.0.2.10"),
			dialled: "192.0.2.10", configured: "192.0.2.10", want: accept},
		{name: "a system authority's certificate for a host name, an IP address dialled", server: system.Issue(t, host),
			dialled: "192.0.2.10", configured: "192.0.2.10", want: refuseHostName},
		{name: "a system authority's certificate for the host redirected to", server: system.Issue(t, "node-1.example.com"),
			dialled: "node-1.example.com", want: accept},
		{name: "a system authority's certificate for the host configured, redirected to another", server: system.Issue(t, host),
			dialled: "node-1.example.com", want: refuseHostName},
		{name: "our authority's expired certificate for the host dialled", roots: ours.Pool(), server: ours.IssueExpired(t, host), want: refuseExpiredCert},
		{name: "our authority's not-yet-valid certificate for the host dialled", roots: ours.Pool(), server: ours.IssueNotYetValid(t, host), want: refuseExpiredCert},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &tls.Config{
				ServerName: cmp.Or(tt.dialled, host),
				MinVersion: tls.VersionTLS12,
				// The driver's own verification off, which the check under test replaces.
				InsecureSkipVerify: true,
				VerifyConnection:   data.VerifyCA(tt.roots, cmp.Or(tt.configured, host)),
			}

			err := tlstest.Handshake(t, client, tt.server)

			switch tt.want {
			case accept:
				require.NoError(t, err)
			case refuseUnknownAuthority:
				var unknown x509.UnknownAuthorityError
				require.ErrorAs(t, err, &unknown,
					"the refusal is the certificate's own, not some other failure: %v", err)
			case refuseInvalidCert:
				var invalid x509.CertificateInvalidError
				require.ErrorAs(t, err, &invalid,
					"the refusal is the certificate's own, not some other failure: %v", err)
			case refuseExpiredCert:
				var invalid x509.CertificateInvalidError
				require.ErrorAs(t, err, &invalid,
					"the refusal is the certificate's own invalid-certificate error, not some other failure: %v", err)
				assert.Equal(t, x509.Expired, invalid.Reason)
			case refuseHostName:
				var hostname x509.HostnameError
				require.ErrorAs(t, err, &hostname,
					"the refusal is the certificate's host name, not some other failure: %v", err)
			}
		})
	}
}

// TestVerifyCA_RefusesAServerPresentingNothing: a handshake that somehow reaches the check
// with no certificate is refused rather than passed.
func TestVerifyCA_RefusesAServerPresentingNothing(t *testing.T) {
	err := data.VerifyCA(tlstest.NewAuthority(t, "ours").Pool(), "db.example.com")(tls.ConnectionState{})
	require.Error(t, err)
}

// TestTLSMode pins the five database TLS modes (#502): their exact spelling and ordering, which
// ones verify the server's certificate, and the zero value defaulting to prefer.
func TestTLSMode(t *testing.T) {
	assert.Equal(t, []data.TLSMode{
		data.TLSDisable,
		data.TLSPrefer,
		data.TLSRequire,
		data.TLSVerifyCA,
		data.TLSVerifyFull,
	}, data.TLSModes())

	for _, tc := range []struct {
		mode     data.TLSMode
		known    bool
		checksCA bool
		orPrefer data.TLSMode
	}{
		{data.TLSDisable, true, false, data.TLSDisable},
		{data.TLSPrefer, true, false, data.TLSPrefer},
		{data.TLSRequire, true, false, data.TLSRequire},
		{data.TLSVerifyCA, true, true, data.TLSVerifyCA},
		{data.TLSVerifyFull, true, true, data.TLSVerifyFull},
		{"", false, false, data.TLSPrefer},
		{"PREFER", false, false, "PREFER"},
		{"VERIFY_IDENTITY", false, false, "VERIFY_IDENTITY"},
		{"unknown", false, false, "unknown"},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			assert.Equal(t, tc.known, tc.mode.Known())
			assert.Equal(t, tc.checksCA, tc.mode.ChecksCertificate())
			assert.Equal(t, tc.orPrefer, tc.mode.OrPrefer())
		})
	}
}
