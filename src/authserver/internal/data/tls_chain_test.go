package data_test

import (
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/tlstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerifyChainOnly_ChecksTheChainAndNotTheHost holds verify-ca's check, for the drivers that
// have none of their own, to #502 decision 2: the server's certificate chain must lead to the roots
// and be valid now, and the host name is not checked. Each case is a real handshake against a chain
// made in the test, with the driver's own verification off, as the check is installed.
func TestVerifyChainOnly_ChecksTheChainAndNotTheHost(t *testing.T) {
	const host = "db.example.com"
	ours := tlstest.NewAuthority(t, "ours")
	theirs := tlstest.NewAuthority(t, "theirs")
	oursIntermediate := ours.Intermediate(t, "ours, intermediate")

	const (
		accept = iota
		refuseUnknownAuthority
		refuseInvalidCert
		refuseExpiredCert
	)
	tests := []struct {
		name   string
		roots  *x509.CertPool
		server tls.Certificate
		want   int
	}{
		{"our authority's certificate for the host dialled", ours.Pool(), ours.Issue(t, host), accept},
		{"our authority's certificate for another host", ours.Pool(), ours.Issue(t, "other.example.com"), accept},
		{"our authority's certificate for an IP address", ours.Pool(), ours.Issue(t, "192.0.2.10"), accept},
		{"our intermediate's certificate, the intermediate presented", ours.Pool(), oursIntermediate.Issue(t, host), accept},
		{"another authority's certificate for the host dialled", ours.Pool(), theirs.Issue(t, host), refuseUnknownAuthority},
		{"our authority's client certificate", ours.Pool(), ours.IssueClient(t, host), refuseInvalidCert},
		{"our authority's certificate, with the system's roots", nil, ours.Issue(t, host), refuseUnknownAuthority},
		{"our authority's expired certificate for the host dialled", ours.Pool(), ours.IssueExpired(t, host), refuseExpiredCert},
		{"our authority's not-yet-valid certificate for the host dialled", ours.Pool(), ours.IssueNotYetValid(t, host), refuseExpiredCert},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
				// The driver's own verification off, which the check under test replaces.
				InsecureSkipVerify: true,
				VerifyConnection:   data.VerifyChainOnly(tt.roots),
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
			}
		})
	}
}

// TestVerifyChainOnly_RefusesAServerPresentingNothing: a handshake that somehow reaches the check
// with no certificate is refused rather than passed.
func TestVerifyChainOnly_RefusesAServerPresentingNothing(t *testing.T) {
	err := data.VerifyChainOnly(tlstest.NewAuthority(t, "ours").Pool())(tls.ConnectionState{})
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
