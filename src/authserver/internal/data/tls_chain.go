package data

import (
	"crypto/tls"
	"crypto/x509"

	"github.com/leodip/goiabada/core/errs"
)

// VerifyCA is TLSVerifyCA's check for a driver that has none of its own: the server's certificate
// chain must lead to roots, the CA file's authorities, or to the system's roots when roots is nil.
//
// With a CA file the host name is not checked, which is what makes verify-ca reach a server dialled
// by an IP address or a pooler's name its certificate does not carry (#502 decision 2). With the
// system's roots it is, as pgx's own verify-ca checks it: anyone can get a certificate from a
// publicly trusted authority for a host they control, so the chain alone would accept any server.
//
// The name checked is the one the handshake asked for, so that a driver following a server's
// redirect, as go-mssqldb does, has the host it was sent to checked. A handshake asks for no IP
// address, and then host is checked, the one the configuration names.
//
// It is installed as the TLS configuration's VerifyConnection beside InsecureSkipVerify, which turns
// off the library's own check; VerifyConnection runs on every handshake, a resumed one too.
func VerifyCA(roots *x509.CertPool, host string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errs.New("the database server presented no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, cert := range cs.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		// KeyUsages left empty means a server certificate.
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
		if err != nil {
			return errs.Wrap(err, "unable to verify the database server's certificate chain")
		}
		if roots != nil {
			return nil
		}
		name := cs.ServerName
		if name == "" {
			name = host
		}
		if err := cs.PeerCertificates[0].VerifyHostname(name); err != nil {
			return errs.Wrap(err, "unable to verify the database server's host name, which verify-ca checks when no CA file is set")
		}
		return nil
	}
}
