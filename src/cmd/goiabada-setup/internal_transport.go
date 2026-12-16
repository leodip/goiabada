package main

import (
	"fmt"

	"github.com/leodip/goiabada/core/errs"
)

const (
	transportHTTPS  = "https"
	transportMTLS   = "mtls"
	transportLegacy = "legacy-http"
	internalTLSDir  = "/etc/goiabada/internal-tls"
	internalCAFile  = "/etc/goiabada/internal-ca/ca.crt"
)

func (d *deployment) usesInternalTransport() bool {
	return d.kind == deploymentProduction || d.kind == deploymentKubernetes
}

// Old answers predate this choice. Preserve the generated HTTP endpoints, including
// any TLS overrides layered over them, until the operator explicitly switches.
func (w *wizard) configureInternalTransport() error {
	mode := w.flags.InternalTransport
	if w.interactive && mode == "" {
		w.out.println("Use HTTPS from the console to the auth server and from the proxy to both servers.")
		w.out.println("Choose mtls only if you enforce mutual TLS on all three connections from startup.")
		choices := []string{transportHTTPS, transportMTLS}
		prompt := "Internal transport (https or mtls)"
		defaultMode := transportHTTPS
		if w.config.KeepSecrets {
			w.out.println("Enter the existing mode, or legacy-http to keep the old HTTP listeners.")
			choices = append(choices, transportLegacy)
			prompt = "Internal transport (https, mtls or legacy-http)"
			defaultMode = ""
		}
		answer, err := w.choiceOffering(prompt, choices, defaultMode)
		if err != nil {
			return err
		}
		mode = answer
	}
	if mode == "" {
		switch {
		case w.flags.Answers != "":
			mode = transportLegacy
		case w.config.KeepSecrets:
			return errs.New("use --answers or specify --internal-transport when keeping secrets so the wizard can preserve the deployment's transport")
		default:
			mode = transportHTTPS
		}
	}
	switch mode {
	case transportHTTPS:
		w.out.info("Internal HTTPS requires a certificate and key for each server and a trusted CA bundle.")
	case transportMTLS:
		w.out.warning("Enforce strict mutual TLS between the console and auth server and from the proxy to both servers before startup. Block direct HTTP access.")
	case transportLegacy:
		if w.flags.Answers == "" && !w.config.KeepSecrets {
			return errs.New("--internal-transport=legacy-http is only for regenerating an existing deployment with --answers or --keep-secrets")
		}
		w.out.warning("Legacy HTTP carries credentials and tokens in cleartext unless you secure all three connections separately. Migrate with --internal-transport=https.")
	default:
		return errs.New("--internal-transport must be https, mtls or legacy-http")
	}
	w.config.InternalTransport = mode
	return nil
}

type backend struct {
	protocol string
	port     int
}

func (c *Config) authBackend() backend {
	if c.InternalTransport == transportHTTPS {
		return backend{"https", 9443}
	}
	return backend{"http", 9090}
}

func (c *Config) adminBackend() backend {
	if c.InternalTransport == transportHTTPS {
		return backend{"https", 9444}
	}
	return backend{"http", 9091}
}

func (c *Config) internalURL() string {
	b := c.authBackend()
	return fmt.Sprintf("%s://goiabada-authserver:%d", b.protocol, b.port)
}

func (c *Config) internalComment() string {
	switch c.InternalTransport {
	case transportHTTPS:
		return "# The console verifies the auth server's certificate before sending credentials and tokens."
	case transportMTLS:
		return "# Requires strict operator-managed mutual TLS on every hop. Block all direct HTTP access."
	case transportLegacy:
		return "# Legacy HTTP exposes credentials and tokens unless you protect these connections separately."
	default:
		return "# Plain HTTP: the admin console's secret and tokens cross this hop unencrypted, so it assumes a network you trust."
	}
}

// Both formats mount the same files. An empty HTTP host disables the listener.
// Leaving it unset would serve application requests when proxy trust is enabled.
func (b backend) writeHTTPS(server string, write func(string, string)) {
	prefix := "GOIABADA_" + server + "_"
	write(prefix+"LISTEN_HOST_HTTP", "")
	write(prefix+"LISTEN_HOST_HTTPS", "0.0.0.0")
	write(prefix+"LISTEN_PORT_HTTPS", fmt.Sprint(b.port))
	write(prefix+"CERTFILE", internalTLSDir+"/tls.crt")
	write(prefix+"KEYFILE", internalTLSDir+"/tls.key")
	if server == "ADMINCONSOLE" {
		write(prefix+"INTERNAL_CA_FILE", internalCAFile)
	}
}
