package main

import (
	"strings"
	"testing"
)

const internalTransportPrompt = "Internal transport (https or mtls) [https]: "

func TestGeneratedFiles_InternalTransport(t *testing.T) {
	checked := 0
	for _, testCase := range goldenCases() {
		t.Run(testCase.name, func(t *testing.T) {
			lines := strings.Split(descriptionOf(testCase.config()), "\n")
			if testCase.deployment == deploymentNative {
				checkNativeInternalURL(t, lines, testCase.config())
				return
			}
			url, comment := "https://goiabada-authserver:9443", "verifies the auth server's certificate"
			if testCase.deployment == deploymentLocal {
				url, comment = "http://goiabada-authserver:9090", "Plain HTTP:"
			}
			found := 0
			for i, line := range lines {
				if !strings.Contains(line, "GOIABADA_AUTHSERVER_INTERNALBASEURL") {
					continue
				}
				found++
				if !strings.Contains(line, url) {
					t.Errorf("line %d sets the internal URL as %q, which the comment does not describe", i+1, line)
				}
				if i == 0 || !strings.Contains(lines[i-1], comment) {
					t.Errorf("line %d, %q, lacks the transport comment", i+1, strings.TrimSpace(line))
				}
			}
			// Both services of a Compose file, both ConfigMaps of a manifest.
			if found != 2 {
				t.Errorf("found the internal URL %d times, want 2", found)
			}
		})
		checked++
	}
	if checked == 0 {
		t.Fatal("no golden case, so this checked nothing")
	}
}

// checkNativeInternalURL holds an env file's one GOIABADA_AUTHSERVER_INTERNALBASEURL to the address the
// admin console can reach before the reverse proxy exists: the loopback listener with a local proxy,
// since the admin console waits for the auth server before it listens, and the public URL without
// one, where the auth server serves HTTPS itself. Each sits under the line saying which.
func checkNativeInternalURL(t *testing.T, lines []string, config *Config) {
	t.Helper()
	want, above := `GOIABADA_AUTHSERVER_INTERNALBASEURL="http://127.0.0.1:9090"`, "plain HTTP that never leaves"
	if !config.LocalProxy {
		want = "GOIABADA_AUTHSERVER_INTERNALBASEURL=" + envQuote(config.AuthServerURL)
		if isHTTPSURL(config.AuthServerURL) {
			above = "until the auth server serves HTTPS there."
		} else {
			above = "until the auth server answers there."
		}
	}
	found := 0
	for i, line := range lines {
		if strings.TrimSpace(line) == "# Plain HTTP: the admin console's secret and tokens cross this hop unencrypted, so it assumes a network you trust." {
			t.Errorf("line %d: the env file carries the Compose file's plain HTTP line", i+1)
		}
		if !strings.HasPrefix(line, "GOIABADA_AUTHSERVER_INTERNALBASEURL=") {
			continue
		}
		found++
		if line != want {
			t.Errorf("line %d sets %q, want %q", i+1, line, want)
		}
		if i < 2 || !strings.Contains(lines[i-2]+lines[i-1], above) {
			t.Errorf("line %d is not under the line saying %q", i+1, above)
		}
	}
	if found != 1 {
		t.Errorf("found the internal URL %d times, want 1", found)
	}
}

func TestNativeEnvFile_InternalURLCommentMatchesScheme(t *testing.T) {
	for _, tc := range []struct {
		name string
		url  string
	}{
		{"https", "https://auth.example.com"},
		{"http", "http://localhost:9090"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nativeDirectConfig(tc.url, "http://localhost:9091")
			desc, _ := generatedConfiguration(cfg)
			checkNativeInternalURL(t, strings.Split(desc.content, "\n"), cfg)
		})
	}
}

func TestWizardDefaultsToVerifiedInternalHTTPS(t *testing.T) {
	for _, kind := range []deploymentType{deploymentProduction, deploymentKubernetes} {
		d := deployments[kind]
		t.Run(d.name, func(t *testing.T) {
			w, _, _, _ := testWizard(t, &CLIFlags{}, interactiveScript(d, testEngine("postgres")))
			if err := w.setup(); err != nil {
				t.Fatal(err)
			}
			desc := readFile(t, w.paths.description)
			if strings.Contains(desc, "9090") || strings.Contains(desc, "9091") || !strings.Contains(desc, "https://goiabada-authserver:9443") {
				t.Fatal("unexpected internal ports or console URL")
			}
			if kind == deploymentProduction {
				for _, want := range []string{
					"127.0.0.1:9443:9443", "127.0.0.1:9444:9444",
					"GOIABADA_AUTHSERVER_LISTEN_HOST_HTTP=\"", "GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTP=\"",
					"./internal-tls/ca.crt:/etc/goiabada/internal-ca/ca.crt:ro",
				} {
					if !strings.Contains(desc, want) {
						t.Errorf("missing %s", want)
					}
				}
			}
		})
	}
}

func TestGatewayVerifiesBothServices(t *testing.T) {
	for _, mode := range []routing{routingEnvoyGateway, routingGateway, routingExistingGateway, routingIngress, routingNone} {
		config := kubernetesConfig()
		config.Routing = mode
		docs := kubernetesDocuments(t, config)
		policies := docs["BackendTLSPolicy"]
		if mode == routingIngress || mode == routingNone {
			if len(policies) != 0 {
				t.Errorf("%s emitted Gateway policies", mode)
			}
			continue
		}
		for _, name := range []string{"goiabada-authserver", "goiabada-adminconsole"} {
			policy := policies[name]
			target := only[map[string]any](t, at[[]any](t, policy, "spec", "targetRefs"), "target")
			ca := only[map[string]any](t, at[[]any](t, policy, "spec", "validation", "caCertificateRefs"), "CA")
			if target["kind"] != "Service" || target["name"] != name || target["sectionName"] != "https" ||
				ca["kind"] != "ConfigMap" || ca["name"] != "goiabada-internal-ca" ||
				at[string](t, policy, "spec", "validation", "hostname") != name+".identity.svc" {
				t.Errorf("%s: bad TLS policy for %s: %v", mode, name, policy)
			}
		}
	}
}

func TestInternalMTLSRequiresOperatorEnforcement(t *testing.T) {
	steps := withAnswers(t, deploymentKubernetes, map[string]string{
		internalTransportPrompt: "mtls",
		networkPolicyPrompt:     "y",
	})
	for i, step := range steps {
		if step.prompt == meshPortsPrompt {
			steps[i].answer = "15008"
		}
	}
	w, _, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatal(err)
	}
	desc := readFile(t, w.paths.description)
	if !strings.Contains(out.String(), "Block direct HTTP access") || !strings.Contains(desc, "strict operator-managed mutual TLS") {
		t.Error("missing warning that the operator must enforce mTLS")
	}
	if strings.Contains(desc, "internal-tls") || strings.Contains(desc, "BackendTLSPolicy") {
		t.Error("the mesh owns TLS in this mode")
	}
	for _, port := range []string{"9090", "9091", "15008"} {
		if !strings.Contains(desc, "port: "+port) {
			t.Errorf("missing port %s", port)
		}
	}
}

// Both strict operator-managed mTLS and pre-HTTPS answers keep HTTP at the
// application listeners. Neither should require the wizard's internal PKI.
func checkHTTPBackends(t *testing.T, w *wizard, desc string) {
	t.Helper()
	for _, unexpected := range []string{"internal-tls", "internal-ca", "INTERNAL_CA_FILE"} {
		if strings.Contains(desc, unexpected) {
			t.Errorf("%s output contains %q", w.config.InternalTransport, unexpected)
		}
	}
	listeners := map[string]string{
		"goiabada-authserver":   "GOIABADA_AUTHSERVER_LISTEN_HOST_HTTP",
		"goiabada-adminconsole": "GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTP",
	}
	if w.config.Deployment.kind == deploymentProduction {
		doc := yamlDocuments(t, desc)[0]
		for service, want := range map[string]string{
			"goiabada-authserver":   "127.0.0.1:9090:9090",
			"goiabada-adminconsole": "127.0.0.1:9091:9091",
		} {
			ports := at[[]any](t, doc, "services", service, "ports")
			if got := only[string](t, ports, "published port"); got != want {
				t.Errorf("%s publishes %s, want %s", service, got, want)
			}
			env := composeEnvironmentOf(t, doc, service)
			if env[listeners[service]] != "0.0.0.0" {
				t.Errorf("%s HTTP listener disabled", service)
			}
		}
		return
	}

	docs := writtenDocuments(t, w)
	for name, port := range map[string]int{"goiabada-authserver": 9090, "goiabada-adminconsole": 9091} {
		data := at[map[string]any](t, docs["ConfigMap"][name+"-config"], "data")
		if data[listeners[name]] == "" {
			t.Errorf("%s HTTP listener disabled", name)
		}
		ports := at[[]any](t, docs["Service"][name], "spec", "ports")
		p := only[map[string]any](t, ports, "service port")
		if p["appProtocol"] != "http" || p["port"] != port || p["targetPort"] != port {
			t.Errorf("%s should use HTTP on %d, got %v", name, port, p)
		}
		containers := at[[]any](t, docs["Deployment"][name], "spec", "template", "spec", "containers")
		container := only[map[string]any](t, containers, "container")
		for _, probe := range []string{"startupProbe", "readinessProbe", "livenessProbe"} {
			get := at[map[string]any](t, container, probe, "httpGet")
			if get["port"] != port || (get["scheme"] != nil && get["scheme"] != "HTTP") {
				t.Errorf("%s %s should use HTTP on %d, got %v", name, probe, port, get)
			}
		}
	}
}

func TestInternalTransportCompletion(t *testing.T) {
	for _, mode := range []string{"https", "mtls", "legacy-http"} {
		for _, route := range []routing{routingIngress, routingGateway} {
			t.Run(mode+"/"+string(route), func(t *testing.T) {
				c := kubernetesConfig()
				c.InternalTransport, c.Routing, c.TLS = mode, route, tlsExternal
				c.GatewayClass = "eg"
				for _, keep := range []bool{false, true} {
					c.KeepSecrets = keep
					var buf strings.Builder
					printCompletionMessage(&console{w: &buf}, c, c.Deployment.defaultPaths())
					msg := buf.String()
					if !strings.Contains(msg, "external TLS terminator to the routing layer with authenticated encryption") {
						t.Errorf("keep=%v: missing external TLS warning", keep)
					}
					if strings.Contains(msg, "BackendTLSPolicy") != (route == routingGateway && mode == "https") {
						t.Errorf("keep=%v: wrong Gateway verification guidance", keep)
					}
					if route == routingIngress && mode == "https" {
						warning := strings.Index(msg, "Configure Ingress to verify both HTTPS backends")
						apply := strings.Index(msg, "kubectl apply -f goiabada-k8s.yaml")
						if warning < 0 || warning >= apply || !strings.Contains(msg, "kubectl apply -k .") {
							t.Errorf("keep=%v: missing Ingress verification steps before deployment", keep)
						}
					}
				}
			})
		}
	}
}
