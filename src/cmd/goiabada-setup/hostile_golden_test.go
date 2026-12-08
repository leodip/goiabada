package main

import (
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// hostileCase is the hostile golden case that has name.
func hostileCase(t *testing.T, name string) goldenCase {
	t.Helper()
	for _, c := range hostileCases {
		if c.name == name {
			return c
		}
	}
	t.Fatalf("no hostile case is named %s", name)
	return goldenCase{}
}

// yamlDocuments decodes every document of a YAML stream as yaml.v3 reads it.
func yamlDocuments(t *testing.T, content string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	decoder := yaml.NewDecoder(strings.NewReader(content))
	for {
		var doc map[string]any
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs
		}
		if err != nil {
			t.Fatalf("yaml.v3 refuses the file: %v\n%s", err, content)
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
}

// at walks a decoded YAML document by keys, failing the test where a key is missing.
func at[T any](t *testing.T, node any, keys ...string) T {
	t.Helper()
	for _, key := range keys {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("%v is not a mapping at %q", node, key)
		}
		if node, ok = m[key]; !ok {
			t.Fatalf("no %q in %v", key, slices.Sorted(maps.Keys(m)))
		}
	}
	value, ok := node.(T)
	if !ok {
		t.Fatalf("%v at %v is %T", node, keys, node)
	}
	return value
}

// everyString calls visit on every string scalar of a decoded document, keys included.
func everyString(node any, visit func(string)) {
	switch n := node.(type) {
	case string:
		visit(n)
	case map[string]any:
		for key, value := range n {
			visit(key)
			everyString(value, visit)
		}
	case []any:
		for _, value := range n {
			everyString(value, visit)
		}
	}
}

// composeListEnvironment reads a service's list-form environment the way Compose does: YAML, then
// the interpolation rule, then the split at the first `=`.
func composeListEnvironment(t *testing.T, service map[string]any) map[string]string {
	t.Helper()
	env := map[string]string{}
	for _, entry := range at[[]any](t, service, "environment") {
		line, ok := entry.(string)
		if !ok {
			t.Fatalf("environment entry %v is %T, want a string", entry, entry)
		}
		interpolated, ok := composeInterpolate(line)
		if !ok {
			t.Fatalf("environment entry %q holds a variable reference", line)
		}
		name, value, _ := strings.Cut(interpolated, "=")
		env[name] = value
	}
	return env
}

// The Compose file and its override of hostile answers are read back by YAML, the interpolation
// rule and Compose's merge with every answer exactly as given, and no string anywhere in either
// holds a `$` Compose would substitute.
func TestHostileGolden_ComposeReadsBackEveryAnswer(t *testing.T) {
	config := hostileCase(t, "hostile-compose").config()
	description, secrets := generatedConfiguration(config)
	var files []map[string]any
	for _, file := range []generatedFile{description, secrets} {
		docs := yamlDocuments(t, file.content)
		if len(docs) != 1 {
			t.Fatalf("%s has %d documents, want 1", file.name, len(docs))
		}
		everyString(docs[0], func(s string) {
			if _, ok := composeInterpolate(s); !ok {
				t.Errorf("%q holds a variable reference Compose would substitute", s)
			}
		})
		files = append(files, docs[0])
	}
	base, override := files[0], files[1]

	services := at[map[string]any](t, base, "services")
	auth := composeMergedEnvironment(t, base, override, "goiabada-authserver")
	for name, want := range map[string]string{
		"GOIABADA_ADMIN_EMAIL":          config.AdminEmail,
		"GOIABADA_ADMIN_PASSWORD":       config.AdminPassword,
		"GOIABADA_AUTHSERVER_BASEURL":   config.AuthServerURL,
		"GOIABADA_ADMINCONSOLE_BASEURL": config.AdminConsoleURL,
		"GOIABADA_DB_PASSWORD":          config.DBPassword,
	} {
		if auth[name] != want {
			t.Errorf("auth server %s reads back as %q, want %q", name, auth[name], want)
		}
	}
	admin := composeMergedEnvironment(t, base, override, "goiabada-adminconsole")
	for name, want := range map[string]string{
		"GOIABADA_AUTHSERVER_BASEURL":   config.AuthServerURL,
		"GOIABADA_ADMINCONSOLE_BASEURL": config.AdminConsoleURL,
	} {
		if admin[name] != want {
			t.Errorf("admin console %s reads back as %q, want %q", name, admin[name], want)
		}
	}

	db := at[map[string]any](t, services, config.Engine.composeService)
	if got := composeMergedEnvironment(t, base, override, config.Engine.composeService)["MSSQL_SA_PASSWORD"]; got != config.DBPassword {
		t.Errorf("MSSQL_SA_PASSWORD reads back as %q, want %q", got, config.DBPassword)
	}
	test := at[[]any](t, db, "healthcheck", "test")
	if len(test) != 2 || test[0] != "CMD-SHELL" {
		t.Fatalf("healthcheck test is %q, want CMD-SHELL and a command", test)
	}
	command, _ := composeInterpolate(test[1].(string))
	if command != config.Engine.healthcheck {
		t.Errorf("the container's shell is handed %q, want %q", command, config.Engine.healthcheck)
	}
}

// The Kubernetes manifests of hostile answers are read back by YAML with every answer exactly as
// given, the passwords through the Secret's base64.
func TestHostileGolden_KubernetesReadsBackEveryAnswer(t *testing.T) {
	config := hostileCase(t, "hostile-kubernetes").config()
	description, secrets := generatedConfiguration(config)
	docs := append(yamlDocuments(t, description.content), yamlDocuments(t, secrets.content)...)

	// The ConfigMaps and Secrets, by kind/name.
	documents := map[string]map[string]any{}
	for _, doc := range docs {
		kind := at[string](t, doc, "kind")
		if kind == "Namespace" {
			if name := at[string](t, doc, "metadata", "name"); name != config.K8sNamespace {
				t.Errorf("the namespace is %q, want %q", name, config.K8sNamespace)
			}
		} else if namespace := at[string](t, doc, "metadata", "namespace"); namespace != config.K8sNamespace {
			t.Errorf("%s is in namespace %q, want %q", kind, namespace, config.K8sNamespace)
		}
		if kind == "ConfigMap" || kind == "Secret" {
			documents[kind+"/"+at[string](t, doc, "metadata", "name")] = doc
		}
	}

	for configMap, wants := range map[string]map[string]string{
		"goiabada-authserver-config": {
			"GOIABADA_ADMIN_EMAIL":          config.AdminEmail,
			"GOIABADA_AUTHSERVER_BASEURL":   config.AuthServerURL,
			"GOIABADA_ADMINCONSOLE_BASEURL": config.AdminConsoleURL,
			"GOIABADA_DB_HOST":              config.DBHost,
			"GOIABADA_DB_PORT":              config.DBPort,
			"GOIABADA_DB_NAME":              config.DBName,
			"GOIABADA_DB_USERNAME":          config.DBUsername,
		},
		"goiabada-adminconsole-config": {
			"GOIABADA_AUTHSERVER_BASEURL":   config.AuthServerURL,
			"GOIABADA_ADMINCONSOLE_BASEURL": config.AdminConsoleURL,
		},
	} {
		data := at[map[string]any](t, documents["ConfigMap/"+configMap], "data")
		for name, want := range wants {
			if got := at[string](t, data, name); got != want {
				t.Errorf("ConfigMap %s's %s reads back as %q, want %q", configMap, name, got, want)
			}
		}
	}

	secret := at[map[string]any](t, documents["Secret/goiabada-secrets"], "data")
	for name, want := range map[string]string{
		"admin-password": config.AdminPassword,
		"db-password":    config.DBPassword,
	} {
		decoded, err := base64.StdEncoding.DecodeString(at[string](t, secret, name))
		if err != nil || string(decoded) != want {
			t.Errorf("Secret %s decodes to %q (%v), want %q", name, decoded, err, want)
		}
	}
}

// yamlDocumentNodes decodes every non-empty document of a YAML stream into its yaml.Node tree,
// preserving scalar quoting styles that map[string]any decoding drops.
func yamlDocumentNodes(t *testing.T, content string) []*yaml.Node {
	t.Helper()
	var nodes []*yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(content))
	for {
		var doc yaml.Node
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nodes
		}
		if err != nil {
			t.Fatalf("yaml.v3 refuses the file: %v\n%s", err, content)
		}
		if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 && doc.Content[0].Kind != 0 {
			nodes = append(nodes, &doc)
		}
	}
}

// yamlNodeAt walks a yaml.Node by mapping keys (string) and sequence indices (int).
func yamlNodeAt(t *testing.T, node *yaml.Node, path ...any) *yaml.Node {
	t.Helper()
	cur := node
	if cur.Kind == yaml.DocumentNode && len(cur.Content) > 0 {
		cur = cur.Content[0]
	}
	for _, step := range path {
		switch key := step.(type) {
		case string:
			if cur.Kind != yaml.MappingNode {
				t.Fatalf("node at %v is kind %v, want mapping for key %q", path, cur.Kind, key)
			}
			var found *yaml.Node
			for i := 0; i+1 < len(cur.Content); i += 2 {
				if cur.Content[i].Value == key {
					found = cur.Content[i+1]
					break
				}
			}
			if found == nil {
				t.Fatalf("no key %q at %v", key, path)
			}
			cur = found
		case int:
			if cur.Kind != yaml.SequenceNode {
				t.Fatalf("node at %v is kind %v, want sequence for index %d", path, cur.Kind, key)
			}
			if key < 0 || key >= len(cur.Content) {
				t.Fatalf("index %d out of range (len %d) at %v", key, len(cur.Content), path)
			}
			cur = cur.Content[key]
		default:
			t.Fatalf("unsupported path step %T (%v)", step, step)
		}
	}
	return cur
}

// assertQuotedYAMLString asserts that the scalar at path is written quoted and decodes as the
// string want, so YAML 1.1 parsers (such as Kubernetes's) read yes/no and YAML 1.2 parsers read
// 123/1e3/true/null as strings rather than booleans, numbers or null.
func assertQuotedYAMLString(t *testing.T, node *yaml.Node, want string, path ...any) {
	t.Helper()
	leaf := yamlNodeAt(t, node, path...)
	if leaf.Kind != yaml.ScalarNode {
		t.Fatalf("node at %v is kind %v, want scalar", path, leaf.Kind)
	}
	if leaf.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0 {
		t.Errorf("value at %v (%q, tag %s) is written unquoted", path, leaf.Value, leaf.Tag)
	}
	if leaf.Tag != "!!str" || leaf.Value != want {
		t.Errorf("scalar at %v is tag %s value %q, want !!str %q", path, leaf.Tag, leaf.Value, want)
	}
	var decoded any
	if err := leaf.Decode(&decoded); err != nil {
		t.Fatalf("decoding scalar at %v: %v", path, err)
	}
	if got, ok := decoded.(string); !ok || got != want {
		t.Errorf("scalar at %v decodes as %T(%v), want string(%q)", path, decoded, decoded, want)
	}
}

// yamlDocPair pairs one decoded document with its yaml.Node tree.
type yamlDocPair struct {
	doc  map[string]any
	node *yaml.Node
}

// Names YAML would misread (numbers, scientific notation, booleans, null, and YAML 1.1's yes/no)
// stay strings in every Kubernetes manifest field, every secrets-file object, and the answers file,
// and round-trip through a wizard run from that answers file (#1065 decision 4).
func TestKubernetes_NamesYAMLWouldMisreadReadBackAsStrings(t *testing.T) {
	type checkFunc func(t *testing.T, byKind map[string]map[string]yamlDocPair)

	cases := []struct {
		name        string
		configure   func(c *Config)
		wantAnswers map[string]string
		checkMode   checkFunc
		checkRerun  func(t *testing.T, got *Config)
	}{
		{
			name: "gateway with TLS secrets, pull secret, NetworkPolicies and scraper",
			configure: func(c *Config) {
				c.K8sNamespace = "123"
				c.Routing, c.GatewayClass = routingGateway, "null"
				c.TLS, c.TLSIssuer, c.TLSSecretAuth, c.TLSSecretAdmin = tlsSecrets, "", "123", "1e3"
				c.ImagePullSecret = "true"
				c.NetworkPolicy, c.ProxyNamespace = true, "1e3"
				c.Metrics, c.MetricsNamespace = metricsPodMonitor, "true"
			},
			wantAnswers: map[string]string{
				"namespace":         "123",
				"gateway-class":     "null",
				"auth-tls-secret":   "123",
				"admin-tls-secret":  "1e3",
				"image-pull-secret": "true",
				"proxy-namespace":   "1e3",
				"metrics-namespace": "true",
			},
			checkMode: func(t *testing.T, byKind map[string]map[string]yamlDocPair) {
				gw, ok := byKind["Gateway"]["goiabada"]
				if !ok {
					t.Fatal("no Gateway named goiabada")
				}
				if got := at[string](t, gw.doc, "spec", "gatewayClassName"); got != "null" {
					t.Errorf("gatewayClassName = %q, want %q", got, "null")
				}
				assertQuotedYAMLString(t, gw.node, "null", "spec", "gatewayClassName")

				wantSecrets := map[string]string{authHTTPSListener: "123", adminHTTPSListener: "1e3"}
				seenListeners := 0
				for i, raw := range at[[]any](t, gw.doc, "spec", "listeners") {
					listener := raw.(map[string]any)
					name := at[string](t, listener, "name")
					wantSecret, wantsTLS := wantSecrets[name]
					if !wantsTLS {
						continue
					}
					ref := only[map[string]any](t, at[[]any](t, listener, "tls", "certificateRefs"), name+"'s certificateRefs")
					if got := at[string](t, ref, "name"); got != wantSecret {
						t.Errorf("listener %s certificateRefs[0].name = %q, want %q", name, got, wantSecret)
					}
					assertQuotedYAMLString(t, gw.node, wantSecret, "spec", "listeners", i, "tls", "certificateRefs", 0, "name")
					seenListeners++
				}
				if seenListeners != len(wantSecrets) {
					t.Errorf("checked %d HTTPS listeners, want %d", seenListeners, len(wantSecrets))
				}

				for _, name := range []string{"goiabada-authserver", "goiabada-adminconsole"} {
					np, ok := byKind["NetworkPolicy"][name]
					if !ok {
						t.Fatalf("no NetworkPolicy named %s", name)
					}
					rules := at[[]any](t, np.doc, "spec", "ingress")
					if len(rules) != 2 {
						t.Fatalf("NetworkPolicy %s has %d ingress rules, want 2", name, len(rules))
					}
					proxyFrom := at[[]any](t, rules[0], "from")[0]
					if got := at[string](t, proxyFrom, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"); got != "1e3" {
						t.Errorf("NetworkPolicy %s proxy namespaceSelector = %q, want %q", name, got, "1e3")
					}
					assertQuotedYAMLString(t, np.node, "1e3", "spec", "ingress", 0, "from", 0, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")

					scraperFrom := only[map[string]any](t, at[[]any](t, rules[1], "from"), name+"'s scraper from")
					if got := at[string](t, scraperFrom, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"); got != "true" {
						t.Errorf("NetworkPolicy %s scraper namespaceSelector = %q, want %q", name, got, "true")
					}
					assertQuotedYAMLString(t, np.node, "true", "spec", "ingress", 1, "from", 0, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")
				}
			},
			checkRerun: func(t *testing.T, got *Config) {
				for field, pair := range map[string][2]string{
					"K8sNamespace":     {got.K8sNamespace, "123"},
					"GatewayClass":     {got.GatewayClass, "null"},
					"TLSSecretAuth":    {got.TLSSecretAuth, "123"},
					"TLSSecretAdmin":   {got.TLSSecretAdmin, "1e3"},
					"ImagePullSecret":  {got.ImagePullSecret, "true"},
					"ProxyNamespace":   {got.ProxyNamespace, "1e3"},
					"MetricsNamespace": {got.MetricsNamespace, "true"},
				} {
					if pair[0] != pair[1] {
						t.Errorf("rerun %s = %q, want %q", field, pair[0], pair[1])
					}
				}
			},
		},
		{
			name: "existing gateway",
			configure: func(c *Config) {
				c.K8sNamespace = "yes"
				c.Routing, c.GatewayName, c.GatewayNamespace, c.AuthListener, c.AdminListener = routingExistingGateway, "123", "1e3", "true", "null"
			},
			wantAnswers: map[string]string{
				"namespace":         "yes",
				"gateway-name":      "123",
				"gateway-namespace": "1e3",
				"auth-listener":     "true",
				"admin-listener":    "null",
			},
			checkMode: func(t *testing.T, byKind map[string]map[string]yamlDocPair) {
				for routeName, wantListener := range map[string]string{
					"goiabada-authserver":   "true",
					"goiabada-adminconsole": "null",
				} {
					route, ok := byKind["HTTPRoute"][routeName]
					if !ok {
						t.Fatalf("no HTTPRoute named %s", routeName)
					}
					parent := only[map[string]any](t, at[[]any](t, route.doc, "spec", "parentRefs"), routeName+"'s parentRefs")
					if got := at[string](t, parent, "name"); got != "123" {
						t.Errorf("HTTPRoute %s parentRefs[0].name = %q, want %q", routeName, got, "123")
					}
					assertQuotedYAMLString(t, route.node, "123", "spec", "parentRefs", 0, "name")

					if got := at[string](t, parent, "namespace"); got != "1e3" {
						t.Errorf("HTTPRoute %s parentRefs[0].namespace = %q, want %q", routeName, got, "1e3")
					}
					assertQuotedYAMLString(t, route.node, "1e3", "spec", "parentRefs", 0, "namespace")

					if got := at[string](t, parent, "sectionName"); got != wantListener {
						t.Errorf("HTTPRoute %s parentRefs[0].sectionName = %q, want %q", routeName, got, wantListener)
					}
					assertQuotedYAMLString(t, route.node, wantListener, "spec", "parentRefs", 0, "sectionName")
				}
			},
			checkRerun: func(t *testing.T, got *Config) {
				for field, pair := range map[string][2]string{
					"K8sNamespace":     {got.K8sNamespace, "yes"},
					"GatewayName":      {got.GatewayName, "123"},
					"GatewayNamespace": {got.GatewayNamespace, "1e3"},
					"AuthListener":     {got.AuthListener, "true"},
					"AdminListener":    {got.AdminListener, "null"},
				} {
					if pair[0] != pair[1] {
						t.Errorf("rerun %s = %q, want %q", field, pair[0], pair[1])
					}
				}
			},
		},
		{
			name: "ingresses with class and TLS secrets",
			configure: func(c *Config) {
				c.K8sNamespace = "no"
				c.Routing, c.IngressClass = routingIngress, "123"
				c.TLS, c.TLSIssuer, c.TLSSecretAuth, c.TLSSecretAdmin = tlsSecrets, "", "true", "null"
			},
			wantAnswers: map[string]string{
				"namespace":        "no",
				"ingress-class":    "123",
				"auth-tls-secret":  "true",
				"admin-tls-secret": "null",
			},
			checkMode: func(t *testing.T, byKind map[string]map[string]yamlDocPair) {
				for ingressName, wantSecret := range map[string]string{
					"goiabada-authserver":   "true",
					"goiabada-adminconsole": "null",
				} {
					ing, ok := byKind["Ingress"][ingressName]
					if !ok {
						t.Fatalf("no Ingress named %s", ingressName)
					}
					if got := at[string](t, ing.doc, "spec", "ingressClassName"); got != "123" {
						t.Errorf("Ingress %s ingressClassName = %q, want %q", ingressName, got, "123")
					}
					assertQuotedYAMLString(t, ing.node, "123", "spec", "ingressClassName")

					tls := only[map[string]any](t, at[[]any](t, ing.doc, "spec", "tls"), ingressName+"'s tls")
					if got := at[string](t, tls, "secretName"); got != wantSecret {
						t.Errorf("Ingress %s tls[0].secretName = %q, want %q", ingressName, got, wantSecret)
					}
					assertQuotedYAMLString(t, ing.node, wantSecret, "spec", "tls", 0, "secretName")
				}
			},
			checkRerun: func(t *testing.T, got *Config) {
				for field, pair := range map[string][2]string{
					"K8sNamespace":   {got.K8sNamespace, "no"},
					"IngressClass":   {got.IngressClass, "123"},
					"TLSSecretAuth":  {got.TLSSecretAuth, "true"},
					"TLSSecretAdmin": {got.TLSSecretAdmin, "null"},
				} {
					if pair[0] != pair[1] {
						t.Errorf("rerun %s = %q, want %q", field, pair[0], pair[1])
					}
				}
			},
		},
		{
			name: "ingresses with class and issuer",
			configure: func(c *Config) {
				c.K8sNamespace = "null"
				c.Routing, c.IngressClass = routingIngress, "yes"
				c.TLS, c.TLSIssuer = tlsClusterIssuer, "1e3"
			},
			wantAnswers: map[string]string{
				"namespace":     "null",
				"ingress-class": "yes",
				"tls-issuer":    "1e3",
			},
			checkMode: func(t *testing.T, byKind map[string]map[string]yamlDocPair) {
				for _, ingressName := range []string{"goiabada-authserver", "goiabada-adminconsole"} {
					ing, ok := byKind["Ingress"][ingressName]
					if !ok {
						t.Fatalf("no Ingress named %s", ingressName)
					}
					if got := at[string](t, ing.doc, "spec", "ingressClassName"); got != "yes" {
						t.Errorf("Ingress %s ingressClassName = %q, want %q", ingressName, got, "yes")
					}
					assertQuotedYAMLString(t, ing.node, "yes", "spec", "ingressClassName")

					if got := at[string](t, ing.doc, "metadata", "annotations", "cert-manager.io/cluster-issuer"); got != "1e3" {
						t.Errorf("Ingress %s issuer annotation = %q, want %q", ingressName, got, "1e3")
					}
					assertQuotedYAMLString(t, ing.node, "1e3", "metadata", "annotations", "cert-manager.io/cluster-issuer")
				}
			},
			checkRerun: func(t *testing.T, got *Config) {
				for field, pair := range map[string][2]string{
					"K8sNamespace": {got.K8sNamespace, "null"},
					"IngressClass": {got.IngressClass, "yes"},
					"TLSIssuer":    {got.TLSIssuer, "1e3"},
				} {
					if pair[0] != pair[1] {
						t.Errorf("rerun %s = %q, want %q", field, pair[0], pair[1])
					}
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := goldenConfig(deploymentKubernetes, "postgres")
			tc.configure(config)

			description, secrets := generatedConfiguration(config)
			docs := append(yamlDocuments(t, description.content), yamlDocuments(t, secrets.content)...)
			nodes := append(yamlDocumentNodes(t, description.content), yamlDocumentNodes(t, secrets.content)...)
			if len(docs) == 0 || len(docs) != len(nodes) {
				t.Fatalf("decoded %d docs and %d nodes", len(docs), len(nodes))
			}

			byKind := map[string]map[string]yamlDocPair{}
			namespaces, deploymentsSeen := 0, 0
			for i, doc := range docs {
				node := nodes[i]
				kind := at[string](t, doc, "kind")
				name := at[string](t, doc, "metadata", "name")
				if byKind[kind] == nil {
					byKind[kind] = map[string]yamlDocPair{}
				}
				byKind[kind][name] = yamlDocPair{doc: doc, node: node}

				if kind == "Namespace" {
					namespaces++
					if name != config.K8sNamespace {
						t.Errorf("Namespace metadata.name = %q, want %q", name, config.K8sNamespace)
					}
					assertQuotedYAMLString(t, node, config.K8sNamespace, "metadata", "name")
				} else {
					if got := at[string](t, doc, "metadata", "namespace"); got != config.K8sNamespace {
						t.Errorf("%s/%s metadata.namespace = %q, want %q", kind, name, got, config.K8sNamespace)
					}
					assertQuotedYAMLString(t, node, config.K8sNamespace, "metadata", "namespace")
				}

				if got := at[string](t, doc, "metadata", "labels", "app.kubernetes.io/instance"); got != config.K8sNamespace {
					t.Errorf("%s/%s instance label = %q, want %q", kind, name, got, config.K8sNamespace)
				}
				assertQuotedYAMLString(t, node, config.K8sNamespace, "metadata", "labels", "app.kubernetes.io/instance")

				if kind == "Deployment" {
					deploymentsSeen++
					if got := at[string](t, doc, "spec", "template", "metadata", "labels", "app.kubernetes.io/instance"); got != config.K8sNamespace {
						t.Errorf("Deployment %s pod template instance label = %q, want %q", name, got, config.K8sNamespace)
					}
					assertQuotedYAMLString(t, node, config.K8sNamespace, "spec", "template", "metadata", "labels", "app.kubernetes.io/instance")

					if config.ImagePullSecret != "" {
						pullSecret := only[map[string]any](t, at[[]any](t, doc, "spec", "template", "spec", "imagePullSecrets"), name+"'s imagePullSecrets")
						if got := at[string](t, pullSecret, "name"); got != config.ImagePullSecret {
							t.Errorf("Deployment %s imagePullSecrets[0].name = %q, want %q", name, got, config.ImagePullSecret)
						}
						assertQuotedYAMLString(t, node, config.ImagePullSecret, "spec", "template", "spec", "imagePullSecrets", 0, "name")
					}
				}
			}
			if namespaces != 2 {
				t.Errorf("saw %d Namespace objects across manifest and secrets, want 2", namespaces)
			}
			if deploymentsSeen != 2 {
				t.Errorf("saw %d Deployments, want 2", deploymentsSeen)
			}

			tc.checkMode(t, byKind)

			dir := t.TempDir()
			paths := writeDeployment(t, config, dir)
			answersContent := readFile(t, paths.answers)
			answersDocs := yamlDocuments(t, answersContent)
			answersNodes := yamlDocumentNodes(t, answersContent)
			if len(answersDocs) != 1 || len(answersNodes) != 1 {
				t.Fatalf("answers file has %d docs and %d nodes, want 1", len(answersDocs), len(answersNodes))
			}
			for key, want := range tc.wantAnswers {
				if got := at[string](t, answersDocs[0], key); got != want {
					t.Errorf("answers %s = %q, want %q", key, got, want)
				}
				assertQuotedYAMLString(t, answersNodes[0], want, key)
			}

			w, out, err := runWithAnswers(t, "--answers", paths.answers, "--keep-secrets", "--output", dir)
			if err != nil {
				t.Fatalf("runWithAnswers: %v\n%s", err, out)
			}
			tc.checkRerun(t, w.config)
		})
	}
}

// hostileEnvWant is every interpolated assignment of the env file with the answer it must carry. The
// internal URL carries the auth server's URL only without a local proxy: with one it is the loopback
// listener, a constant, and the hostile URL is still read back through GOIABADA_AUTHSERVER_BASEURL.
func hostileEnvWant(config *Config) map[string]string {
	internalURL := config.AuthServerURL
	if config.LocalProxy {
		internalURL = nativeLoopbackAuthServerURL
	}
	return map[string]string{
		"GOIABADA_ADMIN_EMAIL":                config.AdminEmail,
		"GOIABADA_ADMIN_PASSWORD":             config.AdminPassword,
		"GOIABADA_DB_TYPE":                    config.Engine.name,
		"GOIABADA_DB_HOST":                    config.DBHost,
		"GOIABADA_DB_PORT":                    config.DBPort,
		"GOIABADA_DB_NAME":                    config.DBName,
		"GOIABADA_DB_USERNAME":                config.DBUsername,
		"GOIABADA_DB_PASSWORD":                config.DBPassword,
		"GOIABADA_AUTHSERVER_BASEURL":         config.AuthServerURL,
		"GOIABADA_AUTHSERVER_INTERNALBASEURL": internalURL,
		"GOIABADA_ADMINCONSOLE_BASEURL":       config.AdminConsoleURL,
	}
}

// goiabadaVariables is the GOIABADA_ variables of an environment, which is all the env file sets.
func goiabadaVariables(env map[string]string) map[string]string {
	vars := map[string]string{}
	for name, value := range env {
		if strings.HasPrefix(name, "GOIABADA_") {
			vars[name] = value
		}
	}
	return vars
}

// The env file of hostile answers, handed to a child the way its header says, gives that child
// every answer exactly as given, under bash and under POSIX sh.
func TestHostileGolden_EnvFileReadsBackEveryAnswerThroughAShell(t *testing.T) {
	config := hostileCase(t, "hostile-env").config()
	content := descriptionOf(config)
	for _, shell := range posixShells(t) {
		t.Run(shell, func(t *testing.T) {
			env := sourceWithSetA(t, shell, content)
			for name, want := range hostileEnvWant(config) {
				if env[name] != want {
					t.Errorf("%s reads back as %q, want %q", name, env[name], want)
				}
			}
			// What the shell hands on and what systemd reads must be the same set, so neither
			// reader is shown a file the other reads differently.
			fromSystemd, _, err := systemdEnvironmentFile(content)
			if err != nil {
				t.Fatalf("the systemd emulation cannot read the file: %v", err)
			}
			if got := goiabadaVariables(env); !maps.Equal(got, fromSystemd) {
				t.Errorf("the shell hands on %d variables and the systemd rule reads %d, or their values differ",
					len(got), len(fromSystemd))
			}
		})
	}
}

// The same file read by the emulation of systemd.exec(5)'s EnvironmentFile= rule: every answer
// exactly as given, and not one assignment dropped.
func TestHostileGolden_EnvFileReadsBackEveryAnswerThroughTheSystemdRule(t *testing.T) {
	config := hostileCase(t, "hostile-env").config()
	content := descriptionOf(config)
	env, dropped, err := systemdEnvironmentFile(content)
	if err != nil {
		t.Fatalf("the systemd emulation cannot read the file: %v", err)
	}
	if len(dropped) != 0 {
		t.Errorf("systemd would drop %q", dropped)
	}
	for name, want := range hostileEnvWant(config) {
		if env[name] != want {
			t.Errorf("%s reads back as %q, want %q", name, env[name], want)
		}
	}
}

// Every env file the wizard writes is one systemd reads whole: an assignment per line that sets a
// variable, none dropped. Each line was `export KEY="value"`, which systemd reads as the key
// `export KEY` and drops, so the header's EnvironmentFile= line described a file that set nothing
// (#430).
func TestEnvFile_SystemdReadsEveryAssignment(t *testing.T) {
	for _, testCase := range goldenCases() {
		// The hostile file's values span lines, and the two tests above read it whole.
		if deployments[testCase.deployment].outputFile != "goiabada.env" || testCase.hostile {
			continue
		}
		t.Run(testCase.name, func(t *testing.T) {
			content := descriptionOf(testCase.config())
			env, dropped, err := systemdEnvironmentFile(content)
			if err != nil {
				t.Fatalf("the systemd emulation cannot read the file: %v", err)
			}
			if len(dropped) != 0 {
				t.Errorf("systemd would drop %q", dropped)
			}
			// No ordinary answer spans lines, so every line that is neither blank nor a comment
			// is one assignment.
			assignments := 0
			for _, line := range strings.Split(content, "\n") {
				if line != "" && !strings.HasPrefix(line, "#") {
					assignments++
				}
			}
			if assignments == 0 || len(env) != assignments {
				t.Errorf("systemd reads %d variables from %d assignment lines", len(env), assignments)
			}
		})
	}
}
