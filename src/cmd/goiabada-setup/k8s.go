package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/shutdownbudget"
)

// preStopPauseSeconds holds each container for this long before it is signalled, while the gateway
// learns the pod is going; both servers close their listener on the signal (#390 decision 2).
const preStopPauseSeconds = 5

// terminationGracePeriodSeconds is the preStop pause plus the shared grace period from
// core/shutdownbudget (the longer server stop budget plus headroom). One value for both
// Deployments, since it is a ceiling and the shorter-stopping server exits once its own drain is
// done (#390 decisions 3 and 4).
var terminationGracePeriodSeconds = preStopPauseSeconds + wholeSeconds(shutdownbudget.GracePeriod())

// The startup probe's budget, five minutes, is its period times the failures it allows; Compose's
// start_period for the auth server is the same five minutes (#390 decision 5).
const (
	startupProbePeriodSeconds    = 5
	startupProbeFailureThreshold = 60
)

func generateKubernetesManifests(config *Config, paths outputPaths) string {
	var sb strings.Builder

	ns := config.K8sNamespace
	auth, admin := config.authBackend(), config.adminBackend()
	https := config.InternalTransport == transportHTTPS

	writeGeneratedFrom(&sb, paths)
	if https {
		sb.WriteString("# Supply internal certificates and verify both HTTPS backends before routing traffic.\n")
		sb.WriteString("# https://goiabada.dev/deploy/kubernetes/internal-tls/\n")
	}
	sb.WriteString("# A run writes this file anew: change an answer in the answers file or by its flag, and keep\n")
	sb.WriteString("# any other change in a kustomization over this file.\n")
	sb.WriteString("# For a new deployment, apply the Secrets first so no pod starts with an older\n")
	if config.NamespaceExists {
		fmt.Fprintf(&sb, "# copy of the Secrets. Neither file creates the namespace, %s, which must already exist:\n", ns)
	} else {
		sb.WriteString("# copy of the Secrets; both files create the namespace:\n")
	}
	for _, step := range kubernetesApplySteps(config, paths) {
		fmt.Fprintf(&sb, "#   %s\n", step)
	}
	fmt.Fprintf(&sb, "# This file holds no secret. The wizard writes application Secrets to %s.\n", filepath.Base(paths.secrets))
	sb.WriteString("# For a running deployment, apply the manifest or its kustomization alone.\n")
	sb.WriteString("#\n")
	if config.NamespaceExists {
		sb.WriteString("# Goiabada's pods meet the restricted Pod Security Standard. The namespace's owner can\n")
		sb.WriteString("# label it to warn about, and audit, any pod in it that doesn't:\n")
		fmt.Fprintf(&sb, "#   kubectl label namespace %s", ns)
		for _, label := range podSecurityLabels {
			fmt.Fprintf(&sb, " %s=restricted", label)
		}
		sb.WriteString("\n#\n")
	}
	sb.WriteString("# IMPORTANT: The database must be empty for initial deployment.\n")
	sb.WriteString("# Goiabada will seed it with OAuth clients configured for the URLs below.\n")
	sb.WriteString("# If redeploying with different URLs, use a fresh database.\n")
	sb.WriteString("\n")

	if !config.NamespaceExists {
		writeNamespace(&sb, config)
	}

	// One ConfigMap per process, holding exactly what that process reads, so neither is handed the
	// other's settings; each server's unit tier holds its container to that (#396 decision 13).
	authServerConfigStart := sb.Len()
	writeConfigMapHead(&sb, config, "goiabada-authserver-config", "What the auth server reads.")
	writeSharedURLs(&sb, config)
	fmt.Fprintf(&sb, "  GOIABADA_APPNAME: %s\n", yamlQuote(seededAppName))
	if config.SignInIdentifier != "" {
		fmt.Fprintf(&sb, "  GOIABADA_SIGN_IN_IDENTIFIER: %s\n", yamlQuote(config.SignInIdentifier))
		fmt.Fprintf(&sb, "  GOIABADA_EMAIL_COLLECTION: %s\n", yamlQuote(config.EmailCollection))
		fmt.Fprintf(&sb, "  GOIABADA_ADMIN_USERNAME: %s\n", yamlQuote(config.AdminUsername))
	}
	fmt.Fprintf(&sb, "  GOIABADA_ADMIN_EMAIL: %s\n", yamlQuote(config.AdminEmail))
	if https {
		auth.writeHTTPS("AUTHSERVER", func(name, value string) { fmt.Fprintf(&sb, "  %s: %s\n", name, yamlQuote(value)) })
	}
	writeKubernetesTrust(&sb, "AUTHSERVER", config)
	for _, line := range config.rateLimiterComment() {
		fmt.Fprintf(&sb, "  # %s\n", line)
	}
	fmt.Fprintf(&sb, "  GOIABADA_AUTHSERVER_RATELIMITER_ENABLED: \"%t\"\n", config.RateLimiter)
	writeObservability(&sb, "AUTHSERVER", config.exposedMetricsPort(authServerMetricsPort))
	fmt.Fprintf(&sb, "  GOIABADA_DB_TYPE: %s\n", yamlQuote(config.Engine.name))
	fmt.Fprintf(&sb, "  GOIABADA_DB_HOST: %s\n", yamlQuote(config.DBHost))
	fmt.Fprintf(&sb, "  GOIABADA_DB_PORT: %s\n", yamlQuote(config.DBPort))
	fmt.Fprintf(&sb, "  GOIABADA_DB_NAME: %s\n", yamlQuote(config.DBName))
	fmt.Fprintf(&sb, "  GOIABADA_DB_USERNAME: %s\n", yamlQuote(config.DBUsername))
	for _, line := range config.dbTLSComment() {
		fmt.Fprintf(&sb, "  # %s\n", line)
	}
	fmt.Fprintf(&sb, "  GOIABADA_DB_TLS_MODE: %s\n", yamlQuote(config.DBTLSMode))
	if config.DBTLSCA != "" {
		fmt.Fprintf(&sb, "  # The %s ConfigMap below, mounted into the auth server's pods.\n", dbCAConfigMap)
		fmt.Fprintf(&sb, "  GOIABADA_DB_TLS_CA_FILE: %s\n", yamlQuote(dbCAFileInPod))
	}
	if config.presentsClientCertificate() {
		fmt.Fprintf(&sb, "  # The %s Secret in the Secrets file, mounted into the auth server's pods.\n", dbClientTLSSecret)
		fmt.Fprintf(&sb, "  GOIABADA_DB_TLS_CLIENT_CERT_FILE: %s\n", yamlQuote(dbClientCertFileInPod))
		fmt.Fprintf(&sb, "  GOIABADA_DB_TLS_CLIENT_KEY_FILE: %s\n", yamlQuote(dbClientKeyFileInPod))
	}
	if config.DBTLSServerName != "" {
		fmt.Fprintf(&sb, "  GOIABADA_DB_TLS_SERVER_NAME: %s\n", yamlQuote(config.DBTLSServerName))
	}
	sb.WriteString("\n")

	authServerConfig := sb.String()[authServerConfigStart:]
	adminConsoleConfigStart := sb.Len()
	writeConfigMapHead(&sb, config, "goiabada-adminconsole-config", "What the admin console reads.")
	writeSharedURLs(&sb, config)
	if https {
		admin.writeHTTPS("ADMINCONSOLE", func(name, value string) { fmt.Fprintf(&sb, "  %s: %s\n", name, yamlQuote(value)) })
	}
	writeKubernetesTrust(&sb, "ADMINCONSOLE", config)
	writeObservability(&sb, "ADMINCONSOLE", config.exposedMetricsPort(adminConsoleMetricsPort))
	sb.WriteString("\n")

	adminConsoleConfig := sb.String()[adminConsoleConfigStart:]
	if config.DBTLSCA != "" {
		databaseCAStart := sb.Len()
		writeDatabaseCA(&sb, config)
		authServerConfig += sb.String()[databaseCAStart:]
	}

	writeServiceAccount(&sb, config, "goiabada-authserver")
	writeServiceAccount(&sb, config, "goiabada-adminconsole")

	// Auth Server Deployment
	writeDeploymentHead(&sb, config, "goiabada-authserver", configChecksum(authServerConfig), config.annotatedMetricsPort(authServerMetricsPort),
		"The surge pod opens its own database connections: the docs' connection arithmetic counts it.")
	writeTerminationGracePeriod(&sb, "Set lower, it cuts the cleanup worker short first.")
	writeTopologySpread(&sb, "goiabada-authserver")
	writeImagePullSecrets(&sb, config)
	sb.WriteString("      containers:\n")
	writeContainerHead(&sb, config, "authserver")
	writeContainerPorts(&sb, auth, config.exposedMetricsPort(authServerMetricsPort))
	sb.WriteString("        envFrom:\n")
	sb.WriteString("        - configMapRef:\n")
	sb.WriteString("            name: goiabada-authserver-config\n")
	sb.WriteString("        env:\n")
	sb.WriteString("        - name: GOIABADA_ADMIN_PASSWORD\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: admin-password\n")
	sb.WriteString("        - name: GOIABADA_DB_PASSWORD\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: db-password\n")
	sb.WriteString("        - name: GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: auth-session-auth-key\n")
	sb.WriteString("        - name: GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: auth-session-enc-key\n")
	sb.WriteString("        - name: GOIABADA_AES_ENCRYPTION_KEY\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	fmt.Fprintf(&sb, "              name: %s\n", encryptionKeySecret)
	sb.WriteString("              key: aes-encryption-key\n")
	sb.WriteString("        - name: GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: oauth-client-secret\n")
	writePreviousKeyRefs(&sb,
		previousKeyRef{"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS", goiabadaSecrets, "auth-session-auth-key-previous"},
		previousKeyRef{"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS", goiabadaSecrets, "auth-session-enc-key-previous"},
		previousKeyRef{"GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS", encryptionKeySecret, "aes-encryption-key-previous"},
	)
	if https || config.DBTLSCA != "" || config.presentsClientCertificate() {
		sb.WriteString("        volumeMounts:\n")
		if https {
			writeTLSMount(&sb)
		}
	}
	if config.DBTLSCA != "" {
		fmt.Fprintf(&sb, "        - name: %s\n", dbCAConfigMap)
		fmt.Fprintf(&sb, "          mountPath: %s\n", dbCAMountDir)
		sb.WriteString("          readOnly: true\n")
	}
	if config.presentsClientCertificate() {
		fmt.Fprintf(&sb, "        - name: %s\n", dbClientTLSSecret)
		fmt.Fprintf(&sb, "          mountPath: %s\n", dbClientTLSMountDir)
		sb.WriteString("          readOnly: true\n")
	}
	writeProbes(&sb, auth,
		"The auth server opens the database, runs any outstanding migrations and seeds an",
		"empty one before it listens; with several replicas, the first pod migrates and the",
		"others wait for its lock. If an upgrade's migrations take longer, raise",
		"failureThreshold until it times periodSeconds covers them, or the container is",
		"restarted mid-migration. Raise it in a kustomization over this file, which the",
		"wizard writes again on every run: see the Probes and shutdown page.")
	writePreStopPause(&sb)
	writeResources(&sb,
		"A sign-in costs one bcrypt check at cost 10, about 35ms of CPU on a modern core, which no",
		"limit slows on its own. At the 500m limit a pod verifies about 14 a second, and a burst",
		"queues behind that: 16 at once take about 1.2s, and every other request on the pod waits",
		"with them. Cloud cores are often slower than the one measured, and the 100m request is all",
		"the scheduler guarantees on a busy node. For a higher sign-in peak, raise the limit or add",
		"replicas.")
	if https || config.DBTLSCA != "" || config.presentsClientCertificate() {
		sb.WriteString("      volumes:\n")
		if https {
			writeTLSVolume(&sb, "goiabada-authserver-internal")
		}
	}
	if config.DBTLSCA != "" {
		fmt.Fprintf(&sb, "      - name: %s\n", dbCAConfigMap)
		sb.WriteString("        configMap:\n")
		fmt.Fprintf(&sb, "          name: %s\n", dbCAConfigMap)
	}
	if config.presentsClientCertificate() {
		fmt.Fprintf(&sb, "      - name: %s\n", dbClientTLSSecret)
		sb.WriteString("        secret:\n")
		fmt.Fprintf(&sb, "          secretName: %s\n", dbClientTLSSecret)
		// The two keys are named, so a Secret holding others, such as the tls.crt and tls.key
		// `kubectl create secret tls` writes, leaves the pod waiting on an event that names the
		// missing key, and the docs' create command is held to these keys.
		sb.WriteString("          items:\n")
		for _, key := range []string{dbClientCertFileName, dbClientKeyFileName} {
			fmt.Fprintf(&sb, "          - key: %s\n            path: %s\n", key, key)
		}
	}
	sb.WriteString("\n")
	writeDisruptionBudget(&sb, config, "goiabada-authserver")
	sb.WriteString("\n")

	// Admin Console Deployment
	writeDeploymentHead(&sb, config, "goiabada-adminconsole", configChecksum(adminConsoleConfig), config.annotatedMetricsPort(adminConsoleMetricsPort),
		"This server opens no database connections, so its surge pod costs the database nothing.")
	// Takes the shared grace period from core/shutdownbudget (plus the preStop pause); at today's
	// values that is the auth server's budget plus headroom.
	writeTerminationGracePeriod(&sb,
		fmt.Sprintf("The auth server's value: this server stops within its %ds drain, and a grace period",
			wholeSeconds(shutdownbudget.AdminConsoleListenerDrain)),
		"is a ceiling, not a wait.")
	writeTopologySpread(&sb, "goiabada-adminconsole")
	writeImagePullSecrets(&sb, config)
	sb.WriteString("      containers:\n")
	writeContainerHead(&sb, config, "adminconsole")
	writeContainerPorts(&sb, admin, config.exposedMetricsPort(adminConsoleMetricsPort))
	sb.WriteString("        envFrom:\n")
	sb.WriteString("        - configMapRef:\n")
	sb.WriteString("            name: goiabada-adminconsole-config\n")
	sb.WriteString("        env:\n")
	sb.WriteString("        - name: GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: oauth-client-secret\n")
	sb.WriteString("        - name: GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: admin-session-auth-key\n")
	sb.WriteString("        - name: GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY\n")
	sb.WriteString("          valueFrom:\n")
	sb.WriteString("            secretKeyRef:\n")
	sb.WriteString("              name: goiabada-secrets\n")
	sb.WriteString("              key: admin-session-enc-key\n")
	writePreviousKeyRefs(&sb,
		previousKeyRef{"GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY_PREVIOUS", goiabadaSecrets, "admin-session-auth-key-previous"},
		previousKeyRef{"GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY_PREVIOUS", goiabadaSecrets, "admin-session-enc-key-previous"},
	)
	if https {
		sb.WriteString("        volumeMounts:\n")
		writeTLSMount(&sb)
		sb.WriteString("        - name: internal-ca\n          mountPath: /etc/goiabada/internal-ca\n          readOnly: true\n")
	}
	writeProbes(&sb, admin,
		"The auth server's budget: this server listens once the auth server issues it a token,",
		"which on a first start waits for the auth server to start, and then takes seconds.")
	writePreStopPause(&sb)
	writeResources(&sb,
		"The auth server's numbers. This server verifies no passwords and needs less.")
	if https {
		sb.WriteString("      volumes:\n")
		writeTLSVolume(&sb, "goiabada-adminconsole-internal")
		sb.WriteString("      - name: internal-ca\n        configMap:\n          name: goiabada-internal-ca\n")
	}
	sb.WriteString("\n")
	writeDisruptionBudget(&sb, config, "goiabada-adminconsole")
	sb.WriteString("\n")

	writeService(&sb, config, "goiabada-authserver", auth)
	writeService(&sb, config, "goiabada-adminconsole", admin)

	if config.NetworkPolicy {
		// With metrics on, the policy has a second rule, so the recipe names the first.
		admitTo := "from:"
		if config.admitsMetricsScraper() {
			admitTo = "the first rule's from:"
		}
		writeNetworkPolicy(&sb, config, "goiabada-authserver", auth.port, config.ProxyNamespace, slices.Concat([]string{
			fmt.Sprintf("Admits TCP %d from all pods in the namespace %s and from any pod", auth.port, config.ProxyNamespace),
			"labelled app: goiabada-adminconsole in this namespace. Enforced only by a CNI that",
			"implements NetworkPolicy (Calico and Cilium do; an unenforced policy adds no",
			"restrictions). Permissions add across NetworkPolicies, and the pod's own node is",
			"always allowed (including kubelet probes; plugins commonly treat host-network pods as",
			"node traffic). See " + kubernetesReachabilityDocsURL,
			"There are no egress rules: the SMTP host and port are settings in the database, and the",
			"database host is often a DNS name, neither of which a NetworkPolicy can select, so an",
			"egress rule would cut email or the database.",
			"Once enforced, unless another policy admits it, a workload outside the admitted peers that",
			"calls the auth server through its Service, for /certs or /userinfo, is refused until you",
			"admit its namespace by adding to " + admitTo,
			"  - namespaceSelector:",
			"      matchLabels:",
			"        kubernetes.io/metadata.name: <its namespace>",
		}, config.meshPortsComment(), config.metricsScraperComment(authServerMetricsPort)), "goiabada-adminconsole",
			config.scraperRule(authServerMetricsPort))
		sb.WriteString("\n")
		writeNetworkPolicy(&sb, config, "goiabada-adminconsole", admin.port, config.ProxyNamespace, slices.Concat([]string{
			fmt.Sprintf("Admits TCP %d from all pods in the namespace %s (no other cluster", admin.port, config.ProxyNamespace),
			"workload calls the admin console). Ingress only, with no egress rules, as the auth",
			"server's is, and enforced only by a CNI that implements NetworkPolicy (an unenforced",
			"policy adds no restrictions). Permissions add across NetworkPolicies, and the pod's own",
			"node is always allowed. See " + kubernetesReachabilityDocsURL,
		}, config.meshPortsComment(), config.metricsScraperComment(adminConsoleMetricsPort)), "",
			config.scraperRule(adminConsoleMetricsPort))
		sb.WriteString("\n")
	}

	if config.Metrics == metricsPodMonitor {
		writePodMonitor(&sb, config)
		sb.WriteString("\n")
	}

	writeRouting(&sb, config)

	return sb.String()
}

// encryptionKeySecret is the Secret holding the AES key alone, so RBAC can restrict get on it by
// resourceNames, and a secret manager can own it, apart from the other secrets (#396 decision 16).
const encryptionKeySecret = "goiabada-encryption-key" //nolint:gosec // G101: the Secret's name, not its value

// goiabadaSecrets is the Secret holding every secret but the AES key.
const goiabadaSecrets = "goiabada-secrets"

// kubernetesSecretReadCommand reads one key of a Secret back out of the cluster, decoded.
func kubernetesSecretReadCommand(secret, key, ns string) string {
	return fmt.Sprintf("kubectl get secret %s -n %s -o jsonpath='{.data.%s}' | base64 -d", secret, ns, key)
}

const ingressVerification = "Configure Ingress to verify both HTTPS backends before applying the manifest."

// Apply the Secrets first so no pod seeds a database using an older key (#542).
// Both files can create the namespace. With verified HTTPS, pause after the first
// file so the operator can supply the namespaced certificates before pods start.
func kubernetesApplySteps(config *Config, paths outputPaths) []string {
	secrets := "kubectl apply -f " + shellQuote(filepath.Base(paths.secrets))
	manifest := shellQuote(filepath.Base(paths.description))
	if config.InternalTransport != transportHTTPS {
		return []string{secrets + " -f " + manifest}
	}
	steps := []string{
		secrets,
		"Create TLS Secrets goiabada-authserver-internal and goiabada-adminconsole-internal",
		"and ConfigMap goiabada-internal-ca (ca.crt) in " + config.K8sNamespace + ".",
	}
	if config.Routing == routingIngress {
		steps = append(steps, ingressVerification,
			"If a kustomization supplies these settings, run kubectl apply -k . instead of the next command.")
	}
	return append(steps, "kubectl apply -f "+manifest)
}

// podSecurityLabels are the Pod Security admission modes the generated Namespace sets to restricted,
// and the manifest's comment has an existing namespace's owner set: warn and audit, never enforce.
var podSecurityLabels = []string{"pod-security.kubernetes.io/warn", "pod-security.kubernetes.io/audit"}

// writeNamespace writes the Namespace both files declare, the one definition of it, so the two can
// never disagree on its labels and fight over them on every apply.
func writeNamespace(sb *strings.Builder, config *Config) {
	sb.WriteString("---\n")
	sb.WriteString("apiVersion: v1\n")
	sb.WriteString("kind: Namespace\n")
	var labels []keyValue
	for _, label := range podSecurityLabels {
		labels = append(labels, keyValue{label, "restricted"})
	}
	config.writeMetadata(sb, objectMetadata{
		name:          yamlQuote(config.K8sNamespace),
		clusterScoped: true,
		labelsComment: []string{
			"Pod Security admission warns on apply, and writes to the audit log, for any pod in this",
			"namespace that breaks the restricted standard, and refuses none. If you own the namespace",
			"outright, add pod-security.kubernetes.io/enforce: restricted to refuse such pods; check",
			"first that everything else running here meets it, cert-manager's HTTP-01 solver pods",
			"included, which run here while a certificate is issued.",
		},
		labels: labels,
	})
	sb.WriteString("\n")
}

// generateKubernetesSecrets writes the secrets file beside the manifest: the AES key in a Secret of
// its own, under the warning to back it up, and every other secret in goiabada-secrets. It is apart
// from the manifest so the manifest can be committed and this file kept out of version control, or
// replaced by Secrets of the same names and keys created any other way (#396 decisions 14 and 16).
func generateKubernetesSecrets(config *Config, paths outputPaths) string {
	var sb strings.Builder

	ns := config.K8sNamespace

	sb.WriteString("# Generated by goiabada-setup\n")
	fmt.Fprintf(&sb, "# The Secrets %s reads. Apply it before the manifest, so no pod starts with an\n", filepath.Base(paths.description))
	if config.NamespaceExists {
		fmt.Fprintf(&sb, "# older copy of them. Neither file creates the namespace, %s, which must already exist:\n", ns)
	} else {
		sb.WriteString("# older copy of them; it creates the namespace too:\n")
	}
	for _, step := range kubernetesApplySteps(config, paths) {
		fmt.Fprintf(&sb, "#   %s\n", step)
	}
	sb.WriteString("# Only for a new deployment: these are newly generated secrets, and applied over one that\n")
	sb.WriteString("# already runs they replace the keys its database is under.\n")
	sb.WriteString("# base64 is an encoding, not encryption: anyone who can read this file reads every secret.\n")
	sb.WriteString("# Keep it out of version control, readable by its owner alone.\n")
	sb.WriteString("\n")

	if !config.NamespaceExists {
		writeNamespace(&sb, config)
	}

	// base64 spells any bytes in characters YAML reads as they are, so the Secrets' values are the
	// one set of interpolated values not written through yamlQuote.
	sb.WriteString("---\n")
	writeSecretHead(&sb, config, goiabadaSecrets, "")
	fmt.Fprintf(&sb, "  db-password: %s\n", base64Encode(config.DBPassword))
	fmt.Fprintf(&sb, "  admin-password: %s\n", base64Encode(config.AdminPassword))
	fmt.Fprintf(&sb, "  auth-session-auth-key: %s\n", base64Encode(config.AuthSessionAuthKey))
	fmt.Fprintf(&sb, "  auth-session-enc-key: %s\n", base64Encode(config.AuthSessionEncKey))
	fmt.Fprintf(&sb, "  admin-session-auth-key: %s\n", base64Encode(config.AdminSessionAuthKey))
	fmt.Fprintf(&sb, "  admin-session-enc-key: %s\n", base64Encode(config.AdminSessionEncKey))
	fmt.Fprintf(&sb, "  oauth-client-secret: %s\n", base64Encode(config.OAuthClientSecret))
	sb.WriteString("\n")

	if config.DBTLSClientCert != "" {
		sb.WriteString("---\n")
		sb.WriteString("# The client certificate the auth server presents to the database, with its private\n")
		sb.WriteString("# key. The certificate is no secret, but it is mounted beside its key, which is, so one\n")
		sb.WriteString("# volume serves both files the server reads. To change the pair, edit this Secret and\n")
		sb.WriteString("# restart the auth server:\n")
		fmt.Fprintf(&sb, "#   kubectl rollout restart -n %s deployment/goiabada-authserver\n", ns)
		writeSecretHead(&sb, config, dbClientTLSSecret, authServerComponent)
		fmt.Fprintf(&sb, "  %s: %s\n", dbClientCertFileName, base64Encode(config.DBTLSClientCert))
		fmt.Fprintf(&sb, "  %s: %s\n", dbClientKeyFileName, base64Encode(config.DBTLSClientKey))
		sb.WriteString("\n")
	}

	sb.WriteString("---\n")
	for _, line := range aesKeyComment() {
		fmt.Fprintf(&sb, "# %s\n", line)
	}
	sb.WriteString("# It is a Secret of its own so that RBAC can restrict get on it by resourceNames, and a\n")
	sb.WriteString("# secret manager can own it, apart from the other secrets. Read it back for the backup with:\n")
	fmt.Fprintf(&sb, "#   %s\n", kubernetesSecretReadCommand(encryptionKeySecret, "aes-encryption-key", ns))
	writeSecretHead(&sb, config, encryptionKeySecret, authServerComponent)
	fmt.Fprintf(&sb, "  aes-encryption-key: %s\n", base64Encode(config.AESEncryptionKey))

	return sb.String()
}

// The CA the auth server checks the database's certificate against, on Kubernetes: a ConfigMap of
// its own, since a certificate is no secret, mounted read-only into the auth server's pods at a
// fixed path its ConfigMap names (#502 decision 8).
const (
	dbCAConfigMap = "goiabada-db-ca"
	dbCAMountDir  = "/etc/goiabada/db-ca"
	dbCAFileName  = "ca.pem"
	dbCAFileInPod = dbCAMountDir + "/" + dbCAFileName
)

// The client certificate pair the auth server presents to the database, on Kubernetes: a Secret of
// its own, since the private key beside the certificate is a secret, mounted read-only into the
// auth server's pods at a fixed path its ConfigMap names. The certificate is no secret, but it
// travels with its key so one volume serves both files the server reads (#546).
const (
	dbClientTLSSecret     = "goiabada-db-client-tls" //nolint:gosec // G101: the Secret's name, not its value
	dbClientTLSMountDir   = "/etc/goiabada/db-client-tls"
	dbClientCertFileName  = "client-cert.pem"
	dbClientKeyFileName   = "client-key.pem"
	dbClientCertFileInPod = dbClientTLSMountDir + "/" + dbClientCertFileName
	dbClientKeyFileInPod  = dbClientTLSMountDir + "/" + dbClientKeyFileName
)

// writeDatabaseCA writes the ConfigMap holding the certificates of the CA file the operator named,
// as PEM, which is ASCII lines alone, so each is written as it is inside a literal block.
func writeDatabaseCA(sb *strings.Builder, config *Config) {
	sb.WriteString("---\n")
	sb.WriteString("# The authorities the auth server checks the database's certificate against, in place of the\n")
	fmt.Fprintf(sb, "# system's roots, mounted into its pods at %s. To change them, run the\n", dbCAFileInPod)
	sb.WriteString("# wizard again with --db-tls-ca-file and apply its manifest, which rolls the auth server's\n")
	sb.WriteString("# pods.\n")
	sb.WriteString("apiVersion: v1\n")
	sb.WriteString("kind: ConfigMap\n")
	config.writeMetadata(sb, objectMetadata{name: dbCAConfigMap, component: authServerComponent})
	sb.WriteString("data:\n")
	fmt.Fprintf(sb, "  %s: |\n", dbCAFileName)
	for _, line := range strings.Split(strings.TrimSuffix(config.DBTLSCA, "\n"), "\n") {
		fmt.Fprintf(sb, "    %s\n", line)
	}
	sb.WriteString("\n")
}

// writeSecretHead writes the Secret name's fields down to its data, the Secret of component, empty
// for one both servers read.
func writeSecretHead(sb *strings.Builder, config *Config, name, component string) {
	sb.WriteString("apiVersion: v1\n")
	sb.WriteString("kind: Secret\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: component})
	sb.WriteString("type: Opaque\n")
	sb.WriteString("data:\n")
}

// writeConfigMapHead opens the ConfigMap name, under a comment saying whose it is.
func writeConfigMapHead(sb *strings.Builder, config *Config, name, whose string) {
	sb.WriteString("---\n")
	fmt.Fprintf(sb, "# %s\n", whose)
	sb.WriteString("# The three URLs are in both ConfigMaps, written from the same answers.\n")
	sb.WriteString("apiVersion: v1\n")
	sb.WriteString("kind: ConfigMap\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: componentOf(strings.TrimSuffix(name, "-config"))})
	sb.WriteString("data:\n")
}

// writeSharedURLs writes the three URLs both processes read, the one place either ConfigMap takes
// them from, so the two cannot disagree.
func writeSharedURLs(sb *strings.Builder, config *Config) {
	fmt.Fprintf(sb, "  GOIABADA_AUTHSERVER_BASEURL: %s\n", yamlQuote(config.AuthServerURL))
	fmt.Fprintf(sb, "  %s\n", config.internalComment())
	fmt.Fprintf(sb, "  GOIABADA_AUTHSERVER_INTERNALBASEURL: %s\n", yamlQuote(config.internalURL()))
	fmt.Fprintf(sb, "  GOIABADA_ADMINCONSOLE_BASEURL: %s\n", yamlQuote(config.AdminConsoleURL))
}

// writeDeploymentHead opens the Deployment name, whose pods carry the label app: name, down to its
// pod spec's first fields: its rollout, under the line saying what its surge pod costs, and the two
// things Kubernetes hands a pod unasked that neither server uses. A scrapePort other than 0 annotates
// the pods for a scraper that discovers them by the prometheus.io annotations (#400 decision 7).
// configChecksumAnnotation is the pod template annotation holding configChecksum of the ConfigMaps
// the pod reads. A pod reads a ConfigMap's variables only when it starts, so a manifest written
// again with a changed answer and applied left the running pods on the old values when only a
// ConfigMap changed (#686 section 4); a changed annotation changes the template, which rolls them,
// as Helm charts do with a checksum annotation.
const configChecksumAnnotation = "goiabada.dev/config-checksum"

// configChecksum is the SHA-256 of the ConfigMaps' YAML as the manifest writes them.
func configChecksum(configMaps string) string {
	sum := sha256.Sum256([]byte(configMaps))
	return hex.EncodeToString(sum[:])
}

func writeDeploymentHead(sb *strings.Builder, config *Config, name, checksum string, scrapePort int, surge string) {
	replicas := 1
	if name == "goiabada-authserver" {
		replicas = config.AuthServerReplicas
	}
	component := componentOf(name)
	sb.WriteString("---\n")
	sb.WriteString("apiVersion: apps/v1\n")
	sb.WriteString("kind: Deployment\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: component})
	sb.WriteString("spec:\n")
	for _, line := range config.replicasComment(name) {
		fmt.Fprintf(sb, "  # %s\n", line)
	}
	fmt.Fprintf(sb, "  replicas: %d\n", replicas)
	sb.WriteString("  # A rollout starts one new pod and waits for it to be ready before it stops an old one, so\n")
	sb.WriteString("  # it never runs fewer pods than replicas.\n")
	fmt.Fprintf(sb, "  # %s\n", surge)
	sb.WriteString("  strategy:\n")
	sb.WriteString("    type: RollingUpdate\n")
	sb.WriteString("    rollingUpdate:\n")
	sb.WriteString("      maxUnavailable: 0\n")
	sb.WriteString("      maxSurge: 1\n")
	sb.WriteString("  # The selector matches app alone, and the Services, PodDisruptionBudgets and NetworkPolicies\n")
	sb.WriteString("  # select by it too: a Deployment's selector cannot change once it exists.\n")
	sb.WriteString("  selector:\n")
	sb.WriteString("    matchLabels:\n")
	fmt.Fprintf(sb, "      app: %s\n", name)
	sb.WriteString("  template:\n")
	sb.WriteString("    metadata:\n")
	sb.WriteString("      labels:\n")
	fmt.Fprintf(sb, "        app: %s\n", name)
	writePairs(sb, "        ", config.standardLabels(component))
	writeOperatorPairs(sb, "        ", config.Labels)
	sb.WriteString("      annotations:\n")
	sb.WriteString("        # The checksum of the ConfigMaps the pod reads, which it reads only when it starts: a\n")
	sb.WriteString("        # manifest whose ConfigMaps changed changes it, so applying the manifest rolls the pods.\n")
	fmt.Fprintf(sb, "        %s: %s\n", configChecksumAnnotation, yamlQuote(checksum))
	if scrapePort != 0 {
		sb.WriteString("        # Read by a scraper that discovers pods by these annotations, such as the\n")
		sb.WriteString("        # prometheus-community prometheus chart's default configuration. kube-prometheus-stack\n")
		sb.WriteString("        # ignores them, and scrapes only what a PodMonitor or ServiceMonitor names.\n")
		sb.WriteString("        prometheus.io/scrape: \"true\"\n")
		fmt.Fprintf(sb, "        prometheus.io/port: \"%d\"\n", scrapePort)
		sb.WriteString("        prometheus.io/path: \"/metrics\"\n")
	}
	writeOperatorPairs(sb, "        ", config.Annotations)
	sb.WriteString("    spec:\n")
	sb.WriteString("      # The server's own account, not the namespace's default, which a cluster policy may refuse.\n")
	fmt.Fprintf(sb, "      serviceAccountName: %s\n", name)
	sb.WriteString("      # Neither server calls the Kubernetes API, so the pod mounts no service account token.\n")
	sb.WriteString("      automountServiceAccountToken: false\n")
	sb.WriteString("      # Kubernetes would otherwise give the container variables for every Service in the\n")
	sb.WriteString("      # namespace, GOIABADA_AUTHSERVER_PORT and GOIABADA_ADMINCONSOLE_SERVICE_HOST among them,\n")
	sb.WriteString("      # none of which either server reads.\n")
	sb.WriteString("      enableServiceLinks: false\n")
}

// writeServiceAccount writes the account the Deployment name's pods run as, named after it (#686
// section 7).
func writeServiceAccount(sb *strings.Builder, config *Config, name string) {
	sb.WriteString("---\n")
	sb.WriteString("# The account the pods run as, rather than the namespace's default, which a cluster policy may\n")
	sb.WriteString("# refuse. It is bound to no role: neither server calls the Kubernetes API, so no token of it is\n")
	sb.WriteString("# mounted either.\n")
	sb.WriteString("apiVersion: v1\n")
	sb.WriteString("kind: ServiceAccount\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: componentOf(name)})
	sb.WriteString("automountServiceAccountToken: false\n")
	sb.WriteString("\n")
}

// writeTopologySpread writes a pod spec's preference for one pod of the Deployment name per node.
func writeTopologySpread(sb *strings.Builder, name string) {
	sb.WriteString("      # Spread the pods over nodes, so losing or draining one takes as few as it can. Inert at\n")
	sb.WriteString("      # one replica; with more, a pod is still scheduled when the nodes cannot be balanced.\n")
	sb.WriteString("      topologySpreadConstraints:\n")
	sb.WriteString("      - maxSkew: 1\n")
	sb.WriteString("        topologyKey: kubernetes.io/hostname\n")
	sb.WriteString("        whenUnsatisfiable: ScheduleAnyway\n")
	sb.WriteString("        labelSelector:\n")
	sb.WriteString("          matchLabels:\n")
	fmt.Fprintf(sb, "            app: %s\n", name)
}

// writeImagePullSecrets names the Secret holding the image registry's credentials in a pod spec,
// when there is one.
func writeImagePullSecrets(sb *strings.Builder, config *Config) {
	if config.ImagePullSecret == "" {
		return
	}
	sb.WriteString("      # The registry's credentials, a kubernetes.io/dockerconfigjson Secret you create: until\n")
	sb.WriteString("      # it exists, the pod cannot pull its image, and waits in ImagePullBackOff.\n")
	sb.WriteString("      imagePullSecrets:\n")
	fmt.Fprintf(sb, "      - name: %s\n", yamlQuote(config.ImagePullSecret))
}

// writeContainerHead opens the container name, running the image of the same name at the wizard's
// tag, with the pull policy that tag needs and the container's securityContext.
func writeContainerHead(sb *strings.Builder, config *Config, name string) {
	fmt.Fprintf(sb, "      - name: %s\n", name)
	if config.ImageRepository == defaultImageRepository {
		sb.WriteString("        # Named in full: CRI-O, the runtime OpenShift uses, resolves a short name only through\n")
		sb.WriteString("        # registries its configuration lists, and may refuse to pull leodip/goiabada.\n")
	}
	if config.pinsDigests() {
		sb.WriteString("        # Pulled by the digest alone, the one this release pushed, so no registry can change what\n")
		sb.WriteString("        # runs: the tag is there to be read. An upgrade changes the two together.\n")
	}
	fmt.Fprintf(sb, "        image: %s\n", yamlQuote(config.image(name)))
	if imageTag == "latest" {
		sb.WriteString("        # latest is a moving tag: each start pulls whatever release it names then, so pods can\n")
		sb.WriteString("        # run different releases. A release's wizard writes its version and digest instead.\n")
		sb.WriteString("        imagePullPolicy: Always\n")
	} else {
		sb.WriteString("        # A version tag names one build, so a node pulls it once.\n")
		sb.WriteString("        imagePullPolicy: IfNotPresent\n")
	}
	sb.WriteString("        # Everything the restricted Pod Security Standard requires, and a read-only root besides.\n")
	sb.WriteString("        # Neither server writes to its filesystem here: the legacy bootstrap file is unused under\n")
	sb.WriteString("        # Kubernetes, and the auth server's one other write, Go spilling an upload over the size\n")
	sb.WriteString("        # limit to /tmp, is refused as FILE_TOO_LARGE rather than by the image check, a 400 either\n")
	sb.WriteString("        # way. No writable mount is needed.\n")
	sb.WriteString("        # No user or group ID is set: the container runs as the image's user, uid and gid 10001.\n")
	sb.WriteString("        # OpenShift's restricted-v2 SCC, which refuses a user ID outside the namespace's range,\n")
	sb.WriteString("        # assigns one from that range instead.\n")
	sb.WriteString("        securityContext:\n")
	sb.WriteString("          runAsNonRoot: true\n")
	sb.WriteString("          allowPrivilegeEscalation: false\n")
	sb.WriteString("          readOnlyRootFilesystem: true\n")
	sb.WriteString("          capabilities:\n")
	sb.WriteString("            drop: [\"ALL\"]\n")
	sb.WriteString("          seccompProfile:\n")
	sb.WriteString("            type: RuntimeDefault\n")
}

// writeResources writes a container's requests and limits under the lines saying what they mean
// for it (#396 decision 12).
func writeResources(sb *strings.Builder, meaning ...string) {
	for _, line := range meaning {
		fmt.Fprintf(sb, "        # %s\n", line)
	}
	sb.WriteString("        resources:\n")
	sb.WriteString("          requests:\n")
	sb.WriteString("            memory: \"128Mi\"\n")
	sb.WriteString("            cpu: \"100m\"\n")
	sb.WriteString("          limits:\n")
	sb.WriteString("            memory: \"512Mi\"\n")
	sb.WriteString("            cpu: \"500m\"\n")
}

// writeDisruptionBudget writes the PodDisruptionBudget of the Deployment name.
func writeDisruptionBudget(sb *strings.Builder, config *Config, name string) {
	sb.WriteString("---\n")
	sb.WriteString("# A voluntary disruption, such as a node drain or a cluster upgrade, evicts one pod at a\n")
	sb.WriteString("# time. At one replica that pod is still evicted, and the server is down until its\n")
	sb.WriteString("# replacement is ready; at n replicas, n-1 keep serving.\n")
	sb.WriteString("apiVersion: policy/v1\n")
	sb.WriteString("kind: PodDisruptionBudget\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: componentOf(name)})
	sb.WriteString("spec:\n")
	sb.WriteString("  maxUnavailable: 1\n")
	sb.WriteString("  selector:\n")
	sb.WriteString("    matchLabels:\n")
	fmt.Fprintf(sb, "      app: %s\n", name)
}

// writeTerminationGracePeriod writes a pod spec's grace period under the formula an operator who
// changes one of its terms recomputes it from, and then the lines saying what it means for this pod.
func writeTerminationGracePeriod(sb *strings.Builder, consequence ...string) {
	sb.WriteString("      # The most Kubernetes waits after deleting the pod before it kills the container: the\n")
	fmt.Fprintf(sb, "      # %ds preStop pause, plus up to %ds for the auth server to stop cleanly (%ds to drain\n",
		preStopPauseSeconds, wholeSeconds(shutdownbudget.AuthServerBudget), wholeSeconds(shutdownbudget.AuthServerListenerDrain))
	fmt.Fprintf(sb, "      # requests, %ds for work handed off after responses, %ds for the cleanup worker),\n",
		wholeSeconds(shutdownbudget.AuthServerHandedOffWork), wholeSeconds(shutdownbudget.AuthServerCleanupWorker))
	fmt.Fprintf(sb, "      # plus %ds of headroom.\n", wholeSeconds(shutdownbudget.Headroom))
	for _, line := range consequence {
		fmt.Fprintf(sb, "      # %s\n", line)
	}
	fmt.Fprintf(sb, "      terminationGracePeriodSeconds: %d\n", terminationGracePeriodSeconds)
}

// previousKeyRef is a variable a server reads while one of its keys rotates, and the Secret key it
// is read from.
type previousKeyRef struct{ variable, secret, key string }

// writePreviousKeyRefs writes the references a key rotation fills, each optional: a key missing from
// its Secret leaves the variable unset, which each server reads as no rotation in progress. A
// rotation then changes the Secrets and restarts the pods, with no Deployment edit to make, persist
// against a GitOps tool, or undo before the keys can go, since a pod whose required reference names
// a missing key does not start.
func writePreviousKeyRefs(sb *strings.Builder, refs ...previousKeyRef) {
	sb.WriteString("        # Read only while a key rotates, and optional: each is unset until its key is in the\n")
	sb.WriteString("        # Secret. A rotation adds and removes these keys and restarts the pods; nothing here\n")
	sb.WriteString("        # changes.\n")
	for _, ref := range refs {
		fmt.Fprintf(sb, "        - name: %s\n", ref.variable)
		sb.WriteString("          valueFrom:\n")
		sb.WriteString("            secretKeyRef:\n")
		fmt.Fprintf(sb, "              name: %s\n", ref.secret)
		fmt.Fprintf(sb, "              key: %s\n", ref.key)
		sb.WriteString("              optional: true\n")
	}
}

// writeProbes writes a container's startup, liveness and readiness probes, all on its static
// /health, each stating its period, timeout and failure threshold, then the lines saying what the
// startup budget means for this container. Liveness and readiness keep the values Kubernetes applied
// before; the startup probe, rather than an initial delay, holds them off.
func writeProbes(sb *strings.Builder, b backend, startupComment ...string) {
	fmt.Fprintf(sb, "        # Allows the container up to %d minutes (%d failures, %ds apart) to start listening;\n",
		startupProbePeriodSeconds*startupProbeFailureThreshold/60, startupProbeFailureThreshold, startupProbePeriodSeconds)
	sb.WriteString("        # liveness and readiness wait for it, and its first success ends it.\n")
	for _, line := range startupComment {
		fmt.Fprintf(sb, "        # %s\n", line)
	}
	writeProbe(sb, "startupProbe", b, startupProbePeriodSeconds, startupProbeFailureThreshold)
	sb.WriteString("        # /health answers 200 whenever the process is up and touches neither the database nor\n")
	sb.WriteString("        # the auth server. Keep liveness on it: a check that follows a dependency would restart\n")
	sb.WriteString("        # every pod at once when that dependency has a short outage.\n")
	writeProbe(sb, "livenessProbe", b, 10, 3)
	writeProbe(sb, "readinessProbe", b, 5, 3)
}

// writeProbe writes one probe asking for /health on port, with a one-second timeout, Kubernetes'
// default, stated so that every threshold a probe acts on is in the manifest.
func writeProbe(sb *strings.Builder, name string, b backend, periodSeconds, failureThreshold int) {
	fmt.Fprintf(sb, "        %s:\n", name)
	sb.WriteString("          httpGet:\n")
	sb.WriteString("            path: /health\n")
	if b.protocol == "https" {
		sb.WriteString("            scheme: HTTPS\n")
	}
	fmt.Fprintf(sb, "            port: %d\n", b.port)
	fmt.Fprintf(sb, "          periodSeconds: %d\n", periodSeconds)
	sb.WriteString("          timeoutSeconds: 1\n")
	fmt.Fprintf(sb, "          failureThreshold: %d\n", failureThreshold)
}

// writePreStopPause writes a container's preStop sleep, through Kubernetes' native sleep action
// rather than an exec of a sleep binary the image may not carry (#390 decision 2).
func writePreStopPause(sb *strings.Builder) {
	sb.WriteString("        # Keep serving for a few seconds after the pod is deleted, while the gateway learns\n")
	sb.WriteString("        # it is gone: the server closes its listener the moment it is signalled, and a\n")
	sb.WriteString("        # connection the gateway opens before then would be refused.\n")
	sb.WriteString("        lifecycle:\n")
	sb.WriteString("          preStop:\n")
	sb.WriteString("            sleep:\n")
	fmt.Fprintf(sb, "              seconds: %d\n", preStopPauseSeconds)
}

// kubernetesReachabilityDocsURL is the section explaining who can reach Goiabada's pods on
// Kubernetes, how the opt-in NetworkPolicies behave, and what operators must restrict separately.
const kubernetesReachabilityDocsURL = "https://goiabada.dev/deploy/kubernetes/security/#who-can-reach-goiabada"

// writeNetworkPolicy writes the ingress-only NetworkPolicy of the Deployment name, under the lines
// saying what it admits and why: its pods admit port, and the service mesh's ports, from all pods
// in proxyNamespace, and, when caller is set, from any pod labelled app: caller in the deployment
// namespace, enforced only by a CNI that implements NetworkPolicy (permissions add across policies
// and the pod's own node is always allowed). It states no egress rule, since the SMTP server and
// the database are nothing a NetworkPolicy can select (#396 decision 5). A scraper rule, when
// given, is a second rule admitting all pods in the metrics scraper's namespace to the metrics port
// alone, leaving the first as it is (#400 decision 8).
func writeNetworkPolicy(sb *strings.Builder, config *Config, name string, port int, proxyNamespace string, comment []string, caller string, scraper *ingressRule) {
	sb.WriteString("---\n")
	for _, line := range comment {
		fmt.Fprintf(sb, "# %s\n", line)
	}
	sb.WriteString("apiVersion: networking.k8s.io/v1\n")
	sb.WriteString("kind: NetworkPolicy\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: componentOf(name)})
	sb.WriteString("spec:\n")
	sb.WriteString("  podSelector:\n")
	sb.WriteString("    matchLabels:\n")
	fmt.Fprintf(sb, "      app: %s\n", name)
	sb.WriteString("  policyTypes:\n")
	sb.WriteString("  - Ingress\n")
	sb.WriteString("  ingress:\n")
	sb.WriteString("  - from:\n")
	sb.WriteString("    - namespaceSelector:\n")
	sb.WriteString("        matchLabels:\n")
	fmt.Fprintf(sb, "          kubernetes.io/metadata.name: %s\n", yamlQuote(proxyNamespace))
	if caller != "" {
		sb.WriteString("    - podSelector:\n")
		sb.WriteString("        matchLabels:\n")
		fmt.Fprintf(sb, "          app: %s\n", caller)
	}
	sb.WriteString("    ports:\n")
	for _, admitted := range slices.Concat([]int{port}, config.MeshPorts) {
		sb.WriteString("    - protocol: TCP\n")
		fmt.Fprintf(sb, "      port: %d\n", admitted)
	}
	if scraper != nil {
		sb.WriteString("  - from:\n")
		sb.WriteString("    - namespaceSelector:\n")
		sb.WriteString("        matchLabels:\n")
		fmt.Fprintf(sb, "          kubernetes.io/metadata.name: %s\n", yamlQuote(scraper.namespace))
		sb.WriteString("    ports:\n")
		sb.WriteString("    - protocol: TCP\n")
		fmt.Fprintf(sb, "      port: %d\n", scraper.port)
	}
}

// writeKubernetesTrust writes one ConfigMap's proxy trust: one hop, with the list beside it set
// empty, under the comment saying why. Envoy appends the address it received each connection from,
// so the rightmost X-Forwarded-For entry is Envoy's own observation; a private-range or pod-CIDR
// list would instead adopt a forged entry wherever nodes or pods share those addresses, and a proxy
// list does not prevent direct connections to the Service (#396 decision 3). Opting out of NetworkPolicies
// adds no ingress restrictions, and the opt-in policies require CNI enforcement and admit all pods
// in the selected routing namespace (plus app: goiabada-adminconsole in this namespace to the auth
// server). server is the variables' infix, AUTHSERVER or ADMINCONSOLE. Under the Envoy Gateway
// recipe, the traffic policy decides the address Envoy receives each connection from (#396 decision
// 4); behind any other routing layer the wizard cannot know it, and with TLS ended in front of that
// layer, the load balancer ending it is a second hop when it appends an entry of its own, which in
// front of an Envoy Gateway it did (#686 section 3).
func writeKubernetesTrust(sb *strings.Builder, server string, config *Config) {
	if config.servedByEnvoyGateway() {
		sb.WriteString("  # Envoy, the one gateway in front, appends the address it received each connection from\n")
		sb.WriteString("  # to X-Forwarded-For, so trusting one hop, the rightmost entry, needs no list.\n")
		if config.GatewayTrafficPolicy == trafficPolicyLocal {
			sb.WriteString("  # Under the gateway's Local traffic policy, with Envoy on every node, Envoy receives each\n")
			sb.WriteString("  # connection from the address the load balancer leaves on it: the client's address when\n")
			sb.WriteString("  # the load balancer passes connections through, and its own when it proxies them.\n")
		} else {
			sb.WriteString("  # Under the gateway's Cluster traffic policy, Envoy typically receives each connection\n")
			sb.WriteString("  # from a node (or a proxying load balancer), so the servers see a node's address (or the\n")
			sb.WriteString("  # load balancer's) for every client rather than the client's own.\n")
		}
		sb.WriteString("  # Set the list only when a CDN or a second load balancer sits in front of Envoy, naming\n")
		sb.WriteString("  # every hop, the Envoy pods included. With the list empty (or from any address you list),\n")
		sb.WriteString("  # a caller reaching the Service directly chooses the address it is counted and audited\n")
		sb.WriteString("  # under, and a proxy list does not prevent direct connections: opting out of\n")
		sb.WriteString("  # NetworkPolicies adds no ingress restrictions, and the opt-in policies require CNI\n")
		sb.WriteString("  # enforcement and admit all pods in the selected routing namespace to both servers (plus\n")
		sb.WriteString("  # any pod labelled app: goiabada-adminconsole in this namespace to the auth server). See\n")
		fmt.Fprintf(sb, "  # %s\n", kubernetesReachabilityDocsURL)
	} else {
		sb.WriteString("  # One hop trusted, the rightmost X-Forwarded-For entry, with no list: right behind a\n")
		sb.WriteString("  # routing layer that appends the address it received each connection from to the header,\n")
		sb.WriteString("  # as Envoy and Traefik do.\n")
		sb.WriteString("  # The servers then see the address each connection reached it from: the client's, or a\n")
		sb.WriteString("  # node's or a load balancer's for every client. Check the ip= of your own request in the\n")
		sb.WriteString("  # auth server's log once it runs.\n")
		if config.asksTLS() && config.TLS == tlsExternal {
			sb.WriteString("  # The load balancer or CDN ending TLS in front is a second hop when it appends an entry\n")
			sb.WriteString("  # of its own: set the list then, naming every hop, the routing layer's pods included.\n")
		} else {
			sb.WriteString("  # Set the list only when a CDN or a second load balancer sits in front of the routing\n")
			sb.WriteString("  # layer, naming every hop, the routing layer's pods included.\n")
		}
		sb.WriteString("  # With the list empty (or from any address you list), a caller reaching the Service\n")
		sb.WriteString("  # directly chooses the address it is counted and audited under, and a proxy list does not\n")
		sb.WriteString("  # prevent direct connections: opting out of NetworkPolicies adds no ingress restrictions,\n")
		sb.WriteString("  # and the opt-in policies require CNI enforcement and admit all pods in the selected\n")
		sb.WriteString("  # routing namespace to both servers (plus any pod labelled app: goiabada-adminconsole in\n")
		sb.WriteString("  # this namespace to the auth server). See\n")
		fmt.Fprintf(sb, "  # %s\n", kubernetesReachabilityDocsURL)
	}
	fmt.Fprintf(sb, "  GOIABADA_%s_TRUST_PROXY_HEADERS: \"true\"\n", server)
	fmt.Fprintf(sb, "  GOIABADA_%s_TRUSTED_PROXIES: \"\"\n", server)
}

// writeObservability writes what one ConfigMap turns on to watch its server: one log record per
// request, as every other generated output writes (#400 decision 10), and, with metricsPort other
// than 0, the metrics listener on its default port, which the container names metrics. server is
// the variables' infix, AUTHSERVER or ADMINCONSOLE.
func writeObservability(sb *strings.Builder, server string, metricsPort int) {
	sb.WriteString("  # One log record per request answered, as every other generated configuration writes.\n")
	fmt.Fprintf(sb, "  GOIABADA_%s_LOG_HTTP_REQUESTS: \"true\"\n", server)
	if metricsPort == 0 {
		return
	}
	fmt.Fprintf(sb, "  # Prometheus metrics, on a listener of their own at %d, the container's metrics port, which\n", metricsPort)
	sb.WriteString("  # no Service or route publishes.\n")
	fmt.Fprintf(sb, "  GOIABADA_%s_METRICS_ENABLED: \"true\"\n", server)
}

// writeContainerPorts names the application port after its protocol, as the Service does, and,
// with metricsPort other than 0, its metrics listener's under the name metrics, which the PodMonitor
// scrapes by.
func writeContainerPorts(sb *strings.Builder, b backend, metricsPort int) {
	sb.WriteString("        ports:\n")
	fmt.Fprintf(sb, "        - name: %s\n          containerPort: %d\n", b.protocol, b.port)
	if metricsPort != 0 {
		sb.WriteString("        - name: metrics\n")
		fmt.Fprintf(sb, "          containerPort: %d\n", metricsPort)
	}
}

// scraperRule is the second ingress rule of a server's NetworkPolicy, admitting the metrics scraper's
// namespace to that server's metrics port alone, and nil without one (#400 decision 8).
func (c *Config) scraperRule(metricsPort int) *ingressRule {
	if !c.admitsMetricsScraper() {
		return nil
	}
	return &ingressRule{namespace: c.MetricsNamespace, port: metricsPort}
}

// ingressRule admits one namespace to one port.
type ingressRule struct {
	namespace string
	port      int
}

// writePodMonitor writes the one PodMonitor having the Prometheus Operator scrape both servers'
// metrics ports, carrying the labels its Prometheus selects PodMonitors by (#400 decision 7).
func writePodMonitor(sb *strings.Builder, config *Config) {
	sb.WriteString("---\n")
	sb.WriteString("# Has the Prometheus Operator scrape both servers' metrics ports. A Prometheus the Operator runs\n")
	sb.WriteString("# selects only the PodMonitors its podMonitorSelector matches, in the namespaces its\n")
	sb.WriteString("# podMonitorNamespaceSelector matches: kube-prometheus-stack, by default, only those labeled\n")
	sb.WriteString("# release: <its release name>. Give this one the labels it selects by, with the wizard's\n")
	sb.WriteString("# --podmonitor-labels or under metadata, and read a Prometheus's selector with:\n")
	sb.WriteString("#   kubectl get prometheus -A -o jsonpath='{..podMonitorSelector}'\n")
	sb.WriteString("# PodMonitor is one of the Prometheus Operator's CRDs: on a cluster without them, kubectl apply\n")
	sb.WriteString("# exits 1 after applying everything else in this file.\n")
	sb.WriteString("apiVersion: monitoring.coreos.com/v1\n")
	sb.WriteString("kind: PodMonitor\n")
	config.writeMetadata(sb, objectMetadata{name: "goiabada", operatorLabels: config.PodMonitorLabels})
	sb.WriteString("spec:\n")
	sb.WriteString("  selector:\n")
	sb.WriteString("    matchExpressions:\n")
	sb.WriteString("    - key: app\n")
	sb.WriteString("      operator: In\n")
	sb.WriteString("      values:\n")
	sb.WriteString("      - goiabada-authserver\n")
	sb.WriteString("      - goiabada-adminconsole\n")
	sb.WriteString("  podMetricsEndpoints:\n")
	sb.WriteString("  - port: metrics\n")
	sb.WriteString("    path: /metrics\n")
}

func base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func writeTLSMount(sb *strings.Builder) {
	fmt.Fprintf(sb, "        - name: internal-tls\n          mountPath: %s\n          readOnly: true\n", internalTLSDir)
}

func writeTLSVolume(sb *strings.Builder, secret string) {
	fmt.Fprintf(sb, "      - name: internal-tls\n        secret:\n          secretName: %s\n", secret)
}

func writeService(sb *strings.Builder, config *Config, name string, b backend) {
	sb.WriteString("---\napiVersion: v1\nkind: Service\n")
	config.writeMetadata(sb, objectMetadata{name: name, component: componentOf(name)})
	fmt.Fprintf(sb, "spec:\n  selector:\n    app: %s\n  ports:\n", name)
	fmt.Fprintf(sb, "  - name: %s\n    port: %d\n    targetPort: %d\n    appProtocol: %s\n\n", b.protocol, b.port, b.port, b.protocol)
}
