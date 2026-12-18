package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/core/shutdownbudget"
)

// wholeSeconds rounds d up to whole seconds for generated Compose durations and Kubernetes
// integer-second fields.
func wholeSeconds(d time.Duration) int {
	return int((d + time.Second - 1) / time.Second)
}

// composeStopGracePeriod is the shared grace period from core/shutdownbudget (the longer server
// stop budget plus headroom), given to both services, since it is a ceiling and the
// shorter-stopping server exits once its own drain is done. Compose's default is 10s (#390
// decisions 3 and 4).
var composeStopGracePeriod = fmt.Sprintf("%ds", wholeSeconds(shutdownbudget.GracePeriod()))

// composeAuthServerStartPeriod is how long the auth server's healthcheck failures do not count while
// it opens, migrates and seeds the database, the same five minutes as the Kubernetes startup probe.
// The admin console waits for that healthcheck, so a shorter window left it never started (#390
// decision 5).
const composeAuthServerStartPeriod = "300s"

// composeDBStartPeriod is how long the database's healthcheck failures do not count while the image
// initialises a fresh volume. The healthcheck asks over TCP, which nothing answers until the real
// server listens, so without it twenty failures one second apart turned a first start that took
// over 20 seconds unhealthy, and docker compose up -d failed as #551's did. A fresh MySQL volume
// took 9 to 10 seconds on a development machine, PostgreSQL's 3 to 5 (#551).
const composeDBStartPeriod = "120s"

// composeDBTLSMode is the TLS mode every Compose file writes: the auth server's own default, written
// so the auth server does not warn at every start, since the database is a service on the file's own
// network and nothing the operator could set would change what reaches it (#502 decision 7).
const composeDBTLSMode = defaultTLSMode

func generateDockerCompose(config *Config, paths outputPaths) string {
	var sb strings.Builder

	writeGeneratedFrom(&sb, paths)
	if config.InternalTransport == transportHTTPS {
		sb.WriteString("# Before startup, supply internal-tls/{authserver,adminconsole}/tls.crt and tls.key, and internal-tls/ca.crt.\n")
		sb.WriteString("# Configure the host proxy to verify both backends. See https://goiabada.dev/deploy/docker-compose/#the-hop-to-the-auth-server\n")
	}
	fmt.Fprintf(&sb, "# Run: %s\n", composeUpCommand(paths))
	sb.WriteString("# This file holds no secret: docker compose merges every one in from\n")
	fmt.Fprintf(&sb, "# %s, beside it.\n", filepath.Base(paths.secrets))
	sb.WriteString("# A run writes this file anew: change an answer in the answers file or by its flag, and keep\n")
	fmt.Fprintf(&sb, "# any other change in %s, which a run with --keep-secrets\n", filepath.Base(paths.secrets))
	sb.WriteString("# leaves as it is.\n\n")
	sb.WriteString("services:\n\n")

	if config.Engine.hasServer {
		sb.WriteString(generateDBService(config))
	}

	sb.WriteString(generateAuthServerService(config))
	sb.WriteString(generateAdminConsoleService(config))

	sb.WriteString("\nvolumes:\n")
	fmt.Fprintf(&sb, "  %s:\n", config.Engine.volume)

	sb.WriteString("\nnetworks:\n")
	sb.WriteString("  goiabada-network:\n")

	return sb.String()
}

func generateDBService(config *Config) string {
	var sb strings.Builder
	e := config.Engine

	fmt.Fprintf(&sb, "  %s:\n", e.composeService)
	for _, line := range e.imageComment {
		fmt.Fprintf(&sb, "    # %s\n", line)
	}
	fmt.Fprintf(&sb, "    image: %s\n", e.image)
	sb.WriteString("    restart: unless-stopped\n")
	sb.WriteString("    volumes:\n")
	fmt.Fprintf(&sb, "      - %s:%s\n", e.volume, e.mount)
	if len(e.composeEnvironment) > 0 {
		sb.WriteString("    environment:\n")
		for _, v := range e.composeEnvironment {
			writeComposeMapping(&sb, v.name, v.value)
		}
	}
	sb.WriteString("    healthcheck:\n")
	fmt.Fprintf(&sb, "      test: [\"CMD-SHELL\", %s]\n", composeQuote(e.healthcheck))
	fmt.Fprintf(&sb, "      interval: %s\n", e.healthInterval)
	fmt.Fprintf(&sb, "      timeout: %s\n", e.healthTimeout)
	sb.WriteString("      retries: 20\n")
	sb.WriteString("      # Up to 2 minutes for a fresh volume's first initialisation; failures in that window do\n")
	sb.WriteString("      # not count, and the first success ends it.\n")
	fmt.Fprintf(&sb, "      start_period: %s\n", composeDBStartPeriod)
	sb.WriteString("    networks:\n")
	sb.WriteString("      - goiabada-network\n\n")

	return sb.String()
}

func generateAuthServerService(config *Config) string {
	var sb strings.Builder

	behindProxy := config.Deployment.behindProxy

	sb.WriteString("  goiabada-authserver:\n")
	writeComposeImage(&sb, config, authServerImage)
	sb.WriteString("    restart: unless-stopped\n")
	writeStopGracePeriod(&sb,
		fmt.Sprintf("Up to %ds to stop cleanly (%ds to drain requests, %ds for work handed off after",
			wholeSeconds(shutdownbudget.AuthServerBudget),
			wholeSeconds(shutdownbudget.AuthServerListenerDrain),
			wholeSeconds(shutdownbudget.AuthServerHandedOffWork)),
		fmt.Sprintf("responses, %ds for the cleanup worker) plus %ds of headroom; Compose's default is 10s.",
			wholeSeconds(shutdownbudget.AuthServerCleanupWorker),
			wholeSeconds(shutdownbudget.Headroom)))
	writeHardening(&sb,
		"/tmp is a tmpfs, where SQLite writes the temporary files of large sorts and VACUUM, and",
		"where Go spills an upload larger than it keeps in memory.")

	if config.Engine.hasServer {
		sb.WriteString("    depends_on:\n")
		fmt.Fprintf(&sb, "      %s:\n", config.Engine.composeService)
		sb.WriteString("        condition: service_healthy\n")
	}

	// Always expose ports - for local testing expose to all interfaces,
	// for production bind to localhost only (nginx access)
	sb.WriteString("    ports:\n")
	if behindProxy {
		fmt.Fprintf(&sb, "      - 127.0.0.1:%[1]d:%[1]d\n", config.authBackend().port)
	} else {
		sb.WriteString("      - 9090:9090\n")
	}

	sb.WriteString("    networks:\n")
	sb.WriteString("      - goiabada-network\n")
	sb.WriteString("    healthcheck:\n")
	sb.WriteString("      test: [\"CMD\", \"/app/goiabada-authserver\", \"healthcheck\"]\n")
	sb.WriteString("      interval: 10s\n")
	sb.WriteString("      timeout: 5s\n")
	sb.WriteString("      retries: 3\n")
	sb.WriteString("      # Up to 5 minutes for a first start to seed the database, or an upgrade to migrate it;\n")
	sb.WriteString("      # failures in that window do not count, and the first success ends it.\n")
	fmt.Fprintf(&sb, "      start_period: %s\n", composeAuthServerStartPeriod)

	if !config.Engine.hasServer || config.InternalTransport == transportHTTPS {
		sb.WriteString("    volumes:\n")
	}
	if config.InternalTransport == transportHTTPS {
		fmt.Fprintf(&sb, "      - ./internal-tls/authserver:%s:ro\n", internalTLSDir)
	}
	if !config.Engine.hasServer {
		fmt.Fprintf(&sb, "      - %s:%s\n", config.Engine.volume, config.Engine.mount)
	}

	sb.WriteString("    environment:\n")
	writeComposeVariable(&sb, "TZ", "UTC")
	if config.SignInIdentifier != "" {
		writeComposeVariable(&sb, "GOIABADA_SIGN_IN_IDENTIFIER", config.SignInIdentifier)
		writeComposeVariable(&sb, "GOIABADA_EMAIL_COLLECTION", config.EmailCollection)
		writeComposeVariable(&sb, "GOIABADA_ADMIN_USERNAME", config.AdminUsername)
	}
	writeComposeVariable(&sb, "GOIABADA_ADMIN_EMAIL", config.AdminEmail)
	writeComposeVariable(&sb, "GOIABADA_APPNAME", seededAppName)
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_BASEURL", config.AuthServerURL)
	writeComposeInternalURL(&sb, config)
	if config.InternalTransport == transportHTTPS {
		config.authBackend().writeHTTPS("AUTHSERVER", func(name, value string) { writeComposeVariable(&sb, name, value) })
	} else {
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LISTEN_HOST_HTTP", "0.0.0.0")
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP", "9090")
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LISTEN_HOST_HTTPS", "")
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LISTEN_PORT_HTTPS", "")
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_CERTFILE", "")
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_KEYFILE", "")
	}
	writeComposeTrust(&sb, behindProxy, "AUTHSERVER")
	if config.Deployment.asksRateLimiter {
		for _, line := range config.rateLimiterComment() {
			fmt.Fprintf(&sb, "      # %s\n", line)
		}
		writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_RATELIMITER_ENABLED", strconv.FormatBool(config.RateLimiter))
	}
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LOG_HTTP_REQUESTS", "true")
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LOG_LEVEL", "info")
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LOG_FORMAT", "text")
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_LOG_SQL", "false")
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_DEBUG_API_REQUESTS", "false")
	writeComposeVariable(&sb, "GOIABADA_DB_TYPE", config.Engine.name)

	if config.Engine.hasServer {
		writeComposeVariable(&sb, "GOIABADA_DB_USERNAME", config.Engine.defaultUser)
		writeComposeVariable(&sb, "GOIABADA_DB_HOST", config.Engine.composeService)
		writeComposeVariable(&sb, "GOIABADA_DB_PORT", config.Engine.defaultPort)
		writeComposeVariable(&sb, "GOIABADA_DB_NAME", "goiabada")
		sb.WriteString("      # The database is a service on this file's own network, so the connection never leaves\n")
		if config.Engine.name == "mssql" {
			sb.WriteString("      # this host: prefer encrypts the login, and the rest only when the database forces\n")
			sb.WriteString("      # encryption, and checks no certificate.\n")
		} else {
			sb.WriteString("      # this host: prefer encrypts it when the database offers TLS and checks no certificate.\n")
		}
		sb.WriteString("      # Set verify-full, with GOIABADA_DB_TLS_CA_FILE, for a database reached across a network.\n")
		writeComposeVariable(&sb, "GOIABADA_DB_TLS_MODE", composeDBTLSMode)
	} else {
		writeComposeVariable(&sb, "GOIABADA_DB_DSN", config.Engine.mount+"/goiabada.db")
	}

	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_BASEURL", config.AdminConsoleURL)
	sb.WriteString("\n")

	return sb.String()
}

func generateAdminConsoleService(config *Config) string {
	var sb strings.Builder

	behindProxy := config.Deployment.behindProxy

	sb.WriteString("  goiabada-adminconsole:\n")
	writeComposeImage(&sb, config, adminConsoleImage)
	sb.WriteString("    restart: unless-stopped\n")
	// Takes the shared grace period from core/shutdownbudget (the longer server stop budget plus
	// headroom); at today's values that is the auth server's budget plus headroom.
	writeStopGracePeriod(&sb,
		fmt.Sprintf("The auth server's value: this service stops within its %ds drain, and a grace",
			wholeSeconds(shutdownbudget.AdminConsoleListenerDrain)),
		"period is a ceiling, not a wait. Compose's default is 10s.")
	writeHardening(&sb, "/tmp is a tmpfs, where Go spills an upload larger than it keeps in memory.")
	sb.WriteString("    depends_on:\n")
	sb.WriteString("      goiabada-authserver:\n")
	sb.WriteString("        condition: service_healthy\n")

	// Always expose ports - for local testing expose to all interfaces,
	// for production bind to localhost only (nginx access)
	sb.WriteString("    ports:\n")
	if behindProxy {
		fmt.Fprintf(&sb, "      - 127.0.0.1:%[1]d:%[1]d\n", config.adminBackend().port)
	} else {
		sb.WriteString("      - 9091:9091\n")
	}

	sb.WriteString("    networks:\n")
	sb.WriteString("      - goiabada-network\n")
	if config.InternalTransport == transportHTTPS {
		sb.WriteString("    volumes:\n")
		fmt.Fprintf(&sb, "      - ./internal-tls/adminconsole:%s:ro\n", internalTLSDir)
		fmt.Fprintf(&sb, "      - ./internal-tls/ca.crt:%s:ro\n", internalCAFile)
	}
	sb.WriteString("    environment:\n")
	writeComposeVariable(&sb, "TZ", "UTC")
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_BASEURL", config.AdminConsoleURL)
	if config.InternalTransport == transportHTTPS {
		config.adminBackend().writeHTTPS("ADMINCONSOLE", func(name, value string) { writeComposeVariable(&sb, name, value) })
	} else {
		writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTP", "0.0.0.0")
		writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP", "9091")
		writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTPS", "")
		writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS", "")
		writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_CERTFILE", "")
		writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_KEYFILE", "")
	}
	writeComposeTrust(&sb, behindProxy, "ADMINCONSOLE")
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LOG_HTTP_REQUESTS", "true")
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LOG_LEVEL", "info")
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_LOG_FORMAT", "text")
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_BASEURL", config.AuthServerURL)
	writeComposeInternalURL(&sb, config)
	sb.WriteString("\n")

	return sb.String()
}

// generateComposeOverride writes docker-compose.override.yml: every secret of the Compose file,
// under the service that reads it. Compose merges the override into the Compose file without being
// asked, service by service and each environment entry by name (probe/compose-override, Compose
// v5.5), so docker compose up -d is unchanged and the Compose file holds no secret. Under a name
// Compose does not look for, the two are merged by naming both, the Compose file first. The values
// go through composeQuote, as the Compose file's do (#396 decisions 14 and 16).
func generateComposeOverride(config *Config, paths outputPaths) string {
	var sb strings.Builder
	description := filepath.Base(paths.description)

	sb.WriteString("# Generated by goiabada-setup\n")
	fmt.Fprintf(&sb, "# Every secret of %s, under the service that reads it. docker compose merges\n", description)
	if composeFindsByItself(paths) {
		fmt.Fprintf(&sb, "# this file into %s without being asked, service by service and each\n", description)
		sb.WriteString("# environment entry by name, so docker compose up -d starts both.\n")
	} else {
		fmt.Fprintf(&sb, "# this file into %s when both are named, that one first, service by service and\n", description)
		sb.WriteString("# each environment entry by name, so this starts both:\n")
		fmt.Fprintf(&sb, "#   %s\n", composeUpCommand(paths))
	}
	fmt.Fprintf(&sb, "# Keep it out of version control, readable by its owner alone; %s holds no\n", description)
	sb.WriteString("# secret.\n\n")
	sb.WriteString("services:\n")

	if e := config.Engine; e.hasServer {
		fmt.Fprintf(&sb, "\n  %s:\n", e.composeService)
		sb.WriteString("    environment:\n")
		writeComposeMapping(&sb, e.composePasswordVariable, config.DBPassword)
	}

	sb.WriteString("\n  goiabada-authserver:\n")
	sb.WriteString("    environment:\n")
	writeComposeVariable(&sb, "GOIABADA_ADMIN_PASSWORD", config.AdminPassword)
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY", config.AuthSessionAuthKey)
	writeComposeVariable(&sb, "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY", config.AuthSessionEncKey)
	for _, line := range aesKeyComment() {
		fmt.Fprintf(&sb, "      # %s\n", line)
	}
	writeComposeVariable(&sb, "GOIABADA_AES_ENCRYPTION_KEY", config.AESEncryptionKey)
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", config.OAuthClientSecret)
	if config.Engine.hasServer {
		writeComposeVariable(&sb, "GOIABADA_DB_PASSWORD", config.DBPassword)
	}

	sb.WriteString("\n  goiabada-adminconsole:\n")
	sb.WriteString("    environment:\n")
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", config.OAuthClientSecret)
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY", config.AdminSessionAuthKey)
	writeComposeVariable(&sb, "GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY", config.AdminSessionEncKey)

	return sb.String()
}

// writeComposeTrust writes one service's proxy trust. Behind the reverse proxy on the host it
// trusts one hop with an explicit empty list, under the comment saying why that is sound: nginx on
// the host and a Cloudflare Tunnel each append the address they received the connection from. A
// list naming 127.0.0.1 would not do, since a Compose service's peer is the Compose network's
// gateway, so the headers would be ignored and every request resolved to it (#396 decision 6).
// server is the variables' infix, AUTHSERVER or ADMINCONSOLE.
func writeComposeTrust(sb *strings.Builder, behindProxy bool, server string) {
	prefix := "GOIABADA_" + server + "_"
	if !behindProxy {
		writeComposeVariable(sb, prefix+"TRUST_PROXY_HEADERS", "false")
		return
	}
	sb.WriteString("      # The reverse proxy on this host, nginx or a Cloudflare Tunnel, appends the address it\n")
	sb.WriteString("      # received each connection from to X-Forwarded-For, so trusting one hop, the rightmost\n")
	sb.WriteString("      # entry, resolves the client with no list. Set the list only for a second proxy hop in\n")
	sb.WriteString("      # front of that one, naming every hop, this service's peer included: the Compose\n")
	sb.WriteString("      # network's gateway, not 127.0.0.1. For Cloudflare's proxy in front of nginx, have nginx\n")
	sb.WriteString("      # resolve Cloudflare instead, as\n")
	sb.WriteString("      # https://goiabada.dev/deploy/client-ip-and-proxy-trust/#cloudflare--nginx shows.\n")
	writeComposeVariable(sb, prefix+"TRUST_PROXY_HEADERS", "true")
	writeComposeVariable(sb, prefix+"TRUSTED_PROXIES", "")
}

// writeStopGracePeriod writes a service's stop_grace_period under the comment lines saying what it
// covers for that service.
func writeStopGracePeriod(sb *strings.Builder, comment ...string) {
	for _, line := range comment {
		fmt.Fprintf(sb, "    # %s\n", line)
	}
	fmt.Fprintf(sb, "    stop_grace_period: %s\n", composeStopGracePeriod)
}

// writeHardening writes a service's posture, the Compose counterpart of the manifest's restricted
// securityContext: the images' own uid and gid, no capabilities, no privileges gained through a
// setuid binary, and a read-only root with a tmpfs at /tmp, under the comment lines saying what
// writes there in that service. Docker applies its default seccomp profile without being asked
// (#396 decisions 1 and 2).
func writeHardening(sb *strings.Builder, tmpComment ...string) {
	sb.WriteString("    # Runs as the image's own uid and gid, 10001, with every capability dropped, no privilege\n")
	sb.WriteString("    # gained through a setuid binary, and a read-only root.\n")
	for _, line := range tmpComment {
		fmt.Fprintf(sb, "    # %s\n", line)
	}
	sb.WriteString("    user: \"10001:10001\"\n")
	sb.WriteString("    cap_drop:\n")
	sb.WriteString("      - ALL\n")
	sb.WriteString("    security_opt:\n")
	sb.WriteString("      - no-new-privileges:true\n")
	sb.WriteString("    read_only: true\n")
	sb.WriteString("    tmpfs:\n")
	sb.WriteString("      - /tmp\n")
}

func writeComposeInternalURL(sb *strings.Builder, config *Config) {
	fmt.Fprintf(sb, "      %s\n", config.internalComment())
	writeComposeVariable(sb, "GOIABADA_AUTHSERVER_INTERNALBASEURL", config.internalURL())
}

// writeComposeVariable writes one entry of a service's list-form environment, quoted whole, so
// the `=` is inside the scalar and the value is read back as it is (compose-spec, services.
// environment; composeQuote). Every entry goes through here, the fixed ones as well as those the
// wizard fills in, so the file writes them all one way.
func writeComposeVariable(sb *strings.Builder, name, value string) {
	fmt.Fprintf(sb, "      - %s\n", composeQuote(name+"="+value))
}

// composeEnvVar is one variable of a database service's environment.
type composeEnvVar struct {
	name, value string
}

// writeComposeMapping writes one entry of a service's mapping-form environment, the form the
// database services use, its value quoted as writeComposeVariable quotes a whole entry.
func writeComposeMapping(sb *strings.Builder, name, value string) {
	fmt.Fprintf(sb, "      %s: %s\n", name, composeQuote(value))
}

// writeComposeImage writes the service's image line, under a comment when it is pinned by digest.
func writeComposeImage(sb *strings.Builder, config *Config, component string) {
	if config.pinsDigests() {
		sb.WriteString("    # Pulled by the digest alone, the one this release pushed, so no registry can change what\n")
		sb.WriteString("    # runs: the tag is there to be read. An upgrade changes the two together.\n")
	}
	fmt.Fprintf(sb, "    image: %s\n", yamlQuote(config.image(component)))
}
