<h1 align="center">
  <a href="https://goiabada.dev/"><img src=".github/readme/goiabada.svg" alt="Goiabada — One sign-in for all your apps." width="100%"></a>
</h1>

<p align="center">
  <strong>Goiabada is a self-hosted OAuth 2.0 authorization server and OpenID Connect (OIDC) provider.</strong><br>
  Written in Go. Run it on a Raspberry Pi, a VPS or a Kubernetes cluster.<br>
  Both <a href="https://hub.docker.com/r/leodip/goiabada/tags?name=1.14.0">Docker images</a> total <strong>under 22 MB</strong> compressed (v1.14.0).
</p>

<h3 align="center">
  <a href="https://goiabada.dev/">Complete docs at goiabada.dev</a>
</h3>

<p align="center">
  <a href="#quickstart">Try it locally</a> &nbsp;·&nbsp;
  <a href="https://goiabada.dev/guides/add-sign-in-to-a-web-app/">Connect an app</a>
</p>

<p align="center">
  <a href="https://github.com/leodip/goiabada/releases/latest"><img src="https://img.shields.io/github/v/release/leodip/goiabada" alt="Latest release"></a>
  <a href="https://github.com/leodip/goiabada/actions/workflows/check.yml"><img src="https://github.com/leodip/goiabada/actions/workflows/check.yml/badge.svg?branch=main" alt="Build and test status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/leodip/goiabada" alt="MIT license"></a>
</p>

<p align="center">
  <a href="site/src/assets/screenshot-signin-card.png"><img src="site/src/assets/screenshot-signin-card.png" width="33%" alt="Goiabada sign-in page with email, password and account recovery"></a>
  <a href="site/src/assets/screenshot-users.png"><img src="site/src/assets/screenshot-users.png" width="65%" alt="Admin console showing the user directory, search and navigation"></a>
</p>

## OAuth 2.0 and OpenID Connect

Point your library at Goiabada’s issuer URL. [OIDC Discovery and OAuth server metadata](https://goiabada.dev/reference/endpoints/discovery-and-jwks/) tell it where to send users, exchange codes and fetch public keys. No Goiabada SDK is required.

- **Sign users in.** Use the authorization code flow with [PKCE](https://goiabada.dev/concepts/pkce/) (`S256`), signed ID tokens and [UserInfo](https://goiabada.dev/reference/endpoints/userinfo/).
- **Authorize API calls.** Request scopes on a user’s behalf or use [client credentials](https://goiabada.dev/reference/endpoints/token/) for a service. Verify JWT access tokens locally with the published keys (JWKS) or check their status with [introspection](https://goiabada.dev/reference/endpoints/introspect/).
- **Control token use.** Rotate refresh tokens, [revoke grants](https://goiabada.dev/reference/endpoints/revoke/) and bind tokens to a client’s key with [DPoP](https://goiabada.dev/concepts/dpop/).
- **Sign users out.** Start [RP-Initiated Logout](https://goiabada.dev/reference/endpoints/logout/) from your app. With [Back-Channel Logout](https://goiabada.dev/reference/endpoints/back-channel-logout/), Goiabada can notify other apps when the session ends.
- **Register clients automatically.** Enable [dynamic client registration](https://goiabada.dev/guides/let-clients-register-themselves-dcr/) for apps such as MCP clients.

The legacy implicit and password grants are disabled by default.

## Quickstart

Try a complete OpenID Connect sign-in without writing any code. The admin console is your first OIDC client.

**Before you start**, [install Docker with Docker Compose](https://docs.docker.com/compose/install/) and make sure Docker is running. You don’t need to install Goiabada or a database beforehand.

### 1. Download and start Goiabada

In an empty directory, run **only the commands for your operating system**. They download the setup wizard, configure SQLite, start both servers and print the generated admin password. This setup uses plain HTTP on localhost and is **for testing only**.

**Linux or macOS** — Open a terminal. Set `PLATFORM` to `linux-amd64`, `linux-arm64` (including Raspberry Pi OS 64-bit), `darwin-arm64` (Apple Silicon) or `darwin-amd64` (Intel).

```bash
PLATFORM=linux-amd64
wizard=goiabada-setup-$PLATFORM
curl -fLO "https://github.com/leodip/goiabada/releases/latest/download/$wizard"
chmod +x "$wizard"
"./$wizard" --type=local --db=sqlite
docker compose up -d
grep GOIABADA_ADMIN_PASSWORD docker-compose.override.yml
```

**Windows** — Open PowerShell in the empty directory and run these commands.

```powershell
$release = "https://github.com/leodip/goiabada/releases/latest/download"
curl.exe -fLO "$release/goiabada-setup-windows-amd64.exe"
.\goiabada-setup-windows-amd64.exe --type=local --db=sqlite
docker compose up -d
Select-String GOIABADA_ADMIN_PASSWORD docker-compose.override.yml
```

### 2. Sign in to the admin console

Open [http://localhost:9091](http://localhost:9091), click **Administration** and sign in as `admin@example.com` with the password from the last command. Under **Clients**, you’ll see the console itself. Register your app alongside it.

Your local issuer is `http://localhost:9090`. Open its [OIDC discovery document](http://localhost:9090/.well-known/openid-configuration) to see the endpoints, scopes and claims available to your app.

[Quickstart](https://goiabada.dev/get-started/quickstart/) · [First sign-in](https://goiabada.dev/get-started/first-sign-in/) · [Web app guide](https://goiabada.dev/guides/add-sign-in-to-a-web-app/) · [SPA and mobile guide](https://goiabada.dev/guides/add-sign-in-to-a-spa-or-mobile-app/)

## What you can build

- **Single sign-on across apps.** Let users move from your dashboard to your billing app without retyping their password. [Require a second factor](https://goiabada.dev/guides/require-two-factor-authentication/) for billing.
- **Permissions for people and services.** Give support staff `invoices:read` through a [role](https://goiabada.dev/concepts/roles/) and a background service `invoices:write`. [Your API can verify access tokens locally](https://goiabada.dev/guides/protect-an-api/).
- **Your brand, 15 languages.** Give each app its own [logo, colors and emails](https://goiabada.dev/guides/customize-the-pages-and-emails/). Users can reset passwords, manage two-factor authentication and end sessions themselves.
- **Automated administration.** Use the [same API as the console](https://goiabada.dev/reference/api/authentication/) to provision users and manage groups. Review sign-ins and administrative changes in the [audit log](https://goiabada.dev/concepts/audit-log/).

## Security and privacy

Goiabada hashes passwords with bcrypt and limits password and one-time code attempts per account. It requires PKCE for public clients and [rotates refresh tokens](https://goiabada.dev/concepts/refresh-tokens/). Reusing a retired refresh token revokes the rest of its family.

The servers send no telemetry. By default, pages load no third-party assets. If you enable [Cloudflare Turnstile](https://goiabada.dev/guides/require-a-turnstile-challenge/), the forms it protects load Cloudflare’s widget.

Read the [security reference](https://goiabada.dev/reference/security/) and [personal data guide](https://goiabada.dev/deploy/personal-data/). **Report vulnerabilities privately** to [leo@goiabada.dev](mailto:leo@goiabada.dev).

## Run in production

Use **Docker Compose** or **native binaries** on a single host, or run [multiple replicas on Kubernetes](https://goiabada.dev/deploy/kubernetes/high-availability/). The [setup wizard](https://goiabada.dev/deploy/setup-wizard/) generates the configuration. Keep accounts in your own SQLite, PostgreSQL, MySQL or SQL Server database.

Each Docker image contains a Go binary and CA certificates, with no shell or package manager. The [v1.14.0 images](https://hub.docker.com/r/leodip/goiabada/tags?name=1.14.0) have a combined compressed size of **20.3 MB on ARM64** and **21.9 MB on AMD64**.

[Compare deployment methods](https://goiabada.dev/deploy/choose-a-method/) · [Production checklist](https://goiabada.dev/deploy/production-checklist/) · [Prometheus monitoring](https://goiabada.dev/deploy/monitoring/)

---

[Goiabada](https://goiabada.dev/about/) takes its name from a Brazilian guava sweet. The first two letters are a nod to Go.

[Contribute](https://goiabada.dev/about/contributing/) · [Ask a question](https://github.com/leodip/goiabada/discussions) · [Report a bug](https://github.com/leodip/goiabada/issues) · [MIT license](LICENSE)
