# Checking a Goiabada agreement

- **Standards:** where a decision cites an RFC or OpenID Connect section, read it and
  check it says what the decision says. Departing from a MUST the user did not decide
  explicitly is a finding.
- **Conventions with their own docs:** API errors follow
  `site/src/content/docs/reference/api/errors.mdx`, with message keys in
  `src/core/i18n/error_codes.go`; API operations are in
  `src/authserver/web/openapi.yaml`. Check every error code, route and field the
  agreement names against them.
- **Four engines:** a claim about storage must hold on SQLite, MySQL, PostgreSQL and
  SQL Server.
- **What the agreement names must exist:** the docs pages, the specs under
  `e2e/playwright/tests/`, and the settings or features a decision copies.
