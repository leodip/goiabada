package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/core/builtin"
)

// seedRecoverAdminConsoleClient creates admin-console-client on db with the given redirect,
// sign-out redirect and account return URIs, as the first start seeds it.
func seedRecoverAdminConsoleClient(t *testing.T, db data.Database, redirectURIs, postLogoutURIs, accountReturnURIs []string) *record.Client {
	t.Helper()
	ctx := context.Background()
	client := &record.Client{
		ClientIdentifier:                        builtin.AdminConsoleClientIdentifier,
		Description:                             "Admin console client (system-level)",
		DisplayName:                             "Admin console",
		Enabled:                                 true,
		AuthorizationCodeEnabled:                true,
		ClientCredentialsEnabled:                true,
		AdministrativeScopesAllowed:             true,
		RememberConsent:                         true,
		DefaultACRLevel:                         record.ACRLevel2Optional,
		IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
		IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
	}
	require.NoError(t, db.CreateClient(ctx, nil, client))
	for _, uri := range redirectURIs {
		require.NoError(t, db.CreateRedirectURI(ctx, nil, &record.RedirectURI{
			ClientID: client.ID,
			URI:      uri,
		}))
	}
	for _, uri := range postLogoutURIs {
		require.NoError(t, db.CreatePostLogoutRedirectURI(ctx, nil, &record.PostLogoutRedirectURI{
			ClientID: client.ID,
			URI:      uri,
		}))
	}
	for _, uri := range accountReturnURIs {
		require.NoError(t, db.CreateAccountReturnURI(ctx, nil, &record.AccountReturnURI{
			ClientID: client.ID,
			URI:      uri,
		}))
	}
	return client
}

func runMainProcessOutput(t *testing.T, decoy string, env []string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), mainProcessBound)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = withCoverDir(append([]string{
		runMainMarker + "=1",
		"GOIABADA_DB_TYPE=sqlite",
		"GOIABADA_DB_DSN=file:" + decoy,
	}, env...))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("main did not exit within %s\nstdout: %s\nstderr: %s", mainProcessBound, stdout.String(), stderr.String())
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, stdout.String(), stderr.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	default:
		t.Fatalf("running main: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
		return -1, "", ""
	}
}

func TestParseRecoverArgs_RegisterAdminConsoleURIs(t *testing.T) {
	base := config.DatabaseConfig{Type: "sqlite"}

	t.Run("alone needs no email", func(t *testing.T) {
		inv, err := parseRecoverArgs([]string{"--register-admin-console-uris"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{registerAdminConsoleURIs: true, database: base}, inv)
	})

	t.Run("beside --disable-turnstile needs no email", func(t *testing.T) {
		inv, err := parseRecoverArgs([]string{"--register-admin-console-uris", "--disable-turnstile"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{
			disableTurnstile:         true,
			registerAdminConsoleURIs: true,
			database:                 base,
		}, inv)
	})

	t.Run("beside --email and a user action", func(t *testing.T) {
		inv, err := parseRecoverArgs([]string{
			"--register-admin-console-uris", "--email", "admin@example.com", "--grant-manage",
		}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{
			email:                    "admin@example.com",
			grantManage:              true,
			registerAdminConsoleURIs: true,
			database:                 base,
		}, inv)
	})

	t.Run("--email with only --register-admin-console-uris is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--email", "admin@example.com", "--register-admin-console-uris"}, base)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing to do for the user --email names")
		assert.Contains(t, err.Error(), "leave --email out")
	})

	t.Run("--email with both non-user actions and no user action is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{
			"--email", "admin@example.com", "--disable-turnstile", "--register-admin-console-uris",
		}, base)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing to do for the user --email names")
	})

	t.Run("a value typed after the flag as positional argument is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--register-admin-console-uris", "https://admin.example.com"}, base)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not a flag recover takes as a positional argument")
	})

	t.Run("a URL assigned with = to the boolean flag is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--register-admin-console-uris=https://admin.example.com"}, base)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid value")
		assert.Contains(t, err.Error(), "--register-admin-console-uris")
	})

	t.Run("no action at all names --register-admin-console-uris", func(t *testing.T) {
		_, err := parseRecoverArgs(nil, base)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--register-admin-console-uris")
	})

	t.Run("undefined flag lists --register-admin-console-uris", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--nope"}, base)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--register-admin-console-uris")
	})
}

func TestRecoverUsage_NamesRegisterAdminConsoleURIsAndConfiguration(t *testing.T) {
	assert.Regexp(t, `(?m)^  --register-admin-console-uris\s`, recoverUsage)
	assert.Contains(t, recoverUsage, "goiabada-authserver recover --register-admin-console-uris")
	assert.Contains(t, recoverUsage, "works from the configuration it is run with")
	assert.Contains(t, recoverUsage, "GOIABADA_ADMINCONSOLE_BASEURL")
	assert.Contains(t, recoverUsage, "--adminconsole-baseurl")
}

func TestRecover_RegisterAdminConsoleURIs_OutputAndExitStatus(t *testing.T) {
	t.Parallel()
	t.Run("added all three addresses with no other addresses prints URL, lists and zero counts", func(t *testing.T) {
		t.Parallel()
		db, _ := newRecoverDatabase(t)
		console := seedRecoverAdminConsoleClient(t, db, nil, nil, nil)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		require.Equal(t, migrateExitOK, code, stderr)
		assert.Empty(t, stderr)
		assert.Contains(t, stdout, "https://admin.example.com")
		assert.Contains(t, stdout, "redirect URIs: added https://admin.example.com/auth/callback (0 other addresses kept)")
		assert.Contains(t, stdout, "sign-out redirect URIs: added https://admin.example.com (0 other addresses kept)")
		assert.Contains(t, stdout, "account return URIs: added https://admin.example.com (0 other addresses kept)")
		assert.NotContains(t, stdout, "recovered")
		assert.Equal(t, []string{audit.EventUpdatedRedirectURIs, audit.EventUpdatedPostLogoutRedirectURIs, audit.EventUpdatedAccountReturnURIs}, recorder.events)
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[0])
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[1])
		assert.Equal(t, map[string]interface{}{"client_id": console.ID, "command": recovery.Actor}, recorder.details[2])
	})

	t.Run("other addresses kept are counted on each list", func(t *testing.T) {
		t.Parallel()
		db, _ := newRecoverDatabase(t)
		seedRecoverAdminConsoleClient(t, db,
			[]string{"https://old.example.com/auth/callback"},
			[]string{"https://old-1.example.com", "https://old-2.example.com"},
			[]string{"https://old-a.example.com", "https://old-b.example.com", "https://old-c.example.com"},
		)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		require.Equal(t, migrateExitOK, code, stderr)
		assert.Contains(t, stdout, "https://admin.example.com")
		assert.Contains(t, stdout, "redirect URIs: added https://admin.example.com/auth/callback (1 other address kept)")
		assert.Contains(t, stdout, "sign-out redirect URIs: added https://admin.example.com (2 other addresses kept)")
		assert.Contains(t, stdout, "account return URIs: added https://admin.example.com (3 other addresses kept)")
	})

	t.Run("all three addresses already there names URL, counts retained entries and writes nothing", func(t *testing.T) {
		t.Parallel()
		db, _ := newRecoverDatabase(t)
		seedRecoverAdminConsoleClient(t, db,
			[]string{"https://old.example.com/auth/callback", "https://admin.example.com/auth/callback"},
			[]string{"https://old-1.example.com", "https://old-2.example.com", "https://admin.example.com"},
			[]string{"https://old-a.example.com", "https://admin.example.com"},
		)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		require.Equal(t, migrateExitOK, code, stderr)
		assert.Contains(t, stdout, "https://admin.example.com")
		assert.Contains(t, stdout, "already has all three addresses")
		assert.Contains(t, stdout, "no URI list was changed")
		assert.NotContains(t, stdout, "nothing was changed")
		assert.Contains(t, stdout, "redirect URIs: https://admin.example.com/auth/callback was already registered (1 other address kept)")
		assert.Contains(t, stdout, "sign-out redirect URIs: https://admin.example.com was already registered (2 other addresses kept)")
		assert.Contains(t, stdout, "account return URIs: https://admin.example.com was already registered (1 other address kept)")
		assert.Empty(t, recorder.events)
	})

	t.Run("list already at 60 adds the 61st and notes next save must remove entries", func(t *testing.T) {
		t.Parallel()
		db, _ := newRecoverDatabase(t)
		sixtyRedirects := make([]string, record.RedirectURIsMaxPerClient)
		sixtyAccountReturns := make([]string, record.RedirectURIsMaxPerClient)
		for i := range record.RedirectURIsMaxPerClient {
			sixtyRedirects[i] = fmt.Sprintf("https://old-%02d.example.com/auth/callback", i)
			sixtyAccountReturns[i] = fmt.Sprintf("https://old-%02d.example.com", i)
		}
		seedRecoverAdminConsoleClient(t, db, sixtyRedirects, nil, sixtyAccountReturns)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		require.Equal(t, migrateExitOK, code, stderr)
		assert.Contains(t, stdout, "https://admin.example.com")
		assert.Contains(t, stdout, "60 other addresses kept")
		assert.Contains(t, stdout, "note: redirect URIs now holds 61 addresses")
		assert.Contains(t, stdout, "note: account return URIs now holds 61 addresses")
		assert.Contains(t, stdout, "remove entries")
	})

	t.Run("refused URL without @ repeats URL and names setting and rule with exit 1", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name     string
			url      string
			ruleHint string
		}{
			{"plain http off loopback", "http://admin.example.com", "plain http"},
			{"fragment on path", "https://admin.example.com/#frag", "absolute URI"},
			{"cannot be parsed", "https://admin.example.com#frag", "not a valid URI"},
			{"reserved query param", "https://admin.example.com?code=1", "reserved"},
			{"whitespace-only value", "   ", `"   "`},
			{"empty value", "", `""`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				db, _ := newRecoverDatabase(t)
				seedRecoverAdminConsoleClient(t, db, nil, nil, nil)
				recorder := &recoverAuditRecorder{}

				code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
					registerAdminConsoleURIs: true,
					adminConsoleBaseURL:      tc.url,
				})

				assert.Equal(t, migrateExitError, code)
				assert.Empty(t, stdout)
				assert.Contains(t, stderr, "GOIABADA_ADMINCONSOLE_BASEURL")
				assert.Contains(t, stderr, tc.url, "refusal repeats a URL holding no @")
				assert.Contains(t, stderr, tc.ruleHint)
				assert.Empty(t, recorder.events)
			})
		}
	})

	// Decision 14: a URL containing @ anywhere is never repeated on stderr, and a parser's own
	// error text is never printed, so credentials in an unparseable URL cannot leak to stderr.
	t.Run("refused URL with @ omits URL, password and parser error text", func(t *testing.T) {
		t.Parallel()
		const secret = "s3cr3t-P@ss-token"
		for _, tc := range []struct {
			name string
			url  string
		}{
			{"userinfo on valid URL", "https://alice:" + secret + "@admin.example.com"},
			{"unparseable URL with password", "https://alice:" + secret + "@bad host:notaport/\x7f"},
			{"at-sign in path with fragment", "https://admin.example.com/user@tenant#frag"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				db, _ := newRecoverDatabase(t)
				seedRecoverAdminConsoleClient(t, db, nil, nil, nil)
				recorder := &recoverAuditRecorder{}

				code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
					registerAdminConsoleURIs: true,
					adminConsoleBaseURL:      tc.url,
				})

				assert.Equal(t, migrateExitError, code)
				assert.Empty(t, stdout)
				assert.Contains(t, stderr, "GOIABADA_ADMINCONSOLE_BASEURL")
				assert.NotContains(t, stderr, tc.url, "must not repeat any URL containing @")
				assert.NotContains(t, stderr, secret, "must not leak password")
				assert.NotContains(t, stderr, "admin.example.com", "must not repeat URL host when @ is present")
				assert.NotContains(t, stderr, "parse \"", "must not print Go url.Parse parser error text")
				assert.Empty(t, recorder.events)
			})
		}
	})

	t.Run("database with no admin-console-client exits 1 and writes nothing", func(t *testing.T) {
		t.Parallel()
		db, _ := newRecoverDatabase(t)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		assert.Equal(t, migrateExitError, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, builtin.AdminConsoleClientIdentifier)
		assert.Empty(t, recorder.events)
	})
}

// TestMain_RecoverAdminConsoleURIsThroughProcess exercises the real main() entry point:
// reading the console URL from --adminconsole-baseurl before recover (overriding the env var),
// reading it from GOIABADA_ADMINCONSOLE_BASEURL when no flag is given, returning exit 2 before
// opening anything on malformed command lines or malformed base URLs (#713), and returning exit 1
// when recover itself refuses a syntactically valid console URL (such as plain http off loopback).
func TestMain_RecoverAdminConsoleURIsThroughProcess(t *testing.T) {
	t.Parallel()
	t.Run("flag before recover overrides GOIABADA_ADMINCONSOLE_BASEURL", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		console := seedRecoverAdminConsoleClient(t, db, nil, nil, nil)

		code, stdout, stderr := runMainProcessOutput(t, decoy,
			[]string{"GOIABADA_ADMINCONSOLE_BASEURL=https://from-env.example.com"},
			"--adminconsole-baseurl=https://from-flag.example.com",
			"recover", "--db-dsn=file:"+target, "--register-admin-console-uris",
		)

		require.Equal(t, migrateExitOK, code, "stderr: %s", stderr)
		assert.NoFileExists(t, decoy)
		assert.Contains(t, stdout, "https://from-flag.example.com")
		assert.NotContains(t, stdout, "https://from-env.example.com")

		require.NoError(t, db.ClientLoadRedirectURIs(context.Background(), nil, console))
		require.NoError(t, db.ClientLoadPostLogoutRedirectURIs(context.Background(), nil, console))
		require.NoError(t, db.ClientLoadAccountReturnURIs(context.Background(), nil, console))
		require.Len(t, console.RedirectURIs, 1)
		assert.Equal(t, "https://from-flag.example.com/auth/callback", console.RedirectURIs[0].URI)
		require.Len(t, console.PostLogoutRedirectURIs, 1)
		assert.Equal(t, "https://from-flag.example.com", console.PostLogoutRedirectURIs[0].URI)
		require.Len(t, console.AccountReturnURIs, 1)
		assert.Equal(t, "https://from-flag.example.com", console.AccountReturnURIs[0].URI)
	})

	t.Run("GOIABADA_ADMINCONSOLE_BASEURL is used when no flag is given", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		console := seedRecoverAdminConsoleClient(t, db, nil, nil, nil)

		code, stdout, stderr := runMainProcessOutput(t, decoy,
			[]string{"GOIABADA_ADMINCONSOLE_BASEURL=https://from-env.example.com"},
			"recover", "--db-dsn=file:"+target, "--register-admin-console-uris",
		)

		require.Equal(t, migrateExitOK, code, "stderr: %s", stderr)
		assert.NoFileExists(t, decoy)
		assert.Contains(t, stdout, "https://from-env.example.com")

		require.NoError(t, db.ClientLoadRedirectURIs(context.Background(), nil, console))
		require.NoError(t, db.ClientLoadPostLogoutRedirectURIs(context.Background(), nil, console))
		require.NoError(t, db.ClientLoadAccountReturnURIs(context.Background(), nil, console))
		require.Len(t, console.RedirectURIs, 1)
		assert.Equal(t, "https://from-env.example.com/auth/callback", console.RedirectURIs[0].URI)
		require.Len(t, console.PostLogoutRedirectURIs, 1)
		assert.Equal(t, "https://from-env.example.com", console.PostLogoutRedirectURIs[0].URI)
		require.Len(t, console.AccountReturnURIs, 1)
		assert.Equal(t, "https://from-env.example.com", console.AccountReturnURIs[0].URI)
	})

	t.Run("malformed command lines exit 2 and open nothing", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"--email with only --register-admin-console-uris", []string{"recover", "--email", "admin@example.com", "--register-admin-console-uris"}},
			{"value typed after flag", []string{"recover", "--register-admin-console-uris", "https://admin.example.com"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
				args := append(append([]string{}, tc.args...), "--db-dsn=file:"+target)

				code, _, stderr := runMainProcessOutput(t, decoy, nil, args...)

				assert.Equal(t, migrateExitUsage, code, "stderr: %s", stderr)
				assert.NoFileExists(t, target)
				assert.NoFileExists(t, decoy)
			})
		}
	})

	t.Run("refused console URL with password and parse error exits 2 at config load without leaking password", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		seedRecoverAdminConsoleClient(t, db, nil, nil, nil)
		const badSecret = "very-secret-console-pw"

		code, stdout, stderr := runMainProcessOutput(t, decoy,
			[]string{"GOIABADA_ADMINCONSOLE_BASEURL=https://admin:" + badSecret + "@bad host:xyz/\x7f"},
			"recover", "--db-dsn=file:"+target, "--register-admin-console-uris",
		)

		assert.Equal(t, migrateExitUsage, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "GOIABADA_ADMINCONSOLE_BASEURL")
		assert.NotContains(t, stderr, badSecret)
		assert.NotContains(t, stderr, "parse \"")
	})

	t.Run("plain http console URL off loopback exits 1 and repeats the URL", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		seedRecoverAdminConsoleClient(t, db, nil, nil, nil)

		code, stdout, stderr := runMainProcessOutput(t, decoy,
			[]string{"GOIABADA_ADMINCONSOLE_BASEURL=http://admin.example.com"},
			"recover", "--db-dsn=file:"+target, "--register-admin-console-uris",
		)

		assert.Equal(t, migrateExitError, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "GOIABADA_ADMINCONSOLE_BASEURL")
		assert.Contains(t, stderr, "http://admin.example.com")
	})

	t.Run("whitespace-only flag value exits 2 at config load and writes nothing", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		console := seedRecoverAdminConsoleClient(t, db, nil, nil, nil)

		code, stdout, stderr := runMainProcessOutput(t, decoy, nil,
			"--adminconsole-baseurl=   ",
			"recover", "--db-dsn=file:"+target, "--register-admin-console-uris",
		)

		assert.Equal(t, migrateExitUsage, code)
		assert.Empty(t, stdout)
		assert.Equal(t, "malformed configuration: GOIABADA_ADMINCONSOLE_BASEURL (--adminconsole-baseurl): it is not a valid http or https URL\n", stderr)

		require.NoError(t, db.ClientLoadRedirectURIs(context.Background(), nil, console))
		require.NoError(t, db.ClientLoadPostLogoutRedirectURIs(context.Background(), nil, console))
		require.NoError(t, db.ClientLoadAccountReturnURIs(context.Background(), nil, console))
		assert.Empty(t, console.RedirectURIs)
		assert.Empty(t, console.PostLogoutRedirectURIs)
		assert.Empty(t, console.AccountReturnURIs)
	})
}

func TestRecover_RegisterAdminConsoleURIs_WithDisableTurnstileAndUserAction(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	turnTurnstileOn(t, db)
	seedRecoverAdminConsoleClient(t, db, nil, nil, nil)
	recorder := &recoverAuditRecorder{}

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email:                    "admin@example.com",
		grantManage:              true,
		disableTurnstile:         true,
		registerAdminConsoleURIs: true,
		adminConsoleBaseURL:      "https://admin.example.com",
	})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "turnstile challenge turned off")
	assert.Contains(t, stdout, "https://admin.example.com")
	assert.Contains(t, stdout, "recovered admin@example.com")
	assert.Contains(t, stdout, "redirect URIs: added https://admin.example.com/auth/callback")
	assert.Contains(t, stdout, "sign-out redirect URIs: added https://admin.example.com")
	assert.Contains(t, stdout, "account return URIs: added https://admin.example.com")
}

func TestRecover_RegisterAdminConsoleURIs_CombinedNoChangeScoping(t *testing.T) {
	t.Run("turnstile turned off while all three console addresses are already present reports counts and scopes no-change to URI lists", func(t *testing.T) {
		db, _ := newRecoverDatabase(t)
		turnTurnstileOn(t, db)
		seedRecoverAdminConsoleClient(t, db,
			[]string{"https://old.example.com/auth/callback", "https://admin.example.com/auth/callback"},
			[]string{"https://old-1.example.com", "https://old-2.example.com", "https://admin.example.com"},
			[]string{"https://old-a.example.com", "https://admin.example.com"},
		)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			disableTurnstile:         true,
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		require.Equal(t, migrateExitOK, code, stderr)
		assert.Contains(t, stdout, "turnstile challenge turned off")
		assert.Contains(t, stdout, "no URI list was changed")
		assert.NotContains(t, stdout, "nothing was changed")
		assert.Contains(t, stdout, "redirect URIs: https://admin.example.com/auth/callback was already registered (1 other address kept)")
		assert.Contains(t, stdout, "sign-out redirect URIs: https://admin.example.com was already registered (2 other addresses kept)")
		assert.Contains(t, stdout, "account return URIs: https://admin.example.com was already registered (1 other address kept)")
		assert.Equal(t, []string{audit.EventUpdatedTurnstileSettings}, recorder.events)
	})

	t.Run("console addresses added while turnstile is already off scopes no-change to turnstile setting", func(t *testing.T) {
		db, _ := newRecoverDatabase(t)
		seedRecoverAdminConsoleClient(t, db,
			[]string{"https://old.example.com/auth/callback"},
			[]string{"https://old-1.example.com", "https://old-2.example.com"},
			[]string{"https://old-a.example.com"},
		)
		recorder := &recoverAuditRecorder{}

		code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
			disableTurnstile:         true,
			registerAdminConsoleURIs: true,
			adminConsoleBaseURL:      "https://admin.example.com",
		})

		require.Equal(t, migrateExitOK, code, stderr)
		assert.Contains(t, stdout, "the turnstile challenge was already off, so the turnstile setting was not changed")
		assert.NotContains(t, stdout, "nothing was changed")
		assert.Contains(t, stdout, "redirect URIs: added https://admin.example.com/auth/callback (1 other address kept)")
		assert.Contains(t, stdout, "sign-out redirect URIs: added https://admin.example.com (2 other addresses kept)")
		assert.Contains(t, stdout, "account return URIs: added https://admin.example.com (1 other address kept)")
		assert.Equal(t, []string{audit.EventUpdatedRedirectURIs, audit.EventUpdatedPostLogoutRedirectURIs, audit.EventUpdatedAccountReturnURIs}, recorder.events)
	})
}
