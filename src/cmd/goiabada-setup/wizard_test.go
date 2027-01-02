package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/leodip/goiabada/core/errs"
)

// connectionCall is one call of the wizard's connection check: the database, and the TLS mode and
// CA file it is dialled with.
type connectionCall struct {
	engine, host, port, name, user, password, tlsMode, caFile string //nolint:unused // compared whole with ==, which the linter does not count as a read
}

// testWizard is a wizard over a scripted prompter writing into a fresh directory, whose connection
// check records its calls and answers from results in order, true once they run out.
func testWizard(t *testing.T, flags *CLIFlags, steps []scriptedStep, results ...bool) (*wizard, *scriptedPrompter, *bytes.Buffer, *[]connectionCall) {
	t.Helper()
	if flags.Output == "" {
		flags.Output = t.TempDir()
	}
	in := &scriptedPrompter{t: t, steps: steps}
	var buf bytes.Buffer
	w := newWizard(flags, in, &console{w: &buf})
	// A password file named - reads this rather than the test binary's own standard input.
	w.stdin = strings.NewReader("")
	calls := &[]connectionCall{}
	w.testConnection = func(_ *console, c *Config) bool {
		*calls = append(*calls, connectionCall{c.Engine.name, c.DBHost, c.DBPort, c.DBName, c.DBUsername, c.DBPassword, c.DBTLSMode, c.DBTLSCAFile})
		if len(results) == 0 {
			return true
		}
		ok := results[0]
		results = results[1:]
		return ok
	}
	return w, in, &buf, calls
}

var headingPattern = regexp.MustCompile(`(?m)^STEP (\d+): (.+)\n(-+)$`)

// headings reads the step headings out of the wizard's output and fails the test unless they are
// numbered 1, 2, 3 and so on in order, each underlined to its own length.
func headings(t *testing.T, output string) (numbers []int, titles []string) {
	t.Helper()
	for _, m := range headingPattern.FindAllStringSubmatch(output, -1) {
		number, _ := strconv.Atoi(m[1])
		numbers = append(numbers, number)
		titles = append(titles, m[2])
		if len(m[3]) != len("STEP "+m[1]+": "+m[2]) {
			t.Errorf("heading %q is underlined with %d dashes", m[2], len(m[3]))
		}
	}
	return numbers, titles
}

func assertNumberedFromOne(t *testing.T, numbers []int) {
	t.Helper()
	for i, number := range numbers {
		if number != i+1 {
			t.Errorf("headings are numbered %v, want 1 to %d with no gap or repeat", numbers, len(numbers))
			return
		}
	}
}

func assertNothingWritten(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("wrote %v, want nothing", entryNames(entries))
	}
}

// interactiveScript answers every prompt the wizard asks for a deployment type and engine, taking
// the defaults the Config below expects, and confirming the write.
func interactiveScript(d *deployment, e *engine) []scriptedStep {
	steps := []scriptedStep{
		{prompt: "Select deployment type [1-4]", answer: d.number},
		{prompt: "Select database [1-", answer: e.number},
	}
	if d.asksURLs {
		steps = append(steps,
			scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "https://auth.example.org"},
			scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com) [https://admin.example.org]: ", answer: ""},
		)
	}
	if d.kind == deploymentProduction || d.kind == deploymentKubernetes {
		steps = append(steps, scriptedStep{prompt: internalTransportPrompt})
	}
	if d.asksNamespace {
		steps = append(steps,
			scriptedStep{prompt: "Namespace [goiabada]: ", answer: ""},
			scriptedStep{prompt: createNamespacePrompt, answer: ""},
		)
	}
	if d.asksRouting {
		steps = append(steps,
			scriptedStep{prompt: routingPrompt, answer: ""},
			scriptedStep{prompt: trafficPolicyPrompt, answer: ""},
			scriptedStep{prompt: networkPolicyPrompt, answer: ""},
		)
	}
	if d.kind == deploymentKubernetes {
		steps = append(steps, scriptedStep{prompt: replicasPrompt, answer: ""})
	}
	if d.kind == deploymentNative {
		steps = append(steps, scriptedStep{prompt: localProxyPrompt, answer: ""})
	}
	// The rate limiter is on by default but for Kubernetes, whose default traffic policy, Cluster,
	// turns it off.
	switch d.kind {
	case deploymentProduction, deploymentNative:
		steps = append(steps, scriptedStep{prompt: rateLimiterOnPrompt, answer: ""})
	case deploymentKubernetes:
		steps = append(steps, scriptedStep{prompt: rateLimiterOffPrompt, answer: ""})
	}
	if d.kind == deploymentKubernetes {
		steps = append(steps, scriptedStep{prompt: metricsPrompt, answer: ""})
	}
	if d.asksImages {
		steps = append(steps, scriptedStep{prompt: imageRepositoryPrompt, answer: ""})
	}
	if d.kind == deploymentKubernetes {
		steps = append(steps,
			scriptedStep{prompt: imagePullSecretPrompt, answer: ""},
			scriptedStep{prompt: labelsPrompt, answer: ""},
			scriptedStep{prompt: annotationsPrompt, answer: ""},
		)
	}
	defaultEmail := "admin@example.com"
	if d.asksURLs {
		defaultEmail = "admin@example.org"
	}
	steps = append(steps,
		scriptedStep{prompt: "Sign in with (email, username, email_or_username) [email]: ", answer: ""},
		scriptedStep{prompt: "Admin email [" + defaultEmail + "]: ", answer: ""},
		scriptedStep{prompt: "Admin password [generated]: ", hidden: true, answer: "Str0ng-Passw0rd!"},
	)
	switch {
	case e.hasServer && d.externalDatabase:
		steps = append(steps,
			scriptedStep{prompt: "Database host [", answer: "db.internal"},
			scriptedStep{prompt: "Database port [" + e.defaultPort + "]: ", answer: ""},
			scriptedStep{prompt: "Database name [goiabada]: ", answer: ""},
			scriptedStep{prompt: "Database username [" + e.defaultUser + "]: ", answer: ""},
			scriptedStep{prompt: "Database password [generated]: ", hidden: true, answer: "db-secret"},
			scriptedStep{prompt: tlsModePrompt, answer: ""},
			scriptedStep{prompt: "Test database connection? [Y/n]: ", answer: ""},
		)
	case e.hasServer:
		steps = append(steps, scriptedStep{prompt: "Database password [generated]: ", hidden: true, answer: "db-secret"})
	}
	return append(steps, scriptedStep{prompt: "Generate configuration files? [Y/n]: ", answer: ""})
}

// Every deployment type, with SQLite where it accepts it and with a server engine, runs to its file
// with its steps numbered 1 to n. Local testing read 1, 2, 4, 5, 6 and production with a server
// engine 1, 2, 3, 4, 5, 5, 6 while each branch numbered its own headings (#430).
func TestWizard_EveryDeploymentTypeRunsToItsFile(t *testing.T) {
	cases := []struct {
		deployment deploymentType
		engine     string
		titles     []string
	}{
		{deploymentLocal, "sqlite", []string{"Deployment type", "Database type", "Container images", "Admin credentials", "Generating credentials", "Generating configuration"}},
		{deploymentLocal, "mysql", []string{"Deployment type", "Database type", "Container images", "Admin credentials", "Database password", "Generating credentials", "Generating configuration"}},
		{deploymentProduction, "sqlite", []string{"Deployment type", "Database type", "Domain names", "Internal transport", "Rate limiter", "Container images", "Admin credentials", "Generating credentials", "Generating configuration"}},
		{deploymentProduction, "postgres", []string{"Deployment type", "Database type", "Domain names", "Internal transport", "Rate limiter", "Container images", "Admin credentials", "Database password", "Generating credentials", "Generating configuration"}},
		{deploymentKubernetes, "postgres", []string{"Deployment type", "Database type", "Domain names", "Internal transport", "Kubernetes namespace", "Namespace creation", "Routing", "Gateway traffic policy", "Network policy", "Replicas", "Rate limiter", "Metrics", "Container images", "Labels and annotations", "Admin credentials", "Database connection", "Generating credentials", "Generating configuration"}},
		{deploymentKubernetes, "mssql", []string{"Deployment type", "Database type", "Domain names", "Internal transport", "Kubernetes namespace", "Namespace creation", "Routing", "Gateway traffic policy", "Network policy", "Replicas", "Rate limiter", "Metrics", "Container images", "Labels and annotations", "Admin credentials", "Database connection", "Generating credentials", "Generating configuration"}},
		{deploymentNative, "sqlite", []string{"Deployment type", "Database type", "Domain names", "Reverse proxy", "Rate limiter", "Admin credentials", "Generating credentials", "Generating configuration"}},
		{deploymentNative, "mysql", []string{"Deployment type", "Database type", "Domain names", "Reverse proxy", "Rate limiter", "Admin credentials", "Database connection", "Generating credentials", "Generating configuration"}},
	}
	for _, tc := range cases {
		d := deployments[tc.deployment]
		e := testEngine(tc.engine)
		t.Run(d.name+"-"+e.name, func(t *testing.T) {
			w, in, out, calls := testWizard(t, &CLIFlags{}, interactiveScript(d, e))
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()

			numbers, titles := headings(t, out.String())
			assertNumberedFromOne(t, numbers)
			if !slices.Equal(titles, tc.titles) {
				t.Errorf("headings %q, want %q", titles, tc.titles)
			}

			c := w.config
			if c.Deployment != d || c.Engine != e {
				t.Errorf("config is %s on %s, want %s on %s", c.Deployment.name, c.Engine.name, d.name, e.name)
			}
			wantAuth, wantAdmin, wantEmail := "http://localhost:9090", "http://localhost:9091", "admin@example.com"
			if d.asksURLs {
				wantAuth, wantAdmin, wantEmail = "https://auth.example.org", "https://admin.example.org", "admin@example.org"
			}
			if c.AuthServerURL != wantAuth || c.AdminConsoleURL != wantAdmin || c.AdminEmail != wantEmail {
				t.Errorf("URLs and email are %q, %q, %q; want %q, %q, %q",
					c.AuthServerURL, c.AdminConsoleURL, c.AdminEmail, wantAuth, wantAdmin, wantEmail)
			}
			if c.AdminPassword != "Str0ng-Passw0rd!" {
				t.Errorf("admin password is %q", c.AdminPassword)
			}
			wantNamespace := ""
			if d.asksNamespace {
				wantNamespace = "goiabada"
			}
			if c.K8sNamespace != wantNamespace {
				t.Errorf("namespace is %q, want %q", c.K8sNamespace, wantNamespace)
			}

			var wantCalls []connectionCall
			switch {
			case e.hasServer && d.externalDatabase:
				want := connectionCall{e.name, "db.internal", e.defaultPort, "goiabada", e.defaultUser, "db-secret", "prefer", ""}
				got := connectionCall{e.name, c.DBHost, c.DBPort, c.DBName, c.DBUsername, c.DBPassword, c.DBTLSMode, c.DBTLSCAFile}
				if got != want {
					t.Errorf("database is %+v, want %+v", got, want)
				}
				wantCalls = []connectionCall{want}
			case e.hasServer:
				if c.DBPassword != "db-secret" || c.DBHost != "" || c.DBPort != e.defaultPort {
					t.Errorf("database is %q:%q with password %q, want no host, port %q and \"db-secret\"",
						c.DBHost, c.DBPort, c.DBPassword, e.defaultPort)
				}
			default:
				if c.DBHost != "" || c.DBPort != "" || c.DBPassword != "" {
					t.Errorf("SQLite has database fields %q, %q, %q", c.DBHost, c.DBPort, c.DBPassword)
				}
			}
			if !slices.Equal(*calls, wantCalls) {
				t.Errorf("connection checks %+v, want %+v", *calls, wantCalls)
			}
			for name, value := range map[string]string{
				"auth session auth key": c.AuthSessionAuthKey, "auth session encryption key": c.AuthSessionEncKey,
				"admin session auth key": c.AdminSessionAuthKey, "admin session encryption key": c.AdminSessionEncKey,
				"AES key": c.AESEncryptionKey, "OAuth client secret": c.OAuthClientSecret,
			} {
				if value == "" {
					t.Errorf("the %s was not generated", name)
				}
			}

			wantPath := filepath.Join(w.flags.Output, d.outputFile)
			if w.paths.description != wantPath {
				t.Errorf("output path %q, want %q", w.paths.description, wantPath)
			}
			written, err := os.ReadFile(wantPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(written) != descriptionOf(c) {
				t.Errorf("%s is not the generator's output for the Config", d.outputFile)
			}
			if !strings.Contains(out.String(), "SETUP COMPLETE!") {
				t.Errorf("no completion message:\n%s", out)
			}
		})
	}
}

func TestWizard_TheAbortWritesNothing(t *testing.T) {
	d, e := deployments[deploymentKubernetes], testEngine("postgres")
	full := interactiveScript(d, e)
	cases := map[string][]scriptedStep{
		"at the first prompt": {{prompt: "Select deployment type", err: errAborted}},
		"at an answer halfway": append(slices.Clone(full[:5]),
			scriptedStep{prompt: "Namespace [goiabada]: ", err: errAborted}),
		"declining the confirmation": append(slices.Clone(full[:len(full)-1]),
			scriptedStep{prompt: "Generate configuration files? [Y/n]: ", answer: "n"}),
	}
	for name, steps := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
			err := w.setup()
			if !errors.Is(err, errAborted) {
				t.Fatalf("setup: %v, want errAborted", err)
			}
			in.assertConsumed()
			assertNothingWritten(t, w.flags.Output)
			if code := exitCode(w.out, err); code != 0 {
				t.Errorf("exit code %d, want 0", code)
			}
			if !strings.HasSuffix(out.String(), "\nAborted.\n") {
				t.Errorf("output does not end in \"Aborted.\":\n%s", out)
			}
		})
	}
}

// A read that fails at the final confirmation is the failure, and nothing is written: the default
// is yes, and taking it on a fault wrote the file (#430).
func TestWizard_AReadFaultAtTheConfirmationWritesNothing(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("postgres")
	steps := interactiveScript(d, e)
	steps[len(steps)-1].err = errReadFault
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	err := w.setup()
	if !errors.Is(err, errReadFault) {
		t.Fatalf("setup: %v, want the read fault", err)
	}
	in.assertConsumed()
	assertNothingWritten(t, w.flags.Output)
	if code := exitCode(w.out, err); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if !strings.Contains(out.String(), "Error: read fault") {
		t.Errorf("the fault is not reported:\n%s", out)
	}
}

// The three answers to a failed connection check: enter the details again, keep them, or abort.
func TestWizard_TheConnectionFailureMenu(t *testing.T) {
	d, e := deployments[deploymentNative], testEngine("postgres")
	full := interactiveScript(d, e)
	// full ends with the seven database reads and the confirmation.
	before, database, confirmation := full[:len(full)-8], full[len(full)-8:len(full)-1], full[len(full)-1]
	menu := func(answer string) scriptedStep {
		return scriptedStep{prompt: "Select option [1-3] [1]: ", answer: answer}
	}

	t.Run("re-enter", func(t *testing.T) {
		again := slices.Clone(database)
		again[0].answer = "db2.internal"
		steps := slices.Concat(before, database, []scriptedStep{menu("")}, again, []scriptedStep{confirmation})
		w, in, _, calls := testWizard(t, &CLIFlags{}, steps, false, true)
		if err := w.setup(); err != nil {
			t.Fatal(err)
		}
		in.assertConsumed()
		if len(*calls) != 2 || (*calls)[1].host != "db2.internal" || w.config.DBHost != "db2.internal" {
			t.Errorf("checked %+v and kept host %q, want the second host checked and kept", *calls, w.config.DBHost)
		}
	})
	t.Run("continue anyway", func(t *testing.T) {
		steps := slices.Concat(before, database, []scriptedStep{menu("2"), confirmation})
		w, in, out, calls := testWizard(t, &CLIFlags{}, steps, false)
		if err := w.setup(); err != nil {
			t.Fatal(err)
		}
		in.assertConsumed()
		if len(*calls) != 1 || w.config.DBHost != "db.internal" {
			t.Errorf("checked %+v and kept host %q", *calls, w.config.DBHost)
		}
		if !strings.Contains(out.String(), "Continuing without successful database connection test.") {
			t.Errorf("no warning:\n%s", out)
		}
		if _, err := os.Stat(w.paths.description); err != nil {
			t.Errorf("the file was not written: %v", err)
		}
	})
	t.Run("abort", func(t *testing.T) {
		steps := slices.Concat(before, database, []scriptedStep{menu("3")})
		w, in, _, _ := testWizard(t, &CLIFlags{}, steps, false)
		if err := w.setup(); !errors.Is(err, errAborted) {
			t.Fatalf("setup: %v, want errAborted", err)
		}
		in.assertConsumed()
		assertNothingWritten(t, w.flags.Output)
	})
	t.Run("skip the check", func(t *testing.T) {
		skip := slices.Clone(database)
		skip[len(skip)-1].answer = "n"
		steps := slices.Concat(before, skip, []scriptedStep{confirmation})
		w, in, _, calls := testWizard(t, &CLIFlags{}, steps)
		if err := w.setup(); err != nil {
			t.Fatal(err)
		}
		in.assertConsumed()
		if len(*calls) != 0 {
			t.Errorf("checked %+v after the operator declined", *calls)
		}
	})
}

// With --type nothing is read, and the two steps that print their headings there are numbered as
// the interactive run numbers them.
func TestWizard_NonInteractiveRunsFromTheFlags(t *testing.T) {
	cases := []struct {
		flags    CLIFlags
		numbers  []int
		database connectionCall
		checked  bool
	}{
		{
			flags:   CLIFlags{DeploymentType: "local", DBType: "sqlite"},
			numbers: []int{5, 6},
		},
		{
			flags:    CLIFlags{DeploymentType: "production", DBType: "mysql", AuthServerURL: "https://auth.example.org", DBPassword: "db-secret"},
			numbers:  []int{9, 10},
			database: connectionCall{engine: "mysql", port: "3306", password: "db-secret", tlsMode: "prefer"},
		},
		{
			flags: CLIFlags{
				DeploymentType: "k8s", DBType: "postgres", AuthServerURL: "https://auth.example.org",
				Namespace: "identity", DBHost: "pg.internal", DBPort: "6543", DBName: "gb", DBUsername: "gbuser", DBPassword: "db-secret",
			},
			numbers:  []int{17, 18},
			database: connectionCall{"postgres", "pg.internal", "6543", "gb", "gbuser", "db-secret", "prefer", ""},
			checked:  true,
		},
		{
			flags:    CLIFlags{DeploymentType: "4", DBType: "mssql", AuthServerURL: "https://auth.example.org", DBHost: "sql.internal", DBPassword: "db-secret", SkipDBTest: true},
			numbers:  []int{8, 9},
			database: connectionCall{"mssql", "sql.internal", "1433", "goiabada", "sa", "db-secret", "prefer", ""},
		},
	}
	for _, tc := range cases {
		t.Run(tc.flags.DeploymentType+"-"+tc.flags.DBType, func(t *testing.T) {
			flags := tc.flags
			w, _, out, calls := testWizard(t, &flags, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			numbers, titles := headings(t, out.String())
			if !slices.Equal(numbers, tc.numbers) {
				t.Errorf("headings numbered %v, want %v", numbers, tc.numbers)
			}
			if !slices.Equal(titles, []string{"Generating credentials", "Generating configuration"}) {
				t.Errorf("headings %q, want only the two generating steps", titles)
			}
			c := w.config
			if (c.Deployment.kind == deploymentProduction || c.Deployment.kind == deploymentKubernetes) && c.InternalTransport != "https" {
				t.Errorf("internal transport %q, want https", c.InternalTransport)
			}
			got := connectionCall{c.Engine.name, c.DBHost, c.DBPort, c.DBName, c.DBUsername, c.DBPassword, c.DBTLSMode, c.DBTLSCAFile}
			want := tc.database
			if want.engine == "" {
				want = connectionCall{engine: "sqlite"}
			}
			if got != want {
				t.Errorf("database is %+v, want %+v", got, want)
			}
			if tc.checked != (len(*calls) == 1) {
				t.Errorf("connection checks %+v, want checked=%v", *calls, tc.checked)
			}
			if tc.flags.Namespace != "" && c.K8sNamespace != tc.flags.Namespace {
				t.Errorf("namespace %q, want %q", c.K8sNamespace, tc.flags.Namespace)
			}
			if _, err := os.Stat(w.paths.description); err != nil {
				t.Errorf("the file was not written: %v", err)
			}
		})
	}
}

func TestWizard_NonInteractiveGeneratesWhatWasNotGiven(t *testing.T) {
	w, _, out, _ := testWizard(t, &CLIFlags{DeploymentType: "native", DBType: "postgres", AuthServerURL: "https://auth.example.org", DBHost: "pg.internal", SkipDBTest: true}, nil)
	if err := w.setup(); err != nil {
		t.Fatal(err)
	}
	c := w.config
	if c.AdminConsoleURL != "https://admin.example.org" || c.AdminEmail != "admin@example.org" {
		t.Errorf("defaults are %q and %q", c.AdminConsoleURL, c.AdminEmail)
	}
	for _, password := range []string{c.AdminPassword, c.DBPassword} {
		if len(password) != 16 || !hasThreeClasses(password) {
			t.Errorf("generated password %q, want 16 characters of three classes", password)
		}
	}
	// Each generated password is reported as generated, with where it is stored, and never printed
	// (#396 decision 17).
	for _, line := range []string{"Admin password: generated, stored in " + w.paths.secrets, "Database password: generated, stored in " + w.paths.secrets} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("output lacks %q", line)
		}
	}
	for _, password := range []string{c.AdminPassword, c.DBPassword} {
		if strings.Contains(out.String(), password) {
			t.Errorf("output prints the generated password %q", password)
		}
	}
	// The wizard warned "Weak password: no special character" about the password it had just
	// generated (#430).
	if strings.Contains(out.String(), "Weak password") {
		t.Errorf("a generated password is judged:\n%s", out)
	}
	if len(c.OAuthClientSecret) != 60 {
		t.Errorf("client secret %q, want 60 characters", c.OAuthClientSecret)
	}
}

// Every password the wizard generates, in either mode, is one SQL Server accepts as its SA
// password, where one generated SQL Server deployment in 17 failed to start (#430).
func TestWizard_EveryGeneratedPasswordHoldsThreeClasses(t *testing.T) {
	d, e := deployments[deploymentLocal], testEngine("mssql")
	steps := interactiveScript(d, e)
	takeGeneratedPasswords(steps, "Admin password", "Database password")
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	for what, password := range map[string]string{"admin": w.config.AdminPassword, "database": w.config.DBPassword} {
		if len(password) != 16 || !hasThreeClasses(password) {
			t.Errorf("interactive default %s password %q, want 16 characters of three classes", what, password)
		}
	}
	if !w.config.AdminPasswordGenerated {
		t.Error("the interactive default admin password is not reported as generated")
	}

	for _, flags := range []CLIFlags{
		{DeploymentType: "local", DBType: "mssql"},
		{DeploymentType: "production", DBType: "mssql", AuthServerURL: "https://auth.example.org"},
		{DeploymentType: "kubernetes", DBType: "mssql", AuthServerURL: "https://auth.example.org", DBHost: "sql.internal", SkipDBTest: true},
	} {
		w, _, out, _ := testWizard(t, &flags, nil)
		if err := w.setup(); err != nil {
			t.Fatalf("%s: setup: %v\n%s", flags.DeploymentType, err, out)
		}
		for _, password := range []string{w.config.AdminPassword, w.config.DBPassword} {
			if len(password) != 16 || !hasThreeClasses(password) {
				t.Errorf("%s: generated password %q, want 16 characters of three classes", flags.DeploymentType, password)
			}
		}
	}
}

// A password the operator gave is judged only by the first administrator's rule, never by its
// character classes: a passphrase of lowercase words the first start seeds is written with no
// warning (#550 decision 12).
func TestWizard_AChosenAdminPasswordIsNotJudgedByItsCharacterClasses(t *testing.T) {
	w, _, out, _ := testWizard(t, &CLIFlags{DeploymentType: "local", DBType: "sqlite", AdminPassword: "lowercase words only here"}, nil)
	if err := w.setup(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Weak password") {
		t.Errorf("a passphrase is warned about:\n%s", out)
	}
	if w.config.AdminPassword != "lowercase words only here" {
		t.Errorf("admin password %q, want the one given", w.config.AdminPassword)
	}
}

// The admin email prompt applies the shared email rule and its 254-character bound: bad domain
// labels, invalid local parts, single-label domains and a 255-character address are refused and
// asked again, while a 254-character address passes (#713 decision 11).
func TestWizard_AdminEmailPromptAppliesSharedRuleAndLengthBound(t *testing.T) {
	email254 := emailOfLength(254)
	email255 := emailOfLength(255)
	badAnswers := []string{
		"admin@localhost",
		"user@.example.com",
		"user@-example.com",
		"user@example-.com",
		"user@" + strings.Repeat("a", 64) + ".com",
		"a b@example.com",
		"a..b@example.com",
		email255,
	}
	var steps []scriptedStep
	for _, step := range interactiveScript(deployments[deploymentLocal], testEngine("sqlite")) {
		if strings.HasPrefix(step.prompt, "Admin email [") {
			for _, bad := range badAnswers {
				steps = append(steps, scriptedStep{prompt: step.prompt, answer: bad})
			}
			step.answer = email254
		}
		steps = append(steps, step)
	}
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	for _, want := range []string{
		"Invalid email: its domain must contain '.'",
		"Invalid email: its domain has an invalid label: label cannot be empty",
		"Invalid email: its domain has an invalid label: label cannot start or end with '-'",
		"Invalid email: its domain has an invalid label: label too long (max 63 characters)",
		"Invalid email: its local part contains an invalid character",
		"Invalid email: its local part cannot contain consecutive dots",
		"Invalid email: it is 255 characters long, and an email address allows at most 254 characters",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("prompt output does not contain %q:\n%s", want, out)
		}
	}
	if w.config.AdminEmail != email254 {
		t.Errorf("admin email = %q, want 254-character address", w.config.AdminEmail)
	}
}

// --admin-email accepts an otherwise valid address of 254 characters (#713 decision 11).
func TestWizard_AdminEmailFlagAccepts254Characters(t *testing.T) {
	email254 := emailOfLength(254)
	flags := nonInteractiveFlags(deploymentNative, testEngine("sqlite"), false)
	flags.AdminEmail = email254
	w, _, out, _ := testWizard(t, flags, nil)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	if w.config.AdminEmail != email254 {
		t.Errorf("admin email = %q, want 254-character address", w.config.AdminEmail)
	}
}

// When the auth URL's parent domain cannot form a valid email address under the shared rule
// (such as a punycode or single-letter final label), the wizard offers no default email and
// accepts an explicit address in both prompt and flag modes (#713).
func TestWizard_ExplicitAdminEmailForHostWhoseDerivedEmailIsInvalid(t *testing.T) {
	t.Run("flag mode accepts explicit --admin-email", func(t *testing.T) {
		flags := nonInteractiveFlags(deploymentNative, testEngine("sqlite"), false)
		flags.AuthServerURL = "https://auth.example.xn--p1ai"
		flags.AdminConsoleURL = ""
		flags.AdminEmail = "ops@example.org"
		w, _, out, _ := testWizard(t, flags, nil)
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		if w.config.AdminConsoleURL != "https://admin.example.xn--p1ai" {
			t.Errorf("admin URL = %q, want https://admin.example.xn--p1ai", w.config.AdminConsoleURL)
		}
		if w.config.AdminEmail != "ops@example.org" {
			t.Errorf("admin email = %q, want ops@example.org", w.config.AdminEmail)
		}
	})

	t.Run("interactive mode asks for an explicit email with no invalid default", func(t *testing.T) {
		d, e := deployments[deploymentProduction], testEngine("sqlite")
		steps := replaceURLSteps(t, interactiveScript(d, e),
			scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "https://auth.example.xn--p1ai"},
			scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com) [https://admin.example.xn--p1ai]: ", answer: ""},
		)
		for i := range steps {
			if strings.HasPrefix(steps[i].prompt, "Admin email") {
				steps[i] = scriptedStep{prompt: "Admin email: ", answer: "ops@example.org"}
				break
			}
		}
		w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		in.assertConsumed()
		if w.config.AdminEmail != "ops@example.org" {
			t.Errorf("admin email = %q, want ops@example.org", w.config.AdminEmail)
		}
	})
}

// The admin password is compared with the admin email typed before it, which the first start seeds
// beside it: one too close to that address is refused and asked again (#550 decision 7).
func TestWizard_TheAdminPasswordIsComparedWithTheAdminEmailTyped(t *testing.T) {
	var steps []scriptedStep
	for _, step := range interactiveScript(deployments[deploymentLocal], testEngine("sqlite")) {
		switch {
		case strings.HasPrefix(step.prompt, "Admin email ["):
			step.answer = "jane.doe@example.org"
		case step.prompt == "Admin password [generated]: ":
			steps = append(steps, scriptedStep{prompt: step.prompt, hidden: true, answer: "jane.doe2026!!!!!!"})
		}
		steps = append(steps, step)
	}
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if !strings.Contains(out.String(), "Invalid admin password: it is too close to the admin email") {
		t.Errorf("the local part padded is not refused:\n%s", out)
	}
	if w.config.AdminEmail != "jane.doe@example.org" || w.config.AdminPassword != "Str0ng-Passw0rd!" {
		t.Errorf("admin %q with password %q, want jane.doe@example.org with the second password", w.config.AdminEmail, w.config.AdminPassword)
	}
}

// The auth server reads GOIABADA_ADMIN_PASSWORD with the whitespace around it trimmed, so a given
// admin password is written as that start will read it, which is the password the administrator
// signs in with, and judged as such (#500).
func TestWizard_AGivenAdminPasswordIsWrittenAsTheFirstStartReadsIt(t *testing.T) {
	const padded, password = " \tZq7AdminPadded-Passw0rd  ", "Zq7AdminPadded-Passw0rd"
	for name, set := range map[string]func(t *testing.T, f *CLIFlags){
		"--admin-password": func(_ *testing.T, f *CLIFlags) { f.AdminPassword = padded },
		"--admin-password-file": func(t *testing.T, f *CLIFlags) {
			f.AdminPasswordFile = filepath.Join(t.TempDir(), "admin-password")
			if err := os.WriteFile(f.AdminPasswordFile, []byte(padded+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			flags := nonInteractiveFlags(deploymentNative, testEngine("postgres"), false)
			set(t, flags)
			w, _, out, _ := testWizard(t, flags, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			if w.config.AdminPassword != password || w.config.AdminPasswordGenerated {
				t.Errorf("admin password %q, generated %v; want %q, set", w.config.AdminPassword, w.config.AdminPasswordGenerated, password)
			}
			secrets, err := os.ReadFile(w.paths.secrets)
			if err != nil {
				t.Fatal(err)
			}
			if line := `GOIABADA_ADMIN_PASSWORD="` + password + `"`; !strings.Contains(string(secrets), line) {
				t.Errorf("the secrets file lacks %q:\n%s", line, secrets)
			}
		})
	}
}

// A non-interactive run can be given an existing database's password, and the admin password, with
// nothing secret on its command line: --db-password and --admin-password reach shell history and the
// process list, and leaving them out generates a password no existing database user has. Each file
// loses one trailing line break, CRLF or LF, and its password is stored as given and never shown.
func TestWizard_PasswordFilesGiveThePasswords(t *testing.T) {
	const adminPassword, dbPassword = "Zq7AdminFromFile-Passw0rd", "Zq7DatabaseFromStdin-Passw0rd"
	for _, kind := range []deploymentType{deploymentKubernetes, deploymentNative} {
		t.Run(deployments[kind].name, func(t *testing.T) {
			adminFile := filepath.Join(t.TempDir(), "admin-password")
			if err := os.WriteFile(adminFile, []byte(adminPassword+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			flags := nonInteractiveFlags(kind, testEngine("postgres"), false)
			flags.AdminPasswordFile, flags.DBPasswordFile = adminFile, "-"
			w, _, out, _ := testWizard(t, flags, nil)
			w.stdin = strings.NewReader(dbPassword + "\r\n")
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			c := w.config
			if c.AdminPassword != adminPassword || c.AdminPasswordGenerated {
				t.Errorf("admin password %q, generated %v; want the file's, set", c.AdminPassword, c.AdminPasswordGenerated)
			}
			if c.DBPassword != dbPassword || c.DBPasswordGenerated {
				t.Errorf("database password %q, generated %v; want standard input's, set", c.DBPassword, c.DBPasswordGenerated)
			}
			secrets, err := os.ReadFile(w.paths.secrets)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{`GOIABADA_ADMIN_PASSWORD="` + adminPassword + `"`, `GOIABADA_DB_PASSWORD="` + dbPassword + `"`}
			if kind == deploymentKubernetes {
				want = []string{"admin-password: " + base64Encode(adminPassword), "db-password: " + base64Encode(dbPassword)}
			}
			for _, line := range want {
				if !strings.Contains(string(secrets), line) {
					t.Errorf("the secrets file lacks %q:\n%s", line, secrets)
				}
			}
			for _, line := range []string{"Admin password: set, stored in ", "Database password: set, stored in "} {
				if !strings.Contains(out.String(), line) {
					t.Errorf("output lacks %q:\n%s", line, out)
				}
			}
			assertNoSecretShown(t, w, out.String())
		})
	}
}

// Without --admin-url and --admin-email the defaults follow the sibling rule, which the mismatch
// warning agrees with: only a URL outside the auth server's parent warns (#430).
func TestWizard_NonInteractiveDefaultsFollowTheSiblingRule(t *testing.T) {
	cases := []struct {
		auth, admin, email string
		wantAdmin          string
		wantEmail          string
		warning            string
	}{
		{auth: "https://auth.example.co.uk", wantAdmin: "https://admin.example.co.uk", wantEmail: "admin@example.co.uk"},
		{auth: "https://auth.eu.acme.com", wantAdmin: "https://admin.eu.acme.com", wantEmail: "admin@eu.acme.com"},
		{auth: "https://example.com", wantAdmin: "https://admin.example.com", wantEmail: "admin@example.com"},
		{auth: "https://auth.example.com:8443/base", wantAdmin: "https://admin.example.com", wantEmail: "admin@example.com"},
		{auth: "https://auth.acme.io", admin: "https://console.acme.io", wantAdmin: "https://console.acme.io", wantEmail: "admin@acme.io"},
		{auth: "https://auth.example.co.uk", admin: "https://admin.other.co.uk", wantAdmin: "https://admin.other.co.uk", wantEmail: "admin@example.co.uk",
			warning: "Domain mismatch: auth=example.co.uk, admin=other.co.uk"},
		{auth: "https://10.0.0.5", admin: "https://10.0.0.5:8443", email: "ops@example.org", wantAdmin: "https://10.0.0.5:8443", wantEmail: "ops@example.org"},
		{auth: "https://10.0.0.5", admin: "https://10.0.0.6", email: "ops@example.org", wantAdmin: "https://10.0.0.6", wantEmail: "ops@example.org",
			warning: "Domain mismatch: auth=10.0.0.5, admin=10.0.0.6"},
	}
	for _, tc := range cases {
		t.Run(tc.auth+" "+tc.admin, func(t *testing.T) {
			flags := CLIFlags{DeploymentType: "native", DBType: "sqlite", AuthServerURL: tc.auth, AdminConsoleURL: tc.admin, AdminEmail: tc.email}
			w, _, out, _ := testWizard(t, &flags, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			if c := w.config; c.AdminConsoleURL != tc.wantAdmin || c.AdminEmail != tc.wantEmail {
				t.Errorf("admin URL and email %q, %q; want %q, %q", c.AdminConsoleURL, c.AdminEmail, tc.wantAdmin, tc.wantEmail)
			}
			warned := strings.Contains(out.String(), "Domain mismatch")
			if tc.warning == "" && warned || tc.warning != "" && !strings.Contains(out.String(), tc.warning) {
				t.Errorf("want warning %q, output:\n%s", tc.warning, out)
			}
		})
	}
}

// A host Kubernetes can route and certify is only checked for Kubernetes: the other types take an
// uppercase host, an IP address (bracketed IPv6 included) and one host for both URLs (#713
// decision 10).
func TestWizard_OnlyKubernetesHoldsTheHostsToTheListenerRule(t *testing.T) {
	for _, deployment := range []string{"native", "production"} {
		for _, urls := range [][2]string{
			{"https://Auth.example.org", "https://Admin.example.org"},
			{"https://auth.example.org", "https://auth.example.org/admin"},
			{"https://10.0.0.5", "https://10.0.0.5:8443"},
			{"http://[::1]:9090", "http://[::1]:9091"},
			{"https://[2001:db8::1]:8443", "https://[2001:db8::1]:8444"},
		} {
			flags := CLIFlags{DeploymentType: deployment, DBType: "sqlite", AuthServerURL: urls[0], AdminConsoleURL: urls[1], AdminEmail: "ops@example.org"}
			w, _, out, _ := testWizard(t, &flags, nil)
			if err := w.setup(); err != nil {
				t.Errorf("%s with %v: setup: %v\n%s", deployment, urls, err, out)
			}
		}
	}
}

// The first start seeds the auth server URL as the issuer and refuses to start on one longer than
// the issuer allows, so the wizard writes one at the limit, 60 characters, as it writes any other
// (#615). The refusal past it is in TestWizard_NonInteractiveRefusals and
// TestWizard_InteractiveAuthURLPastTheIssuersLengthIsAskedAgain.
func TestWizard_AnAuthURLAtTheIssuersLengthIsWritten(t *testing.T) {
	for name, url := range map[string]string{
		"60 ASCII characters": "https://auth.example.org/" + strings.Repeat("a", 35),
	} {
		t.Run(name, func(t *testing.T) {
			if n := len(utf16.Encode([]rune(url))); n != 60 {
				t.Fatalf("the URL is %d UTF-16 code units, want 60", n)
			}
			flags := CLIFlags{DeploymentType: "native", DBType: "sqlite", AuthServerURL: url}
			w, _, out, _ := testWizard(t, &flags, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			written, err := os.ReadFile(w.paths.description)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(written), url) {
				t.Errorf("%s does not carry the auth URL %q:\n%s", w.paths.description, url, written)
			}
		})
	}
}

// Only the auth server URL becomes the issuer, so the admin console URL is not held to its length.
func TestWizard_TheAdminURLIsNotHeldToTheIssuersLength(t *testing.T) {
	admin := "https://admin.example.org/" + strings.Repeat("a", 54)
	flags := CLIFlags{DeploymentType: "native", DBType: "sqlite", AuthServerURL: "https://auth.example.org", AdminConsoleURL: admin}
	w, _, out, _ := testWizard(t, &flags, nil)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	if w.config.AdminConsoleURL != admin {
		t.Errorf("admin URL %q, want %q", w.config.AdminConsoleURL, admin)
	}
}

// At the prompt, an auth server URL longer than the issuer allows is named and asked for again,
// rather than written for a first start that would refuse it (#615).
func TestWizard_InteractiveAuthURLPastTheIssuersLengthIsAskedAgain(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("sqlite")
	authPrompt := "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: "
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.org/" + strings.Repeat("a", 36)},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.org:8443/" + strings.Repeat("a", 31)},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.org"},
		scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com) [https://admin.example.org]: ", answer: ""},
	)
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if c := w.config; c.AuthServerURL != "https://auth.example.org" {
		t.Errorf("auth URL %q", c.AuthServerURL)
	}
	line := "Invalid URL: it is 61 characters long, and the issuer allows at most 60 characters. Please try again."
	if got := strings.Count(out.String(), line); got != 2 {
		t.Errorf("output names the refusal %d times, want 2:\n%s", got, out)
	}
}

// The auth server URL asked for again after a declined domain mismatch is held to the issuer's
// length as the first one is, so the wizard writes no URL the first start would refuse (#615).
func TestWizard_InteractiveReEnteredAuthURLPastTheIssuersLengthIsAskedAgain(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("sqlite")
	reEnteredPrompt := "Auth server URL [https://auth.example.co.uk]: "
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "https://auth.example.co.uk"},
		scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com) [https://admin.example.co.uk]: ", answer: "https://admin.other.co.uk"},
		scriptedStep{prompt: "Continue with different domains? [y/N]: ", answer: ""},
		scriptedStep{prompt: reEnteredPrompt, answer: "https://auth.example.co.uk/" + strings.Repeat("a", 34)},
		scriptedStep{prompt: reEnteredPrompt, answer: ""},
		scriptedStep{prompt: "Admin console URL [https://admin.example.co.uk]: ", answer: ""},
	)
	for i := range steps {
		if strings.HasPrefix(steps[i].prompt, "Admin email") {
			steps[i].prompt = "Admin email [admin@example.co.uk]: "
		}
	}
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if c := w.config; c.AuthServerURL != "https://auth.example.co.uk" || c.AdminConsoleURL != "https://admin.example.co.uk" {
		t.Errorf("URLs %q, %q", c.AuthServerURL, c.AdminConsoleURL)
	}
	line := "Invalid URL: it is 61 characters long, and the issuer allows at most 60 characters. Please try again."
	if got := strings.Count(out.String(), line); got != 1 {
		t.Errorf("output names the refusal %d times, want 1:\n%s", got, out)
	}
}

// At the prompt, as on --admin-url, the admin console URL is not held to the issuer's length.
func TestWizard_InteractiveAdminURLIsNotHeldToTheIssuersLength(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("sqlite")
	admin := "https://admin.example.org/" + strings.Repeat("a", 54)
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "https://auth.example.org"},
		scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com) [https://admin.example.org]: ", answer: admin},
	)
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if w.config.AdminConsoleURL != admin {
		t.Errorf("admin URL %q, want %q", w.config.AdminConsoleURL, admin)
	}
	if strings.Contains(out.String(), "Invalid URL") {
		t.Errorf("the admin URL was refused:\n%s", out)
	}
	written, err := os.ReadFile(w.paths.description)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), admin) {
		t.Errorf("%s does not carry the admin URL %q:\n%s", w.paths.description, admin, written)
	}
}

// At the prompt, URL hosts and the database host are held to the RFC 1123 label rule: empty
// labels, leading or trailing hyphens, and labels over 63 characters are refused and asked again
// (#713 decision 7).
func TestWizard_InteractiveHostLabelsAreAskedAgain(t *testing.T) {
	d, e := deployments[deploymentNative], testEngine("postgres")
	authPrompt := "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: "
	adminPrompt := "Admin console URL (e.g., https://admin.example.com) [https://admin.example.org]: "
	label64 := strings.Repeat("a", 64)

	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: authPrompt, answer: "https://auth..example.com"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.-bad.example"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.bad-.example"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.org"},
		scriptedStep{prompt: adminPrompt, answer: "https://" + label64 + ".example"},
		scriptedStep{prompt: adminPrompt, answer: ""},
	)
	var withDB []scriptedStep
	for _, step := range steps {
		if strings.HasPrefix(step.prompt, "Database host [") {
			withDB = append(withDB,
				scriptedStep{prompt: step.prompt, answer: "auth..example.com"},
				scriptedStep{prompt: step.prompt, answer: "auth.-bad.example"},
				scriptedStep{prompt: step.prompt, answer: "auth.bad-.example"},
				scriptedStep{prompt: step.prompt, answer: label64 + ".example"},
			)
		}
		withDB = append(withDB, step)
	}

	w, in, out, _ := testWizard(t, &CLIFlags{}, withDB)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if c := w.config; c.AuthServerURL != "https://auth.example.org" || c.AdminConsoleURL != "https://admin.example.org" || c.DBHost != "db.internal" {
		t.Errorf("URLs/DBHost = %q, %q, %q", c.AuthServerURL, c.AdminConsoleURL, c.DBHost)
	}
	for _, want := range []string{
		"Invalid URL: label cannot be empty. Please try again.",
		"Invalid URL: label cannot start or end with '-'. Please try again.",
		"Invalid URL: label too long (max 63 characters). Please try again.",
		"Invalid database host: label cannot be empty. Please try again.",
		"Invalid database host: label cannot start or end with '-'. Please try again.",
		"Invalid database host: label too long (max 63 characters). Please try again.",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// replaceURLSteps swaps the two URL reads of an interactive script for the ones given.
func replaceURLSteps(t *testing.T, steps []scriptedStep, urlSteps ...scriptedStep) []scriptedStep {
	t.Helper()
	if !strings.HasPrefix(steps[2].prompt, "Auth server URL") || !strings.HasPrefix(steps[3].prompt, "Admin console URL") {
		t.Fatalf("the script's URL reads are not its third and fourth: %q, %q", steps[2].prompt, steps[3].prompt)
	}
	return slices.Concat(steps[:2], urlSteps, steps[4:])
}

// An auth host with no parent offers no admin console URL and no admin email, so an empty answer
// is asked again rather than taken (#430).
func TestWizard_InteractiveOffersNoDefaultWithoutAParent(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("sqlite")
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "https://10.0.0.5"},
		scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com): ", answer: ""},
		scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com): ", answer: "https://10.0.0.5:8443"},
	)
	for i := range steps {
		if strings.HasPrefix(steps[i].prompt, "Admin email") {
			steps = slices.Insert(steps, i, scriptedStep{prompt: "Admin email: ", answer: ""})
			steps[i+1] = scriptedStep{prompt: "Admin email: ", answer: "ops@example.org"}
			break
		}
	}
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	c := w.config
	if c.AuthServerURL != "https://10.0.0.5" || c.AdminConsoleURL != "https://10.0.0.5:8443" || c.AdminEmail != "ops@example.org" {
		t.Errorf("URLs and email %q, %q, %q", c.AuthServerURL, c.AdminConsoleURL, c.AdminEmail)
	}
	for _, line := range []string{"Invalid URL: it is empty, set an http or https URL. Please try again.", "Invalid email: it is empty. Please try again."} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
	if strings.Contains(out.String(), "Domain mismatch") {
		t.Errorf("one IP on two ports warned of a mismatch:\n%s", out)
	}
}

// Declining a URL outside the auth server's parent asks for both again, offering the sibling of
// the auth URL; a plain-HTTP URL that is not confirmed is asked for again as well.
func TestWizard_InteractiveMismatchAndHTTPAskAgain(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("sqlite")
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "http://auth.example.co.uk"},
		scriptedStep{prompt: "Continue with HTTP? [y/N]: ", answer: ""},
		scriptedStep{prompt: "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: ", answer: "https://auth.example.co.uk"},
		scriptedStep{prompt: "Admin console URL (e.g., https://admin.example.com) [https://admin.example.co.uk]: ", answer: "https://admin.other.co.uk"},
		scriptedStep{prompt: "Continue with different domains? [y/N]: ", answer: ""},
		scriptedStep{prompt: "Auth server URL [https://auth.example.co.uk]: ", answer: ""},
		scriptedStep{prompt: "Admin console URL [https://admin.example.co.uk]: ", answer: ""},
	)
	for i := range steps {
		if strings.HasPrefix(steps[i].prompt, "Admin email") {
			steps[i].prompt = "Admin email [admin@example.co.uk]: "
		}
	}
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	c := w.config
	if c.AuthServerURL != "https://auth.example.co.uk" || c.AdminConsoleURL != "https://admin.example.co.uk" || c.AdminEmail != "admin@example.co.uk" {
		t.Errorf("URLs and email %q, %q, %q", c.AuthServerURL, c.AdminConsoleURL, c.AdminEmail)
	}
	for _, line := range []string{"Auth server domain:    example.co.uk", "Admin console domain:  other.co.uk"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
}

// For Kubernetes an IP address, an uppercase host and the auth server's host for the admin console
// are each named and asked for again (#430).
func TestWizard_InteractiveKubernetesHostsAreAskedAgain(t *testing.T) {
	d, e := deployments[deploymentKubernetes], testEngine("postgres")
	authPrompt := "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: "
	adminPrompt := "Admin console URL (e.g., https://admin.example.com) [https://admin.example.org]: "
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: authPrompt, answer: "https://10.0.0.5"},
		scriptedStep{prompt: authPrompt, answer: "https://[2001:db8::1]:8443"},
		scriptedStep{prompt: authPrompt, answer: "https://Auth.example.org"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.org"},
		scriptedStep{prompt: adminPrompt, answer: "https://auth.example.org/admin"},
		scriptedStep{prompt: adminPrompt, answer: "https://[::1]:9091"},
		scriptedStep{prompt: adminPrompt, answer: "https://ADMIN.example.org"},
		scriptedStep{prompt: adminPrompt, answer: ""},
	)
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if c := w.config; c.AuthServerURL != "https://auth.example.org" || c.AdminConsoleURL != "https://admin.example.org" {
		t.Errorf("URLs %q, %q", c.AuthServerURL, c.AdminConsoleURL)
	}
	for _, line := range []string{
		"Invalid URL: 10.0.0.5 is an IP address, and a Kubernetes host must be a domain name. Please try again.",
		"Invalid URL: 2001:db8::1 is an IP address, and a Kubernetes host must be a domain name. Please try again.",
		"Invalid URL: host Auth.example.org has 'A', and a Kubernetes host is lowercase a-z, 0-9 and '-'. Please try again.",
		"Invalid URL: the admin console URL has the auth server's host, auth.example.org, and each needs a host of its own. Please try again.",
		"Invalid URL: ::1 is an IP address, and a Kubernetes host must be a domain name. Please try again.",
		"Invalid URL: host ADMIN.example.org has 'A'",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
}

// At the prompt, queries, fragments, user info and trailing slashes are refused by the shared
// base-URL rule and asked again for both URLs (#713 decision 10).
func TestWizard_InteractiveBaseURLRefusalsAreAskedAgain(t *testing.T) {
	d, e := deployments[deploymentProduction], testEngine("sqlite")
	authPrompt := "Auth server URL (e.g., https://auth.example.com) [https://auth.example.com]: "
	adminPrompt := "Admin console URL (e.g., https://admin.example.com) [https://admin.example.org]: "
	steps := replaceURLSteps(t, interactiveScript(d, e),
		scriptedStep{prompt: authPrompt, answer: "https://auth.example/?tenant=x"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example/#frag"},
		scriptedStep{prompt: authPrompt, answer: "https://user:pass@auth.example.org"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.com/"},
		scriptedStep{prompt: authPrompt, answer: "https://auth.example.org"},
		scriptedStep{prompt: adminPrompt, answer: "https://admin.example.org/?tenant=x"},
		scriptedStep{prompt: adminPrompt, answer: "https://admin.example.org/#frag"},
		scriptedStep{prompt: adminPrompt, answer: "https://admin.example.org/"},
		scriptedStep{prompt: adminPrompt, answer: ""},
	)
	w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	if c := w.config; c.AuthServerURL != "https://auth.example.org" || c.AdminConsoleURL != "https://admin.example.org" {
		t.Errorf("URLs %q, %q", c.AuthServerURL, c.AdminConsoleURL)
	}
	for _, want := range []string{
		`Invalid URL: it has a query, remove the "?" and everything after it. Please try again.`,
		`Invalid URL: it has a fragment, remove the "#" and everything after it. Please try again.`,
		`Invalid URL: it has user info, remove the user info before "@". Please try again.`,
		`Invalid URL: it ends in a trailing slash, remove the trailing "/". Please try again.`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// Local testing sets its own two localhost URLs and reads neither --auth-url nor --admin-url, so
// a malformed URL flag does not fail a local run (#713 decision 10).
func TestWizard_LocalDeploymentIsNotFailedByMalformedURLFlags(t *testing.T) {
	flags := &CLIFlags{
		DeploymentType:  "local",
		DBType:          "sqlite",
		AuthServerURL:   "https://auth.example/?tenant=x",
		AdminConsoleURL: "https://admin.example.com/#frag",
	}
	w, _, out, _ := testWizard(t, flags, nil)
	if err := w.setup(); err != nil {
		t.Fatalf("local setup with malformed URL flags failed: %v\n%s", err, out)
	}
	if w.config.AuthServerURL != "http://localhost:9090" || w.config.AdminConsoleURL != "http://localhost:9091" {
		t.Errorf("local URLs %q, %q; want localhost defaults", w.config.AuthServerURL, w.config.AdminConsoleURL)
	}
}

func TestWizard_NonInteractiveWritesDespiteAFailedCheck(t *testing.T) {
	w, _, out, calls := testWizard(t, &CLIFlags{DeploymentType: "native", DBType: "postgres", AuthServerURL: "https://auth.example.org", DBHost: "pg.internal"}, nil, false)
	if err := w.setup(); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || !strings.Contains(out.String(), "Database connection test failed. Configuration will still be generated.") {
		t.Errorf("checks %+v, output:\n%s", *calls, out)
	}
	if _, err := os.Stat(w.paths.description); err != nil {
		t.Errorf("the file was not written: %v", err)
	}
}

// An IPv6 database host, bare or bracketed, is one the auth server accepts, so the wizard takes it
// from the flags and hands it to the check as given; the check's hostport.Join brackets it (#430).
func TestWizard_AnIPv6DatabaseHostReachesTheCheck(t *testing.T) {
	for _, host := range []string{"::1", "[::1]", "2001:db8::5"} {
		t.Run(host, func(t *testing.T) {
			w, _, out, calls := testWizard(t, &CLIFlags{DeploymentType: "native", DBType: "postgres", AuthServerURL: "https://auth.example.org", DBHost: host}, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			if len(*calls) != 1 || (*calls)[0].host != host {
				t.Errorf("checks %+v, want one on host %q", *calls, host)
			}
		})
	}
}

func TestWizard_NonInteractiveRefusals(t *testing.T) {
	native := func(change func(f *CLIFlags)) CLIFlags {
		f := CLIFlags{DeploymentType: "native", DBType: "postgres", AuthServerURL: "https://auth.example.org", DBHost: "pg.internal", SkipDBTest: true}
		change(&f)
		return f
	}
	production := func(change func(f *CLIFlags)) CLIFlags {
		f := CLIFlags{DeploymentType: "production", DBType: "postgres", AuthServerURL: "https://auth.example.org"}
		change(&f)
		return f
	}
	kubernetes := func(change func(f *CLIFlags)) CLIFlags {
		f := native(change)
		f.DeploymentType = "kubernetes"
		return f
	}
	passwordFile := func(content string) string {
		file := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	cases := map[string]struct {
		flags CLIFlags
		want  string
	}{
		"an unknown type":                                 {CLIFlags{DeploymentType: "cloud"}, "invalid deployment type: cloud (use: local, production, kubernetes, or native)"},
		"an unknown engine":                               {CLIFlags{DeploymentType: "local", DBType: "oracle"}, "invalid database type: oracle"},
		"Kubernetes on SQLite":                            {CLIFlags{DeploymentType: "kubernetes", DBType: "sqlite"}, "is not supported for Kubernetes deployments"},
		"no auth URL":                                     {native(func(f *CLIFlags) { f.AuthServerURL = "" }), "--auth-url is required"},
		"an invalid auth URL":                             {native(func(f *CLIFlags) { f.AuthServerURL = "auth.example.org" }), "invalid auth URL: it is not a valid http or https URL"},
		"an auth URL with a query":                        {production(func(f *CLIFlags) { f.AuthServerURL = "https://auth.example/?tenant=x" }), `invalid auth URL: it has a query, remove the "?" and everything after it`},
		"an auth URL with a fragment":                     {native(func(f *CLIFlags) { f.AuthServerURL = "https://auth.example/#frag" }), `invalid auth URL: it has a fragment, remove the "#" and everything after it`},
		"an auth URL with a trailing slash":               {production(func(f *CLIFlags) { f.AuthServerURL = "https://auth.example.com/" }), `invalid auth URL: it ends in a trailing slash, remove the trailing "/"`},
		"an auth URL with a path trailing slash":          {kubernetes(func(f *CLIFlags) { f.AuthServerURL = "https://auth.example.com/tenant/" }), `invalid auth URL: it ends in a trailing slash, remove the trailing "/"`},
		"an admin URL with a query":                       {production(func(f *CLIFlags) { f.AdminConsoleURL = "https://admin.example.org/?tenant=x" }), `invalid admin URL: it has a query, remove the "?" and everything after it`},
		"an admin URL with a fragment":                    {native(func(f *CLIFlags) { f.AdminConsoleURL = "https://admin.example.org/#frag" }), `invalid admin URL: it has a fragment, remove the "#" and everything after it`},
		"an admin URL with userinfo":                      {native(func(f *CLIFlags) { f.AdminConsoleURL = "https://user:pass@admin.example.org" }), `invalid admin URL: it has user info, remove the user info before "@"`},
		"an admin URL with a trailing slash":              {kubernetes(func(f *CLIFlags) { f.AdminConsoleURL = "https://admin.example.org/" }), `invalid admin URL: it ends in a trailing slash, remove the trailing "/"`},
		"an auth URL with an empty host label":            {native(func(f *CLIFlags) { f.AuthServerURL = "https://auth..example.com" }), "invalid auth URL: label cannot be empty"},
		"an auth URL with a leading-hyphen label":         {native(func(f *CLIFlags) { f.AuthServerURL = "https://auth.-bad.example" }), "invalid auth URL: label cannot start or end with '-'"},
		"an auth URL with a trailing-hyphen label":        {native(func(f *CLIFlags) { f.AuthServerURL = "https://auth.bad-.example" }), "invalid auth URL: label cannot start or end with '-'"},
		"an admin URL with a 64-character host label":     {native(func(f *CLIFlags) { f.AdminConsoleURL = "https://" + strings.Repeat("a", 64) + ".example" }), "invalid admin URL: label too long (max 63 characters)"},
		"an invalid admin URL":                            {native(func(f *CLIFlags) { f.AdminConsoleURL = "ftp://admin" }), "invalid admin URL"},
		"an invalid admin email":                          {native(func(f *CLIFlags) { f.AdminEmail = "admin" }), "invalid admin email"},
		"an admin email with a single-label domain":       {native(func(f *CLIFlags) { f.AdminEmail = "admin@localhost" }), "invalid admin email: its domain must contain '.'"},
		"an admin email with a leading dot in domain":     {native(func(f *CLIFlags) { f.AdminEmail = "user@.example.com" }), "invalid admin email: its domain has an invalid label: label cannot be empty"},
		"an admin email with a leading-hyphen label":      {native(func(f *CLIFlags) { f.AdminEmail = "user@-example.com" }), "invalid admin email: its domain has an invalid label: label cannot start or end with '-'"},
		"an admin email with a trailing-hyphen label":     {native(func(f *CLIFlags) { f.AdminEmail = "user@example-.com" }), "invalid admin email: its domain has an invalid label: label cannot start or end with '-'"},
		"an admin email with a 64-character domain label": {native(func(f *CLIFlags) { f.AdminEmail = "user@" + strings.Repeat("a", 64) + ".com" }), "invalid admin email: its domain has an invalid label: label too long (max 63 characters)"},
		"an admin email with a space in local part":       {native(func(f *CLIFlags) { f.AdminEmail = "a b@example.com" }), "invalid admin email: its local part contains an invalid character"},
		"an admin email with consecutive dots":            {native(func(f *CLIFlags) { f.AdminEmail = "a..b@example.com" }), "invalid admin email: its local part cannot contain consecutive dots"},
		"an admin email longer than 254 characters":       {native(func(f *CLIFlags) { f.AdminEmail = emailOfLength(255) }), "invalid admin email: it is 255 characters long, and an email address allows at most 254 characters"},
		"no database host":                                {native(func(f *CLIFlags) { f.DBHost = "" }), "--db-host is required"},
		"an invalid database host":                        {native(func(f *CLIFlags) { f.DBHost = "pg_internal" }), "invalid database host"},
		"a database host with an empty label":             {native(func(f *CLIFlags) { f.DBHost = "auth..example.com" }), "invalid database host: label cannot be empty"},
		"a database host with a leading-hyphen label":     {native(func(f *CLIFlags) { f.DBHost = "auth.-bad.example" }), "invalid database host: label cannot start or end with '-'"},
		"a database host with a trailing-hyphen label":    {native(func(f *CLIFlags) { f.DBHost = "auth.bad-.example" }), "invalid database host: label cannot start or end with '-'"},
		"a database host with a 64-character label":       {native(func(f *CLIFlags) { f.DBHost = strings.Repeat("a", 64) + ".example" }), "invalid database host: label too long (max 63 characters)"},
		"an invalid database port":                        {native(func(f *CLIFlags) { f.DBPort = "99999" }), "invalid database port"},
		"an invalid database name":                        {native(func(f *CLIFlags) { f.DBName = "1db" }), "invalid database name"},
		"an invalid namespace":                            {CLIFlags{DeploymentType: "kubernetes", DBType: "postgres", AuthServerURL: "https://auth.example.org", Namespace: "Upper"}, "invalid namespace"},
		// A host with no parent offers no admin console URL or email to default to (#430).
		"no admin URL for an IP host":          {native(func(f *CLIFlags) { f.AuthServerURL = "https://10.0.0.5" }), "--admin-url is required when the auth URL's host, 10.0.0.5, is an IP address or a single label"},
		"no admin URL for an IPv6 host":        {native(func(f *CLIFlags) { f.AuthServerURL = "https://[2001:db8::1]:8443" }), "--admin-url is required when the auth URL's host, 2001:db8::1, is an IP address or a single label"},
		"no admin URL for a single-label host": {native(func(f *CLIFlags) { f.AuthServerURL = "https://goiabada:9090" }), "--admin-url is required when the auth URL's host, goiabada, is"},
		"no admin email for an IP host":        {native(func(f *CLIFlags) { f.AuthServerURL, f.AdminConsoleURL = "https://10.0.0.5", "https://10.0.0.5:8443" }), "--admin-email is required when the auth URL's host, 10.0.0.5, is an IP address or a single label"},
		"no admin email for an IPv6 host": {native(func(f *CLIFlags) {
			f.AuthServerURL, f.AdminConsoleURL = "https://[2001:db8::1]:8443", "https://[2001:db8::1]:8444"
		}), "--admin-email is required when the auth URL's host, 2001:db8::1, is an IP address or a single label"},
		"no admin email for a single-label host": {native(func(f *CLIFlags) {
			f.AuthServerURL, f.AdminConsoleURL = "https://goiabada:9090", "https://goiabada:9091"
		}), "--admin-email is required"},
		"no admin email for a punycode final label": {native(func(f *CLIFlags) {
			f.AuthServerURL = "https://auth.example.xn--p1ai"
		}), "--admin-email is required when no valid admin email can be derived from the auth URL's host, auth.example.xn--p1ai"},
		"no admin email for a one-letter final label": {native(func(f *CLIFlags) {
			f.AuthServerURL = "https://auth.example.a"
		}), "--admin-email is required when no valid admin email can be derived from the auth URL's host, auth.example.a"},
		// The first start seeds the auth server URL as the issuer and refuses to start on one longer
		// than the issuer allows, 60 UTF-16 code units, so the wizard writes none (#615).
		"an auth URL longer than the issuer allows": {native(func(f *CLIFlags) { f.AuthServerURL = "https://auth.example.org/" + strings.Repeat("a", 36) }), "invalid auth URL: it is 61 characters long, and the issuer allows at most 60 characters"},
		"an auth URL with non-ASCII in path": {native(func(f *CLIFlags) {
			f.AuthServerURL = "https://auth.example.org/" + strings.Repeat("a", 34) + "\U0001F600"
		}), "invalid auth URL: it is not a valid http or https URL"},
		"an auth URL carrying userinfo": {native(func(f *CLIFlags) { f.AuthServerURL = "https://auth.example.org:x@evil.com/" }), `invalid auth URL: it has user info, remove the user info before "@"`},
		// Kubernetes routes and certifies each URL by its host, which a Gateway listener must be able
		// to carry, one host per listener (#430).
		"a Kubernetes auth host that is an IP": {kubernetes(func(f *CLIFlags) {
			f.AuthServerURL, f.AdminConsoleURL = "https://10.0.0.5", "https://admin.example.org"
		}), "invalid auth URL: 10.0.0.5 is an IP address, and a Kubernetes host must be a domain name"},
		"a Kubernetes auth host that is IPv6": {kubernetes(func(f *CLIFlags) {
			f.AuthServerURL, f.AdminConsoleURL = "https://[2001:db8::1]:8443", "https://admin.example.org"
		}), "invalid auth URL: 2001:db8::1 is an IP address, and a Kubernetes host must be a domain name"},
		"a Kubernetes admin host that is an IP": {kubernetes(func(f *CLIFlags) { f.AdminConsoleURL = "https://10.0.0.6" }), "invalid admin URL: 10.0.0.6 is an IP address"},
		"a Kubernetes admin host that is IPv6":  {kubernetes(func(f *CLIFlags) { f.AdminConsoleURL = "https://[::1]:9091" }), "invalid admin URL: ::1 is an IP address, and a Kubernetes host must be a domain name"},
		"an uppercase Kubernetes auth host":     {kubernetes(func(f *CLIFlags) { f.AuthServerURL = "https://Auth.example.org" }), "invalid auth URL: host Auth.example.org has 'A', and a Kubernetes host is lowercase"},
		"an uppercase Kubernetes admin host":    {kubernetes(func(f *CLIFlags) { f.AdminConsoleURL = "https://admin.Example.org" }), "invalid admin URL: host admin.Example.org has 'E'"},
		"one Kubernetes host for both":          {kubernetes(func(f *CLIFlags) { f.AdminConsoleURL = "https://auth.example.org/admin" }), "invalid admin URL: the admin console URL has the auth server's host, auth.example.org, and each needs a host of its own"},
		"one Kubernetes host by the default":    {kubernetes(func(f *CLIFlags) { f.AuthServerURL = "https://admin.example.org" }), "invalid admin URL: the admin console URL has the auth server's host, admin.example.org"},
		// A password given twice is refused rather than one silently winning, and standard input
		// can be read once.
		"an admin password and its file":        {native(func(f *CLIFlags) { f.AdminPassword, f.AdminPasswordFile = "Zq7-Passw0rd", passwordFile("Zq7-Passw0rd") }), "give --admin-password or --admin-password-file, not both"},
		"a database password and its file":      {native(func(f *CLIFlags) { f.DBPassword, f.DBPasswordFile = "Zq7-Passw0rd", passwordFile("Zq7-Passw0rd") }), "give --db-password or --db-password-file, not both"},
		"both password files on standard input": {native(func(f *CLIFlags) { f.AdminPasswordFile, f.DBPasswordFile = "-", "-" }), "--admin-password-file and --db-password-file cannot both read standard input"},
		"a missing password file":               {native(func(f *CLIFlags) { f.DBPasswordFile = filepath.Join(t.TempDir(), "absent") }), "unable to read --db-password-file"},
		// Empty would otherwise read as "generate one", which leaving the flag out says.
		"an empty password file":          {native(func(f *CLIFlags) { f.DBPasswordFile = passwordFile("") }), "--db-password-file holds no password"},
		"a password file of a line break": {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile("\n") }), "--admin-password-file holds no password"},
		"empty standard input":            {native(func(f *CLIFlags) { f.DBPasswordFile = "-" }), "--db-password-file holds no password"},
		"an oversized password file":      {native(func(f *CLIFlags) { f.DBPasswordFile = passwordFile(strings.Repeat("x", 4097)) }), "--db-password-file holds more than 4096 bytes"},
		"a password file not UTF-8":       {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile("pa\xffss") }), "--admin-password-file cannot be written to the configuration: it is not valid UTF-8"},
		"a password file holding NUL":     {native(func(f *CLIFlags) { f.DBPasswordFile = passwordFile("pa\x00ss") }), "--db-password-file cannot be written to the configuration: it contains a NUL character"},
		// The first start refuses to seed an admin password that is changeme, under 15 characters or
		// over bcrypt's 72 bytes, so the wizard refuses to write one, naming the flag it came from
		// (#500).
		"--admin-password changeme":              {native(func(f *CLIFlags) { f.AdminPassword = "changeme" }), "invalid --admin-password: it is changeme, a password this project published"},
		"--admin-password of 14 characters":      {native(func(f *CLIFlags) { f.AdminPassword = "Abcdefgh-12345" }), "invalid --admin-password: it is 14 characters long, and must be at least 15 characters"},
		"--admin-password of 14 two-byte ones":   {native(func(f *CLIFlags) { f.AdminPassword = strings.Repeat("é", 14) }), "invalid --admin-password: it is 14 characters long"},
		"--admin-password of 73 bytes":           {native(func(f *CLIFlags) { f.AdminPassword = strings.Repeat("Ab1-", 18) + "x" }), "invalid --admin-password: it is 73 bytes long, and bcrypt accepts at most 72 bytes"},
		"--admin-password-file changeme":         {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile("changeme\n") }), "invalid --admin-password-file: it is changeme, a password this project published"},
		"--admin-password-file of 14 characters": {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile("Abcdefgh-12345\n") }), "invalid --admin-password-file: it is 14 characters long"},
		"--admin-password-file of 73 bytes":      {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile(strings.Repeat("Ab1-", 18) + "x") }), "invalid --admin-password-file: it is 73 bytes long"},
		// The auth server trims the whitespace around every variable it reads, so the rule is applied
		// to what the first start will see, not to what the flag carried (#500).
		"--admin-password of 14 characters inside spaces":      {native(func(f *CLIFlags) { f.AdminPassword = " Abcdefgh-12345 " }), "invalid --admin-password: it is 14 characters long"},
		"--admin-password changeme inside spaces":              {native(func(f *CLIFlags) { f.AdminPassword = "\tchangeme  " }), "invalid --admin-password: it is changeme"},
		"--admin-password of only spaces":                      {native(func(f *CLIFlags) { f.AdminPassword = "   " }), "invalid --admin-password: it is empty"},
		"--admin-password-file of 14 characters inside spaces": {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile(" Abcdefgh-12345 \n") }), "invalid --admin-password-file: it is 14 characters long"},
		"--admin-password-file of only spaces":                 {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile("  \t\n") }), "invalid --admin-password-file: it is empty"},
		// The first start refuses a commonly used password, and the admin email it seeds, its local
		// part and the app name the wizard writes, and their derivatives, so the wizard writes none of
		// them, from either flag (#550 decision 7).
		"--admin-password commonly used":      {native(func(f *CLIFlags) { f.AdminPassword = "PasswordPassword" }), "invalid --admin-password: it is on a list of commonly used passwords"},
		"--admin-password-file commonly used": {native(func(f *CLIFlags) { f.AdminPasswordFile = passwordFile("passwordpassword\n") }), "invalid --admin-password-file: it is on a list of commonly used passwords"},
		"--admin-password the admin email": {native(func(f *CLIFlags) {
			f.AdminEmail, f.AdminPassword = "jane.doe@example.org", "Jane.Doe@Example.org"
		}), "invalid --admin-password: it is too close to the admin email"},
		"--admin-password-file the local part padded": {native(func(f *CLIFlags) {
			f.AdminEmail, f.AdminPasswordFile = "jane.doe@example.org", passwordFile("jane.doe2026!!!!!!\n")
		}), "invalid --admin-password-file: it is too close to the admin email"},
		"--admin-password the default admin email": {native(func(f *CLIFlags) { f.AdminPassword = "admin@example.org2026" }), "invalid --admin-password: it is too close to the admin email"},
		"--admin-password the app name repeated":   {native(func(f *CLIFlags) { f.AdminPassword = "GoiabadaGoiabada" }), "invalid --admin-password: it is too close to the admin email, its local part, username or the app name Goiabada"},
		"incompatible sign-in identifier and email collection": {native(func(f *CLIFlags) {
			f.SignInIdentifier, f.EmailCollection = "email", "none"
		}), "incompatible --sign-in-identifier and --email-collection"},
		"invalid admin username": {native(func(f *CLIFlags) {
			f.SignInIdentifier, f.EmailCollection, f.AdminUsername = "username", "none", "bad name!"
		}), "invalid --admin-username"},
		"mismatched admin email when email collection is none": {native(func(f *CLIFlags) {
			f.SignInIdentifier, f.EmailCollection, f.AdminEmail, f.AdminUsername = "username", "none", "admin@example.org", "Ana23"
		}), "--admin-email and --admin-username do not meet the selected sign-in and email requirements"},
		"missing admin username in username mode": {native(func(f *CLIFlags) {
			f.SignInIdentifier, f.EmailCollection, f.AdminEmail = "username", "optional", "admin@example.org"
		}), "--admin-email and --admin-username do not meet the selected sign-in and email requirements"},
	}
	// Every flag whose value is written into the file, refused by its name when it is not UTF-8 or
	// holds NUL, before a step reads it (#430). Each would otherwise be refused, if at all, by a
	// validator saying something else, or written as U+FFFD.
	for name, set := range map[string]func(f *CLIFlags, v string){
		"--auth-url":       func(f *CLIFlags, v string) { f.AuthServerURL = "https://auth.example.org/" + v },
		"--admin-url":      func(f *CLIFlags, v string) { f.AdminConsoleURL = "https://admin.example.org/" + v },
		"--namespace":      func(f *CLIFlags, v string) { f.Namespace = v },
		"--admin-email":    func(f *CLIFlags, v string) { f.AdminEmail = v + "@example.org" },
		"--admin-password": func(f *CLIFlags, v string) { f.AdminPassword = v },
		"--db-host":        func(f *CLIFlags, v string) { f.DBHost = v },
		"--db-port":        func(f *CLIFlags, v string) { f.DBPort = v },
		"--db-name":        func(f *CLIFlags, v string) { f.DBName = v },
		"--db-user":        func(f *CLIFlags, v string) { f.DBUsername = v },
		"--db-password":    func(f *CLIFlags, v string) { f.DBPassword = v },
	} {
		cases[name+" not UTF-8"] = struct {
			flags CLIFlags
			want  string
		}{native(func(f *CLIFlags) { set(f, "pa\xffss") }), name + " cannot be written to the configuration: it is not valid UTF-8"}
		cases[name+" holding NUL"] = struct {
			flags CLIFlags
			want  string
		}{native(func(f *CLIFlags) { set(f, "pa\x00ss") }), name + " cannot be written to the configuration: it contains a NUL character"}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			flags := tc.flags
			w, _, out, _ := testWizard(t, &flags, nil)
			err := w.setup()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("setup: %v, want an error containing %q", err, tc.want)
			}
			assertNothingWritten(t, w.flags.Output)
			if code := exitCode(w.out, err); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			if !strings.Contains(out.String(), "Error: "+err.Error()) {
				t.Errorf("the error is not reported:\n%s", out)
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	cases := map[string]struct {
		err    error
		code   int
		output string
	}{
		"finished":        {nil, 0, ""},
		"aborted":         {errAborted, 0, "\nAborted.\n"},
		"any other error": {errReadFault, 1, "✗ Error: read fault\n"},
		"a wrapped abort": {errs.Wrap(errAborted, "at the namespace"), 0, "\nAborted.\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if code := exitCode(&console{w: &buf}, tc.err); code != tc.code {
				t.Errorf("exit code %d, want %d", code, tc.code)
			}
			if buf.String() != tc.output {
				t.Errorf("output %q, want %q", buf.String(), tc.output)
			}
		})
	}
}

func TestParseFlags(t *testing.T) {
	t.Run("help", func(t *testing.T) {
		var stderr bytes.Buffer
		if _, err := parseFlags([]string{"-h"}, &stderr); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("parseFlags(-h): %v, want flag.ErrHelp", err)
		}
		if !strings.Contains(stderr.String(), "When run without options, starts an interactive wizard.") {
			t.Errorf("no usage on stderr:\n%s", stderr.String())
		}
	})
	t.Run("an unknown flag", func(t *testing.T) {
		if _, err := parseFlags([]string{"--bogus"}, io.Discard); err == nil || errors.Is(err, flag.ErrHelp) {
			t.Errorf("parseFlags(--bogus): %v, want a parse error", err)
		}
	})
	// --local-proxy knows whether it was given, so left out it takes the default, and a value that
	// is not a boolean is refused by the flag's name (#396 decision 19).
	t.Run("--local-proxy", func(t *testing.T) {
		for args, want := range map[string]optionalBool{
			"":                    {},
			"--local-proxy":       {set: true, value: true},
			"--local-proxy=true":  {set: true, value: true},
			"--local-proxy=false": {set: true, value: false},
		} {
			flags, err := parseFlags(strings.Fields(args), io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%q): %v", args, err)
			}
			if flags.LocalProxy != want {
				t.Errorf("parseFlags(%q) reads %+v, want %+v", args, flags.LocalProxy, want)
			}
		}
		var stderr bytes.Buffer
		_, err := parseFlags([]string{"--local-proxy=maybe"}, &stderr)
		if err == nil || !strings.Contains(err.Error(), `invalid boolean value "maybe" for -local-proxy`) {
			t.Errorf("parseFlags(--local-proxy=maybe): %v, want the value refused by the flag's name", err)
		}
	})
	t.Run("the usage lists --local-proxy under native binaries", func(t *testing.T) {
		var stderr bytes.Buffer
		_, _ = parseFlags([]string{"-h"}, &stderr)
		usage := stderr.String()
		section := strings.Index(usage, "Native Binaries Options:")
		flag := strings.Index(usage, "--local-proxy")
		if section < 0 || flag < section {
			t.Errorf("--local-proxy is not listed under the native binaries options:\n%s", usage)
		}
	})
	// --gateway-traffic-policy reads cluster or local in any case, and anything else is refused by
	// the flag's name; --network-policy is a plain boolean (#396 decisions 4, 5 and 19).
	t.Run("--gateway-traffic-policy and --network-policy", func(t *testing.T) {
		for args, want := range map[string]struct {
			policy        trafficPolicy
			networkPolicy bool
		}{
			"":                                 {},
			"--gateway-traffic-policy=cluster": {trafficPolicyCluster, false},
			"--gateway-traffic-policy=local":   {trafficPolicyLocal, false},
			"--gateway-traffic-policy=Local":   {trafficPolicyLocal, false},
			"--gateway-traffic-policy cluster --network-policy": {trafficPolicyCluster, true},
			"--network-policy=false":                            {"", false},
		} {
			flags, err := parseFlags(strings.Fields(args), io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%q): %v", args, err)
			}
			if flags.GatewayTrafficPolicy != want.policy || flags.NetworkPolicy != want.networkPolicy {
				t.Errorf("parseFlags(%q) reads %q and %v, want %q and %v", args, flags.GatewayTrafficPolicy, flags.NetworkPolicy, want.policy, want.networkPolicy)
			}
		}
		for _, value := range []string{"nodes", "", "Cluster,Local"} {
			_, err := parseFlags([]string{"--gateway-traffic-policy=" + value}, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "for flag -gateway-traffic-policy: use cluster or local") {
				t.Errorf("parseFlags(--gateway-traffic-policy=%s): %v, want the value refused by the flag's name", value, err)
			}
		}
	})
	t.Run("the usage lists the Kubernetes flags under Kubernetes", func(t *testing.T) {
		var stderr bytes.Buffer
		_, _ = parseFlags([]string{"-h"}, &stderr)
		usage := stderr.String()
		section := strings.Index(usage, "Kubernetes Options:")
		next := strings.Index(usage, "Native Binaries Options:")
		for _, name := range []string{"--gateway-traffic-policy", "--network-policy"} {
			at := strings.Index(usage, name)
			if section < 0 || at < section || at > next {
				t.Errorf("%s is not listed under the Kubernetes options:\n%s", name, usage)
			}
		}
		gtpEntry := strings.Join(strings.Fields(usage[strings.Index(usage, "  --gateway-traffic-policy="):strings.Index(usage, "\n  --network-policy")]), " ")
		gtpHelp := newFlagSet(&CLIFlags{}, io.Discard).Lookup("gateway-traffic-policy").Usage
		for label, text := range map[string]string{"usage": gtpEntry, "flag help": gtpHelp} {
			for _, want := range []string{"typically sees a node's address", "load balancer's", "passes each connection through"} {
				if !strings.Contains(text, want) {
					t.Errorf("--gateway-traffic-policy %s does not mention %q: %q", label, want, text)
				}
			}
		}
		mnEntry := strings.Join(strings.Fields(usage[strings.Index(usage, "  --metrics-namespace="):strings.Index(usage, "\n  --labels=")]), " ")
		if !strings.Contains(mnEntry, "second rule") {
			t.Errorf("--metrics-namespace usage does not scope the admission to the second rule: %q", mnEntry)
		}
		npEntry := strings.Join(strings.Fields(usage[strings.Index(usage, "  --network-policy"):strings.Index(usage, "\n  --proxy-namespace=")]), " ")
		flagHelp := newFlagSet(&CLIFlags{}, io.Discard).Lookup("network-policy").Usage
		for label, text := range map[string]string{"usage": npEntry, "flag help": flagHelp} {
			for _, want := range []string{"--proxy-namespace", "app: goiabada-adminconsole", "CNI", "adds no ingress restrictions"} {
				if !strings.Contains(text, want) {
					t.Errorf("--network-policy %s does not mention %q: %q", label, want, text)
				}
			}
			if strings.Contains(strings.ToLower(text), "admit only") {
				t.Errorf("--network-policy %s still overclaims %q: %q", label, "admit only", text)
			}
		}
	})
	// --rate-limiter knows whether it was given, so left out it takes the deployment's default, and
	// a value that is not a boolean is refused by the flag's name (#396 decisions 9 and 19).
	t.Run("--rate-limiter", func(t *testing.T) {
		for args, want := range map[string]optionalBool{
			"":                     {},
			"--rate-limiter":       {set: true, value: true},
			"--rate-limiter=true":  {set: true, value: true},
			"--rate-limiter=false": {set: true, value: false},
		} {
			flags, err := parseFlags(strings.Fields(args), io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%q): %v", args, err)
			}
			if flags.RateLimiter != want {
				t.Errorf("parseFlags(%q) reads %+v, want %+v", args, flags.RateLimiter, want)
			}
		}
		_, err := parseFlags([]string{"--rate-limiter=often"}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), `invalid boolean value "often" for -rate-limiter`) {
			t.Errorf("parseFlags(--rate-limiter=often): %v, want the value refused by the flag's name", err)
		}
	})
	t.Run("the usage lists --rate-limiter under the types it applies to", func(t *testing.T) {
		var stderr bytes.Buffer
		_, _ = parseFlags([]string{"-h"}, &stderr)
		usage := stderr.String()
		at := strings.Index(usage, "--rate-limiter")
		if at < 0 {
			t.Fatalf("the usage does not list --rate-limiter:\n%s", usage)
		}
		heading := usage[strings.LastIndex(usage[:at], "\n\n")+2 : at]
		for _, name := range []string{"production", "kubernetes", "native"} {
			if !strings.Contains(heading, name) {
				t.Errorf("--rate-limiter is listed under %q, which does not name %s", heading, name)
			}
		}
	})
	t.Run("values", func(t *testing.T) {
		flags, err := parseFlags([]string{"--type=native", "--db", "mysql", "-o", "out.env", "--skip-db-test", "--no-color"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if flags.DeploymentType != "native" || flags.DBType != "mysql" || flags.Output != "out.env" || !flags.SkipDBTest || !flags.NoColor {
			t.Errorf("parsed %+v", flags)
		}
	})
}

// localProxyPrompt is the native question, asked with yes as its default (#396 decision 7).
const localProxyPrompt = "Does a reverse proxy on this machine forward to Goiabada? [Y/n]: "

// Native binaries ask whether a reverse proxy on the same machine forwards to them, yes by default,
// and --local-proxy answers without a prompt, true when left out. The answer is what the env file
// is written from (#396 decisions 7 and 19).
func TestWizard_NativeAsksWhetherALocalProxyForwardsToIt(t *testing.T) {
	d, e := deployments[deploymentNative], testEngine("postgres")
	withAnswer := func(answer string) []scriptedStep {
		steps := interactiveScript(d, e)
		for i := range steps {
			if steps[i].prompt == localProxyPrompt {
				steps[i].answer = answer
				return steps
			}
		}
		t.Fatal("the script asks no local proxy question")
		return nil
	}
	nonInteractive := func(localProxy optionalBool) *CLIFlags {
		return &CLIFlags{DeploymentType: "native", DBType: "postgres", AuthServerURL: "https://auth.example.org",
			DBHost: "pg.internal", SkipDBTest: true, LocalProxy: localProxy}
	}
	cases := map[string]struct {
		flags *CLIFlags
		steps []scriptedStep
		want  bool
	}{
		"prompted, the default":        {&CLIFlags{}, withAnswer(""), true},
		"prompted, yes":                {&CLIFlags{}, withAnswer("y"), true},
		"prompted, no":                 {&CLIFlags{}, withAnswer("n"), false},
		"by flag, left out":            {nonInteractive(optionalBool{}), nil, true},
		"by flag, --local-proxy=true":  {nonInteractive(optionalBool{set: true, value: true}), nil, true},
		"by flag, --local-proxy=false": {nonInteractive(optionalBool{set: true, value: false}), nil, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, tc.flags, tc.steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			if w.config.LocalProxy != tc.want {
				t.Errorf("LocalProxy is %v, want %v", w.config.LocalProxy, tc.want)
			}
			written, err := os.ReadFile(w.paths.description)
			if err != nil {
				t.Fatal(err)
			}
			env, _, err := systemdEnvironmentFile(string(written))
			if err != nil {
				t.Fatal(err)
			}
			wantTrust := map[bool]string{true: "true", false: "false"}[tc.want]
			if got := env["GOIABADA_AUTHSERVER_TRUST_PROXY_HEADERS"]; got != wantTrust {
				t.Errorf("the file trusts forwarded headers: %q, want %q", got, wantTrust)
			}
		})
	}
}

// --local-proxy is ignored by every type that does not run native binaries, as --namespace and
// --db-host are: the file is the one the type writes without it (#396 decision 19).
func TestWizard_LocalProxyIsIgnoredOutsideNative(t *testing.T) {
	for _, flags := range []CLIFlags{
		{DeploymentType: "production", DBType: "postgres", AuthServerURL: "https://auth.example.org"},
		{DeploymentType: "kubernetes", DBType: "postgres", AuthServerURL: "https://auth.example.org", DBHost: "pg.internal", SkipDBTest: true},
		{DeploymentType: "local", DBType: "sqlite"},
	} {
		t.Run(flags.DeploymentType, func(t *testing.T) {
			flags.LocalProxy = optionalBool{set: true, value: false}
			w, _, out, _ := testWizard(t, &flags, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			if w.config.LocalProxy {
				t.Errorf("LocalProxy is set for %s", flags.DeploymentType)
			}
			if strings.Contains(out.String(), "reverse proxy on this machine") {
				t.Errorf("%s reports the native answer:\n%s", flags.DeploymentType, out)
			}
		})
	}
}

// trafficPolicyPrompt and networkPolicyPrompt are the two Kubernetes questions, the first Cluster
// by default and the second no (#396 decisions 4 and 5).
const (
	routingPrompt        = "Select routing [1-5] [1]: "
	trafficPolicyPrompt  = "Select traffic policy [1-2] [1]: "
	networkPolicyPrompt  = "Restrict who can reach Goiabada with NetworkPolicies? [y/N]: "
	proxyNamespacePrompt = "Namespace your routing layer's proxies run in [envoy-gateway-system]: "
)

// createNamespacePrompt is the question whether the files create the namespace, yes by default.
const createNamespacePrompt = "Create the namespace? [Y/n]: "

// The wizard asks whether the files create the namespace, yes unless it already exists, and no
// writes neither file's Namespace, so applying them needs rights inside the namespace alone (#686
// section 2).
func TestWizard_KubernetesAsksWhetherToCreateTheNamespace(t *testing.T) {
	cases := map[string]struct {
		flags  *CLIFlags
		steps  []scriptedStep
		exists bool
	}{
		"prompted, the default": {&CLIFlags{}, withKubernetesAnswer(t, createNamespacePrompt, ""), false},
		"prompted, no":          {&CLIFlags{}, withKubernetesAnswer(t, createNamespacePrompt, "n"), true},
		"by flag, left out":     {kubernetesFlags(), nil, false},
		"by flag, --create-namespace=false": {func() *CLIFlags {
			f := kubernetesFlags()
			if err := f.CreateNamespace.Set("false"); err != nil {
				t.Fatal(err)
			}
			return f
		}(), nil, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, tc.flags, tc.steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			if w.config.NamespaceExists != tc.exists {
				t.Errorf("NamespaceExists is %v, want %v", w.config.NamespaceExists, tc.exists)
			}
			for _, path := range []string{w.paths.description, w.paths.secrets} {
				written, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				namespaces := 0
				for _, doc := range yamlDocuments(t, string(written)) {
					if doc["kind"] == "Namespace" {
						namespaces++
					}
				}
				if want := map[bool]int{true: 0, false: 1}[tc.exists]; namespaces != want {
					t.Errorf("%s declares %d Namespaces, want %d", filepath.Base(path), namespaces, want)
				}
			}
			said := strings.Join(strings.Fields(out.String()), " ")
			if tc.exists && !strings.Contains(said, "The namespace goiabada must already exist: neither file creates it.") {
				t.Errorf("the completion message does not say the namespace must exist:\n%s", out)
			}
			if tc.steps != nil && !strings.Contains(said, "needs rights inside the namespace alone") {
				t.Errorf("the question does not say what no asks of whoever applies the files:\n%s", out)
			}
		})
	}
}

// kubernetesFlags is a non-interactive Kubernetes run, its answers to the two questions left out.
func kubernetesFlags() *CLIFlags {
	return &CLIFlags{DeploymentType: "kubernetes", DBType: "postgres", AuthServerURL: "https://auth.example.org",
		DBHost: "pg.internal", SkipDBTest: true}
}

// withKubernetesAnswer is the interactive Kubernetes script with prompt answered by answer. The
// Local traffic policy, answer 2, turns the rate limiter question's default on.
func withKubernetesAnswer(t *testing.T, prompt, answer string) []scriptedStep {
	t.Helper()
	steps := withAnswers(t, deploymentKubernetes, map[string]string{prompt: answer})
	if prompt == trafficPolicyPrompt && answer == "2" {
		for i := range steps {
			if steps[i].prompt == rateLimiterOffPrompt {
				steps[i].prompt = rateLimiterOnPrompt
			}
		}
	}
	return steps
}

// Kubernetes asks which traffic policy the gateway uses, Cluster by default, and
// --gateway-traffic-policy answers without a prompt, Cluster when left out. The question says what
// each costs and that the EnvoyProxy is cluster-wide; the answer is the EnvoyProxy the completion
// message prints and what the manifest says the servers see (#396 decisions 4 and 19).
func TestWizard_KubernetesAsksTheGatewayTrafficPolicy(t *testing.T) {
	cases := map[string]struct {
		flags *CLIFlags
		steps []scriptedStep
		want  trafficPolicy
	}{
		"prompted, the default": {&CLIFlags{}, withKubernetesAnswer(t, trafficPolicyPrompt, ""), trafficPolicyCluster},
		"prompted, 1":           {&CLIFlags{}, withKubernetesAnswer(t, trafficPolicyPrompt, "1"), trafficPolicyCluster},
		"prompted, 2":           {&CLIFlags{}, withKubernetesAnswer(t, trafficPolicyPrompt, "2"), trafficPolicyLocal},
		"by flag, left out":     {kubernetesFlags(), nil, trafficPolicyCluster},
		"by flag, cluster": {func() *CLIFlags {
			f := kubernetesFlags()
			f.GatewayTrafficPolicy = trafficPolicyCluster
			return f
		}(), nil, trafficPolicyCluster},
		"by flag, local": {func() *CLIFlags {
			f := kubernetesFlags()
			f.GatewayTrafficPolicy = trafficPolicyLocal
			return f
		}(), nil, trafficPolicyLocal},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, tc.flags, tc.steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			if w.config.GatewayTrafficPolicy != tc.want {
				t.Errorf("GatewayTrafficPolicy is %q, want %q", w.config.GatewayTrafficPolicy, tc.want)
			}
			if !strings.Contains(out.String(), "externalTrafficPolicy: "+string(tc.want)) {
				t.Errorf("the completion message's EnvoyProxy does not set externalTrafficPolicy: %s:\n%s", tc.want, out)
			}
			written, err := os.ReadFile(w.paths.description)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[trafficPolicy]string{trafficPolicyCluster: "a node's address", trafficPolicyLocal: "the client's address"}[tc.want]
			if !strings.Contains(strings.Join(strings.Fields(string(written)), " "), seen) {
				t.Errorf("the manifest does not say the servers see %s", seen)
			}
			if tc.steps != nil {
				for _, said := range []string{"Cluster", "typically sees a node's address", "load balancer's", "Local", "DaemonSet", "client's address", "cluster-wide"} {
					if !strings.Contains(out.String(), said) {
						t.Errorf("the question does not say %q:\n%s", said, out)
					}
				}
			}
		})
	}
}

// Kubernetes asks whether to add opt-in ingress-only NetworkPolicies, no by default, and
// --network-policy answers without a prompt, no when left out. The question says opting out adds
// no restrictions and names the actual namespace and labelled peers plus CNI enforcement on yes;
// the summary and flag status align, and the answer is whether the manifest carries the
// NetworkPolicies (#396 decisions 5 and 19).
func TestWizard_KubernetesAsksWhetherToRestrictWhoReachesIt(t *testing.T) {
	cases := map[string]struct {
		flags *CLIFlags
		steps []scriptedStep
		want  bool
	}{
		"prompted, the default": {&CLIFlags{}, withKubernetesAnswer(t, networkPolicyPrompt, ""), false},
		"prompted, yes":         {&CLIFlags{}, withKubernetesAnswer(t, networkPolicyPrompt, "y"), true},
		"prompted, no":          {&CLIFlags{}, withKubernetesAnswer(t, networkPolicyPrompt, "n"), false},
		"by flag, left out":     {kubernetesFlags(), nil, false},
		"by flag, --network-policy": {func() *CLIFlags {
			f := kubernetesFlags()
			f.NetworkPolicy = true
			return f
		}(), nil, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, tc.flags, tc.steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			if w.config.NetworkPolicy != tc.want {
				t.Errorf("NetworkPolicy is %v, want %v", w.config.NetworkPolicy, tc.want)
			}
			written, err := os.ReadFile(w.paths.description)
			if err != nil {
				t.Fatal(err)
			}
			policies := 0
			for _, doc := range yamlDocuments(t, string(written)) {
				if doc["kind"] == "NetworkPolicy" {
					policies++
				}
			}
			if want := map[bool]int{true: 2, false: 0}[tc.want]; policies != want {
				t.Errorf("the manifest carries %d NetworkPolicies, want %d", policies, want)
			}
			said := strings.Join(strings.Fields(out.String()), " ")
			for _, overclaim := range []string{"admit only", "admitting only", "once enforced, other pods are refused"} {
				if strings.Contains(strings.ToLower(said), overclaim) {
					t.Errorf("output still overclaims %q:\n%s", overclaim, out)
				}
			}
			if tc.steps != nil {
				for _, want := range []string{
					"all pods in your routing layer's namespace",
					"app: goiabada-adminconsole",
					"an unenforced policy adds no restrictions",
					"Permissions add across policies",
					"other policies can widen access",
					"where no other policy admits",
					"adds no NetworkPolicies or ingress restrictions",
					"audit addresses and IP-based rate limits unreliable",
				} {
					if !strings.Contains(said, want) {
						t.Errorf("the interactive question does not say %q:\n%s", want, out)
					}
				}
			}
			if tc.want {
				for _, want := range []string{
					"NetworkPolicies: yes",
					"require CNI enforcement",
					"envoy-gateway-system",
					"app: goiabada-adminconsole",
				} {
					if !strings.Contains(said, want) {
						t.Errorf("output with NetworkPolicies on does not say %q:\n%s", want, out)
					}
				}
			} else if !strings.Contains(said, "NetworkPolicies: none (adds no ingress restrictions)") {
				t.Errorf("output with NetworkPolicies off does not say opting out adds no ingress restrictions:\n%s", out)
			}
		})
	}
}

// --gateway-traffic-policy and --network-policy are ignored by every type that does not deploy to
// Kubernetes, as --namespace and --db-host are (#396 decision 19).
func TestWizard_KubernetesFlagsAreIgnoredElsewhere(t *testing.T) {
	for _, flags := range []CLIFlags{
		{DeploymentType: "production", DBType: "postgres", AuthServerURL: "https://auth.example.org"},
		{DeploymentType: "native", DBType: "postgres", AuthServerURL: "https://auth.example.org", DBHost: "pg.internal", SkipDBTest: true},
		{DeploymentType: "local", DBType: "sqlite"},
	} {
		t.Run(flags.DeploymentType, func(t *testing.T) {
			flags.GatewayTrafficPolicy, flags.NetworkPolicy = trafficPolicyLocal, true
			if err := flags.CreateNamespace.Set("false"); err != nil {
				t.Fatal(err)
			}
			w, _, out, _ := testWizard(t, &flags, nil)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			if w.config.GatewayTrafficPolicy != "" || w.config.NetworkPolicy || w.config.NamespaceExists {
				t.Errorf("%s holds traffic policy %q, NetworkPolicy %v and NamespaceExists %v", flags.DeploymentType, w.config.GatewayTrafficPolicy, w.config.NetworkPolicy, w.config.NamespaceExists)
			}
			for _, said := range []string{"traffic policy", "NetworkPolic", "already exists"} {
				if strings.Contains(out.String(), said) {
					t.Errorf("%s reports %q:\n%s", flags.DeploymentType, said, out)
				}
			}
		})
	}
}

// rateLimiterOnPrompt and rateLimiterOffPrompt are the rate limiter question with each default: on
// for production Compose, native binaries and Kubernetes under Local, off for Kubernetes under
// Cluster (#396 decision 9).
const (
	rateLimiterOnPrompt  = "Turn on the rate limiter? [Y/n]: "
	rateLimiterOffPrompt = "Turn on the rate limiter? [y/N]: "
)

// withAnswers is the interactive script of a deployment on PostgreSQL with each prompt named
// answered as given.
func withAnswers(t *testing.T, kind deploymentType, answers map[string]string) []scriptedStep {
	t.Helper()
	steps := interactiveScript(deployments[kind], testEngine("postgres"))
	for prompt, answer := range answers {
		found := false
		for i := range steps {
			if steps[i].prompt == prompt {
				steps[i].answer, found = answer, true
			}
		}
		if !found {
			t.Fatalf("the %s script never asks %q", deployments[kind].name, prompt)
		}
	}
	// NetworkPolicies answered yes ask the namespace they admit, envoy-gateway-system by default
	// under the Envoy Gateway recipe the script routes through, and the service mesh's ports, none.
	if at := slices.IndexFunc(steps, func(s scriptedStep) bool { return s.prompt == networkPolicyPrompt }); at >= 0 && strings.HasPrefix(steps[at].answer, "y") {
		steps = slices.Insert(steps, at+1, scriptedStep{prompt: proxyNamespacePrompt, answer: ""}, scriptedStep{prompt: meshPortsPrompt, answer: ""})
	}
	return steps
}

// Production Compose, native binaries and Kubernetes ask whether to turn the rate limiter on: yes
// by default, but for Kubernetes under the Cluster traffic policy, where the per-IP limits would
// count everyone sharing a node's or a proxying load balancer's address together. --rate-limiter
// answers without a prompt, the deployment's default when left out, and an explicit value wins.
// The answer is the switch the generated configuration hands the auth server (#396 decisions 9
// and 19).
func TestWizard_AsksWhetherToTurnTheRateLimiterOn(t *testing.T) {
	nonInteractive := func(kind deploymentType, policy trafficPolicy, rateLimiter optionalBool) *CLIFlags {
		flags := &CLIFlags{DeploymentType: deployments[kind].name, DBType: "postgres", AuthServerURL: "https://auth.example.org",
			DBHost: "pg.internal", SkipDBTest: true, GatewayTrafficPolicy: policy, RateLimiter: rateLimiter}
		return flags
	}
	cases := map[string]struct {
		flags *CLIFlags
		steps []scriptedStep
		want  bool
	}{
		"production, prompted, the default":                      {&CLIFlags{}, withAnswers(t, deploymentProduction, nil), true},
		"production, prompted, no":                               {&CLIFlags{}, withAnswers(t, deploymentProduction, map[string]string{rateLimiterOnPrompt: "n"}), false},
		"native, prompted, the default":                          {&CLIFlags{}, withAnswers(t, deploymentNative, nil), true},
		"native, prompted, no":                                   {&CLIFlags{}, withAnswers(t, deploymentNative, map[string]string{rateLimiterOnPrompt: "n"}), false},
		"kubernetes under Cluster, prompted, the default":        {&CLIFlags{}, withAnswers(t, deploymentKubernetes, nil), false},
		"kubernetes under Cluster, prompted, yes":                {&CLIFlags{}, withAnswers(t, deploymentKubernetes, map[string]string{rateLimiterOffPrompt: "y"}), true},
		"kubernetes under Local, prompted, the default":          {&CLIFlags{}, withKubernetesAnswer(t, trafficPolicyPrompt, "2"), true},
		"production, by flag, left out":                          {nonInteractive(deploymentProduction, "", optionalBool{}), nil, true},
		"production, by flag, --rate-limiter=false":              {nonInteractive(deploymentProduction, "", optionalBool{set: true, value: false}), nil, false},
		"native, by flag, left out":                              {nonInteractive(deploymentNative, "", optionalBool{}), nil, true},
		"native, by flag, --rate-limiter=false":                  {nonInteractive(deploymentNative, "", optionalBool{set: true, value: false}), nil, false},
		"kubernetes, by flag, left out":                          {nonInteractive(deploymentKubernetes, "", optionalBool{}), nil, false},
		"kubernetes under cluster, by flag, left out":            {nonInteractive(deploymentKubernetes, trafficPolicyCluster, optionalBool{}), nil, false},
		"kubernetes under cluster, by flag, --rate-limiter=true": {nonInteractive(deploymentKubernetes, trafficPolicyCluster, optionalBool{set: true, value: true}), nil, true},
		"kubernetes under local, by flag, left out":              {nonInteractive(deploymentKubernetes, trafficPolicyLocal, optionalBool{}), nil, true},
		"kubernetes under local, by flag, --rate-limiter=false":  {nonInteractive(deploymentKubernetes, trafficPolicyLocal, optionalBool{set: true, value: false}), nil, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, tc.flags, tc.steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			if w.config.RateLimiter != tc.want {
				t.Errorf("RateLimiter is %v, want %v", w.config.RateLimiter, tc.want)
			}
			written, err := os.ReadFile(w.paths.description)
			if err != nil {
				t.Fatal(err)
			}
			want := map[bool]string{true: "true", false: "false"}[tc.want]
			if got := serverEnvironments(t, w.config, string(written))["AUTHSERVER"][rateLimiterVariable]; got != want {
				t.Errorf("the file sets %s to %q, want %q", rateLimiterVariable, got, want)
			}
		})
	}
}

// Under the Cluster traffic policy, the question explains the default using two examples of
// per-IP limits that clients sharing an observed address share on each replica (#396 decision 9).
// It also explains the per-sign-in-name and network rate and which databases share it across replicas.
// Limits per user (#542) and per sign-in name (#503) apply either way.
func TestWizard_TheRateLimiterQuestionSaysWhyItIsOffUnderCluster(t *testing.T) {
	w, in, out, _ := testWizard(t, &CLIFlags{}, withAnswers(t, deploymentKubernetes, nil))
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	in.assertConsumed()
	said := strings.Join(strings.Fields(out.String()), " ")
	for _, want := range []string{
		"a node's address or a proxying load balancer's address for each client",
		"On each auth server replica, clients sharing an observed address count toward the same per-IP limits",
		"120 password POSTs per minute",
		"20 forgot-password requests per 5 minutes per address",
		"always limits, per user, wrong one-time codes",
		"email verification codes and verification mails",
		"clients sharing that address count as one network for the limit of 10 failed sign-ins per 15 minutes per sign-in name",
		"That limit is shared across replicas on PostgreSQL, MySQL and SQL Server",
		rateLimitsDocs,
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the question does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(said), "nothing limits") {
		t.Errorf("the question says something goes unlimited with the rate limiter off:\n%s", out)
	}
}

// Every deployment that asks says, before the question, which limits apply whatever the answer:
// those per user and those per sign-in name, wrong passwords among them, which no edge layer can count
// since only the auth server learns whether a password was wrong; and what the rate limiter adds,
// the limits per client address and the tighter limit on wrong passwords per sign-in name from one network
// (#503).
func TestWizard_TheRateLimiterQuestionSaysWhatAppliesEitherWay(t *testing.T) {
	cases := map[string][]scriptedStep{
		"production":               withAnswers(t, deploymentProduction, nil),
		"native":                   withAnswers(t, deploymentNative, nil),
		"kubernetes under Cluster": withAnswers(t, deploymentKubernetes, nil),
		"kubernetes under Local":   withKubernetesAnswer(t, trafficPolicyPrompt, "2"),
	}
	for name, steps := range cases {
		t.Run(name, func(t *testing.T) {
			w, in, out, _ := testWizard(t, &CLIFlags{}, steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			said := strings.Join(strings.Fields(out.String()), " ")
			for _, want := range []string{
				"always limits, per user, wrong one-time codes",
				"per sign-in name, wrong passwords (100 an hour) and password-reset mails; and registrations per email address or username.",
				"Its rate limiter adds limits per client address",
				"wrong passwords per sign-in name from one network (10 per 15 minutes)",
			} {
				if !strings.Contains(said, want) {
					t.Errorf("the question does not say %q:\n%s", want, out)
				}
			}
		})
	}
}

// --rate-limiter is ignored by local testing, which never asks and leaves the limiter off, as
// --namespace is by every type but Kubernetes (#396 decisions 9 and 19).
func TestWizard_RateLimiterFlagIsIgnoredByLocalTesting(t *testing.T) {
	flags := &CLIFlags{DeploymentType: "local", DBType: "sqlite", RateLimiter: optionalBool{set: true, value: true}}
	w, _, out, _ := testWizard(t, flags, nil)
	if err := w.setup(); err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	if w.config.RateLimiter {
		t.Error("local testing turned the rate limiter on")
	}
	if strings.Contains(strings.ToLower(out.String()), "rate limiter") {
		t.Errorf("local testing reports the rate limiter:\n%s", out)
	}
	written, err := os.ReadFile(w.paths.description)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), rateLimiterVariable) {
		t.Errorf("local testing's file names %s", rateLimiterVariable)
	}
}

// The palette colours what prints, and its zero value colours nothing.
func TestConsole_ThePaletteIsWhatColours(t *testing.T) {
	var plain, coloured bytes.Buffer
	(&console{w: &plain}).warning("careful")
	(&console{w: &coloured, palette: ansiColors}).warning("careful")
	if plain.String() != "⚠️  Warning: careful\n" {
		t.Errorf("plain output %q", plain.String())
	}
	if coloured.String() != "\033[33m⚠️  Warning:\033[0m careful\n" {
		t.Errorf("coloured output %q", coloured.String())
	}
}

// A name only the cluster's DNS answers cannot be tested from the machine running the wizard: on a
// real cluster the test failed with "no such host" and offered to re-enter details that were right.
// For such a host on Kubernetes the wizard says why, and the test defaults to No; any other host,
// and any other deployment, keeps the default of Yes (#542).
func TestWizard_DoesNotTestAClusterInternalHostByDefault(t *testing.T) {
	d, e := deployments[deploymentKubernetes], testEngine("postgres")
	for _, tc := range []struct {
		host, prompt string
		internal     bool
	}{
		{"postgres.db.svc.cluster.local", "Test database connection? [y/N]: ", true},
		{"postgres-service", "Test database connection? [y/N]: ", true},
		{"db.internal", "Test database connection? [Y/n]: ", false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			steps := interactiveScript(d, e)
			for i, step := range steps {
				switch {
				case strings.HasPrefix(step.prompt, "Database host ["):
					steps[i].answer = tc.host
				case strings.HasPrefix(step.prompt, "Test database connection?"):
					steps[i].prompt = tc.prompt
				}
			}
			w, in, out, calls := testWizard(t, &CLIFlags{}, steps)
			if err := w.setup(); err != nil {
				t.Fatalf("setup: %v\n%s", err, out)
			}
			in.assertConsumed()
			said := strings.Contains(out.String(), tc.host+" looks like a name only the cluster resolves:")
			if said != tc.internal {
				t.Errorf("the wizard says the host resolves inside the cluster only: %v, want %v\n%s", said, tc.internal, out)
			}
			if tested := len(*calls) > 0; tested == tc.internal {
				t.Errorf("Enter tested the connection: %v, for a host inside the cluster: %v", tested, tc.internal)
			}
		})
	}
}

func TestClusterInternalHost(t *testing.T) {
	for host, want := range map[string]bool{
		"postgres-service":               true,
		"postgres.db.svc.cluster.local":  true,
		"POSTGRES.DB.SVC.CLUSTER.LOCAL.": true,
		"postgres.db.svc":                true,
		"mysql.example.cluster.local":    true,
		"db.internal":                    false,
		"db.example.com":                 false,
		"db.svc.example.com":             false,
		"10.0.0.5":                       false,
		"::1":                            false,
		"":                               false,
		"db.eu-west-1.example.net":       false,
	} {
		if got := clusterInternalHost(host); got != want {
			t.Errorf("clusterInternalHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// A run that would write over its own earlier output warns in bold before any other question, since
// those files hold the secrets a deployment was set up with, the AES key among them, and asks,
// defaulting to no; without prompts it needs --overwrite. Refused, it leaves the files as they were
// (#542).
func TestWizard_AsksBeforeOverwritingItsOutput(t *testing.T) {
	const previous = "# the previous run's secrets\n"
	existing := func(t *testing.T) (dir, secrets string) {
		dir = t.TempDir()
		secrets = filepath.Join(dir, "goiabada-secrets.yaml")
		if err := os.WriteFile(secrets, []byte(previous), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, secrets
	}
	unchanged := func(t *testing.T, path string) {
		t.Helper()
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(content) != previous {
			t.Errorf("%s was written over after the refusal", path)
		}
	}
	warned := func(t *testing.T, out string, path string) {
		t.Helper()
		if !strings.Contains(out, "ALREADY EXIST") || !strings.Contains(out, path) || !strings.Contains(out, "AES key") {
			t.Errorf("no warning naming %s and the AES key:\n%s", path, out)
		}
	}

	t.Run("interactive, Enter stops before any other question", func(t *testing.T) {
		dir, secrets := existing(t)
		steps := []scriptedStep{
			{prompt: "Select deployment type [1-4]", answer: deployments[deploymentKubernetes].number},
			{prompt: "Overwrite them? [y/N]: ", answer: ""},
		}
		w, in, out, _ := testWizard(t, &CLIFlags{Output: dir}, steps)
		if err := w.setup(); err == nil {
			t.Fatal("setup went on after the overwrite was refused")
		}
		in.assertConsumed()
		warned(t, out.String(), secrets)
		unchanged(t, secrets)
	})

	t.Run("interactive, y writes over them", func(t *testing.T) {
		dir, secrets := existing(t)
		d, e := deployments[deploymentKubernetes], testEngine("postgres")
		steps := interactiveScript(d, e)
		steps = append(steps[:1], append([]scriptedStep{{prompt: "Overwrite them? [y/N]: ", answer: "y"}}, steps[1:]...)...)
		w, in, out, _ := testWizard(t, &CLIFlags{Output: dir}, steps)
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		in.assertConsumed()
		content, err := os.ReadFile(secrets)
		if err != nil {
			t.Fatal(err)
		}
		if string(content) == previous {
			t.Error("the secrets file was not written after y")
		}
	})

	t.Run("without prompts, it stops unless --overwrite", func(t *testing.T) {
		dir, secrets := existing(t)
		w, _, out, _ := testWizard(t, flagsFor(deploymentKubernetes, dir), nil)
		err := w.setup()
		if err == nil || !strings.Contains(err.Error(), "--overwrite") {
			t.Fatalf("setup answered %v, want a refusal naming --overwrite", err)
		}
		warned(t, out.String(), secrets)
		unchanged(t, secrets)

		flags := flagsFor(deploymentKubernetes, dir)
		flags.Overwrite = true
		w, _, out, _ = testWizard(t, flags, nil)
		if err = w.setup(); err != nil {
			t.Fatalf("setup with --overwrite: %v\n%s", err, out)
		}
		content, err := os.ReadFile(secrets)
		if err != nil {
			t.Fatal(err)
		}
		if string(content) == previous {
			t.Error("--overwrite did not write the secrets file")
		}
	})

	t.Run("separate description file alone warns about possible older single-file secrets without promising none", func(t *testing.T) {
		dir := t.TempDir()
		desc := filepath.Join(dir, "goiabada-k8s.yaml")
		if err := os.WriteFile(desc, []byte("# existing manifest\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		w, _, out, _ := testWizard(t, flagsFor(deploymentKubernetes, dir), nil)
		err := w.setup()
		if err == nil || !strings.Contains(err.Error(), "--overwrite") {
			t.Fatalf("setup answered %v, want a refusal naming --overwrite", err)
		}
		output := out.String()
		if !strings.Contains(output, "ALREADY EXIST") || !strings.Contains(output, desc) {
			t.Errorf("missing overwrite warning for %s:\n%s", desc, output)
		}
		if strings.Contains(output, "holds no secrets") || strings.Contains(output, "They hold the secrets") {
			t.Errorf("description-only warning must neither claim all files hold secrets nor promise none:\n%s", output)
		}
		if !strings.Contains(output, "goiabada-secrets.yaml") || !strings.Contains(output, "older single-file setup") || !strings.Contains(output, "AES key") {
			t.Errorf("description-only warning should warn about older single-file AES keys and name new secrets file:\n%s", output)
		}
	})

	t.Run("both description and secrets files name only the secrets file as holding secrets", func(t *testing.T) {
		dir, secrets := existing(t)
		desc := filepath.Join(dir, "goiabada-k8s.yaml")
		if err := os.WriteFile(desc, []byte("# existing manifest\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		w, _, out, _ := testWizard(t, flagsFor(deploymentKubernetes, dir), nil)
		err := w.setup()
		if err == nil || !strings.Contains(err.Error(), "--overwrite") {
			t.Fatalf("setup answered %v, want a refusal naming --overwrite", err)
		}
		output := out.String()
		if !strings.Contains(output, desc) || !strings.Contains(output, secrets) {
			t.Errorf("missing both paths in overwrite warning:\n%s", output)
		}
		if !strings.Contains(output, "goiabada-secrets.yaml holds the secrets") {
			t.Errorf("expected warning to name only the secrets file:\n%s", output)
		}
	})

	// goiabada.env is the description and the secrets at once.
	t.Run("without prompts, native binaries' one file is asked about too", func(t *testing.T) {
		env := filepath.Join(t.TempDir(), "goiabada.env")
		if err := os.WriteFile(env, []byte(previous), 0o600); err != nil {
			t.Fatal(err)
		}
		w, _, out, _ := testWizard(t, flagsFor(deploymentNative, env), nil)
		err := w.setup()
		if err == nil || !strings.Contains(err.Error(), "--overwrite") {
			t.Fatalf("setup answered %v, want a refusal naming --overwrite", err)
		}
		warned(t, out.String(), env)
		unchanged(t, env)
	})
}

// Under --keep-secrets, a separate secrets file beside the description is left as it is and the
// description is written again without asking. An existing description with no secrets file beside
// it may instead come from an older single-file release that embedded the secrets, so
// --keep-secrets stops before overwriting it as a full run does: without prompts it needs
// --overwrite, and an interactive run asks, defaulting to no (#1325).
func TestWizard_KeepSecretsRefusesToOverwriteALegacySingleFileOutput(t *testing.T) {
	const previous = "# the previous single-file setup, secrets embedded\n"
	for _, tc := range []struct {
		name, description, secrets string
		kind                       deploymentType
	}{
		{"kubernetes", "goiabada-k8s.yaml", "goiabada-secrets.yaml", deploymentKubernetes},
		{"compose", "docker-compose.yml", "docker-compose.override.yml", deploymentProduction},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy := func(t *testing.T) (dir, description, secrets string) {
				t.Helper()
				dir = t.TempDir()
				description = filepath.Join(dir, tc.description)
				secrets = filepath.Join(dir, tc.secrets)
				if err := os.WriteFile(description, []byte(previous), 0o600); err != nil {
					t.Fatal(err)
				}
				return dir, description, secrets
			}
			keptFlags := func(output string) *CLIFlags {
				flags := flagsFor(tc.kind, output)
				flags.KeepSecrets = true
				flags.InternalTransport = transportHTTPS
				return flags
			}
			warned := func(t *testing.T, out, description, secrets string) {
				t.Helper()
				for _, want := range []string{"ALREADY EXIST", description, filepath.Base(secrets), "older single-file setup", "AES key", "Back it up"} {
					if !strings.Contains(out, want) {
						t.Errorf("the warning does not mention %q:\n%s", want, out)
					}
				}
			}
			unchanged := func(t *testing.T, description, secrets string) {
				t.Helper()
				if got := readFile(t, description); got != previous {
					t.Errorf("%s was written over after the refusal", description)
				}
				if _, err := os.Lstat(secrets); !os.IsNotExist(err) {
					t.Errorf("%s exists after a --keep-secrets refusal: %v", secrets, err)
				}
			}
			keptScript := func(d *deployment, e *engine) []scriptedStep {
				var steps []scriptedStep
				for _, step := range interactiveScript(d, e) {
					if strings.HasPrefix(step.prompt, "Internal transport") {
						step = scriptedStep{prompt: "Internal transport (https, mtls or legacy-http): ", answer: transportHTTPS}
					}
					if !step.hidden && step.prompt != "Test database connection? [Y/n]: " {
						steps = append(steps, step)
					}
				}
				return steps
			}

			t.Run("without prompts, stops unless --overwrite", func(t *testing.T) {
				dir, description, secrets := legacy(t)
				w, _, out, _ := testWizard(t, keptFlags(dir), nil)
				err := w.setup()
				if err == nil || !strings.Contains(err.Error(), "--overwrite") || !strings.Contains(err.Error(), "back them up") {
					t.Fatalf("setup answered %v, want a refusal naming --overwrite and backing up\n%s", err, out)
				}
				warned(t, out.String(), description, secrets)
				unchanged(t, description, secrets)

				overwrite := keptFlags(dir)
				overwrite.Overwrite = true
				w, _, out, _ = testWizard(t, overwrite, nil)
				if err = w.setup(); err != nil {
					t.Fatalf("setup with --overwrite: %v\n%s", err, out)
				}
				if got := readFile(t, description); got == previous {
					t.Error("--overwrite did not write the description")
				}
				if _, err := os.Lstat(secrets); !os.IsNotExist(err) {
					t.Errorf("--keep-secrets wrote %s, want no secrets file: %v", secrets, err)
				}
				if !strings.Contains(out.String(), "Not written: "+secrets) {
					t.Errorf("the run does not say it left %s as it is:\n%s", secrets, out)
				}
			})

			t.Run("named --output checks the secrets file beside it", func(t *testing.T) {
				dir := t.TempDir()
				description := filepath.Join(dir, "custom.yaml")
				secrets := filepath.Join(dir, deployments[tc.kind].secretsFileBeside("custom.yaml"))
				if err := os.WriteFile(description, []byte(previous), 0o600); err != nil {
					t.Fatal(err)
				}
				w, _, out, _ := testWizard(t, keptFlags(description), nil)
				err := w.setup()
				if err == nil || !strings.Contains(err.Error(), "--overwrite") {
					t.Fatalf("setup answered %v, want a refusal naming --overwrite\n%s", err, out)
				}
				warned(t, out.String(), description, secrets)

				if writeErr := os.WriteFile(secrets, []byte(keptSecrets), 0o600); writeErr != nil {
					t.Fatal(writeErr)
				}
				w, _, out, _ = testWizard(t, keptFlags(description), nil)
				if err = w.setup(); err != nil {
					t.Fatalf("setup with the secrets file beside it: %v\n%s", err, out)
				}
				if got := readFile(t, secrets); got != keptSecrets {
					t.Errorf("--keep-secrets wrote %s:\n%s", secrets, got)
				}
			})

			t.Run("interactive, Enter stops before any other question", func(t *testing.T) {
				dir, description, secrets := legacy(t)
				steps := []scriptedStep{
					{prompt: "Select deployment type [1-4]", answer: deployments[tc.kind].number},
					{prompt: "Overwrite them? [y/N]: ", answer: ""},
				}
				w, in, out, _ := testWizard(t, &CLIFlags{KeepSecrets: true, Output: dir}, steps)
				if err := w.setup(); err == nil {
					t.Fatal("setup went on after the overwrite was refused")
				}
				in.assertConsumed()
				warned(t, out.String(), description, secrets)
				unchanged(t, description, secrets)
			})

			t.Run("interactive, y writes the description alone", func(t *testing.T) {
				dir, description, secrets := legacy(t)
				steps := keptScript(deployments[tc.kind], testEngine("postgres"))
				steps = append(steps[:1], append([]scriptedStep{{prompt: "Overwrite them? [y/N]: ", answer: "y"}}, steps[1:]...)...)
				w, in, out, _ := testWizard(t, &CLIFlags{KeepSecrets: true, Output: dir}, steps)
				if err := w.setup(); err != nil {
					t.Fatalf("setup: %v\n%s", err, out)
				}
				in.assertConsumed()
				if got := readFile(t, description); got == previous {
					t.Error("the description was not written after y")
				}
				if _, err := os.Lstat(secrets); !os.IsNotExist(err) {
					t.Errorf("--keep-secrets wrote %s, want no secrets file: %v", secrets, err)
				}
			})

			t.Run("a separate secrets file beside it keeps the non-prompting run", func(t *testing.T) {
				dir := t.TempDir()
				description := filepath.Join(dir, tc.description)
				secrets := filepath.Join(dir, tc.secrets)
				for path, content := range map[string]string{description: previous, secrets: keptSecrets} {
					if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				w, _, out, _ := testWizard(t, keptFlags(dir), nil)
				if err := w.setup(); err != nil {
					t.Fatalf("setup: %v\n%s", err, out)
				}
				if got := readFile(t, description); got == previous {
					t.Error("the description was not written")
				}
				if got := readFile(t, secrets); got != keptSecrets {
					t.Errorf("--keep-secrets wrote %s:\n%s", secrets, got)
				}
				if strings.Contains(out.String(), "ALREADY EXIST") {
					t.Errorf("a run with a separate secrets file warned about overwriting:\n%s", out)
				}
			})

			t.Run("no existing file writes the description and no secrets", func(t *testing.T) {
				dir := t.TempDir()
				description := filepath.Join(dir, tc.description)
				secrets := filepath.Join(dir, tc.secrets)
				w, _, out, _ := testWizard(t, keptFlags(dir), nil)
				if err := w.setup(); err != nil {
					t.Fatalf("setup: %v\n%s", err, out)
				}
				if got := readFile(t, description); got == "" {
					t.Error("the description is empty")
				}
				if _, err := os.Lstat(secrets); !os.IsNotExist(err) {
					t.Errorf("--keep-secrets wrote %s, want no secrets file: %v", secrets, err)
				}
			})
		})
	}
}

func TestWizard_UsernameWithoutEmail(t *testing.T) {
	flags := nonInteractiveFlags(deploymentNative, testEngine("sqlite"), false)
	flags.AdminUsername = "Ana23"
	flags.SignInIdentifier = "username"
	flags.EmailCollection = "none"
	flags.AdminEmail = ""
	w, _, _, _ := testWizard(t, flags, nil)
	if err := w.setup(); err != nil {
		t.Fatal(err)
	}
	if w.config.AdminEmail != "" || w.config.adminSignIn() != "Ana23" {
		t.Fatal("wrong bootstrap identifiers")
	}
}

func TestAskAdminMixedModeAcceptsEmailAlone(t *testing.T) {
	w, _, _, _ := testWizard(t, &CLIFlags{KeepSecrets: true}, []scriptedStep{
		{prompt: "Sign in with (email, username, email_or_username) [email]: ", answer: "email_or_username"},
		{prompt: "Admin username (leave blank to use email only): "},
		{prompt: "Admin email: ", answer: "ana@example.org"},
	})
	if err := w.askAdmin(); err != nil {
		t.Fatal(err)
	}
	if w.config.AdminUsername != "" || w.config.adminSignIn() != "ana@example.org" || w.config.SignInIdentifier != "email_or_username" {
		t.Fatal("mixed sign-in must accept an email-only administrator")
	}
}

func TestWizard_NonDefaultSignInIdentifierWrittenToOutputs(t *testing.T) {
	t.Run("Compose and answers file", func(t *testing.T) {
		flags := nonInteractiveFlags(deploymentProduction, testEngine("postgres"), false)
		flags.SignInIdentifier = "username"
		flags.EmailCollection = "none"
		flags.AdminUsername = "Ana23"
		flags.AdminEmail = ""
		w, _, out, _ := testWizard(t, flags, nil)
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		composeBytes, err := os.ReadFile(w.paths.description)
		if err != nil {
			t.Fatal(err)
		}
		compose := string(composeBytes)
		for _, want := range []string{
			"GOIABADA_SIGN_IN_IDENTIFIER",
			"GOIABADA_EMAIL_COLLECTION",
			"GOIABADA_ADMIN_USERNAME",
			"username",
			"none",
			"Ana23",
		} {
			if !strings.Contains(compose, want) {
				t.Errorf("compose output missing %q:\n%s", want, compose)
			}
		}
		answersBytes, err := os.ReadFile(w.paths.answers)
		if err != nil {
			t.Fatal(err)
		}
		answers := string(answersBytes)
		for _, want := range []string{
			`sign-in-identifier: "username"`,
			`email-collection: "none"`,
			`admin-username: "Ana23"`,
		} {
			if !strings.Contains(answers, want) {
				t.Errorf("answers output missing %q:\n%s", want, answers)
			}
		}
	})

	t.Run("Kubernetes ConfigMap and answers file", func(t *testing.T) {
		flags := nonInteractiveFlags(deploymentKubernetes, testEngine("postgres"), false)
		flags.SignInIdentifier = "username"
		flags.EmailCollection = "none"
		flags.AdminUsername = "Ana23"
		flags.AdminEmail = ""
		w, _, out, _ := testWizard(t, flags, nil)
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		manifestBytes, err := os.ReadFile(w.paths.description)
		if err != nil {
			t.Fatal(err)
		}
		manifest := string(manifestBytes)
		for _, want := range []string{
			`GOIABADA_SIGN_IN_IDENTIFIER: "username"`,
			`GOIABADA_EMAIL_COLLECTION: "none"`,
			`GOIABADA_ADMIN_USERNAME: "Ana23"`,
		} {
			if !strings.Contains(manifest, want) {
				t.Errorf("kubernetes manifest missing %q:\n%s", want, manifest)
			}
		}
		answersBytes, err := os.ReadFile(w.paths.answers)
		if err != nil {
			t.Fatal(err)
		}
		answers := string(answersBytes)
		for _, want := range []string{
			`sign-in-identifier: "username"`,
			`email-collection: "none"`,
			`admin-username: "Ana23"`,
		} {
			if !strings.Contains(answers, want) {
				t.Errorf("answers output missing %q:\n%s", want, answers)
			}
		}
	})
}

// Without --type or --answers, interactive mode asks every question and ignores non-interactive
// admin flags so passed values cannot abort another mode or leak into branches that do not prompt
// for them.
func TestWizard_InteractiveAskAdminIgnoresNonInteractiveFlags(t *testing.T) {
	t.Run("email mode ignores email-collection and admin-username flags", func(t *testing.T) {
		d, e := deployments[deploymentLocal], testEngine("sqlite")
		flags := &CLIFlags{
			SignInIdentifier: "username",
			EmailCollection:  "none",
			AdminUsername:    "LeakedUser",
			AdminEmail:       "leaked@example.org",
		}
		w, in, out, _ := testWizard(t, flags, interactiveScript(d, e))
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		in.assertConsumed()
		if w.config.SignInIdentifier != "" || w.config.EmailCollection != "" || w.config.AdminUsername != "" {
			t.Errorf("got identifier=%q collection=%q username=%q, want empty defaults for email mode",
				w.config.SignInIdentifier, w.config.EmailCollection, w.config.AdminUsername)
		}
		if w.config.AdminEmail != "admin@example.com" {
			t.Errorf("admin email = %q, want admin@example.com", w.config.AdminEmail)
		}
	})

	t.Run("username none mode ignores admin-email flag", func(t *testing.T) {
		d, e := deployments[deploymentLocal], testEngine("sqlite")
		var steps []scriptedStep
		for _, step := range interactiveScript(d, e) {
			switch {
			case strings.HasPrefix(step.prompt, "Sign in with"):
				steps = append(steps,
					scriptedStep{prompt: step.prompt, answer: "username"},
					scriptedStep{prompt: "Account email (required, optional, none) [optional]: ", answer: "none"},
					scriptedStep{prompt: "Admin username [admin]: ", answer: "Ana23"},
				)
			case strings.HasPrefix(step.prompt, "Admin email ["):
				continue
			default:
				steps = append(steps, step)
			}
		}
		flags := &CLIFlags{
			AdminEmail: "leaked@example.org",
		}
		w, in, out, _ := testWizard(t, flags, steps)
		if err := w.setup(); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		in.assertConsumed()
		if w.config.SignInIdentifier != "username" || w.config.EmailCollection != "none" || w.config.AdminUsername != "Ana23" {
			t.Errorf("got identifier=%q collection=%q username=%q, want username/none/Ana23",
				w.config.SignInIdentifier, w.config.EmailCollection, w.config.AdminUsername)
		}
		if w.config.AdminEmail != "" {
			t.Errorf("admin email = %q, want empty in username+none mode", w.config.AdminEmail)
		}
	})
}
