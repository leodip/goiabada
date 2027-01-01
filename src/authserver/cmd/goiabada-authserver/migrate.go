package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// migrateUsage is printed for every malformed invocation, and is the only place the two
// subcommands are spelled out.
const migrateUsage = `usage:
  goiabada-authserver migrate version      show the schema version this binary expects and the one the database records
  goiabada-authserver migrate to <version> step the schema to <version>, up or down (for example: to 109, or to 000109)

Connection details come from the GOIABADA_DB_* environment variables or the --db-* flags
(--db-type, --db-username, --db-password, --db-host, --db-port, --db-name, --db-dsn, --db-create,
the pool's --db-max-open-conns, --db-max-idle-conns, --db-conn-max-lifetime and
--db-conn-max-idle-time, and the connection's --db-tls-mode, --db-tls-ca-file,
--db-tls-client-cert-file, --db-tls-client-key-file and --db-tls-server-name), given before or after migrate. A flag after migrate overrides the same flag before it. Every other
flag goes before migrate.`

// Exit codes. They are kept apart so a deployment script can tell a mistake in the invocation from
// a refusal by the database, which need different responses: one is fixed by retyping the command,
// the other by looking at the schema. migrateExitUsage also answers a malformed command line before
// any subcommand is chosen, from dispatch in main.go, for the same reason (#424).
const (
	migrateExitOK    = 0
	migrateExitError = 1
	migrateExitUsage = 2
)

// migrateCommand parses the arguments after `migrate`, opens the database they and base describe
// WITHOUT migrating it, and hands its migrator to runMigrate. base is the loaded database
// configuration: the environment, then the --db-* flags given before `migrate`.
//
// It opens with datafactory.OpenDatabase, as `recover` does: datafactory.NewDatabase brings the
// schema to head on the way out, which would make a step down impossible and a `migrate version`
// on a database behind this binary a lie, since the read would happen after the migration it was
// meant to report on. `recover` needs the schema untouched for its own reason: it refuses a schema
// other than head rather than migrate it (#498).
func migrateCommand(args []string, base config.DatabaseConfig, stdout, stderr io.Writer) int {
	inv, ok := readMigrateCommand(args, base, stderr)
	if !ok {
		return migrateExitUsage
	}
	return runMigrateCommand(inv, stdout, stderr)
}

// readMigrateCommand reads the arguments after `migrate` into the invocation it runs, or writes
// the refusal to stderr and answers false, for an exit with migrateExitUsage. main calls it before
// the start's first record, so a refusal is the only thing on stderr.
//
// The refusals take two shapes. One of how migrate was typed, a flag it does not take or a value
// a flag cannot hold, is followed by the usage. The CA file and libpq's TLS variables, checked
// here rather than at the load because a --db-* flag after `migrate` can change the engine, the
// mode or the file, are settings: they take the one line every malformed setting takes, with no
// usage, since retyping the command fixes nothing (#502).
func readMigrateCommand(args []string, base config.DatabaseConfig, stderr io.Writer) (migrateInvocation, bool) {
	inv, err := parseMigrateArgs(args, base)
	if err != nil {
		outf(stderr, "%v\n\n%s\n", err, migrateUsage)
		return migrateInvocation{}, false
	}
	if err := config.CheckDatabaseTLS(&inv.database); err != nil {
		outf(stderr, "%v\n", err)
		return migrateInvocation{}, false
	}
	return inv, true
}

// runMigrateCommand runs the invocation readMigrateCommand read.
func runMigrateCommand(inv migrateInvocation, stdout, stderr io.Writer) int {
	if inv.help {
		outf(stdout, "%s\n", migrateUsage)
		return migrateExitOK
	}

	// The subcommand owns this root: it is a one-shot process with no request above it, and
	// nothing else is waiting on the migration it runs. It exists so that every driver call
	// below takes a context rather than opening one where it lands (#386).
	ctx := context.Background()

	// `migrate to` owns the stop signals, so Ctrl-C stops it the way a shutdown signal stops a
	// starting server rather than ending it mid-file: a wait (connecting, or for the migration
	// lock) is cancelled, a running file finishes, and no new one starts (#390 decision 10).
	// `migrate version` only reads, so a signal simply ends it, as it always has.
	//
	// The signals are answered as they arrive, so a Ctrl-C that was taken is not mistaken for
	// one that was ignored while the file it catches running finishes, and a second, which the
	// rule leaves changing nothing, says so itself (#487).
	if len(inv.positional) > 0 && inv.positional[0] == "to" {
		var stopAnsweringSignals func()
		ctx, stopAnsweringSignals = answerSignals(ctx, stdout)
		defer stopAnsweringSignals()
	}

	database, err := datafactory.OpenDatabase(ctx, &inv.database, false)
	if err != nil {
		if stoppedBySignal(ctx, err) {
			reportStop(stdout, err)
			return migrateExitError
		}
		outf(stderr, "unable to open the database: %+v\n", err)
		return migrateExitError
	}
	// Closed when the subcommand ends, which on SQLite checkpoints the WAL the migrations wrote.
	defer func() { _ = database.Close() }()

	// Preparing the runner can wait for the migration lock too, on SQL Server and PostgreSQL,
	// whose schema_migrations pre-creates take it on a database never migrated. The subcommand's
	// output is its own, so nothing is told of that wait; a signal ends it as it ends any other.
	m, err := database.NewMigrator(ctx, nil)
	if err != nil {
		if stoppedBySignal(ctx, err) {
			reportStop(stdout, err)
			return migrateExitError
		}
		outf(stderr, "unable to prepare the migration runner: %+v\n", err)
		return migrateExitError
	}

	return runMigrate(ctx, inv.positional, database, m, migrator.RollbackFloor, stdout)
}

// migrateInvocation is what parseMigrateArgs made of the arguments after `migrate`.
type migrateInvocation struct {
	positional []string              // the subcommand and its operand, for runMigrate
	database   config.DatabaseConfig // base, with every --db-* flag given after `migrate` applied
	help       bool                  // -h or --help was given
}

// parseMigrateArgs reads the arguments after `migrate`: the --db-* flags anywhere among them, and
// the positional arguments runMigrate takes, in order. A flag overrides the same flag in db, which
// is a copy, so the loaded configuration is untouched; given twice, the last one wins (#424).
func parseMigrateArgs(args []string, db config.DatabaseConfig) (migrateInvocation, error) {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config.RegisterDatabaseFlags(fs, &db)

	positionals, help, err := walkFlagTokens(fs, "migrate",
		"only the --db-* flags can follow migrate, so give any other flag before it", args)
	if err != nil {
		return migrateInvocation{}, err
	}

	var inv migrateInvocation
	inv.positional = positionals
	inv.help = help

	// The flag package parsed each value; the pool's ranges and the TLS mode are held here as Load
	// holds them for the flags given before `migrate` (#394 decision 5, #502).
	if err := config.CheckDatabaseFlags(fs, &db); err != nil {
		return migrateInvocation{}, err
	}

	inv.database = db
	return inv, nil
}

// flagWalkOptions configures subcommand-specific refusal behavior in walkFlagTokensWithOptions.
type flagWalkOptions struct {
	// noValueSwitches names boolean flags that take no value at all: attaching `=...` to one is
	// refused naming the switch without repeating the attached text (#1033 decision 14).
	noValueSwitches map[string]bool
	// hideUnrecognizedFlags refuses any unrecognized flag-shaped token (such as `-secret`,
	// `--secret` or `-=secret`) by its 1-based position rather than repeating what was typed
	// (#1033 decision 14).
	hideUnrecognizedFlags bool
}

// positionalArg is one non-flag argument walked by walkFlagTokensWithOptions together with its
// 1-based position in args.
type positionalArg struct {
	value string
	pos   int
}

// walkFlagTokens reads the arguments after a subcommand's word, resolving each name through fs and
// leaving the positional arguments it found, so the subcommands share one grammar (#498).
//
// The scan is written here rather than left to FlagSet.Parse, and only the value parse is the flag
// package's. Parse stops at the first positional argument, so it cannot take flags interleaved
// with `to <n>`, and its errors are unexported text: telling an undefined flag from a malformed
// value, which need different advice, would mean matching that text. Walking the tokens with the
// flag package's own grammar and resolving each name through Lookup classifies every refusal
// before any error exists (#424). The grammar followed is flag's: one or two dashes, `name=value`,
// a non-boolean flag taking the next argument whatever it is, a boolean one never, `--` ending the
// flags, and a lone `-` positional.
//
// command names the subcommand in the undefined-flag refusal and acceptedAfter says what may
// follow its word, since the subcommands take different flags there.
func walkFlagTokens(fs *flag.FlagSet, command, acceptedAfter string, args []string) (positionals []string, help bool, err error) {
	posArgs, help, err := walkFlagTokensWithOptions(fs, command, acceptedAfter, args, flagWalkOptions{})
	if err != nil {
		return nil, false, err
	}
	if len(posArgs) > 0 {
		positionals = make([]string, len(posArgs))
		for i, p := range posArgs {
			positionals[i] = p.value
		}
	}
	return positionals, help, nil
}

func walkFlagTokensWithOptions(fs *flag.FlagSet, command, acceptedAfter string, args []string,
	opts flagWalkOptions) (positionals []positionalArg, help bool, err error) {

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			for j := i + 1; j < len(args); j++ {
				positionals = append(positionals, positionalArg{value: args[j], pos: j + 1})
			}
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			positionals = append(positionals, positionalArg{value: arg, pos: i + 1})
			continue
		}

		name := strings.TrimPrefix(arg[1:], "-")
		value, hasValue := "", false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name, value, hasValue = name[:eq], name[eq+1:], true
		}

		if !hasValue && (name == "h" || name == "help") {
			help = true
			continue
		}

		f := fs.Lookup(name)
		if name == "" || f == nil {
			if opts.hideUnrecognizedFlags {
				return nil, false, errs.Errorf("the %s argument after %s is not a flag %s accepts: %s",
					ordinal(i+1), command, command, acceptedAfter)
			}
			typed := arg
			if name != "" {
				typed = arg[:strings.IndexByte(arg+"=", '=')]
			}
			return nil, false, errs.Errorf("%s is not a flag %s accepts: %s", typed, command, acceptedAfter)
		}

		if opts.noValueSwitches[name] && hasValue {
			return nil, false, errs.Errorf("--%s takes no value", name)
		}

		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			if !hasValue {
				value = "true"
			}
		} else if !hasValue {
			if i+1 == len(args) {
				return nil, false, errs.Errorf("--%s needs a value: give it as --%s=<value>",
					name, name)
			}
			i++
			value = args[i]
		}

		if err := fs.Set(name, value); err != nil {
			return nil, false, errs.Wrapf(err, "invalid value %q for --%s", value, name)
		}
	}
	return positionals, help, nil
}

// ordinal formats a 1-based position as 1st, 2nd, 3rd, 4th, and so on.
func ordinal(n int) string {
	mod100 := n % 100
	if mod100 >= 11 && mod100 <= 13 {
		return fmt.Sprintf("%dth", n)
	}
	switch n % 10 {
	case 1:
		return fmt.Sprintf("%dst", n)
	case 2:
		return fmt.Sprintf("%dnd", n)
	case 3:
		return fmt.Sprintf("%drd", n)
	default:
		return fmt.Sprintf("%dth", n)
	}
}

// emailCaseReader is what the `migrate to` pre-flight reads through the opened database: the
// stored addresses, beside each one as the engine's own LOWER() reduces it.
type emailCaseReader interface {
	ScanEmailCaseOn(ctx context.Context, conn *sql.Conn) ([]record.EmailCaseRow, error)
}

// runMigrate is the whole of the `migrate` subcommand: the arguments that followed the word
// "migrate", the opened database, a migrator over the configured engine's embedded set, the
// lowest version it may step down to, and somewhere to print. It returns the process exit code.
//
// The database is the one read the email-case pre-flight needs on the runner's connection,
// emailCaseReader, rather than the whole data.Database: this command hands it to
// datafactory.MigrationPreflight, which checks email case before 000047, usernames before 000116,
// and downgrades across 000116 (#386, #438).
//
// The database is here for the pre-flight migrateTo runs before a step in either direction (#351).
// The migrator alone cannot answer it: the checks read the users table through the engine's own
// SQL, and this command is the only path that steps the schema without coming through
// datafactory.NewDatabase, where the startup half of the same pre-flight lives.
//
// It takes the floor as a parameter rather than reading migrator.RollbackFloor so that tests
// over synthetic migration sets can target versions below the real floor: the stop tests in
// migrate_stop_test.go run made-up files numbered 1 to 3 and pass 0, because
// migrator.RollbackFloor would refuse target 3. Production (runMigrateCommand) and the tests
// over the real migration set pass migrator.RollbackFloor.
func runMigrate(ctx context.Context, args []string, database emailCaseReader, m *migrator.Migrator, floor int, out io.Writer) int {
	if len(args) == 0 {
		outf(out, "%s\n", migrateUsage)
		return migrateExitUsage
	}

	switch args[0] {
	case "version":
		if len(args) != 1 {
			outf(out, "migrate version takes no arguments\n\n%s\n", migrateUsage)
			return migrateExitUsage
		}
		return migrateVersion(ctx, m, out)
	case "to":
		if len(args) != 2 {
			outf(out, "migrate to takes exactly one version\n\n%s\n", migrateUsage)
			return migrateExitUsage
		}
		target, err := parseTargetVersion(args[1])
		if err != nil {
			outf(out, "%s\n\n%s\n", err, migrateUsage)
			return migrateExitUsage
		}
		return migrateTo(ctx, database, m, target, floor, out)
	default:
		outf(out, "unknown migrate subcommand %q\n\n%s\n", args[0], migrateUsage)
		return migrateExitUsage
	}
}

// parseTargetVersion accepts the version in every form the operator will have it in front of them:
// bare, as `migrate version` prints it and as a release note states it, or six digits, as the
// migration filenames spell it. Both name the same number.
func parseTargetVersion(arg string) (int, error) {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return 0, errs.New("no version given")
	}
	// Base 10 explicitly: ParseInt with base 0 would read 000041 as octal and answer 33.
	v, err := strconv.ParseInt(trimmed, 10, 32)
	if err != nil || v < 0 {
		return 0, errs.Errorf("%q is not a schema version; give it as a number, for example 109 or 000109", arg)
	}
	return int(v), nil
}

// migrateVersion reports both halves of the question an operator has before a rollback: what this
// binary carries and what the database is actually at. It reads and never writes, so it answers on
// a dirty database too, where it is the first thing to run.
func migrateVersion(ctx context.Context, m *migrator.Migrator, out io.Writer) int {
	outf(out, "engine: %s\n", m.Engine())
	outf(out, "this binary expects schema version %06d\n", m.Head())

	version, dirty, err := m.Version(ctx)
	switch {
	case migrator.IsNilVersion(err):
		outf(out, "the database records no version: it has never been migrated\n")
	case err != nil:
		outf(out, "unable to read the database's schema version: %s\n", err)
		return migrateExitError
	case dirty:
		outf(out, "the database records schema version %06d, DIRTY: a migration did not finish\n", version)
	default:
		outf(out, "the database records schema version %06d\n", version)
	}
	return migrateExitOK
}

// migrateTo steps the schema to target, in whichever direction that is.
//
// The refusals it composes itself are the three the runner cannot know about: the rollback floor,
// which is a promise about releases rather than a property of the migration set, and a target above
// the head, which the runner reports as an unknown version without saying that being above the
// head is what makes it unknown, and the stored email addresses migration 000047 cannot resolve,
// which is a fact about the data rather than about the schema (#351). Everything else is printed
// as the runner phrased it, because DirtyError and UnknownVersionError already carry the facts an
// operator needs (decision 7 of #268).
func migrateTo(ctx context.Context, database emailCaseReader, m *migrator.Migrator, target int, floor int, out io.Writer) int {
	if target < floor {
		// Neutral about direction on purpose: the floor refuses any target below it, and a
		// database still at an old version can ask for one on the way UP as easily as down.
		outf(out, "refusing to migrate to %06d: rollback is supported down to schema version %06d "+
			"and no further, because the releases before that schema changed data in ways no "+
			"migration reverses. Start this server normally to migrate up instead.\n",
			target, floor)
		return migrateExitError
	}
	if target > m.Head() {
		outf(out, "refusing to step the schema up to %06d: this binary carries no migration "+
			"above %06d. A newer release of Goiabada carries it.\n", target, m.Head())
		return migrateExitError
	}

	// Plan runs nothing and answers every refusal Migrate would, so a dirty database or an
	// unknown version is reported before anything is written rather than half way up the chain.
	plan, err := m.Plan(ctx, target)
	// IsNoChange rather than errors.Is, here and below: the runner joins a failed unlock onto
	// whatever the operation returned, so errors.Is would print "nothing to do" and exit 0 on a
	// database whose migration lock is still held (#268).
	if migrator.IsNoChange(err) {
		outf(out, "the database is already at schema version %06d; nothing to do\n", target)
		return migrateExitOK
	}
	if stoppedBySignal(ctx, err) {
		reportStop(out, err)
		return migrateExitError
	}
	if err != nil {
		outf(out, "%s\n", err)
		return migrateExitError
	}

	current, _, versionErr := m.Version(ctx)
	if migrator.IsNilVersion(versionErr) {
		outf(out, "current schema version: none (never migrated)\n")
	} else if versionErr == nil {
		outf(out, "current schema version: %06d\n", current)
	}
	outf(out, "target schema version: %06d\n", target)
	outf(out, "migrations to run, in order: %s\n", formatPlan(plan))

	// The same pre-flight `goiabada-authserver` performs at startup (datafactory.MigrationPreflight),
	// run here because this command is the only path that steps the schema without coming through
	// datafactory.NewDatabase: it opens through OpenDatabase precisely so a downward step is
	// possible. Without it, upgrading a database holding an email case collision or bad username
	// to head would fail mid-chain — rolling back on PostgreSQL, and leaving the schema dirty on
	// MySQL, SQL Server and SQLite, which this command has no verb to recover from (#351).
	//
	// A version read that failed for any other reason is refused rather than skipped. Version()
	// answers NilVersion on every error, so passing current through would read a broken database
	// as a fresh one and skip the check on exactly the database least worth guessing about. Plan
	// above makes this all but unreachable, since it reads the version too; unreachable is not the
	// same as safe when the consequence is a dirty schema.
	if stoppedBySignal(ctx, versionErr) {
		reportStop(out, versionErr)
		return migrateExitError
	}
	if versionErr != nil && !migrator.IsNilVersion(versionErr) {
		outf(out, "unable to read the database's schema version before checking stored email "+
			"addresses: %s\n", versionErr)
		return migrateExitError
	}

	if err := m.MigrateWithPreflight(ctx, target, datafactory.MigrationPreflight(database)); err != nil {
		if migrator.IsNoChange(err) {
			outf(out, "the database is already at schema version %06d; nothing to do\n", target)
			return migrateExitOK
		}
		if stoppedBySignal(ctx, err) {
			reportStop(out, err)
			return migrateExitError
		}
		outf(out, "migration failed: %s\n", err)
		return migrateExitError
	}

	outf(out, "done: the database is now at schema version %06d\n", target)
	return migrateExitOK
}

// stoppedBySignal reports whether err is the command's answer to the signal that ended ctx rather
// than a failure: the signal arrived, and the step answered with the cancellation it caused.
func stoppedBySignal(ctx context.Context, err error) bool {
	return ctx.Err() != nil && errors.Is(err, context.Canceled)
}

// reportStop prints where a signal stopped `migrate to`. Its exit code is migrateExitError: the
// target the operator asked for was not reached, and a script must not read the stop as success
// (#390 decision 10).
//
// The runner answers StoppedError once it holds the database, with the schema clean at the version
// it reached and the files it applied and had left; anything else matching the cancellation is a
// wait the signal ended, before any file ran. A failed unlock the runner joined onto the stop is
// printed as well, since every other migrator on this database waits on that lock.
func reportStop(out io.Writer, err error) {
	var stopped migrator.StoppedError
	if !errors.As(err, &stopped) {
		outf(out, "stopped by a signal before any migration ran: the database is unchanged\n")
		return
	}
	reached := "none (never migrated)"
	if stopped.Reached != migrator.NilVersion {
		reached = fmt.Sprintf("%06d", stopped.Reached)
	}
	outf(out, "stopped by a signal: the database is at schema version %s, clean, with %d migrations "+
		"applied and %d remaining; run the same command again to carry on\n",
		reached, stopped.Applied, stopped.Remaining)
	// Identity, not errors.Is: a stop with a failed unlock joined onto it still matches errors.Is,
	// and that unlock failure is the line this prints.
	if err != error(stopped) { //nolint:errorlint // the bare stop was printed above; anything joined onto it is printed here
		outf(out, "%s\n", err)
	}
}

// migrateStopSignals are the signals `migrate to` follows the stop rule on (#390 decision 10):
// Ctrl-C's SIGINT, SIGTERM, SIGHUP, which closing the terminal or losing an SSH session sends, and
// Ctrl-\'s SIGQUIT. Go's default for the last two ends the process at once, mid-file, which is
// what the rule exists to prevent (#487). Only SIGKILL, which no process can catch, ends the
// command sooner.
var migrateStopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// answerSignals answers ctx, which the first of migrateStopSignals to arrive ends, and
// stopAnswering, which hands the signals back once the command is done. Each signal is answered
// on out as it arrives (#487). The stop rule already holds: the signal ends a wait, the file it
// catches running finishes, no new one starts, and reportStop prints where it stopped once that
// has happened, which a file that takes minutes leaves looking like an ignored Ctrl-C, and a
// second, which the rule leaves doing nothing, like a command that no longer responds. The first
// line is written the moment the signal arrives, before the file it waits for ends, and every
// further one with what it changes, which is nothing: ending the process mid-file would leave the
// schema dirty on every engine but PostgreSQL.
//
// The goroutine that writes the acknowledgement is the one that ends ctx, and only after the
// write, as the start's watchStartup writes its record before it ends the startup context: every
// step that answers the stop does so after the acknowledgement, so reportStop's line follows it
// and the acknowledgement is never left unwritten behind a command that has returned.
//
// A broken pipe is ignored while the command runs. The acknowledgement is written while a file
// runs, and once the reader of stdout is gone, as `tee` is after the Ctrl-C that reached its
// whole process group, Go's default for that write is to end the process at once, mid-file. With
// SIGPIPE ignored the write fails instead, which outf discards.
func answerSignals(parent context.Context, out io.Writer) (ctx context.Context, stopAnswering func()) {
	return answerSignalsWith(parent, out, migrateStopAnswers)
}

// stopAnswers are the two lines a subcommand following the stop rule answers signals with: the
// acknowledgement of the first, and the reminder every further one meets.
type stopAnswers struct {
	first   string
	further string
}

// migrateStopAnswers are `migrate to`'s answers: a running migration file finishes first.
var migrateStopAnswers = stopAnswers{
	first:   "stopping: no further migration will start, and one already running finishes first",
	further: "still stopping: a migration already running finishes first, and a further Ctrl-C changes nothing",
}

// answerSignalsWith is answerSignals for a subcommand of its own answers, which `reencrypt` follows
// the same stop rule with (#492).
func answerSignalsWith(parent context.Context, out io.Writer, answers stopAnswers) (ctx context.Context, stopAnswering func()) {
	ctx, stop := context.WithCancel(parent)
	signal.Ignore(syscall.SIGPIPE)
	// Two slots, so a Ctrl-C pressed twice in a burst is taken twice rather than arriving over a
	// buffer the answering goroutine has not emptied yet.
	further := make(chan os.Signal, 2)
	signal.Notify(further, migrateStopSignals...)
	done := make(chan struct{})
	go answerEachSignalWith(further, done, out, stop, answers)
	return ctx, func() {
		signal.Stop(further)
		signal.Reset(syscall.SIGPIPE)
		close(done)
		stop()
	}
}

// answerEachSignal writes one line per signal read from further until done closes: the first the
// acknowledgement, after which it calls stop, and every one after it the reminder, which is all a
// further signal changes.
func answerEachSignal(further <-chan os.Signal, done <-chan struct{}, out io.Writer, stop func()) {
	answerEachSignalWith(further, done, out, stop, migrateStopAnswers)
}

// answerEachSignalWith is answerEachSignal with the answers given.
func answerEachSignalWith(further <-chan os.Signal, done <-chan struct{}, out io.Writer, stop func(), answers stopAnswers) {
	n := 0
	for {
		select {
		case <-further:
			n++
			if n == 1 {
				outf(out, "%s\n", answers.first)
				stop()
				continue
			}
			outf(out, "%s\n", answers.further)
		case <-done:
			return
		}
	}
}

// outf writes one line of the command's own output, discarding the error the write returns.
//
// The discard is the point of the function. The destination is the process's stdout or stderr,
// and a command that cannot describe what it did has no second channel to say so on: reporting a
// failed write means writing again, to the thing that just failed. What the command actually
// did is decided by the migrator and reported by the exit code, neither of which depends on
// the description reaching anyone.
//
// It exists rather than a `_, _ =` on each call site above, which is the same discard spelled
// once per line: errcheck flags an unchecked write to an io.Writer. migrateCommand's failures
// reach it too, since #424 gave the command its writers as parameters so a test can read them.
func outf(out io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(out, format, a...)
}

// formatPlan prints the versions in the order they will run, which reads highest first on the way
// down: those are the .down.sql files being rolled back, and an operator comparing the list against
// a release note needs to see the direction rather than infer it.
func formatPlan(plan []int) string {
	if len(plan) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(plan))
	for _, v := range plan {
		parts = append(parts, fmt.Sprintf("%06d", v))
	}
	return strings.Join(parts, ", ")
}
