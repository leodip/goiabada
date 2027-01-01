// Package errs is the one way this tree constructs an error.
//
// Three rules, and they are what every other package here can rely on:
//
//  1. Construct through this package. New, Errorf, Wrap, Wrapf, WithStack and Join are the whole
//     surface; stdlib errors.New, errors.Join and fmt.Errorf are refused in production code by
//     .golangci.yml (forbidigo and err113), except for a package-level sentinel written directly
//     as errors.New in its var, which must stay plain because a stack captured at init would
//     masquerade as the origin of every error wrapping it.
//  2. Match with errors.Is and errors.As. Every value built here unwraps, so a sentinel and a
//     typed error stay reachable however many layers wrapped them. A bare type assertion does not
//     see through a wrapper and is a bug waiting for the first caller who wraps.
//  3. One stack per error tree, and it is the leftmost origin's. A constructor captures frames
//     only when the value it just built has none anywhere; a wrapper over something already
//     stacked carries no frames of its own and prints the origin's. This is the point of the
//     package: github.com/pkg/errors captured a new stack at every call, so one failure crossing
//     the data layer, a service and a handler printed three stacks and 27 lines under %+v, all of
//     them the same failure. Undo it and every log line for a 500 triples in size while saying
//     less.
//
// %+v prints the message and then one "func\n\tfile:line" pair per frame, which is
// github.com/pkg/errors' own layout: the servers install core/logging's handler, whose text format
// prints an error attribute with %+v and whose JSON format does the same through errorWithStack,
// so log readers keep the shape they had. %v and Error() print the message alone. There is no
// LogValue: a JSON handler would otherwise print the message only, which is slog's convention.
//
// This package imports nothing outside the standard library, deliberately: it sits below record
// and data, so anything it imported could never construct an error through it (#279).
package errs

import (
	"errors"
	"fmt"
	"io"
	"runtime"
)

// withStack carries a message chain and, when it is the tree's origin, the program counters of
// the frames that reached it. A wrapper over an already-stacked tree is a withStack with a nil
// pcs: it owns no frames, and its Format walks down to the one that does.
type withStack struct {
	err error
	pcs []uintptr
}

func (e *withStack) Error() string { return e.err.Error() }

func (e *withStack) Unwrap() error { return e.err }

// Format prints, for %+v alone, the message followed by the frames of the tree's owner. A tree
// with no owner prints its message and nothing else, never a synthetic ":0" frame.
//
// Every other directive formats the message exactly as fmt would format that string: fmt.FormatString
// rebuilds the directive the printer parsed, flags, width and precision included, so %q quotes, %x
// hex-encodes and %20.8s pads and truncates. Implementing fmt.Formatter takes fmt's own verb
// handling away from the value, and this type is what every error in this tree now is, so a Format
// that answered every verb with the bare message would make %q print unquoted text everywhere at
// once. An unsupported verb reaches fmt's own badVerb marker for the message string rather than
// printing as if it were fine (#279).
//
// The writes are deliberately unchecked, as fmt's own Formatter implementations are: fmt.State is
// the printer's buffer, it records a write failure itself and reports it to whoever called Printf,
// and there is nothing an error formatter could usefully do with the error besides drop it.
func (e *withStack) Format(s fmt.State, verb rune) {
	if verb != 'v' || !s.Flag('+') {
		_, _ = fmt.Fprintf(s, fmt.FormatString(s, verb), e.err.Error())
		return
	}
	_, _ = io.WriteString(s, e.err.Error())
	ws := owner(e)
	if ws == nil {
		return
	}
	frames := runtime.CallersFrames(ws.pcs)
	for {
		f, more := frames.Next()
		_, _ = fmt.Fprintf(s, "\n%s\n\t%s:%d", f.Function, f.File, f.Line)
		if !more {
			break
		}
	}
}

// owner walks the error tree depth-first in Unwrap order, the single Unwrap() error first and
// then each element of Unwrap() []error left to right, and returns the first withStack carrying
// frames. That is the order errors.Is and errors.As use, so under a join or a multi-%w Errorf the
// leftmost stacked branch owns the tree's one stack. A log line therefore stays one stack long
// however many failures were joined into it.
func owner(err error) *withStack {
	for err != nil {
		// This walk is errors.As's own, one node at a time, so each node is asked directly.
		if ws, ok := err.(*withStack); ok && ws.pcs != nil { //nolint:errorlint // the walk visits each node itself
			return ws
		}
		switch u := err.(type) { //nolint:errorlint // the walk visits each node itself
		case interface{ Unwrap() error }:
			err = u.Unwrap()
		case interface{ Unwrap() []error }:
			for _, child := range u.Unwrap() {
				if ws := owner(child); ws != nil {
					return ws
				}
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// callers records the frames above it, skipping runtime.Callers, callers itself, and skip more,
// so the first frame recorded is the caller of whichever exported constructor is capturing.
func callers(skip int) []uintptr {
	var pcs [32]uintptr
	n := runtime.Callers(2+skip, pcs[:])
	return pcs[:n]
}

// stack is the rule every constructor applies to the value it has just built, and the single
// place rule 3 lives.
//
// The skip of 2 counts stack itself and the exported constructor that called it, so the first
// recorded frame is that constructor's caller. It holds only because every exported constructor
// calls stack directly from its own body and none delegates to another: that is why Wrapf
// formats and wraps itself rather than calling Wrap. A constructor added on top of another one
// would report the wrong origin, so add it beside these and not above them (#279).
func stack(err error) error {
	if err == nil {
		return nil
	}
	// Already ours, and already answering for the tree: nothing to add. The value itself, not
	// the chain: a withStack under a wrapper is the case below.
	if _, ok := err.(*withStack); ok { //nolint:errorlint // the outermost value, not the chain
		return err
	}
	// A stdlib wrapper or a join sitting over a stacked branch. Capturing here would record the
	// wrapper's frames as the origin's, and returning it bare would hide the origin from %+v,
	// because a plain fmt wrapper has no Format that reaches down. A frameless withStack keeps
	// the message and restores the reach.
	if owner(err) != nil {
		return &withStack{err: err}
	}
	return &withStack{err: err, pcs: callers(2)}
}

// New returns an error with msg and the caller's stack. It is stdlib errors.New plus rule 3.
func New(msg string) error { return &withStack{err: errors.New(msg), pcs: callers(1)} }

// Errorf formats an error the way fmt.Errorf does, %w included, and applies rule 3: a chain that
// already carries a stack inherits it rather than capturing a second one.
func Errorf(format string, a ...any) error { return stack(fmt.Errorf(format, a...)) }

// Wrap returns an error prefixing msg to err's message, "msg: err", which is byte-identical to
// github.com/pkg/errors' text. Nil in, nil out: 24 call sites return Wrap unconditionally and
// rely on it.
func Wrap(err error, msg string) error {
	if err == nil {
		return nil
	}
	return stack(fmt.Errorf("%s: %w", msg, err))
}

// Wrapf is Wrap with a formatted message. It formats and wraps directly rather than calling Wrap,
// so the frame skip is the same one every other exported constructor uses.
func Wrapf(err error, format string, a ...any) error {
	if err == nil {
		return nil
	}
	return stack(fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), err))
}

// WithStack attaches the caller's stack to err when its tree has none, and is otherwise the
// identity. Nil in, nil out. It is what the 500 writers call on whatever they are handed, so a
// bare stdlib error still logs with a stack.
func WithStack(err error) error { return stack(err) }

// Join is errors.Join under rule 3, so a join of bare errors is stacked where it was made rather
// than wherever a writer first saw it. Nil in, nil out, as errors.Join is.
func Join(errs ...error) error { return stack(errors.Join(errs...)) }
