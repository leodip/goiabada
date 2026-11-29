package guard

// The rules AssertNoPhysicalSides enforces, over fixture stylesheets read through the same
// reporting half the two servers' web packages reach: a stylesheet naming physical sides in each
// form the guard reads, one written logically and in per-direction pairs, the allowlist, and a
// stylesheet the guard cannot read or that declares nothing (#936).

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const physicalCSS = `/*! tailwindcss v4 */
@layer components {
  .a { margin-left: 1rem; }
  .b { padding: 0 1rem 0 2rem; }
  .c { inset: 0 auto 0 0; }
  .d { text-align: right; }
  .e { float: left; }
  .f { transform: translateX(1.25rem); }
  .g { border-top-left-radius: 4px; }
  .h { background-position: right 0.75rem center; }
  .i { border-radius: 4px 0 0 4px; }
  .j { translate: 2px 0; }
  .k { --tw-translate-x: 1rem; translate: var(--tw-translate-x) var(--tw-translate-y); }
  .parent {
    color: red;
    &:hover { right: 0; }
    .child { clear: left }
  }
  @media (min-width: 64rem) { .l { margin-right: 17rem; } }
  :where([dir="rtl"]) .m { transform: translateX(100%); }
  .n, .o { border-left: 1px solid; }
  @media (min-width: 40rem) { [dir="ltr"] .q { float: left } }
  [dir="rtl"] .q { float: right }
}`

func TestNoPhysicalSides_TheGuardReportsEveryPhysicalSide(t *testing.T) {
	report := Run(func(r Reporter) { assertNoPhysicalSides(r, []byte(physicalCSS), nil) })

	require.True(t, report.Failed())
	for _, want := range []string{
		`.a: margin-left: names a physical side`,
		`.b: padding: names a physical side`,
		`.c: inset: names a physical side`,
		`.d: text-align: names a physical side`,
		`.e: float: names a physical side`,
		`.f: transform: names a physical side`,
		`.g: border-top-left-radius: names a physical side`,
		`.h: background-position: names a physical side`,
		`.i: border-radius: names a physical side`,
		`.j: translate: names a physical side`,
		`.k: --tw-translate-x: names a physical side`,
		`.parent:hover: right: names a physical side`,
		`.parent .child: clear: names a physical side`,
		`.l: margin-right: names a physical side`,
		`.n: border-left: names a physical side`,
		`.o: border-left: names a physical side`,
		`:where([dir="rtl"]) .m: transform: scoped to [dir="rtl"], and no rule scoped to [dir="ltr"] declares it`,
		`[dir="ltr"] .q: float: scoped to [dir="ltr"], and no rule scoped to [dir="rtl"] declares it`,
		`[dir="rtl"] .q: float: scoped to [dir="rtl"], and no rule scoped to [dir="ltr"] declares it`,
	} {
		assert.Contains(t, report.Text(), want)
	}
	assert.NotContains(t, report.Text(), `.parent: color`)
	assert.Len(t, report.Errors, 19, "one finding per physical declaration: %s", report.Text())
}

const logicalCSS = `/*! a comment naming left: 0 and float: right */
@layer theme { :root { --spacing: 0.25rem; --left-gutter: 1rem; } }
@property --tw-translate-x { syntax: "*"; inherits: false; initial-value: 0; }
@layer components {
  .a { margin-inline-start: 1rem; padding: 0 1rem; padding: 1px 2px 3px 2px; inset: 0;
       inset-inline: 0; text-align: start; text-align: end; border-inline-end: 1px solid; }
  .b { transform: translateY(-200%); transform: rotate(360deg); translate: 0 -50%;
       transform: translate(0, 4px); }
  .c { background-image: url("data:image/svg+xml,%3Csvg fill-rule='left'%3E"); content: "right"; }
  .d { border-radius: 9999px; border-radius: 4px 4px 0 0; border-radius: 1px 1px 3px 3px / 4px; }
  :where([dir="ltr"]) .e { transform: translateX(-100%); }
  :where([dir="rtl"]) .e { transform: translateX(100%); }
  [dir=ltr] .f { background-position: right 0.75rem center; }
  [dir=rtl] .f { background-position: left 0.75rem center; }
  @media (forced-colors: active) {
    [dir="ltr"] .g { float: left }
    [dir="rtl"] .g { float: right }
  }
  .spinner { border-right-color: transparent; }
  .sel {
    &:where(:root:not([data-theme="light"]), :root:not([data-theme="light"]) *) { color: red }
  }
}`

func TestNoPhysicalSides_TheGuardPassesALogicalStylesheet(t *testing.T) {
	report := Run(func(r Reporter) {
		assertNoPhysicalSides(r, []byte(logicalCSS), []PhysicalSide{
			{Selector: ".spinner", Property: "border-right-color", Reason: "the arc turns, so it has no side"},
		})
	})

	assert.False(t, report.Failed(), "a stylesheet written logically failed the guard: %s", report.Text())
}

// An allowed entry exempts exactly the declaration it names; one that matches nothing is reported,
// so the list holds only what it exempts, and one that gives no reason is reported and exempts
// nothing.
func TestNoPhysicalSides_TheAllowlistOnlyExempts(t *testing.T) {
	css := `.spinner { border-right-color: transparent; } .other { border-right-color: transparent; }`

	report := Run(func(r Reporter) {
		assertNoPhysicalSides(r, []byte(css), []PhysicalSide{
			{Selector: ".spinner", Property: "border-right-color", Reason: "the arc turns, so it has no side"},
			{Selector: ".gone", Property: "left", Reason: "drawn once"},
			{Selector: ".other", Property: "border-right-color"},
		})
	})

	require.True(t, report.Failed())
	assert.Contains(t, report.Text(), `.gone: left: allowed as a physical side, and no rule declares it; remove it from the list`)
	assert.Contains(t, report.Text(), `.other: border-right-color: allowed with no reason; say why it stays physical`)
	assert.Contains(t, report.Text(), `.other: border-right-color: names a physical side`)
	assert.NotContains(t, report.Text(), `.spinner`)
	assert.Len(t, report.Errors, 3, report.Text())
}

func TestNoPhysicalSides_AStylesheetItCannotReadOrThatDeclaresNothingIsFatal(t *testing.T) {
	report := Run(func(r Reporter) { assertNoPhysicalSides(r, nil, nil) })
	require.True(t, report.Stopped, "an empty stylesheet must be fatal rather than a pass")
	assert.Contains(t, report.Fatal, "the stylesheet declares nothing")

	report = Run(func(r Reporter) { assertNoPhysicalSides(r, []byte("/* .a { left: 0 } */ @layer a, b;"), nil) })
	require.True(t, report.Stopped, "a stylesheet with no declaration must be fatal rather than a pass")
	assert.Contains(t, report.Fatal, "the stylesheet declares nothing")

	report = Run(func(r Reporter) { assertNoPhysicalSides(r, []byte(".a { left: 0; "), nil) })
	require.True(t, report.Stopped, "a stylesheet with an unclosed block must be fatal rather than a pass")
	assert.Contains(t, report.Fatal, "cannot read the stylesheet")
}
