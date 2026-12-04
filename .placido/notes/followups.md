# Follow-ups in Goiabada

Notes for judging the follow-ups a run left, beside the placido review skill's section
on settling follow-ups.

- **A follow-up that asks a guard to read one more form.** A guard that reads code or
  configuration (a `*_lint_test.go`, a rule test under `src/core/guard`, a script
  check) reads the forms the repository writes and reports any other form as one it
  cannot read ("Guards that read code or configuration" in
  `docs/development/guards.md`). A follow-up that asks it to handle a form the tree
  does not contain is skipped, citing that section: filed, it would only start the
  chase again in another run. One about a form the tree does contain, which the guard
  misreads, is a defect like any other: fix it here or file it by the usual rules. In
  #995 two follow-ups of the first kind were built and pushed, each brought another
  pass of review comments on the same lint, and a third was filed as #1031.
