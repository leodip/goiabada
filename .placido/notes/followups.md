# Follow-ups in Goiabada

- **A follow-up that asks a guard to read one more form** (a `*_lint_test.go`, a rule
  test under `src/core/guard`, a script check) is skipped when the tree does not
  contain that form, citing "Guards that read code or configuration" in
  `docs/development/guards.md`: built or filed, it only starts the chase again. One
  about a form the tree does contain, which the guard misreads, is a defect like any
  other.
