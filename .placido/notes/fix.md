# Fixing Goiabada

Follow `.placido/notes/implement.md`: the same commands, regeneration, standards and
browser-test rules. No agent runs anything under `e2e/` except `e2e/screenshots.sh`.

- **A red CI run:** CI runs the data and integration tiers on all four engines, the
  lint tier and the docs build. Reproduce on the engine that failed (`data mssql`,
  `integration postgres`, ...), not only on SQLite, and run it again after the fix.
