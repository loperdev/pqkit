# Changelog

Published on npm as [`pqtoolkit`](https://www.npmjs.com/package/pqtoolkit). The byte
format (SPEC.md, version 1) has not changed since 0.1.0.

## 0.1.4 (2026-12-06)

- Scanner: a finding is marked **named only** when the line holds an algorithm's name
  and no call, import or setting. Named-only findings are listed in their own group,
  carry `"named": true` in JSON and an `evidence` property in SARIF, and are still
  counted by `--fail-on`.
- When a line has a name and a use of the same severity, the use is reported.
- First version published by GitHub Actions with a provenance statement.

## 0.1.3 (2026-12-06)

- Added `npm run bench:real`: the scanner is measured against 14 pinned open-source
  projects with a hand-labelled sample of findings.
- Fixed a line being reported for a match that stood entirely on the next line.
- AsciiDoc, ronn, RDoc and man pages are skipped as documentation; `doc/`, `docs/` and
  `man/` folders are counted with test and example files.
- A curve inside a hybrid's name, such as `MLKEM768-X25519`, is no longer reported as
  a classical key exchange.
- GraphQL comments are recognised.

## 0.1.2 (2026-12-06)

- Fixed a slowdown introduced in 0.1.1: a long line made of slashes and backslashes
  could take over a minute to scan.
- SARIF paths are relative to the repository root, so GitHub code scanning places
  alerts on the right files.
- The GitHub Action uses current versions of the actions it depends on.

## 0.1.1 (2026-12-06)

- Scanner: findings in test, fixture and example files are counted apart
  (`--no-tests` leaves those files unread).
- Matches that lie only in a comment are listed apart and not counted.
- The same finding repeated in one file is shown as one row.

## 0.1.0 (2026-12-05)

- First release: hybrid encryption (`seal`, `open`), hybrid signatures (`sign`,
  `verify`), signed and sealed data, the `pqkit scan` scanner with JSON, SARIF and
  CycloneDX CBOM output, a GitHub Action, and the byte format in SPEC.md.
