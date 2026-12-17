# Extension conventions

What the tools in `tools/` share. New tools follow this; if one must
deviate, it says why in its README. Written from the existing tools
(`git-config-audit`, `ssh-config-audit`, `npmrc-audit`, `push-email-guard`).

## Layout

```
tools/<kebab-name>/
  <kebab-name>[.sh]   POSIX sh, #!/bin/sh, no bashisms (must run under dash)
  README.md           what/why, checks table, install, usage, tests, limitations
  LICENSE             Apache-2.0
  tests/run.sh        self-contained test suite
```

Only POSIX `sh` plus standard tools (`awk`, `sed`, `grep`); `git` only where the
tool is about git. `VERSION=0.1.0` is a variable at the top of the script.

## Options (auditors)

- `-h/--help` (exit 0), `-V/--version` (prints `<name> <version>`, exit 0).
- `--file PATH` audits a given file instead of the default (repeatable in
  ssh-config-audit and npmrc-audit; single in git-config-audit).
- `--strict` also reports missing recommended hardening (LOW).
- `--fail-on high|medium|low|info|never` (default `medium`): exit 1 at or above.
- `--no-origin` hides file:line and context (safe to paste); `-q/--quiet` drops
  the summary line.
- Env: `<TOOL>_FAIL_ON`, `<TOOL>_STRICT=1` (e.g. `NPMRC_AUDIT_FAIL_ON`).
- Both `--opt value` and `--opt=value` where practical. Unknown option: usage
  on stderr and exit 2.

## Exit codes

`0` clean, or nothing at/above `--fail-on`; `1` findings; `2` usage or runtime
error (bad option, unreadable `--file`, internal error). Missing default config
is not an error: print "no ... found" and exit 0.

## Findings

- ID = 3-letter tool prefix + 3 digits: `GCA` git-config-audit, `SCA`
  ssh-config-audit, `NPA` npmrc-audit, `MAA` mail-auth-audit, `FDA`
  file-disguise-audit, `LDA` lookalike-domain-audit, `IRA` inbox-rule-audit. IDs are stable; never reuse one.
- Levels: HIGH (breaks authentication/confidentiality, or leaks a secret),
  MEDIUM (weakens protection), LOW (hardening, `--strict`), INFO (review).
- Line format: `LEVEL  ID key: message [origin]`, level padded to 6 chars,
  e.g. `HIGH   NPA002 strict-ssl: ... [file:line]`.
- Summary: `<tool>: N finding(s): H high, M medium, L low, I info`, or
  `<tool>: no risky settings found in N file(s)`.
- Auditors are read-only, never execute anything found in the input, and never
  print secret values (redact URL credentials, hide tokens).

## Tests

- `sh tests/run.sh` and `TEST_SHELL=dash dash tests/run.sh`; a `${TEST_SHELL:-sh}`
  wrapper runs the tool. Run with stdin closed (`</dev/null`) in CI.
- Helpers: `ok`/`fail`, `expect <exit> <desc> cmd...`, `contains`, `lacks`.
- Throwaway `HOME` in `mktemp -d`, removed by a trap; never read real config.
- Ends with `N passed, M failed`; exit non-zero on any failure.
- Cover: CLI basics, clean input, every finding ID, redaction, fail-on levels.

## Known deviations

- `push-email-guard` is a git hook with subcommands (`check`, `pre-push`,
  `install`, `allowlist`), not an auditor: no `--strict/--fail-on/--file`,
  version only as `--version` (no `-V`), no finding IDs; exit 1 means a
  disallowed email was found. Its script has no `.sh` suffix.
- `git-config-audit` takes `-C DIR` and a single `--file`.
- `push-email-guard` tests print `N passed, M failed` with a leading blank line;
  git-config-audit and ssh-config-audit print it without one (cosmetic).
