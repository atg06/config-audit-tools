# npmrc-audit

A read-only POSIX `sh` script that checks `.npmrc` files (`~/.npmrc` and the
project's `./.npmrc`) for settings that leak credentials or weaken registry
security. Secret values are never printed, so the output is safe to paste.

Plaintext `_authToken` lines are a common way tokens end up in git history.
Secret scanners such as gitleaks find tokens after the fact; this tool checks
the whole file for risky *settings* locally (also disabled TLS checks and
plain-http registries). It is static: npm is never run.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| NPA001 | HIGH | plaintext `_authToken`, `_auth` or `_password` (use `${NPM_TOKEN}`) |
| NPA002 | HIGH | `strict-ssl=false` |
| NPA003 | MEDIUM | `registry` / `@scope:registry` over plain `http://` (localhost allowed) |
| NPA004 | HIGH | credentials embedded in a URL (`proxy=http://user:pass@host`) |
| NPA005 | LOW | `audit=false` |
| NPA006 | LOW (`--strict`) | `ignore-scripts` not set to `true` |

Values that are `${ENV}` references or empty are not reported.

## Install

Requires any POSIX `sh` and `awk`. No other dependencies.

```sh
cp npmrc-audit.sh ~/bin/npmrc-audit && chmod +x ~/bin/npmrc-audit
```

Or run in place: `sh path/to/npmrc-audit.sh`.

## Usage

```sh
npmrc-audit                         # ~/.npmrc and ./.npmrc
npmrc-audit --file ci/.npmrc        # specific file(s), repeatable
npmrc-audit --strict --fail-on low  # stricter, for CI
npmrc-audit --no-origin -q          # no file:line, no summary
```

Options: `--file PATH`, `--strict`, `--fail-on high|medium|low|info|never`
(default `medium`), `--no-origin`, `-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `NPMRC_AUDIT_FAIL_ON`, `NPMRC_AUDIT_STRICT=1`.

Exit codes: `0` nothing at or above the level (or no file found), `1` findings,
`2` usage error.

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh
```

Uses a throwaway `HOME` and fake files; your real `~/.npmrc` is never read.

## Limitations

- Does not follow `${VAR}` expansion, `.npmrc` layering beyond the files given,
  or environment variables like `npm_config_*`.
- Does not check file permissions or `.yarnrc.yml` (Yarn Berry).
- Line-based: multi-line values are not supported.

## License

Apache-2.0, see [LICENSE](LICENSE).
