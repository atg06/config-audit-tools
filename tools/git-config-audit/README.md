# git-config-audit

A read-only POSIX `sh` script that checks your effective git configuration
(system + global + repository) for settings that weaken security: disabled TLS
or SSH host key checks, plaintext credential storage, tokens inside URLs,
disabled built-in protections. It prints the key, why it matters, and the file
it came from. **It never prints secret values**: `user:password@` parts of URLs
are shown as `***@`, and auth headers are reported but hidden.

Such settings are often added "just to make it work" (a corporate proxy, a
self-signed server, a CI workaround) and then forgotten in `~/.gitconfig`.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| GCA001 | HIGH | `http.sslVerify=false` (global or per-URL `http.<url>.sslVerify`) |
| GCA002 | HIGH | `credential.helper=store` (plaintext `~/.git-credentials`), incl. per-URL helpers |
| GCA003 | HIGH | `user:password@` in any key or value (remote URLs, `url.*.insteadOf`, `http.proxy`) |
| GCA004 | HIGH | `http.extraHeader` holding an `Authorization`/token header |
| GCA005 | MEDIUM | `safe.directory=*` (turns off the CVE-2022-24765 ownership check) |
| GCA006 | HIGH/MEDIUM | `protocol.ext.allow=always` (HIGH), `protocol.allow=always`, `protocol.file.allow=always` (CVE-2022-39253), `protocol.http/git.allow=always` |
| GCA007 | MEDIUM | `http://`, `git://` or `ftp://` remotes, submodule URLs or `insteadOf` rewrite targets (localhost excluded) |
| GCA008 | LOW | `transfer/fetch/receive.fsckObjects=false`; with `--strict`, also `transfer.fsckObjects` not enabled |
| GCA009 | INFO | `core.hooksPath` set in global/system config (review that you trust that directory) |
| GCA010 | HIGH | `core.sshCommand` with `StrictHostKeyChecking=no` or `UserKnownHostsFile=/dev/null` |
| GCA011 | MEDIUM | `core.protectNTFS=false` or `core.protectHFS=false` |

Section/key names and boolean values are matched case-insensitively, as git does.

## Install

Requirements: git >= 2.26 (for `--show-scope`) and any POSIX `sh` (tested with
Git for Windows `sh` and `dash`). No other dependencies.

```sh
# copy the script somewhere on your PATH
cp git-config-audit.sh ~/bin/git-config-audit
chmod +x ~/bin/git-config-audit
# now available as a git subcommand too:
git config-audit
```

Or run it in place: `sh path/to/git-config-audit.sh`.

## Usage

```sh
git-config-audit                      # effective config as seen from the current directory
git-config-audit -C ~/src/project     # include that repository's .git/config
git-config-audit --file team.gitconfig  # audit a single file (e.g. a shared/dotfiles config)
git-config-audit --strict             # also report missing recommended hardening
git-config-audit --fail-on high       # only HIGH findings make it exit 1
git-config-audit --no-origin -q       # terse output, no file paths (safe to paste)
```

Options: `-C DIR`, `--file PATH`, `--strict`, `--fail-on high|medium|low|info|never`
(default `medium`), `--no-origin`, `-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `GIT_CONFIG_AUDIT_FAIL_ON=<level>`, `GIT_CONFIG_AUDIT_STRICT=1`.

Exit codes: `0` nothing at or above the `--fail-on` level, `1` findings, `2` usage or git error.

Example (fake values):

```text
$ git-config-audit --file demo.gitconfig --no-origin
HIGH   GCA001 http.sslverify: TLS certificate verification disabled (MITM risk); use http.sslCAInfo for private CAs instead [command]
HIGH   GCA003 remote.origin.url: URL contains an embedded password/token; use a credential helper instead [command]
MEDIUM GCA005 safe.directory: '*' disables the repository ownership check (CVE-2022-24765 protection) [command]
git-config-audit: 3 finding(s): 2 high, 1 medium, 0 low, 0 info
```

The bracket shows the scope (`system`, `global`, `local`, `worktree`,
`command`) and, unless `--no-origin`, the file the setting came from.
Fix a finding with `git config --show-origin --get-all <key>` to locate it,
then `git config --<scope> --unset <key>` or edit that file.

### CI usage

```sh
sh tools/git-config-audit/git-config-audit.sh --fail-on high
```

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh   # optional: run under dash
```

The suite uses a throwaway `HOME`, global config and repository
(`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL`), so your real config is never
read or changed. All secrets in the tests are fake placeholders.

## Limitations

- Heuristic, not exhaustive: it checks the settings listed above, not every
  risky option (e.g. `core.fsmonitor`/`core.pager` commands are not judged).
- Values that contain newlines are not parsed correctly (very rare in config).
- `--file` does not follow `include.path` / `includeIf` in that file;
  the default (effective config) mode does.
- It does not inspect `~/.git-credentials` itself, nor credentials passed via
  environment variables or `-c` on the command line.
- GCA003 only matches `user:password@`; a token used as the username alone
  (`https://TOKEN@host`) is not flagged.

## License

Apache-2.0, see [LICENSE](LICENSE).
