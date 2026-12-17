# Contributing

Thanks for helping. This project collects small, read-only, defensive tools for auditing developer config.

## Before you start

- Open an issue first for anything bigger than a typo, so we can agree on the approach. Pick **Bug report** or **Tool idea** (blank issues are turned off).
- Security problems go through private vulnerability reporting, never a public issue. See [SECURITY.md](SECURITY.md).
- Everyone taking part follows our [Code of Conduct](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1). Report conduct problems privately, as described there.
- Defensive use only. We do not accept tools whose main use is attacking systems without permission.
- Never include secrets, tokens or personal data, even fake-looking ones. Use placeholders like `YOUR_API_KEY_HERE` and addresses at `example.com`. This also applies to tool output pasted into issues.

## Setup

```sh
git clone https://github.com/atg06/config-audit-tools.git
cd config-audit-tools
git config core.hooksPath .githooks   # secret scan on commit, email check on push
```

## Adding a tool (`tools/<name>/`)

- POSIX `sh`, no dependencies if possible. Follow [CONVENTIONS.md](CONVENTIONS.md).
- Required: `README.md` (what, install, usage, exit codes), the source, `tests/run.sh`, and an Apache-2.0 `LICENSE`.
- Support `--version` and `--help`. Never print secret values.
- Add the tool to `install.sh`, `tests/install.sh`, the table in `README.md` and the dropdown in `.github/ISSUE_TEMPLATE/bug_report.yml` (CI checks the README table, `install.sh` and the dropdown against `tools/`).
- Run the tests with both shells before opening a PR (CI does the same):

  ```sh
  sh tools/<name>/tests/run.sh
  TEST_SHELL=dash dash tools/<name>/tests/run.sh
  ```

## Pull requests

- One change per PR, with a short description of what, why and how you tested it.
- Tests pass with `sh` and `dash`; new behaviour has a test.
- The tool's README is updated, and `CHANGELOG.md` has an entry for user-visible changes.
- No secrets or personal data anywhere. Use the GitHub noreply email for commits.

## Good first issues

1. `push-email-guard`: accept `-V` as well as `--version`, like the other tools, and add a test.
2. `push-email-guard` tests: run the tool with `${TEST_SHELL:-sh}` instead of a hard-coded `sh`, so the CI dash run really uses dash (see `audit()` in the other suites).
3. `git-config-audit`: GCA003 misses a token used as the username alone (`https://TOKEN@host`); flag known token prefixes such as `ghp_`, `github_pat_` and `glpat-` without printing the value.
4. `git-config-audit`: new check for `http.sslVersion` set to `sslv3`, `tlsv1`, `tlsv1.0` or `tlsv1.1`.
5. `ssh-config-audit`: SCA005 does not expand wildcards in algorithm lists such as `Ciphers +aes*-cbc`; match the pattern against the weak list.
