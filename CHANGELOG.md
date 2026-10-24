# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Every tool prints the project version with `--version`.

## [Unreleased]

## [0.1.0] - Unreleased

First release. The tools were first developed in a larger repository and moved here on 2026-10-24.

### Added

- `push-email-guard`: `pre-push` hook that blocks a push if any pushed commit
  has an author or committer email outside an allowlist (default:
  `*@users.noreply.github.com`). Tests: 34.
- `git-config-audit`: read-only auditor for risky settings in the effective git
  config; checks GCA001-GCA011, never prints secret values. Tests: 88.
- `ssh-config-audit`: static, read-only auditor for risky OpenSSH client config;
  checks SCA001-SCA008, follows `Include`, never executes config commands.
  Tests: 98.
- `npmrc-audit`: static, read-only auditor for risky `.npmrc` settings;
  checks NPA001-NPA006, never prints secret values. Tests: 60.
- `install.sh`: installs the four tools into `~/.local/bin` (or `--prefix DIR`),
  with `--dry-run` and `--uninstall`; no root, no downloads, no PATH editing.
  Tests: 63.
- `CONVENTIONS.md`, CI (all suites under `sh` and `dash`, installer tests,
  issue-form dropdown check, gitleaks), git hooks, issue and PR templates.

[Unreleased]: https://github.com/atg06/config-audit-tools/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/atg06/config-audit-tools/releases/tag/v0.1.0
