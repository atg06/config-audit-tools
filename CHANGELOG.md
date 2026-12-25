# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Every tool prints the project version with `--version`.

## [Unreleased]

### Changed

- `push-email-guard`: `-V` now works as a short alias for `--version`, like the
  other tools. Tests: 36 (was 34).

## [0.1.0] - 2026-12-05

First release. The tools were first developed in a larger repository and moved here on 2026-10-24.

### Added

- `tests/tool-sync.sh`: CI fails when a tool is missing from the README table
  or `install.sh`, or when tools print different versions.
- `file-disguise-audit`: read-only auditor for disguised files (executable bytes
  behind a document/image name, double extensions, right-to-left override,
  risky and macro-enabled types); checks FDA001-FDA011, reads only the first
  64 bytes. Tests: 147; added to `install.sh` (six tools).
- `lookalike-domain-audit`: offline, read-only auditor that flags phishing-style
  lookalikes of trusted domains in a list of domains/URLs (punycode and UTF-8
  homographs with mixed-script detection, 0/o 1/l rn/m swaps, one-letter
  typos, TLD swaps, hyphen/extra-word names, trusted domain as a subdomain,
  `user@` in URLs, IP and obfuscated-IP hosts); checks LDA001-LDA018, prints
  only the host. Tests: 182; added to `install.sh` (seven tools).
- `inbox-rule-audit`: offline, read-only auditor for a CSV export of Exchange /
  Microsoft 365 inbox rules (`Get-InboxRule -IncludeHidden | Export-Csv`):
  forwarding or redirecting outside `--internal-domain`, delete-all rules, mail
  moved to rarely checked folders (RSS Subscriptions, Archive, Conversation
  History, ...), mark-all-read, invoice/payment/phishing keyword rules,
  near-empty rule names; checks IRA001-IRA010 and IRA090-IRA092, prints only
  domains, never full addresses. Tests: 149; added to `install.sh` (eight tools).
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
- `mail-auth-audit`: read-only auditor for SPF, DMARC and DKIM DNS records
  (offline `--file` mode or live lookup); checks MAA001-MAA023. Tests: 133.
- `install.sh`: installs the five tools into `~/.local/bin` (or `--prefix DIR`),
  with `--dry-run` and `--uninstall`; no root, no downloads, no PATH editing.
  Tests: 63 (five tools).
- `CONVENTIONS.md`, CI (all suites under `sh` and `dash`, installer tests,
  issue-form dropdown check, gitleaks), git hooks, issue and PR templates.

[Unreleased]: https://github.com/atg06/config-audit-tools/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/atg06/config-audit-tools/releases/tag/v0.1.0
