# config-audit-tools

Small, read-only tools that find risky settings in your developer config (git, SSH, npm), anti-spoofing mail DNS records, disguised files, lookalike domains and risky mailbox inbox rules. Each tool is a single POSIX `sh` script with no dependencies, ships with tests, and never prints secret values.

| Tool | What it does |
|------|--------------|
| [git-config-audit](tools/git-config-audit/) | Risky git config: TLS verification off, plaintext credential storage, tokens in URLs, unsafe protocols |
| [ssh-config-audit](tools/ssh-config-audit/) | Risky OpenSSH client config: host-key checks off, agent/X11 forwarding to all hosts, weak algorithms |
| [npmrc-audit](tools/npmrc-audit/) | Risky `.npmrc` settings: plaintext auth tokens, `strict-ssl=false`, http registries, credentials in URLs |
| [mail-auth-audit](tools/mail-auth-audit/) | Weak anti-spoofing DNS records of a domain: SPF, DMARC, optional DKIM; works offline on saved record text |
| [file-disguise-audit](tools/file-disguise-audit/) | Disguised files in Downloads or any folder: executable bytes behind a .pdf/.jpg name, `invoice.pdf.exe`, right-to-left override, macro-enabled Office files |
| [lookalike-domain-audit](tools/lookalike-domain-audit/) | Phishing-style lookalikes of your trusted domains in a list of links, offline: `paypa1.com`, `paypal.com.evil.example`, punycode homographs, `user@` tricks, IP hosts |
| [inbox-rule-audit](tools/inbox-rule-audit/) | Signs of a compromised mailbox in an export of Exchange / Microsoft 365 inbox rules, offline: forwarding to outside domains, delete-everything rules, mail hidden in RSS/Archive folders, invoice/payment keyword rules, rules named `.` |
| [push-email-guard](tools/push-email-guard/) | `pre-push` hook that blocks commits whose author/committer email is not on your allowlist |

## Install

```sh
git clone https://github.com/atg06/config-audit-tools.git
cd config-audit-tools
sh install.sh            # into ~/.local/bin; or --prefix DIR, --dry-run, --uninstall
```

> **Install only from this GitHub repository.** We do not publish this anywhere else (no npm or PyPI account); a copy elsewhere is not ours.

No root, no downloads, no changes to `PATH` or shell startup files.

## Use

```sh
git-config-audit         # audits your effective git config
ssh-config-audit         # audits ~/.ssh/config (follows Include)
npmrc-audit              # audits ~/.npmrc and ./.npmrc
mail-auth-audit example.com   # SPF, DMARC (dig or nslookup); or --file records.txt
file-disguise-audit      # disguised files in ~/Downloads (or given paths; -r for sub-folders)
lookalike-domain-audit --trust paypal.com links.txt   # lookalike domains in a list of URLs (offline)
inbox-rule-audit --internal-domain example.com --file rules.csv   # risky inbox rules in a Get-InboxRule CSV export (offline)
```

Exit codes: `0` nothing at or above the `--fail-on` level, `1` findings, `2` usage or I/O error. Every tool has `--help` and `--version`. Shared rules: [CONVENTIONS.md](CONVENTIONS.md).

## Tests

```sh
sh tools/<tool>/tests/run.sh
TEST_SHELL=dash dash tools/<tool>/tests/run.sh
sh tests/install.sh
```

CI runs all suites under `sh` and `dash`, plus a gitleaks secret scan.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, see [SECURITY.md](SECURITY.md).

Apache-2.0 licensed, see [LICENSE](LICENSE).

Previously released under MIT; since 2026-12-17 licensed under Apache-2.0.
