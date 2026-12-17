# inbox-rule-audit

A read-only POSIX `sh` script that looks for signs of a compromised mailbox in
an export of Exchange / Microsoft 365 inbox rules. After a phishing attack
steals a password, attackers often add inbox rules that forward mail to an
outside address, delete or hide replies from the real supplier, or bury
security warnings in a folder nobody opens. That is what makes invoice and
payment fraud (business email compromise) work. This tool reads the rules you
exported and points out the ones that look like that.

It never connects to a mail server. You export the rules yourself (command
below), then run the tool on the CSV, offline.

## Why another tool?

Microsoft's [alert playbook for suspicious inbox manipulation rules](https://learn.microsoft.com/en-us/defender-xdr/alert-grading-playbook-inbox-manipulation-rules)
and [compromised account guide](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account)
describe what to look for but leave the review to you. Existing scripts such
as Microsoft's archived
[Get-AllTenantRulesAndForms.ps1](https://github.com/OfficeDev/O365-InvestigationTooling/blob/master/Get-AllTenantRulesAndForms.ps1)
dump rules to CSV without judging them, and
[m365-inbox-rule-auditor](https://github.com/isahmanny/m365-inbox-rule-auditor)
(Python) connects to the tenant itself. This tool does only the review step:
no dependencies beyond `sh` and `awk`, no credentials, works on an export a
colleague sends you, and uses this project's finding IDs and exit codes so it
fits next to the other auditors.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| IRA001 | HIGH | forwards or redirects (`ForwardTo`, `ForwardAsAttachmentTo`, `RedirectTo`) to a domain outside `--internal-domain` |
| IRA002 | MEDIUM | forwards or redirects, but no `--internal-domain` was given, so internal and external cannot be told apart |
| IRA003 | INFO | forwarding target without an email address (a display name only) |
| IRA004 | HIGH | deletes mail (`DeleteMessage`, `SoftDeleteMessage`, `PermanentDelete`) and has no condition: all incoming mail is deleted |
| IRA005 | HIGH / MEDIUM / INFO | moves mail to a rarely checked folder (RSS Feeds, RSS Subscriptions, Conversation History, Archive, Notes, Junk Email, Deleted Items, Sync Issues); HIGH when it also marks the mail read or has no condition; INFO for Junk Email and Deleted Items with a condition (people file spam senders there) |
| IRA006 | MEDIUM | a keyword condition contains a watch word (invoice, payment, payroll, wire, remittance, contract, bank, phish, spam, suspicious, do not reply, hack, fraud, scam, plus `--watch-word`; case-insensitive substring, so "wire" also matches "wireless") and the rule deletes, hides, marks that mail read, or forwards it outside `--internal-domain` (forwarding inside the organisation does not count) |
| IRA007 | MEDIUM / INFO | rule name is empty, one character or only punctuation (`.`, `..`, `;`); MEDIUM when the rule also deletes, forwards, hides or marks read |
| IRA008 | MEDIUM | marks all incoming mail as read (no condition) |
| IRA010 | LOW (`--strict`) | forwards or redirects to internal recipients (to confirm the owner set it up) |
| IRA090 | INFO | the export has no `SubjectOrBodyContainsWords`/`From` columns, so "applies to all mail" cannot be judged and IRA004, IRA008 and the no-condition case of IRA005 are skipped |
| IRA091 | INFO | a column holds a .NET type name (for example `System.Collections.ArrayList`) instead of values; that column was not checked |
| IRA092 | INFO | the file ends inside a quoted field; the last record was not checked |

A rule counts as having a condition if any condition column is set (`From`,
`SentTo`, `...ContainsWords`, `HasAttachment`, `ReceivedAfterDate`, and the
other condition parameters of
[New-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-inboxrule)).
`ExceptIf...` columns only narrow a rule, so they do not count.
Disabled rules are reported too, marked `(rule is disabled)`: a rule an
attacker created is evidence even after it was switched off.

Where the checks come from: forwarding to unknown addresses and moving mail to
Notes, Junk Email or RSS Subscriptions are listed as symptoms in Microsoft's
[compromised account guide](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account);
delete-all rules, move-and-mark-read to folders like RSS, and keywords such as
"invoice", "phish", "spam" and "do not reply" come from Microsoft's
[alert playbook](https://learn.microsoft.com/en-us/defender-xdr/alert-grading-playbook-inbox-manipulation-rules);
rule names like `.`, `..` and `;`, and the Archive and Conversation History
folders, come from [Proofpoint research (2026)](https://www.proofpoint.com/us/blog/threat-insight/mailbox-rules-o365-post-exploitation-tactic-cloud-ato).

False positives: people do forward mail to a personal address, file invoices
into a folder, or send newsletters to Archive. A finding means "ask the owner
whether they made this rule", not "this mailbox is compromised". Keyword rules
that only move mail to an ordinary folder are not flagged.

## Export the rules

In [Exchange Online PowerShell](https://learn.microsoft.com/en-us/powershell/exchange/connect-to-exchange-online-powershell)
(or the Exchange Management Shell), for one mailbox. `-IncludeHidden` is
needed because hidden rules are left out otherwise
([Get-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-inboxrule)).
Multi-value columns are joined with `;`, because a plain `Export-Csv` can write
an array as a type name such as `System.Object[]` (seen in Windows PowerShell
5.1 with test objects) instead of the values.

```powershell
$mbx = 'user@example.com'
$multi = 'ForwardTo','ForwardAsAttachmentTo','RedirectTo','From','SentTo',
         'FromAddressContainsWords','SubjectContainsWords','BodyContainsWords',
         'SubjectOrBodyContainsWords','HeaderContainsWords','RecipientAddressContainsWords'
$cols = @('Name','Enabled','DeleteMessage','SoftDeleteMessage','PermanentDelete',
          'MoveToFolder','MarkAsRead','StopProcessingRules','HasAttachment') +
        ($multi | ForEach-Object { @{ n = [string]$_; e = [scriptblock]::Create("`$_.'$_' -join ';'") } })
Get-InboxRule -Mailbox $mbx -IncludeHidden |
  Select-Object (@(@{ n = 'Mailbox'; e = { $mbx } }) + $cols) |
  Export-Csv -Path rules.csv -NoTypeInformation -Encoding UTF8
```

For several mailboxes, run the last command in a loop and write one file per
mailbox (or use `-Append`). Other column sets work too: only `Name` is
required, and missing columns are simply not checked. A leading `#TYPE` line
(Windows PowerShell without `-NoTypeInformation`), a UTF-8 BOM and CRLF line
ends are accepted.

The export contains addresses and rule names; treat it as personal data, keep
it local and delete it when you are done.

## Install

Requires any POSIX `sh` and `awk`.

```sh
cp inbox-rule-audit.sh ~/bin/inbox-rule-audit && chmod +x ~/bin/inbox-rule-audit
```

Or `sh install.sh` from the repository root, or run in place.

## Usage

```sh
inbox-rule-audit --internal-domain example.com --file rules.csv
inbox-rule-audit --internal-domain example.com --internal-domain example.org --file a.csv --file b.csv
inbox-rule-audit --watch-word wetransfer --watch-word docusign --internal-domain example.com --file rules.csv
inbox-rule-audit --no-origin --internal-domain example.com --file rules.csv   # safe to paste in a ticket
```

Example output:

```
HIGH   IRA001 rule ".": forwards or redirects mail outside your organisation, to evil.example (ForwardTo). Unexpected external forwarding is a common sign of a compromised mailbox [rules.csv:2 user@example.com]
HIGH   IRA005 rule ".": moves mail to the rarely checked folder "RSS Subscriptions" and marks it read; attackers hide replies and warnings this way [rules.csv:2 user@example.com]
MEDIUM IRA006 rule ".": matches watch words (invoice, wire) and forwards that mail; attackers use such rules to hide payment, invoice and security-warning mail [rules.csv:2 user@example.com]
MEDIUM IRA007 rule ".": rule name is empty, one character or only punctuation; malicious rules often use names like "." or ";" [rules.csv:2 user@example.com]
inbox-rule-audit: 4 finding(s): 2 high, 2 medium, 0 low, 0 info (1 rule(s))
```

Only the domain of a forwarding target is printed, never the full address.
The mailbox part of `MoveToFolder` (`MailboxID:\Folder`) is not printed.
`--no-origin` also hides the file, line, mailbox and rule names (rules are
numbered instead).

Options: `--file PATH` (required, repeatable), `--internal-domain D`
(repeatable; subdomains count as internal), `--watch-word W` (repeatable),
`--strict`, `--fail-on high|medium|low|info|never` (default `medium`),
`--no-origin`, `-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `INBOX_RULE_AUDIT_FAIL_ON`, `INBOX_RULE_AUDIT_STRICT=1`.

Exit codes: `0` nothing at or above the level, `1` findings, `2` usage or
runtime error (unreadable file, CSV without a `Name` column).
Convention deviation: there is no default input, so `--file` is required.

## If you find something

Do not just delete the rule. Follow your incident process, or the
`compromised-mailbox-response` skill in
[security-skills](https://github.com/atg06/security-skills): disable the
account or reset the password and revoke sessions first, record the rule as
evidence, then disable or remove it (`Disable-InboxRule`, `Remove-InboxRule`)
and check mailbox-level forwarding (`Get-Mailbox ... | Format-List Forwarding*Address,DeliverTo*`),
as in Microsoft's [compromised account guide](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account).

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh
```

The tests use only hand-made CSV files with `example` domains (RFC 2606).

## Limitations

- Tested against hand-made CSV files and against a CSV written by the export
  command above with fake rule objects in Windows PowerShell 5.1; not yet run
  on an export from a real tenant. The exact text Exchange writes for
  recipients (for example `"Name" [SMTP:user@example.com]`) and for
  `MoveToFolder` may vary; the tool takes any `user@domain` it finds in a
  recipient value and the last path part of the folder.
- Only server-side inbox rules that `Get-InboxRule` returns. Not covered:
  mailbox-level forwarding (`ForwardingSmtpAddress`), Outlook client-only
  rules, custom forms, transport rules, OAuth app consents, Gmail or other
  providers' filters.
- Recipients given only by name or alias (no address) cannot be classified
  (IRA003). Lookalike internal domains are reported as external, which is
  intended; `lookalike-domain-audit` can tell you which ones imitate yours.
- Folder names are compared in English; localized folder names (for example
  in a German or Turkish mailbox) are not recognized yet.
- `awk` implementations: tested with gawk (also `--posix`) under sh and dash;
  mawk and busybox awk not tested locally.

## License

Apache-2.0, see [LICENSE](LICENSE).
