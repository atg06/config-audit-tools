# lookalike-domain-audit

A read-only, offline POSIX `sh` script that reads a list of domains or URLs
(from files or stdin) and flags phishing-style lookalikes of the domains you
trust: `paypa1.com`, `rnicrosoft.com`, `paypal.com.evil.example`,
`https://paypal.com@evil.example/`, a punycode name like `xn--pypal-4ve.com`
that shows up in a browser as "pаypal.com" with a Cyrillic "а".

Use it on links pulled out of a suspicious mail, a proxy or DNS log, a
list of newly registered domains, or a CSV export from a mail gateway.

Nothing is resolved, fetched or opened: it is plain text processing in
`awk`. Only the host is printed. Paths, query strings (reset tokens) and
`user:password@` parts are never printed. Non-ASCII and control bytes are
printed as `?`, so a hostile line cannot drive your terminal.

Punycode labels (`xn--`, RFC 3492) and raw UTF-8 hosts are decoded in
`awk`, checked for mixed scripts, and folded to an ASCII "skeleton"
(Cyrillic `а` becomes `a`, `ö` becomes `o`, and so on) that is compared
with your trusted names.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| LDA001 | MEDIUM | host is an IP address literal (IPv4 dotted, or `[IPv6]`) |
| LDA002 | HIGH | IP written in an obfuscated form: integer (`3232235521`), hex (`0x7f.1`), octal/leading zeros, short (`127.1`) or a part above 255 |
| LDA003 | HIGH / MEDIUM | `user@` part before the host: HIGH if it looks like a domain (`https://paypal.com@evil.example/`), MEDIUM otherwise. The part itself is never printed |
| LDA004 | INFO | internationalized (IDN) label in one script, shown with its ASCII lookalike |
| LDA005 | HIGH | label mixes Latin with Cyrillic or Greek (or Cyrillic with Greek) |
| LDA006 | HIGH | Unicode homograph: the decoded name looks like a trusted name |
| LDA007 | MEDIUM | label is all Cyrillic or all Greek letters that each look Latin (`xn--80ak6aa92e` = "аррӏе") |
| LDA008 | MEDIUM | invalid punycode or invalid UTF-8 in the host |
| LDA009 | HIGH | trusted domain used as part of another domain: `paypal.com.evil.example`, `paypal.com-secure.example`, `login-paypal.com.example` |
| LDA010 | HIGH | character-swap lookalike of a trusted name: `0/o`, `1/l`, `i/l`, `rn/m`, `vv/w`, `3/e`, `5/s` (any suffix) |
| LDA011 | MEDIUM | one-letter typo of a trusted name: insert, delete, replace or swap of neighbours (names of 4+ letters) |
| LDA012 | MEDIUM | trusted name under another suffix (`paypal.net`, `apple.co.uk`); fine if you own it, so add it to the trusted list |
| LDA013 | MEDIUM | trusted name with hyphens or extra words: `pay-pal.com`, `paypal-login.com`, `securepaypal.com` (glued words only for names of 5+ letters) |
| LDA014 | MEDIUM | trusted name used as a subdomain label of another domain: `paypal.evil.example` |
| LDA015 | MEDIUM | percent-encoded host, characters not valid in a domain name, empty labels, or a label longer than 63 |
| LDA016 | LOW (`--strict`) | deep subdomain chain (5+ labels) on a host that is not trusted |
| LDA017 | LOW (`--strict`) | plain `http://` link |
| LDA018 | INFO | line longer than 2048 bytes, not checked |

LDA009 to LDA014 need a trusted list (`--trust` or `--trust-file`). Hosts
that are a trusted domain or one of its subdomains are not compared. For
each host and trusted domain, only the first matching check of LDA009,
LDA006, LDA010, LDA012, LDA013, LDA011, LDA014 is reported.

## Input

One domain or URL per line. Leading spaces are skipped and only the first
word is used, so `host  extra columns` works. Blank lines and lines starting
with `#` are ignored. CRLF line ends are fine. The host is what a browser
would visit: after the scheme, after the last `@`, before `/ ? # \` and the
port. A trailing dot is dropped and case is ignored.

Trusted file: one domain per line, `#` comments allowed; `*.example.com`
and `.example.com` mean `example.com`. A line that is not a domain name
stops the run with exit 2 and names `file:line`.

## Install

Requires any POSIX `sh` and `awk` (tested with gawk, also in `--posix`
mode, under sh and dash).

```sh
cp lookalike-domain-audit.sh ~/bin/lookalike-domain-audit && chmod +x ~/bin/lookalike-domain-audit
```

Or run in place: `sh path/to/lookalike-domain-audit.sh`, or use the
repository's `install.sh`.

## Usage

```sh
lookalike-domain-audit --trust paypal.com --trust mybank.example links.txt
grep -o 'https\?://[^" >]*' mail.eml | lookalike-domain-audit --trust-file ~/trusted.txt
lookalike-domain-audit --trust-file trusted.txt --strict --fail-on high urls.txt
lookalike-domain-audit --no-origin -q urls.txt       # no file:line (safe to paste)
lookalike-domain-audit -- -odd-name.txt              # file name starting with -
```

Options: `FILE...` or `--file FILE` (repeatable, `-` = stdin; stdin is read
when no file is given), `--trust DOMAIN` (repeatable),
`--trust-file FILE` (repeatable), `--strict`,
`--fail-on high|medium|low|info|never` (default `medium`), `--no-origin`,
`-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `LOOKALIKE_DOMAIN_AUDIT_FAIL_ON`, `LOOKALIKE_DOMAIN_AUDIT_STRICT=1`,
`LOOKALIKE_DOMAIN_AUDIT_TRUST_FILE` (used in addition to `--trust-file`).

Output: `LEVEL  ID host: message [file:line]`, with `stdin:LINE` for stdin.
`--no-origin` drops `[file:line]` but keeps the host, because the host is
the finding. Exit codes: `0` nothing at or above the level (also empty
input), `1` findings, `2` usage error, unreadable file or bad trusted entry.

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh
```

All test inputs are made-up names (`evil.example`, `paypa1.com` and so on).
Nothing is resolved.

## Limitations

- It compares against your trusted list; it does not know every brand.
  Without a list only the generic checks (IP, `@`, punycode, odd
  characters) run.
- The registrable domain uses a small built-in list of two-level suffixes
  (`co.uk`, `com.au`, `com.tr`, ...), not the full Public Suffix List. On
  other two-level suffixes the "real domain" shown may be one label too
  short.
- The confusable map covers common Cyrillic, Greek and accented Latin
  letters, not all of Unicode TR39. Other scripts (CJK, Arabic) are shown
  as LDA004 only. IDNA mapping/normalisation (UTS 46) is not applied.
- Character swaps are folded only as listed above; other tricks (`cl` for
  `d`, two typos at once) are not detected.
- Glued-word matches (LDA012/LDA013) can hit unrelated words
  (`pineapple.com` for trusted `apple.com`) and your own extra domains
  (`paypalobjects.com`, `paypal.me`). Add domains you own with `--trust`.
- Reading stdin from a terminal waits for input like `cat`; end it with Ctrl-D.
- Lines over 2048 bytes are skipped (LDA018), and only the first word of a
  line is used.

## License

Apache-2.0, see [LICENSE](LICENSE).
