# mail-auth-audit

A read-only POSIX `sh` script that checks the DNS records that make it harder
to spoof email in your domain's name: SPF (RFC 7208), DMARC (RFC 7489) and,
for selectors you name, DKIM (RFC 6376). Phishing that pretends to come from
your domain is a social-engineering attack on your customers and colleagues;
a missing or toothless SPF/DMARC record is what lets it through.

## Why another checker?

[checkdmarc](https://github.com/domainaware/checkdmarc) (Python, needs `pip` and
live DNS) and web checkers such as MXToolbox already exist and are more
complete (full recursive SPF evaluation, BIMI, MTA-STS). This tool is useful
where those are awkward: it has no dependencies beyond `sh` and `awk`, it works
offline on saved record text (so you can audit a zone export or a change
before you publish it, and tests need no network), and it follows this
project's output and exit-code conventions so it drops into CI next to the
other auditors.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| MAA001 | MEDIUM | no SPF record |
| MAA002 | MEDIUM | more than one SPF record (permerror, RFC 7208 4.5) |
| MAA003 | HIGH | SPF ends in `+all` or bare `all` |
| MAA004 | MEDIUM | SPF ends in `?all` |
| MAA005 | MEDIUM | more than 10 DNS-querying terms (RFC 7208 4.6.4) |
| MAA006 | MEDIUM | SPF has neither `all` nor `redirect=` (default result is neutral, 4.7) |
| MAA007 | LOW (`--strict`) | SPF ends in `~all` instead of `-all` |
| MAA008 | LOW | SPF uses `ptr` (RFC 7208 5.5: SHOULD NOT) |
| MAA010 | MEDIUM | no DMARC record |
| MAA011 | MEDIUM | more than one DMARC record (all discarded, RFC 7489 6.6.3) |
| MAA012 | LOW with `rua`, MEDIUM without | `p=none` (monitoring only; with `rua` it is the first rollout step, RFC 7489 7) |
| MAA013 | MEDIUM | `pct` below 100 while `p` is enforcing |
| MAA014 | LOW | no `rua` (no aggregate reports) |
| MAA015 | MEDIUM | `sp` weaker than `p` |
| MAA016 | MEDIUM | `p` missing or not none/quarantine/reject |
| MAA017 | LOW (`--strict`) | `p=quarantine` instead of `reject` |
| MAA019 | INFO | name with more than two labels has no `_dmarc` record: it may inherit the parent domain policy (RFC 7489 6.6.3); audit the parent too |
| MAA020 | MEDIUM | a `--dkim-selector` has no DKIM record |
| MAA021 | INFO | DKIM key revoked (empty `p=`); revoking retired selectors is good practice |
| MAA022 | LOW | DKIM `t=y` (testing mode) |
| MAA023 | MEDIUM | RSA DKIM key estimated shorter than 1024 bits |

Approximations: the SPF lookup count (MAA005) covers the one record you give
it and does not follow `include:`/`redirect=` chains, so the true count can be
higher, never lower. `redirect=` is not counted when `all` is present
(RFC 7208 6.1). The DKIM key size (MAA023) is estimated from the length of the
base64 `p=` value. Receivers differ on `pct` and on a DMARC record with no valid
`p`; the messages say what RFC 7489 specifies.

## Install

Requires any POSIX `sh` and `awk`. Live lookups also need `dig` or `nslookup`.

```sh
cp mail-auth-audit.sh ~/bin/mail-auth-audit && chmod +x ~/bin/mail-auth-audit
```

Or `sh install.sh` from the repository root, or run in place.

## Usage

```sh
mail-auth-audit example.com                       # live lookup (dig, else nslookup)
mail-auth-audit example.com --dkim-selector s1    # also DKIM at s1._domainkey.example.com
mail-auth-audit --file records.txt                # offline, no network
mail-auth-audit --strict --fail-on low --file records.txt   # for CI
```

File lines may be zone-file style (`example.com. IN TXT "v=spf1 ..."`), `dig +short`
output, or bare record text; split strings are joined as RFC 7208 3.3 requires.
Records are recognized by content (`v=spf1`, `v=DMARC1`, `v=DKIM1`; a record at a `_domainkey` name with a `p=` tag also counts as DKIM, since `v=` is optional), so put
the domain's SPF and its `_dmarc` record in one file.

Options: `--file PATH` (repeatable), `--domain D`, `--dkim-selector S`
(repeatable), `--strict`, `--fail-on high|medium|low|info|never` (default
`medium`), `--no-origin`, `-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `MAIL_AUTH_AUDIT_FAIL_ON`, `MAIL_AUTH_AUDIT_STRICT=1`.

Exit codes: `0` nothing at or above the level, `1` findings, `2` usage or
runtime error (including a failed DNS lookup: the tool does not guess).
Convention deviation: input is required (a domain or `--file`), there is no
default file.

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh
```

The tests use only fake record files and never touch the network.

## Limitations

- Does not evaluate SPF (no per-IP results) or follow includes; it checks the
  published policy, not whether your real senders pass.
- Not checked: MTA-STS, TLS-RPT, BIMI, `adkim`/`aspf` alignment, `ruf`, rua
  external-destination authorization (RFC 7489 7.1), DNSSEC.
- DMARC is looked up at `_dmarc.<domain>` only; without a public suffix list the organizational-domain
  fallback (RFC 7489 6.6.3) is not computed: names with more than two labels get MAA019 (INFO) instead of MAA010. In file mode the name is taken from the SPF record line, if it has one.
- Live mode depends on the system resolver and `dig`/`nslookup` output format;
  live `nslookup` was tried by hand; the `dig` path (plain `dig`, status checked for NOERROR/NXDOMAIN, SERVFAIL exits 2) is tested only against a fake `dig`.

## License

Apache-2.0, see [LICENSE](LICENSE).
