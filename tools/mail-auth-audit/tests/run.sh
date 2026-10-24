#!/bin/sh
# Test suite for mail-auth-audit. Usage: sh tests/run.sh
# Offline: only --file mode and fake record files; no DNS lookups are made.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../mail-auth-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t maatest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
mkdir -p "$HOME" "$WORK/cwd"
unset MAIL_AUTH_AUDIT_FAIL_ON MAIL_AUTH_AUDIT_STRICT
RC="$WORK/rc"

PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; [ -f "$WORK/out" ] && sed 's/^/       /' "$WORK/out"; }
expect() {
    _want=$1; _desc=$2; shift 2
    "$@" > "$WORK/out" 2>&1; _got=$?
    if [ "$_got" -eq "$_want" ]; then ok "$_desc"; else fail "$_desc (exit $_got, want $_want)"; fi
}
contains() { if grep -q -- "$1" "$WORK/out"; then ok "$2"; else fail "$2"; fi; }
lacks()    { if grep -q -- "$1" "$WORK/out"; then fail "$2"; else ok "$2"; fi; }

audit() { ${TEST_SHELL:-sh} "$TOOL" "$@"; }
rc() { printf "$@" > "$RC"; }

GOODSPF='example.com. IN TXT "v=spf1 include:_spf.example.net -all"'
GOODDMARC='_dmarc.example.com. IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'
good() { printf '%s\n%s\n' "$GOODSPF" "$GOODDMARC" > "$RC"; }
# 216 base64 chars is about a 1024-bit key; build a long and a short fake p value
LONGP=$(awk 'BEGIN { s = ""; for (i = 0; i < 392; i++) s = s "A"; print s }')
SHORTP=$(awk 'BEGIN { s = ""; for (i = 0; i < 128; i++) s = s "A"; print s }')

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "--version exits 0" audit --version
contains "mail-auth-audit 0.1.0" "--version prints name and 0.1.0"
expect 0 "-V exits 0" audit -V
expect 2 "unknown option exits 2" audit --bogus
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme --file "$RC"
expect 2 "no input exits 2" audit
expect 2 "missing --file path exits 2" audit --file "$WORK/nope"
expect 2 "--file without value exits 2" audit --file
expect 2 "--file and DOMAIN together exit 2" audit --file "$RC" example.com
expect 2 "invalid domain name exits 2" audit 'bad;name'
expect 2 "domain starting with - is an unknown option" audit -example.com
expect 2 "invalid selector exits 2" audit --dkim-selector 'a b;c' --file "$RC"
expect 2 "two domains exit 2" audit example.com example.org

# --- clean
good
expect 0 "good records pass" audit --file "$RC"
contains "no weak anti-spoofing records found in 1 file" "clean summary"
expect 0 "--strict on good records passes" audit --strict --file "$RC"
printf 'v=spf1 -all\nv=DMARC1; p=reject; rua=mailto:a@example.com\n' > "$RC"
expect 0 "bare record text is accepted" audit --file "$RC"
printf '"v=spf1 include:a.example.net " "-all"\n"v=DMARC1; p=reject; " "rua=mailto:a@example.com"\n' > "$RC"
expect 0 "dig +short split strings are joined" audit --file "$RC"
printf 'example.com.\t300\tIN\ttxt\t"V=SPF1 -ALL"\n_dmarc.example.com. 300 IN TXT "V=DMARC1; P=REJECT; RUA=mailto:a@example.com"\r\n' > "$RC"
expect 0 "case and tabs and CRLF are handled" audit --file "$RC"
printf '; comment\n# other\n\n%s\n%s\n' "$GOODSPF" "$GOODDMARC" > "$RC"
expect 0 "comments and blank lines are skipped" audit --file "$RC"
printf 'example.com. IN TXT "google-site-verification=abc"\n%s\n%s\n' "$GOODSPF" "$GOODDMARC" > "$RC"
expect 0 "unrelated TXT records are ignored" audit --file "$RC"

# --- SPF
: > "$RC"
expect 1 "empty input fails" audit --file "$RC"
contains "MEDIUM MAA001" "MAA001 no SPF"
contains "MAA010" "empty input also reports no DMARC"
printf '%s\n' "$GOODDMARC" > "$RC"
expect 1 "no SPF fails" audit --file "$RC"
lacks "MAA010" "DMARC present: no MAA010"
printf 'a.com. IN TXT "v=spf1 -all"\na.com. IN TXT "v=spf1 mx -all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "two SPF records fail" audit --file "$RC"
contains "MAA002" "MAA002 multiple SPF"
contains "RFC 7208 4.5" "MAA002 cites RFC"
printf 'a.com. IN TXT "v=spf1 mx +all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "+all fails" audit --file "$RC"
contains "HIGH   MAA003" "MAA003 is HIGH"
printf 'a.com. IN TXT "v=spf1 mx all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "bare all fails" audit --file "$RC"
contains "MAA003" "bare all is +all"
printf 'a.com. IN TXT "v=spf1 mx ?all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "?all fails" audit --file "$RC"
contains "MEDIUM MAA004" "MAA004 is MEDIUM"
printf 'a.com. IN TXT "v=spf1 mx"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "no all fails" audit --file "$RC"
contains "MAA006" "MAA006 no all/redirect"
printf 'a.com. IN TXT "v=spf1 redirect=_spf.example.net"\n%s\n' "$GOODDMARC" > "$RC"
expect 0 "redirect without all is fine" audit --file "$RC"
printf 'a.com. IN TXT "v=spf1 include:a.net include:b.net include:c.net include:d.net include:e.net include:f.net include:g.net include:h.net include:i.net include:j.net -all"\n%s\n' "$GOODDMARC" > "$RC"
expect 0 "exactly 10 lookups pass" audit --file "$RC"
printf 'a.com. IN TXT "v=spf1 include:a.net include:b.net include:c.net include:d.net include:e.net include:f.net include:g.net include:h.net include:i.net include:j.net mx -all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "11 lookups fail" audit --file "$RC"
contains "MAA005" "MAA005 more than 10 lookups"
printf 'a.com. IN TXT "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 ip4:192.0.2.9 ip4:192.0.2.10 ip4:192.0.2.11 ip4:192.0.2.12 ip4:192.0.2.13 ip4:192.0.2.14 ip4:192.0.2.15 ip4:192.0.2.16 ip4:192.0.2.17 -all"\n%s\n' "$GOODDMARC" > "$RC"
expect 0 "ip4/ip6 do not count as lookups" audit --file "$RC"
printf 'a.com. IN TXT "v=spf1 a mx:mail.example.net exists:%%{i}.x.net a:b.net/24 ptr include:a.net include:b.net include:c.net include:d.net include:e.net include:f.net -all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "a, mx, exists, ptr count (11 terms)" audit --file "$RC"
contains "11 DNS-querying" "count is 11"
printf 'a.com. IN TXT "v=spf1 ptr -all"\n%s\n' "$GOODDMARC" > "$RC"
expect 0 "ptr is LOW: passes at medium" audit --file "$RC"
contains "LOW    MAA008" "MAA008 ptr"
printf 'a.com. IN TXT "v=spf1 mx ~all"\n%s\n' "$GOODDMARC" > "$RC"
expect 0 "~all passes by default" audit --file "$RC"
lacks "MAA007" "no MAA007 without --strict"
expect 1 "~all with --strict --fail-on low fails" audit --strict --fail-on low --file "$RC"
contains "MAA007" "MAA007 under --strict"

# --- DMARC
printf '%s\n' "$GOODSPF" > "$RC"
expect 1 "no DMARC fails" audit --file "$RC"
contains "MAA010" "MAA010 no DMARC"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=reject"\n%s\n' "$GOODSPF" "$GOODDMARC" > "$RC"
expect 1 "two DMARC records fail" audit --file "$RC"
contains "MAA011" "MAA011 multiple DMARC"
contains "RFC 7489 6.6.3" "MAA011 cites RFC"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=none; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 0 "p=none with rua is LOW: passes at medium" audit --file "$RC"
contains "LOW    MAA012" "MAA012 p=none with rua is LOW"
lacks "MAA014" "rua present: no MAA014"
printf '%s
_dmarc.a.com. IN TXT "v=DMARC1; p=none"
' "$GOODSPF" > "$RC"
expect 1 "p=none without rua fails" audit --file "$RC"
contains "MEDIUM MAA012" "MAA012 p=none without rua is MEDIUM"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=reject; pct=50; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 1 "pct<100 fails" audit --file "$RC"
contains "MAA013" "MAA013 pct"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=reject; pct=100; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 0 "pct=100 is fine" audit --file "$RC"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=reject"\n' "$GOODSPF" > "$RC"
expect 0 "missing rua is LOW: passes at medium" audit --file "$RC"
contains "LOW    MAA014" "MAA014 missing rua"
expect 1 "missing rua with --fail-on low fails" audit --fail-on low --file "$RC"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 1 "sp weaker than p fails" audit --file "$RC"
contains "MAA015" "MAA015 sp weaker"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=quarantine; sp=reject; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 0 "sp stronger than p is fine" audit --file "$RC"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; sp=reject; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 1 "missing p fails" audit --file "$RC"
contains "MAA016" "MAA016 missing p"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=block; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 1 "invalid p fails" audit --file "$RC"
contains "MAA016" "MAA016 invalid p"
printf '%s\n_dmarc.a.com. IN TXT "v=DMARC1; p=quarantine; rua=mailto:a@example.com"\n' "$GOODSPF" > "$RC"
expect 0 "p=quarantine passes by default" audit --file "$RC"
expect 1 "p=quarantine with --strict --fail-on low fails" audit --strict --fail-on low --file "$RC"
contains "MAA017" "MAA017 under --strict"

# --- DKIM
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=%s"\n' "$GOODSPF" "$GOODDMARC" "$LONGP" > "$RC"
expect 0 "2048-bit style key passes" audit --file "$RC"
expect 0 "named selector found by name" audit --dkim-selector sel1 --file "$RC"
expect 1 "missing selector fails" audit --dkim-selector other --file "$RC"
contains "MAA020" "MAA020 selector not found"
contains "selector other" "MAA020 names the selector"
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "v=DKIM1; p="\n' "$GOODSPF" "$GOODDMARC" > "$RC"
expect 0 "revoked key is INFO: passes at medium" audit --file "$RC"
contains "INFO   MAA021" "MAA021 empty p is INFO"
expect 1 "revoked key fails with --fail-on info" audit --fail-on info --file "$RC"
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "v=DKIM1; p=%s"\n' "$GOODSPF" "$GOODDMARC" "$SHORTP" > "$RC"
expect 1 "short key fails" audit --file "$RC"
contains "MAA023" "MAA023 short RSA key"
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "v=DKIM1; k=ed25519; p=%s"\n' "$GOODSPF" "$GOODDMARC" "$SHORTP" > "$RC"
expect 0 "short ed25519 key is not flagged" audit --file "$RC"
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "v=DKIM1; t=y:s; p=%s"\n' "$GOODSPF" "$GOODDMARC" "$LONGP" > "$RC"
expect 0 "t=y is LOW: passes at medium" audit --file "$RC"
contains "LOW    MAA022" "MAA022 testing mode"

# --- DKIM without v= (RFC 6376 3.6.1: v is optional)
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "k=rsa; p=%s"\n' "$GOODSPF" "$GOODDMARC" "$LONGP" > "$RC"
expect 0 "DKIM record without v= is found by selector" audit --dkim-selector sel1 --file "$RC"
lacks "MAA020" "no false MAA020 without v="
printf '%s\n%s\nsel1._domainkey.example.com. IN TXT "p=%s"\n' "$GOODSPF" "$GOODDMARC" "$SHORTP" > "$RC"
expect 1 "DKIM record with only p= is checked" audit --file "$RC"
contains "MAA023" "key checks apply to a record without v="
printf '%s\n%s\nexample.com. IN TXT "p=%s"\n' "$GOODSPF" "$GOODDMARC" "$SHORTP" > "$RC"
expect 0 "a p= TXT record outside _domainkey is not DKIM" audit --file "$RC"

# --- subdomain without _dmarc (RFC 7489 6.6.3 fallback)
printf 'mail.corp.example.com. IN TXT "v=spf1 -all"\n' > "$RC"
expect 0 "subdomain without _dmarc is INFO, passes" audit --file "$RC"
contains "INFO   MAA019" "MAA019 for a name with more than two labels"
lacks "MAA010" "no MAA010 for the subdomain"
expect 1 "MAA019 counts with --fail-on info" audit --fail-on info --file "$RC"
printf 'example.com. IN TXT "v=spf1 -all"\n' > "$RC"
expect 1 "two-label name without _dmarc still MAA010" audit --file "$RC"
contains "MAA010" "MAA010 kept for two labels"
lacks "MAA019" "no MAA019 for two labels"
printf 'v=spf1 -all\n' > "$RC"
expect 1 "unknown name without _dmarc still MAA010" audit --file "$RC"

# --- dig is replaced by a fake: no network, tests the status handling
FAKE="$WORK/fakebin"; mkdir -p "$FAKE"
cat > "$FAKE/dig" <<'DIGEOF'
#!/bin/sh
# fake dig: the last argument is the name; behaviour comes from $FAKE_DIG_MODE
for last; do :; done
case $FAKE_DIG_MODE in
    servfail) printf ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n' ;;
    nxdomain) printf ';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n' ;;
    ok)
        printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\n'
        case $last in
            _dmarc.*) printf '%s. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:a@example.com"\n' "$last" ;;
            *._domainkey.*) printf '%s. 300 IN TXT "p=%s"\n' "$last" "$FAKE_DKIM_P" ;;
            *) printf '%s. 300 IN TXT "v=spf1 -all"\n' "$last" ;;
        esac ;;
esac
DIGEOF
chmod +x "$FAKE/dig"
fakedig() { _m=$1; shift; env PATH="$FAKE:$PATH" FAKE_DIG_MODE="$_m" FAKE_DKIM_P="$LONGP" ${TEST_SHELL:-sh} "$TOOL" "$@"; }
expect 0 "fake dig NOERROR: good records pass" fakedig ok example.com
expect 0 "fake dig finds a v=-less DKIM record" fakedig ok example.com --dkim-selector s1
expect 2 "SERVFAIL exits 2 instead of reporting no record" fakedig servfail example.com
contains "not guessing" "SERVFAIL is explained"
lacks "MAA001" "no false MAA001 on SERVFAIL"
expect 1 "NXDOMAIN is a real absence" fakedig nxdomain example.com
contains "MAA001" "NXDOMAIN reports no SPF"
expect 1 "fake dig NXDOMAIN on a subdomain" fakedig nxdomain a.b.example.com
contains "MAA019" "dns mode knows the name's label count"

# --- file operand that looks like an awk assignment
printf '%s\n%s\n' "$GOODSPF" "$GOODDMARC" > "$WORK/cwd/x=y"
expect 0 "relative file named x=y is read as a file" sh -c "cd '$WORK/cwd' && ${TEST_SHELL:-sh} '$TOOL' --file 'x=y'"
contains "no weak anti-spoofing records found in 1 file" "x=y audited, not treated as an assignment"

# --- output format, options, multiple files
printf 'a.com. IN TXT "v=spf1 +all"\n%s\n' "$GOODDMARC" > "$RC"
expect 1 "origin check" audit --file "$RC"
contains "MAA003 spf: .*\[$RC:1\]" "line format with level, ID, key and file:line"
contains "mail-auth-audit: 1 finding(s): 1 high, 0 medium, 0 low, 0 info" "summary line"
expect 1 "--no-origin" audit --no-origin --file "$RC"
lacks "\[$RC" "origin hidden"
expect 1 "-q drops summary" audit -q --file "$RC"
lacks "finding(s)" "no summary with -q"
expect 0 "--fail-on never" audit --fail-on never --file "$RC"
expect 1 "--fail-on=high" audit --fail-on=high --file "$RC"
expect 1 "env MAIL_AUTH_AUDIT_FAIL_ON=high" env MAIL_AUTH_AUDIT_FAIL_ON=high ${TEST_SHELL:-sh} "$TOOL" --file "$RC"
printf 'a.com. IN TXT "v=spf1 ?all"\n%s\n' "$GOODDMARC" > "$RC"
expect 0 "--fail-on high ignores MEDIUM" audit --fail-on high --file "$RC"
printf '%s\n' "$GOODSPF" > "$WORK/f1"; printf '%s\n' "$GOODDMARC" > "$WORK/f2"
expect 0 "records may be split over several --file" audit --file "$WORK/f1" --file="$WORK/f2"
contains "in 2 file" "summary counts both files"
mkdir -p "$WORK/dir with space"; good; cp "$RC" "$WORK/dir with space/r"
expect 0 "path with spaces" audit --file "$WORK/dir with space/r"
expect 0 "MAIL_AUTH_AUDIT_STRICT=1 on good records" env MAIL_AUTH_AUDIT_STRICT=1 ${TEST_SHELL:-sh} "$TOOL" --file "$RC"

# --- read-only: input unchanged, nothing executed
printf 'a.com. IN TXT "v=spf1 -all"\n; $(touch %s/pwned)\n`touch %s/pwned2`\n%s\n' "$WORK" "$WORK" "$GOODDMARC" > "$RC"
cksum < "$RC" > "$WORK/sum1"
expect 0 "shell syntax in the input is inert" audit --file "$RC"
cksum < "$RC" > "$WORK/sum2"
if cmp -s "$WORK/sum1" "$WORK/sum2"; then ok "input file unchanged"; else fail "input file unchanged"; fi
if [ ! -e "$WORK/pwned" ] && [ ! -e "$WORK/pwned2" ]; then ok "nothing from input was executed"; else fail "nothing from input was executed"; fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
