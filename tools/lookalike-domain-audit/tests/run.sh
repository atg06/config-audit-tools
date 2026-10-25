#!/bin/sh
# Test suite for lookalike-domain-audit. Usage: sh tests/run.sh
# All inputs are made-up example names; nothing is resolved or fetched.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../lookalike-domain-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t ldatest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
mkdir -p "$HOME"
unset LOOKALIKE_DOMAIN_AUDIT_FAIL_ON LOOKALIKE_DOMAIN_AUDIT_STRICT LOOKALIKE_DOMAIN_AUDIT_TRUST_FILE

PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; [ -f "$WORK/out" ] && sed 's/^/       /' "$WORK/out"; }
expect() {
    _want=$1; _desc=$2; shift 2
    "$@" > "$WORK/out" 2>&1 </dev/null; _got=$?
    if [ "$_got" -eq "$_want" ]; then ok "$_desc"; else fail "$_desc (exit $_got, want $_want)"; fi
}
contains() { if grep -q -- "$1" "$WORK/out"; then ok "$2"; else fail "$2"; fi; }
lacks()    { if grep -q -- "$1" "$WORK/out"; then fail "$2"; else ok "$2"; fi; }
count_is() { _n=$(grep -c -- "$1" "$WORK/out"); if [ "$_n" -eq "$2" ]; then ok "$3"; else fail "$3 (got $_n)"; fi; }

audit() { ${TEST_SHELL:-sh} "$TOOL" "$@"; }
SH=${TEST_SHELL:-sh}
IN="$WORK/in.txt"
put() { printf '%s\n' "$@" > "$IN"; }          # put LINE...
# one LINE: audit a single line against three trusted domains
one() { put "$1"; audit --trust paypal.com --trust microsoft.com --trust apple.com "$IN"; }
# piped INPUT ARGS...: feed INPUT on stdin
piped() { _p=$1; shift; printf '%s\n' "$_p" | audit "$@"; }

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "-h exits 0" audit -h
expect 0 "--version exits 0" audit --version
contains "lookalike-domain-audit 0.1.0" "--version prints name and 0.1.0"
expect 0 "-V exits 0" audit -V
expect 2 "unknown option exits 2" audit --bogus
contains "unknown option" "unknown option is named"
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme
expect 2 "--fail-on without value exits 2" audit --fail-on
expect 2 "--trust without value exits 2" audit --trust
expect 2 "--file without value exits 2" audit --file
expect 2 "missing file exits 2" audit "$WORK/nope"
expect 2 "directory as input exits 2" audit "$WORK"
put example.com
expect 2 "missing trust file exits 2" audit --trust-file "$WORK/nope" "$IN"
expect 2 "invalid --trust exits 2" audit --trust 'not a domain' "$IN"
contains "invalid trusted domain" "invalid trust entry is named"
expect 2 "single-label --trust exits 2" audit --trust localhost "$IN"

# --- empty / clean input
expect 0 "no input (stdin closed) exits 0" audit
contains "no lookalike domains found in 0 host(s)" "empty summary"
put '# comment' '' '   ' 'example.com' 'https://www.paypal.com/signin?x=1' 'login.paypal.com' \
    'PAYPAL.COM.' 'https://microsoft.com:443/' 'apple.com' 'muller.de'
expect 0 "clean list passes" audit --trust paypal.com --trust microsoft.com --trust apple.com "$IN"
contains "no lookalike domains found in 7 host(s)" "clean summary counts hosts, skips comments/blank"
expect 0 "clean list without trust passes" audit "$IN"
put 'example.com	some trailing words' '  https://example.org/a b c'
expect 0 "first field only, leading spaces ok" audit "$IN"
contains "found in 2 host(s)" "two hosts counted"
printf 'example.com\r\nwww.example.com\r\n' > "$IN"
expect 0 "CRLF lines are clean" audit --trust example.com "$IN"

# --- stdin
expect 0 "stdin via -" piped example.com -
contains "found in 1 host(s)" "stdin host counted"
expect 1 "stdin by default" piped paypa1.com --trust paypal.com
contains "LDA010.*stdin:1" "stdin origin is stdin:LINE"

# --- LDA001 IP literal
expect 1 "IPv4 literal" one 'http://192.168.0.1/login'
contains "MEDIUM LDA001 192.168.0.1" "LDA001 IPv4"
expect 1 "IPv6 literal" one 'https://[2001:db8::1]:8443/'
contains "LDA001 \[2001:db8::1\]" "LDA001 IPv6"

# --- LDA002 obfuscated IP
expect 1 "integer IP" one 'http://3232235521/'
contains "HIGH   LDA002 3232235521" "LDA002 integer"
expect 1 "hex IP" one 'http://0x7f.0x0.0x0.0x1/'
contains "LDA002" "LDA002 hex"
expect 1 "short IP" one 'http://127.1/'
contains "LDA002" "LDA002 short form"
expect 1 "octal IP" one 'http://0177.0.0.01/'
contains "LDA002" "LDA002 leading zeros"
expect 1 "out of range IP" one 'http://300.1.1.1/'
contains "LDA002" "LDA002 part above 255"

# --- LDA003 userinfo, redacted
expect 1 "domain-like userinfo" one 'https://paypal.com@evil.example/'
contains "HIGH   LDA003 evil.example" "LDA003 HIGH for domain-like userinfo"
lacks "paypal.com@" "userinfo itself is not printed"
expect 1 "credential userinfo" one 'https://alice:Hunter2Secret@example.org/'
contains "MEDIUM LDA003 example.org" "LDA003 MEDIUM for plain userinfo"
lacks "Hunter2Secret" "password is never printed"
lacks "alice" "user name is never printed"
expect 1 "last @ decides host" one 'https://a@b@evil.example/'
contains "LDA003 evil.example" "host after the last @"

# --- LDA004 IDN, single script
expect 0 "plain IDN is INFO only" one 'xn--mller-kva.de'
contains "INFO   LDA004 xn--mller-kva.de" "LDA004 IDN"
contains 'lookalike "muller"' "LDA004 shows ASCII skeleton"
expect 1 "--fail-on info makes LDA004 fail" piped xn--mller-kva.de --fail-on info

# --- LDA005 mixed script (Latin + Cyrillic a) and LDA006 homograph
expect 1 "mixed script punycode" one 'https://xn--pypal-4ve.com/'
contains "HIGH   LDA005 xn--pypal-4ve.com" "LDA005 mixed script"
contains "HIGH   LDA006 xn--pypal-4ve.com" "LDA006 homograph of paypal.com"
lacks "LDA009" "homograph is not reported as LDA009"
printf 'https://p\303\240ypal.com/\n' > "$IN"
expect 1 "raw UTF-8 accented homograph" audit --trust paypal.com "$IN"
contains "LDA006 p??ypal.com" "LDA006 raw UTF-8, non-ASCII shown as ?"
contains "LDA004" "accented Latin only is LDA004 not LDA005"
expect 1 "Greek omicron mixed" one 'xn--micrsoft-2dg.com'
contains "LDA005" "LDA005 Greek + Latin"
contains "LDA006.*microsoft.com" "LDA006 microsoft homograph"

# --- LDA007 whole-script confusable
expect 1 "all-Cyrillic apple" one 'xn--80ak6aa92e.com'
contains "MEDIUM LDA007 xn--80ak6aa92e.com" "LDA007 whole-script"
contains 'looks like "apple"' "LDA007 skeleton"
contains "HIGH   LDA006 xn--80ak6aa92e.com" "LDA006 for whole-script apple"
expect 0 "real Cyrillic word is INFO" one 'xn--e1afmkfd.xn--p1ai'
contains "LDA004" "non-confusable Cyrillic is LDA004"
lacks "LDA007" "non-confusable Cyrillic is not LDA007"

# --- LDA008 invalid punycode / UTF-8
expect 1 "bad punycode" one 'xn--zz.com'
contains "MEDIUM LDA008" "LDA008 punycode"
expect 1 "bad punycode chars" one 'xn--a_b.com'
contains "LDA008" "LDA008 invalid digit"
printf 'ex\377ample.com\n' > "$IN"
expect 1 "invalid UTF-8" audit "$IN"
contains "LDA008" "LDA008 UTF-8"

# --- LDA009 trusted domain inside another domain
expect 1 "trusted as subdomain" one 'https://paypal.com.evil.example/login'
contains "HIGH   LDA009 paypal.com.evil.example" "LDA009"
contains "real domain is evil.example" "LDA009 names the real domain"
expect 1 "trusted with hyphen tail" one 'paypal.com-secure.example'
contains "LDA009" "LDA009 hyphen tail"
expect 1 "trusted with hyphen head" one 'login-paypal.com.example'
contains "LDA009" "LDA009 hyphen head"
expect 1 "two-level suffix" one 'www.paypal.com.evil.co.uk'
contains "real domain is evil.co.uk" "LDA009 co.uk registrable domain"

# --- LDA010 character swap
expect 1 "1 for l" one 'paypa1.com'
contains "HIGH   LDA010 paypa1.com" "LDA010 1/l"
expect 1 "0 for o" one 'micros0ft.com'
contains "LDA010" "LDA010 0/o"
expect 1 "rn for m" one 'rnicrosoft.com'
contains "LDA010" "LDA010 rn/m"
expect 1 "i for l" one 'paypai.net'
contains "LDA010" "LDA010 i/l on other TLD"
expect 1 "vv for w" piped vvikipedia.org --trust wikipedia.org
contains "LDA010" "LDA010 vv/w"

# --- LDA011 one-letter typo
expect 1 "doubled letter" one 'paypall.com'
contains "MEDIUM LDA011 paypall.com" "LDA011 insert"
expect 1 "missing letter" one 'micrsoft.com'
contains "LDA011" "LDA011 delete"
expect 1 "swapped letters" one 'papyal.com'
contains "LDA011" "LDA011 transposition"
expect 1 "replaced letter" one 'appme.com'
contains "LDA011" "LDA011 replace"
expect 0 "short names are not typo-checked" piped ibn.com --trust ibm.com
expect 0 "two edits are not reported" one 'paypxx.com'

# --- LDA012 other suffix
expect 1 "TLD swap" one 'paypal.net'
contains "MEDIUM LDA012 paypal.net" "LDA012"
contains "suffix .net" "LDA012 names the suffix"
expect 1 "co.uk swap" one 'apple.co.uk'
contains "suffix .co.uk" "LDA012 two-level suffix"

# --- LDA013 hyphens / extra words
expect 1 "hyphen split" one 'pay-pal.com'
contains "MEDIUM LDA013 pay-pal.com" "LDA013 hyphen split"
expect 1 "brand-word" one 'paypal-login.com'
contains "LDA013.*combined" "LDA013 brand-word"
expect 1 "word-brand" one 'secure-micros0ft.com'
contains "LDA013" "LDA013 word + swapped brand"
expect 1 "glued words" one 'securepaypal.com'
contains "LDA013" "LDA013 glued"

# --- LDA014 trusted name as subdomain label
expect 1 "name as label" one 'paypal.evil.example'
contains "MEDIUM LDA014 paypal.evil.example" "LDA014"
contains "subdomain of evil.example" "LDA014 names the real domain"
expect 1 "swapped name as label" one 'appie.login.example'
contains "LDA014" "LDA014 with swap"
expect 1 "name-dash-word as label" one 'paypal-com.evil.example'
contains "MEDIUM LDA014 paypal-com.evil.example" "LDA014 hyphen label"

# --- LDA015 odd characters
expect 1 "percent host" one 'https://p%61ypal.com/'
contains "MEDIUM LDA015" "LDA015 percent"
expect 1 "empty label" one 'example..com'
contains "LDA015" "LDA015 empty label"
expect 1 "odd char" one 'exa!mple.com'
contains "LDA015" "LDA015 invalid char"
_long=$(printf '%070d' 0 | tr 0 a)
expect 1 "long label" one "$_long.com"
contains "LDA015.*63" "LDA015 long label"

# --- LDA016 / LDA017 strict
put 'http://a.b.c.d.evil.example/' 'https://a.b.c.login.paypal.com/'
expect 0 "deep chain not reported without --strict" audit --trust paypal.com "$IN"
lacks "LDA016" "no LDA016 without --strict"
expect 0 "--strict LOW does not fail at medium" audit --trust paypal.com --strict "$IN"
contains "LOW    LDA016 a.b.c.d.evil.example" "LDA016 deep chain"
contains "LOW    LDA017 a.b.c.d.evil.example" "LDA017 plain http"
count_is "LDA016" 1 "trusted deep host is not LDA016"
expect 1 "--strict --fail-on low fails" audit --trust paypal.com --strict --fail-on low "$IN"
expect 1 "env STRICT and FAIL_ON" env LOOKALIKE_DOMAIN_AUDIT_STRICT=1 LOOKALIKE_DOMAIN_AUDIT_FAIL_ON=low $SH "$TOOL" "$IN"

# --- LDA018 long line
_big=$(printf '%03000d' 0)
put "$_big" 'paypa1.com'
expect 1 "long line skipped, rest checked" audit --trust paypal.com "$IN"
contains "INFO   LDA018" "LDA018"
contains "LDA010" "line after the long one is checked"
lacks "00000000" "long line content not printed"

# --- fail-on levels
put 'paypal.net'
expect 1 "medium fails at default" audit --trust paypal.com "$IN"
expect 0 "--fail-on high passes medium" audit --trust paypal.com --fail-on high "$IN"
expect 0 "--fail-on=never" audit --trust paypal.com --fail-on=never "$IN"
contains "LDA012" "findings still printed with never"
expect 0 "env FAIL_ON=high" env LOOKALIKE_DOMAIN_AUDIT_FAIL_ON=high $SH "$TOOL" --trust paypal.com "$IN"
put 'paypa1.com'
expect 1 "--fail-on high fails on HIGH" audit --trust paypal.com --fail-on high "$IN"

# --- trust file, env trust file, --file, origin
printf '# my domains\n*.PayPal.com\n\n  microsoft.com  # work\n.apple.com.\n' > "$WORK/trust.txt"
put 'paypa1.com' 'rnicrosoft.com' 'appie.com' 'www.paypal.com'
expect 1 "--trust-file" audit --trust-file "$WORK/trust.txt" "$IN"
count_is "LDA010" 3 "trust file entries normalised (case, *., dot, comments)"
expect 1 "--trust-file= and --file=" audit --trust-file="$WORK/trust.txt" --file="$IN"
expect 1 "env trust file" env LOOKALIKE_DOMAIN_AUDIT_TRUST_FILE="$WORK/trust.txt" $SH "$TOOL" --file "$IN"
count_is "LDA010" 3 "env trust file used"
contains "in.txt:1\]" "origin is file:line"
printf 'bad domain!\n' > "$WORK/badtrust.txt"
expect 2 "invalid trust file entry exits 2" audit --trust-file "$WORK/badtrust.txt" "$IN"
contains "badtrust.txt:1" "invalid trust entry has file:line"

# --- --no-origin / quiet
put 'paypa1.com'
expect 1 "--no-origin" audit --trust paypal.com --no-origin "$IN"
lacks "in.txt" "--no-origin hides file:line"
contains "LDA010 paypa1.com" "--no-origin keeps the finding"
expect 1 "-q" audit --trust paypal.com -q "$IN"
lacks "finding(s)" "-q drops summary"
expect 0 "-q clean prints nothing" piped example.com -q
if [ ! -s "$WORK/out" ]; then ok "-q clean output empty"; else fail "-q clean output empty"; fi

# --- secrets in paths and queries are never printed
put 'https://evil.example/reset?token=SECRETTOKEN123#frag' 'https://paypa1.com/path/SECRETPATH'
audit --trust paypal.com --strict --fail-on info "$IN" > "$WORK/out" 2>&1 </dev/null
lacks "SECRETTOKEN123" "query is never printed"
lacks "SECRETPATH" "path is never printed"
put 'https://evil.example\@paypal.com/'
audit --trust paypal.com "$IN" > "$WORK/out" 2>&1 </dev/null
contains "found in 1 host" "backslash ends the host like in browsers"

# --- terminal control characters are not echoed
printf 'ev\033[31mil.example\n' > "$IN"
audit "$IN" > "$WORK/out" 2>&1 </dev/null
_esc=$(printf '\033')
if LC_ALL=C grep -q "$_esc" "$WORK/out"; then fail "escape bytes are not printed"; else ok "escape bytes are not printed"; fi
contains "LDA015" "control characters reported as LDA015"

# --- odd file names
mkdir -p "$WORK/d"; printf 'paypa1.com\n' > "$WORK/d/-dash.txt"; printf 'paypa1.com\n' > "$WORK/d/a b=c.txt"
expect 1 "file named -dash via --" sh -c "cd \"$WORK/d\" && $SH \"$TOOL\" --trust paypal.com -- -dash.txt"
contains "LDA010" "leading-dash file is read"
expect 1 "file named -dash via --file" sh -c "cd \"$WORK/d\" && $SH \"$TOOL\" --trust paypal.com --file -dash.txt"
expect 2 "-dash without -- is an option" sh -c "cd \"$WORK/d\" && $SH \"$TOOL\" -dash.txt"
expect 1 "file with space and =" audit --trust paypal.com "$WORK/d/a b=c.txt"
contains "LDA010" "space/= file is read"
expect 1 "several files" audit --trust paypal.com "$WORK/d/a b=c.txt" "$WORK/d/-dash.txt"
count_is "LDA010" 2 "both files read"

# --- read-only: input and trust files unchanged
put 'paypa1.com' 'paypal.com.evil.example'
_before=$(cksum "$IN" "$WORK/trust.txt")
audit --trust-file "$WORK/trust.txt" "$IN" >/dev/null 2>&1 </dev/null
_after=$(cksum "$IN" "$WORK/trust.txt")
if [ "$_before" = "$_after" ]; then ok "files unchanged after audit"; else fail "files unchanged after audit"; fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
