#!/bin/sh
# Test suite for npmrc-audit. Usage: sh tests/run.sh
# Uses a throwaway HOME and fake files; never reads your real ~/.npmrc.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../npmrc-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t nrctest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
mkdir -p "$HOME" "$WORK/cwd"
unset NPMRC_AUDIT_FAIL_ON NPMRC_AUDIT_STRICT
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
audit_in() { _d=$1; shift; ( cd "$_d" && audit "$@" ); }

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "--version exits 0" audit --version
contains "0.1.0" "--version prints 0.1.0"
expect 2 "unknown option exits 2" audit --bogus
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme
expect 2 "missing --file exits 2" audit --file "$WORK/nope"
expect 2 "--file without value exits 2" audit --file

# --- no files / clean
expect 0 "no .npmrc exits 0" audit_in "$WORK/cwd"
contains "no .npmrc found" "missing file is reported"
rc 'registry=https://registry.npmjs.org/\n; comment\n# another\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nstrict-ssl=true\n'
expect 0 "clean file passes" audit --file "$RC"
contains "no risky settings found in 1 file" "clean summary"

# --- default discovery
printf 'strict-ssl=false\n' > "$HOME/.npmrc"
expect 1 "default reads ~/.npmrc" audit_in "$WORK/cwd"
contains "NPA002" "default finding from ~/.npmrc"
rm -f "$HOME/.npmrc"
printf 'audit=false\n' > "$WORK/cwd/.npmrc"
expect 0 "default reads ./.npmrc (LOW passes at medium)" audit_in "$WORK/cwd"
contains "NPA005" "finding from ./.npmrc"
rm -f "$WORK/cwd/.npmrc"

# --- NPA001 plaintext credentials, never printed
rc '//registry.npmjs.org/:_authToken=FAKEVALUE42\n'
expect 1 "plaintext _authToken fails" audit --file "$RC"
contains "HIGH   NPA001" "NPA001 is HIGH"
lacks "FAKEVALUE42" "token value is not printed"
rc '_auth = "c2VjcmV0cGFzcw=="\n'
expect 1 "plaintext _auth with spaces/quotes fails" audit --file "$RC"
lacks "c2VjcmV0" "_auth value is not printed"
rc '//host/:_password=abc\n'
expect 1 "_password fails" audit --file "$RC"
rc '//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n'
expect 0 "env reference is fine" audit --file "$RC"
rc '//registry.npmjs.org/:_authToken=\n'
expect 0 "empty token value is fine" audit --file "$RC"
rc '//registry.npmjs.org/:_AUTHTOKEN=abc\n'
expect 1 "key is case-insensitive" audit --file "$RC"

# --- NPA002 strict-ssl
rc 'strict-ssl=false\n'
expect 1 "strict-ssl=false fails" audit --file "$RC"
contains "HIGH   NPA002" "NPA002 is HIGH"
rc 'strict-ssl = FALSE\n'
expect 1 "strict-ssl = FALSE fails" audit --file "$RC"

# --- NPA003 http registry
rc 'registry=http://registry.example.com/\n'
expect 1 "http registry fails" audit --file "$RC"
contains "MEDIUM NPA003" "NPA003 is MEDIUM"
rc '@corp:registry=http://npm.corp.example/\n'
expect 1 "http scoped registry fails" audit --file "$RC"
rc 'registry=http://localhost:4873/\n'
expect 0 "http localhost registry allowed" audit --file "$RC"
rc 'registry=http://127.0.0.1:4873/\n'
expect 0 "http 127.0.0.1 registry allowed" audit --file "$RC"
rc 'registry=https://registry.example.com/\n'
expect 0 "https registry fine" audit --file "$RC"

# --- NPA004 credentials in URL
rc 'proxy=http://bob:hunter2@proxy.example.com:8080\n'
expect 1 "credentials in proxy URL fail" audit --file "$RC"
contains "NPA004" "NPA004 reported"
lacks "hunter2" "URL password is not printed"
rc 'proxy=http://proxy.example.com:8080\n'
expect 0 "proxy without credentials fine" audit --file "$RC"

# --- NPA005 audit=false, fail-on
rc 'audit=false\n'
expect 0 "audit=false is LOW, passes by default" audit --file "$RC"
contains "LOW    NPA005" "NPA005 reported"
expect 1 "--fail-on low fails" audit --file "$RC" --fail-on low
expect 0 "--fail-on never passes" audit --file "$RC" --fail-on never
NPMRC_AUDIT_FAIL_ON=low expect 1 "env NPMRC_AUDIT_FAIL_ON works" audit --file "$RC"

# --- strict
rc 'registry=https://registry.npmjs.org/\n'
expect 0 "without --strict: clean" audit --file "$RC"
lacks "NPA006" "no NPA006 without --strict"
expect 0 "--strict reports NPA006 but LOW passes" audit --file "$RC" --strict
contains "NPA006" "--strict reports NPA006"
expect 1 "--strict --fail-on low fails" audit --file "$RC" --strict --fail-on low
rc 'ignore-scripts=true\n'
expect 0 "ignore-scripts=true satisfies strict" audit --file "$RC" --strict --fail-on low

# --- output options, robustness
rc 'strict-ssl=false\n'
expect 1 "origin printed by default" audit --file "$RC"
contains "rc:1\]" "file:line shown"
expect 1 "--no-origin hides location" audit --file "$RC" --no-origin
lacks "rc:1" "no file:line with --no-origin"
expect 1 "-q hides summary" audit --file "$RC" -q
lacks "finding(s)" "no summary with -q"
printf 'strict-ssl=false\r\n' > "$RC"
expect 1 "CRLF line endings handled" audit --file "$RC"
printf '\357\273\277strict-ssl=false\n' > "$RC"
expect 1 "UTF-8 BOM handled" audit --file "$RC"
mkdir "$WORK/my dir"; printf 'strict-ssl=false\n' > "$WORK/my dir/.npmrc"
expect 1 "path with space works" audit --file "$WORK/my dir/.npmrc"
rc 'strict-ssl=false\n'
printf 'audit=false\n' > "$WORK/rc2"
expect 1 "multiple --file merged" audit --file "$RC" --file "$WORK/rc2"
contains "2 finding(s)" "counts across files"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
