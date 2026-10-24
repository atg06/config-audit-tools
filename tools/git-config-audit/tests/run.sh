#!/bin/sh
# Test suite for git-config-audit. Usage: sh tests/run.sh
# Uses a throwaway HOME, global config and repository; ignores your real config.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../git-config-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t gcatest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$WORK/gitconfig"
mkdir -p "$HOME"
unset GIT_DIR GIT_WORK_TREE GIT_CONFIG_AUDIT_FAIL_ON GIT_CONFIG_AUDIT_STRICT GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT

PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; [ -f "$WORK/out" ] && sed 's/^/       /' "$WORK/out"; }

# expect <exit code> <description> <command...>   (stdout+stderr saved to $WORK/out)
expect() {
    _want=$1; _desc=$2; shift 2
    "$@" > "$WORK/out" 2>&1; _got=$?
    if [ "$_got" -eq "$_want" ]; then ok "$_desc"; else fail "$_desc (exit $_got, want $_want)"; fi
}
contains() { if grep -q -- "$1" "$WORK/out"; then ok "$2"; else fail "$2"; fi; }
lacks()    { if grep -q -- "$1" "$WORK/out"; then fail "$2"; else ok "$2"; fi; }

reset_global() { : > "$GIT_CONFIG_GLOBAL"; }
g() { git config --global "$@"; }
audit() { ${TEST_SHELL:-sh} "$TOOL" "$@" </dev/null; }

git init -q "$WORK/repo"
cd "$WORK/repo" || exit 2

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "--version exits 0" audit --version
expect 2 "unknown option exits 2" audit --bogus
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme
expect 2 "missing --file exits 2" audit --file "$WORK/nope"
expect 2 "missing -C dir exits 2" audit -C "$WORK/nope"

# --- clean config
reset_global
expect 0 "clean config passes" audit
contains "no risky settings found" "clean config summary"

# --- GCA001 sslVerify
reset_global; g http.sslVerify false
expect 1 "http.sslVerify=false fails" audit
contains "HIGH   GCA001" "GCA001 reported as HIGH"
contains "\[global " "origin and scope printed"
reset_global; g http.https://internal.example.sslVerify no
expect 1 "per-URL sslVerify=no fails" audit
contains "GCA001" "per-URL sslVerify detected"
reset_global; g http.sslVerify true
expect 0 "sslVerify=true passes" audit
reset_global; printf '[HTTP]\n\tSSLVerify = OFF\n' > "$GIT_CONFIG_GLOBAL"
expect 1 "mixed-case section/value detected" audit
contains "GCA001" "case-insensitive GCA001"

# --- GCA002 credential-store
reset_global; g credential.helper store
expect 1 "credential.helper=store fails" audit
contains "HIGH   GCA002" "GCA002 reported"
reset_global; g credential.helper "store --file ~/.my-creds"
expect 1 "store with --file fails" audit
reset_global; g credential.https://example.com.helper store
expect 1 "per-URL store helper fails" audit
reset_global; g credential.helper manager
expect 0 "credential.helper=manager passes" audit
reset_global; g credential.helper "cache --timeout=3600"
expect 0 "credential.helper=cache passes" audit

# --- GCA003 embedded credentials (and redaction)
reset_global
git remote add origin "https://alice:FAKE_TOKEN_123@git.example.com/r.git"
expect 1 "remote URL with password fails" audit
contains "HIGH   GCA003" "GCA003 reported"
contains "remote.origin.url" "names the offending key"
lacks "FAKE_TOKEN_123" "secret is not printed"
git remote remove origin
g url."https://bob:FAKE_SECRET_456@git.example.com/".insteadOf "https://git.example.com/"
expect 1 "insteadOf key with password fails" audit
contains "GCA003" "credential in key detected"
lacks "FAKE_SECRET_456" "secret in key is redacted"
contains "https://\*\*\*@git.example.com" "redaction marker shown"
reset_global; g http.proxy "http://user:FAKE_PROXY_PW@proxy.example:8080"
expect 1 "proxy with password fails" audit
lacks "FAKE_PROXY_PW" "proxy password not printed"
reset_global
git remote add origin "https://alice@git.example.com/r.git"
expect 0 "username-only https remote passes" audit
git remote set-url origin "git@github.com:example/r.git"
expect 0 "scp-style ssh remote passes" audit

# --- GCA004 extraHeader
reset_global; g http.extraHeader "Authorization: Bearer FAKE_BEARER_789"
expect 1 "Authorization extraHeader fails" audit
contains "HIGH   GCA004" "GCA004 reported"
lacks "FAKE_BEARER_789" "header value hidden"
reset_global; g http.extraHeader "X-Trace: 1"
expect 0 "harmless extraHeader passes" audit

# --- GCA005 safe.directory
reset_global; g safe.directory '*'
expect 1 "safe.directory=* fails" audit
contains "MEDIUM GCA005" "GCA005 reported"
reset_global; g safe.directory /srv/repo
expect 0 "specific safe.directory passes" audit

# --- GCA006 protocol
reset_global; g protocol.ext.allow always
expect 1 "protocol.ext.allow=always fails" audit
contains "HIGH   GCA006" "ext reported as HIGH"
reset_global; g protocol.file.allow always
expect 1 "protocol.file.allow=always fails" audit
contains "MEDIUM GCA006" "file reported as MEDIUM"
reset_global; g protocol.allow always
expect 1 "protocol.allow=always fails" audit
reset_global; g protocol.file.allow user
expect 0 "protocol.file.allow=user passes" audit

# --- GCA007 plaintext transports
reset_global; git remote set-url origin "http://git.example.com/r.git"
expect 1 "http:// remote fails" audit
contains "MEDIUM GCA007" "GCA007 reported"
git remote set-url origin "git://git.example.com/r.git"
expect 1 "git:// remote fails" audit
git remote set-url origin "http://localhost:3000/r.git"
expect 0 "http://localhost remote passes" audit
git remote set-url origin "https://git.example.com/r.git"
g url."http://mirror.example/".insteadOf "https://git.example.com/"
expect 1 "insteadOf rewriting to http:// fails" audit
contains "GCA007" "rewrite target checked"
reset_global; g url."https://mirror.example/".insteadOf "http://git.example.com/"
expect 0 "insteadOf rewriting http to https passes" audit
git remote remove origin

# --- GCA008 fsckObjects
reset_global; g fetch.fsckObjects false
expect 0 "fsckObjects=false is LOW, passes default threshold" audit
contains "LOW    GCA008" "GCA008 reported"
expect 1 "--fail-on low fails on LOW" audit --fail-on low
expect 1 "--fail-on=low form works" audit --fail-on=low
reset_global
expect 0 "strict on clean config passes default threshold" audit --strict
contains "transfer.fsckObjects: not enabled" "strict reports missing fsckObjects"
expect 1 "GIT_CONFIG_AUDIT_STRICT + FAIL_ON env vars work" env GIT_CONFIG_AUDIT_STRICT=1 GIT_CONFIG_AUDIT_FAIL_ON=low ${TEST_SHELL:-sh} "$TOOL"
g transfer.fsckObjects true
expect 0 "strict with fsckObjects enabled" audit --strict --fail-on low
contains "no risky settings found" "strict clean summary"

# --- GCA009 hooksPath
reset_global; g core.hooksPath "$WORK/hooks"
expect 0 "global hooksPath is INFO only" audit
contains "INFO   GCA009" "GCA009 reported"
expect 1 "--fail-on info fails on INFO" audit --fail-on info
reset_global; git config core.hooksPath .githooks
expect 0 "local hooksPath not reported" audit
lacks "GCA009" "no GCA009 for local scope"
git config --unset core.hooksPath

# --- GCA010 sshCommand
reset_global; g core.sshCommand "ssh -o StrictHostKeyChecking=no"
expect 1 "StrictHostKeyChecking=no fails" audit
contains "HIGH   GCA010" "GCA010 reported"
reset_global; g core.sshCommand "ssh -o UserKnownHostsFile=/dev/null -i ~/.ssh/k"
expect 1 "UserKnownHostsFile=/dev/null fails" audit
reset_global; g core.sshCommand "ssh -i ~/.ssh/work_key"
expect 0 "plain sshCommand passes" audit

# --- GCA011 protectNTFS/HFS
reset_global; g core.protectNTFS false
expect 1 "core.protectNTFS=false fails" audit
contains "MEDIUM GCA011" "GCA011 reported"

# --- scopes, --file, options
reset_global; git config http.sslVerify false
expect 1 "local repo config is audited" audit
contains "\[local " "local scope shown"
expect 0 "-C outside the repo does not see local config" audit -C "$WORK"
git config --unset http.sslVerify
printf '[credential]\n\thelper = store\n[http]\n\tsslVerify = false\n' > "$WORK/team.gitconfig"
expect 1 "--file audits a standalone file" audit --file "$WORK/team.gitconfig"
contains "2 finding(s): 2 high" "--file counts both findings"
expect 1 "--no-origin still fails" audit --file "$WORK/team.gitconfig" --no-origin
lacks "team.gitconfig" "--no-origin hides file path"
expect 0 "--fail-on never always exits 0" audit --file "$WORK/team.gitconfig" --fail-on never
expect 1 "--quiet still fails" audit --file "$WORK/team.gitconfig" -q
lacks "finding(s)" "--quiet hides summary"
expect 1 "--fail-on high fails on HIGH" audit --file "$WORK/team.gitconfig" --fail-on high
reset_global; g safe.directory '*'
expect 0 "--fail-on high ignores MEDIUM" audit --fail-on high

# --- read-only: config unchanged after audit
reset_global; g http.sslVerify false; cp "$GIT_CONFIG_GLOBAL" "$WORK/before"
audit > /dev/null 2>&1
if cmp -s "$GIT_CONFIG_GLOBAL" "$WORK/before"; then ok "audit does not modify config"; else fail "audit modified config"; fi

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
