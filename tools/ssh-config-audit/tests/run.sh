#!/bin/sh
# Test suite for ssh-config-audit. Usage: sh tests/run.sh
# Uses a throwaway HOME and fake config files; never reads your real ~/.ssh.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../ssh-config-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t scatest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
mkdir -p "$HOME/.ssh/conf.d"
unset SSH_CONFIG_AUDIT_FAIL_ON SSH_CONFIG_AUDIT_STRICT PROGRAMDATA
CFG="$HOME/.ssh/config"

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

audit() { ${TEST_SHELL:-sh} "$TOOL" "$@"; }
cfg() { printf "$@" > "$CFG"; }

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "--version exits 0" audit --version
expect 2 "unknown option exits 2" audit --bogus
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme
expect 2 "missing --file exits 2" audit --file "$WORK/nope"
expect 2 "--include-dir that is not a dir exits 2" audit --include-dir "$WORK/nope"

# --- no config / clean config
expect 0 "no ~/.ssh/config exits 0" audit
contains "no ssh client config found" "missing config is reported"
cfg 'Host github.com\n  User git\n  IdentityFile ~/.ssh/id_ed25519\n  IdentitiesOnly yes\nHost *\n  StrictHostKeyChecking accept-new\n  HashKnownHosts yes\n'
expect 0 "clean config passes" audit
contains "no risky settings found in 1 file" "clean summary"

# --- SCA001 StrictHostKeyChecking
cfg 'Host *\n  StrictHostKeyChecking no\n'
expect 1 "StrictHostKeyChecking no under Host * fails" audit
contains "HIGH   SCA001" "broad SCA001 is HIGH"
contains "\[Host \*\] .*config:2" "context and file:line printed"
cfg 'Host lab\n  StrictHostKeyChecking off\n'
expect 1 "StrictHostKeyChecking off for one host fails" audit
contains "MEDIUM SCA001" "host-specific SCA001 is MEDIUM"
cfg 'STRICTHOSTKEYCHECKING=No\n'
expect 1 "keyword=value form and case-insensitivity" audit
contains "HIGH   SCA001" "top-level setting is broad"
cfg 'StrictHostKeyChecking accept-new\n'
expect 0 "accept-new passes" audit

# --- SCA002 UserKnownHostsFile
cfg 'Host *\n  UserKnownHostsFile /dev/null\n'
expect 1 "UserKnownHostsFile /dev/null fails" audit
contains "HIGH   SCA002" "SCA002 reported"
cfg 'Host win\n  UserKnownHostsFile NUL\n'
expect 1 "UserKnownHostsFile NUL (Windows) fails" audit
contains "MEDIUM SCA002" "NUL detected"
cfg 'UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2\n'
expect 0 "normal known_hosts passes" audit

# --- SCA003 ForwardAgent
cfg 'Host *\n  ForwardAgent yes\n'
expect 1 "ForwardAgent yes under Host * fails" audit
contains "HIGH   SCA003" "broad ForwardAgent is HIGH"
cfg 'Host * !untrusted\n  ForwardAgent yes\n'
expect 1 "Host * with negation is still broad" audit
contains "HIGH   SCA003" "negated pattern list still HIGH"
cfg 'Host bastion\n  ForwardAgent yes\n'
expect 1 "ForwardAgent for one host is MEDIUM" audit
contains "MEDIUM SCA003" "host-specific ForwardAgent is MEDIUM"
expect 0 "--fail-on high ignores MEDIUM" audit --fail-on high
cfg 'Host *.example.com\n  ForwardAgent $SSH_AUTH_SOCK\n'
expect 1 "ForwardAgent with socket path detected" audit
contains "MEDIUM SCA003" "wildcard domain pattern is not broad"
cfg 'Match all\n  ForwardAgent yes\n'
expect 1 "Match all is broad" audit
contains "HIGH   SCA003" "Match all reported HIGH"
cfg 'ForwardAgent no\nHost *\n  ForwardAgent yes\n'
expect 0 "earlier global value shadows later Host * (first value wins)" audit
cfg 'Host *\n  ForwardAgent no\n'
expect 0 "ForwardAgent no passes" audit

# --- SCA004 X11
cfg 'Host *\n  ForwardX11Trusted yes\n'
expect 1 "ForwardX11Trusted yes fails" audit
contains "HIGH   SCA004" "SCA004 HIGH"
cfg 'Host *\n  ForwardX11 yes\n'
expect 1 "ForwardX11 yes for all hosts fails" audit
contains "MEDIUM SCA004" "broad ForwardX11 MEDIUM"
cfg 'Host gui\n  ForwardX11 yes\n'
expect 0 "ForwardX11 for one host passes" audit

# --- SCA005 weak algorithms
cfg 'Host old-switch\n  HostKeyAlgorithms +ssh-rsa\n  KexAlgorithms +diffie-hellman-group1-sha1\n'
expect 0 "host-scoped legacy algorithms are LOW only" audit
contains "LOW    SCA005" "host-scoped SCA005 is LOW"
contains "SCA005 HostKeyAlgorithms +ssh-rsa" "HostKeyAlgorithms flagged"
contains "algorithm(s) diffie-hellman-group1-sha1" "weak KEX named"
cfg 'Ciphers aes128-ctr,AES256-CBC,chacha20-poly1305@openssh.com\nMACs hmac-sha2-256,hmac-md5\n'
expect 1 "weak cipher/MAC for all hosts fails" audit
contains "MEDIUM SCA005" "broad SCA005 is MEDIUM"
contains "algorithm(s) aes256-cbc" "only the weak cipher is named"
contains "algorithm(s) hmac-md5" "weak MAC named"
cfg 'Ciphers -aes128-cbc,3des-cbc\n'
expect 0 "removing algorithms (-list) passes" audit
cfg 'PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512\n'
expect 0 "modern algorithm list passes" audit

# --- SCA006 / SCA007 / SCA008
cfg 'GatewayPorts yes\n'
expect 1 "GatewayPorts yes fails" audit
contains "MEDIUM SCA006" "SCA006 reported"
cfg 'HashKnownHosts no\n'
expect 0 "HashKnownHosts no is LOW, passes default threshold" audit
contains "LOW    SCA007" "SCA007 reported"
expect 1 "--fail-on low fails on LOW" audit --fail-on low
expect 1 "--fail-on=low form works" audit --fail-on=low
cfg 'Host x\n  User me\n'
expect 0 "strict on config without HashKnownHosts passes default threshold" audit --strict
contains "HashKnownHosts: not enabled" "strict reports HashKnownHosts"
expect 1 "SSH_CONFIG_AUDIT_STRICT + FAIL_ON env vars work" env SSH_CONFIG_AUDIT_STRICT=1 SSH_CONFIG_AUDIT_FAIL_ON=low ${TEST_SHELL:-sh} "$TOOL"
cfg 'HashKnownHosts yes\n'
expect 0 "strict with HashKnownHosts yes" audit --strict --fail-on low
cfg 'PermitLocalCommand yes\n'
expect 0 "PermitLocalCommand is INFO only" audit
contains "INFO   SCA008" "SCA008 reported"
expect 1 "--fail-on info fails on INFO" audit --fail-on info

# --- nothing is executed
cfg "Match exec \"touch $WORK/pwned-match\"\n  User x\nHost h\n  ProxyCommand touch $WORK/pwned-proxy\n  KnownHostsCommand touch $WORK/pwned-khc\nInclude \$(touch $WORK/pwned-include) \`touch $WORK/pwned-bt\`\n"
expect 0 "commands in config are only reported" audit
contains "INFO   SCA008 Match" "Match exec reported"
contains "INFO   SCA008 KnownHostsCommand" "KnownHostsCommand reported"
if ls "$WORK"/pwned-* >/dev/null 2>&1; then fail "a command from the config was executed"; else ok "no command from the config was executed"; fi

# --- Include handling
printf 'Host *\n  ForwardAgent yes\n' > "$HOME/.ssh/conf.d/10-all.conf"
printf 'Host db\n  GatewayPorts yes\n' > "$HOME/.ssh/conf.d/20-db.conf"
cfg 'Include conf.d/*.conf\n'
expect 1 "relative Include glob is followed" audit
contains "conf.d/10-all.conf:2" "first included file audited"
contains "conf.d/20-db.conf:2" "second included file audited"
cfg 'Include ~/.ssh/conf.d/20-db.conf\n'
expect 1 "~/ Include is followed" audit
contains "MEDIUM SCA006" "finding from ~ include"
cfg 'Host bastion\n  Include conf.d/10-all.conf\n'
expect 1 "Include inside a Host block" audit
contains "\[Host \*\]" "Host lines inside included file start a new block"
printf 'User x\n' > "$HOME/.ssh/conf.d/30-plain.conf"
cfg 'Host bastion\n  Include conf.d/30-plain.conf\n  ForwardAgent yes\n'
expect 1 "context continues after Include" audit
contains "MEDIUM SCA003" "Host context kept"
printf 'Include conf.d/loop.conf\n' > "$HOME/.ssh/conf.d/loop.conf"
cfg 'Include conf.d/loop.conf\n'
expect 0 "Include loop stops at depth limit" audit
contains "Include depth > 16" "depth limit reported"
cfg 'Include conf.d/does-not-exist-*.conf\n'
expect 0 "unmatched Include glob is ignored" audit
mkdir -p "$WORK/team"
printf 'Include extra.conf\n' > "$WORK/team/ssh_config"
printf 'StrictHostKeyChecking no\n' > "$WORK/team/extra.conf"
expect 0 "--file resolves relative Include under ~/.ssh by default" audit --file "$WORK/team/ssh_config"
expect 1 "--include-dir changes the Include base" audit --file "$WORK/team/ssh_config" --include-dir "$WORK/team"
contains "extra.conf:1" "included file found via --include-dir"
printf 'Host foo\n  User x\n  Include conf.d/z.conf\n' > "$HOME/.ssh/conf.d/x.conf"
printf 'User y\n' > "$HOME/.ssh/conf.d/z.conf"
printf 'ForwardAgent yes\n' > "$HOME/.ssh/conf.d/y.conf"
cfg 'Include conf.d/x.conf conf.d/y.conf\n'
expect 1 "nested Include does not leak its block into the next file" audit
contains "HIGH   SCA003" "global ForwardAgent in second file stays HIGH"
lacks "SCA003.*\[Host foo\]" "second file not attributed to Host foo"

# --- CRLF, quoting, multiple files, output options
printf 'Host *\r\n  ForwardAgent "yes"\r\n' > "$WORK/crlf.conf"
expect 1 "CRLF line endings and quoted values" audit --file "$WORK/crlf.conf"
contains "ForwardAgent yes:" "quotes and CR stripped"
printf 'GatewayPorts yes\n' > "$WORK/b.conf"
expect 1 "multiple --file options" audit --file "$WORK/crlf.conf" --file "$WORK/b.conf"
contains "2 finding(s): 1 high, 1 medium" "findings from both files counted"
expect 1 "--no-origin still fails" audit --file "$WORK/crlf.conf" --no-origin
lacks "crlf.conf" "--no-origin hides file path"
lacks "\[Host" "--no-origin hides host context"
expect 1 "--quiet still fails" audit --file "$WORK/crlf.conf" -q
lacks "finding(s)" "--quiet hides summary"
expect 0 "--fail-on never always exits 0" audit --file "$WORK/crlf.conf" --fail-on never

# --- read-only
cfg 'Host *\n  ForwardAgent yes\n'; cp "$CFG" "$WORK/before"
audit > /dev/null 2>&1
if cmp -s "$CFG" "$WORK/before"; then ok "audit does not modify config"; else fail "audit modified config"; fi

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
