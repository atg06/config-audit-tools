#!/bin/sh
# Tests for install.sh. Usage: sh tests/install.sh   (TEST_SHELL=dash dash tests/install.sh)
# Uses a throwaway HOME and prefix in a temp dir; never touches your real ~/.local/bin.

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
INSTALL="$ROOT/install.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t insttest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
mkdir -p "$HOME"
PATH_ORIG=$PATH
NAMES='push-email-guard git-config-audit ssh-config-audit npmrc-audit mail-auth-audit file-disguise-audit lookalike-domain-audit inbox-rule-audit'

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
check()    { if "$@"; then ok "$_desc"; else fail "$_desc"; fi; }
count_is() { _n=$(grep -c -- "$1" "$WORK/out"); if [ "$_n" -eq "$2" ]; then ok "$3"; else fail "$3 (got $_n, want $2)"; fi; }

inst() { ${TEST_SHELL:-sh} "$INSTALL" "$@"; }
# snapshot DIR: sorted list of every path with its checksum (dirs listed too)
snapshot() { (cd "$1" && find . | LC_ALL=C sort | while IFS= read -r p; do
    if [ -f "$p" ]; then printf '%s %s\n' "$p" "$(cksum < "$p")"; else printf '%s\n' "$p"; fi
done); }
src_of() {
    case $1 in
        push-email-guard) echo "$ROOT/tools/push-email-guard/push-email-guard" ;;
        git-config-audit) echo "$ROOT/tools/git-config-audit/git-config-audit.sh" ;;
        ssh-config-audit) echo "$ROOT/tools/ssh-config-audit/ssh-config-audit.sh" ;;
        npmrc-audit) echo "$ROOT/tools/npmrc-audit/npmrc-audit.sh" ;;
        mail-auth-audit) echo "$ROOT/tools/mail-auth-audit/mail-auth-audit.sh" ;;
        file-disguise-audit) echo "$ROOT/tools/file-disguise-audit/file-disguise-audit.sh" ;;
        lookalike-domain-audit) echo "$ROOT/tools/lookalike-domain-audit/lookalike-domain-audit.sh" ;;
        inbox-rule-audit) echo "$ROOT/tools/inbox-rule-audit/inbox-rule-audit.sh" ;;
    esac
}
all_installed() { # all_installed DIR: every tool present, executable, identical to source
    for _n in $NAMES; do
        [ -f "$1/$_n" ] && [ -x "$1/$_n" ] && cmp -s "$1/$_n" "$(src_of "$_n")" || return 1
    done
}
none_installed() { for _n in $NAMES; do [ ! -e "$1/$_n" ] || return 1; done; }

cd "$WORK" || exit 2   # run from elsewhere: install.sh must find its own directory

# --- CLI basics
expect 0 "-h exits 0" inst -h
contains "Usage:" "-h prints usage"
expect 0 "--help exits 0" inst --help
expect 2 "unknown option exits 2" inst --bogus
expect 2 "--prefix without a value exits 2" inst --prefix
: > "$WORK/afile"
expect 2 "--prefix pointing to a file exits 2" inst --prefix "$WORK/afile"
expect 2 "no HOME and no --prefix exits 2" env HOME= ${TEST_SHELL:-sh} "$INSTALL"
contains "HOME is not set" "missing HOME is explained"

# --- dry run writes nothing
BIN="$HOME/.local/bin"
snapshot "$HOME" > "$WORK/snap1"
expect 0 "--dry-run exits 0" inst --dry-run
snapshot "$HOME" > "$WORK/snap2"
_desc="--dry-run creates no files or directories in HOME"; check cmp -s "$WORK/snap1" "$WORK/snap2"
_desc="--dry-run does not create ~/.local"; check test ! -e "$HOME/.local"
count_is "would install" 8 "--dry-run lists all eight tools"
contains "would create directory $BIN" "--dry-run mentions the default prefix"
expect 0 "--dry-run --prefix exits 0" inst --dry-run --prefix "$WORK/dry"
_desc="--dry-run --prefix does not create the prefix"; check test ! -e "$WORK/dry"

# --- install (default prefix)
PATH=$PATH_ORIG
expect 0 "install into default ~/.local/bin exits 0" inst
_desc="all eight tools installed, executable and identical to source"; check all_installed "$BIN"
_desc="installed names have no .sh suffix"; check test ! -e "$BIN/git-config-audit.sh" -a ! -e "$BIN/ssh-config-audit.sh"
contains "installed 8, up to date 0, left alone 0" "install summary"
contains "is not on your PATH" "PATH hint printed when prefix is not on PATH"
_desc="no shell profile written"; check test ! -e "$HOME/.profile" -a ! -e "$HOME/.bashrc" -a ! -e "$HOME/.zshrc"
_n=$(ls -A "$BIN" | wc -l | tr -d ' ')
if [ "$_n" -eq 8 ]; then ok "no temp files left in prefix"; else fail "no temp files left in prefix (found $_n entries)"; fi
expect 0 "installed git-config-audit runs" "$BIN/git-config-audit" --version
contains "git-config-audit 0.1.0" "installed git-config-audit reports 0.1.0"
expect 0 "installed ssh-config-audit runs" "$BIN/ssh-config-audit" --version
contains "ssh-config-audit 0.1.0" "installed ssh-config-audit reports 0.1.0"
expect 0 "installed push-email-guard runs" "$BIN/push-email-guard" --version
contains "push-email-guard 0.1.0" "installed push-email-guard reports 0.1.0"

# --- idempotent reinstall
snapshot "$BIN" > "$WORK/snap1"
expect 0 "reinstall exits 0" inst
count_is "^up to date:" 8 "reinstall reports all tools up to date"
contains "installed 0, up to date 8" "reinstall summary"
snapshot "$BIN" > "$WORK/snap2"
_desc="reinstall changes nothing"; check cmp -s "$WORK/snap1" "$WORK/snap2"

# --- PATH hint only when needed
expect 0 "install with prefix on PATH exits 0" env PATH="$BIN:$PATH_ORIG" ${TEST_SHELL:-sh} "$INSTALL"
lacks "is not on your PATH" "no PATH hint when prefix is on PATH"

# --- outdated copy is replaced
printf '# old\n' >> "$BIN/git-config-audit"
expect 0 "reinstall over an outdated copy exits 0" inst
contains "install .*git-config-audit.sh -> $BIN/git-config-audit" "outdated copy is reinstalled"
_desc="outdated copy now identical to source"; check all_installed "$BIN"

# --- --prefix forms
P1="$WORK/p1"; P2="$WORK/p 2"
expect 0 "--prefix DIR (new dir, trailing slash) exits 0" inst --prefix "$P1/"
_desc="--prefix DIR installs there"; check all_installed "$P1"
expect 0 "--prefix=DIR with a space in it exits 0" inst --prefix="$P2"
_desc="--prefix=DIR installs there"; check all_installed "$P2"

# --- a foreign file with the same name is never overwritten
P3="$WORK/p3"; mkdir -p "$P3"
printf '#!/bin/sh\necho not ours\n' > "$P3/ssh-config-audit"
expect 1 "install next to a foreign file exits 1" inst --prefix "$P3"
contains "left alone" "foreign file reported as left alone"
_desc="foreign file content unchanged"; check grep -q "not ours" "$P3/ssh-config-audit"
_desc="other tools still installed"; check test -x "$P3/push-email-guard" -a -x "$P3/git-config-audit"

# --- uninstall: dry run, real, leaves others alone
printf 'keep me\n' > "$BIN/mytool"
mkdir -p "$BIN/subdir"
snapshot "$BIN" > "$WORK/snap1"
expect 0 "--uninstall --dry-run exits 0" inst --uninstall --dry-run
count_is "would remove" 8 "--uninstall --dry-run lists eight removals"
snapshot "$BIN" > "$WORK/snap2"
_desc="--uninstall --dry-run removes nothing"; check cmp -s "$WORK/snap1" "$WORK/snap2"
expect 0 "--uninstall exits 0" inst --uninstall
contains "removed 8, not installed 0, left alone 0" "uninstall summary"
_desc="uninstall removed all eight tools"; check none_installed "$BIN"
_desc="uninstall left other files and dirs alone"; check test -f "$BIN/mytool" -a -d "$BIN/subdir"
_desc="uninstall left the prefix directory"; check test -d "$BIN"
expect 0 "second --uninstall exits 0" inst --uninstall
count_is "not installed:" 8 "second uninstall reports nothing installed"
expect 1 "uninstall with a foreign file exits 1" inst --uninstall --prefix "$P3"
_desc="uninstall keeps the foreign file"; check grep -q "not ours" "$P3/ssh-config-audit"
_desc="uninstall still removes our tools next to it"; check test ! -e "$P3/push-email-guard" -a ! -e "$P3/git-config-audit"
expect 0 "uninstall of a prefix that does not exist exits 0" inst --uninstall --prefix "$WORK/never"
_desc="uninstall does not create the prefix"; check test ! -e "$WORK/never"

# --- missing source fails clearly, before writing anything
FAKE="$WORK/fake"
mkdir -p "$FAKE/tools/push-email-guard" "$FAKE/tools/git-config-audit"
cp "$INSTALL" "$FAKE/install.sh"
cp "$ROOT/tools/push-email-guard/push-email-guard" "$FAKE/tools/push-email-guard/"
cp "$ROOT/tools/git-config-audit/git-config-audit.sh" "$FAKE/tools/git-config-audit/"
expect 2 "missing source exits 2" ${TEST_SHELL:-sh} "$FAKE/install.sh" --prefix "$WORK/p4"
contains "missing source file: .*ssh-config-audit.sh" "missing source is named"
_desc="nothing installed when a source is missing"; check test ! -e "$WORK/p4"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
