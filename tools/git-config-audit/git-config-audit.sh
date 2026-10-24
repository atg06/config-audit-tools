#!/bin/sh
# git-config-audit - flag risky settings in your effective git configuration.
# Read-only: it never changes config and never prints secret values.
# Usage: git-config-audit.sh [-C DIR] [--file PATH] [--strict] [--fail-on LEVEL]
#                            [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
DIR=.
FILE=
STRICT=${GIT_CONFIG_AUDIT_STRICT:-0}
FAIL_ON=${GIT_CONFIG_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0

usage() {
    cat <<'USAGE'
Usage: git-config-audit.sh [options]

Audits the effective git config (system + global + local, as seen from DIR)
for settings that weaken transport security, leak credentials or disable
built-in protections. Secret values are never printed.

Options:
  -C DIR           audit config as seen from DIR (default: current directory)
  --file PATH      audit a single config file instead of the effective config
  --strict         also report missing recommended hardening (LOW)
  --fail-on LEVEL  exit 1 if any finding is at or above LEVEL:
                   high | medium (default) | low | info | never
  --no-origin      do not print the file each setting comes from
  -q, --quiet      print findings only, no summary line
  -V, --version    print version
  -h, --help       show this help

Environment: GIT_CONFIG_AUDIT_FAIL_ON=<level>, GIT_CONFIG_AUDIT_STRICT=1
USAGE
}

die() { printf 'git-config-audit: %s\n' "$1" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case $1 in
        -C) [ $# -ge 2 ] || die "-C needs a directory"; DIR=$2; shift ;;
        --file) [ $# -ge 2 ] || die "--file needs a path"; FILE=$2; shift ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#*=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "git-config-audit $VERSION"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done

rank() {
    case $1 in
        high) echo 4 ;; medium) echo 3 ;; low) echo 2 ;; info) echo 1 ;;
        never) echo 99 ;; *) echo 0 ;;
    esac
}
FAIL_RANK=$(rank "$FAIL_ON")
[ "$FAIL_RANK" -gt 0 ] || die "invalid --fail-on level: $FAIL_ON"
command -v git >/dev/null 2>&1 || die "git not found in PATH"
[ -d "$DIR" ] || die "no such directory: $DIR"

if [ -n "$FILE" ]; then
    [ -f "$FILE" ] || die "no such file: $FILE"
    RAW=$(git config --file "$FILE" --list --show-scope --show-origin 2>&1) \
        || die "git could not read the config file (needs git >= 2.26)"
else
    RAW=$(git -C "$DIR" config --list --show-scope --show-origin 2>&1) \
        || die "git config failed (needs git >= 2.26)"
fi

TAB=$(printf '\t')
N_HIGH=0; N_MED=0; N_LOW=0; N_INFO=0; WORST=0; SEEN_FSCK=0

lower() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }

# Hide anything that looks like user[:password]@ inside URLs.
redact() { printf '%s' "$1" | sed 's#\(://\)[^/@[:space:]]*@#\1***@#g'; }

# report LEVEL ID KEY MESSAGE   (uses $scope and $origin of the current line)
report() {
    _lvl=$1; _id=$2; _key=$(redact "$3"); _msg=$4
    case $_lvl in
        HIGH) N_HIGH=$((N_HIGH + 1)) ;;
        MEDIUM) N_MED=$((N_MED + 1)) ;;
        LOW) N_LOW=$((N_LOW + 1)) ;;
        INFO) N_INFO=$((N_INFO + 1)) ;;
    esac
    _r=$(rank "$(lower "$_lvl")")
    [ "$_r" -gt "$WORST" ] && WORST=$_r
    if [ "$SHOW_ORIGIN" = 1 ] && [ -n "$origin" ]; then
        printf '%-6s %s %s: %s [%s %s]\n' "$_lvl" "$_id" "$_key" "$_msg" "$scope" "$(redact "$origin")"
    else
        printf '%-6s %s %s: %s [%s]\n' "$_lvl" "$_id" "$_key" "$_msg" "$scope"
    fi
}

is_false() {
    case $(lower "$1") in false|no|off|0) return 0 ;; esac
    return 1
}
is_true() {
    case $(lower "$1") in true|yes|on|1|'') return 0 ;; esac
    return 1
}

# URL with user:password@ (http, https, ftp, socks proxies, ...)
has_userpass() {
    printf '%s' "$1" | grep -Eq '://[^/@[:space:]:]+:[^/@[:space:]]+@'
}

while IFS= read -r line; do
    [ -n "$line" ] || continue
    scope=${line%%"$TAB"*}; rest=${line#*"$TAB"}
    origin=${rest%%"$TAB"*}; kv=${rest#*"$TAB"}
    case $kv in
        *=*) key=${kv%%=*}; val=${kv#*=} ;;
        *) key=$kv; val= ;;   # a bare boolean key means "true"
    esac
    # Section and variable names are case-insensitive; subsections are not.
    sect=$(lower "${key%%.*}")
    var=$(lower "${key##*.}")
    lval=$(lower "$val")

    # GCA003: credentials embedded in any key or value (remotes, insteadOf, proxies)
    if has_userpass "$key" || has_userpass "$val"; then
        report HIGH GCA003 "$key" "URL contains an embedded password/token; use a credential helper instead"
    fi

    case "$sect.$var" in
        http.sslverify)
            is_false "$val" && report HIGH GCA001 "$key" "TLS certificate verification disabled (MITM risk); use http.sslCAInfo for private CAs instead" ;;
        credential.helper)
            case $lval in
                store|store\ *|*credential-store*)
                    report HIGH GCA002 "$key" "credential-store keeps passwords/tokens in a plaintext file; use an OS keychain/manager helper" ;;
            esac ;;
        http.extraheader)
            case $lval in
                authorization:*|*token*:*)
                    report HIGH GCA004 "$key" "auth header stored in config (value hidden); prefer a credential helper" ;;
            esac ;;
        safe.directory)
            [ "$val" = "*" ] && report MEDIUM GCA005 "$key" "'*' disables the repository ownership check (CVE-2022-24765 protection)" ;;
        protocol.allow)
            if [ "$lval" != always ]; then
                :
            elif [ "$(lower "$key")" = protocol.allow ]; then
                report MEDIUM GCA006 "$key" "allows every transport, including ext:: and file:: for submodules"
            else
                proto=${key#*.}; proto=$(lower "${proto%.*}")
                case $proto in
                    ext) report HIGH GCA006 "$key" "ext:: transport runs arbitrary commands from URLs (e.g. via submodules)" ;;
                    file) report MEDIUM GCA006 "$key" "re-enables file:: for submodules (default is 'user' since CVE-2022-39253)" ;;
                    http|git) report MEDIUM GCA006 "$key" "unencrypted $proto:: transport explicitly allowed" ;;
                esac
            fi ;;
        core.sshcommand)
            case $lval in
                *stricthostkeychecking=no*|*stricthostkeychecking\ no*|*userknownhostsfile=/dev/null*|*userknownhostsfile\ /dev/null*|*userknownhostsfile=nul*|*userknownhostsfile\ nul*)
                    report HIGH GCA010 "$key" "SSH host key verification disabled (MITM risk)" ;;
            esac ;;
        core.protectntfs|core.protecthfs)
            is_false "$val" && report MEDIUM GCA011 "$key" "disables path-name protections against malicious repositories" ;;
        transfer.fsckobjects|fetch.fsckobjects|receive.fsckobjects)
            if is_false "$val"; then
                report LOW GCA008 "$key" "object integrity checks explicitly disabled"
            elif [ "$sect" = transfer ] && is_true "$val"; then
                SEEN_FSCK=1
            fi ;;
        core.hookspath)
            case $scope in
                global|system) report INFO GCA009 "$key" "hooks for every repository come from this path; make sure you trust it" ;;
            esac ;;
    esac

    # GCA007: plaintext transports in remotes, submodules or URL rewrites
    case "$sect.$var" in
        remote.url|remote.pushurl|submodule.url|url.insteadof|url.pushinsteadof)
            target=$val
            case $var in *insteadof) target=${key#*.}; target=${target%.*} ;; esac
            case $(lower "$target") in
                http://localhost[:/]*|http://localhost|http://127.0.0.1*|http://\[::1\]*) ;;
                http://*|git://*|ftp://*)
                    report MEDIUM GCA007 "$key" "unencrypted transport (${target%%://*}://); use https:// or ssh" ;;
            esac ;;
    esac
done <<END_OF_CONFIG
$RAW
END_OF_CONFIG

if [ "$STRICT" = 1 ] && [ "$SEEN_FSCK" = 0 ]; then
    scope=strict; origin=
    report LOW GCA008 transfer.fsckObjects "not enabled; 'git config --global transfer.fsckObjects true' verifies fetched objects"
fi

TOTAL=$((N_HIGH + N_MED + N_LOW + N_INFO))
if [ "$QUIET" = 0 ]; then
    if [ "$TOTAL" -eq 0 ]; then
        echo "git-config-audit: no risky settings found"
    else
        echo "git-config-audit: $TOTAL finding(s): $N_HIGH high, $N_MED medium, $N_LOW low, $N_INFO info"
    fi
fi
[ "$WORST" -ge "$FAIL_RANK" ] && exit 1
exit 0
