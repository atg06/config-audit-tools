#!/bin/sh
# ssh-config-audit - flag risky settings in OpenSSH *client* config files.
# Read-only and static: it never runs ssh, never executes ProxyCommand /
# Match exec, and never opens private key files.
# Usage: ssh-config-audit.sh [--file PATH]... [--system] [--include-dir DIR]
#                            [--strict] [--fail-on LEVEL] [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
FILES=
SYSTEM=0
INCLUDE_DIR=
STRICT=${SSH_CONFIG_AUDIT_STRICT:-0}
FAIL_ON=${SSH_CONFIG_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0
AWK=${AWK:-awk}
NL='
'

usage() {
    cat <<'USAGE'
Usage: ssh-config-audit.sh [options]

Statically audits OpenSSH client config (default: ~/.ssh/config, following
Include) for settings that weaken host authentication or expose your agent,
X11 display or forwarded ports. Nothing is executed and no keys are read.

Options:
  --file PATH        audit this config file (repeatable; replaces the default)
  --system           also audit /etc/ssh/ssh_config and %PROGRAMDATA%\ssh\ssh_config
  --include-dir DIR  base dir for relative Include paths in --file configs
                     (default: ~/.ssh, as ssh does for user configs)
  --strict           also report missing recommended hardening (LOW)
  --fail-on LEVEL    exit 1 if any finding is at or above LEVEL:
                     high | medium (default) | low | info | never
  --no-origin        do not print file:line and Host context (safe to paste)
  -q, --quiet        print findings only, no summary line
  -V, --version      print version
  -h, --help         show this help

Environment: SSH_CONFIG_AUDIT_FAIL_ON=<level>, SSH_CONFIG_AUDIT_STRICT=1
USAGE
}

die() { printf 'ssh-config-audit: %s\n' "$1" >&2; exit 2; }

add_file() { FILES="$FILES$1$NL"; }

while [ $# -gt 0 ]; do
    case $1 in
        --file) [ $# -ge 2 ] || die "--file needs a path"; add_file "u:$2"; shift ;;
        --file=*) add_file "u:${1#--file=}" ;;
        --system) SYSTEM=1 ;;
        --include-dir) [ $# -ge 2 ] || die "--include-dir needs a directory"; INCLUDE_DIR=$2; shift ;;
        --include-dir=*) INCLUDE_DIR=${1#--include-dir=} ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#--fail-on=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "ssh-config-audit $VERSION"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done

case $FAIL_ON in
    high) FAIL_RANK=4 ;; medium) FAIL_RANK=3 ;; low) FAIL_RANK=2 ;;
    info) FAIL_RANK=1 ;; never) FAIL_RANK=99 ;;
    *) die "invalid --fail-on level: $FAIL_ON (use high|medium|low|info|never)" ;;
esac
[ -z "$INCLUDE_DIR" ] || [ -d "$INCLUDE_DIR" ] || die "--include-dir is not a directory: $INCLUDE_DIR"

USER_BASE=${INCLUDE_DIR:-$HOME/.ssh}
EXPLICIT=1
if [ -z "$FILES" ]; then
    EXPLICIT=0
    [ -f "$HOME/.ssh/config" ] && add_file "u:$HOME/.ssh/config"
fi
if [ "$SYSTEM" = 1 ]; then
    [ -f /etc/ssh/ssh_config ] && add_file "s:/etc/ssh/ssh_config"
    if [ -n "${PROGRAMDATA:-}" ]; then
        _pd=$PROGRAMDATA
        command -v cygpath >/dev/null 2>&1 && _pd=$(cygpath -u "$PROGRAMDATA")
        [ -f "$_pd/ssh/ssh_config" ] && add_file "s:$_pd/ssh/ssh_config"
    fi
fi
if [ "$EXPLICIT" = 1 ]; then
    _old_ifs=$IFS; IFS=$NL
    for _f in $FILES; do
        [ -f "${_f#?:}" ] || { IFS=$_old_ifs; die "no such file: ${_f#?:}"; }
    done
    IFS=$_old_ifs
fi

WORK=$(mktemp -d 2>/dev/null || mktemp -d -t sshcfga) || die "cannot create temp dir"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT TERM
: > "$WORK/records"

# Phase 1: normalise one file into tab-separated records:
#   R <file> <line> <context> <keyword-lowercase> <keyword> <value>
#   I <context> <include patterns>
# The context is "global", "Host <patterns>" or "Match <criteria>".
PARSE='
BEGIN { FS = "\n"; ctx = start }
{
    line = $0
    sub(/\r$/, "", line)
    gsub(/\t/, " ", line)
    sub(/^ +/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") next
    kw = line; sub(/[ =].*$/, "", kw)
    val = substr(line, length(kw) + 1)
    sub(/^ */, "", val); sub(/^= */, "", val); sub(/ +$/, "", val)
    if (val ~ /^".*"$/ && val !~ /^".*".*"$/) val = substr(val, 2, length(val) - 2)
    k = tolower(kw)
    if (k == "host")  { ctx = "Host " val }
    if (k == "match") { ctx = "Match " val }
    if (k == "include") { print "I\t" ctx "\t" val; next }
    print "R\t" file "\t" NR "\t" ctx "\t" k "\t" kw "\t" val
}'

# flatten FILE CONTEXT DEPTH BASEDIR  (positional parameters are per call)
flatten() {
    [ "$3" -gt 16 ] && { printf 'ssh-config-audit: Include depth > 16 at %s, stopping\n' "$1" >&2; return; }
    "$AWK" -v file="$1" -v start="$2" "$PARSE" "$1" > "$WORK/d$3" || die "cannot read $1"
    while IFS= read -r _rec; do
        case $_rec in
            R*) printf '%s\n' "$_rec" >> "$WORK/records" ;;
            I*)
                _rest=${_rec#I	}
                _ictx=${_rest%%	*}
                _pats=${_rest#*	}
                set +f
                for _p in $_pats; do
                    case $_p in
                        "~/"*) _p="$HOME/${_p#\~/}" ;;
                        /*|?:[\\/]*) ;;
                        *) _p="$4/$_p" ;;
                    esac
                    for _inc in $_p; do
                        # Subshell: the recursion reuses this function's globals
                        # (_ictx, _rec, ...), which must survive for the next file.
                        if [ -f "$_inc" ]; then
                            ( flatten "$_inc" "$_ictx" $(($3 + 1)) "$4" ) || exit $?
                        fi
                    done
                done
                ;;
        esac
    done < "$WORK/d$3"
}

COUNT=0
_old_ifs=$IFS; IFS=$NL
for _f in $FILES; do
    IFS=$_old_ifs
    _path=${_f#?:}
    case $_f in
        s:*) _base=$(dirname "$_path") ;;
        *) _base=$USER_BASE ;;
    esac
    flatten "$_path" global 0 "$_base"
    COUNT=$((COUNT + 1))
    IFS=$NL
done
IFS=$_old_ifs

if [ "$COUNT" -eq 0 ]; then
    [ "$QUIET" = 1 ] || echo "ssh-config-audit: no ssh client config found (~/.ssh/config); nothing to audit"
    exit 0
fi

# Phase 2: checks.
CHECK='
BEGIN {
    FS = "\t"
    rank["HIGH"] = 4; rank["MEDIUM"] = 3; rank["LOW"] = 2; rank["INFO"] = 1
    n = split("3des-cbc aes128-cbc aes192-cbc aes256-cbc rijndael-cbc@lysator.liu.se " \
              "arcfour arcfour128 arcfour256 blowfish-cbc cast128-cbc des-cbc " \
              "diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 " \
              "diffie-hellman-group-exchange-sha1 hmac-md5 hmac-md5-96 " \
              "hmac-md5-etm@openssh.com hmac-md5-96-etm@openssh.com hmac-sha1-96 " \
              "hmac-sha1-96-etm@openssh.com ssh-rsa ssh-dss ssh-rsa-cert-v01@openssh.com " \
              "ssh-dss-cert-v01@openssh.com", w, " ")
    for (i = 1; i <= n; i++) weak[w[i]] = 1
    algokw["ciphers"]; algokw["kexalgorithms"]; algokw["macs"]; algokw["hostkeyalgorithms"]
    algokw["pubkeyacceptedalgorithms"]; algokw["pubkeyacceptedkeytypes"]
    algokw["casignaturealgorithms"]; algokw["hostbasedacceptedalgorithms"]
    algokw["hostbasedkeytypes"]
}
function broad(c,   t, m, i) {
    if (c == "global") return 1
    if (tolower(c) ~ /^match +all$/) return 1
    if (tolower(substr(c, 1, 5)) == "host ") {
        m = split(substr(c, 6), t, /[ ,]+/)
        for (i = 1; i <= m; i++) if (t[i] == "*") return 1
    }
    return 0
}
function report(level, id, msg) {
    nf++; cnt[level]++
    if (rank[level] >= failrank) bad = 1
    out = sprintf("%-6s %s %s %s: %s", level, id, $6, val, msg)
    if (origin) out = out " [" $4 "] " $2 ":" $3
    print out
}
{
    k = $5; val = $7; v = tolower(val); b = broad($4)
    # ssh uses the first value obtained; a later broad setting is shadowed.
    if (b && k != "host" && k != "match") { if (k in seenbroad) next; seenbroad[k] = 1 }
    if (k == "hashknownhosts" && v == "yes") hashed = 1
    if (k == "stricthostkeychecking" && (v == "no" || v == "off" || v == "false")) {
        report(b ? "HIGH" : "MEDIUM", "SCA001", "host key checking disabled; any server key is accepted (MITM risk). Use accept-new instead")
    } else if (k == "userknownhostsfile" && (index(" " v " ", " /dev/null ") || index(" " v " ", " nul "))) {
        report(b ? "HIGH" : "MEDIUM", "SCA002", "known_hosts discarded, so host keys are never verified (MITM risk)")
    } else if (k == "forwardagent" && v != "no" && v != "false") {
        report(b ? "HIGH" : "MEDIUM", "SCA003", b ? "agent forwarded to every host; root on any server can use your keys. Forward only to specific trusted hosts or use ProxyJump" : "agent forwarded; root on this host can use your keys while connected (consider ProxyJump)")
    } else if (k == "forwardx11trusted" && v == "yes") {
        report(b ? "HIGH" : "MEDIUM", "SCA004", "trusted X11 forwarding gives the server full access to your display (keylogging, screenshots)")
    } else if (k == "forwardx11" && v == "yes" && b) {
        report("MEDIUM", "SCA004", "X11 forwarded to every host; enable it only for hosts that need it")
    } else if (k in algokw) {
        list = v; sub(/^[+^]/, "", list)
        if (substr(v, 1, 1) != "-") {
            m = split(list, a, ","); bad_algos = ""
            for (i = 1; i <= m; i++) if (a[i] in weak) bad_algos = bad_algos (bad_algos == "" ? "" : ",") a[i]
            if (bad_algos != "") report(b ? "MEDIUM" : "LOW", "SCA005", "enables weak/legacy algorithm(s) " bad_algos (b ? " for every host; limit them to the hosts that need them" : "; keep only while this host requires it"))
        }
    } else if (k == "gatewayports" && v == "yes") {
        report("MEDIUM", "SCA006", "forwarded local ports are reachable from other machines on your network")
    } else if (k == "hashknownhosts" && v == "no") {
        report("LOW", "SCA007", "known_hosts stores host names in clear text (reveals where you connect)")
    } else if (k == "permitlocalcommand" && v == "yes") {
        report("INFO", "SCA008", "LocalCommand runs on every connection; review it")
    } else if (k == "match" && v ~ /(^| |!)exec /) {
        report("INFO", "SCA008", "runs a local command while evaluating config; review it")
    } else if (k == "knownhostscommand") {
        report("INFO", "SCA008", "host keys come from a command; make sure you trust it")
    }
}
END {
    if (strict && !hashed) {
        nf++; cnt["LOW"]++; if (rank["LOW"] >= failrank) bad = 1
        print "LOW    SCA007 HashKnownHosts: not enabled (--strict); consider HashKnownHosts yes"
    }
    if (!quiet) {
        if (nf == 0) print "ssh-config-audit: no risky settings found in " files " file(s)"
        else printf "ssh-config-audit: %d finding(s): %d high, %d medium, %d low, %d info\n", nf, cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"]
    }
    exit bad + 0
}'

"$AWK" -v failrank="$FAIL_RANK" -v origin="$SHOW_ORIGIN" -v strict="$STRICT" \
    -v quiet="$QUIET" -v files="$COUNT" "$CHECK" "$WORK/records"
_rc=$?
[ "$_rc" -le 1 ] || die "internal error (awk exit $_rc)"
exit "$_rc"
