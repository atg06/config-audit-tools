#!/bin/sh
# npmrc-audit - flag risky settings in .npmrc files (npm/pnpm/yarn classic).
# Read-only and static: it never runs npm and never prints secret values.
# Usage: npmrc-audit.sh [--file PATH]... [--strict] [--fail-on LEVEL]
#                       [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
FILES=
STRICT=${NPMRC_AUDIT_STRICT:-0}
FAIL_ON=${NPMRC_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0
AWK=${AWK:-awk}
NL='
'

usage() {
    cat <<'USAGE'
Usage: npmrc-audit.sh [options]

Statically audits .npmrc files (default: ~/.npmrc and ./.npmrc) for plaintext
auth tokens, disabled TLS checks, plain-http registries and credentials in
URLs. Secret values are never printed. Nothing is executed.

Options:
  --file PATH      audit this file (repeatable; replaces the default)
  --strict         also report missing recommended hardening (LOW)
  --fail-on LEVEL  exit 1 if any finding is at or above LEVEL:
                   high | medium (default) | low | info | never
  --no-origin      do not print file:line (safe to paste)
  -q, --quiet      print findings only, no summary line
  -V, --version    print version
  -h, --help       show this help

Environment: NPMRC_AUDIT_FAIL_ON=<level>, NPMRC_AUDIT_STRICT=1
USAGE
}

die() { printf 'npmrc-audit: %s\n' "$1" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case $1 in
        --file) [ $# -ge 2 ] || die "--file needs a path"; FILES="$FILES$2$NL"; shift ;;
        --file=*) FILES="$FILES${1#--file=}$NL" ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#--fail-on=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "npmrc-audit $VERSION"; exit 0 ;;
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

if [ -z "$FILES" ]; then
    [ -f "$HOME/.npmrc" ] && FILES="$HOME/.npmrc$NL"
    if [ -f ./.npmrc ] && [ "$(pwd)" != "$HOME" ]; then FILES="$FILES./.npmrc$NL"; fi
else
    _chk=$FILES
    while [ -n "$_chk" ]; do
        _f=${_chk%%"$NL"*}; _chk=${_chk#*"$NL"}
        [ -f "$_f" ] || die "cannot read file: $_f"
    done
fi

if [ -z "$FILES" ]; then
    [ "$QUIET" -eq 1 ] || echo "npmrc-audit: no .npmrc found (looked in ~/.npmrc and ./.npmrc)"
    exit 0
fi

# Split on newline only, so paths with spaces survive.
OLDIFS=$IFS; IFS=$NL
set -f
# shellcheck disable=SC2086
set -- $FILES
set +f
IFS=$OLDIFS

"$AWK" -v strict="$STRICT" -v origin="$SHOW_ORIGIN" -v quiet="$QUIET" \
       -v failrank="$FAIL_RANK" -v nfiles="$#" '
function rank(l) { return l=="HIGH"?4:l=="MEDIUM"?3:l=="LOW"?2:1 }
function report(level, id, key, msg,   out) {
    out = sprintf("%-6s %s %s: %s", level, id, key, msg)
    if (origin) out = out " [" FILENAME ":" FNR "]"
    print out
    cnt[level]++; nf++
    if (rank(level) >= failrank) bad = 1
}
{
    line = $0
    if (FNR == 1) sub(/^\357\273\277/, "", line)
    sub(/\r$/, "", line)
    sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
    if (line == "" || line ~ /^[;#]/) next
    eq = index(line, "=")
    if (eq == 0) next
    key = substr(line, 1, eq - 1); val = substr(line, eq + 1)
    sub(/[ \t]+$/, "", key); sub(/^[ \t]+/, "", val)
    if (val ~ /^".*"$/ || val ~ /^\047.*\047$/) val = substr(val, 2, length(val) - 2)
    lkey = tolower(key); lval = tolower(val)
    isref = (val ~ /\$\{[^}]*\}/)
    iscred = (lkey ~ /(^|:)_(authtoken|auth|password)$/)

    if (iscred && val != "" && !isref)
        report("HIGH", "NPA001", key, "plaintext credential stored in file (value hidden). Use ${NPM_TOKEN} from the environment or a credential helper")
    if (lkey == "strict-ssl" && lval == "false")
        report("HIGH", "NPA002", key, "TLS certificate checks disabled; registry traffic can be intercepted. Fix the CA with cafile= instead")
    if ((lkey == "registry" || lkey ~ /^@[^:]+:registry$/) && lval ~ /^http:\/\// \
        && lval !~ /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:\/]|$)/)
        report("MEDIUM", "NPA003", key, "registry uses plain http; packages and tokens can be read or altered in transit. Use https")
    if (!iscred && val ~ /:\/\/[^\/@ ]+:[^\/@ ]*@/)
        report("HIGH", "NPA004", key, "credentials embedded in a URL (value hidden). Use an environment variable reference instead")
    if (lkey == "audit" && lval == "false")
        report("LOW", "NPA005", key, "npm audit disabled; known-vulnerable dependencies will not be reported")
    if (lkey == "ignore-scripts" && lval == "true") safe = 1
}
END {
    if (strict + 0 && !safe) {
        print "LOW    NPA006 ignore-scripts: not set to true; dependency install scripts run on install (set per project if your builds allow it)"
        cnt["LOW"]++; nf++
        if (2 >= failrank) bad = 1
    }
    if (!quiet) {
        if (nf == 0) printf "npmrc-audit: no risky settings found in %d file(s)\n", nfiles
        else printf "npmrc-audit: %d finding(s): %d high, %d medium, %d low, %d info\n", nf, cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"]
    }
    exit bad + 0
}
' "$@"
_rc=$?
[ "$_rc" -le 1 ] || die "internal error (awk exit $_rc)"
exit "$_rc"
