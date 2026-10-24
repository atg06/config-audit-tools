#!/bin/sh
# mail-auth-audit - flag weak anti-spoofing DNS records (SPF, DMARC, DKIM) of a domain.
# Read-only: reads record text from a file, or looks TXT records up with dig/nslookup.
# Usage: mail-auth-audit.sh [--file PATH]... | DOMAIN  [--dkim-selector S]...
#                           [--strict] [--fail-on LEVEL] [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
FILES=
DOMAIN=
SELECTORS=
STRICT=${MAIL_AUTH_AUDIT_STRICT:-0}
FAIL_ON=${MAIL_AUTH_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0
AWK=${AWK:-awk}
NL='
'

usage() {
    cat <<'USAGE'
Usage: mail-auth-audit.sh [options] DOMAIN
       mail-auth-audit.sh [options] --file PATH

Audits the anti-spoofing DNS records of a domain: SPF (RFC 7208), DMARC
(RFC 7489) and, if you name selectors, DKIM (RFC 6376). Read-only.

Input (choose one):
  DOMAIN, --domain D   look up TXT records of D, _dmarc.D and any DKIM
                       selectors with dig, or else nslookup (needs network)
  --file PATH          read record text from a file instead (offline, repeatable).
                       Accepted lines: zone-file style  name IN TXT "v=spf1 ..."
                       dig +short output, or just the bare record text.

Options:
  --dkim-selector S    also check DKIM selector S (repeatable)
  --strict             also report hardening advice (LOW)
  --fail-on LEVEL      exit 1 if any finding is at or above LEVEL:
                       high | medium (default) | low | info | never
  --no-origin          do not print file:line / dns name (safe to paste)
  -q, --quiet          print findings only, no summary line
  -V, --version        print version
  -h, --help           show this help

Environment: MAIL_AUTH_AUDIT_FAIL_ON=<level>, MAIL_AUTH_AUDIT_STRICT=1
USAGE
}

die() { printf 'mail-auth-audit: %s\n' "$1" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case $1 in
        --file) [ $# -ge 2 ] || die "--file needs a path"; FILES="$FILES$2$NL"; shift ;;
        --file=*) FILES="$FILES${1#--file=}$NL" ;;
        --domain) [ $# -ge 2 ] || die "--domain needs a name"; DOMAIN=$2; shift ;;
        --domain=*) DOMAIN=${1#--domain=} ;;
        --dkim-selector) [ $# -ge 2 ] || die "--dkim-selector needs a name"; SELECTORS="$SELECTORS $2"; shift ;;
        --dkim-selector=*) SELECTORS="$SELECTORS ${1#--dkim-selector=}" ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#--fail-on=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "mail-auth-audit $VERSION"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        -*) usage >&2; die "unknown option: $1" ;;
        *) [ -z "$DOMAIN" ] || die "only one DOMAIN allowed"; DOMAIN=$1 ;;
    esac
    shift
done

case $FAIL_ON in
    high) FAIL_RANK=4 ;; medium) FAIL_RANK=3 ;; low) FAIL_RANK=2 ;;
    info) FAIL_RANK=1 ;; never) FAIL_RANK=99 ;;
    *) die "invalid --fail-on level: $FAIL_ON (use high|medium|low|info|never)" ;;
esac

valid_name() { # letters, digits, dot, hyphen, underscore; must not start with - or .
    case $1 in ''|-*|.*|*[!A-Za-z0-9._-]*) return 1 ;; esac
    return 0
}
for _s in $SELECTORS; do valid_name "$_s" || die "invalid DKIM selector: $_s"; done

[ -n "$FILES" ] || [ -n "$DOMAIN" ] || { usage >&2; die "give a DOMAIN or --file PATH"; }
[ -z "$FILES" ] || [ -z "$DOMAIN" ] || die "use either DOMAIN or --file, not both"

TMP=
cleanup() { [ -z "$TMP" ] || rm -f "$TMP"; }
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

MODE=file
if [ -n "$DOMAIN" ]; then
    MODE=dns
    DOMAIN=${DOMAIN%.}
    valid_name "$DOMAIN" || die "invalid domain name: $DOMAIN"
    if command -v dig >/dev/null 2>&1; then TOOLNAME=dig
    elif command -v nslookup >/dev/null 2>&1; then TOOLNAME=nslookup
    else die "neither dig nor nslookup found; use --file with saved record text"
    fi
    TMP=$(mktemp 2>/dev/null || mktemp -t maatmp) || die "cannot create temp file"
    # lookup NAME: append "NAME TXT <line>" for every output line with a quoted string
    lookup() {
        if [ "$TOOLNAME" = dig ]; then
            _o=$(dig +time=5 +tries=1 TXT "$1" </dev/null 2>&1); _rc=$?
        else
            _o=$(nslookup -type=TXT "$1" </dev/null 2>&1); _rc=$?
        fi
        if [ "$TOOLNAME" = dig ]; then
            [ "$_rc" -eq 0 ] || die "dig failed for $1 (exit $_rc)"
            # plain dig (no +short) prints the status; +short would hide SERVFAIL behind an empty answer
            case $_o in
                *"status: NOERROR"*|*"status: NXDOMAIN"*) ;;
                *) die "DNS lookup for $1 did not return NOERROR or NXDOMAIN (network or resolver problem); not guessing" ;;
            esac
            printf '%s\n' "$_o" | while IFS= read -r _l; do
                case $_l in \;*) ;; *'"'*) printf '%s\n' "$_l" ;; esac
            done >> "$TMP"
        else
            case $_o in
                *"timed out"*|*"no servers could be reached"*|*"communications error"*|*"SERVFAIL"*|*"Server failed"*)
                    die "DNS lookup failed for $1 (network or resolver problem); not guessing" ;;
            esac
            printf '%s\n' "$_o" | while IFS= read -r _l; do
                case $_l in *'"'*) printf '%s TXT %s\n' "$1" "$_l" ;; esac
            done >> "$TMP"
        fi
    }
    lookup "$DOMAIN"
    lookup "_dmarc.$DOMAIN"
    for _s in $SELECTORS; do lookup "$_s._domainkey.$DOMAIN"; done
    set -- "$TMP"
else
    _chk=$FILES
    while [ -n "$_chk" ]; do
        _f=${_chk%%"$NL"*}; _chk=${_chk#*"$NL"}
        [ -f "$_f" ] && [ -r "$_f" ] || die "cannot read file: $_f"
    done
    OLDIFS=$IFS; IFS=$NL
    set -f
    # shellcheck disable=SC2086
    set -- $FILES
    set +f
    IFS=$OLDIFS
fi

# awk treats an operand like x=y as a variable assignment; make such paths explicit.
_n=$#
while [ "$_n" -gt 0 ]; do
    _a=$1; shift
    case $_a in /*|./*) ;; *=*) _a=./$_a ;; esac
    set -- "$@" "$_a"
    _n=$((_n - 1))
done

"$AWK" -v strict="$STRICT" -v origin="$SHOW_ORIGIN" -v quiet="$QUIET" \
       -v failrank="$FAIL_RANK" -v mode="$MODE" -v selectors="$SELECTORS" -v nfiles="$#" -v domain="$DOMAIN" '
function rank(l) { return l=="HIGH"?4:l=="MEDIUM"?3:l=="LOW"?2:1 }
function pol(p) { return p=="reject"?3:p=="quarantine"?2:p=="none"?1:0 }
function report(level, id, key, msg, org,   out) {
    out = sprintf("%-6s %s %s: %s", level, id, key, msg)
    if (origin && org != "") out = out " [" org "]"
    print out
    cnt[level]++; nf++
    if (rank(level) >= failrank) bad = 1
}
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
{
    line = $0
    if (FNR == 1) sub(/^\357\273\277/, "", line)
    sub(/\r$/, "", line)
    line = trim(line)
    if (line == "" || line ~ /^[;#]/) next
    name = ""; rest = line
    if (match(line, /^[^ \t"]+[ \t]+([0-9]+[ \t]+)?([Ii][Nn][ \t]+)?[Tt][Xx][Tt][ \t]+/)) {
        name = line; sub(/[ \t].*$/, "", name)
        rest = substr(line, RLENGTH + 1)
    } else if (match(line, /^[Tt][Xx][Tt][ \t]+/)) rest = substr(line, RLENGTH + 1)
    # join all quoted strings (RFC 7208 3.3: concatenated without spaces)
    t = ""; s = rest; q = 0
    while (match(s, /"[^"]*"/)) { t = t substr(s, RSTART + 1, RLENGTH - 2); s = substr(s, RSTART + RLENGTH); q = 1 }
    if (!q) t = rest
    t = trim(t)
    lt = tolower(t)
    org = (mode == "dns") ? "dns:" name : FILENAME ":" FNR
    if (lt ~ /^v=spf1([ \t]|$)/)      { nspf++; spf = t; spforg = org; spfname = name }
    else if (lt ~ /^v=dmarc1[ \t]*(;|$)/) { ndmarc++; dmarc = t; dmarcorg = org }
    # a v=-less record at a _domainkey name counts as DKIM: v= is optional (RFC 6376 3.6.1)
    else if (lt ~ /^v=dkim1[ \t]*(;|$)/ || (tolower(name) ~ /\._domainkey(\.|$)/ && lt ~ /(^|;)[ \t]*p[ \t]*=/))  { ndkim++; dk[ndkim] = t; dkorg[ndkim] = org; dkname[ndkim] = tolower(name) }
}
function check_spf(   n, i, a, term, q, m, look, hasall, allq, hasredir, ptr) {
    n = split(tolower(spf), a, /[ \t]+/)
    look = 0; hasall = 0; hasredir = 0; ptr = 0; allq = ""
    for (i = 2; i <= n; i++) {
        term = a[i]; if (term == "") continue
        q = "+"
        if (term ~ /^[-+~?]/) { q = substr(term, 1, 1); term = substr(term, 2) }
        m = term; sub(/[:\/=].*$/, "", m)
        if (term == "all") { if (!hasall) allq = q; hasall = 1 }
        else if (m == "include" || m == "a" || m == "mx" || m == "exists") look++
        else if (m == "ptr") { look++; ptr = 1 }
        else if (m == "redirect" && term ~ /=/) { hasredir = 1; look++ }
    }
    if (hasall && hasredir) look--   # redirect is ignored when "all" is present (RFC 7208 6.1)
    if (hasall && allq == "+") report("HIGH", "MAA003", "spf", "ends in +all (or bare all): every server on the internet passes SPF for this domain. Use ~all or -all", spforg)
    if (hasall && allq == "?") report("MEDIUM", "MAA004", "spf", "ends in ?all (neutral): SPF gives receivers no reason to reject spoofed mail. Use ~all or -all", spforg)
    if (!hasall && !hasredir) report("MEDIUM", "MAA006", "spf", "no all mechanism and no redirect: unlisted senders get the default result neutral (RFC 7208 4.7). End the record with ~all or -all", spforg)
    if (look > 10) report("MEDIUM", "MAA005", "spf", look " DNS-querying terms (include/a/mx/ptr/exists/redirect) in this record, limit is 10: receivers return permerror and SPF fails (RFC 7208 4.6.4). Nested includes are not followed, so the real count can be higher", spforg)
    if (ptr) report("LOW", "MAA008", "spf", "uses ptr, which RFC 7208 5.5 says SHOULD NOT be used (slow, unreliable)", spforg)
    if (strict + 0 && hasall && allq == "~") report("LOW", "MAA007", "spf", "ends in ~all (softfail); -all is stricter once all senders are listed (with an enforcing DMARC policy ~all is also common)", spforg)
}
function check_dmarc(   n, i, a, kv, k, v, tag, p) {
    n = split(dmarc, a, ";")
    for (i = 1; i <= n; i++) {
        kv = trim(a[i]); if (kv == "") continue
        k = kv; sub(/[ \t]*=.*$/, "", k); k = tolower(k)
        v = kv; sub(/^[^=]*=[ \t]*/, "", v)
        tag[k] = (k == "rua" || k == "ruf") ? trim(v) : tolower(trim(v))
    }
    p = ("p" in tag) ? tag["p"] : ""
    if (pol(p) == 0) {
        report("MEDIUM", "MAA016", "dmarc", "p tag missing or invalid (" (p == "" ? "absent" : "unknown value") "): record is ignored unless rua is valid, then it acts as p=none (RFC 7489 6.3, 6.6.3)", dmarcorg)
        p = "none"
    } else if (p == "none") {
        if (("rua" in tag) && tag["rua"] != "")
            report("LOW", "MAA012", "dmarc", "p=none only monitors; spoofed mail is still delivered. With rua set this is the first step (RFC 7489 7); move to quarantine, then reject, once reports look clean", dmarcorg)
        else
            report("MEDIUM", "MAA012", "dmarc", "p=none only monitors, and without rua you get no reports either; spoofed mail is still delivered. Add rua, then move to quarantine and reject", dmarcorg)
    }
    if (("pct" in tag) && tag["pct"] ~ /^[0-9]+$/ && tag["pct"] + 0 < 100 && p != "none")
        report("MEDIUM", "MAA013", "dmarc", "pct=" tag["pct"] ": policy applies to only that share of failing mail (RFC 7489 6.3); the rest gets the next weaker policy", dmarcorg)
    if (("sp" in tag) && pol(tag["sp"]) > 0 && pol(tag["sp"]) < pol(p))
        report("MEDIUM", "MAA015", "dmarc", "sp=" tag["sp"] " is weaker than p=" p ": subdomains can be spoofed more easily (RFC 7489 6.3)", dmarcorg)
    if (!("rua" in tag) || tag["rua"] == "")
        report("LOW", "MAA014", "dmarc", "no rua tag: you get no aggregate reports, so spoofing attempts and broken legitimate senders stay invisible", dmarcorg)
    if (strict + 0 && p == "quarantine")
        report("LOW", "MAA017", "dmarc", "p=quarantine; reject gives the strongest protection once reports are clean", dmarcorg)
}
function check_dkim(   i, a, n, j, kv, k, v, tag, keylen, found, ns, sel, s) {
    for (i = 1; i <= ndkim; i++) {
        split("", tag)
        n = split(dk[i], a, ";")
        for (j = 1; j <= n; j++) {
            kv = trim(a[j]); if (kv == "") continue
            k = kv; sub(/[ \t]*=.*$/, "", k); k = tolower(k)
            v = kv; sub(/^[^=]*=[ \t]*/, "", v)
            gsub(/[ \t]/, "", v)
            tag[k] = v
        }
        if (("p" in tag) && tag["p"] == "")
            report("INFO", "MAA021", "dkim", "empty p= means this key is revoked (RFC 6376 3.6.1); mail still signed with it fails. Revoking retired selectors is good practice", dkorg[i])
        else if (("p" in tag) && (!("k" in tag) || tolower(tag["k"]) == "rsa")) {
            keylen = length(tag["p"])
            # SPKI-wrapped RSA key: 1024 bit is ~216 base64 chars, 2048 bit ~392
            if (keylen < 210)
                report("MEDIUM", "MAA023", "dkim", "RSA key looks shorter than 1024 bits (" keylen " base64 characters; size is an estimate). Use 2048-bit keys", dkorg[i])
        }
        if (("t" in tag) && tag["t"] ~ /(^|:)y(:|$)/)
            report("LOW", "MAA022", "dkim", "t=y marks the domain as testing DKIM; receivers may ignore failures (RFC 6376 3.6.1)", dkorg[i])
    }
    ns = split(selectors, sel, " ")
    for (s = 1; s <= ns; s++) {
        found = 0
        for (i = 1; i <= ndkim; i++)
            if (dkname[i] == "" || index(dkname[i], tolower(sel[s]) "._domainkey.") == 1) found = 1
        if (!found) report("MEDIUM", "MAA020", "dkim", "no DKIM record found for selector " sel[s] ": mail signed with it cannot be verified", "")
    }
}
END {
    if (nspf == 0) report("MEDIUM", "MAA001", "spf", "no SPF record (v=spf1) found: receivers cannot tell which servers may send for this domain", "")
    else if (nspf > 1) report("MEDIUM", "MAA002", "spf", nspf " SPF records found; RFC 7208 4.5 says more than one is a permerror, so SPF fails. Merge them into one", spforg)
    else check_spf()
    aname = (domain != "") ? domain : spfname
    sub(/\.$/, "", aname)
    if (ndmarc == 0 && aname != "" && split(aname, lab, ".") > 2)
        report("INFO", "MAA019", "dmarc", "no _dmarc record at " aname " (more than two labels): it may inherit the parent domain policy (RFC 7489 6.6.3); audit the parent domain too. The organizational domain is not computed (no public suffix list)", "")
    else if (ndmarc == 0) report("MEDIUM", "MAA010", "dmarc", "no DMARC record (v=DMARC1) found at _dmarc.<domain>: receivers have no policy for spoofed mail", "")
    else if (ndmarc > 1) report("MEDIUM", "MAA011", "dmarc", ndmarc " DMARC records found; RFC 7489 6.6.3 says all are discarded, so there is no policy. Keep exactly one", dmarcorg)
    else check_dmarc()
    check_dkim()
    if (!quiet) {
        if (nf == 0) printf "mail-auth-audit: no weak anti-spoofing records found in %d %s\n", nfiles, (mode == "dns" ? "lookup" : "file(s)")
        else printf "mail-auth-audit: %d finding(s): %d high, %d medium, %d low, %d info\n", nf, cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"]
    }
    exit bad + 0
}
' "$@"
_rc=$?
[ "$_rc" -le 1 ] || die "internal error (awk exit $_rc)"
exit "$_rc"
