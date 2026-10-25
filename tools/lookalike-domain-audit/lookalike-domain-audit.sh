#!/bin/sh
# lookalike-domain-audit - flag phishing-style lookalike domains in a list of hosts or URLs.
# Offline and read-only: reads text only, never resolves, fetches or opens
# anything, and prints only the host (never paths, queries or userinfo).
# Needs only POSIX sh and awk.
# Usage: lookalike-domain-audit.sh [--trust DOMAIN] [--trust-file FILE] [FILE]...
#                                  [--strict] [--fail-on LEVEL] [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
INPUTS=
TRUST=
TRUST_FILES=
[ -n "${LOOKALIKE_DOMAIN_AUDIT_TRUST_FILE:-}" ] && TRUST_FILES="$LOOKALIKE_DOMAIN_AUDIT_TRUST_FILE
"
STRICT=${LOOKALIKE_DOMAIN_AUDIT_STRICT:-0}
FAIL_ON=${LOOKALIKE_DOMAIN_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0
NL='
'

usage() {
    cat <<'USAGE'
Usage: lookalike-domain-audit.sh [options] [FILE]...

Reads domains or URLs, one per line (from FILEs, or stdin when none or "-"),
and flags phishing-style lookalikes: punycode/Unicode homographs, mixed
scripts, 0/o 1/l rn/m swaps, one-letter typos, TLD swaps, extra hyphens or
words, a trusted domain used as a subdomain of another domain, "user@" in
URLs and IP-literal hosts. Offline: nothing is resolved or fetched. Only
the host is printed, never paths, queries or credentials.

Options:
  FILE, --file FILE   input list (repeatable; "-" = stdin)
  --trust DOMAIN      a domain you trust, e.g. paypal.com (repeatable)
  --trust-file FILE   trusted domains, one per line (# comments allowed)
  --strict            also report deep subdomain chains and plain http:// (LOW)
  --fail-on LEVEL     exit 1 if any finding is at or above LEVEL:
                      high | medium (default) | low | info | never
  --no-origin         hide file:line (safe to paste)
  -q, --quiet         print findings only, no summary line
  -V, --version       print version
  -h, --help          show this help

Without a trusted list only the generic checks run (IP hosts, "@",
punycode/mixed scripts, odd characters).

Environment: LOOKALIKE_DOMAIN_AUDIT_FAIL_ON=<level>,
LOOKALIKE_DOMAIN_AUDIT_STRICT=1, LOOKALIKE_DOMAIN_AUDIT_TRUST_FILE=<file>
USAGE
}

die() { printf 'lookalike-domain-audit: %s\n' "$1" >&2; exit 2; }
clean() { printf '%s' "$1" | LC_ALL=C tr -c ' -~' '?'; }
add_input() {
    case $1 in *"$NL"*) die "file names containing a newline are not supported" ;; esac
    INPUTS="$INPUTS$1$NL"
}
add_trust_file() {
    case $1 in *"$NL"*) die "file names containing a newline are not supported" ;; esac
    TRUST_FILES="$TRUST_FILES$1$NL"
}

while [ $# -gt 0 ]; do
    case $1 in
        --file) [ $# -ge 2 ] || die "--file needs a path"; add_input "$2"; shift ;;
        --file=*) add_input "${1#--file=}" ;;
        --trust) [ $# -ge 2 ] || die "--trust needs a domain"; TRUST="$TRUST$2$NL"; shift ;;
        --trust=*) TRUST="$TRUST${1#--trust=}$NL" ;;
        --trust-file) [ $# -ge 2 ] || die "--trust-file needs a path"; add_trust_file "$2"; shift ;;
        --trust-file=*) add_trust_file "${1#--trust-file=}" ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#--fail-on=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "lookalike-domain-audit $VERSION"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; for _a in "$@"; do add_input "$_a"; done; break ;;
        -) add_input - ;;
        -?*) usage >&2; die "unknown option: $(clean "$1")" ;;
        *) add_input "$1" ;;
    esac
    shift
done

case $FAIL_ON in
    high) FAIL_RANK=4 ;; medium) FAIL_RANK=3 ;; low) FAIL_RANK=2 ;;
    info) FAIL_RANK=1 ;; never) FAIL_RANK=99 ;;
    *) die "invalid --fail-on level: $(clean "$FAIL_ON") (use high|medium|low|info|never)" ;;
esac
case $STRICT in 1) ;; *) STRICT=0 ;; esac

[ -n "$INPUTS" ] || INPUTS="-$NL"

TMPD=$(mktemp -d 2>/dev/null || mktemp -d -t lda) || die "cannot create a temporary directory"
trap 'rm -rf "$TMPD"' EXIT
trap 'exit 2' HUP INT TERM
LIST=$TMPD/list; TRUSTLIST=$TMPD/trust
: > "$LIST"; : > "$TRUSTLIST"

# Each input becomes "path<TAB>shown name" in LIST; stdin is copied once.
_stdin_done=0
_rest=$INPUTS
while [ -n "$_rest" ]; do
    _p=${_rest%%"$NL"*}; _rest=${_rest#*"$NL"}
    if [ "$_p" = - ]; then
        [ "$_stdin_done" -eq 0 ] || continue
        cat > "$TMPD/stdin" || die "cannot read stdin"
        _stdin_done=1
        printf '%s\t%s\n' "$TMPD/stdin" stdin >> "$LIST"
    else
        [ -f "$_p" ] && [ -r "$_p" ] || die "cannot read: $(clean "$_p")"
        printf '%s\t%s\n' "$_p" "$(clean "$_p")" >> "$LIST"
    fi
done

# Trusted domains: from --trust, then from each --trust-file.
printf '%s' "$TRUST" | while IFS= read -r _t; do printf '%s\t--trust\n' "$_t"; done >> "$TRUSTLIST"
_rest=$TRUST_FILES
while [ -n "$_rest" ]; do
    _p=${_rest%%"$NL"*}; _rest=${_rest#*"$NL"}
    [ -f "$_p" ] && [ -r "$_p" ] || die "cannot read trust file: $(clean "$_p")"
    _show=$(clean "$_p")
    LDA_F=$_show awk '{ sub(/\r$/, ""); printf "%s\t%s:%d\n", $0, ENVIRON["LDA_F"], NR }' < "$_p" >> "$TRUSTLIST" ||
        die "cannot read trust file: $_show"
done

LDA_LIST=$LIST LDA_TRUST=$TRUSTLIST LDA_STRICT=$STRICT LDA_RANK=$FAIL_RANK \
LDA_ORIGIN=$SHOW_ORIGIN LDA_QUIET=$QUIET LC_ALL=C awk '
function report(lvl, id, msg,   r) {
    if (lvl == "HIGH") { NH++; r = 4 } else if (lvl == "MEDIUM") { NM++; r = 3 }
    else if (lvl == "LOW") { NL_++; r = 2 } else { NI++; r = 1 }
    if (r >= RANK) BAD = 1
    if (SHOWORG) printf "%-6s %s %s: %s [%s]\n", lvl, id, SHOWN, msg, ORG
    else printf "%-6s %s %s: %s\n", lvl, id, SHOWN, msg
}
function safe(s) { gsub(/[^ -~]/, "?", s); return s }
# ASCII digit/letter swaps folded both ways: 0/o 1/l i/l rn/m vv/w 3/e 5/s
function fold(s) {
    gsub(/rn/, "m", s); gsub(/vv/, "w", s); gsub(/0/, "o", s)
    gsub(/[1i]/, "l", s); gsub(/3/, "e", s); gsub(/5/, "s", s)
    return s
}
# split host into registrable domain: sets RNAME (name), RSUF (suffix), RREG (reg), RCNT (labels)
function regsplit(h,   L, n) {
    n = split(h, L, ".")
    RCNT = n
    if (n >= 3 && ((L[n-1] "." L[n]) in SUF2)) {
        RNAME = L[n-2]; RSUF = L[n-1] "." L[n]; RREG = RNAME "." RSUF
    } else if (n >= 2) {
        RNAME = L[n-1]; RSUF = L[n]; RREG = RNAME "." RSUF
    } else { RNAME = h; RSUF = ""; RREG = h }
}
# one edit apart (insert, delete, replace or swap of neighbours)
function edit1(a, b,   la, lb, i, j, t) {
    la = length(a); lb = length(b)
    if (a == b) return 0
    if (la == lb) {
        for (i = 1; i <= la && substr(a, i, 1) == substr(b, i, 1); i++) ;
        if (substr(a, i + 1) == substr(b, i + 1)) return 1
        if (i < la && substr(a, i, 1) == substr(b, i + 1, 1) && substr(a, i + 1, 1) == substr(b, i, 1) && substr(a, i + 2) == substr(b, i + 2)) return 1
        return 0
    }
    if (la == lb + 1) { t = a; a = b; b = t; t = la; la = lb; lb = t }
    if (lb != la + 1) return 0
    for (i = 1; i <= la && substr(a, i, 1) == substr(b, i, 1); i++) ;
    return substr(a, i) == substr(b, i + 1)
}
# RFC 3492 decode of s (no "xn--"); fills CP[1..CPN]; returns 0 on error
function puny(s,   b, i, n, bias, inp, len, oldi, w, k, c, d, t, j, outn, delta, first) {
    CPN = 0; len = length(s)
    if (len == 0) return 0
    b = 0
    for (i = len; i >= 1; i--) if (substr(s, i, 1) == "-") { b = i; break }
    for (i = 1; i < b; i++) {
        c = substr(s, i, 1)
        if (!(c in ORD) || ORD[c] >= 128) return 0
        CP[++CPN] = ORD[c]
    }
    n = 128; bias = 72; i = 0
    inp = (b > 0) ? b + 1 : 1
    if (b > 0 && inp > len) return 0
    while (inp <= len) {
        oldi = i; w = 1
        for (k = 36; ; k += 36) {
            if (inp > len) return 0
            c = substr(s, inp, 1); inp++
            if (c ~ /[a-z]/) d = ORD[c] - 97
            else if (c ~ /[0-9]/) d = ORD[c] - 22
            else return 0
            i += d * w
            if (i > 2147483647) return 0
            t = (k <= bias) ? 1 : ((k >= bias + 26) ? 26 : k - bias)
            if (d < t) break
            w *= (36 - t)
            if (w > 2147483647) return 0
        }
        outn = CPN + 1
        delta = i - oldi; first = (oldi == 0)
        delta = first ? int(delta / 700) : int(delta / 2)
        delta += int(delta / outn)
        for (k = 0; delta > 455; k += 36) delta = int(delta / 35)
        bias = k + int(36 * delta / (delta + 38))
        n += int(i / outn); i = i % outn
        if (n > 1114111 || n < 128) return 0
        for (j = CPN; j > i; j--) CP[j + 1] = CP[j]
        CP[i + 1] = n; CPN++; i++
    }
    return 1
}
# UTF-8 decode of s; fills CP; returns 0 on bad UTF-8
function utf8(s,   i, len, c, need, cp, k) {
    CPN = 0; len = length(s)
    for (i = 1; i <= len; i++) {
        c = ORD[substr(s, i, 1)]
        if (c < 128) { CP[++CPN] = c; continue }
        if (c >= 194 && c <= 223) { need = 1; cp = c - 192 }
        else if (c >= 224 && c <= 239) { need = 2; cp = c - 224 }
        else if (c >= 240 && c <= 244) { need = 3; cp = c - 240 }
        else return 0
        for (k = 1; k <= need; k++) {
            if (i + k > len) return 0
            c = ORD[substr(s, i + k, 1)]
            if (c < 128 || c > 191) return 0
            cp = cp * 64 + c - 128
        }
        i += need
        CP[++CPN] = cp
    }
    return 1
}
function script(cp) {
    if (cp < 128) return (cp >= 97 && cp <= 122) ? "latin" : "common"
    if (cp == 215 || cp == 247) return "common"
    if ((cp < 688) || (cp >= 7424 && cp < 7616) || (cp >= 7680 && cp < 7936) || (cp >= 65313 && cp <= 65370)) return "latin"
    if ((cp >= 880 && cp < 1024) || (cp >= 7936 && cp < 8192)) return "greek"
    if (cp >= 1024 && cp < 1328) return "cyrillic"
    return "other" int(cp / 128)
}
# label from CP[] -> sets SKEL (ASCII lookalike, "?" if none), LKIND (004/005/007)
function analyse(   j, cp, s, sc, nsc, hasL, hasC, hasG, allmap, ch) {
    SKEL = ""; hasL = 0; hasC = 0; hasG = 0; allmap = 1; nsc = ""
    for (j = 1; j <= CPN; j++) {
        cp = CP[j]; sc = script(cp)
        if (sc == "latin") hasL = 1
        else if (sc == "cyrillic") hasC = 1
        else if (sc == "greek") hasG = 1
        else if (sc != "common") nsc = sc
        if (cp < 128) ch = sprintf("%c", cp)
        else if (cp in MAP) ch = MAP[cp]
        else if (cp >= 65345 && cp <= 65370) ch = sprintf("%c", cp - 65248)
        else { ch = "?"; if (sc == "cyrillic" || sc == "greek") allmap = 0 }
        if ((sc == "cyrillic" || sc == "greek") && !(cp in MAP)) allmap = 0
        SKEL = SKEL ch
    }
    if ((hasL && (hasC || hasG)) || (hasC && hasG)) LKIND = "005"
    else if ((hasC || hasG) && allmap && nsc == "") LKIND = "007"
    else LKIND = "004"
    LSCRIPT = hasC ? "Cyrillic" : (hasG ? "Greek" : (nsc != "" ? "non-Latin" : "Latin"))
}
function check_line(line,   tok, m, scheme, rest, auth, k, at, ui, host, L, n, j, lab, idn, skelhost, bad, h2, t, tn, ts, tr, hn, P, np, q, done, cnt, isnum, dec4, ok4) {
    sub(/\r$/, "", line)
    sub(/^[ \t]+/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") return
    if (length(line) > 2048) {
        SHOWN = "(long line)"; report("INFO", "LDA018", "line longer than 2048 bytes, not checked"); return
    }
    split(line, m, /[ \t]/); tok = m[1]
    scheme = ""; rest = tok
    if (match(tok, /^[A-Za-z][A-Za-z0-9+.-]*:\/\//)) {
        scheme = tolower(substr(tok, 1, RLENGTH - 3)); rest = substr(tok, RLENGTH + 1)
    } else if (substr(tok, 1, 2) == "//") rest = substr(tok, 3)
    auth = rest
    if (match(auth, /[\/?#\\]/)) auth = substr(auth, 1, RSTART - 1)
    at = 0
    for (k = length(auth); k >= 1; k--) if (substr(auth, k, 1) == "@") { at = k; break }
    ui = ""
    if (at) { ui = substr(auth, 1, at - 1); auth = substr(auth, at + 1) }
    if (substr(auth, 1, 1) == "[") {
        host = auth; sub(/\].*$/, "]", host)
    } else {
        host = auth; sub(/:[0-9]*$/, "", host)
    }
    host = tolower(host); sub(/\.$/, "", host)
    if (host == "") return
    NHOSTS++
    SHOWN = safe(host)
    if (at) {
        if (ui ~ /[A-Za-z0-9-]\.[A-Za-z]/)
            report("HIGH", "LDA003", "URL has a domain-like \"user@\" part before the real host (***@" SHOWN "); the browser goes to " SHOWN)
        else
            report("MEDIUM", "LDA003", "URL has a \"user@\" part (redacted) before the host; check where it really goes")
    }
    if (STRICT && scheme == "http") report("LOW", "LDA017", "plain http:// link (no TLS)")
    if (substr(host, 1, 1) == "[") { report("MEDIUM", "LDA001", "host is an IPv6 address literal, not a name"); return }
    n = split(host, L, ".")
    isnum = 1; dec4 = (n == 4); ok4 = 1
    for (j = 1; j <= n; j++) {
        if (L[j] !~ /^(0x[0-9a-f]*|[0-9]+)$/) { isnum = 0; break }
        if (L[j] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || L[j] + 0 > 255) ok4 = 0
    }
    if (isnum) {
        if (dec4 && ok4) report("MEDIUM", "LDA001", "host is an IPv4 address literal, not a name")
        else report("HIGH", "LDA002", "host is an IP address written in an obfuscated form (integer, hex, octal or short)")
        return
    }
    if (host ~ /%/) report("MEDIUM", "LDA015", "percent-encoded host; decoded it may be a different name")
    else if (host ~ /[\001-\054\057\072-\100\133-\136\140\173-\177]/ || host ~ /\.\./ || host ~ /^\./)
        report("MEDIUM", "LDA015", "host contains characters or empty labels that are not valid in a domain name")
    idn = 0; skelhost = ""; bad = 0
    for (j = 1; j <= n; j++) {
        lab = L[j]
        if (length(lab) > 63) { report("MEDIUM", "LDA015", "label longer than 63 characters"); bad = 1 }
        if (substr(lab, 1, 4) == "xn--") {
            if (!puny(substr(lab, 5))) { report("MEDIUM", "LDA008", "label " safe(lab) " is not valid punycode"); skelhost = skelhost (j > 1 ? "." : "") lab; continue }
        } else if (lab ~ /[\200-\377]/) {
            if (!utf8(lab)) { report("MEDIUM", "LDA008", "host contains invalid UTF-8 bytes"); skelhost = skelhost (j > 1 ? "." : "") "?"; continue }
        } else { skelhost = skelhost (j > 1 ? "." : "") lab; continue }
        idn = 1
        analyse()
        if (LKIND == "005")
            report("HIGH", "LDA005", "label mixes Latin with Cyrillic/Greek letters (looks like \"" SKEL "\")")
        else if (LKIND == "007")
            report("MEDIUM", "LDA007", "label is all " LSCRIPT " letters that look Latin (looks like \"" SKEL "\")")
        else
            report("INFO", "LDA004", "internationalized (IDN) label, " LSCRIPT " script (ASCII lookalike \"" SKEL "\")")
        skelhost = skelhost (j > 1 ? "." : "") SKEL
    }
    if (STRICT && n >= 5) DEEP = 1; else DEEP = 0
    # trusted host? (compare the real, ASCII form)
    for (t = 1; t <= NT; t++) if (host == TR[t] || (length(host) > length(TR[t]) && substr(host, length(host) - length(TR[t])) == "." TR[t])) return
    if (DEEP) report("LOW", "LDA016", "deep subdomain chain (" n " labels); real domain is the last part")
    h2 = idn ? skelhost : host
    regsplit(h2); hn = RNAME
    cnt = RCNT
    for (t = 1; t <= NT; t++) {
        tr = TR[t]; tn = TN[t]; ts = TS[t]; done = 0
        if (index("." host ".", "." tr ".") || index("." host, "." tr "-") || index(host, "-" tr ".") || \
            (idn && RREG != tr && (index("." h2 ".", "." tr ".") || index("." h2, "." tr "-")))) {
            regsplit(host)
            report("HIGH", "LDA009", "trusted " tr " is only part of the name; the real domain is " safe(RREG))
            regsplit(h2); continue
        }
        if (idn && fold(hn) == fold(tn)) { report("HIGH", "LDA006", "Unicode homograph of trusted " tr " (looks like \"" h2 "\")"); continue }
        if (hn != tn && fold(hn) == fold(tn)) { report("HIGH", "LDA010", "character-swap lookalike of trusted " tr " (0/o, 1/l, rn/m, vv/w ...)"); continue }
        if (hn == tn && RSUF != ts) { report("MEDIUM", "LDA012", "trusted name \"" tn "\" under a different suffix ." RSUF " (trusted: " tr ")"); continue }
        q = hn; gsub(/-/, "", q)
        if (hn != tn && q == tn) { report("MEDIUM", "LDA013", "trusted name \"" tn "\" split with hyphens (trusted: " tr ")"); continue }
        if (hn != tn) {
            np = split(hn, P, "-")
            for (k = 1; k <= np && !done; k++) if (np > 1 && (P[k] == tn || fold(P[k]) == fold(tn))) done = 1
            if (!done && length(tn) >= 4 && length(hn) <= 64 && edit1(hn, tn)) { report("MEDIUM", "LDA011", "one-letter typo of trusted " tr); continue }
            if (!done && length(tn) >= 5 && index(hn, tn)) done = 1
            if (done) { report("MEDIUM", "LDA013", "trusted name \"" tn "\" combined with other words (trusted: " tr ")"); continue }
        }
        np = split(h2, P, ".")
        for (k = 1; k < np - (RSUF ~ /\./ ? 2 : 1); k++) if (P[k] == tn || fold(P[k]) == fold(tn) || index("-" P[k] "-", "-" tn "-")) done = 1
        if (done) report("MEDIUM", "LDA014", "trusted name \"" tn "\" used as a subdomain of " safe(RREG))
    }
}
BEGIN {
    RANK = ENVIRON["LDA_RANK"] + 0; STRICT = ENVIRON["LDA_STRICT"] + 0
    SHOWORG = ENVIRON["LDA_ORIGIN"] + 0; QUIET = ENVIRON["LDA_QUIET"] + 0
    for (i = 1; i < 256; i++) ORD[sprintf("%c", i)] = i
    split("co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk com.au net.au org.au edu.au gov.au co.nz org.nz com.br net.br co.jp ne.jp or.jp co.kr com.cn net.cn org.cn com.tr net.tr org.tr gov.tr edu.tr co.in net.in org.in co.za com.mx com.ar com.sg com.hk com.tw co.il com.my co.id", S, " ")
    for (i in S) SUF2[S[i]] = 1
    # confusable code point -> Latin letter (Cyrillic, Greek, Latin variants)
    split("1072 a 1077 e 1086 o 1088 p 1089 c 1091 y 1093 x 1109 s 1110 i 1112 j 1231 l 1281 d 1307 q 1309 w 1211 h 1082 k 1121 w " \
          "945 a 959 o 961 p 957 v 953 i 954 k 965 u 967 x 305 i 617 i 609 g 593 a 322 l " \
          "224 a 225 a 226 a 227 a 228 a 229 a 257 a 259 a 261 a 231 c 263 c 265 c 267 c 269 c " \
          "232 e 233 e 234 e 235 e 275 e 277 e 279 e 281 e 283 e 236 i 237 i 238 i 239 i 299 i 301 i 303 i " \
          "241 n 324 n 328 n 242 o 243 o 244 o 245 o 246 o 248 o 333 o 335 o 337 o 249 u 250 u 251 u 252 u 363 u 365 u 367 u 369 u 371 u " \
          "253 y 255 y 347 s 349 s 351 s 353 s 378 z 380 z 382 z 287 g 345 r", M, " ")
    for (i = 1; i in M; i += 2) MAP[M[i] + 0] = M[i + 1]
    NT = 0
    tf = ENVIRON["LDA_TRUST"]
    while ((getline tl < tf) > 0) {
        torg = tl; sub(/^[^\t]*\t/, "", torg); sub(/\t.*$/, "", tl)
        sub(/[ \t]*#.*$/, "", tl); gsub(/^[ \t]+|[ \t]+$/, "", tl)
        tl = tolower(tl); sub(/^\*\./, "", tl); sub(/^\./, "", tl); sub(/\.$/, "", tl)
        if (tl == "") continue
        if (tl !~ /^[a-z0-9-]+(\.[a-z0-9-]+)+$/) {
            printf "lookalike-domain-audit: invalid trusted domain \"%s\" (%s)\n", safe(tl), torg > "/dev/stderr"; exit 2
        }
        NT++; TR[NT] = tl; regsplit(tl); TN[NT] = RNAME; TS[NT] = RSUF
    }
    close(tf)
    lf = ENVIRON["LDA_LIST"]
    while ((getline ent < lf) > 0) {
        path = ent; sub(/\t.*$/, "", path); name = ent; sub(/^[^\t]*\t/, "", name)
        ln = 0
        while ((rc = (getline line < path)) > 0) { ln++; ORG = name ":" ln; check_line(line) }
        if (rc < 0) { printf "lookalike-domain-audit: cannot read: %s\n", name > "/dev/stderr"; exit 2 }
        close(path)
    }
    if (!QUIET) {
        tot = NH + NM + NL_ + NI
        if (tot == 0) printf "lookalike-domain-audit: no lookalike domains found in %d host(s)\n", NHOSTS
        else printf "lookalike-domain-audit: %d finding(s): %d high, %d medium, %d low, %d info\n", tot, NH, NM, NL_, NI
    }
    exit BAD
}'
_rc=$?
case $_rc in 0|1) exit "$_rc" ;; *) exit 2 ;; esac
