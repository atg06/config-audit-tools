#!/bin/sh
# inbox-rule-audit - flag mailbox inbox rules that look like account-compromise (BEC) persistence.
# Read-only and offline: reads a CSV export of Exchange/Microsoft 365 inbox rules
# (Get-InboxRule ... | Export-Csv). Never connects to a mail server.
# Usage: inbox-rule-audit.sh --file PATH... [--internal-domain D]... [--watch-word W]...
#                            [--strict] [--fail-on LEVEL] [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
FILES=
DOMAINS=
WORDS=
STRICT=${INBOX_RULE_AUDIT_STRICT:-0}
FAIL_ON=${INBOX_RULE_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0
AWK=${AWK:-awk}
NL='
'

usage() {
    cat <<'USAGE'
Usage: inbox-rule-audit.sh [options] --file PATH [--file PATH]...

Audits a CSV export of mailbox inbox rules (Exchange / Microsoft 365
Get-InboxRule piped to Export-Csv) for signs of a compromised mailbox:
forwarding or redirecting to outside domains, deleting all mail, hiding
mail in rarely checked folders, marking mail read, keyword rules about
invoices/payments/phishing, and near-empty rule names. Read-only, offline.

Options:
  --file PATH            CSV export to audit (required, repeatable)
  --internal-domain D    a domain of your organisation (repeatable; its
                         subdomains count too). Without it, forwarding
                         targets cannot be classified as external
  --watch-word W         add a keyword to the built-in watch list (repeatable)
  --strict               also report forwarding to internal recipients (LOW)
  --fail-on LEVEL        exit 1 if any finding is at or above LEVEL:
                         high | medium (default) | low | info | never
  --no-origin            hide file:line, mailbox and rule names (safe to paste)
  -q, --quiet            print findings only, no summary line
  -V, --version          print version
  -h, --help             show this help

Environment: INBOX_RULE_AUDIT_FAIL_ON=<level>, INBOX_RULE_AUDIT_STRICT=1
See README.md for the PowerShell export command.
USAGE
}

die() { printf 'inbox-rule-audit: %s\n' "$1" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case $1 in
        --file) [ $# -ge 2 ] || die "--file needs a path"; FILES="$FILES$2$NL"; shift ;;
        --file=*) FILES="$FILES${1#--file=}$NL" ;;
        --internal-domain) [ $# -ge 2 ] || die "--internal-domain needs a domain"; DOMAINS="$DOMAINS $2"; shift ;;
        --internal-domain=*) DOMAINS="$DOMAINS ${1#--internal-domain=}" ;;
        --watch-word) [ $# -ge 2 ] || die "--watch-word needs a word"; WORDS="$WORDS$2$NL"; shift ;;
        --watch-word=*) WORDS="$WORDS${1#--watch-word=}$NL" ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#--fail-on=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "inbox-rule-audit $VERSION"; exit 0 ;;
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

for _d in $DOMAINS; do
    case $_d in ''|-*|.*|*[!A-Za-z0-9.-]*) die "invalid --internal-domain: $_d" ;; esac
done
case $WORDS in *[\"\\]*) die "--watch-word must not contain quotes or backslashes" ;; esac

[ -n "$FILES" ] || { usage >&2; die "give at least one --file PATH (no default input)"; }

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

# awk treats an operand like x=y as a variable assignment; make such paths explicit.
_n=$#
while [ "$_n" -gt 0 ]; do
    _a=$1; shift
    case $_a in /*|./*) ;; *=*) _a=./$_a ;; esac
    set -- "$@" "$_a"
    _n=$((_n - 1))
done

# Watch words are passed as one string with a | separator.
WORDLIST=$(printf '%s' "$WORDS" | tr '\n' '|')

"$AWK" -v strict="$STRICT" -v origin="$SHOW_ORIGIN" -v quiet="$QUIET" \
       -v failrank="$FAIL_RANK" -v domains="$DOMAINS" -v extrawords="$WORDLIST" -v nfiles="$#" '
function rank(l) { return l=="HIGH"?4:l=="MEDIUM"?3:l=="LOW"?2:1 }
function report(level, id, msg,   out, key) {
    key = origin ? "rule \"" rname "\"" : "rule #" nrules
    out = sprintf("%-6s %s %s: %s", level, id, key, msg)
    if (disabled) out = out " (rule is disabled)"
    if (origin) out = out " [" FILENAME ":" recline (mbox != "" ? " " mbox : "") "]"
    print out
    cnt[level]++; nf++
    if (rank(level) >= failrank) bad = 1
}
function note(level, id, msg, file,   out) {   # file-level finding, not tied to a rule
    out = sprintf("%-6s %s %s: %s", level, id, "export", msg)
    if (origin) out = out " [" file "]"
    print out
    cnt[level]++; nf++
    if (rank(level) >= failrank) bad = 1
}
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function nquotes(s,   t) { t = s; return gsub(/"/, "", t) }
# Split one CSV record (RFC 4180 style: quoted fields, "" for a quote,
# commas and newlines allowed inside quotes) into fld[1..n].
function csvsplit(rec,   n, i, c, inq, cur, len) {
    split("", fld); n = 1; cur = ""; inq = 0; len = length(rec)
    for (i = 1; i <= len; i++) {
        c = substr(rec, i, 1)
        if (inq) {
            if (c == "\"") {
                if (substr(rec, i + 1, 1) == "\"") { cur = cur "\""; i++ }
                else inq = 0
            } else cur = cur c
        } else if (c == "\"") inq = 1
        else if (c == ",") { fld[n++] = cur; cur = "" }
        else cur = cur c
    }
    fld[n] = cur
    return n
}
function col(name) { return (name in cix) ? trim(fld[cix[name]]) : "" }
function istrue(v) { v = tolower(v); return v == "true" || v == "$true" }
function isset(v,   lv) { lv = tolower(v); return v != "" && lv != "false" && lv != "$false" && lv != "{}" }
function typename(v) { return v ~ /^(System|Microsoft)\.[A-Za-z0-9_.]+(\[\])?(`[0-9]+(\[.*\])?)?$/ }
function internal(d,   i, x) {
    for (i = 1; i <= ndom; i++) {
        x = dom[i]
        if (d == x || (length(d) > length(x) && substr(d, length(d) - length(x)) == "." x)) return 1
    }
    return 0
}
# Look at one recipient column; fills ext/intd/unk (unique domains, | separated).
function recipients(cname,   v, n, a, i, item, d) {
    v = col(cname); if (!isset(v)) return 0
    if (typename(v)) { typecol[cname] = 1; return 0 }
    n = split(v, a, /[;,]/)
    for (i = 1; i <= n; i++) {
        item = trim(a[i]); if (item == "") continue
        if (match(item, /[A-Za-z0-9._%+'\''-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/)) {
            d = tolower(substr(item, RSTART, RLENGTH)); sub(/^.*@/, "", d)
            if (ndom == 0) addu("all", d " (" orig[cname] ")")
            else if (internal(d)) addu("int", d " (" orig[cname] ")")
            else addu("ext", d " (" orig[cname] ")")
        } else if (toupper(item) ~ /^\[?EX:/) addu("int", "internal Exchange recipient (" orig[cname] ")")
        else addu("unk", orig[cname])
    }
    return 1
}
function addu(kind, s) { if (index("|" u[kind] "|", "|" s "|") == 0) u[kind] = u[kind] (u[kind] == "" ? "" : "|") s }
function pretty(s) { gsub(/\|/, ", ", s); return s }
function header(   n, i, h) {
    split("", cix)
    n = csvsplit(rec)
    for (i = 1; i <= n; i++) { h = tolower(trim(fld[i])); if (h != "" && !(h in cix)) { cix[h] = i; orig[h] = trim(fld[i]) } }
    if (!("name" in cix)) {
        printf "inbox-rule-audit: %s: no Name column; not an inbox-rule CSV export (see README for the export command)\n", FILENAME > "/dev/stderr"
        inerr = 1; exit 3
    }
    condknown = ("subjectorbodycontainswords" in cix) && ("from" in cix)
    if (!condknown) note("INFO", "IRA090", "no SubjectOrBodyContainsWords/From columns, so rules that apply to all mail (IRA004, IRA008, IRA005 HIGH) cannot be detected; use the export command in the README", FILENAME)
}
function check(   n, i, c, conds, del, mark, folder, lf, hidef, fwd, xfwd, hits, w, lname, hide) {
    nrules++
    split("", u); split("", typecol)
    rname = col("name"); mbox = col("mailbox")
    if (mbox == "") mbox = col("mailboxownerid")
    disabled = ("enabled" in cix) && tolower(col("enabled")) == "false"

    # conditions (ExceptIf* only narrow a rule, so they do not count)
    conds = 0
    for (i = 1; i <= ncond; i++) { c = col(condcols[i]); if (isset(c)) conds = 1 }
    del  = istrue(col("deletemessage")) || istrue(col("softdeletemessage")) || istrue(col("permanentdelete"))
    mark = istrue(col("markasread"))
    folder = col("movetofolder"); hidef = ""
    if (isset(folder) && !typename(folder)) {
        lf = folder; sub(/^.*[\\\/:]/, "", lf); lf = tolower(trim(lf))
        for (i = 1; i <= nhid; i++) if (lf == hid[i]) { hidef = folder; sub(/^[^\\]*:\\/, "", hidef) }   # drop "MailboxID:\" (may be an address)
    }
    fwd = recipients("forwardto") + recipients("forwardasattachmentto") + recipients("redirectto")

    if (u["ext"] != "")
        report("HIGH", "IRA001", "forwards or redirects mail outside your organisation, to " pretty(u["ext"]) ". Unexpected external forwarding is a common sign of a compromised mailbox")
    if (u["all"] != "")
        report("MEDIUM", "IRA002", "forwards or redirects mail to " pretty(u["all"]) "; give --internal-domain so external targets can be told apart")
    if (u["unk"] != "")
        report("INFO", "IRA003", "forwards or redirects to a recipient without an email address in " pretty(u["unk"]) "; check who receives it")
    if (strict + 0 && u["int"] != "")
        report("LOW", "IRA010", "forwards or redirects to internal recipients: " pretty(u["int"]) "; confirm the owner set this up")

    if (del && condknown && !conds)
        report("HIGH", "IRA004", "deletes incoming mail and has no condition, so it applies to all mail. A delete-everything rule is a strong sign of a compromised mailbox")

    if (hidef != "") {
        if (mark || (condknown && !conds))
            report("HIGH", "IRA005", "moves mail to the rarely checked folder \"" hidef "\"" (mark ? " and marks it read" : " for all mail") "; attackers hide replies and warnings this way")
        else
            report((lf == "junk email" || lf == "junk e-mail" || lf == "deleted items") ? "INFO" : "MEDIUM", "IRA005", "moves matching mail to the rarely checked folder \"" hidef "\"; confirm the owner set this up")
    }
    if (mark && hidef == "" && !del && condknown && !conds)
        report("MEDIUM", "IRA008", "marks all incoming mail as read (no condition), so new mail does not stand out")

    # forwarding inside the organisation (e.g. invoices to accounting) is normal
    xfwd = u["ext"] != "" || u["all"] != "" || u["unk"] != ""
    hide = del || mark || hidef != "" || xfwd
    if (hide) {
        hits = ""
        for (i = 1; i <= nkw; i++) {
            c = col(kwcols[i])
            if (typename(c)) { typecol[kwcols[i]] = 1; continue }
            c = tolower(c)
            if (c == "") continue
            for (w = 1; w <= nwatch; w++)
                if (index(c, watch[w]) && index("|" hits "|", "|" watch[w] "|") == 0) hits = hits (hits == "" ? "" : "|") watch[w]
        }
        if (hits != "")
            report("MEDIUM", "IRA006", "matches watch words (" pretty(hits) ") and " (del ? "deletes" : xfwd ? "forwards" : hidef != "" ? "hides" : "marks read") " that mail; attackers use such rules to hide payment, invoice and security-warning mail")
    }
    # ASCII spaces and punctuation only (no [:punct:]: older mawk lacks classes)
    lname = rname; gsub(/[ \t.,;:!?'\''"`~^*+=_|\/\\()<>{}@#$%&\[\]-]/, "", lname)
    if (length(lname) <= 1)
        report(hide ? "MEDIUM" : "INFO", "IRA007", "rule name is empty, one character or only punctuation; malicious rules often use names like \".\" or \";\"")
    for (c in typecol)
        report("INFO", "IRA091", "column " orig[c] " holds a .NET type name instead of values; export it joined (see README), it was not checked")
}
BEGIN {
    ndom = split(tolower(domains), dom, " ")
    for (i = 1; i <= ndom; i++) sub(/\.$/, "", dom[i])
    ncond = split("from fromaddresscontainswords subjectcontainswords bodycontainswords subjectorbodycontainswords headercontainswords recipientaddresscontainswords sentto hasattachment hasclassification flaggedforaction messagetypematches mynameinccbox mynameintobox mynameintoorccbox mynamenotintobox sentonlytome receivedafterdate receivedbeforedate withimportance withsensitivity withinsizerangemaximum withinsizerangeminimum fromsubscription anycategory", condcols, " ")
    nkw = split("subjectcontainswords bodycontainswords subjectorbodycontainswords fromaddresscontainswords headercontainswords", kwcols, " ")
    nwatch = split("invoice|payment|payroll|wire|remittance|contract|bank|phish|spam|suspicious|do not reply|hack|fraud|scam", watch, "|")
    n = split(tolower(extrawords), ex, "|")
    for (i = 1; i <= n; i++) if (ex[i] != "") watch[++nwatch] = ex[i]
    nhid = split("rss feeds|rss subscriptions|conversation history|archive|notes|junk email|junk e-mail|deleted items|sync issues", hid, "|")
}
FNR == 1 {
    if (pend != "") note("INFO", "IRA092", "file ends inside a quoted field; the last record was not checked", pendfile)
    pend = ""; hdr = 0; sub(/^\357\273\277/, ""); pendfile = FILENAME
}
{
    line = $0; sub(/\r$/, "", line)
    if (pend == "") {
        if (!hdr && line ~ /^#TYPE /) next   # Windows PowerShell 5.1 type line
        if (line ~ /^[ \t]*$/) next
        rec = line; recline = FNR
    } else rec = pend "\n" line
    if (nquotes(rec) % 2) { pend = rec; next }
    pend = ""
    if (!hdr) { hdr = 1; header(); next }
    csvsplit(rec)
    check()
}
END {
    if (inerr) exit 3
    if (pend != "") note("INFO", "IRA092", "file ends inside a quoted field; the last record was not checked", pendfile)
    if (!quiet) {
        if (nf == 0) printf "inbox-rule-audit: no risky inbox rules found in %d file(s) (%d rule(s))\n", nfiles, nrules
        else printf "inbox-rule-audit: %d finding(s): %d high, %d medium, %d low, %d info (%d rule(s))\n", nf, cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["INFO"], nrules
    }
    exit bad + 0
}
' "$@"
_rc=$?
[ "$_rc" -eq 3 ] && exit 2
[ "$_rc" -le 1 ] || die "internal error (awk exit $_rc)"
exit "$_rc"
