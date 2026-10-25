#!/bin/sh
# Test suite for inbox-rule-audit. Usage: sh tests/run.sh
# Offline: only hand-made CSV files in a throwaway directory. Addresses use
# the reserved example domains (RFC 2606).

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../inbox-rule-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t iratest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
mkdir -p "$HOME"
unset INBOX_RULE_AUDIT_FAIL_ON INBOX_RULE_AUDIT_STRICT
CSV="$WORK/rules.csv"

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
count_is() { _c=$(grep -c -- "$1" "$WORK/out"); if [ "$_c" -eq "$2" ]; then ok "$3"; else fail "$3 (count $_c, want $2)"; fi; }

audit() { ${TEST_SHELL:-sh} "$TOOL" "$@" </dev/null; }

# Columns as produced by the README export command.
HDR='"Mailbox","Name","Enabled","DeleteMessage","SoftDeleteMessage","PermanentDelete","MoveToFolder","MarkAsRead","StopProcessingRules","HasAttachment","ForwardTo","ForwardAsAttachmentTo","RedirectTo","From","SentTo","FromAddressContainsWords","SubjectContainsWords","BodyContainsWords","SubjectOrBodyContainsWords","HeaderContainsWords","RecipientAddressContainsWords"'
# row MAILBOX NAME ENABLED DELETE MOVETO MARKREAD FORWARDTO REDIRECTTO FROM SUBJECTWORDS
row() {
    printf '"%s","%s","%s","%s","False","False","%s","%s","False","False","%s","","%s","%s","","","%s","","","",""\n' \
        "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "${10}"
}
csv() { { printf '%s\n' "$HDR"; for _r in "$@"; do printf '%s\n' "$_r"; done; } > "$CSV"; }

R_NEWS=$(row user1 "Newsletters" True False 'user1:\Inbox\News' False "" "" "news@example.org" "")
R_BOSS=$(row user1 "From my manager" True False 'user1:\Manager' False "" "" "boss@corp.example" "")

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "--version exits 0" audit --version
contains "inbox-rule-audit 0.1.0" "--version prints name and 0.1.0"
expect 0 "-V exits 0" audit -V
expect 2 "unknown option exits 2" audit --bogus
expect 2 "positional argument is rejected" audit rules.csv
expect 2 "no --file exits 2" audit
contains "no default input" "no --file explains why"
expect 2 "missing file exits 2" audit --file "$WORK/nope.csv"
expect 2 "--file without value exits 2" audit --file
csv "$R_NEWS"
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme --file "$CSV"
expect 2 "invalid --internal-domain exits 2" audit --internal-domain 'bad;dom' --file "$CSV"
expect 2 "--internal-domain starting with - exits 2" audit --internal-domain -x.example --file "$CSV"
expect 2 "--watch-word with a quote exits 2" audit --watch-word 'a"b' --file "$CSV"
printf '"Foo","Bar"\n"1","2"\n' > "$WORK/notrules.csv"
expect 2 "CSV without Name column exits 2" audit --file "$WORK/notrules.csv"
contains "no Name column" "explains missing Name column"

# --- clean
csv "$R_NEWS" "$R_BOSS"
expect 0 "harmless rules pass" audit --file "$CSV" --internal-domain corp.example
contains "no risky inbox rules found in 1 file(s) (2 rule(s))" "clean summary counts rules"
expect 0 "--strict on harmless rules passes" audit --strict --file "$CSV" --internal-domain corp.example
: > "$WORK/empty.csv"
expect 0 "empty export (mailbox without rules) passes" audit --file "$WORK/empty.csv"
contains "(0 rule(s))" "empty export has 0 rules"
printf '%s\n' "$HDR" > "$WORK/hdronly.csv"
expect 0 "header-only export passes" audit --file "$WORK/hdronly.csv"

# --- IRA001 / IRA002 / IRA003 / IRA010 forwarding
csv "$(row user1 "Fwd" True False "" False '"Ext" [SMTP:someone@evil.example]' "" "" "")"
expect 1 "external forward fails" audit --file "$CSV" --internal-domain corp.example
contains "HIGH   IRA001" "IRA001 external forward"
contains "evil.example (ForwardTo)" "IRA001 names domain and column"
lacks "someone" "local part of the address is never printed"
expect 1 "without internal domains: IRA002 (medium) fails at default level" audit --file "$CSV"
contains "MEDIUM IRA002" "IRA002 when no --internal-domain"
lacks "IRA001" "no IRA001 without --internal-domain"
csv "$(row user1 "Redir" True False "" False "" 'a@mail.corp.example;b@evil.example' "" "")"
expect 1 "redirect with mixed targets" audit --file "$CSV" --internal-domain corp.example
contains "IRA001.*evil.example (RedirectTo)" "IRA001 for RedirectTo"
lacks "IRA001.*corp.example" "subdomain of internal domain counts as internal"
lacks "IRA010" "internal forward not reported without --strict"
expect 1 "--strict adds IRA010" audit --strict --file "$CSV" --internal-domain corp.example
contains "LOW    IRA010.*mail.corp.example (RedirectTo)" "IRA010 internal forward under --strict"
csv "$(row user1 "Fwd" True False "" False 'a@notcorp.example' "" "" "")"
expect 1 "lookalike of internal domain is external" audit --file "$CSV" --internal-domain corp.example
contains "IRA001.*notcorp.example" "notcorp.example is not a subdomain of corp.example"
csv "$(row user1 "Fwd" True False "" False 'Jane Doe' "" "" "")"
expect 0 "recipient without address is info only" audit --file "$CSV" --internal-domain corp.example
contains "INFO   IRA003.*ForwardTo" "IRA003 recipient without address"
csv "$(row user1 "Fwd" True False "" False '[EX:/o=ExchangeLabs/ou=Exchange/cn=Recipients/cn=abc]' "" "" "")"
expect 0 "EX: legacy DN counts as internal" audit --file "$CSV" --internal-domain corp.example
lacks "IRA003" "EX: is not unknown"
expect 0 "EX: legacy DN reported as internal under --strict (low)" audit --strict --file "$CSV" --internal-domain corp.example
contains "IRA010.*internal Exchange recipient" "EX: shows as internal Exchange recipient"
printf '"Name","ForwardAsAttachmentTo","SubjectOrBodyContainsWords","From"\n"x1","b@evil.example","",""\n' > "$CSV"
expect 1 "ForwardAsAttachmentTo is checked" audit --file "$CSV" --internal-domain corp.example
contains "IRA001.*ForwardAsAttachmentTo" "IRA001 for ForwardAsAttachmentTo"

# --- IRA004 delete all
csv "$(row user1 "Clean up" True True "" False "" "" "" "")"
expect 1 "delete with no condition fails" audit --file "$CSV"
contains "HIGH   IRA004" "IRA004 delete all"
csv "$(row user1 "Clean up" True True "" False "" "" "promo@shop.example" "")"
expect 0 "delete with a sender condition passes" audit --file "$CSV"
lacks "IRA004" "no IRA004 when there is a condition"
printf '"Name","PermanentDelete","SubjectOrBodyContainsWords","From"\n"x1","True","",""\n' > "$CSV"
expect 1 "PermanentDelete with no condition fails" audit --file "$CSV"
contains "IRA004" "IRA004 for PermanentDelete"
printf '"Name","SoftDeleteMessage","SubjectOrBodyContainsWords","From","ExceptIfFrom"\n"x1","True","","","vip@corp.example"\n' > "$CSV"
expect 1 "ExceptIf does not count as a condition" audit --file "$CSV"
contains "IRA004" "IRA004 for SoftDeleteMessage with only an exception"

# --- IRA005 hidden folders
csv "$(row user1 "Hide" True False 'user1@corp.example:\RSS Subscriptions' False "" "" "x@vendor.example" "")"
expect 1 "move to RSS Subscriptions with condition is medium" audit --file "$CSV"
contains "MEDIUM IRA005.*\"RSS Subscriptions\"" "IRA005 medium names folder"
lacks "user1@corp.example" "mailbox part of MoveToFolder is not printed"
csv "$(row user1 "Hide" True False 'user1:\Conversation History' True "" "" "x@vendor.example" "")"
expect 1 "move + mark read is high" audit --file "$CSV"
contains "HIGH   IRA005.*marks it read" "IRA005 high with MarkAsRead"
csv "$(row user1 "Hide" True False 'user1:\Archive' False "" "" "" "")"
expect 1 "move all mail to Archive is high" audit --file "$CSV"
contains "HIGH   IRA005.*for all mail" "IRA005 high without condition"
for _f in 'RSS Feeds' 'Notes' 'Sync Issues'; do
    csv "$(row user1 "Hide" True False "user1:\\$_f" False "" "" "x@vendor.example" "")"
    expect 1 "folder $_f is rarely checked" audit --file "$CSV"
done
for _f in 'Junk Email' 'Deleted Items'; do
    csv "$(row user1 "Spam sender" True False "user1:\\$_f" False "" "" "x@vendor.example" "")"
    expect 0 "folder $_f with a condition is info only (users do this)" audit --file "$CSV"
    contains "INFO   IRA005" "IRA005 info for $_f with condition"
    csv "$(row user1 "Spam sender" True False "user1:\\$_f" True "" "" "x@vendor.example" "")"
    expect 1 "folder $_f plus mark read is high" audit --file "$CSV"
    contains "HIGH   IRA005" "IRA005 high for $_f with MarkAsRead"
done
csv "$(row user1 "Hide" True False 'user1:\Inbox\RSS Subscriptions stuff' False "" "" "x@vendor.example" "")"
expect 0 "folder that only contains the word is not flagged" audit --file "$CSV"

# --- IRA006 watch words
csv "$(row user1 "Invoices" True False 'user1:\Invoices' False "" "" "" "invoice;payment")"
expect 0 "invoice keywords moved to a normal folder pass" audit --file "$CSV"
lacks "IRA006" "no IRA006 for a plain move"
csv "$(row user1 "Invoices" True True "" False "" "" "" "Invoice;Payment")"
expect 1 "invoice keywords deleted fail" audit --file "$CSV"
contains "MEDIUM IRA006.*invoice, payment.*deletes" "IRA006 lists words, case-insensitive"
csv "$(row user1 "Sec" True False "" True "" "" "" "suspicious email;Do not reply")"
expect 1 "security keywords marked read fail" audit --file "$CSV"
contains "IRA006.*suspicious, do not reply.*marks read" "IRA006 multi-word watch word"
csv "$(row user1 "To accounting" True False "" False 'ap@corp.example' "" "" "invoice")"
expect 0 "invoice keywords forwarded internally pass" audit --file "$CSV" --internal-domain corp.example
lacks "IRA006" "no IRA006 for internal forwarding"
csv "$(row user1 "Pay" True False "" False 'a@evil.example' "" "" "WeTransfer")"
expect 1 "custom --watch-word is used" audit --file "$CSV" --watch-word wetransfer --internal-domain corp.example
contains "IRA006.*wetransfer.*forwards" "IRA006 with --watch-word"

# --- IRA007 rule names
for _n in '.' '..' ';' ';;;' '' ' ' '-'; do
    csv "$(row user1 "$_n" True True "" False "" "" "x@vendor.example" "")"
    expect 1 "rule name '$_n' with delete is medium" audit --file "$CSV"
    contains "MEDIUM IRA007" "IRA007 medium for '$_n'"
done
csv "$(row user1 "." True False 'user1:\Folder' False "" "" "x@vendor.example" "")"
expect 0 "name '.' with harmless action is info" audit --file "$CSV"
contains "INFO   IRA007" "IRA007 info without hiding action"
csv "$(row user1 "A1" True True "" False "" "" "x@vendor.example" "")"
expect 0 "two-character name is fine" audit --file "$CSV"
lacks "IRA007" "no IRA007 for A1"

# --- IRA008 mark all read
csv "$(row user1 "Read" True False "" True "" "" "" "")"
expect 1 "mark all read fails" audit --file "$CSV"
contains "MEDIUM IRA008" "IRA008 mark all as read"

# --- IRA090 / IRA091 / IRA092 export problems
printf '"Name","Enabled","DeleteMessage","MarkAsRead"\n"Clean","True","True","False"\n' > "$CSV"
expect 0 "export without condition columns: info only" audit --file "$CSV"
contains "INFO   IRA090" "IRA090 missing condition columns"
lacks "IRA004 rule" "IRA004 skipped when conditions are unknown"
printf '"Name","ForwardTo","SubjectOrBodyContainsWords","From"\n"x1","Microsoft.Exchange.Data.Storage.Management.ADRecipientOrAddress[]","",""\n' > "$CSV"
expect 0 "type-name column is info only" audit --file "$CSV" --internal-domain corp.example
contains "INFO   IRA091.*ForwardTo" "IRA091 type name in ForwardTo"
printf '"Name","SubjectContainsWords","DeleteMessage","SubjectOrBodyContainsWords","From"\n"x1","System.Collections.ArrayList","True","",""\n' > "$CSV"
expect 0 "type-name keyword column is info only" audit --file "$CSV"
contains "IRA091.*SubjectContainsWords" "IRA091 type name in SubjectContainsWords"
printf '"Name","DeleteMessage","SubjectOrBodyContainsWords","From"\n"ok","False","",""\n"broken,True\n' > "$CSV"
expect 0 "unterminated quote at end is info" audit --file "$CSV"
contains "INFO   IRA092" "IRA092 unterminated quoted field"

# --- CSV parsing
printf '#TYPE Selected.Microsoft.Exchange.Management.Common.InboxRule\r\n%s\r\n%s\r\n' "$HDR" "$(row user1 "Fwd" True False "" False 'a@evil.example' "" "" "")" > "$CSV"
expect 1 "#TYPE line and CRLF are handled" audit --file "$CSV" --internal-domain corp.example
contains "IRA001" "finding after #TYPE line"
contains "rules.csv:3" "origin line counts the #TYPE line"
printf '\357\273\277%s\n%s\n' "$HDR" "$(row user1 "." True True "" False "" "" "" "")" > "$CSV"
expect 1 "UTF-8 BOM before header is handled" audit --file "$CSV"
contains "IRA004" "Mailbox column found despite BOM"
contains "rules.csv:2 user1" "origin shows mailbox"
printf '"Name","From","SubjectOrBodyContainsWords","DeleteMessage","Description"\n"Multi","","","True","If the message:\n  is anything\nTake actions"\n"Second","x@vendor.example","","True",""\n' > "$CSV"
expect 1 "newline inside a quoted field is one record" audit --file "$CSV"
count_is "IRA004" 1 "only the first rule deletes all"
contains "(2 rule(s))" "two rules counted"
printf '"Name","ForwardTo","From","SubjectOrBodyContainsWords"\n"Quoted, ""name""","""Ext, Inc"" [SMTP:x@evil.example]","",""\n' > "$CSV"
expect 1 "commas and doubled quotes inside fields" audit --file "$CSV" --internal-domain corp.example
contains 'rule "Quoted, "name""' "rule name with comma and quotes parsed"
contains "IRA001.*evil.example" "address found inside quoted display name"
printf '"name","forwardto","from","subjectorbodycontainswords"\n"lc","a@evil.example","",""\n' > "$CSV"
expect 1 "header names are case-insensitive" audit --file "$CSV" --internal-domain corp.example

# --- disabled rules
csv "$(row user1 "Fwd" False False "" False 'a@evil.example' "" "" "")"
expect 1 "disabled rule is still reported" audit --file "$CSV" --internal-domain corp.example
contains "IRA001.*(rule is disabled)" "disabled rules are marked"

# --- redaction / origin / quiet
csv "$(row user9 "Secret project" True False "" False 'someone@evil.example' "" "" "")"
expect 1 "--no-origin run" audit --no-origin --file "$CSV" --internal-domain corp.example
lacks "user9" "--no-origin hides mailbox"
lacks "Secret project" "--no-origin hides rule name"
lacks "rules.csv" "--no-origin hides file"
contains "rule #1" "--no-origin numbers rules"
lacks "someone" "--no-origin never prints the local part"
expect 1 "-q run" audit -q --file "$CSV" --internal-domain corp.example
lacks "finding(s)" "-q drops summary"

# --- fail-on levels and env
csv "$(row user1 "Fwd" True False "" False 'Jane Doe' "" "" "")"
expect 0 "info only passes at default" audit --file "$CSV"
expect 1 "--fail-on info fails on info" audit --fail-on info --file "$CSV"
expect 1 "--fail-on=info form" audit --fail-on=info --file="$CSV"
csv "$(row user1 "Fwd" True False "" False 'a@evil.example' "" "" "")"
expect 0 "--fail-on never always passes" audit --fail-on never --file "$CSV" --internal-domain corp.example
expect 1 "--fail-on high fails on high" audit --fail-on high --file "$CSV" --internal-domain corp.example
csv "$(row user1 "Fwd" True False "" False 'a@evil.example' "" "" "")"
expect 0 "--fail-on high passes on medium (IRA002)" audit --fail-on high --file "$CSV"
expect 0 "INBOX_RULE_AUDIT_FAIL_ON=never" env INBOX_RULE_AUDIT_FAIL_ON=never ${TEST_SHELL:-sh} "$TOOL" --file "$CSV"
csv "$(row user1 "Redir" True False "" False "" 'a@corp.example' "" "")"
expect 1 "INBOX_RULE_AUDIT_STRICT=1 with --fail-on low" env INBOX_RULE_AUDIT_STRICT=1 ${TEST_SHELL:-sh} "$TOOL" --fail-on low --internal-domain=corp.example --file "$CSV"
contains "IRA010" "env strict enables IRA010"

# --- several files, odd paths
csv "$R_NEWS"
cp "$CSV" "$WORK/a=b.csv"
csv "$(row user2 "." True True "" False "" "" "" "")"
expect 1 "two files, finding in the second" audit --file "$WORK/a=b.csv" --file "$CSV"
contains "rules.csv:2 user2" "origin points at second file"
contains "(2 rule(s))" "rules from both files counted"
expect 0 "path with = is read as a file" audit --file "$WORK/a=b.csv"

# --- read-only: the input file is unchanged
_before=$(cksum < "$CSV")
audit --file "$CSV" > /dev/null 2>&1
_after=$(cksum < "$CSV")
if [ "$_before" = "$_after" ]; then ok "input file not modified"; else fail "input file not modified"; fi

printf '%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
