#!/bin/sh
# Test suite for file-disguise-audit. Usage: sh tests/run.sh
# Fixtures are harmless hand-made files (a few header bytes); nothing real.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../file-disguise-audit.sh"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t fdatest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home"
D="$WORK/d"
mkdir -p "$HOME" "$D" "$WORK/empty"
unset FILE_DISGUISE_AUDIT_FAIL_ON FILE_DISGUISE_AUDIT_STRICT

PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; [ -f "$WORK/out" ] && sed 's/^/       /' "$WORK/out"; }
expect() {
    _want=$1; _desc=$2; shift 2
    "$@" > "$WORK/out" 2>&1 </dev/null; _got=$?
    if [ "$_got" -eq "$_want" ]; then ok "$_desc"; else fail "$_desc (exit $_got, want $_want)"; fi
}
contains() { if grep -q -- "$1" "$WORK/out"; then ok "$2"; else fail "$2"; fi; }
lacks()    { if grep -q -- "$1" "$WORK/out"; then fail "$2"; else ok "$2"; fi; }

audit() { ${TEST_SHELL:-sh} "$TOOL" "$@"; }
fresh() { rm -rf "$D"; mkdir -p "$D"; }
mk() { printf "$2" > "$D/$1"; }   # mk NAME PRINTF-FORMAT
# Minimal harmless PE-looking header: "MZ", zeros, e_lfanew=0x40 at offset 0x3C, then "PE\0\0".
_z=; _i=0; while [ "$_i" -lt 58 ]; do _z="$_z\0"; _i=$((_i + 1)); done
PEFMT="MZ${_z}@\0\0\0PE\0\0"

# --- CLI basics
expect 0 "--help exits 0" audit --help
contains "Usage:" "--help prints usage"
expect 0 "--version exits 0" audit --version
contains "file-disguise-audit 0.1.0" "--version prints name and 0.1.0"
expect 2 "unknown option exits 2" audit --bogus
expect 2 "invalid --fail-on exits 2" audit --fail-on extreme
expect 2 "missing path exits 2" audit "$WORK/nope"
expect 2 "--fail-on without value exits 2" audit --fail-on

# --- default folder
expect 0 "no ~/Downloads exits 0" audit
contains "no Downloads folder found" "missing Downloads is reported"
mkdir -p "$HOME/Downloads"; printf "$PEFMT" > "$HOME/Downloads/a.pdf"
expect 1 "default scans ~/Downloads" audit
contains "FDA001" "default finding from ~/Downloads"

# --- clean
fresh
mk ok.pdf '%%PDF-1.7\n'; mk ok.png '\211PNG\r\n\032\n'; mk ok.jpg '\377\330\377\340'
mk ok.docx 'PK\003\004'; mk ok.txt 'hello\n'; mk ok.doc '\320\317\021\340\241\261\032\341'
mk script.sh '#!/bin/sh\n'; mk lib.bin "$PEFMT"
expect 0 "clean folder passes" audit "$D"
contains "no disguised files found in 8 file(s)" "clean summary"

# --- FDA001 executable content behind a harmless name
fresh; mk x.pdf "$PEFMT"
expect 1 "MZ in .pdf exits 1" audit "$D"
contains "HIGH   FDA001 x.pdf" "FDA001 PE in .pdf"
contains "Windows executable" "FDA001 names the real type"
fresh; mk x.jpg '\177ELF\002\001\001\0'
expect 1 "ELF in .jpg" audit "$D"; contains "FDA001.*Linux executable" "FDA001 ELF in .jpg"
fresh; mk x.docx '#!/bin/sh\necho hi\n'
expect 1 "shebang in .docx" audit "$D"; contains "FDA001.*script" "FDA001 script in .docx"
fresh; mk x.png 'L\0\0\0\001\024\002\0'
expect 1 "lnk header in .png" audit "$D"; contains "FDA001.*shortcut" "FDA001 lnk in .png"
fresh; mk x.js "$PEFMT"
expect 1 "PE in .js" audit "$D"; contains "FDA001" "FDA001 PE in .js"
fresh; mk x.PDF "$PEFMT"
expect 1 "uppercase extension handled" audit "$D"; contains "FDA001" "FDA001 for .PDF"

# --- FDA002 double extension
fresh; mk 'invoice.pdf.exe' 'x'
expect 1 "invoice.pdf.exe exits 1" audit "$D"
contains "HIGH   FDA002 invoice.pdf.exe" "FDA002 double extension"
fresh; mk 'report.doc.js' 'x'
expect 1 ".doc.js" audit "$D"; contains "FDA002" "FDA002 .doc.js"
fresh; mk 'setup.tar.exe' 'x'
expect 1 "unknown first extension still FDA004" audit "$D"
lacks "FDA002" "no FDA002 for .tar.exe"

# --- FDA003 right-to-left override
fresh; mk "$(printf 'annex\342\200\256fdp.exe')" 'x'
expect 1 "RLO name exits 1" audit "$D"
contains "HIGH   FDA003" "FDA003 RLO"
lacks "$(printf '\342\200\256')" "RLO is not echoed to the terminal"

# --- FDA004 risky extensions
for e in exe scr js vbs hta lnk iso img bat ps1 cmd; do
    fresh; mk "tool.$e" 'x'
    expect 1 ".$e flagged" audit "$D"; contains "MEDIUM FDA004" "FDA004 for .$e"
done
fresh; mk 'tool.exe' 'x'
expect 0 "--fail-on high ignores medium" audit --fail-on high "$D"
expect 1 "--fail-on low" audit --fail-on=low "$D"
expect 0 "--fail-on never" audit --fail-on never "$D"
FILE_DISGUISE_AUDIT_FAIL_ON=never expect 0 "env FAIL_ON=never" audit "$D"

# --- FDA005 macro-enabled
fresh; mk a.docm 'PK\003\004'; mk b.xlsm 'PK\003\004'
expect 1 "macro extensions" audit "$D"
contains "FDA005 a.docm" "FDA005 .docm"; contains "FDA005 b.xlsm" "FDA005 .xlsm"

# --- FDA006 content type mismatch
fresh; mk x.docx '\320\317\021\340\241\261\032\341'
expect 1 "OLE in .docx at --fail-on low" audit --fail-on low "$D"; contains "LOW    FDA010 x.docx" "FDA010 OLE in .docx"
expect 0 "OLE in .docx is LOW (exit 0 by default)" audit "$D"
contains "possibly password-protected, or a renamed legacy file" "FDA010 wording"
lacks "FDA006" "OLE in .docx is not FDA006"
fresh; mk x.zip '\320\317\021\340\241\261\032\341'
expect 1 "OLE in .zip" audit "$D"; contains "MEDIUM FDA006 x.zip" "FDA006 OLE in .zip"
fresh; mk x.pdf '\211PNG\r\n\032\n'
expect 1 "PNG named .pdf" audit "$D"; contains "FDA006.*png" "FDA006 png in .pdf"
fresh; mk x.doc 'PK\003\004'
expect 0 "zip in .doc is accepted (docx renamed)" audit "$D"

# --- FDA007 strict
fresh; mk old.doc '\320\317\021\340\241\261\032\341'
expect 0 "legacy .doc is clean by default" audit "$D"
expect 1 "--strict --fail-on low" audit --strict --fail-on low "$D"
contains "LOW    FDA007" "FDA007 under --strict"
expect 0 "--strict at default level exits 0" audit --strict "$D"
FILE_DISGUISE_AUDIT_STRICT=1 expect 0 "env STRICT" audit "$D"
contains "FDA007" "env STRICT reports FDA007"

# --- FDA008 unreadable (skipped when running as root)
fresh; mk locked.pdf "$PEFMT"; chmod 000 "$D/locked.pdf"
if [ -r "$D/locked.pdf" ]; then ok "unreadable test skipped (root)"; ok "unreadable test skipped (root)"; else
    expect 0 "unreadable file does not fail by default" audit "$D"
    contains "INFO   FDA008" "FDA008 unreadable"
fi
chmod 644 "$D/locked.pdf"

# --- paths, recursion, output options
fresh; mkdir "$D/sub dir"; printf "$PEFMT" > "$D/sub dir/deep.pdf"; mk top.txt 'hi'
expect 0 "sub-folder not scanned by default" audit "$D"
expect 1 "-r scans sub-folders (path with space)" audit -r "$D"
contains "deep.pdf" "-r finds deep file"
expect 1 "single file argument" audit "$D/sub dir/deep.pdf"
fresh; ln -s /bin/sh "$D/link.pdf" 2>/dev/null
if [ ! -L "$D/link.pdf" ]; then ok "symlink test skipped (no symlinks here)"; else
expect 0 "symlinks are skipped" audit "$D"; fi
fresh; mk x.pdf "$PEFMT"
expect 1 "--no-origin" audit --no-origin "$D"
lacks "x.pdf" "--no-origin hides names"; lacks "$D" "--no-origin hides paths"
expect 1 "-q" audit -q "$D"; lacks "finding(s)" "-q drops summary"
expect 1 "summary" audit "$D"; contains "1 finding(s): 1 high, 0 medium, 0 low, 0 info" "summary counts"
expect 0 "empty folder" audit "$WORK/empty"; contains "in 0 file(s)" "empty summary"
fresh; : > "$D/empty.pdf"
expect 0 "empty file ignored" audit "$D"

# --- FDA009 MZ without a PE header (text file starting with "MZ")
fresh; mk notes.pdf 'MZ is a person\n'
expect 0 "MZ text in .pdf is not HIGH" audit "$D"
lacks "HIGH" "no HIGH for MZ text"
expect 1 "MZ text reported at --fail-on low" audit --fail-on low "$D"
contains "LOW    FDA009 notes.pdf" "FDA009 MZ without PE header"
fresh; mk bad.pdf 'MZ\220\0\003\0'
expect 0 "short MZ file is not HIGH" audit "$D"; contains "FDA009" "FDA009 short MZ file"
fresh; mk e.pdf "MZ${_z}@\0\0\0XX\0\0"
expect 0 "e_lfanew pointing at non-PE is not HIGH" audit "$D"; contains "FDA009" "FDA009 wrong signature"
fresh; mk big.pdf "MZ${_z}\377\377\377\177"
expect 0 "huge e_lfanew is not HIGH" audit "$D"; contains "FDA009" "FDA009 huge offset"
fresh; mk real.pdf "$PEFMT"
expect 1 "real PE header in .pdf is HIGH" audit "$D"; contains "HIGH   FDA001" "FDA001 with PE header"

# --- FDA004 extra risky types
for e in msi jar com pif wsf vbe jse cpl reg url chm dll dmg; do
    fresh; mk "tool.$e" 'x'
    expect 1 ".$e flagged" audit "$D"; contains "MEDIUM FDA004" "FDA004 for .$e"
done

# --- FDA011 newline in a file name (cannot be split or skipped)
fresh; mk "$(printf 'a\nb.pdf')" "$PEFMT"; mk ok.txt 'hi'
expect 1 "newline in name exits 1" audit "$D"; contains "MEDIUM FDA011" "FDA011 newline name"
expect 1 "newline in name with -r" audit -r "$D"; contains "FDA011" "FDA011 with -r"
contains "in 1 file\|2 finding\|1 finding" "other files still scanned"
expect 2 "newline in argument exits 2" audit "$(printf 'a\nb')"

# --- leading dash and unreadable folders
fresh; mkdir "$D/-dash"; printf "$PEFMT" > "$D/-dash/x.pdf"
expect 1 "folder named -dash (relative)" sh -c "cd \"$D\" && ${TEST_SHELL:-sh} \"$TOOL\" -- -dash"
contains "FDA001" "leading-dash folder is scanned"
fresh; mkdir "$D/locked"; chmod 000 "$D/locked"
if [ -r "$D/locked" ]; then ok "unreadable folder test skipped (root)"; ok "unreadable folder test skipped (root)"; else
    expect 0 "unreadable folder is not fatal" audit -r "$D"
    contains "INFO   FDA008" "find errors are reported"
fi
chmod 755 "$D/locked"

# --- read-only: nothing is changed
fresh; mk 'a.pdf.exe' "$PEFMT"; mk b.pdf "$PEFMT"
_before=$(cd "$D" && ls -l | cksum; cksum "$D"/* )
audit "$D" >/dev/null 2>&1 </dev/null
_after=$(cd "$D" && ls -l | cksum; cksum "$D"/* )
if [ "$_before" = "$_after" ]; then ok "files unchanged after scan"; else fail "files unchanged after scan"; fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
