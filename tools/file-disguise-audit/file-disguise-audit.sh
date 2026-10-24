#!/bin/sh
# file-disguise-audit - flag disguised files (wrong extension, double extension, RLO).
# Read-only: reads only the first 64 bytes of each file (plus 4 at the PE header
# offset for MZ files); never opens, runs, moves
# or deletes anything. Needs only POSIX sh, dd, od, find, tr.
# Usage: file-disguise-audit.sh [PATH]... [-r] [--strict] [--fail-on LEVEL]
#                               [--no-origin] [-q] [-h]
# Exit: 0 = nothing at/above --fail-on, 1 = findings, 2 = usage/runtime error.

VERSION=0.1.0
PATHS=
RECURSE=0
STRICT=${FILE_DISGUISE_AUDIT_STRICT:-0}
FAIL_ON=${FILE_DISGUISE_AUDIT_FAIL_ON:-medium}
SHOW_ORIGIN=1
QUIET=0
NL='
'

usage() {
    cat <<'USAGE'
Usage: file-disguise-audit.sh [options] [PATH]...

Scans files (default: every file directly in ~/Downloads) for disguised ones:
executable content behind a document/image name, double extensions such as
invoice.pdf.exe, right-to-left override characters in names, risky executable
extensions and macro-enabled Office files. Only the first 64 bytes of a file
are read; nothing is executed, opened, moved or deleted.

Options:
  PATH             file, or folder (its files are scanned); repeatable
  -r, --recursive  also scan sub-folders (symlinks are never followed)
  --strict         also report legacy OLE Office files (.doc/.xls/.ppt) (LOW)
  --fail-on LEVEL  exit 1 if any finding is at or above LEVEL:
                   high | medium (default) | low | info | never
  --no-origin      hide file names and paths (safe to paste)
  -q, --quiet      print findings only, no summary line
  -V, --version    print version
  -h, --help       show this help

Environment: FILE_DISGUISE_AUDIT_FAIL_ON=<level>, FILE_DISGUISE_AUDIT_STRICT=1
USAGE
}

die() { printf 'file-disguise-audit: %s\n' "$1" >&2; exit 2; }

while [ $# -gt 0 ]; do
    case $1 in
        -r|--recursive) RECURSE=1 ;;
        --strict) STRICT=1 ;;
        --fail-on) [ $# -ge 2 ] || die "--fail-on needs a level"; FAIL_ON=$2; shift ;;
        --fail-on=*) FAIL_ON=${1#--fail-on=} ;;
        --no-origin) SHOW_ORIGIN=0 ;;
        -q|--quiet) QUIET=1 ;;
        -V|--version) echo "file-disguise-audit $VERSION"; exit 0 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; for _a in "$@"; do case $_a in *"$NL"*) die "paths containing a newline are not supported" ;; esac; PATHS="$PATHS$_a$NL"; done; break ;;
        -?*) usage >&2; die "unknown option: $1" ;;
        *"$NL"*) die "paths containing a newline are not supported" ;;
        *) PATHS="$PATHS$1$NL" ;;
    esac
    shift
done

case $FAIL_ON in
    high) FAIL_RANK=4 ;; medium) FAIL_RANK=3 ;; low) FAIL_RANK=2 ;;
    info) FAIL_RANK=1 ;; never) FAIL_RANK=99 ;;
    *) die "invalid --fail-on level: $FAIL_ON (use high|medium|low|info|never)" ;;
esac

if [ -z "$PATHS" ]; then
    if [ -n "${HOME:-}" ] && [ -d "$HOME/Downloads" ]; then
        PATHS="$HOME/Downloads$NL"
    else
        [ "$QUIET" -eq 1 ] || echo "file-disguise-audit: no Downloads folder found (give a PATH)"
        exit 0
    fi
else
    _chk=$PATHS
    while [ -n "$_chk" ]; do
        _p=${_chk%%"$NL"*}; _chk=${_chk#*"$NL"}
        [ -e "$_p" ] || die "cannot read: $_p"
    done
fi

N_HIGH=0; N_MED=0; N_LOW=0; N_INFO=0; N_FILES=0; BAD=0
EXEC_EXT=' exe scr js vbs hta lnk iso img bat ps1 cmd msi jar com pif wsf vbe jse cpl reg url chm dll dmg '
# extensions whose content we know how to judge
DOC_EXT=' pdf jpg jpeg png gif doc docx xls xlsx ppt pptx docm xlsm pptm rtf zip txt csv mp3 mp4 '
SCRIPT_EXT=' js vbs hta bat cmd ps1 '

# extension -> allowed content types ("-" = any non-executable content)
allowed_for() {
    case $1 in
        pdf) echo pdf ;; jpg|jpeg) echo jpg ;; png) echo png ;; gif) echo gif ;;
        docx|xlsx|pptx|docm|xlsm|pptm|zip) echo zip ;;
        doc|xls|ppt) echo "ole rtf zip" ;; rtf) echo rtf ;;
        *) echo - ;;
    esac
}

# report LEVEL ID KEY MESSAGE ORIGIN
report() {
    case $1 in
        HIGH) N_HIGH=$((N_HIGH + 1)); _r=4 ;;
        MEDIUM) N_MED=$((N_MED + 1)); _r=3 ;;
        LOW) N_LOW=$((N_LOW + 1)); _r=2 ;;
        *) N_INFO=$((N_INFO + 1)); _r=1 ;;
    esac
    [ "$_r" -ge "$FAIL_RANK" ] && BAD=1
    if [ "$SHOW_ORIGIN" -eq 1 ]; then
        printf '%-6s %s %s: %s [%s]\n' "$1" "$2" "$3" "$4" "$5"
    else
        printf '%-6s %s file: %s\n' "$1" "$2" "$4"
    fi
}

# printable ASCII only, so hostile names cannot drive the terminal
clean() { printf '%s' "$1" | LC_ALL=C tr -c ' -~' '?'; }

# pe_or_mz FILE HEX: "pe" only if e_lfanew (offset 0x3C) points to "PE\0\0"
pe_or_mz() {
    _lf=$(printf '%s' "$2" | cut -c121-128)
    [ ${#_lf} -eq 8 ] || { echo mz; return; }
    _off=$((0x$(printf '%s' "$_lf" | cut -c7-8)$(printf '%s' "$_lf" | cut -c5-6)$(printf '%s' "$_lf" | cut -c3-4)$(printf '%s' "$_lf" | cut -c1-2)))
    if [ "$_off" -lt 4 ] || [ "$_off" -gt 16777216 ]; then echo mz; return; fi
    _sig=$(dd if="$1" bs=1 skip="$_off" count=4 2>/dev/null | od -An -tx1 -v | tr -d ' \n')
    if [ "$_sig" = 50450000 ]; then echo pe; else echo mz; fi
}

# detect_type FILE -> pe elf macho script pdf zip ole jpg png gif rtf lnk (or empty)
detect_type() {
    _hex=$(dd if="$1" bs=64 count=1 2>/dev/null | od -An -tx1 -v | tr -d ' \n')
    case $_hex in
        4d5a*) echo "$(pe_or_mz "$1" "$_hex")" ;;
        7f454c46*) echo elf ;;
        feedface*|feedfacf*|cefaedfe*|cffaedfe*|cafebabe*) echo macho ;;
        2321*) echo script ;;
        255044462d*) echo pdf ;;
        504b0304*|504b0506*) echo zip ;;
        d0cf11e0a1b11ae1*) echo ole ;;
        ffd8ff*) echo jpg ;;
        89504e47*) echo png ;;
        47494638*) echo gif ;;
        7b5c727466*) echo rtf ;;
        4c000000011402*) echo lnk ;;
        *) echo ;;
    esac
}

type_label() {
    case $1 in
        pe) echo "Windows executable (PE)" ;; mz) echo "file starting with MZ (no PE header)" ;; elf) echo "Linux executable (ELF)" ;;
        macho) echo "macOS/Java executable" ;; script) echo "script (#! shebang)" ;;
        lnk) echo "Windows shortcut (.lnk)" ;; ole) echo "legacy Office/OLE" ;;
        *) echo "$1" ;;
    esac
}

scan_file() {
    _f=$1
    [ -L "$_f" ] && return 0
    [ -f "$_f" ] || return 0
    N_FILES=$((N_FILES + 1))
    _base=${_f##*/}
    _show=$(clean "$_base"); _org=$(clean "$_f")
    _lc=$(printf '%s' "$_base" | LC_ALL=C tr 'A-Z' 'a-z')

    _hexname=" $(printf '%s' "$_base" | od -An -tx1 -v | tr '\n' ' ' | tr -s ' ') "
    case $_hexname in
        *" e2 80 ae "*)
            report HIGH FDA003 "$_show" "right-to-left override (U+202E) in the name; the extension you see is not the real one" "$_org" ;;
    esac

    _ext=; _ext2=
    case $_lc in
        *.*)
            _ext=${_lc##*.}; _rest=${_lc%.*}
            case $_rest in *.*) _ext2=${_rest##*.} ;; esac ;;
    esac
    # extensions with spaces or odd characters are not matched
    case $_ext in *[!a-z0-9]*) _ext= ;; esac
    case $_ext2 in *[!a-z0-9]*) _ext2= ;; esac

    _isexec=0
    if [ -n "$_ext" ]; then case "$EXEC_EXT" in *" $_ext "*) _isexec=1 ;; esac; fi

    if [ "$_isexec" -eq 1 ] && [ -n "$_ext2" ]; then
        case "$DOC_EXT" in *" $_ext2 "*)
            report HIGH FDA002 "$_show" "double extension: looks like a .$_ext2 file but ends in .$_ext (executable)" "$_org" ;;
        esac
    fi
    if [ "$_isexec" -eq 1 ]; then
        report MEDIUM FDA004 "$_show" "risky executable file type .$_ext; make sure you expected it" "$_org"
    fi
    if [ -n "$_ext" ]; then case " docm xlsm pptm " in *" $_ext "*)
        report MEDIUM FDA005 "$_show" "macro-enabled Office file (.$_ext); macros can run code when enabled" "$_org" ;;
    esac; fi

    [ -s "$_f" ] || return 0
    [ -r "$_f" ] || { report INFO FDA008 "$_show" "cannot read the file, content not checked" "$_org"; return 0; }
    _type=$(detect_type "$_f")
    [ -n "$_type" ] || return 0

    _known=0; _script=0
    if [ -n "$_ext" ]; then
        case "$DOC_EXT" in *" $_ext "*) _known=1 ;; esac
        case "$SCRIPT_EXT" in *" $_ext "*) _script=1 ;; esac
    fi
    case $_type in
        pe|elf|macho|script|lnk)
            if [ "$_known" -eq 1 ]; then
                report HIGH FDA001 "$_show" "content is a $(type_label "$_type") but the name says .$_ext" "$_org"
            elif [ "$_script" -eq 1 ] && [ "$_type" != script ] && [ "$_type" != lnk ]; then
                report HIGH FDA001 "$_show" "content is a $(type_label "$_type") but the name says .$_ext" "$_org"
            fi ;;
        mz)
            if [ "$_known" -eq 1 ] || [ "$_script" -eq 1 ]; then
                report LOW FDA009 "$_show" "starts with MZ but has no PE header (probably text or an old DOS file); name says .$_ext" "$_org"
            fi ;;
        *)
            if [ "$_known" -eq 1 ]; then
                _al=$(allowed_for "$_ext")
                if [ "$_al" != - ]; then
                    case " $_al " in *" $_type "*) ;; *)
                        if [ "$_type" = ole ]; then case $_ext in docx|xlsx|pptx|docm|xlsm|pptm)
                            report LOW FDA010 "$_show" "OLE container: possibly password-protected, or a renamed legacy file (name says .$_ext)" "$_org" ;;
                            *) report MEDIUM FDA006 "$_show" "content looks like $(type_label "$_type") but the name says .$_ext" "$_org" ;;
                        esac
                        else
                            report MEDIUM FDA006 "$_show" "content looks like $(type_label "$_type") but the name says .$_ext" "$_org"
                        fi ;;
                    esac
                fi
            fi
            if [ "$STRICT" -eq 1 ] && [ "$_type" = ole ]; then case $_ext in doc|xls|ppt)
                report LOW FDA007 "$_show" "legacy OLE Office file (.$_ext) can hold macros; prefer .docx/.xlsx/.pptx" "$_org" ;;
            esac; fi ;;
    esac
}

# Split on newline only, so paths with spaces survive.
OLDIFS=$IFS; IFS=$NL
set -f
# shellcheck disable=SC2086
set -- $PATHS
set +f
IFS=$OLDIFS

TMPD=$(mktemp -d 2>/dev/null || mktemp -d -t fda) || die "cannot create a temporary directory"
trap 'rm -rf "$TMPD"' EXIT HUP INT TERM
LIST=$TMPD/list; ERR=$TMPD/err
# find prints each path on its own line; a path that itself contains a newline
# is printed as an empty line instead, so it cannot be split or skipped silently.
NLSAFE='for f; do case $f in *"
"*) echo ;; *) printf "%s\n" "$f" ;; esac; done'
for _p in "$@"; do
    if [ -d "$_p" ]; then
        _d=${_p%/}; [ -n "$_d" ] || _d=/
        case $_d in -*) _d=./$_d ;; esac
        : > "$ERR"
        if [ "$RECURSE" -eq 1 ]; then
            find "$_d" -type f -exec sh -c "$NLSAFE" sh {} + > "$LIST" 2> "$ERR"
        else
            find "$_d/." ! -name . -prune -type f -exec sh -c "$NLSAFE" sh {} + 2> "$ERR" | sed 's|/\./|/|' > "$LIST"
        fi
        while IFS= read -r _f; do
            if [ -z "$_f" ]; then
                report MEDIUM FDA011 "(name with newline)" "a file name contains a newline (hides names from line-based tools); not checked, inspect it by hand" "$(clean "$_d")"
            else
                scan_file "$_f"
            fi
        done < "$LIST"
        if [ -s "$ERR" ]; then
            report INFO FDA008 "$(clean "$_d")" "some folders or files could not be read, not checked ($(clean "$(head -n 1 "$ERR")"))" "$(clean "$_d")"
        fi
    else
        scan_file "$_p"
    fi
done

if [ "$QUIET" -eq 0 ]; then
    _n=$((N_HIGH + N_MED + N_LOW + N_INFO))
    if [ "$_n" -eq 0 ]; then
        printf 'file-disguise-audit: no disguised files found in %d file(s)\n' "$N_FILES"
    else
        printf 'file-disguise-audit: %d finding(s): %d high, %d medium, %d low, %d info\n' "$_n" "$N_HIGH" "$N_MED" "$N_LOW" "$N_INFO"
    fi
fi
exit "$BAD"
