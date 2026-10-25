#!/bin/sh
# install.sh - install (or uninstall) the tools in tools/ into a bin directory.
# POSIX sh. Never needs root, never downloads anything, never edits PATH or
# shell startup files. It only copies the files listed in TOOLS below.
# Usage: sh install.sh [--prefix DIR] [--dry-run] [--uninstall] [-h]
# Exit: 0 = ok, 1 = a file was left alone (not ours), 2 = usage or I/O error.

# Fixed list: <source path below tools/>:<installed name>
TOOLS='push-email-guard/push-email-guard:push-email-guard
git-config-audit/git-config-audit.sh:git-config-audit
ssh-config-audit/ssh-config-audit.sh:ssh-config-audit
npmrc-audit/npmrc-audit.sh:npmrc-audit
mail-auth-audit/mail-auth-audit.sh:mail-auth-audit
file-disguise-audit/file-disguise-audit.sh:file-disguise-audit
lookalike-domain-audit/lookalike-domain-audit.sh:lookalike-domain-audit
inbox-rule-audit/inbox-rule-audit.sh:inbox-rule-audit'

PREFIX=
DRY_RUN=0
UNINSTALL=0
NL='
'

usage() {
    cat <<'USAGE'
Usage: sh install.sh [options]

Copies push-email-guard, git-config-audit, ssh-config-audit, npmrc-audit,
mail-auth-audit, file-disguise-audit, lookalike-domain-audit and
inbox-rule-audit from tools/ into a bin directory (default: ~/.local/bin).

Options:
  --prefix DIR   install into DIR instead of ~/.local/bin
  --dry-run      print what would be done, change nothing
  --uninstall    remove the installed tools (only files installed from here)
  -h, --help     show this help

No root, no downloads, no PATH changes: if DIR is not on your PATH,
a hint is printed. Exit codes: 0 ok, 1 a file was left alone, 2 error.
USAGE
}

die() { printf 'install.sh: %s\n' "$1" >&2; exit 2; }
say() { printf '%s\n' "$1"; }

while [ $# -gt 0 ]; do
    case $1 in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; PREFIX=$2; shift ;;
        --prefix=*) PREFIX=${1#--prefix=} ;;
        --dry-run) DRY_RUN=1 ;;
        --uninstall) UNINSTALL=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done

if [ -z "$PREFIX" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; use --prefix DIR"
    PREFIX=$HOME/.local/bin
fi
# strip trailing slashes (keep "/" itself)
while :; do
    case $PREFIX in */) [ "$PREFIX" = / ] && break; PREFIX=${PREFIX%/} ;; *) break ;; esac
done
[ -n "$PREFIX" ] || die "--prefix must not be empty"
if [ -e "$PREFIX" ] && [ ! -d "$PREFIX" ]; then
    die "prefix exists but is not a directory: $PREFIX"
fi

SRC=$(cd "$(dirname "$0")" && pwd)/tools || die "cannot find the repository directory"

# Check every source before touching anything.
_old_ifs=$IFS; IFS=$NL
for _t in $TOOLS; do
    [ -f "$SRC/${_t%%:*}" ] || { IFS=$_old_ifs; die "missing source file: $SRC/${_t%%:*} (run from a complete checkout)"; }
done
IFS=$_old_ifs

# is_ours FILE NAME: FILE is one of our tools (any version) if its second line
# is the tool's header comment "# NAME..." (all our tools start this way).
is_ours() {
    _l2=$(sed -n 2p "$1" 2>/dev/null)
    case $_l2 in "# $2"[:\ ]*) return 0 ;; esac
    return 1
}

N_DONE=0; N_SAME=0; N_SKIP=0
if [ "$DRY_RUN" = 1 ]; then W='would '; else W=; fi

if [ "$UNINSTALL" = 0 ] && [ ! -d "$PREFIX" ]; then
    say "${W}create directory $PREFIX"
    [ "$DRY_RUN" = 1 ] || mkdir -p "$PREFIX" || die "cannot create $PREFIX"
fi

IFS=$NL
for _t in $TOOLS; do
    IFS=$_old_ifs
    _src=$SRC/${_t%%:*}; _name=${_t##*:}; _dst=$PREFIX/$_name
    if [ "$UNINSTALL" = 1 ]; then
        if [ ! -e "$_dst" ] && [ ! -L "$_dst" ]; then
            say "not installed: $_dst"; N_SAME=$((N_SAME + 1))
        elif [ -f "$_dst" ] && is_ours "$_dst" "$_name"; then
            say "${W}remove $_dst"
            [ "$DRY_RUN" = 1 ] || rm -f "$_dst" || die "cannot remove $_dst"
            N_DONE=$((N_DONE + 1))
        else
            printf 'install.sh: left alone (not installed by this script): %s\n' "$_dst" >&2
            N_SKIP=$((N_SKIP + 1))
        fi
    else
        if [ -d "$_dst" ] || { [ -e "$_dst" ] && ! is_ours "$_dst" "$_name"; }; then
            printf 'install.sh: left alone (exists and is not ours; remove it or use --prefix): %s\n' "$_dst" >&2
            N_SKIP=$((N_SKIP + 1))
        elif [ -f "$_dst" ] && cmp -s "$_src" "$_dst" && [ -x "$_dst" ]; then
            say "up to date: $_dst"; N_SAME=$((N_SAME + 1))
        else
            say "${W}install $_src -> $_dst"
            if [ "$DRY_RUN" = 0 ]; then
                _tmp=$PREFIX/.$_name.tmp.$$
                if cp "$_src" "$_tmp" && chmod 755 "$_tmp" && mv -f "$_tmp" "$_dst"; then :; else
                    rm -f "$_tmp"; die "cannot install $_dst"
                fi
            fi
            N_DONE=$((N_DONE + 1))
        fi
    fi
    IFS=$NL
done
IFS=$_old_ifs

if [ "$UNINSTALL" = 1 ]; then
    say "${W:+dry run: }removed $N_DONE, not installed $N_SAME, left alone $N_SKIP"
else
    say "${W:+dry run: }installed $N_DONE, up to date $N_SAME, left alone $N_SKIP"
    case ":${PATH:-}:" in
        *":$PREFIX:"*) ;;
        *) say "note: $PREFIX is not on your PATH. Add it in your shell profile, e.g.:"
           say "  export PATH=\"$PREFIX:\$PATH\"" ;;
    esac
fi
[ "$N_SKIP" -eq 0 ] || exit 1
exit 0
