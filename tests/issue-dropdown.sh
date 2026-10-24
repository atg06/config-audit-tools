#!/bin/sh
# Fails when the "Tool" dropdown in .github/ISSUE_TEMPLATE/bug_report.yml
# is out of sync with the folders in tools/.
# Optional: SYNC_IGNORE="name1 name2" skips folders still in progress.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tpl="$root/.github/ISSUE_TEMPLATE/bug_report.yml"
ignore=" ${SYNC_IGNORE:-} "
fail=0

[ -f "$tpl" ] || { echo "FAIL: $tpl not found"; exit 1; }

check_kind() { # kind dir
  kind=$1; dir=$2
  for d in "$root/$dir"/*/; do
    [ -d "$d" ] || continue
    n=$(basename "$d")
    case "$ignore" in *" $n "*) continue ;; esac
    if ! grep -Fxq "        - \"$kind: $n\"" "$tpl"; then
      echo "FAIL: missing dropdown entry:   - \"$kind: $n\""; fail=1
    fi
  done
  grep -E "^        - \"$kind: " "$tpl" | sed "s/^        - \"$kind: //; s/\"\$//" |
  while IFS= read -r n; do
    [ -d "$root/$dir/$n" ] || echo "STALE: $kind: $n has no folder in $dir/"
  done > "${TMPDIR:-/tmp}/dd.$$" || true
  if [ -s "${TMPDIR:-/tmp}/dd.$$" ]; then cat "${TMPDIR:-/tmp}/dd.$$"; fail=1; fi
  rm -f "${TMPDIR:-/tmp}/dd.$$"
}

check_kind tool tools
if [ "$fail" -eq 0 ]; then echo "ok: bug_report.yml dropdown matches tools/"; fi
exit "$fail"
