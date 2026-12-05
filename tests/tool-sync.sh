#!/bin/sh
# Fails when a folder in tools/ is missing from the README table or from the
# TOOLS list in install.sh, or when the tools do not all print the same
# VERSION (the project has one version, see CHANGELOG.md).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
fail=0
versions=

for d in "$root"/tools/*/; do
    [ -d "$d" ] || continue
    n=$(basename "$d")
    grep -Fq "| [$n](tools/$n/) |" "$root/README.md" ||
        { echo "FAIL: $n is not in the README tool table"; fail=1; }
    grep -Eq "^(TOOLS=')?$n/[^:]+:$n'?\$" "$root/install.sh" ||
        { echo "FAIL: $n is not in the TOOLS list of install.sh"; fail=1; }
    v=$(sed -n 's/^VERSION=//p' "$d"/* 2>/dev/null | head -n 1)
    [ -n "$v" ] || { echo "FAIL: $n has no VERSION= line"; fail=1; continue; }
    versions="$versions$v
"
done

count=$(printf '%s' "$versions" | sort -u | grep -c . || true)
if [ "$count" -gt 1 ]; then
    echo "FAIL: tools print different versions:"; printf '%s' "$versions" | sort | uniq -c
    fail=1
fi

[ "$fail" -eq 0 ] && echo "ok: README, install.sh and versions match tools/"
exit "$fail"
