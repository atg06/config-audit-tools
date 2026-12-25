#!/bin/sh
# Test suite for push-email-guard. Usage: sh tests/run.sh
# Uses throwaway repositories in a temp dir; ignores your global git config.

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../push-email-guard"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t pegtest)
trap 'rm -rf "$WORK"' EXIT

export HOME="$WORK/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$WORK/gitconfig"
mkdir -p "$HOME"; : > "$GIT_CONFIG_GLOBAL"
unset PUSH_EMAIL_GUARD_ALLOW GIT_AUTHOR_EMAIL GIT_COMMITTER_EMAIL GIT_DIR GIT_WORK_TREE

PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; [ -f "$WORK/out" ] && sed 's/^/       /' "$WORK/out"; }

# expect <exit code> <description> <command...>   (stdout+stderr saved to $WORK/out)
expect() {
    _want=$1; _desc=$2; shift 2
    "$@" > "$WORK/out" 2>&1; _got=$?
    if [ "$_got" -eq "$_want" ]; then ok "$_desc"; else fail "$_desc (exit $_got, want $_want)"; fi
}
contains() { if grep -q -- "$1" "$WORK/out"; then ok "$2"; else fail "$2"; fi; }
lacks()    { if grep -q -- "$1" "$WORK/out"; then fail "$2"; else ok "$2"; fi; }

commit() { # commit <author email> <committer email> <msg>
    GIT_AUTHOR_NAME=A GIT_AUTHOR_EMAIL=$1 GIT_COMMITTER_NAME=C GIT_COMMITTER_EMAIL=$2 \
        git commit -q --allow-empty -m "$3"
}

NR=12345+dev@users.noreply.github.com
BAD=someone@example.com

# --- setup: bare remote + clone
git init -q --bare "$WORK/remote.git"
git init -q "$WORK/repo"; cd "$WORK/repo" || exit 2
git remote add origin "$WORK/remote.git"
commit "$NR" "$NR" "init"
git push -q origin HEAD:refs/heads/main 2>/dev/null
git fetch -q origin

# --- check mode
expect 0 "check: no unpushed commits passes" sh "$TOOL" check
contains "0 commit(s) checked" "check: reports zero commits"

commit "$NR" "$NR" "good one"
expect 0 "check: noreply author+committer passes" sh "$TOOL" check
contains "1 commit(s) checked" "check: counts unpushed commit"

commit "$BAD" "$NR" "bad author"
expect 1 "check: bad author fails" sh "$TOOL" check
contains "author    <someone@example.com>" "check: names bad author"
lacks "committer <someone" "check: committer not flagged when fine"

expect 0 "check: explicit range excluding bad commit passes" sh "$TOOL" check HEAD~2..HEAD~1

git reset -q --hard HEAD~1
commit "$NR" "$BAD" "bad committer"
expect 1 "check: bad committer fails" sh "$TOOL" check
contains "committer <someone@example.com>" "check: names bad committer"

expect 0 "allowlist via env var" env PUSH_EMAIL_GUARD_ALLOW='*@example.com, *@users.noreply.github.com' sh "$TOOL" check
expect 0 "allowlist is case-insensitive" env PUSH_EMAIL_GUARD_ALLOW='SOMEONE@EXAMPLE.COM *@users.noreply.github.com' sh "$TOOL" check

expect 0 "allowlist command prints default" sh "$TOOL" allowlist
contains '^\*@users.noreply.github.com$' "default pattern is GitHub noreply"

git config --add pushEmailGuard.allow 'someone@example.com'
expect 0 "allowlist command runs with git config" sh "$TOOL" allowlist
lacks 'users.noreply' "configured allowlist replaces default"
expect 1 "configured allowlist without noreply rejects noreply author" sh "$TOOL" check
git config --add pushEmailGuard.allow '*@users.noreply.github.com'
expect 0 "allowlist via git config" sh "$TOOL" check
git config --unset-all pushEmailGuard.allow

# --- pre-push mode with synthetic stdin
Z=0000000000000000000000000000000000000000
TIP=$(git rev-parse HEAD); BASE=$(git rev-parse origin/main)
expect 1 "pre-push: update ref with bad commit fails" sh -c "printf 'refs/heads/main $TIP refs/heads/main $BASE\n' | sh '$TOOL' pre-push origin"
expect 1 "pre-push: new branch with bad commit fails" sh -c "printf 'refs/heads/x $TIP refs/heads/x $Z\n' | sh '$TOOL' pre-push origin"
expect 0 "pre-push: branch deletion is ignored" sh -c "printf '(delete) $Z refs/heads/x $BASE\n' | sh '$TOOL' pre-push origin"
expect 0 "pre-push: empty stdin passes" sh -c ": | sh '$TOOL' pre-push origin"

# --- install + real git push
expect 0 "install: writes hook" sh "$TOOL" install
[ -x "$(git rev-parse --git-path hooks)/pre-push" ] && ok "install: hook is executable" || fail "install: hook is executable"
expect 2 "install: refuses to overwrite without --force" sh "$TOOL" install
expect 0 "install: --force overwrites" sh "$TOOL" install --force

expect 1 "real push with bad committer is blocked" git push origin HEAD:refs/heads/main
contains "push-email-guard" "real push shows guard output"
[ "$(git rev-parse origin/main)" = "$BASE" ] && ok "remote unchanged after blocked push" || fail "remote unchanged after blocked push"

git reset -q --hard HEAD~1
expect 0 "real push with clean commits succeeds" git push origin HEAD:refs/heads/main
expect 0 "real push of new clean branch succeeds" git push origin HEAD:refs/heads/feature

# --- usage / errors
expect 2 "unknown command exits 2" sh "$TOOL" bogus
expect 0 "--version works" sh "$TOOL" --version
expect 0 "-V works" sh "$TOOL" -V
contains "push-email-guard 0.1.0" "-V prints the same as --version"
cd "$WORK" || exit 2
expect 2 "check outside a repo exits 2" sh "$TOOL" check

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
