# push-email-guard

A git `pre-push` hook that blocks a push if **any** commit in it has an author
or committer email that is not on your allowlist. By default the allowlist is
GitHub noreply addresses (`*@users.noreply.github.com`).

It catches personal or work emails leaking into public history, for example
from a fresh clone where `user.email` fell back to a global default, from a
cherry-picked commit, or from an AI coding agent that committed with the wrong
identity.

Requirements: `git` and a POSIX shell. It has no other dependencies. Tested
with Git for Windows (Git Bash).

## Why not GitHub's built-in setting?

GitHub's "Block command line pushes that expose my email" setting is useful.
This tool covers what it leaves out:

| | GitHub setting | push-email-guard |
|---|---|---|
| Commits checked | only the most recent commit in the push | every commit being pushed |
| Fields checked | author | author and committer |
| Emails caught | private emails on *your* account | anything not on your allowlist |
| Hosts | GitHub only | any remote (GitLab, Gitea, self-hosted, ...) |
| When | after upload, on the server | before anything leaves your machine |

## Install

```sh
# 1. Put the script somewhere stable (any path works)
cp push-email-guard ~/bin/push-email-guard
chmod +x ~/bin/push-email-guard

# 2. Inside each repository you want to protect
cd /path/to/your/repo
sh ~/bin/push-email-guard install          # writes the pre-push hook
sh ~/bin/push-email-guard install --force # replaces an existing pre-push hook
```

`install` respects `core.hooksPath`. It will not overwrite an existing hook
unless you pass `--force`. If you already use a hook manager such as
pre-commit, lefthook or husky, call
`push-email-guard pre-push "$@"` from your existing pre-push hook instead.

## Usage

```sh
push-email-guard check                    # commits not yet on any remote
push-email-guard check main..feature      # any git rev-list range
push-email-guard check HEAD               # whole history of HEAD
push-email-guard allowlist                # show effective patterns
push-email-guard pre-push <remote> [url]  # hook mode (reads refs from stdin)
```

Exit codes: `0` all allowed, `1` disallowed email found, `2` usage or git error.

Example of a blocked push:

```
$ git push origin main
push-email-guard: commits with emails outside the allowlist:
  3f2a9c1d0b7e committer <someone@example.com>  bad committer
Allowed patterns:
  *@users.noreply.github.com
Fix: git config user.email <allowed address>, then rewrite the commits, e.g.
  git rebase -r <base> --exec "git commit --amend --no-edit --reset-author"
error: failed to push some refs to '...'
```

## Configuration

The allowlist holds glob patterns and is case-insensitive. It merges patterns
from two sources:

```sh
# per repository (or use --global)
git config --add pushEmailGuard.allow '*@users.noreply.github.com'
git config --add pushEmailGuard.allow 'ci-bot@example.org'

# per shell / CI job, separated by spaces or commas
export PUSH_EMAIL_GUARD_ALLOW='*@users.noreply.github.com, *@example.org'
```

If you configure any pattern, it replaces the default, so add the noreply
pattern yourself if you still want it. No credentials or secrets are read or
needed.

## Tests

```sh
sh tests/run.sh
```

The suite builds throwaway repositories and a bare remote in a temp directory.
It ignores your global and system git config, and it runs real `git push`
calls through the installed hook.

## Limitations

- A client-side hook can be bypassed with `git push --no-verify`. For
  enforcement, also use a server-side rule.
- It checks the author and committer headers only. It does not check emails in
  trailers (`Signed-off-by:`, `Co-authored-by:`) or in file contents.
- It reports the offending emails on your terminal. Take care if you run
  `check` in public CI logs.

## License

Apache-2.0, see [LICENSE](LICENSE).
