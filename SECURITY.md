# Security policy

## Reporting a vulnerability

Please **do not** open a public issue, discussion or pull request for a security problem.

Report it privately through GitHub: on this repository, go to **Security → Report a vulnerability** (private vulnerability reporting).

Include what is affected (tool, version or commit), how to reproduce it, and the impact you expect. We aim to acknowledge reports within 7 days. This is a volunteer project, so fix times vary; we will keep you updated and credit you if you wish.

## Scope

- Tools in `tools/`, the installer, the git hooks in `.githooks/`, and the CI configuration.
- Out of scope: upstream projects we contribute to. Report those to the upstream project's own security policy.

## Our own practices

- Tools here are read-only auditors by design: they do not execute commands found in the files they inspect and do not print secret values.
- Commits are checked locally for secrets and personal email addresses (`.githooks/`) and in CI with gitleaks.
