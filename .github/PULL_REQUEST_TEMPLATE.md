## What

<!-- One change per PR. What does it change? Link the issue: "Fixes #123". -->

## Why

<!-- The problem it solves or the risk it reduces. -->

## How tested

<!-- Commands you ran and their results, for example:
     sh tools/<name>/tests/run.sh          -> 98/98 passed
     TEST_SHELL=dash dash tools/<name>/tests/run.sh -> 98/98 passed
     -->

## Checklist

- [ ] Tests pass with `sh` and with `dash` (`sh tools/<name>/tests/run.sh` and `TEST_SHELL=dash dash tools/<name>/tests/run.sh`), and new behaviour has a test.
- [ ] The tool's README is updated, and `CHANGELOG.md` has an entry if users will notice the change.
- [ ] No secrets, tokens or personal data anywhere (code, tests, examples, output). Placeholders such as `YOUR_API_KEY_HERE` and `user@example.com` only.
- [ ] Commits use my GitHub noreply email address.
- [ ] The change is for defensive use (auditing, hardening, detection, safe tooling).
- [ ] Anything I could not verify is marked as unverified.
