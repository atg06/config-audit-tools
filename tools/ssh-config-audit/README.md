# ssh-config-audit

A read-only POSIX `sh` script that checks your OpenSSH **client** config
(`~/.ssh/config`, following `Include`) for settings that weaken host
authentication or expose your agent, X11 display or forwarded ports. It prints
the setting, why it matters, the `Host`/`Match` block it is in, and `file:line`.

Lines like `StrictHostKeyChecking no` or `ForwardAgent yes` under `Host *` are
often added once ("just to get past the prompt") and then apply to every host
you ever connect to. Existing tools such as `ssh-audit` and `sshd-lint` check
servers and `sshd_config`; this one checks the client side.

It is static: it never runs `ssh`, never executes `ProxyCommand`,
`Match exec` or `KnownHostsCommand`, and never opens private key files, so it
is safe to run on a config from an untrusted repository.

## Checks

| ID | Level | Finding |
|----|-------|---------|
| SCA001 | HIGH (all hosts) / MEDIUM (one host) | `StrictHostKeyChecking no`/`off` |
| SCA002 | HIGH / MEDIUM | `UserKnownHostsFile /dev/null` (or `NUL` on Windows) |
| SCA003 | HIGH / MEDIUM | `ForwardAgent` enabled (`yes` or a socket path) |
| SCA004 | HIGH / MEDIUM | `ForwardX11Trusted yes`; `ForwardX11 yes` for all hosts (MEDIUM) |
| SCA005 | MEDIUM (all hosts) / LOW (one host) | weak/legacy algorithms in `Ciphers`, `KexAlgorithms`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, etc. (`ssh-rsa`, `ssh-dss`, `*-cbc`, `arcfour*`, `diffie-hellman-group1/14-sha1`, `hmac-md5*`, ...) |
| SCA006 | MEDIUM | `GatewayPorts yes` (forwarded ports reachable from your network) |
| SCA007 | LOW | `HashKnownHosts no`; with `--strict`, also `HashKnownHosts` not enabled |
| SCA008 | INFO | `Match exec`, `KnownHostsCommand`, `PermitLocalCommand yes` (commands to review) |

"All hosts" means the setting is at top level, in a `Host` line containing a
lone `*` (e.g. `Host *` or `Host * !foo`), or in `Match all`. `Host *.example.com`
counts as one host group. Keywords are case-insensitive and both
`Keyword value` and `Keyword=value` are accepted, as in ssh.

Like ssh, the first value wins: if `ForwardAgent no` appears before a later
`Host *` block with `ForwardAgent yes`, the later one is ignored and not reported.

## Install

Requirements: any POSIX `sh` and `awk` (tested with Git for Windows `sh`,
`dash`, and `gawk --posix`). No other dependencies; `ssh` itself is not needed.

```sh
cp ssh-config-audit.sh ~/bin/ssh-config-audit
chmod +x ~/bin/ssh-config-audit
```

Or run it in place: `sh path/to/ssh-config-audit.sh`.

## Usage

```sh
ssh-config-audit                          # ~/.ssh/config and its Includes
ssh-config-audit --system                 # also /etc/ssh/ssh_config and %PROGRAMDATA%\ssh\ssh_config
ssh-config-audit --file deploy/ssh_config # audit a specific file (repeatable)
ssh-config-audit --file deploy/ssh_config --include-dir deploy  # resolve its relative Includes there
ssh-config-audit --strict --fail-on low   # stricter, for CI
ssh-config-audit --no-origin -q           # no paths or Host names (safe to paste)
```

Options: `--file PATH`, `--system`, `--include-dir DIR`, `--strict`,
`--fail-on high|medium|low|info|never` (default `medium`), `--no-origin`,
`-q/--quiet`, `-V/--version`, `-h/--help`.
Environment: `SSH_CONFIG_AUDIT_FAIL_ON=<level>`, `SSH_CONFIG_AUDIT_STRICT=1`.

Exit codes: `0` nothing at or above the `--fail-on` level (or no config found),
`1` findings, `2` usage error.

Example (demo file):

```text
$ ssh-config-audit --file demo_ssh_config --no-origin
HIGH   SCA003 ForwardAgent yes: agent forwarded to every host; root on any server can use your keys. Forward only to specific trusted hosts or use ProxyJump
HIGH   SCA001 StrictHostKeyChecking no: host key checking disabled; any server key is accepted (MITM risk). Use accept-new instead
LOW    SCA005 HostKeyAlgorithms +ssh-rsa: enables weak/legacy algorithm(s) ssh-rsa; keep only while this host requires it
ssh-config-audit: 3 finding(s): 2 high, 0 medium, 1 low, 0 info
```

Without `--no-origin` each line ends with the block and location, e.g.
`[Host *] /home/me/.ssh/config:2`.

Typical fixes: `StrictHostKeyChecking accept-new` instead of `no`; `ProxyJump`
instead of `ForwardAgent`; move `ForwardAgent`/`ForwardX11`/legacy algorithms
from `Host *` into the one `Host` block that needs them. To see what ssh
really uses for a host, run `ssh -G <host>` (note: it may evaluate `Match exec`).

## Tests

```sh
sh tests/run.sh
TEST_SHELL=dash dash tests/run.sh   # optional: run under dash
```

The suite uses a throwaway `HOME` and fake config files, so your real `~/.ssh`
is never read. It also checks that commands written in the config
(`Match exec`, `ProxyCommand`, `$(...)` in `Include`) are never executed.

## Limitations

- Static approximation of ssh's rules: it does not evaluate `Match` criteria
  or which host names a pattern really matches, and only shadows repeated
  settings between "all hosts" blocks.
- `Include` paths containing spaces are not supported; relative `Include`s in
  `--file` configs resolve under `~/.ssh` (as ssh does) unless `--include-dir`
  is given. Include depth is limited to 16, like ssh.
- It does not check file permissions of `~/.ssh` or key files (not meaningful
  on Windows), `known_hosts` contents, or `ssh-agent` state.
- `Ciphers`/`MACs` lists with wildcards (e.g. `+aes*`) are not expanded.

## License

Apache-2.0, see [LICENSE](LICENSE).
