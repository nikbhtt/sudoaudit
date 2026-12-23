# sudoaudit

[![CI](https://github.com/nikbhtt/sudoaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/sudoaudit/actions/workflows/ci.yml)

**Find the ways a sudo rule turns into root.** sudoaudit parses sudoers, including `#includedir`, aliases, line continuations, tags and runas. It flags the rules and Defaults that hand out more than the person who wrote them meant to.

## Checks

| ID | Severity | Finding |
|---|---|---|
| SU01 | critical | `NOPASSWD: ALL`: any command as root, with no password. |
| SU03 | high | A command that can escape to a root shell or write any file: editors, pagers, `man`, interpreters, `find`, `tar`, `git`, `docker` and others (a GTFOBins-style list). Editors and pagers are flagged even with fixed arguments. Tools like `systemctl` are flagged only when their arguments are open or use wildcards. `NOEXEC` is respected. |
| SU04 | medium | A wildcard in command arguments. `/bin/cat /var/log/*` also matches `/var/log/../../etc/shadow`. |
| SU05 | high | A command without an absolute path. |
| SU06 | critical | **A writable command run as root**: the script, or the directory it's in, is group- or world-writable. Needs `--root`, or a copy laid out as `<root>/etc/sudoers`. |
| SU07 | high | Environment injection: `SETENV`, `!env_reset`, or `env_keep` holding `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`, `PERL5LIB`, `NODE_OPTIONS`, `BASH_ENV`, `PATH` and similar. |
| SU08 | critical | `!authenticate`. |
| SU09 | medium / low | `timestamp_timeout` is negative (never expires) or over 15 minutes; `use_pty` is missing; there's no `logfile` or `log_output`. |
| SU10 | critical / high | A rule for a broad principal: `ALL`, `%users`, `%everyone`, `%domain users`. |
| SU11 | high | A sudoers file that is group- or world-writable. |
| SU02 | low | `NOPASSWD` for a specific command. That's fine for automation accounts; review it for people. |

## Use

```bash
pip install -e .
sudo cat /etc/sudoers > sudoers.copy && sudoaudit sudoers.copy           # rules only
sudoaudit /etc/sudoers --root /                                          # with includes and permission checks
sudoaudit backups/host1/etc/sudoers --md report.md --json findings.json   # an offline copy of a host
```

When the file sits at `<root>/etc/sudoers`, includes and command paths are resolved under `<root>`, so you can audit a collected copy of a server.

Exit codes:
- `1`: a finding at or above `--fail-on` (default `high`);
- `0`: nothing at that level;
- `2`: the file can't be read.

sudoaudit only reads files. It never runs `sudo` or the commands it inspects.

## Example

[examples/etc/sudoers](examples/etc/sudoers) is a **synthetic** web and data host:
- a deploy user with `NOPASSWD: ALL`;
- `less` on `/var/log/*`;
- an ETL script in a world-writable directory;
- `PYTHONPATH` kept through `env_keep`;
- a never-expiring credential cache;
- `%users` allowed to run `apt-get`;
- a contractor allowed to run `vim` as root and a bare `tcpdump`.

[examples/report.md](examples/report.md) lists all of it.

[examples/etc/sudoers.good](examples/etc/sudoers.good) shows the fixed patterns: `sudoedit` instead of `vim`, exact commands, `use_pty`, a log file and a short timeout. It produces no findings.

## Limits

- The parser covers the sudoers grammar used in practice. Exotic constructs are reported as `SU00` (info) rather than guessed. Always validate edits with `visudo -c`.
- The shell-escape list is a strong default, not a complete one. Treat any root-run program that reads user-controlled files or options as a potential escape.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The tests cover:
- the parser: continuations, aliases, tags carried across commands, runas and comments;
- every check;
- `#includedir`, including skipping files with a dot in the name the way sudo does;
- writable scripts, directories and sudoers files;
- both example files through the CLI.

MIT licensed.
