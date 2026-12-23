# sudoers audit

Files: etc/sudoers, etc/sudoers.d/90-contractors

| ID | Severity | Where | Finding | Detail |
|---|---|---|---|---|
| SU01 | critical | etc/sudoers:17 | deploy can run ANY command as root without a password | `NOPASSWD: ALL` |
| SU06 | critical | etc/sudoers:18 | Writable directory of command run as root | `/opt/etl/bin/run_job.sh: 0o757` |
| SU03 | high | etc/sudoers.d/90-contractors:2 | 'vim' can escape to a root shell or write any file | `carol -> (root) /usr/bin/vim /etc/nginx/nginx.conf` |
| SU05 | high | etc/sudoers.d/90-contractors:3 | Command 'tcpdump' is not an absolute path | `tcpdump` |
| SU03 | high | etc/sudoers:16 | 'less' can escape to a root shell or write any file | `alice, bob -> (root) /usr/bin/less /var/log/*` |
| SU10 | high | etc/sudoers:19 | Rule applies to broad principal %users | `/usr/bin/apt-get update` |
| SU07 | high | etc/sudoers:20 | SETENV lets the caller pass any environment variable | `/usr/local/bin/backup.sh` |
| SU07 | high | etc/sudoers:5 | env_keep preserves LD_LIBRARY_PATH, PYTHONPATH | `Defaults env_keep += "LD_LIBRARY_PATH PYTHONPATH"` |
| SU04 | medium | etc/sudoers:16 | Wildcard in command arguments | `/usr/bin/less /var/log/*` |
| SU04 | medium | etc/sudoers:16 | Wildcard in command arguments | `/bin/cat /var/log/nginx/*` |
| SU09 | medium | etc/sudoers:6 | Credential cache never expires | `Defaults timestamp_timeout=-1` |
| SU09 | low | etc/sudoers | use_pty not set | `Defaults use_pty missing` |
| SU09 | low | etc/sudoers | No sudo I/O or file logging | `no logfile / log_output` |
| SU02 | low | etc/sudoers:16 | NOPASSWD for systemctl | `/usr/bin/systemctl restart nginx` |
| SU02 | low | etc/sudoers:16 | NOPASSWD for systemctl | `/usr/bin/systemctl reload nginx` |
| SU02 | low | etc/sudoers:16 | NOPASSWD for cat | `/bin/cat /var/log/nginx/*` |
| SU02 | low | etc/sudoers:18 | NOPASSWD for run_job.sh | `/opt/etl/bin/run_job.sh` |
| SU02 | low | etc/sudoers:18 | NOPASSWD for python3 | `/usr/bin/python3 /opt/etl/sync.py` |
| SU02 | low | etc/sudoers:20 | NOPASSWD for backup.sh | `/usr/local/bin/backup.sh` |

## Fixes

- **SU01** deploy can run ANY command as root without a password: Require a password, and list only the commands this account needs.
- **SU06** Writable directory of command run as root: Anyone who can write it gets root. Make it root-owned and not group/world-writable.
- **SU03** 'vim' can escape to a root shell or write any file: Use sudoedit for editing, a wrapper script with fixed arguments, or the NOEXEC tag (it does not stop every escape, e.g. file writes).
- **SU05** Command 'tcpdump' is not an absolute path: Use full paths; a relative name can be shadowed by a binary earlier in PATH.
- **SU10** Rule applies to broad principal %users: Scope sudo rules to named admin groups.
- **SU07** SETENV lets the caller pass any environment variable: Remove SETENV; it allows LD_PRELOAD-style injection.
- **SU07** env_keep preserves LD_LIBRARY_PATH, PYTHONPATH: Never keep loader or interpreter path variables; they let the caller run code as root.
- **SU04** Wildcard in command arguments: Wildcards also match '../' and extra options (e.g. /bin/cat /var/log/* matches '/var/log/../../etc/shadow'); list exact arguments.
- **SU09** Credential cache never expires: Keep timestamp_timeout at 15 minutes or less.
- **SU09** use_pty not set: Set 'Defaults use_pty' so background processes cannot hijack the terminal after sudo exits.
- **SU09** No sudo I/O or file logging: Set 'Defaults logfile=/var/log/sudo.log' (and log_output for sensitive hosts).
- **SU02** NOPASSWD for systemctl: Fine for automation accounts; for people, prefer a password prompt.
