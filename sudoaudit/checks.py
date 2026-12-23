"""Findings for a parsed sudoers policy."""
from __future__ import annotations

import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from .parse import Policy

# Programs that can spawn a shell or write arbitrary files when run as root (GTFOBins-style list).
SHELL_ESCAPE = {
    "vi", "vim", "nvim", "view", "nano", "pico", "emacs", "ed", "less", "more", "most", "man", "pg",
    "find", "awk", "gawk", "mawk", "nawk", "sed", "perl", "python", "python2", "python3", "ruby", "irb",
    "lua", "node", "php", "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "env", "nice",
    "nohup", "timeout", "stdbuf", "xargs", "tar", "zip", "unzip", "git", "rsync", "scp", "ssh", "ftp",
    "nmap", "tee", "cp", "mv", "dd", "install", "chmod", "chown", "ln", "socat", "nc", "ncat", "openssl",
    "docker", "podman", "kubectl", "systemctl", "journalctl", "mount", "crontab", "apt", "apt-get",
    "yum", "dnf", "pip", "pip3", "npm", "make", "gdb", "strace", "script", "tmux", "screen", "watch",
    "flock", "busybox", "expect", "sqlite3", "mysql", "psql", "wget", "curl",
}
# These start an editor or pager (with a shell escape) no matter which arguments are fixed.
ALWAYS_ESCAPE = {"vi", "vim", "nvim", "view", "nano", "pico", "emacs", "ed", "less", "more", "most",
                 "man", "pg", "journalctl", "git", "gdb", "script", "tmux", "screen", "expect", "watch"}
DANGEROUS_ENV = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP",
                 "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "BASH_ENV", "ENV",
                 "PATH", "GCONV_PATH", "SHELLOPTS", "PS4"}
BROAD_PRINCIPALS = {"ALL", "%users", "%everyone", "%domain users", "%staff", "%Domain\\ Users"}


@dataclass
class Finding:
    id: str
    severity: str
    where: str
    title: str
    detail: str
    fix: str

    def to_dict(self):
        return asdict(self)


def _settings(pol: Policy):
    for d in pol.defaults:
        for s in d.settings:
            yield d, s.strip()


def check(pol: Policy, root: Path | None = None) -> list[Finding]:
    out: list[Finding] = []

    def add(fid, sev, where, title, detail, fix):
        out.append(Finding(fid, sev, where, title, detail, fix))

    for r in pol.rules:
        where = f"{r.file}:{r.line}"
        who = pol.expand(r.users)
        broad = [u for u in who if u in BROAD_PRINCIPALS]
        for c in r.commands:
            if c.negated:
                continue
            paths = pol.expand([c.path]) if c.path in pol.aliases else [c.path + (" " + c.args if c.args else "")]
            for full in paths:
                full = full.lstrip("!")
                path, _, args = full.partition(" ")
                base = os.path.basename(path)
                nopw = "NOPASSWD" in c.tags
                if path == "ALL":
                    if nopw:
                        add("SU01", "critical", where, f"{', '.join(who)} can run ANY command as {c.runas} without a password",
                            "NOPASSWD: ALL", "Require a password, and list only the commands this account needs.")
                    elif broad:
                        add("SU10", "critical", where, f"Broad principal {', '.join(broad)} gets full root",
                            f"{', '.join(who)} ALL", "Grant ALL only to a small admin group.")
                    continue
                if path not in ("sudoedit",) and not path.startswith("/"):
                    add("SU05", "high", where, f"Command '{path}' is not an absolute path",
                        full, "Use full paths; a relative name can be shadowed by a binary earlier in PATH.")
                open_args = not args or re.search(r"[*?\[]", args)
                if base in SHELL_ESCAPE and "NOEXEC" not in c.tags and (base in ALWAYS_ESCAPE or open_args):
                    add("SU03", "high", where, f"'{base}' can escape to a root shell or write any file",
                        f"{', '.join(who)} -> ({c.runas}) {full}",
                        f"Use sudoedit for editing, a wrapper script with fixed arguments, or the NOEXEC tag "
                        f"(it does not stop every escape, e.g. file writes).")
                if re.search(r"[*?\[]", args):
                    add("SU04", "medium", where, "Wildcard in command arguments",
                        full, "Wildcards also match '../' and extra options (e.g. /bin/cat /var/log/* matches "
                              "'/var/log/../../etc/shadow'); list exact arguments.")
                if nopw and not (base in SHELL_ESCAPE and (base in ALWAYS_ESCAPE or open_args)):
                    add("SU02", "low", where, f"NOPASSWD for {base}", full,
                        "Fine for automation accounts; for people, prefer a password prompt.")
                if "SETENV" in c.tags:
                    add("SU07", "high", where, "SETENV lets the caller pass any environment variable",
                        full, "Remove SETENV; it allows LD_PRELOAD-style injection.")
                if broad:
                    add("SU10", "high", where, f"Rule applies to broad principal {', '.join(broad)}", full,
                        "Scope sudo rules to named admin groups.")
                if root is not None and path.startswith("/"):
                    _writable(root, path, where, add)

    for d, s in _settings(pol):
        where = f"{d.file}:{d.line}"
        if s.startswith("!authenticate"):
            add("SU08", "critical", where, "Authentication disabled", f"Defaults{d.scope} {s}",
                "Remove !authenticate.")
        elif s == "!env_reset":
            add("SU07", "high", where, "env_reset disabled", f"Defaults{d.scope} {s}",
                "Keep env_reset on so callers cannot pass their environment to root.")
        elif s.startswith("env_keep"):
            names = set(re.findall(r"[A-Z_][A-Z0-9_]+", s.split("=", 1)[-1]))
            bad = sorted(names & DANGEROUS_ENV)
            if bad:
                add("SU07", "high", where, f"env_keep preserves {', '.join(bad)}", f"Defaults{d.scope} {s}",
                    "Never keep loader or interpreter path variables; they let the caller run code as root.")
        elif s.startswith("timestamp_timeout"):
            v = s.split("=", 1)[-1].strip()
            try:
                minutes = float(v)
            except ValueError:
                continue
            if minutes < 0 or minutes > 15:
                add("SU09", "medium" if minutes < 0 else "low", where,
                    "Credential cache never expires" if minutes < 0 else f"Credentials cached for {v} minutes",
                    f"Defaults{d.scope} {s}", "Keep timestamp_timeout at 15 minutes or less.")
    global_settings = {s.split("=")[0].strip() for d, s in _settings(pol) if not d.scope}
    if "use_pty" not in global_settings:
        add("SU09", "low", pol.files[0] if pol.files else "-", "use_pty not set", "Defaults use_pty missing",
            "Set 'Defaults use_pty' so background processes cannot hijack the terminal after sudo exits.")
    if not ({"logfile", "log_output", "log_subcmds"} & global_settings):
        add("SU09", "low", pol.files[0] if pol.files else "-", "No sudo I/O or file logging",
            "no logfile / log_output", "Set 'Defaults logfile=/var/log/sudo.log' (and log_output for sensitive hosts).")

    if root is not None:
        for f in pol.files:
            p = Path(f)
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_mode & 0o022:
                add("SU11", "high", f, "sudoers file is group- or world-writable",
                    oct(stat.S_IMODE(st.st_mode)), "chmod 0440 and chown root:root.")
    for f, n, msg in pol.errors:
        add("SU00", "info", f"{f}:{n}", "Line not understood", msg, "Check with 'visudo -c'.")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(out, key=lambda x: (order[x.severity], x.where, x.id))


def _writable(root: Path, cmd: str, where: str, add) -> None:
    target = root / cmd.lstrip("/")
    for p in (target, target.parent):
        try:
            st = p.stat()
        except OSError:
            return
        if st.st_mode & 0o022:
            what = "command" if p == target else "directory of command"
            add("SU06", "critical", where, f"Writable {what} run as root", f"{cmd}: {oct(stat.S_IMODE(st.st_mode))}",
                "Anyone who can write it gets root. Make it root-owned and not group/world-writable.")
            return
