"""A small sudoers parser: continuation lines, comments, includes, aliases, Defaults and user specs."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

TAGS = {"NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV", "LOG_INPUT", "NOLOG_INPUT",
        "LOG_OUTPUT", "NOLOG_OUTPUT", "MAIL", "NOMAIL", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT"}
ALIAS_KINDS = ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias")


@dataclass
class Command:
    path: str            # first word, e.g. /usr/bin/vim, ALL, sudoedit, or an alias name
    args: str            # rest of the command spec
    tags: set[str]
    runas: str           # e.g. "root", "ALL", "ALL : ALL"
    negated: bool = False


@dataclass
class Rule:
    file: str
    line: int
    users: list[str]
    hosts: list[str]
    commands: list[Command]


@dataclass
class Default:
    file: str
    line: int
    scope: str          # "" or ":user", "@host", ">runas", "!cmnd"
    settings: list[str]


@dataclass
class Policy:
    rules: list[Rule] = field(default_factory=list)
    defaults: list[Default] = field(default_factory=list)
    aliases: dict[str, list[str]] = field(default_factory=dict)
    files: list[str] = field(default_factory=list)
    errors: list[tuple[str, int, str]] = field(default_factory=list)

    def expand(self, items: list[str], depth: int = 0) -> list[str]:
        out = []
        for it in items:
            neg = it.startswith("!")
            name = it[1:].strip() if neg else it
            if name in self.aliases and depth < 10:
                for x in self.expand(self.aliases[name], depth + 1):
                    out.append(("!" + x) if neg else x)
            else:
                out.append(it)
        return out


def _split(s: str) -> list[str]:
    """Split on commas that are not escaped."""
    parts, cur, esc = [], "", False
    for ch in s:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            cur += ch
            esc = True
        elif ch == ",":
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def _logical_lines(text: str):
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw
        if not buf:
            start = n
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += line
        yield start, buf
        buf = ""
    if buf:
        yield start, buf


_INCLUDE = re.compile(r"^[#@](include|includedir)\s+(\S+)")
_RUNAS = re.compile(r"^\(([^)]*)\)\s*")
_TAG = re.compile(r"^([A-Z_]+):\s*")


def _parse_cmnds(spec: str) -> list[Command]:
    cmds, runas, tags = [], "root", set()
    for part in _split(spec):
        m = _RUNAS.match(part)
        if m:
            runas = m.group(1).strip() or "root"
            part = part[m.end():]
        while True:
            t = _TAG.match(part)
            if not t or t.group(1) not in TAGS:
                break
            tags = (tags - {"PASSWD"}) | {t.group(1)} if t.group(1) == "NOPASSWD" else \
                   (tags - {"NOPASSWD"}) | {t.group(1)} if t.group(1) == "PASSWD" else tags | {t.group(1)}
            part = part[t.end():]
        neg = part.startswith("!")
        part = part.lstrip("!").strip()
        path, _, args = part.partition(" ")
        cmds.append(Command(path, args.strip(), set(tags), runas, neg))
    return cmds


def parse_text(text: str, file: str, pol: Policy, root: Path | None, depth: int = 0) -> None:
    pol.files.append(file)
    for n, line in _logical_lines(text):
        s = line.strip()
        inc = _INCLUDE.match(s)
        if inc:
            if root is not None and depth < 8:
                target = Path(inc.group(2))
                path = root / target.relative_to("/") if target.is_absolute() else Path(file).parent / target
                files = sorted(p for p in path.iterdir() if p.is_file() and "." not in p.name and not p.name.endswith("~")) \
                    if inc.group(1) == "includedir" and path.is_dir() else ([path] if path.is_file() else [])
                for f in files:
                    parse_text(f.read_text(encoding="utf-8", errors="replace"), str(f), pol, root, depth + 1)
            continue
        s = re.sub(r"(?<!\\)#.*$", "", s).strip()
        if not s:
            continue
        if s.startswith("Defaults"):
            m = re.match(r"^Defaults([:@>!]\S+)?\s+(.*)$", s)
            if m:
                pol.defaults.append(Default(file, n, m.group(1) or "", _split(m.group(2))))
            else:
                pol.errors.append((file, n, "unparsed Defaults line"))
            continue
        kind = s.split(None, 1)[0]
        if kind in ALIAS_KINDS:
            for d in s.split(None, 1)[1].split(":"):
                name, _, val = d.partition("=")
                pol.aliases[name.strip()] = _split(val)
            continue
        m = re.match(r"^(.+?)\s+(\S+)\s*=\s*(.+)$", s)
        if not m:
            pol.errors.append((file, n, f"could not parse: {s[:60]}"))
            continue
        pol.rules.append(Rule(file, n, _split(m.group(1)), _split(m.group(2)), _parse_cmnds(m.group(3))))


def parse(path: str | Path, root: str | Path | None = None) -> Policy:
    path = Path(path)
    pol = Policy()
    parse_text(path.read_text(encoding="utf-8", errors="replace"), str(path), pol,
               Path(root) if root else (path.parent.parent if path.parent.name == "etc" else None))
    return pol
