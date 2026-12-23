"""sudoaudit: find privilege-escalation paths in sudoers."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import check
from .parse import parse

SEV = ["info", "low", "medium", "high", "critical"]


def to_markdown(findings, files) -> str:
    lines = ["# sudoers audit", "", f"Files: {', '.join(files)}", ""]
    if not findings:
        return "\n".join(lines + ["No findings."]) + "\n"
    lines += ["| ID | Severity | Where | Finding | Detail |", "|---|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f.id} | {f.severity} | {f.where} | {f.title} | `{f.detail.replace('|', '/')}` |")
    lines += ["", "## Fixes", ""]
    seen = set()
    for f in findings:
        if (f.id, f.fix) not in seen:
            seen.add((f.id, f.fix))
            lines.append(f"- **{f.id}** {f.title}: {f.fix}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sudoaudit", description=__doc__)
    ap.add_argument("sudoers", help="path to sudoers (e.g. /etc/sudoers or a copy)")
    ap.add_argument("--root", help="filesystem root for #includedir and command permission checks "
                                   "(default: the parent of etc/ if the file is etc/sudoers)")
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--fail-on", choices=SEV + ["none"], default="high")
    a = ap.parse_args(argv)
    try:
        pol = parse(a.sudoers, a.root)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    root = Path(a.root) if a.root else (Path(a.sudoers).parent.parent if Path(a.sudoers).parent.name == "etc" else None)
    findings = check(pol, root)
    md = to_markdown(findings, pol.files)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps([f.to_dict() for f in findings], indent=2) + "\n")
    if not a.md and not a.json:
        print(md)
    if a.fail_on == "none":
        return 0
    return 1 if any(SEV.index(f.severity) >= SEV.index(a.fail_on) for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
