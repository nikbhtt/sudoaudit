import json
import os
import shutil
from pathlib import Path

import pytest

from sudoaudit.checks import check
from sudoaudit.cli import main
from sudoaudit.parse import parse, parse_text, Policy

EX = Path(__file__).parent.parent / "examples"


def audit(text, root=None):
    pol = Policy()
    parse_text(text, "sudoers", pol, root)
    return pol, check(pol, root)


def ids(findings, sev=None):
    return sorted(f.id for f in findings if sev is None or f.severity == sev)


BASE = "Defaults use_pty\nDefaults logfile=/var/log/sudo.log\n"


def test_parser_continuations_aliases_tags_and_runas():
    pol, _ = audit("Cmnd_Alias SVC = /usr/bin/systemctl restart a, \\\n    /usr/bin/systemctl restart b\n"
                   "User_Alias OPS = alice, bob\n"
                   "OPS ALL=(app) NOPASSWD: SVC, PASSWD: /usr/bin/id  # trailing comment\n")
    r = pol.rules[0]
    assert r.users == ["OPS"] and pol.expand(r.users) == ["alice", "bob"]
    assert pol.aliases["SVC"] == ["/usr/bin/systemctl restart a", "/usr/bin/systemctl restart b"]
    assert [(c.path, c.runas, sorted(c.tags)) for c in r.commands] == [
        ("SVC", "app", ["NOPASSWD"]), ("/usr/bin/id", "app", ["PASSWD"])]


def test_nopasswd_all_and_broad_principals():
    _, f = audit(BASE + "deploy ALL=(ALL) NOPASSWD: ALL\nALL ALL=(ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
    assert ids(f, "critical") == ["SU01", "SU10"]
    _, ok = audit(BASE + "%sudo ALL=(ALL:ALL) ALL\n")
    assert ok == []


def test_shell_escapes_respect_fixed_arguments_and_noexec():
    _, f = audit(BASE + "a ALL=(root) /usr/bin/vim /etc/hosts\n"         # editor: always escapes
                        "b ALL=(root) /usr/bin/find\n"                    # open args
                        "c ALL=(root) /usr/bin/systemctl restart nginx\n"  # fixed args: fine
                        "d ALL=(root) NOEXEC: /usr/bin/less /var/log/syslog\n"
                        "e ALL=(root) sudoedit /etc/hosts\n")
    escapes = sorted(x.where for x in f if x.id == "SU03")
    assert escapes == ["sudoers:3", "sudoers:4"]


def test_wildcards_relative_paths_and_setenv():
    _, f = audit(BASE + "a ALL=(root) /bin/cat /var/log/*\nb ALL=(root) tcpdump\n"
                        "c ALL=(root) NOPASSWD:SETENV: /usr/local/bin/job.sh\n")
    assert {"SU04", "SU05", "SU07"} <= set(ids(f))
    assert next(x for x in f if x.id == "SU05").severity == "high"


def test_defaults_checks():
    _, f = audit("Defaults !authenticate\nDefaults !env_reset\nDefaults env_keep += \"LD_PRELOAD HOME\"\n"
                 "Defaults timestamp_timeout=60\n")
    titles = {x.title for x in f}
    assert "Authentication disabled" in titles and "env_reset disabled" in titles
    assert any("LD_PRELOAD" in t and "HOME" not in t for t in titles)
    assert "Credentials cached for 60 minutes" in titles
    assert {"use_pty not set", "No sudo I/O or file logging"} <= titles
    _, quiet = audit(BASE + "Defaults:backup !use_pty\nDefaults timestamp_timeout=5\n")
    assert quiet == []


def test_includedir_and_negation(tmp_path):
    (tmp_path / "etc" / "sudoers.d").mkdir(parents=True)
    (tmp_path / "etc" / "sudoers").write_text(BASE + "#includedir /etc/sudoers.d\n")
    (tmp_path / "etc" / "sudoers.d" / "10-ops").write_text("ops ALL=(root) NOPASSWD: ALL\n")
    (tmp_path / "etc" / "sudoers.d" / "ignored.bak").write_text("x ALL=(root) NOPASSWD: ALL\n")  # has a dot
    pol = parse(tmp_path / "etc" / "sudoers")
    assert [Path(p).name for p in pol.files] == ["sudoers", "10-ops"]
    assert ids(check(pol)) == ["SU01"]
    _, neg = audit(BASE + "a ALL=(root) ALL, !/usr/bin/vim\n")
    assert ids(neg) == []  # negations are skipped (and they do not make ALL safe, but ALL alone is not flagged)


def test_writable_targets_and_files(tmp_path):
    (tmp_path / "opt" / "bin").mkdir(parents=True)
    script = tmp_path / "opt" / "bin" / "job.sh"
    script.write_text("#!/bin/sh\n")
    os.chmod(script, 0o777)
    _, f = audit(BASE + "etl ALL=(root) /opt/bin/job.sh\n", root=tmp_path)
    assert [(x.id, x.severity) for x in f] == [("SU06", "critical")]
    os.chmod(script, 0o755)
    os.chmod(tmp_path / "opt" / "bin", 0o777)
    _, f2 = audit(BASE + "etl ALL=(root) /opt/bin/job.sh\n", root=tmp_path)
    assert "directory" in f2[0].title
    os.chmod(tmp_path / "opt" / "bin", 0o755)
    sud = tmp_path / "etc" / "sudoers"
    sud.parent.mkdir()
    sud.write_text(BASE)
    os.chmod(sud, 0o666)
    assert ids(check(parse(sud), tmp_path)) == ["SU11"]


def test_example_files(tmp_path):
    root = tmp_path / "ex"
    shutil.copytree(EX, root)
    os.chmod(root / "opt" / "etl" / "bin", 0o757)  # git does not keep directory modes
    js = tmp_path / "f.json"
    assert main([str(root / "etc" / "sudoers"), "--json", str(js)]) == 1
    found = {(f["id"], f["severity"]) for f in json.loads(js.read_text())}
    for expected in [("SU01", "critical"), ("SU06", "critical"), ("SU03", "high"), ("SU05", "high"),
                     ("SU10", "high"), ("SU07", "high"), ("SU04", "medium"), ("SU09", "medium")]:
        assert expected in found
    assert main([str(root / "etc" / "sudoers.good"), "--root", str(root), "--fail-on", "info",
                 "--md", str(tmp_path / "g.md")]) == 0
    assert main([str(tmp_path / "missing")]) == 2
