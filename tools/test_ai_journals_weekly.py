#!/usr/bin/env python3
"""Tests for tools/ai_journals_weekly.sh (launchd wrapper): python3 tools/test_ai_journals_weekly.py"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SH = Path(__file__).resolve().parent / "ai_journals_weekly.sh"


def run(tmp: Path, *args, busy="no-such-process-a88-xyz", until="23:59", fake_rc=0):
    calls = tmp / "calls"
    fake = tmp / "fake.sh"
    fake.write_text(f'#!/bin/bash\necho "$*" >> {calls}\nexit {fake_rc}\n')
    fake.chmod(0o755)
    env = dict(os.environ, A88_ARCHIVER=str(fake), A88_BUSY_PATTERN=busy, A88_WAIT_UNTIL=until, A88_POLL_S="0.2",
               A88_LOG=str(tmp / "log"))
    rc = subprocess.run(["bash", str(SH), *args], env=env, timeout=30).returncode
    return rc, (calls.read_text().splitlines() if calls.exists() else []), (tmp / "log").read_text()


def test_apply_without_vacuum_by_default():
    with tempfile.TemporaryDirectory() as d:
        rc, calls, log = run(Path(d))
        assert rc == 0 and calls == ["--apply --days 30"], calls
        assert "apply rc=0" in log and "vacuum" not in log.split("старт", 1)[1].replace("vacuum=0", "")


def test_vacuum_only_with_flag_and_after_successful_apply():
    with tempfile.TemporaryDirectory() as d:
        rc, calls, _ = run(Path(d), "--vacuum")
        assert rc == 0 and calls == ["--apply --days 30", "--vacuum"], calls
    with tempfile.TemporaryDirectory() as d:
        rc, calls, log = run(Path(d), "--vacuum", fake_rc=3)
        assert rc == 3 and calls == ["--apply --days 30"], calls     # apply упал — VACUUM не трогаем
        assert "apply rc=3" in log


def test_skips_when_batch_runs_past_deadline():
    with tempfile.TemporaryDirectory() as d:
        tag = f"a88-busy-marker-{os.getpid()}"
        p = subprocess.Popen(["bash", "-c", f"exec -a {tag} sleep 30"])
        try:
            time.sleep(0.2)
            rc, calls, log = run(Path(d), busy=tag, until="00:00")
        finally:
            p.kill()
        assert rc == 0 and calls == [], calls                          # архиватор не звали
        assert "ПРОПУСК" in log


def test_waits_for_batch_then_runs():
    with tempfile.TemporaryDirectory() as d:
        tag = f"a88-busy-marker2-{os.getpid()}"
        p = subprocess.Popen(["bash", "-c", f"exec -a {tag} sleep 1"])
        time.sleep(0.2)
        t = time.time()
        rc, calls, _ = run(Path(d), busy=tag)
        p.wait()
        assert rc == 0 and calls == ["--apply --days 30"] and time.time() - t >= 0.5, calls


def test_log_lines_also_go_to_stdout_for_launchd():
    """A88 29.11: launchd-лог пуст — всё, что пишется в лог, дублируется в stdout; код архиватора не теряется в tee."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        fake = tmp / "fake.sh"
        fake.write_text('#!/bin/bash\necho "ИТОГ: тест $*"\nexit 3\n')
        fake.chmod(0o755)
        env = dict(os.environ, A88_ARCHIVER=str(fake), A88_BUSY_PATTERN="no-such-process-a88-xyz",
                   A88_WAIT_UNTIL="23:59", A88_POLL_S="0.2", A88_LOG=str(tmp / "log"))
        p = subprocess.run(["bash", str(SH)], env=env, timeout=30, capture_output=True, text=True)
        assert p.returncode == 3, p
        log = (tmp / "log").read_text()
        assert p.stdout == log, (p.stdout, log)
        assert "старт" in p.stdout and "ИТОГ: тест --apply --days 30" in p.stdout and "apply rc=3" in p.stdout


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
