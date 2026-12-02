#!/usr/bin/env python3
"""Tests for tools/archive_ai_journals.py on a local SQLite copy: python3 tools/test_archive_ai_journals.py"""
import gzip
import json
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_ai_journals as aj  # noqa: E402


def make_db(path: Path) -> None:
    con = sqlite3.connect(path)
    now = datetime.now(timezone.utc)
    for t in ("ai_arbiter_events", "ai_guard_corpus"):
        con.execute(f"CREATE TABLE {t} (id INTEGER PRIMARY KEY AUTOINCREMENT, feature TEXT, created_at DATETIME)")
        for age in (60, 45, 31, 29, 1):
            con.execute(f"INSERT INTO {t} (feature, created_at) VALUES (?, ?)",
                        (f"f{age} «ру»", (now - timedelta(days=age)).strftime("%Y-%m-%d %H:%M:%S")))
    con.commit()
    con.close()


def counts(db: Path) -> dict:
    con = sqlite3.connect(db)
    out = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("ai_arbiter_events", "ai_guard_corpus")}
    con.close()
    return out


def test_dry_run_writes_nothing():
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        assert aj.main(["--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0
        assert counts(db) == {"ai_arbiter_events": 5, "ai_guard_corpus": 5}
        assert not arc.exists()


def test_apply_archives_then_deletes_only_old_rows():
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0
        assert counts(db) == {"ai_arbiter_events": 2, "ai_guard_corpus": 2}
        files = sorted(arc.glob("*.jsonl.gz"))
        assert len(files) == 2 and all((arc / (f.name + ".sha256")).exists() for f in files)
        rows = [json.loads(x) for x in gzip.open(files[0], "rt", encoding="utf-8")]
        assert [r["feature"] for r in rows] == ["f60 «ру»", "f45 «ру»", "f31 «ру»"]
        # second run the same day: nothing left to archive, existing files untouched
        assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0


def test_mismatch_stops_before_delete():
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        real = aj.verify_file
        aj.verify_file = lambda p: (0, 0)
        try:
            aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""])
            raise AssertionError("expected Stop")
        except aj.Stop as e:
            assert "nothing deleted" in str(e)
        finally:
            aj.verify_file = real
        assert counts(db) == {"ai_arbiter_events": 5, "ai_guard_corpus": 5}


def test_delete_helper_refuses_changed_rows():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db)
        box = aj.Box(str(db))
        cutoff = aj.cutoff_for(30)
        p = box.run("delete", str(db), "ai_guard_corpus", cutoff, "99", "2", "3")   # wrong n/id_sum
        assert p.returncode != 0 and b"nothing deleted" in p.stderr
        assert counts(db)["ai_guard_corpus"] == 5


def test_days_floor():
    try:
        aj.main(["--days", "14", "--local-db", "/nonexistent"])
        raise AssertionError("expected Stop")
    except aj.Stop:
        pass


def test_resume_after_cloud_failure_reuses_verified_file():
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        real = aj.cloud_copy
        aj.cloud_copy = lambda p, r: (_ for _ in ()).throw(aj.Stop("STOP: rclone failed"))
        try:
            aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", "x:"])
            raise AssertionError("expected Stop")
        except aj.Stop:
            pass
        finally:
            aj.cloud_copy = real
        assert counts(db) == {"ai_arbiter_events": 5, "ai_guard_corpus": 5}
        sent = []
        aj.cloud_copy = lambda p, r: sent.append(p.name)
        try:
            assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", "x:"]) == 0
        finally:
            aj.cloud_copy = real
        assert len(sent) == 2 and counts(db) == {"ai_arbiter_events": 2, "ai_guard_corpus": 2}


def test_cloud_copy_size_mismatch_stops():
    class P:
        def __init__(self, rc, out=""):
            self.returncode, self.stdout = rc, out
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "x.jsonl.gz"
        f.write_bytes(b"12345")
        real = aj.subprocess.run
        aj.subprocess.run = lambda cmd, **kw: P(0) if cmd[1] == "copyto" else P(0, json.dumps([{"Size": 4}]))
        try:
            aj.cloud_copy(f, "r:")
            raise AssertionError("expected Stop")
        except aj.Stop as e:
            assert "size differs" in str(e)
        finally:
            aj.subprocess.run = real


def test_vacuum_local():
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0
        assert aj.main(["--vacuum", "--local-db", str(db), "--radio-root", d]) == 0
        assert counts(db) == {"ai_arbiter_events": 2, "ai_guard_corpus": 2}


def _vac(db, *extra):
    import subprocess
    return subprocess.run([sys.executable, str(aj.HELPER), "vacuum", str(db), *extra], capture_output=True, text=True)


def test_vacuum_waits_for_live_radio_call_and_gives_up():
    import time
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db)
        (Path(d) / "call").mkdir()
        (Path(d) / "call" / "now.json").write_text(json.dumps({"state": "live", "updated": time.time()}))
        size = db.stat().st_size
        p = _vac(db, "--radio-root", d, "--until", "00:00", "--retry-s", "1")
        assert p.returncode != 0 and "live radio call" in p.stderr and "no VACUUM" in p.stderr
        assert db.stat().st_size == size


def test_vacuum_waits_for_recent_voice_request():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db)
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE speech_usage (id INTEGER PRIMARY KEY, created_at DATETIME)")
        con.execute("INSERT INTO speech_usage (created_at) VALUES (datetime('now', '-2 minutes'))")
        con.commit()
        con.close()
        p = _vac(db, "--radio-root", d, "--until", "00:00", "--retry-s", "1")
        assert p.returncode != 0 and "voice requests" in p.stderr


def test_vacuum_watchdog_interrupts_and_leaves_db_unchanged():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db)
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE pad (x TEXT)")
        con.executemany("INSERT INTO pad VALUES (?)", [("x" * 2000,)] * 5000)
        con.execute("DELETE FROM pad WHERE rowid > 2500")   # whole pages go to the freelist
        con.commit()
        con.close()
        before = counts(db)
        p = _vac(db, "--radio-root", d, "--max-s", "0")
        assert p.returncode != 0 and "database unchanged" in p.stderr, p.stderr
        assert counts(db) == before
        con = sqlite3.connect(db)
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("PRAGMA freelist_count").fetchone()[0] > 0      # not vacuumed
        con.close()


def test_invalid_utf8_rows_are_archived_byte_exact():
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        raw = "VIM: Ra/Ma ".encode() + "дек".encode()[:-1]          # cut mid-character
        con = sqlite3.connect(db)
        con.execute("UPDATE ai_arbiter_events SET feature = CAST(? AS TEXT) WHERE id = 1", (raw,))
        con.commit()
        con.close()
        assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0
        f = next(arc.glob("ai_arbiter_events-*.jsonl.gz"))
        first = json.loads(gzip.open(f, "rt", encoding="ascii").readline())
        assert first["feature"].encode("utf-8", "surrogateescape") == raw
        assert counts(db) == {"ai_arbiter_events": 2, "ai_guard_corpus": 2}


def test_cloud_copy_cryptcheck_failure_stops():
    class P:
        def __init__(self, rc, out="", err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "x.jsonl.gz"
        f.write_bytes(b"12345")
        calls = []

        def fake(cmd, **kw):
            calls.append(cmd[1])
            if cmd[1] == "lsjson":
                return P(0, json.dumps([{"Size": 5}]))
            if cmd[1] == "cryptcheck":
                return P(1, err="1 differences found")
            return P(0)
        real = aj.subprocess.run
        aj.subprocess.run = fake
        try:
            aj.cloud_copy(f, "r:")
            raise AssertionError("expected Stop")
        except aj.Stop as e:
            assert "cryptcheck" in str(e)
        finally:
            aj.subprocess.run = real
        assert calls == ["copyto", "lsjson", "cryptcheck"]


def test_vacuum_stops_without_headroom_or_radio_root():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "a.db"
        make_db(db)
        size = db.stat().st_size
        p = _vac(db, "--radio-root", d, "--free-factor", "1e12")
        assert p.returncode != 0 and "below 1e+12x" in p.stderr and "no VACUUM" in p.stderr, p.stderr
        p = _vac(db, "--radio-root", str(Path(d) / "missing"))
        assert p.returncode != 0 and "radio root" in p.stderr
        assert db.stat().st_size == size


def test_archive_volume_default_wd3_and_rollback():
    """A176 (23.11.2026): default WD3; AIA_ARCHIVE_VOLUME=/Volumes/Elements rolls back."""
    import os
    import subprocess
    code = "import archive_ai_journals as aj; print(aj.ARCHIVE)"
    env = {k: v for k, v in os.environ.items() if k != "AIA_ARCHIVE_VOLUME"}
    out = subprocess.run([sys.executable, "-c", code], cwd=aj.HERE, env=env, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "/Volumes/WD3/aia-archive/ai-journals", out.stdout
    env["AIA_ARCHIVE_VOLUME"] = "/Volumes/Elements"
    out = subprocess.run([sys.executable, "-c", code], cwd=aj.HERE, env=env, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "/Volumes/Elements/aia-archive/ai-journals", out.stdout


def test_check_volume_uses_that_volumes_tool():
    seen = []
    real_run, real_mkdir = aj.subprocess.run, Path.mkdir

    class R:
        def __init__(self, out, rc=0):
            self.stdout, self.stderr, self.returncode = out, "", rc

    try:
        Path.mkdir = lambda *a, **k: None
        aj.subprocess.run = lambda cmd, **k: (seen.append(cmd), R("том:         отвечает\n"))[1]
        aj.check_volume(Path("/Volumes/WD3/aia-archive/ai-journals"))
        assert seen[-1] == [str(Path.home() / ".claude/bin/wd3"), "status"], seen
        aj.check_volume(Path("/Volumes/Elements/aia-archive/ai-journals"))
        assert seen[-1][0].endswith("/.claude/bin/elements"), seen
        aj.subprocess.run = lambda cmd, **k: R("СТОП: диск не найден\n", 1)
        try:
            aj.check_volume(Path("/Volumes/WD3/x"))
            raise AssertionError("expected Stop")
        except aj.Stop as e:
            assert "WD3 not ready" in str(e)
        try:
            aj.check_volume(Path("/Volumes/Other/x"))
            raise AssertionError("expected Stop")
        except aj.Stop as e:
            assert "no status tool for volume /Volumes/Other" in str(e)
        n = len(seen)
        aj.check_volume(Path("/tmp/x"))   # not a volume — no status call
        assert len(seen) == n
    finally:
        aj.subprocess.run, Path.mkdir = real_run, real_mkdir


def test_summary_line_for_launchd():
    """A88 29.11: launchd-лог был пуст — итог прогона одной строкой в stdout (удалено, архив, размеры до/после)."""
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as d:
        db, arc = Path(d) / "a.db", Path(d) / "arc"
        make_db(db)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0
        line = [x for x in out.getvalue().splitlines() if x.startswith("ИТОГ:")]
        assert len(line) == 1, out.getvalue()
        assert "ai_arbiter_events удалено 3 →" in line[0] and "ai_guard_corpus удалено 3 →" in line[0], line
        assert "без облака" in line[0] and "свободных страниц внутри" in line[0] and "МиБ" in line[0], line
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            assert aj.main(["--apply", "--local-db", str(db), "--archive-dir", str(arc), "--remote", ""]) == 0
        assert "ИТОГ: нечего архивировать" in out.getvalue(), out.getvalue()


def test_vol_fs_real_statfs_on_root():
    fs = aj.vol_fs(Path("/"))
    assert fs is not None and fs[0] in aj.NATIVE_FS and fs[1] == "/", fs   # struct layout reads real values
    assert aj.vol_fs(Path("/Volumes/__no_such_volume__")) is None


def test_check_volume_without_tool_native_fs_only():
    real_fs, real_probe, real_mkdir = aj.vol_fs, aj.probe_write, Path.mkdir
    probed = []
    try:
        Path.mkdir = lambda *a, **k: None
        aj.probe_write = lambda p: probed.append(p)
        aj.vol_fs = lambda p: ("apfs", "/Volumes/SSD")
        aj.check_volume(Path("/Volumes/SSD/aia-archive/ai-journals"))
        assert probed == [Path("/Volumes/SSD/aia-archive/ai-journals")], probed
        for fs, why in ((("ntfs", "/Volumes/SSD"), "filesystem ntfs"), (("macfuse", "/Volumes/SSD"), "filesystem macfuse"),
                        (None, "statfs did not answer"), (("apfs", "/System/Volumes/Data"), "not a mount point")):
            aj.vol_fs = lambda p, fs=fs: fs
            try:
                aj.check_volume(Path("/Volumes/SSD/x"))
                raise AssertionError(f"expected Stop for {fs}")
            except aj.Stop as e:
                assert why in str(e), (fs, str(e))
        assert len(probed) == 1, probed   # no probe after a refusal
    finally:
        aj.vol_fs, aj.probe_write, Path.mkdir = real_fs, real_probe, real_mkdir


def test_probe_write_leaves_no_marker_and_stops_on_readonly():
    with tempfile.TemporaryDirectory() as d:
        arc = Path(d)
        aj.probe_write(arc)
        assert list(arc.iterdir()) == []
        arc.chmod(0o500)
        try:
            aj.probe_write(arc)
            raise AssertionError("expected Stop on read-only dir")
        except aj.Stop as e:
            assert "write probe" in str(e)
        finally:
            arc.chmod(0o700)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
