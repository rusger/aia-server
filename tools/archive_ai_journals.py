#!/usr/bin/env python3
"""A88 step 7: archive and trim the AI journals in analytics.db (ai_arbiter_events, ai_guard_corpus).

Runs on the Mac; the box is reached over ssh and every box command runs under nice -n19 / ionice -c3.

    python3 tools/archive_ai_journals.py                      # dry run: what would go, nothing written
    python3 tools/archive_ai_journals.py --days 60            # dry run with another retention
    python3 tools/archive_ai_journals.py --apply --days 30    # export → verify → archive volume (WD3) + gdrive-crypt → DELETE
    python3 tools/archive_ai_journals.py --vacuum             # VACUUM only: quiet moment, free ≥ 2× (db+wal), 5-min watchdog

Order per table (any mismatch = stop, nothing deleted):
  1. stat on the box: rows with created_at < cutoff → n, max(id), sum(id).
  2. export exactly `created_at < cutoff AND id <= max_id` as gzip JSONL straight to the archive volume
     (<archive>/<table>-before-<cutoff date>.jsonl.gz, never overwritten) + .sha256.
  3. read the file back from the archive volume: line count and id sum must equal the stat.
  4. rclone copyto gdrive-crypt:ai-journals/<name>; remote size must equal the local size and
     rclone cryptcheck must confirm the content hash.
  5. DELETE on the box with the same condition; the helper re-checks n/id sum before deleting.

Without VACUUM the freed pages are reused by new rows, so the file stops growing; VACUUM gives the
space back to the filesystem but locks the DB for its duration (astrolog-api busy_timeout is 5 s),
hence a separate flag for a quiet hour.

--local-db PATH runs the helper locally against a SQLite copy (tests); --archive-dir and --remote
override the destinations (tests use a temp dir and --remote '' to skip the cloud copy).

Archive volume (A176, 23.11.2026, moving off the failing Elements disk): AIA_ARCHIVE_VOLUME, default /Volumes/WD3,
same relative path aia-archive/ai-journals; rollback — AIA_ARCHIVE_VOLUME=/Volumes/Elements. Before writing, the
volume's own status tool (~/.claude/bin/<elements|wd3|toshiba> status) must answer. A volume without a status tool
(A117/A237, 02.12.2026: SSD) is allowed only if statfs(2) says its filesystem is native macOS (apfs/hfs — no ntfs-3g,
no its hangs or СТОП lines) and /Volumes/<name> is itself the mount point; then a marker write probe. NTFS/FUSE, an
unknown type, a statfs that fails or hangs, or a plain directory on the root volume — stop. Same rule as A260 in
insta-agent scripts/radio_archive_elements.py (in production since 27.11).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
HELPER = HERE / "ai_journals_box.py"
BOX = "ruslan@91.98.77.205"
BOX_DB = "/home/ruslan/aia/server/analytics.db"
ARCHIVE_VOLUME = Path(os.environ.get("AIA_ARCHIVE_VOLUME", "/Volumes/WD3"))
ARCHIVE = ARCHIVE_VOLUME / "aia-archive" / "ai-journals"
REMOTE = "gdrive-crypt:ai-journals"
STATUS_TOOLS = {name: Path.home() / ".claude/bin" / name.lower() for name in ("Elements", "WD3", "Toshiba")}
SSH = ["ssh", "-o", "ConnectTimeout=20", "-o", "BatchMode=yes", BOX]
NATIVE_FS = ("apfs", "hfs")
# statfs(2) in a child process with a timeout: filesystem type and mount point without /sbin/mount (under launchd TCC
# hides removable volumes from mount) and without hanging the job on a stuck FUSE. struct statfs layout — 64-bit
# inodes (arm64/x86_64 macOS, sys/mount.h); copied from insta-agent scripts/radio_archive_elements.py (A260).
FSTYPE = """
import ctypes, sys
class S(ctypes.Structure):
    _fields_ = [("bsize", ctypes.c_uint32), ("iosize", ctypes.c_int32), ("blocks", ctypes.c_uint64),
                ("bfree", ctypes.c_uint64), ("bavail", ctypes.c_uint64), ("files", ctypes.c_uint64),
                ("ffree", ctypes.c_uint64), ("fsid", ctypes.c_int32 * 2), ("owner", ctypes.c_uint32),
                ("type", ctypes.c_uint32), ("flags", ctypes.c_uint32), ("subtype", ctypes.c_uint32),
                ("fstypename", ctypes.c_char * 16), ("mntonname", ctypes.c_char * 1024),
                ("mntfromname", ctypes.c_char * 1024), ("flags_ext", ctypes.c_uint32), ("reserved", ctypes.c_uint32 * 7)]
s = S()
if ctypes.CDLL(None, use_errno=True).statfs(sys.argv[1].encode(), ctypes.byref(s)) != 0:
    sys.exit(f"statfs: errno {ctypes.get_errno()}")
print(s.fstypename.decode(), s.mntonname.decode(), sep="\t")
"""


class Stop(SystemExit):
    pass


class Box:
    """Runs the helper either on the box over ssh or locally against a test DB."""

    def __init__(self, local_db: str | None):
        self.local = local_db
        self.db = local_db or BOX_DB

    def _cmd(self, *args: str) -> list[str]:
        if self.local:
            return [sys.executable, str(HELPER), *args]
        quoted = " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)
        return [*SSH, f"nice -n19 ionice -c3 python3 - {quoted}"]

    def run(self, *args: str, stdout=subprocess.PIPE) -> subprocess.CompletedProcess:
        stdin = None if self.local else HELPER.open("rb")
        try:
            return subprocess.run(self._cmd(*args), stdin=stdin, stdout=stdout, stderr=subprocess.PIPE)
        finally:
            if stdin:
                stdin.close()

    def json(self, *args: str) -> dict:
        p = self.run(*args)
        if p.returncode != 0:
            raise Stop(f"STOP: box {args[0]} failed: {p.stderr.decode().strip()}")
        return json.loads(p.stdout)


def cutoff_for(days: int, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    day = (now - timedelta(days=days)).date()
    return f"{day.isoformat()} 00:00:00"   # created_at is SQLite datetime('now'): UTC 'YYYY-MM-DD HH:MM:SS'


def vol_fs(path: Path, timeout: int = 10) -> tuple[str, str] | None:
    """(filesystem type, mount point) of path via statfs(2); None — path unreadable or statfs hangs > timeout."""
    try:
        r = subprocess.run([sys.executable, "-I", "-c", FSTYPE, str(path)], capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    fstype, sep, mnt = r.stdout.strip().partition("\t")
    return (fstype, mnt) if r.returncode == 0 and sep else None


def probe_write(archive: Path) -> None:
    """Write, read back and remove a marker in the archive dir — the volume really takes writes."""
    f = archive / ".probe"
    try:
        f.write_text("ok")
        if f.read_text() != "ok":
            raise Stop(f"STOP: write probe on {archive} read back wrong data")
    except OSError as e:
        raise Stop(f"STOP: write probe on {archive} failed: {e}")
    finally:
        try:
            f.unlink()
        except OSError:
            pass


def check_volume(archive: Path) -> None:
    """Archive under /Volumes/<name>: that volume's status tool must say it answers, or — for a volume without a
    tool — native macOS filesystem at its own mount point plus a write probe; elsewhere (tests) — no check."""
    parts = Path(archive).parts
    if len(parts) > 2 and parts[1] == "Volumes":
        tool = STATUS_TOOLS.get(parts[2])
        if tool is None:
            vol = Path("/Volumes") / parts[2]
            fs = vol_fs(vol)
            if fs is None or fs[0] not in NATIVE_FS:
                got = f"filesystem {fs[0]}" if fs else "statfs did not answer"
                raise Stop(f"STOP: no status tool for volume {vol} ({got}; without a tool only "
                           f"{'/'.join(NATIVE_FS)} is allowed; tools exist for: {', '.join(STATUS_TOOLS)})")
            if fs[1] != str(vol):
                raise Stop(f"STOP: {vol} is not a mount point (statfs: {fs[1]})")
            print(f"{parts[2]}: filesystem {fs[0]}, no status tool needed — write probe decides")
            archive.mkdir(parents=True, exist_ok=True)
            probe_write(archive)
            return
        p = subprocess.run([str(tool), "status"], capture_output=True, text=True)
        if p.returncode != 0 or "СТОП" in p.stdout + p.stderr or "отвечает" not in p.stdout:
            raise Stop(f"STOP: {parts[2]} not ready:\n{p.stdout}{p.stderr}")
    archive.mkdir(parents=True, exist_ok=True)


def verify_file(path: Path) -> tuple[int, int]:
    n = s = 0
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            s += int(json.loads(line)["id"])
            n += 1
    return n, s


def cloud_copy(path: Path, remote: str) -> None:
    dest = f"{remote}/{path.name}"
    if subprocess.run(["rclone", "copyto", str(path), dest]).returncode != 0:
        raise Stop(f"STOP: rclone copyto {dest} failed")
    p = subprocess.run(["rclone", "lsjson", dest], capture_output=True, text=True)
    meta = json.loads(p.stdout or "[]") if p.returncode == 0 else []
    if not meta or int(meta[0]["Size"]) != path.stat().st_size:
        raise Stop(f"STOP: {dest} size differs from {path.stat().st_size}")
    # Content check of the encrypted copy against the local file's hash (rclone re-encrypts with the remote nonce).
    p = subprocess.run(["rclone", "cryptcheck", str(path.parent), remote, "--one-way", "--include", path.name],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise Stop(f"STOP: rclone cryptcheck {dest} failed: {p.stderr.strip()[-500:]}")


def mib(b: int) -> str:
    return f"{b / 2**20:.0f}"


def summary(before: dict, after: dict, done: list[str]) -> str:
    """Одна строка итога прогона — для launchd-лога обёртки (A88, коорд. 29.11)."""
    sizes = (f"база {mib(before['db_bytes'])}→{mib(after['db_bytes'])} МиБ, свободных страниц внутри "
             f"{mib(before.get('free_pages_bytes', 0))}→{mib(after.get('free_pages_bytes', 0))} МиБ, на томе свободно "
             f"{mib(before['free_bytes'])}→{mib(after['free_bytes'])} МиБ")
    return f"ИТОГ: {'; '.join(done)}; {sizes}" if done else f"ИТОГ: нечего архивировать (старше границы 0 строк); {sizes}"


def archive_table(box: Box, table: str, st: dict, cutoff: str, archive: Path, remote: str) -> str:
    name = f"{table}-before-{cutoff[:10]}.jsonl.gz"
    path = archive / name
    if path.exists():
        # Resume after a failed cloud copy: the same-day file is reused only if it still matches the box exactly.
        got = verify_file(path)
        if got != (st["n"], st["id_sum"]):
            raise Stop(f"STOP: {path} exists with n={got[0]} id_sum={got[1]}, box n={st['n']} "
                       f"id_sum={st['id_sum']} — not overwriting, nothing deleted")
        print(f"{table}: reusing verified {path}")
    else:
        tmp = path.with_suffix(".gz.part")
        with tmp.open("wb") as f:
            p = box.run("export", box.db, table, cutoff, str(st["max_id"]), stdout=f)
        if p.returncode != 0:
            tmp.unlink(missing_ok=True)
            raise Stop(f"STOP: export {table} failed: {p.stderr.decode().strip()}")
        got = verify_file(tmp)
        if got != (st["n"], st["id_sum"]):
            raise Stop(f"STOP: {tmp} has n={got[0]} id_sum={got[1]}, box n={st['n']} id_sum={st['id_sum']}; "
                       "nothing deleted")
        tmp.rename(path)
        print(f"{table}: archived {st['n']} rows → {path} ({path.stat().st_size} B)")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    (archive / (name + ".sha256")).write_text(f"{digest}  {name}\n")
    cloud = "без облака"
    if remote:
        cloud_copy(path, remote)
        print(f"{table}: copied to {remote}/{name}")
        cloud = f"облако {remote} (cryptcheck пройден)"
    p = box.run("delete", box.db, table, cutoff, str(st["max_id"]), str(st["n"]), str(st["id_sum"]))
    if p.returncode != 0:
        raise Stop(f"STOP: delete {table}: {p.stderr.decode().strip()}")
    print(f"{table}: {p.stdout.decode().strip()}")
    return f"{table} удалено {st['n']} → {path}, {cloud}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--days", type=int, default=30, help="keep this many days on the box (default 30, owner 17.11.2026)")
    ap.add_argument("--apply", action="store_true", help="export, verify, copy and DELETE (default: dry run)")
    ap.add_argument("--vacuum", action="store_true", help="VACUUM only (quiet hour)")
    ap.add_argument("--max-s", type=float, default=300, help="--vacuum: interrupt VACUUM after this many seconds")
    ap.add_argument("--until", default="03:15", help="--vacuum: give up waiting for a quiet moment after HH:MM UTC")
    ap.add_argument("--radio-root", default="", help="--vacuum: radio dir with call/now.json (box default)")
    ap.add_argument("--local-db", help="test mode: a local SQLite file instead of the box")
    ap.add_argument("--archive-dir", type=Path, default=ARCHIVE)
    ap.add_argument("--remote", default=REMOTE, help="rclone destination; '' skips the cloud copy")
    a = ap.parse_args(argv)
    if a.days < 15:   # weekly_report.py compares with the previous week: reads 14 days back (+1 day margin)
        raise Stop("STOP: --days below 15 would cut into the weekly report's previous-week window")
    box = Box(a.local_db)
    cutoff = cutoff_for(a.days)
    st = box.json("stat", box.db, cutoff)
    print(f"db {st['db_bytes'] / 2**20:.0f} MiB, free {st['free_bytes'] / 2**20:.0f} MiB, cutoff {cutoff} UTC")
    for t, s in st["tables"].items():
        print(f"  {t}: {s['n']} of {s['total']} rows older than cutoff (oldest {s['oldest']}), max_id {s['max_id']}")

    if a.vacuum:
        # The helper waits for a quiet moment, checks free ≥ 2× (db + wal) and interrupts a VACUUM over --max-s.
        args = ["vacuum", box.db, "--max-s", str(a.max_s), "--until", a.until]
        if a.radio_root:
            args += ["--radio-root", a.radio_root]
        p = box.run(*args)
        sys.stdout.write(p.stdout.decode())
        if p.returncode != 0:
            raise Stop(p.stderr.decode().strip() or f"STOP: vacuum exited {p.returncode}")
        return 0
    if not a.apply:
        print("dry run — nothing written (add --apply)")
        return 0
    todo = {t: s for t, s in st["tables"].items() if s["n"] > 0}
    if not todo:
        print("nothing older than cutoff")
        print(summary(st, st, []))
        return 0
    check_volume(a.archive_dir)
    done = [archive_table(box, t, s, cutoff, a.archive_dir, a.remote) for t, s in todo.items()]
    print(summary(st, box.json("stat", box.db, cutoff), done))
    return 0


if __name__ == "__main__":
    sys.exit(main())
