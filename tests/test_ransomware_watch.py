"""Ransomware watch: classification, detection logic, real inotify, suspects and CLI."""
from __future__ import annotations

from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread
import time

import pytest

from megalodon import alerts
from megalodon import ransomware_watch as rw
from megalodon.ransomware_watch import RansomwareDetector, classify, classify_bytes, entropy

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify is Linux-only")
TEXT = b"Quarterly report and meeting notes.\n" * 200


def write(path, data):
    Path(path).write_bytes(data)
    return str(path)


def encrypted(size=8000):
    """Random bytes the classifier sees as encrypted. About one random buffer in 13,000 starts with a format
    signature such as MZ or BM and is then (rightly) a known format, which made tests that count files flaky."""
    while True:
        data = os.urandom(size)
        if classify_bytes(data) == "encrypted":
            return data


# ------------------------------------------------------------- classification

def test_formats_text_and_encrypted_bytes_are_told_apart():
    random = os.urandom(65536)
    assert entropy(random) > 7.9 and entropy(TEXT) < 5
    for header in (b"%PDF-1.7", b"PK\x03\x04", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff\xe0", b"\x1f\x8b\x08",
                   b"SQLite format 3\x00", b"7z\xbc\xaf\x27\x1c", b"\x7fELF"):
        assert classify_bytes(header + random[:8000]) == "known", header
    assert classify_bytes(b"\x00" * 100 + random[:8000][100:]) == "encrypted"
    assert classify_bytes(TEXT) == "text" and classify_bytes("Grüße, 日本語 notes\n".encode() * 200) == "text"
    assert classify_bytes(random[:500]) == "small"
    assert classify_bytes(bytes(range(256)) * 4 + b"\x00\x01" * 2000) == "opaque"


def test_classify_never_follows_links_or_blocks_on_fifos(tmp_path):
    target = write(tmp_path / "doc.pdf", b"%PDF-1.7" + os.urandom(4000))
    os.symlink(target, tmp_path / "link.pdf")
    os.mkfifo(tmp_path / "pipe")
    started = time.monotonic()
    assert classify(tmp_path / "link.pdf") is None and classify(tmp_path / "pipe") is None
    assert time.monotonic() - started < 2 and classify(target) == "known"


def test_ransom_note_names():
    for name in ("_readme.txt", "HOW_TO_DECRYPT.txt", "!!!READ_ME_TO_DECRYPT!!!.txt", "How-To-Restore-Files.html",
                 "DECRYPT-FILES.html", "YOUR_FILES_ARE_ENCRYPTED.txt", "restore_my_files.hta"):
        assert rw._NOTE.match(name), name
    for name in ("README.txt", "readme.md", "README_FIRST.txt", "notes.txt", "restore.sh", "recovery-plan.txt",
                 "howto-install.txt", "restore_notes.txt"):
        assert not rw._NOTE.match(name), name


# ------------------------------------------------------------- detection logic

class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def detector(**kwargs):
    clock = Clock()
    return RansomwareDetector(clock=clock, wallclock=lambda: datetime(2026, 11, 18, tzinfo=timezone.utc),
                              **{"min_files": 5, **kwargs}), clock


def test_in_place_encryption_of_recognized_files_is_critical(tmp_path):
    d, clock = detector()
    paths = [write(tmp_path / f"f{i}.docx", b"PK\x03\x04" + os.urandom(8000)) for i in range(6)]
    d.seed([tmp_path])
    found = []
    for path in paths:
        write(path, encrypted())
        found += d.written(path)
        clock.now += 1
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]
    assert found[0].severity == "CRITICAL" and found[0].evidence["files"] == 5
    assert found[0].to_dict()["attack"] == ["T1486"]
    write(paths[0], encrypted())
    assert d.written(paths[0]) == [], "one finding per cooldown"


def test_encrypted_copy_next_to_a_deleted_original_counts(tmp_path):
    d, _clock = detector()
    found = []
    for i in range(5):
        original = write(tmp_path / f"photo{i}.jpg", b"\xff\xd8\xff\xe0" + os.urandom(8000))
        d.seed([tmp_path])
        os.unlink(original)
        d.deleted(original)
        # Renamed extensions, swapped extensions and the same name all count as replacing the original.
        name = (f"photo{i}.jpg.id-1234", f"photo{i}.crypted", f"photo{i}.jpg")[i % 3]
        found += d.written(write(tmp_path / name, encrypted()))
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]


def test_everyday_activity_stays_quiet(tmp_path):
    d, _clock = detector(min_files=3)
    d.seed([tmp_path])
    found = []
    for i in range(30):
        found += d.written(write(tmp_path / f"backup{i}.gz", gzip.compress(TEXT * (i + 1))))
        found += d.written(write(tmp_path / f"photo{i}.png", b"\x89PNG\r\n\x1a\n" + os.urandom(8000)))
        found += d.written(write(tmp_path / f"notes{i}.txt", TEXT))
        found += d.written(write(tmp_path / f"README{i}.txt", TEXT))
    assert found == []


def test_unrelated_encrypted_files_only_raise_the_milder_mass_write(tmp_path):
    d, _clock = detector(min_files=3)
    found = []
    for i in range(9):
        found += d.written(write(tmp_path / f"blob{i}.bin", encrypted()))
    assert [f.rule_id for f in found] == ["RANSOMWARE_MASS_WRITE"] and found[0].severity == "HIGH"


def test_the_window_forgets_old_rewrites(tmp_path):
    d, clock = detector(window_seconds=10)
    paths = [write(tmp_path / f"f{i}.pdf", b"%PDF-1.7" + os.urandom(8000)) for i in range(6)]
    d.seed([tmp_path])
    found = []
    for path in paths:
        write(path, encrypted())
        found += d.written(path)
        clock.now += 11
    assert found == []


def test_a_ransom_note_is_flagged_once_per_name(tmp_path):
    d, _ = detector()
    first = d.written(write(tmp_path / "HOW_TO_DECRYPT.txt", b"pay"))
    second = d.written(write(tmp_path / "HOW_TO_DECRYPT.txt", b"pay"))
    assert [f.rule_id for f in first] == ["RANSOM_NOTE"] and second == []


def test_bounds_are_validated():
    for bad in (dict(min_files=1), dict(window_seconds=4), dict(window_seconds=7200)):
        with pytest.raises(ValueError):
            RansomwareDetector(**bad)
    d = RansomwareDetector(max_baseline=3)
    for i in range(10):
        d.remember(f"/x/{i}", "known")
    assert list(d.baseline) == ["/x/7", "/x/8", "/x/9"]


# ------------------------------------------------------------- real inotify

@linux
def test_real_watch_catches_encryption_in_new_and_existing_folders(tmp_path):
    (tmp_path / "old").mkdir()
    for i in range(3):
        write(tmp_path / "old" / f"a{i}.txt", TEXT)
    d = RansomwareDetector(min_files=5, window_seconds=60)
    d.seed([tmp_path])
    found = []
    watcher = rw.Watcher([tmp_path], d, found.append, suspects_fn=lambda roots: [{"pid": 1}])
    stop = Event()
    thread = Thread(target=watcher.run, args=(stop,), kwargs=dict(poll=0.05), daemon=True)
    thread.start()
    try:
        (tmp_path / "new").mkdir()
        time.sleep(0.3)  # The watcher adds the new folder.
        for i in range(3):
            path = tmp_path / "old" / f"a{i}.txt"
            write(str(path) + ".locked", encrypted())
            path.unlink()
        for i in range(3):
            original = write(tmp_path / "new" / f"b{i}.pdf", b"%PDF-1.7" + os.urandom(8000))
            time.sleep(0.05)
            os.rename(original, original + ".enc")
            write(original + ".enc", encrypted())
        deadline = time.monotonic() + 5
        while not found and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join(2)
        watcher.close()
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]
    [listed] = found[0].evidence["processes"]
    assert (listed["pid"], listed["writing"]) == (1, False) and listed["samples"] >= 2, \
        "looked for writers while files were encrypted, and again at the alarm"


@linux
def test_selftest_and_cli(tmp_path, capsys):
    rules = {f.rule_id for f in rw.selftest(str(tmp_path / "s"))}
    assert rules == {"RANSOMWARE_ENCRYPTION", "RANSOM_NOTE"}
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code("ransomware", "selftest") == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert code("ransomware", "watch", "--dir", str(tmp_path / "missing"), "--config",
                str(tmp_path / "none.toml")) == 2


def test_relative_and_linked_roots_seed_the_same_keys_events_use(tmp_path, monkeypatch):
    (tmp_path / "real").mkdir()
    os.symlink(tmp_path / "real", tmp_path / "link")
    path = write(tmp_path / "real" / "a.pdf", b"%PDF-1.7" + os.urandom(8000))
    monkeypatch.chdir(tmp_path)
    for root in ("real", "link"):
        d, _ = detector(min_files=2)
        d.seed([root])
        assert d.baseline.get(os.path.realpath(path)) == "known", root


def test_a_rename_onto_an_existing_document_counts_its_history(tmp_path):
    d, _clock = detector(min_files=3)
    targets = [write(tmp_path / f"doc{i}.docx", b"PK\x03\x04" + os.urandom(8000)) for i in range(3)]
    d.seed([tmp_path])
    found = []
    for i, target in enumerate(targets):
        temp = write(tmp_path / f".tmp{i}", encrypted())
        d.written(temp)
        os.replace(temp, target)
        found += d.written(target, previous_path=temp)
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]


def test_staged_encrypted_files_renamed_to_new_enc_names_are_not_new_encryption(tmp_path):
    d, _clock = detector(min_files=3)
    d.seed([tmp_path])
    found = []
    for i in range(6):
        temp = write(tmp_path / f"part{i}.tmp", encrypted())
        found += d.written(temp)
        target = str(tmp_path / f"archive-{i}.enc")
        os.replace(temp, target)
        found += d.written(target, previous_path=temp)
    assert "RANSOMWARE_ENCRYPTION" not in [f.rule_id for f in found]


@pytest.mark.parametrize("staged, final", [
    ("db{i}.sql.gpg.part", "db{i}.sql.gpg"),          # a browser's download, renamed when done
    ("key{i}.age.tmp", "key{i}.age"),
    ("vault{i}.bin.3f2a9c1e.partial", "vault{i}.bin"),  # rclone's partial name
])
def test_a_staged_file_renamed_to_its_own_final_name_is_not_new_encryption(tmp_path, staged, final):
    """The watcher reports a rename as the old name moved away, then the new one moved in. The new name extends
    the old one's stem, but the file that moved away is this one: nothing was replaced, and one file counts once."""
    d, _clock = detector(min_files=3)
    d.seed([tmp_path])
    found = []
    for i in range(5):
        temp = write(tmp_path / staged.format(i=i), encrypted())
        found += d.written(temp)
        target = str(tmp_path / final.format(i=i))
        os.replace(temp, target)
        found += d.moved_away(temp)
        found += d.written(target, previous_path=temp)
    assert found == []


def test_an_encrypted_copy_renamed_over_a_deleted_original_still_counts(tmp_path):
    """Ransomware that writes an encrypted copy, deletes the original and renames the copy to the original's name
    plus an extension of its own is still caught: the deleted original is what the new name replaces."""
    d, _clock = detector(min_files=3)
    originals = [write(tmp_path / f"plan{i}.docx", b"PK\x03\x04" + os.urandom(8000)) for i in range(3)]
    d.seed([tmp_path])
    found = []
    for original in originals:
        temp = write(original + ".tmp", encrypted())
        found += d.written(temp)
        os.unlink(original)
        found += d.deleted(original)
        target = original + ".x7k2q"
        os.replace(temp, target)
        found += d.moved_away(temp)
        found += d.written(target, previous_path=temp)
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]
    assert found[0].evidence["files"] == 3


def test_a_renamed_folder_keeps_its_files_history(tmp_path):
    d, _ = detector(min_files=2)
    (tmp_path / "old").mkdir()
    for i in range(2):
        write(tmp_path / "old" / f"f{i}.pdf", b"%PDF-1.7" + os.urandom(8000))
    d.seed([tmp_path])
    os.rename(tmp_path / "old", tmp_path / "new")
    d.rename_tree(str(tmp_path / "old"), str(tmp_path / "new"))
    found = []
    for i in range(2):
        found += d.written(write(tmp_path / "new" / f"f{i}.pdf", encrypted()))
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]


@linux
def test_real_watch_follows_a_folder_rename(tmp_path):
    (tmp_path / "old").mkdir()
    for i in range(2):
        write(tmp_path / "old" / f"f{i}.pdf", b"%PDF-1.7" + os.urandom(8000))
    d = RansomwareDetector(min_files=2, window_seconds=60)
    d.seed([tmp_path])
    found = []
    watcher = rw.Watcher([tmp_path], d, found.append, suspects_fn=lambda roots: [])
    stop = Event()
    thread = Thread(target=watcher.run, args=(stop,), kwargs=dict(poll=0.05), daemon=True)
    thread.start()
    try:
        os.rename(tmp_path / "old", tmp_path / "new")
        time.sleep(0.3)
        for i in range(2):
            write(tmp_path / "new" / f"f{i}.pdf", encrypted())
        deadline = time.monotonic() + 5
        while not found and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join(2)
        watcher.close()
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"]


@linux
def test_a_folder_moved_out_or_hidden_is_no_longer_watched_by_its_old_path(tmp_path):
    """Its watches would name what happens there by its old path, inside the watched folders."""
    home, away = tmp_path / "home", tmp_path / "away"
    for folder in (home / "docs", home / "music", away):
        folder.mkdir(parents=True)
    d = RansomwareDetector(min_files=2, window_seconds=60)
    found = []
    watcher = rw.Watcher([home], d, found.append, suspects_fn=lambda roots: [])
    assert watcher.watched == 3
    stop = Event()
    thread = Thread(target=watcher.run, args=(stop,), kwargs=dict(poll=0.05), daemon=True)
    thread.start()
    try:
        os.rename(home / "docs", away / "docs")                  # moved out of the watched folders
        os.rename(home / "music", home / ".music")               # a hidden folder is not watched
        time.sleep(0.3)
        write(away / "docs" / "HOW_TO_DECRYPT.txt", b"pay")
        write(home / ".music" / "RESTORE_FILES.txt", b"pay")
        write(home / "README_TO_RECOVER.txt", b"pay")             # the watch itself still works
        deadline = time.monotonic() + 5
        while not found and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.3)
    finally:
        stop.set()
        thread.join(2)
        watcher.close()
    assert [(f.rule_id, f.evidence["file"], f.evidence["folder"]) for f in found] == [
        ("RANSOM_NOTE", "README_TO_RECOVER.txt", str(home))]
    assert watcher.watched == 1 and list(watcher.notify.paths.values()) == [str(home)]


@linux
@pytest.mark.parametrize("returning", ["docs", "other"])
def test_a_folder_moved_out_and_one_moved_in_before_the_watch_reads(tmp_path, returning):
    """Back in its place, a folder keeps its watches; another folder there does not keep the old one's."""
    home, away = tmp_path / "home", tmp_path / "away"
    for folder in (home / "docs" / "deep", away / "other"):
        folder.mkdir(parents=True)
    found = []
    watcher = rw.Watcher([home], RansomwareDetector(min_files=2, window_seconds=60), found.append,
                         suspects_fn=lambda roots: [])
    os.rename(home / "docs", away / "docs")                      # two moves, two cookies, one batch
    os.rename(away / returning, home / "docs")
    stop = Event()
    thread = Thread(target=watcher.run, args=(stop,), kwargs=dict(poll=0.05), daemon=True)
    thread.start()
    try:
        time.sleep(0.3)
        if returning != "docs":
            write(away / "docs" / "deep" / "RESTORE_FILES.txt", b"pay")  # the old docs, away now
        write(home / "docs" / "HOW_TO_DECRYPT.txt", b"pay")
        deadline = time.monotonic() + 5
        while not found and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.3)
    finally:
        stop.set()
        thread.join(2)
        watcher.close()
    assert [(f.rule_id, f.evidence["file"]) for f in found] == [("RANSOM_NOTE", "HOW_TO_DECRYPT.txt")]
    watched = sorted(os.path.relpath(path, home) for path in watcher.notify.paths.values())
    assert watched == ([".", "docs", "docs/deep"] if returning == "docs" else [".", "docs"])


@linux
def test_folders_made_and_deleted_while_watching_do_not_use_up_the_folder_limit(tmp_path):
    d = RansomwareDetector(min_files=2, window_seconds=60)
    found = []
    watcher = rw.Watcher([tmp_path], d, found.append, max_dirs=3, suspects_fn=lambda roots: [])
    stop = Event()
    thread = Thread(target=watcher.run, args=(stop,), kwargs=dict(poll=0.05), daemon=True)
    thread.start()
    try:
        for i in range(4):                     # build folders, caches: made, watched, deleted
            (tmp_path / f"build{i}").mkdir()
            time.sleep(0.2)
            (tmp_path / f"build{i}").rmdir()
            time.sleep(0.2)
        (tmp_path / "late").mkdir()
        time.sleep(0.3)
        write(tmp_path / "late" / "HOW_TO_DECRYPT.txt", b"pay")
        deadline = time.monotonic() + 5
        while not found and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        stop.set()
        thread.join(2)
        watcher.close()
    assert [f.rule_id for f in found] == ["RANSOM_NOTE"], "a folder made after the others were deleted is watched"
    assert watcher.watched == 2 and not watcher.truncated


def test_suspects_names_a_process_holding_watched_files(tmp_path):
    held = open(write(tmp_path / "victim.docx", b"x" * 10), "rb")
    try:
        found = rw.suspects([tmp_path])
    finally:
        held.close()
    mine = [item for item in found if item["pid"] == os.getpid()]
    assert mine and mine[0]["open_files"] >= 1 and mine[0]["program"]
    (tmp_path / "quiet").mkdir()
    assert all(item["pid"] != os.getpid() for item in rw.suspects([tmp_path / "quiet"]))


@linux
def test_suspects_names_a_process_whose_name_is_not_utf8(tmp_path):
    victim = write(tmp_path / "victim.docx", b"x" * 10)
    code = ("import ctypes, sys; ctypes.CDLL(None).prctl(15, b'\\xffransom\\xfe', 0, 0, 0); "
            "f = open(sys.argv[1], 'rb'); print('ready', flush=True); sys.stdin.read()")
    child = subprocess.Popen([sys.executable, "-c", code, str(victim)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline() == "ready\n"
        found = rw.suspects([tmp_path])
    finally:
        child.communicate("")
    named = [item for item in found if item["pid"] == child.pid]
    assert named and named[0]["name"] == "\ufffdransom\ufffd"


# ------------------------------------------------------------- alerts

def test_host_findings_reach_alerts_without_addresses():
    sent = []
    settings = alerts.AlertSettings(enabled=True, min_severity="HIGH", destinations=(
        alerts.AlertDestination(name="siem", kind="syslog", host="127.0.0.1"),))
    dispatcher = alerts.AlertDispatcher(settings, transport=sent.append)
    dispatcher.submit([alerts.HostNotice("RANSOMWARE_ENCRYPTION", "CRITICAL", datetime(2026, 11, 18, tzinfo=timezone.utc),
                                         "12 files encrypted", ("T1486",), "Files are being encrypted.")])
    dispatcher.close(timeout=5)
    assert sent and sent[0]["rule_id"] == "RANSOMWARE_ENCRYPTION" and sent[0]["attack"] == ["T1486"]
    assert "src_ip" not in sent[0]
    message = alerts.syslog_message(settings.destinations[0], sent[0]).decode()
    assert "RANSOMWARE_ENCRYPTION" in message and "src_ip" not in message and message.startswith("<130>1 ")


# ------------------------------------------------------------- partial encryption

CSV = "".join(f"{i},customer {i},order {i * 7},paid\n" for i in range(20000)).encode()  # 741 KB of text
TABLE = b"SQLite format 3\x00" + bytes((i * 7) % 61 for i in range(400_000))  # an uncompressed format


def cipher(size):
    """Random bytes standing in for ciphertext, that do not start with a format signature."""
    while True:
        data = os.urandom(size)
        if classify_bytes(data + bytes(4096)) != "known":
            return data


@pytest.mark.parametrize("original, kind", [(CSV, "text"), (TABLE, "known")], ids=["csv", "sqlite"])
def test_a_file_with_only_its_head_encrypted_is_encrypted(tmp_path, original, kind):
    path = write(tmp_path / "file", original)
    assert classify(path) == kind
    write(path, cipher(4096) + original[4096:])
    assert classify(path) == "encrypted", "the rest of the file is plain, but its head is ciphertext"


def test_a_text_file_encrypted_in_strips_is_encrypted(tmp_path):
    path = tmp_path / "orders.csv"
    strip = len(CSV) - 40_000  # Past the first 64 KiB, in the part the end sample covers.
    write(path, CSV[:strip] + cipher(16_384) + CSV[strip + 16_384:])
    assert classify(path) == "encrypted"
    middle = len(CSV) // 2 - len(CSV) // 2 % 4096
    write(path, CSV[:middle] + cipher(16_384) + CSV[middle + 16_384:])
    assert classify(path) == "encrypted", "the middle is sampled too"
    end = len(CSV) - rw.LATER_BYTES - (len(CSV) - rw.LATER_BYTES) % 4096 + 4096  # One block into the end sample.
    write(path, CSV[:end] + cipher(4096) + CSV[end + 4096:])
    assert classify(path) == "encrypted", "every block of the samples is looked at, not every few"
    write(path, CSV[:200_000] + cipher(16_384) + CSV[200_000 + 16_384:])
    assert classify(path) == "text", "a strip between the samples is not seen: a documented limit"


def test_text_in_a_script_of_three_byte_characters_is_text(tmp_path):
    # The 8 KiB a file is first judged by ends inside a character: here, two bytes into one (8192 = 93 * 88 + 8).
    notes = "四半期の報告と会議のメモです。来週の予定も書いてあります。\n".encode() * 2500
    path = write(tmp_path / "notes.txt", notes)
    assert classify(path) == "text"
    middle = len(notes) // 2 - len(notes) // 2 % 4096
    write(path, notes[:middle] + cipher(16_384) + notes[middle + 16_384:])
    assert classify(path) == "encrypted", "encrypted in strips, like the same file in a Latin script"


def test_partial_encryption_does_not_make_ordinary_files_look_encrypted(tmp_path):
    import base64
    assert classify(write(tmp_path / "a.csv", CSV)) == "text"
    assert classify(write(tmp_path / "b.b64", base64.encodebytes(os.urandom(300_000)))) == "text", \
        "base64 is printable text, well below ciphertext's entropy"
    assert classify(write(tmp_path / "c.db", TABLE)) == "known"
    assert classify(write(tmp_path / "d.a", b"!<arch>\n" + os.urandom(20_000))) == "known"
    assert classify(write(tmp_path / "e.bin", bytes(range(256)) * 4 + b"\x00\x01" * 2000)) == "opaque"
    assert classify(write(tmp_path / "g.bin", b"\x00\x01" * 8000 + cipher(8192) + b"\x00\x01" * 8000)) == "opaque", \
        "a binary with compressed data inside: only an unknown file's head is judged by blocks"
    # A known compressed format encrypted in strips after its head still looks like itself: a documented limit.
    assert classify(write(tmp_path / "f.zip", b"PK\x03\x04" + os.urandom(100) + cipher(70_000))) == "known"


def test_head_encryption_of_documents_raises_the_alarm(tmp_path):
    d, clock = detector()
    paths = [write(tmp_path / f"orders{i}.csv", CSV[i * 1000:]) for i in range(5)]
    d.seed([tmp_path])
    found = []
    for path in paths:
        data = Path(path).read_bytes()
        write(path, cipher(4096) + data[4096:])  # As families that encrypt the first few KiB of each file do.
        found += d.written(path)
        clock.now += 1
    assert [f.rule_id for f in found] == ["RANSOMWARE_ENCRYPTION"] and found[0].severity == "CRITICAL"


def test_chi_square_keeps_compressed_bodies_from_looking_encrypted():
    import hashlib
    import zlib
    from megalodon import ransomware_watch as watch
    text = b''.join(f'line {n}: the quick brown fox {n * 7919 % 104729}\n'.encode() for n in range(40000))
    deflated = zlib.compress(text, 9)[2:]                    # a raw deflate body: no signature left
    stream = b''.join(hashlib.sha256(n.to_bytes(4, 'big')).digest() for n in range(4096))   # cipher-like, 128 KiB
    sample = watch.SAMPLE_BYTES
    assert watch.entropy(deflated[:sample]) >= watch.HIGH_ENTROPY
    assert watch.chi_square(deflated[:sample]) > watch.UNIFORM_CRITICAL
    assert watch.classify_bytes(deflated[:sample]) == 'opaque'
    assert watch.chi_square(stream[:sample]) < watch.UNIFORM_CRITICAL
    assert watch.classify_bytes(stream[:sample]) == 'encrypted'
    # Too short to judge: a 16 KiB compressed sample stays 'encrypted', as before.
    assert watch.classify_bytes(deflated[:16384]) == 'encrypted'
    # Head encrypted, body plain: the whole sample is not high-entropy, so the head-block rule still applies.
    assert watch.classify_bytes(stream[:4096] + bytes(range(32, 127)) * 600) == 'encrypted'
    assert abs(watch.UNIFORM_CRITICAL - 330.52) < 0.1
