#!/usr/bin/env python3
"""Run the nine release checks one by one and keep what they left, complete or not.

``check`` runs one named check, keeps its output as a log and remembers how it
ended. ``assemble`` turns those records, the two built packages, their notices
and the SBOM into one folder. If a check failed, did not run or left no log,
the folder says INCOMPLETE and holds no release packet. Both refuse to run
outside the one workflow the owner starts by hand from main. Nothing here tags,
publishes, signs or accepts a release.
"""

from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import threading
import zipfile


def _tool(name: str):
    spec = importlib.util.spec_from_file_location("_megalodon_" + name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packets = _tool("release_evidence_packet")
minimum = _tool("sbom_minimum_elements")
identity, subjects = packets.identity, packets.subjects
LOG_HEAD_BYTES = 768 * 1024
LOG_TAIL_BYTES = 128 * 1024
MAX_MINUTES = 60
MAX_NOTICE_BYTES = 262_144
LICENSE_FOLDER = ".dist-info/licenses/"
LIMITATIONS = (
    "Nine named checks on one commit on one GitHub-hosted runner; no owner computer was involved.",
    "The browser check runs on Python 3.11 with the locked browser packages; every other check runs on Python 3.12.",
    "Optional component presence and health were not inspected.",
    "All data is made up. This is no recovery drill, independent review, accuracy measurement or owner acceptance.",
    "No tag, release, package publication, deployment, service, sensor, model or firewall action occurred.",
)


class RunError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(f"HOSTED_RELEASE_PACKET:{code}")


def _producer() -> dict:
    """The declared origin of this run, accepted only for the workflow started by hand."""
    try:
        value = subjects.github_actions_producer()
    except subjects.SubjectError as exc:
        raise RunError(exc.code) from None
    if value["workflow"] != subjects.PACKET_WORKFLOW:
        raise RunError("PRODUCER_CONTEXT")
    return value


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(argv: list[str], seconds: float) -> tuple[bytes, int | None]:
    """Combined output, bounded in the middle, and the exit code. None means it was stopped at the time limit."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    expired = threading.Event()

    def stop() -> None:
        expired.set()
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    timer = threading.Timer(seconds, stop)
    timer.start()
    head, tail, kept, left_out = bytearray(), deque(), 0, 0
    try:
        while chunk := process.stdout.read1(65_536):
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
            room = LOG_HEAD_BYTES - len(head)
            head += chunk[:room]
            if rest := chunk[room:]:
                tail.append(rest)
                kept += len(rest)
                while kept - len(tail[0]) >= LOG_TAIL_BYTES:
                    gone = len(tail.popleft())
                    kept -= gone
                    left_out += gone
        code = process.wait()
    finally:
        timer.cancel()
        process.stdout.close()
    marker = f"\n[{left_out} bytes of output left out here]\n".encode() if left_out else b""
    return bytes(head) + marker + b"".join(tail), None if expired.is_set() else code


def check(check_id: str, out: Path, argv: list[str], minutes: float) -> int:
    """Run one check once. A second attempt is refused, so a retry cannot hide a failure."""
    _producer()
    if check_id not in identity.CHECK_IDS or not argv or not 0 < minutes <= MAX_MINUTES:
        raise RunError("INPUT_INVALID")
    (out / "logs").mkdir(parents=True, exist_ok=True)
    log = out / "logs" / f"{check_id}.log"
    try:
        stream = log.open("xb")
    except FileExistsError:
        raise RunError("CHECK_ALREADY_RUN") from None
    with stream:
        started = _now()
        try:
            output, code = _run(argv, minutes * 60)
        except OSError:
            output, code = b"The check could not be started.\n", 127
        ending = f"stopped after {minutes:g} minutes" if code is None else str(code)
        stream.write(f"check: {check_id}\nstarted: {started}\n\n".encode() + output
                     + f"\nfinished: {_now()}\nexit: {ending}\n".encode())
    return 0 if code == 0 else 1


def _check_rows(out: Path) -> list[dict]:
    rows = []
    for check_id in identity.CHECK_IDS:
        row = {"id": check_id, "status": "not_run", "output_bytes": 0, "result_sha256": None,
               "notes": "This check did not run, or was cut off before it ended."}
        log = out / "logs" / f"{check_id}.log"
        if log.is_file() and not log.is_symlink():
            raw = log.read_bytes()
            ending = raw.rsplit(b"\n", 2)[-2] if raw.endswith(b"\n") else b""
            if raw and len(raw) <= 1_048_576 and ending.startswith(b"exit: "):
                passed = ending == b"exit: 0"
                row.update(status="passed" if passed else "failed", output_bytes=len(raw),
                           result_sha256="sha256:" + hashlib.sha256(raw).hexdigest() if passed else None,
                           notes=f"Hosted run, {ending.decode('ascii', 'replace')}. Full output: logs/{check_id}.log")
        rows.append(row)
    return rows


def _notices(wheel: Path, sdist: Path, checkout: Path, target: Path) -> None:
    """Copy the license and notice files out of the wheel. Each must match the sdist and the checkout."""
    found = {}
    with zipfile.ZipFile(io.BytesIO(wheel.read_bytes())) as archive:
        for info in archive.infolist():
            if LICENSE_FOLDER in info.filename and not info.is_dir():
                if info.file_size > MAX_NOTICE_BYTES:
                    raise RunError("NOTICES_MISMATCH")
                found[info.filename.split(LICENSE_FOLDER, 1)[1]] = archive.read(info)
    root = sdist.name.removesuffix(".tar.gz") + "/"
    with tarfile.open(sdist) as archive:
        for name, raw in found.items():
            source = checkout / name
            try:
                packed = archive.extractfile(root + name).read(MAX_NOTICE_BYTES + 1)
            except (KeyError, AttributeError):
                raise RunError("NOTICES_MISMATCH") from None
            if ".." in Path(name).parts or Path(name).is_absolute() or packed != raw or not source.is_file() or source.read_bytes() != raw:
                raise RunError("NOTICES_MISMATCH")
    if not found:
        raise RunError("NOTICES_MISMATCH")
    for name, raw in found.items():
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        (target / name).write_bytes(raw)


def _readme(out: Path, commit: str, tree: str, status: str, problems: list[str], rows: list[dict],
            producer: dict) -> None:
    complete = status == "candidate_evidence"
    lines = [
        f"# Release packet for {commit}: {'complete, not reviewed' if complete else 'INCOMPLETE'}", "",
        "All nine checks passed on this commit. This is evidence to review, not an accepted release." if complete
        else "**Do not use this as release evidence.** It is kept so that the problem can be read.", "",
        f"- Commit `{commit}`, tree `{tree}`",
        f"- Run https://github.com/{producer['repository']}/actions/runs/{producer['run_id']}, "
        f"attempt {producer['run_attempt']}, started by hand from main at `{producer['workflow_commit']}`",
        *(f"- Problem: {item}" for item in problems), "", "| Check | Result |", "| --- | --- |",
        *(f"| {row['id']} | {row['status'].replace('_', ' ')} |" for row in rows), "",
        "| File | SHA-256 |", "| --- | --- |",
        *(f"| `{path.relative_to(out).as_posix()}` | `{hashlib.sha256(path.read_bytes()).hexdigest()}` |"
          for path in sorted(out.rglob("*")) if path.is_file()), "",
        "The release decision, the recovery drill and the independent review are not part of this packet.", "",
    ]
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")


def assemble(out: Path, checkout: Path, commit: str, tree: str, expected_subjects_sha256: str) -> str:
    """Write the folder and return its status. Anything missing makes it incomplete."""
    producer = _producer()
    if (out / "README.md").exists() or (out / "candidate-evidence.json").exists():
        raise RunError("OUTPUT_EXISTS")
    out.mkdir(parents=True, exist_ok=True)
    rows = _check_rows(out)
    problems = [f"{row['id']} {'did not run' if row['status'] == 'not_run' else row['status']}"
                for row in rows if row["status"] != "passed"]
    artifacts, bom, built, folder = [], None, None, out / "subjects"
    now = _now()
    try:
        built = subjects.verify(folder, commit, tree)
        raw = (folder / "subjects.json").read_bytes()
        if (built.get("producer") != producer
                or "sha256:" + hashlib.sha256(raw).hexdigest() != expected_subjects_sha256):
            raise RunError("PRODUCER_MISMATCH")
        wheel, sdist = (folder / row["name"] for row in built["artifacts"])
        artifacts = [{**row, "published": False} for row in built["artifacts"]]
        bom = packets._with_producers(packets._cyclonedx(
            version=built["package_version"], generated_at=now, artifacts=artifacts,
            manifest={"source": {"observed_commit": commit, "observed_tree": tree}},
            bundled=packets._bundled_components(wheel.read_bytes()),
        ))
        _notices(wheel, sdist, checkout, out / "notices")
    except (RunError, subjects.SubjectError, packets.PacketError) as exc:
        problems.append(f"packages, SBOM or notices: {exc.code}")
    except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError):
        problems.append("packages, SBOM or notices: unreadable")
    if bom is not None:
        (out / "megalodon.cdx.json").write_bytes(packets._canonical(bom))
        (out / "sbom-minimum-elements.json").write_text(
            json.dumps(minimum.check(bom), indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def write_candidate(status: str) -> None:
        manifest = identity.collect(checkout, commit, tree)
        manifest.update(basis="github_actions", status=status, checks=rows, generated_at=now, limitations=[
            *LIMITATIONS, *(f"Incomplete: {item}"[:512] for item in problems)])
        if artifacts:
            manifest["artifacts"] = [
                {"id": row["id"], "status": "built_ephemeral", "sha256": row["sha256"],
                 "size_bytes": row["size_bytes"], "published": False} for row in artifacts]
        manifest = identity.validate(manifest)
        (out / "candidate-evidence.json").write_bytes(packets._canonical({
            "schema_version": "ubuntu-24.04-evidence-validation-v1", "status": "validated",
            "manifest_sha256": identity.digest(manifest), "manifest": manifest}))

    status = "incomplete" if problems else "candidate_evidence"
    try:
        write_candidate(status)
        if not problems:
            try:
                packets.generate_packet(
                    out / "candidate-evidence.json", wheel, sdist, out / "packet", built["package_version"], now,
                    commit, tree, subjects_directory=folder, expected_subjects_sha256=expected_subjects_sha256)
            except (packets.PacketError, OSError) as exc:
                problems.append(f"release packet: {getattr(exc, 'code', 'unwritable')}")
                status = "incomplete"
                write_candidate(status)
    except identity.EvidenceError as exc:
        # A changed checkout or another runner cannot be described as evidence, so none is written.
        (out / "candidate-evidence.json").unlink(missing_ok=True)
        problems.append(f"identity: {exc.code}")
        status = "incomplete"
    _readme(out, commit, tree, status, problems, rows, producer)
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("check", allow_abbrev=False)
    one.add_argument("id", choices=identity.CHECK_IDS)
    one.add_argument("--out", required=True, type=Path)
    one.add_argument("--minutes", type=float, default=10)
    one.add_argument("argv", nargs="+", help="the command, after --")
    join = commands.add_parser("assemble", allow_abbrev=False)
    join.add_argument("--out", required=True, type=Path)
    join.add_argument("--checkout", required=True, type=Path)
    join.add_argument("--expected-commit", required=True)
    join.add_argument("--expected-tree", required=True)
    join.add_argument("--expected-subjects-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            return check(args.id, args.out, args.argv, args.minutes)
        status = assemble(args.out, args.checkout, args.expected_commit, args.expected_tree,
                          args.expected_subjects_sha256)
        print(f"release packet: {status}")
        return 0 if status == "candidate_evidence" else 1
    except RunError as exc:
        print(json.dumps({"status": "blocked", "reason": exc.code}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
