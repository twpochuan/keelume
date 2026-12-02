#!/usr/bin/env python3
"""Run one explicit pytest and emit a byte-framed, same-run reference packet."""
import argparse
import hashlib
import json
import os
import pathlib
import selectors
import stat
import subprocess
import sys
import tempfile
import uuid

try:
    import fcntl
except ImportError:
    fcntl = None

from adapter import CAPTURE_VERSION, CHUNKS, InvalidEvidence, fields, qualification_section, require, sha256, strict_json, string, strings

RESERVED = {"PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH", "PYTHONHOME", "PYTHONOPTIMIZE", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "PYTHONDONTWRITEBYTECODE", "KEELUME_REFERENCE_SNAPSHOT"}
CASES = {"success", "assertion-failure", "collection-error", "setup-error", "teardown-error", "skip", "xfail", "xpass", "strict-xpass"}


def sources_at(root, sources):
    observed = []
    for source in sources:
        path = root / source["path"]
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root), "unsafe/missing source: " + source["path"])
        observed.append({"path": source["path"], "digest": sha256(path.read_bytes())})
    return observed


def selected_command(python, cwd, reportlog, selected, all_nodes):
    command = [python, "-B", "-m", "pytest", "-p", "pytest_reportlog.plugin", "-p", "conftest", "--noconftest", "-p", "no:cacheprovider", "-c", str(cwd / "pytest.ini"), "--confcutdir", str(cwd), "--assert=plain", "--report-log", str(reportlog), "test_reference.py"]
    for node in all_nodes:
        if node not in selected:
            command.extend(["--deselect", node])
    return command


def physical_file(stream, path):
    opened = os.fstat(stream.fileno())
    named = os.stat(path, follow_symlinks=False)
    require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1 and opened.st_uid == os.getuid()
            and stat.S_IMODE(opened.st_mode) == 0o600 and os.path.samestat(opened, named),
            "managed output location or ownership changed")
    return [opened.st_dev, opened.st_ino]


def private_parent(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "managed output parent was redirected")
    observed = path.stat()
    require(stat.S_ISDIR(observed.st_mode) and observed.st_uid == os.getuid() and stat.S_IMODE(observed.st_mode) == 0o700,
            "managed output parent needs a private original directory")
    return [observed.st_dev, observed.st_ino]


def sync_parent(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def open_existing(path, write=False):
    flags = os.O_RDWR if write else os.O_RDONLY
    fd = os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW)
    return os.fdopen(fd, "r+b" if write else "rb")


def write_private(path):
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(fd, "w+b")


def content_digest(stream):
    result = hashlib.sha256()
    offset = 0
    while block := os.pread(stream.fileno(), 1024 * 1024, offset):
        result.update(block)
        offset += len(block)
    return offset, "sha256:" + result.hexdigest()


def transfer_header(generation):
    return b"keelume-pytest-streams/1\n" + str(uuid.UUID(generation)).encode("ascii") + b"\n"


def receive_packet(receipt_path):
    # Native execution is over. Reopen only the registered recipient and the
    # producer-private spool whose managed readers ended with both pipe EOFs.
    require(fcntl is not None, "managed transfer is unavailable on this platform")
    with open_existing(receipt_path) as receipt_file:
        physical_file(receipt_file, receipt_path)
        record = strict_json(receipt_file.read())
    run = receipt_path.parent
    require(receipt_path.name == "packet-transfer.json" and record["version"] == 1 and
            private_parent(run) == record["run_directory"], "unrecognized transfer record or directory")
    packet = pathlib.Path(record["packet"])
    require(private_parent(packet.parent) == record["packet_directory"], "packet parent changed")
    spool = run / "native-streams.spool"
    header = transfer_header(record["generation"])
    with open_existing(packet) as accepted, open_existing(spool, True) as raw:
        require(physical_file(accepted, packet) == record["packet_identity"] and
                physical_file(raw, spool) == record["spool_identity"], "transfer member identity changed")
        # Serialize duplicate resumes. This is a finite producer-private batch;
        # ordinary emitting-to-a-pipe callers never transfer this ownership.
        try:
            fcntl.flock(raw, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "held", "reason": "active stream reader", "next": "reopen this packet transfer"}
        require(os.pread(raw.fileno(), len(header), 0) == header, "unrecognized native stream spool")
        require(content_digest(accepted) == (record["packet_bytes"], record["packet_digest"]), "recipient packet incomplete or changed")
        os.fsync(accepted.fileno())
        sync_parent(packet.parent)
        if os.fstat(raw.fileno()).st_size != len(header):
            require(content_digest(raw) == (record["spool_bytes"], record["spool_digest"]), "unclassified or changed stream bytes")
            require(private_parent(run) == record["run_directory"] and physical_file(raw, spool) == record["spool_identity"] and
                    physical_file(accepted, packet) == record["packet_identity"], "transfer source changed at release")
            os.ftruncate(raw.fileno(), len(header))
        os.fsync(raw.fileno())
        require(physical_file(raw, spool) == record["spool_identity"], "original stream extent released but the named file changed")
    return {"status": "received", "packet_digest": record["packet_digest"]}


class ManagedPacket:
    """Transfer a private native stream batch to an explicitly selected regular file."""

    def __init__(self, path, output):
        require(fcntl is not None and path.is_absolute(), "managed packet needs POSIX locking and an absolute path")
        self.path = path
        self.parent = private_parent(path.parent)
        self.identity = physical_file(output, path)
        require(fcntl.fcntl(output, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR and
                os.fstat(output.fileno()).st_size == 0 and os.lseek(output.fileno(), 0, os.SEEK_CUR) == 0,
                "managed packet requires a fresh read/write recipient")
        self.record = None
        self.receipt = None

    def streams(self, command, cwd, environment, run):
        generation = str(uuid.uuid4())
        path = run / "native-streams.spool"
        self.receipt = run / "packet-transfer.json"
        header = transfer_header(generation)
        chunks = [bytearray(), bytearray()]
        with write_private(path) as raw:
            identity = physical_file(raw, path)
            raw.write(header)
            raw.flush()
            os.fsync(raw.fileno())
            sync_parent(run)
            try:
                process = subprocess.Popen(command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except OSError as error:
                child = {"termination": "spawn_failed", "exit_code": None, "signal": None, "error": str(error)}
            else:
                with process, selectors.DefaultSelector() as selector:
                    for index, stream in enumerate((process.stdout, process.stderr)):
                        selector.register(stream, selectors.EVENT_READ, index)
                    while selector.get_map():
                        for key, _ in selector.select():
                            data = os.read(key.fd, 65536)
                            if not data:
                                selector.unregister(key.fileobj)
                                key.fileobj.close()
                                continue
                            raw.write(bytes([key.data]) + len(data).to_bytes(4, "big") + data)
                            raw.flush()
                            chunks[key.data].extend(data)
                    code = process.wait()
                    child = {"termination": "exited", "exit_code": code if code >= 0 else None, "signal": -code if code < 0 else None, "error": None}
            raw.flush()
            os.fsync(raw.fileno())
            length, signature = content_digest(raw)
            self.record = {"version": 1, "generation": generation, "run_directory": private_parent(run),
                           "packet": str(self.path), "packet_directory": self.parent, "packet_identity": self.identity,
                           "spool_identity": identity, "spool_bytes": length, "spool_digest": signature}
        return child, bytes(chunks[0]), bytes(chunks[1])

    def before_publication(self, payload):
        self.record.update(packet_bytes=len(payload), packet_digest=sha256(payload))
        with write_private(self.receipt) as target:
            target.write(json.dumps(self.record, sort_keys=True).encode() + b"\n")
            target.flush()
            os.fsync(target.fileno())
        sync_parent(self.receipt.parent)


def capture(request, request_directory, managed=None):
    fields(request, ("schema_version", "kind", "qualification", "profile", "python", "environment", "output_directory", "selected_tests"), "capture request")
    require(type(request["schema_version"]) is int and request["schema_version"] == 1 and request["kind"] == "capture_pytest_request", "unsupported capture request")
    require(string(request["qualification"]), "missing qualification path")
    qualification_path = (request_directory / request["qualification"]).resolve(strict=True)
    section = qualification_section(strict_json(qualification_path.read_bytes()))
    require(request["profile"] == section["profile"], "unsupported profile")
    root = qualification_path.parent
    cwd = root / "python"
    python = pathlib.Path(request["python"])
    require(python.is_absolute() and python.is_file() and os.access(python, os.X_OK), "Python entry must be an explicit executable absolute path")
    environment = request["environment"]
    require(isinstance(environment, dict) and all(string(key) and isinstance(value, str) and "\x00" not in value for key, value in environment.items()), "invalid explicit environment")
    require(not RESERVED.intersection(environment), "injected Python/pytest configuration")
    require("PATH" in environment and "KEELUME_REFERENCE_CASE" in environment and environment["KEELUME_REFERENCE_CASE"] in CASES, "explicit PATH/reference case required")
    selected = request["selected_tests"]
    all_nodes = [test["node_id"] for test in section["tests"]]
    require(strings(selected) and len(selected) == len(set(selected)) and set(selected) <= set(all_nodes), "unknown/duplicate selection")
    require(selected == [node for node in all_nodes if node in selected], "selection must retain fixture collection order")
    before = sources_at(root, section["sources"])
    require(before == section["sources"], "source differs from qualification")
    output = pathlib.Path(request["output_directory"])
    require(output.is_absolute() and output.is_dir() and not output.is_symlink(), "output_directory must be an existing absolute directory")
    run = pathlib.Path(tempfile.mkdtemp(prefix="pytest-reference-", dir=output))
    reportlog = run / "reportlog.jsonl"
    snapshot = run / "collection.jsonl"
    command = selected_command(str(python), cwd, reportlog, selected, all_nodes)
    child_environment = dict(environment)
    child_environment.update(PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONDONTWRITEBYTECODE="1", KEELUME_REFERENCE_SNAPSHOT=str(snapshot))
    # The files are newly created in one unique run directory. No stale result,
    # compressed log, collect-only run, or post-run metadata lookup is consumed.
    if managed is not None:
        child, out, err = managed.streams(command, cwd, child_environment, run)
    else:
        with (run / "stdout.raw").open("xb") as stdout, (run / "stderr.raw").open("xb") as stderr:
            try:
                completed = subprocess.run(command, cwd=cwd, env=child_environment, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, check=False)
                returncode = completed.returncode
                child = {"termination": "exited", "exit_code": returncode if returncode >= 0 else None, "signal": -returncode if returncode < 0 else None, "error": None}
            except OSError as error:
                child = {"termination": "spawn_failed", "exit_code": None, "signal": None, "error": str(error)}
        out, err = (run / "stdout.raw").read_bytes(), (run / "stderr.raw").read_bytes()
    after = sources_at(root, section["sources"])
    chunks = {"reportlog": reportlog.read_bytes() if reportlog.is_file() else b"", "snapshot": snapshot.read_bytes() if snapshot.is_file() else b"", "stdout": out, "stderr": err}
    observations = None
    if chunks["snapshot"]:
        try:
            first = strict_json(chunks["snapshot"].split(b"\n", 1)[0])
            observations = first.get("tool_observations")
        except InvalidEvidence:
            pass  # Preserve malformed original; the adapter must refuse it.
    header = {"schema_version": 1, "kind": "pytest_reference_capture", "wrapper_version": CAPTURE_VERSION, "profile": section["profile"], "tool_observations": observations, "source_digests": before, "source_digests_after": after, "environment": child_environment, "argv": command, "cwd": str(cwd), "selected_tests": selected, "child": child, "chunks": [{"name": name, "length": len(chunks[name]), "digest": sha256(chunks[name])} for name in CHUNKS]}
    payload = json.dumps(header, sort_keys=True, separators=(",", ":")).encode() + b"\n" + b"".join(chunks[name] for name in CHUNKS)
    code = child["exit_code"] if child["exit_code"] is not None else 2
    return payload, code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--request", type=pathlib.Path)
    group.add_argument("--receive-packet", type=pathlib.Path, help="reconcile the exact original handoff without native execution")
    parser.add_argument("--managed-packet", type=pathlib.Path, help="explicit transfer to the fresh, already-open regular stdout destination")
    args = parser.parse_args()
    try:
        if args.receive_packet:
            require(args.managed_packet is None, "recovery uses its registered recipient")
            print(json.dumps(receive_packet(args.receive_packet)))
            return 0
        handoff = ManagedPacket(args.managed_packet, sys.stdout.buffer) if args.managed_packet else None
        payload, code = capture(strict_json(args.request.read_bytes()), args.request.resolve().parent, handoff)
        if handoff:
            handoff.before_publication(payload)
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        if handoff:
            receive_packet(handoff.receipt)
        return code
    except (InvalidEvidence, OSError, TypeError, KeyError) as error:
        print("pytest capture rejected: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
