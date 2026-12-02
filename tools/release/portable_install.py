# All names come from the checked tag and archive. The on-disk receipt
# supplies only the identities of objects this installation actually created.
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import secrets
import stat
import struct
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path
action, destination, checkout, verified_exe = sys.argv[1:]
release = json.load(sys.stdin)
dest, source = Path(destination), Path(checkout)
if (not dest.is_absolute() or not dest.name or dest.parent.resolve(strict=True) != dest.parent
        or '..' in dest.parts or source == dest or source in dest.parents):
    raise SystemExit("choose an absolute release directory outside the checkout under a real parent")
files = {"keelume": (Path(verified_exe), release["executable_sha256"], 0o700)}
for path, item in release["portable_resources"].items():
    files["resources/" + path] = (source / path, item["sha256"], 0o700 if item["mode"] == "100755" else 0o600)
dirs = sorted({str(parent) for name in files for parent in Path(name).parents if str(parent) != "."},
              key=lambda name: (len(Path(name).parts), name))
marker = "package.json"
df = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
rf = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
wf = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY

def identity(fd):
    # Darwin ATTR_CMN_RETURNED_ATTRS, ATTR_VOL_INFO and ATTR_VOL_UUID.
    # The kernel reports the volume for this open file, including firmlinks.
    attrs = struct.pack("=HHIIIII", 5, 0, 0x80000000, 0x80040000, 0, 0, 0)
    reply = ctypes.create_string_buffer(40)
    if libc.fgetattrlist(fd, attrs, reply, len(reply), 0):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    length, common, volume, _, _, _, raw = struct.unpack("=6I16s", reply.raw)
    if length != 40 or not common & 0x80000000 or not volume & 0x40000 or not any(raw):
        raise SystemExit("filesystem did not return a stable volume UUID")
    return [str(uuid.UUID(bytes=raw)), os.fstat(fd).st_ino]

def publish(parent, stage, destination):
    # Darwin RENAME_EXCL: a concurrent creator, even an empty directory, wins.
    if libc.renameatx_np(parent, os.fsencode(stage), parent, os.fsencode(destination), 0x04):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)
if sys.platform != "darwin":
    raise SystemExit("this distribution requires the supported Darwin target")
libc = ctypes.CDLL(None, use_errno=True)

@contextmanager
def directory(base, name):
    fd = os.open(name, df, dir_fd=base)
    try:
        yield fd
    finally:
        os.close(fd)

@contextmanager
def parent_of(root, name):
    fd = os.dup(root)
    try:
        for part in Path(name).parts[:-1]:
            child = os.open(part, df, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, Path(name).name
    finally:
        os.close(fd)

def read_owned(fd, name):
    with os.fdopen(os.open(name, rf, dir_fd=fd), "rb") as inp:
        st = os.fstat(inp.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise SystemExit("installation file type or link ownership differs: " + name)
        return inp.read(), st, identity(inp.fileno())

def create(fd, name, data, mode):
    with os.fdopen(os.open(name, wf, 0o600, dir_fd=fd), "wb") as out:
        out.write(data)
        out.flush()
        os.fchmod(out.fileno(), mode)
        return identity(out.fileno())

def checked_file(fd, name, rel, expected):
    data, st, current = read_owned(fd, name)
    if (current != expected or stat.S_IMODE(st.st_mode) != files[rel][2]
            or hashlib.sha256(data).hexdigest() != files[rel][1]):
        raise SystemExit("installation ownership or content differs: " + rel)
with directory(None, dest.parent) as parent:
    stage = None
    if action == "install":
        try:
            os.stat(dest.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            # A stopped writer never occupies the requested public name.
            stage = ".keelume-install-" + secrets.token_hex(16)
            os.mkdir(stage, 0o700, dir_fd=parent)
            print("installation staging directory: " + str(dest.parent / stage), file=sys.stderr, flush=True)
    with directory(parent, stage or dest.name) as root:
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        st = os.fstat(root)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise SystemExit("expected a private installation directory owned by the current user")
        if stage:
            objects = {}
            for rel in dirs:
                with parent_of(root, rel) as (fd, name):
                    os.mkdir(name, 0o700, dir_fd=fd)
                    with directory(fd, name) as child:
                        objects[rel] = identity(child)
            for rel, (original, digest, mode) in files.items():
                data = original.read_bytes()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise SystemExit("verified input changed: " + rel)
                with parent_of(root, rel) as (fd, name):
                    objects[rel] = create(fd, name, data, mode)
            receipt = {"schema_version": 1, "release": release, "directory": identity(root), "objects": objects}
            create(root, marker, json.dumps(receipt, sort_keys=True).encode() + b"\n", 0o600)
        receipt_bytes, marker_stat, marker_id = read_owned(root, marker)
        receipt = json.loads(receipt_bytes)
        if (receipt.get("schema_version") != 1 or receipt.get("release") != release
                or receipt.get("directory") != identity(root) or stat.S_IMODE(marker_stat.st_mode) != 0o600
                or set(receipt.get("objects", {})) != set(dirs) | set(files)):
            raise SystemExit("installation receipt differs from the checked distribution or selected directory")
        objects = receipt["objects"]
        removing = action == "remove"
        # A stopped removal can have missing entries. Revalidate every surviving
        # owned object before performing any more removals. Ignore unrelated names.
        present = set()
        for rel in [*dirs, *files]:
            try:
                with parent_of(root, rel) as (fd, name):
                    if rel in files:
                        checked_file(fd, name, rel, objects[rel])
                    else:
                        with directory(fd, name) as child:
                            directory_stat = os.fstat(child)
                            if identity(child) != objects[rel] or stat.S_IMODE(directory_stat.st_mode) != 0o700:
                                raise SystemExit("installation directory ownership differs: " + rel)
                    present.add(rel)
            except FileNotFoundError:
                if not removing:
                    raise
        if stage:
            publish(parent, stage, dest.name)
        if removing:
            for rel in files:
                if rel in present:
                    with parent_of(root, rel) as (fd, name):
                        checked_file(fd, name, rel, objects[rel])
                        os.unlink(name, dir_fd=fd)
            for rel in reversed(dirs):
                if rel in present:
                    with parent_of(root, rel) as (fd, name):
                        with directory(fd, name) as child:
                            if identity(child) != objects[rel]:
                                raise SystemExit("installation directory changed: " + rel)
                        try:
                            os.rmdir(name, dir_fd=fd)
                        except OSError as e:
                            if e.errno != errno.ENOTEMPTY:
                                raise
            contents, _, current_marker = read_owned(root, marker)
            if contents != receipt_bytes or current_marker != marker_id:
                raise SystemExit("installation receipt changed")
            os.unlink(marker, dir_fd=root)
            with directory(parent, dest.name) as current_root:
                if identity(current_root) != identity(root):
                    raise SystemExit("installation directory changed")
            try:
                os.rmdir(dest.name, dir_fd=parent)
            except OSError as e:
                if e.errno != errno.ENOTEMPTY:
                    raise
        print(json.dumps({"action": action, "directory": str(dest), "tag": release["source_tag"],
                          "executable_sha256": release["executable_sha256"], "portable_files": len(files)-1,
                          "installed": not removing, "absent_before_remove": sorted((set(files) - present)) if removing else []}))
