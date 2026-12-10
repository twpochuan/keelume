"""Build, assemble and smoke-test the four native Keelume archives."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile


HOSTS = (
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
)


def workspace_version():
    import tomllib

    with Path("Cargo.toml").open("rb") as manifest:
        return tomllib.load(manifest)["workspace"]["package"]["version"]


def archive_name(version, host):
    suffix = ".zip" if host.endswith("msvc") else ".tar.gz"
    return f"keelume-v{version}-{host}{suffix}"


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def digest_row(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return f"{digest}  {path.name}"


def build(host, destination):
    import tomllib

    version = workspace_version()
    with Path("rust-toolchain.toml").open("rb") as config:
        pinned = tomllib.load(config)["toolchain"]["channel"]
    compiler = output("rustc", "-vV").splitlines()
    if f"host: {host}" not in compiler or f"release: {pinned}" not in compiler:
        raise ValueError("The build must use the pinned compiler on its native host")
    subprocess.run(["cargo", "build", "--release", "--locked", "--bin", "keelume",
                    "--target", host], check=True)
    binary_name = "keelume.exe" if host.endswith("msvc") else "keelume"
    binary = Path("target", host, "release", binary_name)
    if "linux-gnu" in host:
        symbols = output("readelf", "--version-info", binary)
        versions = re.findall(r"\bGLIBC_(\d+(?:\.\d+)+)", symbols)
        if not versions or max(tuple(map(int, v.split("."))) for v in versions) > (2, 35):
            raise ValueError("The Linux binary must run with glibc 2.35")
    destination.mkdir(parents=True, exist_ok=True)
    name = destination / archive_name(version, host)
    files = [binary, Path("LICENSE")]
    if name.suffix == ".zip":
        with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in files:
                archive.write(file, file.name)
    else:
        with tarfile.open(name, "w:gz") as archive:
            for file in files:
                archive.add(file, file.name, recursive=False)
    print(digest_row(name))


def assemble(candidates, destination):
    version = workspace_version()
    expected = {archive_name(version, host) for host in HOSTS}
    if {path.name for path in candidates.iterdir()} != expected:
        raise ValueError("Expected exactly one archive of this version for each native host")
    destination.mkdir(parents=True, exist_ok=False)
    rows = []
    for name in sorted(expected):
        archive = destination / name
        shutil.copyfile(candidates / name, archive)
        rows.append(digest_row(archive))
    (destination / "SHA256SUMS").write_bytes(("\n".join(rows) + "\n").encode("ascii"))


def extract(archive, binary, destination):
    expected = sorted(("LICENSE", binary))
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as bundle:
            if sorted(bundle.namelist()) != expected:
                raise ValueError("Unexpected ZIP contents")
            for name in expected:
                (destination / name).write_bytes(bundle.read(name))
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            members = bundle.getmembers()
            if sorted(m.name for m in members) != expected or not all(m.isfile() for m in members):
                raise ValueError("Unexpected tar contents")
            if not bundle.getmember(binary).mode & 0o100:
                raise ValueError("The archived binary is not executable")
            for member in members:
                with bundle.extractfile(member) as source, (destination / member.name).open("wb") as dest:
                    shutil.copyfileobj(source, dest)
            (destination / binary).chmod(0o755)


def smoke(host, version, distribution):
    archive = distribution / archive_name(version, host)
    sums = (distribution / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    if len(sums) != len(HOSTS) or sums.count(digest_row(archive)) != 1:
        raise ValueError(f"Checksum mismatch for {archive.name}")
    binary = "keelume.exe" if host.endswith("msvc") else "keelume"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        unpacked = root / "unpacked"
        unpacked.mkdir()
        extract(archive, binary, unpacked)
        installed = root / "relocated installation"
        unpacked.rename(installed)
        consumer = root / "empty consumer"
        consumer.mkdir()
        executable = installed / binary
        observed = output(executable, "--version", cwd=consumer)
        if observed != f"keelume {version}":
            raise ValueError(f"Unexpected binary version: {observed}")
        print(observed, flush=True)
        doctor = output(executable, "doctor", cwd=consumer)
        print(doctor)
        if f"Target: {host}" not in doctor.splitlines():
            raise ValueError(f"Doctor did not identify the expected native target {host}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    native = commands.add_parser("build")
    native.add_argument("host", choices=HOSTS)
    native.add_argument("destination", type=Path)
    sums = commands.add_parser("assemble")
    sums.add_argument("candidates", type=Path)
    sums.add_argument("destination", type=Path)
    test = commands.add_parser("smoke")
    test.add_argument("host", choices=HOSTS)
    test.add_argument("version")
    test.add_argument("distribution", type=Path)
    commands.add_parser("version")
    args = parser.parse_args()
    if args.command == "build":
        build(args.host, args.destination)
    elif args.command == "assemble":
        assemble(args.candidates, args.destination)
    elif args.command == "smoke":
        smoke(args.host, args.version, args.distribution)
    else:
        print(workspace_version())


if __name__ == "__main__":
    main()
