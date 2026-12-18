#!/usr/bin/env python3
"""Package one reviewed, trusted Linux release binary for npm and PyPI."""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import zipfile


NAME = "radis-check"
SUMMARY = "OpenRADIS HTTP cache behavioral checker, native CLI for Linux x86-64"
TAG = "py3-none-manylinux_2_34_x86_64"
REPO = "https://github.com/openradis/radis-check"
HOME = "https://openradis.org/operate.html#challenge"
LICENSE = "MIT OR Apache-2.0"
EXECUTABLE = 0o755
DOCUMENT = 0o644


def validate(binary, version):
    """Refuse an obviously incompatible ABI before labelling the packages."""
    info = subprocess.check_output(
        ["readelf", "-W", "-l", "-d", "-V", "-n", binary],
        env={**os.environ, "LC_ALL": "C"}, text=True,
    )
    header = binary.read_bytes()[:20]
    if (header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00"
            or "interpreter: /lib64/ld-linux-x86-64.so.2]" not in info):
        raise SystemExit("Expected an x86-64 ELF executable for Linux with glibc")
    dependencies = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", info))
    permitted = {"libc.so.6", "libm.so.6", "libgcc_s.so.1", "ld-linux-x86-64.so.2"}
    if dependencies - permitted or "libc.so.6" not in dependencies:
        raise SystemExit(f"Review dynamic libraries before packaging: {sorted(dependencies)}")
    if re.search(r"\((?:RUNPATH|RPATH)\)|x86-64-v[234]", info):
        raise SystemExit("Review nonportable ELF properties before packaging")
    versions = re.findall(r"Name: GLIBC_(\S+)", info)
    if not versions or any(not re.fullmatch(r"[0-9.]+", v) or
                           tuple(map(int, v.split("."))) > (2, 34) for v in versions):
        raise SystemExit("The checker must support glibc 2.34")
    if subprocess.check_output([binary, "--version"], text=True).strip() != f"{NAME} {version}":
        raise SystemExit("Binary and Cargo.toml versions differ")


def npm(out, version, native, readme, licenses):
    manifest = {
        "name": NAME, "version": version, "description": SUMMARY,
        "license": f"({LICENSE})", "homepage": HOME,
        "repository": {"type": "git", "url": f"git+{REPO}.git"},
        "bugs": {"url": f"{REPO}/issues"},
        "keywords": ["http", "cache", "radis", "conformance", "cli"],
        "os": ["linux"], "cpu": ["x64"], "libc": ["glibc"],
        "bin": {NAME: f"bin/{NAME}"},
    }
    files = {
        "package.json": (json.dumps(manifest, indent=2) + "\n").encode(),
        "README.md": readme, **licenses, f"bin/{NAME}": native,
    }
    path = out / f"{NAME}-{version}.tgz"
    with path.open("xb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, data in files.items():
                entry = tarfile.TarInfo(f"package/{name}")
                entry.size = len(data)
                entry.mode = EXECUTABLE if name.startswith("bin/") else DOCUMENT
                archive.addfile(entry, io.BytesIO(data))
    return path


def wheel(out, version, native, readme, licenses):
    stem = f"radis_check-{version}"
    path = out / f"{stem}-{TAG}.whl"
    dist = f"{stem}.dist-info"
    metadata = [
        "Metadata-Version: 2.4", f"Name: {NAME}", f"Version: {version}",
        f"Summary: {SUMMARY}", f"License-Expression: {LICENSE}",
        *(f"License-File: {file}" for file in licenses),
        f"Project-URL: Source, {REPO}", f"Project-URL: Documentation, {HOME}",
        f"Project-URL: Issues, {REPO}/issues", "Description-Content-Type: text/markdown",
    ]
    script = f"{stem}.data/scripts/{NAME}"
    files = {
        script: native,
        f"{dist}/METADATA": ("\n".join(metadata) + "\n\n").encode() + readme,
        f"{dist}/WHEEL": (f"Wheel-Version: 1.0\nGenerator: OpenRADIS\n"
                          f"Root-Is-Purelib: false\nTag: {TAG}\n").encode(),
        **{f"{dist}/licenses/{name}": data for name, data in licenses.items()},
    }
    record = ""
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        record += f"{name},sha256={digest},{len(data)}\n"
    files[f"{dist}/RECORD"] = f"{record}{dist}/RECORD,,\n".encode()
    with zipfile.ZipFile(path, "x") as archive:
        for name, data in files.items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100000 | (EXECUTABLE if name == script else DOCUMENT)) << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1],
                        help="radis-check checkout (default: parent of packaging/)")
    parser.add_argument("--binary", type=Path, required=True, help="trusted executable, run with --version")
    parser.add_argument("--notices", type=Path, required=True, help="reviewed checker dependency notices")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    package = tomllib.loads((args.source / "Cargo.toml").read_text())["package"]
    version = package["version"]
    if (package["name"] != NAME or package["license"] != LICENSE
            or not re.fullmatch(r"\d+\.\d+\.\d+", version)):
        raise SystemExit("Expected a stable, dual-licensed radis-check Cargo package")
    validate(args.binary.resolve(), version)
    licenses = {file: (args.source / file).read_bytes() for file in ["LICENSE-MIT", "LICENSE-APACHE"]}
    licenses["THIRD-PARTY-NOTICES.txt"] = args.notices.read_bytes()
    if any(not data.decode("utf-8").strip() for data in licenses.values()):
        raise SystemExit("License and notice files must be nonempty UTF-8 text")
    native = args.binary.read_bytes()
    sha = hashlib.sha256(native).hexdigest()
    readme = (Path(__file__).with_name("description.md").read_text()
              .replace("{version}", version).replace("{sha256}", sha).encode())
    args.out.mkdir(parents=True, exist_ok=True)
    print(sha, args.binary)
    for build in (npm, wheel):
        path = build(args.out, version, native, readme, licenses)
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path)


if __name__ == "__main__":
    main()
