#!/usr/bin/env python3
"""Exercise the unpacked commands through real, network-disabled installers."""
import argparse
from pathlib import Path
import os
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--notices", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary, out = args.binary.resolve(), args.out.resolve()
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        bin_dir = root / "pipx-bin"
        bin_dir.mkdir()
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "HOME": str(root), "LC_ALL": "C.UTF-8",
            "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIPX_HOME": str(root / "pipx"), "PIPX_BIN_DIR": str(bin_dir),
            "PIPX_MAN_DIR": str(root / "man"),
            "npm_config_cache": str(root / "npm-cache"),
            "npm_config_userconfig": os.devnull, "npm_config_offline": "true",
            "npm_config_audit": "false", "npm_config_fund": "false",
            "npm_config_ignore_scripts": "true",
        }

        def run(*cmd):
            return subprocess.check_output(cmd, cwd=root, env=env)

        rebuilt = root / "rebuilt"
        run(sys.executable, Path(__file__).with_name("build.py").resolve(),
            "--source", args.source.resolve(), "--binary", binary,
            "--notices", args.notices.resolve(), "--out", rebuilt)
        for file in rebuilt.iterdir():
            if file.read_bytes() != (out / file.name).read_bytes():
                raise SystemExit(f"Archive differs from rebuild: {file.name}")
        tarball = out / next(rebuilt.glob("*.tgz")).name
        wheel = out / next(rebuilt.glob("*.whl")).name
        expected = run(binary, "consumer", "--list")
        if b"24 scenario(s)" not in expected.splitlines()[0]:
            raise SystemExit("Unexpected suite size for this release")

        def check(command):
            if command.read_bytes() != binary.read_bytes() or run(command, "consumer", "--list") != expected:
                raise SystemExit(f"Unexpected installed checker: {command}")
            print(f"{command.relative_to(root)} verified")

        run("npm", "install", "--global", "--prefix", root / "npm", tarball)
        check(root / "npm/bin/radis-check")
        if run("npx", "--yes", "--package", tarball, "radis-check", "consumer", "--list") != expected:
            raise SystemExit("Unexpected npm exec result")
        run(sys.executable, "-m", "venv", "py")
        run(root / "py/bin/python", "-m", "pip", "install", "--no-deps", wheel)
        check(root / "py/bin/radis-check")
        # Bootstrap from the Python installation's bundled pip without a network fetch.
        run(sys.executable, "-m", "venv", "pipx/shared")
        run("pipx", "install", wheel)
        check(bin_dir / "radis-check")
        print("Rebuild, npm, npx, pip and pipx passed")


if __name__ == "__main__":
    main()
