# Publishing the Linux checker

The npm package and Python wheel distribute the same native executable.
They do not build Rust, download code at install time, expose language
bindings or install the edge server. Install one distribution per command
path to avoid shadowing another copy of `radis-check`.

## Build and test

Use the trusted, reviewed checker from the Linux x86-64 release build and
its matching dependency notices. Check the source commit, lockfile,
provenance and license coverage before distribution. The build tool runs
the supplied executable to verify its version. Use Python 3.11 or later
with venv support, GNU readelf, npm and pipx. From the repository root,
set `binary` and `notices` to the release files, then use an empty directory.

```bash
out="$(mktemp -d)"
args=(--binary "$binary" --notices "$notices" --out "$out")
python3 packaging/build.py "${args[@]}"
python3 packaging/test.py "${args[@]}"
twine check --strict "$out"/*.whl
auditwheel show "$out"/*.whl
```

The build tool rejects unexpected shared libraries, newer glibc requirements
and mismatched CLI versions. Verify the reported wheel platform with
[auditwheel](https://github.com/pypa/auditwheel) and test on the target
machines. The script checks cannot prove compatibility with every host.
The test rebuilds both archives, compares their bytes, installs them into
temporary paths with network access disabled in npm and pip, and compares
the installed executable and the 24-scenario listing. It never publishes.

## After upload

Install the targeted version from the public registry in a clean environment
and compare the binary SHA-256 with the published release manifest. Check
the first line of `radis-check consumer --list`. This lists the suite.
The [behavior test](https://openradis.org/operate.html#challenge) additionally
requires a configured test cache. The wheel places the ELF executable in
the [wheel scripts directory](https://packaging.python.org/en/latest/specifications/binary-distribution-format/)
and uses a [manylinux tag](https://peps.python.org/pep-0600/) for glibc 2.34.
The npm package links the packaged ELF directly into the user's command path.
