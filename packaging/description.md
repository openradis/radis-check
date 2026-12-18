# radis-check

Run the OpenRADIS behavioral tests against an HTTP cache that you control.
The checker starts its own origin and checks the responses that pass through
your cache. It ships as a native Rust command for **Linux x86-64 with glibc
2.34 or newer and libgcc_s**. The package installs the executable directly.
It contains no JavaScript or Python API, installation hooks or runtime downloader.

List the embedded tests without starting a server.

```sh
radis-check --version
radis-check consumer --list
```

[Configure a local cache for the suite](https://openradis.org/operate.html#challenge)
and use the installed command in place of `./target/release/radis-check`.
Use a disposable test instance. The scenarios can invalidate cache entries.
A pass covers the required behavioral scenarios. Evaluating the full
Consumer Profile also requires separate parser and implementation evidence.

[Source and usage](https://github.com/openradis/radis-check) ·
[Report a security issue](https://github.com/openradis/radis-check/security/policy)

Version {version} · executable SHA-256 `{sha256}`

The digest identifies the executable in these packages. Verify the source
of the digest independently before trusting a download.
