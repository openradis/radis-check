# radis-check

**Does this consumer pass the RADIS behavioral suite?**

`radis-check` is the project-authored black-box behavioral conformance runner for the
[RADIS delivery profile](https://github.com/openradis/radis-spec)'s
**consumer** (cache) side. Configure a cache you control — a self-hosted
edge, or a CDN, Varnish or proxy deployment, in any language — to use the
checker's own origin and to route its synthetic test authorities there, and
it reports PASS, FAIL or INCOMPLETE for RADIS Consumer Behavioral Suite 0.1: 24 executable scenarios covering the rules a static
emission/parsing vector cannot express, because they're statements about a
stored response *over time*. That is one half of the named RADIS Consumer
Profile 0.1 — see "A `PASS` only means what it says" below for the other
half this runner cannot evaluate by itself.

```console
$ export RADIS_CHECK_INVALIDATE_TOKEN='demo-secret'
$ cargo run -p radis-check -- consumer http://127.0.0.1:8080
…
✓ miss → store → hit
✓ Cache-Control max-age is honored, and expiry refetches
✓ CDN-Cache-Control governs alone (Cache-Control ignored when valid)
✓ no-store + CDN-Cache-Control: shared cache stores (RFC 9213 example)
✓ unparseable CDN-Cache-Control falls back to Cache-Control
✓ piggybacked invalidation honors method semantics and every repeated field line
✓ out-of-band invalidation authenticates before parsing and fences before 204
✓ malformed Cache-Groups → fail closed (response not stored)
✓ strict invalidation: an invalidated entry is never served
✓ ordinary expiry + origin error → stale-if-error serves the stored copy
✓ stale-while-revalidate serves stale immediately and refreshes exactly once
✓ coherence fence: a fill that began before an invalidation never becomes fresh
✓ 100 concurrent cold requests produce one origin fetch
✓ Cache-Status is present and truthful (hit only when the origin was not asked)
✓ RFC 8941 validity governs targeted fields, including combining, last-wins and fallback for newer types
✓ all 32 groups of 32 octets are independently effective through real headers
✓ an invalidation arriving for one authority must not extinguish another's entries
✓ two Cache-Groups field lines are combined, and both members are indexed
✓ an out-of-band invalidation naming one origin must not touch another origin's identically-named group
✓ an out-of-band invalidation with no RADIS-Invalidation-Origin field is a 400 with no fallback and no effect
✓ a RADIS-Invalidation-Origin value that is not a serializable URI origin is a 400 with no effect
✓ two RADIS-Invalidation-Origin field lines are a 400, never combined, never the first or last taken
✓ two Cache-Group-Invalidation field lines on a §5 out-of-band request are combined, and both groups are invalidated
✓ RADIS-Invalidation-Origin is compared after normalization, and a differing scheme or port is a genuinely different origin

RADIS Consumer Behavioral Suite 0.1: PASS (24/24)
RADIS Consumer Profile 0.1: NOT EVALUATED
  the separately required parsing-groups.json suite was not run by radis-check
```

(Real output, captured on 2 October 2026 from a release build of this
checker against a release build of the reference edge, both at the same
private source revision, on loopback. Re-run it yourself with
`RADIS_EDGE_BIN=<path> cargo test --test self_test
the_reference_edge_passes_the_behavioral_suite -- --nocapture`.)

## Install

Install [radis-check 0.1.0](https://crates.io/crates/radis-check/0.1.0)
from crates.io. The checker embeds the scenarios and can list them offline.

```sh
cargo install --locked radis-check --version 0.1.0
radis-check consumer --list
```

For prebuilt Linux x86-64 packages, see the [installation guide](https://openradis.org/install.html).
The OpenRADIS archive signing key has fingerprint
`B51F EE2A F42A 521F 4D83 F2AA A10C 2D75 47AD 8761`.
Compare the fingerprint before trusting the APT source. The [release files](https://github.com/openradis/radis-check/releases/tag/v0.1.0)
include signed checksums for the standalone checker package, npm tarball and Python wheel.

Only run scenarios against a test cache you control. The scenarios can invalidate
cached responses.

A failure fails on its first unmet assertion, and the runner reports which
step, what it asserted, and what was actually on the wire — no "close
enough," and a required scenario that couldn't even run (missing
`--invalidate-token`, for example) is `INCOMPLETE`, not a pass.

## Point it at any cache, in any language

`radis-check` starts its own programmable HTTP origin, tells you the
address, and waits until it has *proof* — a real request that travelled
client → your cache → its origin — before running anything:

```console
# terminal 1
$ export RADIS_CHECK_INVALIDATE_TOKEN='demo-secret'
$ cargo run -p radis-check -- consumer http://127.0.0.1:8080 \
    --origin-listen 127.0.0.1:9977

# terminal 2 — address and command line are printed by terminal 1
$ your-cache --listen 127.0.0.1:8080 --origin 127.0.0.1:9977
```

`RADIS_CHECK_INVALIDATE_TOKEN` avoids putting the invalidation credential in
shell history or the process command line; `--invalidate-token TOKEN`
remains available for disposable test credentials. The value is redacted
from every human and JSON report, in every mode, including error paths.

This binary's declared invalidation-authentication adapter is a **static
HTTP Bearer token**. That is a runner capability, not a delivery-profile
restriction: the profile also permits mutual TLS, signed requests, and
other HTTP authentication mechanisms. A consumer that accepts only one of
those alternatives needs a checker adapter capable of driving it; this
binary reports the required scenarios as incomplete rather than treating an
adapter mismatch as a conformance failure. The startup banner and JSON
`runner_capabilities.invalidation_authentication_adapter` make the boundary
machine-visible.

`consumer` is the primary subcommand — the profile is implementable by any
consumer, and this runner never assumes a vendor. `edge` is kept as a
tested, documented `visible_alias` for scripts and CI jobs written against
this subcommand's earlier name; both spellings run the identical code path.

Useful flags: `--list` (what would run, with spec citations), `--filter
<substring>` (one scenario or one family), `--json` (machine-readable
results on stdout, human output on stderr), `--scenarios <dir>` (edit a
scenario and re-run without rebuilding), `--consumer-identity <text>` (or
`RADIS_CHECK_CONSUMER_IDENTITY`: which consumer build and configuration
you tested, as you state it — recorded, never verified; see
[Checker identity](#checker-identity-traceability-not-authentication)).
Full flag reference:
`radis-check consumer --help` (or `radis-check edge --help`, identical).

Nothing about the consumer under test is assumed beyond "it proxies HTTP to
the origin it was given, preserving the request authority (including the
synthetic test authorities), and accepts a Bearer credential for the
out-of-band scenarios." The only thing the runner reads from the consumer
is its response; the only thing it reads from the origin is a request
counter it owns itself, which is how "was this served from the store?" gets
answered by *proof* instead of by trusting a `Cache-Status` header the
consumer wrote about itself.

## Machine-readable results

Body equality and burst `same_body` assertions compare the received bytes,
including non-UTF-8 content. Text expectations use their UTF-8 bytes;
`body_matches` requires valid UTF-8 rather than silently replacing invalid
sequences. Reports describe non-UTF-8 bodies without reproducing their
contents, so encoding them cannot bypass credential redaction.

`Cache-Status` hit assertions interpret structured Boolean parameters:
`;hit` and `;hit=?1` both claim a hit; a cache name or quoted detail does
not. The checker imports no RADIS codec. It uses the public `sfv` reader
for these diagnostics and reports unsupported syntax as an incomplete
scenario, preserving the profile's distinction between mandatory
truthfulness and recommended full diagnostic grammar. Definite body,
status and origin-counter failures remain failures. See the behavioral
[expectation vocabulary](https://github.com/openradis/radis-spec/tree/main/conformance/behavior#structured-hit-assertions).

`--json` writes exactly one JSON document to stdout (progress goes to
stderr, so a redirect is safe). Its shape is pinned by
[`report.schema.json`](report.schema.json) next to this file:

| Field | What it is |
| --- | --- |
| `artifact`, `consumer_profile` | The named artifact this runner can verdict (`RADIS Consumer Behavioral Suite 0.1`) and the named full profile it cannot (`RADIS Consumer Profile 0.1`). |
| `artifact_set.identifier` | Spec §8.5 digest of the artifact bytes embedded in this binary, computed at build time. It equals the published identity only for unmodified artifacts; a locally modified build reports its own digest and can never be a canonical run. A filtered or `--scenarios` run still reports the embedded identity without claiming complete coverage. |
| `runner` | Runner name and version. |
| `checker_identity` | Which checker build wrote the report: `attestation` (always `self-attested, unsigned`), `source` {`kind`, `commit`, `dirty`, `detail`}, `build` {`package`, `rustc`, `target`, `profile`, `features`, `cargo_lock_sha256`} and `executable_sha256`. Identification, not authentication; see [Checker identity](#checker-identity-traceability-not-authentication). |
| `consumer_identity` | The consumer build and configuration as given to `--consumer-identity`, recorded as supplied and not verified; `null` when not given. |
| `runner_capabilities.invalidation_authentication_adapter` | Which §5.4 mechanism this build can drive — a static HTTP Bearer token. A consumer that accepts only another mechanism is reported incomplete, not failing. |
| `runner_requirements` | Origin scopes and capabilities required by the selected scenarios; configuration requirements, without credentials. |
| `edge`, `origin` | The consumer under test, and the address the programmable origin listened on. Credentials are redacted. |
| `scenarios[]` | Per scenario: `id` (the machine key), `name`, `required`, `spec`, `duration_ms`, `outcome` (`pass`/`fail`/`skip`), plus `failure` {`step_index`, `step`, `message`, `expected[]`, `observed[]`} on a failure or `skipped_because` on a skip. |
| `summary.verdict` / `summary.exit_code` | `PASS`/`FAIL`/`INCOMPLETE` and `0`/`1`/`2`, **for the scenarios that ran**. |
| `summary.total`, `passed`, `failed`, `skipped`, `required_*` | Counts, same scope. |
| `summary.canonical_behavioral_run` | True only when the embedded canonical suite ran unfiltered, with no `--scenarios` override, and the embedded artifacts are the published set. |
| `summary.canonical_scenarios_ran` / `_total` | Coverage of that canonical suite. |
| `summary.behavioral_suite_pass` | `canonical_behavioral_run` **and** verdict `PASS`. |
| `summary.consumer_profile_evaluated` / `_pass` | Always `false`: the `parsing-groups.json` half is outside this black-box runner (spec §8.4, §8.5). |

**The safe CI gate is `summary.behavioral_suite_pass == true`.** Do not gate
on `summary.verdict` or the exit code alone: both describe only the
scenarios that actually ran, so a `--filter` or `--scenarios` run of a
single passing scenario is verdict `PASS` with exit code `0` — while
`behavioral_suite_pass` stays `false`, because the complete canonical suite
did not run. `verdict` answers "did what ran, pass?"; `behavioral_suite_pass`
answers "did the whole suite run, and pass?", which is the only one of the
two that is a conformance claim.

```sh
radis-check consumer "$EDGE_URL" --origin-listen 127.0.0.1:9977 --json > report.json
jq -e '.summary.behavioral_suite_pass == true' report.json > /dev/null \
  || { jq -r '.scenarios[] | select(.outcome != "pass") | "\(.outcome): \(.id) — \(.failure.message // .skipped_because)"' report.json; exit 1; }
```

`consumer_profile_pass` is `false` in every report this runner can ever
write; a full profile claim is a composite evidence document (spec §8.5),
not a checker output.

## Checker identity: traceability, not authentication

A report records four separate identities. None of them stands in for
another:

| Identity | What it pins | Report field |
| --- | --- | --- |
| Checker source and build inputs | The checker's logic, dependencies, features and toolchain | `checker_identity.source`, `checker_identity.build` |
| Conformance artifacts | The exact requirements and test-data snapshot embedded in the checker | `artifact_set.identifier` |
| Checker executable | The bytes of the binary that actually ran | `checker_identity.executable_sha256` |
| Consumer under test | The implementation build and settings being tested | `consumer_identity` |

The artifact digest is not a checker identity: checkers with different
logic can embed the same artifacts.

How each field is established:

- `source.kind` is `git-checkout` when the checker was built in a Git working
  tree that tracks this crate. `commit` is that tree's `HEAD`. `dirty` is
  `true` when `git status` reported any modified, deleted or untracked file in
  the crate's directory, the lockfile or the workspace manifest at build time,
  so a locally modified or custom build stays distinguishable from a clean
  one.
- `source.kind` is `cargo-package` when the checker was built from a packaged
  crate. `commit` and `dirty` are what `cargo package` recorded in
  `.cargo_vcs_info.json`, and `detail` says so: the build does not verify
  them.
- Otherwise `source.kind` is `unknown`, and `commit` and `dirty` are `null`.
  A source archive without `.git` reports exactly this, never a fabricated
  clean Git identity; `detail` says why.
- `build.rustc` is the first line of `rustc -vV`. `build.target` and
  `build.profile` are Cargo's `TARGET` and `PROFILE`. `build.features` lists
  the enabled features; radis-check defines none. `build.cargo_lock_sha256`
  is the SHA-256 of the first `Cargo.lock` found at build time in the crate's
  directory or above it (this repository's own lockfile in a checkout), or
`null`.
- `executable_sha256` is the SHA-256 of the file the operating system names
  as the running executable, read when the report is written, or `null` if
  it cannot be read.
- `consumer_identity` is the text given to `--consumer-identity` (or
  `RADIS_CHECK_CONSUMER_IDENTITY`), for example
  `radis-edge 0.1.0 at commit <commit>, default flags`. It is recorded as
  supplied, with the invalidation credential redacted like every other output
  string, and never verified. Without it the field is `null`.

The human report ends with the same facts, in four lines after the verdict.

**These fields are self-reported and unsigned.**
`checker_identity.attestation` is always `self-attested, unsigned`, and
anyone who builds or edits a checker can make it write any value here. The
fields support traceability: a reader can tell which build wrote a report and
whether it was clean, and can compare `executable_sha256` with a hash recorded
for a release build. They do not authenticate a binary as an official
project build, do not prove that its results are trustworthy, and are not a
certification. This runner adds no signing.

For release traceability, keep all of them together: the source identity;
the lockfile hash, features and toolchain; the executable hash; the
artifact-set identifier; the consumer identity; and the report's scope
(`summary.canonical_behavioral_run`, `summary.canonical_scenarios_ran` /
`_total` and `summary.consumer_profile_evaluated`).

A composite report (spec §8.5,
[`composite-report.schema.json`](https://github.com/openradis/radis-spec/blob/main/conformance/schema/composite-report.schema.json))
copies `behavioral.runner` from `runner`, `behavioral.verdict` from
`summary.verdict`, `behavioral.passed` and `behavioral.required` from
`summary.required_passed` and `summary.required_total`, and
`artifact_set.identifier` from this report's `artifact_set.identifier`. Copy
them only from a report whose `summary.canonical_behavioral_run` is `true`:
only then is `required_total` the artifact set's full denominator. The
identity fields stay in this report, which `behavioral.report_ref` can point
to.

## Zero RADIS crates, on purpose

This crate depends on no `radis-*` crate — not `radis-core`, not
`radis-http`, nothing. Every RFC 9111 / RFC 9213 / RFC 9875 / RFC 9211
header this tool emits or asserts on is built or matched without the
reference implementation's codec: from literal bytes, or, for `Cache-Status`
hit parameters, with the public `sfv` parser.

That independence is load-bearing, not incidental: a conformance runner
that shared its header codec with the implementation under test could not
catch a bug they both share. If `radis-http`'s emitter and `radis-check`'s
assertions both misread the same RFC clause the same way, a shared codec
would make that bug invisible forever. `#![forbid(unsafe_code)]` on both
binary and library targets, plus this dependency shape, is what lets this
tool's PASS mean something to a cache written in Go, C++, Lua, or Varnish
VCL — checked by the same scenarios as the reference edge, though the same
project wrote both, so a shared misreading remains possible.

## Scenario provenance

The scenario files under [`conformance-behavior/`](conformance-behavior/)
are a **vendored, byte-identical copy** of `conformance/behavior/` from
[`openradis/radis-spec`](https://github.com/openradis/radis-spec), which is
their canonical home. They're vendored — not fetched at build time, not a
git submodule — so `cargo build -p radis-check` works from a bare checkout
of this repository alone. See [`PROVENANCE.md`](PROVENANCE.md) for how to
refresh the copy when a scenario changes upstream.

`build.rs` embeds every `conformance-behavior/bhv-*.json` file into the
binary at compile time (`scenario::EMBEDDED`), so the scenarios ship with
the binary — `cargo install radis-check` needs nothing else on disk. Pass
`--scenarios <dir>` to read from a directory instead, for iterating on a
new scenario without rebuilding.

## Anti-vacuity: a suite has to have teeth

A behavioral assertion that would also pass against something that isn't a
cache proves nothing, and that failure mode is invisible from a green run
against a real one. This crate's own test suite checks for it directly:
`a_consumer_that_never_caches_fails_every_scenario`
(`tests/self_test.rs`) points the runner at a bare pass-through — the
runner's own origin, standing in for "a cache that caches nothing" — and
asserts that **every single scenario fails**. A scenario that survives that
has not earned its ✓, and this regression is what keeps that promise true
as the suite grows. A stricter control,
`an_honest_non_caching_proxy_fails_every_scenario`, puts an honest
pass-through in front of the origin instead: it emits a truthful
`Cache-Status` and validates the out-of-band endpoint's fields, but stores
nothing. Since the October 2 amendment, every canonical scenario fails
against that control: `bhv-08` also requires a valid route to be cached and
reused. The regression rejects any surviving scenario. The same discipline shows up in the scenario format
itself: every assertion about "was this served from the store" is counted
at the origin (`origin_delta`), never inferred from a header the consumer
wrote about its own behavior — see `conformance-behavior/README.md`,
"The operating model, and why it is inverted."

## A `PASS` only means what it says

`radis-check` never prints `RADIS Consumer Profile 0.1: PASS`. The named
profile requires two independent phases against the same implementation
build: this behavioral suite, and the separate static `parsing-groups.json`
suite run through the implementation's own parser. `radis-check` is a
black-box HTTP client — it cannot invoke an arbitrary consumer's internal
parser — so it can only ever attest to the behavioral half. A complete,
canonical run instead prints two adjacent lines:

```console
RADIS Consumer Behavioral Suite 0.1: PASS (24/24)
RADIS Consumer Profile 0.1: NOT EVALUATED
  the separately required parsing-groups.json suite was not run by radis-check
```

The full claim also requires every applicable normative obligation, including
emission requirements when the consumer emits profile fields. Required suites
are not exhaustive HTTP validation. The runner imports no RADIS codec, but
shared authorship can still produce a shared interpretation error.

These adjacent lines ensure neither a human nor a log scraper can mistake the behavioral verdict for
the named profile. A `--filter`ed run, or a run pointed at a `--scenarios
<dir>` that isn't the full canonical directory, is still useful — but it is
not even a complete behavioral verdict, and it prints neither line above.
Instead it prints:

```console
PARTIAL RUN — NOT a conformance verdict (3/24 canonical scenarios ran)
  this run used --filter, --scenarios or locally modified artifacts; re-run the full, unmodified canonical suite for a RADIS Consumer Behavioral Suite 0.1 verdict
  (of the scenarios that did run: PASS 3/3 required)
```

The `--json` output carries the same distinctions as data, not just prose:
`summary.canonical_behavioral_run` and `summary.behavioral_suite_pass`
describe only the behavioral half; `summary.consumer_profile_evaluated` and
`summary.consumer_profile_pass` are unconditionally `false` in every mode —
there is no run that can flip them, because this binary alone cannot make
that claim truthfully.

## The invalidation token is never echoed

`--invalidate-token` carries a real credential for the consumer's
out-of-band invalidation endpoint. `radis-check` never writes it to stdout,
stderr, or JSON output, in any mode — including error paths, `--json`, and
the suggested reference-edge command line it prints (which shows
`--auth-token "$YOUR_INVALIDATE_TOKEN"` as a placeholder, not the value you passed).
`tests/token_redaction.rs` runs the real compiled binary against a URL that
refuses connections immediately and asserts the token string appears on
neither output stream, in both human and `--json` modes, while confirming
the run still produced real output — so this isn't silently passing because
the banner was skipped.

## The self-test, and why it can't fully run everywhere

`tests/self_test.rs` is this project's own conformance gate: it puts a real
`radis-edge` binary in front of `radis-check`'s origin and runs the whole
behavioral suite against it. The integration CI runs it on every commit; in
this repository's CI it runs only once the edge-conformance job below is
enabled — the reference consumer has to pass its own conformance suite, or
the suite is just documentation.

That test needs a `radis-edge` binary, which this standalone repository has
no way to build (there's no `radis` workspace here to `cargo build -p
radis-edge` against). Without one it **fails** rather than passing having
tested nothing (a skip printed to stderr would be captured by the test
harness and hidden), and it never falls back to a previously built binary.
Point at a binary, or opt out visibly:

```console
$ RADIS_EDGE_BIN=/path/to/radis-edge cargo test --locked
$ RADIS_CHECK_SKIP_EDGE_SELF_TEST=1 cargo test --locked   # explicit, visible opt-out
```

To run it for real, build or obtain a `radis-edge` binary (from the
[`radis-edge`](https://github.com/openradis/radis-edge) repository) and
point at it:

```console
$ RADIS_EDGE_BIN=/path/to/radis-edge cargo test -p radis-check --test self_test -- --nocapture
```

Every other test — the unit suite under `src/`, and the rest of
`tests/self_test.rs` (the anti-vacuity check above, the "absent consumer
reports rather than hangs" check, and the "scenarios needing a token are
skipped without one" check) — needs no `radis-edge` binary at all and
always runs for real, in this repo's own CI.

## CI

- `cargo fmt --all --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test` with `RADIS_CHECK_SKIP_EDGE_SELF_TEST=1` — the real-edge
  self-test is the one visible opt-out; everything else runs and must pass.
- `edge-conformance` — checks out
  [`openradis/radis-edge`](https://github.com/openradis/radis-edge),
  builds it, and re-runs `tests/self_test.rs` with `RADIS_EDGE_BIN` pointed
  at that build, so the full behavioral verdict runs in this repository's
  own CI too. It is skipped until the repository variable
  `RADIS_EDGE_PUBLIC=true` is set, after `radis-edge` is public with its
  final lockfile.

## The RADIS ecosystem

| Repo | Answers |
| --- | --- |
| [`radis-spec`](https://github.com/openradis/radis-spec) | What is RADIS? |
| **`radis-check`** (this repo) | Does this consumer obey RADIS? |
| [`radis`](https://github.com/openradis/radis) | How does a Rust application produce RADIS intent? |
| [`radis-edge`](https://github.com/openradis/radis-edge) | How do I operate a sovereign RADIS consumer? |
| [`radis-sync`](https://github.com/openradis/radis-sync) | How do I propagate intent across many sovereign edges? |

## License

MIT OR Apache-2.0, at your option. See [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE`](LICENSE-APACHE).

---

Issues and pull requests are welcome here; this public repository is
canonical (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).


For `bhv-07`, also route content for `Host: forbidden.bhv-07.example` to the
scripted origin, while denying that URI origin to the invalidation credential.
The startup banner lists this negative authorization precondition separately
from the suggested allowlist. Merely denying every invalidation cannot pass:
the same scenario requires a successful authorized invalidation and refetch.

The current behavioral baseline has 22 required scenarios. Two additional
scenarios check optional stale-if-error and stale-while-revalidate capabilities;
all 24 are reported. Use `--require-optional` to make their failure or absence
fail the process when testing an implementation that claims this support.
The CLI `summary.exit_code` includes optional enforcement; its baseline verdict
can remain PASS when a requested optional capability fails. The JSON
`optional_checks` result is separate from the baseline verdict;
`optional_checks_enforced` records this CLI policy. A baseline PASS alone does
not establish either stale-serving capability. Never-expire caching cannot pass
the stale-if-error check: it must observe the programmed origin error as well
as return the retained body.

Authorize http://allowed.bhv-07.example for bhv-07; its port 9090, HTTPS origin and .attacker.example suffix must remain unauthorized.


For `bhv-19`, keep `http://b.bhv-19.example` unauthorized for the test
credential. The runner prints this denied-origin precondition separately:
its invalidation must return `403` without changing either cached origin,
then an allowed invalidation of A must succeed. Do not authorize every
origin merely because a scenario names it.

### Consumer URL and embedding validation

The consumer URL must be an absolute `http://` origin, optionally ending in one
slash. Non-root paths, queries, fragments and userinfo are rejected before setup.
The runner addresses root-relative scenario and well-known paths; it does not
support mounting the consumer under a URL prefix. `Runner::new` now returns
`Result<Runner, String>` and enforces the same check for library callers; handle
that setup error before attempting readiness or scenarios. This pre-release API
correction does not change any canonical scenario or artifact identity.
