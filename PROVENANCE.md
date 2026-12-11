# Conformance artifact provenance

The normative source is [radis-spec](https://github.com/openradis/radis-spec).
This repository vendors the following artifacts so the checker can execute
them without downloading scenarios at runtime:

| Canonical path in radis-spec | Path in this repository |
| --- | --- |
| `conformance/behavior/` | `conformance-behavior/` |
| `conformance/parsing-groups.json` | `conformance-parsing-groups.json` |

Use the specification revision corresponding to the artifact set being checked.
Compare the copies directly:

```sh
diff -ru --exclude=README.md /path/to/radis-spec/conformance/behavior conformance-behavior
cmp /path/to/radis-spec/conformance/parsing-groups.json conformance-parsing-groups.json
```

The behavioral README uses standalone-repository links; compare scenario and
schema bytes separately from that explanatory document when reviewing a refresh.
Copy an intended canonical artifact change, review the diff, and rebuild the
checker. `build.rs` computes the section 8.5 digest from the parsing fixture and
behavioral scenario bytes it embeds. A changed artifact set must receive its new
identity; do not carry an earlier result forward as evidence for the new set.

Run `cargo build --locked` and `cargo test --locked -- --nocapture`, with
`RADIS_EDGE_BIN` naming a built reference edge for the real-edge self-test.
Record the checker identity, consumer identity and effective configuration with
the resulting report. The [README](README.md) explains profile evaluation,
partial/custom runs and build identity. A suite pass is scoped evidence, not
exhaustive proof of the specification or verification of an unrelated build.
