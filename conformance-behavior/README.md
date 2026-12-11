# Behavioral conformance

This directory is the **consumer-side** half of RADIS conformance. The
vector files one level up (`../emission-*.json`, `../parsing-groups.json`)
pin wire-level emission and parsing — given a policy, which header bytes come
out; given a header, which group list goes in. They are static, single-shot
computations, and they cannot express the profile's sharpest consumer rules,
which are all statements about *a stored response over time*:

- deriving the entire caching policy from `CDN-Cache-Control` alone
  (spec §3.2.1 rule 2),
- refusing to store a response whose `Cache-Groups` will not parse
  (spec §3.3.1 rule 5),
- never serving an invalidated entry until it has been revalidated,
  including a fetch already in flight when the invalidation landed
  (spec §3.3.6 rules 1–2, 6–7),
- and honoring an out-of-band invalidation, authenticated and scoped to the
  URI origin it names rather than to how the request happened to be routed
  (spec §5, §7.2).

The files here are those rules, written as executable scenarios: **one JSON
file per scenario**, in a small declarative step language a runner
interprets. `tools/radis-check` is the reference runner; it is *a* runner,
not the definition. Everything a second runner needs is in this README, the
schema next to it, and the scenario files themselves.

**What is authoritative** (spec §8.3.1): `spec/delivery-profile.md`'s prose
defines the observable semantics. These scenarios, this README, the schema,
and every runner exist to *test* conformance to that prose — none of them
defines it. If a scenario asserts something the spec does not require, the
scenario is wrong; if the reference runner behaves differently from what
the spec requires, the runner is wrong. Fix the artifact, not the
implementation.

```
radis-check ──drives requests──▶  your cache  ──forwards──▶  radis-check's
    ▲                             (any language)              own origin
    └──────────── counts every request the cache made ─────────────┘
```

## What PASS means

A consumer passes the **RADIS Consumer Behavioral Suite 0.1** when every
scenario marked `required: true` passes, unmodified and in one run against
one running instance. There is no partial credit and no "close enough": a
scenario fails on its first unmet assertion and the runner reports which
step, what it asserted, and the parsed response evidence observed instead.

A required scenario that could not be *evaluated* — because the runner was
not given the invalidation-authentication capability, or cannot interpret
the consumer's diagnostic syntax, for example — is not a pass either.
The runner reports `INCOMPLETE` and exits non-zero.

The broader named claim **RADIS Consumer Profile 0.1** is defined
normatively in spec §8.4 and is larger than this directory: it also requires
`../parsing-groups.json` in full against the same implementation build and
configuration. A black-box HTTP runner has no portable way to call an
arbitrary cache's internal parser, so `radis-check` reports the behavioral
suite it actually ran and explicitly marks the full profile `NOT EVALUATED`.
An implementation-specific parser adapter must supply the other half.

A filtered run (`--filter`), custom scenario directory (`--scenarios`), or
run in which a required scenario was skipped cannot claim even the complete
behavioral suite. Tooling labels it partial rather than relying on a small
disclaimer below a green PASS.

Scenarios in `../behavior-staging/` are **not** part of the required set
and contribute nothing to a claim.

| Verdict | Meaning | Exit code |
| --- | --- | --- |
| `PASS` | every required scenario passed | 0 |
| `FAIL` | at least one scenario failed | 1 |
| `INCOMPLETE` | a required scenario was skipped, or the run could not start | 2 |

## Running it

`radis-check` starts its own origin, prints the address, and waits for your
cache to start proxying to it. Nothing runs until a request has provably
travelled client → cache → origin.

```sh
# terminal 1
cargo run -p radis-check -- consumer http://127.0.0.1:8080 \
    --origin-listen 127.0.0.1:9977 \
    --invalidate-token demo-secret

# terminal 2 — the address and command line are printed by terminal 1
cargo run -p radis-edge -- --listen 127.0.0.1:8080 \
    --origin 127.0.0.1:9977 --auth-token demo-secret \
    --invalidate-origin http://127.0.0.1:8080
```

`--invalidate-origin` authorizes the token to invalidate the named origin
(spec §5.2.2) and is required whenever `--auth-token` is set. Every
scenario here that invalidates without a `host` override addresses the
edge directly, so its own address is what to name — see the `invalidate`
step docs below for scenarios that need more than this one origin
authorized.

The scenario capability is deliberately scheme-neutral:
`"invalidation-authentication"` means the runner can send valid, invalid,
and absent credentials to the §5 endpoint. The profile permits Bearer,
mutual TLS, signed requests, and other HTTP authentication. The current
`radis-check` binary declares a narrower adapter — a static HTTP Bearer
token supplied through `--invalidate-token` or
`RADIS_CHECK_INVALIDATE_TOKEN`. A consumer that accepts only another
conformant scheme has not failed; this runner cannot complete the required
suite against it until an appropriate adapter is used. The human startup
banner and JSON `runner_capabilities.invalidation_authentication_adapter`
record this boundary explicitly.

`consumer` is the subcommand's name because the thing on the other end does
not have to be `radis-edge`, or even call itself an "edge": Varnish, Envoy,
a hand-written proxy — anything implementing the delivery profile's
consumer side. `edge` still works as an alias, for anything already
scripted against it.

```
✓ miss → store → hit
✓ Cache-Control max-age is honored, and expiry refetches
✓ CDN-Cache-Control governs alone (Cache-Control ignored when valid)
✓ no-store + CDN-Cache-Control: shared cache stores (RFC 9213 example)
…
RADIS Consumer Behavioral Suite 0.1: PASS (<passed>/<required>)
RADIS Consumer Profile 0.1: NOT EVALUATED
  the separately required parsing-groups.json suite was not run by radis-check
```

Useful flags: `--list` (what would run, with spec citations), `--filter
<substring>` (one scenario or one family), `--json` (machine-readable
results on stdout, human output on stderr), `--scenarios <dir>` (edit a
scenario and re-run without rebuilding).

Against something that is not `radis-edge`, the URL changes and its §5
authentication must be compatible with the runner adapter just declared.
The runner otherwise assumes no vendor, no header vocabulary beyond the
RFCs, and no status endpoint: **the only thing it reads from the consumer is
the response**, and the only thing it reads from the origin is a request
counter it owns.

`cargo test -p radis-check --test self_test` runs the whole suite against a
freshly built `radis-edge` with no manual steps, and is the CI gate
(`conformance-behavioral`).

## Controlled-run prerequisites

Use a disposable, isolated consumer and route all test requests to this runner's
origin. Preserve the full query string in the cache key and do not let a CDN,
framework cache or other client reuse or modify these routes. Provision enough
cache capacity to retain the small fixture set without unrelated eviction.
Configure storage and the tested stale-serving capabilities explicitly: these
scenarios exercise a chosen policy and do not prove that every optional HTTP
cache behavior is implemented. Supply the documented invalidation adapter and
all scenario origin scopes. Keep origin and consumer clocks synchronized and
keep each request under one second end to end and avoid scheduling pauses; freshness assertions are not valid
under arbitrary delay. A failed precondition needs diagnosis, not an automatic
claim that the consumer violates the protocol.

The reference runner observes parsed header values and exact body bytes. It
normalizes header names and replaces non-UTF-8 bytes in its string view; reports
escape terminal controls. A report is not an exact raw HTTP capture.

## The operating model, and why it is inverted

A normal test suite owns the thing under test. This one owns the *origin*
instead, for one reason: **a cache's own account of its behavior cannot be
the evidence for that behavior.** `Cache-Status: …; hit` is a claim. An
origin request counter that did not move is proof.

The scenarios combine body observations, per-request origin deltas and
route totals with Cache-Status assertions. Asynchronous regions use bracketed
route totals because one request cannot own an overlapping request's delta.
These checks exercise selected claims; they do not establish that every cache
hit or diagnostic has been independently verified.

Three further properties fall out of owning the origin:

- **Status, header values and body content can be programmed.** Contradictory
  `Cache-Control`/`CDN-Cache-Control` pairs, deliberately malformed
  `Cache-Groups`, a `503` that arrives at exactly the right moment — none of
  these need a cooperative application. The HTTP library still controls framing,
  header serialization and generated fields; this is not arbitrary wire injection.
- **Races are deterministic.** The origin can hold a request *inside its
  handler, after counting it* (`origin-hold`). "The counter reached 1" then
  means "the fetch has provably begun and provably cannot have finished",
  which establishes the ordering needed by those invalidation tests. Origin
  gates avoid sleep-based ordering for held requests; freshness tests and
  deadline bounds still depend on clocks and scheduling.
- **Scenarios are repeatable against a warm cache.** The runner appends a
  unique `rc=<run>-<scenario>` query parameter to every request path, so
  a correctly query-keyed cache will not reuse a previous run's entry. The origin matches
  routes on the path only and ignores the query.

## Scenario file format

One file per scenario, named `<id>.json`. Validated by
[`schema.json`](schema.json) (JSON Schema draft 2020-12, self-contained — no
`$ref` outside the file, so any language can validate with one schema and one
scenario).

```jsonc
{
  // Stable, kebab-case, suite-prefixed, and equal to the file name.
  // Tooling reports failures against this, never against "name".
  "id": "bhv-01-miss-store-hit",
  "name": "miss → store → hit",

  // Does failure fail the baseline? bhv-10 and bhv-11 are optional capabilities.
  "required": true,

  // Citation into spec/delivery-profile.md and the RFCs it delegates to.
  "spec": "delivery-profile §3.1, §3.4; RFC 9111 §4",

  // What breaks in the real world if a consumer gets this wrong.
  "rationale": "…",

  // OPTIONAL. Capabilities a scenario needs. "invalidation-authentication"
  // is something the *runner* must have been given; a scenario needing it
  // is skipped (not failed) when unmet, and a skipped required scenario is
  // not a pass. "invalidation-secondary-origin" is different in kind — a
  // precondition on the *consumer's own configuration* that no runner flag
  // can supply or check, so it never causes a skip; see the `invalidate`
  // step docs below.
  "requires": ["invalidation-authentication"],

  "steps": [ /* executed in order; the first failure ends the scenario */ ]
}
```

## Step vocabulary

Every step is an object whose `step` field names the verb.

| Verb | Fields | What it does |
| --- | --- | --- |
| `origin-program` | `route`, `status` (200), `headers` {}, `body` "", `delay_ms` (0) | Installs or replaces what the origin answers for one route. Re-programming mid-scenario is how "the origin starts failing" is expressed. |
| `origin-hold` | `route` | Every later request to `route` is counted, then held inside the handler until released. The tool for making a race deterministic. |
| `origin-release` | `route` | Releases everything parked on that gate and lets later requests through. |
| `request` | `method` (GET), `path`, `headers` {}, `body`, `expect` | Sends one request through the consumer and asserts on the answer. The only verb that can assert `origin_delta`. |
| `request-begin` | `id`, `method` (GET), `path`, `headers` {}, `body` | Starts a request and leaves it in flight under `id`. |
| `request-await` | `id`, `expect`, `allow_transport_error` (false) | Waits for that request and asserts on its answer. When explicitly enabled, a bounded transport abort is allowed; this never waives later steps. |
| `await-response` | `method` (GET), `path`, `headers` {}, `expect`, `timeout_ms` (10000) | Repeats a request until it matches, or the timeout expires. For work the consumer does in the background. |
| `burst` | `method` (GET), `path`, `count`, `expect` | Releases `count` requests simultaneously and asserts on the aggregate. |
| `invalidate` | `groups` \| `header` \| `header_lines`, `origin` \| `origin_header` \| `origin_lines`, `token`, `expect` | `POST /.well-known/radis/invalidate` (spec §5) with the named credential. |
| `await-origin-hits` | `route`, `count`, `timeout_ms` (10000) | Waits until the origin has *seen* at least `count` requests for `route`. |
| `expect-origin-hits` | `route`, `count` | Asserts the origin has served exactly `count` requests for `route`, right now. |
| `sleep` | `ms`, `reason` | Waits out a real freshness lifetime. Capped at 5000 ms, and `reason` is required. |

### `origin-program`

`headers` is a name→value map; names are lowercase by convention. A value is
either a string — one field line — or an array of strings, each element
emitted as its own field line under that name, in order. This is how a
scenario programs a response carrying **repeated** header field lines (two
`Cache-Groups` lines, for example): `"cache-groups": ["\"a\"", "\"b\""]`
sends two separate `Cache-Groups` field lines, in that order, exactly as
RFC 9110 §5.3 permits and §3.3.1 parsing rule 8 requires a consumer to
combine before parsing. A plain string value behaves exactly as before —
this is additive, and every scenario written before this existed still
parses unchanged. `bhv-18` is the scenario that exercises it. This only
applies to `origin-program`; the request-side `headers` on `request`,
`request-begin` and `await-response` still take one value per field name.

The body supports two substitutions, applied at the moment the request is
counted:

| Token | Expands to |
| --- | --- |
| `${n}` | this route's 1-based request ordinal |
| `${serial}` | the origin-wide request ordinal |

`${n}` is what makes bodies self-describing: `"body": "resource-${n}"` means
a scenario can assert `"body": "resource-1"` for "the stored copy came back"
and `"resource-2"` for "this was refetched", with no captured variables and
no cross-step state.

The origin always sends a declared `Content-Length`.

### `invalidate`

Six fields describe the two request headers this endpoint reads (spec
§5.2), in three mutually-exclusive shapes each — one field line built for
you, one verbatim field line, or several verbatim field lines. Omitting all
three for a header means the request carries no such field at all, which is
itself part of the language: it is how a scenario tests a *missing* field
(`bhv-20`).

`Cache-Group-Invalidation` (repeatable, per RFC 9110 §5.3 — §3.3.1 rule 8
requires a consumer to combine every line before parsing):

- `groups` — a list of names the runner serializes as one RFC 9651 List of
  `sf-string` (`"a", "b"`, escaping `\` and `"`), sent as one field line.
- `header` — a verbatim field value, for the cases where the point is that
  it is malformed, sent as one field line.
- `header_lines` — an array of verbatim field values, each sent as its own
  field line, in order. This is how a scenario sends
  `Cache-Group-Invalidation` twice on the §5 request surface itself — the
  request-side counterpart to `origin-program`'s multi-line `headers`
  values. `bhv-06` and `bhv-18` prove rule 8 on a piggybacked *response*;
  `bhv-23` proves it on this endpoint's own *request*, a different parsing
  boundary in any implementation that does not share code between the two.
  `groups`, `header` and `header_lines` are mutually exclusive.

`RADIS-Invalidation-Origin` (spec §5.2.1 — an Item, and the deliberate
asymmetry: repeated lines are a `400`, never combined):

- `origin` — the origin to name, e.g. `"https://shop.example"`, serialized
  by the runner as one RFC 9651 `sf-string` Item, sent as one field line.
- `origin_header` — a verbatim field value, for the cases where the point
  is that it is malformed (not an `sf-string`, or not a serializable URI
  origin), sent as one field line.
- `origin_lines` — an array of verbatim field values, each sent as its own
  field line, in order. This is how a scenario proves a consumer rejects
  the request with `400` rather than combining, or picking the first or
  last, the way it would legally be allowed to for `Cache-Group-Invalidation`
  on the very same request (`bhv-22`).
- `origin`, `origin_header` and `origin_lines` are mutually exclusive.

All three of `origin`, `origin_header` and every element of `origin_lines`
expand one substitution: `${consumer_origin}` becomes the URI origin the
runner's own requests reach the consumer at (its base URL, unchanged — the
same value `request` steps address when they send no `host` override). Use
it whenever a scenario's `request` steps address the consumer directly with
no `host` override, so the origin an `invalidate` step names is the one
those stored responses actually belong to — see `bhv-07`, `bhv-09`,
`bhv-12`, `bhv-16`, `bhv-18` and `bhv-23`. A scenario that stores content
under a different, explicit authority (a `host` header on its `request`
steps, as `bhv-17` does) names that literal authority instead — see
`bhv-19` and `bhv-24`.

`token` is the historical selector name; it does not require token-based
authentication. It is `valid` (the credential the operator gave the runner),
`wrong` (a well-formed credential the consumer never issued), or `none` (no
`Authorization` header at all). Any scenario using `valid` must declare
`"requires": ["invalidation-authentication"]` — the endpoint has no
unauthenticated mode (spec §5.4), so there is nothing to fall back to. How a
runner satisfies that capability is outside the language-neutral scenario;
the reference runner's current Bearer adapter is documented above.

A scenario that needs the consumer under test to authorize invalidation of
an origin other than its own default address — because it names a second,
explicit authority the way `bhv-19` and `bhv-24` do — declares
`"requires": ["invalidation-secondary-origin"]`. This capability is
different in kind from `invalidation-authentication`: it names a
precondition on the *consumer's own configuration*, not on the runner, and
no runner flag supplies or verifies it. A scenario carrying it is never
skipped for lacking it — there is nothing for the runner to check — so a
consumer that has not been configured accordingly simply fails the
scenario (typically with `403`), which is the honest outcome rather than a
silent pass or an unexplained skip. Concretely, before running `bhv-19`
against a consumer other than the reference edge, authorize its credential
to invalidate `http://a.bhv-19.example` in addition to whatever its own
default address is. Keep `http://b.bhv-19.example` **unauthorized** for that
same credential: `bhv-19` first requires a `403` for B, then checks that both
cached copies survived, before accepting an invalidation of A. Before
running `bhv-24`, additionally authorize
`http://originnorm.bhv-24.example`, `http://originport.bhv-24.example:8080`
and `https://originscheme.bhv-24.example`. (On `radis-edge`, that is one
more `--invalidate-origin <origin>` per literal, alongside the one already
required for its own address — see `edge/radis-edge/README.md`.) The exact
literal origin(s) a scenario needs are always readable from its own
`invalidate` steps. A `valid`-credential step whose only expected status is
`403` is a denied-origin precondition; do not add that origin to the
credential's allowlist. A refusal with `wrong` or `none` credentials tests
authentication and does not establish this precondition. The reference
runner excludes denied origins from its generated allowlist and prints
them separately. This setup lets an external implementer distinguish an
expected authorization refusal from a misconfigured consumer.

### `sleep`

Only legitimate where the spec has a real time semantic — a freshness
lifetime elapsing (§3.1 rule 3), or a stale window opening (rules 6–7).
Everywhere else, use a gate: a sleep that stands in for "the consumer has
probably finished by now" is a race condition with a comment. The cap is 5
seconds and `reason` must name the semantic; scenarios keep TTLs at 1
second so the whole suite runs in under 15.

## Expectation vocabulary

`expect` blocks (on `request`, `request-await`, `await-response`):

| Field | Asserts |
| --- | --- |
| `status` | exact status code |
| `status_in` | status is one of these (used where the spec permits a choice, e.g. `401` *or* `403` per §5.3) |
| `status_class` | `"5xx"` and friends, where the spec requires a failure but not a specific one |
| `body` | exact body |
| `body_contains` / `body_not_contains` | substring present / absent |
| `body_matches` | body matches a pattern |
| `headers` | a list of per-field assertions (below) |
| `origin_delta` | exactly this many requests reached the origin while this request was outstanding |
| `origin_delta_max` | at most this many did |

Per-header assertions:

| Field | Asserts |
| --- | --- |
| `name` | field name, matched case-insensitively; repeated field lines are joined with `", "` (RFC 9110 §5.3) before matching |
| `present` | defaults to `true`; with `false`, no other matcher may be given |
| `contains` / `not_contains` | substring present / absent in the value |
| `matches` / `not_matches` | value does / does not match a pattern |
| `cache_status_hit` | `Cache-Status` only: `true` requires at least one cache member's boolean `hit` parameter to be true; `false` requires no such claim. Uses structured values, not text matching (below). |

`burst` takes `status` (every response), `same_body` (every client observed
the same representation), and the same two `origin_delta*` fields.

`origin_delta` is deliberately unavailable on `request-await` and
`await-response`: a request that overlaps other work cannot attribute origin
traffic to itself. Bracket the asynchronous region with
`await-origin-hits` / `expect-origin-hits` instead — that is what `bhv-11`
and `bhv-12` do.

### Structured hit assertions

Canonical stored-reuse checks use response bodies and origin counters, with
Cache-Status presence. They do not require the optional positive `hit`
parameter. Negative assertions still reject definite false hit claims.
The DSL retains `cache_status_hit: true` for custom diagnostic checks; such a
check is a stronger selection than the canonical profile scenarios.


`cache_status_hit` interprets a [Structured Fields List (RFC 8941)](https://www.rfc-editor.org/rfc/rfc8941.html#section-4.2.1)
and the [`hit` Boolean (RFC 9211 §2.1)](https://www.rfc-editor.org/rfc/rfc9211.html#section-2.1).
Each cache identifier is a String or Token; `;hit` and `;hit=?1` mean the
same thing, while `;hit=?0` does not claim a hit. A cache named `hit`, or
`detail="previous hit expired"`, does not satisfy a hit assertion.
Repeated field lines are combined before parsing. Repeated parameters
within one member use the last value, as RFC 8941 specifies; parameters
on different members are never merged, even when their cache names match.

These scenarios program no upstream `Cache-Status` and compare claims on
the controlled consumer path with the origin counter. They do not assume
one implementation's cache name. A hit claimed by any identified member
is evidence for `cache_status_hit: true`; it is not a substitute for the
separate origin-counter and response-body assertions.

The reference runner uses the public `sfv` parser, without importing a
RADIS codec. Malformed structured syntax, an unsupported member kind
(such as an inner list), an empty list, or a wrongly typed `hit` parameter
cannot establish absence of a hit. If such a form prevents evaluation,
the scenario is **SKIP**, the reason identifies the diagnostic, and the
run is **INCOMPLETE**. A definite hit in another recognized member still
disproves a no-hit assertion. Definite status, body, header-presence and
origin-counter failures take precedence over unsupported diagnostics.

This capability boundary preserves spec §3.4's distinction: presence and
truthfulness are MUSTs; full RFC diagnostic grammar remains a SHOULD.
The matcher does not validate every diagnostic parameter or certify all
of RFC 9211. Neither an unsupported field nor a filtered run can earn a
complete behavioral-suite or Consumer Profile claim.

### Pattern subset

Patterns are regular expressions, restricted to constructs every mainstream
engine agrees on, so a runner in another language needs no special engine:
literals, character classes (`[;, ]`, `[0-9]`), anchors (`^`, `$`),
alternation, grouping, and the `*` `+` `?` quantifiers. **No** backreferences,
lookaround, named groups, or `\b`. Illustrative patterns for custom scenarios are:

- `^resource-[12]$` — accepts either of two application-defined body versions.
  Canonical bhv-12 does not constrain the original in-flight response this way.
- `fwd=stale|ttl=-[0-9]|stale-if-error` — evidence of stale serving,
  deliberately permissive across the several RFC 9211 spellings a conformant
  cache may choose.

## The scenarios

| id | required | spec | what it pins |
| --- | --- | --- | --- |
| `bhv-01-miss-store-hit` | yes | §3.1, §3.4 | store on the first request, serve without touching the origin on the second |
| `bhv-02-max-age-expiry-refetch` | yes | §3.1 rule 3 | a freshness lifetime is a promise in both directions: reuse within it, stop after it |
| `bhv-03-cdn-cache-control-governs-alone` | yes | §3.2.1 rule 2 | the targeted field supplies the entire policy — checked with a longer *and* a shorter edge lifetime than `Cache-Control` offers, so merging fails one of them |
| `bhv-04-no-store-with-targeted-field-is-stored` | yes | §3.2.1 rule 2 | RFC 9213 §3.1's own example: `no-store` + `CDN-Cache-Control: max-age=600` is stored by the targeted cache |
| `bhv-05-unparseable-targeted-field-falls-back` | yes | §3.2.1 rules 3–4 | a broken targeted field is treated as absent — never partially recovered — for an unterminated String and for a Byte Sequence whose base64 cannot decode |
| `bhv-06-piggyback-group-invalidation` | yes | §3.3.1, §3.3.2 | invalidation on safe-method `200` and `500` responses is ignored; invalidation on an unsafe-method response applies even on `500`; a narrow invalidation remains precise; two repeated `Cache-Group-Invalidation` field lines on one unsafe response are combined before parsing, in a dedicated pair of entries each named on only one line, so honoring only one line cannot pass |
| `bhv-07-out-of-band-invalidation` | yes | §5.1–§5.4 | the same malformed field with no, wrong, and valid credentials proves authentication precedes parsing; rejected calls have no effect; `204` fences the authorized invalidation |
| `bhv-08-malformed-cache-groups-fails-closed` | yes | §3.3.1 rules 1, 5 | a response whose group metadata will not parse is not stored at all, while a valid control route with the same policy is stored and reused |
| `bhv-09-invalidated-entry-is-never-served` | yes | §3.3.6 rules 1–2, 7 | invalidated + failing origin ⇒ the client sees the failure, not the old bytes, even inside a wide `stale-if-error` window |
| `bhv-10-stale-if-error-after-ordinary-expiry` | no | §3.1 rule 7, §3.3.6 rule 5 | the contrast: merely expired + failing origin ⇒ the old bytes *are* served |
| `bhv-11-stale-while-revalidate-refreshes-once` | no | §3.1 rule 6 | stale served immediately (proven by holding the origin), and exactly one background refresh |
| `bhv-12-invalidation-fences-an-in-flight-fill` | yes | §3.3.6 rules 1, 6; §5.3.1 | an earlier fetch may finish its original request, but may never install itself as fresh afterwards; later reads require a post-invalidation fetch |
| `bhv-13-collapse-invariant` | yes | §6, §7.1 | 100 concurrent cold requests produce one origin fetch, and every client sees the same representation |
| `bhv-14-cache-status-truthfulness` | yes | §3.4 rule 1 | `Cache-Status` is present, and claims `hit` only on a response the origin was not asked to serve |
| `bhv-15-valid-but-wrongly-typed-targeted-field` | yes | §3.2.1 rules 2–4 | an RFC 8941-valid targeted Dictionary governs even when `max-age` has the wrong type; compatible unknown members are ignored, while RFC 9651-only Date and Display String values invalidate the field and trigger fallback; and two `CDN-Cache-Control` field lines are combined before the single Dictionary parse, where the duplicate key keeps its **last** value (`no-store` then `no-store=?0` ⇒ storable) |
| `bhv-16-compliance-floor-through-real-headers` | yes | §3.3.4, §3.3.1 rule 5, §3.3.6 rule 1, §5.1–§5.3 | the profile's 32×32 floor goes through one live response, then every one of the 32 memberships is invalidated and rewarmed independently — including every interior position, not just the endpoints |
| `bhv-17-group-invalidation-does-not-cross-authorities` | yes | §7.2, §3.3.2, §3.3.3 | the same group string under two URI authorities remains isolated: an unsafe request under the second authority extinguishes its own member and leaves the first authority's member a hit |
| `bhv-18-repeated-cache-groups-lines-are-combined` | yes | §3.3.1 parsing rule 8 | two `Cache-Groups` field lines on one response are combined before parsing, and both members they carry are indexed — invalidating the group on either line extinguishes the entry |
| `bhv-19-out-of-band-invalidation-does-not-cross-origins` | yes | §5.2.1, §5.2.2, §7.2 | valid credentials cannot invalidate a forbidden origin or change either cached control; accepting the allowed origin then invalidates only that origin's member, leaving the other's a hit |
| `bhv-20-out-of-band-invalidation-missing-origin-is-bad-request` | yes | §5.2.1, §5.3 | an otherwise well-formed, authenticated invalidation with no `RADIS-Invalidation-Origin` field is `400`, with no fallback to the request's own origin and no effect |
| `bhv-21-out-of-band-invalidation-malformed-origin-is-bad-request` | yes | §5.2.1, §5.3 | a well-formed `sf-string` naming no scheme, and a value that is not an `sf-string` at all, are both `400` with no effect |
| `bhv-22-repeated-invalidation-origin-lines-are-a-bad-request` | yes | §5.2.1 | two `RADIS-Invalidation-Origin` field lines — even carrying the identical value — are `400`, the deliberate asymmetry with `Cache-Group-Invalidation` on the same request |
| `bhv-23-repeated-cache-group-invalidation-lines-on-an-out-of-band-request-are-combined` | yes | §3.3.1 parsing rule 8, §5.2 | two `Cache-Group-Invalidation` field lines on the §5 request itself (not a piggybacked response) are combined before parsing, and both named groups are invalidated |
| `bhv-24-out-of-band-invalidation-origin-normalization` | yes | §5.2.1 | mixed host case and an explicit default port name the same origin as the stored, already-normalized form and do invalidate it; a different port and a different scheme each name a genuinely different origin and do not |

Two of these enforce rules that the 2026-08-11 behavioral-conformance
amendment promoted from suite-only checks into first-class spec text
(`spec/delivery-profile.md`, Changes section). They used to go beyond the
letter of the profile; they no longer do, and their `rationale` fields have
been updated to say so rather than to still claim a strengthening:

- **`bhv-13`** requires single-flight request collapsing on cold same-key
  concurrency. Spec §6 and §9 still classify origin admission generally as
  non-normative — queuing and load shedding have no standardized syntax and
  no conformance surface — but §7.1 now carves collapsing out of that
  grouping explicitly: a cache MUST NOT forward more than one of N
  concurrent requests for the same not-yet-cached key as a distinct origin
  request. `bhv-13` checks that MUST directly; it is not a strengthening
  past it.
- **`bhv-14`** checks §3.4 rule 1, which is now a MUST, not a SHOULD: a
  conformant consumer MUST emit `Cache-Status` on responses it serves from
  or through its cache, and the header MUST be truthful. `Cache-Status` is
  the only standard way a cache tells an operator what it did; an operator
  who cannot see that cannot debug any of the other rules in the table
  above. The
  assertion that carries weight is truthfulness — boolean `hit=true` only when the
  origin counter did not move — and that one is checked against the
  counter, not against the header.

Both are still called out here rather than buried, because a consumer that
implements the whole normative profile and fails only these two has failed
two ordinary MUSTs whose reasoning is worth reading, not brushed up against
some aspirational edge of the suite.

The optional `bhv-10` capability check requires the retained body and evidence
of the programmed origin failure. It does not require a particular stale-serving
`Cache-Status` spelling. The patterns illustrated above remain available for
custom scenarios, but the current canonical scenarios do not use pattern assertions.

## Writing a new scenario

1. Add `conformance/behavior/bhv-NN-<slug>.json`. Nothing else — the
   reference runner discovers scenario files at build time; no Rust source
   lists them.
2. Give it a unique `id` equal to the file name without `.json`, a `spec`
   citation, and a `rationale` that says what breaks in production if a
   consumer gets it wrong. If the rationale is hard to write, the scenario
   is probably testing an implementation rather than the profile.
3. Namespace every path under `/bhv-NN/…` so failures are attributable at a
   glance and origin counters stay readable.
4. Prove membership and staleness with counters (`origin_delta`,
   `expect-origin-hits`), not with the consumer's own headers. Add header
   assertions on top when the header is itself the thing under test.
5. Prefer `origin-hold` + `await-origin-hits` over `sleep` for anything that
   is not literally a TTL elapsing.
6. Validate and run:

   ```sh
   python3 - <<'PY'
   import json, glob
   from jsonschema import Draft202012Validator
   schema = json.load(open("conformance/behavior/schema.json"))
   v = Draft202012Validator(schema)
   for path in sorted(glob.glob("conformance/behavior/bhv-*.json")):
       errs = list(v.iter_errors(json.load(open(path))))
       print("FAIL" if errs else "ok  ", path, errs[0].message if errs else "")
   PY

   cargo test -p radis-check                       # unit tests + self-test
   cargo run -p radis-check -- consumer http://… --filter bhv-NN
   ```

7. **Check that it has teeth.** A new scenario must fail against a consumer
   that does not implement the rule. The suite's own regression for this is
   `a_consumer_that_never_caches_fails_every_scenario` in
   `tools/radis-check/tests/self_test.rs`: it points the runner at a bare
   origin — a "cache" that caches nothing — and asserts that *every*
   scenario fails. An assertion that survives that has not earned its ✓.

## Planned, not present

The DSL already carries `required: false` so these can land as optional
checks before they become required, but none of them exists yet. Do not read
them as promises about a release date.

- **Authorization-related shared reuse.** The current suite uses
  `Authorization` to authenticate invalidation, but does not exercise shared
  storage/reuse of responses fetched with client credentials (RFC 9111 §3.5).
  A behavioral-suite pass does not establish this protection; the reference
  edge's own eligibility and policy tests provide its implementation coverage.
  Future portable checks must permit conservative bypass of credentialed
  requests. A separate anonymous cacheable route can provide a positive storage
  control without making optional authorized-response reuse mandatory.
- **Conditional validation.** `If-None-Match` / `If-Modified-Since` and
  `304 Not Modified` handling, including the case §3.3.6 rule 3 allows: an
  invalidated entry whose retained bytes are certified by a `304` and
  becomes servable again. Needs an `expect-origin-request` verb that asserts
  on the *request* the consumer made upstream, which no verb does today.
- **`Vary`.** Storing and matching alternative representations. Needs
  request-header-driven origin programming (one route, several programmed
  answers keyed by a request header).

  This one is **deliberately absent rather than merely unwritten**, and the
  reason is anti-vacuity. `origin-program` installs *one* answer per route,
  so a programmed origin answers every selector identically. A scenario
  written on top of that could send `Accept-Language: en` and
  `Accept-Language: fr` at a route declaring `Vary: Accept-Language` and
  assert whatever it liked about the bodies — and a consumer that stored a
  single representation and served it to both would pass every assertion,
  because both bodies really are the same. The counter-based half fares no
  better: `origin_delta` cannot distinguish "correctly fetched the second
  representation" from "wrongly refetched the first".

  This matters more since the 2026-08-11 §7.1 secondary-key clarification,
  which pins single-flight collapsing to the *selected representation*
  rather than the primary key. Testing that clarification behaviorally needs
  exactly the missing capability: an origin whose response depends on a
  request header, so that "everyone got their own representation" is a byte
  comparison rather than a hope. Until `origin-program` grows a
  request-header key (a `when: {header: value}` selector, or several
  programmed answers per route), the honest state of this suite is that
  `Vary` is untested here — and `radis-edge`'s own
  `edge/radis-edge/tests/vary.rs` carries the coverage instead, against an
  origin that *does* answer per selector. A weak vector would make the
  suite's ✓ mean less than it does today, which is the one cost this
  directory refuses to pay.
- **Rate limiting** (spec §7.1): a SHOULD with no observable contract yet.

### Written, staged, not yet required

[`../behavior-staging/`](https://github.com/openradis/radis-spec/tree/main/conformance/behavior-staging/) is the waiting room for
schema-valid scenarios that are deliberately not part of a conformance
claim. It is currently empty: `bhv-17` moved into this required set after
§2 and §7.2 named RFC 9110 URI origin as the exact group-namespace
discriminator and the reference runner proved its client-supplied `Host`
values reach the consumer without aliasing. Staged files, when present,
are not read by the reference runner's build (`build.rs` embeds
`conformance/behavior/*.json` and nothing else).

## Reimplementing the runner

Nothing in `tools/radis-check` needs to be read, imported, or ported. A
second runner needs, in order:

1. `spec/delivery-profile.md` — the normative contract these scenarios
   mechanize.
2. This README — the step and expectation vocabulary, and what PASS means.
3. `schema.json` — the machine-checkable shape.
4. The scenario files as data.

It needs to provide: a programmable HTTP origin with per-route counters and
per-route gates that hold a request *after* counting it; an HTTP client that
does not retry, follow redirects, or decompress; and the step interpreter
this README describes. The reference runner is ~1,200 lines of Rust with no
dependency on any RADIS crate — deliberately, because a runner that shared
the codec with the implementation under test could not catch a bug they both
have.

If a second runner and `radis-check` disagree about what a scenario file
means, resolve it against `spec/delivery-profile.md` — the prose is the
contract (§8.3.1) — and then fix whichever artifact says something else:
this README first, the scenario or schema next, the runner last. File it
rather than forking the reading.


### Per-origin authorization negative control (bhv-07)

Route ordinary requests carrying `Host: forbidden.bhv-07.example` through the
consumer to the scripted origin. Do **not** authorize
`http://forbidden.bhv-07.example` for the test credential. The well-formed event
for that origin must return 403 even with valid credentials, and both its warmed
response and the allowed-origin response must remain reusable without origin
contact. The final authorized event still has to invalidate the allowed copy.
An allowlist generated from scenario steps must include only origins whose
invalidation is expected to succeed (204), never every mentioned origin.

## Baseline and optional capabilities

The baseline contains 22 required checks; `bhv-10` and `bhv-11` are optional
checks of stale-if-error and stale-while-revalidate support. All 24 scenarios
are attempted and reported. Failure of an optional check does not fail the
baseline or establish that a consumer violates RFC 5861. It does prevent a
claim that this run demonstrated that capability. Use `--require-optional`
when evaluating a consumer that promises both, as the reference edge does.
JSON `optional_checks` reports this separate result; `optional_checks_enforced`
states whether CLI failure was requested. An empty optional selection is NOT RUN.

`bhv-12` snapshots pre-fence bytes at origin arrival, then reprograms future
origin requests with a distinct post-fence revision. The original request can
finish or abort; later reads must return and reuse post-fence bytes. The checker
does not prescribe the original response sequence or an exact retry count.

`bhv-07` additionally needs `http://allowed.bhv-07.example` authorized. Permit
ordinary content routing for that host, port 9090 and its `.attacker.example`
suffix, but never authorize the latter two or `https://allowed.bhv-07.example`
for invalidation. The exact positive scope is printed in the startup instructions.
The HTTPS denial checks the status and non-effect on the warmed HTTP control;
it does not claim that an HTTPS cache namespace was warmed through this HTTP runner.

Every interpreted response is checked for a single Cache-Status member claiming
both true `hit` and `fwd`. Separate upstream-hit/downstream-forward members are
valid. Unsupported diagnostic grammar cannot establish a no-hit assertion and
remains INCOMPLETE when that assertion is needed; this is not full RFC 9211
certification or proof that every diagnostic parameter tells the truth.
