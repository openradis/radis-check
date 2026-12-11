//! The scenario DSL: the Rust reading of `conformance/behavior/*.json`.
//!
//! These types are a *reader* for the scenario files, not their definition.
//! `conformance/behavior/schema.json` and `conformance/behavior/README.md`
//! are the language-neutral definition; a runner in another language
//! reimplements this module from those two files and never sees this one.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde::Deserialize;

include!(concat!(env!("OUT_DIR"), "/scenarios.rs"));

/// One behavioral scenario: a named sequence of steps with a verdict.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Stable kebab-case identifier, e.g. `bhv-01-miss-store-hit`. Unique
    /// across the suite and the key tooling reports failures against.
    pub id: String,
    /// Human-readable one-line label, printed in the ✓/✗ list.
    pub name: String,
    /// Whether a failure of this scenario fails the run.
    pub required: bool,
    /// Citation into `spec/delivery-profile.md` (and the RFCs it delegates to).
    pub spec: String,
    /// Why this behavior is worth pinning, in the scenario's own words.
    pub rationale: String,
    /// Capabilities the runner must have been given to run this scenario.
    #[serde(default)]
    pub requires: Vec<Requirement>,
    /// The steps, executed in order. First failure ends the scenario.
    pub steps: Vec<Step>,
}

/// Something a scenario needs from the operator before it can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Requirement {
    /// Credentials for the consumer's authenticated out-of-band endpoint
    /// (spec §5.4 — there is no unauthenticated mode). This capability is
    /// scheme-neutral; the reference runner currently supplies it through
    /// its explicitly declared static-Bearer adapter.
    InvalidationAuthentication,
    /// The consumer under test must independently be configured to
    /// authorize the operator's credential to invalidate at least one URI
    /// origin beyond its own default address (spec §5.2.2) — the exact
    /// literal origin(s) are named in the scenario's own `invalidate`
    /// steps. Unlike [`Requirement::InvalidationAuthentication`], this is
    /// not something the runner supplies or can verify: there is no flag
    /// whose absence causes a skip. A scenario carrying this requirement
    /// always runs; a consumer that has not been configured accordingly
    /// simply fails it (typically with 403), which is the honest outcome
    /// rather than a silent pass or a skip. See
    /// `conformance/behavior/README.md` for the worked examples.
    InvalidationSecondaryOrigin,
}

impl Requirement {
    /// Stable machine-readable capability name used in JSON reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Requirement::InvalidationAuthentication => "invalidation-authentication",
            Requirement::InvalidationSecondaryOrigin => "invalidation-secondary-origin",
        }
    }

    /// The flag an operator has to pass to satisfy this requirement, where
    /// one exists.
    #[must_use]
    pub fn flag(self) -> &'static str {
        match self {
            Requirement::InvalidationAuthentication => "--invalidate-token",
            // No runner flag: this is a precondition on the *consumer's*
            // own configuration, not on radis-check's. See the variant's
            // doc comment.
            Requirement::InvalidationSecondaryOrigin => {
                "the consumer's own authorization allowlist (no radis-check flag)"
            }
        }
    }
}

/// One step of a scenario. The `step` field selects the variant.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Step {
    /// Install (or replace) the response the origin gives for one route.
    OriginProgram {
        /// Origin path this program answers, matched exactly, query ignored.
        route: String,
        /// Status to answer with. Defaults to `200`.
        #[serde(default = "default_status")]
        status: u16,
        /// Response header fields, lowercase names by convention. A value
        /// may be a single field line, or an array of field lines emitted
        /// under the same name, in order (see [`HeaderLines`]).
        #[serde(default)]
        headers: BTreeMap<String, HeaderLines>,
        /// Response body. `${n}` expands to this route's 1-based request
        /// ordinal and `${serial}` to the origin-wide one.
        #[serde(default)]
        body: String,
        /// Artificial think time before answering, in milliseconds.
        #[serde(default)]
        delay_ms: u64,
    },
    /// Hold every subsequent request to `route` inside the origin handler —
    /// after it has been counted — until [`Step::OriginRelease`].
    OriginHold {
        /// The route to hold.
        route: String,
    },
    /// Release everything parked on `route`'s gate and stop holding it.
    OriginRelease {
        /// The route to release.
        route: String,
    },
    /// Send one request through the consumer and assert on the answer.
    Request {
        /// HTTP method. Defaults to `GET`.
        #[serde(default = "default_method")]
        method: String,
        /// Path, relative to the consumer's base URL.
        path: String,
        /// Extra request header fields.
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Request body, if any.
        #[serde(default)]
        body: Option<String>,
        /// What the answer must look like.
        expect: Expect,
    },
    /// Start a request and leave it in flight under `id`.
    RequestBegin {
        /// Handle this request is awaited by.
        id: String,
        /// HTTP method. Defaults to `GET`.
        #[serde(default = "default_method")]
        method: String,
        /// Path, relative to the consumer's base URL.
        path: String,
        /// Extra request header fields.
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Request body, if any.
        #[serde(default)]
        body: Option<String>,
    },
    /// Wait for an in-flight request and assert on the answer.
    RequestAwait {
        /// Permit a transport abort of this already-started request. Its
        /// timeout remains bounded; later fence assertions still must pass.
        #[serde(default)]
        allow_transport_error: bool,
        /// The handle given to [`Step::RequestBegin`].
        id: String,
        /// What the answer must look like. `origin_delta` is not available
        /// here — use `expect-origin-hits` around the async region instead.
        expect: Expect,
    },
    /// Repeat a request until it matches, or the timeout expires.
    AwaitResponse {
        /// HTTP method. Defaults to `GET`.
        #[serde(default = "default_method")]
        method: String,
        /// Path, relative to the consumer's base URL.
        path: String,
        /// Extra request header fields.
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// What the answer must eventually look like. `origin_delta` is not
        /// available here.
        expect: Expect,
        /// How long to keep polling. Defaults to 10000.
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    /// Fire `count` requests at once and assert on the aggregate.
    Burst {
        /// HTTP method. Defaults to `GET`.
        #[serde(default = "default_method")]
        method: String,
        /// Path, relative to the consumer's base URL.
        path: String,
        /// How many requests to release simultaneously.
        count: usize,
        /// What the aggregate must look like.
        expect: BurstExpect,
    },
    /// `POST /.well-known/radis/invalidate` (spec §5).
    Invalidate {
        /// Groups to invalidate; serialized by the runner as a single RFC
        /// 9651 List of `sf-string`, sent as one field line. Mutually
        /// exclusive with `header` and `header_lines`.
        #[serde(default)]
        groups: Option<Vec<String>>,
        /// Verbatim `Cache-Group-Invalidation` field value, for the cases
        /// where the point is that it is malformed, sent as one field
        /// line. Mutually exclusive with `groups` and `header_lines`.
        #[serde(default)]
        header: Option<String>,
        /// Verbatim `Cache-Group-Invalidation` values, each sent as its own
        /// field line, in order — how a scenario proves a consumer
        /// combines repeated lines before parsing (spec §3.3.1 rule 8) on
        /// the §5 request surface. Mutually exclusive with `groups` and
        /// `header`.
        #[serde(default)]
        header_lines: Option<Vec<String>>,
        /// The origin to name in `RADIS-Invalidation-Origin` (spec
        /// §5.2.1), serialized by the runner as a single RFC 9651
        /// sf-string Item, sent as one field line. `${consumer_origin}`
        /// expands to the URI origin the runner's own requests reach the
        /// consumer at. Mutually exclusive with `origin_header` and
        /// `origin_lines`.
        #[serde(default)]
        origin: Option<String>,
        /// Verbatim `RADIS-Invalidation-Origin` field value, for the cases
        /// where the point is that it is malformed, sent as one field
        /// line. Mutually exclusive with `origin` and `origin_lines`.
        #[serde(default)]
        origin_header: Option<String>,
        /// Verbatim `RADIS-Invalidation-Origin` values, each sent as its
        /// own field line, in order — how a scenario proves a consumer
        /// rejects the request rather than combining or picking one (spec
        /// §5.2.1). Mutually exclusive with `origin` and `origin_header`.
        #[serde(default)]
        origin_lines: Option<Vec<String>>,
        /// Which credential to present.
        token: TokenSpec,
        /// What the endpoint must answer.
        expect: InvalidateExpect,
    },
    /// Wait until the origin has seen at least `count` requests for `route`.
    AwaitOriginHits {
        /// The origin route to watch.
        route: String,
        /// The number of arrivals to wait for.
        count: u64,
        /// How long to wait. Defaults to 10000.
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    /// Assert the origin has served exactly `count` requests for `route`.
    ExpectOriginHits {
        /// The origin route to check.
        route: String,
        /// The exact count required.
        count: u64,
    },
    /// Wait out a real freshness lifetime. Only legitimate where the spec
    /// has a time semantic; `reason` has to say which one.
    Sleep {
        /// How long, in milliseconds. Capped at [`MAX_SLEEP_MS`].
        ms: u64,
        /// The spec-level reason this wall-clock time has to pass.
        reason: String,
    },
}

/// The longest `sleep` a scenario may ask for.
///
/// A behavioral suite that takes minutes will not be run; keeping the cap
/// low forces scenarios to use tiny TTLs and to prefer origin gates over
/// timing assumptions everywhere a gate can do the job.
pub const MAX_SLEEP_MS: u64 = 5_000;

impl Step {
    /// Short human label used in failure reports, e.g. `request GET /a`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Step::OriginProgram { route, status, .. } => {
                format!("origin-program {route} -> {status}")
            }
            Step::OriginHold { route } => format!("origin-hold {route}"),
            Step::OriginRelease { route } => format!("origin-release {route}"),
            Step::Request { method, path, .. } => format!("request {method} {path}"),
            Step::RequestBegin {
                id, method, path, ..
            } => format!("request-begin {id} ({method} {path})"),
            Step::RequestAwait { id, .. } => format!("request-await {id}"),
            Step::AwaitResponse { method, path, .. } => format!("await-response {method} {path}"),
            Step::Burst {
                method,
                path,
                count,
                ..
            } => format!("burst {count}x {method} {path}"),
            Step::Invalidate { token, .. } => format!("invalidate (token: {})", token.label()),
            Step::AwaitOriginHits { route, count, .. } => {
                format!("await-origin-hits {route} >= {count}")
            }
            Step::ExpectOriginHits { route, count } => {
                format!("expect-origin-hits {route} == {count}")
            }
            Step::Sleep { ms, .. } => format!("sleep {ms}ms"),
        }
    }
}

/// URI origins whose invalidation the selected scenarios require to succeed.
///
/// `${consumer_origin}` is expanded before deduplication. Verbatim malformed
/// field probes and expected authorization denials are excluded. Only explicit
/// 204 expectations contribute to the suggested allowlist.
#[must_use]
pub fn required_invalidation_origins(
    scenarios: &[Scenario],
    consumer_origin: &str,
) -> BTreeSet<String> {
    scenarios
        .iter()
        .flat_map(|scenario| scenario.steps.iter())
        .filter_map(|step| match step {
            Step::Invalidate {
                origin: Some(origin),
                expect,
                ..
            } if expect.status == Some(204) => {
                Some(origin.replace("${consumer_origin}", consumer_origin))
            }
            _ => None,
        })
        .collect()
}

/// Exact URI-origin literals the selected scenarios need the consumer to
/// leave unauthorized for the operator's otherwise valid credential.
///
/// Invalid or absent credentials are authentication probes, not evidence
/// that their named origins should be excluded from the allowlist.
#[must_use]
pub fn forbidden_invalidation_origins(
    scenarios: &[Scenario],
    consumer_origin: &str,
) -> BTreeSet<String> {
    scenarios
        .iter()
        .flat_map(|scenario| scenario.steps.iter())
        .filter(|step| probes_forbidden_origin(step))
        .filter_map(|step| match step {
            Step::Invalidate {
                origin: Some(origin),
                ..
            } => Some(origin.replace("${consumer_origin}", consumer_origin)),
            _ => None,
        })
        .collect()
}

fn probes_forbidden_origin(step: &Step) -> bool {
    matches!(
        step,
        Step::Invalidate {
            token: TokenSpec::Valid,
            expect,
            ..
        } if expect.status == Some(403)
            || (expect.status.is_none()
                && expect.status_in.as_deref() == Some(&[403]))
    )
}

/// One `origin-program` response header value: either a single field line,
/// or an ordered list of field lines to emit under the same name.
///
/// This is what lets a scenario program a response carrying **repeated**
/// header field lines (RFC 9110 §5.3) — e.g. two `Cache-Groups` lines —
/// which a plain string-valued map cannot express. Backward compatible by
/// construction: every scenario written before this variant existed used a
/// bare string for every header value, and still deserializes into
/// [`HeaderLines::Single`] unchanged.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum HeaderLines {
    /// One field line.
    Single(String),
    /// Several field lines under the same name, in the order the origin
    /// must send them on the wire.
    Multi(Vec<String>),
}

impl HeaderLines {
    /// Every field line this value expands to, in order.
    #[must_use]
    pub fn lines(&self) -> Vec<&str> {
        match self {
            HeaderLines::Single(line) => vec![line.as_str()],
            HeaderLines::Multi(lines) => lines.iter().map(String::as_str).collect(),
        }
    }
}

/// Which credential an `invalidate` step presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenSpec {
    /// The credential the operator gave the runner (`--invalidate-token`).
    Valid,
    /// A credential that is well-formed but not the operator's.
    Wrong,
    /// No `Authorization` header at all.
    None,
}

impl TokenSpec {
    fn label(self) -> &'static str {
        match self {
            TokenSpec::Valid => "valid",
            TokenSpec::Wrong => "wrong",
            TokenSpec::None => "none",
        }
    }
}

/// What a single response must look like.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// Exact status code.
    #[serde(default)]
    pub status: Option<u16>,
    /// Status code drawn from this set.
    #[serde(default)]
    pub status_in: Option<Vec<u16>>,
    /// Status class, one of `1xx`…`5xx`.
    #[serde(default)]
    pub status_class: Option<String>,
    /// Exact body.
    #[serde(default)]
    pub body: Option<String>,
    /// Substring the body must contain.
    #[serde(default)]
    pub body_contains: Option<String>,
    /// Substring the body must not contain.
    #[serde(default)]
    pub body_not_contains: Option<String>,
    /// Pattern the body must match (portable subset, see the README).
    #[serde(default)]
    pub body_matches: Option<String>,
    /// Per-header assertions.
    #[serde(default)]
    pub headers: Vec<HeaderExpect>,
    /// Exactly how many requests the origin must have served while this
    /// request was outstanding. `0` is how "served from cache" is proven.
    #[serde(default)]
    pub origin_delta: Option<u64>,
    /// Upper bound on the same number.
    #[serde(default)]
    pub origin_delta_max: Option<u64>,
}

/// An assertion about one response header field.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderExpect {
    /// Field name, case-insensitive.
    pub name: String,
    /// Whether the field must be present. Defaults to `true`.
    #[serde(default = "default_true")]
    pub present: bool,
    /// Substring the field value must contain.
    #[serde(default)]
    pub contains: Option<String>,
    /// Substring the field value must not contain.
    #[serde(default)]
    pub not_contains: Option<String>,
    /// Pattern the field value must match.
    #[serde(default)]
    pub matches: Option<String>,
    /// Pattern the field value must not match.
    #[serde(default)]
    pub not_matches: Option<String>,
    /// Whether any Cache-Status member claims a hit with boolean true.
    /// This matcher is only valid for Cache-Status. Unsupported diagnostic
    /// syntax cannot establish the assertion and makes the run incomplete.
    #[serde(default)]
    pub cache_status_hit: Option<bool>,
}

/// What a burst of concurrent requests must look like in aggregate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BurstExpect {
    /// Status every request must get.
    #[serde(default)]
    pub status: Option<u16>,
    /// Whether every request must observe the same body.
    #[serde(default)]
    pub same_body: bool,
    /// Exactly how many requests the origin must have served.
    #[serde(default)]
    pub origin_delta: Option<u64>,
    /// Upper bound on the same number.
    #[serde(default)]
    pub origin_delta_max: Option<u64>,
}

/// What the out-of-band invalidation endpoint must answer.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidateExpect {
    /// Exact status code.
    #[serde(default)]
    pub status: Option<u16>,
    /// Status code drawn from this set (§5.3 permits `401` *or* `403`).
    #[serde(default)]
    pub status_in: Option<Vec<u16>>,
}

fn default_status() -> u16 {
    200
}

fn default_method() -> String {
    "GET".to_string()
}

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_true() -> bool {
    true
}

/// Parse and schema-validate one scenario file's source, in that order:
/// `crate::schema` catches structural violations (bad id pattern, an
/// out-of-range numeric field, `invalidate` setting both `groups` and
/// `header`, a zero-step scenario …) that `#[serde(deny_unknown_fields)]`
/// alone does not, since the schema is the language-neutral contract and
/// this struct is only this crate's reading of it (see the module doc).
fn parse_and_validate(file: &str, source: &str) -> Result<Scenario, String> {
    let value: serde_json::Value =
        serde_json::from_str(source).map_err(|e| format!("{file}: {e}"))?;
    if let Err(violations) = crate::schema::validate_scenario(&value) {
        return Err(format!(
            "{file} does not conform to conformance/behavior/schema.json:\n  {}",
            violations.join("\n  ")
        ));
    }
    serde_json::from_value(value).map_err(|e| format!("{file}: {e}"))
}

/// Reject a scenario list that reuses an id: the runner reports failures
/// keyed on `id` (never `name`), so a collision would silently make one
/// scenario's evidence overwrite another's, or make `--filter` ambiguous.
fn reject_duplicate_ids(scenarios: &[Scenario]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for scenario in scenarios {
        if !seen.insert(scenario.id.as_str()) {
            return Err(format!(
                "duplicate scenario id {:?}: scenario ids must be unique",
                scenario.id
            ));
        }
    }
    Ok(())
}

/// Every scenario shipped with this binary, sorted by `id`.
///
/// # Errors
///
/// Returns the file name and the parse/schema/duplicate-id error for the
/// first file that is not a well-formed, schema-conformant, uniquely
/// identified scenario.
pub fn embedded() -> Result<Vec<Scenario>, String> {
    let mut scenarios = Vec::with_capacity(EMBEDDED.len());
    for (file, source) in EMBEDDED {
        let scenario = parse_and_validate(file, source)?;
        let expected_file = format!("{}.json", scenario.id);
        if *file != expected_file {
            return Err(format!(
                "{file}: id {:?} does not match the file name (expected {expected_file})",
                scenario.id
            ));
        }
        scenarios.push(scenario);
    }
    scenarios.sort_by(|a, b| a.id.cmp(&b.id));
    reject_duplicate_ids(&scenarios)?;
    Ok(scenarios)
}

/// The ids of the required scenarios embedded in this binary — the
/// canonical suite that a behavioral-suite PASS means (see `Coverage` in
/// the crate root). The broader named Consumer Profile additionally requires
/// the static parsing suite. Computed from the scenarios shipped with
/// this binary, never from what a particular invocation chose to run: a
/// `--filter`ed or `--scenarios`-overridden run is measured against this,
/// not against itself.
///
/// # Panics
///
/// Panics if the embedded scenarios do not parse — they are exercised by
/// `embedded()`'s own tests and by every `cargo test -p radis-check` run,
/// so a broken embed never reaches a released binary.
#[must_use]
pub fn canonical_required_ids() -> std::collections::BTreeSet<String> {
    embedded()
        .expect("the embedded scenarios are validated by this crate's own test suite")
        .into_iter()
        .filter(|s| s.required)
        .map(|s| s.id)
        .collect()
}

/// Load scenarios from a directory instead of the embedded copies.
///
/// `--scenarios <dir>` exists so a scenario can be edited and run without
/// rebuilding, and so a third party can keep a private suite in the same
/// format. A directory of scenarios is validated exactly as strictly as the
/// embedded ones — a hand-edited file gets the same schema and duplicate-id
/// checks — and never counts as the canonical suite (see
/// `canonical_required_ids`), even if it happens to reproduce every
/// canonical id.
///
/// # Errors
///
/// Returns a message describing the first unreadable, malformed,
/// non-conformant, or duplicate-id file.
pub fn from_dir(dir: &std::path::Path) -> Result<Vec<Scenario>, String> {
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?.to_string();
            (name.ends_with(".json") && name != "schema.json").then_some(path)
        })
        .collect();
    files.sort();

    let mut scenarios = Vec::with_capacity(files.len());
    for path in files {
        let source = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let scenario = parse_and_validate(&path.display().to_string(), &source)?;
        scenarios.push(scenario);
    }
    scenarios.sort_by(|a, b| a.id.cmp(&b.id));
    reject_duplicate_ids(&scenarios)?;
    Ok(scenarios)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_scenario_parses() {
        let scenarios = embedded().expect("embedded scenarios parse");
        assert!(
            !scenarios.is_empty(),
            "expected a non-empty behavioral suite, found {}",
            scenarios.len()
        );
    }

    #[test]
    fn ids_are_unique_kebab_case_and_prefixed() {
        let scenarios = embedded().unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for s in &scenarios {
            assert!(seen.insert(s.id.clone()), "duplicate id {:?}", s.id);
            assert!(s.id.starts_with("bhv-"), "{:?} is not suite-prefixed", s.id);
            assert!(
                s.id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{:?} is not kebab-case",
                s.id
            );
            assert!(!s.name.is_empty() && !s.spec.is_empty() && !s.rationale.is_empty());
            assert!(!s.steps.is_empty(), "{} has no steps", s.id);
        }
    }

    #[test]
    fn a_typo_in_a_step_is_a_parse_error_not_a_silently_ignored_field() {
        // The reader is as strict as `schema.json`, so a scenario with a
        // misspelled field fails loudly instead of quietly asserting less
        // than its author wrote.
        let good = r#"{"step":"request","path":"/a","expect":{"status":200,"origin_delta":0}}"#;
        serde_json::from_str::<Step>(good).expect("a well-formed step parses");

        for typo in [
            r#"{"step":"request","path":"/a","expect":{"status":200},"headerz":{}}"#,
            r#"{"step":"request","path":"/a","expect":{"status":200,"orgin_delta":0}}"#,
            r#"{"step":"sleep","ms":10,"reason":"x","because":"y"}"#,
            r#"{"step":"origin-nuke","route":"/a"}"#,
        ] {
            assert!(
                serde_json::from_str::<Step>(typo).is_err(),
                "{typo} should not have parsed"
            );
        }
    }

    #[test]
    fn sleeps_are_short_and_justified() {
        for s in embedded().unwrap() {
            for step in &s.steps {
                if let Step::Sleep { ms, reason } = step {
                    assert!(
                        *ms <= MAX_SLEEP_MS,
                        "{}: sleep {ms}ms exceeds the {MAX_SLEEP_MS}ms cap",
                        s.id
                    );
                    assert!(
                        reason.len() > 20,
                        "{}: a sleep needs a spec-level reason, got {reason:?}",
                        s.id
                    );
                }
            }
        }
    }

    #[test]
    fn every_invalidate_step_declares_its_requirement() {
        for s in embedded().unwrap() {
            let uses_valid_token = s.steps.iter().any(|step| {
                matches!(
                    step,
                    Step::Invalidate {
                        token: TokenSpec::Valid,
                        ..
                    }
                )
            });
            if uses_valid_token {
                assert!(
                    s.requires
                        .contains(&Requirement::InvalidationAuthentication),
                    "{} invalidates but does not require {}",
                    s.id,
                    Requirement::InvalidationAuthentication.flag()
                );
            }
        }
    }

    #[test]
    fn provisioning_keeps_forbidden_origins_out_of_the_allowlist() {
        let scenarios = embedded().unwrap();
        let required = required_invalidation_origins(&scenarios, "http://127.0.0.1:8080");
        let forbidden = forbidden_invalidation_origins(&scenarios, "http://127.0.0.1:8080");
        assert!(required.contains("http://127.0.0.1:8080"));
        assert!(required.contains("http://a.bhv-19.example"));
        assert!(forbidden.contains("http://b.bhv-19.example"));
        assert!(forbidden.contains("http://forbidden.bhv-07.example"));
        assert!(required.is_disjoint(&forbidden));
    }

    #[test]
    fn authentication_refusals_do_not_mark_an_origin_as_forbidden() {
        for token in ["wrong", "none"] {
            let source = serde_json::json!({
                "step": "invalidate", "groups": ["g"],
                "origin": "${consumer_origin}", "token": token,
                "expect": { "status": 403 }
            });
            let step = serde_json::from_value::<Step>(source).unwrap();
            assert!(!probes_forbidden_origin(&step));
        }
        let source = serde_json::json!({
            "step": "invalidate", "groups": ["g"],
            "origin": "http://forbidden.example", "token": "valid",
            "expect": { "status_in": [403] }
        });
        let step = serde_json::from_value::<Step>(source).unwrap();
        assert!(probes_forbidden_origin(&step));
    }

    /// CHECK-04: every embedded scenario must independently satisfy
    /// `crate::schema`, not just this crate's `#[serde(deny_unknown_fields)]`
    /// reading of it — the schema is the language-neutral contract other
    /// implementations validate against.
    #[test]
    fn every_embedded_scenario_conforms_to_the_embedded_schema() {
        for (file, source) in EMBEDDED {
            let value: serde_json::Value = serde_json::from_str(source).unwrap();
            assert!(
                crate::schema::validate_scenario(&value).is_ok(),
                "{file}: {:?}",
                crate::schema::validate_scenario(&value)
            );
        }
    }

    fn write_scenario(dir: &std::path::Path, file: &str, contents: &str) {
        std::fs::write(dir.join(file), contents).expect("write scenario file");
    }

    /// CHECK-04: a zero-step scenario is rejected at load time, whether it
    /// arrives embedded or via `--scenarios <dir>` — `schema.json` requires
    /// `steps: minItems 1`, and a vacuous scenario cannot pass or fail
    /// anything, so silently accepting it would let a custom suite earn a
    /// PASS credit for a scenario that asserted nothing.
    #[test]
    fn from_dir_rejects_a_zero_step_scenario() {
        let dir = std::env::temp_dir().join(format!(
            "radis-check-zero-step-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        write_scenario(
            &dir,
            "bhv-00-empty.json",
            r#"{"id":"bhv-00-empty","name":"empty","required":true,"spec":"s","rationale":"r","steps":[]}"#,
        );
        let error = from_dir(&dir).expect_err("a zero-step scenario must not load");
        assert!(error.contains("steps"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// CHECK-04: two scenario files claiming the same id is a load-time
    /// error, not a silent shadow of one by the other — `--filter` and
    /// every failure report are keyed on `id`.
    #[test]
    fn from_dir_rejects_duplicate_ids() {
        let dir = std::env::temp_dir().join(format!(
            "radis-check-dup-id-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let one = r#"{"id":"bhv-00-dup","name":"one","required":true,"spec":"s","rationale":"r",
            "steps":[{"step":"origin-hold","route":"/a"}]}"#;
        write_scenario(&dir, "a.json", one);
        write_scenario(&dir, "b.json", one);
        let error = from_dir(&dir).expect_err("duplicate scenario ids must not load");
        assert!(error.contains("duplicate"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// CHECK-04: a schema-invalid scenario (here: `invalidate` setting both
    /// mutually exclusive `groups` and `header`) is rejected at load time,
    /// not merely tolerated because the typed reader has no field for the
    /// combination to collide on.
    #[test]
    fn from_dir_rejects_a_schema_invalid_scenario() {
        let dir = std::env::temp_dir().join(format!(
            "radis-check-bad-schema-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        write_scenario(
            &dir,
            "bhv-00-bad.json",
            r#"{"id":"bhv-00-bad","name":"bad","required":true,"spec":"s","rationale":"r",
                "steps":[{"step":"invalidate","groups":["a"],"header":"\"a\"","token":"valid",
                "expect":{"status":204}}]}"#,
        );
        let error = from_dir(&dir).expect_err("mutually exclusive groups/header must be rejected");
        assert!(
            error.contains("schema.json"),
            "the error should point at the schema: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// CHECK-04: the canonical id set is exactly every required embedded
    /// scenario, independent of any runtime `--filter`/`--scenarios`
    /// choice — this is what `Coverage` in the crate root compares against.
    #[test]
    fn canonical_required_ids_is_every_required_embedded_scenario() {
        let canonical = canonical_required_ids();
        let embedded_required: std::collections::BTreeSet<String> = embedded()
            .unwrap()
            .into_iter()
            .filter(|s| s.required)
            .map(|s| s.id)
            .collect();
        assert_eq!(canonical, embedded_required);
        assert!(!canonical.is_empty(), "the canonical suite cannot be empty");
    }
}

#[cfg(test)]
mod authorization_provisioning_tests {
    use super::*;
    #[test]
    fn denied_origin_is_never_added_to_the_suggested_allowlist() {
        let scenario = embedded()
            .unwrap()
            .into_iter()
            .find(|scenario| scenario.id == "bhv-07-out-of-band-invalidation")
            .unwrap();
        let origins = required_invalidation_origins(&[scenario], "http://consumer.example");
        assert_eq!(
            origins,
            BTreeSet::from([
                "http://consumer.example".into(),
                "HTTP://ALLOWED.BHV-07.EXAMPLE:80".into()
            ])
        );
    }
}
