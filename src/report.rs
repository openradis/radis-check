//! Rendering: the ✓/✗ list an operator reads, and the `--json` document a
//! CI job parses.
//!
//! A failure has to be arguable without a debugger, so every ✗ carries what
//! the scenario asserted, what was actually on the wire, and how many
//! requests the origin was asked to serve.
//!
//! Both say which checker build wrote them and which consumer it was pointed
//! at ([`Identity`]). That is identification for traceability, not
//! authentication: nothing here is signed, and a modified checker could
//! write any of it ([`ATTESTATION`]).

use sha2::Digest;

use crate::exec::{Outcome, ScenarioResult};
use crate::{BEHAVIORAL_SUITE, Coverage, INVALIDATION_AUTH_ADAPTER, PROFILE, Verdict};

/// The label every report's `checker_identity.attestation` carries.
///
/// Nothing in a report is signed. Its identity fields let a reader tell which
/// checker build produced it; they cannot show that the build is an official
/// one or that its results are trustworthy, because a modified checker can
/// write any value. See README.md, "Checker identity".
pub const ATTESTATION: &str = "self-attested, unsigned";

/// What `build.rs` recorded about this build (decided by
/// `src/build_identity.rs`).
mod recorded {
    include!(concat!(env!("OUT_DIR"), "/checker_identity.rs"));
}

/// Where this checker's source came from, as established when it was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckerSource {
    /// `git-checkout`, `cargo-package`, or `unknown`.
    pub kind: &'static str,
    /// The full 40-hex commit; `None` exactly when the kind is `unknown`.
    pub commit: Option<&'static str>,
    /// Whether the source differed from `commit` (for `cargo-package`, as
    /// `cargo package` recorded it); `None` exactly when the kind is
    /// `unknown`.
    pub dirty: Option<bool>,
    /// How the values were established, or why they could not be.
    pub detail: &'static str,
}

/// The source and build inputs this checker was compiled from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckerBuild {
    /// See [`CheckerSource`].
    pub source: CheckerSource,
    /// Package name and version, e.g. `radis-check 0.1.0`.
    pub package: &'static str,
    /// The first line of `rustc -vV` for the compiler that built this
    /// checker, or `unknown`.
    pub rustc: &'static str,
    /// The target triple.
    pub target: &'static str,
    /// Cargo's `PROFILE`: `release` or `debug`.
    pub profile: &'static str,
    /// Enabled Cargo features, sorted. radis-check defines none.
    pub features: &'static [&'static str],
    /// SHA-256 (lowercase hex) of the `Cargo.lock` found at build time in the
    /// crate directory or above it; `None` when there was none.
    pub cargo_lock_sha256: Option<&'static str>,
}

impl CheckerBuild {
    /// What `build.rs` recorded for the binary this code is compiled into.
    pub const THIS: CheckerBuild = CheckerBuild {
        source: CheckerSource {
            kind: recorded::SOURCE_KIND,
            commit: recorded::SOURCE_COMMIT,
            dirty: recorded::SOURCE_DIRTY,
            detail: recorded::SOURCE_DETAIL,
        },
        package: recorded::PACKAGE,
        rustc: recorded::RUSTC,
        target: recorded::TARGET,
        profile: recorded::PROFILE,
        features: recorded::FEATURES,
        cargo_lock_sha256: recorded::CARGO_LOCK_SHA256,
    };
}

/// Who wrote a report and what it was run against, kept as separate
/// identities: the checker's source and build inputs, the executable that
/// actually ran, and the consumer under test. The fourth, the conformance
/// artifact set, is the report's `artifact_set.identifier`. All of it is
/// self-attested and unsigned ([`ATTESTATION`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The checker's source and build inputs, recorded at build time.
    pub checker: CheckerBuild,
    /// SHA-256 (lowercase hex) of the executable that ran; `None` when it
    /// could not be read.
    pub executable_sha256: Option<String>,
    /// The consumer build and configuration under test, exactly as the
    /// operator supplied it. radis-check never verifies it. `None` when not
    /// supplied.
    pub consumer: Option<String>,
}

impl Identity {
    /// The identity of this process: [`CheckerBuild::THIS`], the hash of the
    /// executable actually running ([`executable_sha256`]), and `consumer`,
    /// where blank text counts as not supplied.
    #[must_use]
    pub fn of_this_process(consumer: Option<String>) -> Identity {
        Identity {
            checker: CheckerBuild::THIS,
            executable_sha256: executable_sha256(),
            consumer: consumer.filter(|consumer| !consumer.trim().is_empty()),
        }
    }
}

/// SHA-256 (lowercase hex) of the file `std::env::current_exe()` names, read
/// when this is called. `None` when it cannot be read, for example because
/// the binary was replaced or removed after it started.
#[must_use]
pub fn executable_sha256() -> Option<String> {
    let mut file = std::fs::File::open(std::env::current_exe().ok()?).ok()?;
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher).ok()?;
    Some(
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// The identity block printed after the verdict lines.
///
/// Control characters in the operator's consumer text are escaped so the
/// block stays four lines. Redact the invalidation credential from that
/// text before building the [`Identity`], not only from these lines: once
/// escaped, a credential containing a control character no longer matches.
#[must_use]
pub fn identity_lines(identity: &Identity) -> Vec<String> {
    let build = &identity.checker;
    vec![
        format!(
            "checker: {}; source: {}; {}; target {}; profile {}",
            build.package,
            source_summary(&build.source),
            build.rustc,
            build.target,
            build.profile
        ),
        match &identity.executable_sha256 {
            Some(hash) => format!("checker executable sha256: {hash}"),
            None => "checker executable sha256: unavailable (the running executable could not \
                     be read)"
                .to_string(),
        },
        "self-attested and unsigned: identifies this checker build; does not authenticate it \
         or certify the result"
            .to_string(),
        match &identity.consumer {
            Some(consumer) => format!(
                "consumer (as supplied, not verified): {}",
                escape_control_characters(consumer)
            ),
            None => "consumer: not identified (pass --consumer-identity)".to_string(),
        },
    ]
}

fn source_summary(source: &CheckerSource) -> String {
    match (source.commit, source.dirty) {
        (Some(commit), Some(dirty)) => {
            let state = if dirty { "dirty" } else { "clean" };
            if source.kind == "cargo-package" {
                format!(
                    "{} {commit} ({state}, as recorded by cargo package; not verified)",
                    source.kind
                )
            } else {
                format!("{} {commit} ({state})", source.kind)
            }
        }
        _ => format!("{} ({})", source.kind, source.detail),
    }
}

fn escape_control_characters(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control()
            || matches!(character, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

/// Render one terminal line, redacting credentials before escaping controls.
/// C0/C1 controls and Unicode directional formatting cannot alter evidence.
#[must_use]
pub fn terminal_line(text: &str, token: Option<&str>) -> String {
    escape_control_characters(&redact_invalidation_token(text, token))
}

/// Escape controls in every JSON string (including keys) after redaction.
/// Reports preserve printable evidence and use literal escapes for controls.
pub fn escape_json_controls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = escape_control_characters(text),
        serde_json::Value::Array(values) => values.iter_mut().for_each(escape_json_controls),
        serde_json::Value::Object(object) => {
            for (key, mut value) in std::mem::take(object) {
                escape_json_controls(&mut value);
                object.insert(escape_control_characters(&key), value);
            }
        }
        _ => {}
    }
}

/// The stable replacement used whenever the operator's invalidation token
/// appears in output controlled by the consumer under test.
const REDACTED_INVALIDATION_TOKEN: &str = "[REDACTED INVALIDATION TOKEN]";

/// Remove the exact invalidation credential from one human-facing string.
///
/// A consumer is an untrusted peer and can reflect the `Authorization`
/// credential in a response body, header, or transport diagnostic. Redaction
/// therefore belongs at the final output boundary, after all evidence has
/// been assembled, rather than only at the place the request is constructed.
/// An absent or empty token has nothing meaningful to redact.
#[must_use]
pub fn redact_invalidation_token(text: &str, token: Option<&str>) -> String {
    match token.filter(|token| !token.is_empty()) {
        Some(token) => text.replace(token, REDACTED_INVALIDATION_TOKEN),
        None => text.to_string(),
    }
}

/// Remove the exact invalidation credential from every string in a JSON
/// report, including object keys.
///
/// This operates on the structured value rather than its serialized form so
/// credentials containing quotes, backslashes, or control characters are
/// still found before JSON escaping changes their byte representation.
pub fn redact_invalidation_token_from_json(value: &mut serde_json::Value, token: Option<&str>) {
    if token.is_none_or(str::is_empty) {
        return;
    }
    match value {
        serde_json::Value::String(text) => {
            *text = redact_invalidation_token(text, token);
        }
        serde_json::Value::Array(values) => {
            for value in values {
                redact_invalidation_token_from_json(value, token);
            }
        }
        serde_json::Value::Object(object) => {
            let original = std::mem::take(object);
            for (key, mut value) in original {
                redact_invalidation_token_from_json(&mut value, token);
                object.insert(redact_invalidation_token(&key, token), value);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Render one result as its ✓/✗ line plus, on failure, its evidence.
#[must_use]
pub fn scenario_lines(result: &ScenarioResult) -> Vec<String> {
    let mut lines = Vec::new();
    match &result.outcome {
        Outcome::Pass => lines.push(format!("✓ {}", result.name)),
        Outcome::Skip(reason) => {
            lines.push(format!("– {} — SKIPPED: {reason}", result.name));
            lines.push(format!("    id: {}   spec: {}", result.id, result.spec));
        }
        Outcome::Fail(failure) => {
            lines.push(format!("✗ {}", result.name));
            lines.push(format!("    id:   {}", result.id));
            lines.push(format!("    spec: {}", result.spec));
            lines.push(format!(
                "    step {}: {} — {}",
                failure.step_index, failure.step, failure.message
            ));
            if !failure.expected.is_empty() {
                lines.push("    expected:".into());
                for line in &failure.expected {
                    lines.push(format!("      · {line}"));
                }
            }
            if !failure.observed.is_empty() {
                lines.push("    observed:".into());
                for line in &failure.observed {
                    lines.push(format!("      · {line}"));
                }
            }
        }
    }
    lines
}

/// The closing behavioral-suite verdict line, e.g.
/// `RADIS Consumer Behavioral Suite 0.1: PASS (<passed>/<required>)`.
///
/// This alone is not a complete [`PROFILE`] verdict: it says neither whether
/// the run covered the canonical behavioral artifacts nor whether the
/// implementation passed the separately required static parsing suite.
/// Callers that can filter or override scenarios (i.e. the CLI) must use
/// [`verdict_lines`] instead, so a narrowed run cannot print it unqualified.
#[must_use]
pub fn verdict_line(verdict: &Verdict) -> String {
    let mut line = format!(
        "{BEHAVIORAL_SUITE}: {} ({}/{})",
        verdict.label(),
        verdict.required_passed,
        verdict.required_total
    );
    if verdict.total > verdict.required_total {
        let optional_passed = verdict.passed - verdict.required_passed;
        let optional_total = verdict.total - verdict.required_total;
        line.push_str(&format!(
            " required, {optional_passed}/{optional_total} optional"
        ));
    }
    line
}

/// The complete, coverage-qualified closing report.
///
/// A `--filter`ed run or a `--scenarios`-overridden run can still be a
/// legitimate pass over the scenarios it ran, but printing
/// [`BEHAVIORAL_SUITE`] `PASS` for that would claim the complete behavioral
/// artifact set was checked when it was not. When `coverage` is not the
/// canonical suite, this replaces [`verdict_line`] with an unmistakable
/// `PARTIAL RUN` label instead.
///
/// Even a complete behavioral run never prints `{PROFILE}: PASS`:
/// `radis-check` cannot invoke `parsing-groups.json` against an arbitrary
/// implementation's internal parser, and the profile requires both phases.
/// The explicit `NOT EVALUATED` line is deliberately adjacent to the useful
/// behavioral verdict so neither a human nor log scraper can mistake one
/// phase for the named profile.
#[must_use]
pub fn verdict_lines(verdict: &Verdict, coverage: &Coverage) -> Vec<String> {
    if !coverage.is_canonical {
        return vec![
            format!(
                "PARTIAL RUN — NOT a conformance verdict ({}/{} canonical scenarios ran)",
                coverage.canonical_ran, coverage.canonical_total
            ),
            format!(
                "  this run used --filter, --scenarios or locally modified artifacts; re-run \
                 the full, unmodified canonical suite for a {BEHAVIORAL_SUITE} verdict"
            ),
            format!(
                "  (of the scenarios that did run: {} {}/{} required)",
                verdict.label(),
                verdict.required_passed,
                verdict.required_total
            ),
        ];
    }
    vec![
        verdict_line(verdict),
        format!("{PROFILE}: NOT EVALUATED"),
        "  the separately required parsing-groups.json suite was not run by radis-check"
            .to_string(),
    ]
}

/// The `--json` document for this process with no consumer identity:
/// [`json_with_identity`] with [`Identity::of_this_process`]`(None)`.
#[must_use]
pub fn json(
    edge_url: &str,
    origin: &str,
    results: &[ScenarioResult],
    verdict: &Verdict,
    coverage: &Coverage,
    required_invalidation_origins: &[String],
    required_scenario_capabilities: &[String],
) -> serde_json::Value {
    json_with_identity(
        edge_url,
        origin,
        results,
        verdict,
        coverage,
        required_invalidation_origins,
        required_scenario_capabilities,
        &Identity::of_this_process(None),
    )
}

/// The `--json` document: one object per scenario, a summary, and the
/// identities of the checker and of the consumer under test.
///
/// `summary.behavioral_suite_pass` is the field a CI job should gate on for
/// this runner's actual claim. It is true only for the embedded, unfiltered
/// behavioral suite with every required scenario passing.
///
/// `consumer_profile_evaluated` and `consumer_profile_pass` are always false:
/// the separately required `parsing-groups.json` phase is outside this
/// black-box runner. A composite, implementation-specific report may combine
/// the two phases; this function must never imply that it already did.
///
/// `checker_identity` and `consumer_identity` identify; they authenticate
/// nothing. `checker_identity.attestation` always says so ([`ATTESTATION`]).
#[must_use]
// The parameters of `json`, which existing callers keep using, plus one.
#[allow(clippy::too_many_arguments)]
pub fn json_with_identity(
    edge_url: &str,
    origin: &str,
    results: &[ScenarioResult],
    verdict: &Verdict,
    coverage: &Coverage,
    required_invalidation_origins: &[String],
    required_scenario_capabilities: &[String],
    identity: &Identity,
) -> serde_json::Value {
    let scenarios: Vec<serde_json::Value> = results
        .iter()
        .map(|result| {
            let mut object = serde_json::json!({
                "id": result.id,
                "name": result.name,
                "required": result.required,
                "spec": result.spec,
                "duration_ms": result.duration.as_millis() as u64,
                "outcome": match &result.outcome {
                    Outcome::Pass => "pass",
                    Outcome::Fail(_) => "fail",
                    Outcome::Skip(_) => "skip",
                },
            });
            match &result.outcome {
                Outcome::Fail(failure) => {
                    object["failure"] = serde_json::json!({
                        "step_index": failure.step_index,
                        "step": failure.step,
                        "message": failure.message,
                        "expected": failure.expected,
                        "observed": failure.observed,
                    });
                }
                Outcome::Skip(reason) => {
                    object["skipped_because"] = serde_json::Value::String(reason.clone());
                }
                Outcome::Pass => {}
            }
            object
        })
        .collect();

    let build = &identity.checker;
    serde_json::json!({
        "optional_checks": {
            "verdict": verdict.optional_label(),
            "total": verdict.total - verdict.required_total,
            "passed": verdict.passed - verdict.required_passed,
        },
        "artifact": BEHAVIORAL_SUITE,
        "artifact_set": { "identifier": crate::scenario::EMBEDDED_ARTIFACT_SET_DIGEST },
        "consumer_profile": PROFILE,
        "runner": concat!("radis-check ", env!("CARGO_PKG_VERSION")),
        "runner_capabilities": {
            "invalidation_authentication_adapter": INVALIDATION_AUTH_ADAPTER,
        },
        "runner_requirements": {
            "required_invalidation_origins": required_invalidation_origins,
            "required_scenario_capabilities": required_scenario_capabilities,
        },
        "checker_identity": {
            "attestation": ATTESTATION,
            "source": {
                "kind": build.source.kind,
                "commit": build.source.commit,
                "dirty": build.source.dirty,
                "detail": build.source.detail,
            },
            "build": {
                "package": build.package,
                "rustc": build.rustc,
                "target": build.target,
                "profile": build.profile,
                "features": build.features,
                "cargo_lock_sha256": build.cargo_lock_sha256,
            },
            "executable_sha256": identity.executable_sha256,
        },
        "consumer_identity": identity.consumer,
        "edge": edge_url,
        "origin": origin,
        "scenarios": scenarios,
        "summary": {
            "verdict": verdict.label(),
            "total": verdict.total,
            "passed": verdict.passed,
            "failed": verdict.failed,
            "skipped": verdict.skipped,
            "required_total": verdict.required_total,
            "required_passed": verdict.required_passed,
            "required_failed": verdict.required_failed,
            "exit_code": verdict.exit_code(),
            "canonical_behavioral_run": coverage.is_canonical,
            "canonical_scenarios_ran": coverage.canonical_ran,
            "canonical_scenarios_total": coverage.canonical_total,
            "behavioral_suite_pass": coverage.is_canonical && verdict.label() == "PASS",
            "consumer_profile_evaluated": false,
            "consumer_profile_pass": false,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::Failure;
    use std::time::Duration;

    fn failed() -> ScenarioResult {
        ScenarioResult {
            id: "bhv-09-strict-invalidation".into(),
            name: "invalidated entry is never served".into(),
            required: true,
            spec: "§3.3.6 rule 2".into(),
            outcome: Outcome::Fail(Box::new(Failure {
                step_index: 5,
                step: "request GET /bhv-09/resource".into(),
                message: "expected a 5xx status, observed 200".into(),
                expected: vec!["status class: 5xx".into()],
                observed: vec![
                    "status: 200".into(),
                    "cache-status: radis-edge; fwd=stale; detail=\"stale-if-error\"".into(),
                ],
            })),
            duration: Duration::from_millis(12),
        }
    }

    #[test]
    fn a_failure_reports_id_spec_step_and_both_sides_of_the_comparison() {
        let rendered = scenario_lines(&failed()).join("\n");
        assert!(rendered.starts_with("✗ invalidated entry is never served"));
        assert!(rendered.contains("bhv-09-strict-invalidation"));
        assert!(rendered.contains("§3.3.6 rule 2"));
        assert!(rendered.contains("step 5:"));
        assert!(rendered.contains("expected:") && rendered.contains("observed:"));
        assert!(rendered.contains("stale-if-error"), "evidence is quoted");
    }

    #[test]
    fn a_pass_is_one_line() {
        let mut result = failed();
        result.outcome = Outcome::Pass;
        assert_eq!(
            scenario_lines(&result),
            vec!["✓ invalidated entry is never served"]
        );
    }

    fn canonical(ids: &[&str]) -> std::collections::BTreeSet<String> {
        ids.iter().map(|s| (*s).to_string()).collect()
    }

    const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const TEST_LOCK_SHA256: &str =
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    /// A fixed identity, so documents built in tests are deterministic and
    /// do not hash the test binary.
    fn test_identity(consumer: Option<&str>) -> Identity {
        Identity {
            checker: CheckerBuild {
                source: CheckerSource {
                    kind: "git-checkout",
                    commit: Some(TEST_COMMIT),
                    dirty: Some(true),
                    detail: "git checkout at build time",
                },
                package: concat!("radis-check ", env!("CARGO_PKG_VERSION")),
                rustc: "rustc 1.85.0 (4d91de4e4 2025-02-17)",
                target: "x86_64-unknown-linux-gnu",
                profile: "release",
                features: &[],
                cargo_lock_sha256: Some(TEST_LOCK_SHA256),
            },
            executable_sha256: Some("ab".repeat(32)),
            consumer: consumer.map(str::to_string),
        }
    }

    fn document_with(identity: &Identity) -> serde_json::Value {
        let results = vec![failed()];
        let verdict = Verdict::of(&results);
        let coverage = Coverage::of(&canonical(&["bhv-09-strict-invalidation"]), &results, true);
        json_with_identity(
            "http://edge",
            "127.0.0.1:9",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
            identity,
        )
    }

    fn report_schema() -> serde_json::Value {
        serde_json::from_str(include_str!("../report.schema.json")).unwrap()
    }

    fn sorted_keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    fn is_lowercase_hex(text: &str, length: usize) -> bool {
        text.len() == length
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Validates `value` against the subset of JSON Schema that the
    /// identity fields of `report.schema.json` and the `behavioral` and
    /// `artifact_set` objects of the composite report schema use. A keyword
    /// outside that subset is reported rather than ignored, so a schema edit
    /// cannot quietly outgrow this check.
    fn schema_errors(
        schema: &serde_json::Value,
        value: &serde_json::Value,
        at: &str,
    ) -> Vec<String> {
        use serde_json::Value;
        const SUPPORTED: [&str; 16] = [
            "type",
            "description",
            "const",
            "enum",
            "pattern",
            "minLength",
            "minimum",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "uniqueItems",
            "allOf",
            "if",
            "then",
            "else",
        ];
        let Some(keywords) = schema.as_object() else {
            return vec![format!("{at}: the schema is not an object")];
        };
        let mut errors: Vec<String> = keywords
            .keys()
            .filter(|keyword| !SUPPORTED.contains(&keyword.as_str()))
            .map(|keyword| format!("{at}: unsupported schema keyword {keyword}"))
            .collect();
        if let Some(expected) = schema.get("type") {
            let actual = match value {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(number) if number.is_u64() || number.is_i64() => "integer",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            let allowed: Vec<&str> = match expected {
                Value::Array(types) => types.iter().filter_map(Value::as_str).collect(),
                other => other.as_str().into_iter().collect(),
            };
            if !allowed.contains(&actual) {
                errors.push(format!("{at}: {actual} is not one of {allowed:?}"));
                return errors;
            }
        }
        if let Some(constant) = schema.get("const") {
            if value != constant {
                errors.push(format!("{at}: {value} is not {constant}"));
            }
        }
        if let Some(options) = schema.get("enum").and_then(Value::as_array) {
            if !options.contains(value) {
                errors.push(format!("{at}: {value} is not one of {options:?}"));
            }
        }
        if let Some(text) = value.as_str() {
            if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
                if !regex_lite::Regex::new(pattern).unwrap().is_match(text) {
                    errors.push(format!("{at}: {text:?} does not match {pattern}"));
                }
            }
            if let Some(minimum) = schema.get("minLength").and_then(Value::as_u64) {
                if (text.chars().count() as u64) < minimum {
                    errors.push(format!("{at}: {text:?} is shorter than {minimum}"));
                }
            }
        }
        if let (Some(minimum), Some(number)) = (
            schema.get("minimum").and_then(Value::as_f64),
            value.as_f64(),
        ) {
            if number < minimum {
                errors.push(format!("{at}: {number} is below {minimum}"));
            }
        }
        if let Some(object) = value.as_object() {
            let properties = schema.get("properties").and_then(Value::as_object);
            for name in schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let name = name.as_str().expect("required names are strings");
                if !object.contains_key(name) {
                    errors.push(format!("{at}: missing required {name}"));
                }
            }
            for (name, member) in object {
                match properties.and_then(|properties| properties.get(name)) {
                    Some(member_schema) => {
                        errors.extend(schema_errors(
                            member_schema,
                            member,
                            &format!("{at}.{name}"),
                        ));
                    }
                    None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                        errors.push(format!("{at}: unexpected {name}"));
                    }
                    None => {}
                }
            }
        }
        if let Some(items) = value.as_array() {
            if let Some(item_schema) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    errors.extend(schema_errors(item_schema, item, &format!("{at}[{index}]")));
                }
            }
            if schema.get("uniqueItems") == Some(&Value::Bool(true)) {
                for (index, item) in items.iter().enumerate() {
                    if items[..index].contains(item) {
                        errors.push(format!("{at}[{index}]: duplicate {item}"));
                    }
                }
            }
        }
        for subschema in schema
            .get("allOf")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            errors.extend(schema_errors(subschema, value, at));
        }
        if let Some(condition) = schema.get("if") {
            let branch = if schema_errors(condition, value, at).is_empty() {
                "then"
            } else {
                "else"
            };
            if let Some(branch) = schema.get(branch) {
                errors.extend(schema_errors(branch, value, at));
            }
        }
        errors
    }

    #[test]
    fn the_json_document_carries_the_verdict_and_the_failure() {
        let results = vec![failed()];
        let verdict = Verdict::of(&results);
        let coverage = Coverage::of(&canonical(&["bhv-09-strict-invalidation"]), &results, true);
        let document = json_with_identity(
            "http://edge",
            "127.0.0.1:9",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
            &test_identity(None),
        );
        assert_eq!(document["summary"]["verdict"], "FAIL");
        assert_eq!(document["summary"]["exit_code"], 1);
        assert_eq!(document["summary"]["required_failed"], 1);
        assert_eq!(document["summary"]["canonical_behavioral_run"], true);
        assert_eq!(document["summary"]["behavioral_suite_pass"], false);
        assert_eq!(document["summary"]["consumer_profile_evaluated"], false);
        assert_eq!(document["summary"]["consumer_profile_pass"], false);
        assert_eq!(document["scenarios"][0]["outcome"], "fail");
        assert_eq!(document["scenarios"][0]["failure"]["step_index"], 5);
        assert_eq!(document["artifact"], BEHAVIORAL_SUITE);
        assert_eq!(
            document["artifact_set"]["identifier"],
            crate::ARTIFACT_SET_DIGEST
        );
        assert_eq!(document["consumer_profile"], PROFILE);
        assert_eq!(
            document["runner_capabilities"]["invalidation_authentication_adapter"],
            INVALIDATION_AUTH_ADAPTER
        );
        // The distributed schema must accept the fields the real serializer
        // emits. This catches additions omitted from report.schema.json; it
        // is a top-level shape check, not a general JSON Schema validator.
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../report.schema.json")).unwrap();
        let properties = schema["properties"].as_object().unwrap();
        for field in document.as_object().unwrap().keys() {
            assert!(
                properties.contains_key(field),
                "report schema omits {field}"
            );
        }
        for field in schema["required"].as_array().unwrap() {
            let field = field.as_str().unwrap();
            assert!(
                document.get(field).is_some(),
                "report omits required {field}"
            );
        }
    }

    #[test]
    fn the_verdict_line_counts_required_scenarios() {
        let verdict = Verdict {
            total: 3,
            passed: 3,
            failed: 0,
            skipped: 0,
            required_total: 3,
            required_passed: 3,
            required_failed: 0,
        };
        assert_eq!(
            verdict_line(&verdict),
            "RADIS Consumer Behavioral Suite 0.1: PASS (3/3)"
        );
    }

    /// CHECK-04: a `--filter`ed run — modeled here as a canonical set
    /// larger than what actually ran — must never print the plain
    /// `BEHAVIORAL_SUITE: PASS` line, JSON `behavioral_suite_pass: true`, or
    /// any other signal that could be mistaken for a full suite verdict.
    #[test]
    fn a_filtered_run_never_claims_conformance() {
        let results = vec![ScenarioResult {
            id: "bhv-01-miss-store-hit".into(),
            name: "miss then store then hit".into(),
            required: true,
            spec: "s".into(),
            outcome: Outcome::Pass,
            duration: Duration::ZERO,
        }];
        let verdict = Verdict::of(&results);
        assert_eq!(verdict.label(), "PASS", "the one scenario that ran, passed");

        let full_canonical = canonical(&[
            "bhv-01-miss-store-hit",
            "bhv-02-max-age-expiry-refetch",
            "bhv-03-cdn-cache-control-governs-alone",
        ]);
        let coverage = Coverage::of(&full_canonical, &results, true);
        assert!(!coverage.is_canonical);

        let lines = verdict_lines(&verdict, &coverage);
        assert!(
            lines.iter().any(|l| l.starts_with("PARTIAL RUN")),
            "{lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains(&format!("{PROFILE}: PASS"))),
            "a filtered run must never print the bare conformance-pass line: {lines:?}"
        );

        let document = json_with_identity(
            "http://edge",
            "127.0.0.1:9",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
            &test_identity(None),
        );
        assert_eq!(document["summary"]["canonical_behavioral_run"], false);
        assert_eq!(
            document["summary"]["behavioral_suite_pass"], false,
            "verdict alone is PASS, but behavioral_suite_pass must stay false for a partial run"
        );
        assert_eq!(document["summary"]["consumer_profile_pass"], false);
    }

    /// CHECK-04: a `--scenarios <dir>` override with its own, unrelated ids
    /// is exactly as non-canonical as a filter — same partial-run label,
    /// same `behavioral_suite_pass: false`.
    #[test]
    fn a_custom_scenario_directory_never_claims_conformance() {
        let results = vec![ScenarioResult {
            id: "custom-1".into(),
            name: "a private scenario".into(),
            required: true,
            spec: "s".into(),
            outcome: Outcome::Pass,
            duration: Duration::ZERO,
        }];
        let verdict = Verdict::of(&results);
        let full_canonical = canonical(&["bhv-01-miss-store-hit"]);
        let coverage = Coverage::of(&full_canonical, &results, false);
        assert!(!coverage.is_canonical);

        let lines = verdict_lines(&verdict, &coverage);
        assert!(lines[0].starts_with("PARTIAL RUN"), "{lines:?}");

        let document = json_with_identity(
            "http://edge",
            "127.0.0.1:9",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
            &test_identity(None),
        );
        assert_eq!(document["summary"]["behavioral_suite_pass"], false);
        assert_eq!(document["summary"]["consumer_profile_pass"], false);
    }

    /// The mirror case: a full canonical behavioral suite, all passing,
    /// prints the behavioral PASS and sets that phase's JSON gate — while
    /// explicitly refusing to claim the separately broader profile.
    #[test]
    fn the_full_canonical_suite_passing_is_an_unqualified_pass() {
        let results = vec![ScenarioResult {
            id: "bhv-01-miss-store-hit".into(),
            name: "n".into(),
            required: true,
            spec: "s".into(),
            outcome: Outcome::Pass,
            duration: Duration::ZERO,
        }];
        let verdict = Verdict::of(&results);
        let coverage = Coverage::of(&canonical(&["bhv-01-miss-store-hit"]), &results, true);
        assert!(coverage.is_canonical);
        let lines = verdict_lines(&verdict, &coverage);
        assert_eq!(lines[0], verdict_line(&verdict));
        assert_eq!(lines[1], format!("{PROFILE}: NOT EVALUATED"));
        assert!(lines[2].contains("parsing-groups.json"), "{lines:?}");

        let document = json_with_identity(
            "http://edge",
            "127.0.0.1:9",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
            &test_identity(None),
        );
        assert_eq!(document["summary"]["behavioral_suite_pass"], true);
        assert_eq!(document["summary"]["consumer_profile_evaluated"], false);
        assert_eq!(document["summary"]["consumer_profile_pass"], false);
    }

    #[test]
    fn redaction_covers_plain_text_and_every_json_string_before_escaping() {
        let token = "secret-\"quoted\"-\\-line\nend";
        assert_eq!(
            redact_invalidation_token(&format!("reflected {token} twice {token}"), Some(token)),
            format!("reflected {REDACTED_INVALIDATION_TOKEN} twice {REDACTED_INVALIDATION_TOKEN}")
        );

        let mut document = serde_json::json!({
            format!("key-{token}"): {
                "failure": format!("consumer reflected {token}"),
                "nested": [token, 1, true, null]
            }
        });
        redact_invalidation_token_from_json(&mut document, Some(token));
        let rendered = serde_json::to_string(&document).unwrap();
        assert!(!rendered.contains("secret-"), "{rendered}");
        assert!(rendered.contains(REDACTED_INVALIDATION_TOKEN), "{rendered}");
    }

    #[test]
    fn the_json_document_records_the_checker_and_consumer_identity() {
        let supplied = "radis-edge 0.1.0 at commit X, default flags";
        let document = document_with(&test_identity(Some(supplied)));

        let checker = &document["checker_identity"];
        assert_eq!(
            checker["attestation"], "self-attested, unsigned",
            "every report must say that nothing in it is signed"
        );
        assert_eq!(
            sorted_keys(checker),
            ["attestation", "build", "executable_sha256", "source"]
        );
        assert_eq!(
            sorted_keys(&checker["source"]),
            ["commit", "detail", "dirty", "kind"]
        );
        assert_eq!(
            sorted_keys(&checker["build"]),
            [
                "cargo_lock_sha256",
                "features",
                "package",
                "profile",
                "rustc",
                "target"
            ]
        );
        assert_eq!(checker["source"]["kind"], "git-checkout");
        assert_eq!(checker["source"]["commit"], TEST_COMMIT);
        assert_eq!(checker["source"]["dirty"], true);
        assert_eq!(checker["source"]["detail"], "git checkout at build time");
        assert_eq!(
            checker["build"]["package"], document["runner"],
            "the package is the runner, unchanged"
        );
        assert_eq!(
            document["runner"],
            concat!("radis-check ", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            checker["build"]["rustc"],
            "rustc 1.85.0 (4d91de4e4 2025-02-17)"
        );
        assert_eq!(checker["build"]["target"], "x86_64-unknown-linux-gnu");
        assert_eq!(checker["build"]["profile"], "release");
        assert_eq!(checker["build"]["features"], serde_json::json!([]));
        assert_eq!(checker["build"]["cargo_lock_sha256"], TEST_LOCK_SHA256);
        assert_eq!(checker["executable_sha256"], "ab".repeat(32));
        assert_eq!(
            document["consumer_identity"], supplied,
            "recorded exactly as supplied"
        );
        // A fixture digest is not a checker identity: the artifact set keeps
        // its own, separate field.
        assert_eq!(
            document["artifact_set"]["identifier"],
            crate::scenario::EMBEDDED_ARTIFACT_SET_DIGEST
        );

        let absent = document_with(&test_identity(None));
        assert!(
            absent
                .as_object()
                .unwrap()
                .contains_key("consumer_identity"),
            "an unidentified consumer is stated, not omitted"
        );
        assert_eq!(absent["consumer_identity"], serde_json::Value::Null);

        let schema = report_schema();
        for document in [&document, &absent] {
            for field in ["checker_identity", "consumer_identity"] {
                let errors = schema_errors(&schema["properties"][field], &document[field], field);
                assert!(errors.is_empty(), "{errors:?}");
            }
        }
    }

    /// The schema's `checker_identity` conditions are what make "unknown"
    /// mean unknown. These negative controls prove the check above would
    /// see a fabricated or malformed identity.
    #[test]
    fn the_report_schema_rejects_fabricated_or_malformed_identities() {
        let schema = report_schema();
        let validate = |document: &serde_json::Value| {
            schema_errors(
                &schema["properties"]["checker_identity"],
                &document["checker_identity"],
                "checker_identity",
            )
        };

        let mut unknown = test_identity(None);
        unknown.checker.source = CheckerSource {
            kind: "unknown",
            commit: None,
            dirty: None,
            detail: "no git checkout tracking this crate, and no package metadata, found at build time",
        };
        unknown.checker.cargo_lock_sha256 = None;
        unknown.executable_sha256 = None;
        assert_eq!(validate(&document_with(&unknown)), Vec::<String>::new());

        let mut packaged = test_identity(None);
        packaged.checker.source = CheckerSource {
            kind: "cargo-package",
            commit: Some(TEST_COMMIT),
            dirty: Some(false),
            detail: "commit recorded in .cargo_vcs_info.json by cargo package",
        };
        assert_eq!(validate(&document_with(&packaged)), Vec::<String>::new());

        let mut fabricated = unknown.clone();
        fabricated.checker.source.commit = Some(TEST_COMMIT);
        assert!(
            !validate(&document_with(&fabricated)).is_empty(),
            "an unknown source with a commit must be rejected"
        );

        let mut guessed_clean = unknown;
        guessed_clean.checker.source.dirty = Some(false);
        assert!(!validate(&document_with(&guessed_clean)).is_empty());

        let mut no_commit = test_identity(None);
        no_commit.checker.source.commit = None;
        assert!(
            !validate(&document_with(&no_commit)).is_empty(),
            "a git-checkout source must name its commit"
        );

        let mut short_commit = test_identity(None);
        short_commit.checker.source.commit = Some(&TEST_COMMIT[..12]);
        assert!(!validate(&document_with(&short_commit)).is_empty());

        let mut uppercase_hash = test_identity(None);
        uppercase_hash.executable_sha256 = Some("AB".repeat(32));
        assert!(!validate(&document_with(&uppercase_hash)).is_empty());

        let mut unlabelled = document_with(&test_identity(None));
        unlabelled["checker_identity"]["attestation"] = "signed".into();
        assert!(!validate(&unlabelled).is_empty());
        unlabelled["checker_identity"]
            .as_object_mut()
            .unwrap()
            .remove("attestation");
        assert!(
            !validate(&unlabelled).is_empty(),
            "the attestation label is required"
        );

        let mut blank_consumer = document_with(&test_identity(None));
        blank_consumer["consumer_identity"] = "".into();
        assert!(
            !schema_errors(
                &schema["properties"]["consumer_identity"],
                &blank_consumer["consumer_identity"],
                "consumer_identity"
            )
            .is_empty()
        );
    }

    /// The values `build.rs` recorded for this very build obey the same
    /// rules: an unknown source carries no commit or dirty state, and a
    /// known one carries both.
    #[test]
    fn this_build_records_an_honest_identity() {
        let this = CheckerBuild::THIS;
        assert_eq!(
            this.package,
            concat!("radis-check ", env!("CARGO_PKG_VERSION"))
        );
        match this.source.kind {
            "unknown" => {
                assert_eq!(this.source.commit, None, "never fabricated");
                assert_eq!(this.source.dirty, None, "never guessed clean");
            }
            "git-checkout" | "cargo-package" => {
                let commit = this.source.commit.expect("a known source names its commit");
                assert!(is_lowercase_hex(commit, 40), "{commit}");
                assert!(this.source.dirty.is_some(), "and its dirty state");
            }
            other => panic!("unexpected source kind {other}"),
        }
        assert!(!this.source.detail.is_empty());
        assert!(
            this.rustc == "unknown" || this.rustc.starts_with("rustc "),
            "{}",
            this.rustc
        );
        assert!(!this.target.is_empty());
        assert!(
            matches!(this.profile, "debug" | "release"),
            "{}",
            this.profile
        );
        assert!(this.features.is_empty(), "radis-check defines no features");
        if let Some(hash) = this.cargo_lock_sha256 {
            assert!(is_lowercase_hex(hash, 64), "{hash}");
        }

        let identity = Identity::of_this_process(Some(" \t ".to_string()));
        assert_eq!(identity.checker, this);
        assert_eq!(identity.consumer, None, "blank text is not an identity");
        let hash = identity
            .executable_sha256
            .expect("the running test binary is readable");
        assert!(is_lowercase_hex(&hash, 64), "{hash}");
    }

    #[test]
    fn the_identity_block_identifies_without_claiming_authentication() {
        let lines = identity_lines(&test_identity(Some("radis-edge 0.1.0, default flags")));
        assert_eq!(
            lines,
            vec![
                format!(
                    "checker: radis-check {}; source: git-checkout {TEST_COMMIT} (dirty); \
                     rustc 1.85.0 (4d91de4e4 2025-02-17); target x86_64-unknown-linux-gnu; \
                     profile release",
                    env!("CARGO_PKG_VERSION")
                ),
                format!("checker executable sha256: {}", "ab".repeat(32)),
                "self-attested and unsigned: identifies this checker build; does not \
                 authenticate it or certify the result"
                    .to_string(),
                "consumer (as supplied, not verified): radis-edge 0.1.0, default flags".to_string(),
            ]
        );

        let mut identity = test_identity(None);
        identity.checker.source = CheckerSource {
            kind: "unknown",
            commit: None,
            dirty: None,
            detail: "no git checkout tracking this crate, and no package metadata, found at build time",
        };
        identity.executable_sha256 = None;
        let lines = identity_lines(&identity);
        assert!(
            lines[0].contains("source: unknown (no git checkout tracking this crate"),
            "{lines:?}"
        );
        assert!(lines[1].contains("unavailable"), "{lines:?}");
        assert_eq!(
            lines[3],
            "consumer: not identified (pass --consumer-identity)"
        );

        identity.checker.source = CheckerSource {
            kind: "cargo-package",
            commit: Some(TEST_COMMIT),
            dirty: Some(false),
            detail: "commit recorded in .cargo_vcs_info.json by cargo package",
        };
        identity.consumer = Some("edge\nRADIS Consumer Behavioral Suite 0.1: PASS (1/1)".into());
        let lines = identity_lines(&identity);
        assert!(
            lines[0].contains(&format!(
                "source: cargo-package {TEST_COMMIT} (clean, as recorded by cargo package; \
                 not verified)"
            )),
            "{lines:?}"
        );
        assert_eq!(lines.len(), 4);
        assert!(
            lines.iter().all(|line| !line.contains('\n')),
            "operator text cannot add a line, such as a verdict: {lines:?}"
        );
        assert_eq!(
            lines[3],
            "consumer (as supplied, not verified): edge\\nRADIS Consumer Behavioral Suite 0.1: \
             PASS (1/1)"
        );
    }

    /// What a composite report (spec §8.5) copies from this one, restated
    /// from `conformance/schema/composite-report.schema.json`. That schema
    /// belongs to the specification repository, not to this crate, so the
    /// test below compares this restatement with it wherever it is present.
    const COMPOSITE_BEHAVIORAL_REQUIRED: [&str; 4] = ["runner", "verdict", "passed", "required"];
    const COMPOSITE_VERDICTS: [&str; 3] = ["PASS", "FAIL", "INCOMPLETE"];
    const COMPOSITE_DIGEST_PATTERN: &str = "^sha256:[0-9a-f]{64}$";

    fn composite_schema() -> Option<serde_json::Value> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/schema/composite-report.schema.json");
        let text = std::fs::read_to_string(path).ok()?;
        Some(serde_json::from_str(&text).expect("the composite report schema is JSON"))
    }

    #[test]
    fn a_composite_report_can_copy_the_behavioral_half_of_a_real_report() {
        // A canonical run of two required scenarios, one of them failed.
        let mut passed = failed();
        passed.id = "bhv-01-miss-store-hit".into();
        passed.outcome = Outcome::Pass;
        let results = vec![passed, failed()];
        let verdict = Verdict::of(&results);
        let coverage = Coverage::of(
            &canonical(&["bhv-01-miss-store-hit", "bhv-09-strict-invalidation"]),
            &results,
            true,
        );
        let report = json(
            "http://edge",
            "127.0.0.1:9",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
        );

        let behavioral = serde_json::json!({
            "runner": report["runner"],
            "verdict": report["summary"]["verdict"],
            "passed": report["summary"]["required_passed"],
            "required": report["summary"]["required_total"],
        });
        for field in COMPOSITE_BEHAVIORAL_REQUIRED {
            assert!(
                !behavioral[field].is_null(),
                "nothing in the report supplies composite behavioral.{field}"
            );
        }
        let runner = behavioral["runner"].as_str().expect("runner is a string");
        assert!(!runner.is_empty());
        assert_eq!(runner, concat!("radis-check ", env!("CARGO_PKG_VERSION")));
        let verdict = behavioral["verdict"].as_str().expect("verdict is a string");
        assert!(COMPOSITE_VERDICTS.contains(&verdict), "{verdict}");
        assert_eq!(verdict, "FAIL");
        assert!(
            behavioral["passed"].is_u64() && behavioral["required"].is_u64(),
            "counts are non-negative integers: {behavioral}"
        );
        assert_eq!(behavioral["passed"], 1);
        assert_eq!(behavioral["required"], 2);
        // The composite `required` is the artifact set's denominator, not a
        // filtered subset: only a canonical run supplies it.
        assert_eq!(report["summary"]["canonical_behavioral_run"], true);
        assert_eq!(
            report["summary"]["required_total"],
            report["summary"]["canonical_scenarios_total"]
        );

        let identifier = report["artifact_set"]["identifier"]
            .as_str()
            .expect("identifier is a string");
        assert!(
            regex_lite::Regex::new(COMPOSITE_DIGEST_PATTERN)
                .unwrap()
                .is_match(identifier),
            "{identifier}"
        );
        let artifact_set = serde_json::json!({ "identifier": identifier, "digest": identifier });

        // The real document from `json` also satisfies this crate's schema
        // for the new identity fields.
        let schema = report_schema();
        for field in ["checker_identity", "consumer_identity"] {
            let errors = schema_errors(&schema["properties"][field], &report[field], field);
            assert!(errors.is_empty(), "{errors:?}");
        }

        if let Some(composite) = composite_schema() {
            let properties = &composite["properties"];
            assert_eq!(
                properties["behavioral"]["required"],
                serde_json::json!(COMPOSITE_BEHAVIORAL_REQUIRED)
            );
            assert_eq!(
                properties["behavioral"]["properties"]["verdict"]["enum"],
                serde_json::json!(COMPOSITE_VERDICTS)
            );
            assert_eq!(
                properties["artifact_set"]["properties"]["digest"]["pattern"],
                COMPOSITE_DIGEST_PATTERN
            );
            for (name, copied) in [("behavioral", &behavioral), ("artifact_set", &artifact_set)] {
                let errors = schema_errors(&properties[name], copied, name);
                assert!(errors.is_empty(), "{errors:?}");
            }
        }
    }
}
