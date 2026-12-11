//! `radis-check` — the behavioral conformance runner for the RADIS
//! delivery profile's **consumer** (cache) side.
//!
//! The vector suite in `conformance/*.json` pins wire-level *emission* and
//! *parsing*: given a policy, which header bytes come out; given a header,
//! which group list goes in. It cannot say anything about what a cache does
//! with a stored response over time — and the profile's sharpest consumer
//! rules (§3.2.1 rule 2, §3.3.1 rule 5, §3.3.6, §5) are exactly that kind of
//! rule. This crate closes that gap.
//!
//! The operating model is deliberately inverted from a normal test suite:
//! **radis-check owns the origin, not the cache.** It starts a fully
//! programmable origin server, tells the operator to point their cache at
//! it, and then drives requests *through* the cache while controlling every
//! upstream response — so "was this served from the store?" is answered by
//! an origin request counter, not by trusting a header the cache wrote about
//! itself.
//!
//! Nothing here imports a line of the reference implementation. The
//! scenarios are data ([`conformance/behavior/*.json`][behavior]), the
//! assertions are about bytes on the wire, and a consumer written in Go,
//! C++, Lua or a Varnish VCL is checked exactly as the reference edge is.
//! The HTTP behavior is implementation-independent; authentication adapters
//! are runner capabilities. This binary truthfully declares the one it
//! currently provides: a static HTTP Bearer credential.
//!
//! [behavior]: https://github.com/openradis/radis-spec/tree/main/conformance/behavior
//!
//! # Layout
//!
//! * [`scenario`] — the step DSL, read from `conformance/behavior/*.json`.
//! * [`schema`] — validates a loaded scenario against
//!   `conformance/behavior/schema.json`, so a malformed or hand-edited file
//!   fails loudly at load time rather than quietly asserting less than it
//!   claims to.
//! * [`origin`] — the programmable origin, including its request gates.
//! * [`client`] — the thin HTTP client the steps drive the consumer with.
//! * [`exec`] — the interpreter, and the evidence it collects on failure.
//! * [`report`] — the ✓/✗ rendering, the `--json` document, and the
//!   self-attested, unsigned identity of the checker build that wrote it.
//!
//! The DSL reference, how to run this against any cache, and how to write a
//! new scenario are in `conformance/behavior/README.md`.

#![forbid(unsafe_code)]

// Shared with build.rs, which decides the checker's source identity with it;
// compiled here only so that decision is unit-tested.
#[cfg(test)]
mod build_identity;
mod cache_status;
pub mod client;
pub mod exec;
pub mod origin;
pub mod report;
pub mod scenario;
pub mod schema;

use exec::{Outcome, Runner, ScenarioResult};
use scenario::Scenario;

/// The complete named consumer profile.
///
/// `radis-check` does not by itself award this claim: the profile also
/// requires the static `parsing-groups.json` suite, which a black-box HTTP
/// runner cannot invoke inside an arbitrary implementation. See
/// [`BEHAVIORAL_SUITE`] for the claim this binary can establish directly.
pub const PROFILE: &str = "RADIS Consumer Profile 0.1";

/// The behavioral artifact set this runner executes against a live cache.
///
/// A complete canonical pass here is one half of [`PROFILE`], not a synonym
/// for it. The other half is every case in `parsing-groups.json`, exercised
/// against the same implementation build and configuration through that
/// implementation's parser adapter.
pub const BEHAVIORAL_SUITE: &str = "RADIS Consumer Behavioral Suite 0.1";

/// Immutable identifier for the complete canonical artifact set this runner
/// was built to accompany (static parsing cases plus behavioral scenarios).
/// `conformance/validate.py` rejects drift between this value and source.
pub const ARTIFACT_SET_DIGEST: &str =
    "sha256:6a9aff92cd744a90571ab5d0fe99d4d575c2af8d154e68962c88a32e5844c017";

/// Whether the artifacts compiled into this binary are byte-for-byte the
/// published set named by [`ARTIFACT_SET_DIGEST`] (spec §8.4 condition 4).
/// A locally edited scenario changes the build-time digest, so the binary
/// can no longer award the canonical behavioral-suite label.
#[must_use]
pub fn embedded_artifacts_are_published() -> bool {
    scenario::EMBEDDED_ARTIFACT_SET_DIGEST == ARTIFACT_SET_DIGEST
}

/// Authentication adapter this binary can use for spec §5 invalidations.
///
/// The profile itself is scheme-neutral. This declaration prevents a
/// conformant mTLS- or signed-request-only consumer from being mistaken for
/// a behavioral failure merely because this runner cannot authenticate to
/// it. Such consumers need a runner (or adapter) that can drive their scheme.
pub const INVALIDATION_AUTH_ADAPTER: &str = "static HTTP Bearer token";

/// Run every scenario in order, reporting each result as it lands.
pub async fn run_all(
    runner: &Runner,
    scenarios: &[Scenario],
    mut on_result: impl FnMut(&ScenarioResult),
) -> Vec<ScenarioResult> {
    let mut results = Vec::with_capacity(scenarios.len());
    for scenario in scenarios {
        let result = runner.run_scenario(scenario).await;
        on_result(&result);
        results.push(result);
    }
    results
}

/// The verdict over a whole run.
///
/// Per `schema.json`'s own contract on `required`: "Optional scenarios are
/// reported but do not affect the verdict." Every field here that feeds
/// [`Verdict::label`] is therefore scoped to required scenarios only; the
/// `total`/`passed`/`failed`/`skipped` fields cover the whole run (required
/// and optional) and exist for reporting, not for computing the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// Scenarios attempted, required and optional.
    pub total: usize,
    /// Scenarios that passed, required and optional.
    pub passed: usize,
    /// Scenarios that failed, required and optional.
    pub failed: usize,
    /// Scenarios that could not be run, required and optional.
    pub skipped: usize,
    /// Required scenarios, of any outcome.
    pub required_total: usize,
    /// Required scenarios that passed.
    pub required_passed: usize,
    /// Required scenarios that failed. This — not `failed` — is what
    /// [`Verdict::label`] checks: an optional scenario's failure is
    /// reported but must never flip the verdict.
    pub required_failed: usize,
}

impl Verdict {
    /// Summarize a set of results.
    #[must_use]
    pub fn of(results: &[ScenarioResult]) -> Verdict {
        let mut verdict = Verdict {
            total: results.len(),
            passed: 0,
            failed: 0,
            skipped: 0,
            required_total: 0,
            required_passed: 0,
            required_failed: 0,
        };
        for result in results {
            if result.required {
                verdict.required_total += 1;
            }
            match result.outcome {
                Outcome::Pass => {
                    verdict.passed += 1;
                    if result.required {
                        verdict.required_passed += 1;
                    }
                }
                Outcome::Fail(_) => {
                    verdict.failed += 1;
                    if result.required {
                        verdict.required_failed += 1;
                    }
                }
                Outcome::Skip(_) => verdict.skipped += 1,
            }
        }
        verdict
    }

    /// `PASS` only when every required scenario passed. A failed *optional*
    /// scenario is reported (see [`Verdict::failed`]) but never turns this
    /// into `FAIL` — that is the schema's contract, not just a house style.
    #[must_use]
    pub fn label(&self) -> &'static str {
        if self.required_failed > 0 {
            "FAIL"
        } else if self.required_passed < self.required_total {
            "INCOMPLETE"
        } else {
            "PASS"
        }
    }

    /// Separate result for optional capability checks. An empty selection
    /// establishes no capability, even when the baseline verdict passes.
    #[must_use]
    pub fn optional_label(&self) -> &'static str {
        let total = self.total - self.required_total;
        if total == 0 {
            "NOT RUN"
        } else if self.failed > self.required_failed {
            "FAIL"
        } else if self.passed - self.required_passed < total {
            "INCOMPLETE"
        } else {
            "PASS"
        }
    }

    /// Process exit code: `0` pass, `1` a required scenario failed, `2` a
    /// required scenario could not be run at all.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self.label() {
            "PASS" => 0,
            "FAIL" => 1,
            _ => 2,
        }
    }
}

/// Whether a run covered the complete canonical required suite — the set
/// [`scenario::canonical_required_ids`] ships in this binary — or was
/// narrowed by `--filter` / a `--scenarios` override.
///
/// This is deliberately independent of [`Verdict`]: a narrowed run can
/// still be a legitimate `PASS` over the scenarios it ran, but that is not
/// the same claim as a complete behavioral-suite pass. Even a complete
/// behavioral pass is only one half of [`PROFILE`]; conflating either a
/// narrowed run or this suite alone with the named profile is exactly the
/// overclaim this type exists to prevent — see `report::verdict_lines`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// How many canonical required scenarios shipped with this binary.
    pub canonical_total: usize,
    /// How many of those canonical ids appear among this run's required
    /// scenarios.
    pub canonical_ran: usize,
    /// `true` only when this run used the embedded, unfiltered behavioral
    /// artifacts and its required scenarios are exactly the canonical set —
    /// no fewer and no different. This says nothing about the separate
    /// parsing suite required by [`PROFILE`].
    pub is_canonical: bool,
}

impl Coverage {
    /// Compare `canonical` (from [`scenario::canonical_required_ids`])
    /// against the required scenarios that actually ran.
    #[must_use]
    pub fn of(
        canonical: &std::collections::BTreeSet<String>,
        results: &[ScenarioResult],
        eligible_for_canonical_claim: bool,
    ) -> Coverage {
        let ran: std::collections::BTreeSet<&str> = results
            .iter()
            .filter(|r| r.required)
            .map(|r| r.id.as_str())
            .collect();
        let canonical_ran = canonical
            .iter()
            .filter(|id| ran.contains(id.as_str()))
            .count();
        // Comparing ids is necessary but not sufficient: a custom
        // `--scenarios` directory can reuse every canonical id while
        // replacing the assertions with vacuous steps. The CLI therefore
        // supplies an independent eligibility bit that is true only for the
        // embedded, unfiltered suite (spec §8.4's "unmodified artifacts"
        // condition).
        let is_canonical = eligible_for_canonical_claim
            && canonical_ran == canonical.len()
            && ran.len() == canonical.len();
        Coverage {
            canonical_total: canonical.len(),
            canonical_ran,
            is_canonical,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn result(id: &str, required: bool, outcome: Outcome) -> ScenarioResult {
        ScenarioResult {
            id: id.into(),
            name: id.into(),
            required,
            spec: "spec".into(),
            outcome,
            duration: Duration::ZERO,
        }
    }

    #[test]
    fn a_run_passes_only_when_every_required_scenario_passed() {
        let all_good = vec![
            result("a", true, Outcome::Pass),
            result("b", false, Outcome::Pass),
        ];
        assert_eq!(Verdict::of(&all_good).label(), "PASS");
        assert_eq!(Verdict::of(&all_good).exit_code(), 0);

        let one_failed = vec![
            result("a", true, Outcome::Pass),
            result(
                "b",
                true,
                Outcome::Fail(Box::new(exec::Failure {
                    step_index: 1,
                    step: "request GET /x".into(),
                    message: "nope".into(),
                    expected: vec![],
                    observed: vec![],
                })),
            ),
        ];
        assert_eq!(Verdict::of(&one_failed).label(), "FAIL");
        assert_eq!(Verdict::of(&one_failed).exit_code(), 1);

        let skipped = vec![result("a", true, Outcome::Skip("needs a token".into()))];
        assert_eq!(
            Verdict::of(&skipped).label(),
            "INCOMPLETE",
            "a required scenario that never ran is not a pass"
        );
        assert_eq!(Verdict::of(&skipped).exit_code(), 2);

        let optional_skipped = vec![
            result("a", true, Outcome::Pass),
            result("b", false, Outcome::Skip("future work".into())),
        ];
        assert_eq!(Verdict::of(&optional_skipped).label(), "PASS");
    }

    /// CHECK-03: `schema.json` says "Optional scenarios are reported but
    /// do not affect the verdict." A failed optional scenario must not
    /// flip the label to `FAIL`, and the run's exit code must stay `0`.
    #[test]
    fn an_optional_scenario_failure_does_not_change_the_verdict() {
        let optional_failed = vec![
            result("bhv-01", true, Outcome::Pass),
            result("bhv-02", true, Outcome::Pass),
            result(
                "bhv-99-optional",
                false,
                Outcome::Fail(Box::new(exec::Failure {
                    step_index: 1,
                    step: "request GET /x".into(),
                    message: "an optional assertion did not hold".into(),
                    expected: vec![],
                    observed: vec![],
                })),
            ),
        ];
        let verdict = Verdict::of(&optional_failed);
        assert_eq!(
            verdict.failed, 1,
            "the failure is still counted and reported"
        );
        assert_eq!(
            verdict.required_failed, 0,
            "but it must not be attributed to the required set"
        );
        assert_eq!(
            verdict.label(),
            "PASS",
            "an optional failure must not change the verdict"
        );
        assert_eq!(verdict.exit_code(), 0);

        // The mirror image: a failed *required* scenario alongside a
        // passing optional one must still fail the run, so this isn't just
        // "the verdict ignores `failed`" ignoring the required signal too.
        let required_failed = vec![
            result("bhv-01", true, Outcome::Pass),
            result(
                "bhv-02",
                true,
                Outcome::Fail(Box::new(exec::Failure {
                    step_index: 1,
                    step: "request GET /y".into(),
                    message: "nope".into(),
                    expected: vec![],
                    observed: vec![],
                })),
            ),
            result("bhv-99-optional", false, Outcome::Pass),
        ];
        assert_eq!(Verdict::of(&required_failed).label(), "FAIL");
        assert_eq!(Verdict::of(&required_failed).exit_code(), 1);
    }

    fn canonical(ids: &[&str]) -> std::collections::BTreeSet<String> {
        ids.iter().map(|s| (*s).to_string()).collect()
    }

    /// Spec §8.4 condition 4: the embedded bytes must be the published set.
    /// Editing one packaged scenario (or parsing-groups.json) without a
    /// reviewed identity change makes this fail, and makes the CLI ineligible.
    #[test]
    fn the_embedded_artifacts_are_the_published_artifact_set() {
        assert_eq!(scenario::EMBEDDED_ARTIFACT_SET_DIGEST, ARTIFACT_SET_DIGEST);
        assert!(embedded_artifacts_are_published());
    }

    #[test]
    fn coverage_is_canonical_only_for_the_exact_required_set() {
        let full = canonical(&["a", "b", "c"]);

        let complete = vec![
            result("a", true, Outcome::Pass),
            result("b", true, Outcome::Pass),
            result(
                "c",
                true,
                Outcome::Fail(Box::new(exec::Failure {
                    step_index: 1,
                    step: "x".into(),
                    message: "m".into(),
                    expected: vec![],
                    observed: vec![],
                })),
            ),
        ];
        let coverage = Coverage::of(&full, &complete, true);
        assert!(
            coverage.is_canonical,
            "outcome does not matter for coverage, only which scenarios ran"
        );
        assert_eq!(coverage.canonical_ran, 3);
        assert_eq!(coverage.canonical_total, 3);

        let filtered = vec![result("a", true, Outcome::Pass)];
        let coverage = Coverage::of(&full, &filtered, true);
        assert!(!coverage.is_canonical, "--filter narrows the run");
        assert_eq!(coverage.canonical_ran, 1);

        let custom_dir = vec![result("custom-1", true, Outcome::Pass)];
        let coverage = Coverage::of(&full, &custom_dir, false);
        assert!(
            !coverage.is_canonical,
            "a --scenarios override with different ids is not the canonical suite"
        );
        assert_eq!(coverage.canonical_ran, 0);
    }

    /// A custom directory can deliberately reuse all canonical ids. Identity
    /// by id is not identity by content: without the independent eligibility
    /// bit, schema-valid no-op scenarios could earn the named profile verdict
    /// while testing nothing.
    #[test]
    fn custom_artifacts_reusing_every_canonical_id_are_never_canonical() {
        let full = canonical(&["a", "b", "c"]);
        let forged = vec![
            result("a", true, Outcome::Pass),
            result("b", true, Outcome::Pass),
            result("c", true, Outcome::Pass),
        ];

        let coverage = Coverage::of(&full, &forged, false);
        assert_eq!(coverage.canonical_ran, 3, "all ids really did run");
        assert!(
            !coverage.is_canonical,
            "custom artifacts remain ineligible even when every id matches"
        );
    }
}
