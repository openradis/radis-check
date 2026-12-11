//! The interpreter: scenario steps in, evidence-carrying verdicts out.
//!
//! Every assertion this module can make is about something an operator could
//! have observed with `curl` and a packet capture — a status code, a header
//! field line, response bytes, or how many requests the origin was asked to
//! serve. Nothing reads the consumer's internals, and nothing depends on the
//! consumer being written in any particular language.

// CHECK-05: the workspace claims Rust 1.85, and let-chains require 1.88.
// clippy's `collapsible_if` otherwise pushes these nested `if let`s right
// back into let-chain syntax, so it is disabled here rather than let the
// MSRV claim quietly go false again.
#![allow(clippy::collapsible_if)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use crate::client::{HttpClient, HttpResponse};
use crate::origin::{OriginState, Program, READY_ROUTE};
use crate::scenario::{
    BurstExpect, Expect, HeaderExpect, InvalidateExpect, MAX_SLEEP_MS, Requirement, Scenario, Step,
    TokenSpec,
};

/// The out-of-band invalidation endpoint (spec §5.1).
pub const INVALIDATE_PATH: &str = "/.well-known/radis/invalidate";

/// Header fields quoted as evidence on every failure, when present.
const EVIDENCE_HEADERS: &[&str] = &[
    "cache-status",
    "age",
    "cache-control",
    "cdn-cache-control",
    "cache-groups",
    "www-authenticate",
];

/// What happened to one scenario.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// Every step held.
    Pass,
    /// A step did not hold; the failure carries the evidence.
    Fail(Box<Failure>),
    /// The runner lacks a capability needed to evaluate the scenario,
    /// including diagnostic syntax it cannot interpret (see the reason).
    Skip(String),
}

/// A failed step, with everything needed to argue about it.
#[derive(Debug, Clone)]
pub struct Failure {
    /// 1-based index of the step that failed.
    pub step_index: usize,
    /// The step's label, e.g. `request GET /bhv-01/resource`.
    pub step: String,
    /// One line saying what did not hold.
    pub message: String,
    /// The assertions this step made.
    pub expected: Vec<String>,
    /// What was actually on the wire.
    pub observed: Vec<String>,
}

/// One scenario's result.
#[derive(Debug, Clone)]
pub struct ScenarioResult {
    /// Stable scenario id.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Whether this scenario's failure fails the run.
    pub required: bool,
    /// Spec citation.
    pub spec: String,
    /// Verdict.
    pub outcome: Outcome,
    /// Wall-clock time the scenario took.
    pub duration: Duration,
}

impl ScenarioResult {
    /// Whether the scenario passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        matches!(self.outcome, Outcome::Pass)
    }
}

/// Drives scenarios against one consumer, through one origin.
pub struct Runner {
    origin: OriginState,
    origin_addr: SocketAddr,
    client: HttpClient,
    edge_url: String,
    token: Option<String>,
    run_id: String,
}

/// Keep a definite failed assertion distinct from an unsupported diagnostic.
/// The latter is incomplete evidence, not a grammar requirement added by
/// the runner to the profile's §3.4 SHOULD.
enum StepError {
    Failed(Failure),
    Unsupported(Failure),
}

impl StepError {
    fn into_outcome(self) -> Outcome {
        match self {
            Self::Failed(failure) => Outcome::Fail(Box::new(failure)),
            Self::Unsupported(failure) => Outcome::Skip(format!(
                "step {} ({}): {}; observed: {}",
                failure.step_index,
                failure.step,
                failure.message,
                failure.observed.join(" | ")
            )),
        }
    }
}

#[derive(Debug)]
enum AssertionError {
    Failed(String),
    Unsupported(String),
}

impl AssertionError {
    fn at_step(
        self,
        fail: &impl Fn(String, Vec<String>, Vec<String>) -> StepError,
        expected: Vec<String>,
        observed: Vec<String>,
    ) -> StepError {
        match self {
            Self::Failed(message) => fail(message, expected, observed),
            Self::Unsupported(message) => match fail(message, expected, observed) {
                StepError::Failed(failure) | StepError::Unsupported(failure) => {
                    StepError::Unsupported(failure)
                }
            },
        }
    }
}

/// A step either advances the scenario or ends it.
type StepResult = Result<(), StepError>;

/// Validate the consumer's HTTP origin before setup or network activity.
///
/// Accepts an empty path or one trailing slash, but no query, fragment or
/// userinfo. Error messages never echo potentially credential-bearing input.
/// Returns the origin without the optional trailing slash.
///
/// # Errors
/// An absolute HTTP URL with a nonempty authority and no extra components is required.
pub fn validate_consumer_url(value: &str) -> Result<String, String> {
    let uri: hyper::Uri = value
        .parse()
        .map_err(|_| "consumer URL must be an absolute HTTP origin".to_string())?;
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("consumer URL must not contain userinfo (username/password)".into());
    }
    if uri.scheme_str() != Some("http")
        || uri.authority().is_none()
        || uri.authority().is_some_and(|a| a.host().is_empty())
    {
        return Err("consumer URL must be an absolute HTTP origin".into());
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() || value.contains('#') {
        return Err(
            "consumer URL must be an HTTP origin without a non-root path, query or fragment".into(),
        );
    }
    Ok(format!(
        "http://{}",
        uri.authority().expect("authority checked")
    ))
}

impl Runner {
    /// Build a runner for `edge_url`, driving `origin`.
    ///
    /// # Errors
    /// Rejects invalid consumer origins, including paths, queries and userinfo,
    /// before constructing a client. See [`validate_consumer_url`].
    pub fn new(
        edge_url: &str,
        origin: OriginState,
        origin_addr: SocketAddr,
        token: Option<String>,
        request_timeout: Duration,
    ) -> Result<Self, String> {
        let edge_url = validate_consumer_url(edge_url)?;
        // A per-process nonce so a scenario is repeatable against a
        // long-lived edge: every request carries a cache-busting query
        // parameter, so nothing a previous run stored can answer this one.
        let run_id = format!(
            "{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        Ok(Runner {
            origin,
            origin_addr,
            client: HttpClient::new(request_timeout),
            edge_url,
            token,
            run_id,
        })
    }

    /// The origin's address, for the operator-facing banner.
    #[must_use]
    pub fn origin_addr(&self) -> SocketAddr {
        self.origin_addr
    }

    /// Poll until the consumer under test answers *and* the request reaches
    /// this origin — proving the whole path, not just that something is
    /// listening.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic naming the likeliest misconfiguration when the
    /// path does not come up within `timeout`.
    pub async fn wait_until_ready(
        &self,
        timeout: Duration,
        mut progress: impl FnMut(&str),
    ) -> Result<(), String> {
        self.origin.reset();
        let deadline = saturating_deadline(timeout);
        let mut attempt = 0u64;
        let mut last = String::from("no attempt made");
        let mut announced = Instant::now();
        loop {
            if Instant::now() >= deadline {
                return Err(format!(
                    "the consumer at {} did not become ready within {timeout:?}: {last}",
                    self.edge_url
                ));
            }
            attempt += 1;
            let url = format!(
                "{}{READY_ROUTE}?rc={}-ready-{attempt}",
                self.edge_url, self.run_id
            );
            let before = self.origin.hits(READY_ROUTE);
            match self.client.get(&url).await {
                Ok(response) if self.origin.hits(READY_ROUTE) > before => {
                    if response.status == 204 {
                        return Ok(());
                    }
                    last = format!(
                        "the request reached this origin, but the consumer rewrote the \
                         204 answer into {}",
                        response.status
                    );
                }
                Ok(response) => {
                    last = format!(
                        "{} answered {} but the request never reached this origin — is it \
                         proxying to {}?",
                        self.edge_url, response.status, self.origin_addr
                    );
                }
                Err(e) => last = e,
            }
            if announced.elapsed() >= Duration::from_secs(5) {
                progress(&format!("still waiting for {} — {last}", self.edge_url));
                announced = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Run one scenario end to end.
    pub async fn run_scenario(&self, scenario: &Scenario) -> ScenarioResult {
        let started = Instant::now();
        let outcome = self.execute(scenario).await;
        ScenarioResult {
            id: scenario.id.clone(),
            name: scenario.name.clone(),
            required: scenario.required,
            spec: scenario.spec.clone(),
            outcome,
            duration: started.elapsed(),
        }
    }

    async fn execute(&self, scenario: &Scenario) -> Outcome {
        for requirement in &scenario.requires {
            match requirement {
                Requirement::InvalidationAuthentication if self.token.is_none() => {
                    return Outcome::Skip(format!(
                        "needs invalidation authentication; radis-check's {} adapter is supplied \
                         with {} or RADIS_CHECK_INVALIDATE_TOKEN (spec §5.4: the endpoint has no \
                         unauthenticated mode)",
                        crate::INVALIDATION_AUTH_ADAPTER,
                        requirement.flag(),
                    ));
                }
                Requirement::InvalidationAuthentication => {}
                // Not a runner-side capability: see the variant's doc
                // comment. A scenario carrying it always runs.
                Requirement::InvalidationSecondaryOrigin => {}
            }
        }

        self.origin.reset();
        let mut in_flight: HashMap<String, JoinHandle<Result<HttpResponse, String>>> =
            HashMap::new();
        let mut outcome = Outcome::Pass;

        for (index, step) in scenario.steps.iter().enumerate() {
            let result = self
                .run_step(scenario, index + 1, step, &mut in_flight)
                .await;
            if let Err(error) = result {
                outcome = error.into_outcome();
                break;
            }
        }

        // Never leave a request from a finished scenario in flight: it would
        // land on the next scenario's origin counters.
        for (_, handle) in in_flight.drain() {
            handle.abort();
        }
        outcome
    }

    async fn run_step(
        &self,
        scenario: &Scenario,
        index: usize,
        step: &Step,
        in_flight: &mut HashMap<String, JoinHandle<Result<HttpResponse, String>>>,
    ) -> StepResult {
        let fail = |message: String, expected: Vec<String>, observed: Vec<String>| {
            StepError::Failed(Failure {
                step_index: index,
                step: step.label(),
                message,
                expected,
                observed,
            })
        };

        match step {
            Step::OriginProgram {
                route,
                status,
                headers,
                body,
                delay_ms,
            } => self
                .origin
                .program(
                    route,
                    Program {
                        status: *status,
                        // A `Multi` value expands to several (name, value)
                        // pairs sharing one name, in the order given — this
                        // is what lets a scenario program a response
                        // carrying repeated field lines (RFC 9110 §5.3).
                        headers: headers
                            .iter()
                            .flat_map(|(name, value)| {
                                value
                                    .lines()
                                    .into_iter()
                                    .map(move |line| (name.clone(), line.to_string()))
                            })
                            .collect(),
                        body: body.clone(),
                        delay: Duration::from_millis(*delay_ms),
                    },
                )
                .map_err(|message| fail(message, vec![], vec![])),

            Step::OriginHold { route } => {
                self.origin.hold(route);
                Ok(())
            }

            Step::OriginRelease { route } => {
                self.origin.release(route);
                Ok(())
            }

            Step::Request {
                method,
                path,
                headers,
                body,
                expect,
            } => {
                let url = self.url_for(scenario, path);
                let headers = flatten(headers);
                let before = self.origin.total();
                let response = self
                    .client
                    .send(method, &url, &headers, body.as_deref())
                    .await;
                let delta = self.origin.total().saturating_sub(before);
                let response = response
                    .map_err(|e| fail(e, describe(expect), vec![self.origin_evidence()]))?;
                self.check(expect, &response, Some(delta)).map_err(|error| {
                    error.at_step(
                        &fail,
                        describe(expect),
                        self.observe(&response, Some(delta), expect),
                    )
                })
            }

            Step::RequestBegin {
                id,
                method,
                path,
                headers,
                body,
            } => {
                let url = self.url_for(scenario, path);
                let headers = flatten(headers);
                let client = self.client.clone();
                let method = method.clone();
                let body = body.clone();
                let handle = tokio::spawn(async move {
                    client.send(&method, &url, &headers, body.as_deref()).await
                });
                insert_in_flight(in_flight, id.clone(), handle).map_err(|message| {
                    fail(message, vec!["unique request-begin ids".into()], vec![])
                })
            }

            Step::RequestAwait {
                id,
                expect,
                allow_transport_error,
            } => {
                if expect.origin_delta.is_some() || expect.origin_delta_max.is_some() {
                    return Err(fail(
                        "origin_delta cannot be attributed to an asynchronous request; \
                         bracket the async region with expect-origin-hits instead"
                            .into(),
                        vec![],
                        vec![],
                    ));
                }
                let Some(handle) = in_flight.remove(id) else {
                    return Err(fail(
                        format!("no request is in flight under the id {id:?}"),
                        vec![],
                        vec![],
                    ));
                };
                let response = handle.await.map_err(|e| {
                    fail(
                        format!("the in-flight request panicked: {e}"),
                        vec![],
                        vec![],
                    )
                })?;
                let response = match response {
                    Ok(response) => response,
                    Err(_) if *allow_transport_error => return Ok(()),
                    Err(e) => return Err(fail(e, describe(expect), vec![self.origin_evidence()])),
                };
                self.check(expect, &response, None).map_err(|error| {
                    error.at_step(
                        &fail,
                        describe(expect),
                        self.observe(&response, None, expect),
                    )
                })
            }

            Step::AwaitResponse {
                method,
                path,
                headers,
                expect,
                timeout_ms,
            } => {
                if expect.origin_delta.is_some() || expect.origin_delta_max.is_some() {
                    return Err(fail(
                        "origin_delta cannot be asserted while polling; use \
                         expect-origin-hits after the await instead"
                            .into(),
                        vec![],
                        vec![],
                    ));
                }
                let url = self.url_for(scenario, path);
                let headers = flatten(headers);
                let deadline = Instant::now() + Duration::from_millis(*timeout_ms);
                loop {
                    let result = self.client.send(method, &url, &headers, None).await;
                    let expired = Instant::now() >= deadline;
                    match result {
                        Ok(response) if check_cache_status(&response).is_err() => {
                            return Err(fail(
                                check_cache_status(&response).unwrap_err(),
                                describe(expect),
                                self.observe(&response, None, expect),
                            ));
                        }
                        Ok(response) => match self.check(expect, &response, None) {
                            Ok(()) => return Ok(()),
                            Err(error) if expired => {
                                return Err(error.at_step(
                                    &fail,
                                    describe(expect),
                                    self.observe(&response, None, expect),
                                ));
                            }
                            Err(_) => {}
                        },
                        Err(error) if expired => {
                            return Err(fail(
                                error,
                                describe(expect),
                                vec![self.origin_evidence()],
                            ));
                        }
                        Err(_) => {}
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }

            Step::Burst {
                method,
                path,
                count,
                expect,
            } => {
                self.run_burst(scenario, method, path, *count, expect, &fail)
                    .await
            }

            Step::Invalidate {
                groups,
                header,
                header_lines,
                origin,
                origin_header,
                origin_lines,
                token,
                expect,
            } => {
                self.run_invalidate(
                    InvalidateFields {
                        groups: groups.as_deref(),
                        header: header.as_deref(),
                        header_lines: header_lines.as_deref(),
                        origin: origin.as_deref(),
                        origin_header: origin_header.as_deref(),
                        origin_lines: origin_lines.as_deref(),
                    },
                    *token,
                    expect,
                    &fail,
                )
                .await
            }

            Step::AwaitOriginHits {
                route,
                count,
                timeout_ms,
            } => {
                let deadline = Instant::now() + Duration::from_millis(*timeout_ms);
                loop {
                    if self.origin.hits(route) >= *count {
                        return Ok(());
                    }
                    if Instant::now() >= deadline {
                        return Err(fail(
                            format!(
                                "the origin saw {} request(s) for {route} in {timeout_ms}ms, \
                                 expected at least {count}",
                                self.origin.hits(route)
                            ),
                            vec![format!("origin hits for {route}: >= {count}")],
                            vec![self.origin_evidence()],
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }

            Step::ExpectOriginHits { route, count } => {
                let observed = self.origin.hits(route);
                if observed == *count {
                    Ok(())
                } else {
                    Err(fail(
                        format!(
                            "the origin served {observed} request(s) for {route}, expected exactly {count}"
                        ),
                        vec![format!("origin hits for {route}: == {count}")],
                        vec![self.origin_evidence()],
                    ))
                }
            }

            Step::Sleep { ms, reason } => {
                if *ms > MAX_SLEEP_MS {
                    return Err(fail(
                        format!("a scenario may not sleep for {ms}ms (cap: {MAX_SLEEP_MS}ms)"),
                        vec![],
                        vec![],
                    ));
                }
                let _ = reason;
                tokio::time::sleep(Duration::from_millis(*ms)).await;
                Ok(())
            }
        }
    }

    async fn run_burst(
        &self,
        scenario: &Scenario,
        method: &str,
        path: &str,
        count: usize,
        expect: &BurstExpect,
        fail: &impl Fn(String, Vec<String>, Vec<String>) -> StepError,
    ) -> StepResult {
        let url = self.url_for(scenario, path);
        let before = self.origin.total();
        let barrier = Arc::new(tokio::sync::Barrier::new(count));
        let mut tasks = Vec::with_capacity(count);
        for _ in 0..count {
            let client = self.client.clone();
            let url = url.clone();
            let method = method.to_string();
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                client.send(&method, &url, &[], None).await
            }));
        }

        let mut statuses: Vec<u16> = Vec::with_capacity(count);
        let mut bodies: Vec<bytes::Bytes> = Vec::with_capacity(count);
        let mut errors: Vec<String> = Vec::new();
        for task in tasks {
            match task.await {
                Ok(Ok(response)) => {
                    if let Err(reason) = check_cache_status(&response) {
                        errors.push(reason);
                    }
                    statuses.push(response.status);
                    bodies.push(response.body);
                }
                Ok(Err(e)) => errors.push(e),
                Err(e) => errors.push(format!("burst task panicked: {e}")),
            }
        }
        let delta = self.origin.total().saturating_sub(before);

        let expected = describe_burst(expect, count);
        let mut distinct: Vec<&bytes::Bytes> = bodies.iter().collect();
        distinct.sort();
        distinct.dedup();
        let mut observed = vec![
            format!("{} response(s), {} error(s)", statuses.len(), errors.len()),
            format!(
                "distinct bodies: {} ({})",
                distinct.len(),
                distinct
                    .iter()
                    .take(3)
                    .map(|b| describe_body(b, 40, self.token.as_deref()))
                    .collect::<Vec<_>>()
                    .join(" | ")
            ),
            format!("origin requests during this step: {delta}"),
            self.origin_evidence(),
        ];
        if let Some(e) = errors.first() {
            observed.push(format!("first error: {e}"));
        }

        if !errors.is_empty() {
            return Err(fail(
                format!("{} of {count} requests did not complete", errors.len()),
                expected,
                observed,
            ));
        }
        if let Some(want) = expect.status {
            if let Some(bad) = statuses.iter().find(|s| **s != want) {
                return Err(fail(
                    format!("expected every request to answer {want}, saw {bad}"),
                    expected,
                    observed,
                ));
            }
        }
        if expect.same_body && distinct.len() > 1 {
            return Err(fail(
                format!(
                    "every request must observe the same representation, saw {} distinct bodies",
                    distinct.len()
                ),
                expected,
                observed,
            ));
        }
        if let Some(want) = expect.origin_delta {
            if delta != want {
                return Err(fail(
                    format!(
                        "expected the origin to serve exactly {want} request(s), it served {delta}"
                    ),
                    expected,
                    observed,
                ));
            }
        }
        if let Some(max) = expect.origin_delta_max {
            if delta > max {
                return Err(fail(
                    format!(
                        "expected the origin to serve at most {max} request(s), it served {delta}"
                    ),
                    expected,
                    observed,
                ));
            }
        }
        Ok(())
    }

    async fn run_invalidate(
        &self,
        fields: InvalidateFields<'_>,
        token: TokenSpec,
        expect: &InvalidateExpect,
        fail: &impl Fn(String, Vec<String>, Vec<String>) -> StepError,
    ) -> StepResult {
        let url = format!("{}{INVALIDATE_PATH}", self.edge_url);

        let group_lines = match group_field_lines(fields.groups, fields.header, fields.header_lines)
        {
            Ok(lines) => lines,
            Err(message) => return Err(fail(message.into(), vec![], vec![])),
        };
        let origin_lines = match origin_field_lines(
            fields.origin,
            fields.origin_header,
            fields.origin_lines,
            &self.edge_url,
        ) {
            Ok(lines) => lines,
            Err(message) => return Err(fail(message.into(), vec![], vec![])),
        };

        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(lines) = &group_lines {
            for line in lines {
                headers.push(("cache-group-invalidation".into(), line.clone()));
            }
        }
        if let Some(lines) = &origin_lines {
            for line in lines {
                headers.push(("radis-invalidation-origin".into(), line.clone()));
            }
        }
        match token {
            TokenSpec::Valid => {
                if let Some(token) = &self.token {
                    headers.push(("authorization".into(), format!("Bearer {token}")));
                }
            }
            TokenSpec::Wrong => headers.push((
                "authorization".into(),
                "Bearer radis-check-definitely-not-the-token".into(),
            )),
            TokenSpec::None => {}
        }
        let expected = describe_invalidate(
            expect,
            group_lines.as_deref(),
            origin_lines.as_deref(),
            token,
        );

        let response = self
            .client
            .send("POST", &url, &headers, None)
            .await
            .map_err(|e| fail(e, expected.clone(), vec![]))?;

        check_cache_status(&response).map_err(|reason| {
            fail(
                reason,
                expected.clone(),
                response.header_lines(EVIDENCE_HEADERS),
            )
        })?;
        let ok = match (expect.status, &expect.status_in) {
            (Some(want), _) => response.status == want,
            (None, Some(allowed)) => allowed.contains(&response.status),
            (None, None) => true,
        };
        if ok {
            return Ok(());
        }
        let mut observed = vec![format!("status: {}", response.status)];
        observed.extend(response.header_lines(EVIDENCE_HEADERS));
        if !response.body.is_empty() {
            observed.push(format!(
                "body: {}",
                describe_body(&response.body, 200, self.token.as_deref())
            ));
        }
        Err(fail(
            format!(
                "the invalidation endpoint answered {} (spec §5.3)",
                response.status
            ),
            expected,
            observed,
        ))
    }

    fn url_for(&self, scenario: &Scenario, path: &str) -> String {
        let separator = if path.contains('?') { '&' } else { '?' };
        format!(
            "{}{path}{separator}rc={}-{}",
            self.edge_url, self.run_id, scenario.id
        )
    }

    fn origin_evidence(&self) -> String {
        let table = self.origin.hit_table();
        let rendered = table
            .iter()
            .filter(|(route, _)| route != READY_ROUTE)
            .map(|(route, hits)| format!("{route}={hits}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!("origin hits: [{rendered}]")
    }

    /// Evaluate definite observations first. Unsupported diagnostics must
    /// not hide an established body, status, header or origin-counter failure.
    fn check(
        &self,
        expect: &Expect,
        response: &HttpResponse,
        delta: Option<u64>,
    ) -> Result<(), AssertionError> {
        check_cache_status(response).map_err(AssertionError::Failed)?;
        self.check_observations(expect, response, delta)
            .map_err(AssertionError::Failed)?;
        let mut unsupported = None;
        for header in &expect.headers {
            let Some(want) = header.cache_status_hit else {
                continue;
            };
            // Scenario loading enforces both constraints. Keep direct API
            // construction from silently applying the matcher elsewhere.
            if !header.present || !header.name.eq_ignore_ascii_case("cache-status") {
                return Err(AssertionError::Failed(
                    "cache_status_hit requires a present Cache-Status field".into(),
                ));
            }
            let value = response.header("cache-status").expect("presence checked");
            match crate::cache_status::has_hit(&value) {
                Ok(actual) if actual != want => {
                    return Err(AssertionError::Failed(format!(
                        "expected cache-status hit claim {want}, observed {actual}: {value}"
                    )));
                }
                Ok(_) => {}
                Err(reason) => {
                    unsupported.get_or_insert_with(|| {
                        format!(
                            "cannot evaluate cache-status hit claim: {reason}; \
                         diagnostic grammar is a profile §3.4 SHOULD, not a new MUST; \
                         cache-status: {value}"
                        )
                    });
                }
            }
        }
        unsupported.map_or(Ok(()), |reason| Err(AssertionError::Unsupported(reason)))
    }

    fn check_observations(
        &self,
        expect: &Expect,
        response: &HttpResponse,
        delta: Option<u64>,
    ) -> Result<(), String> {
        if let Some(want) = expect.status {
            if response.status != want {
                return Err(format!(
                    "expected status {want}, observed {}",
                    response.status
                ));
            }
        }
        if let Some(allowed) = &expect.status_in {
            if !allowed.contains(&response.status) {
                return Err(format!(
                    "expected status in {allowed:?}, observed {}",
                    response.status
                ));
            }
        }
        if let Some(class) = &expect.status_class {
            let matches = class
                .strip_suffix("xx")
                .and_then(|digit| digit.parse::<u16>().ok())
                .is_some_and(|digit| response.status / 100 == digit);
            if !matches {
                return Err(format!(
                    "expected a {class} status, observed {}",
                    response.status
                ));
            }
        }
        if let Some(want) = &expect.body {
            if response.body.as_ref() != want.as_bytes() {
                return Err(format!(
                    "expected body {:?}, observed {:?}",
                    truncate(want, 120),
                    describe_body(&response.body, 120, self.token.as_deref())
                ));
            }
        }
        if let Some(needle) = &expect.body_contains {
            if !body_contains(&response.body, needle.as_bytes()) {
                return Err(format!(
                    "expected the body to contain {needle:?}, observed {:?}",
                    describe_body(&response.body, 120, self.token.as_deref())
                ));
            }
        }
        if let Some(needle) = &expect.body_not_contains {
            if body_contains(&response.body, needle.as_bytes()) {
                return Err(format!(
                    "expected the body not to contain {needle:?}, observed {:?}",
                    describe_body(&response.body, 120, self.token.as_deref())
                ));
            }
        }
        if let Some(pattern) = &expect.body_matches {
            let regex = compile(pattern)?;
            let text = std::str::from_utf8(&response.body)
                .map_err(|_| "body_matches requires a valid UTF-8 body".to_string())?;
            if !regex.is_match(text) {
                return Err(format!(
                    "expected the body to match /{pattern}/, observed {:?}",
                    describe_body(&response.body, 120, self.token.as_deref())
                ));
            }
        }
        for header in &expect.headers {
            check_header(header, response)?;
        }
        if let Some(want) = expect.origin_delta {
            let observed = delta.ok_or("origin_delta is not available for this step")?;
            if observed != want {
                return Err(format!(
                    "expected the origin to serve exactly {want} request(s) for this request, \
                     it served {observed}"
                ));
            }
        }
        if let Some(max) = expect.origin_delta_max {
            let observed = delta.ok_or("origin_delta_max is not available for this step")?;
            if observed > max {
                return Err(format!(
                    "expected the origin to serve at most {max} request(s) for this request, \
                     it served {observed}"
                ));
            }
        }
        Ok(())
    }

    fn observe(&self, response: &HttpResponse, delta: Option<u64>, expect: &Expect) -> Vec<String> {
        let mut lines = vec![format!("status: {}", response.status)];
        let mut names: Vec<String> = EVIDENCE_HEADERS.iter().map(|n| (*n).to_string()).collect();
        for header in &expect.headers {
            let name = header.name.to_ascii_lowercase();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        for name in &names {
            match response.header(name) {
                Some(value) => lines.push(format!("{name}: {value}")),
                None if expect
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case(name)) =>
                {
                    lines.push(format!("{name}: <absent>"));
                }
                None => {}
            }
        }
        lines.push(format!(
            "body: {}",
            describe_body(&response.body, 200, self.token.as_deref())
        ));
        if let Some(delta) = delta {
            lines.push(format!("origin requests during this step: {delta}"));
        }
        lines.push(self.origin_evidence());
        let unprogrammed = self.origin.unprogrammed();
        if !unprogrammed.is_empty() {
            lines.push(format!(
                "requests to unprogrammed origin routes: {unprogrammed:?}"
            ));
        }
        lines
    }
}

fn body_contains(body: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || body.windows(needle.len()).any(|part| part == needle)
}

/// Render consumer-supplied body bytes as evidence. The invalidation token is
/// redacted *before* truncation and Debug escaping: either transformation
/// can otherwise turn a reflected credential into a form (a cut-off prefix,
/// or `\"`/`\\` escapes) that the exact-match output redactor cannot see.
fn describe_body(body: &[u8], limit: usize, token: Option<&str>) -> String {
    match std::str::from_utf8(body) {
        Ok(text) => truncate(
            &crate::report::redact_invalidation_token(text, token),
            limit,
        ),
        // Do not hex-encode arbitrary content into the report: an echoed
        // credential could then bypass the report's plain-text redactor.
        Err(_) => format!("non-UTF-8 body ({} bytes)", body.len()),
    }
}

fn check_cache_status(response: &HttpResponse) -> Result<(), String> {
    if let Some(value) = response.header("cache-status") {
        if crate::cache_status::contradicts_hit(&value) {
            return Err(format!(
                "contradictory Cache-Status: one cache claims both hit and fwd: {value}"
            ));
        }
    }
    Ok(())
}

fn check_header(expect: &HeaderExpect, response: &HttpResponse) -> Result<(), String> {
    let name = expect.name.to_ascii_lowercase();
    let value = response.header(&name);
    match (&value, expect.present) {
        (None, true) => {
            return Err(format!(
                "expected the {name} header field to be present, it was absent"
            ));
        }
        (Some(value), false) => {
            return Err(format!(
                "expected no {name} header field, observed {name}: {value}"
            ));
        }
        (None, false) => return Ok(()),
        (Some(_), true) => {}
    }
    let value = value.expect("present");
    if let Some(needle) = &expect.contains {
        if !value.contains(needle.as_str()) {
            return Err(format!(
                "expected {name} to contain {needle:?}, observed {name}: {value}"
            ));
        }
    }
    if let Some(needle) = &expect.not_contains {
        if value.contains(needle.as_str()) {
            return Err(format!(
                "expected {name} not to contain {needle:?}, observed {name}: {value}"
            ));
        }
    }
    if let Some(pattern) = &expect.matches {
        let regex = compile(pattern)?;
        if !regex.is_match(&value) {
            return Err(format!(
                "expected {name} to match /{pattern}/, observed {name}: {value}"
            ));
        }
    }
    if let Some(pattern) = &expect.not_matches {
        let regex = compile(pattern)?;
        if regex.is_match(&value) {
            return Err(format!(
                "expected {name} not to match /{pattern}/, observed {name}: {value}"
            ));
        }
    }
    Ok(())
}

/// Register `handle` as the in-flight request under `id`.
///
/// CHECK-06: if `id` already named a request, that previous [`JoinHandle`]
/// is displaced from the map. Dropping a `JoinHandle` alone does **not**
/// cancel its task — it detaches it, letting a request from a scenario
/// window that has already moved on keep running in the background and
/// land its effects (most importantly, an origin hit) on a *later* step or
/// scenario's counters. `.abort()` it explicitly instead, and report the
/// clash as a scenario error either way — two requests sharing one id is
/// always a scenario bug, whether or not the abort matters this time.
fn insert_in_flight(
    in_flight: &mut HashMap<String, JoinHandle<Result<HttpResponse, String>>>,
    id: String,
    handle: JoinHandle<Result<HttpResponse, String>>,
) -> Result<(), String> {
    if let Some(previous) = in_flight.insert(id.clone(), handle) {
        previous.abort();
        return Err(format!("two requests are in flight under the id {id:?}"));
    }
    Ok(())
}

/// `Instant::now() + timeout` without the panic: `Instant` addition panics
/// on overflow, and `--ready-timeout-secs` (CHECK-06) is a plain `u64` from
/// the command line — nothing stops an operator (or a fuzzed/scripted
/// invocation) from passing `u64::MAX` seconds. `checked_add` degrades to a
/// deadline centuries away instead of panicking; that is still
/// functionally "wait until told otherwise" for any real run, since no
/// scenario suite takes anywhere near that long.
fn saturating_deadline(timeout: Duration) -> Instant {
    const FAR_FUTURE: Duration = Duration::from_secs(60 * 60 * 24 * 365 * 100); // ~100 years
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + FAR_FUTURE)
}

fn compile(pattern: &str) -> Result<regex_lite::Regex, String> {
    regex_lite::Regex::new(pattern)
        .map_err(|e| format!("the scenario's pattern /{pattern}/ is not a valid regex: {e}"))
}

/// Serialize one value as an RFC 9651 `sf-string` Item.
///
/// Hand-rolled on purpose: a conformance runner that built this field with
/// the same codec as the implementation under test could not catch a bug
/// they share.
fn sf_string_item(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Serialize group names as an RFC 9651 List of `sf-string`.
fn sf_list(groups: &[String]) -> String {
    groups
        .iter()
        .map(|group| sf_string_item(group))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The raw fields an `invalidate` step carries, borrowed from [`Step`].
///
/// Bundled into one struct so [`Runner::run_invalidate`] does not need a
/// clippy-tripping wall of parameters — this is a plain reader for the six
/// mutually-exclusive-in-pairs fields the scenario DSL allows.
struct InvalidateFields<'a> {
    groups: Option<&'a [String]>,
    header: Option<&'a str>,
    header_lines: Option<&'a [String]>,
    origin: Option<&'a str>,
    origin_header: Option<&'a str>,
    origin_lines: Option<&'a [String]>,
}

/// `${consumer_origin}` expands to the URI origin the runner's own requests
/// reach the consumer at — see `conformance/behavior/README.md`.
fn expand_consumer_origin(value: &str, consumer_origin: &str) -> String {
    value.replace("${consumer_origin}", consumer_origin)
}

/// Decide what `Cache-Group-Invalidation` field line(s), if any, an
/// `invalidate` step sends: `None` for no field at all, otherwise one line
/// per element, sent in order and never combined by the client — that
/// combining is exactly what the consumer under test must do itself (spec
/// §3.3.1 rule 8).
///
/// `schema.json`'s `allOf`/`not` rules already reject a scenario file that
/// sets more than one of `groups`, `header` and `header_lines` — this is a
/// defense-in-depth check for a scenario loaded without going through that
/// validation (e.g. a hand-built `Step` value in a test).
fn group_field_lines(
    groups: Option<&[String]>,
    header: Option<&str>,
    header_lines: Option<&[String]>,
) -> Result<Option<Vec<String>>, &'static str> {
    match (groups, header, header_lines) {
        (None, None, None) => Ok(None),
        (Some(groups), None, None) => Ok(Some(vec![sf_list(groups)])),
        (None, Some(header), None) => Ok(Some(vec![header.to_string()])),
        (None, None, Some(lines)) => Ok(Some(lines.to_vec())),
        _ => Err(
            "an invalidate step sets more than one of `groups`, `header` and `header_lines`; \
             they are mutually exclusive",
        ),
    }
}

/// As [`group_field_lines`], for `RADIS-Invalidation-Origin` (spec §5.2.1):
/// `origin` is serialized as a single `sf-string` Item, `origin_header` is
/// sent verbatim, and `origin_lines` sends each element as its own field
/// line — the shape a scenario needs to prove the consumer rejects a
/// repeated line rather than combining it, the deliberate asymmetry with
/// `Cache-Group-Invalidation` on the same request. `${consumer_origin}` is
/// expanded in every case.
fn origin_field_lines(
    origin: Option<&str>,
    origin_header: Option<&str>,
    origin_lines: Option<&[String]>,
    consumer_origin: &str,
) -> Result<Option<Vec<String>>, &'static str> {
    match (origin, origin_header, origin_lines) {
        (None, None, None) => Ok(None),
        (Some(origin), None, None) => Ok(Some(vec![sf_string_item(&expand_consumer_origin(
            origin,
            consumer_origin,
        ))])),
        (None, Some(header), None) => {
            Ok(Some(vec![expand_consumer_origin(header, consumer_origin)]))
        }
        (None, None, Some(lines)) => Ok(Some(
            lines
                .iter()
                .map(|line| expand_consumer_origin(line, consumer_origin))
                .collect(),
        )),
        _ => Err(
            "an invalidate step sets more than one of `origin`, `origin_header` and \
             `origin_lines`; they are mutually exclusive",
        ),
    }
}

fn flatten(headers: &std::collections::BTreeMap<String, String>) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return format!("{text:?}");
    }
    let head: String = text.chars().take(limit).collect();
    format!("{head:?}… ({} bytes total)", text.len())
}

fn describe(expect: &Expect) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(status) = expect.status {
        lines.push(format!("status: {status}"));
    }
    if let Some(allowed) = &expect.status_in {
        lines.push(format!("status in: {allowed:?}"));
    }
    if let Some(class) = &expect.status_class {
        lines.push(format!("status class: {class}"));
    }
    if let Some(body) = &expect.body {
        lines.push(format!("body: {}", truncate(body, 120)));
    }
    if let Some(needle) = &expect.body_contains {
        lines.push(format!("body contains: {needle:?}"));
    }
    if let Some(needle) = &expect.body_not_contains {
        lines.push(format!("body does not contain: {needle:?}"));
    }
    if let Some(pattern) = &expect.body_matches {
        lines.push(format!("body matches: /{pattern}/"));
    }
    for header in &expect.headers {
        let name = header.name.to_ascii_lowercase();
        if !header.present {
            lines.push(format!("{name}: absent"));
            continue;
        }
        let mut clauses = Vec::new();
        if let Some(needle) = &header.contains {
            clauses.push(format!("contains {needle:?}"));
        }
        if let Some(needle) = &header.not_contains {
            clauses.push(format!("does not contain {needle:?}"));
        }
        if let Some(pattern) = &header.matches {
            clauses.push(format!("matches /{pattern}/"));
        }
        if let Some(pattern) = &header.not_matches {
            clauses.push(format!("does not match /{pattern}/"));
        }
        if let Some(want) = header.cache_status_hit {
            clauses.push(format!("structured hit claim: {want}"));
        }
        if clauses.is_empty() {
            clauses.push("present".into());
        }
        lines.push(format!("{name}: {}", clauses.join(", ")));
    }
    if let Some(delta) = expect.origin_delta {
        lines.push(format!("origin requests during this step: {delta}"));
    }
    if let Some(max) = expect.origin_delta_max {
        lines.push(format!("origin requests during this step: <= {max}"));
    }
    lines
}

fn describe_burst(expect: &BurstExpect, count: usize) -> Vec<String> {
    let mut lines = vec![format!("{count} simultaneous requests")];
    if let Some(status) = expect.status {
        lines.push(format!("every response: {status}"));
    }
    if expect.same_body {
        lines.push("every response carries the same representation".into());
    }
    if let Some(delta) = expect.origin_delta {
        lines.push(format!("origin requests during this step: {delta}"));
    }
    if let Some(max) = expect.origin_delta_max {
        lines.push(format!("origin requests during this step: <= {max}"));
    }
    lines
}

/// Append a human description of the field line(s) an `invalidate` step
/// sends (or does not send) under `name` to `lines`.
fn describe_field_lines(lines: &mut Vec<String>, name: &str, values: Option<&[String]>) {
    match values {
        None => lines.push(format!("no {name} field")),
        Some([one]) => lines.push(format!("{name}: {one}")),
        Some(values) => {
            for (index, value) in values.iter().enumerate() {
                lines.push(format!("{name} line {}: {value}", index + 1));
            }
        }
    }
}

fn describe_invalidate(
    expect: &InvalidateExpect,
    group_lines: Option<&[String]>,
    origin_lines: Option<&[String]>,
    token: TokenSpec,
) -> Vec<String> {
    let mut lines = vec![format!("POST {INVALIDATE_PATH}")];
    describe_field_lines(&mut lines, "cache-group-invalidation", group_lines);
    describe_field_lines(&mut lines, "radis-invalidation-origin", origin_lines);
    lines.push(format!(
        "credential: {}",
        match token {
            TokenSpec::Valid => "the operator's token",
            TokenSpec::Wrong => "a token the consumer never issued",
            TokenSpec::None => "none",
        }
    ));
    if let Some(status) = expect.status {
        lines.push(format!("status: {status}"));
    }
    if let Some(allowed) = &expect.status_in {
        lines.push(format!("status in: {allowed:?}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_rejects_non_origin_urls_without_network() {
        let addr = "127.0.0.1:9".parse().unwrap();
        for url in [
            "http://example.test/prefix",
            "http://example.test/?a=1",
            "http://example.test/#x",
            "http://user:secret@example.test",
            "https://example.test",
        ] {
            let result = Runner::new(
                url,
                OriginState::default(),
                addr,
                None,
                Duration::from_secs(1),
            );
            assert!(result.is_err(), "{url}");
            assert!(!result.err().unwrap().contains("secret"));
        }
        for url in [
            "http://example.test",
            "http://example.test/",
            "http://[::1]:8080/",
        ] {
            let runner = Runner::new(
                url,
                OriginState::default(),
                addr,
                None,
                Duration::from_secs(1),
            )
            .unwrap();
            assert!(!runner.edge_url.ends_with('/'));
        }
    }

    async fn check_wire_bodies(bodies: Vec<Vec<u8>>, step: serde_json::Value) -> Outcome {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in bodies {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(head.as_bytes()).await.unwrap();
                socket.write_all(&body).await.unwrap();
            }
        });
        let runner = Runner::new(
            &format!("http://{addr}"),
            OriginState::default(),
            addr,
            None,
            Duration::from_secs(2),
        )
        .expect("valid consumer origin");
        let scenario = serde_json::from_value(serde_json::json!({
            "id": "bhv-00-wire-bytes", "name": "wire bytes", "required": true,
            "spec": "checker observations", "rationale": "Do not normalize body evidence",
            "steps": [step]
        }))
        .unwrap();
        let result = runner.run_scenario(&scenario).await;
        server.await.unwrap();
        result.outcome
    }

    #[tokio::test]
    async fn same_body_compares_wire_bytes_including_non_utf8() {
        for (bodies, equal) in [
            (vec![vec![0x80], vec![0x81]], false),
            (vec![vec![0x80], vec![0x80]], true),
            (vec![b"a".to_vec(), b"b".to_vec()], false),
            (vec![b"a".to_vec(), b"a".to_vec()], true),
        ] {
            let outcome = check_wire_bodies(
                bodies,
                serde_json::json!({
                    "step": "burst", "path": "/bytes", "count": 2,
                    "expect": { "status": 200, "same_body": true }
                }),
            )
            .await;
            assert!(
                matches!(
                    (&outcome, equal),
                    (Outcome::Pass, true) | (Outcome::Fail(_), false)
                ),
                "{outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn replacement_characters_cannot_hide_wire_body_mismatches() {
        for (body, equal) in [(vec![0x80], false), ("\u{fffd}".as_bytes().to_vec(), true)] {
            let outcome = check_wire_bodies(
                vec![body],
                serde_json::json!({
                    "step": "request", "path": "/bytes",
                    "expect": { "status": 200, "body": "\u{fffd}" }
                }),
            )
            .await;
            assert!(
                matches!(
                    (&outcome, equal),
                    (Outcome::Pass, true) | (Outcome::Fail(_), false)
                ),
                "{outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn text_body_assertions_do_not_match_lossy_replacements() {
        for (expect, passes) in [
            (serde_json::json!({ "body_contains": "\u{fffd}" }), false),
            (serde_json::json!({ "body_not_contains": "\u{fffd}" }), true),
            (serde_json::json!({ "body_contains": "" }), true),
            (serde_json::json!({ "body_matches": ".*" }), false),
        ] {
            let outcome = check_wire_bodies(
                vec![vec![0x80]],
                serde_json::json!({
                    "step": "request", "path": "/bytes", "expect": expect
                }),
            )
            .await;
            assert!(
                matches!(
                    (&outcome, passes),
                    (Outcome::Pass, true) | (Outcome::Fail(_), false)
                ),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn non_utf8_report_evidence_does_not_encode_reflected_credentials() {
        let body = b"\x80Bearer credential-canary";
        assert_eq!(describe_body(body, 200, None), "non-UTF-8 body (25 bytes)");
    }

    fn response(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: bytes::Bytes::copy_from_slice(body.as_bytes()),
        }
    }

    fn runner() -> Runner {
        Runner::new(
            "http://127.0.0.1:1/",
            OriginState::default(),
            "127.0.0.1:1".parse().unwrap(),
            Some("t".into()),
            Duration::from_secs(1),
        )
        .expect("valid consumer origin")
    }

    #[test]
    fn truthfulness_is_checked_without_an_explicit_hit_assertion() {
        let r = runner();
        let expectation = Expect::default();
        assert!(matches!(r.check(&expectation, &response(200,
            &[("cache-status", "first;hit"), ("cache-status", "second;hit;fwd=miss")], "ok"), None),
            Err(AssertionError::Failed(message)) if message.contains("contradictory")));
        assert!(
            r.check(
                &expectation,
                &response(
                    200,
                    &[
                        ("cache-status", "upstream;hit"),
                        ("cache-status", "downstream;fwd=miss")
                    ],
                    "ok"
                ),
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn bhv_12_allows_original_completion_but_rejects_later_reuse() {
        // Exercise the actual embedded artifact's assertions: "may finish"
        // must accept both the original response and an early replacement.
        // Neither choice permits a later reader to receive the fenced body.
        let scenario = crate::scenario::embedded()
            .unwrap()
            .into_iter()
            .find(|s| s.id == "bhv-12-invalidation-fences-an-in-flight-fill")
            .unwrap();
        let original = scenario
            .steps
            .iter()
            .find_map(|step| match step {
                Step::RequestAwait { id, expect, .. } if id == "fill" => Some(expect),
                _ => None,
            })
            .unwrap();
        let later: Vec<_> = scenario
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Request { expect, .. } => Some(expect),
                _ => None,
            })
            .collect();
        assert_eq!(later.len(), 2);
        let r = runner();
        for body in ["pre-fence", "post-fence"] {
            assert!(r.check(original, &response(200, &[], body), None).is_ok());
        }
        assert!(
            r.check(original, &response(503, &[], "aborted"), None)
                .is_ok()
        );
        // The replacement may be fetched on this read or have been fetched
        // for the original request. A hit is legitimate only for post-fence.
        for (status, delta) in [("cache; fwd=miss; stored", 1), ("cache; hit", 0)] {
            let fields = [("cache-status", status)];
            assert!(
                r.check(later[0], &response(200, &fields, "post-fence"), Some(delta))
                    .is_ok()
            );
            assert!(
                r.check(later[0], &response(200, &fields, "pre-fence"), Some(delta))
                    .is_err()
            );
        }
        // The final read still has to reuse the replacement, so a consumer
        // that forwards unconditionally cannot satisfy the scenario.
        assert!(
            r.check(later[1], &response(200, &[], "post-fence"), Some(0))
                .is_ok()
        );
        assert!(
            r.check(later[1], &response(200, &[], "post-fence"), Some(1))
                .is_err()
        );
        assert!(
            r.check(later[1], &response(200, &[], "unrelated"), Some(1))
                .is_err()
        );
    }

    #[test]
    fn sf_list_quotes_and_escapes() {
        assert_eq!(sf_list(&["article:42".into()]), "\"article:42\"");
        assert_eq!(
            sf_list(&["a".into(), "b".into()]),
            "\"a\", \"b\"",
            "canonical separator is comma-space"
        );
        assert_eq!(
            sf_list(&["say \"hi\"\\".into()]),
            "\"say \\\"hi\\\"\\\\\"",
            "both sf-string escapes"
        );
    }

    #[test]
    fn status_class_and_membership() {
        let r = runner();
        let resp = response(503, &[], "down");
        let mut expect = Expect {
            status_class: Some("5xx".into()),
            ..Expect::default()
        };
        assert!(r.check(&expect, &resp, None).is_ok());
        expect.status_class = Some("2xx".into());
        assert!(r.check(&expect, &resp, None).is_err());

        let expect = Expect {
            status_in: Some(vec![401, 403]),
            ..Expect::default()
        };
        assert!(r.check(&expect, &response(403, &[], ""), None).is_ok());
        assert!(r.check(&expect, &response(204, &[], ""), None).is_err());
    }

    #[test]
    fn header_presence_absence_and_patterns() {
        let r = runner();
        let resp = response(200, &[("content-type", "text/plain; charset=utf-8")], "b");

        let matching = Expect {
            headers: vec![HeaderExpect {
                name: "Content-Type".into(),
                present: true,
                contains: None,
                not_contains: None,
                matches: Some("^text/plain(;|$)".into()),
                not_matches: None,
                cache_status_hit: None,
            }],
            ..Expect::default()
        };
        assert!(
            r.check(&matching, &resp, None).is_ok(),
            "case-insensitive name"
        );

        let forbidden = Expect {
            headers: vec![HeaderExpect {
                name: "content-type".into(),
                present: true,
                contains: None,
                not_contains: None,
                matches: None,
                not_matches: Some("^text/".into()),
                cache_status_hit: None,
            }],
            ..Expect::default()
        };
        assert!(
            r.check(&forbidden, &resp, None).is_err(),
            "custom not_matches must still reject a matching field"
        );

        let absent = Expect {
            headers: vec![HeaderExpect {
                name: "age".into(),
                present: false,
                contains: None,
                not_contains: None,
                matches: None,
                not_matches: None,
                cache_status_hit: None,
            }],
            ..Expect::default()
        };
        assert!(r.check(&absent, &resp, None).is_ok());
        assert!(
            r.check(&absent, &response(200, &[("age", "3")], ""), None)
                .is_err()
        );
    }

    #[test]
    fn repeated_field_lines_are_joined_before_matching() {
        let resp = response(
            200,
            &[("cache-groups", "\"a\""), ("cache-groups", "\"b\"")],
            "",
        );
        assert_eq!(resp.header("cache-groups").unwrap(), "\"a\", \"b\"");
    }

    fn hit_expect(want: bool) -> Expect {
        serde_json::from_value(serde_json::json!({
            "status": 200,
            "body": "body",
            "headers": [{ "name": "Cache-Status", "cache_status_hit": want }],
            "origin_delta": if want { 0 } else { 1 }
        }))
        .unwrap()
    }

    #[test]
    fn semantic_hit_assertions_use_values_and_member_boundaries() {
        let r = runner();
        for value in [
            "cache;hit",
            "cache;hit=?1",
            "upstream;hit, downstream;fwd=miss",
        ] {
            let resp = response(200, &[("cache-status", value)], "body");
            assert!(
                r.check(&hit_expect(true), &resp, Some(0)).is_ok(),
                "{value}"
            );
            assert!(
                matches!(
                    r.check(&hit_expect(false), &resp, Some(1)),
                    Err(AssertionError::Failed(_))
                ),
                "a false {value} must be detected when the origin counter moves"
            );
        }
        for value in [
            "cache;hit=?0",
            "hit;fwd=miss",
            "cache;detail=\"previous hit expired\"",
            "cache;detail=\"other;hit=?1\"",
        ] {
            let resp = response(200, &[("cache-status", value)], "body");
            assert!(
                r.check(&hit_expect(false), &resp, Some(1)).is_ok(),
                "{value}"
            );
            assert!(
                matches!(
                    r.check(&hit_expect(true), &resp, Some(0)),
                    Err(AssertionError::Failed(_))
                ),
                "{value} is not evidence for a hit"
            );
        }
        // Repeated field lines preserve list boundaries, including when
        // the same cache name appears twice. Parameters are not merged.
        let resp = response(
            200,
            &[
                ("cache-status", "same;hit=?1"),
                ("cache-status", "same;hit=?0"),
            ],
            "body",
        );
        assert!(r.check(&hit_expect(true), &resp, Some(0)).is_ok());
        assert!(matches!(
            r.check(&hit_expect(false), &resp, Some(1)),
            Err(AssertionError::Failed(_))
        ));
    }

    #[test]
    fn unsupported_diagnostics_are_incomplete_but_do_not_mask_definite_failures() {
        let r = runner();
        let expect = hit_expect(false);
        let resp = response(200, &[("cache-status", "(cache;hit)")], "body");
        assert!(matches!(
            r.check(&expect, &resp, Some(1)),
            Err(AssertionError::Unsupported(_))
        ));
        for (resp, delta) in [
            (response(500, &[("cache-status", "(cache;hit)")], "body"), 1),
            (
                response(200, &[("cache-status", "(cache;hit)")], "wrong body"),
                1,
            ),
            (response(200, &[("cache-status", "(cache;hit)")], "body"), 0),
            (response(200, &[], "body"), 1),
            (
                response(
                    200,
                    &[("cache-status", "(cache;hit), actual;hit=?1")],
                    "body",
                ),
                1,
            ),
        ] {
            assert!(matches!(
                r.check(&expect, &resp, Some(delta)),
                Err(AssertionError::Failed(_))
            ));
        }
    }

    #[tokio::test]
    async fn unsupported_cache_status_cannot_award_a_suite_or_profile_pass() {
        let origin = crate::origin::spawn("127.0.0.1:0".parse().unwrap())
            .await
            .expect("owned loopback origin");
        let runner = Runner::new(
            &format!("http://{}", origin.addr),
            origin.state.clone(),
            origin.addr,
            None,
            Duration::from_secs(2),
        )
        .expect("valid consumer origin");
        // The programmable origin is a deliberately uncached target. Its
        // counter proves this read reaches the origin; unsupported diagnostic
        // grammar prevents the no-hit assertion from being evaluated.
        let scenario: Scenario = serde_json::from_value(serde_json::json!({
            "id": "bhv-00-unsupported-diagnostic",
            "name": "unsupported diagnostic",
            "required": true,
            "spec": "§3.4",
            "rationale": "Do not promote a diagnostic grammar SHOULD into a MUST",
            "steps": [
                { "step": "origin-program", "route": "/unsupported", "body": "body",
                  "headers": { "cache-status": "(cache;hit)" } },
                { "step": "request", "path": "/unsupported", "expect": {
                    "status": 200, "body": "body", "origin_delta": 1,
                    "headers": [{ "name": "Cache-Status", "cache_status_hit": false }]
                } }
            ]
        }))
        .unwrap();
        let result = runner.run_scenario(&scenario).await;
        match &result.outcome {
            Outcome::Skip(reason) => {
                assert!(reason.contains("step 2"), "{reason}");
                assert!(reason.contains("SHOULD"), "{reason}");
                assert!(reason.contains("(cache;hit)"), "{reason}");
            }
            other => panic!("unsupported diagnostics are incomplete, got {other:?}"),
        }
        let canonical = [scenario.id.clone()].into_iter().collect();
        let results = vec![result];
        let verdict = crate::Verdict::of(&results);
        let coverage = crate::Coverage::of(&canonical, &results, true);
        assert_eq!(verdict.label(), "INCOMPLETE");
        assert_eq!(verdict.exit_code(), 2);
        let report = crate::report::json(
            "http://local",
            "local",
            &results,
            &verdict,
            &coverage,
            &[],
            &[],
        );
        assert_eq!(report["summary"]["behavioral_suite_pass"], false);
        assert_eq!(report["summary"]["consumer_profile_pass"], false);
    }

    #[test]
    fn origin_delta_assertions_need_a_measurement() {
        let r = runner();
        let expect = Expect {
            origin_delta: Some(0),
            ..Expect::default()
        };
        let resp = response(200, &[], "");
        assert!(r.check(&expect, &resp, Some(0)).is_ok());
        assert!(r.check(&expect, &resp, Some(1)).is_err());
        assert!(
            r.check(&expect, &resp, None).is_err(),
            "an unattributable delta must fail loudly, not silently pass"
        );
    }

    #[test]
    fn a_cache_busting_parameter_is_appended_to_every_path() {
        let r = runner();
        let scenario: Scenario = serde_json::from_str(
            r#"{"id":"bhv-00-x","name":"x","required":true,"spec":"s","rationale":"r","steps":[]}"#,
        )
        .unwrap();
        let plain = r.url_for(&scenario, "/a");
        assert!(plain.starts_with("http://127.0.0.1:1/a?rc="), "{plain}");
        assert!(plain.ends_with("-bhv-00-x"), "{plain}");
        let existing = r.url_for(&scenario, "/a?q=1");
        assert!(existing.contains("/a?q=1&rc="), "{existing}");
    }

    /// CHECK-06: a second `request-begin` under an id already in flight
    /// aborts the *displaced* task rather than merely dropping the
    /// `JoinHandle` (which would detach it, leaving it running unobserved).
    /// Proven directly: a task that would only flip a flag after a delay
    /// longer than this test waits must never flip it once displaced.
    #[tokio::test]
    async fn a_duplicate_in_flight_id_aborts_the_displaced_task_not_detaches_it() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let completed = Arc::new(AtomicBool::new(false));
        let mut in_flight: HashMap<String, JoinHandle<Result<HttpResponse, String>>> =
            HashMap::new();

        let flag = Arc::clone(&completed);
        let first = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            flag.store(true, Ordering::SeqCst);
            Ok(response(200, &[], ""))
        });
        insert_in_flight(&mut in_flight, "x".into(), first).expect("first insert is not a clash");

        let second = tokio::spawn(async { Ok(response(200, &[], "")) });
        let result = insert_in_flight(&mut in_flight, "x".into(), second);
        assert!(result.is_err(), "a duplicate id must be reported");
        assert!(result.unwrap_err().contains("two requests are in flight"));

        // Long enough for the displaced task's sleep to have elapsed, were
        // it still (merely detached and) running in the background.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !completed.load(Ordering::SeqCst),
            "the displaced task kept running after being detached instead of aborted"
        );
    }

    /// CHECK-06: the same clash, exercised through a real scenario, fails
    /// the scenario with the same diagnostic — proving `run_step` actually
    /// wires `insert_in_flight`'s error into a scenario `Failure`.
    #[tokio::test]
    async fn duplicate_request_begin_ids_fail_the_scenario() {
        let r = runner();
        let scenario: Scenario = serde_json::from_str(
            r#"{"id":"bhv-00-dup","name":"dup","required":true,"spec":"s","rationale":"r","steps":[
                {"step":"request-begin","id":"x","path":"/a"},
                {"step":"request-begin","id":"x","path":"/b"}
            ]}"#,
        )
        .unwrap();
        match r.execute(&scenario).await {
            Outcome::Fail(failure) => assert!(
                failure.message.contains("two requests are in flight"),
                "{}",
                failure.message
            ),
            other => panic!("expected a duplicate-id failure, got {other:?}"),
        }
    }

    /// CHECK-06: `--ready-timeout-secs` is a plain CLI `u64`; nothing stops
    /// `u64::MAX` from reaching `Duration::from_secs`. `Instant` addition
    /// panics on overflow, so the deadline must be computed with saturating
    /// arithmetic instead.
    #[test]
    fn saturating_deadline_does_not_panic_on_u64_max_seconds() {
        let deadline = saturating_deadline(Duration::from_secs(u64::MAX));
        assert!(
            deadline > Instant::now(),
            "the saturated deadline should still be in the future"
        );
    }

    /// The same case end to end: `wait_until_ready` must neither panic nor
    /// actually wait anywhere near `u64::MAX` seconds when the consumer is
    /// already answering.
    #[tokio::test]
    async fn wait_until_ready_does_not_panic_on_u64_max_and_returns_once_ready() {
        let origin = crate::origin::spawn("127.0.0.1:0".parse().unwrap())
            .await
            .expect("origin");
        // The origin answers for itself, exactly as in the anti-vacuity
        // self-test — so "ready" is immediate.
        let r = Runner::new(
            &format!("http://{}", origin.addr),
            origin.state.clone(),
            origin.addr,
            None,
            Duration::from_secs(5),
        )
        .expect("valid consumer origin");
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            r.wait_until_ready(Duration::from_secs(u64::MAX), |_| {}),
        )
        .await;
        assert!(
            outcome.is_ok(),
            "wait_until_ready did not return promptly (or panicked) for a ready consumer"
        );
        assert!(outcome.unwrap().is_ok());
    }
}

#[cfg(test)]
mod canonical_diagnostic_regressions {
    use super::*;

    fn expectation(prefix: &str, index: usize) -> Expect {
        let scenario = crate::scenario::embedded()
            .unwrap()
            .into_iter()
            .find(|scenario| scenario.id.starts_with(prefix))
            .unwrap();
        match scenario.steps[index].clone() {
            Step::Request { expect, .. } => expect,
            _ => panic!("expected a response assertion"),
        }
    }

    #[test]
    fn optional_positive_hit_diagnostics_preserve_body_and_counter_controls() {
        let runner = Runner::new(
            "http://127.0.0.1:1/",
            OriginState::default(),
            "127.0.0.1:1".parse().unwrap(),
            None,
            Duration::from_secs(1),
        )
        .expect("valid consumer origin");
        for (prefix, index, body) in [
            ("bhv-01-", 2, "resource-1"),
            ("bhv-03-", 5, "longer-1"),
            ("bhv-04-", 2, "edge-only-1"),
            ("bhv-06-", 27, "r1-1"),
            ("bhv-08-", 3, "control-1"),
            ("bhv-14-", 3, "storable-1"),
            ("bhv-15-", 15, "repeated-1"),
        ] {
            let expect = expectation(prefix, index);
            let response = HttpResponse {
                status: 200,
                headers: vec![("cache-status".into(), "cache".into())],
                body: bytes::Bytes::copy_from_slice(body.as_bytes()),
            };
            assert!(
                runner.check(&expect, &response, Some(0)).is_ok(),
                "{prefix}"
            );
            assert!(
                runner.check(&expect, &response, Some(1)).is_err(),
                "counter {prefix}"
            );
            let wrong = HttpResponse {
                body: bytes::Bytes::from_static(b"wrong revision"),
                ..response
            };
            assert!(
                runner.check(&expect, &wrong, Some(0)).is_err(),
                "body {prefix}"
            );
        }
    }

    #[test]
    fn required_scenarios_never_require_optional_positive_hit_diagnostics() {
        let mut diagnostics = 0;
        let mut negative_controls = 0;
        for scenario in crate::scenario::embedded().unwrap() {
            if !scenario.required {
                continue;
            }
            for (index, step) in scenario.steps.iter().enumerate() {
                let expect = match step {
                    Step::Request { expect, .. }
                    | Step::RequestAwait { expect, .. }
                    | Step::AwaitResponse { expect, .. } => expect,
                    _ => continue,
                };
                for header in &expect.headers {
                    if header.name.eq_ignore_ascii_case("cache-status") {
                        diagnostics += 1;
                        negative_controls += usize::from(header.cache_status_hit == Some(false));
                        assert_ne!(
                            header.cache_status_hit,
                            Some(true),
                            "{} step {} requires an optional hit parameter",
                            scenario.id,
                            index + 1
                        );
                    }
                }
            }
        }
        assert!(
            diagnostics > 0,
            "embedded diagnostic assertions disappeared"
        );
        assert!(negative_controls > 0, "false-hit controls disappeared");
    }
    #[test]
    fn optional_stale_diagnostics_preserve_the_stored_body_control() {
        let runner = Runner::new(
            "http://127.0.0.1:1/",
            OriginState::default(),
            "127.0.0.1:1".parse().unwrap(),
            None,
            Duration::from_secs(1),
        )
        .expect("valid consumer origin");
        let stale = expectation("bhv-10-", 4);
        for diagnostic in ["cache", "cache; detail=\"served stale\""] {
            let response = HttpResponse {
                status: 200,
                headers: vec![("cache-status".into(), diagnostic.into())],
                body: bytes::Bytes::from_static(b"resource-1"),
            };
            assert!(runner.check(&stale, &response, Some(1)).is_ok());
            let wrong = HttpResponse {
                body: bytes::Bytes::from_static(b"new response"),
                ..response
            };
            assert!(runner.check(&stale, &wrong, Some(1)).is_err());
        }
    }
    #[test]
    fn bounded_retries_preserve_the_no_invalidated_bytes_control() {
        let runner = Runner::new(
            "http://127.0.0.1:1/",
            OriginState::default(),
            "127.0.0.1:1".parse().unwrap(),
            None,
            Duration::from_secs(1),
        )
        .expect("valid consumer origin");
        let invalidated = expectation("bhv-09-", 5);
        let response = HttpResponse {
            status: 503,
            headers: vec![],
            body: bytes::Bytes::from_static(b"origin unavailable"),
        };
        assert!(runner.check(&invalidated, &response, Some(2)).is_ok());
        let wrong = HttpResponse {
            body: bytes::Bytes::from_static(b"resource-1"),
            ..response
        };
        assert!(runner.check(&invalidated, &wrong, Some(2)).is_err());
    }
}
