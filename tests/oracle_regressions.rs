//! Bounded semantic controls for the portable bhv-01, bhv-10 and bhv-19 oracles.
//!
//! These tiny HTTP consumers import no RADIS implementation. They implement
//! only the operations those scenarios exercise, with one selectable defect
//! at a time. A failure must occur at the intended assertion, not because the
//! probe failed to start or stopped caching altogether.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use radis_check::client::{HttpClient, HttpResponse};
use radis_check::exec::{Outcome, Runner, ScenarioResult};
use radis_check::{origin, scenario};

const TOKEN: &str = "synthetic-oracle-regression-token";
const ALLOWED_ORIGIN: &str = "http://a.bhv-19.example";

#[derive(Clone, Copy, Debug)]
enum Authorization {
    Scoped,
    AcceptAll,
    RejectAll,
    RejectButEvict,
}

#[derive(Clone, Copy)]
enum Reuse {
    Forever,
    // Same stored bytes and no origin work; change only the reported
    // Cache-Status on reuse to exercise the diagnostic oracle.
    WithCacheStatus(&'static str),
    // bhv-10's second request follows its real freshness-expiry sleep. The
    // control contacts the failing origin this many times before using SIE.
    StaleIfError { attempts: usize },
}

struct ProbeState {
    upstream: SocketAddr,
    authorization: Authorization,
    reuse: Reuse,
    cache: tokio::sync::Mutex<BTreeMap<(String, String), HttpResponse>>,
    observed_statuses: Mutex<Vec<u16>>,
    client: HttpClient,
}

impl ProbeState {
    async fn fetch(&self, path: &str) -> HttpResponse {
        let response = self
            .client
            .get(&format!("http://{}{path}", self.upstream))
            .await
            .expect("the probe's upstream request must complete");
        self.observed_statuses.lock().unwrap().push(response.status);
        response
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |value| value.as_str())
            .to_string();
        let authority = request
            .headers()
            .get("host")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let is_invalidation = request.uri().path() == "/.well-known/radis/invalidate";
        let valid_token = request
            .headers()
            .get("authorization")
            .is_some_and(|value| value.as_bytes() == format!("Bearer {TOKEN}").as_bytes());
        let named_origin = request
            .headers()
            .get("radis-invalidation-origin")
            .and_then(|value| sfv::Parser::parse_item(value.as_bytes()).ok())
            .and_then(|item| match item.bare_item {
                sfv::BareItem::String(value) => Some(value.as_str().to_string()),
                _ => None,
            });
        let names_shared_group = request
            .headers()
            .get("cache-group-invalidation")
            .is_some_and(|value| value.as_bytes() == b"\"bhv19:shared\"");
        request.into_body().collect().await.unwrap();

        if is_invalidation {
            if !valid_token {
                return empty(401);
            }
            let Some(named_origin) = named_origin else {
                return empty(400);
            };
            if !names_shared_group {
                return empty(400);
            }
            let authorized = match self.authorization {
                Authorization::Scoped | Authorization::RejectButEvict => {
                    named_origin == ALLOWED_ORIGIN
                }
                Authorization::AcceptAll => true,
                Authorization::RejectAll => false,
            };
            if authorized || matches!(self.authorization, Authorization::RejectButEvict) {
                self.cache
                    .lock()
                    .await
                    .retain(|(cached_origin, _), _| cached_origin != &named_origin);
            }
            return empty(if authorized { 204 } else { 403 });
        }

        let key = (format!("http://{authority}"), path.clone());
        let cached = self.cache.lock().await.get(&key).cloned();
        if let Some(cached) = cached {
            match self.reuse {
                Reuse::Forever => return reply(cached, "oracle-probe; hit"),
                Reuse::WithCacheStatus(value) => return reply(cached, value),
                Reuse::StaleIfError { attempts } => {
                    assert!(attempts > 0);
                    for _ in 0..attempts {
                        let fetched = self.fetch(&path).await;
                        if fetched.status != 503 {
                            return reply(fetched, "oracle-probe; fwd=stale");
                        }
                    }
                    return reply(cached, "oracle-probe; fwd=stale; fwd-status=503");
                }
            }
        }

        let fetched = self.fetch(&path).await;
        if fetched.status == 200 {
            self.cache.lock().await.insert(key, fetched.clone());
        }
        reply(fetched, "oracle-probe; fwd=uri-miss")
    }
}

fn empty(status: u16) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn reply(upstream: HttpResponse, cache_status: &str) -> Response<Full<Bytes>> {
    let mut response = Response::builder().status(upstream.status);
    for (name, value) in &upstream.headers {
        if !matches!(
            name.as_str(),
            "content-length" | "transfer-encoding" | "connection" | "cache-status"
        ) {
            response = response.header(name.as_str(), value.as_str());
        }
    }
    response
        .header("cache-status", cache_status)
        .body(Full::new(upstream.body))
        .unwrap()
}

struct Probe {
    addr: SocketAddr,
    state: Arc<ProbeState>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl Probe {
    async fn spawn(upstream: SocketAddr, authorization: Authorization, reuse: Reuse) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ProbeState {
            upstream,
            authorization,
            reuse,
            cache: tokio::sync::Mutex::new(BTreeMap::new()),
            observed_statuses: Mutex::new(Vec::new()),
            client: HttpClient::new(Duration::from_secs(3)),
        });
        let serving = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let state = Arc::clone(&serving);
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(state.handle(request).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            addr,
            state,
            accept_task,
        }
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

async fn exercise(
    prefix: &str,
    authorization: Authorization,
    reuse: Reuse,
) -> (ScenarioResult, Vec<u16>) {
    let origin = origin::spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let probe = Probe::spawn(origin.addr, authorization, reuse).await;
    let runner = Runner::new(
        &format!("http://{}", probe.addr),
        origin.state.clone(),
        origin.addr,
        Some(TOKEN.to_string()),
        Duration::from_secs(3),
    )
    .expect("valid consumer origin");
    let mut selected = scenario::embedded()
        .unwrap()
        .into_iter()
        .find(|scenario| scenario.id.starts_with(prefix))
        .unwrap();
    // The negative probe will never contact the origin again. Shorten only
    // its observation deadline; keep the canonical count and real TTL sleep.
    for step in &mut selected.steps {
        if let scenario::Step::AwaitOriginHits { timeout_ms, .. } = step {
            *timeout_ms = 250;
        }
    }
    let result = runner.run_scenario(&selected).await;
    let observed = probe.state.observed_statuses.lock().unwrap().clone();
    (result, observed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bhv10_rejects_a_cache_that_never_reaches_the_failing_origin() {
    let (result, observed) = exercise("bhv-10-", Authorization::Scoped, Reuse::Forever).await;
    let Outcome::Fail(failure) = result.outcome else {
        panic!("the never-expire mutant survived: {result:?}");
    };
    assert!(failure.step.starts_with("await-origin-hits"), "{failure:?}");
    assert!(
        failure.message.contains("expected at least 2"),
        "{failure:?}"
    );
    assert_eq!(
        observed,
        [200],
        "the mutant must have cached the first response"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bhv10_accepts_stale_if_error_with_one_attempt_or_multiple_retries() {
    for attempts in [1, 3] {
        let (result, observed) = exercise(
            "bhv-10-",
            Authorization::Scoped,
            Reuse::StaleIfError { attempts },
        )
        .await;
        assert!(matches!(result.outcome, Outcome::Pass), "{result:?}");
        let mut expected = vec![200];
        expected.extend(std::iter::repeat_n(503, attempts));
        assert_eq!(observed, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bhv19_accepts_scoped_authorization_and_rejects_an_omitted_allowlist_check() {
    let (control, observed) = exercise("bhv-19-", Authorization::Scoped, Reuse::Forever).await;
    assert!(matches!(control.outcome, Outcome::Pass), "{control:?}");
    assert_eq!(observed, [200, 200, 200]);

    let (mutant, observed) = exercise("bhv-19-", Authorization::AcceptAll, Reuse::Forever).await;
    let Outcome::Fail(failure) = mutant.outcome else {
        panic!("the allowlist-omission mutant survived: {mutant:?}");
    };
    assert!(failure.step.starts_with("invalidate"), "{failure:?}");
    assert!(failure.message.contains("answered 204"), "{failure:?}");
    assert_eq!(
        observed,
        [200, 200],
        "both warmed caches must work before the refusal"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bhv19_does_not_accept_a_refusal_that_still_evicts_the_forbidden_origin() {
    let (result, observed) =
        exercise("bhv-19-", Authorization::RejectButEvict, Reuse::Forever).await;
    let Outcome::Fail(failure) = result.outcome else {
        panic!("the refusal-with-side-effects mutant survived: {result:?}");
    };
    assert!(failure.step.starts_with("request"), "{failure:?}");
    assert_eq!(failure.step_index, 8);
    assert!(failure.message.starts_with("expected body"), "{failure:?}");
    assert_eq!(
        observed,
        [200, 200, 200],
        "the forbidden entry was fetched again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bhv19_keeps_the_positive_authorization_control() {
    let (result, observed) = exercise("bhv-19-", Authorization::RejectAll, Reuse::Forever).await;
    let Outcome::Fail(failure) = result.outcome else {
        panic!("a consumer denying every origin survived: {result:?}");
    };
    assert!(failure.step.starts_with("invalidate"), "{failure:?}");
    assert!(failure.message.contains("answered 403"), "{failure:?}");
    assert_eq!(observed, [200, 200]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canonical_cached_reuse_rejects_a_same_member_hit_and_forwarding_claim() {
    // Use bhv-01 unchanged: its cached read requires the original body,
    // origin_delta=0 and Cache-Status presence, with no cache_status_hit
    // matcher. The general response check must catch this contradiction.
    for value in [
        "cache;hit;fwd=uri-miss",
        "cache;hit=?1;fwd=stale",
        "first;hit, second;hit;fwd=uri-miss",
    ] {
        let (result, observed) = exercise(
            "bhv-01-",
            Authorization::Scoped,
            Reuse::WithCacheStatus(value),
        )
        .await;
        let Outcome::Fail(failure) = result.outcome else {
            panic!("the contradictory cached response survived: {value}: {result:?}");
        };
        assert_eq!(failure.step_index, 3, "{value}: {failure:?}");
        assert!(
            failure.message.contains("both hit and fwd"),
            "{value}: {failure:?}"
        );
        assert_eq!(
            observed,
            [200],
            "the cached response must perform no origin work"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canonical_cached_reuse_accepts_separate_cache_members() {
    for value in [
        "upstream;hit, downstream;fwd=uri-miss",
        "upstream;hit=?1, downstream;fwd=stale",
        "same;hit, same;fwd=uri-miss",
    ] {
        let (result, observed) = exercise(
            "bhv-01-",
            Authorization::Scoped,
            Reuse::WithCacheStatus(value),
        )
        .await;
        assert!(
            matches!(result.outcome, Outcome::Pass),
            "{value}: {result:?}"
        );
        assert_eq!(
            observed,
            [200],
            "the control must reuse the identical stored body"
        );
    }
}
