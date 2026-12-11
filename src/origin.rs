//! The programmable origin.
//!
//! Every scenario runs against this server, never against a real
//! application: a conformance runner has to control what the consumer under
//! test sees on the upstream side byte for byte, and has to be able to say
//! "the origin has this request in its hands right now and provably cannot
//! have answered it yet".
//!
//! Two properties are load-bearing:
//!
//! * **Requests are counted before anything else happens** — before the
//!   gate, before the programmed delay. `hits(route) == 1` therefore means
//!   "the fetch has begun and cannot have finished", which is the window an
//!   invalidation race has to land in.
//! * **Gates are level-triggered.** A request that arrives after a gate was
//!   opened passes straight through, so there is no wake-up to miss.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

/// The path the runner uses to prove the consumer is really proxying here.
pub const READY_ROUTE: &str = "/.radis-check/ready";

/// How many distinct routes one origin may have programmed responses for at
/// once (CHECK-06). Every canonical scenario programs a handful; this is
/// generous headroom for a custom `--scenarios` suite while still bounding
/// what an adversarial or runaway scenario file can make this process hold.
pub const MAX_PROGRAMMED_ROUTES: usize = 256;

/// The largest body one programmed response may carry (CHECK-06). Matches
/// [`client::MAX_RESPONSE_BODY_BYTES`](crate::client::MAX_RESPONSE_BODY_BYTES)
/// so neither side of the exchange this crate drives can be made to hold an
/// unbounded buffer.
pub const MAX_PROGRAM_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The largest request body the origin will read from an inbound request
/// before answering (CHECK-01, CHECK-06). Scenario request bodies are small
/// literals from scenario JSON; this only needs to be generous enough for
/// that, while bounding what a misbehaving or adversarial consumer under
/// test can make this process buffer.
const MAX_ORIGIN_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// How long the origin will wait for an inbound request body to finish
/// arriving before giving up on it (CHECK-01). Draining happens after the
/// request is already counted (see the module doc), so this cannot hide a
/// request from `hits()` — it only bounds how long a stalled body can hold
/// the connection. Every scenario request body in this suite arrives in one
/// write with no artificial delay, so this only ever fires for a
/// misbehaving or adversarial peer, not a slow legitimate one.
const ORIGIN_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// How many distinct unprogrammed routes are kept as failure evidence.
/// Diagnostic only — bounded so a scenario (or an adversarial consumer)
/// hitting many distinct wrong routes cannot grow this without limit within
/// one scenario run.
const MAX_UNPROGRAMMED_EVIDENCE: usize = 64;

/// One programmed response.
#[derive(Debug, Clone)]
pub struct Program {
    /// Status to answer with.
    pub status: u16,
    /// Response header fields, in the order they will be sent.
    pub headers: Vec<(String, String)>,
    /// Body template; `${n}` and `${serial}` are expanded per request.
    pub body: String,
    /// Think time before answering.
    pub delay: Duration,
}

#[derive(Default)]
struct Inner {
    programs: HashMap<String, Program>,
    hits: HashMap<String, u64>,
    total: u64,
    serial: u64,
    /// Requests for routes no scenario programmed — always a scenario bug,
    /// and worth reporting as evidence rather than silently 404ing.
    unprogrammed: Vec<String>,
}

/// The origin's shared, mutable state: what it answers, and what it saw.
#[derive(Clone, Default)]
pub struct OriginState {
    inner: Arc<Mutex<Inner>>,
    gates: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
}

impl OriginState {
    /// Install (or replace) the response for `route`.
    ///
    /// # Errors
    ///
    /// Rejects a body over [`MAX_PROGRAM_BODY_BYTES`], or a *new* route
    /// once [`MAX_PROGRAMMED_ROUTES`] distinct routes are already
    /// programmed (CHECK-06) — replacing an already-programmed route never
    /// counts against that cap.
    pub fn program(&self, route: &str, program: Program) -> Result<(), String> {
        if program.body.len() > MAX_PROGRAM_BODY_BYTES {
            return Err(format!(
                "origin-program {route}: body is {} byte(s), over the \
                 {MAX_PROGRAM_BODY_BYTES}-byte cap",
                program.body.len()
            ));
        }
        let mut inner = self.inner.lock().expect("origin state");
        if !inner.programs.contains_key(route) && inner.programs.len() >= MAX_PROGRAMMED_ROUTES {
            return Err(format!(
                "origin-program {route}: already at the {MAX_PROGRAMMED_ROUTES}-route cap \
                 for one origin"
            ));
        }
        inner.programs.insert(route.to_string(), program);
        Ok(())
    }

    /// Requests the origin has served for `route`.
    #[must_use]
    pub fn hits(&self, route: &str) -> u64 {
        self.inner
            .lock()
            .expect("origin state")
            .hits
            .get(route)
            .copied()
            .unwrap_or(0)
    }

    /// Requests the origin has served, across every route.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.inner.lock().expect("origin state").total
    }

    /// Per-route counts, for failure evidence.
    #[must_use]
    pub fn hit_table(&self) -> Vec<(String, u64)> {
        let inner = self.inner.lock().expect("origin state");
        let mut table: Vec<(String, u64)> =
            inner.hits.iter().map(|(k, v)| (k.clone(), *v)).collect();
        table.sort();
        table
    }

    /// Routes that were requested but never programmed.
    #[must_use]
    pub fn unprogrammed(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("origin state")
            .unprogrammed
            .clone()
    }

    /// Hold every subsequent request to `route` inside the handler, after it
    /// has been counted, until [`OriginState::release`].
    pub fn hold(&self, route: &str) {
        self.gate(route).send_replace(false);
    }

    /// Release everything parked on `route`, and let later requests through.
    pub fn release(&self, route: &str) {
        self.gate(route).send_replace(true);
    }

    /// Forget every program, counter and gate. Called between scenarios so
    /// that each one starts from a clean origin.
    pub fn reset(&self) {
        {
            let mut inner = self.inner.lock().expect("origin state");
            inner.programs.clear();
            inner.hits.clear();
            inner.total = 0;
            inner.serial = 0;
            inner.unprogrammed.clear();
        }
        // Open every gate before dropping it: a request already parked on
        // one must never be stranded by a reset.
        let mut gates = self.gates.lock().expect("origin gates");
        for gate in gates.values() {
            gate.send_replace(true);
        }
        gates.clear();

        self.program(
            READY_ROUTE,
            Program {
                status: 204,
                headers: vec![("cache-control".into(), "no-store".into())],
                body: String::new(),
                delay: Duration::ZERO,
            },
        )
        .expect("the ready-route program is always within the caps");
    }

    fn gate(&self, route: &str) -> watch::Sender<bool> {
        self.gates
            .lock()
            .expect("origin gates")
            .entry(route.to_string())
            .or_insert_with(|| watch::channel(true).0)
            .clone()
    }

    async fn wait_for_gate(&self, route: &str) {
        let mut rx = self.gate(route).subscribe();
        // `wait_for` checks the current value first, so an open gate costs
        // nothing and a close/open between these two lines cannot be missed.
        let _ = rx.wait_for(|open| *open).await;
    }

    /// Count one arrival and take a copy of the program to answer with.
    ///
    /// Per-route counters exist only for programmed routes. A consumer under
    /// test is an untrusted peer and can send arbitrary requests to this
    /// origin; retaining every unknown path here would make `hits` grow
    /// without the [`MAX_PROGRAMMED_ROUTES`] bound that applies to the
    /// scenario-controlled half of the map. Unknown-route evidence is kept
    /// separately and capped by [`MAX_UNPROGRAMMED_EVIDENCE`].
    fn arrive(&self, route: &str) -> (u64, u64, Option<Program>) {
        let mut inner = self.inner.lock().expect("origin state");
        inner.total += 1;
        inner.serial += 1;
        let serial = inner.serial;
        let program = inner.programs.get(route).cloned();
        let n = if program.is_some() {
            let counter = inner.hits.entry(route.to_string()).or_insert(0);
            *counter += 1;
            *counter
        } else {
            // No response template consumes `${n}` on this path. Avoid an
            // otherwise permanent map entry for attacker-chosen input.
            0
        };
        if program.is_none()
            && !inner.unprogrammed.iter().any(|r| r == route)
            && inner.unprogrammed.len() < MAX_UNPROGRAMMED_EVIDENCE
        {
            inner.unprogrammed.push(route.to_string());
        }
        (n, serial, program)
    }
}

/// A running origin.
pub struct Origin {
    /// Where it listens.
    pub addr: SocketAddr,
    /// What it answers, and what it saw.
    pub state: OriginState,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: Option<JoinHandle<()>>,
}

impl Origin {
    /// Stop accepting new connections and wait for the accept loop to
    /// actually end, freeing the listening port (CHECK-06: this gives
    /// tests a way to tear an origin down instead of leaking the accept
    /// task and holding the port for the rest of the process).
    /// Connections already accepted are not forcibly closed — they finish
    /// naturally. Idempotent: a second call is a no-op.
    pub async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

/// Start the origin on `listen` (`127.0.0.1:0` picks a free port).
///
/// # Errors
///
/// Returns the bind error if the address is unavailable.
pub async fn spawn(listen: SocketAddr) -> Result<Origin, std::io::Error> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let addr = listener.local_addr()?;
    let state = OriginState::default();
    state.reset();

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let serving = state.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        continue;
                    };
                    let state = serving.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(move |req| handle(state.clone(), req));
                        // Errors here are the consumer under test hanging up,
                        // which several scenarios do on purpose.
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    });
                }
            }
        }
    });

    Ok(Origin {
        addr,
        state,
        shutdown_tx: Some(shutdown_tx),
        accept_task: Some(accept_task),
    })
}

async fn handle(
    state: OriginState,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let route = req.uri().path().to_string();
    let (n, serial, program) = state.arrive(&route);

    // Drain the request body so the connection stays reusable — bounded in
    // both size and time (CHECK-01, CHECK-06). The consumer under test is
    // not a trusted peer: an unbounded `.collect()` here let a stalled or
    // oversized request body hang or balloon this process indefinitely.
    let drained = tokio::time::timeout(
        ORIGIN_BODY_READ_TIMEOUT,
        Limited::new(req.into_body(), MAX_ORIGIN_REQUEST_BODY_BYTES).collect(),
    )
    .await;
    match drained {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {
            return Ok(text(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "radis-check: request body for {route} exceeded the \
                     {MAX_ORIGIN_REQUEST_BODY_BYTES}-byte limit"
                ),
            ));
        }
        Err(_) => {
            return Ok(text(
                StatusCode::REQUEST_TIMEOUT,
                format!("radis-check: request body for {route} stalled"),
            ));
        }
    }

    let Some(program) = program else {
        return Ok(text(
            StatusCode::NOT_FOUND,
            format!("radis-check: no program for {route}"),
        ));
    };

    // Only scenario-programmed routes can have a meaningful gate. Doing
    // this after the `None` branch also prevents arbitrary unknown paths
    // from creating permanent entries in the gate map.
    state.wait_for_gate(&route).await;
    if !program.delay.is_zero() {
        tokio::time::sleep(program.delay).await;
    }

    let body = program
        .body
        .replace("${n}", &n.to_string())
        .replace("${serial}", &serial.to_string());
    let bytes = Bytes::from(body);

    let mut response = Response::builder().status(program.status);
    for (name, value) in &program.headers {
        match (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            (Ok(name), Ok(value)) => {
                response = response.header(name, value);
            }
            _ => {
                return Ok(text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("radis-check: {route} programs an unsendable header {name}: {value}"),
                ));
            }
        }
    }
    // Declared length rather than chunked: several consumers only advertise
    // a storage decision when the length is known at header time.
    response = response.header("content-length", bytes.len().to_string());

    Ok(response.body(Full::new(bytes)).unwrap_or_else(|e| {
        text(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("radis-check: {e}"),
        )
    }))
}

fn text(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let bytes = Bytes::from(body);
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("cache-control", "no-store")
        .header("content-length", bytes.len().to_string())
        .body(Full::new(bytes))
        .expect("well-formed response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counts_arrivals_before_the_gate_holds_them() {
        let origin = spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
        origin
            .state
            .program(
                "/held",
                Program {
                    status: 200,
                    headers: vec![],
                    body: "held-${n}".into(),
                    delay: Duration::ZERO,
                },
            )
            .unwrap();
        origin.state.hold("/held");

        let url = format!("http://{}/held", origin.addr);
        let client = crate::client::HttpClient::new(Duration::from_secs(10));
        let in_flight = tokio::spawn({
            let client = client.clone();
            async move { client.get(&url).await }
        });

        // The arrival is visible while the response is provably not.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while origin.state.hits("/held") == 0 {
            assert!(std::time::Instant::now() < deadline, "no arrival counted");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !in_flight.is_finished(),
            "the gate did not hold the request"
        );

        origin.state.release("/held");
        let response = in_flight.await.unwrap().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "held-1");
    }

    #[tokio::test]
    async fn substitutes_ordinals_and_reports_unprogrammed_routes() {
        let origin = spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
        origin
            .state
            .program(
                "/r",
                Program {
                    status: 200,
                    headers: vec![("cache-control".into(), "no-store".into())],
                    body: "r-${n}-${serial}".into(),
                    delay: Duration::ZERO,
                },
            )
            .unwrap();
        let client = crate::client::HttpClient::new(Duration::from_secs(10));
        let first = client
            .get(&format!("http://{}/r", origin.addr))
            .await
            .unwrap();
        let second = client
            .get(&format!("http://{}/r", origin.addr))
            .await
            .unwrap();
        assert_eq!(first.body, "r-1-1");
        assert_eq!(second.body, "r-2-2");
        assert_eq!(origin.state.hits("/r"), 2);
        assert_eq!(origin.state.total(), 2);

        let missing = client
            .get(&format!("http://{}/nope", origin.addr))
            .await
            .unwrap();
        assert_eq!(missing.status, 404);
        assert_eq!(origin.state.unprogrammed(), vec!["/nope".to_string()]);

        origin.state.reset();
        assert_eq!(origin.state.total(), 0);
        assert!(origin.state.unprogrammed().is_empty());
    }

    /// CHECK-06: unknown routes are hostile-peer evidence, not durable
    /// origin state. Before this regression, the evidence vector stopped at
    /// 64 but the same arbitrary paths still accumulated without limit in
    /// both the hit-counter and gate maps.
    #[tokio::test]
    async fn unknown_routes_cannot_grow_uncapped_counter_or_gate_maps() {
        let origin = spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let client = crate::client::HttpClient::new(Duration::from_secs(10));
        let requests = MAX_UNPROGRAMMED_EVIDENCE + 128;

        for i in 0..requests {
            let response = client
                .get(&format!("http://{}/unknown-{i}", origin.addr))
                .await
                .unwrap();
            assert_eq!(response.status, 404);
        }

        let inner = origin.state.inner.lock().expect("origin state");
        assert!(
            inner.hits.is_empty(),
            "unknown routes must not bypass the programmed-route cap"
        );
        assert_eq!(
            inner.unprogrammed.len(),
            MAX_UNPROGRAMMED_EVIDENCE,
            "failure evidence remains useful but bounded"
        );
        drop(inner);
        assert!(
            origin.state.gates.lock().expect("origin gates").is_empty(),
            "a 404 route has no scenario gate and must not create one"
        );
        assert_eq!(origin.state.total(), requests as u64);
    }

    /// CHECK-06: a programmed response body over the cap is rejected, not
    /// stored — an origin helper is not supposed to be a place an
    /// adversarial or runaway `--scenarios` file can stash an unbounded
    /// buffer.
    #[test]
    fn an_oversized_program_body_is_rejected() {
        let state = OriginState::default();
        let oversized = "x".repeat(MAX_PROGRAM_BODY_BYTES + 1);
        let result = state.program(
            "/big",
            Program {
                status: 200,
                headers: vec![],
                body: oversized,
                delay: Duration::ZERO,
            },
        );
        assert!(result.is_err());
    }

    /// CHECK-06: the number of *distinct* routes one origin will hold a
    /// program for is bounded, while replacing an already-programmed route
    /// stays free — a scenario legitimately re-programs the same handful of
    /// routes many times (origin-program steps), and that must not count
    /// against the distinct-route cap.
    #[test]
    fn the_programmed_route_count_is_bounded_but_replacing_a_route_is_free() {
        let state = OriginState::default();
        let program = |body: &str| Program {
            status: 200,
            headers: vec![],
            body: body.to_string(),
            delay: Duration::ZERO,
        };
        for i in 0..MAX_PROGRAMMED_ROUTES {
            state.program(&format!("/r{i}"), program("x")).unwrap();
        }
        // Replacing an already-programmed route is free even at the cap.
        state.program("/r0", program("y")).unwrap();
        // A brand new route beyond the cap is rejected.
        assert!(state.program("/one-too-many", program("z")).is_err());
    }

    /// CHECK-01 / CHECK-06: a request whose body never finishes arriving
    /// must not hang the origin handler forever, and must not be silently
    /// treated as if the request had no body — the connection is bounded
    /// and the origin answers a diagnostic status instead.
    #[tokio::test]
    async fn a_stalled_request_body_does_not_hang_the_origin() {
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;

        let origin = spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
        origin
            .state
            .program(
                "/echo",
                Program {
                    status: 200,
                    headers: vec![],
                    body: "ok".into(),
                    delay: Duration::ZERO,
                },
            )
            .unwrap();

        let mut stream = tokio::net::TcpStream::connect(origin.addr).await.unwrap();
        // Declare a body that never fully arrives.
        stream
            .write_all(
                b"POST /echo HTTP/1.1\r\n\
                  host: x\r\n\
                  content-length: 1000000\r\n\
                  \r\n\
                  short",
            )
            .await
            .unwrap();

        let mut response = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response)).await;
        assert!(
            read.is_ok(),
            "the origin never answered a stalled request body — it hung"
        );
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 408"),
            "expected a 408 for a stalled body, got: {response}"
        );
    }

    /// CHECK-06: `Origin::shutdown` actually stops the accept loop and
    /// frees the port, so a test that spawns many origins does not leak
    /// listeners or accept tasks for the rest of the process.
    #[tokio::test]
    async fn shutdown_frees_the_listening_port() {
        let mut origin = spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = origin.addr;
        assert!(
            std::net::TcpListener::bind(addr).is_err(),
            "the origin should still hold the port"
        );

        origin.shutdown().await;

        assert!(
            std::net::TcpListener::bind(addr).is_ok(),
            "the port should be free immediately after shutdown"
        );
    }

    /// `origin-program`'s `headers` DSL extension: a `Program` whose
    /// `headers` vector carries two entries under the same name must put
    /// two separate field lines on the wire, in order — not merge them into
    /// one line and not let the second silently overwrite the first. This is
    /// what `HeaderLines::Multi` in `scenario.rs` is expanded into before
    /// reaching here (see `exec.rs`'s handling of `Step::OriginProgram`),
    /// and it is the exact defect class the 2026-08-11 hardening audit found
    /// in `radis-sync` (finding COR-01): a consumer that only reads one line
    /// of a repeated field. Read over a raw socket, not through this crate's
    /// own `HttpClient`, so a bug in *this* origin cannot be hidden by the
    /// client-side joining `HttpResponse::header` already does.
    #[tokio::test]
    async fn a_programmed_multi_valued_header_produces_one_field_line_per_element() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
        origin
            .state
            .program(
                "/repeated",
                Program {
                    status: 200,
                    headers: vec![
                        ("cache-groups".into(), "\"alpha\"".into()),
                        ("cache-groups".into(), "\"beta\"".into()),
                        ("x-single".into(), "one".into()),
                    ],
                    body: "ok".into(),
                    delay: Duration::ZERO,
                },
            )
            .unwrap();

        let mut stream = tokio::net::TcpStream::connect(origin.addr).await.unwrap();
        stream
            .write_all(b"GET /repeated HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
            .await
            .expect("the origin answered")
            .unwrap();
        let raw = String::from_utf8_lossy(&raw);

        let cache_groups_lines: Vec<&str> = raw
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("cache-groups:"))
            .collect();
        assert_eq!(
            cache_groups_lines,
            vec!["cache-groups: \"alpha\"", "cache-groups: \"beta\""],
            "expected two separate field lines, in order, on the wire; got: {raw:?}"
        );
        assert!(
            raw.lines().any(|line| line == "x-single: one"),
            "a single-valued header must still be one ordinary field line: {raw:?}"
        );
    }
}
