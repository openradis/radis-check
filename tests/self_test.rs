//! The project's behavioral-suite gate.
//!
//! Starts `radis-check`'s own origin, puts a real `radis-edge` child process
//! in front of it, and runs **every** scenario in `conformance/behavior/`
//! against it. The reference consumer has to pass its own behavioral suite
//! in CI, on every commit, or the suite is just documentation. The broader
//! Consumer Profile also requires the separate static parsing suite and is
//! not awarded by this test alone.
//!
//! The edge runs as a process rather than in-process because pingora's
//! server owns the process (signals, its own runtimes) — and because that is
//! how an operator runs it, which is the only configuration this suite is
//! entitled to make claims about.
//!
//! Set `RADIS_EDGE_BIN` to test a prebuilt binary; set `RADIS_EDGE_TEST_LOG`
//! to see the child's logs.

// CHECK-05: the workspace claims Rust 1.85, and let-chains require 1.88.
#![allow(clippy::collapsible_if)]

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use radis_check::exec::{Outcome, Runner};
use radis_check::{Verdict, origin, report, run_all, scenario};

const TOKEN: &str = "radis-check-self-test-token";

/// A supervised `radis-edge`, shut down the way it is meant to be.
struct Edge {
    child: Child,
    port: u16,
    base: String,
    stopped: bool,
}

impl Edge {
    /// SIGINT, not SIGTERM, and not SIGKILL: pingora treats SIGINT as its
    /// fast-shutdown signal, and a runner that killed the process could not
    /// tell a clean exit from a hung one.
    fn interrupt_and_wait(&mut self, timeout: Duration) -> Result<(), String> {
        self.stopped = true;
        let pid = self.child.id().to_string();
        let sent = Command::new("kill")
            .args(["-INT", "--", &pid])
            .status()
            .map_err(|e| format!("could not invoke kill(1) for the edge: {e}"))?;
        if !sent.success() {
            return Err(format!(
                "could not signal the edge with SIGINT: kill(1) exited {sent}"
            ));
        }
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                Ok(None) => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return Err(format!("the edge ignored SIGINT for {timeout:?}"));
                }
                Err(e) => return Err(format!("could not wait for the edge: {e}")),
            }
        }
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Locate the reference edge, building it if necessary.
///
/// Honors `RADIS_EDGE_BIN` first, so this test can run against a prebuilt
/// binary outside the private integration monorepo (there is no
/// `-p radis-edge` to build in a standalone checkout). Otherwise builds the
/// workspace edge and uses exactly the executable that build reported.
///
/// When neither yields a binary the gate FAILS: an `eprintln!` is captured
/// by the test harness, so "skip and pass" would make a green run silently
/// vacuous. It never falls back to a previously built binary after a failed
/// build, which would test stale code. `RADIS_CHECK_SKIP_EDGE_SELF_TEST=1`
/// is the explicit, visible opt-out.
fn edge_binary() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RADIS_EDGE_BIN") {
        return Some(PathBuf::from(path));
    }

    // `…/target/<profile>/deps/self_test-<hash>` → `…/target/<profile>`.
    let profile_dir = std::env::current_exe()
        .expect("test binary path")
        .parent()
        .and_then(|deps| deps.parent())
        .map(PathBuf::from)
        .expect("target/<profile>");
    let release = profile_dir.file_name().is_some_and(|n| n == "release");
    let prebuilt = profile_dir.join("radis-edge");

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut command = Command::new(cargo);
    command
        .arg("build")
        .arg("--locked")
        .arg("-p")
        .arg("radis-edge")
        .arg("--message-format=json-render-diagnostics")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if release {
        command.arg("--release");
    }

    match command.spawn() {
        Ok(mut child) => {
            let mut executable = None;
            if let Some(stdout) = child.stdout.take() {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    let Ok(message) = serde_json::from_str::<serde_json::Value>(&line) else {
                        continue;
                    };
                    if message["reason"] == "compiler-artifact"
                        && message["target"]["name"] == "radis-edge"
                    {
                        if let Some(path) = message["executable"].as_str() {
                            executable = Some(PathBuf::from(path));
                        }
                    }
                }
            }
            let status = child.wait().expect("cargo build");
            if status.success() {
                if let Some(path) = executable {
                    return Some(path);
                }
            }
        }
        Err(e) => eprintln!("note: could not run cargo to build radis-edge ({e})"),
    }

    if std::env::var_os("RADIS_CHECK_SKIP_EDGE_SELF_TEST").is_some() {
        eprintln!("SKIPPING (RADIS_CHECK_SKIP_EDGE_SELF_TEST is set): no radis-edge binary");
        return None;
    }
    panic!(
        "no radis-edge binary to test: the build failed or reported no executable \
         (a stale {} is deliberately not used). In a standalone radis-check checkout, \
         point at one explicitly:\n  RADIS_EDGE_BIN=/path/to/radis-edge cargo test -p radis-check\n\
         or opt out visibly with RADIS_CHECK_SKIP_EDGE_SELF_TEST=1",
        prebuilt.display()
    );
}

/// Hand out a listen port for the child edge.
///
/// Same reasoning as `edge/radis-edge/tests/support`: a released ephemeral
/// port can be handed to two tests at once, so candidates come from a
/// process-global counter and are bind-tested before use.
fn free_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = 24_000u64 + u64::from(std::process::id() % 15_000);
    for _ in 0..2_000 {
        let candidate = (base + NEXT.fetch_add(1, Ordering::SeqCst)) % 40_000 + 20_000;
        let port = u16::try_from(candidate).expect("in range");
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port for the child edge");
}

fn spawn_edge(origin_addr: SocketAddr) -> Option<Edge> {
    let binary = edge_binary()?;
    let port = free_port();
    let mut command = Command::new(binary);
    command
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--origin")
        .arg(origin_addr.to_string())
        .arg("--auth-token")
        .arg(TOKEN)
        // Delivery-profile §5.2.2 (2026-08-24 amendment): the allowlist is
        // now required whenever --auth-token is set. Most scenarios address
        // the edge directly with no Host override, so their stored
        // responses belong to exactly http://127.0.0.1:<port> — the
        // scenario DSL's `${consumer_origin}` expands to this same value
        // (see `exec::expand_consumer_origin`) — matching
        // `edge/radis-edge/tests/support::Edge::spawn`'s identical fix.
        //
        // The literal origins below are additionally authorized for
        // the handful of scenarios carrying the `invalidation-secondary-
        // origin` requirement (`conformance/behavior/README.md`), which
        // name an origin other than the edge's own default address:
        // `bhv-19` (origin discrimination — must invalidate one authority
        // and refuse B with 403 while leaving both cached copies untouched;
        // do not add http://b.bhv-19.example to this allowlist) and
        // `bhv-24` (origin normalization — the matching case needs its
        // normalized form authorized; the port- and scheme-mismatch cases
        // are authorized too, so their 204s prove the origin genuinely did
        // not match rather than merely being forbidden).
        .arg("--invalidate-origin")
        .arg(format!("http://127.0.0.1:{port}"))
        .arg("--invalidate-origin")
        .arg("http://a.bhv-19.example")
        .arg("--invalidate-origin")
        .arg("http://originnorm.bhv-24.example")
        .arg("--invalidate-origin")
        .arg("http://allowed.bhv-07.example")
        .arg("--invalidate-origin")
        .arg("http://originport.bhv-24.example:8080")
        .arg("--invalidate-origin")
        .arg("https://originscheme.bhv-24.example")
        .env(
            "RUST_LOG",
            std::env::var("RADIS_EDGE_TEST_LOG")
                .as_deref()
                .unwrap_or("error"),
        )
        .stdout(Stdio::null());
    if std::env::var("RADIS_EDGE_TEST_LOG").is_err() {
        command.stderr(Stdio::null());
    }
    let child = command.spawn().expect("failed to start radis-edge");
    Some(Edge {
        child,
        port,
        base: format!("http://127.0.0.1:{port}"),
        stopped: false,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reference_edge_passes_the_behavioral_suite() {
    let scenarios = scenario::embedded().expect("the embedded scenarios parse");
    assert_eq!(
        scenarios
            .iter()
            .filter(|scenario| scenario.required)
            .count(),
        scenario::canonical_required_ids().len(),
        "the self-test must run every required embedded scenario"
    );

    let origin = origin::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("origin");
    let Some(mut edge) = spawn_edge(origin.addr) else {
        return;
    };

    let runner = Runner::new(
        &edge.base,
        origin.state.clone(),
        origin.addr,
        Some(TOKEN.to_string()),
        Duration::from_secs(30),
    )
    .expect("valid consumer origin");
    runner
        .wait_until_ready(Duration::from_secs(60), |progress| {
            eprintln!("… {progress}")
        })
        .await
        .expect("the child edge should proxy to the runner's origin");

    let results = run_all(&runner, &scenarios, |result| {
        for line in report::scenario_lines(result) {
            println!("{line}");
        }
    })
    .await;
    let verdict = Verdict::of(&results);
    println!("\n{}", report::verdict_line(&verdict));

    // Shut the edge down before asserting, so a failure still leaves no
    // process behind for the next test to trip over.
    let shutdown = edge.interrupt_and_wait(Duration::from_secs(10));

    let failures: Vec<String> = results
        .iter()
        .filter_map(|result| match &result.outcome {
            Outcome::Fail(failure) => Some(format!(
                "{}: step {} ({}) — {}\n      expected: {}\n      observed: {}",
                result.id,
                failure.step_index,
                failure.step,
                failure.message,
                failure.expected.join("; "),
                failure.observed.join("; "),
            )),
            Outcome::Skip(reason) => Some(format!("{}: skipped — {reason}", result.id)),
            Outcome::Pass => None,
        })
        .collect();
    assert!(
        failures.is_empty(),
        "the reference edge failed its own behavioral conformance suite:\n  {}",
        failures.join("\n  ")
    );
    assert_eq!(verdict.label(), "PASS");
    assert_eq!(verdict.required_passed, verdict.required_total);
    assert_eq!(
        verdict.passed, verdict.total,
        "reference edge must pass optional stale capabilities too"
    );
    assert_eq!(
        verdict.required_total,
        scenario::canonical_required_ids().len()
    );

    shutdown.expect("the edge should exit on SIGINT");

    // No orphan: the listen port is bindable again, which it would not be if
    // the process (or a worker of it) were still holding the socket.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::net::TcpListener::bind(("127.0.0.1", edge.port)).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "port {} is still held after the edge exited — an orphan is running",
            edge.port
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A consumer that is not there at all must produce a diagnostic, not a
/// hang and not a panic — the runner is operator-facing tooling first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_absent_consumer_is_reported_not_hung() {
    let origin = origin::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("origin");
    let port = free_port();
    let runner = Runner::new(
        &format!("http://127.0.0.1:{port}"),
        origin.state.clone(),
        origin.addr,
        None,
        Duration::from_secs(1),
    )
    .expect("valid consumer origin");
    let error = runner
        .wait_until_ready(Duration::from_millis(500), |_| {})
        .await
        .expect_err("nothing is listening there");
    assert!(error.contains("did not become ready"), "{error}");
}

/// The suite has teeth: point it at a "consumer" that does no caching at
/// all — the runner's own origin, standing in for a bare pass-through proxy
/// — and every single scenario must fail.
///
/// This is the anti-vacuity gate. A behavioral assertion that holds for a
/// cache and also for something that is not a cache proves nothing, and that
/// failure mode is invisible from a green run against the reference edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consumer_that_never_caches_fails_every_scenario() {
    let scenarios = scenario::embedded().unwrap();
    let origin = origin::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("origin");

    // The origin *is* the consumer here: it answers every request from the
    // application, which is precisely what a non-cache does.
    let runner = Runner::new(
        &format!("http://{}", origin.addr),
        origin.state.clone(),
        origin.addr,
        Some(TOKEN.to_string()),
        Duration::from_secs(10),
    )
    .expect("valid consumer origin");
    runner
        .wait_until_ready(Duration::from_secs(10), |_| {})
        .await
        .expect("the origin answers for itself");

    let results = run_all(&runner, &scenarios, |_| {}).await;
    let survived: Vec<&str> = results
        .iter()
        .filter(|r| !matches!(r.outcome, Outcome::Fail(_)))
        .map(|r| r.id.as_str())
        .collect();
    assert!(
        survived.is_empty(),
        "these scenarios passed against something that does not cache at all, \
         so they are not testing what they claim: {survived:?}"
    );
}

/// A stricter anti-vacuity control than the bare origin above. The bare
/// origin fails many scenarios only because it emits no `Cache-Status` and
/// has no §5 endpoint. This stand-in is an *honest non-cache*: it forwards
/// every request, adds a truthful RFC 9211 `Cache-Status` with no hit, and
/// answers the §5 endpoint with plausible authentication/field validation —
/// but it never stores anything. A scenario that still passes against it does
/// not discriminate a cache from a pass-through for the rule it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_non_caching_proxy_fails_every_scenario() {
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let scenarios = scenario::embedded().unwrap();
    let origin = origin::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("origin");
    let upstream = origin.addr;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let service = service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req
                            .uri()
                            .path_and_query()
                            .map_or("/".to_string(), |p| p.to_string());
                        let reply = |status: u16, body: bytes::Bytes| {
                            hyper::Response::builder()
                                .status(status)
                                .header("cache-status", "honest-noncache; fwd=uri-miss")
                                .body(Full::new(body))
                                .unwrap()
                        };
                        if req.uri().path() == "/.well-known/radis/invalidate" {
                            let headers = req.headers();
                            let authorized = headers.get("authorization").is_some_and(|v| {
                                v.as_bytes() == format!("Bearer {TOKEN}").as_bytes()
                            });
                            if !authorized {
                                return Ok::<_, std::convert::Infallible>(reply(
                                    401,
                                    bytes::Bytes::new(),
                                ));
                            }
                            let origins: Vec<_> = headers
                                .get_all("radis-invalidation-origin")
                                .iter()
                                .collect();
                            let origin_ok = origins.len() == 1
                                && matches!(
                                    sfv::Parser::parse_item(origins[0].as_bytes()),
                                    Ok(item) if matches!(&item.bare_item, sfv::BareItem::String(s)
                                        if s.as_str().contains("://"))
                                );
                            let groups: Vec<String> = headers
                                .get_all("cache-group-invalidation")
                                .iter()
                                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                                .collect();
                            let groups_ok = groups.is_empty()
                                || sfv::Parser::parse_list(groups.join(", ").as_bytes()).is_ok_and(
                                    |list| {
                                        list.iter().all(|m| {
                                            matches!(m,
                                        sfv::ListEntry::Item(i) if matches!(&i.bare_item,
                                            sfv::BareItem::String(s) if !s.as_str().is_empty()))
                                        })
                                    },
                                );
                            let status = if origin_ok && groups_ok { 204 } else { 400 };
                            return Ok(reply(status, bytes::Bytes::new()));
                        }
                        let method = req.method().as_str().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let client = radis_check::client::HttpClient::new(Duration::from_secs(30));
                        let body_text = String::from_utf8_lossy(&body).into_owned();
                        let forwarded = client
                            .send(
                                &method,
                                &format!("http://{upstream}{path}"),
                                &[],
                                (!body.is_empty()).then_some(body_text.as_str()),
                            )
                            .await;
                        Ok(match forwarded {
                            Ok(response) => reply(response.status, response.body),
                            Err(_) => reply(502, bytes::Bytes::new()),
                        })
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let runner = Runner::new(
        &format!("http://{proxy_addr}"),
        origin.state.clone(),
        origin.addr,
        Some(TOKEN.to_string()),
        Duration::from_secs(3),
    )
    .expect("valid consumer origin");
    runner
        .wait_until_ready(Duration::from_secs(10), |_| {})
        .await
        .expect("the honest non-cache proxies to the origin");

    let results = run_all(&runner, &scenarios, |_| {}).await;
    let survived: Vec<&str> = results
        .iter()
        .filter(|r| !matches!(r.outcome, Outcome::Fail(_)))
        .map(|r| r.id.as_str())
        .collect();
    for r in &results {
        if let Outcome::Fail(f) = &r.outcome {
            println!(
                "{}: step {} ({}) — {}",
                r.id, f.step_index, f.step, f.message
            );
        } else {
            println!("{}: {:?}", r.id, r.outcome);
        }
    }
    // Every canonical scenario must fail here. bhv-08 used to survive,
    // because refusing to store a malformed response looks the same as never
    // storing; since the 2026-10-02 amendment it also requires a valid
    // control route to be stored and reused, which a consumer that never
    // stores cannot do. Any survivor fails here.
    const KNOWN_NON_DISCRIMINATING: &[&str] = &[];
    assert_eq!(
        survived, KNOWN_NON_DISCRIMINATING,
        "these scenarios passed against an honest pass-through that never stores, \
         so they do not discriminate a cache from a non-cache"
    );
}

/// Every scenario that needs a credential is skipped — not failed, and not
/// silently passed — when the operator did not supply one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenarios_needing_a_token_are_skipped_without_one() {
    let scenarios = scenario::embedded().unwrap();
    let needing_token: Vec<&scenario::Scenario> = scenarios
        .iter()
        .filter(|s| {
            s.requires
                .contains(&scenario::Requirement::InvalidationAuthentication)
        })
        .collect();
    assert!(
        needing_token.len() >= 3,
        "out-of-band invalidation, strict invalidation and the fence all need a token"
    );

    let origin = origin::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("origin");
    let runner = Runner::new(
        "http://127.0.0.1:1",
        origin.state.clone(),
        origin.addr,
        None,
        Duration::from_millis(200),
    )
    .expect("valid consumer origin");
    for scenario in needing_token {
        let result = runner.run_scenario(scenario).await;
        match result.outcome {
            Outcome::Skip(reason) => assert!(reason.contains("--invalidate-token"), "{reason}"),
            other => panic!("{} should have been skipped, got {other:?}", scenario.id),
        }
    }
}
