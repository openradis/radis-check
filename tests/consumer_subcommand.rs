//! `consumer` is the primary subcommand (any RADIS consumer, not only
//! `radis-edge`); `edge` is kept as a `clap` alias for compatibility with
//! scripts and CI jobs written against the earlier name. Both must actually
//! work, and work identically.
//!
//! Runs the real compiled binary (not the library) against a URL that
//! refuses connections immediately, so this stays fast and needs no
//! `radis-edge` build — `--list` doesn't even need a reachable consumer, and
//! the ready-wait path fails fast either way.

use std::process::{Command, Output};

fn run(subcommand: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_radis-check"))
        .arg(subcommand)
        .args(extra)
        .output()
        .expect("run radis-check")
}

/// `--help` on the top-level command lists `consumer` (with `edge` named as
/// its alias), and `radis-check edge --help` / `radis-check consumer --help`
/// both work.
#[test]
fn consumer_is_primary_and_edge_is_a_documented_alias() {
    let top = Command::new(env!("CARGO_BIN_EXE_radis-check"))
        .arg("--help")
        .output()
        .expect("run radis-check --help");
    assert!(top.status.success(), "{top:?}");
    let top_help = String::from_utf8_lossy(&top.stdout);
    assert!(
        top_help.contains("consumer"),
        "the consumer subcommand should be listed: {top_help}"
    );
    assert!(
        top_help.contains("alias: edge") || top_help.contains("[aliases: edge]"),
        "edge should be documented as an alias of consumer, not a separate command: {top_help}"
    );

    for subcommand in ["consumer", "edge"] {
        let help = run(subcommand, &["--help"]);
        assert!(help.status.success(), "{subcommand} --help: {help:?}");
        let rendered = String::from_utf8_lossy(&help.stdout);
        assert!(
            rendered.contains("CONSUMER_URL"),
            "{subcommand} --help should describe the same CONSUMER_URL argument: {rendered}"
        );
    }
}

/// `--list` needs no reachable consumer at all, so it is the cheapest way to
/// prove both subcommand spellings run the exact same command underneath:
/// same scenario count, same profile banner.
#[test]
fn consumer_and_edge_list_the_same_scenarios() {
    let consumer = run("consumer", &["--list"]);
    let edge = run("edge", &["--list"]);
    assert!(consumer.status.success(), "{consumer:?}");
    assert!(edge.status.success(), "{edge:?}");
    assert_eq!(
        consumer.stdout, edge.stdout,
        "consumer and edge must behave identically — edge is an alias, not a second \
         implementation"
    );
}

/// Strips the one thing that legitimately differs run to run: the
/// per-process `rc=<nonce>-ready-<attempt>` cache-busting query parameter
/// (see `Runner::new` / `Runner::wait_until_ready` in `src/exec.rs`).
/// Everything else in the diagnostic is deterministic.
fn without_run_nonce(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("rc=") {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(['&', ' ', '\n']).unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Past `--list`, both spellings drive an actual run identically too: same
/// failure, for the same reason, against a URL nothing listens on.
#[test]
fn consumer_and_edge_behave_identically_against_an_unreachable_url() {
    let args = [
        "http://127.0.0.1:1",
        "--ready-timeout-secs",
        "1",
        "--request-timeout-secs",
        "1",
    ];
    let consumer = run("consumer", &args);
    let edge = run("edge", &args);

    assert_eq!(consumer.status.code(), edge.status.code());
    let consumer_stdout = String::from_utf8_lossy(&consumer.stdout);
    assert!(
        consumer_stdout.contains("invalidation authentication adapter  static HTTP Bearer token"),
        "the human report must declare the runner's narrower authentication capability: \
         {consumer_stdout}"
    );
    let consumer_stderr = without_run_nonce(&String::from_utf8_lossy(&consumer.stderr));
    let edge_stderr = without_run_nonce(&String::from_utf8_lossy(&edge.stderr));
    assert_eq!(
        consumer_stderr, edge_stderr,
        "the two subcommand spellings produced different diagnostics"
    );
    assert!(
        consumer_stderr.contains("did not become ready"),
        "sanity: the run should actually have failed to connect: {consumer_stderr}"
    );
}

/// The command suggested to operators must preserve bhv-19's denied-origin
/// precondition. Adding every named origin to the allowlist defeats the
/// portable authorization probe before it can run.
#[test]
fn the_generated_allowlist_preserves_the_forbidden_origin_control() {
    let output = run(
        "consumer",
        &[
            "http://127.0.0.1:1",
            "--filter",
            "bhv-19",
            "--invalidate-token",
            "synthetic-provisioning-token",
            "--ready-timeout-secs",
            "1",
            "--request-timeout-secs",
            "1",
        ],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("--invalidate-origin 'http://a.bhv-19.example'"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("--invalidate-origin 'http://b.bhv-19.example'"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "Keep this origin unauthorized for the supplied credential: http://b.bhv-19.example"
        ),
        "{stdout}"
    );
}

/// An empty credential (for example a CI secret that is unset, which many CI
/// systems expand to "") is no credential. Scenarios that need one must be
/// reported as skipped/INCOMPLETE, not run with `Authorization: Bearer ` and
/// blamed on the consumer as a FAIL.
#[test]
fn an_empty_invalidation_token_is_no_capability_not_a_consumer_failure() {
    let dir = std::env::temp_dir().join(format!(
        "radis-check-empty-token-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let scenario = serde_json::json!({
        "id": "bhv-00-needs-a-credential", "name": "needs a credential", "required": true,
        "spec": "§5.4", "rationale": "An empty credential is a missing capability.",
        "requires": ["invalidation-authentication"],
        "steps": [
            { "step": "origin-program", "route": "/.well-known/radis/invalidate", "status": 204 },
            { "step": "invalidate", "groups": ["g"], "token": "valid", "expect": { "status": 204 } }
        ]
    });
    std::fs::write(
        dir.join("bhv-00-needs-a-credential.json"),
        serde_json::to_vec(&scenario).unwrap(),
    )
    .unwrap();
    for (label, token) in [("empty", Some("")), ("absent", None)] {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let mut command = Command::new(env!("CARGO_BIN_EXE_radis-check"));
        command
            .args(["consumer", &format!("http://{addr}"), "--origin-listen"])
            .arg(addr.to_string())
            .arg("--scenarios")
            .arg(&dir)
            .args(["--ready-timeout-secs", "2", "--request-timeout-secs", "2"])
            .env_remove("RADIS_CHECK_INVALIDATE_TOKEN");
        if let Some(token) = token {
            command.args(["--invalidate-token", token]);
        }
        let output = command.output().expect("run radis-check");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{label}: {stdout}");
        assert!(stdout.contains("SKIPPED"), "{label}: {stdout}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn invalid_consumer_components_are_rejected_before_setup() {
    for url in [
        "http://127.0.0.1:9/prefix",
        "http://127.0.0.1:9/?mode=one",
        "http://127.0.0.1:9/?",
        "http://127.0.0.1:9/#fragment",
        "http://127.0.0.1:9//",
    ] {
        let output = run("consumer", &[url, "--ready-timeout-secs", "0"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            output.stdout.is_empty(),
            "must reject before setup banner: {output:?}"
        );
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("consumer URL must"), "{url}: {error}");
        assert!(!error.contains("did not become ready"), "{error}");
    }
    for url in ["http://127.0.0.1:9", "http://127.0.0.1:9/"] {
        let output = run("consumer", &[url, "--ready-timeout-secs", "0"]);
        assert!(String::from_utf8_lossy(&output.stderr).contains("did not become ready"));
        assert!(!output.stdout.is_empty(), "valid control must enter setup");
    }
}
