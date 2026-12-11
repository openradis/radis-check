//! The report's identity fields, end to end through the real binary: the
//! executable hash is of the bytes that actually ran, the source identity is
//! this checkout's (or honestly `unknown`), the lockfile hash is of the
//! lockfile the build found, and the operator's consumer identity round-trips
//! — redacted like every other output string.
//!
//! A run whose consumer never becomes ready writes no report: the ready-wait
//! error ends it before any verdict, so a URL that refuses connections
//! cannot exercise these fields. These tests use the fast path that
//! `consumer_subcommand.rs` and `token_redaction.rs` already rely on: the
//! runner's own origin stands in for the consumer, so readiness is
//! immediate, and a one-scenario `--scenarios` directory keeps the run
//! short. Such a run is a partial run by construction; nothing here depends
//! on more than the report it writes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::Digest;

const CONSUMER: &str = "test-consumer build 42";
const BINARY: &str = env!("CARGO_BIN_EXE_radis-check");

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    sha2::Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_lowercase_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A directory holding one scenario that passes against the origin itself.
fn scenario_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "radis-check-identity-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let scenario = serde_json::json!({
        "id": "bhv-00-identity-probe",
        "name": "identity probe",
        "required": true,
        "spec": "report identity",
        "rationale": "Any short run that writes a report.",
        "steps": [
            { "step": "origin-program", "route": "/identity-probe", "status": 200, "body": "probe" },
            { "step": "request", "path": "/identity-probe",
              "expect": { "status": 200, "body": "probe" } }
        ]
    });
    std::fs::write(
        dir.join("bhv-00-identity-probe.json"),
        serde_json::to_vec_pretty(&scenario).unwrap(),
    )
    .unwrap();
    dir
}

/// Runs the binary against its own origin with `dir` as the scenarios.
fn run(dir: &Path, extra: &[&str], consumer_env: Option<&str>) -> Output {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let mut command = Command::new(BINARY);
    command
        .args(["consumer", &format!("http://{addr}"), "--origin-listen"])
        .arg(addr.to_string())
        .arg("--scenarios")
        .arg(dir)
        .args(["--ready-timeout-secs", "5", "--request-timeout-secs", "5"])
        .args(extra)
        .env_remove("RADIS_CHECK_INVALIDATE_TOKEN")
        .env_remove("RADIS_CHECK_CONSUMER_IDENTITY");
    if let Some(value) = consumer_env {
        command.env("RADIS_CHECK_CONSUMER_IDENTITY", value);
    }
    command.output().expect("run radis-check")
}

fn report_of(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be exactly one JSON document ({e}):\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn the_json_report_identifies_the_executable_that_ran_and_the_supplied_consumer() {
    let dir = scenario_dir("json");
    let output = run(&dir, &["--json", "--consumer-identity", CONSUMER], None);
    let _ = std::fs::remove_dir_all(&dir);
    let report = report_of(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        report["summary"]["verdict"], "PASS",
        "sanity: the probe scenario ran: {stderr}"
    );

    let identity = &report["checker_identity"];
    assert_eq!(identity["attestation"], "self-attested, unsigned");
    assert_eq!(
        identity["executable_sha256"],
        sha256_file(Path::new(BINARY)),
        "the hash must be of the bytes that actually ran"
    );
    assert_eq!(
        report["consumer_identity"], CONSUMER,
        "recorded exactly as supplied"
    );

    let source = &identity["source"];
    match source["kind"].as_str() {
        Some("git-checkout") => {
            let commit = source["commit"]
                .as_str()
                .unwrap_or_else(|| panic!("a checkout names its commit: {source}"));
            assert!(is_lowercase_hex(commit, 40), "{commit}");
            let head = Command::new("git")
                .args(["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"])
                .output()
                .expect("git ran at build time, so it runs now");
            assert!(head.status.success(), "{head:?}");
            assert_eq!(
                commit,
                String::from_utf8_lossy(&head.stdout).trim(),
                "the recorded commit is this checkout's HEAD"
            );
            assert!(source["dirty"].is_boolean(), "{source}");
        }
        Some("cargo-package") => {
            let commit = source["commit"].as_str().unwrap_or_default();
            assert!(is_lowercase_hex(commit, 40), "{source}");
            assert!(source["dirty"].is_boolean(), "{source}");
        }
        Some("unknown") => {
            assert!(
                source["commit"].is_null(),
                "an unknown source is never given a commit: {source}"
            );
            assert!(
                source["dirty"].is_null(),
                "an unknown source is never called clean: {source}"
            );
        }
        other => panic!("unexpected source kind {other:?}: {source}"),
    }
    assert!(
        !source["detail"].as_str().unwrap_or_default().is_empty(),
        "{source}"
    );

    let build = &identity["build"];
    assert_eq!(
        report["runner"],
        concat!("radis-check ", env!("CARGO_PKG_VERSION")),
        "runner keeps its exact meaning"
    );
    assert_eq!(build["package"], report["runner"]);
    assert_eq!(build["features"], serde_json::json!([]));
    assert!(
        matches!(build["profile"].as_str(), Some("debug" | "release")),
        "{build}"
    );
    let rustc = build["rustc"].as_str().unwrap_or_default();
    assert!(rustc == "unknown" || rustc.starts_with("rustc "), "{rustc}");
    assert!(!build["target"].as_str().unwrap_or_default().is_empty());
    let lockfile = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|dir| dir.join("Cargo.lock"))
        .find(|path| path.is_file());
    match lockfile {
        Some(path) => assert_eq!(
            build["cargo_lock_sha256"],
            sha256_file(&path),
            "the hash of {}",
            path.display()
        ),
        None => assert!(build["cargo_lock_sha256"].is_null(), "{build}"),
    }

    // Under --json the human identity block goes to stderr, never into the
    // one JSON document on stdout.
    assert!(
        stderr.contains("self-attested and unsigned: identifies this checker build"),
        "{stderr}"
    );
}

#[test]
fn the_human_report_prints_the_identity_block_after_the_verdict() {
    let dir = scenario_dir("human");
    let supplied = run(&dir, &[], Some(CONSUMER));
    let not_supplied = run(&dir, &["--json"], None);
    let blank = run(&dir, &["--json", "--consumer-identity", " \t "], None);
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&supplied.stdout);
    let verdict_at = stdout
        .find("PARTIAL RUN")
        .unwrap_or_else(|| panic!("a --scenarios run is labelled partial: {stdout}"));
    let block_at = stdout
        .find("checker: radis-check ")
        .unwrap_or_else(|| panic!("no identity block: {stdout}"));
    assert!(block_at > verdict_at, "the block follows the verdict lines");
    assert!(
        stdout.contains(&format!(
            "checker executable sha256: {}",
            sha256_file(Path::new(BINARY))
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "self-attested and unsigned: identifies this checker build; does not authenticate \
             it or certify the result"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("consumer (as supplied, not verified): {CONSUMER}")),
        "the environment variable supplies the identity too: {stdout}"
    );

    let report = report_of(&not_supplied);
    assert!(
        report["consumer_identity"].is_null(),
        "{}",
        report["consumer_identity"]
    );
    let stderr = String::from_utf8_lossy(&not_supplied.stderr);
    assert!(
        stderr.contains("consumer: not identified (pass --consumer-identity)"),
        "{stderr}"
    );

    let report = report_of(&blank);
    assert!(
        report["consumer_identity"].is_null(),
        "blank text is not an identity: {}",
        report["consumer_identity"]
    );
}

/// The human block escapes control characters in the operator's text, so
/// redaction must happen before that rendering: a credential containing one
/// would no longer match once escaped. This token contains one on purpose.
#[test]
fn the_consumer_identity_is_redacted_like_every_other_output_string() {
    const PREFIX: &str = "zqxIDENTITY";
    const TOKEN: &str = "zqxIDENTITY-redaction-token\u{1b}never-printed";
    let supplied = format!("edge configured with {TOKEN}");
    let dir = scenario_dir("redaction");
    for json in [false, true] {
        let mut extra = vec![
            "--invalidate-token",
            TOKEN,
            "--consumer-identity",
            supplied.as_str(),
        ];
        if json {
            extra.push("--json");
        }
        let output = run(&dir, &extra, None);
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !combined.contains(PREFIX),
            "json={json}: the consumer identity leaked the token, raw or escaped:\n{combined}"
        );
        assert!(
            combined.contains(
                "consumer (as supplied, not verified): edge configured with \
                 [REDACTED INVALIDATION TOKEN]"
            ),
            "json={json}: {combined}"
        );
        if json {
            assert_eq!(
                report_of(&output)["consumer_identity"],
                "edge configured with [REDACTED INVALIDATION TOKEN]"
            );
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
