//! CHECK-02: `radis-check` must never echo the `--invalidate-token` value
//! back on any output stream, in any mode.
//!
//! Runs the real compiled binary (not the library) against an edge URL that
//! refuses connections immediately, so this stays fast and needs no
//! `radis-edge` build. `wait_until_ready` fails quickly either way; the
//! only thing this test cares about is what landed on stdout/stderr along
//! the way.

use std::process::Command;

const TOKEN: &str = "radis-check-redaction-test-token-should-never-appear-anywhere";

#[test]
fn the_invalidate_token_never_appears_in_any_output_stream() {
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_radis-check"));
        command
            .arg("edge")
            .arg("http://127.0.0.1:1") // nothing listens on port 1: fast refusal
            .arg("--invalidate-token")
            .arg(TOKEN)
            .arg("--ready-timeout-secs")
            .arg("1")
            .arg("--request-timeout-secs")
            .arg("1");
        if json {
            command.arg("--json");
        }

        let output = command.output().expect("run radis-check");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            !stdout.contains(TOKEN),
            "json={json}: stdout leaked the invalidate token:\n{stdout}"
        );
        assert!(
            !stderr.contains(TOKEN),
            "json={json}: stderr leaked the invalidate token:\n{stderr}"
        );
        // Sanity: the run did produce output at all (a suggested command
        // referencing --auth-token), so this isn't accidentally passing
        // because the banner was skipped entirely.
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("--auth-token"),
            "json={json}: expected the suggested command in the output:\n{combined}"
        );
    }
}

/// A refusal before any request is sent only proves the startup banner is
/// clean. The harder boundary is an authenticated invalidation request to an
/// untrusted consumer: it can reflect the bearer token in its response body,
/// and failure evidence is printed in both human and JSON modes.
#[test]
fn a_consumer_reflecting_the_token_cannot_leak_it_through_failure_evidence() {
    let dir = std::env::temp_dir().join(format!(
        "radis-check-reflected-token-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let scenario = serde_json::json!({
        "id": "bhv-00-reflected-token",
        "name": "reflected invalidation token",
        "required": true,
        "spec": "security regression",
        "rationale": "A consumer response is untrusted and must never disclose the credential it received.",
        "requires": ["invalidation-authentication"],
        "steps": [
            {
                "step": "origin-program",
                "route": "/.well-known/radis/invalidate",
                "status": 500,
                "body": TOKEN
            },
            {
                "step": "invalidate",
                "groups": ["reflected-token-probe"],
                "token": "valid",
                "expect": { "status": 204 }
            }
        ]
    });
    std::fs::write(
        dir.join("bhv-00-reflected-token.json"),
        serde_json::to_vec_pretty(&scenario).unwrap(),
    )
    .unwrap();

    for json in [false, true] {
        // The runner's own programmable origin stands in for the consumer so
        // it can deterministically receive the authenticated request and
        // reflect TOKEN. Reserving then releasing a loopback port keeps the
        // child invocation self-contained.
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);

        let mut command = Command::new(env!("CARGO_BIN_EXE_radis-check"));
        command
            .arg("consumer")
            .arg(format!("http://{addr}"))
            .arg("--origin-listen")
            .arg(addr.to_string())
            .arg("--scenarios")
            .arg(&dir)
            .arg("--invalidate-token")
            .arg(TOKEN)
            .arg("--ready-timeout-secs")
            .arg("2")
            .arg("--request-timeout-secs")
            .arg("2");
        if json {
            command.arg("--json");
        }

        let output = command.output().expect("run reflected-token scenario");
        assert_eq!(
            output.status.code(),
            Some(1),
            "the programmed 500 must fail the scenario"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{stdout}{stderr}");
        assert!(
            !combined.contains(TOKEN),
            "json={json}: reflected token leaked through failure evidence:\n{combined}"
        );
        assert!(
            combined.contains("[REDACTED INVALIDATION TOKEN]"),
            "json={json}: the reflected response was not exercised/redacted:\n{combined}"
        );
    }

    let _ = std::fs::remove_dir_all(dir);
}

/// Evidence is truncated and Debug-escaped before the output-boundary
/// redactor runs. A token that straddles a truncation point, or that contains
/// a byte Debug escapes (`"` or `\`), must still never appear in any form.
#[test]
fn a_reflected_token_cannot_leak_through_truncation_or_escaping() {
    const PREFIX: &str = "zqxSENTINEL";
    let token = format!("{PREFIX}\"synthetic\\secret-XYZ");
    let dir = std::env::temp_dir().join(format!(
        "radis-check-truncated-token-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let scenarios = [
        // Straddles the 200-character observed-body evidence window.
        (
            "bhv-01-invalidate-boundary",
            serde_json::json!([
                { "step": "origin-program", "route": "/.well-known/radis/invalidate",
                  "status": 500, "body": format!("{}{token}", "A".repeat(190)) },
                { "step": "invalidate", "groups": ["probe"], "token": "valid",
                  "expect": { "status": 204 } }
            ]),
        ),
        // Straddles the 120-character failure-message window.
        (
            "bhv-02-request-boundary",
            serde_json::json!([
                { "step": "origin-program", "route": "/r", "body": format!("{}{token}", "B".repeat(110)) },
                { "step": "request", "path": "/r", "expect": { "status": 200, "body": "other" } }
            ]),
        ),
        // Whole token, within the window: only Debug escaping is in play.
        (
            "bhv-03-invalidate-whole",
            serde_json::json!([
                { "step": "origin-program", "route": "/.well-known/radis/invalidate",
                  "status": 500, "body": token },
                { "step": "invalidate", "groups": ["probe"], "token": "valid",
                  "expect": { "status": 204 } }
            ]),
        ),
    ];
    for (id, steps) in scenarios {
        let scenario = serde_json::json!({
            "id": id, "name": id, "required": true, "spec": "security regression",
            "rationale": "Reflected credentials must not survive evidence rendering.",
            "requires": ["invalidation-authentication"], "steps": steps
        });
        std::fs::write(
            dir.join(format!("{id}.json")),
            serde_json::to_vec_pretty(&scenario).unwrap(),
        )
        .unwrap();
    }

    for json in [false, true] {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let mut command = Command::new(env!("CARGO_BIN_EXE_radis-check"));
        command
            .arg("consumer")
            .arg(format!("http://{addr}"))
            .arg("--origin-listen")
            .arg(addr.to_string())
            .arg("--scenarios")
            .arg(&dir)
            .arg("--invalidate-token")
            .arg(&token)
            .arg("--ready-timeout-secs")
            .arg("2")
            .arg("--request-timeout-secs")
            .arg("2");
        if json {
            command.arg("--json");
        }
        let output = command.output().expect("run reflected-token scenarios");
        assert_eq!(output.status.code(), Some(1), "every probe must fail");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // Positive control: the reflections really were rendered as evidence.
        assert!(combined.contains("AAAAAAAAAA"), "json={json}: {combined}");
        assert!(combined.contains("BBBBBBBBBB"), "json={json}: {combined}");
        assert!(
            !combined.contains(&PREFIX[..7]),
            "json={json}: a reflected token (or its prefix) leaked:\n{combined}"
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}
