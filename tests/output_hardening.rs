//! Untrusted header evidence must not execute terminal controls or disclose URL credentials.
use std::process::Command;

#[test]
fn userinfo_is_rejected_before_the_banner_in_both_modes() {
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_radis-check"));
        command.args([
            "consumer",
            "http://alice:secret-sentinel@127.0.0.1:1",
            "--ready-timeout-secs",
            "0",
        ]);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!text.contains("secret-sentinel"));
        assert!(!text.contains("alice"));
        assert!(text.contains("userinfo"));
    }
}

#[test]
fn header_controls_are_escaped_in_human_and_json_evidence() {
    let dir = std::env::temp_dir().join(format!("radis-output-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let header = "public, sentinel\u{009b}2J\u{009d}fake\u{202e}FAIL";
    let scenario = serde_json::json!({
        "id":"bhv-00-terminal", "name":"terminal controls", "required":true,
        "spec":"output regression", "rationale":"Consumer field values are untrusted.",
        "steps":[
            {"step":"origin-program", "route":"/r", "headers":{"cache-control":header}, "body":"actual"},
            {"step":"request", "path":"/r", "expect":{"status":200, "body":"wrong"}}
        ]
    });
    std::fs::write(
        dir.join("bhv-00-terminal.json"),
        serde_json::to_vec(&scenario).unwrap(),
    )
    .unwrap();
    for json in [false, true] {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = port.local_addr().unwrap();
        drop(port);
        let mut command = Command::new(env!("CARGO_BIN_EXE_radis-check"));
        command
            .args([
                "consumer",
                &format!("http://{addr}"),
                "--origin-listen",
                &addr.to_string(),
                "--scenarios",
            ])
            .arg(&dir)
            .args(["--ready-timeout-secs", "2"]);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for control in ['\u{009b}', '\u{009d}', '\u{202e}'] {
            assert!(
                !text.contains(control),
                "raw control reached output: {text:?}"
            );
        }
        assert!(text.contains("sentinel"), "header evidence missing: {text}");
        assert!(text.contains("u{9b}"), "CSI evidence was dropped: {text}");
        if json {
            let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(!document.to_string().contains('\u{009b}'));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn credentials_are_redacted_before_control_escaping() {
    let token = "synthetic\u{009b}secret";
    assert_eq!(
        radis_check::report::terminal_line(token, Some(token)),
        "[REDACTED INVALIDATION TOKEN]"
    );
    let mut json = serde_json::json!({"evidence": token});
    radis_check::report::redact_invalidation_token_from_json(&mut json, Some(token));
    radis_check::report::escape_json_controls(&mut json);
    assert_eq!(json["evidence"], "[REDACTED INVALIDATION TOKEN]");
}
