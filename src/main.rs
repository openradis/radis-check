//! The `radis-check` command line.
//!
//! See `conformance/behavior/README.md` for the scenario DSL, how to run
//! this against a consumer written in any language, and what a PASS means.
//!
//! A complete embedded run can establish
//! `RADIS Consumer Behavioral Suite 0.1: PASS`. It cannot by itself award
//! the named Consumer Profile, which also requires the independent static
//! parsing suite; output therefore says that profile is `NOT EVALUATED`.
//! A `--filter`ed run or `--scenarios` override instead prints an
//! unmistakable partial-run label regardless of how many selected scenarios
//! passed — see [`radis_check::Coverage`].

#![forbid(unsafe_code)]

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use radis_check::exec::Runner;
use radis_check::{
    BEHAVIORAL_SUITE, Coverage, INVALIDATION_AUTH_ADAPTER, Verdict, origin, report, run_all,
    scenario,
};

const AFTER_HELP: &str = "\
The scenarios live in conformance/behavior/*.json and are documented, step
verb by step verb, in conformance/behavior/README.md. radis-check imports no
part of any RADIS implementation: it starts its own origin, drives requests
through your consumer, and asserts on what came back and on how many
requests your consumer asked the origin to serve.";

#[derive(Parser)]
#[command(
    name = "radis-check",
    version,
    about = "Behavioral conformance runner for the RADIS delivery profile (consumer side)",
    after_help = AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check a running RADIS consumer: an edge, a CDN, Varnish, Envoy, a
    /// hand-written Go proxy — anything that implements the delivery
    /// profile's consumer side. This is deliberately not named after any
    /// one of them, `radis-edge` included: the profile is implementable by
    /// any consumer, and this runner never assumes a vendor.
    ///
    /// radis-check starts its own origin and prints the address to point
    /// your consumer at, then waits for it to start proxying there before
    /// running. `edge` is accepted as an alias, kept for scripts and CI
    /// jobs written against this subcommand's earlier name.
    #[command(after_help = AFTER_HELP, visible_alias = "edge")]
    Consumer(ConsumerArgs),
}

#[derive(Args)]
struct ConsumerArgs {
    /// Base URL of the consumer under test, e.g. http://127.0.0.1:8080.
    #[arg(value_name = "CONSUMER_URL", required_unless_present = "list")]
    consumer_url: Option<String>,

    /// Address radis-check's own origin listens on.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:0")]
    origin_listen: SocketAddr,

    /// Bearer token accepted by the consumer's out-of-band invalidation
    /// endpoint (spec §5.4). This is radis-check's current authentication
    /// adapter, not a profile restriction: consumers using another
    /// conformant scheme need a runner adapter for that scheme. Scenarios
    /// that invalidate are skipped without it. Never printed back by
    /// radis-check, in any output mode.
    #[arg(
        long,
        value_name = "TOKEN",
        env = "RADIS_CHECK_INVALIDATE_TOKEN",
        hide_env_values = true
    )]
    invalidate_token: Option<String>,

    /// Run only scenarios whose id or name contains this substring. A
    /// filtered run cannot print a behavioral-suite PASS — see the crate-level
    /// docs — even if every scenario it runs passes.
    #[arg(long, value_name = "SUBSTRING")]
    filter: Option<String>,

    /// Also fail the process unless every selected optional capability
    /// scenario passes. This does not change the baseline profile verdict.
    #[arg(long)]
    require_optional: bool,

    /// List the scenarios that would run, and exit.
    #[arg(long)]
    list: bool,

    /// Emit machine-readable results on stdout; everything else on stderr.
    #[arg(long)]
    json: bool,

    /// Read scenarios from this directory instead of the embedded copies.
    /// Each file is schema-validated against `conformance/behavior/schema.json`
    /// exactly as strictly as the embedded scenarios are. A directory of
    /// scenarios never counts as the canonical suite, so a run using this
    /// flag cannot print a behavioral-suite PASS either.
    #[arg(long, value_name = "DIR")]
    scenarios: Option<PathBuf>,

    /// How long to wait for the consumer to start proxying to the origin.
    #[arg(long, value_name = "SECS", default_value_t = 120)]
    ready_timeout_secs: u64,

    /// Per-request timeout.
    #[arg(long, value_name = "SECS", default_value_t = 30)]
    request_timeout_secs: u64,

    /// The operator-supplied identity of the consumer build and
    /// configuration under test, e.g. "radis-edge 0.1.0 at commit X, default
    /// flags". Recorded in the report exactly as supplied (with any
    /// invalidation credential redacted) and never verified by radis-check.
    #[arg(long, value_name = "TEXT", env = "RADIS_CHECK_CONSUMER_IDENTITY")]
    consumer_identity: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let Command::Consumer(mut args) = Cli::parse().command;
    // An empty or blank credential (for example an unset CI secret expanded
    // to "") is no credential: scenarios needing one are skipped and the run
    // is INCOMPLETE, rather than sent `Bearer ` and blamed on the consumer.
    args.invalidate_token = args
        .invalidate_token
        .filter(|token| !token.trim().is_empty());
    let redaction_token = args.invalidate_token.clone();
    match run(args).await {
        Ok(code) => code,
        Err(message) => {
            eprintln!(
                "radis-check: {}",
                report::terminal_line(&message, redaction_token.as_deref())
            );
            ExitCode::from(2)
        }
    }
}

async fn run(args: ConsumerArgs) -> Result<ExitCode, String> {
    // Computed from the scenarios embedded in *this binary*, never from
    // what this invocation chose to run: `--filter`/`--scenarios` narrow or
    // replace the run below, but they can never narrow or replace what
    // "the canonical suite" means (CHECK-04).
    let canonical_ids = scenario::canonical_required_ids();
    // Spec §8.4 requires the published, unmodified artifacts. A custom
    // directory is never canonical even if it deliberately reuses every
    // canonical id, and an explicitly filtered run is never canonical even
    // if the filter happens to match every scenario.
    let eligible_for_canonical_claim = args.scenarios.is_none()
        && args.filter.is_none()
        && radis_check::embedded_artifacts_are_published();
    let redaction_token = args.invalidate_token.clone();

    let mut scenarios = match &args.scenarios {
        Some(dir) => scenario::from_dir(dir)?,
        None => scenario::embedded()?,
    };
    if let Some(filter) = &args.filter {
        scenarios.retain(|s| s.id.contains(filter.as_str()) || s.name.contains(filter.as_str()));
    }
    if scenarios.is_empty() {
        return Err("no scenario matched --filter".to_string());
    }

    // Human-facing output goes to stderr under --json, so stdout carries
    // exactly one JSON document and nothing else. Write errors are ignored
    // rather than panicked on: `radis-check … | head` is a reasonable thing
    // for an operator to type, and a broken pipe is not a conformance
    // failure.
    let note = |line: &str| {
        let line = report::terminal_line(line, redaction_token.as_deref());
        if args.json {
            let _ = writeln!(std::io::stderr(), "{line}");
        } else {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    };

    if args.list {
        note(&format!(
            "{BEHAVIORAL_SUITE} — {} scenario(s)",
            scenarios.len()
        ));
        let width = scenarios.iter().map(|s| s.id.len()).max().unwrap_or(0);
        for s in &scenarios {
            note(&format!(
                "  {:<width$}  {:<8}  {}",
                s.id,
                if s.required { "required" } else { "optional" },
                s.name
            ));
            note(&format!("  {:<width$}  {:<8}  {}", "", "", s.spec));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let consumer_url = args.consumer_url.clone().expect("required unless --list");
    // Validate before rendering the URL or binding the test origin.
    let consumer_origin = radis_check::exec::validate_consumer_url(&consumer_url)?;
    let required_origins = scenario::required_invalidation_origins(&scenarios, &consumer_origin);
    let forbidden_origins = scenario::forbidden_invalidation_origins(&scenarios, &consumer_origin);
    if let Some(origin) = required_origins.intersection(&forbidden_origins).next() {
        return Err(format!(
            "selected scenarios require {origin} to be both authorized and forbidden"
        ));
    }
    let required_capabilities: Vec<String> = scenarios
        .iter()
        .flat_map(|scenario| {
            scenario
                .requires
                .iter()
                .map(|requirement| requirement.as_str())
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(str::to_string)
        .collect();
    let origin = origin::spawn(args.origin_listen)
        .await
        .map_err(|e| format!("could not start the origin on {}: {e}", args.origin_listen))?;

    let runner = Runner::new(
        &consumer_url,
        origin.state.clone(),
        origin.addr,
        args.invalidate_token.clone(),
        Duration::from_secs(args.request_timeout_secs),
    )?;

    note(&format!(
        "{BEHAVIORAL_SUITE} — radis-check {}",
        env!("CARGO_PKG_VERSION")
    ));
    note(&format!("origin    {}", origin.addr));
    note(&format!("consumer  {consumer_url}"));
    note(&format!(
        "invalidation authentication adapter  {INVALIDATION_AUTH_ADAPTER}"
    ));
    note("");
    note("Start your consumer in front of that origin and leave it running.");
    if scenarios
        .iter()
        .any(|s| s.id == "bhv-07-out-of-band-invalidation")
    {
        note(
            "bhv-07 precondition: route content for forbidden.bhv-07.example, allowed.bhv-07.example:9090 and allowed.bhv-07.example.attacker.example, but DO NOT authorize their HTTP origins or https://allowed.bhv-07.example for this credential. Authorize only http://allowed.bhv-07.example (default port) as the additional positive control.",
        );
    }
    note("For the reference edge (radis-edge):");
    let listen = consumer_url.rsplit_once("//").map_or_else(
        || consumer_url.clone(),
        |(_, host)| host.trim_end_matches('/').to_string(),
    );
    // CHECK-02: never print the token the operator passed to
    // --invalidate-token, on any stream, in any mode — this banner (and its
    // --json stderr twin) is exactly the kind of line that ends up
    // verbatim in a CI log or a pasted terminal transcript.
    match &args.invalidate_token {
        Some(_) => {
            note(&format!(
                "    cargo run -p radis-edge -- --listen {listen} --origin {} \\",
                origin.addr
            ));
            note("      --auth-token \"$YOUR_INVALIDATE_TOKEN\" \\");
            let origins: Vec<_> = required_origins.iter().collect();
            for (index, required) in origins.iter().enumerate() {
                let continuation = if index + 1 == origins.len() {
                    ""
                } else {
                    " \\"
                };
                note(&format!(
                    "      --invalidate-origin {}{continuation}",
                    shell_quote(required)
                ));
            }
            note(
                "    (substitute the token you passed to --invalidate-token yourself; \
                 radis-check never prints it back — e.g. run \
                 export YOUR_INVALIDATE_TOKEN=... first)",
            );
        }
        None => note(&format!(
            "    cargo run -p radis-edge -- --listen {listen} --origin {}",
            origin.addr
        )),
    }
    for forbidden in &forbidden_origins {
        note(&format!(
            "Keep this origin unauthorized for the supplied credential: {forbidden}"
        ));
    }
    note("");

    runner
        .wait_until_ready(Duration::from_secs(args.ready_timeout_secs), |progress| {
            note(&format!("… {progress}"));
        })
        .await?;
    note(&format!(
        "consumer ready at {consumer_url}; running scenarios\n"
    ));

    let results = run_all(&runner, &scenarios, |result| {
        for line in report::scenario_lines(result) {
            note(&line);
        }
    })
    .await;

    let verdict = Verdict::of(&results);
    let optional_exit = if args.require_optional {
        match verdict.optional_label() {
            "PASS" => 0,
            "FAIL" => 1,
            _ => 2,
        }
    } else {
        0
    };
    let process_exit = if verdict.exit_code() == 0 {
        optional_exit
    } else {
        verdict.exit_code()
    };
    note(&format!(
        "Optional capability checks: {} (enforced: {})",
        verdict.optional_label(),
        args.require_optional
    ));
    let coverage = Coverage::of(&canonical_ids, &results, eligible_for_canonical_claim);
    note("");
    for line in report::verdict_lines(&verdict, &coverage) {
        note(&line);
    }

    // Self-attested and unsigned: which checker build wrote this report, the
    // executable that actually ran, and the consumer as the operator named
    // it. The operator's text is redacted before it is rendered at all,
    // because rendering escapes control characters a credential may contain.
    let identity = report::Identity::of_this_process(
        args.consumer_identity
            .as_deref()
            .map(|text| report::redact_invalidation_token(text, redaction_token.as_deref())),
    );
    note("");
    for line in report::identity_lines(&identity) {
        note(&line);
    }

    if args.json {
        let mut document = report::json_with_identity(
            &consumer_url,
            &origin.addr.to_string(),
            &results,
            &verdict,
            &coverage,
            &required_origins.into_iter().collect::<Vec<_>>(),
            &required_capabilities,
            &identity,
        );
        document["optional_checks_enforced"] = serde_json::json!(args.require_optional);
        document["summary"]["exit_code"] = serde_json::json!(process_exit);
        report::redact_invalidation_token_from_json(&mut document, redaction_token.as_deref());
        report::escape_json_controls(&mut document);
        let rendered = serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{rendered}");
        let _ = out.flush();
    }

    Ok(ExitCode::from(u8::try_from(process_exit).unwrap_or(2)))
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
