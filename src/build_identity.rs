//! Which source identity a `radis-check` build may claim, decided from what
//! `build.rs` observed.
//!
//! This file is compiled twice: `build.rs` includes it with `#[path]` to
//! decide the values embedded in the binary, and the library compiles it
//! under `cfg(test)` so the decision is unit-tested. It therefore uses only
//! `std` and `serde_json`, and does no I/O: `build.rs` reads files and runs
//! `git`; this module decides what those observations establish.
//!
//! The rule is the owner's: an identity that cannot be established is
//! reported as `unknown` with no commit and no dirty state, never guessed. A
//! source archive without `.git` must not fabricate a clean Git identity,
//! and a dirty or custom build must stay distinguishable from a clean one.
//! None of this authenticates anything: the values are self-reported.

/// `source.detail` for a Git checkout read at build time.
pub const GIT_CHECKOUT_DETAIL: &str = "git checkout at build time; dirty covers this crate's \
     directory, the lockfile and the workspace manifest";

/// `source.detail` for a commit recorded by `cargo package`.
pub const CARGO_PACKAGE_DETAIL: &str =
    "commit recorded in .cargo_vcs_info.json by cargo package; not verified by this build";

/// `source.detail` when neither package metadata nor a checkout was found.
pub const NOT_FOUND_DETAIL: &str =
    "no git checkout tracking this crate, and no package metadata, found at build time";

/// `source.detail` when `.cargo_vcs_info.json` exists but establishes nothing.
pub const UNUSABLE_PACKAGE_DETAIL: &str = ".cargo_vcs_info.json was present at build time but \
     did not record a full commit and a valid dirty flag; nothing is claimed";

/// `source.detail` when git tracks this crate but did not answer fully.
pub const INCOMPLETE_GIT_DETAIL: &str = "git tracks this crate, but did not report a full commit \
     and a working-tree status at build time; nothing is claimed";

/// Where a build's source identity came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// A Git working tree that tracks this crate, read at build time.
    GitCheckout,
    /// The commit `cargo package` recorded in `.cargo_vcs_info.json`.
    CargoPackage,
    /// Neither could be established.
    Unknown,
}

impl SourceKind {
    /// The report's spelling of this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::GitCheckout => "git-checkout",
            SourceKind::CargoPackage => "cargo-package",
            SourceKind::Unknown => "unknown",
        }
    }
}

/// The source identity one build may claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Where the identity came from.
    pub kind: SourceKind,
    /// A full 40-hex commit. `None` exactly when `kind` is unknown.
    pub commit: Option<String>,
    /// Whether the source differed from `commit`. `None` exactly when
    /// `kind` is unknown.
    pub dirty: Option<bool>,
    /// How the identity was established, or why it could not be.
    pub detail: &'static str,
}

impl Source {
    fn unknown(detail: &'static str) -> Source {
        Source {
            kind: SourceKind::Unknown,
            commit: None,
            dirty: None,
            detail,
        }
    }
}

/// What `git`, run from this crate's directory at build time, reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitObservation {
    /// `git ls-files --error-unmatch Cargo.toml` succeeded: the repository
    /// git found really tracks this crate, rather than merely enclosing an
    /// unpacked archive of it.
    pub manifest_tracked: bool,
    /// Standard output of `git rev-parse HEAD`, when it succeeded.
    pub head: Option<String>,
    /// Standard output of `git status --porcelain` over [`dirty_pathspecs`],
    /// when it succeeded.
    pub status: Option<String>,
}

/// Exactly 40 lowercase hexadecimal digits: a full SHA-1 Git object name.
/// Anything else (abbreviated, uppercase, padded) is not accepted as a
/// commit.
pub fn is_full_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decide a build's source identity, in this order of precedence:
///
/// 1. `vcs_info` — the contents of `.cargo_vcs_info.json` in the crate
///    directory, when that file exists — decides alone (`cargo-package`, or
///    `unknown` if it establishes nothing). A surrounding repository is not
///    consulted: it would describe some other tree, not this package.
/// 2. Otherwise `observe_git` is called, and a checkout that tracks this
///    crate and reports both a full commit and a status is `git-checkout`.
/// 3. Otherwise `unknown`.
pub fn decide(
    vcs_info: Option<&str>,
    observe_git: impl FnOnce() -> Option<GitObservation>,
) -> Source {
    match vcs_info {
        Some(contents) => from_cargo_vcs_info(contents),
        None => match observe_git() {
            Some(git) => from_git(&git),
            None => Source::unknown(NOT_FOUND_DETAIL),
        },
    }
}

/// Read the commit `cargo package` recorded. Its `git.dirty` member is
/// written only for a dirty tree, so absence means clean; anything that is
/// not a full commit and an optional Boolean establishes nothing.
pub fn from_cargo_vcs_info(contents: &str) -> Source {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(contents) else {
        return Source::unknown(UNUSABLE_PACKAGE_DETAIL);
    };
    let git = &document["git"];
    let Some(commit) = git["sha1"].as_str().filter(|sha1| is_full_commit(sha1)) else {
        return Source::unknown(UNUSABLE_PACKAGE_DETAIL);
    };
    let dirty = match git.get("dirty") {
        None => false,
        Some(serde_json::Value::Bool(dirty)) => *dirty,
        Some(_) => return Source::unknown(UNUSABLE_PACKAGE_DETAIL),
    };
    Source {
        kind: SourceKind::CargoPackage,
        commit: Some(commit.to_string()),
        dirty: Some(dirty),
        detail: CARGO_PACKAGE_DETAIL,
    }
}

/// Read a Git checkout. Any status output at all — a modification, a
/// deletion, an untracked file — makes the build dirty.
pub fn from_git(git: &GitObservation) -> Source {
    if !git.manifest_tracked {
        return Source::unknown(NOT_FOUND_DETAIL);
    }
    let commit = git
        .head
        .as_deref()
        .map(str::trim)
        .filter(|head| is_full_commit(head));
    match (commit, git.status.as_deref()) {
        (Some(commit), Some(status)) => Source {
            kind: SourceKind::GitCheckout,
            commit: Some(commit.to_string()),
            dirty: Some(!status.trim().is_empty()),
            detail: GIT_CHECKOUT_DETAIL,
        },
        _ => Source::unknown(INCOMPLETE_GIT_DETAIL),
    }
}

/// The paths `git status` inspects for the dirty bit, relative to the crate
/// directory: the crate itself, plus — when the lockfile was found
/// `lock_depth` directories above it — that lockfile and, if present, the
/// workspace manifest beside it.
pub fn dirty_pathspecs(lock_depth: Option<usize>, workspace_manifest: bool) -> Vec<String> {
    let mut pathspecs = vec![".".to_string()];
    if let Some(depth) = lock_depth.filter(|depth| *depth > 0) {
        let up = "../".repeat(depth);
        pathspecs.push(format!("{up}Cargo.lock"));
        if workspace_manifest {
            pathspecs.push(format!("{up}Cargo.toml"));
        }
    }
    pathspecs
}

/// The first line of `rustc -vV`, e.g. `rustc 1.85.0 (4d91de4e4 2025-02-17)`.
pub fn rustc_version(verbose_version: &str) -> Option<String> {
    verbose_version
        .lines()
        .next()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
}

/// Enabled features, from the names of the `CARGO_FEATURE_<NAME>` variables
/// Cargo sets for a build script: lowercased, `_` read as `-`, sorted.
pub fn features(variable_names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut features: Vec<String> = variable_names
        .into_iter()
        .filter_map(|name| {
            name.strip_prefix("CARGO_FEATURE_")
                .map(|feature| feature.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    features.dedup();
    features
}

/// Everything `build.rs` records about one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// See [`decide`].
    pub source: Source,
    /// Package name and version, e.g. `radis-check 0.1.0`.
    pub package: String,
    /// See [`rustc_version`]; `unknown` when `rustc -vV` failed.
    pub rustc: String,
    /// Cargo's `TARGET`.
    pub target: String,
    /// Cargo's `PROFILE`.
    pub profile: String,
    /// See [`features`].
    pub features: Vec<String>,
    /// Lowercase hex SHA-256 of the lockfile, when one was found.
    pub cargo_lock_sha256: Option<String>,
}

impl Recorded {
    /// The Rust source of `$OUT_DIR/checker_identity.rs`. Every value is
    /// written as a `Debug`-escaped literal, so no recorded text (a rustc
    /// banner, say) can change the generated code's meaning.
    pub fn to_rust(&self) -> String {
        let mut out =
            String::from("// @generated by build.rs (src/build_identity.rs) — do not edit.\n");
        let mut constant = |doc: &str, name: &str, ty: &str, value: String| {
            out.push_str(&format!("/// {doc}\npub const {name}: {ty} = {value};\n"));
        };
        constant(
            "`checker_identity.source.kind`.",
            "SOURCE_KIND",
            "&str",
            format!("{:?}", self.source.kind.as_str()),
        );
        constant(
            "`checker_identity.source.commit`: a full 40-hex commit, or `None`.",
            "SOURCE_COMMIT",
            "Option<&str>",
            format!("{:?}", self.source.commit.as_deref()),
        );
        constant(
            "`checker_identity.source.dirty`, or `None` when unknown.",
            "SOURCE_DIRTY",
            "Option<bool>",
            format!("{:?}", self.source.dirty),
        );
        constant(
            "`checker_identity.source.detail`.",
            "SOURCE_DETAIL",
            "&str",
            format!("{:?}", self.source.detail),
        );
        constant(
            "`checker_identity.build.package`.",
            "PACKAGE",
            "&str",
            format!("{:?}", self.package),
        );
        constant(
            "`checker_identity.build.rustc`: the first line of `rustc -vV`.",
            "RUSTC",
            "&str",
            format!("{:?}", self.rustc),
        );
        constant(
            "`checker_identity.build.target`.",
            "TARGET",
            "&str",
            format!("{:?}", self.target),
        );
        constant(
            "`checker_identity.build.profile`.",
            "PROFILE",
            "&str",
            format!("{:?}", self.profile),
        );
        constant(
            "`checker_identity.build.features`.",
            "FEATURES",
            "&[&str]",
            format!("&{:?}", self.features),
        );
        constant(
            "`checker_identity.build.cargo_lock_sha256`.",
            "CARGO_LOCK_SHA256",
            "Option<&str>",
            format!("{:?}", self.cargo_lock_sha256.as_deref()),
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn tracked(head: Option<&str>, status: Option<&str>) -> GitObservation {
        GitObservation {
            manifest_tracked: true,
            head: head.map(str::to_string),
            status: status.map(str::to_string),
        }
    }

    fn assert_unknown(source: &Source) {
        assert_eq!(source.kind, SourceKind::Unknown, "{source:?}");
        assert_eq!(source.commit, None, "an unknown source names no commit");
        assert_eq!(
            source.dirty, None,
            "an unknown source claims no dirty state"
        );
    }

    #[test]
    fn only_a_full_lowercase_commit_is_a_commit() {
        assert!(is_full_commit(COMMIT));
        assert!(!is_full_commit(&COMMIT[..39]), "abbreviated");
        assert!(!is_full_commit(&format!("{COMMIT}0")), "too long");
        assert!(!is_full_commit(&COMMIT.to_uppercase()), "uppercase");
        assert!(!is_full_commit(&format!(" {}", &COMMIT[1..])), "padded");
        assert!(!is_full_commit(&COMMIT.replace('a', "g")), "not hex");
        assert!(!is_full_commit(""));
    }

    #[test]
    fn package_metadata_is_read_and_labelled_as_recorded_by_cargo_package() {
        let clean = from_cargo_vcs_info(&format!(
            r#"{{"git": {{"sha1": "{COMMIT}"}}, "path_in_vcs": "tools/radis-check"}}"#
        ));
        assert_eq!(clean.kind, SourceKind::CargoPackage);
        assert_eq!(clean.commit.as_deref(), Some(COMMIT));
        assert_eq!(
            clean.dirty,
            Some(false),
            "cargo writes `dirty` only for a dirty tree"
        );
        assert_eq!(clean.detail, CARGO_PACKAGE_DETAIL);
        assert!(clean.detail.contains("cargo package") && clean.detail.contains("not verified"));

        let dirty = from_cargo_vcs_info(&format!(
            r#"{{"git": {{"sha1": "{COMMIT}", "dirty": true}}, "path_in_vcs": ""}}"#
        ));
        assert_eq!(dirty.kind, SourceKind::CargoPackage);
        assert_eq!(
            dirty.dirty,
            Some(true),
            "a dirty package stays distinguishable"
        );
    }

    #[test]
    fn unusable_package_metadata_is_unknown_never_a_guess() {
        for contents in [
            String::new(),
            "not json".to_string(),
            "{".to_string(),
            "[]".to_string(),
            r#"{"path_in_vcs": ""}"#.to_string(),
            r#"{"git": {}}"#.to_string(),
            r#"{"git": {"sha1": null}}"#.to_string(),
            format!(r#"{{"git": {{"sha1": "{}"}}}}"#, &COMMIT[..12]),
            format!(r#"{{"git": {{"sha1": "{}"}}}}"#, COMMIT.to_uppercase()),
            format!(r#"{{"git": {{"sha1": "{}"}}}}"#, COMMIT.replace('0', "z")),
            format!(r#"{{"git": {{"sha1": "{COMMIT}", "dirty": "no"}}}}"#),
            format!(r#"{{"git": {{"sha1": "{COMMIT}", "dirty": null}}}}"#),
        ] {
            let source = from_cargo_vcs_info(&contents);
            assert_unknown(&source);
            assert_eq!(source.detail, UNUSABLE_PACKAGE_DETAIL, "{contents}");
        }
    }

    #[test]
    fn a_clean_checkout_names_its_commit() {
        let source = from_git(&tracked(Some(&format!("{COMMIT}\n")), Some("")));
        assert_eq!(source.kind, SourceKind::GitCheckout);
        assert_eq!(source.commit.as_deref(), Some(COMMIT));
        assert_eq!(source.dirty, Some(false));
        assert_eq!(source.detail, GIT_CHECKOUT_DETAIL);
    }

    #[test]
    fn a_dirty_status_marks_the_checkout_dirty() {
        for status in [
            " M src/report.rs\n",
            "?? src/new_module.rs\n",
            " D conformance/behavior/bhv-01-miss-store-hit.json\n",
            "M  ../../Cargo.lock\n",
        ] {
            let source = from_git(&tracked(Some(COMMIT), Some(status)));
            assert_eq!(source.kind, SourceKind::GitCheckout, "{status}");
            assert_eq!(source.commit.as_deref(), Some(COMMIT));
            assert_eq!(
                source.dirty,
                Some(true),
                "a modified, deleted or untracked file must make the build dirty: {status}"
            );
        }
    }

    #[test]
    fn an_untracked_or_missing_checkout_is_unknown_never_fabricated() {
        // An archive unpacked inside some unrelated repository: git answers,
        // but that repository does not track this crate.
        let unrelated = GitObservation {
            manifest_tracked: false,
            head: Some(COMMIT.to_string()),
            status: Some(String::new()),
        };
        let source = from_git(&unrelated);
        assert_unknown(&source);
        assert_eq!(source.detail, NOT_FOUND_DETAIL);

        // No git binary, or no repository at all: no observation.
        let source = decide(None, || None);
        assert_unknown(&source);
        assert_eq!(source.detail, NOT_FOUND_DETAIL);

        // Git tracks the crate but does not answer fully.
        for (head, status) in [
            (None, Some("")),
            (Some(COMMIT), None),
            (Some(&COMMIT[..7]), Some("")),
            (Some("HEAD"), Some("")),
        ] {
            let source = from_git(&tracked(head, status));
            assert_unknown(&source);
            assert_eq!(source.detail, INCOMPLETE_GIT_DETAIL, "{head:?} {status:?}");
        }
    }

    #[test]
    fn package_metadata_takes_precedence_over_any_surrounding_checkout() {
        let other = "fedcba9876543210fedcba9876543210fedcba98";
        let packaged = format!(r#"{{"git": {{"sha1": "{COMMIT}"}}}}"#);
        let source = decide(Some(packaged.as_str()), || {
            panic!("git must not be consulted when .cargo_vcs_info.json exists")
        });
        assert_eq!(source.kind, SourceKind::CargoPackage);
        assert_eq!(source.commit.as_deref(), Some(COMMIT));

        // Even unusable package metadata is not "repaired" from git.
        let source = decide(Some("{}"), || Some(tracked(Some(other), Some(""))));
        assert_unknown(&source);

        let source = decide(None, || Some(tracked(Some(other), Some(""))));
        assert_eq!(source.kind, SourceKind::GitCheckout);
        assert_eq!(source.commit.as_deref(), Some(other));
    }

    #[test]
    fn the_dirty_bit_covers_the_crate_the_lockfile_and_the_workspace_manifest() {
        assert_eq!(
            dirty_pathspecs(Some(2), true),
            vec![".", "../../Cargo.lock", "../../Cargo.toml"]
        );
        assert_eq!(dirty_pathspecs(Some(1), false), vec![".", "../Cargo.lock"]);
        // A lockfile in the crate directory is already inside ".".
        assert_eq!(dirty_pathspecs(Some(0), true), vec!["."]);
        assert_eq!(dirty_pathspecs(None, false), vec!["."]);
    }

    #[test]
    fn rustc_version_is_the_first_line_of_rustc_verbose_version() {
        let verbose =
            "rustc 1.85.0 (4d91de4e4 2025-02-17)\nbinary: rustc\nhost: x86_64-unknown-linux-gnu\n";
        assert_eq!(
            rustc_version(verbose).as_deref(),
            Some("rustc 1.85.0 (4d91de4e4 2025-02-17)")
        );
        assert_eq!(rustc_version(""), None);
        assert_eq!(rustc_version("\nrustc 1.85.0"), None);
    }

    #[test]
    fn features_come_from_cargo_feature_variables_only() {
        let names = [
            "CARGO_FEATURE_TLS_NATIVE",
            "PATH",
            "CARGO_FEATURE_DEFAULT",
            "CARGO_PKG_NAME",
        ]
        .map(str::to_string);
        assert_eq!(features(names), vec!["default", "tls-native"]);
        assert!(features(Vec::new()).is_empty());
    }

    fn recorded(source: Source) -> Recorded {
        Recorded {
            source,
            package: "radis-check 0.1.0".into(),
            rustc: "rustc 1.85.0 \"quoted\" \\ (x)".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            profile: "release".into(),
            features: vec![],
            cargo_lock_sha256: None,
        }
    }

    #[test]
    fn generated_constants_carry_exactly_the_decided_values() {
        let unknown = recorded(decide(None, || None)).to_rust();
        assert!(unknown.contains("pub const SOURCE_KIND: &str = \"unknown\";"));
        assert!(
            unknown.contains("pub const SOURCE_COMMIT: Option<&str> = None;"),
            "an unknown source must not be given a commit: {unknown}"
        );
        assert!(unknown.contains("pub const SOURCE_DIRTY: Option<bool> = None;"));
        assert!(unknown.contains("pub const FEATURES: &[&str] = &[];"));
        assert!(unknown.contains("pub const CARGO_LOCK_SHA256: Option<&str> = None;"));
        assert!(
            unknown.contains(r#"pub const RUSTC: &str = "rustc 1.85.0 \"quoted\" \\ (x)";"#),
            "recorded text is escaped, never spliced: {unknown}"
        );

        let mut dirty = recorded(from_git(&tracked(Some(COMMIT), Some("?? x\n"))));
        dirty.features = vec!["a".into(), "b-c".into()];
        dirty.cargo_lock_sha256 = Some("ab".repeat(32));
        let dirty = dirty.to_rust();
        assert!(dirty.contains("pub const SOURCE_KIND: &str = \"git-checkout\";"));
        assert!(dirty.contains(&format!(
            "pub const SOURCE_COMMIT: Option<&str> = Some(\"{COMMIT}\");"
        )));
        assert!(dirty.contains("pub const SOURCE_DIRTY: Option<bool> = Some(true);"));
        assert!(dirty.contains(r#"pub const FEATURES: &[&str] = &["a", "b-c"];"#));
        assert!(dirty.contains(&format!(
            "pub const CARGO_LOCK_SHA256: Option<&str> = Some(\"{}\");",
            "ab".repeat(32)
        )));
    }
}
