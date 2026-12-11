//! A minimal JSON Schema (2020-12 subset) validator for one file:
//! `conformance/behavior/schema.json`.
//!
//! This is not, and is not trying to be, a general-purpose JSON Schema
//! implementation. It understands exactly the keywords that schema uses —
//! `type`, `properties`, `additionalProperties`, `required`, `pattern`,
//! `minLength`, `maxLength`, `minItems`, `maxItems`, `minimum`, `maximum`,
//! `enum`, `const`, `items`, `uniqueItems`, `oneOf`, `anyOf`, `not`,
//! `if`/`then`/`else`, and local `$ref`/`$defs` — and nothing else. A
//! keyword the schema starts using tomorrow that this file does not know
//! about is silently inert here, exactly as an unenforced constraint would
//! be; `conformance/behavior/schema.json` and this file are reviewed
//! together, not decoupled the way a vendored general engine would be.
//!
//! Every scenario — whether embedded in the binary or loaded from
//! `--scenarios <dir>` — is validated against the embedded schema before it
//! is deserialized into [`crate::scenario::Scenario`] (see CHECK-04): the
//! typed reader alone cannot enforce id patterns, numeric ranges, the
//! `groups`/`header` mutual exclusion on an `invalidate` step, or the
//! `headerExpect` `present: false` restriction, all of which
//! `schema.json` is the actual contract for.

// CHECK-05: the workspace claims Rust 1.85, and let-chains require 1.88.
// clippy's `collapsible_if` otherwise pushes these nested `if let`s right
// back into let-chain syntax, so it is disabled here rather than let the
// MSRV claim quietly go false again.
#![allow(clippy::collapsible_if)]

use std::sync::OnceLock;

use serde_json::Value;

fn root() -> &'static Value {
    static ROOT: OnceLock<Value> = OnceLock::new();
    ROOT.get_or_init(|| {
        serde_json::from_str(crate::scenario::SCHEMA_JSON)
            .expect("conformance/behavior/schema.json is valid JSON, embedded at build time")
    })
}

/// Validate one parsed scenario document against
/// `conformance/behavior/schema.json`.
///
/// # Errors
///
/// Returns every violation found, each naming the JSON-pointer-ish path it
/// applies to. Empty input never produces an empty `Err` — a schema
/// violation always has at least one entry.
pub fn validate_scenario(instance: &Value) -> Result<(), Vec<String>> {
    let root = root();
    let mut errors = Vec::new();
    check(root, root, instance, "$", &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Pure yes/no form of [`check`], used by the combinator keywords
/// (`oneOf`/`anyOf`/`not`/`if`) which only need to know whether a
/// sub-schema held, not accumulate its diagnostics into the outer result.
fn matches_schema(root: &Value, schema: &Value, instance: &Value) -> bool {
    let mut errors = Vec::new();
    check(root, schema, instance, "$", &mut errors);
    errors.is_empty()
}

fn resolve<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(pointer) => {
            let pointer = pointer.strip_prefix('#').unwrap_or(pointer);
            root.pointer(pointer).unwrap_or(schema)
        }
        None => schema,
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_integer(n: &serde_json::Number) -> bool {
    if n.is_i64() || n.is_u64() {
        return true;
    }
    match n.as_f64() {
        Some(f) => f.fract() == 0.0,
        None => false,
    }
}

fn type_matches(ty: &str, instance: &Value) -> bool {
    match ty {
        "object" => instance.is_object(),
        "array" => instance.is_array(),
        "string" => instance.is_string(),
        "boolean" => instance.is_boolean(),
        "integer" => match instance {
            Value::Number(n) => is_integer(n),
            _ => false,
        },
        "number" => instance.is_number(),
        "null" => instance.is_null(),
        _ => true,
    }
}

/// Check `instance` against `schema`, appending every violation found to
/// `errors`. Every keyword present on one schema object applies together
/// (ordinary JSON Schema semantics: a schema is a conjunction of its
/// keywords) — this only skips type-specific constraints once the type
/// itself has already failed, since e.g. a `pattern` verdict on a value
/// that is not even a string would not be meaningful.
fn check(root: &Value, schema: &Value, instance: &Value, path: &str, errors: &mut Vec<String>) {
    let schema = resolve(root, schema);
    let schema = match schema.as_object() {
        Some(map) => map,
        None => return, // Bare `true`/`false` schemas are not used here.
    };

    if let Some(want) = schema.get("const") {
        if instance != want {
            errors.push(format!("{path}: expected {want}, found {instance}"));
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(instance) {
            errors.push(format!("{path}: {instance} is not one of {allowed:?}"));
        }
    }

    let mut type_ok = true;
    if let Some(ty) = schema.get("type").and_then(Value::as_str) {
        if !type_matches(ty, instance) {
            type_ok = false;
            errors.push(format!(
                "{path}: expected type {ty}, found {}",
                type_name(instance)
            ));
        }
    }

    if type_ok {
        check_by_kind(root, schema, instance, path, errors);
    }

    if let Some(subschemas) = schema.get("oneOf").and_then(Value::as_array) {
        let matched = subschemas
            .iter()
            .filter(|s| matches_schema(root, s, instance))
            .count();
        if matched != 1 {
            errors.push(format!(
                "{path}: matched {matched} of {} alternatives, expected exactly 1",
                subschemas.len()
            ));
        }
    }
    if let Some(subschemas) = schema.get("anyOf").and_then(Value::as_array) {
        if !subschemas.iter().any(|s| matches_schema(root, s, instance)) {
            errors.push(format!("{path}: matched none of the anyOf alternatives"));
        }
    }
    if let Some(not_schema) = schema.get("not") {
        if matches_schema(root, not_schema, instance) {
            errors.push(format!("{path}: matched a schema it must not (\"not\")"));
        }
    }
    if let Some(if_schema) = schema.get("if") {
        if matches_schema(root, if_schema, instance) {
            if let Some(then_schema) = schema.get("then") {
                check(root, then_schema, instance, path, errors);
            }
        } else if let Some(else_schema) = schema.get("else") {
            check(root, else_schema, instance, path, errors);
        }
    }
}

/// The part of [`check`] that depends on `instance`'s JSON kind: string
/// length/pattern, number range, array size/uniqueness/items, or object
/// required/properties/additionalProperties.
fn check_by_kind(
    root: &Value,
    schema: &serde_json::Map<String, Value>,
    instance: &Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    match instance {
        Value::String(s) => {
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
                if (s.chars().count() as u64) < min {
                    errors.push(format!("{path}: shorter than minLength {min}"));
                }
            }
            if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
                if (s.chars().count() as u64) > max {
                    errors.push(format!("{path}: longer than maxLength {max}"));
                }
            }
            if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
                match regex_lite::Regex::new(pattern) {
                    Ok(re) => {
                        if !re.is_match(s) {
                            errors.push(format!("{path}: {s:?} does not match /{pattern}/"));
                        }
                    }
                    Err(e) => {
                        errors.push(format!(
                            "{path}: schema pattern /{pattern}/ is invalid: {e}"
                        ));
                    }
                }
            }
        }
        Value::Number(n) => {
            let value = n.as_f64().unwrap_or(f64::NAN);
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64) {
                if value < min {
                    errors.push(format!("{path}: {n} is below minimum {min}"));
                }
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64) {
                if value > max {
                    errors.push(format!("{path}: {n} is above maximum {max}"));
                }
            }
        }
        Value::Array(items) => {
            if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
                if (items.len() as u64) < min {
                    errors.push(format!(
                        "{path}: has {} item(s), fewer than minItems {min}",
                        items.len()
                    ));
                }
            }
            if let Some(max) = schema.get("maxItems").and_then(Value::as_u64) {
                if (items.len() as u64) > max {
                    errors.push(format!(
                        "{path}: has {} item(s), more than maxItems {max}",
                        items.len()
                    ));
                }
            }
            if schema.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                let mut seen: Vec<&Value> = Vec::new();
                for item in items {
                    if seen.contains(&item) {
                        errors.push(format!("{path}: duplicate item {item}"));
                    } else {
                        seen.push(item);
                    }
                }
            }
            if let Some(item_schema) = schema.get("items") {
                for (i, item) in items.iter().enumerate() {
                    check(root, item_schema, item, &format!("{path}[{i}]"), errors);
                }
            }
        }
        Value::Object(map) => {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required {
                    if let Some(key) = key.as_str() {
                        if !map.contains_key(key) {
                            errors.push(format!("{path}: missing required property {key:?}"));
                        }
                    }
                }
            }
            let declared = schema.get("properties").and_then(Value::as_object);
            if let Some(declared) = declared {
                for (key, sub_schema) in declared {
                    if let Some(value) = map.get(key) {
                        check(root, sub_schema, value, &format!("{path}.{key}"), errors);
                    }
                }
            }
            let empty = serde_json::Map::new();
            let declared_keys = declared.unwrap_or(&empty);
            match schema.get("additionalProperties") {
                Some(Value::Bool(false)) => {
                    for key in map.keys() {
                        if !declared_keys.contains_key(key) {
                            errors.push(format!("{path}: unexpected property {key:?}"));
                        }
                    }
                }
                Some(extra_schema) if !matches!(extra_schema, Value::Bool(true)) => {
                    for (key, value) in map {
                        if !declared_keys.contains_key(key) {
                            check(root, extra_schema, value, &format!("{path}.{key}"), errors);
                        }
                    }
                }
                _ => {}
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_well_formed_scenario_validates() {
        let scenario = json!({
            "id": "bhv-00-example",
            "name": "example",
            "required": true,
            "spec": "s",
            "rationale": "r",
            "steps": [
                { "step": "sleep", "ms": 10, "reason": "waiting out a real TTL for the test" }
            ]
        });
        assert!(validate_scenario(&scenario).is_ok());
    }

    #[test]
    fn a_zero_step_scenario_is_rejected() {
        let scenario = json!({
            "id": "bhv-00-example",
            "name": "example",
            "required": true,
            "spec": "s",
            "rationale": "r",
            "steps": []
        });
        let errors = validate_scenario(&scenario).expect_err("minItems: 1 on steps");
        assert!(
            errors.iter().any(|e| e.contains("steps")),
            "errors should mention steps: {errors:?}"
        );
    }

    #[test]
    fn an_id_that_does_not_match_the_pattern_is_rejected() {
        let scenario = json!({
            "id": "Not-Kebab-Case",
            "name": "example",
            "required": true,
            "spec": "s",
            "rationale": "r",
            "steps": [{ "step": "origin-hold", "route": "/a" }]
        });
        assert!(validate_scenario(&scenario).is_err());
    }

    #[test]
    fn an_unknown_top_level_field_is_rejected() {
        let scenario = json!({
            "id": "bhv-00-example",
            "name": "example",
            "required": true,
            "spec": "s",
            "rationale": "r",
            "typo_field": "oops",
            "steps": [{ "step": "origin-hold", "route": "/a" }]
        });
        assert!(validate_scenario(&scenario).is_err());
    }

    #[test]
    fn a_step_typo_is_rejected() {
        let scenario = json!({
            "id": "bhv-00-example",
            "name": "example",
            "required": true,
            "spec": "s",
            "rationale": "r",
            "steps": [{ "step": "request", "path": "/a", "expect": {"status": 200}, "headerz": {}}]
        });
        assert!(validate_scenario(&scenario).is_err());
    }

    #[test]
    fn invalidate_cannot_set_both_groups_and_header() {
        let scenario = json!({
            "id": "bhv-00-example",
            "name": "example",
            "required": true,
            "spec": "s",
            "rationale": "r",
            "steps": [{
                "step": "invalidate",
                "groups": ["a"],
                "header": "\"a\"",
                "token": "valid",
                "expect": {"status": 204}
            }]
        });
        assert!(validate_scenario(&scenario).is_err());
    }

    #[test]
    fn every_embedded_scenario_validates_against_the_embedded_schema() {
        for (file, source) in crate::scenario::EMBEDDED {
            let value: Value =
                serde_json::from_str(source).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert!(
                validate_scenario(&value).is_ok(),
                "{file} does not validate: {:?}",
                validate_scenario(&value)
            );
        }
    }

    #[test]
    fn cache_status_semantics_require_the_present_cache_status_field() {
        let scenario = |header: Value| {
            json!({
                "id": "bhv-00-example", "name": "example", "required": true,
                "spec": "§3.4", "rationale": "r",
                "steps": [{ "step": "request", "path": "/a", "expect": { "headers": [header] } }]
            })
        };
        for header in [
            json!({"name": "Cache-Status", "cache_status_hit": true}),
            json!({"name": "cache-status", "present": true, "cache_status_hit": false}),
            json!({"name": "CACHE-STATUS", "cache_status_hit": false}),
        ] {
            assert!(validate_scenario(&scenario(header)).is_ok());
        }
        for header in [
            json!({"name": "Cache-Status", "present": false, "cache_status_hit": false}),
            json!({"name": "other", "cache_status_hit": true}),
            json!({"name": "Cache-Status", "cache_status_hit": "true"}),
        ] {
            assert!(validate_scenario(&scenario(header)).is_err());
        }
    }
}
