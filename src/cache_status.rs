//! Read the hit claims in Cache-Status, independently of the RADIS codec.
//!
//! RFC 9211 §2.1 defines `hit` as a Boolean: bare `;hit` and `;hit=?1`
//! claim a hit, while `;hit=?0` does not. Cache names, quoted diagnostics,
//! and parameters of inner-list items are not interchangeable with it.
//! This is an assertion helper, not general Cache-Status certification:
//! unrelated parameter meanings are not checked. The profile's §3.4 makes
//! full diagnostic grammar a SHOULD; a form this reader cannot interpret
//! must not silently become either a no-hit result or a normative failure.

use sfv::{BareItem, ListEntry, Parser};

/// Whether at least one identified cache claims a hit. An unsupported
/// member cannot establish absence, but does not erase a definite hit in
/// another member. Repeated parameters follow RFC 8941's last-value rule;
/// repeated cache names remain separate list members.
pub(crate) fn has_hit(value: &str) -> Result<bool, &'static str> {
    let members = Parser::parse_list(value.as_bytes())
        .map_err(|_| "not a supported RFC 8941 structured list")?;
    if members.is_empty() {
        return Err("no cache member to interpret");
    }
    let mut unsupported = None;
    for member in members {
        let ListEntry::Item(item) = member else {
            unsupported = Some("inner-list member is not a cache identifier");
            continue;
        };
        if !matches!(item.bare_item, BareItem::String(_) | BareItem::Token(_)) {
            unsupported = Some("cache identifier is neither a string nor a token");
            continue;
        }
        match item.params.get("hit") {
            Some(BareItem::Boolean(true)) => return Ok(true),
            Some(BareItem::Boolean(false)) | None => {}
            Some(_) => unsupported = Some("hit parameter is not a boolean"),
        }
    }
    unsupported.map_or(Ok(false), Err)
}

/// A definite contradiction is local to one identified cache. Unsupported
/// grammar is not converted into a normative failure by this check.
pub(crate) fn contradicts_hit(value: &str) -> bool {
    let Ok(members) = Parser::parse_list(value.as_bytes()) else {
        return false;
    };
    members.into_iter().any(|member| {
        let ListEntry::Item(item) = member else {
            return false;
        };
        matches!(item.bare_item, BareItem::String(_) | BareItem::Token(_))
            && matches!(item.params.get("hit"), Some(BareItem::Boolean(true)))
            && item.params.contains_key("fwd")
    })
}

#[cfg(test)]
mod tests {
    use super::{contradicts_hit, has_hit};
    #[test]
    fn contradictions_are_per_member_and_use_last_parameter_value() {
        for value in [
            "cache;hit;fwd=miss",
            "first;hit, second;hit;fwd=stale",
            "cache;hit=?0;hit;fwd=miss",
        ] {
            assert!(contradicts_hit(value), "{value}");
        }
        for value in [
            "upstream;hit, downstream;fwd=miss",
            "cache;hit=?0;fwd=miss",
            "cache;hit;hit=?0;fwd=miss",
            "cache;detail=\"hit;fwd=miss\"",
            "(cache;hit;fwd=miss)",
            "cache;hit,",
            "42;hit;fwd=miss",
        ] {
            assert!(!contradicts_hit(value), "{value}");
        }
    }

    #[test]
    fn boolean_values_are_not_interchangeable_with_words_or_cache_names() {
        for value in [
            "cache;hit",
            "cache; hit=?1",
            "\"cache with spaces\"; hit; ttl=15",
            "hit-cache;hit=?1;detail=hit",
        ] {
            assert_eq!(has_hit(value), Ok(true), "{value}");
        }
        for value in [
            "cache; hit=?0",
            "hit; fwd=miss",
            "\"hit\"; fwd=miss",
            "\"cache;hit\"; fwd=miss",
            "cache;detail=hit",
            "cache;detail=\"previous hit expired\"",
            "cache;detail=\"x;hit=?1, another;hit\"",
            "cache;detail=\"escaped \\\";hit\\\" and \\\\ backslash\"",
            "cache;hit-count=1;cache-hit",
        ] {
            assert_eq!(has_hit(value), Ok(false), "{value}");
        }
    }

    #[test]
    fn parameters_are_local_to_each_member_and_duplicate_parameters_are_last_wins() {
        for value in [
            "cache;hit=?0;hit",
            "cache;hit;hit=?1",
            "upstream;hit=?1, downstream;fwd=miss",
            "same;hit, same;hit=?0",
            "same;hit=?0, same;hit=?1",
            "cache; detail=\"no hit\", second;hit",
        ] {
            assert_eq!(has_hit(value), Ok(true), "{value}");
        }
        for value in [
            "cache;hit;hit=?0",
            "cache;hit=?1;hit=?0",
            "same;hit=?0, same;fwd=miss",
            "cache;detail=\"hit\", hit;fwd=miss",
        ] {
            assert_eq!(has_hit(value), Ok(false), "{value}");
        }
    }

    #[test]
    fn unsupported_forms_do_not_establish_absence_or_count_nested_hits() {
        for value in [
            "",
            "   ",
            "(cache;hit)",
            "(cache);hit",
            "42;hit",
            "?1;hit",
            ":aGl0:;hit",
            "cache;hit=\"true\"",
            "cache;hit=1",
            "cache;hit=true",
            "cache;hit=?2",
            "cache;hit=?10",
            "cache;hit,",
            "cache;detail=\"unterminated;hit",
            "cache;HIT",
            "cache;hit=?0, (other;hit)",
        ] {
            assert!(has_hit(value).is_err(), "{value}");
        }
        // A separate, recognizable claim still disproves a no-hit assertion.
        assert_eq!(has_hit("(cache;hit), actual;hit=?1"), Ok(true));
        assert_eq!(has_hit("actual;hit, (cache;hit)"), Ok(true));
    }
}
