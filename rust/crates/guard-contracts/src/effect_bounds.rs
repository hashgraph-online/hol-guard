//! The size, count and pattern bounds the published effect schemas state, so
//! a document the typed contracts accept is one every schema reader accepts.

use std::collections::HashSet;
use std::hash::Hash;

use crate::{
    EffectClassId, EffectClassV1, EffectPolicyV1, EffectRecordV1, HarnessProfileV1, PathClassesV1,
};

const PATH_ROOTS: [&str; 6] = [
    "home",
    "workspace",
    "common-git-dir",
    "session-temp",
    "system",
    "guard-home",
];
const STATE_ROOTS: [&str; 3] = ["home", "workspace", "config"];

/// Non-empty text of at most `max` characters.
fn text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.chars().count() <= max
}

/// `^[a-z][<tail>]{0,max-1}$` where `tail` decides the later bytes.
fn name(value: &str, max: usize, tail: fn(u8) -> bool) -> bool {
    let mut bytes = value.bytes();
    value.len() <= max && matches!(bytes.next(), Some(b'a'..=b'z')) && bytes.all(tail)
}

fn kebab(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-')
}

fn snake(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_')
}

fn camel(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn dotted(byte: u8) -> bool {
    kebab(byte) || byte == b'.'
}

/// No item appears twice and there are at most `max` of them.
/// RFC 3339 `date-time`, as a format-checking schema reader reads it:
/// `YYYY-MM-DDTHH:MM:SS`, an optional fraction, then `Z` or `±HH:MM`, with
/// real calendar values. A leap second (`:60`) is accepted only where it falls
/// at 23:59 UTC once the offset is applied.
fn date_time(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = bytes.get(range)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, b| n * 10 + u32::from(b - b'0')))
    };
    let at = |index: usize, wanted: &[u8]| bytes.get(index).is_some_and(|b| wanted.contains(b));
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        digits(0..4),
        digits(5..7),
        digits(8..10),
        digits(11..13),
        digits(14..16),
        digits(17..19),
    ) else {
        return false;
    };
    if !(at(4, b"-") && at(7, b"-") && at(10, b"Tt") && at(13, b":") && at(16, b":")) {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > month_days || hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let mut rest = &bytes[19..];
    if let Some(fraction) = rest.strip_prefix(b".") {
        let width = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
        if width == 0 {
            return false;
        }
        rest = &fraction[width..];
    }
    // The offset in minutes east of UTC.
    let offset = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let pair = |a: u8, b: u8| {
                (a.is_ascii_digit() && b.is_ascii_digit())
                    .then(|| i64::from(a - b'0') * 10 + i64::from(b - b'0'))
            };
            match (pair(*h1, *h2), pair(*m1, *m2)) {
                (Some(h), Some(m)) if h <= 23 && m <= 59 => {
                    if *sign == b'-' {
                        -(h * 60 + m)
                    } else {
                        h * 60 + m
                    }
                }
                _ => return false,
            }
        }
        _ => return false,
    };
    if second == 60 {
        let utc_minute = (i64::from(hour) * 60 + i64::from(minute) - offset).rem_euclid(24 * 60);
        return utc_minute == 23 * 60 + 59;
    }
    true
}

fn unique<T: Eq + Hash>(items: &[T], max: usize) -> bool {
    items.len() <= max && items.iter().collect::<HashSet<_>>().len() == items.len()
}

/// A placeholder root (`{home}`) followed by nothing or by `/rest`.
fn rooted<'a>(value: &'a str, roots: &[&str], max: usize) -> Option<&'a str> {
    if value.chars().count() > max || value.contains('\0') {
        return None;
    }
    let rest = value.strip_prefix('{')?;
    let (root, rest) = rest.split_once('}')?;
    roots.contains(&root).then_some(rest)
}

fn path_pattern(value: &str) -> bool {
    rooted(value, &PATH_ROOTS, 200)
        .is_some_and(|rest| rest.is_empty() || rest.len() > 1 && rest.starts_with('/'))
}

fn state_location(value: &str) -> bool {
    rooted(value, &STATE_ROOTS, 200).is_some_and(|rest| {
        rest.is_empty()
            || rest.starts_with('/') && rest[1..].split('/').all(|segment| !segment.is_empty())
    })
}

fn host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && !bytes[0].is_ascii_uppercase()
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn provider_host(value: &str) -> bool {
    value.len() <= 253 && value.split('.').count() >= 2 && value.split('.').all(host_label)
}

fn field_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A policy selector: `unknown`, an exact class id, or a 1–3 segment prefix
/// followed by `.*`.
pub fn valid_selector(selector: &str) -> bool {
    if selector.len() > 96 {
        return false;
    }
    match selector.strip_suffix(".*") {
        Some(prefix) => {
            (1..=3).contains(&prefix.split('.').count())
                && prefix
                    .split('.')
                    .all(|segment| name(segment, usize::MAX, kebab))
        }
        None => EffectClassId::try_from(selector.to_string()).is_ok(),
    }
}

impl EffectClassV1 {
    pub(crate) fn within_bounds(&self) -> Result<(), &'static str> {
        let ids: Vec<&str> = self.conditions.iter().map(|c| c.id.as_str()).collect();
        let conditions = unique(&ids, 32)
            && self
                .conditions
                .iter()
                .all(|c| name(&c.id, 64, kebab) && text(&c.summary, 240));
        let preview = unique(&self.preview, 16) && self.preview.iter().all(|p| name(p, 64, camel));
        if !text(&self.summary, 240) {
            Err("effect_class_summary_out_of_bounds")
        } else if !conditions {
            Err("effect_class_conditions_out_of_bounds")
        } else if !preview {
            Err("effect_class_preview_out_of_bounds")
        } else {
            Ok(())
        }
    }
}

impl EffectRecordV1 {
    pub(crate) fn within_bounds(&self) -> Result<(), &'static str> {
        let conditions = unique(&self.conditions_verified, 32)
            && self.conditions_verified.iter().all(|c| name(c, 64, kebab));
        let classes = self.path_classes.as_deref().is_none_or(|c| unique(c, 16));
        if !name(&self.harness, 48, kebab) {
            Err("effect_record_harness_out_of_bounds")
        } else if !conditions {
            Err("effect_record_conditions_out_of_bounds")
        } else if !classes || self.recorded_at.len() > 40 || !date_time(&self.recorded_at) {
            Err("effect_record_field_out_of_bounds")
        } else {
            Ok(())
        }
    }
}

impl EffectPolicyV1 {
    /// The schema's bounds: ids, at most 512 rules, 1–64 distinct selectors
    /// per rule and at most 64 distinct target digests.
    pub fn check(&self) -> Result<(), &'static str> {
        if !name(&self.id, 96, dotted) || self.rules.len() > 512 {
            return Err("effect_policy_out_of_bounds");
        }
        for rule in &self.rules {
            let selectors = !rule.classes.is_empty()
                && unique(&rule.classes, 64)
                && rule.classes.iter().all(|c| valid_selector(c));
            let targets = rule.target_digests.as_deref().is_none_or(|t| unique(t, 64));
            if !name(&rule.id, 96, dotted) || !selectors || !targets {
                return Err("effect_policy_rule_out_of_bounds");
            }
        }
        Ok(())
    }
}

impl PathClassesV1 {
    pub(crate) fn within_bounds(&self) -> Result<(), &'static str> {
        let table = (1..=16).contains(&self.classes.len());
        let patterns = self.classes.iter().all(|class| {
            unique(&class.patterns, 256) && class.patterns.iter().all(|p| path_pattern(p))
        });
        if !table {
            Err("path_classes_table_out_of_bounds")
        } else if !patterns {
            Err("path_class_patterns_out_of_bounds")
        } else {
            Ok(())
        }
    }
}

impl HarnessProfileV1 {
    /// The schema's bounds on ids, lists, locations, hosts and tool fields.
    pub fn check(&self) -> Result<(), &'static str> {
        let id = self
            .id
            .strip_prefix("harness.")
            .is_some_and(|rest| name(rest, 48, kebab));
        let lists = !self.platforms.is_empty()
            && unique(&self.platforms, 3)
            && (1..=4).contains(&self.delivery.len())
            && unique(&self.delivery, 4);
        let locations = unique(&self.state_locations, 32)
            && self.state_locations.iter().all(|l| state_location(l))
            && unique(&self.provider_hosts, 32)
            && self.provider_hosts.iter().all(|h| provider_host(h));
        let toggle = self
            .own_sandbox
            .disable_when_guard_boxed
            .as_ref()
            .is_none_or(|t| text(&t.name, 120) && t.value.chars().count() <= 120);
        let tools = self.built_in_tools.len() <= 64
            && self.built_in_tools.iter().all(|tool| {
                let f = &tool.fields;
                text(&tool.name, 96)
                    && [&f.path, &f.url, &f.command, &f.content]
                        .into_iter()
                        .flatten()
                        .all(|names| {
                            !names.is_empty()
                                && unique(names, 8)
                                && names.iter().all(|n| field_name(n))
                        })
            });
        let named = name(&self.harness, 48, kebab) && text(&self.publisher.name, 120);
        let servers: Vec<&String> = self.host_ui_tools.iter().map(|s| &s.server).collect();
        let host_ui = unique(&servers, 16)
            && self.host_ui_tools.iter().all(|server| {
                name(&server.server, 64, snake)
                    && !server.tools.is_empty()
                    && unique(&server.tools, 32)
                    && server.tools.iter().all(|tool| name(tool, 64, snake))
            });
        if id && lists && locations && toggle && tools && named && host_ui {
            Ok(())
        } else {
            Err("harness_profile_out_of_bounds")
        }
    }
}
