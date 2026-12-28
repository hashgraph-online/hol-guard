//! Bound the existing verifier's worst-case work while holding a store writer.
//! The compatibility verifier has the same semantics outside this lock; a
//! conservative bound is therefore a non-mutating refusal, not a verdict.

use serde_json::{Map, Value};

const MAX_PAIR_CHECKS: usize = 256 * 1024;
const MAX_COMPARE_WORK: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct IdWork {
    entries: usize,
    strings: usize,
    bytes: usize,
}

impl IdWork {
    fn include(&mut self, value: Option<&Value>) {
        let Some(values) = value.and_then(Value::as_array) else {
            return;
        };
        self.entries = self.entries.saturating_add(values.len());
        for text in values.iter().filter_map(Value::as_str) {
            self.strings = self.strings.saturating_add(1);
            self.bytes = self.bytes.saturating_add(text.len());
        }
    }

    /// All array entries are walked, then `ids(...).contains(...)` may
    /// compare every text against every other text. Equality inspects at
    /// most the smaller string length when their lengths agree.
    fn against(&self, proposal: &Self, findings: usize) -> usize {
        self.entries
            .saturating_add(proposal.entries.saturating_mul(findings))
            .saturating_add(self.strings.saturating_mul(proposal.strings))
            .saturating_add(
                self.bytes
                    .saturating_mul(proposal.strings)
                    .min(proposal.bytes.saturating_mul(self.strings)),
            )
    }
}

pub(super) struct Budget {
    findings: usize,
    advisory: IdWork,
    rules: IdWork,
    field_bytes: usize,
    pairs: usize,
    work: usize,
}

impl Budget {
    pub(super) fn new(findings: &Value) -> Self {
        let mut result = Self {
            findings: 0,
            advisory: IdWork::default(),
            rules: IdWork::default(),
            field_bytes: 0,
            pairs: 0,
            work: 0,
        };
        if let Some(findings) = findings.as_array() {
            for item in findings.iter().filter_map(Value::as_object) {
                result.findings = result.findings.saturating_add(1);
                result.advisory.include(item.get("advisory_ids"));
                result.rules.include(item.get("rule_ids"));
                result.field_bytes = result.field_bytes.saturating_add(text_bytes(
                    item,
                    &["ecosystem", "package_name", "package_version"],
                ));
            }
        }
        result
    }

    pub(super) fn fits(&self) -> bool {
        self.pairs <= MAX_PAIR_CHECKS && self.work <= MAX_COMPARE_WORK
    }

    pub(super) fn add(&mut self, run: &Map<String, Value>, proposal: &Map<String, Value>) -> bool {
        // SQLite's admitted proposal fields are text. Do not estimate the
        // work of deep equality for an unexpected non-text stored value.
        if ![
            "ecosystem",
            "package_name",
            "fix_version",
            "snapshot_digest",
        ]
        .iter()
        .all(|key| proposal.get(*key).is_some_and(Value::is_string))
        {
            return false;
        }
        // The verdict does not inspect findings for these rows. Keep their
        // text validation above and the caller's row, decode and frame bounds.
        if !crate::workspace_fix_verify::needs_issue_comparison(run, proposal) {
            return self.fits();
        }
        let mut advisory = IdWork::default();
        advisory.include(proposal.get("advisory_ids"));
        let mut rules = IdWork::default();
        rules.include(proposal.get("rule_ids"));
        self.pairs = self.pairs.saturating_add(self.findings);
        self.work = self
            .work
            .saturating_add(self.findings)
            .saturating_add(self.field_bytes)
            .saturating_add(
                text_bytes(proposal, &["ecosystem", "package_name", "fix_version"])
                    .saturating_mul(self.findings),
            )
            .saturating_add(self.advisory.against(&advisory, self.findings))
            .saturating_add(self.rules.against(&rules, self.findings));
        self.fits()
    }
}

fn text_bytes(row: &Map<String, Value>, keys: &[&str]) -> usize {
    keys.iter()
        .filter_map(|key| row.get(*key).and_then(Value::as_str))
        .fold(0usize, |sum, text| sum.saturating_add(text.len()))
}
