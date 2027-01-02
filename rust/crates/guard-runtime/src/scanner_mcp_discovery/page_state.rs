//! Validated opaque state between bounded passive discovery callbacks.
use super::*;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainWire {
    field: String,
    ids: Vec<i64>,
    cursors: BTreeSet<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PageWire {
    protocol: String,
    version: String,
    requests: Vec<ChainWire>,
    next_id: i64,
    sent: BTreeSet<i64>,
    early: BTreeSet<i64>,
    list_start: usize,
    pings: BTreeSet<PingId>,
    unstable: BTreeSet<String>,
    skill: super::super::skill_session::SkillState,
}
impl DiscoveryPages {
    pub fn export_state(&self) -> Value {
        serde_json::json!({"protocol":self.protocol,"version":self.version,"requests":self.requests.iter().map(|c|serde_json::json!({"field":c.field,"ids":c.ids,"cursors":c.cursors})).collect::<Vec<_>>(),"next_id":self.next_id,"sent":self.sent,"early":self.early,"list_start":self.list_start,"pings":self.pings,"unstable":self.unstable,"skill":self.skill})
    }
    pub fn restore_state(value: Value) -> Option<Self> {
        let wire: PageWire = serde_json::from_value(value).ok()?;
        if !super::super::summary::VERSIONS.contains(&wire.protocol.as_str())
            || wire.version.len() > 64
            || wire.requests.len() < 3
            || wire.requests.len() > 4
            || !(5..=27).contains(&wire.next_id)
            || wire.list_start > 48
            || wire.pings.len() > 8
            || wire.early.len() > 48
            || !wire.skill.state_valid(wire.next_id)
        {
            return None;
        }
        let mut requests = Vec::new();
        let mut used = BTreeSet::from([1]);
        let mut fields = BTreeSet::new();
        for (index, chain) in wire.requests.into_iter().enumerate() {
            let field = match chain.field.as_str() {
                "tools" => "tools",
                "resources" => "resources",
                "prompts" => "prompts",
                "tasks" => "tasks",
                "skills" => "skills",
                _ => return None,
            };
            if index < 3 && field != FIELDS[index]
                || index == 3 && !matches!(field, "skills" | "tasks")
                || !fields.insert(field)
                || chain.ids.is_empty()
                || chain.ids.len() > 4
                || chain.ids[0] != index as i64 + 2
                || chain.cursors.len() + 1 != chain.ids.len()
                || chain
                    .cursors
                    .iter()
                    .any(|c| guard_runtime_pyjson::escaped_code_points(c).count() > 1024)
                || !chain.ids.windows(2).all(|p| p[0] < p[1])
                || chain
                    .ids
                    .iter()
                    .any(|id| *id < 2 || *id >= wire.next_id || !used.insert(*id))
            {
                return None;
            }
            requests.push(Chain {
                field,
                ids: chain.ids,
                cursors: chain.cursors,
            });
        }
        if wire.skill.issued_ids().any(|id| !used.insert(id)) {
            return None;
        }
        if wire.sent.len() == 1 {
            if wire.sent != BTreeSet::from([1]) || wire.next_id != 5 || requests.len() != 3 {
                return None;
            }
        } else if used != wire.sent || wire.sent != (1..wire.next_id).collect() {
            return None;
        }
        if wire.unstable.iter().any(|f| !fields.contains(f.as_str())) {
            return None;
        }
        Some(Self {
            protocol: wire.protocol,
            version: wire.version,
            requests,
            next_id: wire.next_id,
            sent: wire.sent,
            early: wire.early,
            list_start: wire.list_start,
            pings: wire.pings,
            unstable: wire.unstable,
            skill: wire.skill,
        })
    }
}
