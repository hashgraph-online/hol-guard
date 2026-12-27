//! Read-only CLI and local API setup documents. Host-only observations are
//! supplied by the caller; this operation never opens paths or applies a step.

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Map, Value};

use super::{contract_for, label, setup_contract};
use crate::runner_authority_op::{KindResult, ERR_INVALID};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: String,
    dry_run: bool,
    targets: Vec<String>,
    // Missing for single-document CLI and local API callers. Present for the
    // legacy install dry-run envelope, even when the envelope contains one plan.
    auto_detected: Option<bool>,
}

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let input: Request = serde_json::from_value(args.clone()).map_err(|_| ERR_INVALID)?;
    if input.targets.is_empty()
        || input.targets.len() > 32
        || (input.auto_detected.is_none() && input.targets.len() != 1)
        || (input.auto_detected.is_some() && (input.action != "connect" || !input.dry_run))
    {
        return Err(ERR_INVALID);
    }

    let mut plans = Vec::with_capacity(input.targets.len());
    for name in &input.targets {
        let Some(protection) = contract_for(name) else {
            return Ok(json!({ "unsupported_harness": name }));
        };
        let action = input.action.as_str();
        let settings_required = name == "claude-code" && matches!(action, "connect" | "repair");

        let contract = setup_contract(protection);
        let mut plan = Map::new();
        plan.insert("harness".into(), json!(name));
        plan.insert("action".into(), json!(action));
        plan.insert("dry_run".into(), json!(input.dry_run));
        plan.insert("workspace".into(), Value::Null);
        let steps = match action {
            "repair" => contract["repair_steps"].clone(),
            "uninstall" => {
                let token = format!("disconnect-{name}");
                plan.insert("confirmation_phrase".into(), json!(token));
                plan.insert(
                    "confirm_command".into(),
                    json!(format!(
                        "hol-guard apps disconnect {name} --confirm {token}"
                    )),
                );
                let display = contract["display_name"]
                    .as_str()
                    .unwrap_or_else(|| label(name));
                json!([{
                    "step_id": "disconnect",
                    "title": format!("Disconnect {display}"),
                    "body": if name == "paseo" {
                        "Remove Paseo's receipt and launcher. Shared native provider protection remains installed."
                    } else {
                        "Remove Guard managed config for this app."
                    },
                    "command": ["hol-guard", "apps", "disconnect", name],
                    "writes_config": true,
                    "requires_confirmation": true,
                }])
            }
            _ => contract["setup_steps"].clone(),
        };
        plan.insert("contract".into(), contract);
        plan.insert("steps".into(), steps);
        if input.dry_run && matches!(action, "connect" | "repair") {
            plan.insert(
                "dry_run_effect".into(),
                json!(format!(
                    "No app config was changed and Guard Cloud was not connected. Run hol-guard apps {action} {name} without --dry-run to finish setup."
                )),
            );
        }
        // Preserve the display slots and order without sending host paths or
        // renderer observations to an ambient resident.
        if settings_required {
            plan.insert("settings_target".into(), Value::Null);
        }
        if name == "cursor" {
            plan.insert("cursor_action".into(), Value::Null);
        }
        plans.push(plan);
    }

    if let Some(auto_detected) = input.auto_detected {
        let mut result = Map::new();
        result.insert("dry_run".into(), json!(true));
        result.insert("auto_detected".into(), json!(auto_detected));
        if plans.len() == 1 {
            result.insert("setup_plan".into(), json!(&plans[0]));
            result.extend(plans[0].clone());
        }
        result.insert("setup_plans".into(), json!(plans));
        return ordered_reply(Value::Object(result), Order::Batch);
    }
    ordered_reply(Value::Object(plans.pop().ok_or(ERR_INVALID)?), Order::Plan)
}

// The CLI's JSON renderer iterates maps in input order. Return a serialized
// document to preserve historical byte order without enabling preserve_order on
// serde_json globally (other runtime digest code depends on sorted maps).
#[derive(Clone, Copy)]
enum Order {
    Plan,
    Batch,
    Contract,
    Coverage,
    Steps,
    Step,
    Plans,
    Plain,
}

const PLAN_ORDER: &[&str] = &[
    "harness",
    "action",
    "dry_run",
    "contract",
    "steps",
    "workspace",
    "dry_run_effect",
    "settings_target",
    "confirmation_phrase",
    "confirm_command",
    "cursor_action",
];

impl Order {
    fn keys(self) -> &'static [&'static str] {
        match self {
            Self::Plan => PLAN_ORDER,
            Self::Batch => &[
                "dry_run",
                "setup_plans",
                "auto_detected",
                "setup_plan",
                "harness",
                "action",
                "contract",
                "steps",
                "workspace",
                "dry_run_effect",
                "settings_target",
                "confirmation_phrase",
                "confirm_command",
                "cursor_action",
            ],
            Self::Contract => &[
                "harness",
                "display_name",
                "install_aliases",
                "setup_steps",
                "verify_steps",
                "repair_steps",
                "coverage",
                "surface_capabilities",
                "supported_actions",
                "docs_path",
                "icon_label",
            ],
            Self::Coverage => &[
                "native_hooks",
                "browser_fallback",
                "mcp_proxy",
                "prompt_hooks",
                "blind_spots",
            ],
            Self::Step => &[
                "step_id",
                "title",
                "body",
                "command",
                "writes_config",
                "requires_confirmation",
            ],
            _ => &[],
        }
    }

    fn child(key: &str) -> Self {
        match key {
            "setup_plan" => Self::Plan,
            "setup_plans" => Self::Plans,
            "contract" => Self::Contract,
            "coverage" => Self::Coverage,
            "steps" | "setup_steps" | "verify_steps" | "repair_steps" => Self::Steps,
            _ => Self::Plain,
        }
    }
}

struct Ordered<'a>(&'a Value, Order);

impl Serialize for Ordered<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match (self.0, self.1) {
            (Value::Array(items), Order::Steps | Order::Plans) => {
                let mut sequence = serializer.serialize_seq(Some(items.len()))?;
                let order = if matches!(self.1, Order::Steps) {
                    Order::Step
                } else {
                    Order::Plan
                };
                for item in items {
                    sequence.serialize_element(&Ordered(item, order))?;
                }
                sequence.end()
            }
            (Value::Object(fields), order) if !order.keys().is_empty() => {
                let keys = order.keys();
                let mut map = serializer.serialize_map(Some(fields.len()))?;
                for key in keys {
                    if let Some(value) = fields.get(*key) {
                        map.serialize_entry(key, &Ordered(value, Order::child(key)))?;
                    }
                }
                for (key, value) in fields {
                    if !keys.contains(&key.as_str()) {
                        map.serialize_entry(key, value)?;
                    }
                }
                map.end()
            }
            (value, _) => value.serialize(serializer),
        }
    }
}

fn ordered_reply(plan: Value, order: Order) -> KindResult {
    let text = serde_json::to_string(&Ordered(&plan, order)).map_err(|_| ERR_INVALID)?;
    Ok(json!({ "plan_json": text }))
}
