//! Presentation only. The request contains finite structural facts, never command
//! text, paths, recovery commands, program names, or classifier reason strings.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Unavailable,
    Review,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Reach {
    Absent,
    Unavailable,
    Available,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Facts {
    status: Status,
    minimum_block: bool,
    explicit_action: bool,
    native_reason: bool,
    extension: bool,
    rule: bool,
    risk_classes: bool,
    rich_reason: bool,
    recovery: bool,
    recovery_commands: bool,
    alternatives: bool,
    reach: Reach,
    reach_classes: bool,
    per_request: bool,
    program_names: bool,
    explain: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    nonce: String,
    facts: Facts,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ResultLabel {
    Status,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ActionLabel {
    Explicit,
    Unavailable,
    NativeReason,
    Unmatched,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Border {
    Red,
    Yellow,
    Cyan,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Row {
    Result,
    Command,
    Action,
    Minimum,
    Extension,
    Rule,
    RiskClasses,
    Reason,
    Policy,
    Recovery,
    RecoveryCommands,
    Reach,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Panel {
    Summary,
    Command,
    Reason,
    Recovery,
    RecoveryCommands,
    Alternatives,
    Reach,
    Trace,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ReachPart {
    Unavailable,
    Classes,
    Unmodeled,
    UnmodeledNamed,
    None,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Plan {
    result_label: ResultLabel,
    action_label: ActionLabel,
    border: Border,
    summary: Vec<Row>,
    plain: Vec<Row>,
    panels: Vec<Panel>,
    reach: Vec<ReachPart>,
}

fn plan(f: &Facts) -> Plan {
    let unavailable = f.status == Status::Unavailable;
    let minimum = unavailable || f.minimum_block;
    let result_label = if unavailable {
        ResultLabel::Unavailable
    } else {
        ResultLabel::Status
    };
    let action_label = if f.explicit_action {
        ActionLabel::Explicit
    } else if unavailable {
        ActionLabel::Unavailable
    } else if f.native_reason {
        ActionLabel::NativeReason
    } else {
        ActionLabel::Unmatched
    };
    let border = match f.status {
        Status::Unavailable => Border::Red,
        Status::Review => Border::Yellow,
        Status::Other => Border::Cyan,
    };
    let mut reach = Vec::new();
    match f.reach {
        Reach::Absent => (),
        Reach::Unavailable => reach.push(ReachPart::Unavailable),
        Reach::Available => {
            if f.reach_classes {
                reach.push(ReachPart::Classes);
            }
            if f.per_request {
                reach.push(if f.program_names {
                    ReachPart::UnmodeledNamed
                } else {
                    ReachPart::Unmodeled
                });
            }
            if reach.is_empty() {
                reach.push(ReachPart::None);
            }
        }
    }
    let mut summary = vec![Row::Result, Row::Action];
    if minimum {
        summary.push(Row::Minimum);
    }
    if f.extension {
        summary.push(Row::Extension);
    }
    if f.rule {
        summary.push(Row::Rule);
    }
    if f.risk_classes {
        summary.push(Row::RiskClasses);
    }
    summary.push(Row::Policy);

    // Keep the historical plain-text insertion order, including the unusual
    // no-extension/rule case (different positions with and without minimum).
    let mut plain = vec![
        Row::Result,
        Row::Command,
        Row::Action,
        Row::Reason,
        Row::Policy,
    ];
    if minimum {
        plain.insert(3, Row::Minimum);
    }
    if f.recovery {
        plain.push(Row::Recovery);
    }
    if unavailable && f.recovery_commands {
        plain.push(Row::RecoveryCommands);
    }
    if !reach.is_empty() {
        plain.push(Row::Reach);
    }
    if f.extension {
        plain.insert(3, Row::Extension);
    }
    if f.rule {
        plain.insert(4, Row::Rule);
    }

    let mut panels = vec![Panel::Summary, Panel::Command];
    if f.rich_reason {
        panels.push(Panel::Reason);
    }
    if f.recovery {
        panels.push(Panel::Recovery);
    }
    if unavailable && f.recovery_commands {
        panels.push(Panel::RecoveryCommands);
    }
    if f.extension && f.alternatives {
        panels.push(Panel::Alternatives);
    }
    if !reach.is_empty() {
        panels.push(Panel::Reach);
    }
    if f.explain {
        panels.push(Panel::Trace);
    }
    Plan {
        result_label,
        action_label,
        border,
        summary,
        plain,
        panels,
        reach,
    }
}

/// Test-only direct request for the exact legacy projection oracle; no production route.
#[cfg(test)]
fn inspection_presentation(input: &str) -> Result<serde_json::Value, String> {
    if input.len() > 2_048 {
        return Err("inspection presentation request too large".to_owned());
    }
    // Deserialize the typed request before a generic JSON map can discard
    // duplicate keys.
    let request: Request =
        serde_json::from_str(input).map_err(|_| "invalid inspection facts".to_owned())?;
    if request.schema != "guard.command-inspection-presentation.v1"
        || request.nonce.len() != 32
        || !request
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid inspection presentation request".to_owned());
    }
    let result = plan(&request.facts);
    Ok(serde_json::json!({
        "schema": request.schema,
        "nonce": request.nonce,
        "facts": request.facts,
        "plan": result,
    }))
}

#[path = "command_inspection_presentation_attach.rs"]
mod attach;
pub use attach::{
    inspection_body_plan, inspection_reach_plan, DISPLAY_FEATURE, DISPLAY_OFFER_FIELD,
    DISPLAY_PLAN_FIELD,
};

#[cfg(test)]
use attach::{body_facts, DisplayMode, DISPLAY_SCHEMA};

#[cfg(test)]
#[path = "command_inspection_presentation_tests.rs"]
mod tests;
