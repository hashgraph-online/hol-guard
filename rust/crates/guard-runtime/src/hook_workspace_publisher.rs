//! Run a publisher wait against the registration captured at begin.
//! No publisher lock is held while requesting another host operation.
use super::{
    publisher_program, read_frame, write_frame, RegistrationReceipt, DRIVER_INVALID,
    MAX_PUBLICATION_WAIT,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const FEATURE: &str = "native-hook-workspace-publisher-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Wait {
    action: String,
    wait_ms: u64,
}

pub(super) fn run(
    input: &mut impl BufRead,
    output: &mut impl Write,
    step: Wait,
    registration: &Value,
) -> Result<Value, String> {
    let retry = match step.action.as_str() {
        "wait" => false,
        "retry" => true,
        _ => return Err(DRIVER_INVALID.into()),
    };
    if step.wait_ms == 0 || u128::from(step.wait_ms) > MAX_PUBLICATION_WAIT.as_millis() {
        return Err(DRIVER_INVALID.into());
    }
    let mut call = |request: Value| -> Result<Value, String> {
        write_frame(output, &json!({"publisher": request}))?;
        read_frame(input)
    };
    let capabilities = call(json!({"op":"access"}))?;
    let registered =
        !registration.is_null() && capabilities["receipts"].as_bool().ok_or(DRIVER_INVALID)?;
    let mut result = json!({"covered":false});
    for op in publisher_program(false, retry, registered) {
        let request = match op {
            "wait_uncovered_overlay" => {
                let pending = if result["covered"] == true {
                    false
                } else {
                    let probe = call(json!({"op":"pending"}))?;
                    if probe["stopped"] == true {
                        break;
                    }
                    probe["value"].as_bool().ok_or(DRIVER_INVALID)?
                };
                json!({"op":"wait","workspace":pending,"wait_ms":step.wait_ms})
            }
            _ => json!({"op":op}),
        };
        let reply = call(request)?;
        if reply["stopped"] == true {
            break;
        }
        match op {
            "verify" => {
                let observed = &reply["value"];
                let valid = RegistrationReceipt::deserialize(observed).is_ok_and(|r| r.valid());
                if !valid || registration != &json!({"receipt": observed}) {
                    result["workspace_registration"] = json!({"receipt":null});
                    break;
                }
                result["workspace_registration"] = registration.clone();
            }
            "coverage" => {
                result["covered"] = json!(reply["value"].as_bool().ok_or(DRIVER_INVALID)?)
            }
            _ => {}
        }
    }
    Ok(result)
}
