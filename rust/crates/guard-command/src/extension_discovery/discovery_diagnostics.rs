//! Stable error phrases from the offline authoring compatibility contract.
//! Construct only from fixed strings, never from supplied document text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: &'static str,
}

impl Diagnostic {
    pub(crate) const fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }

    pub(crate) const fn contract() -> Self {
        Self::new(
            "invalid_contract",
            "Document violates the versioned extension authoring contract.",
        )
    }

    pub(crate) fn metadata(code: &'static str, kind: Option<&str>) -> Self {
        match code {
            "invalid_metadata" => match kind {
                Some("cli") => Self::new(
                    code,
                    "CLI metadata cannot use the reserved MCP namespace or launcher fields.",
                ),
                Some("mcp") => Self::new(
                    code,
                    "MCP metadata requires an allowed launcher and no executable field.",
                ),
                _ => Self::new(code, "Unsupported extension kind."),
            },
            "invalid_slug" => Self::new(code, "This slug is reserved on supported filesystems."),
            "invalid_reference" => Self::new(
                code,
                "References must be HTTPS URLs without credentials or query strings.",
            ),
            "invalid_license" => Self::new(code, "License must be an SPDX license expression."),
            "invalid_package" => Self::new(
                code,
                "Use an unversioned registry package name, not a URL or launch command.",
            ),
            _ => Self::operation(code),
        }
    }

    pub(crate) fn operation(code: &'static str) -> Self {
        match code {
            "invalid_text" => Self::new(
                code,
                "Metadata must be bounded, single-line, printable text.",
            ),
            "invalid_identifier" => {
                Self::new(code, "An authoring identifier has unsupported characters.")
            }
            "operation_limit" => {
                Self::new(code, "Operation grammar exceeds the documented size limit.")
            }
            "option_arity" => Self::new(
                code,
                "An option has conflicting flag and value-taking arity.",
            ),
            "mcp_identity" => Self::new(
                code,
                "MCP tools cannot use the reserved fallback or CLI grammar fields.",
            ),
            "cli_identity" => Self::new(
                code,
                "CLI operations must use structured paths rather than MCP tool names.",
            ),
            "operation_identity" => Self::new(
                code,
                "Snapshot operation identity does not match its invocation.",
            ),
            "discovery_digest" => {
                Self::new(code, "Snapshot content does not match its binding digest.")
            }
            "adapter_kind" => Self::new(code, "Source adapter does not match the extension kind."),
            "duplicate_operation" => Self::new(
                code,
                "Inventory contains duplicate or runtime-colliding operations.",
            ),
            _ => Self::contract(),
        }
    }

    pub(crate) fn inventory(code: &'static str) -> Self {
        if code == "operation_limit" {
            Self::new(
                code,
                "Inventory is empty or exceeds the contribution operation limit.",
            )
        } else {
            Self::operation(code)
        }
    }
}
