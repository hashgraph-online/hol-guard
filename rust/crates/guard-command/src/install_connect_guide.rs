//! Canonical public install/connect guide, used only for offline documentation.

use serde::Serialize;
use std::io::Write;

#[derive(Serialize)]
struct Guide {
    target: &'static str,
    category: &'static str,
    summary: &'static str,
    commands: &'static [Command],
    share_commands: ShareCommands,
}

#[derive(Serialize)]
struct Command {
    stage: &'static str,
    command: &'static str,
    title: &'static str,
    detail: &'static str,
}

#[derive(Serialize)]
struct ShareCommands {
    terminal: &'static str,
    json: &'static str,
    cloud: &'static str,
}

const GUIDE: Guide = Guide {
    target: "install-connect",
    category: "guard-docs",
    summary: "Local Guard setup works offline; Guard Cloud pairing is optional and recoverable.",
    commands: &[
        Command {
            stage: "local-setup",
            command: "hol-guard bootstrap",
            title: "Bootstrap local protection",
            detail: "Detect the best local harness, start the approval center, and install Guard locally.",
        },
        Command {
            stage: "local-setup",
            command: "hol-guard install codex",
            title: "Install a harness launcher",
            detail: "Use the harness you rely on most; Codex is the common first local target.",
        },
        Command {
            stage: "local-baseline",
            command: "hol-guard run codex --dry-run",
            title: "Record the baseline",
            detail: "Capture current local tool state before a real launch.",
        },
        Command {
            stage: "local-run",
            command: "hol-guard run codex",
            title: "Launch through Guard",
            detail: "Review changed tools before the harness receives control.",
        },
        Command {
            stage: "local-approval",
            command: "hol-guard approvals",
            title: "Resolve queued approvals",
            detail: "Use this when a non-interactive shell cannot render native approval.",
        },
        Command {
            stage: "local-audit",
            command: "hol-guard receipts",
            title: "Review local receipts",
            detail: "Inspect the local audit trail for prior allow/block decisions.",
        },
        Command {
            stage: "local-status",
            command: "hol-guard status",
            title: "Check current posture",
            detail: "See local protection, cloud pairing state, and the next safe command.",
        },
        Command {
            stage: "cloud-optional",
            command: "hol-guard connect",
            title: "Pair Guard Cloud later",
            detail: "Open browser pairing only when shared history or team coordination is needed.",
        },
        Command {
            stage: "cloud-recovery",
            command: "hol-guard connect status",
            title: "Inspect pairing recovery",
            detail: "Show the latest pairing milestone and retry command without opening a browser.",
        },
        Command {
            stage: "cloud-recovery",
            command: "hol-guard connect repair",
            title: "Start re-pair guidance",
            detail: "Print the recovery path for stale, failed, or incomplete cloud pairing.",
        },
        Command {
            stage: "cloud-sync",
            command: "hol-guard sync",
            title: "Sync local receipts",
            detail: "Send local receipts only after credentials are configured.",
        },
        Command {
            stage: "docs",
            command: "hol-guard explain install-connect",
            title: "Share install/connect docs",
            detail: "Generate the same install and connect command catalog from the CLI.",
        },
    ],
    share_commands: ShareCommands {
        terminal: "hol-guard explain install-connect",
        json: "hol-guard explain install-connect --json",
        cloud: "hol-guard connect status",
    },
};

pub(super) fn export(mut output: impl Write) -> i32 {
    // Serialize the structs directly so the shipped CLI's key order survives.
    if serde_json::to_writer_pretty(&mut output, &GUIDE).is_err()
        || output.write_all(b"\n").is_err()
    {
        return 2;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_guide_matches_the_offline_package_byte_for_byte() {
        let packaged = include_bytes!(
            "../../../../src/codex_plugin_scanner/guard/contracts/data/guides/install-connect.v1.json"
        );
        let mut generated = Vec::new();
        assert_eq!(export(&mut generated), 0);
        assert_eq!(generated.as_slice(), packaged);
    }
}
