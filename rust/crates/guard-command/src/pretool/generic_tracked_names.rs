//! The credential-word signal for a call that names only tracked documents.
//!
//! `perl -pi -e 's/v1/v2/' contributions/command.kubernetes-secrets.json` and
//! a structured Read of the same file raise the signal through the word in
//! the file name alone. When every path value and every command word that
//! carries such a word resolves to a document proven by
//! `tracked_credential_names`, the signal is cleared; the rest of the command
//! text must then hold no credential word of its own.

use super::GenericSignals;
use crate::pretool::search_scope_tracked::names::{
    self, command_words, moves_directory, resolves_to_tracked, resolves_to_tracked_dotenv_template,
    without_tracked_words,
};
use crate::pretool::secret_aliases::decision_names_secret_alias;
use crate::pretool::{sensitive_command, sensitive_command_input, PathContext, PreToolDecisionV1};
use serde_json::Value;

impl GenericSignals {
    /// Clears the credential-word signal for a call that names only tracked
    /// documents, then adds any operand that reaches a secret through a link.
    pub(in crate::pretool::generic) fn settle_tracked_names(
        &mut self,
        decision: Option<&Result<PreToolDecisionV1, String>>,
        context: PathContext<'_>,
    ) {
        if self.sensitive_target
            && !self.non_path_sensitive_target
            && !self.declares_secret_object
            && self.names_only_tracked_documents(decision, context)
        {
            self.sensitive_target = false;
            self.independent_sensitive_target = false;
        }
        // A link to a secret file is that secret under another name.
        self.sensitive_target |= decision_names_secret_alias(decision, context);
    }

    fn names_only_tracked_documents(
        &self,
        decision: Option<&Result<PreToolDecisionV1, String>>,
        context: PathContext<'_>,
    ) -> bool {
        let cwd = context.cwd;
        let paths_proven = self
            .path_values
            .iter()
            .filter(|value| sensitive_command(value))
            // A repository commits `.env.example` beside the source it
            // documents. Its name holds a bare `.env`, so the location screen
            // reads it as the local dotenv file; the index and the secret
            // scan a tracked document already passes are what prove it is the
            // template its name claims.
            .all(|value| {
                resolves_to_tracked(value, cwd) || resolves_to_tracked_dotenv_template(value, cwd)
            });
        let Some(command) = self.command.as_deref() else {
            return paths_proven;
        };
        let Some(Ok(decision)) = decision else {
            return false;
        };
        let model = &decision.command_model;
        // Redirect targets, assignments and any text the model did not split
        // into words stay in the rest and keep the signal.
        paths_proven && {
            let moves = moves_directory(model);
            let refs = crate::pretool::ref_name_words::ref_names(model, cwd, moves);
            // A chain of plain readers may name a committed `.env.example`;
            // the same template proof the path values pass clears its word.
            let templates = crate::shell_template_reads::chain_reads_only(
                command,
                cwd.map(std::path::Path::new),
                None,
            );
            let listing = crate::pretool::search_scope_tracked::listing::listing_only(model);
            let mut words: Vec<&String> = command_words(model).collect();
            let mut command = crate::pretool::source_file_words::without_source_file_names(
                command.to_owned(),
                &words,
            );
            if !moves && decision.explicitly_benign && decision.decision == "allow" {
                for segment in &model.segments {
                    if crate::pretool::source_reads::source_glob_read_segment(segment, context) {
                        for word in segment
                            .arguments
                            .iter()
                            .filter(|word| word.contains(['*', '?']))
                        {
                            if let Some(at) = names::standalone(&command, word) {
                                command.replace_range(at..at + word.len(), " ");
                                // Only this argument was proven. A duplicate in
                                // another segment still needs its own proof.
                                words.retain(|other| !std::ptr::eq(*other, word));
                            }
                        }
                    }
                }
            }
            without_tracked_words(&command, words, cwd, moves, &refs, templates, listing)
                .is_some_and(|rest| !sensitive_command_input(&rest))
        }
    }
}

/// The new-text keys of the substring edits hosts send.
const EDIT_TEXT_KEYS: [&str; 4] = ["new_string", "newString", "newText", "new_str"];

/// Escapes that spell a letter in JSON, YAML or TOML strings, and the YAML
/// line continuation that joins two halves of a word.
const LETTER_ESCAPES: [&str; 5] = ["\\u", "\\U", "\\x", "\\\n", "\\\r"];

/// Whether a string anywhere in `payload` declares a Kubernetes `Secret`, or
/// a substring edit or whole-file body in it may. An edit or write that turns
/// a tracked document into a `Secret` manifest keeps the signal, though the
/// file on disk still proves clean.
pub(super) fn declares_secret_object(payload: &Value) -> bool {
    match payload {
        Value::String(text) => names::declares_secret_object(text),
        Value::Array(items) => items.iter().any(declares_secret_object),
        Value::Object(map) => {
            edit_names_secret(map)
                || writes_unproven_body(map)
                || map.values().any(declares_secret_object)
        }
        _ => false,
    }
}

/// Whether an edit's new text names `secret` or holds an escape that can
/// spell it or `kind`, as a command naming a credential word beside a
/// tracked path keeps its review. `old_string: ConfigMap` with
/// `new_string: Secret` names no `kind` in either string, and
/// `"\u006bind": "\u0053ecret"` names neither word plainly. The old text is
/// not consulted: it can hold the same words, so a count would let the
/// replacement through. A unified diff needs no such check: it replaces
/// whole lines, so the `kind` key travels with its value.
fn edit_names_secret(map: &serde_json::Map<String, Value>) -> bool {
    EDIT_TEXT_KEYS.iter().any(|key| {
        map.get(*key).and_then(Value::as_str).is_some_and(|text| {
            text.to_ascii_lowercase().contains("secret")
                || LETTER_ESCAPES.iter().any(|escape| text.contains(escape))
        })
    })
}

/// Whether a whole-file body would fail the proof the file on disk is held
/// to once written: a `Secret` kind, plainly or through an escape, or a
/// credential that only its decoded YAML or TOML escapes spell, read under
/// the destination's name as the written file would be.
fn writes_unproven_body(map: &serde_json::Map<String, Value>) -> bool {
    let name = WRITE_PATH_KEYS
        .iter()
        .find_map(|key| map.get(*key).and_then(Value::as_str))
        .unwrap_or_default();
    ["content", "contents"].iter().any(|key| {
        map.get(*key).and_then(Value::as_str).is_some_and(|text| {
            names::secret_object(text)
                || crate::pretool::search_scope_tracked::verdicts::escaped_credential(text, name)
        })
    })
}

/// The destination keys of the whole-file writes hosts send.
const WRITE_PATH_KEYS: [&str; 4] = ["file_path", "filePath", "path", "target_file"];

#[cfg(all(test, unix))]
#[test]
fn checked_globs_leave_only_unproven_words_for_the_tracked_document_screen() {
    // A hidden temporary ancestor would independently refuse this read.
    let root = tempfile::Builder::new()
        .prefix("reader-fixture-")
        .tempdir()
        .unwrap();
    let home = root.path().canonicalize().unwrap();
    let cwd = home.join("project");
    std::fs::create_dir_all(cwd.join(".git")).unwrap();
    std::fs::write(cwd.join("password_form.ts"), "export {};").unwrap();
    let context = PathContext {
        home_dir: home.to_str(),
        cwd: cwd.to_str(),
        ..Default::default()
    };
    assert!(crate::pretool::safe_reads::glob_file_matches("password_*.ts", context).is_some());
    for (command, cleared) in [
        ("wc -l password_*.ts", true),
        ("wc -l password_*.ts && cat password_*.ts", true),
        ("wc -l password_*.ts && echo password_*.ts", false),
        ("wc -l password_*.ts && cat .env", false),
    ] {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.into(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "guard-shell".into(),
        })
        .unwrap();
        let decision = Ok(crate::pretool::pretool_decision(
            model, "allow", "test", "test",
        ));
        let signals = GenericSignals {
            command: Some(command.into()),
            ..Default::default()
        };
        assert_eq!(
            signals.names_only_tracked_documents(Some(&decision), context),
            cleared,
            "{command}"
        );
    }
}
