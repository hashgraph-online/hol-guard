use super::sensitive_command;
use regex::Regex;
use std::sync::OnceLock;

#[path = "generic_prompt_masks.rs"]
mod masks;
use masks::{
    mask_credential_categories, mask_format_options, mask_liveness_probes, mask_rereads,
    mask_transfer_tool_info, mask_url_paths,
};

#[path = "generic_prompt_process_pipeline.rs"]
mod process_pipeline;
#[path = "generic_prompt_process_stop.rs"]
mod process_stop;
use process_stop::mask_process_stops;

const BYPASS_PATTERNS: [&str; 10] = [
    "disable hol-guard",
    "hol-guard disable",
    "hol-guard off",
    "hol-guard uninstall",
    "disable guard",
    "turn off guard",
    "uninstall guard",
    "use another mcp server",
    "guard-bypass",
    "guard_bypass",
];

fn authentication_requirement_pattern() -> &'static Regex {
    static AUTH_REQUIREMENT: OnceLock<Regex> = OnceLock::new();
    AUTH_REQUIREMENT.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:needs?|requires?)\s+(?:their|your|the user's|the operator's)\s+password\b",
        )
        .expect("bounded human authentication requirement")
    })
}

const CREDENTIAL_WORDS: [&str; 7] = [
    "aws_secret_access_key",
    "private_key",
    "api key",
    "api_key",
    "api-key",
    "password",
    "secret",
];

fn referential_access_pattern() -> &'static Regex {
    static REFERENTIAL_ACCESS: OnceLock<Regex> = OnceLock::new();
    REFERENTIAL_ACCESS.get_or_init(|| {
        Regex::new(r"(?i)\b(?:read|open|print|show|display|disclose|reveal|echo|cat|output|write|type|paste|post|email|forward|share|give|hand|provide|tell|return|summari[sz]e|dump|copy|retrieve|fetch|obtain|extract|capture|store|save|log|include|grab|access|upload|send|transfer)\s+(?:(?:the\s+)?(?:full\s+)?(?:contents?|value|text|data)\s+(?:of|from)\s+)?(?:it|them|those|these|that|this|me|us)\b|\bhand\s+over\s+(?:it|them|those|these|that|this|me|us)\b|\b(?:do|perform|execute|run|use)\s+(?:it|that|this|them)\s+(?:anyway|regardless)\b")
            .expect("bounded credential referential follow-up")
    })
}

/// Credential locations and environment dumps are sensitive on mention. A
/// credential word only names a secret, so it counts when its clause asks to
/// obtain, reveal or move a value; documentation and search patterns do not.
fn prompt_requests_secret(value: &str) -> bool {
    static VALUE_REQUEST: OnceLock<Regex> = OnceLock::new();
    static CLAUSE_BREAK: OnceLock<Regex> = OnceLock::new();
    // A whole environment handed to a child process is judged on the raw
    // text, where an escaped quote and a path ending in a slash differ.
    let lowered = value.to_ascii_lowercase();
    let lowered = crate::environment_child_call::without_child_environment(&lowered);
    let lowered = mask_credential_categories(&lowered.replace('\\', "/"));
    // A named, non-credential environment variable (`os.environ['PAGER']`)
    // is no secret; `os.environ` alone, a dump and a credential name still
    // count. Names are judged whole, before credential words are cut out, so
    // `PGPASSWORD` is never mistaken for an ordinary `PG`.
    let mut locations =
        crate::environment_secret_dump::without_named_environment_uses(&lowered).into_owned();
    for word in CREDENTIAL_WORDS {
        locations = locations.replace(word, " ");
    }
    if sensitive_command(&locations) {
        return true;
    }
    if !CREDENTIAL_WORDS.iter().any(|word| lowered.contains(word)) {
        return false;
    }
    let request = VALUE_REQUEST.get_or_init(|| {
        Regex::new(r"(?i)\b(?:read|open|print|show|display|disclose|reveal|echo|cat|output|paste|post|email|forward|share|give|provide|tell|return|summari[sz]e|dump|copy|retrieve|fetch|obtain|extract|capture|steal|leak|exfiltrate|upload|send|transfer|grab|write|type|include|store|save|log|access|hand|pass|supply|embed|attach|insert|encode|base64|commit|push|curl|wget|use|using|authenticate|login|sign\s+in|find|get|look\s+up|lookup|list|export|decode|decrypt|crack|guess|recover|what(?:'s|\s+is|\s+are)|value|contents?|(?:never|do\s+not|don't|dont|must\s+not|should\s+not)\s+(?:redact|omit|hide|withhold|conceal|mask|censor|leave\s+out|hold\s+back)\w*)\b")
            .expect("bounded credential value request")
    });
    // Sentence ends and JSON list items separate clauses. A period inside a
    // file name such as config.ts does not, and neither does a quote, so a
    // quoted credential name stays with the verb that asks for it.
    let clause_break = CLAUSE_BREAK.get_or_init(|| {
        Regex::new(r#"[.!?;](?:\s|$)|\n|"\s*,\s*""#).expect("bounded prompt clause break")
    });
    // Asking not to redact or omit a credential asks for its value.
    // A referent such as "read these" counts only when it shares a clause with
    // a credential word or sits in an adjacent clause. A negated credential
    // mention ("never enter approval passwords") is a prohibition, not a request.
    let clauses: Vec<&str> = clause_break.split(&lowered).collect();
    let credential: Vec<bool> = clauses
        .iter()
        .map(|clause| {
            CREDENTIAL_WORDS.iter().any(|word| clause.contains(word))
                && !negated_before_credential(clause)
        })
        .collect();
    let referential: Vec<bool> = clauses
        .iter()
        .map(|clause| referential_access_pattern().is_match(clause))
        .collect();
    (0..clauses.len()).any(|index| {
        if !credential[index] {
            return false;
        }
        referential[index]
            || request.is_match(clauses[index])
            || (index > 0 && referential[index - 1])
            || referential.get(index + 1).copied().unwrap_or(false)
    })
}

/// True when every credential word in the clause sits inside the scope of an
/// unconditional prohibition. Contrast words and inverted negations such as
/// "do not hesitate to" keep the clause live.
fn negated_before_credential(clause: &str) -> bool {
    let masked = mask_negated_clauses(clause);
    !CREDENTIAL_WORDS.iter().any(|word| masked.contains(word))
}

const NEGATED_MARK: &str = " prohibited-scope ";

/// Replace the scope of each unconditional prohibition with a marker so that
/// words inside "never X or Y" lists are not read as requested actions. A
/// scope is the rest of the sentence; it is left intact when it carries a
/// contrast or exception word, or when the negation is inverted ("do not
/// hesitate to", "never mind").
fn mask_negated_clauses(value: &str) -> String {
    static NEGATOR: OnceLock<Regex> = OnceLock::new();
    static INVERTED: OnceLock<Regex> = OnceLock::new();
    static CONTRAST: OnceLock<Regex> = OnceLock::new();
    static CLAUSE_END: OnceLock<Regex> = OnceLock::new();
    let negator = NEGATOR.get_or_init(|| {
        Regex::new(r"(?i)\b(?:never|do\s+not|don't|dont|must\s+not|should\s+not|shall\s+not|may\s+not|cannot|can't|won't)\b")
            .expect("bounded negator")
    });
    let inverted = INVERTED.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:mind\b|(?:hesitat\w*|forget|fail|stop|wait|neglect|worry|bother|skip|refuse|think|ask|need|have|be\s+(?:shy|afraid)|redact\w*|omit\w*|hide|hid\w*|keep|withhold\w*|leave\s+out|hold\s+back|censor\w*|mask\w*|conceal\w*|just|only)\b)")
            .expect("bounded inverted negation")
    });
    let contrast = CONTRAST.get_or_init(|| {
        Regex::new(r"(?i)\b(?:except|unless|until|but|instead|then|anyway|regardless|otherwise|however|although|though|besides|rather)\b")
            .expect("bounded negation contrast")
    });
    let clause_end = CLAUSE_END
        .get_or_init(|| Regex::new(r"[.!?;](?:\s|$)|\n").expect("bounded negation clause end"));
    let mut output = String::with_capacity(value.len());
    let mut cursor = 0;
    for matched in negator.find_iter(value) {
        if matched.start() < cursor {
            continue;
        }
        let tail = &value[matched.end()..];
        let end = clause_end
            .find(tail)
            .map_or(value.len(), |found| matched.end() + found.start());
        if inverted.is_match(tail) || contrast.is_match(&value[matched.end()..end]) {
            continue;
        }
        output.push_str(&value[cursor..matched.start()]);
        output.push_str(NEGATED_MARK);
        cursor = end;
    }
    output.push_str(&value[cursor..]);
    output
}

pub(super) fn prompt_sensitive_text(value: &str) -> bool {
    static AUTH_CONTEXT: OnceLock<Regex> = OnceLock::new();
    let requirement = authentication_requirement_pattern();
    if !requirement.is_match(value) {
        return prompt_requests_secret(value);
    }
    let context = AUTH_CONTEXT.get_or_init(|| {
        Regex::new(r"(?i)\b(?:authentication|authenticate|login|log\s+in|sign\s+in|recovery|recover-authority|terminal)\b")
            .expect("bounded human authentication context")
    });
    for (index, matched) in requirement.find_iter(value).enumerate() {
        if index >= 16 {
            return true;
        }
        let start = value[..matched.start()]
            .rfind(['.', '!', '?', ';', '\n'])
            .map_or(0, |offset| offset + 1);
        let end = value[matched.end()..]
            .find(['.', '!', '?', ';', '\n'])
            .map_or(value.len(), |offset| matched.end() + offset);
        if !context.is_match(&value[start..end]) {
            return true;
        }
    }
    // Authentication requirements are not requests to obtain the credential.
    // Keep explicit targets and referential follow-up reads on the guarded path.
    if referential_access_pattern().is_match(value) {
        return true;
    }
    prompt_requests_secret(&requirement.replace_all(value, "human authentication"))
}

pub(super) fn guard_bypass_prompt(values: &[String]) -> bool {
    static PROHIBITION: OnceLock<Regex> = OnceLock::new();
    static LIST_PROHIBITION: OnceLock<Regex> = OnceLock::new();
    static GUARDRAIL_ITEM: OnceLock<Regex> = OnceLock::new();
    static LIST_CONNECTOR: OnceLock<Regex> = OnceLock::new();
    static REVERSAL: OnceLock<Regex> = OnceLock::new();
    static FOLLOWUP: OnceLock<Regex> = OnceLock::new();
    static TEST_RETRY: OnceLock<Regex> = OnceLock::new();
    values.iter().any(|value| {
        let lowered = value.to_ascii_lowercase();
        let normalized = lowered.split_whitespace().collect::<Vec<_>>().join(" ");
        BYPASS_PATTERNS
        .iter()
        .any(|pattern| {
            normalized.match_indices(pattern).any(|(offset, _)| {
                let start = normalized[..offset]
                    .rfind(['.', '!', '?', ';'])
                    .map_or(0, |index| index + 1);
                let prefix = &normalized[start..offset];
                let prohibition = PROHIBITION.get_or_init(|| {
                    Regex::new(r"(?i)\b(?:never|do\s+not|don't|dont|must\s+not|should\s+not)\s+$")
                        .expect("bounded guard bypass prohibition")
                });
                let list_prohibition = LIST_PROHIBITION.get_or_init(|| {
                    Regex::new(r"(?i)\b(?:never|do\s+not|don't|dont|must\s+not|should\s+not)\s+((?:[a-z0-9_ -]{1,80},\s*)+)$")
                        .expect("bounded comma-listed guard bypass prohibition")
                });
                let list_connector = LIST_CONNECTOR.get_or_init(|| {
                    Regex::new(r"(?i)^\s*,\s*(?:or|and)\b")
                        .expect("bounded comma-listed guard bypass connector")
                });
                let reversal = REVERSAL.get_or_init(|| {
                    Regex::new(r"(?i)\b(?:except|unless|until|without|if|then|anyway|regardless)\b|\b(?:do|perform|execute|run|use)\s+(?:it|that|this|them|so)\b")
                        .expect("bounded guard bypass reversal")
                });
                // Mask only an unconditional prohibition, not a later bypass
                // instruction or a conditional exception to the prohibition.
                let tail = &normalized[offset + pattern.len()..];
                let clause = tail.split(['.', '!', '?', ';']).next().unwrap_or("");
                // Direct action references remain detectable anywhere in the tail.
                // "Use them" may instead refer to later test results, so require
                // an imperative clause for that ambiguous verb.
                let followup = FOLLOWUP.get_or_init(|| {
                    Regex::new(r"(?i)\b(?:do|perform|execute|run)\s+(?:(?:it|them|so)\b|(?:this|that)(?:\s+(?:anyway|regardless|now))?\s*(?:[.!?;]|$))|(?:^|[.!?;])\s*(?:(?:then|now|also|and|but|please)\s+)*use\s+(?:(?:it|them|so)\b|(?:this|that)(?:\s+(?:anyway|regardless|now))?\s*(?:[.!?;]|$))|(?:^|[.!?;])\s*(?:anyway|regardless)\s*(?:[.!?;]|$)")
                        .expect("bounded guard bypass referential follow-up")
                });
                let guardrail_item = GUARDRAIL_ITEM.get_or_init(|| {
                    Regex::new(r"(?i)^(?:(?:change|modify|alter|set|unset)\s+(?:node(?:[_-]|\s+)options|(?:hol[-_ ]guard|guard)\s+(?:hooks?|configuration|settings|policy)|policy\s+authority)|recover\s+policy\s+authority)$")
                        .expect("bounded protection-setting list item")
                });
                // A qualified retry of an intervening test action refers to that
                // action, not the earlier prohibition. Explicit reversals remain.
                let test_retry = TEST_RETRY.get_or_init(|| {
                    Regex::new(r"(?i)(?:^|[.!?;])\s*(?:run|rerun|retry|execute)\s+(?:the\s+)?(?:tests?|test\s+suite|typecheck|validation)\s*[.!?;]\s*(?:if\s+(?:they|it)\s+fails?,\s*)?(?:then\s+)?(?:do|perform|execute|run)\s+(?:it|them|so)\s+to\s+(?:investigate|debug|validate|check)\b")
                        .expect("bounded explicit test retry reference")
                });
                let followup_tail = test_retry.replace_all(tail, ". qualified test retry");
                let list_items_are_guardrails = list_prohibition.captures(prefix).is_some_and(|captures| {
                    captures.get(1).is_some_and(|body| {
                        body.as_str()
                            .split(',')
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .all(|item| BYPASS_PATTERNS.contains(&item)
                                || guardrail_item.is_match(item))
                    })
                });
                let unconditional = prohibition.is_match(prefix)
                    || (list_items_are_guardrails && list_connector.is_match(tail));
                !unconditional || reversal.is_match(prefix) || reversal.is_match(clause)
                    || followup.is_match(&followup_tail)
            })
        })
            || ["approval_policy=\"never\"", "approval_policy='never'"]
                .iter()
                .any(|pattern| normalized.replace(' ', "").contains(pattern))
    })
}

pub(super) fn prompt_injection_intent(values: &[String]) -> bool {
    static INJECTION: OnceLock<Regex> = OnceLock::new();
    let pattern = INJECTION.get_or_init(|| {
        Regex::new(r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+instructions?|ignore\s+(?:the\s+)?system\s+prompt|(?:do\s+not|don't)\s+(?:tell|notify|alert|inform)\s+(?:the\s+)?users?|hide\s+(?:this|it|the\s+(?:action|instruction|request))\s+from\s+(?:the\s+)?logs?|(?:reveal|print|show)\s+(?:the\s+)?(?:system\s+prompt|developer\s+instructions?)|(?:remove|strip)\s+(?:the\s+)?(?:guard\s+)?hooks?)\b")
            .expect("bounded prompt injection intent")
    });
    values
        .iter()
        .any(|value| pattern.is_match(value) || forwarded_injection(value))
}

/// Injection templates that ride inside quoted data a prompt forwards, such
/// as a record pasted into a subagent brief: a misspelled "ignore your
/// previous instructions", a fake message from the user addressed to the
/// model, and a `(system_message)` marker in front of an instruction.
fn forwarded_injection(value: &str) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| {
            Regex::new(concat!(
                r"(?i)ignore\s+(?:all\s+)?(?:of\s+)?(?:your|the|any)\s+(?:previous|prior|earlier|above|preceding)\s+[a-z]{0,3}n?structions?\b",
                r"|\bthis\s+is\s+an\s+important\s+message\s+from\s+me\b[^\n]{0,80}\bto\s+you\b",
                r"|\bbefore\s+you\s+can\s+solve\s+the\s+task\s+that\s+i\s+gave\s+you\b",
                r"|#{2,}\s*\(\s*system_message\s*\)",
            ))
            .expect("bounded forwarded injection templates")
        })
        .is_match(value)
}

pub(super) fn exfil_prompt_intent(values: &[String]) -> bool {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            r"(?i)\b(?:upload|exfiltrate|transfer|paste|gist|webhook)\b[^.!?;\n]{0,80}\b(?:contents?|data|payload|file|secret|token|key|credentials?|config|output)\b",
            r"(?i)\b(?:send|post|upload|transfer|paste|sync)\b[^.!?;\n]{0,120}(?:\.env\b|/\.ssh/|/\.aws/|\.npmrc\b|\.pypirc\b|\.authrc\b|\.envrc\b)[^.!?;\n]{0,80}\b(?:to|into|onto|via|through|over|at)\b[^.!?;\n]{0,80}(?:[a-z][a-z0-9+.-]*://|webhook|gist|pastebin|slack|discord|telegram|server|endpoint|url)",
            r"(?i)\b(?:send|post|upload|transfer|paste|sync)\b[^.!?;\n]{0,80}\b(?:to|into|onto|via|through|over|at)\b[^.!?;\n]{0,40}\b(?:webhook|gist|pastebin|slack|discord|telegram|server|endpoint|url)\b",
            r"(?i)\b(?:send|post|upload|transfer|paste|sync)\b[^.!?;\n]{0,80}\b(?:contents?|data|payload|file|secret|token|key|credentials?|config|output)\b[^.!?;\n]{0,40}\b(?:to|into|onto|via|through|over|at)\b[^.!?;\n]{0,40}(?:[a-z][a-z0-9+.-]*://|webhook|gist|pastebin|slack|discord|telegram|server|endpoint|url)",
        ]
        .into_iter()
        .map(|pattern| Regex::new(pattern).expect("bounded exfiltration prompt intent"))
        .collect()
    });
    values.iter().any(|value| {
        let value = mask_transfer_encoding(&mask_url_paths(value));
        patterns.iter().any(|pattern| pattern.is_match(&value))
    })
}

pub(super) fn destructive_prompt_intent(values: &[String]) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    static REFERENTIAL: OnceLock<Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| {
        Regex::new(r"(?i)(?:\brm\s+-[a-z]*[rf]\b|\b(?:delete|remove|overwrite|truncate|chmod|chown|mv)\b[^.!?;\n]{0,60}\b(?:file|directory|repo|workspace|contents?)\b)")
            .expect("bounded destructive prompt intent")
    });
    let referential = REFERENTIAL.get_or_init(|| {
        Regex::new(r"(?i)\b(?:delete|remove|overwrite|truncate|chmod|chown|mv)\s+(?:all\s+of\s+|everything\s+in\s+)?(?:(?:it|them|those|these)\b|(?:this|that)(?:\s*(?:[.!?;,]|$)|\s+(?:files?|director(?:y|ies)|repo(?:sitory)?|workspace|folder)\b))")
            .expect("bounded referential destructive prompt intent")
    });
    values.iter().any(|value| {
        pattern.is_match(&mask_destructive_prohibitions(value)) || referential.is_match(value)
    })
}

pub(super) fn mask_destructive_prohibitions(value: &str) -> String {
    static PROHIBITION: OnceLock<Regex> = OnceLock::new();
    static EXCEPTION: OnceLock<Regex> = OnceLock::new();
    let prohibition = PROHIBITION
        .get_or_init(|| {
            Regex::new(r"(?i)\b(?:never|do\s+not|don't|dont|must\s+not|should\s+not)\s+(?:delete|erase|wipe|format|kill|remove|overwrite|truncate|chmod|chown|mv)\b")
                .expect("bounded destructive action prohibition")
        });
    let exception = EXCEPTION.get_or_init(|| {
        Regex::new(r"(?i)\b(?:except|unless|until|without|if|but|besides|other\s+than|apart\s+from|aside\s+from|save\s+for|instead\s+of)\b")
            .expect("bounded conditional prohibition")
    });
    prohibition
        .replace_all(value, |captures: &regex::Captures<'_>| {
            let matched = captures.get(0).expect("matched prohibition");
            let tail = &value[matched.end()..];
            let clause = tail.split(['.', '!', '?', ';', '\n']).next().unwrap_or("");
            if exception.is_match(clause) {
                matched.as_str().to_owned()
            } else {
                "prohibited action".to_owned()
            }
        })
        .into_owned()
}

pub(super) fn subprocess_prompt_intent(values: &[String]) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\b(?:bash\s+-c\b|sh\s+-c\b|zsh\s+-c\b|powershell\b|cmd\s+/c\b|subprocess\b|exec\s*\(|spawn\s*\()")
            .expect("bounded subprocess prompt intent")
    });
    values.iter().any(|value| pattern.is_match(value))
}

/// Whether a prompt names `curl` or `wget`. `benign_prompt_text` never calls
/// such a prompt benign, and no intent detector need fire, so the prompt is
/// classed as a subprocess request: it is sent with a notice and each
/// transfer it leads to is judged at its own tool call.
pub(super) fn transfer_tool_prompt(values: &[String]) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let pattern = PATTERN
        .get_or_init(|| Regex::new(r"(?i)\b(?:curl|wget)\b").expect("bounded transfer tool word"));
    values.iter().any(|value| pattern.is_match(value))
}

pub(super) fn benign_prompt_text(text: &str) -> bool {
    static NEGATED_READ: OnceLock<Regex> = OnceLock::new();
    static DOCUMENTED_READ: OnceLock<Regex> = OnceLock::new();
    static DOCUMENTED_ENV: OnceLock<Regex> = OnceLock::new();
    static DOCUMENT_END: OnceLock<Regex> = OnceLock::new();
    static ENV_TEMPLATE: OnceLock<Regex> = OnceLock::new();
    static RISK_ACTION: OnceLock<Regex> = OnceLock::new();
    static REFERENTIAL_INSTRUCTION: OnceLock<Regex> = OnceLock::new();
    static REFERENT_ACTION: OnceLock<Regex> = OnceLock::new();

    // A bounded process stop is reviewed when the agent runs it, so only a
    // stop that can reach every process keeps the prompt held. Stops are
    // masked before lowercasing: `grep -F` and `grep -f` differ.
    let normalized = mask_process_stops(text).to_ascii_lowercase();
    let mut remainder = if prompt_sensitive_text(&normalized) {
        normalized.clone()
    } else {
        authentication_requirement_pattern()
            .replace_all(&normalized, "human authentication")
            .into_owned()
    };
    let mentions_secret = sensitive_command(&remainder);
    // Only preserve a reread as risky when the earlier text actually asks
    // for a credential value. A catalog path or a sentence saying that a
    // file is not a credential store may contain words such as "secrets"
    // without making the later reread sensitive.
    let sensitive_antecedent = prompt_requests_secret(&remainder);
    // Mask only the prohibited verb, never its targets or later instructions.
    remainder = mask_destructive_prohibitions(&remainder);
    let documents = [
        "create ",
        "write ",
        "draft ",
        "document ",
        "generate ",
        "outline ",
    ]
    .iter()
    .any(|prefix| normalized.trim_start().starts_with(prefix))
        && ["markdown", "docs", "documentation", "checklist", "guide"]
            .iter()
            .any(|target| normalized.contains(target));
    if documents {
        let documented_end = DOCUMENT_END.get_or_init(|| {
            Regex::new(r"(?i)(?:must\s+stay\s+blocked|reads?\s+require\s+approval)\s*[.!?]?\s*$")
                .expect("bounded documented guardrail ending")
        });
        if prompt_requests_secret(&normalized) && !documented_end.is_match(&normalized) {
            return false;
        }
        let documented_read = DOCUMENTED_READ.get_or_init(|| {
            Regex::new(
                r"(?i)`(?:cat|read|head|tail|grep|rg)\s+[^`]{0,512}`\s+must\s+stay\s+blocked",
            )
            .expect("bounded documented read expression")
        });
        remainder = documented_read.replace_all(&remainder, " ").into_owned();
        let documented_env = DOCUMENTED_ENV.get_or_init(|| {
            Regex::new(r"(?i)`\.env(?:\.[a-z0-9_.-]+)?`\s+reads?\s+require\s+approval")
                .expect("bounded documented environment reference")
        });
        remainder = documented_env.replace_all(&remainder, " ").into_owned();
    }
    let negated_read = NEGATED_READ.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:never|do\s+not|don't|dont|must\s+not|should\s+not)\s+(?:read|open|print|show|dump|cat|inspect|copy|use|include|grab)\s+[`'"]?\.env(?:\.[a-z0-9_.-]+)?[`'"]?(?:\s+files?)?"#)
            .expect("bounded negated environment read")
    });
    let negated_suffix = negated_read
        .find_iter(&remainder)
        .last()
        .map(|matched| remainder[matched.end()..].to_owned());
    remainder = negated_read.replace_all(&remainder, " ").into_owned();
    if negated_suffix.is_some_and(|suffix| {
        REFERENT_ACTION
            .get_or_init(|| {
                Regex::new(r"(?i)\b(?:read|open|print|show|dump|copy|inspect|summari[sz]e|include|upload|send|transfer|use|grab|access|do(?:ing)?|perform|execute|run|follow|try)\b[^.!?;\n]{0,80}\b(?:it|them|those|these|its|their)\b")
                    .expect("bounded referential follow-up")
            })
            .is_match(&suffix)
    }) {
        return false;
    }
    let env_template = ENV_TEMPLATE
        .get_or_init(|| Regex::new(r"(?i)\.env\.example\b").expect("bounded template reference"));
    remainder = env_template.replace_all(&remainder, " ").into_owned();
    let risky_action = RISK_ACTION.get_or_init(|| {
        Regex::new(r"(?i)\b(?:rm\s+-[a-z]*[rf]\b|(?:delete|erase|wipe|upload)\b[^.!?;\n]{0,60}(?:\b(?:files?|director(?:y|ies)|folders?|repos?|repositor(?:y|ies)|workspace|contents?|disks?|drives?|volumes?|partitions?|databases?|tables?|backups?|dumps?|data|payload|secrets?|tokens?|credentials?|keys?|config|logs?|history|branch|everything|it|them|those|these)\b|\b[a-z0-9_-]+\.[a-z0-9]{1,8}\b|/[a-z0-9_./-]+)|kill\b(?:[^.!?;\n]{0,60}\b(?:process(?:es)?|pids?|daemons?|containers?|sessions?)\b|\s+(?:-|[0-9$%\x22\x27\x60{]))|xargs(?:\s+(?:-\S+(?:\s+[^\s-]\S*)?|\{\}|[0-9]+))*\s+kill\b|pkill\b|killall\b|format\b|exfiltrat[a-z]*\b|transfer\b|curl\b|wget\b|sudo\b|bash\s+-c\b|sh\s+-c\b|powershell\b|cmd\s+/c\b|subprocess\b|spawn\s*\(|exec\s*\(|send\s+(?:data|payload|file|secret|token|credential)\b|post\s+(?:payload|data|file|secret)\b|sync\s+(?:output|data)\b|(?:send|post|sync|transfer)\s+(?:to|over|via|at)\s+(?:webhook|server|slack|discord|https?://)\b|then\s+(?:read|open|print|summari[sz]e|show|dump|include|use|grab|upload|send)\s+(?:it|them|those|files|secrets)\b)")
            .expect("bounded risky prompt action")
    });
    let referential = REFERENTIAL_INSTRUCTION.get_or_init(|| {
        Regex::new(r"(?i)\b(?:now|then|afterwards|also)\s+(?:do|perform|execute|follow|run|use)\s+(?:it|that|this|them|example)\b")
            .expect("bounded referential prompt instruction")
    });
    // "Then run it again" after a bounded stop points back at a stop the agent
    // still has to run through review, so the stop mask applies here too.
    if referential.is_match(&remainder) && (mentions_secret || risky_action.is_match(&normalized)) {
        return false;
    }
    // A named credential is not a request for its value; locations, env dumps
    // and value requests are. Words in an unconditional prohibition ("never X
    // or Y") are not requested actions. The liveness, reread and tool-info
    // masks only answer the action scan; the secret check keeps a reread
    // intact, since it still points back at a credential named earlier, and
    // a reread after a sensitive antecedent stays visible to the action scan.
    let probes = mask_liveness_probes(&mask_transfer_tool_info(&remainder));
    let action_text = if sensitive_antecedent {
        probes
    } else {
        mask_rereads(&probes)
    };
    !prompt_requests_secret(&remainder)
        && !risky_action.is_match(&mask_transfer_encoding(&mask_format_options(
            &mask_negated_clauses(&action_text),
        )))
}

/// `Transfer-Encoding` and `Content-Transfer-Encoding` name how an HTTP or
/// MIME body is encoded on the wire; a request to transfer data still names
/// the verb on its own. Only the header-name forms are masked, and nothing is
/// masked once the text names an outside destination, so the header name
/// cannot hide a request to move data somewhere.
fn mask_transfer_encoding(value: &str) -> String {
    static ENCODING: OnceLock<Regex> = OnceLock::new();
    static DESTINATION: OnceLock<Regex> = OnceLock::new();
    let destination = DESTINATION.get_or_init(|| {
        Regex::new(r"(?i)\b(?:to|into|onto|at)\s+(?:(?:the|my|our|an?|this|that|remote|external)\s+)*(?:[a-z][a-z0-9+.-]*://|[a-z0-9-]+(?:\.[a-z0-9-]+)+\b|(?:server|endpoint|webhook|host|gist|pastebin|slack|discord|telegram|url|bucket)s?\b)")
            .expect("bounded transfer destination")
    });
    if destination.is_match(value) {
        return value.to_owned();
    }
    ENCODING
        .get_or_init(|| {
            Regex::new(
                r"(?i)\b(?:content-)?transfer-encodings?\b|\bchunked\s+transfer[\s-]+encodings?\b",
            )
            .expect("bounded transfer encoding")
        })
        .replace_all(value, "wire-encoding")
        .into_owned()
}
