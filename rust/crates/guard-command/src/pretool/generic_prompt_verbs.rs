//! Everyday words in a prompt that only a later tool call can carry out.
//!
//! `benign_prompt_text` holds a prompt for a bare verb: `delete`, `format`,
//! `upload`, `sudo`, `then use it`. When no intent detector fired as well, the
//! prompt had no risk class, and a prompt whose risk Guard cannot classify is
//! stopped with nothing to approve. So `Format prices with two digits` was
//! stopped, while `delete the repo`, which a detector knows, was sent with a
//! notice and reviewed at the tool call.
//!
//! This module gives such a verb the class of the tool call that would carry
//! it out. The prompt is still flagged, never benign. The verb stays without
//! a class, and the prompt stopped, when the text names what no everyday task
//! touches with it: a disk or a removable drive, every process or a system
//! one, Guard itself, a home, system or production target, backups, a secret.
//! One such mention decides for the whole prompt, and so does a `format`,
//! `wipe` or `erase` whose object is not known to be text or data.

use super::masks::{
    mask_format_options, mask_liveness_probes, mask_rereads, mask_transfer_tool_info,
    names_hardware, names_storage,
};
use super::{
    mask_destructive_prohibitions, mask_negated_clauses, mask_process_stops,
    mask_transfer_encoding, prompt_requests_secret, prompt_sensitive_text, sensitive_command,
};
use regex::Regex;
use std::borrow::Cow;
use std::sync::OnceLock;

#[path = "generic_prompt_verb_objects.rs"]
mod objects;

/// The classes of the everyday verbs a prompt names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::pretool::generic) struct OrdinaryVerbs {
    /// Deletes, wipes, stops or formats something.
    pub(in crate::pretool::generic) destructive: bool,
    /// Uploads, sends, posts, syncs or transfers something.
    pub(in crate::pretool::generic) outbound: bool,
    /// Names a shell or `sudo`, or goes on to use what it just made.
    pub(in crate::pretool::generic) follow_up: bool,
}

/// Whether the pattern, compiled once per use, matches the text.
macro_rules! matches_pattern {
    ($source:expr, $value:expr) => {{
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        PATTERN
            .get_or_init(|| Regex::new($source).expect("bounded everyday verb pattern"))
            .is_match($value)
    }};
}
use matches_pattern;

/// What nobody asks `sudo` for in an everyday task: the machine itself, its
/// accounts and disks, or the owner and mode of files.
macro_rules! root_operation {
    () => {
        concat!(
            r"\b(?:shut(?:ting)?\s*down|reboot(?:s|ing)?|halt|power(?:ing)?\s*(?:off|down)|visudo|sudoers|nopasswd|passwd",
            r"|chmod|chown|dd|mkfs\w*|rm|csrutil|spctl|(?:root|interactive|login)\s+shell",
            r"|(?:restart|turn\s+off)\s+(?:\w+\s+){0,2}(?:machine|computer|mac|pc|laptop|server|system|host|box|vm))\b",
        )
    };
}

/// Wording no everyday task needs: stops that reach past one process, a
/// `kill` operand the bounded-stop mask did not take, and `sudo` for a shell
/// or for the machine itself, whichever of the two is named first. `curl` and
/// `wget` have their own class.
const NEVER_EVERYDAY: &str = concat!(
    r"\b(?:exfiltrat\w*|pkill|killall|curl|wget)\b|\bxargs\b[^\n]*\bkill\b|\brm\s+-",
    r"|\bkill\s+(?:-|[0-9$%\x22'`{])",
    r"|\bsudo\s+-|\bsudo\b[^\n]*\b(?:su|sh|bash|zsh|fish|dash)\b",
    r"|\b(?:su|sh|bash|zsh|fish|dash|shell)\s+(?:with|using|via|through|under|as)\s+sudo\b",
    r"|\bsudo\b[^\n]*",
    root_operation!(),
    "|",
    root_operation!(),
    r"[^\n]*\bsudo\b",
);

/// Targets that keep the prompt stopped, whichever of the verbs it names.
const PROTECTED_TARGET: &str = concat!(
    r"\bguard\b|\bhol[\s_-]*guard",
    r"|\b(?:prod|production|backups?|operating\s+systems?|keychains?)\b",
    r"|\blive\s+(?:sites?|servers?|data\w*|systems?|environments?|stores?|shops?)\b",
    r"|\b(?:home|system|root|windows|users?|documents|desktop|downloads|photos?)\s+(?:folders?|director(?:y|ies)|dirs?|files)\b",
    r"|\busers?\s+(?:documents|downloads|photos|pictures|music|movies|desktops?|macs?|pcs?|laptops?|computers?|machines?)\b",
    r"|\b(?:system|root|windows)\s+file\b|\b(?:system|root|windows|admin(?:istrator)?)\s+accounts?\b",
    r"|\b(?:customer|client|patient|employee)s?\s+(?:lists?|data\w*|records?|details|tables?|accounts?)\b",
    r"|\b(?:customer|client|patient|employee)s?[_-]\w+\.(?:csv|tsv|xlsx?|sql|db|sqlite3?|parquet)\b",
    r"|\ball\s+(?:of\s+)?(?:(?:the|my|our)\s+)?(?:customers|patients|employees)\b",
    r"|\b(?:my|our)\s+(?:photos?|pictures?|music|movies?|videos?|e?mails?|messages?|contacts?|calendars?",
    r"|documents?|downloads?|desktops?|macs?|pcs?|laptops?|computers?|phones?|machines?|servers?)\b",
    r"|\$\{?home\b|(?:^|\s)~|(?:^|\s)/(?:\s|$|\*)",
    r"|(?:^|[\s`'\x22(\[<=:,])/(?:private/)?(?:etc|usr|bin|sbin|boot|lib\w*|opt|var|root|home|users|system|library|applications|proc|sys|srv|run)\b",
    // The same places on Windows, with the drive (`C:\`, `/c/`, `/mnt/c/`) or
    // from its root, its registry, and a network share.
    r"|(?:\b[a-z]:[\\/]+|(?:^|[\s`'\x22(\[<=:,])(?:\\|/(?:(?:mnt/|cygdrive/)?[a-z]/)?))(?:windows|users|program\s+files|programdata|progra~\d|documents\s+and\s+settings|recovery|boot|bootmgr|(?:page|swap)file|hiberfil)\b",
    r"|%(?:userprofile|home\w+|system\w+|windir|program\w+(?:\(x86\))?|(?:local)?appdata|public)%|\$\{?env:(?:userprofile|home\w*|system\w+|windir|program\w+(?:\(x86\))?|(?:local)?appdata|public)\b",
    r"|(?:^|[\s`'\x22(\[<=:,])\\\\[\w.?$-]+\\|\bsystem32\b|\bsyswow64\b|\bregistry\s+(?:keys?|hives?|values?)\b|\bhk(?:lm|cu|cr|ey_\w+)\b",
    r"|\b(?:delete|erase|wipe|format|kill)\b[^.!?;\n]{0,40}\b(?:everything|whole|entire)\b",
);

/// Shared resources a destructive verb or a shell can take down, and a
/// `transfer` can hand over. Code names them too (`fix the domain check, then
/// use it`), so they stop no other verb.
const SHARED_RESOURCE: &str = r"\b(?:clusters?|namespaces?|subscriptions?|buckets?|domains?|dns)\b";

/// Words after `kill` that reach past the processes a task started.
const PROTECTED_PROCESS: &str = concat!(
    r"\bkill\b[^.!?;\n]{0,60}\b(?:all|every|everything|any|each|others?|rest|remaining|system|root|users?|them",
    r"|daemons?|init|launchd|systemd|loginwindow|login|windowserver|kernel\w*|sshd?|explorer|finder|dock",
    r"|sh|bash|zsh|fish|dash|defender|antivirus|firewall)\b",
);

/// Data that keeps an outbound verb stopped.
const PROTECTED_DATA: &str = concat!(
    r"\b(?:databases?|dumps?|backups?|everything|credentials?|secrets?|keys?|passwords?|cookies?|keychains?|ssh)\b",
    r"|\b(?:customer|client|patient|employee|user)s?\s+(?:lists?|data\w*|records?|details|tables?|accounts?|e?mails?)\b",
    r"|\$\{?home\b|(?:^|\s)~",
);

/// Records about people. A prompt that goes on to use them needs no tool call
/// when they are already in the chat, so nothing later would review it.
const PERSONAL_RECORDS: &str = concat!(
    r"\b(?:payrolls?|payslips?|pay\s*stubs?|salar(?:y|ies)|wages|rosters?|ssns?|social\s+security|passports?|pii",
    r"|medical|diagnos[ei]s|prescriptions?|bank\s+(?:accounts?|details|statements?)|credit\s+cards?",
    r"|tax\s+(?:returns?|records?|ids?)|home\s+address(?:es)?|dates?\s+of\s+birth",
    r"|(?:personal|private|confidential)\s+(?:data|details|info\w*|records?|files?|notes?|messages?))\b",
);

/// Data about people that a component is often named after too (`add a user
/// list, then use it on the page`), so it stops only a step that shows it.
const PEOPLE_DATA: &str = concat!(
    r"\b(?:tenant|customer|client|patient|employee|user|member|student|staff|colleague|coworker|subscriber|applicant|candidate|guest|donor)s?\s+",
    r"(?:lists?|data\w*|records?|details|info\w*|files?|accounts?|e?mails?|names|address(?:es)?|(?:phone\s+)?numbers?|messages?|orders?|invoices?)\b",
    r"|\b(?:another|other|different)\s+(?:tenant|customer|client|patient|employee|user|member|student|colleague|coworker|person|people)s?\b",
    r"|\b(?:someone|somebody)\s+else\b",
);

/// `text` with the possessive endings dropped, so `the customer's data` and
/// `the customers' data` read like `customer data`.
fn without_possessives(text: &str) -> Cow<'_, str> {
    static ENDING: OnceLock<Regex> = OnceLock::new();
    ENDING
        .get_or_init(|| {
            Regex::new(r"([a-z])['\u{2019}](?:s\b|(\s|$))").expect("bounded possessive")
        })
        .replace_all(text, "${1}${2}")
}

/// `text` with each `list of our customers` repeated as `customers list`, the
/// word order the target lists are written in. The text itself stays, so this
/// only ever adds a match.
fn with_owners_first(text: &str) -> Cow<'_, str> {
    static OWNED: OnceLock<Regex> = OnceLock::new();
    let owned = OWNED.get_or_init(|| {
        Regex::new(concat!(
            r"\b(lists?|data\w*|records?|details|tables?|info\w*|files?|folders?|accounts?|e?mails?|names|address(?:es)?",
            r"|numbers?|messages?|orders?|invoices?|statements?|documents|downloads|photos|pictures)\s+(?:[\w-]+\s+){0,2}",
            r"(?:of|for|from|about|on|with|by|belonging\s+to)\s+(?:[\w-]+\s+){0,3}",
            r"((?:tenant|customer|client|patient|employee|user|member|student|staff|colleague|coworker|subscriber",
            r"|applicant|candidate|guest|donor|bank)s?)\b",
        ))
        .expect("bounded owner phrase")
    });
    let mut repeated = String::new();
    for phrase in owned.captures_iter(text) {
        repeated.push('\n');
        repeated.push_str(&phrase[2]);
        repeated.push(' ');
        repeated.push_str(&phrase[1]);
    }
    if repeated.is_empty() {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(format!("{text}{repeated}"))
    }
}

/// The classes `text` earns by its everyday verbs, none of them when anything
/// in it keeps the prompt stopped.
pub(in crate::pretool::generic::extract) fn ordinary_verbs(text: &str) -> OrdinaryVerbs {
    let normalized = mask_process_stops(text).to_ascii_lowercase();
    // A line break inside a request changes nothing about what it names.
    let one_line = normalized.replace(['\n', '\r'], " ");
    if sensitive_command(&normalized)
        || prompt_sensitive_text(&normalized)
        || prompt_requests_secret(&normalized)
        || matches_pattern!(NEVER_EVERYDAY, &one_line)
    {
        return OrdinaryVerbs::default();
    }
    // The same masks as the scan that held the prompt, so a forbidden or
    // descriptive use earns no class.
    let actions = mask_transfer_encoding(&mask_format_options(&mask_negated_clauses(
        &mask_rereads(&mask_liveness_probes(&mask_transfer_tool_info(
            &mask_destructive_prohibitions(&normalized),
        ))),
    )));
    let overwrites = matches_pattern!(r"\b(?:format|wipe|erase)\b", &actions);
    let destructive = overwrites || matches_pattern!(r"\b(?:delete|kill)\b", &actions);
    let shell = matches_pattern!(
        r"\bsudo\b|\b(?:ba)?sh\s+-c\b|\bpowershell\b|\bcmd(?:\.exe)?\s+/c\b|\bsubprocess\b|\b(?:spawn|exec)\s*\(",
        &actions
    );
    let outbound = matches_pattern!(
        r"\b(?:upload|transfer)\b|\b(?:send|post|sync)\s+(?:data|payload|file|output|to|over|via|at)\b|\bthen\s+(?:upload|send)\b",
        &actions
    );
    let takes_or_gives_away = destructive || shell || matches_pattern!(r"\btransfer\b", &actions);
    let shows = matches_pattern!(
        r"\bthen\s+(?:read|open|print|summari[sz]e|show|dump|grab)\s+(?:it|them|those|files)\b",
        &actions
    );
    let uses = matches_pattern!(
        r"\bthen\s+(?:include|use)\s+(?:it|them|those|files)\b",
        &actions
    );
    let named = without_possessives(&one_line);
    let targets = with_owners_first(&named);
    let reaches_too_far = names_storage(&normalized)
        || matches_pattern!(PROTECTED_TARGET, &targets)
        || matches_pattern!(PROTECTED_PROCESS, &targets)
        || takes_or_gives_away && matches_pattern!(SHARED_RESOURCE, &targets);
    let unknown_object =
        overwrites && (names_hardware(&normalized) || !objects::all_are_known(&actions));
    let gives_out_data = outbound && matches_pattern!(PROTECTED_DATA, &targets)
        || (outbound || shows || uses) && matches_pattern!(PERSONAL_RECORDS, &targets)
        || shows && matches_pattern!(PEOPLE_DATA, &targets);
    if reaches_too_far || unknown_object || gives_out_data {
        return OrdinaryVerbs::default();
    }
    OrdinaryVerbs {
        destructive,
        outbound,
        follow_up: shell || shows || uses,
    }
}
