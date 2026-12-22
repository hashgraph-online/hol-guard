//! The verdict for a command whose settings a reviewed projection removed.
//!
//! Any program may read any name, so a setting that is not inert keeps the
//! command from settling below review on the host. A contained profile is
//! different: its launcher runs the bare program under the restricted
//! environment allowlist, which drops every name it does not forward. A
//! setting that only carries data (`REPORT_DIR=/tmp/report vitest run`) never
//! reaches such a run, so the profile chosen for the command without it is
//! the profile for what runs. Search-path settings load code, temporary
//! directory settings are set by the profile itself, and a value with an
//! expansion (`$TMPDIR/x`) is only proved by the workspace sandbox, which
//! re-checks the raw text; none of them is data here.
use super::ReviewedProjection;
use guard_contracts::PreToolResultV1;

/// Profiles whose launchers filter the environment through the restricted
/// allowlist (`restricted_pytest::environment::filter`).
///
/// The workspace profile is on this list for a different reason, and it is
/// worth stating plainly: its sink plans and runs the command's own text, so
/// an inline assignment is applied by the shell inside containment and the
/// allowlist never sees it. What makes it safe is the `data_only` test every
/// entry here is gated on. A setting only counts as data once it is not a
/// search path, not an endpoint or credential name, not `NODE_PATH` or a
/// temporary-directory name, not a forwarded setting, and holds no expansion,
/// separator or redirection, so what still reaches the contained run cannot
/// change which program runs or where it connects -- and the sandbox's write
/// and exec roots bound where it can point. Which of these profiles a host
/// picks for one command varies -- the same sibling build settles as
/// `node-build-output-v1` on one host and `workspace-contained-v1` on another
/// -- and leaving the workspace profile off turned that into a review for the
/// prefixed spelling alone.
const FILTERED_PROFILES: [&str; 11] = [
    "native_bun_eval_readonly_containment_required",
    "native_git_readonly_containment_required",
    "native_node_build_output_containment_required",
    "native_node_eval_readonly_containment_required",
    "native_node_test_readonly_containment_required",
    "native_node_tool_readonly_containment_required",
    "native_package_test_readonly_containment_required",
    "native_pytest_readonly_containment_required",
    "native_python_eval_readonly_containment_required",
    "native_vitest_readonly_containment_required",
    "native_workspace_containment_required",
];

const MAX_DATA_CHARS: usize = 512;

/// The settings a reviewed projection removed that are not inert.
pub(super) struct Reviewed {
    /// The first one, a shape-checked variable name.
    pub(super) first: Option<String>,
    /// Whether every one is plain data the read-only profiles drop.
    pub(super) data_only: bool,
    /// How many have been recorded, so the projection can tell which simple
    /// command carried one.
    pub(super) recorded: usize,
    /// The program word of each simple command that carried one. A shell
    /// applies a prefix to its own simple command only, so these are the
    /// only programs a removed setting can reach.
    pub(super) programs: Vec<String>,
}

impl Default for Reviewed {
    fn default() -> Self {
        Self {
            first: None,
            data_only: true,
            recorded: 0,
            programs: Vec::new(),
        }
    }
}

/// Record a reviewable setting; `search_path` is set for a setting that
/// picks where a toolchain finds its modules.
impl Reviewed {
    /// Notes the program the settings just recorded reach, given the words
    /// of their simple command. A wrapper or shell hands them to a program
    /// the parser names instead (`timeout 30 tool`, `sh -c 'tool'`), so it
    /// is noted as an empty name, which keeps the caller on its cautious path.
    pub(super) fn reached<'a>(&mut self, words: impl Iterator<Item = &'a str>) {
        let raw: Vec<&str> = words.collect();
        let words: Vec<String> = raw
            .iter()
            .map(|word| word.replace(['\'', '"', '\\'], ""))
            .collect();
        let wrapped = crate::parser_wrappers::models_another_program(&words);
        // The word as written: a backslash may be a Windows path separator or
        // a shell escape, and the rule match reads it both ways.
        let program = match raw.first() {
            Some(first) if !wrapped => (*first).to_owned(),
            _ => String::new(),
        };
        self.programs.push(program);
    }
}

/// The names a program word can carry once the shell has read it, lowercased
/// for comparison with matcher evidence. A backslash is a Windows separator in
/// `'C:\\tools\\git.exe'` and an escape in `g\\it`, so the word is read both
/// ways: split at every separator before unescaping, and unescaped before
/// splitting at `/`. A rule matched on either name still holds.
pub(crate) fn program_names(word: &str) -> [String; 2] {
    let keep = |text: &str, drop: &[char]| -> String {
        text.chars().filter(|c| !drop.contains(c)).collect()
    };
    let quoteless = keep(word, &['\'', '"']);
    let split = quoteless.rsplit(['/', '\\']).next().unwrap_or_default();
    let unescaped = keep(&quoteless, &['\\']);
    let joined = unescaped.rsplit('/').next().unwrap_or_default();
    [split.to_ascii_lowercase(), joined.to_ascii_lowercase()]
}

pub(super) fn record(reviewed: &mut Reviewed, name: &str, value: &str, search_path: bool) {
    reviewed.first.get_or_insert_with(|| name.to_owned());
    reviewed.recorded += 1;
    reviewed.data_only &= !search_path && plain_data(name, value);
}

fn plain_data(name: &str, value: &str) -> bool {
    // A build or test setting whose value passed the closed screen carries no
    // path, no program and no credential, so the profile keeps the same
    // meaning whether its launcher forwards the setting or drops it: the run
    // reports differently, repeats or refuses a lint. The option leader in
    // `-Dwarnings` would otherwise fail the shape test below.
    if super::settings::inert_tool_setting(name, value) {
        return true;
    }
    // A name the endpoint screen owns decides whose server answers, and the
    // value test below cannot tell `PORT=3000` from `PORT=99999` or
    // `PORT=db.example.test:5432`. `inert_tool_setting` above already answered
    // for the port numbers a run may carry, so what reaches here is a value
    // that family does not accept and the contained launcher must not drop.
    !crate::command_compatibility::environment::endpoint_steering_environment_name(name)
        && !matches!(
            name.to_ascii_uppercase().as_str(),
            "NODE_PATH" | "TMPDIR" | "TMP" | "TEMP"
        )
        && !crate::command_compatibility::credential_routing_environment_name(name)
        && !forwarded(name)
        && value.len() <= MAX_DATA_CHARS
        && !value.starts_with('-')
        && value.chars().all(data_character)
}

/// A character a value may hold and still be data the read-only launchers
/// drop. The pathname and brace characters are in the set for the same
/// reason `plain_project_value` holds them: a shell
/// applies neither field splitting nor pathname expansion to an assignment's
/// value, so `DEBUG=app:*` is the five characters `app:*` and nothing else,
/// and the word reached here only after `literal_assignment_word`
/// refused `$`, a backtick, an escape, a parenthesis, `~`, `!` and a
/// redirection. A command separator, a redirection or an expansion in the
/// value still falls outside the set, so such a setting keeps its review.
fn data_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "/._+@:,%-*?[]{}".contains(character)
}

#[cfg(unix)]
fn forwarded(name: &str) -> bool {
    crate::forwarded_settings::forwarded_setting(name)
}

/// The Windows read-only sink keeps a short closed list of the caller's
/// settings and drops every other name, so a setting counts as forwarded only
/// when the sink would hand it to the run. Windows names ignore case.
#[cfg(not(unix))]
fn forwarded(name: &str) -> bool {
    crate::contained_argv::WINDOWS_SINK_ENVIRONMENT
        .iter()
        .any(|kept| kept.eq_ignore_ascii_case(name))
}

/// Joins the verdict of a [`ReviewedProjection`] with the unprojected
/// command's own intrinsic verdict, never below review unless a read-only
/// profile drops every removed setting itself.
pub(in crate::pretool::generic) fn join_reviewed(
    mut projected: PreToolResultV1,
    raw: PreToolResultV1,
    reviewed: &ReviewedProjection,
) -> PreToolResultV1 {
    projected.action.sensitive_target |= raw.action.sensitive_target;
    projected.action.bounded &= raw.action.bounded;
    if raw.reason_code != "native_command_review_required"
        && raw.reason_code != "native_command_extension_evaluation_failed"
        && rank(&raw.minimum_action) > rank(&projected.minimum_action)
    {
        projected.minimum_action = raw.minimum_action;
        projected.policy_action = raw.policy_action;
        projected.decision = raw.decision;
        projected.reason_code = raw.reason_code;
        projected.reason = raw.reason;
    }
    let dropped = reviewed.data_only
        && !projected.action.sensitive_target
        && FILTERED_PROFILES.contains(&projected.reason_code.as_str());
    // Protected execution would otherwise run the command without its settings.
    if rank(&projected.minimum_action) < rank("review")
        || (projected.minimum_action == "sandbox-required" && !dropped)
    {
        projected.minimum_action = "review".into();
        projected.policy_action = "review".into();
        projected.decision = "deny".into();
        projected.reason_code = "native_command_review_required".into();
        projected.reason = format!(
            "HOL Guard requires review because the {} setting can change how this command runs.",
            reviewed.setting
        );
    }
    projected.explicitly_benign = false;
    projected
}

fn rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "review" => 2,
        "require-reapproval" => 3,
        "sandbox-required" => 4,
        _ => 5,
    }
}

#[cfg(test)]
#[path = "env_prefix_reviewed_tests.rs"]
mod tests;
