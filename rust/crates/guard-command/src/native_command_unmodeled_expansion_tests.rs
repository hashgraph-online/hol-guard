//! An unquoted `${NAME}` names its programs the way `$NAME` does.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

/// `$NAME` and `"${NAME}"` model exactly and reach their owner's floor. The
/// unquoted braced spelling of the same value reached an evaluation failure
/// instead, so one way of writing a path blocked an ordinary build outright
/// while the other two let it through.
#[test]
fn an_unquoted_braced_expansion_reaches_its_owners_floor() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo ${HOME}",
        "ls ${HOME}/projects",
        "cd ${HOME}/app && npm run build",
        "npm run build --prefix ${PWD}/web",
        "python3 -m pytest tests -k ${CASE}",
        "git clone ${REPO}",
        "docker run --rm ${IMAGE}",
        // A default or an alternate value is still a value, not a command.
        "git log --oneline -5 ${BRANCH:-main}",
        "cargo build ${PROFILE:+--release}",
        // The length and the suffix forms expand to text as well.
        "echo ${#PATH}",
        "tar -czf out.tgz ${DIR%/}",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

/// Splitting an expansion makes operands, never operators, so a `${...}` can
/// hide a program only by standing where the program stands, by holding a
/// substitution that runs one, or by using one of the brace forms the shell
/// evaluates rather than substitutes. All of them keep the evaluation
/// failure.
#[test]
fn an_expansion_that_could_name_the_program_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "${CMD} --force",
        "${HOME}/bin/deploy --now",
        "FOO=1 ${CMD}",
        "npm run build; ${CMD}",
        // Bash runs the commands inside `${ ...; }` and `${| ...; }`.
        "${ gh pr merge 17 --squash; }",
        "${| gh pr merge 17 --squash; }",
        // A backtick substitution inside the expansion still runs its own
        // program, unread.
        "echo ${X:-`gh pr merge 17`}",
        // `@P` expands the value as a prompt string, which substitutes
        // commands, and `printf -v` loads that value without an assignment
        // the text shows.
        "printf -v X '$(gh pr merge 17)'; echo ${X@P}",
        "echo ${X@P}",
        "echo ${X@A}",
        // An offset, a subscript and an indirection evaluate arithmetic,
        // which substitutes commands as well.
        "echo ${HOME:I}",
        "echo ${HOME:1:2}",
        "echo ${ARRAY[I]}",
        "echo ${ARRAY[@]:I}",
        "echo ${!NAME}",
        // An assignment inside the expansion changes shell state, and a
        // `PATH` it sets decides which program a later word finds.
        "echo ${PATH:=/tmp/tools}; ls",
        "echo ${PATH=/tmp/tools}; ls",
        // The replacement word is expanded where it stands.
        "echo ${NAME/a/$(gh pr merge 17)}",
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

/// The expansion changes nothing about the proofs the other uncertainty
/// reasons carry: a redirect to a path the text does not spell, or an
/// interpreter fed the expansion, stays unreadable.
#[test]
fn an_expansion_beside_an_unproven_redirect_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "gh pr list > ${OUT}",
        "sh -c ${SCRIPT}",
        "bash ${SCRIPT}",
        "eval ${CMD}",
        "xargs ${CMD} < list.txt",
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

/// An expansion glued to the characters beside it spells a word the text does
/// not hold: `${X}er` runs docker when `X` is `dock`, and no floor can read a
/// program nothing names. Reading the brace must not become a way to write a
/// program name the text never spells.
#[test]
fn an_expansion_glued_into_a_word_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "for X in dock; do find . -exec ${X}er ps {} +; done",
        "${X}er ps",
        "dock${X} ps",
        "${A}${B} ps",
        "npm run ${TASK}-build",
        // A quote or a backslash joins the word just as a letter does.
        "find . -exec \"dock\"${X} ps {} +",
        "find . -exec ${X}\"er\" ps {} +",
        "find . -exec \"${X}\"er ps {} +",
        "'dock'${X} ps",
        "${X}\\er ps",
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

/// A list item that binds a name to another parameter, such as the exit
/// status a script checks next, runs no program. It used to fail the
/// evaluation outright, so `git show-ref --quiet refs/heads/x; s=$?` blocked
/// with no approval left to give it.
#[test]
fn a_binding_to_a_plain_parameter_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "s=$?",
        "rc=\"$?\"",
        "count=$#",
        "first=$1",
        "dir=$ROOT",
        "dir=$PWD",
        "back=$OLDPWD",
        "P=$PWD\nls -la",
        "git show-ref --verify --quiet refs/heads/x; s=$?; echo $s",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        // `git` in the list asks for its own reapproval, which stands above
        // the review the binding reaches.
        let expected = if command.starts_with("git ") {
            "require-reapproval"
        } else {
            "review"
        };
        assert_eq!(action, expected, "{command}: {code}");
    }
}

/// The forms that run code or set another name while expanding keep the
/// failure, or at least never pass as a plain binding.
#[test]
fn a_binding_that_evaluates_its_value_is_not_a_plain_binding() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "x=$(gh pr merge 17 --squash)",
        "x=`gh pr merge 17 --squash`",
        "x=$((I))",
        "x=${ARRAY[I]}",
        "x=${!NAME}",
        "x=${PATH:=/tmp/tools}; ls",
        "x=${X@P}",
        "x=$GIT_DIR; ls",
    ] {
        let (action, _code) = decision(&controls, command);
        assert_ne!(action, "allow", "{command}");
    }
}

/// The decision for `command` with a real home and working directory, so a
/// launch's program source can be read.
fn decision_in(
    controls: &super::CompiledNativeCommandControls,
    home: &std::path::Path,
    command: &str,
) -> (String, String) {
    decision_with_names(controls, home, command, &[])
}

/// [`decision_in`] for an agent whose stamped environment also names
/// `exported`, such as a loader search path or an npm setting.
fn decision_with_names(
    controls: &super::CompiledNativeCommandControls,
    home: &std::path::Path,
    command: &str,
    exported: &[&str],
) -> (String, String) {
    decision_at(controls, home, &home.join("project"), command, exported)
}

/// [`decision_with_names`] from a working directory of the caller's choosing.
pub(super) fn decision_at(
    controls: &super::CompiledNativeCommandControls,
    home: &std::path::Path,
    cwd: &std::path::Path,
    command: &str,
    exported: &[&str],
) -> (String, String) {
    // The agent's stamped environment stands in for the test process's own,
    // which carries loader variables (cargo sets `LD_LIBRARY_PATH` on Linux)
    // that rightly keep `node --check` from counting as an inert launch.
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: exported.iter().map(|name| (*name).to_owned()).collect(),
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        ..Default::default()
    };
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(controls),
        None,
        crate::pretool::PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..Default::default()
        },
        Some(&environment),
    );
    (result.minimum_action, result.reason_code)
}

fn project_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join("project/src")).unwrap();
    std::fs::write(home.path().join("project/src/main.js"), "console.log(1);\n").unwrap();
    home
}

/// Ordinary agent commands that reached an evaluation failure, which blocks
/// with no approval left to give: a commit whose author falls back to a
/// substitution behind `${NAME:-$(...)}` and whose message is a quoted
/// heredoc fed to `git commit -F -`, a checksum check over a process
/// substitution followed by a commit whose trailer quotes an `<address>`,
/// a syntax check chained before a heredoc commit, and a loop over a
/// substituted directory that runs an inline Node program holding a template
/// literal. Each now reaches review.
#[test]
fn ordinary_commit_check_and_inventory_shapes_reach_review() {
    let controls = controls(github("enabled", None), false);
    let home = project_home();
    for command in [
        "git add -A && git -c user.name=\"${GIT_AUTHOR_NAME:-$(git config --global user.name || echo app-dev)}\" -c user.email=\"${GIT_AUTHOR_EMAIL:-$(git config --global user.email || echo dev@localhost)}\" commit -q -F - <<'EOF'\nAdd converter\n\nPrints `convert 100 C F` as 212.\n\nCo-Authored-By: Example <dev@example.invalid>\nEOF\ngit log --oneline",
        "shasum -a 256 -c <(printf '%s  %s\\n' 0123abcd dist/app.js) ; git add docs/release.md && git commit -q -m \"Add checksums\n\nCo-Authored-By: Example <dev@example.invalid>\" && git log --oneline -1",
        "git -c user.name=\"${GIT_AUTHOR_NAME:-$(git config --global user.name || echo app-dev)}\" commit -q -F - <<'EOF'\nUpdate [docs]: export the report helper\n\nlet the cache expire, declare no globals, and list ${HOME} and ((n)) as examples.\nEOF",
        "node --check src/main.js && echo SYNTAX_OK && git add -A && git -c user.name=\"${GIT_AUTHOR_NAME:-App Developer}\" commit -q -F - <<'EOF'\nAdd game\n\nCo-Authored-By: Example <dev@example.invalid>\nEOF\ngit log --stat --oneline | head -20",
        "newest=$(find \"$HOME/.tools/versions\" -mindepth 1 -maxdepth 1 -type d -print | sort -V | tail -1); printf 'newest=%s\\n' \"$newest\"; for p in \"$newest\"/lib/node_modules/*/package.json; do [ -f \"$p\" ] && printf '%s: ' \"$p\" && node -e 'const p=require(process.argv[1]); console.log(`${p.name}@${p.version}`)' \"$p\"; done",
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

/// The readings above stay narrow: a substitution in a command position, a
/// subscript that runs one, an unquoted heredoc that expands one, a heredoc
/// fed to a shell, a backtick the shell still runs, a `node --check` that
/// preloads a module, and a destructive command beside any of them never
/// reach allow.
#[test]
fn commit_check_and_inventory_readings_stay_narrow() {
    let controls = controls(github("enabled", None), false);
    let home = project_home();
    for command in [
        "${X:-$(echo rm)} -rf ~/notes",
        "echo ${X[$(id)]:-y}",
        "git -c user.name=\"$(git config user.name)\" commit -q -F - <<EOF\n$(id)\nEOF",
        "git -c user.name=\"$(git config user.name)\" commit -q -F - | sh <<'EOF'\nrm -rf ~/notes\nEOF",
        "x=\"$(git config user.name)\" sh <<'EOF'\nrm -rf ~/notes\nEOF",
        "git -c user.name=\"$(git config user.name)\" commit -q -F - <<'EOF'\nmsg\nEOF\nrm -rf ~/notes",
        "x=$(cat f); for p in a; do node -e \"console.log(`$x`)\"; done",
        "x=$(echo rm); for p in a; do bash -c \"$x -rf ~/notes\"; done",
        "node --check src/main.js && rm -rf ~/notes",
        "node --require ./hook.js --check src/main.js && git add -A",
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_ne!(action, "allow", "{command}: {code}");
    }
    // A `$(...)` default runs its own program, which the text names: it is
    // read as that substitution, so it reaches the review the plain
    // `$(...)` spelling gets, never an allow.
    for command in [
        "git log --oneline -5 ${BRANCH:-$(gh pr view --json headRefName -q .headRefName)}",
        "for l in a b; do j=${l:-$(gh pr merge 17)}; echo \"$j\"; done",
        "echo \"${X:-$(gh pr close 17)}\"",
        "rm -rf \"${D:-$(pwd)}\"",
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_eq!(action, "review", "{command}: {code}");
    }
    for command in [
        "${X:-$(echo rm)} -rf ~/notes",
        "git -c user.name=\"$(git config user.name)\" commit -q -F - | sh <<'EOF'\nrm -rf ~/notes\nEOF",
        "node --check src/main.js && rm -rf ~/notes",
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_eq!(action, "block", "{command}: {code}");
    }
}

/// A loader or npm variable in the agent's environment means Guard cannot
/// prove `node --check` inert, because Node may load a module before it
/// parses the file. That is a reason to ask, not a reason the command cannot
/// be read, so the chain reaches review, where the user can Allow once or
/// Always allow, instead of an evaluation failure with nothing to approve.
/// What the text itself spells out stays refused whatever the environment
/// holds.
#[test]
fn a_loader_or_npm_variable_sends_the_syntax_check_chain_to_review() {
    let controls = controls(github("enabled", None), false);
    let home = project_home();
    let chain = "node --check src/main.js && echo SYNTAX_OK && git add -A && git -c user.name=\"${GIT_AUTHOR_NAME:-App Developer}\" commit -q -F - <<'EOF'\nAdd game\n\nCo-Authored-By: Example <dev@example.invalid>\nEOF\ngit log --stat --oneline | head -20";
    for exported in [
        &["LD_LIBRARY_PATH"][..],
        &["DYLD_LIBRARY_PATH"],
        &["LD_PRELOAD"],
        &["NODE_OPTIONS"],
        &["NODE_PATH"],
        &["npm_config_registry"],
        &["LD_LIBRARY_PATH", "NODE_OPTIONS", "npm_config_registry"],
    ] {
        let (action, code) = decision_with_names(&controls, home.path(), chain, exported);
        assert_ne!(code, FAILED, "{exported:?}");
        assert_eq!(action, "review", "{exported:?}: {code}");
    }
    let mut moved = Vec::new();
    // A destructive neighbour the text spells out (a delete, an expansion in
    // command position, a pipe to a shell) stays refused with nothing to
    // approve, and the exported variable cannot soften that.
    for command in [
        "node --check src/main.js && rm -rf ~/notes",
        "node --check src/main.js && ${X:-$(echo rm)} -rf ~/notes",
        "node --check src/main.js && git -c user.name=\"$(git config user.name)\" commit -q -F - | sh <<'EOF'\nrm -rf ~/notes\nEOF",
    ] {
        let plain = decision_in(&controls, home.path(), command);
        let exported = decision_with_names(&controls, home.path(), command, &["LD_LIBRARY_PATH"]);
        if exported != plain || !matches!(plain.0.as_str(), "block" | "sandbox-required") {
            moved.push(format!("{command}: {plain:?} / {exported:?}"));
        }
    }
    // A preload or a trap is a program the text itself runs, so the variable
    // must not move its answer or lift it to an allow. Which review or refusal
    // it gets depends on the host (a host that cannot run the sandbox from
    // its install root answers from the workspace layer), so the refusal
    // itself is pinned where it does not: `listed_inline_sources` supplies no
    // source for these whatever the environment holds.
    for command in [
        "node --check src/main.js; trap 'echo example' EXIT",
        "node --require ./hook.js --check src/main.js && git add -A",
        "node --import ./hook.mjs --check src/main.js && git add -A",
    ] {
        let plain = decision_in(&controls, home.path(), command);
        let exported = decision_with_names(&controls, home.path(), command, &["LD_LIBRARY_PATH"]);
        if exported != plain || plain.0 == "allow" {
            moved.push(format!("{command}: {plain:?} / {exported:?}"));
        }
    }
    assert!(moved.is_empty(), "{moved:#?}");
}

/// Whatever a loader or npm variable makes Node load first is not in the
/// text, so it may start a program the user turned off. The chain still
/// reaches review for the user to decide when nothing is turned off, and a
/// permission the user disabled for a program the text never names blocks it.
/// With a clean environment the same chain cannot start that program, so it
/// is only a review.
#[test]
fn a_loader_variable_keeps_the_block_of_a_disabled_permission() {
    let home = project_home();
    // Outside a workspace the sandbox does not claim the chain, so the
    // extension floor decides it.
    let cwd = home.path();
    let chain = "node --check src/main.js && echo SYNTAX_OK && git add -A && git -c user.name=\"${GIT_AUTHOR_NAME:-App Developer}\" commit -q -F - <<'EOF'\nAdd game\nEOF\ngit log --stat --oneline | head -20";
    let enabled = controls(github("enabled", None), false);
    let disabled = controls(
        github("enabled", Some("command.github.permission.merge-remote")),
        false,
    );
    // The chain does not name `gh`, and with a clean environment nothing
    // starts it, so the disabled permission is not its owner's to judge.
    let plain = decision_at(&disabled, home.path(), cwd, chain, &[]);
    assert_eq!(plain.0, "review", "{plain:?}");
    for exported in [
        &["LD_LIBRARY_PATH"][..],
        &["LD_PRELOAD"],
        &["NODE_OPTIONS"],
        &["npm_config_registry"],
    ] {
        let (action, code) = decision_at(&disabled, home.path(), cwd, chain, exported);
        assert_eq!(action, "block", "{exported:?}: {code}");
        assert_ne!(code, FAILED, "{exported:?}: the block names its owner");
        let (action, code) = decision_at(&enabled, home.path(), cwd, chain, exported);
        assert_eq!(action, "review", "{exported:?}: {code}");
    }
}

/// A default's inherited branch is unproven, even when its fallback prints a number.
#[test]
fn a_numeric_default_does_not_prove_the_inherited_value() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "n=${X:-$(nproc)}; echo $((n))",
        "n=${X-$(nproc)}; echo $((n))",
        "n=${X:-$(nproc)}; let n+=1",
    ] {
        assert!(super::substitution::with_default_substitutions_plain(command).is_none());
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "block", "{command}: {code}");
        assert_eq!(code, FAILED, "{command}");
    }
    assert_eq!(
        super::substitution::with_default_substitutions_plain("echo ${X:-$(nproc)}").as_deref(),
        Some("echo $(nproc)")
    );
}

#[test]
fn live_backticks_do_not_become_inert_through_ambiguous_quoting() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo $(date) # don't\n echo `printf example`\n # it's",
        "echo $(date); printf '%s' $'\\\''; echo `printf example`",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "block", "{command}: {code}");
        assert_eq!(code, FAILED, "{command}");
    }
}

/// A heredoc body is data: words in it that arithmetic would read, such as
/// `export`, `let`, `[`, `((` and `${`, do not stop the rewrite, while the same
/// words in the part the rewrite changed still do.
#[test]
fn a_heredoc_message_does_not_count_as_arithmetic_for_the_default_rewrite() {
    let rewrite = super::substitution::with_default_substitutions_plain;
    let body = "Update [docs]: export the helper, let it expire, list ${HOME} and ((n)).";
    let command =
        format!("git -c user.name=\"${{A:-$(whoami)}}\" commit -F - <<'EOF'\n{body}\nEOF");
    let expected = format!("git -c user.name=\"$(whoami)\" commit -F - <<'EOF'\n{body}\nEOF");
    assert_eq!(rewrite(&command).as_deref(), Some(expected.as_str()));
    for before in ["let n+=1", "export N=1", "echo $((1))", "[ -n \"$N\" ]"] {
        let command = format!(
            "{before}; git -c user.name=\"${{A:-$(whoami)}}\" commit -F - <<'EOF'\nmsg\nEOF"
        );
        assert!(rewrite(&command).is_none(), "{command}");
    }
}

/// Only the literal body is data: the header line and the commands after the
/// terminator still run, and arithmetic there reads the inherited value.
#[test]
fn a_heredoc_suffix_still_counts_as_arithmetic_for_the_default_rewrite() {
    let rewrite = super::substitution::with_default_substitutions_plain;
    let controls = controls(github("enabled", None), false);
    for command in [
        "n=${X:-$(nproc)}; cat <<'EOF'\nmsg\nEOF\necho $((n))",
        "n=${X:-$(nproc)}; cat <<'EOF' && echo $((n))\nmsg\nEOF",
        "n=${X:-$(nproc)}; cat <<-\"EOF\"\n\tmsg\n\tEOF\nlet n+=1",
        "RANDOM=${X:-$(nproc)}; cat <<'EOF'\nmsg\nEOF\necho ok",
        "n=${X:-$(nproc)}; cat <<EOF\n[msg]\nEOF\necho ok",
    ] {
        assert!(rewrite(command).is_none(), "{command}");
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "block", "{command}: {code}");
        assert_eq!(code, FAILED, "{command}");
    }
    let literal = "n=${X:-$(nproc)}; cat <<'EOF'\n[docs] ((n))\nEOF\necho ok";
    assert_eq!(
        rewrite(literal).as_deref(),
        Some("n=$(nproc); cat <<'EOF'\n[docs] ((n))\nEOF\necho ok")
    );
}

#[test]
fn default_substitution_rewrite_preserves_shell_quoting() {
    let rewrite = super::substitution::with_default_substitutions_plain;
    let escaped = r#"echo "\${X:-$(gh pr close 17)}""#;
    assert_eq!(rewrite(escaped), None);
    let literal = "echo '${X:-$(printf example)}'";
    assert_eq!(rewrite(literal).as_deref(), Some(literal));
    let even = r#"echo "\\${X:-$(printf example)}""#;
    let expected = r#"echo "\\$(printf example)""#;
    assert_eq!(rewrite(even).as_deref(), Some(expected));
    assert!(rewrite("echo ok # comment\n echo ${X:-$(printf example)}").is_none());
    let controls = controls(github("enabled", None), false);
    let (action, code) = decision(&controls, escaped);
    assert_eq!(action, "block", "{escaped}: {code}");
    assert_eq!(code, FAILED, "{escaped}");
}

#[test]
fn inline_source_and_syntax_check_relief_stays_bounded() {
    let controls = controls(github("enabled", None), false);
    let home = project_home();
    for command in [
        r#"latest=$(find .); for p in "$latest"; do node -e "console.log(1); $PAYLOAD" "$p"; done"#,
        r#"latest=$(find .); for p in "$latest"; do node -e "'$PAYLOAD'" "$p"; done"#,
        r#"latest=$(find .); for p in "$latest"; do node --eval="$PAYLOAD" "$p"; done"#,
        r#"for p in $(printf example); do node --check src/main.js; trap "$p" EXIT; done"#,
        r#"for p in $(printf example); do node --check src/main.js; rm -rf ./example; done"#,
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_eq!(action, "block", "{command}: {code}");
    }
}

#[test]
fn inline_source_flags_end_at_the_argument_boundary_and_deno_reads_its_operand() {
    let controls = controls(github("enabled", None), false);
    let home = project_home();
    for command in [
        "for f in a b; do node -e 'console.log(process.argv)' -- -p \"$f\"; done",
        "for f in a b; do node -e '1' deno \"$f\"; done",
        r#"latest=$(find .); for p in "$latest"; do deno eval 'console.log(1)' "$p"; done"#,
        r#"latest=$(find .); for p in "$latest"; do deno eval --config cfg.json 'console.log(1)' "$p"; done"#,
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_ne!(action, "block", "{command}: {code}");
        assert_ne!(code, FAILED, "{command}");
    }
    for command in [
        r#"latest=$(find .); for p in "$latest"; do deno eval "$PAYLOAD" "$p"; done"#,
        r#"latest=$(find .); for p in "$latest"; do deno eval --config cfg.json "$PAYLOAD" "$p"; done"#,
        r#"latest=$(find .); for p in "$latest"; do deno eval --ext=js "console.log(1); $PAYLOAD" "$p"; done"#,
        r#"latest=$(find .); for p in "$latest"; do node -e "$PAYLOAD" -- -p; done"#,
        r#"latest=$(find .); for p in "$latest"; do deno $SUB "$PAYLOAD" "$p"; done"#,
        r#"for f in a b; do python3 -X -- -c "$PAYLOAD"; done"#,
        r#"for f in a b; do node --require -- -e "$PAYLOAD"; done"#,
    ] {
        let (action, code) = decision_in(&controls, home.path(), command);
        assert_eq!(action, "block", "{command}: {code}");
    }
}

#[test]
fn defaults_do_not_prove_values_for_implicit_arithmetic_variables() {
    for name in ["RANDOM", "OPTIND", "SECONDS"] {
        let command = format!("{name}=${{X:-$(nproc)}}; echo ok");
        assert!(super::substitution::with_default_substitutions_plain(&command).is_none());
    }
}

#[test]
fn heredoc_terminator_is_not_a_crlf_body_line() {
    let source = "cat <<'EOF'\nEOF\r\nprintf example\nEOF\nprintf done";
    assert_eq!(
        super::shapes::data_heredocs(source).map(|(text, _)| text),
        Some("cat\nprintf done".to_owned())
    );
    assert!(super::shapes::data_heredocs("cat <<'EOF'\nEOF\r\n").is_none());
}
