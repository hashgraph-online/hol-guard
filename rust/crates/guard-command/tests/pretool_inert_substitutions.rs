#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_pre_tool_envelope_with_context, git_github_controls, FixtureCleanup};
use guard_command::native_command_controls::CompiledNativeCommandControls;
use serde_json::json;

const EVALUATION_FAILED: &str = "native_command_extension_evaluation_failed";

fn workspace(name: &str) -> (std::path::PathBuf, FixtureCleanup) {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-inert-{name}-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project/src")).unwrap();
    std::fs::write(root.join("project/src/cli.js"), "console.log(1)\n").unwrap();
    (root.clone(), FixtureCleanup(root))
}

fn evaluate(
    root: &std::path::Path,
    controls: &CompiledNativeCommandControls,
    command: &str,
) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
        Some(controls),
        None,
        root.to_str(),
        root.join("project").to_str(),
    )
}

fn lockdown_controls() -> CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":program.program_digest, "catalog_digest":program.catalog_digest,
        "trust_digest":program.trust_digest, "health":"protected", "revision":1,
        "managed_revision":0, "effective_digest":"", "layers":[{
            "schema_version":"1.0.0", "kind":"local-admin", "catalog_digest":program.catalog_digest,
            "global_lockdown":true, "controls":[]
        }]
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

#[test]
fn value_producing_substitutions_are_judged_on_the_rest_of_the_chain() {
    let (root, _cleanup) = workspace("judged");
    let controls = git_github_controls("default", "default");
    let cli = root.join("project/src/cli.js");
    let cli = cli.display();

    let result = evaluate(&root, &controls, "echo \"$(date +%Y-%m-%d)\"");
    assert_eq!(result.minimum_action, "allow", "{}", result.reason);

    for command in [
        "cd \"$(mktemp -d)\" && ls".to_owned(),
        format!(
            "node --test 2>&1 | tail -12; cd \"$(mktemp -d)\" && TODO_FILE=t.json node {cli} add Hello world && TODO_FILE=t.json node {cli} list"
        ),
        format!(
            "node --test test/ 2>&1 | tail -10; export TODO_FILE=$(mktemp -d)/t.json; node {cli} add Try it; node {cli} done 1; node {cli} list"
        ),
        // A line break separates commands as `;` does.
        format!(
            "node --test test/ 2>&1 | tail -10\nexport TODO_FILE=$(mktemp -d)/t.json\nnode {cli} list"
        ),
    ] {
        let result = evaluate(&root, &controls, &command);
        assert_ne!(result.reason_code, EVALUATION_FAILED, "{command}");
        assert_ne!(result.minimum_action, "block", "{command}: {}", result.reason);
    }
    // Running a script from the stand-in directory still needs review.
    let result = evaluate(
        &root,
        &controls,
        &format!("cd \"$(mktemp -d)\" && TODO_FILE=t.json node {cli} list"),
    );
    assert_ne!(result.minimum_action, "allow", "{}", result.reason);
}

#[test]
fn other_substitutions_and_unsafe_uses_are_never_allowed() {
    let (root, _cleanup) = workspace("refused");
    let controls = git_github_controls("default", "default");
    for command in [
        "cd \"$(gh pr list)\"",
        "echo $(cat ~/.ssh/id_rsa)",
        "echo $(mktemp -p /etc)",
        "echo $(mktemp ../x.XXX)",
        "echo $(mktemp -d $(whoami))",
        "echo $(date -s 2020)",
        "echo $(date +.env)",
        "cat \"$(dirname x)/.env\"",
        "cat \"$(date +%s)/.env\"",
        "cd \"$(mktemp -d)\" && rm -rf /",
        "rm -rf \"$(mktemp -d)\"",
        "rm -rf \"$(mktemp -d)/../..\"",
        "touch \"$(mktemp -d)/x\"",
        "echo hi > \"$(mktemp -d)/x\"",
        "export X=$(mktemp -d); rm -rf \"$X\"",
        "export X=$(mktemp -d)/../..; rm -rf \"$X\"",
        "export PATH=$(mktemp -d); rm -rf /",
        "export X=$(mktemp -d)\nrm -rf \"$X\"",
        "cat > f <<EOF\n$(cat ~/.ssh/id_rsa)\nEOF\ncd \"$(mktemp -d)\" && ls",
        "cat > f <<EOF\n$(mktemp -d)\nEOF\nsh f",
        "cd \"$(mktemp -d)\" && cat <<'EOF'\nunterminated",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }
    let result = evaluate(&root, &controls, "cd \"$(mktemp -d)\" && rm -rf /");
    assert_eq!(result.minimum_action, "block", "{}", result.reason);
}

#[test]
fn a_github_read_filling_a_quoted_gh_api_endpoint_is_judged_as_the_read() {
    let (root, _cleanup) = workspace("gh-endpoint");
    let controls = git_github_controls("default", "default");
    // The lookup reads, and its value only picks which endpoint the read
    // asks for, so the whole command plans as the read it is.
    for command in [
        "gh api \"repos/example-org/example-repo/activity?ref=refs/heads/$(gh pr view 12 --repo example-org/example-repo --json headRefName --jq .headRefName)&per_page=8\" --jq '.[].activity_type'",
        "gh api \"repos/example-org/example-repo/pulls/$(gh pr view 12 --repo example-org/example-repo --json number --jq .number)/comments\"",
        "gh api repos/example-org/example-repo/pulls/$(gh pr view 12 --repo example-org/example-repo --json number --jq .number)/comments",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_eq!(result.minimum_action, "allow", "{command}: {}", result.reason);
    }
    // A method written after the endpoint, a text value outside quotes, an inner
    // command that writes, and a value with no literal segment ahead of it
    // are each still more than a read.
    for command in [
        "gh api \"repos/example-org/example-repo/git/refs/heads/$(gh pr view 12 --repo example-org/example-repo --json headRefName --jq .headRefName)\" -X DELETE",
        "gh api \"repos/example-org/example-repo/issues/$(gh pr view 12 --repo example-org/example-repo --json number --jq .number)/comments\" -f body=done",
        "gh api repos/example-org/example-repo/pulls/$(gh pr view 12 --repo example-org/example-repo --json headRefName --jq .headRefName)/comments",
        "gh api \"repos/example-org/example-repo/pulls/$(gh pr merge 12 --repo example-org/example-repo --squash)/comments\"",
        "gh api \"$(gh pr view 12 --repo example-org/example-repo --json url --jq .url)\"",
        "gh api \"repos/example-org/example-repo/pulls/$(cat ~/.ssh/id_rsa)/comments\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.minimum_action, "allow", "{command}: {}", result.reason);
    }
}

#[test]
fn a_listed_id_handed_to_a_gh_verb_is_judged_like_the_typed_id() {
    let (root, _cleanup) = workspace("gh-id");
    let controls = git_github_controls("default", "default");
    // The lookup prints one run, pull request or issue id, so the command
    // decides exactly as it does with an id typed out.
    for (command, typed) in [
        (
            "gh run view $(gh run list --limit 1 --json databaseId --jq '.[0].databaseId') --log-failed",
            "gh run view 987654321 --log-failed",
        ),
        (
            "gh pr view \"$(gh pr list --author app/example-bot --json number --jq '.[0].number')\" --json state",
            "gh pr view \"987654321\" --json state",
        ),
        (
            "gh pr merge $(gh pr list --json number --jq '.[0].number') --squash",
            "gh pr merge 987654321 --squash",
        ),
    ] {
        let typed = evaluate(&root, &controls, typed);
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.reason_code, EVALUATION_FAILED, "{command}");
        assert_eq!(
            result.minimum_action, typed.minimum_action,
            "{command}: {}",
            result.reason
        );
    }
    // A lookup of another kind in an option, a lookup whose output is not one id, and a value
    // read from a file still leave arguments the owner of `gh` cannot read.
    // They take the extension's floor, a review card, rather than the typed
    // id's decision.
    for command in [
        "gh run view --job $(gh run view 12 --json name --jq .name)",
        "gh pr view $(gh pr list --json title --jq '.[0].title')",
        "gh pr merge $(cat pr-number.txt) --squash",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert_eq!(
            result.reason_code, "native_command_review_required",
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn lockdown_keeps_substitutions_closed() {
    let (root, _cleanup) = workspace("lockdown");
    let controls = lockdown_controls();
    for command in [
        "echo \"$(date +%Y-%m-%d)\"",
        "cd \"$(mktemp -d)\" && ls",
        "export TODO_FILE=$(mktemp -d)/t.json; ls",
        "node --version\nexport TODO_FILE=$(mktemp -d)/t.json\nls",
        "gh api \"repos/example-org/example-repo/pulls/$(gh pr view 12 --json number --jq .number)/comments\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn heredoc_bodies_inside_substitutions_are_data_unless_a_shell_reads_them() {
    let (root, _cleanup) = workspace("heredoc");
    let controls = git_github_controls("default", "default");
    // Claude Code writes commit messages this way. A quoted heredoc body is
    // data the shell never expands, so the command plans exactly as the
    // commit that passes the same message directly.
    let literal = evaluate(&root, &controls, "git commit -m \"Add notes\"");
    for command in [
        "git commit -m \"$(cat <<'EOF'\nAdd notes\n\nSecond paragraph.\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF'\nAdd notes\nEOF\n)\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.reason_code, EVALUATION_FAILED, "{command}");
        assert_eq!(
            result.minimum_action, literal.minimum_action,
            "{command}: {}",
            result.reason
        );
    }
    // An unquoted heredoc body is one the shell expands before `cat` ever
    // sees it, so it keeps whatever an unevaluated substitution earns.
    let plain = evaluate(&root, &controls, "git commit -m \"$(echo 'Add notes')\"");
    let command = "git commit -m \"$(cat <<EOF\nAdd notes\nEOF\n)\"";
    let result = evaluate(&root, &controls, command);
    assert_ne!(result.reason_code, EVALUATION_FAILED, "{command}");
    assert_eq!(
        result.minimum_action, plain.minimum_action,
        "{command}: {}",
        result.reason
    );
    // A body a shell reads is still a script, and nested substitutions in a
    // data body still run.
    for command in [
        "git commit -m \"$(bash <<'EOF'\nrm -rf /\nEOF\n)\"",
        "git commit -m \"$(sh <<'EOF'\nrm -rf /\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF' | bash\nrm -rf /\nEOF\n)\"",
        "git commit -m \"$(timeout 5 bash <<'EOF'\nrm -rf /\nEOF\n)\"",
        "git commit -m \"$(cat <<EOF\n$(cat ~/.ssh/id_rsa)\nEOF\n)\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn a_literal_printf_commit_message_plans_as_the_message_itself() {
    let (root, _cleanup) = workspace("printf");
    let controls = git_github_controls("default", "default");
    // Agents also hand a multi-line message to `git commit -m` through a
    // single-quoted `printf` format. With no arguments and only `\n` in it,
    // the format is the message, so the command plans as the commit that
    // passes the same message directly.
    let literal = evaluate(&root, &controls, "git commit -q -m \"Add notes\"");
    for command in [
        "git commit -q -m \"$(printf 'Add notes\\n\\nCo-Authored-By: A Model <noreply@example.com>')\"",
        "git commit -q -m \"$(printf 'Add notes')\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.reason_code, EVALUATION_FAILED, "{command}");
        assert_eq!(
            result.minimum_action, literal.minimum_action,
            "{command}: {}",
            result.reason
        );
    }
    // A format `printf` has to compute, one the shell expands, or a `printf`
    // that names the program to run is still not a literal.
    for command in [
        "$(printf rm) -rf build",
        "$(printf 'rm') -rf /",
        "git commit -m \"$(printf '%s' \"$(cat ~/.ssh/id_rsa)\")\"",
        "git commit -m \"$(printf \"$(cat ~/.ssh/id_rsa)\")\"",
        "git commit -m \"$(printf 'x'; rm -rf /)\"",
        "git commit -m \"$(printf \n'./payload')\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn looked_up_ids_reach_every_github_read_as_a_typed_id_does() {
    let (root, _cleanup) = workspace("gh-ids");
    let controls = git_github_controls("default", "default");
    for command in [
        "id=$(gh run list --repo example-org/widgets --limit 1 --json databaseId --jq '.[0].databaseId'); gh api repos/example-org/widgets/actions/runs/$id/jobs --jq '.jobs[].name'",
        "job=$(gh api repos/example-org/widgets/actions/runs/12/jobs --jq '[.jobs[] | select(.conclusion==\"failure\") | .id][0]'); gh api --allow-escape-sequences repos/example-org/widgets/actions/jobs/$job/logs | grep -n error | head -5",
        "sha=$(gh pr view 5 --repo example-org/widgets --json headRefOid --jq .headRefOid) && gh run list --repo example-org/widgets --commit $sha --limit 5",
        "job=$(gh run view 12 --json jobs --jq '.jobs[] | select(.conclusion==\"failure\") | .databaseId' | head -1); gh run view --job \"$job\" --log | tail -40",
        "for id in $(gh run list --limit 3 --json databaseId --jq '.[].databaseId'); do echo \"== $id\"; gh run view $id --json conclusion --jq .conclusion; done",
        "for id in $(gh api repos/example-org/widgets/actions/runs/12/jobs --jq '.jobs[] | select(.conclusion==\"failure\") | .id'); do gh api \"repos/example-org/widgets/actions/jobs/$id/logs\" | tail -5; done",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_eq!(result.minimum_action, "allow", "{command}: {}", result.reason);
    }
    for command in [
        // A write stays a write whatever the id is.
        "id=$(gh run list --limit 1 --json databaseId --jq '.[0].databaseId'); gh api repos/example-org/widgets/actions/runs/$id -X DELETE",
        "for id in $(gh run list --limit 3 --json databaseId --jq '.[].databaseId'); do gh run delete $id; done",
        // Text someone else wrote can hold a blank and an option after it.
        "name=$(gh pr view 5 --json title --jq .title); gh api repos/example-org/widgets/branches/$name",
        "for name in $(gh pr list --json title --jq '.[].title'); do gh api repos/example-org/widgets/branches/$name; done",
        // A file named by an id is not read as an id.
        "for id in $(gh run list --limit 3 --json databaseId --jq '.[].databaseId'); do bash $id; done",
        "for id in $(gh run list --limit 3 --json databaseId --jq '.[].databaseId'); do cat \"$((id))\"; done",
        "for id in $(gh run list --limit 3 --json databaseId --jq '.[].databaseId'); do cat \"$[id]\"; done",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}

#[test]
fn a_looked_up_value_narrows_a_read_as_a_typed_one_does() {
    let (root, _cleanup) = workspace("read-values");
    let controls = git_github_controls("default", "default");
    for command in [
        "gh run list --branch \"$(git branch --show-current)\" --limit 3",
        "branch=$(git branch --show-current); gh run list --branch \"$branch\" --limit 3",
        "sha=$(git rev-parse HEAD); gh run list --commit \"$sha\" --limit 3",
        "gh pr list --head $(git branch --show-current) --json number",
        "gh pr view \"$(git rev-parse HEAD)\" --json state",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason
        );
    }
    // Deciding on the typed form is what decides the looked-up one.
    for (looked_up, typed) in [
        (
            "who=$(git config user.name); git log --author \"$who\" --oneline -3",
            "git config user.name; git log --author example --oneline -3",
        ),
        (
            "n=$(git rev-list --count HEAD); git log --oneline -n \"$n\"",
            "git rev-list --count HEAD; git log --oneline -n 12",
        ),
        (
            "git log --oneline origin/$(git branch --show-current)..HEAD",
            "git log --oneline origin/topic..HEAD",
        ),
    ] {
        let expected = evaluate(&root, &controls, typed);
        let result = evaluate(&root, &controls, looked_up);
        assert_ne!(result.reason_code, EVALUATION_FAILED, "{looked_up}");
        assert_eq!(
            (&result.minimum_action, &result.reason_code),
            (&expected.minimum_action, &expected.reason_code),
            "{looked_up}"
        );
    }
    for command in [
        "gh run list --branch \"$(cat .env)\"",
        "git log --grep \"$(cat ~/.ssh/id_rsa)\"",
        "gh pr merge $(git branch --show-current) --admin",
        "git push --force origin $(git branch --show-current)",
        "git log --author --grep \"$(echo --output=notes.md)\"",
        "git log \"$(echo --output=notes.md)\"",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}

#[test]
fn a_looked_up_value_that_could_spell_more_stays_reviewed() {
    let (root, _cleanup) = workspace("read-values-spelled");
    let controls = git_github_controls("default", "default");
    for command in [
        // A branch may be named `--web`, which `gh pr view` reads as an option.
        "gh pr view \"$(git branch --show-current)\" --web",
        "gh pr checks $(git branch --show-current)",
        "branch=$(git branch --show-current); gh pr diff \"$branch\"",
        // A count for each line becomes several words, the second a file.
        "head -n $(awk '{print int($1)}' counts.txt) README.md",
        "git log --oneline -n $(awk '{print int($1)}' counts.txt)",
        // Errors passed on to standard output are not a count.
        "head -n $(grep -c ok missing.log 2>&1 | tr -d ' ') README.md",
    ] {
        let result = evaluate(&root, &controls, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}
