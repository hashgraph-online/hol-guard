use super::super::source_reads::sensitive_command_input;

#[test]
fn a_credential_word_in_printed_text_is_not_a_sensitive_target() {
    for command in [
        "echo \"rotate the secret scan list\" | wc -c",
        "echo 'the token field is redacted'",
        "printf '%s\\n' 'update the secret-scan ignore list' >> notes/scan-log.txt",
        "printf 'password reset flow: done\\n'",
        "echo \"api_key loader now reads the vault\" | grep -c vault",
        "cd docs && echo 'credential rotation guide' | head -1",
        "echo -n 'private_key parser' | tr a-z A-Z | tail -1",
        "echo 'secret scan: 3 findings' > /tmp/scan-summary.txt",
        "echo '== secret scan ==' && ls",
        "echo 'rotate the secret scan list' | sort -r",
        "echo 'rotate the password.'",
    ] {
        assert!(!sensitive_command_input(command), "{command}");
    }
}

#[test]
fn a_credential_word_in_posted_text_is_not_a_sensitive_target() {
    for command in [
        "gh pr create --title 'fix(scan): skip the secret-scan fixture' --body 'Plain words only.'",
        "gh pr comment 12 --body \"The token check now runs first.\"",
        "gh issue create -t 'password field leaks into logs' -b 'Seen in the form view.'",
        "gh pr merge 12 --squash --subject 'redact the api_key header'",
        "gh release create v1.2.0 --notes 'Rotates the credential cache.'",
        "gh pr edit 12 --title=\"secret scan: ignore fixtures\"",
        "gh pr create --draft --title 'skip the secret-scan fixture' --body 'Plain words.'",
        "gh pr merge 12 --squash --delete-branch --subject 'redact the token header'",
        "gh pr comment 12 --edit-last --body 'rotate password documentation'",
        "gh pr comment 12 --edit-last --create-if-none --body 'the token check runs first'",
        "gh pr review 12 --comment --body 'rotate the secret scan list'",
        "gh pr review 12 -c -b 'redact the token field'",
        "gh pr close 12 --comment 'rotate the secret scan list'",
        "gh issue close 12 --comment='redact the token field'",
    ] {
        assert!(!sensitive_command_input(command), "{command}");
    }
}

#[test]
fn printed_text_that_can_be_read_back_keeps_its_screen() {
    for command in [
        // Later stages that read their input as paths or as code.
        "echo ~/.aws/credentials | xargs cat",
        "echo 'cat ~/.aws/credentials' | sh",
        "echo 'cat ~/.aws/credentials' | bash -s",
        "echo ~/.aws/credentials | sed e",
        "echo ~/.aws/credentials | while read f; do cat \"$f\"; done",
        "printf '%s\\0' ~/.aws/credentials | wc --files0-from=-",
        "printf '%s\\0' ~/.aws/credentials | sort --files0-from=-",
        "echo ~/.aws/credentials | grep aws | xargs cat",
        // A file the same command reads back.
        "echo ~/.aws/credentials > list.txt && xargs cat < list.txt",
        "echo 'cat ~/.aws/credentials' > run.sh; sh run.sh",
        // `sort` writing its lines to a file a later step reads back.
        "echo ~/.aws/credentials | sort -o /tmp/l && xargs -a /tmp/l cat",
        "echo 'cat ~/.aws/credentials' | sort -o r.sh && sh r.sh",
        "echo 'cat ~/.aws/credentials' | sort -uo r.sh && sh r.sh",
        "echo ~/.aws/credentials | sort --output=/tmp/l && xargs -a /tmp/l cat",
        // A shell variable a later step expands.
        "printf -v f '%s' ~/.aws/credentials; cat \"$f\"",
        // Text the shell expands or opens.
        "echo \"$(cat ~/.aws/credentials)\"",
        "echo `cat secret.txt`",
        "echo $AWS_SECRET_ACCESS_KEY",
        "echo ~/.ssh/id_*",
        "echo note > ~/.ssh/authorized_keys",
        "echo note >> ~/.aws/credentials",
        "cat <<< 'secret'",
        // Text inside a substitution feeds the outer command.
        "cat $(echo ~/.aws/credentials)",
        // Wrapped or not the first stage.
        "env echo ~/.aws/credentials | xargs cat",
        "sudo echo 'secret'",
        // Everything outside the text keeps its screen.
        "echo 'notes' && cat .env",
        "echo 'rotate the secret' && cat ~/.aws/credentials",
    ] {
        assert!(sensitive_command_input(command), "{command}");
    }
}

#[test]
fn posted_text_that_is_a_file_or_can_expand_keeps_its_screen() {
    for command in [
        "gh pr create --title note --body-file ~/.aws/credentials",
        "gh pr create -t note -F ~/.ssh/id_rsa",
        "gh pr comment 12 --body \"$(cat ~/.aws/credentials)\"",
        "gh issue create -t note -b \"$AWS_SECRET_ACCESS_KEY\"",
        "gh release create v1 --notes-file .env",
        "gh api repos/o/r/issues -f body='secret'",
        "gh secret set NAME",
        "gh pr create --title note --body 'see notes' > ~/.aws/credentials",
        "echo 'rotate (secret) list' | wc -c > ~/.ssh/authorized_keys",
        // A `name=value` pair can carry a credential's value into the text.
        "gh pr create -b 'password=example-value'",
        "gh issue create -t audit --body='api_key:example-value'",
        "echo 'secret=example-value' | wc -c",
        "printf '%s\\n' 'password=example-value' >> scan-log.txt",
        // A separate value spelled `--name=value` is all text.
        "gh pr comment 12 --body '--password=example-value'",
        // A flag of unknown arity can take a `-t` as its value, so the word
        // after it may be a path `gh` reads.
        "gh release create v1 --notes-file -t ~/.aws/credentials",
        "gh pr create --body-file -b ~/.aws/credentials",
        "gh release create v1 --notes-file --title=x ~/.aws/credentials",
        // The review comment switch takes no value; file arguments stay visible.
        "gh pr review 12 --comment -F/fixture/.aws/credentials",
        "gh pr review 12 --comment --body-file=/fixture/.aws/credentials",
        "gh pr review 12 -c -F /fixture/.aws/credentials",
        "gh pr review 12 --comment=true --body-file /fixture/.aws/credentials",
    ] {
        assert!(sensitive_command_input(command), "{command}");
    }
}

#[test]
fn printed_text_written_to_a_file_sets_aside_only_the_text() {
    for command in [
        "echo 'secret scan: 3 findings' > notes/scan-summary.txt",
        "echo \"rotate the secret scan list\" | sort > notes/list.txt",
        "printf 'password reset flow: done\\n' >> scan-log.txt 2>&1",
        "printf '%s\\n' 'rotate the secret scan list' > notes/list.txt",
    ] {
        assert!(!sensitive_command_input(command), "{command}");
    }
    for command in [
        // The target itself names a credential.
        "echo note > notes/password-reset.json",
        "echo note >> secrets/scan-log.txt",
        // A later step of the same command reads the file back.
        "echo ~/.aws/credentials > list.txt; xargs cat < list.txt",
        "echo 'rotate the secret' > notes.txt && cat .env",
        // A saved path list or script a later command can read back.
        "echo ~/.aws/credentials > list.txt",
        "echo 'cat ~/.aws/credentials' > run.sh",
        "printf '%s\\n' ~/.ssh/id_rsa >> paths.txt",
        "echo 'cat .env' | sort > run.sh",
        "echo 'cat keys/id_rsa' > run.sh",
        // Bare relative names a later command can open from the list.
        "echo .env > list.txt",
        "echo id_rsa > list.txt",
        "echo 'cat id_rsa' > run.sh",
        "printf '%s\\n' .env >> paths.txt",
        // A saved command or short list whose credential word stands alone
        // can name a bare relative file.
        "echo 'cat secrets' > run.sh",
        "echo 'secret password' > list.txt",
        "printf '%s\\n' 'xargs cat < secrets list' > run.sh",
        "echo 'source secrets' >> run.sh",
        // A saved script whose opener or operator is not its first word, and
        // a list of more than two names on separate lines.
        "echo 'true && cat secrets' > run.sh",
        "echo 'make all;cat secrets' > run.sh",
        "echo 'make all&&cat secrets' > run.sh",
        "echo 'make all|cat secrets' > run.sh",
        "echo 'build it (cat secrets)' > run.sh",
        "echo 'make all | tee secrets' > run.sh",
        "printf 'a\\nsecrets\\nb\\n' > list.txt",
        "printf 'alpha beta\\nsecrets\\ngamma delta\\n' > list.txt",
        "echo 'alpha beta\nsecrets\ngamma delta' > list.txt",
        // The projected text still expands.
        "echo \"$AWS_SECRET_ACCESS_KEY\" > notes.txt",
    ] {
        assert!(sensitive_command_input(command), "{command}");
    }
}

#[test]
fn printed_credential_paths_keep_their_screen_across_invocations() {
    for command in [
        "echo '.env'",
        "echo 'id_rsa'",
        "echo 'secret.txt'",
        "printf '%s\\n' '/fixture/.aws/credentials'",
        "echo './.aws/credentials' | sort",
        "echo 'cat .env' > notes.txt",
        "printf '%s\\n' 'secret.txt' >> notes.txt",
        "echo '/fixture/.aws/credentials' > notes.txt",
        "echo '~/.aws/credentials' | sort > notes.txt",
    ] {
        assert!(sensitive_command_input(command), "{command}");
    }
}
