use crate::pretool::source_reads::sensitive_command_input;

/// A catalog id or pattern query names an entry in Guard's own catalog, so a
/// credential word inside it is not a secret the command reads.
#[test]
fn a_catalog_name_is_not_a_sensitive_target() {
    for command in [
        "hol-guard command extensions command.kubernetes-secrets",
        "hol-guard command controls show command.kubernetes-secrets",
        "hol-guard command controls patterns --tool command.kubernetes-secrets --json",
        "hol-guard command controls patterns secrets --json",
        "hol-guard command controls patterns secrets --tool command.kubernetes-secrets",
        "hol-guard command extensions command.vault-secrets --json",
    ] {
        assert!(
            !sensitive_command_input(command),
            "{command} still reads as a sensitive target"
        );
    }
}

/// Only an admitted lookup is masked. A root override, a mutation, an
/// environment assignment, shell syntax and any other segment keep the
/// keyword screen, as does a sensitive path beside the lookup.
#[test]
fn other_words_keep_the_keyword_screen() {
    for command in [
        "hol-guard command controls show command.kubernetes-secrets --guard-home ~/.secrets",
        "hol-guard command controls set command.kubernetes-secrets off",
        "SECRETS=1 hol-guard command controls show command.kubernetes-secrets",
        "hol-guard command controls patterns 'secrets*' --json",
        "hol-guard command controls patterns .env --json",
        "hol-guard command extensions command.kubernetes-secrets && cat ~/.aws/credentials",
        "hol-guard command extensions command.kubernetes-secrets; cat .env",
        "hol-guard explain ~/.ssh/id_rsa",
        "other-tool command extensions command.kubernetes-secrets",
    ] {
        assert!(
            sensitive_command_input(command),
            "{command} lost the keyword screen"
        );
    }
}
