//! A lowercase shell variable that only shares its first letters with a
//! tool's environment family, such as `node_major` or `git_sha`, is read the
//! way `x` is. A standalone assignment is not exported, and the programs a
//! command runs read upper-case names, so the family prefix steers nothing.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

const NAMES: &[&str] = &[
    "node_major",
    "nodever",
    "python_version",
    "py3",
    "bash_out",
    "go_ver",
    "git_sha",
    "gitrev",
    "rust_ver",
    "ruby_v",
    "perl_x",
    "cargo_count",
    "docker_tag",
    "pip_count",
    "kube_ctx",
    "report_dir",
    "term_cols",
    "claude_runs",
    "gh_user",
];

const TEMPLATES: &[&str] = &[
    "V=1",
    "V=1; echo $V",
    r#"V=$(date +%Y); echo "${V}""#,
    "V=$(git rev-parse HEAD); echo $V",
    r#"V=$(ls | wc -l); echo "count: ${V}""#,
    "V=$PWD; echo $V",
    r#"V=$(date +%s); test -n "${V}" && echo ok"#,
];

#[test]
fn a_lowercase_name_in_a_tool_family_reads_like_any_other_variable() {
    let controls = controls(github("enabled", None), false);
    assert_ne!(decision(&controls, "x=1").1, FAILED);
    for template in TEMPLATES {
        let plain = template.replace('V', "x");
        let expected = decision(&controls, &plain).1;
        for name in NAMES {
            let command = template.replace('V', name);
            assert_eq!(
                decision(&controls, &command).1,
                expected,
                "{command} vs {plain}"
            );
        }
    }
}

#[test]
fn a_name_that_steers_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "NODE_OPTIONS=x",
        "NODE_MAJOR=1",
        "GIT_SHA=1",
        "node_options=x",
        "pythonpath=x",
        "bash_env=x",
        "python_startup=x",
        "git_config=x",
        "path=x",
        "fpath=x",
        "histchars=x",
        "prompt=x",
        "psvar=x",
        "zsh_eval_context=x",
        "func_x=1",
        "github_token=x",
        "node_auth=x",
        "npm_proxy=x",
        "npm_config_cache=x",
        "npm_count=1",
        "dis_functions=x",
        "termcap=x",
        "terminfo=x",
        "zcurses_windows=x",
        "errnos=x",
        "keymaps=x",
        "killring=x",
        "langinfo=x",
        "region_highlight=x",
        "saliases=x",
        "widgets=x",
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}
