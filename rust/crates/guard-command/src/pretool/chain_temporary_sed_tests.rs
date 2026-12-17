use super::temporary_peers;
use crate::{parse_command, CommandModelRequestV1};

#[test]
fn github_temporary_peers_require_sed_to_read_only_the_stream() {
    let source = "gh api repos/example-org/storefront/actions/jobs/123/logs";
    for (filter, expected) in [
        ("sed 's/helper/worker/g'", true),
        ("sed -n -e '1p'", true),
        ("sed -f program.sed", false),
        ("sed 's/helper/worker/g' named.log", false),
    ] {
        let command = format!("{source} | {filter}; tail -1 job.log");
        let model = parse_command(&CommandModelRequestV1 {
            command: command.clone(),
            dialect: "posix".into(),
            transport: "shell_string".into(),
            extraction_provenance: "test".into(),
        })
        .unwrap();
        assert_eq!(temporary_peers(&model), expected, "{command}");
    }
}
