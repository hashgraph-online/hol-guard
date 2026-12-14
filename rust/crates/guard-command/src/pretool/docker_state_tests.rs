use super::super::safe_docker_arguments;

fn arguments(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

#[test]
fn waiting_on_named_containers_is_admitted() {
    for words in [
        vec!["wait", "web"],
        vec!["wait", "web", "worker-1", "job.batch_2"],
        vec!["container", "wait", "3f2a9c0d1b7e"],
    ] {
        assert!(safe_docker_arguments(&arguments(&words)), "{words:?}");
    }
}

#[test]
fn a_wait_without_a_plain_container_name_is_refused() {
    for words in [
        vec!["wait"],
        vec!["container", "wait"],
        vec!["wait", "--help"],
        vec!["wait", "-q", "web"],
        vec!["wait", "web", "--condition", "removed"],
        vec!["wait", "-web"],
        vec!["wait", "registry.example.com/web"],
        vec!["wait", "web:latest"],
        vec!["wait", "web;id"],
    ] {
        assert!(!safe_docker_arguments(&arguments(&words)), "{words:?}");
    }
}

#[test]
fn a_volume_inspect_limited_to_plain_fields_is_admitted() {
    for words in [
        vec!["volume", "inspect", "pgdata", "--format", "{{.Mountpoint}}"],
        vec!["volume", "inspect", "pgdata", "--format={{.Mountpoint}}"],
        vec!["volume", "inspect", "-f", "{{.Name}} {{.Driver}}", "pgdata"],
        vec![
            "volume",
            "inspect",
            "a",
            "b",
            "--format",
            "{{.Name}}\t{{.CreatedAt}}",
        ],
        vec!["volume", "inspect", "pgdata", "--format", "{{json .Scope}}"],
    ] {
        assert!(safe_docker_arguments(&arguments(&words)), "{words:?}");
    }
}

#[test]
fn a_volume_inspect_that_can_print_creation_options_is_refused() {
    for words in [
        // The default output is the whole record, `--opt` values included.
        vec!["volume", "inspect", "pgdata"],
        vec!["volume", "inspect", "pgdata", "--format", "json"],
        vec!["volume", "inspect", "pgdata", "--format", "{{json .}}"],
        vec!["volume", "inspect", "pgdata", "--format", "{{.Options}}"],
        vec!["volume", "inspect", "pgdata", "--format", "{{.Options.o}}"],
        vec!["volume", "inspect", "pgdata", "--format", "{{.Labels}}"],
        vec!["volume", "inspect", "pgdata", "--format", "{{.Status}}"],
        vec![
            "volume",
            "inspect",
            "pgdata",
            "--format",
            "{{.Name}} {{.Options}}",
        ],
        vec![
            "volume",
            "inspect",
            "pgdata",
            "--format",
            "{{range .Options}}{{.}}{{end}}",
        ],
        vec![
            "volume",
            "inspect",
            "pgdata",
            "--format",
            "{{printf \"%v\" .}}",
        ],
        // A later template replaces the earlier one.
        vec![
            "volume",
            "inspect",
            "pgdata",
            "--format",
            "{{.Name}}",
            "--format",
            "{{.Options}}",
        ],
        vec!["volume", "inspect", "--format", "{{.Mountpoint}}"],
        vec!["volume", "inspect", "pgdata", "--format"],
        vec![
            "volume",
            "inspect",
            "pgdata",
            "--size",
            "--format",
            "{{.Name}}",
        ],
        vec!["volume", "inspect", "../pgdata", "--format", "{{.Name}}"],
        vec!["volume", "inspect", "$VOL", "--format", "{{.Name}}"],
    ] {
        assert!(!safe_docker_arguments(&arguments(&words)), "{words:?}");
    }
}
