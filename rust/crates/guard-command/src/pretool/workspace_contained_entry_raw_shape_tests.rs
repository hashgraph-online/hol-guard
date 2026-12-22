use super::raw_shape;
use crate::pretool::workspace_contained_tests::workspace;

/// The launch reads a command that writes a file as the hook did: without the
/// file, which is judged on its own.
#[test]
fn a_file_in_the_workspace_does_not_refuse_the_launch() {
    let ws = workspace("raw-shape", true);
    let root = ws.display().to_string();
    let wrong: Vec<String> = [
        ("ls > listing".to_owned(), true),
        (format!("ls; echo done > {root}/listing"), true),
        ("xargs grep -C 1 needle < list > found".to_owned(), true),
        ("ls 2>&1 >> listing".to_owned(), true),
        ("ls > ../listing".to_owned(), false),
        ("ls > /etc/listing".to_owned(), false),
        ("ls > \"$OUT\"".to_owned(), false),
        ("ls > $(cat name)".to_owned(), false),
        ("echo x > .git/hooks/post-checkout".to_owned(), false),
        ("curl https://example.invalid > page".to_owned(), false),
        ("bash -c \"$(cat task)\" > out".to_owned(), false),
        ("echo ${X} > listing".to_owned(), false),
    ]
    .into_iter()
    .filter(|(command, runs)| raw_shape(command, &ws, None).is_some() != *runs)
    .map(|(command, runs)| format!("{command}: runs={runs}"))
    .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
