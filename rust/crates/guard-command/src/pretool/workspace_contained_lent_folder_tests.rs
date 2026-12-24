//! Searches, listings and wildcards over a folder the run is lent.

use super::*;

/// The folder these commands read, and nothing private in it.
fn place(name: &str) -> Place {
    let place = Place::new(name);
    place.file("work/other/data/deep/more.csv", "1\n");
    place.file("work/project/docs/rows.csv", "1\n");
    place
}

#[cfg(unix)]
#[test]
fn a_folder_with_a_link_that_leads_out_of_it_is_not_lent() {
    use std::os::unix::fs::symlink;
    let place = place("links");
    let data = place.path("work/other/data");
    let command = "python3 tool.py HOME/work/other/data";
    symlink("deep/more.csv", data.join("inside.csv")).unwrap();
    assert_eq!(place.lent(command), vec![data.clone()]);
    for target in ["../.env", "../id_rsa", "../../../loose.csv", "missing.csv"] {
        let link = data.join("deep/out.csv");
        symlink(target, &link).unwrap();
        assert!(place.lent(command).is_empty(), "{target}");
        std::fs::remove_file(link).unwrap();
    }
}

/// Looking through folders takes the time the hook has to answer in, so one
/// command has only so many looked through, and each of them once.
#[test]
fn a_command_has_few_folders_looked_through() {
    let place = place("many-folders");
    let data = place.path("work/other/data");
    let refused = |count: usize| {
        (0..count)
            .map(|index| {
                place.file(&format!("work/other/refused{index}/.env"), "1\n");
                format!(" HOME/work/other/refused{index}")
            })
            .collect::<String>()
    };
    let named = |before: &str| place.lent(&format!("python3 tool.py{before} HOME/work/other/data"));
    let most = super::super::MAX_FOLDERS;
    assert_eq!(named(&refused(most - 1)), vec![data.clone()]);
    assert_eq!(named(&refused(1).repeat(3 * most)), vec![data]);
    assert!(named(&refused(most)).is_empty());
}

#[cfg(unix)]
#[test]
fn a_home_in_a_temporary_folder_lends_another_projects_folder() {
    use std::os::unix::fs::PermissionsExt;
    let place = Place::under(Path::new("/tmp"), "home-in-temporary");
    let mode = |name: &str, mode: u32| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(place.path(name), mode).unwrap();
    };
    place.file("work/other/data/deep/more.csv", "1\n");
    for folder in [
        "",
        "work",
        "work/other",
        "work/other/data",
        "work/other/data/deep",
    ] {
        mode(folder, 0o755);
    }
    for file in ["rows.csv", "deep/more.csv"] {
        mode(&format!("work/other/data/{file}"), 0o644);
    }
    let command = "python3 tool.py HOME/work/other/data";
    assert_eq!(place.lent(command), vec![place.path("work/other/data")]);
    // Others may write to a file or folder in it, or to a step on the way.
    for name in ["deep/more.csv", "deep"] {
        let name = format!("work/other/data/{name}");
        let before = std::fs::metadata(place.path(&name)).unwrap().permissions();
        mode(&name, 0o777);
        assert!(place.lent(command).is_empty(), "{name}");
        std::fs::set_permissions(place.path(&name), before).unwrap();
        assert!(!place.lent(command).is_empty(), "{name}");
    }
    mode("work/other", 0o777);
    assert!(place.lent(command).is_empty());
    mode("work/other", 0o755);
    // The folder is in no project.
    place.file("notes/a.csv", "1\n");
    mode("notes", 0o755);
    assert!(place.lent("python3 tool.py HOME/notes").is_empty());
}

#[test]
fn a_look_through_a_lent_folder_beside_a_script_runs_contained() {
    let place = place("folder-quiet");
    let on = guard_home("lent-folder-on", &["omp"]);
    let off = guard_home("lent-folder-off", &[]);
    let names_guard = place.home.to_string_lossy().contains("hol-guard");
    let mut held = Vec::new();
    for read in [
        "cat HOME/work/other/data/rows.csv",
        "cat HOME/work/other/data/*.csv",
        "wc -l HOME/work/other/data/*.csv | tail -1",
        "ls HOME/work/other/data",
        "ls -la HOME/work/other/data/deep",
        "du -sh HOME/work/other/data",
        "stat HOME/work/other/data/rows.csv",
        "grep -rn print HOME/work/other/data",
        "grep -rln print HOME/work/other/data | head -5",
        "rg -n print HOME/work/other/data",
        "find HOME/work/other/data -name '*.csv'",
        "find HOME/work/other/data -type f | wc -l",
        "diff -r HOME/work/other/data docs",
        "sed -n 1,5p HOME/work/other/data/rows.csv",
        "sort -u HOME/work/other/data/rows.csv",
        "md5 -c 900150983cd24fb0d6963f7d28e17f72 HOME/work/other/data/rows.csv",
    ] {
        for command in [
            format!("python3 tool.py; {read}"),
            format!("python3 tool.py && {read}"),
        ] {
            // One file read by name already ran in the older sandbox.
            let before = place.decide(&command, &off);
            assert!(before.0 == "review" || before.1 == CONTAINED, "{command}");
            let after = place.decide(&command, &on);
            if cfg!(unix) && host() && !names_guard {
                if after.1 != CONTAINED {
                    held.push(format!("{command} {after:?} {:?}", place.lent(&command)));
                }
            } else {
                assert_eq!(after, before, "{command}");
            }
        }
    }
    assert!(held.is_empty(), "{}", held.join("\n"));
}

/// The loan is for looking. A step that would change the folder, start a
/// program on it or look past it keeps the stop it has with entry off.
#[test]
fn a_change_or_a_wider_look_beside_a_loan_keeps_its_stop() {
    let place = place("folder-stopped");
    let on = guard_home("lent-folder-stop-on", &["omp"]);
    let off = guard_home("lent-folder-stop-off", &[]);
    let mut changed = Vec::new();
    let mut check = |step: &str| {
        let command = format!("python3 tool.py; {step}");
        let before = place.decide(&command, &off);
        let after = place.decide(&command, &on);
        if after != before || after.1 == CONTAINED {
            changed.push(format!("{command} {before:?} {after:?}"));
        }
    };
    for step in [
        "find HOME/work/other/data -name '*.csv' -delete",
        "find HOME/work/other/data -name '*.csv' -exec rm {} +",
        "find HOME/work/other/data -type f -fprint HOME/work/other/data/list",
        "find HOME/work/other/data -newer HOME/.ssh/id_rsa",
        "rg --pre ./tool.py x HOME/work/other/data",
        "rg --hostname-bin=./tool.py x HOME/work/other/data",
        "sed -i s/a/b/ HOME/work/other/data/rows.csv",
        "sed -n 'w HOME/work/other/data/new.csv' HOME/work/other/data/rows.csv",
        "sort -o HOME/work/other/data/rows.csv HOME/work/other/data/rows.csv",
        "sort --output=HOME/work/other/data/rows.csv docs/rows.csv",
        "rm HOME/work/other/data/*.csv",
        "cp docs/rows.csv HOME/work/other/data/new.csv",
        "ls HOME/work/other/data > HOME/work/other/data/list",
        "ls HOME/work/other",
        "ls HOME/work/other/data HOME/.ssh",
        "grep -rn print HOME/work/other",
        "grep -rn print HOME/work/other/data HOME/work/other/id_rsa",
        "cat HOME/work/other/data/*.csv HOME/work/other/*",
        "cat HOME/work/other/{data/rows.csv,.env}",
        "cat HOME/work/other/data/../*",
        "find HOME/work/other -name id_rsa",
        "du --files0-from=HOME/work/other/data/rows.csv",
        "du --files0=HOME/work/other/data/rows.csv",
        "wc --files0-from=HOME/work/other/data/rows.csv",
        "shasum -c HOME/work/other/data/rows.csv",
        "sha256sum --check HOME/work/other/data/rows.csv",
        "md5sum -wc HOME/work/other/data/rows.csv",
    ] {
        check(step);
    }
    // One private file in it and the folder is no longer lent.
    place.file("work/other/data/deep/.env", "x\n");
    for step in [
        "grep -rn print HOME/work/other/data",
        "ls -la HOME/work/other/data/deep",
        "cat HOME/work/other/data/*",
        "find HOME/work/other/data -type f",
    ] {
        check(step);
    }
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}
