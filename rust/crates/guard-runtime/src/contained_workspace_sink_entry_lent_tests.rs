//! A lent folder at the launch: the box reads the one judged, or none.

use super::*;

/// A lent folder is read in the box, and is the one judged or none.
#[test]
fn a_lent_folder_is_read_unless_it_is_swapped_after_planning() {
    let fixture = Fixture::new("entry-run-lent", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let [data, other] = ["data", "other"].map(|name| fixture.scratch.join(name));
    for folder in [&data, &other] {
        std::fs::create_dir(folder).unwrap();
        std::fs::write(folder.join("rows.txt"), folder.to_str().unwrap()).unwrap();
    }
    // The folder itself: a file named in full is pinned as a script's read.
    let command = format!("grep -rh / {} > printed", data.display());
    assert_eq!(fixture.run(&command), Ok(0));
    assert_eq!(fixture.written("printed").trim(), data.to_str().unwrap());
    std::fs::remove_file(fixture.workspace.join("printed")).unwrap();
    answer_after(&fixture, Value::Object(receipt()), move || {
        let _ = std::fs::rename(&data, data.with_extension("old"));
        // A real folder in its place: a link would be dropped by its path.
        let _ = std::fs::rename(&other, &data);
    });
    assert!(fixture.run(&command).is_err());
    assert_eq!(fixture.written("printed"), "");
}

/// The same folder, holding a credential by the time the run would start.
#[test]
fn a_lent_folder_that_gained_a_key_after_planning_is_not_read() {
    let fixture = Fixture::new("entry-run-lent-key", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let data = fixture.scratch.join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("rows.txt"), "rows\n").unwrap();
    let command = format!("grep -rh ro {} > printed", data.display());
    assert_eq!(fixture.run(&command), Ok(0));
    std::fs::remove_file(fixture.workspace.join("printed")).unwrap();
    answer_after(&fixture, Value::Object(receipt()), move || {
        std::fs::write(data.join("site.pem"), "rows\n").unwrap();
    });
    assert!(fixture.run(&command).is_err());
    assert_eq!(fixture.written("printed"), "");
}
