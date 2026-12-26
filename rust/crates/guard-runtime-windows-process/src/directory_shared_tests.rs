use std::io;
use std::path::PathBuf;
use std::sync::Barrier;

use windows_permissions::utilities::current_process_sid;
use windows_permissions::{LocalBox, SecurityDescriptor};

use super::super::{bind_directory, bind_private_directory, PrivateDirectoryBinding};

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hg-shared-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn bind_new(&self, name: &str) -> io::Result<PrivateDirectoryBinding> {
        bind_private_directory(
            &self.0.join(name),
            &self.0,
            &self.0,
            &descriptor(),
            |_, _, _, _| Ok(()),
        )
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn descriptor() -> LocalBox<SecurityDescriptor> {
    let user = current_process_sid().unwrap().to_string();
    format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)")
        .parse()
        .unwrap()
}

#[test]
fn created_directory_can_be_bound_while_its_creator_holds_it() {
    let root = Root::new("held");
    let creator = root.bind_new("state\\keys").unwrap();
    assert!(creator.created_final());
    let second = root.bind_new("state\\keys").unwrap();
    assert!(!second.created_final());
    bind_directory(&root.0.join("state"), &root.0, &root.0, |_, _, _, _| Ok(())).unwrap();
}

#[test]
fn created_directory_keeps_its_name_while_its_creator_holds_it() {
    let root = Root::new("barrier");
    let creator = root.bind_new("state").unwrap();
    let path = root.0.join("state");
    assert!(std::fs::rename(&path, root.0.join("moved")).is_err());
    assert!(std::fs::remove_dir(&path).is_err());
    drop(creator);
    std::fs::rename(&path, root.0.join("moved")).unwrap();
}

#[test]
fn created_directory_race_lets_every_first_caller_in() {
    let root = Root::new("race");
    for round in 0..50 {
        let name = format!("round-{round}\\keys");
        let start = Barrier::new(4);
        std::thread::scope(|scope| {
            let callers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        root.bind_new(&name).map(|_| ())
                    })
                })
                .collect();
            for caller in callers {
                caller.join().unwrap().unwrap();
            }
        });
    }
}

#[test]
fn created_directory_is_removed_when_the_binding_fails() {
    let root = Root::new("cleanup");
    std::fs::create_dir(root.0.join("kept")).unwrap();
    let refused = bind_private_directory(
        &root.0.join("kept\\state\\keys"),
        &root.0,
        &root.0,
        &descriptor(),
        |_, is_target, _, _| {
            if is_target {
                Err(io::Error::other("refused"))
            } else {
                Ok(())
            }
        },
    );
    assert_eq!(refused.err().unwrap().to_string(), "refused");
    assert!(!root.0.join("kept\\state").exists());
    assert!(root.0.join("kept").exists());
}

#[test]
fn created_directory_cleanup_leaves_a_directory_someone_else_bound() {
    let root = Root::new("adopted");
    let path = root.0.join("state");
    let mut other = None;
    let refused = bind_private_directory(
        &path,
        &root.0,
        &root.0,
        &descriptor(),
        |_, is_target, _, _| {
            if is_target {
                other = Some(bind_directory(&path, &root.0, &root.0, |_, _, _, _| Ok(())).unwrap());
                return Err(io::Error::other("refused"));
            }
            Ok(())
        },
    );
    assert!(refused.is_err());
    assert!(path.exists());
    drop(other);
}
