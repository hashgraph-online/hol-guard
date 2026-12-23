use super::*;

#[test]
fn a_checkout_seal_leaves_out_only_its_own_object_store_and_remote_refs() {
    let seal = GitSeal::Checkout;
    for (path, kind) in [
        (".git/objects/ab/0123", Kind::File),
        (".git/objects/0F/Ab9", Kind::File),
        (".git/objects/pack/pack-0123abcd.pack", Kind::File),
        (".git/objects/pack/pack-0123abcd.idx", Kind::File),
        (".git/objects/pack/pack-0123abcd.rev", Kind::File),
        (".git/objects/pack/pack-0123abcd.bitmap", Kind::File),
        (".git/refs/remotes", Kind::Dir),
        (".git/logs/refs/remotes", Kind::Dir),
    ] {
        assert!(seal.left_out(path.as_bytes(), kind), "{path}");
    }
    for (path, kind) in [
        (".git/objects", Kind::Dir),
        (".git/objects/pack", Kind::Dir),
        (".git/objects/info", Kind::Dir),
        (".git/objects/ab", Kind::Dir),
        (".git/objects/0F", Kind::Dir),
        (".git/objects/abc", Kind::Dir),
        (".git/objects/zz", Kind::Dir),
        (".git/objects/ab", Kind::File),
        (".git/objects/ab", Kind::Link),
        (".git/objects/ab/notes.txt", Kind::File),
        (".git/objects/ab/0123", Kind::Dir),
        (".git/objects/ab/0123", Kind::Link),
        (".git/objects/ab/cd/ef", Kind::File),
        (".git/objects/ab/cd", Kind::Dir),
        (".git/objects/abc/0123", Kind::File),
        (".git/objects/zz/0123", Kind::File),
        (".git/objects/ab/", Kind::File),
        (".git/objects/0123", Kind::File),
        (".git/objects/pack/pack-0123abcd.keep", Kind::File),
        (".git/objects/pack/pack-0123abcd.promisor", Kind::File),
        (".git/objects/pack/pack-.pack", Kind::File),
        (".git/objects/pack/pack-xyz.pack", Kind::File),
        (".git/objects/pack/tmp_pack_1234", Kind::File),
        (".git/objects/pack/multi-pack-index", Kind::File),
        (".git/objects/pack/pack-0123abcd.pack", Kind::Link),
        (".git/refs/heads", Kind::Dir),
        (".git/refs/remotes/origin", Kind::Dir),
        (".git/logs/refs/heads", Kind::Dir),
        (".git/refs/remotes", Kind::Link),
        ("objects/ab", Kind::Dir),
        ("objects/ab/0123", Kind::File),
        ("sub/.git/objects/ab", Kind::Dir),
        ("sub/.git/objects/ab/0123", Kind::File),
        ("src/.git/refs/remotes", Kind::Dir),
    ] {
        assert!(!seal.left_out(path.as_bytes(), kind), "{path}");
    }
}

#[test]
fn a_shared_seal_names_paths_from_the_shared_directory() {
    let seal = GitSeal::Shared;
    assert!(seal.left_out(b"objects/ab/ff", Kind::File));
    assert!(!seal.left_out(b"objects/ab", Kind::Dir));
    assert!(!seal.left_out(b"objects/ab/notes.txt", Kind::File));
    assert!(seal.left_out(b"objects/pack/pack-ff.idx", Kind::File));
    assert!(seal.left_out(b"logs/refs/remotes", Kind::Dir));
    assert!(!seal.left_out(b".git/objects/ab", Kind::Dir));
    assert!(!seal.left_out(b"worktrees/topic/index", Kind::File));
    assert!(!seal.left_out(b"packed-refs", Kind::File));
}

#[test]
fn no_seal_leaves_out_nothing() {
    assert!(!GitSeal::Off.left_out(b".git/objects/ab/0123", Kind::File));
    assert!(!GitSeal::Off.left_out(b"objects/ab/0123", Kind::File));
    assert!(!GitSeal::Off.is_loose_directory(b".git/objects/ab", Kind::Dir));
}

#[test]
fn a_loose_object_directory_is_named_by_two_hex_digits() {
    assert!(GitSeal::Checkout.is_loose_directory(b".git/objects/ab", Kind::Dir));
    assert!(GitSeal::Shared.is_loose_directory(b"objects/0F", Kind::Dir));
    assert!(!GitSeal::Checkout.is_loose_directory(b".git/objects/ab", Kind::File));
    assert!(!GitSeal::Checkout.is_loose_directory(b".git/objects/abc", Kind::Dir));
    assert!(!GitSeal::Checkout.is_loose_directory(b".git/objects/pack", Kind::Dir));
    assert!(!GitSeal::Checkout.is_loose_directory(b"objects/ab", Kind::Dir));
}
