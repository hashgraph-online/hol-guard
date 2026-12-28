//! Which remotes of a clone show that its commits are kept somewhere else.
#![cfg(unix)]

use super::tests::Bench;

/// The remote branches of a clone say nothing when its remote is a folder.
#[test]
fn a_clone_of_a_folder_on_this_machine_is_asked_about() {
    let bench = Bench::new();
    bench.clone("build/inner");
    assert!(!bench.asks("build"));
    let near = ["remote", "add", "near", "../../../source"];
    bench.git("build/inner", &near);
    assert!(bench.asks("build"));
    bench.git("build/inner", &["remote", "remove", "near"]);
    assert!(!bench.asks("build"));
    bench.git("build/inner", &["config", "remote.origin.url", "/one"]);
    assert!(bench.asks("build"));
}

/// SwiftPM keeps a mirror of each package beside the checkouts it makes of it.
#[test]
fn a_clone_of_a_mirror_counts_as_its_remote_does() {
    let bench = Bench::new();
    bench.checkout("../source");
    let path = |name: &str| bench.repo.join(name).to_str().unwrap().to_owned();
    let (source, mirror, copy) = (
        path("../source"),
        path("build/repositories/one"),
        path("build/checkouts/one"),
    );
    bench.git("", &["clone", "--quiet", "--mirror", &source, &mirror]);
    let shared = ["clone", "--quiet", "--shared", &mirror, &copy];
    bench.git("", &shared);
    bench.git(&copy, &["checkout", "--quiet", "--detach"]);
    assert!(bench.asks("build"), "a mirror of a folder");
    let url = ["config", "remote.origin.url", "https://example.com/one"];
    bench.git(&mirror, &url);
    assert!(!bench.asks("build"));
    bench.git(&mirror, &["config", "remote.origin.mirror", "false"]);
    assert!(bench.asks("build"), "a repository of its own");
}

/// A clone of one release names its source alone. One on this machine may keep
/// its data in the removed folder, so only another machine counts.
#[test]
fn a_release_cloned_on_this_machine_is_asked_about() {
    let bench = Bench::new();
    bench.checkout("../source");
    bench.git("../source", &["tag", "v1"]);
    let source = format!("file://{}", bench.repo.join("../source").display());
    let clone = ["clone", "--quiet", "--depth", "1", "--branch", "v1"];
    let words = [&clone[..], &[source.as_str(), "build/release"]].concat();
    bench.git("", &words);
    assert!(bench.asks("build"));
    let log = bench.repo.join("build/release/.git/logs/HEAD");
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains(&source), "{text}");
    for (from, asks) in [
        ("https://example.com/one.git", false),
        ("git@example.com:one.git", false),
        ("FILE:///one", true),
        ("/one:two", true),
        ("C:/one", true),
        ("one", true),
        ("ssh://git@example.com:22/one", false),
        ("https://203.0.113.7/one", false),
        ("git://127.0.0.1:9418/one", true),
        ("git://user@127.0.0.1/one", true),
        ("http://LOCALHOST:80/one", true),
        ("http://one.localhost./one", true),
        ("http://[::1]:80/one", true),
        ("http://[::ffff:127.0.0.1]/one", true),
        ("http://0.0.0.0/one", true),
        ("http://127.1/one", true),
        ("http://0x7f000001/one", true),
        ("http://2130706433/one", true),
        ("ssh:///one", true),
        ("git@localhost:one", true),
        ("git@[::1]:one", true),
        ("ext::cat one", true),
        ("other://example.com/one", true),
    ] {
        std::fs::write(&log, text.replace(&source, from)).unwrap();
        assert_eq!(bench.asks("build"), asks, "{from}");
    }
}

/// Every branch a fetch without a remote brought in is somewhere else too.
#[test]
fn every_fetched_commit_counts_as_kept_elsewhere() {
    let bench = Bench::new();
    bench.checkout("../source");
    bench.git("../source", &["checkout", "--quiet", "-b", "side"]);
    bench.put("../source/kept.txt", "2");
    bench.git("../source", &["commit", "--quiet", "-am", "two"]);
    bench.git("../source", &["branch", "third", "HEAD~1"]);
    std::fs::create_dir_all(bench.repo.join("build/fetched")).unwrap();
    bench.git("build/fetched", &["init", "--quiet"]);
    let source = bench.repo.join("../source");
    let fetch = ["fetch", "--quiet", source.to_str().unwrap()];
    bench.git("build/fetched", &[&fetch[..], &["third", "side"]].concat());
    bench.git("build/fetched", &["checkout", "--quiet", "FETCH_HEAD"]);
    assert!(bench.asks("build"), "fetched from this machine");
    bench.name_a_server_for("build/fetched");
    assert!(!bench.asks("build"));
    let tip = [
        "fetch",
        "--quiet",
        source.to_str().unwrap(),
        "third",
        "side",
    ];
    bench.git("build/fetched", &tip);
    let fetched = std::fs::read_to_string(bench.repo.join("build/fetched/.git/FETCH_HEAD"));
    let fetched = fetched.unwrap();
    let last = fetched.lines().last().unwrap().split('\t').next().unwrap();
    bench.git("build/fetched", &["checkout", "--quiet", last]);
    bench.name_a_server_for("build/fetched");
    assert!(!bench.asks("build"));
}
