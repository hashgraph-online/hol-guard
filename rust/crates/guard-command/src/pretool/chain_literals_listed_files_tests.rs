use super::names::Names;
use super::words::{listing, only_reads};
use super::xargs::piped;

fn words(text: &str) -> Vec<String> {
    text.split(' ').map(str::to_owned).collect()
}

#[test]
fn a_listing_names_the_search_that_reads_its_files() {
    for (body, content) in [
        ("grep -rln TODO src", "grep -rn TODO src"),
        (
            "grep -rl TODO src --include='*.md'",
            "grep -r TODO src --include='*.md'",
        ),
        ("rg -l 'a b' src docs | head -1", "rg 'a b' src docs"),
        ("rg --files-with-matches a src", "rg a src"),
        ("rg -ll a src", "rg a src"),
        // A value after `=` is not a run of flags.
        ("rg -l a src -g='*.log'", "rg a src -g='*.log'"),
        ("rg -l --color never a src", "rg --color never a src"),
        ("grep -rl --color=auto a src", "grep -r --color=auto a src"),
        ("find docs -name '*.md' | head -1", "grep -rn . 'docs'"),
        (
            "find docs -type f -name '*.md' | sort | tail -n 2",
            "grep -rn --include='*.md' . 'docs'",
        ),
        (
            "git ls-files src | grep -v test | head -3",
            "grep -rn . 'src'",
        ),
        (
            "git grep -l TODO -- src 2>/dev/null | head -1",
            "grep -rn . 'src'",
        ),
        ("ls -t docs/*.md | head -1", "grep -n . docs/*.md"),
    ] {
        assert_eq!(listing(body).expect(body).content, content, "{body}");
    }
}

#[test]
fn a_listing_that_prints_anything_but_whole_names_is_refused() {
    for body in [
        "grep -rn TODO src",
        "grep -rl TODO",
        "grep -rl --color=always TODO src",
        "grep -rl --color TODO src",
        "rg -l --color=always TODO src",
        "rg -l --color always TODO src",
        "grep -rlZ TODO src",
        "grep '-rl' TODO src",
        // The flags of `-ll` and `--files-with-matches` in another spelling.
        "grep -r -l'l' TODO src",
        "grep -r -\\l TODO src",
        "grep -r --'files-with-matches' TODO src",
        "rg -l0 TODO src",
        "ls docs | head -1",
        "ls docs/* | head -1",
        "ls -la docs/*.md",
        "ls -R docs/*.md",
        "ls */guide/*.md",
        "find docs -name '*.md' -print0",
        "find docs -name '*.md' -exec echo {} +",
        "find docs -name '*.md' -printf '%f'",
        "git ls-files -s src",
        "git ls-files '*.md'",
        "git ls-files -z src | head -1",
        "git grep -l TODO",
        "git grep -n TODO -- src",
        "grep -rl TODO src | cut -c1-3",
        "grep -rl TODO src | sed s/a/b/",
        "grep -rl TODO src | head -1 docs/a.md",
        "grep -rl TODO src | grep -o a",
        "grep -rl TODO src; echo .env",
        "grep -rl TODO src && echo .env",
        "grep -rl TODO $D",
        "grep -rl TODO src > out",
        "grep -rl --exclude -l TODO src",
        "rg -l -g -l TODO src",
        "cat docs/list.txt",
        "echo .env",
    ] {
        assert!(listing(body).is_none(), "{body}");
    }
}

#[test]
fn a_listing_that_picks_credential_names_is_refused() {
    for body in [
        "find src -name '*password*'",
        "find src -name \"*password*\" | head -3",
        "find src -type f -iname '*secret*'",
        "find src -path '*/credentials/*' -type f",
        "find src -type f -name '.env*'",
        "grep -rl TODO src --include='*password*'",
        "rg -l TODO src -g '*password*'",
        "rg -l TODO src --glob='.env*'",
        "git ls-files src | grep password",
        "git ls-files src | grep -i 'pass.*word\\|password'",
        "find src -type f | grep '\\.env'",
        "ls -t src/*.password | head -1",
    ] {
        assert!(listing(body).is_none(), "{body}");
    }
    // The text a search looks for in files says nothing about their names.
    assert!(listing("grep -rl password src").is_some());
}

#[test]
fn a_chain_step_that_can_write_is_not_a_read() {
    for read in [
        "cat a 2>/dev/null",
        "sed -n 1,20p a",
        "sed -n '/fixture/p' a",
        "sed 's/a/b/g' a",
        "sort -u a",
        "git log --oneline -3",
        "n=3",
        "echo '>' a",
    ] {
        assert!(only_reads(&words(read)), "{read}");
    }
    for write in [
        "cat a > b",
        "echo a>>b",
        "sed -i s/a/b/ a",
        "sed -n '/a/w/p' a",
        "sed 's/a/b/w' a",
        "sed '1,2pw' a",
        "sort -o b a",
        "sort -uo b a",
        "sort --output=b a",
        "uniq a b",
        "git diff --output=b",
        "git grep -Oless a",
        "git checkout b",
        "rg --pre b a src",
        "rg -nz a src",
        "date -s now",
        "find src -delete",
        "find src -fprint b",
        "tee b",
        "touch b",
        "cd src",
        "PATH=b",
        "n=$x",
        "n=3 cat a",
    ] {
        assert!(!only_reads(&words(write)), "{write}");
    }
}

#[test]
fn an_xargs_stage_says_where_the_names_go() {
    let stages = |text: &str| text.split(" | ").map(words).collect::<Vec<_>>();
    assert_eq!(super::APPENDED.trim_start(), super::fanout::PLACEHOLDER);
    for (text, child, marked) in [
        ("ls a/*.md | xargs wc -l", 1, None),
        ("ls a/*.md | head -3 | xargs -n1 -P 4 basename", 4, None),
        ("ls a/*.md | xargs -r --max-args=2 cat", 3, None),
        ("ls a/*.md | xargs -I{} head -3 {}", 2, Some(vec![4])),
        ("ls a/*.md | xargs -I '%' grep x '%'", 3, Some(vec![5])),
    ] {
        let piped = piped(&stages(text)).expect(text);
        assert_eq!((piped.child, piped.marked), (child, marked), "{text}");
        assert!(!piped.null_separated, "{text}");
        assert_eq!(piped.needs_names, text.contains(" -r "), "{text}");
    }
    assert!(
        piped(&stages("git ls-files -z a | xargs -0 wc"))
            .unwrap()
            .null_separated
    );
    for text in [
        "xargs wc -l",
        "ls a/*.md | xargs",
        "ls a/*.md | xargs -a list cat",
        "ls a/*.md | xargs -p cat",
        "ls a/*.md | xargs -d, cat",
        "ls a/*.md | xargs -I{} cat a",
        "ls a/*.md | xargs -n2 -I{} cat {}",
        "ls a/*.md | xargs -I{} -n 2 cat {}",
        "ls a/*.md | xargs -I{} -L1 cat {}",
        "ls a/*.md | xargs --max-args=2 -I{} cat {}",
        "ls a/*.md | xargs -I{} cat {}.bak",
        "ls a/*.md | xargs -n $x cat",
    ] {
        assert!(piped(&stages(text)).is_none(), "{text}");
    }
}

/// A directory of `files`, removed when the test ends.
struct Tree(std::path::PathBuf);

impl Tree {
    fn new(label: &str, files: &[&str]) -> Self {
        let root =
            std::env::temp_dir().join(format!("guard-listed-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for file in files {
            let path = root.join("src").join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "fixture\n").unwrap();
        }
        Self(root)
    }

    fn plain(&self, body: &str, split: bool) -> bool {
        let base = &self.0;
        let listing = listing(body).unwrap();
        let names = Names {
            base,
            split,
            escaped: listing.escaped,
            index: &std::cell::OnceCell::new(),
        };
        names.plain(&listing)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_name_the_shell_would_split_or_match_needs_quotes() {
    let body = "grep -rl a src";
    for (label, file, bare, quoted) in [
        ("plain", "app/main.rs", true, true),
        ("hidden", ".config/a.toml", true, true),
        ("group", "app/(group)/page.tsx", true, true),
        ("slug", "items/[slug]/page.tsx", true, true),
        ("rest", "items/[[...path]].tsx", true, true),
        ("blank", "notes of today.md", false, true),
        ("bracket", "a[bc].md", false, true),
        ("option", "x/-rf", false, false),
        ("extended", "x/@(a).md", false, true),
    ] {
        let tree = Tree::new(label, &[file]);
        assert_eq!(tree.plain(body, true), bare, "{file}");
        assert_eq!(tree.plain(body, false), quoted, "{file} quoted");
    }
    // `[slug]` as a pattern matches a folder named with one of its letters.
    let tree = Tree::new("match", &["items/[slug]/page.tsx", "items/s/page.tsx"]);
    assert!(!tree.plain(body, true));
    assert!(tree.plain(body, false));
}

#[test]
fn ls_of_a_pattern_needs_files_only() {
    let tree = Tree::new("flat", &["a.md", "guide/deep name.md"]);
    assert!(tree.plain("ls src/*.md", true));
    let tree = Tree::new("folder", &["a.md", "b.md/package.json"]);
    assert!(!tree.plain("ls src/*.md", true));
    assert!(!tree.plain("ls src/*.md", false));
}

#[cfg(unix)]
#[test]
fn a_link_a_listing_would_print_is_refused() {
    let tree = Tree::new("link", &["a.md"]);
    for arguments in [&["init", "--quiet"][..], &["add", "src"]] {
        let mut command = std::process::Command::new("git");
        for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
            command.env_remove(name);
        }
        let status = command.arg("-C").arg(&tree.0).args(arguments).status();
        assert!(status.unwrap().success(), "git {arguments:?}");
    }
    assert!(tree.plain("git ls-files src", false));
    std::os::unix::fs::symlink("/etc/hosts", tree.0.join("src/b.md")).unwrap();
    assert!(!tree.plain("ls src/*.md", true));
    assert!(!tree.plain("find src -name '*.md'", true));
    assert!(!tree.plain("git ls-files src", false));
    // A recursive search does not follow it, so it is never printed.
    assert!(tree.plain("grep -rl a src", true));
}
