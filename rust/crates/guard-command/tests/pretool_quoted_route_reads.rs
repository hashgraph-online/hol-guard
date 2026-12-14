#![cfg(unix)]

//! Reads, searches and `find` walks of route folders spelled with quotes or
//! backslashes.
//!
//! `'app/docs/[[...slug]]/page.tsx'` and `app/docs/\[\[...slug\]\]/page.tsx`
//! both hand the program that one optional catch-all route file: no shell
//! globs a quoted or escaped bracket. Unquoted, `[.` would open a collating
//! symbol, so the class proof refused the word even when it was quoted.
//! `find` opens its start folder by name, so `find 'app/blog/[slug]'` walks
//! that route folder, screened as `ls -R` of it would be.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn fixture() -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-quoted-route-reads")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let app = home.join("storefront");
    std::fs::create_dir_all(app.join(".git")).unwrap();
    for file in [
        "app/docs/[[...slug]]/page.tsx",
        "app/blog/[slug]/page.tsx",
        "app/blog/[slug]/post-body.tsx",
        "app/(group)/overview/page.tsx",
    ] {
        write(app.join(file), "export default function Page() {}\n");
    }
    // A route that keeps a local environment file beside its component.
    write(app.join("app/admin/[id]/page.tsx"), "export default 1;\n");
    write(app.join("app/admin/[id]/.env"), "MODE=fixture\n");
    write(app.join(".gitignore"), ".env\n");
    Fixture { root, home }
}

fn decision(f: &Fixture, command: &str) -> PreToolResultV1 {
    let cwd = f.home.join("storefront");
    evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        f.home.to_str(),
        cwd.to_str(),
    )
}

#[test]
fn a_quoted_or_escaped_route_folder_is_read_by_its_name() {
    let f = fixture();
    let refused: Vec<String> = [
        "head -20 'app/docs/[[...slug]]/page.tsx'",
        "cat app/docs/\\[\\[...slug\\]\\]/page.tsx",
        "tail -5 \"app/docs/[[...slug]]/page.tsx\"",
        "rg -n export 'app/docs/[[...slug]]/page.tsx'",
        "grep -rn export app/docs/\\[\\[...slug\\]\\]",
        "cat app/blog/\\[slug\\]/page.tsx",
        "head -5 app/\\(group\\)/overview/page.tsx",
        "find 'app/blog/[slug]' -name '*.tsx'",
        "find app/blog/\\[slug\\] -type f",
        "find 'app/docs/[[...slug]]' -type f",
        "find app/blog/[slug] -type f -name '*.tsx'",
    ]
    .iter()
    .map(|command| (command, decision(&f, command)))
    .filter(|(_, result)| result.minimum_action != "allow")
    .map(|(command, result)| format!("{command}: {} {}", result.reason_code, result.reason))
    .collect();
    assert!(refused.is_empty(), "{refused:#?}");
}

#[test]
fn a_route_folder_that_could_reach_something_else_keeps_its_review() {
    let f = fixture();
    let allowed: Vec<&str> = [
        // The walk reaches the route's environment file.
        "find 'app/admin/[id]' -type f",
        "find app/admin/\\[id\\] -name '*'",
        "cat 'app/admin/[id]/.env'",
        // `find` acts on what it walks.
        "find app/blog/\\[slug\\] -delete",
        "find 'app/blog/[slug]' -exec rm {} \\;",
        // A quoted `*` is still not a route file.
        "cat 'app/*/page.tsx'",
        "cat 'app/docs/[[...slug]]/../../../../.ssh/id_rsa'",
        "cat app/docs/\\[\\[...slug\\]\\]/page.tsx; rm -rf ~/notes",
        "find 'app/blog/[slug]' -type f; rm -rf ~/notes",
    ]
    .into_iter()
    .filter(|command| decision(&f, command).minimum_action == "allow")
    .collect();
    assert!(allowed.is_empty(), "{allowed:#?}");
}
