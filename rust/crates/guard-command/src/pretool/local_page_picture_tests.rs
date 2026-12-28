use super::exact_local_page_picture;
use crate::pretool::PathContext;

/// A checkout with Playwright installed, below a home with a plain name.
fn project() -> tempfile::TempDir {
    let home = tempfile::Builder::new()
        .prefix("guard-picture")
        .tempdir()
        .unwrap();
    let project = home.path().join("project");
    for directory in [".git", "shots", "node_modules/.bin"] {
        std::fs::create_dir_all(project.join(directory)).unwrap();
    }
    std::fs::write(project.join("node_modules/.bin/playwright"), "").unwrap();
    home
}

fn proven(home: &tempfile::TempDir, command: &str) -> bool {
    let cwd = home.path().join("project");
    let context = PathContext {
        home_dir: home.path().to_str(),
        cwd: cwd.to_str(),
        ..PathContext::default()
    };
    let request = serde_json::from_value(serde_json::json!({ "command": command })).unwrap();
    let command = crate::parse_command(&request).unwrap();
    exact_local_page_picture(&command, context)
}

const LAUNCHES: [&str; 5] = [
    "npx playwright",
    "npx --no-install playwright",
    "bunx playwright",
    "pnpm exec playwright",
    "node_modules/.bin/playwright",
];

#[test]
fn a_picture_of_a_local_page_is_proven_through_every_launcher() {
    let home = project();
    for launch in LAUNCHES {
        for words in [
            "screenshot http://localhost:4173/ shots/home.png",
            "screenshot --full-page --viewport-size=1280,720 http://127.0.0.1:4173/a shots/a.png",
            "screenshot --wait-for-timeout 500 --browser firefox http://localhost:3000 home.jpg",
            "pdf http://localhost:4173/report shots/report.pdf",
            "screenshot --wait-for-selector '[data-ready]' http://localhost:4173/ shots/home.png",
            "screenshot --wait-for-selector=\"[data-ready]\" http://localhost:4173/ shots/home.png",
        ] {
            let command = format!("{launch} {words}");
            assert!(proven(&home, &command), "{command}");
        }
    }
}

#[test]
fn another_page_another_place_or_a_saved_sign_in_is_not_proven() {
    let home = project();
    for launch in LAUNCHES {
        for words in [
            "screenshot https://docs.example.test/ shots/home.png",
            "screenshot http://localhost.example.test/ shots/home.png",
            "screenshot http://localhost@docs.example.test/ shots/home.png",
            "screenshot file:///etc/hosts shots/home.png",
            "screenshot site/index.html shots/home.png",
            "screenshot http://localhost:4173/ ../../home.png",
            "screenshot http://localhost:4173/ .git/hooks/pre-commit",
            "screenshot http://localhost:4173/ shots/home.sh",
            "screenshot http://localhost:4173/",
            "screenshot http://localhost:4173/ shots/a.png shots/b.png",
            "screenshot --load-storage=state.json http://localhost:4173/ shots/home.png",
            "screenshot --save-storage state.json http://localhost:4173/ shots/home.png",
            "screenshot --save-har=out.har http://localhost:4173/ shots/home.png",
            "screenshot --user-data-dir=profile http://localhost:4173/ shots/home.png",
            "screenshot --channel=chrome http://localhost:4173/ shots/home.png",
            "screenshot --proxy-server=http://proxy.example.test http://localhost:4173/ a.png",
            "screenshot --lang=* http://localhost:4173/ shots/home.png",
            "screenshot --wait-for-selector [a-z] http://localhost:4173/ shots/home.png",
            "screenshot --wait-for-selector ''[a-z]'' http://localhost:4173/ shots/home.png",
            "screenshot --lang '[a-z]' --device [a-z] http://localhost:4173/ shots/home.png",
            "screenshot --device i?hone http://localhost:4173/ shots/home.png",
            "screenshot --lang {en,de} http://localhost:4173/ shots/home.png",
            "codegen http://localhost:4173/",
            "open http://localhost:4173/",
            "install chromium",
            "screenshot http://localhost:4173/ shots/home.png && curl https://docs.example.test",
            "screenshot http://localhost:4173/ shots/home.png > .bashrc",
        ] {
            let command = format!("{launch} {words}");
            assert!(!proven(&home, &command), "{command}");
        }
    }
}

#[test]
fn a_copy_that_is_not_installed_or_a_named_version_is_not_proven() {
    let home = project();
    let words = "screenshot http://localhost:4173/ shots/home.png";
    for launch in [
        "npx playwright@latest",
        "npx --yes playwright",
        "npx --package other playwright",
        "pnpm dlx playwright",
        "NODE_OPTIONS=--require=./x.js npx playwright",
        "other/node_modules/.bin/playwright",
    ] {
        let command = format!("{launch} {words}");
        assert!(!proven(&home, &command), "{command}");
    }
    std::fs::remove_file(home.path().join("project/node_modules/.bin/playwright")).unwrap();
    for launch in LAUNCHES {
        let command = format!("{launch} {words}");
        assert!(!proven(&home, &command), "{command}");
    }
}
