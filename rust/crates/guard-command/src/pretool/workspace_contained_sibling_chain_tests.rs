//! Two or more runs joined by `&&` after a `cd` below a sibling root.
use super::{contained, fixture, host, reason, worktree_packages};

/// A checkout's own runs, one after another, stay contained below its root.
///
/// An agent steps into a package inside a checkout beside the session and
/// runs that package's test files one after another. The peel recovers a
/// single core, so the list had none and the whole run was reviewed, while
/// the same list after a `cd` to the root itself ran. Both are rejoined and
/// run from the directory the `cd` named, with the sandbox rooted at the
/// repository either way.
#[test]
fn a_list_of_runs_below_a_sibling_root_stays_contained() {
    let (home, main, tree) = fixture();
    let projects = main.parent().unwrap().to_path_buf();
    worktree_packages(&main, &tree);
    for command in [
        format!("cd {0}/scripts && ./report.sh && ls", tree.display()),
        format!(
            "cd {0}/app-report/scripts && node report.mjs && cat out.md",
            projects.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/web && ./node_modules/.bin/report build && ./node_modules/.bin/vite build",
            tree.display()
        ),
        // Each run may bound its own output, which is all the sink leaves in
        // the text the root runs.
        format!(
            "cd {0}/scripts && ./report.sh 2>&1 | head -20 && ./report.sh | tail -5",
            tree.display()
        ),
        // A run in the list may end in any one stage of plain words, which
        // the sink writes back as it was issued. An agent reads a runner's
        // own lines out of a long log this way.
        format!(
            "cd {0}/scripts && ./report.sh 2>&1 | cut -c1-80 && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && ./report.sh 2>&1 | grep -E \"passed\"",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && ls | wc -l",
            tree.display()
        ),
        // A run may pipe through a short chain of such stages, each one
        // screened on its own: filter, then sort, then bound.
        format!(
            "cd {0}/scripts && ./report.sh 2>&1 | grep -E \"passed\" | head -5 && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ls | sort | tail -2 && ./report.sh | grep -v warn | sort | uniq -c",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh 2>&1 | sort -n | tail -5 && ls",
            tree.display()
        ),
        // A run may drop its standard error, as long as a bound follows it.
        format!(
            "cd {0}/scripts && ./report.sh 2>/dev/null | head -20 && ./report.sh",
            tree.display()
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// The list keeps the narrower grammar the root's own list keeps.
///
/// A stage naming a file reads something other than the run's own output, a
/// stage that runs its input as code is not a reader, and a chain longer than
/// a lone pipeline's peel reads is not rejoined, so all of them keep their
/// review. A run naming a path outside the trees the
/// sandbox mounts, a redirection the sink hands no shell, or a second `cd`
/// moving the rest of the list somewhere else, keeps its review too.
#[test]
fn a_list_outside_that_grammar_keeps_its_review() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    let projects = main.parent().unwrap().to_path_buf();
    for command in [
        // A stage naming a file of its own reads more than the run's output.
        format!(
            "cd {0}/scripts && ./report.sh 2>&1 | grep -E \"passed\" out.txt && ./report.sh",
            tree.display()
        ),
        // Any stage in the chain naming a file, running its input, or one
        // stage past the bound keeps the review.
        format!(
            "cd {0}/scripts && ./report.sh | sort | grep -E \"passed\" out.txt && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh | sort | sh && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh | sort | uniq | grep a | head -5 && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh | sort | tee out.txt && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && ./report.sh {1}/plain",
            tree.display(),
            projects.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh > out.txt && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && ./report.sh >> out.txt",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && cd {1}/plain",
            tree.display(),
            projects.display()
        ),
        // The sink rejoins a dropped standard error only under a bound, so a
        // run holding one with no stage after it keeps its review. The parse
        // leaves this redirect out of the segment's words, so the grammar
        // reads it from the segment's own text.
        format!(
            "cd {0}/scripts && ./report.sh 2>/dev/null && ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh && ./report.sh 2>/dev/null",
            tree.display()
        ),
    ] {
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// Two or more runs after a sibling `cd`, the later ones written after a
/// `;`, stay contained below the root.
///
/// An agent that steps into a checkout beside the session and reads two
/// things from it writes the second read after a `;`, so it runs whatever
/// the first one reported. That list had no core and went to review, while
/// the same two steps joined by `&&` ran contained. The sink runs this shape
/// as the text spelled it, `cd` included, with the sandbox rooted at the
/// repository, so a step after the `;` runs there whether or not the `cd`
/// arrived -- and every path it names is read against the root as well as
/// the `cd` target.
#[test]
fn a_sequenced_list_after_a_sibling_cd_stays_contained() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    for command in [
        format!("cd {0}/scripts && ./report.sh; ./report.sh", tree.display()),
        format!("cd {0}/scripts; ./report.sh; ./report.sh", tree.display()),
        format!(
            "cd {0}/scripts && ./report.sh | head; ./report.sh | head -5",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh 2>&1 | head -20; ./report.sh | tail -5",
            tree.display()
        ),
        // The same list from the root itself, and a package script before a
        // read of what it wrote.
        format!("cd {0}; npm run build; ls dist", tree.display()),
        format!("cd {0} && npm run build; ls dist", tree.display()),
        format!("cd {0}/scripts; ./report.sh; ls", tree.display()),
        // A step may read through a short chain of stages before the next.
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh | head | tail -2",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ls | sort | tail -2; which ls",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && wc -l report.sh | sort -n | tail -5; command -v node",
            tree.display()
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A sequenced list keeps the grammar the joined one keeps.
///
/// The `;` buys nothing else: a step naming a path outside the trees the
/// sandbox mounts, a redirection the sink hands no shell, a stage that is
/// not a bound, a second `cd`, or a `||` arm that runs exactly when the step
/// before it failed, all keep their review.
#[test]
fn a_sequenced_list_outside_that_grammar_keeps_its_review() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    let projects = main.parent().unwrap().to_path_buf();
    for command in [
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh {1}/plain",
            tree.display(),
            projects.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh > out.txt",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh | sort | sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh | head | sort | uniq | tail -2",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; cd {1}/plain && ./report.sh",
            tree.display(),
            projects.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh || ./report.sh",
            tree.display()
        ),
    ] {
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// The sink runs a contained sequenced list where the classifier proved it.
///
/// The classifier contains these lists against the sibling root; the sink
/// then asks the peel for the directory and the rejoined runs. When the peel
/// refused the `;`, the sink fell back to the session's own sandbox, which
/// cannot follow the `cd` out of the session, and the contained run of
/// ordinary work exited 126. The peel answers the same directory the `cd`
/// named and keeps each separator as issued, and the core it hands back is
/// contained again when the sink re-authorizes it from that directory.
#[test]
fn a_sequenced_sibling_list_reaches_the_sink_with_its_root() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    let scripts = tree.join("scripts");
    for (command, directory, core) in [
        (
            format!(
                "cd {0} && ./scripts/report.sh 2>&1 | head -20; ./scripts/report.sh --ci 2>&1 | tail -5",
                tree.display()
            ),
            &tree,
            "./scripts/report.sh 2>&1 | head -n 20; ./scripts/report.sh --ci 2>&1 | tail -n 5",
        ),
        (
            format!(
                "cd {0}; ./scripts/report.sh --ci 2>&1 | head -30; ./scripts/report.sh 2>&1 | tail -5",
                tree.display()
            ),
            &tree,
            "./scripts/report.sh --ci 2>&1 | head -n 30; ./scripts/report.sh 2>&1 | tail -n 5",
        ),
        (
            format!("cd {0}; npm run build; ls dist", tree.display()),
            &tree,
            "npm run build; ls dist",
        ),
        (
            format!("cd {0} && npm run build; ls dist", tree.display()),
            &tree,
            "npm run build; ls dist",
        ),
        (
            format!("cd {0}/scripts && ./report.sh; ./report.sh", tree.display()),
            &scripts,
            "./report.sh; ./report.sh",
        ),
        (
            format!(
                "cd {0}/scripts && ./report.sh 2>&1 | head -20; ./report.sh | tail -5",
                tree.display()
            ),
            &scripts,
            "./report.sh 2>&1 | head -n 20; ./report.sh | tail -n 5",
        ),
        (
            format!(
                "cd {0}/scripts && ./report.sh; ./report.sh && ls",
                tree.display()
            ),
            &scripts,
            "./report.sh; ./report.sh && ls",
        ),
        (
            format!(
                "cd {0}/scripts && ./report.sh; ./report.sh | head | tail -2",
                tree.display()
            ),
            &scripts,
            "./report.sh; ./report.sh | head -n 10 | tail -n 2",
        ),
        (
            format!(
                "cd {0}/scripts && ./report.sh 2>&1 | grep -v warn | sort; ls",
                tree.display()
            ),
            &scripts,
            "./report.sh 2>&1 | grep -v warn | sort; ls",
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
        let answer = crate::pretool::contained_wrapper_plan(
            &command,
            main.to_str().unwrap(),
            main.to_str(),
            home.to_str(),
            None,
        );
        let plan = answer
            .plan
            .unwrap_or_else(|| panic!("{command}: {:?}", answer.refusal));
        assert_eq!(&plan.directory, directory, "{command}");
        assert_eq!(plan.core, core, "{command}");
        assert_eq!(
            contained(&reason("omp", &home, &plan.directory, &plan.core)),
            host(),
            "{command}: {}",
            plan.core
        );
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A quoted `|` in a step of a sibling list stays contained.
///
/// The parse splits a list at every pipe the shell acts on, so a `|` left
/// inside a word was quoted or escaped: the alternation of `grep -n
/// "a\|b"`, or `echo "a|b"`. The rejoin refused any word holding one, so
/// reading two things out of a checkout beside the session went to review
/// while the same list with plain words ran. The sink single-quotes the word
/// back whole, which is what it already does for a peeled core. A quoted
/// `;`, `&`, `<` or `>` keeps its review.
#[test]
fn a_quoted_pipe_in_a_sibling_list_stays_contained() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    let scripts = tree.join("scripts");
    for (command, core) in [
        (
            format!(
                "cd {0}/scripts && grep -n \"^a\\|b = \" report.sh | head -2; ./report.sh",
                tree.display()
            ),
            "grep -n '^a\\|b = ' report.sh | head -n 2; ./report.sh",
        ),
        (
            format!(
                "cd {0}/scripts && echo \"a|b\"; ./report.sh",
                tree.display()
            ),
            "echo 'a|b'; ./report.sh",
        ),
        (
            format!(
                "cd {0}/scripts && ./report.sh 2>&1 | grep -E \"passed|failed\"; ls",
                tree.display()
            ),
            "./report.sh 2>&1 | grep -E 'passed|failed'; ls",
        ),
    ] {
        assert_eq!(
            contained(&reason("omp", &home, &main, &command)),
            host(),
            "{command}"
        );
        let answer = crate::pretool::contained_wrapper_plan(
            &command,
            main.to_str().unwrap(),
            main.to_str(),
            home.to_str(),
            None,
        );
        let plan = answer
            .plan
            .unwrap_or_else(|| panic!("{command}: {:?}", answer.refusal));
        assert_eq!(plan.directory, scripts, "{command}");
        assert_eq!(plan.core, core, "{command}");
    }
    for word in ["\"a;b\"", "\"a&b\"", "\"a>b\"", "\"a<b\""] {
        let command = format!("cd {0}/scripts && echo {word}; ./report.sh", tree.display());
        let answer = crate::pretool::contained_wrapper_plan(
            &command,
            main.to_str().unwrap(),
            main.to_str(),
            home.to_str(),
            None,
        );
        assert!(answer.plan.is_none(), "{command}: {:?}", answer.plan);
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A leading assignment the sink cannot write back is not contained.
///
/// The lexer drops quotes, so `CI='a|b'` (an assignment) and `'CI=a|b'` (a
/// command name) reach the sink as the same word and it declines to rejoin
/// either. The classifier admitted the list anyway, which left a review that
/// approving could not clear. Both now refuse it, so the list is reviewed
/// once and an approval runs it.
#[test]
fn a_quoted_leading_assignment_in_a_sibling_list_is_not_contained() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    for command in [
        format!(
            "cd {0}/scripts && CI='a|b' ./report.sh && ls",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && CI='a b' ./report.sh && ls",
            tree.display()
        ),
    ] {
        assert!(
            !contained(&reason("omp", &home, &main, &command)),
            "{command}"
        );
        let answer = crate::pretool::contained_wrapper_plan(
            &command,
            main.to_str().unwrap(),
            main.to_str(),
            home.to_str(),
            None,
        );
        assert!(answer.plan.is_none(), "{command}: {:?}", answer.plan);
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// The peel rejoins only the grammar the classifier contains.
#[test]
fn a_sequenced_sibling_list_outside_that_grammar_is_not_rejoined() {
    let (home, main, tree) = fixture();
    worktree_packages(&main, &tree);
    for command in [
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh > out.txt",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh | head | sort | uniq | tail -2",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh | sort | tee out.txt",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh || ./report.sh",
            tree.display()
        ),
        format!(
            "cd {0}/scripts && ./report.sh; ./report.sh | sh",
            tree.display()
        ),
    ] {
        let answer = crate::pretool::contained_wrapper_plan(
            &command,
            main.to_str().unwrap(),
            main.to_str(),
            home.to_str(),
            None,
        );
        assert!(answer.plan.is_none(), "{command}: {:?}", answer.plan);
    }
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}
