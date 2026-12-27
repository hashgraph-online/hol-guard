use super::*;
use crate::browser_secrets::tests::{FakeKeychain, SITE, VALUE};

struct Typed {
    interactive: bool,
    text: std::io::Result<String>,
}

impl Input for Typed {
    fn interactive(&self) -> bool {
        self.interactive
    }

    fn hidden(&mut self) -> std::io::Result<Zeroizing<String>> {
        match &self.text {
            Ok(text) => Ok(Zeroizing::new(text.clone())),
            Err(error) => Err(error.kind().into()),
        }
    }

    fn piped(&mut self) -> std::io::Result<Zeroizing<String>> {
        self.hidden()
    }
}

fn typed(text: &str) -> Typed {
    Typed {
        interactive: true,
        text: Ok(text.to_owned()),
    }
}

/// Exit code, standard output and standard error.
fn call(
    home: &Path,
    keychain: &FakeKeychain,
    words: &[&str],
    mut input: Typed,
) -> (i32, String, String) {
    let mut argv = vec![format!("--guard-home={}", home.display()), WORD.to_owned()];
    argv.extend(words.iter().map(|word| (*word).to_owned()));
    assert!(is_secret(&argv));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&argv, keychain, &mut input, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn add_list_and_remove_never_print_the_value() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    let add = ["add", "shop", "--site", "shop.example.test"];
    let (code, out, err) = call(home.path(), &keychain, &add, typed(VALUE));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Saved shop for https://shop.example.test."));
    assert!(out.contains("{{guard:shop}}"));
    assert!(!out.contains(VALUE) && !err.contains(VALUE));
    assert_eq!(keychain.records.borrow().len(), 1);

    let (code, out, _) = call(home.path(), &keychain, &["list", "--json"], typed(""));
    assert_eq!(code, 0);
    assert!(!out.contains(VALUE));
    let listed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(listed["secrets"][0]["name"], "shop");
    assert_eq!(listed["secrets"][0]["site"], SITE);
    assert_eq!(listed["secrets"][0]["approved"], false);

    let (code, out, _) = call(home.path(), &keychain, &["remove", "shop"], typed(""));
    assert_eq!((code, out.as_str()), (0, "Removed shop.\n"));
    assert!(keychain.records.borrow().is_empty());
}

#[test]
fn a_piped_value_loses_its_line_ending_only() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    let mut input = typed(" spaced out value \r\n");
    input.interactive = false;
    let add = ["add", "shop", "--site", SITE, "--value-stdin"];
    assert_eq!(call(home.path(), &keychain, &add, input).0, 0);
    let saved = secrets::read(home.path(), &keychain, "shop")
        .unwrap()
        .unwrap();
    assert_eq!(saved.value.as_str(), " spaced out value ");
}

#[test]
fn a_value_given_as_an_argument_is_refused_and_not_repeated() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    for words in [
        vec!["add", "shop", "hunter2hunter2", "--site", SITE],
        vec!["add", "shop", "--site", SITE, "--hunter2hunter2"],
        vec!["add", "shop", "--site", SITE, "--value=hunter2hunter2"],
    ] {
        let (code, out, err) = call(home.path(), &keychain, &words, typed(VALUE));
        assert_eq!(code, 2);
        assert!(!out.contains("hunter2") && !err.contains("hunter2"));
    }
    assert!(keychain.records.borrow().is_empty());
}

#[test]
fn what_cannot_be_saved_is_refused_with_its_reason() {
    let home = tempfile::tempdir().unwrap();
    let mut keychain = FakeKeychain::default();
    let add = ["add", "shop", "--site", SITE];
    let cancelled = Typed {
        interactive: true,
        text: Err(std::io::ErrorKind::Interrupted.into()),
    };
    let mut no_terminal = typed(VALUE);
    no_terminal.interactive = false;
    for (words, input, code) in [
        (
            vec!["add", "Shop", "--site", SITE],
            typed(VALUE),
            "invalid_name",
        ),
        (
            vec!["add", "shop", "--site", "file:///x"],
            typed(VALUE),
            "invalid_site",
        ),
        (add.to_vec(), typed("short"), "invalid_value"),
        (add.to_vec(), typed("two lines\nof text"), "invalid_value"),
        (add.to_vec(), cancelled, "cancelled"),
        (add.to_vec(), no_terminal, "terminal_required"),
    ] {
        let (exit, _, err) = call(home.path(), &keychain, &words, input);
        assert_eq!(exit, 2);
        assert!(err.contains(code), "{code}: {err}");
    }
    assert!(keychain.records.borrow().is_empty());

    assert_eq!(call(home.path(), &keychain, &add, typed(VALUE)).0, 0);
    let (_, _, err) = call(home.path(), &keychain, &add, typed(VALUE));
    assert!(err.contains("browser_secret_exists"));

    keychain.broken = true;
    let bank = ["add", "bank", "--site", SITE];
    let (exit, _, err) = call(home.path(), &keychain, &bank, typed(VALUE));
    assert_eq!(exit, 2);
    assert!(err.contains("The system keychain refused."));
}

#[test]
fn a_command_line_that_makes_no_sense_shows_the_usage() {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    for words in [
        vec![],
        vec!["get", "shop"],
        vec!["add", "shop"],
        vec!["list", "--site", SITE],
        vec!["remove"],
    ] {
        let (code, _, err) = call(home.path(), &keychain, &words, typed(""));
        assert_eq!(code, 2);
        assert!(err.starts_with(USAGE), "{err}");
    }
    let (code, out, _) = call(home.path(), &keychain, &["--help"], typed(""));
    assert_eq!((code, out.as_str()), (0, HELP));
}

#[test]
fn agents_may_sign_in_unless_the_person_or_a_pipe_says_otherwise() {
    let typed_in = ["add", "shop", "--site", "shop.example.test"];
    let asks_first = ["add", "shop", "--site", "shop.example.test", "--ask-first"];
    let piped = [
        "add",
        "shop",
        "--site",
        "shop.example.test",
        "--value-stdin",
    ];
    for (words, interactive, sign_in) in [
        (&typed_in[..], true, true),
        (&asks_first[..], true, false),
        (&piped[..], false, false),
    ] {
        let home = tempfile::tempdir().unwrap();
        let keychain = FakeKeychain::default();
        let input = Typed {
            interactive,
            text: Ok(VALUE.to_owned()),
        };
        let (code, out, err) = call(home.path(), &keychain, words, input);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.contains("without asking"), sign_in, "{out}");
        assert_eq!(out.contains("asks the first time"), !sign_in, "{out}");
        let (_, out, _) = call(home.path(), &keychain, &["list", "--json"], typed(""));
        let listed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(listed["secrets"][0]["sign_in"], sign_in);
    }
}
