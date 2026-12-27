use super::super::project_tests::{project, prompt_map, ON};

/// A module Guard's secret check keeps out whole, for a line that reads like
/// a credential assigned in code, with the definition a prompt asks about
/// further down.
fn lexer() -> String {
    let held = concat!("to", "ken = 'stream.current-Xv9Rt4Kp8Wz'");
    format!(
        "class TokenStreamIterator:\n    def __next__(self):\n        {held}\n        \
return self\n\n\ndef get_lexer(environment):\n    \"\"\"Return a lexer.\"\"\"\n    \
return Lexer(environment)\n"
    )
}

/// The map gives the lines of a named definition in a file Guard keeps out
/// for what it holds, and none of the file's text, so the agent opens those
/// lines instead of searching the project for it. Before, the map had
/// nothing for it.
#[test]
fn a_named_definition_in_a_withheld_file_is_placed_by_its_lines() {
    let text = lexer();
    let list = [
        ("src/lexer.py", text.as_str()),
        ("src/utils.py", "def helper():\n    return 1\n"),
    ];
    let (home, _project, root) = project(ON, &list);
    let map = prompt_map(home.path(), &root, "Where is `get_lexer` defined?").unwrap();
    assert!(map.contains("src/lexer.py:7-9 get_lexer"), "{map}");
    assert!(map.contains("keeps out of this context"), "{map}");
    assert!(!map.contains("stream.current"), "{map}");
    assert!(!map.contains("Return a lexer"), "{map}");
    let (home, _project, root) = project("", &list);
    let off = prompt_map(home.path(), &root, "Where is `get_lexer` defined?");
    assert_eq!(off, None);
}

/// A file the checks refuse by its path, such as `.env` or one under
/// `secrets/`, is never read, even to place a definition.
#[test]
fn a_file_refused_by_its_path_is_not_placed() {
    let text = lexer();
    let list = [
        ("secrets/lexer.py", text.as_str()),
        ("src/utils.py", "def helper():\n    return 1\n"),
    ];
    let (home, _project, root) = project(ON, &list);
    let map = prompt_map(home.path(), &root, "Where is `get_lexer` defined?");
    assert!(
        map.as_ref().is_none_or(|map| !map.contains("lexer.py")),
        "{map:?}"
    );
}

/// With no named definition in the withheld file, its unfinished functions
/// are not listed in their place: they need not be what the prompt means.
#[test]
fn an_unnamed_function_in_a_withheld_file_is_not_placed() {
    let text = lexer() + "\n\ndef pending_step():\n    raise NotImplementedError\n";
    let list = [
        ("src/lexer.py", text.as_str()),
        ("src/utils.py", "def helper():\n    return 1\n"),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Add a `missing_name` helper to `src/lexer.py`.";
    let map = prompt_map(home.path(), &root, prompt);
    assert!(
        map.as_ref().is_none_or(|map| !map.contains("pending_step")),
        "{map:?}"
    );
}

/// A definition whose name reads as the same word but is spelled another
/// way is not the one the prompt names.
#[test]
fn a_definition_spelled_another_way_is_not_placed() {
    let text = lexer().replace("get_lexer", "getLexer");
    let list = [
        ("src/lexer.py", text.as_str()),
        ("src/utils.py", "def helper():\n    return 1\n"),
    ];
    let (home, _project, root) = project(ON, &list);
    let map = prompt_map(home.path(), &root, "Where is `get_lexer` defined?");
    assert!(
        map.as_ref().is_none_or(|map| !map.contains("getLexer")),
        "{map:?}"
    );
}

/// A file that spells the name another way does not keep the one that spells
/// it as written from being placed.
#[test]
fn a_definition_spelled_as_written_is_placed_beside_one_spelled_another_way() {
    let list = [
        ("src/a.py", lexer().replace("get_lexer", "getLexer")),
        ("src/b.py", lexer()),
    ];
    let list: Vec<(&str, &str)> = list
        .iter()
        .map(|(path, text)| (*path, text.as_str()))
        .collect();
    let (home, _project, root) = project(ON, &list);
    let map = prompt_map(home.path(), &root, "Where is `get_lexer` defined?").unwrap_or_default();
    assert!(map.contains("src/b.py:7-9 get_lexer"), "{map}");
    assert!(!map.contains("getLexer"), "{map}");
}

/// A docstring the prompt quotes, wrapped over two lines in a file Guard keeps
/// out, places the method holding it by its lines. Before, the map listed
/// other files that use the quote's words, and the agent answered with one.
#[test]
fn a_quote_only_a_withheld_file_holds_places_its_definition() {
    let held = concat!("to", "ken = 'stream.current-Xv9Rt4Kp8Wz'");
    let lexer = format!(
        "class Lexer:\n    def __next__(self):\n        {held}\n        return self\n\n    \
def _normalize_newlines(self, value):\n        \"\"\"Replace all newlines with the configured \
sequence in strings\n        and template data.\n        \"\"\"\n        return value\n"
    );
    let compiler = "class CodeGenerator:\n    def newline(self):\n        \
\"\"\"Add a newline to the configured output.\"\"\"\n        self.write(\"\\n\")\n";
    let list = [
        ("src/lexer.py", lexer.as_str()),
        ("src/compiler.py", compiler),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Question, no code changes: which function does this? \"Replace all newlines \
with the configured sequence in strings and template data.\" Reply with its file path and \
function name.";
    let map = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(
        map.contains("src/lexer.py:6-10 Lexer._normalize_newlines"),
        "{map}"
    );
    assert!(!map.contains("stream.current"), "{map}");
}

/// A quoted sentence a withheld module's docstring repeats still places the
/// function whose docstring holds it: the module docstring is in no
/// definition, so the next match is tried.
#[test]
fn a_quote_repeated_outside_a_definition_places_the_one_inside() {
    let held = concat!("to", "ken = 'stream.current-Xv9Rt4Kp8Wz'");
    let lexer = format!(
        "\"\"\"Strip trailing spaces from every template line.\"\"\"\n\n\
class Lexer:\n    def __next__(self):\n        {held}\n        return self\n\n    \
def _strip(self, value):\n        \"\"\"Strip trailing spaces from every template line.\"\"\"\n        \
return value\n"
    );
    let list = [
        ("src/lexer.py", lexer.as_str()),
        ("src/utils.py", "def helper():\n    return 1\n"),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Question, no code changes: which function does this? \"Strip trailing spaces \
from every template line.\" Reply with its file path and function name.";
    let map = prompt_map(home.path(), &root, prompt).unwrap_or_default();
    assert!(map.contains("src/lexer.py:8-10 Lexer._strip"), "{map}");
    assert!(!map.contains("stream.current"), "{map}");
}

/// A rename lists the lines naming the old name in a test file Guard keeps
/// out, by number alone, and counts that file, so the list is whole and the
/// one rename command covers it. Before, the list held only the files read,
/// and an agent renamed the rest and left the kept-out test calling the old
/// name.
#[test]
fn a_rename_lists_the_lines_of_a_withheld_file_by_number() {
    let held = concat!("to", "ken = 'stream.current-Xv9Rt4Kp8Wz'");
    let test = format!(
        "from app import utils\n\n\ndef test_name():\n    {held}\n    \
assert utils._detect_program_name(path=None) == 'app'\n"
    );
    let list = [
        (
            "src/app/utils.py",
            "def _detect_program_name(path=None):\n    return 'app'\n",
        ),
        (
            "src/app/core.py",
            "from .utils import _detect_program_name\n\n\ndef main():\n    \
return _detect_program_name()\n",
        ),
        ("tests/test_utils.py", test.as_str()),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Rename the internal helper `_detect_program_name` to \
`_detect_program_name_impl` everywhere in the project, including tests.";
    let map = prompt_map(home.path(), &root, prompt).unwrap();
    assert!(map.contains("tests/test_utils.py:6: Guard keeps"), "{map}");
    assert!(
        map.contains("Every line naming `_detect_program_name`"),
        "{map}"
    );
    assert!(!map.contains("stream.current"), "{map}");
    assert!(!map.contains("utils._detect_program_name(path"), "{map}");
    // A patch would show the kept-out line's text, so Codex gets none.
    assert!(!map.contains("*** Begin Patch"), "{map}");
    if !cfg!(windows) {
        let map = super::super::project_tests::app_map(home.path(), &root, prompt, "omp").unwrap();
        let command = (map.lines()).find(|line| line.contains("sed -i")).unwrap();
        assert!(command.contains("tests/test_utils.py"), "{map}");
    }
}

/// A kept-out file naming the old name on more lines than a list holds has
/// every one of them listed, by number, or the list does not say it is
/// whole: an agent trusting a whole list edits no line past it.
#[test]
fn a_rename_lists_every_line_of_a_long_withheld_file() {
    let held = concat!("to", "ken = 'stream.current-Xv9Rt4Kp8Wz'");
    let calls = "    _detect_program_name()\n".repeat(45);
    let test = format!(
        "from app.utils import _detect_program_name\n\n\ndef test_name():\n    {held}\n{calls}"
    );
    let list = [
        (
            "src/app/utils.py",
            "def _detect_program_name(path=None):\n    return 'app'\n",
        ),
        ("tests/test_utils.py", test.as_str()),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Rename the internal helper `_detect_program_name` to \
`_detect_program_name_impl` everywhere in the project, including tests.";
    let map = prompt_map(home.path(), &root, prompt).unwrap();
    let whole = map.contains("Every line naming `_detect_program_name`");
    assert!(!whole || map.contains(", 50: Guard keeps"), "{map}");
    assert!(!map.contains("stream.current"), "{map}");
}

/// Lines building a longer name in a kept-out file are listed to a list's
/// length and said to go on, so the note stays short.
#[test]
fn a_rename_cuts_long_building_lines_of_a_withheld_file() {
    let held = concat!("to", "ken = 'stream.current-Xv9Rt4Kp8Wz'");
    let builds = "    getattr(utils, f\"_detect_program_name{end}\")\n".repeat(45);
    let test = format!("from app import utils\n\n\ndef test_name(end):\n    {held}\n{builds}");
    let list = [
        (
            "src/app/utils.py",
            "def _detect_program_name(path=None):\n    return 'app'\n",
        ),
        ("tests/test_utils.py", test.as_str()),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Rename the internal helper `_detect_program_name` to \
`_detect_program_name_impl` everywhere in the project, including tests.";
    let map = prompt_map(home.path(), &root, prompt).unwrap();
    // The lines naming it whole are all listed; those building on it stop
    // at line 45, the fortieth.
    let cut =
        "45: Guard keeps this file's text out of this note; edit these lines too (and more lines)";
    assert!(map.contains(cut), "{map}");
    assert!(!map.contains("sed -i"), "{map}");
}

/// A prompt that names no code gets no map from one plain word its words
/// share with source: "the last step" is not `ProgressBar.make_step`. Two
/// such words, or the word written as code, still place it.
#[test]
fn one_plain_word_alone_places_nothing() {
    let bar =
        "class ProgressBar:\n    def make_step(self, step):\n        self.pos += step\n        \
return step\n";
    let (home, _project, root) = project(ON, &[("src/termui.py", bar)]);
    for prompt in [
        "what did you change in the last step?",
        "list the risks of this plan and how we handle each step",
    ] {
        assert_eq!(prompt_map(home.path(), &root, prompt), None, "{prompt}");
    }
    let named = prompt_map(home.path(), &root, "why does `step` move the bar twice?");
    assert!(named.is_some_and(|text| text.contains("src/termui.py:")));
}

/// Plain words that no one definition holds two of place nothing either:
/// "pause this and restart it later" is not about a `pause` call in one
/// function and a `restart` call in another. One function holding both
/// still places them.
#[test]
fn plain_words_spread_over_definitions_place_nothing() {
    let jobs = "def hold_job(job):\n    job.pause()\n    return job.pause()\n\n\n\
def rerun_job(job):\n    job.restart()\n    return job.restart()\n";
    let (home, _project, root) = project(ON, &[("src/jobs.py", jobs)]);
    let prompt = "pause all of this and restart it later";
    assert_eq!(prompt_map(home.path(), &root, prompt), None);
    let cycle = format!("{jobs}\n\ndef cycle_job(job):\n    job.pause()\n    job.restart()\n");
    let (home, _project, root) = project(ON, &[("src/jobs.py", cycle.as_str())]);
    let map = prompt_map(home.path(), &root, prompt);
    assert!(map.is_some_and(|text| text.contains("cycle_job")));
}

/// Many uses of one plain word cannot crowd out the one use that holds two
/// prompt words: "the step and plan interaction" keeps its list.
#[test]
fn a_two_word_use_survives_many_one_word_uses() {
    let mut text = String::new();
    for n in 0..9 {
        text.push_str(&format!(
            "def walk_{n}(step):\n    a = step\n    b = step\n    c = step\n    return step\n\n\n"
        ));
    }
    text.push_str("def combine(step, plan):\n    plan.add(step)\n    return plan\n");
    let (home, _project, root) = project(ON, &[("src/flow.py", text.as_str())]);
    let map = prompt_map(home.path(), &root, "explain the step and plan interaction");
    assert!(map.is_some_and(|text| text.contains("combine")));
}
