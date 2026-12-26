use super::spelled;

fn paths(program: &str) -> Vec<String> {
    spelled(program)
        .unwrap_or_else(|| panic!("not read: {program}"))
        .paths
}

#[test]
fn a_spelled_path_is_read() {
    for (program, expected) in [
        ("print('token')", vec![]),
        ("open('a.txt').read()", vec!["a.txt"]),
        (
            "# One.\n# Two.\nopen(\"a.txt\", 'w', encoding='utf-8').write('x')",
            vec!["a.txt"],
        ),
        (
            "p = 'src/a.py'\ns = open(p).read()\ns = s.replace('a', 'b')\nopen(p, 'w').write(s)",
            vec!["src/a.py", "src/a.py"],
        ),
        ("p = 'a.py'\nopen(p + '.bak', 'w')", vec!["a.py.bak"]),
        (
            "from pathlib import Path\np = Path('src') / 'a.py'\nprint(p.read_text())",
            vec!["src", "src/a.py"],
        ),
        (
            "import pathlib\np = pathlib.Path('a.py')\np.write_text('x')",
            vec!["a.py", "a.py"],
        ),
        (
            "from pathlib import Path\nPath('src/a.py').write_text('x')",
            vec!["src/a.py", "src/a.py"],
        ),
        ("p = 'a'\np = 'b'\nopen(p)", vec!["a", "b"]),
        (
            "import json\nwith open(\n    'a.json'\n) as f:\n    print(json.load(f))",
            vec!["a.json"],
        ),
        (
            "p = 'a'\nopen(p)\nprint(f'{p} {p:>5} {p!r}')\nprint(1, p)",
            vec!["a"],
        ),
    ] {
        assert_eq!(paths(program), expected, "{program}");
    }
}

#[test]
fn every_string_is_reported() {
    let program = "x = 'one'\ny = f'two {x} three'\nz = b'four'\n'''five'''";
    let read = spelled(program).unwrap();
    for word in ["one", "two", "four", "five"] {
        assert!(
            read.literals.iter().any(|text| text.contains(word)),
            "{word}"
        );
    }
}

#[test]
fn a_path_the_source_does_not_settle_is_refused() {
    let with_path = "from pathlib import Path\n";
    for program in [
        "open('conf' + chr(105))",
        "open('/'.join(['a', 'b']))",
        "n = 'a'\nopen(f'{n}.txt')",
        "open('a%s' % 'b')",
        "open('a\\x62')",
        "open(0)",
        "open(b'a')",
        "open('a' 'b')",
        "open(*['a'])",
        "open(file='a')",
        "open(p)",
        "import sys\nopen(sys.argv[1])",
        "import sys\np = sys.argv[1]\nopen(p)",
        "o = open\no('a')",
        "print(open)",
        "print(list(map(open, ['a'])))",
        "def open(p): return p",
        "open('a', opener=print)",
        "p = p + 'a'\nopen(p)",
        "p = q\nq = p\nopen(p)",
    ] {
        assert!(spelled(program).is_none(), "{program}");
    }
    for program in [
        "print(list(map(Path, ['a'])))",
        "for f in Path('a').iterdir(): print(f)",
        "print(Path('a').glob('*'))",
        "print(Path('a').rglob('*'))",
        "Path('a').rename('b')",
        "Path('a').replace('b')",
        "Path('a').replace(*['b'])",
        "Path('a').symlink_to('b')",
        "Path('a').hardlink_to('b')",
        "Path('a').copy('b')",
        "f = Path('a').copy\nf('b')",
        "print(Path('a').parent)",
        "print(Path('a').resolve())",
        "print(Path('a').with_name('b').read_text())",
        "print(Path('a').with_suffix('.b').read_text())",
        "print(Path('a').joinpath('b').read_text())",
        "print(Path.home())",
        "print(Path.cwd())",
        "print(Path('~/a').expanduser().read_text())",
        "print((Path('a') / input).read_text())",
        "print(Path.read_text(Path('a')))",
        "print(Path('a', 'b').read_text())",
        "class A(Path): pass",
        "q = Path('a').from_uri('file:///b')\nprint(q.read_text())",
        "q = [Path('a')]\nprint(q[0].read_text())",
        "Path('a').parser.os.system('b')",
        "print(Path('a').parser)",
        "q = Path('a').parser\nq.os.system('b')",
        "print(f'{Path(\"a\").parser}')",
    ] {
        let program = format!("{with_path}{program}");
        assert!(spelled(&program).is_none(), "{program}");
    }
    assert!(spelled("from pathlib import Path as P\nP('a')").is_none());
    assert!(spelled("from pathlib import *").is_none());
    assert!(spelled("from pathlib import os").is_none());
}

/// Each program opens `p`, which one statement spells and another changes.
#[test]
fn a_name_that_may_hold_another_value_is_refused() {
    for change in [
        "for p in names: open(p)",
        "for q, (p, r) in names: open(p)",
        "p += 'b'",
        "p, q = names",
        "(p, q) = names",
        "[p, q] = names",
        "[p] = names",
        "q = p = names",
        "p = q = 'b'",
        "p = names[0]",
        "p = 'b' if names else 'c'",
        "p: str = 'b'",
        "print((p := names))",
        "print(p := names)",
        "print(f'{(p:=names)}')",
        "def f(p): open(p)",
        "def f(q, p): open(p)",
        "def f(q, p=1): open(p)",
        "def p(): pass",
        "f = lambda p: open(p)",
        "f(lambda q, p: open(p))",
        "f(lambda p, q: open(p), p)",
        "class p: pass",
        "with names as p: open(p)",
        "with names as (p, q): open(p)",
        "try: pass\nexcept OSError as p: pass",
        "print([open(p) for p in names])",
        "print({p: 1 for p in names})",
        "f(p for p in names)",
        "global p",
        "if names: p = names",
        "import json, p",
        "del p",
        "x = 1; p = names",
        "x = 1if names else 0for p in names",
    ] {
        let program = format!("p = 'a'\n{change}\nopen(p)");
        assert!(spelled(&program).is_none(), "{program}");
    }
}

#[test]
fn a_program_read_another_way_than_python_reads_it_is_refused() {
    for program in [
        "# -*- coding: utf-7 -*-\nprint('a')",
        "\n# coding=latin-1\nprint('a')",
        "print('a')\x0cprint('b')",
        "print('a')\rprint('b')",
        "print('a')\0",
        "\u{ff4f}pen('a')",
        "print(1 .real.__class__)",
        "print(1.0.imag)",
        "match names:\n    case str(p): open(p)",
        "print(open('a').__class__)",
        "print(f.__code__.co_consts[0])",
        "import os\nprint(os.environ)",
        "print(getattr(f, 'x'))",
        "exec('print(1)')",
        "print(('a')",
        "print('a'))",
    ] {
        assert!(spelled(program).is_none(), "{program:?}");
    }
    let deep = format!("print({}1{})", "(".repeat(5_000), ")".repeat(5_000));
    assert!(spelled(&deep).is_none());
    let long = "print(1)\n".repeat(5_000);
    assert!(spelled(&long).is_none());
    // Each name doubles the values of the one before it.
    let mut doubling = String::from("a0 = 'x'\na0 = 'y'\n");
    for index in 0..40 {
        doubling.push_str(&format!("a{} = a{index} + a{index}\n", index + 1));
    }
    assert!(spelled(&format!("{doubling}open(a40)")).is_none());
}

#[test]
fn a_path_opened_inside_a_format_spec_is_read() {
    assert_eq!(paths("x = 1\nprint(f'{x:#{open(\"a\")}}')"), ["a"]);
    for program in [
        "x = 1\nprint(f\"{x:'{open('a')}'}\")",
        "print(f'\\{open(\"a\")}')",
    ] {
        assert!(spelled(program).is_none(), "{program}");
    }
}

/// Few values, but each statement doubles the length of the path.
#[test]
fn a_path_that_grows_without_end_is_refused() {
    let doubled = |times: usize| {
        let mut program = String::from("a0 = 'xxxxxxxx'\n");
        for index in 0..times {
            program.push_str(&format!("a{} = a{index} + a{index}\n", index + 1));
        }
        format!("{program}open(a{times})")
    };
    assert_eq!(paths(&doubled(3)), ["x".repeat(64)]);
    assert!(spelled(&doubled(10)).is_none());
    assert!(spelled(&doubled(40)).is_none());
    // Each path is short enough, but there are too many to keep.
    let many = format!("a = '{}'\n{}", "x".repeat(4_000), "open(a)\n".repeat(400));
    assert!(spelled(&many).is_none());
    assert!(spelled(&format!("open('{}')", "x".repeat(5_000))).is_none());
}

/// `Path.parser` leads on to `os`, so a member has to be a known one.
#[test]
fn only_a_known_member_may_be_named() {
    for program in [
        "print('a'.unlisted)",
        "print(open('a').raw)",
        "f = open('a')\nprint(f.parser)",
        "import json\nprint(json.codecs)",
        "import json\nj = json\nprint(j.codecs)",
        "import datetime\nprint(datetime.sys)",
    ] {
        assert!(spelled(program).is_none(), "{program}");
    }
    for program in [
        "import re\nprint(re.compile('a').findall('b'), re.search('a', 'b').group(1))",
        "from collections import Counter\nprint(Counter('a').most_common(3))",
        "import sys\nsys.stdout.write('a')\nsys.stdout.flush()",
        "import datetime\nprint(datetime.datetime.now().isoformat())",
        "import json\nd = json.load(open('a'))\nprint(d.get('b', {}).items())",
        "import csv\nfor row in csv.DictReader(open('a')): print(row['b'].strip())",
        "from pathlib import Path\nprint(Path('a').stat().st_size, Path('a').name)",
        "x = []\nx.append('a')\nx.sort()\nprint(', '.join(x).upper().encode())",
    ] {
        assert!(spelled(program).is_some(), "{program}");
    }
}

#[test]
fn text_other_than_ascii_may_stand_in_strings_and_comments() {
    assert!(spelled("# caf\u{e9}\nprint('caf\u{e9}')").is_some());
}
