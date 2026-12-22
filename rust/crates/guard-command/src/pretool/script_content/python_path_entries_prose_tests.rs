use super::super::only_absolute;
use super::code_words;

#[test]
fn string_and_comment_text_is_blanked_in_place() {
    let code = "x = 'eval'  # run compile\nprint(\"a;b\")";
    let words = code_words(code).unwrap();
    assert_eq!(words.len(), code.len());
    assert_eq!(words, "x = '    '  #            \nprint(\"   \")");
}

#[test]
fn docstring_text_is_blanked_across_lines() {
    let code = "\"\"\"Score the\neval set.\"\"\"\nimport json\n";
    assert_eq!(
        code_words(code).unwrap(),
        "\"\"\"         \n         \"\"\"\nimport json\n"
    );
}

#[test]
fn formatted_string_fields_stay_code() {
    for code in ["print(f\"{eval(x)}\")", "print(f\"{{a}}\\n{b!r:>{c}}\")"] {
        assert_eq!(code_words(code).unwrap(), code);
    }
}

#[test]
fn readings_that_may_differ_from_python_are_not_trusted() {
    for code in [
        "label = 'ｅｖａｌ'",
        "x = f\"{a}#\"",
        "x = f\"{d[\"k\"]}\"\neval(y)",
        "x = 'open\neval(y)",
        "# coding: raw-unicode-escape\nx = 1",
        "x = 1 + \\\n2",
    ] {
        assert_eq!(code_words(code), None, "{code}");
    }
}

#[test]
fn a_quote_in_a_comment_opens_nothing() {
    let words = code_words("# \"\"\"\neval(x)\n# \"\"\"\n").unwrap();
    assert!(words.contains("eval(x)"), "{words}");
}

#[test]
fn a_report_script_with_reach_words_in_prose_is_clear() {
    for code in [
        "\"\"\"Summarize the eval run: compile per-suite pass rates.\"\"\"\nimport argparse\nimport json\nimport re\n\nSUITE = re.compile(r\"^suite-(\\w+)$\")\nLABEL = \"eval\"\nargparse.ArgumentParser(description=__doc__)\n",
        "\"\"\"Compile the eval notes; then exec summary.\"\"\"\r\nfrom pathlib import Path\r\nfrom typing import (\r\n    Any,\r\n)\r\nprint(\"eval; done\")\r\n",
    ] {
        assert!(only_absolute(code), "{code}");
    }
}

#[test]
fn a_string_looked_up_as_a_name_keeps_the_review() {
    for code in [
        "from string import Formatter\nload = Formatter().get_field('0.__self__.__import__', (print,), {})[0]\nload('helper')",
        "import string\nf = string.Formatter().get_field('0.gi_frame.f_globals', [g], {})[0]",
        "import string\nstring.Formatter().get_field('0.__se' + 'lf__', (print,), {})",
        "from unittest import mock\nmock.patch('sys.path', ['lib']).start()",
        "import pydoc\npydoc.locate('builtins.exec')('import helper')",
        "import timeit\ntimeit.timeit('eval(1)')",
        "from typing import get_type_hints\ndef f(x: 'eval(1)'): pass\nget_type_hints(f)",
        "\"\"\"Doc.\"\"\"\nimport os\nos.system('python3 -c \"import sys\"')",
    ] {
        assert!(!only_absolute(code), "{code}");
    }
}

#[test]
fn a_template_string_keeps_the_review() {
    for code in [
        "t\"{__import__(chr(115) + chr(121) + chr(115)).path.insert(0, 'lib')}\"",
        "x = rt'{eval(y)}'",
    ] {
        assert!(!only_absolute(code), "{code}");
    }
}

#[test]
fn nested_quotes_in_a_field_keep_the_review() {
    for code in [
        "print(f\"{'}' + \"\" + str(eval('1'))}\")",
        "x = f\"}}{ {1:\"a\"}[1] }\" + eval(\"1\")",
    ] {
        assert!(!only_absolute(code), "{code}");
    }
}

#[test]
fn a_statement_split_cannot_turn_code_into_a_string() {
    // The line view splits at every `;` once the source holds a triple
    // quote, which would leave the text between these two literals quoted.
    for code in [
        "\"\"\"Doc.\"\"\"\ns = \";\" + eval(x) + \";\"",
        "\"\"\"Doc.\"\"\"\nx = 1  # a; \"\"\"\neval(y)\n# \"\"\"\n",
    ] {
        assert!(!only_absolute(code), "{code}");
    }
}

#[test]
fn an_inert_modules_internals_keep_the_review() {
    for code in [
        "import dataclasses\nf = dataclasses._create_fn('f', [], [\"return eval('1')\"])\nf()",
        "import dataclasses as d\nd . _create_fn('f', [], [\"return eval('1')\"])()",
        "from dataclasses import _create_fn\n_create_fn('f', [], [\"return eval('1')\"])()",
        "from dataclasses import (\n    field,\n    _create_fn as build,\n)\nbuild('f', [], [\"return eval('1')\"])()",
        "import sys\nsys._getframe().f_builtins['eval']('1')",
        "import sys\nsys.modules['builtins']",
        "import dataclasses\ndataclasses.inspect.signature(f, eval_str=True)",
        "import dataclasses\ndataclasses.builtins",
    ] {
        assert_eq!(code_words(code), None, "{code}");
    }
}

#[test]
fn an_encoding_that_respells_ascii_keeps_the_review() {
    for name in [
        "utf-7",
        "UTF_7",
        "utf7",
        "utf-16",
        "unicode_escape",
        "u7",
        "",
    ] {
        let code = format!("# coding: {name}\nx = \"+ACI-;eval('1');+ACM-\"");
        assert_eq!(code_words(&code), None, "{code}");
    }
    for line in [
        "# -*- coding: utf-8 -*-",
        "# vim: set fileencoding=UTF8 :",
        "# coding=latin_1",
    ] {
        let code = format!("#!/usr/bin/env python3\n{line}\nlabel = 'eval'");
        assert!(code_words(&code).is_some(), "{code}");
    }
}
