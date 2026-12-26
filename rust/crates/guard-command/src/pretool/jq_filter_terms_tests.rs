use super::super::safe_filter;

fn admitted(filters: &[&str]) {
    for filter in filters {
        assert!(safe_filter(filter), "expected admitted: {filter}");
    }
}

fn refused(filters: &[&str]) {
    for filter in filters {
        assert!(!safe_filter(filter), "expected rejected: {filter}");
    }
}

/// Arithmetic only combines values its operands already read, so it reaches
/// no further than they do.
#[test]
fn admits_arithmetic_over_the_value_read() {
    admitted(&[
        ".a + 1",
        ".a - 1",
        ".a * 2",
        ".a / 2",
        ".a % 2",
        ".cost * 1000 | round / 1000",
        ".name + \" \" + .state",
        "sort_by(-.number)",
        ".a | -.b",
        ".a - -.b",
        "-1",
        ".a == -1",
        "1e-2 + .a",
        "map(.size) | add / length",
    ]);
}

#[test]
fn rejects_arithmetic_over_a_refused_operand() {
    refused(&[
        ".a + env",
        "env * 2",
        "-env",
        "sort_by(-$ENV)",
        ".a + input",
        "--1",
        "-+1",
        "-",
        ".a +",
        "+ .a",
        ".a + + .b",
    ]);
}

/// An assignment rewrites jq's in-memory copy of the value read; it writes
/// nothing back to the file or the stream jq read from.
#[test]
fn admits_assignment_to_the_value_read() {
    admitted(&[
        ".a = 1",
        ".a |= 1",
        ".a += 1",
        ".a //= 1",
        ".a |= .b",
        ".items[] |= (.name |= ascii_downcase)",
        ".build.sources[0] = .x",
    ]);
}

#[test]
fn rejects_assignment_from_a_refused_filter() {
    refused(&[
        ".a = env",
        ".a |= input",
        ".a += $ENV.HOME",
        "env = 1",
        ".a = ",
        "= .a",
    ]);
}

#[test]
fn admits_conditionals_reductions_and_value_builtins() {
    admitted(&[
        "if .a then 1 else 2 end",
        "if .a == 1 then \"one\" elif .a == 2 then \"two\" else \"many\" end",
        "reduce .[] as $x (0; . + $x)",
        "reduce .[] as $x (0; .)",
        "foreach .[] as $x (0; . + 1)",
        "limit(1; .[])",
        "range(1; 2)",
        ".a | test(\"x\")",
        ".a | test(\"x\"; \"i\")",
        "map(select(.a | test(\"^v\")))",
        "walk(.a)",
        "setpath([\"a\"]; 1)",
        "ltrimstr(.a)",
        ".a | has(.b)",
        ".a | has(\"x\", \"y\")",
        ".a | has(\"\\\"\")",
        "capture(\"(?<p>x)\")?.p",
        "try .a catch \"none\"",
        ". | keys | keys | keys | keys | keys | keys | keys | keys",
    ]);
}

#[test]
fn rejects_refused_filters_inside_new_forms() {
    refused(&[
        "if env then 1 else 2 end",
        "if .a then input else 2 end",
        "if .a then 1 else $ENV end",
        "if .a then 1",
        ".a | end",
        "reduce .[] as $x (0; env)",
        "reduce env as $x (0; .)",
        "foreach .[] as $x (0; input)",
        "limit(1; inputs)",
        "test(env)",
        "walk(env)",
        "capture(\"x\")?.p | env",
        "try env catch 1",
        ".a | $x",
        "reduce .[] as $x (0; .) | $x",
    ]);
}

/// A literal reads nothing, so a filter that only produces one reaches no
/// further than the value read.
#[test]
fn admits_literals_and_constructions() {
    admitted(&[
        "\"x\"",
        ".a | \"x\"",
        ".a | keys[] | \"x\"",
        "select(\"x\")",
        "map(1)",
        "[\"x\"]",
        "[]",
        "{}",
        "[.a][0]",
        "{(.a): .b}",
        ".a | has(\"\\(.b)\")",
        ".a | join(\"\\(.b)\")",
    ]);
    refused(&["{$__loc__}", "{(env): .b}", "{(.a): input}", "\"\\(env)\""]);
}

/// A definition is replaced by its body where it is used, which
/// is what jq runs, so the filter is read as it executes.
#[test]
fn admits_zero_arity_definitions() {
    admitted(&[
        "def internal: .login == \"bot\"; map(select(internal | not))",
        "def regen: (.headRefName | startswith(\"regen/\")); map(select(regen))",
        "def name: (.name // \"\"); map(name)",
        "def a: .x; def b: a + 1; .[] | b",
        "def a: .x;\nmap(a)",
        "def a: .x; \"\\(a)\"",
        "def f(x): x; f(.)",
        ".a | def f: .b; f",
        ". as $all | def count(rows): {n: (rows | length), low: (rows | map(select(.p <= 10)) | length)}; {all: count($all), open: count($all | map(select(.open)))}",
        "def scored: map(select(.p != null)); scored as $all | def st(rows): {n: (rows | length)}; {v: st($all)}",
    ]);
}

#[test]
fn rejects_definitions_this_grammar_does_not_read() {
    refused(&[
        "def f: env; f",
        "def f: f; .",
        "def f: \"\\(f)\"; f",
        "def f(x): x; f(env)",
        "def f(x): x | input; f(.)",
        ". as $all | def st(rows): rows | env; st($all)",
        "def f: .a; f(1)",
        "def f: $x; f",
        "def if: .a; .",
        "def f: .a;",
        "def f: .a; def g: env; f",
        "def f: .a; def f2: input; .",
    ]);
}

/// Each definition that uses the one before twice doubles the inlined
/// program, so a chain of them is refused once it passes the size bound
/// instead of being expanded without limit.
#[test]
fn rejects_definition_chains_that_double_the_program() {
    let mut chain = String::from("def a0: .;");
    for index in 1..40 {
        let previous = index - 1;
        chain.push_str(&format!(" def a{index}: a{previous} | a{previous};"));
    }
    chain.push_str(" a39");
    refused(&[chain.as_str()]);
    let operands = vec!["a"; 16].join(" + ");
    refused(&[&format!(
        "def a: .x; def b: {operands}; def c: {}; def d: {}; d",
        vec!["b"; 16].join(" + "),
        vec!["c"; 16].join(" + ")
    )]);
}

/// `range` counts only over small literal bounds or the input's length;
/// `infinite` and `combinations` are not read at all.
#[test]
fn bounds_range_and_refuses_unbounded_generators() {
    admitted(&[
        "range(5)",
        "[range(0; length)]",
        "range(0; 100; 10)",
        "[range(-3; 3)]",
        "[limit(3; range(0; 10))]",
    ]);
    refused(&[
        "range(0; infinite)",
        "infinite",
        "[limit(3; range(0; infinite))]",
        "range(0; 1e18)",
        "range(0; 1000000000)",
        "range(.count)",
        "range(0; .count)",
        "range(0; 10; 0)",
        "range(0; 10; 0.001)",
        "range(0; 10; .step)",
        "combinations",
        "combinations(30)",
        "range(0; nan)",
    ]);
}

#[test]
fn rejects_comments_and_stray_separators() {
    refused(&[".a # env", ".a;", ".a; .b", "(.a; .b)", "\"\\(.a; .b)\""]);
}

/// `(.requests // .approvals // .items // .pending // [])` tries one field
/// after another. Each side is a filter admitted on its own, so a longer
/// chain reaches no further than its widest side.
#[test]
fn admits_a_fallback_chain_as_long_as_a_pipeline() {
    let fields: Vec<String> = (0..15).map(|n| format!(".f{n}")).collect();
    let longest = format!("{} // []", fields.join(" // "));
    for filter in [
        ".a // .b // .c // .d // []",
        "(.requests // .approvals // .items // .pending // []) | .[] | .id",
        ".[] | \"\\(.id // .request_id // .key // .name // \"?\")\"",
        longest.as_str(),
    ] {
        assert!(safe_filter(filter), "expected admitted: {filter}");
    }
    let too_long = format!("{longest} // null");
    for filter in [
        too_long.as_str(),
        ".a // .b // env // .c // .d",
        ".a // .b // .c // .d // input",
    ] {
        assert!(!safe_filter(filter), "expected rejected: {filter}");
    }
}

/// The ends of a slice may be filters over the value already read.
#[test]
fn admits_a_slice_with_computed_ends() {
    admitted(&[
        ".[(1 - 1):2]",
        ".rows | length as $n | .[($n - 1):$n]",
        ".[1:length]",
        ".[:.count]",
        "[.a[] | .name][(.b | length):]",
    ]);
    refused(&[
        ".[env:2]",
        ".[1:env]",
        ".[1:$unbound]",
        ".[(input):2]",
        ".[1:2:3]",
        ".[(1 - 1):2",
    ]);
}

/// A long list of plain literals runs no filter per part; a long list of
/// anything else keeps the bound.
#[test]
fn admits_a_long_list_of_literals_only() {
    let names = |count: usize| {
        (0..count)
            .map(|at| format!("\"n{at}\""))
            .collect::<Vec<_>>()
            .join(",")
    };
    assert!(safe_filter(&format!(
        "[.[] | select(.name | IN({}))]",
        names(24)
    )));
    assert!(safe_filter(&format!("[{}]", names(200))));
    assert!(!safe_filter(&format!("[{}]", names(300))));
    assert!(!safe_filter(&format!("[{},.a]", names(24))));
    assert!(!safe_filter(&format!("[{},env]", names(24))));
}
