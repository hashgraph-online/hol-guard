use super::*;

#[test]
fn chained_assignments_keep_rhs_and_later_reads_within_the_fact_budget() {
    let read = || Node::Access {
        candidate: Candidate::Call {
            function: Access::Attribute(Box::new(Access::Name("os".into())), "getenv".into()),
            arguments: vec![(3, Expr::Text("FIXTURE_TOKEN".into()))],
            keywords: vec![],
        },
        children: vec![],
    };
    let root = Node::Sequence(vec![
        Node::Import("os".into(), BTreeSet::from(["os".into()])),
        Node::Assignment {
            targets: (0..2000)
                .map(|i| Target::Name(format!("fixture_{i}")))
                .collect(),
            literal: Expr::Other,
            access: Access::Other,
            rhs: Box::new(read()),
        },
        read(),
    ]);
    let result = analyze(&root, &BTreeMap::new(), |v| v == "FIXTURE_TOKEN");
    assert!(!result.incomplete);
    assert_eq!(result.lines, BTreeSet::from([3]));
    assert!(fact_budget(&root, &BTreeMap::new()).unwrap() > 2000);
}

#[test]
fn released_branch_state_keeps_outer_imports_and_later_reads() {
    let mut nodes = vec![Node::Import("os".into(), BTreeSet::from(["os".into()]))];
    for index in 0..256 {
        nodes.push(Node::If {
            test: Box::new(Node::Sequence(vec![])),
            body: vec![Node::Assign {
                target: format!("fixture_{index}"),
                literal: Expr::Text("fixture".into()),
                access: Access::Other,
            }],
            alternative: vec![],
        });
    }
    nodes.push(Node::Access {
        candidate: Candidate::Call {
            function: Access::Attribute(Box::new(Access::Name("os".into())), "getenv".into()),
            arguments: vec![(9, Expr::Text("FIXTURE_TOKEN".into()))],
            keywords: vec![],
        },
        children: vec![],
    });
    let result = analyze(&Node::Sequence(nodes), &BTreeMap::new(), |v| {
        v == "FIXTURE_TOKEN"
    });
    assert!(!result.incomplete);
    assert_eq!(result.lines, BTreeSet::from([9]));
}

#[test]
fn deferred_lookups_from_joined_branches_keep_lexical_imports() {
    let read = |alias: &str, line| Node::Access {
        candidate: Candidate::Call {
            function: Access::Name(alias.into()),
            arguments: vec![(line, Expr::Text("FIXTURE_TOKEN".into()))],
            keywords: vec![],
        },
        children: vec![],
    };
    let definition = |id| Node::Definition {
        id,
        name: None,
        header: vec![],
    };
    let branch = |body| Node::If {
        test: Box::new(Node::Sequence(vec![])),
        body,
        alternative: vec![],
    };
    let function = |body| Function {
        positional_only: vec![],
        regular: vec![],
        keyword_only: vec![],
        used: BTreeSet::new().into(),
        locals: BTreeSet::new(),
        body,
    };
    let funcs = BTreeMap::from([
        (
            1,
            function(vec![read("env", 1), branch(vec![definition(4)])]),
        ),
        (2, function(vec![read("env", 2)])),
        (3, function(vec![read("local_env", 3)])),
        (4, function(vec![read("env", 4)])),
    ]);
    let root = Node::Sequence(vec![branch(vec![
        Node::Import("env".into(), BTreeSet::from(["getenv".into()])),
        definition(1),
        branch(vec![Node::Comprehension(vec![definition(2)])]),
        Node::Comprehension(vec![
            Node::Import("local_env".into(), BTreeSet::from(["getenv".into()])),
            branch(vec![definition(3)]),
        ]),
    ])]);
    let result = analyze(&root, &funcs, |v| v == "FIXTURE_TOKEN");
    assert!(!result.incomplete);
    assert_eq!(result.lines, BTreeSet::from([1, 2, 3, 4]));
}

#[test]
fn completed_comprehensions_do_not_retain_large_binding_maps() {
    let mut nodes = vec![
        Node::Import("os".into(), BTreeSet::from(["os".into()])),
        Node::Assign {
            target: "large".into(),
            literal: Expr::Text("x".repeat(4096)),
            access: Access::Other,
        },
    ];
    for index in 0..499 {
        nodes.push(Node::Assign {
            target: format!("alias_{index}"),
            literal: Expr::Name("large".into()),
            access: Access::Name("large".into()),
        });
    }
    for _ in 0..400 {
        nodes.push(Node::Comprehension(vec![Node::Forget("x".into())]));
    }
    for index in 0..80 {
        nodes.push(Node::Class {
            name: format!("Fixture{index}"),
            header: vec![],
            body: vec![],
        });
    }
    nodes.push(Node::Access {
        candidate: Candidate::Call {
            function: Access::Attribute(Box::new(Access::Name("os".into())), "getenv".into()),
            arguments: vec![(999, Expr::Text("FIXTURE_TOKEN".into()))],
            keywords: vec![],
        },
        children: vec![],
    });
    let result = analyze(&Node::Sequence(nodes), &BTreeMap::new(), |value| {
        value == "FIXTURE_TOKEN"
    });
    assert!(!result.incomplete);
    assert_eq!(result.lines, BTreeSet::from([999]));
}
