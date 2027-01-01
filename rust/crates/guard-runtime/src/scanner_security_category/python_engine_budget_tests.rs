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
