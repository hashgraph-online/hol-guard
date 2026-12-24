use super::*;
use serde_json::json;
use std::io::Cursor;

#[derive(Default)]
struct Release(BTreeMap<String, Vec<u8>>);

impl Release {
    fn put(&mut self, value: &Value) -> Value {
        let bytes = serde_json::to_vec(value).unwrap();
        let sha = hex::encode(Sha256::digest(&bytes));
        let reference = json!({
            "sha256": sha, "length": bytes.len(), "expanded_length": bytes.len(), "kind": "data",
            "location": {
                "tag": format!("extension-data-{}-0.0-000000", "a".repeat(40)),
                "asset": "objects-000000.zip", "member": format!("object-{sha}.json"),
            },
        });
        self.0.insert(sha, bytes);
        reference
    }

    /// Two leaves under one branch, each with `count` records.
    fn tree(&mut self, count: usize) -> Value {
        let mut children = Vec::new();
        for prefix in ["0", "1"] {
            let records: Vec<_> = (0..count)
                .map(|index| {
                    let id = format!("command.example-{prefix}-{index}");
                    let metadata = self.put(&json!([{"extension_id": id}]));
                    json!([
                        id,
                        self.put(&json!({"id": id, "catalog_metadata": metadata}))
                    ])
                })
                .collect();
            let native = self.put(&json!({"kind": "leaf", "prefix": prefix}));
            children.push(json!([
                prefix,
                count,
                self.put(&json!({"native": native, "records": records}))
            ]));
        }
        let native = self.put(&json!({"kind": "branch"}));
        self.put(&json!({"native": native, "children": children}))
    }

    fn answer(&self, references: &[Value]) -> Value {
        json!({"data": references.iter().map(|reference| {
            STANDARD.encode(&self.0[reference["sha256"].as_str().unwrap()])
        }).collect::<Vec<_>>()})
    }
}

type Io<'a> = Exchange<Cursor<Vec<u8>>, &'a mut Vec<u8>>;

fn exchange(answers: Vec<Value>, output: &mut Vec<u8>) -> Io<'_> {
    let mut input = Vec::new();
    for answer in answers {
        serde_json::to_writer(&mut input, &answer).unwrap();
        input.push(b'\n');
    }
    let mut io = Exchange::installed(Cursor::new(input), output, String::new(), 1 << 30);
    io.source = None;
    io
}

fn groups(output: &[u8]) -> Vec<Vec<Value>> {
    output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .map(|event| {
            assert_eq!(event["kind"], "fetch_group");
            event["references"].as_array().unwrap().clone()
        })
        .collect()
}

/// Answer each group as it is asked, the way the transport adapter does.
fn answered(release: &Release, root: &Value) -> (Vec<Value>, Vec<Vec<Value>>) {
    let mut answers = Vec::new();
    loop {
        let mut output = Vec::new();
        let finished = exchange(answers.clone(), &mut output)
            .read_ahead(root)
            .is_ok();
        let asked = groups(&output);
        if finished {
            return (answers, asked);
        }
        answers.push(release.answer(&asked[answers.len()]));
    }
}

#[test]
fn a_whole_release_is_read_in_bounded_groups_and_never_asked_for_again() {
    let mut release = Release::default();
    let root = release.tree(50);
    let (answers, asked) = answered(&release, &root);
    // Root; its page and two leaves; their pages and records; the metadata.
    assert_eq!(
        asked.iter().map(Vec::len).collect::<Vec<_>>(),
        [1, 3, 64, 38, 64, 36]
    );
    assert_eq!(asked.iter().map(Vec::len).sum::<usize>(), release.0.len());

    let mut output = Vec::new();
    let mut io = exchange(answers, &mut output);
    io.read_ahead(&root).unwrap();
    for reference in asked.iter().flatten() {
        let sha = reference["sha256"].as_str().unwrap();
        assert_eq!(io.located(reference, 0).unwrap(), release.0[sha]);
    }
    assert!(io.ahead.is_empty());
    drop(io);
    assert_eq!(groups(&output).len(), asked.len());
}

#[test]
fn an_answer_that_is_not_the_named_object_is_refused() {
    let mut release = Release::default();
    let root = release.put(&json!({"native": null}));
    let changed = STANDARD.encode(vec![b' '; root["length"].as_u64().unwrap() as usize]);
    for (answer, expected) in [
        (
            json!({"data": [changed]}),
            "command_pack_object_integrity_invalid",
        ),
        (
            json!({"data": ["AAAA"]}),
            "command_pack_object_integrity_invalid",
        ),
        (
            json!({"data": ["!"]}),
            "authoring_transport_response_invalid",
        ),
        (json!({"data": []}), "authoring_transport_response_invalid"),
        (
            json!({"data": [], "more": 1}),
            "authoring_transport_response_invalid",
        ),
    ] {
        let mut output = Vec::new();
        let mut io = exchange(vec![answer], &mut output);
        assert_eq!(io.read_ahead(&root), Err(expected));
        assert!(io.ahead.is_empty());
    }
}

#[test]
fn a_reference_the_traversal_would_refuse_is_left_to_it() {
    let mut release = Release::default();
    let mut foreign = release.put(&json!("foreign"));
    foreign["location"]["asset"] = json!("../objects-000000.zip");
    let mut large = release.put(&json!("large"));
    large["length"] = json!(65537);
    let root = release.put(&json!({
        "native": foreign, "records": [["command.example", large], ["command.short"], 7],
    }));
    let (_, asked) = answered(&release, &root);
    assert_eq!(asked, [[root]]);
}

#[test]
fn an_object_that_is_not_a_json_object_names_nothing() {
    for odd in [
        json!([1]),
        json!(7),
        json!("text"),
        json!(null),
        json!(true),
    ] {
        let mut release = Release::default();
        let odd = release.put(&odd);
        assert_eq!(answered(&release, &odd).1, [[odd.clone()]]);
        let root = release.put(&json!({
            "native": null, "records": [["command.example", odd]], "children": [["0", 1, odd]],
        }));
        let (_, asked) = answered(&release, &root);
        assert_eq!(asked, [[root], [odd]]);
    }
}

#[test]
fn the_byte_budget_covers_what_is_read_ahead() {
    let mut release = Release::default();
    let root = release.tree(1);
    let (answers, _) = answered(&release, &root);
    let mut output = Vec::new();
    let mut io = exchange(answers, &mut output);
    io.byte_limit = root["length"].as_u64().unwrap() as usize;
    assert_eq!(
        io.read_ahead(&root),
        Err("authoring_transport_byte_budget_exceeded")
    );
}
