use super::*;
use crate::code_host_graphql_parse::{tokenize, Kind};

struct One;

impl Owns for One {
    fn owns(&self, owner: &str, name: &str) -> bool {
        owner == "example-org" && name == "storefront"
    }

    fn owns_node(&self, id: &str) -> bool {
        id == "R_owned"
    }
}

fn check(query: &str) -> Result<Checked, Rejection> {
    validate(query, &[], &One)
}

#[test]
fn reads_an_owned_repository_query() {
    let checked = check(
        "query RepositoryInfo { repository(owner: \"example-org\", name: \"storefront\") { id name } }",
    )
    .unwrap();
    assert_eq!(checked.name, "RepositoryInfo");
    assert_eq!(checked.references, 1);
}

#[test]
fn refuses_a_foreign_repository_and_unknown_syntax() {
    let foreign = "query RepositoryInfo { repository(owner: \"other\", name: \"x\") { id } }";
    assert_eq!(check(foreign), Err("foreign-repository"));
    assert_eq!(
        check("{ viewer { login } }"),
        Err("graphql-anonymous-or-unsupported")
    );
    assert_eq!(
        check("query UserCurrent { viewer @skip { login } }"),
        Err("graphql-directive")
    );
    assert_eq!(
        check("query UserCurrent { viewer { login } ~ }"),
        Err("graphql-unparseable")
    );
}

#[test]
fn tokenizes_numbers_and_block_strings_like_the_gateway() {
    let kinds = |text: &str| {
        tokenize(text)
            .unwrap()
            .iter()
            .map(|token| (token.kind, token.text.to_owned()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds("1e x 2.5E+3 -4"),
        vec![
            (Kind::Number, "1".to_owned()),
            (Kind::Name, "e".to_owned()),
            (Kind::Name, "x".to_owned()),
            (Kind::Number, "2.5E+3".to_owned()),
            (Kind::Number, "-4".to_owned()),
        ]
    );
    assert_eq!(kinds("\"\"\"a\\\"\"\"b\"\"\"")[0].0, Kind::Block);
    assert_eq!(
        kinds("\"\"\"open\""),
        vec![
            (Kind::Str, "\"\"".to_owned()),
            (Kind::Str, "\"open\"".to_owned())
        ]
    );
    assert!(tokenize("\"line\nbreak\"").is_err());
}

#[test]
fn stops_fragment_fan_out_before_it_multiplies() {
    let mut query =
        "query Repository { repository(owner: \"example-org\", name: \"storefront\") { ...F30 } } \
                     fragment F0 on Repository { id }"
            .to_owned();
    for level in 1..=30 {
        let below = level - 1;
        query.push_str(&format!(
            " fragment F{level} on Repository {{ ...F{below} ...F{below} }}"
        ));
    }
    assert_eq!(check(&query), Err("graphql-too-large"));
}
