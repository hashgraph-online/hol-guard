//! Recognize only credential-read syntax supported by the existing scanner.
//! Inputs are static parser facts; no environment or process is accessed.
use super::python_scope::Bindings;
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Access {
    Name(String),
    Attribute(Box<Access>, String),
    Other,
}
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Candidate<T> {
    Subscript {
        value: Access,
        load: bool,
        key: T,
    },
    Call {
        function: Access,
        arguments: Vec<T>,
        keywords: Vec<(Option<String>, T)>,
    },
    Other,
}
pub fn matches(node: &Access, member: &str, imports: &Bindings) -> bool {
    match node {
        Access::Name(name) => imports.get(name).is_some_and(|v| v.contains(member)),
        Access::Attribute(value, attr) if member == "environ.get" => {
            attr == "get" && matches(value, "environ", imports)
        }
        Access::Attribute(value, attr) if attr == member => {
            matches!(value.as_ref(),Access::Name(name) if imports.get(name).is_some_and(|v|v.contains("os")))
        }
        _ => false,
    }
}
pub fn key<'a, T>(node: &'a Candidate<T>, imports: &Bindings) -> Option<&'a T> {
    match node {
        Candidate::Subscript {
            value,
            load: true,
            key,
        } if matches(value, "environ", imports) => Some(key),
        Candidate::Call {
            function,
            arguments,
            keywords,
        } if matches(function, "getenv", imports) || matches(function, "environ.get", imports) => {
            arguments.first().or_else(|| {
                keywords
                    .iter()
                    .find(|(name, _)| name.as_deref() == Some("key"))
                    .map(|(_, value)| value)
            })
        }
        _ => None,
    }
}
#[test]
fn unknown_attribute_and_nonload_produce_no_read() {
    let bindings = Bindings::from([("a".into(), ["os".into()].into_iter().collect())]);
    let attr = Access::Attribute(Box::new(Access::Name("a".into())), "environ".into());
    assert_eq!(
        key(
            &Candidate::Subscript {
                value: attr.clone(),
                load: true,
                key: 1
            },
            &bindings
        ),
        Some(&1)
    );
    assert_eq!(
        key(
            &Candidate::Subscript {
                value: attr,
                load: false,
                key: 1
            },
            &bindings
        ),
        None
    );
    assert!(!matches(&Access::Other, "environ", &bindings));
}
