//! Shared test-only insertion-ordered CPython JSON oracle encoding.
use super::PyVal;

/// Exactly compact, UTF-8, insertion-ordered CPython json.dumps for synthetic
/// projection values. No arbitrary raw input enters the typed projector.
pub(super) fn encode(value: &PyVal, out: &mut Vec<u8>, allow_floats: bool) {
    match value {
        PyVal::Null => out.extend_from_slice(b"null"),
        PyVal::Bool(v) => out.extend_from_slice(if *v { b"true" } else { b"false" }),
        PyVal::Int(v) => out.extend_from_slice(v.as_bytes()),
        PyVal::Float(v) => {
            assert!(allow_floats, "terminal ABI refuses floats");
            assert!(v.is_finite());
            out.extend_from_slice(guard_contracts::python_float_repr(*v).as_bytes());
        }
        PyVal::Str(v) => guard_contracts::write_json_string_utf8(v, out),
        PyVal::List(items) => {
            out.push(b'[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode(v, out, allow_floats);
            }
            out.push(b']');
        }
        PyVal::Dict(items) => {
            out.push(b'{');
            for (i, (k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                guard_contracts::write_json_string_utf8(k, out);
                out.push(b':');
                encode(v, out, allow_floats);
            }
            out.push(b'}');
        }
    }
}
