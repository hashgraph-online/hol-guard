use super::pyjson::PyVal;
pub type Object = Vec<(String, PyVal)>;
pub fn get<'a>(m: &'a Object, k: &str) -> Option<&'a PyVal> {
    m.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}
pub fn put(m: &mut Object, k: String, v: PyVal) {
    if let Some((_, old)) = m.iter_mut().find(|(n, _)| *n == k) {
        *old = v
    } else {
        m.push((k, v))
    }
}
pub fn object(v: &PyVal) -> Object {
    v.as_dict().map(<[_]>::to_vec).unwrap_or_default()
}
pub fn parse(s: &str) -> Option<PyVal> {
    super::pyjson::parse_escaping_lone_surrogates(s).ok()
}
pub fn serialize(v: &PyVal) -> String {
    let mut out = String::new();
    super::manifest_parse::serialize(v, &mut out);
    out
}
