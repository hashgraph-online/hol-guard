//! Decode compact finite observations. No source values or names travel here.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
const LIMIT: usize = 200_000;
const INVALID: &str = "invalid compact Claude facts";
fn bytes(value: &Value, limit: usize) -> Result<Vec<u8>, &'static str> {
    let encoded = value.as_str().ok_or(INVALID)?;
    if encoded.len() > limit.div_ceil(3) * 4 {
        return Err(INVALID);
    }
    let decoded = STANDARD.decode(encoded).map_err(|_| INVALID)?;
    if decoded.len() > limit {
        return Err(INVALID);
    }
    Ok(decoded)
}
pub(super) fn expand(mut input: Value) -> Result<Value, &'static str> {
    let packages = input
        .get_mut("packages")
        .and_then(Value::as_array_mut)
        .ok_or(INVALID)?;
    if packages.len() > 32768 {
        return Err(INVALID);
    }
    let mut remaining = LIMIT;
    for package in packages {
        let fields = package.as_object_mut().ok_or(INVALID)?;
        let paths = bytes(fields.get("paths").ok_or(INVALID)?, remaining)?;
        remaining -= paths.len();
        let mut decoded = Vec::with_capacity(paths.len());
        for n in paths {
            if n > 8 {
                return Err(INVALID);
            }
            decoded.push(json!({"field":(["path","pluginPath","directory"][(n/3) as usize]), "shape":(["empty","relative","other"][(n%3) as usize])}));
        }
        fields.insert("paths".into(), Value::Array(decoded));
        let strict = fields.get("plugins_strict").ok_or(INVALID)?;
        if !strict.is_null() {
            let strict = bytes(strict, remaining)?;
            remaining -= strict.len();
            let decoded = strict
                .into_iter()
                .map(|n| match n {
                    0 => Ok(Value::String("absent".into())),
                    1 => Ok(Value::String("bool".into())),
                    2 => Ok(Value::String("other".into())),
                    _ => Err(INVALID),
                })
                .collect::<Result<Vec<_>, _>>()?;
            fields.insert("plugins_strict".into(), Value::Array(decoded));
        }
    }
    Ok(input)
}
