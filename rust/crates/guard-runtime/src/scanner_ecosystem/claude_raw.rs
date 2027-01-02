use super::*;
/// Serialize captured manifest and hook values without lossy JSON conversions.
pub fn raw_projection(
    d: &Value,
    manifest: &super::super::pyjson::PyVal,
    entry: &super::super::pyjson::PyVal,
    raw_files: &std::collections::BTreeMap<String, super::super::pyjson::PyVal>,
) -> (String, String) {
    use super::super::pyjson::PyVal;
    use super::super::raw_value::{get, object, put, serialize, Object};
    fn raw_events(v: &PyVal) -> bool {
        v.as_dict()
            .is_some_and(|o| o.iter().all(|(_, v)| v.as_list().is_some()))
    }
    fn append_raw(out: &mut Object, v: &PyVal) {
        if !raw_events(v) {
            return;
        }
        for (k, a) in v.as_dict().unwrap() {
            if let Some((_, PyVal::List(old))) = out.iter_mut().find(|(n, _)| n == k) {
                old.extend(a.as_list().unwrap().iter().cloned());
            } else {
                out.push((k.clone(), a.clone()));
            }
        }
    }
    let has_entry = entry.truthy();
    let overlay_exists = has_entry && d["overlay"] == true;
    let strict = entry.get("strict").unwrap_or(&PyVal::Bool(true));
    let mut manifest = if has_entry && !overlay_exists {
        object(entry)
    } else {
        object(manifest)
    };
    let declared = DECLARED
        .iter()
        .filter_map(|k| entry.get(k).map(|v| ((*k).into(), v.clone())))
        .collect::<Object>();
    let overlay = if overlay_exists && strict == &PyVal::Bool(true) {
        declared
    } else {
        vec![]
    };
    if overlay_exists {
        for k in DISPLAY {
            if let Some(v) = entry.get(k) {
                put(&mut manifest, (*k).into(), v.clone());
            }
        }
        if let Some(v) = entry.get("version") {
            if get(&manifest, "version").is_none() {
                manifest.push(("version".into(), v.clone()));
            }
        }
    }
    if d["marketplace"] == true {
        return (serialize(&PyVal::Dict(manifest)), "[]".into());
    }
    if let Some(v) = get(&manifest, "experimental")
        .and_then(|v| v.get("themes"))
        .cloned()
    {
        put(&mut manifest, "themes".into(), v);
    }
    let mut files = BTreeSet::new();
    let mut default = Vec::new();
    let mut declarations = Vec::new();
    let default_path = "hooks/hooks.json";
    if contains(d, "safe_files", default_path) {
        files.insert(default_path.to_owned());
        if let Some(v) = raw_files.get(default_path).and_then(|v| v.get("hooks")) {
            append_raw(&mut default, v);
        }
    }
    let base = if has_entry && !overlay_exists {
        &PyVal::Null
    } else {
        get(&manifest, "hooks").unwrap_or(&PyVal::Null)
    };
    let one = [base.clone()];
    let values = base.as_list().unwrap_or(&one);
    for v in values {
        if v.as_dict().is_some() {
            append_raw(&mut declarations, v)
        } else {
            for p in json_paths(d, "hooks", &super::super::fs_discovery::py_value(v)) {
                if files.insert(p.clone()) {
                    if let Some(h) = raw_files.get(&p).and_then(|v| v.get("hooks")) {
                        append_raw(&mut declarations, h);
                    }
                }
            }
        }
    }
    let raw_hook = entry.get("hooks").unwrap_or(&PyVal::Null);
    let entry_hook = if entry.get("hooks").is_some() && !raw_events(raw_hook) {
        &PyVal::Null
    } else if overlay_exists {
        get(&overlay, "hooks").unwrap_or(&PyVal::Null)
    } else {
        raw_hook
    };
    if raw_events(entry_hook) {
        for (k, v) in entry_hook.as_dict().unwrap() {
            put(&mut declarations, k.clone(), v.clone());
        }
    }
    append_raw(&mut default, &PyVal::Dict(declarations));
    if !default.is_empty() || get(&manifest, "hooks").is_some() {
        put(&mut manifest, "hooks".into(), PyVal::Dict(default));
    }
    let claims = overlay
        .into_iter()
        .filter(|(k, _)| k != "hooks")
        .collect::<Object>();
    (
        serialize(&PyVal::Dict(manifest)),
        serialize(&PyVal::List(if claims.is_empty() {
            vec![]
        } else {
            vec![PyVal::Dict(claims)]
        })),
    )
}
