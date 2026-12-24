//! Fixed, private namespace plan validation before any repository execution.
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(super) type Result<T> = std::result::Result<T, &'static str>;
pub(super) const DIRECTORY: &str = "/guard-linux-plan";
pub(super) const FILENAME: &str = "linux-plan.json";
pub(super) const MAX_BYTES: u64 = 64 * 1024 * 1024;
const FIELDS: &[&str] = &[
    "schema",
    "command",
    "read_roots",
    "read_files",
    "list_roots",
    "write_roots",
    "executables",
    "read_identities",
    "write_identities",
    "device_files",
    "mapping_records",
];

/// A system folder that one rule grants whole, and the folder discovery proved it for.
#[derive(serde::Serialize)]
#[serde(transparent)]
pub(super) struct ReadRoot {
    pub path: PathBuf,
    #[serde(skip)]
    pub identity: (u64, u64),
}

pub(super) struct Plan {
    pub command: Vec<String>,
    pub read_roots: Vec<ReadRoot>,
    pub read_files: Vec<PathBuf>,
    pub list_roots: Vec<PathBuf>,
    pub write_roots: Vec<PathBuf>,
    pub executables: Vec<PathBuf>,
    pub device_files: Vec<PathBuf>,
    pub read_identities: BTreeMap<PathBuf, (u64, u64)>,
    pub write_identities: BTreeMap<PathBuf, (u64, u64)>,
    pub mapping_records: Value,
    /// Read files that may have a second name: discovery verified each.
    pub linked_files: BTreeSet<PathBuf>,
    /// The identity of the run's own shared memory, once the launcher mounted it.
    pub shared_memory: Option<(u64, u64)>,
}

fn paths(value: &Value) -> Result<Vec<PathBuf>> {
    let values = value.as_array().ok_or("Invalid Linux path vector.")?;
    values
        .iter()
        .map(|v| {
            let text = v.as_str().ok_or("Invalid Linux path vector.")?;
            if text.contains('\0') || !Path::new(text).is_absolute() {
                return Err("Invalid Linux path vector.");
            }
            Ok(PathBuf::from(text))
        })
        .collect()
}

/// Each folder comes with its identity, and none is granted twice.
fn read_roots(value: &Value) -> Result<Vec<ReadRoot>> {
    let listed: Vec<(PathBuf, u64, u64)> =
        serde_json::from_value(value.clone()).map_err(|_| "Invalid Linux path vector.")?;
    let distinct: BTreeSet<_> = listed.iter().map(|(path, ..)| path).collect();
    if distinct.len() != listed.len() || !listed.iter().all(|(path, ..)| path.is_absolute()) {
        return Err("Invalid Linux path vector.");
    }
    Ok(listed
        .into_iter()
        .map(|(path, device, inode)| ReadRoot {
            path,
            identity: (device, inode),
        })
        .collect())
}

fn identities(value: &Value, paths: &[PathBuf]) -> Result<BTreeMap<PathBuf, (u64, u64)>> {
    let records = value
        .as_array()
        .filter(|v| v.len() == paths.len())
        .ok_or("Incomplete Linux inode evidence.")?;
    let mut listed = Vec::with_capacity(records.len());
    for record in records {
        let values = record
            .as_array()
            .filter(|v| v.len() == 3)
            .ok_or("Invalid Linux inode evidence.")?;
        let path = PathBuf::from(values[0].as_str().ok_or("Invalid Linux inode evidence.")?);
        let first = values[1].as_u64().ok_or("Invalid Linux inode evidence.")?;
        let second = values[2].as_u64().ok_or("Invalid Linux inode evidence.")?;
        listed.push((path, (first, second)));
    }
    // Both lists arrive in path order, and a system index holds tens of
    // thousands of paths: building the map from the whole list compares each
    // path with its neighbor only. A list in another order is sorted first.
    let result: BTreeMap<_, _> = listed.into_iter().collect();
    if result.len() != records.len() {
        return Err("Ambiguous Linux inode evidence.");
    }
    if !result.keys().eq(paths)
        && result.keys().collect::<BTreeSet<_>>() != paths.iter().collect::<BTreeSet<_>>()
    {
        return Err("Mismatched Linux inode evidence.");
    }
    Ok(result)
}

pub(super) fn locator(digest: &str) -> Result<()> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return Err("Invalid private Linux plan locator.");
    }
    Ok(())
}

/// A linked folder on the host is mounted as a real one, so an approved image
/// keeps its spelled path in the box. The mapping step binds the inspected image
/// there, which is what makes that spelling the approved program.
fn bound_spelling(records: &Value, executables: &[PathBuf], image: &Path) -> bool {
    records.as_array().into_iter().flatten().any(|record| {
        record["path"]
            .as_str()
            .is_some_and(|path| executables.iter().any(|known| known == Path::new(path)))
            && record["targets"].as_array().is_some_and(|targets| {
                targets
                    .iter()
                    .any(|target| target.as_str().map(Path::new) == Some(image))
            })
    })
}

pub(super) fn parse(value: Value) -> Result<Plan> {
    let object = value
        .as_object()
        .ok_or("Unsupported Linux execution plan.")?;
    if object
        .keys()
        .map(String::as_str)
        .filter(|key| *key != "linked_files")
        .collect::<BTreeSet<_>>()
        != FIELDS.iter().copied().collect()
        || value["schema"].as_str() != Some("guard-linux-readonly-plan.v2")
    {
        return Err("Unsupported Linux execution plan.");
    }
    let command: Vec<String> = serde_json::from_value(value["command"].clone())
        .map_err(|_| "Invalid Linux command vector.")?;
    if command.is_empty()
        || command.len() > 4096
        || command.iter().any(|v| v.contains('\0'))
        || command.iter().map(String::len).sum::<usize>() > 1_048_576
    {
        return Err("Invalid Linux command vector.");
    }
    let read_roots = read_roots(&value["read_roots"])?;
    let read_files = paths(&value["read_files"])?;
    let list_roots = paths(&value["list_roots"])?;
    let write_roots = paths(&value["write_roots"])?;
    let executables = paths(&value["executables"])?;
    let device_files = paths(&value["device_files"])?;
    if read_roots.len()
        + read_files.len()
        + list_roots.len()
        + write_roots.len()
        + executables.len()
        + device_files.len()
        > 250_000
        || !Path::new(&command[0]).is_absolute()
    {
        return Err("Linux plan exceeds its boundary.");
    }
    let read_identities = identities(&value["read_identities"], &read_files)?;
    let linked_files: BTreeSet<PathBuf> = match value.get("linked_files") {
        Some(listed) => paths(listed)?.into_iter().collect(),
        None => BTreeSet::new(),
    };
    if !linked_files
        .iter()
        .all(|path| read_identities.contains_key(path))
    {
        return Err("Invalid Linux path vector.");
    }
    let write_identities = identities(&value["write_identities"], &write_roots)?;
    let image = Path::new(&command[0])
        .canonicalize()
        .map_err(|_| "The command does not resolve to an approved image.")?;
    if !executables.contains(&image)
        && !bound_spelling(&value["mapping_records"], &executables, &image)
    {
        return Err("The command does not resolve to an approved image.");
    }
    Ok(Plan {
        command,
        read_roots,
        read_files,
        list_roots,
        write_roots,
        executables,
        device_files,
        read_identities,
        write_identities,
        mapping_records: value["mapping_records"].clone(),
        linked_files,
        shared_memory: None,
    })
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
