//! Directory controls for a reauthorized, unboxed workspace list.
//! Resolve each directory at its turn, after any preceding publish.
use super::{Session, INVALID};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Component, Path};

fn linked(found: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        found.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    found.is_symlink()
}

fn names(directory: &Path) -> io::Result<Vec<String>> {
    let mut names = fs::read_dir(directory)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| io::ErrorKind::InvalidData.into())
        })
        .collect::<io::Result<Vec<String>>>()?;
    names.retain(|name| !name.starts_with('.'));
    names.sort_unstable();
    Ok(names)
}

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn directory_step(
        &mut self,
        index: usize,
        step: &Value,
        root: &Value,
    ) -> Result<i64, String> {
        let root = Path::new(root.as_str().ok_or(INVALID)?);
        let raw = step["directory"].as_str().ok_or(INVALID)?;
        let path = Path::new(raw);
        let relative = path.strip_prefix(root).map_err(|_| INVALID)?;
        if !root.is_absolute()
            || relative
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(INVALID.into());
        }
        let mut emit = |error: bool, text: &str| {
            self.call(json!({"op":step["kind"],"index":index,"error":error,"text":text}))
                .map(|_| ())
        };
        let enter = step["kind"] == "enter";
        if enter
            && !path
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !linked(&m))
        {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(raw);
            emit(
                true,
                &format!("bash: cd: {name}: No such file or directory\n"),
            )?;
            return Ok(1);
        }
        let base = root.canonicalize().map_err(|_| INVALID)?;
        let directory = match path.canonicalize() {
            Ok(directory) if directory.starts_with(base) => directory,
            Ok(_) => return Err(INVALID.into()),
            Err(error) if !enter => {
                emit(true, &format!("ls: cannot access '{raw}': {error}\n"))?;
                return Ok(2);
            }
            Err(_) => return Err(INVALID.into()),
        };
        if enter {
            if step["announce"] == true {
                emit(
                    false,
                    &format!("{}\n", raw.replace(std::path::MAIN_SEPARATOR, "/")),
                )?;
            }
            return Ok(0);
        }
        let names = match names(&directory) {
            Ok(names) => names,
            Err(error) => {
                emit(true, &format!("ls: cannot access '{raw}': {error}\n"))?;
                return Ok(2);
            }
        };
        // A listing may be larger than one worker frame. Flush complete
        // names in order and await delivery before advancing to another step.
        let mut text = String::new();
        for name in names {
            text.push_str(&name);
            text.push('\n');
            if text.len() >= 64 * 1024 {
                emit(false, &text)?;
                text.clear();
            }
        }
        if !text.is_empty() {
            emit(false, &text)?;
        }
        Ok(0)
    }
}
