//! The person's database password file (GSB-T222).
//!
//! Only the home folder's `.pgpass` is read: never a workspace file, and never
//! the file an environment variable names, since the box can choose both. It
//! lends only when it holds exactly one entry and that entry names one host by
//! name, one port, one database and one user: a wildcard or a second entry
//! leaves the broker guessing which database the box meant, so it lends
//! nothing. A file other people can read lends nothing either, as the client
//! itself would ignore it. The home folder's `.postgresql/root.crt`, when
//! present, is the authority the broker verifies the server against.

use std::path::Path;

use guard_egress_broker::discover::read_capped;
use guard_egress_broker::{Database, Host};
use zeroize::Zeroizing;

const PASSWORD_FILE: &str = ".pgpass";
const AUTHORITY_FILE: &str = ".postgresql/root.crt";

/// The one database the password file names, when it can be lent safely.
pub(crate) fn lend(home: &Path) -> Option<Database> {
    let path = home.join(PASSWORD_FILE);
    if !private(&path) {
        return None;
    }
    let text = Zeroizing::new(read_capped(&path)?);
    // An authority the person keeps but the broker cannot read lends
    // nothing: the public roots are not a stand-in for it.
    let authority_path = home.join(AUTHORITY_FILE);
    let authority = match std::fs::symlink_metadata(&authority_path) {
        Ok(_) => Some(read_capped(&authority_path)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    from_text(&text, authority.as_deref().map(str::as_bytes))
}

#[cfg(unix)]
fn private(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn private(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

pub(crate) fn from_text(text: &str, authority_pem: Option<&[u8]>) -> Option<Database> {
    let mut entries = text
        .lines()
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'));
    let entry = entries.next()?;
    if entries.next().is_some() {
        return None;
    }
    let mut fields = split(entry)?;
    if fields.len() != 5 || fields[..4].iter().any(|field| field.as_str() == "*") {
        return None;
    }
    let password = std::mem::take(&mut *fields[4]);
    let host = Host::parse(&fields[0])?;
    let port = fields[1].parse::<u16>().ok()?;
    let identity = (fields[3].as_str().to_owned(), fields[2].as_str().to_owned());
    Database::new(host, port, identity, password, authority_pem)
}

/// The entry's colon-separated fields, with `\:` and `\\` read as the
/// characters they escape.
fn split(entry: &str) -> Option<Vec<Zeroizing<String>>> {
    let mut fields = vec![Zeroizing::new(String::new())];
    let mut characters = entry.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => fields.last_mut()?.push(characters.next()?),
            ':' => fields.push(Zeroizing::new(String::new())),
            other => fields.last_mut()?.push(other),
        }
    }
    Some(fields)
}

#[cfg(test)]
#[path = "guard_store_egress_database_tests.rs"]
mod tests;
