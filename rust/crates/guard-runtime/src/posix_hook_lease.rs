//! Open a private hook liveness record and transfer its locked file descriptor.

use std::fs::File;
use std::io::{self, IoSlice, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::posix_hook_ack::{
    lock_directory, open_file, remove, DirectoryUse, GENERATION_PREFIX, READINESS_PREFIX, SUFFIX,
};

pub(crate) const COMMAND: &str = "posix-hook-lease";
pub(crate) const FEATURE: &str = "native-posix-hook-lease-v1";
const SCHEMA: &str = "posix-hook-lease.v1";
const INVALID: &str = "posix_hook_lease_request_invalid";
const UNAVAILABLE: &str = "posix_hook_lease_unavailable";
const MAX_REQUEST: usize = 16_384;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Generation {
        schema: String,
        guard_home: PathBuf,
        generation: u64,
    },
    Readiness {
        schema: String,
        guard_home: PathBuf,
    },
}

pub(crate) fn run(mut input: impl Read, socket: RawFd) -> Result<(), String> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.len() > MAX_REQUEST {
        return Err(INVALID.to_owned());
    }
    let request = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    let (schema, home, generation) = match request {
        Request::Generation {
            schema,
            guard_home,
            generation,
        } => (schema, guard_home, Some(generation)),
        Request::Readiness { schema, guard_home } => (schema, guard_home, None),
    };
    if schema != SCHEMA || !home.is_absolute() {
        return Err(INVALID.to_owned());
    }
    deliver(&home, generation, socket).map_err(|_| UNAVAILABLE.to_owned())
}

fn deliver(home: &Path, generation: Option<u64>, socket: RawFd) -> io::Result<()> {
    let purpose = if generation.is_some() {
        DirectoryUse::Generation
    } else {
        DirectoryUse::Readiness
    };
    let (directory, _lock) = lock_directory(home, purpose)?;
    if let Some(generation) = generation {
        let name = format!("{GENERATION_PREFIX}{generation}{SUFFIX}");
        let file = open_file(&directory, &name, OFlag::O_RDWR | OFlag::O_CREAT)?;
        fs2::FileExt::lock_shared(&file)?;
        return send(socket, &file, json!({"generation": generation}));
    }

    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| io::ErrorKind::Other)?;
    let publication = hex::encode(nonce);
    let name = format!("{READINESS_PREFIX}{publication}{SUFFIX}");
    let file = open_file(
        &directory,
        &name,
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL,
    )?;
    let result = send_readiness(&file, publication, socket);
    if result.is_err() {
        let _ = remove(&directory, &name);
    }
    result
}

fn send_readiness(file: &File, publication: String, socket: RawFd) -> io::Result<()> {
    fs2::FileExt::try_lock_exclusive(file)?;
    let metadata = file.metadata()?;
    send(
        socket,
        file,
        json!({
            "publication": publication,
            "device": metadata.dev(),
            "inode": metadata.ino(),
        }),
    )
}

fn send(socket: RawFd, file: &File, answer: Value) -> io::Result<()> {
    let answer = answer.to_string();
    let descriptors = [file.as_raw_fd()];
    let written = sendmsg::<()>(
        socket,
        &[IoSlice::new(answer.as_bytes())],
        &[ControlMessage::ScmRights(&descriptors)],
        MsgFlags::MSG_DONTWAIT,
        None,
    )?;
    if written != answer.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}
