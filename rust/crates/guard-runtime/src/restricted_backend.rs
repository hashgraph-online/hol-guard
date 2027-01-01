use std::collections::BTreeMap;
#[cfg(any(not(windows), test))]
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
#[cfg(any(not(windows), test))]
use std::io::{Seek, SeekFrom};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const COMMAND: &str = "restricted-backend";
pub(crate) const FEATURE: &str = "restricted-backend-v1";
const REQUEST_LIMIT: u64 = 16 * 1024 * 1024;
pub(crate) const OUTPUT_LIMIT: usize = 1024 * 1024;
const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";
pub(crate) const TRUNCATED: &str = "\n[HOL Guard truncated restricted pytest output]\n";
const DENIAL_MARKERS: [&str; 4] = [
    "eperm",
    "erofs",
    "operation not permitted",
    "read-only file system",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) command: Vec<String>,
    pub(crate) environment: BTreeMap<String, String>,
    pub(crate) cwd: PathBuf,
    pub(crate) timeout_seconds: u64,
    pub(crate) node_virtual_address_space: bool,
    pub(crate) merge_stderr: bool,
}

pub(crate) fn run() -> Value {
    let mut input = BufReader::new(io::stdin());
    let mut bytes = Vec::new();
    if (&mut input)
        .take(REQUEST_LIMIT + 1)
        .read_until(b'\n', &mut bytes)
        .is_err()
        || bytes.len() as u64 > REQUEST_LIMIT
        || !bytes.ends_with(b"\n")
    {
        return unavailable("Invalid native restricted execution request.");
    }
    let request = match decode(&bytes) {
        Ok(request) => request,
        Err(error) => return unavailable(&error),
    };
    match execute(&request, input) {
        Ok(value) => value,
        Err(error) => unavailable(&format!(
            "Native restricted execution could not complete: {error}"
        )),
    }
}

fn decode(bytes: &[u8]) -> Result<Request, String> {
    let request: Request = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if request.command.is_empty()
        || request.command[0].is_empty()
        || request.command.iter().any(|part| part.contains('\0'))
        || request
            .environment
            .iter()
            .any(|(key, value)| key.is_empty() || key.contains(['=', '\0']) || value.contains('\0'))
        || !request.cwd.is_absolute()
        || !(1..=86_520).contains(&request.timeout_seconds)
    {
        return Err("Invalid native restricted execution request.".to_owned());
    }
    Ok(request)
}

fn denies_writes(streams: [&[u8]; 2]) -> bool {
    streams.iter().any(|raw| {
        let lower = raw.to_ascii_lowercase();
        DENIAL_MARKERS.iter().any(|marker| {
            lower
                .windows(marker.len())
                .any(|part| part == marker.as_bytes())
        })
    })
}

type CapturedStream = (Vec<u8>, bool);

struct CapturedRun {
    code: i32,
    timed_out: bool,
    stdout: CapturedStream,
    stderr: CapturedStream,
}

#[cfg(not(windows))]
fn capture_request(request: &Request, input: BufReader<io::Stdin>) -> io::Result<CapturedRun> {
    let stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    let (code, timed_out) = supervise(request, &stdout, &stderr, input)?;
    Ok(CapturedRun {
        code,
        timed_out,
        stdout: captured(stdout)?,
        stderr: captured(stderr)?,
    })
}

fn execute(request: &Request, input: BufReader<io::Stdin>) -> io::Result<Value> {
    let CapturedRun {
        code,
        timed_out,
        stdout,
        stderr,
    } = capture_request(request, input)?;
    #[cfg(windows)]
    let code = u32::from_ne_bytes(code.to_ne_bytes());
    let write_denied = denies_writes([stdout.0.as_slice(), stderr.0.as_slice()]);
    Ok(json!({
        "schema": "guard-restricted-backend-result.v1",
        "exit_code": code,
        "timed_out": timed_out,
        "stdout": stream(&stdout.0, stdout.1),
        "stderr": stream(&stderr.0, stderr.1),
        "write_denied": write_denied,
    }))
}

#[cfg(unix)]
pub(crate) fn configure(
    command: &mut Command,
    request: &Request,
    stdout: &File,
    stderr: &File,
) -> io::Result<()> {
    command
        .env_clear()
        .envs(&request.environment)
        .current_dir(&request.cwd)
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(if request.merge_stderr { stdout } else { stderr }.try_clone()?);
    Ok(())
}

#[cfg(any(not(windows), test))]
fn captured(mut file: File) -> io::Result<CapturedStream> {
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take((OUTPUT_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    let truncated = bytes.len() > OUTPUT_LIMIT;
    bytes.truncate(OUTPUT_LIMIT);
    Ok((bytes, truncated))
}

#[cfg(any(windows, test))]
fn drain_bounded(mut stream: impl Read, limit: usize) -> io::Result<CapturedStream> {
    let mut retained = Vec::with_capacity(limit);
    let mut truncated = false;
    let mut chunk = [0_u8; 8192];
    loop {
        let count = match stream.read(&mut chunk) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if count == 0 {
            return Ok((retained, truncated));
        }
        let keep = count.min(limit - retained.len());
        retained.extend_from_slice(&chunk[..keep]);
        truncated |= count > keep;
    }
}

fn stream(bytes: &[u8], truncated: bool) -> Value {
    let mut text = display_text(bytes);
    if truncated {
        text.push_str(TRUNCATED);
    }
    json!({"base64": STANDARD.encode(bytes), "text": text, "truncated": truncated})
}

pub(crate) fn display_text(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .replace("\r\n", "\n")
        .chars()
        .map(|character| {
            if character == '\n' || character == '\t' || u32::from(character) >= 32 {
                character
            } else {
                '\u{fffd}'
            }
        })
        .collect()
}

fn unavailable(message: &str) -> Value {
    json!({"reason_code": UNAVAILABLE, "message": message})
}

#[cfg(unix)]
use crate::contained_workspace_sink::supervise_backend as supervise;

#[cfg(windows)]
#[path = "restricted_backend_windows.rs"]
mod windows;
#[cfg(windows)]
use windows::capture_request;

#[cfg(not(any(unix, windows)))]
fn supervise(_: &Request, _: &File, _: &File, _: BufReader<io::Stdin>) -> io::Result<(i32, bool)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Restricted execution is unavailable.",
    ))
}

#[cfg(test)]
#[path = "restricted_backend_tests.rs"]
mod tests;
