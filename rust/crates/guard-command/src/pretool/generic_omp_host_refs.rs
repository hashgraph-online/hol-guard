//! Oh My Pi references to content the host holds: session artifacts, skills,
//! background jobs, scratch files and tool docs. None of them names a
//! filesystem path, so a read of one is answered from the host's own tables.

use crate::pretool::read_paths::omp_targets::line_selector;

/// `skill://<name>[/<relative.md>]` names a skill the host resolves from its
/// own registered skill roots; the name is a bounded token, never a path. The
/// scheme takes line selectors, so the same `:N-M` / `:raw` tail as
/// `local://` may follow.
fn skill_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("skill://") else {
        return false;
    };
    let mut chunks = rest.split(':');
    let name = chunks.next().unwrap_or_default();
    rest.len() <= 512 && name.split('/').all(host_name_token) && selector_chunks_ok(chunks)
}

/// `cfg://` lists Oh My Pi's settings, `cfg://<namespace>` one subtree and
/// `cfg://<setting>` one setting, rendered from the host's in-memory settings
/// registry with every credential value replaced by `<redacted>`. Only a write
/// to the scheme changes a setting, and the host asks the user first.
fn cfg_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("cfg://") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let mut chunks = rest.split(':');
    let name = chunks.next().unwrap_or_default();
    let parts: Vec<&str> = name.split('/').collect();
    rest.len() <= 256
        && parts.len() <= 4
        && parts.iter().copied().all(host_name_token)
        && selector_chunks_ok(chunks)
}

/// `agent://<id>` reads a subagent's published output: the host lists its
/// session artifact directories and serves `<id>.md` only when that exact name
/// is listed, or the running agent's progress when none is yet. A `/`-joined
/// tail picks a value out of the output's JSON sidecar. `agent://all` is a
/// write-only broadcast target, so it stays out.
fn agent_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("agent://") else {
        return false;
    };
    let mut chunks = rest.split(':');
    let target = chunks.next().unwrap_or_default();
    let mut parts = target.split('/');
    let id = parts.next().unwrap_or_default();
    let below: Vec<&str> = parts.collect();
    rest.len() <= 512
        && host_name_token(id)
        && !id.eq_ignore_ascii_case("all")
        && below.len() <= 8
        && below.iter().copied().all(host_name_token)
        && selector_chunks_ok(chunks)
}

/// One `/`-separated part of a `skill://` or `local://` name: a bounded,
/// non-hidden run of letters, digits, `-`, `_` and `.`.
fn host_name_token(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 128
        && !part.starts_with('.')
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Reason code for host-held reference selectors, `None` for real paths.
pub(in crate::pretool) fn host_reference_reason(
    value: &str,
    cwd: Option<&str>,
) -> Option<&'static str> {
    if artifact_reference(value) {
        Some("native_omp_artifact_read")
    } else if skill_reference(value) {
        Some("native_omp_skill_read")
    } else if proc_reference(value) {
        Some("native_omp_proc_read")
    } else if agent_reference(value) {
        Some("native_omp_agent_read")
    } else if cfg_reference(value) {
        Some("native_omp_settings_read")
    } else if local_reference(value) {
        Some("native_omp_local_read")
    } else if device_docs_reference(value) || help_docs_reference(value) {
        Some("native_omp_device_docs_read")
    } else if reply_reference(value) && no_reply_named_folder(cwd) {
        Some("native_omp_reply_read")
    } else {
        None
    }
}

/// `out://` and `out://<name>` are Oh My Pi's reply channel: a write there
/// shows the user Markdown, and the host refuses every read with "out:// is
/// write-only". A host from before the scheme has no handler for it and
/// reads the spelling as the relative path `<cwd>/out:/<name>` instead, which
/// [`no_reply_named_folder`] rules out before the read passes. The name is
/// held to bounded tokens all the same, so `..`, hidden, `~` and absolute
/// spellings stay reviewed.
fn reply_reference(value: &str) -> bool {
    value
        .strip_prefix("out://")
        .is_some_and(named_entry_or_root)
}

/// True when the working folder is known and holds no `out:` entry, so a host
/// that reads `out://<name>` as a relative path finds nothing to open. An
/// entry of that name, or one Guard cannot look for, keeps the read reviewed:
/// it could be a link to a folder outside the workspace.
fn no_reply_named_folder(cwd: Option<&str>) -> bool {
    cwd.map(std::path::Path::new)
        .filter(|cwd| cwd.is_absolute())
        .is_some_and(|cwd| {
            std::fs::symlink_metadata(cwd.join("out:"))
                .is_err_and(|error| no_such_entry(error.kind()))
        })
}

/// Windows allows no file or folder name with a colon in it, so it calls the
/// name invalid where other systems say there is no such entry. Elsewhere an
/// invalid name says nothing about the entry and keeps the read reviewed.
fn no_such_entry(kind: std::io::ErrorKind) -> bool {
    kind == std::io::ErrorKind::NotFound
        || (cfg!(windows) && kind == std::io::ErrorKind::InvalidFilename)
}

/// `local://` lists the session's scratch root and `local://<name>` reads one
/// file in it, such as the `paste-N.md` a large paste becomes or a plan the
/// session wrote. The host resolves the name under that root and refuses any
/// target outside it; the name here is also bounded tokens joined by `/`, so
/// `..`, absolute, hidden, `~` and percent-encoded names stay reviewed. An
/// optional line range or `raw` follows, as for `artifact://`.
fn local_reference(value: &str) -> bool {
    value
        .strip_prefix("local://")
        .is_some_and(named_entry_or_root)
}

/// The part of a `local://` or `out://` reference after the scheme: empty for
/// the root, or a name of bounded tokens joined by `/` with an optional
/// selector tail.
fn named_entry_or_root(rest: &str) -> bool {
    if rest.is_empty() {
        return true;
    }
    let mut chunks = rest.split(':');
    let name = chunks.next().unwrap_or_default();
    rest.len() <= 512 && name.split('/').all(host_name_token) && selector_chunks_ok(chunks)
}

/// `local://<name>` as an edit header: one file in the session's scratch
/// root, which the host creates for the session outside the workspace and
/// resolves the name under. The name takes the same bounded tokens as a read
/// of the scheme and no selector tail, so `..`, hidden, `~`, absolute and
/// percent-encoded names, and the bare root, stay reviewed.
pub(in crate::pretool) fn local_scratch_file(value: &str) -> bool {
    value
        .strip_prefix("local://")
        .is_some_and(|name| name.len() <= 512 && name.split('/').all(host_name_token))
}

/// `artifact://<digits>` names an Oh My Pi session artifact, never a path.
/// It may carry an `N-M` line range, `raw`, or one of each in either order;
/// `raw` only drops line formatting from the same artifact.
fn artifact_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("artifact://") else {
        return false;
    };
    let mut chunks = rest.split(':');
    let id = chunks.next().unwrap_or_default();
    let number = |part: &str| {
        !part.is_empty() && part.len() <= 9 && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    number(id) && selector_chunks_ok(chunks)
}

/// `proc://` lists the session's own background jobs and `proc://<id>` shows
/// one job's status and output, with an optional line window. The host serves
/// both from its job table, never from a path. `proc://<id>/streams[/<n>]`
/// reads one job's pipe streams the same way, and any other part after the id
/// is a URL the host refuses with its usage text, so a model that guesses
/// `proc://<id>/output` gets that answer instead of an approval wait.
/// `proc://<id>/kill` and `/mode` are write targets, so they stay out.
fn proc_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("proc://") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let mut chunks = rest.split(':');
    let target = chunks.next().unwrap_or_default();
    let mut parts = target.split('/');
    let id = parts.next().unwrap_or_default();
    let below: Vec<&str> = parts.collect();
    rest.len() <= 512
        && host_name_token(id)
        && below.len() <= 2
        && below.iter().copied().all(host_name_token)
        && !matches!(below.first(), Some(&"kill" | &"mode"))
        && selector_chunks_ok(chunks)
}

/// `xd://` lists the session's mounted tool devices, `xd://<tool>` shows one
/// tool's docs and parameter schema, and `xd://<tool>/<topic>` one named doc
/// topic. A read of any of them returns text the host holds in memory; only a
/// write to `xd://<tool>` runs the tool, and that goes through the write tool.
fn device_docs_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("xd://") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    rest.len() <= 256 && parts.len() <= 2 && parts.iter().copied().all(host_name_token)
}

/// `help://<tool>` lists one tool's doc topics and `help://<tool>/<topic>`
/// reads one of them: the reference text a tool's description links, which
/// Oh My Pi 19 serves read-only from memory in place of `xd://`'s docs. The
/// scheme is immutable, so a write to it never runs anything. The eval
/// prelude hands its own `read("help://...")` to the read tool with `:raw`
/// appended, so the same selector tail as `local://` follows.
fn help_docs_reference(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("help://") else {
        return false;
    };
    let mut chunks = rest.split(':');
    let target = chunks.next().unwrap_or_default();
    let parts: Vec<&str> = target.split('/').collect();
    rest.len() <= 256
        && (1..=2).contains(&parts.len())
        && parts.iter().copied().all(host_name_token)
        && selector_chunks_ok(chunks)
}

/// Whether `path` names Oh My Pi's own tool documentation, `xd://` or
/// `help://`. The eval `read` helper hands such a URL to the read tool, whose
/// own proof judges its exact shape.
pub(in crate::pretool) fn tool_docs_url(path: &str) -> bool {
    path.starts_with("xd://") || path.starts_with("help://")
}

/// The `:`-separated tail the host peels from a reference: at most one line
/// window and one `raw`, in either order. The window takes the same forms as a
/// file read's (`N`, `N-`, `N-M`, `N+K`, the last-lines `-N`, or a comma list
/// of them); each picks lines of the one reference, never another target.
fn selector_chunks_ok<'a>(mut chunks: impl Iterator<Item = &'a str>) -> bool {
    let (mut raw, mut window) = (false, false);
    chunks.all(|chunk| {
        if chunk.eq_ignore_ascii_case("raw") && !raw {
            raw = true;
            return true;
        }
        let fresh = !window && line_selector(chunk);
        window = true;
        fresh
    })
}
