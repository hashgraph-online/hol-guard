//! Which options a Node image offers, read from the image itself.
//!
//! Node registers each of its options under its spelled name, which the
//! compiler stores in the image as one NUL-terminated string. Reading the
//! image starts nothing, so it needs neither a sandbox nor a second index of
//! the system's folders. An image that does not hold Node's own options, such
//! as one that keeps them in a shared `libnode` or a script in front of Node,
//! gets no answer here.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::LazyLock;

use regex::bytes::Regex;

/// The largest executable a launch admits.
const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
const CHUNK: usize = 1024 * 1024;
/// The option asked for, and one every Node release has, which shows that an
/// image holds Node's option names at all.
static NAMES: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?-u)\x00--(?:disable-wasm-trap-handler|throw-deprecation)\x00").ok()
});
const WANTED: &[u8] = b"\0--disable-wasm-trap-handler\0";

/// Whether the Node at `image` takes `--disable-wasm-trap-handler`, or `None`
/// when the image does not say.
pub(super) fn offers_wasm_trap_option(image: &Path) -> Option<bool> {
    let image = image.canonicalize().ok()?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(image)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_IMAGE_BYTES {
        return None;
    }
    let mut prefix = [0u8; 4];
    file.read_exact(&mut prefix).ok()?;
    if &prefix != b"\x7fELF" {
        return None;
    }
    search(file.take(MAX_IMAGE_BYTES), CHUNK)
}

fn search(mut source: impl Read, chunk: usize) -> Option<bool> {
    let names = NAMES.as_ref()?;
    // A name can lie across two reads, so each keeps the end of the one before.
    let kept = WANTED.len() - 1;
    let mut buffer = vec![0u8; kept + chunk];
    let mut held = 0;
    let mut node = false;
    loop {
        let count = source.read(&mut buffer[held..]).ok()?;
        if count == 0 {
            return node.then_some(false);
        }
        let filled = held + count;
        let mut from = 0;
        while let Some(name) = names.find_at(&buffer[..filled], from) {
            if name.as_bytes() == WANTED {
                return Some(true);
            }
            node = true;
            // The NUL that ends one name can start the next.
            from = name.end() - 1;
        }
        held = filled.min(kept);
        buffer.copy_within(filled - held..filled, 0);
    }
}

#[cfg(test)]
#[path = "contained_readonly_node_image_tests.rs"]
mod tests;
