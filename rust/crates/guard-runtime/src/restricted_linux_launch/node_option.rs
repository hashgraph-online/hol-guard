//! Whether an approved image takes the one Node option a boxed run sets.
//!
//! The answer comes from the image's own bytes, so an ordinary run needs no
//! second box only to read a help text. The image is read, never started.
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const OPTION: &[u8] = b"--disable-wasm-trap-handler";
const CHUNK: usize = 1024 * 1024;
/// Far above any Node image; a larger file is asked for its help text instead.
const LIMIT: u64 = 1024 * 1024 * 1024;

/// `none` when the image is Bun, which reads no Node option; `present` when the
/// image names the option; `probe` when only its help text can tell, as for a
/// small `node` that loads its options from a shared library.
pub(super) fn answer(image: &Path) -> &'static str {
    if image.file_name().is_some_and(|name| name == "bun") {
        return "none";
    }
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(image);
    if opened.and_then(names_option).unwrap_or(false) {
        "present"
    } else {
        "probe"
    }
}

fn names_option(file: File) -> std::io::Result<bool> {
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    let mut file = file.take(LIMIT);
    let mut held = Vec::with_capacity(CHUNK + OPTION.len());
    loop {
        let read = file.by_ref().take(CHUNK as u64).read_to_end(&mut held)?;
        if holds(&held, OPTION) {
            return Ok(true);
        }
        if read == 0 {
            return Ok(false);
        }
        // The option may lie across two chunks.
        held.drain(..held.len().saturating_sub(OPTION.len() - 1));
    }
}

/// Horspool search: an image is over a hundred megabytes, and a byte-by-byte
/// comparison of all of it would cost a good part of what this saves.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    let last = needle.len() - 1;
    let mut skip = [needle.len(); 256];
    for (at, byte) in needle[..last].iter().enumerate() {
        skip[usize::from(*byte)] = last - at;
    }
    let mut at = 0;
    while let Some(window) = haystack.get(at..at + needle.len()) {
        if window == needle {
            return true;
        }
        at += skip[usize::from(window[last])];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_is_read_for_the_option_wherever_it_lies() {
        let root = tempfile::tempdir().expect("temp root");
        let image = root.path().join("node");
        for start in [0, 1, CHUNK - OPTION.len(), CHUNK - 5, CHUNK, 2 * CHUNK - 1] {
            let mut bytes = vec![b'-'; start];
            bytes.extend(OPTION);
            bytes.extend([0; 9]);
            std::fs::write(&image, bytes).expect("image");
            assert_eq!(answer(&image), "present", "start={start}");
        }
        std::fs::write(&image, &OPTION[..OPTION.len() - 1]).expect("image");
        assert_eq!(answer(&image), "probe", "a shorter name is no evidence");
    }

    #[test]
    fn an_image_that_does_not_tell_is_asked_for_its_help_text() {
        let root = tempfile::tempdir().expect("temp root");
        assert_eq!(answer(&root.path().join("absent")), "probe");
        assert_eq!(answer(root.path()), "probe");
        let actual = root.path().join("actual");
        std::fs::write(&actual, OPTION).expect("image");
        let link = root.path().join("node");
        std::os::unix::fs::symlink(&actual, &link).expect("link");
        assert_eq!(answer(&link), "probe", "a link is not the approved image");
    }

    #[test]
    fn bun_reads_no_node_option() {
        assert_eq!(answer(Path::new("/opt/example/bin/bun")), "none");
        assert_eq!(answer(Path::new("/opt/example/bun/node")), "probe");
    }
}
