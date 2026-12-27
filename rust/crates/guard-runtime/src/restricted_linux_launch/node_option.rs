//! Whether an approved image takes the one Node option a boxed run sets.
//!
//! The answer comes from the image's own bytes, so an ordinary run needs no
//! second box only to read a help text. The image is read, never started.
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Instant;

/// What an image that registers the option holds, each as a whole C string:
/// the option's name and the help text Node registers with it. The name alone
/// may be a mention or a part of a longer name, and a Node that does not know
/// the option refuses to start with it. Another wording of the help text is no
/// evidence, so such a Node is asked for its help text instead.
const REGISTERED: [&[u8]; 2] = [
    b"\0--disable-wasm-trap-handler\0",
    b"\0Disable trap-handler-based WebAssembly bound checks. V8 will insert inline bound checks when compiling WebAssembly which may slow down performance.\0",
];
const CHUNK: usize = 1024 * 1024;
/// Twice the size of a Node image; a larger file is not read.
const LIMIT: u64 = 256 * 1024 * 1024;

/// `none` when the image is Bun, which reads no Node option; `present` when the
/// image registers the option; `probe` when only its help text can tell, as for
/// a small `node` that loads its options from a shared library, for an image
/// that is too large and for one that cannot be read in the caller's time.
pub(super) fn answer(image: &Path, deadline: Instant) -> &'static str {
    if image.file_name().is_some_and(|name| name == "bun") {
        return "none";
    }
    let stop = reading_ends(Instant::now(), deadline);
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(image);
    if opened
        .and_then(|file| registers_option(file, stop))
        .unwrap_or(false)
    {
        "present"
    } else {
        "probe"
    }
}

/// Half of the time the caller has left. The answer `probe` must still arrive
/// before the caller's deadline, or it would be an error and no answer.
fn reading_ends(now: Instant, deadline: Instant) -> Instant {
    now + deadline.saturating_duration_since(now) / 2
}

fn registers_option(file: File, stop: Instant) -> std::io::Result<bool> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Ok(false);
    }
    let overlap = REGISTERED.map(<[u8]>::len).into_iter().max().unwrap_or(1) - 1;
    // The file may grow while it is read.
    let mut file = file.take(LIMIT);
    let mut held = Vec::with_capacity(CHUNK + overlap);
    let mut found = [false; REGISTERED.len()];
    while Instant::now() < stop {
        let read = file.by_ref().take(CHUNK as u64).read_to_end(&mut held)?;
        for (found, text) in found.iter_mut().zip(REGISTERED) {
            *found = *found || holds(&held, text);
        }
        if found == [true; REGISTERED.len()] {
            return Ok(true);
        }
        if read == 0 {
            break;
        }
        // A text may lie across two chunks.
        held.drain(..held.len().saturating_sub(overlap));
    }
    Ok(false)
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
    use std::time::Duration;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn image(root: &Path, parts: &[&[u8]]) -> std::path::PathBuf {
        let image = root.join("node");
        std::fs::write(&image, parts.concat()).expect("image");
        image
    }

    #[test]
    fn an_image_is_read_for_the_registered_option_wherever_it_lies() {
        let root = tempfile::tempdir().expect("temp root");
        let [name, help] = REGISTERED;
        for text in REGISTERED {
            for start in [0, 1, CHUNK - text.len(), CHUNK - 5, CHUNK, 2 * CHUNK - 1] {
                let other = if text == name { help } else { name };
                let gap = vec![b'-'; start];
                let node = image(root.path(), &[&gap, text, b"code", other, &[0; 9]]);
                assert_eq!(answer(&node, soon()), "present", "start={start}");
                let node = image(root.path(), &[other, &gap, text]);
                assert_eq!(answer(&node, soon()), "present", "last, start={start}");
            }
        }
    }

    #[test]
    fn a_mention_of_the_option_is_no_evidence() {
        let root = tempfile::tempdir().expect("temp root");
        let [name, help] = REGISTERED;
        let bare = &name[1..name.len() - 1];
        for (case, parts) in [
            ("name without its help text", vec![name]),
            ("help text without its name", vec![help]),
            ("longer name", vec![&b"\0"[..], bare, b"-extra\0", help]),
            ("end of a longer name", vec![b"\0--no", bare, b"\0", help]),
            (
                "part of a sentence",
                vec![b"\0See ", bare, b" for this.\0", help],
            ),
            ("shorter name", vec![&name[..name.len() - 2], b"\0", help]),
            (
                "other help text",
                vec![name, &help[..help.len() - 2], b"\0"],
            ),
        ] {
            let node = image(root.path(), &parts);
            assert_eq!(answer(&node, soon()), "probe", "{case}");
        }
    }

    #[test]
    fn an_image_is_read_only_within_the_callers_time() {
        let root = tempfile::tempdir().expect("temp root");
        let node = image(root.path(), &REGISTERED);
        let asked = |deadline| {
            let input = serde_json::json!({"executable": node});
            super::super::evaluate("linux_node_option", &input, deadline)["value"].clone()
        };
        assert_eq!(asked(soon()), "present");
        assert_eq!(asked(Instant::now()), "probe", "no time is left");
        let now = Instant::now();
        let second = Duration::from_secs(1);
        assert_eq!(reading_ends(now, now + 2 * second), now + second);
        assert_eq!(
            reading_ends(now + second, now),
            now + second,
            "already over"
        );
    }

    #[test]
    fn an_image_of_no_sane_size_is_not_read() {
        let root = tempfile::tempdir().expect("temp root");
        let node = image(root.path(), &REGISTERED);
        let file = OpenOptions::new().write(true).open(&node).expect("open");
        file.set_len(LIMIT).expect("largest size");
        assert_eq!(answer(&node, soon()), "present");
        file.set_len(LIMIT + 1).expect("one byte more");
        assert_eq!(answer(&node, soon()), "probe");
    }

    #[test]
    fn an_image_that_does_not_tell_is_asked_for_its_help_text() {
        let root = tempfile::tempdir().expect("temp root");
        assert_eq!(answer(&root.path().join("absent"), soon()), "probe");
        assert_eq!(answer(root.path(), soon()), "probe");
        let actual = image(root.path(), &REGISTERED);
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&actual, &link).expect("link");
        assert_eq!(answer(&actual, soon()), "present");
        assert_eq!(
            answer(&link, soon()),
            "probe",
            "a link is not the approved image"
        );
    }

    #[test]
    fn bun_reads_no_node_option() {
        assert_eq!(answer(Path::new("/opt/example/bin/bun"), soon()), "none");
        assert_eq!(answer(Path::new("/opt/example/bun/node"), soon()), "probe");
    }
}
