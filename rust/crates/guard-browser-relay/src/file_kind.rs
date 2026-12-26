//! What kind of file a download is, read from its content and checked against its name
//! (BPN-T062).
//!
//! A download's name is chosen by the site that sends it, so the name alone cannot say what the
//! file is. The first and last bytes can: programs, installers and disk images carry fixed marks.
//! A file whose content is a program, script, installer or disk image while its name says
//! something else is a mismatch, and the relay never hands such a file to the driver.

/// A download's kind, as shown on its card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Program,
    Script,
    Installer,
    DiskImage,
    Archive,
    Document,
    Image,
    Other,
}

impl FileKind {
    pub const ALL: [Self; 8] = [
        Self::Program,
        Self::Script,
        Self::Installer,
        Self::DiskImage,
        Self::Archive,
        Self::Document,
        Self::Image,
        Self::Other,
    ];

    /// Kinds that run code when opened. Their review is strict.
    pub fn strict(self) -> bool {
        matches!(
            self,
            Self::Program | Self::Script | Self::Installer | Self::DiskImage
        )
    }

    /// The word the card shows.
    pub fn label(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Script => "script",
            Self::Installer => "installer",
            Self::DiskImage => "disk image",
            Self::Archive => "archive",
            Self::Document => "document",
            Self::Image => "image",
            Self::Other => "file",
        }
    }
}

/// The kind of a file named `name` whose first bytes are `head` and last bytes are `tail`, and
/// whether its content contradicts its name.
pub fn classify(name: &str, head: &[u8], tail: &[u8]) -> (FileKind, bool) {
    let named = by_name(name);
    match by_content(head, tail) {
        Some(found) if found.strict() => (found, !named.is_some_and(FileKind::strict)),
        Some(found) => (named.unwrap_or(found), false),
        None => (named.unwrap_or(FileKind::Other), false),
    }
}

/// How many bytes from the start and from the end of a file [`classify`] reads.
pub const HEAD_BYTES: usize = 8;
pub const TAIL_BYTES: usize = 512;

fn by_content(head: &[u8], tail: &[u8]) -> Option<FileKind> {
    const MARKS: [(&[u8], FileKind); 14] = [
        (b"MZ", FileKind::Program),
        (b"\x7fELF", FileKind::Program),
        (b"\xfe\xed\xfa\xce", FileKind::Program),
        (b"\xfe\xed\xfa\xcf", FileKind::Program),
        (b"\xce\xfa\xed\xfe", FileKind::Program),
        (b"\xcf\xfa\xed\xfe", FileKind::Program),
        (b"\xca\xfe\xba\xbe", FileKind::Program),
        (b"#!", FileKind::Script),
        (b"xar!", FileKind::Installer),
        (b"%PDF-", FileKind::Document),
        (b"\x89PNG", FileKind::Image),
        (b"\xff\xd8\xff", FileKind::Image),
        (b"GIF8", FileKind::Image),
        (b"PK\x03\x04", FileKind::Archive),
    ];
    if let Some((_, kind)) = MARKS.iter().find(|(mark, _)| head.starts_with(mark)) {
        return Some(*kind);
    }
    // An Apple disk image ends with a 512-byte trailer that starts with `koly`.
    if tail.len() == TAIL_BYTES && tail.starts_with(b"koly") {
        return Some(FileKind::DiskImage);
    }
    head.starts_with(b"\x1f\x8b").then_some(FileKind::Archive)
}

fn by_name(name: &str) -> Option<FileKind> {
    let (_, extension) = name.rsplit_once('.')?;
    let extension = extension.to_ascii_lowercase();
    let kind = match extension.as_str() {
        "exe" | "dll" | "com" | "scr" | "bin" | "app" | "jar" | "apk" | "so" | "dylib" => {
            FileKind::Program
        }
        "sh" | "bash" | "zsh" | "command" | "bat" | "cmd" | "ps1" | "vbs" | "js" | "py" | "rb"
        | "pl" | "applescript" => FileKind::Script,
        "pkg" | "mpkg" | "msi" | "deb" | "rpm" | "appimage" => FileKind::Installer,
        "dmg" | "iso" | "img" | "vhd" | "vhdx" => FileKind::DiskImage,
        "zip" | "gz" | "tgz" | "tar" | "7z" | "rar" | "bz2" | "xz" => FileKind::Archive,
        "pdf" | "txt" | "md" | "csv" | "json" | "doc" | "docx" | "xls" | "xlsx" | "ppt"
        | "pptx" | "odt" | "ods" | "rtf" | "html" | "htm" => FileKind::Document,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" => FileKind::Image,
        _ => return None,
    };
    Some(kind)
}
