//! `getattrlistbulk`, read into owned entries.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// One batch. A name is at most 1 KiB, so many entries fit.
const BATCH_BYTES: usize = 256 * 1024;

/// `ATTR_CMN_ERROR`, which `libc` does not define.
const ATTR_CMN_ERROR: u32 = 0x2000_0000;

/// The flag of a file the file system stores compressed, which `libc` does not
/// define.
const UF_COMPRESSED: u32 = 0x20;

/// The `vtype` values an entry's kind is reported as.
const VREG: u32 = 1;
const VDIR: u32 = 2;
const VLNK: u32 = 5;

/// What an entry is. A link is reported as itself, never as its target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    File,
    Folder,
    Link,
    Other,
}

/// A file's identity and link count, as `lstat` would report them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub device: u64,
    pub inode: u64,
    pub links: u64,
}

/// What else `lstat` would report of a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct State {
    /// The permission bits.
    pub mode: u32,
    /// When the file or what is known of it last changed.
    pub changed: (i64, i64),
    pub bytes: u64,
}

/// One entry of a folder. What the file system left out is `None`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub name: OsString,
    pub kind: Option<Kind>,
    /// Known for regular files only.
    pub identity: Option<Identity>,
    /// Known for regular files only, and not for one stored compressed, whose
    /// size the listing does not give.
    pub state: Option<State>,
}

/// Which folder one is, and when a name in it last changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    device: u64,
    inode: u64,
    changed: (i64, i64),
}

impl From<Metadata> for Stamp {
    fn from(found: Metadata) -> Self {
        Self {
            device: found.dev(),
            inode: found.ino(),
            changed: (found.ctime(), found.ctime_nsec()),
        }
    }
}

fn stamp(folder: &File) -> Option<Stamp> {
    folder.metadata().ok().map(Stamp::from)
}

/// Whether a later change to the folder must show in its time. A disk that
/// keeps whole seconds gives two changes within one second the same time.
pub(super) fn settled((seconds, nanos): (i64, i64), now: SystemTime) -> bool {
    nanos != 0
        || now
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|now| i64::try_from(now.as_secs()).is_ok_and(|now| now > seconds + 1))
}

/// An open folder, and what it was when it was opened. That is not known of
/// one changed so lately that a further change might not show.
pub struct Folder {
    file: File,
    opened: Option<Stamp>,
}

impl Folder {
    /// Opens `path`, which must be a folder and not a link to one.
    pub fn open(path: &Path) -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map(Self::from)
    }

    /// Whether a name was added, removed or replaced since the folder was
    /// opened. A batch read before then may describe a file that is gone.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.opened.is_none() || stamp(&self.file) != self.opened
    }

    /// Whether `path` still leads to this folder, with the names it held when
    /// it was opened. A folder opened ahead of its turn is asked this once its
    /// turn comes.
    #[must_use]
    pub fn unchanged_at(&self, path: &Path) -> bool {
        let now = std::fs::symlink_metadata(path).ok().map(Stamp::from);
        now.is_some() && now == self.opened
    }
}

/// An open folder that nothing has been listed from yet: a listing goes on
/// from where the descriptor stands.
impl From<File> for Folder {
    fn from(file: File) -> Self {
        Self {
            opened: stamp(&file).filter(|stamp| settled(stamp.changed, SystemTime::now())),
            file,
        }
    }
}

/// Reads folders one batch at a time, so that a caller with a limit can stop
/// inside a very large one. One reader serves any number of folders.
pub struct Reader {
    /// `u64` items, because the call wants its buffer aligned.
    buffer: Vec<u64>,
}

impl Default for Reader {
    fn default() -> Self {
        Self {
            buffer: vec![0; BATCH_BYTES / 8],
        }
    }
}

impl Reader {
    /// The next entries of `folder`, without `.` and `..`. An empty batch is
    /// the end.
    pub fn next_batch(&mut self, folder: &Folder) -> io::Result<Vec<Entry>> {
        let mut wanted = libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: libc::ATTR_CMN_RETURNED_ATTRS
                | libc::ATTR_CMN_NAME
                | libc::ATTR_CMN_DEVID
                | libc::ATTR_CMN_OBJTYPE
                | libc::ATTR_CMN_CHGTIME
                | libc::ATTR_CMN_ACCESSMASK
                | libc::ATTR_CMN_FLAGS
                | libc::ATTR_CMN_FILEID
                | ATTR_CMN_ERROR,
            volattr: 0,
            dirattr: 0,
            fileattr: libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_DATALENGTH,
            forkattr: 0,
        };
        let size = std::mem::size_of_val(self.buffer.as_slice());
        let count = loop {
            // SAFETY: the descriptor is open for as long as `folder` is
            // borrowed, `wanted` is a valid `attrlist` for the whole call,
            // and the buffer is writable for exactly `size` bytes.
            let count = unsafe {
                libc::getattrlistbulk(
                    folder.file.as_raw_fd(),
                    std::ptr::from_mut(&mut wanted).cast(),
                    self.buffer.as_mut_ptr().cast(),
                    size,
                    0,
                )
            };
            if count >= 0 {
                break count;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        };
        // SAFETY: the same bytes, borrowed for as long as `self` is; every
        // one was initialised when the buffer was made.
        let bytes = unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), size) };
        entries(bytes, count.unsigned_abs() as usize)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    }
}

/// The `count` records in `bytes`. `None` when one does not read as the
/// layout says, so a caller never acts on half an answer.
fn entries(bytes: &[u8], count: usize) -> Option<Vec<Entry>> {
    let mut found = Vec::with_capacity(count);
    let mut rest = bytes;
    for _ in 0..count {
        let length = usize::try_from(Fields::new(rest).number()?).ok()?;
        found.push(entry(rest.get(..length)?)?);
        rest = rest.get(length..)?;
    }
    Some(found)
}

fn entry(record: &[u8]) -> Option<Entry> {
    let mut fields = Fields::new(record);
    fields.number()?;
    let common = fields.number()?;
    let _volume = fields.number()?;
    let _folder = fields.number()?;
    let file = fields.number()?;
    let _fork = fields.number()?;
    // Fields come in this fixed order, and one the file system left out of
    // `common` or `file` takes no room.
    let failed = common & ATTR_CMN_ERROR != 0 && fields.number()? != 0;
    if common & libc::ATTR_CMN_NAME == 0 {
        return None;
    }
    let name = fields.name()?;
    let device = fields.number_if(common & libc::ATTR_CMN_DEVID != 0)?;
    let kind = fields.number_if(common & libc::ATTR_CMN_OBJTYPE != 0)?;
    let changed = if common & libc::ATTR_CMN_CHGTIME != 0 {
        Some((fields.signed()?, fields.signed()?))
    } else {
        None
    };
    let mode = fields.number_if(common & libc::ATTR_CMN_ACCESSMASK != 0)?;
    let flags = fields.number_if(common & libc::ATTR_CMN_FLAGS != 0)?;
    let inode = fields.wide_if(common & libc::ATTR_CMN_FILEID != 0)?;
    let links = fields.number_if(file & libc::ATTR_FILE_LINKCOUNT != 0)?;
    let bytes = fields.wide_if(file & libc::ATTR_FILE_DATALENGTH != 0)?;
    let kind = kind.filter(|_| !failed).map(|kind| match kind {
        VREG => Kind::File,
        VDIR => Kind::Folder,
        VLNK => Kind::Link,
        _ => Kind::Other,
    });
    let identity = match (kind, device, inode, links) {
        (Some(Kind::File), Some(device), Some(inode), Some(links)) => Some(Identity {
            // `dev_t` is signed, and `MetadataExt::dev` widens it the same way.
            device: i32::from_ne_bytes(device.to_ne_bytes()) as u64,
            inode,
            links: u64::from(links),
        }),
        _ => None,
    };
    let state = match (kind, mode, changed, bytes, flags) {
        (Some(Kind::File), Some(mode), Some(changed), Some(bytes), Some(flags))
            if flags & UF_COMPRESSED == 0 =>
        {
            Some(State {
                mode: mode & 0o7777,
                changed,
                bytes,
            })
        }
        _ => None,
    };
    Some(Entry {
        name,
        kind,
        identity,
        state,
    })
}

/// Reads a record's fields in turn, never past its end.
struct Fields<'a> {
    record: &'a [u8],
    at: usize,
}

impl<'a> Fields<'a> {
    fn new(record: &'a [u8]) -> Self {
        Self { record, at: 0 }
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.at.checked_add(N)?;
        let bytes = self.record.get(self.at..end)?.try_into().ok()?;
        self.at = end;
        Some(bytes)
    }

    fn number(&mut self) -> Option<u32> {
        self.take().map(u32::from_ne_bytes)
    }

    /// `Some(None)` for a field the record does not hold.
    fn number_if(&mut self, held: bool) -> Option<Option<u32>> {
        if held {
            self.number().map(Some)
        } else {
            Some(None)
        }
    }

    /// `Some(None)` for a field the record does not hold.
    fn wide_if(&mut self, held: bool) -> Option<Option<u64>> {
        if held {
            self.take().map(|bytes| Some(u64::from_ne_bytes(bytes)))
        } else {
            Some(None)
        }
    }

    fn signed(&mut self) -> Option<i64> {
        self.take().map(i64::from_ne_bytes)
    }

    /// A name: an offset from this field to its text, and a length that
    /// counts the closing zero byte.
    fn name(&mut self) -> Option<OsString> {
        let field = self.at;
        let offset = i32::from_ne_bytes(self.take()?);
        let length = usize::try_from(self.number()?).ok()?;
        let start = field.checked_add(usize::try_from(offset).ok()?)?;
        let text = self.record.get(start..start.checked_add(length)?)?;
        let text = text.strip_suffix(b"\0")?;
        if text.is_empty() || text.contains(&0) || text.contains(&b'/') {
            return None;
        }
        Some(OsStr::from_bytes(text).to_os_string())
    }
}
