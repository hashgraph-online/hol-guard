//! Raster images read through a source reference.
//!
//! Oh My Pi's `read` returns an image file as a short text note plus an
//! image block. The source reference names the image file, whose bytes are
//! not text, so the whole-file proof cannot run. Review used to stop there,
//! and Watch mode then withheld the note and the image with it. The
//! presented note is now reviewed on its own instead, as for any inline
//! output.

/// Leading bytes of the raster formats Oh My Pi attaches as images.
const SIGNATURES: [&[u8]; 5] = [
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
];

/// Whether `bytes` start with a raster image signature.
pub(crate) fn is_raster_image(bytes: &[u8]) -> bool {
    SIGNATURES.iter().any(|signature| {
        bytes.starts_with(signature)
            // A RIFF container is an image only when it holds WebP.
            && (*signature != b"RIFF" || bytes.get(8..12) == Some(b"WEBP"))
    })
}

#[cfg(test)]
mod tests {
    use super::is_raster_image;

    #[test]
    fn only_raster_image_signatures_count() {
        assert!(is_raster_image(b"\x89PNG\r\n\x1a\n\0\0\0\r"));
        assert!(is_raster_image(b"\xff\xd8\xff\xe0\0\x10JFIF\0"));
        assert!(is_raster_image(b"GIF89a\x01\0\x01\0\0\0"));
        assert!(is_raster_image(b"RIFF\0\0\0\0WEBP"));
        assert!(!is_raster_image(b"RIFF\0\0\0\0WAVE"));
        assert!(!is_raster_image(b"SQLite format 3\0"));
        assert!(!is_raster_image(b"\x89PN"));
        assert!(!is_raster_image(b""));
    }
}
