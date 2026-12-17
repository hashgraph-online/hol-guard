//! Raster images read through a source reference.
//!
//! Oh My Pi's `read` returns an image file as a short text note plus an
//! image block. The source reference names the image file, whose bytes are
//! not text, so the whole-file proof cannot run. Review used to stop there,
//! and Watch mode then withheld the note and the image with it. The
//! presented note is now reviewed on its own instead, as for any inline
//! output. Only binary files take this route: text that happens to start
//! with a signature, and repository config or pointer files, keep the
//! source proof.

use super::{extract_payload_output, inconclusive_source, review_inline, sha256_text};
use guard_contracts::{HookReviewResponseV1, HookSourceFileRefV1, NativeHookRequestV1};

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

/// Why an image read is withheld once its note has passed review. No rule
/// reads an image's pixels, so the edge's policy join decides: Watch is not
/// one of the denials it keeps and passes the image on, while enforcement
/// keeps withholding it. The edge always reviews with observe off, so this
/// verdict, not the request's own observe flag, is what reaches that join.
pub(crate) const IMAGE_NOT_REVIEWED: &str = "image_not_reviewed";

/// Review the text note presented beside an image. The extension's
/// `excerpt_truncated` flag may also count the attachment's encoded data, so
/// the reference's digest and length decide instead whether the note shown
/// is the complete text. A note that fails review keeps its own denial.
pub(crate) fn review_image_note(
    request: &NativeHookRequestV1,
    source: &HookSourceFileRefV1,
) -> HookReviewResponseV1 {
    let note = extract_payload_output(&request.payload);
    if note.truncated
        || note.text.chars().count() != source.output_chars as usize
        || sha256_text(&note.text) != source.output_sha256
    {
        return inconclusive_source();
    }
    let reviewed = review_inline(request);
    if reviewed.decision != "allow" {
        return reviewed;
    }
    HookReviewResponseV1::deny(
        IMAGE_NOT_REVIEWED,
        "HOL Guard does not review image content, so it withheld this image.",
    )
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
