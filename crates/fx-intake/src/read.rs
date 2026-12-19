//! Phase 2: reading one planned file.

use crate::walk::open_file_for_read;
use crate::{FileJob, Plan, PlannedFile, classify, record};
use fx_core::{SkipReason, SkipRecord};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

/// How many leading bytes are searched for a NUL: one means binary.
const SNIFF_BYTES: usize = 8 * 1024;

/// Whether a file's bytes are read as text: no `0x00` in the first 8 KiB,
/// and not ASN.1 by its first bytes. Test harnesses that read files
/// without a plan call this, so they sniff as a scan does.
pub fn is_text(bytes: &[u8]) -> bool {
    !bytes[..bytes.len().min(SNIFF_BYTES)].contains(&0) && !is_asn1(bytes)
}

/// DER or BER that is binary even with no `0x00` in its first 8 KiB (a
/// signed message with a long ASCII payload; the #98 reviews). Read as text,
/// its CRLF pairs would become LF. A SEQUENCE with a long or an indefinite
/// length, and either:
///
/// - its first element is an OBJECT IDENTIFIER, as in every PKCS #7 and CMS
///   file: streamed (indefinite), cut short or padded ones too. Its tag,
///   0x06, is a control character no text holds there; or
/// - its length covers the file exactly.
///
/// UTF-8 text never starts `0` and then 0x80 to 0x84. In Windows-1252 those
/// are printable (`0€`), so the start alone does not decide.
///
/// A short length (under 128) is a printable character too. Such a file is
/// DER when its length covers it exactly and its first element that is no
/// SEQUENCE is an INTEGER or an OBJECT IDENTIFIER, whose tags (0x02, 0x06) no
/// text holds there. An EC private key without its public key is 51 bytes, an
/// encrypted Ed25519 key 90, mostly with no 0x00.
fn is_asn1(b: &[u8]) -> bool {
    if let [0x30, n @ 0x01..=0x7f, ..] = b {
        return usize::from(*n) + 2 == b.len() && starts_with_number(b);
    }
    let [0x30, n @ 0x80..=0x84, rest @ ..] = b else {
        return false;
    };
    let k = usize::from(n & 0x7f);
    if rest.get(k) == Some(&0x06) {
        return true;
    }
    k > 0
        && rest.get(..k).is_some_and(|digits| {
            let len = digits
                .iter()
                .fold(0usize, |a, &d| a.saturating_mul(256).saturating_add(usize::from(d)));
            len.checked_add(2 + k) == Some(b.len())
        })
}

/// Whether short SEQUENCEs, each inside the one before it, lead to an INTEGER
/// or an OBJECT IDENTIFIER.
fn starts_with_number(mut b: &[u8]) -> bool {
    while let [0x30, n @ 0x01..=0x7f, rest @ ..] = b {
        let Some(inside) = rest.get(..usize::from(*n)) else {
            return false;
        };
        b = inside;
    }
    matches!(b, [0x02 | 0x06, ..])
}

impl Plan {
    /// Reads `file`, or says why not.
    ///
    /// - The open never follows a link in the last component (D15). The opened
    ///   file must also match the identity the walk planned (device and inode
    ///   on Unix; volume serial number and 128-bit file ID on Windows), so a
    ///   directory above it swapped for a link is caught too.
    /// - Opening never blocks: a FIFO swapped in is refused, not waited on.
    /// - The byte budget is exact: a file that grew past it is `too-large`.
    /// - A file starting with a UTF-16 byte order mark (`FF FE` or `FE FF`,
    ///   RFC 2781 §4.3) is skipped as `unsupported-encoding`, never silently
    ///   treated as binary (audit GA-17).
    /// - Otherwise the read returns the exact bytes read (no mmap); the
    ///   pipeline computes `inputs.sha256` over the extractor view (D5).
    pub fn read(&self, file: &PlannedFile) -> Result<FileJob, SkipRecord> {
        let skip = |reason| record(file.on_disk(), reason);
        let disk = self.disk_path(file);
        let (f, actual) = open_file_for_read(&disk).map_err(skip)?;
        if actual != file.identity {
            return Err(skip(SkipReason::ChangedDuringScan));
        }
        let cap = self.config.max_file_bytes;
        let hint = usize::try_from(file.size.min(cap)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(hint.saturating_add(1));
        f.take(cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| skip(SkipReason::Unreadable))?;
        if u64::try_from(bytes.len()).map_or(true, |n| n > cap) {
            return Err(skip(SkipReason::TooLarge));
        }
        if has_utf16_bom(&bytes) {
            return Err(skip(SkipReason::UnsupportedEncoding));
        }
        let is_text = is_text(&bytes);
        let class = classify(file.path(), is_text.then_some(bytes.as_slice()));
        Ok(FileJob {
            path: file.path().clone(),
            class,
            is_text,
            bytes,
        })
    }
}

/// Opens `path` for reading only if it is a regular file, the way
/// [`Plan::read`] does: a link in the last component is never followed, a
/// FIFO is never waited on, and a device or folder is refused. For callers
/// that read files they did not plan, such as `fx verify` (audit GA-03).
///
/// # Errors
///
/// The open's error, or `InvalidInput` when the path is not a regular file.
pub fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let (f, md) = open_no_follow(path)?;
    if md.is_file() {
        Ok((f, md))
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"))
    }
}

/// Whether `bytes` begins with a UTF-16 byte order mark (U+FEFF: `FF FE`
/// little-endian or `FE FF` big-endian; RFC 2781 §4.3, Unicode Standard §23.8).
/// Extractors read UTF-8/ASCII only; recording these as `unsupported-encoding`
/// ensures UTF-16 files are never silently classified as binary (audit GA-17).
fn has_utf16_bom(bytes: &[u8]) -> bool {
    matches!(bytes.get(..2), Some([0xFF, 0xFE] | [0xFE, 0xFF]))
}

#[cfg(unix)]
pub(crate) fn open_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}

#[cfg(windows)]
pub(crate) fn open_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    // Opens a link itself, never its target; its metadata then says link.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let md = f.metadata()?;
    if md.is_file() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        // A reparse point that is not a link (`is_file` excludes links): a
        // OneDrive placeholder or a deduplicated file. Its content comes from
        // a file-system filter, so open it normally. Untested in CI.
        let f = File::open(path)?;
        let md = f.metadata()?;
        return Ok((f, md));
    }
    Ok((f, md))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_no_follow(path: &Path) -> io::Result<(File, Metadata)> {
    let f = File::open(path)?;
    let md = f.metadata()?;
    Ok((f, md))
}

#[cfg(test)]
mod tests {
    use super::is_text;

    /// RFC 5915 ECPrivateKey for P-256 with parameters and no public key.
    fn short_ec_key() -> Vec<u8> {
        let mut key = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        key.extend([0x5a; 32]);
        key.extend([0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        key
    }

    #[test]
    fn short_der_without_a_zero_byte_is_binary() {
        let key = short_ec_key();
        assert_eq!(key.len(), 51);
        assert!(!is_text(&key));
        // ecdsa-with-SHA256, an AlgorithmIdentifier: starts with an OID.
        assert!(!is_text(&[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
        ]));
    }

    /// An `EncryptedPrivateKeyInfo` of 90 bytes, as OpenSSL 3.5.9 writes an
    /// Ed25519 key with PBE-SHA1-3DES (the #109 review): its first element is
    /// itself a SEQUENCE. The salt and the ciphertext are filler.
    fn short_encrypted_key() -> Vec<u8> {
        let mut key = vec![0x30, 0x58, 0x30, 0x1c, 0x06, 0x0a];
        key.extend([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03]);
        key.extend([0x30, 0x0e, 0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x02, 0x02, 0x03, 0xe8]);
        key.extend([0x04, 0x38]);
        key.extend([0xa5; 56]);
        key
    }

    #[test]
    fn short_der_in_a_nested_sequence_is_binary() {
        let key = short_encrypted_key();
        assert_eq!(key.len(), 90);
        assert!(!is_text(&key));
        // Cut short, or the inner SEQUENCE longer than the outer.
        assert!(is_text(&key[..89]));
        let mut long = key.clone();
        long[3] = 0x59;
        assert!(is_text(&long));
        // Digits: a SEQUENCE in a SEQUENCE in spelling only.
        assert!(is_text("0".repeat(50).as_bytes()));
        assert!(is_text(format!("00{}", "0\x02".repeat(24)).as_bytes()));
    }

    #[test]
    fn text_that_starts_like_short_der_stays_text() {
        // '1' is 0x31: the length of a 51-byte file, but a digit follows.
        assert!(is_text(&"01".repeat(26).as_bytes()[..51]));
        // A control character, in a file of another length.
        assert!(is_text(b"01\x02 a note, and more of it"));
        assert!(is_text(b"0"));
        assert!(is_text(b"0\x02\x02"));
        // One byte short of, and one over, what the length says.
        let key = short_ec_key();
        assert!(is_text(&key[..50]));
        assert!(is_text(&[key.as_slice(), b"\n"].concat()));
    }
}
