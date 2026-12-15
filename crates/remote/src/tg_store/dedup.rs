//! Streaming SHA-256 content hashing and deduplication match types (ADR-0005).

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::error::StoreResult;

const HASH_BUF_SIZE: usize = 64 * 1024;

/// Existing Telegram message found by SHA-256 content-hash deduplication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DedupMatch {
    /// Existing Drive Channel message ID storing identical bytes.
    pub telegram_message_id: i64,
    /// Existing Telegram remote file identifier.
    pub telegram_file_id: String,
    /// File size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Computes the lowercase hex SHA-256 digest of an in-memory byte slice.
pub fn hash_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(digest.as_slice())
}

/// Streams bytes from `reader` in 64 KiB chunks and returns the lowercase hex SHA-256 digest.
pub fn hash_reader<R: Read>(mut reader: R) -> StoreResult<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(hasher.finalize().as_slice()))
}

/// Computes the lowercase hex SHA-256 digest of a local file without loading it all into RAM.
pub fn hash_file(path: &Path) -> StoreResult<String> {
    let file = File::open(path)?;
    hash_reader(file)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_bytes_and_files_matching_known_sha256_vectors() {
        // Known NIST SHA-256 test vectors.
        assert_eq!(
            hash_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.bin");
        let payload = vec![0x5Au8; HASH_BUF_SIZE * 2 + 123];
        std::fs::write(&path, &payload).unwrap();
        assert_eq!(hash_file(&path).unwrap(), hash_bytes(&payload));
    }
}
