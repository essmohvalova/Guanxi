//! Types, key handling, configuration, build metadata, and sanitized errors for profile storage.

use std::fmt;
use std::path::PathBuf;

use guanxi_contract::is_clean_identifier;
use zeroize::{Zeroize, Zeroizing};

/// Maximum byte length allowed for a [`ProfileId`].
pub const MAX_PROFILE_ID_LEN: usize = 128;
/// Default SQLite page cache size in KiB (`8 MiB`).
pub const DEFAULT_CACHE_SIZE_KIB: u32 = 8_192;
/// Minimum allowed SQLite page cache size in KiB (`256 KiB`).
pub const MIN_CACHE_SIZE_KIB: u32 = 256;
/// Default WAL auto-checkpoint threshold in pages (`1 000` pages ~= `4 MiB` at 4 KiB page size).
pub const DEFAULT_WAL_AUTOCHECKPOINT_PAGES: u32 = 1_000;
/// Default profile storage schema version.
pub const DEFAULT_SCHEMA_VERSION: u32 = 1;

/// Validated internal identifier isolating a single local profile database.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(String);

impl ProfileId {
    /// Validates and constructs a [`ProfileId`].
    ///
    /// Rejects empty, untrimmed, control-bearing, oversized, or path-traversal values.
    pub fn new(raw: impl Into<String>) -> Result<Self, StorageError> {
        let s = raw.into();
        if !is_clean_identifier(&s, MAX_PROFILE_ID_LEN) {
            return Err(StorageError::InvalidProfileId(
                "profile_id must be non-empty, trimmed, control-free, and <= 128 bytes",
            ));
        }
        if s == "."
            || s == ".."
            || s.contains('/')
            || s.contains('\\')
            || s.contains('\0')
            || s.contains(':')
        {
            return Err(StorageError::InvalidProfileId(
                "profile_id must not contain path separators or drive markers",
            ));
        }
        Ok(Self(s))
    }

    /// Returns the validated profile identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ProfileId").field(&self.0).finish()
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Sensitive SQLCipher keying material, zeroized on drop and redacted in `Debug`.
pub struct StorageKey(StorageKeyInner);

enum StorageKeyInner {
    Raw32(Zeroizing<[u8; 32]>),
    Passphrase(Zeroizing<Vec<u8>>),
}

impl StorageKey {
    /// Wraps a 256-bit raw key (bypassing PBKDF2 in SQLCipher via `x'<64-hex>'`).
    ///
    /// Rejects an all-zero key.
    pub fn from_raw_bytes(mut bytes: [u8; 32]) -> Result<Self, StorageError> {
        if bytes.iter().all(|&b| b == 0) {
            bytes.zeroize();
            return Err(StorageError::EmptyKey);
        }
        let owned = Zeroizing::new(bytes);
        bytes.zeroize();
        Ok(Self(StorageKeyInner::Raw32(owned)))
    }

    /// Wraps a non-empty, non-zero passphrase byte vector, taking ownership without copying.
    ///
    /// Rejects SQLCipher raw-key literal syntax (`x'<hex>'` / `X'<hex>'`) so passphrases cannot
    /// bypass PBKDF2 key derivation.
    pub fn from_passphrase(mut bytes: Vec<u8>) -> Result<Self, StorageError> {
        if let Err(err) = validate_passphrase(&bytes) {
            bytes.zeroize();
            return Err(err);
        }
        Ok(Self(StorageKeyInner::Passphrase(Zeroizing::new(bytes))))
    }

    /// Wraps a non-empty, non-zero passphrase slice, copying into a zeroizing buffer.
    ///
    /// Rejects SQLCipher raw-key literal syntax (`x'<hex>'` / `X'<hex>'`) so passphrases cannot
    /// bypass PBKDF2 key derivation.
    pub fn from_passphrase_slice(bytes: &[u8]) -> Result<Self, StorageError> {
        validate_passphrase(bytes)?;
        Ok(Self(StorageKeyInner::Passphrase(Zeroizing::new(
            bytes.to_vec(),
        ))))
    }

    /// Encodes key material into a short-lived zeroizing buffer suitable for `sqlite3_key`.
    pub(crate) fn encode_for_sqlite3_key(&self) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        match &self.0 {
            StorageKeyInner::Raw32(raw) => {
                // SQLCipher raw-key syntax: x'<64 lowercase hex chars>' (67 bytes total).
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut buf = Zeroizing::new(Vec::with_capacity(67));
                buf.extend_from_slice(b"x'");
                for &byte in raw.iter() {
                    buf.push(HEX[usize::from(byte >> 4)]);
                    buf.push(HEX[usize::from(byte & 0x0f)]);
                }
                buf.push(b'\'');
                Ok(buf)
            }
            StorageKeyInner::Passphrase(pass) => {
                validate_passphrase(pass.as_slice())?;
                Ok(Zeroizing::new(pass.as_slice().to_vec()))
            }
        }
    }
}

fn is_sqlcipher_raw_key_literal(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii();
    if trimmed.len() >= 3
        && (trimmed[0] == b'x' || trimmed[0] == b'X')
        && trimmed[1] == b'\''
        && trimmed[trimmed.len() - 1] == b'\''
    {
        let hex = &trimmed[2..trimmed.len() - 1];
        return !hex.is_empty() && hex.iter().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn validate_passphrase(bytes: &[u8]) -> Result<(), StorageError> {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return Err(StorageError::EmptyKey);
    }
    let c_prefix = bytes.split(|&b| b == 0).next().unwrap_or(bytes);
    if is_sqlcipher_raw_key_literal(bytes) || is_sqlcipher_raw_key_literal(c_prefix) {
        return Err(StorageError::InvalidKey(
            "passphrase must not use SQLCipher raw-key literal syntax",
        ));
    }
    Ok(())
}

impl Drop for StorageKey {
    fn drop(&mut self) {
        match &mut self.0 {
            StorageKeyInner::Raw32(raw) => raw.zeroize(),
            StorageKeyInner::Passphrase(pass) => pass.zeroize(),
        }
    }
}

impl fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StorageKey([REDACTED])")
    }
}

/// Distinguishes creating a brand-new encrypted profile DB from reopening an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    CreateNew,
    OpenExisting,
}

/// Trusted path and key returned by a [`ProfileResolver`] for a validated [`ProfileId`].
pub struct ResolvedProfile {
    pub path: PathBuf,
    pub key: StorageKey,
}

impl fmt::Debug for ResolvedProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedProfile")
            .field("path", &self.path)
            .field("key", &self.key)
            .finish()
    }
}

/// Trusted boundary selecting database path and key strictly from an internal [`ProfileId`].
pub trait ProfileResolver {
    fn resolve(&self, profile_id: &ProfileId) -> Result<ResolvedProfile, StorageError>;
}

/// SQLite durability mode (`PRAGMA synchronous`) applied on every open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynchronousMode {
    Normal,
    Full,
    Extra,
}

impl SynchronousMode {
    pub(crate) const fn as_pragma_str(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
            Self::Extra => "EXTRA",
        }
    }

    pub(crate) const fn expected_numeric(self) -> i64 {
        match self {
            Self::Normal => 1,
            Self::Full => 2,
            Self::Extra => 3,
        }
    }
}

/// Validated operational parameters for opening a [`crate::storage::ProfileStorage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageConfig {
    pub synchronous: SynchronousMode,
    pub cache_size_kib: u32,
    pub wal_autocheckpoint_pages: u32,
    pub schema_version: u32,
    pub busy_timeout_ms: u32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            synchronous: SynchronousMode::Full,
            cache_size_kib: DEFAULT_CACHE_SIZE_KIB,
            wal_autocheckpoint_pages: DEFAULT_WAL_AUTOCHECKPOINT_PAGES,
            schema_version: DEFAULT_SCHEMA_VERSION,
            busy_timeout_ms: 0,
        }
    }
}

impl StorageConfig {
    /// Validates operational bounds before touching the filesystem or SQLite.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.schema_version == 0 {
            return Err(StorageError::InvalidConfig("schema_version must be >= 1"));
        }
        if self.cache_size_kib < MIN_CACHE_SIZE_KIB {
            return Err(StorageError::InvalidConfig(
                "cache_size_kib must be >= 256 KiB",
            ));
        }
        if self.wal_autocheckpoint_pages == 0 {
            return Err(StorageError::InvalidConfig(
                "wal_autocheckpoint_pages must be >= 1",
            ));
        }
        if i32::try_from(self.cache_size_kib).is_err() {
            return Err(StorageError::InvalidConfig(
                "cache_size_kib exceeds i32::MAX",
            ));
        }
        if i32::try_from(self.wal_autocheckpoint_pages).is_err() {
            return Err(StorageError::InvalidConfig(
                "wal_autocheckpoint_pages exceeds i32::MAX",
            ));
        }
        if i32::try_from(self.busy_timeout_ms).is_err() {
            return Err(StorageError::InvalidConfig(
                "busy_timeout_ms exceeds i32::MAX",
            ));
        }
        Ok(())
    }
}

/// Verified build metadata and actual PRAGMA state reported by an open `ProfileStorage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageBuildInfo {
    pub sqlcipher_version: String,
    pub sqlite_version: String,
    pub cipher_provider: String,
    pub compile_options: Vec<String>,
    /// `true` only if `OMIT_MEMLOCK` was surfaced by `PRAGMA compile_options`.
    /// Note: SQLCipher may compile `OMIT_MEMLOCK` without exposing it via `compile_options`;
    /// runtime `mlock` verification MUST use an external interposer (PRAGMA alone is insufficient).
    pub omit_memlock_in_compile_options: bool,
    pub zeroizing_allocator_installed: bool,
    pub actual_locking_mode: String,
    pub actual_journal_mode: String,
    pub actual_temp_store: i64,
    pub actual_synchronous: i64,
    pub actual_cache_size: i64,
    pub actual_wal_autocheckpoint: i64,
    pub actual_cipher_memory_security: i64,
    pub actual_page_size: i64,
    pub actual_foreign_keys: i64,
    pub actual_trusted_schema: i64,
    pub attached_limit: i32,
    pub schema_version: u32,
    pub mlock_measurement_status: &'static str,
}

/// Fail-closed sanitized errors returned by [`crate::storage`].
///
/// No variant carries key bytes, SQL literals, or raw SQLite messages that could echo secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    AllocatorAlreadyInitialized,
    AllocatorConfigFailed {
        code: i32,
    },
    InvalidProfileId(&'static str),
    InvalidConfig(&'static str),
    InvalidKey(&'static str),
    EmptyKey,
    KeyUnavailable(String),
    WrongKeyOrNotEncrypted,
    PlaintextDatabase,
    CodecUnavailable,
    CipherMemorySecurityEnabled,
    AlreadyOwned,
    ProfileMismatch,
    ForeignFile(&'static str),
    DatabaseAlreadyExists,
    DatabaseNotFound,
    IncompatibleSchema {
        found: u32,
        expected: u32,
    },
    ModeVerificationFailed {
        pragma: &'static str,
        expected: String,
        actual: String,
    },
    IntegrityCheckFailed {
        detail: String,
    },
    Io(String),
    Database {
        code: i32,
        extended_code: i32,
        message: &'static str,
    },
    TransactionFailed(String),
    Closed,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocatorAlreadyInitialized => f.write_str(
                "SQLite was already initialized before installing the zeroizing allocator",
            ),
            Self::AllocatorConfigFailed { code } => {
                write!(
                    f,
                    "sqlite3_config(SQLITE_CONFIG_MALLOC) failed (code={code})"
                )
            }
            Self::InvalidProfileId(msg) => write!(f, "invalid profile id: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid storage config: {msg}"),
            Self::InvalidKey(msg) => write!(f, "invalid storage key: {msg}"),
            Self::EmptyKey => f.write_str("storage key is empty or all-zero"),
            Self::KeyUnavailable(msg) => write!(f, "storage key unavailable: {msg}"),
            Self::WrongKeyOrNotEncrypted => {
                f.write_str("database rejected key or is not a valid SQLCipher file")
            }
            Self::PlaintextDatabase => {
                f.write_str("refusing unencrypted plaintext SQLite database")
            }
            Self::CodecUnavailable => f.write_str("SQLCipher codec is unavailable in this build"),
            Self::CipherMemorySecurityEnabled => {
                f.write_str("PRAGMA cipher_memory_security must remain OFF (0)")
            }
            Self::AlreadyOwned => {
                f.write_str("profile database is already owned by another handle or process")
            }
            Self::ProfileMismatch => {
                f.write_str("database metadata profile_id does not match requested profile")
            }
            Self::ForeignFile(reason) => write!(f, "refusing foreign or unsafe file: {reason}"),
            Self::DatabaseAlreadyExists => {
                f.write_str("database already exists for OpenMode::CreateNew")
            }
            Self::DatabaseNotFound => {
                f.write_str("database does not exist for OpenMode::OpenExisting")
            }
            Self::IncompatibleSchema { found, expected } => write!(
                f,
                "incompatible database schema version: found {found}, expected {expected}"
            ),
            Self::ModeVerificationFailed {
                pragma,
                expected,
                actual,
            } => write!(
                f,
                "PRAGMA {pragma} verification failed: expected {expected}, got {actual:?}"
            ),
            Self::IntegrityCheckFailed { detail } => {
                write!(f, "database integrity check failed: {detail}")
            }
            Self::Io(msg) => write!(f, "storage I/O error: {msg}"),
            Self::Database {
                code,
                extended_code,
                message,
            } => write!(
                f,
                "storage database error ({message}, code={code}, extended={extended_code})"
            ),
            Self::TransactionFailed(msg) => write!(f, "storage transaction failed: {msg}"),
            Self::Closed => f.write_str("profile storage handle is already closed"),
        }
    }
}

impl std::error::Error for StorageError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_key_redacts_debug_and_rejects_empty_or_zero_keys() {
        let key = StorageKey::from_raw_bytes([0x42; 32]).unwrap();
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "StorageKey([REDACTED])");
        assert!(!dbg.contains("42"));

        let encoded = key.encode_for_sqlite3_key().unwrap();
        assert_eq!(encoded.len(), 67);
        assert!(encoded.starts_with(b"x'"));
        assert!(encoded.ends_with(b"'"));
        assert_eq!(&encoded[2..66], &"42".repeat(32).into_bytes()[..]);

        assert_eq!(
            StorageKey::from_raw_bytes([0u8; 32]).unwrap_err(),
            StorageError::EmptyKey
        );
        assert_eq!(
            StorageKey::from_passphrase(Vec::new()).unwrap_err(),
            StorageError::EmptyKey
        );
        assert_eq!(
            StorageKey::from_passphrase_slice(&[]).unwrap_err(),
            StorageError::EmptyKey
        );
        assert_eq!(
            StorageKey::from_passphrase(vec![0u8; 32]).unwrap_err(),
            StorageError::EmptyKey
        );
        assert_eq!(
            StorageKey::from_passphrase_slice(&[0u8; 16]).unwrap_err(),
            StorageError::EmptyKey
        );
    }

    #[test]
    fn passphrase_rejects_raw_key_literals_and_encodes_normal_values() {
        for bad in [
            format!("x'{}'", "ab".repeat(32)),
            format!("X'{}'", "AB".repeat(32)),
            format!("x'{}'", "01".repeat(48)),
            format!(" x'{}' ", "ef".repeat(32)),
            format!("x'{}'\0suffix", "12".repeat(32)),
            "x'deadbeef'".to_owned(),
        ] {
            let err_owned = StorageKey::from_passphrase(bad.clone().into_bytes())
                .expect_err("expected raw-key literal rejection");
            assert!(matches!(err_owned, StorageError::InvalidKey(_)));
            let err_slice = StorageKey::from_passphrase_slice(bad.as_bytes())
                .expect_err("expected raw-key literal rejection");
            assert!(matches!(err_slice, StorageError::InvalidKey(_)));
        }

        let valid = StorageKey::from_passphrase_slice(b"synthetic-passphrase-gx79").unwrap();
        assert_eq!(format!("{valid:?}"), "StorageKey([REDACTED])");
        assert_eq!(
            valid.encode_for_sqlite3_key().unwrap().as_slice(),
            b"synthetic-passphrase-gx79"
        );
    }

    #[test]
    fn profile_id_and_config_reject_invalid_inputs() {
        assert!(ProfileId::new("profile_main-1").is_ok());
        for bad in [
            "", " lead", "tail ", "a/b", "a\\b", "..", ".", "c:foo", "a\0b", "a\nb",
        ] {
            assert!(ProfileId::new(bad).is_err(), "expected reject for {bad:?}");
        }
        assert!(ProfileId::new("a".repeat(MAX_PROFILE_ID_LEN + 1)).is_err());

        let mut cfg = StorageConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.schema_version = 0;
        assert!(cfg.validate().is_err());
        cfg = StorageConfig::default();
        cfg.cache_size_kib = 128;
        assert!(cfg.validate().is_err());
        cfg = StorageConfig::default();
        cfg.wal_autocheckpoint_pages = 0;
        assert!(cfg.validate().is_err());
    }
}
