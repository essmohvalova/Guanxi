//! Read-only macOS Data Protection Keychain resolver for `DestinationTrustHmacKey` (`#103`).
//!
//! Resolves a pre-provisioned, non-synchronizable 32-byte generic password from the macOS user
//! session Data Protection Keychain via `macos_keychain_shim.m` without UI, prompts, fallback, or
//! write operations. Not wired into the runtime until `#37`.

use std::fmt;

use guanxi_contract::is_clean_identifier;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::{ProfileId, StorageError, MAX_PROFILE_ID_LEN};

use super::{DestinationTrustHmacKey, DestinationTrustHmacKeyResolver};

/// Fixed `kSecAttrService` label for `domain_trust_bindings` HMAC keys.
pub const TRUST_HMAC_KEYCHAIN_SERVICE: &str = "guanxi.domain_trust_bindings.hmac.v1";

const KEY_LEN: usize = 32;
const MAX_SERVICE_LEN: usize = 128;

const STATUS_OK: i32 = 0;
const STATUS_INVALID_INPUT: i32 = 1;
const STATUS_NOT_FOUND: i32 = 2;
const STATUS_AMBIGUOUS: i32 = 3;
const STATUS_INVALID_LENGTH: i32 = 4;
const STATUS_INTERACTION_NOT_ALLOWED: i32 = 5;
const STATUS_MISSING_ENTITLEMENT: i32 = 6;
const STATUS_UNSUPPORTED_OS: i32 = 7;
const STATUS_CONTEXT_FLAG_FAILED: i32 = 8;
const STATUS_KEYCHAIN_ERROR: i32 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LookupOutcome {
    code: i32,
    key_len: usize,
}

type LookupFn = fn(service: &[u8], account: &[u8], out_key: &mut [u8; KEY_LEN]) -> LookupOutcome;

extern "C" {
    fn guanxid_macos_copy_trust_hmac_key(
        service: *const u8,
        service_len: usize,
        account: *const u8,
        account_len: usize,
        out_key: *mut u8,
    ) -> i32;
}

fn shim_lookup(service: &[u8], account: &[u8], out_key: &mut [u8; KEY_LEN]) -> LookupOutcome {
    // SAFETY: `service` and `account` point to readable buffers for their exact lengths, and
    // `out_key` is an exclusively borrowed 32-byte writable buffer. The shim does not retain any
    // pointer after returning.
    let code = unsafe {
        guanxid_macos_copy_trust_hmac_key(
            service.as_ptr(),
            service.len(),
            account.as_ptr(),
            account.len(),
            out_key.as_mut_ptr(),
        )
    };
    let key_len = if code == STATUS_OK { KEY_LEN } else { 0 };
    LookupOutcome { code, key_len }
}

fn validate_service(service: &str) -> Result<(), StorageError> {
    if service.is_empty()
        || service.contains('\0')
        || !is_clean_identifier(service, MAX_SERVICE_LEN)
    {
        return Err(StorageError::KeyUnavailable(
            "invalid macos keychain service identifier".to_owned(),
        ));
    }
    Ok(())
}

fn validate_profile_account(profile_id: &str) -> Result<(), StorageError> {
    if profile_id.is_empty()
        || profile_id.contains('\0')
        || !is_clean_identifier(profile_id, MAX_PROFILE_ID_LEN)
        || profile_id == "."
        || profile_id == ".."
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains(':')
    {
        return Err(StorageError::InvalidProfileId(
            "profile_id must be non-empty, trimmed, NUL/control-free, and valid for keychain lookup",
        ));
    }
    Ok(())
}

fn map_status_error(code: i32) -> StorageError {
    let reason = match code {
        STATUS_INVALID_INPUT => "macos keychain lookup rejected invalid input",
        STATUS_NOT_FOUND => "macos keychain hmac key not found",
        STATUS_AMBIGUOUS => "macos keychain returned multiple matching hmac keys",
        STATUS_INVALID_LENGTH => "macos keychain hmac key length is not 32 bytes",
        STATUS_INTERACTION_NOT_ALLOWED => "macos keychain requires interaction (blocked)",
        STATUS_MISSING_ENTITLEMENT => "macos keychain access missing required entitlement (-34018)",
        STATUS_UNSUPPORTED_OS => "macos data protection keychain requires macOS 10.15+",
        STATUS_CONTEXT_FLAG_FAILED => {
            "macos local authentication context rejected non-interactive flag"
        }
        STATUS_KEYCHAIN_ERROR => "macos keychain lookup failed",
        _ => "macos keychain returned unknown error status",
    };
    StorageError::KeyUnavailable(reason.to_owned())
}

/// Stateless, read-only macOS Data Protection Keychain resolver for `domain_trust_bindings`.
///
/// Must be called outside any `StorageTx` so OS Keychain access never blocks the single writer.
/// Always fails closed without fallback on missing keys, duplicates, wrong lengths, missing
/// `keychain-access-groups` entitlement (`-34018`), or interaction requirements.
#[derive(Clone, Copy)]
pub struct MacosKeychainTrustHmacKeyResolver {
    service: &'static str,
    lookup: LookupFn,
}

impl MacosKeychainTrustHmacKeyResolver {
    /// Creates a production read-only resolver bound to [`TRUST_HMAC_KEYCHAIN_SERVICE`].
    pub const fn new() -> Self {
        Self {
            service: TRUST_HMAC_KEYCHAIN_SERVICE,
            lookup: shim_lookup,
        }
    }

    #[cfg(test)]
    const fn with_lookup(lookup: LookupFn) -> Self {
        Self {
            service: TRUST_HMAC_KEYCHAIN_SERVICE,
            lookup,
        }
    }

    #[cfg(test)]
    const fn with_service_and_lookup(service: &'static str, lookup: LookupFn) -> Self {
        Self { service, lookup }
    }

    fn resolve_into(
        &self,
        profile_id: &str,
        key_buf: &mut [u8; KEY_LEN],
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        key_buf.zeroize();
        validate_service(self.service)?;
        validate_profile_account(profile_id)?;

        let outcome = (self.lookup)(self.service.as_bytes(), profile_id.as_bytes(), key_buf);
        if outcome.code != STATUS_OK {
            key_buf.zeroize();
            return Err(map_status_error(outcome.code));
        }
        if outcome.key_len != KEY_LEN {
            key_buf.zeroize();
            return Err(map_status_error(STATUS_INVALID_LENGTH));
        }

        let raw = *key_buf;
        key_buf.zeroize();
        DestinationTrustHmacKey::from_raw_bytes(raw)
    }
}

impl Default for MacosKeychainTrustHmacKeyResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MacosKeychainTrustHmacKeyResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosKeychainTrustHmacKeyResolver")
            .field("service", &self.service)
            .finish()
    }
}

impl DestinationTrustHmacKeyResolver for MacosKeychainTrustHmacKeyResolver {
    fn resolve_hmac_key(
        &self,
        profile_id: &ProfileId,
    ) -> Result<DestinationTrustHmacKey, StorageError> {
        let mut key_buf = Zeroizing::new([0u8; KEY_LEN]);
        let result = self.resolve_into(profile_id.as_str(), &mut key_buf);
        key_buf.zeroize();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy)]
    struct FakeReply {
        outcome: LookupOutcome,
        fill_byte: u8,
    }

    thread_local! {
        static FAKE_REPLY: Cell<FakeReply> = const {
            Cell::new(FakeReply {
                outcome: LookupOutcome {
                    code: STATUS_KEYCHAIN_ERROR,
                    key_len: 0,
                },
                fill_byte: 0,
            })
        };
    }

    fn set_fake_reply(code: i32, key_len: usize, fill_byte: u8) {
        FAKE_REPLY.with(|slot| {
            slot.set(FakeReply {
                outcome: LookupOutcome { code, key_len },
                fill_byte,
            });
        });
    }

    fn scripted_lookup(
        service: &[u8],
        account: &[u8],
        out_key: &mut [u8; KEY_LEN],
    ) -> LookupOutcome {
        assert_eq!(service, TRUST_HMAC_KEYCHAIN_SERVICE.as_bytes());
        assert!(!account.is_empty());
        assert!(!account.contains(&0));
        let reply = FAKE_REPLY.with(Cell::get);
        out_key.fill(reply.fill_byte);
        reply.outcome
    }

    #[test]
    fn resolves_exact_32_byte_key_via_seam_and_zeroizes_local_buffer() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);

        fn ok_lookup(service: &[u8], account: &[u8], out_key: &mut [u8; KEY_LEN]) -> LookupOutcome {
            CALLS.fetch_add(1, Ordering::Relaxed);
            assert_eq!(service, TRUST_HMAC_KEYCHAIN_SERVICE.as_bytes());
            assert_eq!(account, b"prof-macos-seam-1");
            out_key.fill(0xA5);
            LookupOutcome {
                code: STATUS_OK,
                key_len: KEY_LEN,
            }
        }

        let resolver = MacosKeychainTrustHmacKeyResolver::with_lookup(ok_lookup);
        let pid = ProfileId::new("prof-macos-seam-1").expect("profile id");
        let mut buf = [0xEE; KEY_LEN];
        let key = resolver
            .resolve_into(pid.as_str(), &mut buf)
            .expect("seam resolution succeeds");
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(buf, [0u8; KEY_LEN]);
        assert_eq!(format!("{key:?}"), "DestinationTrustHmacKey([REDACTED])");
        assert!(!format!("{key:?}").to_ascii_lowercase().contains("a5"));
        let key_via_trait = resolver
            .resolve_hmac_key(&pid)
            .expect("trait seam resolution succeeds");
        assert_eq!(CALLS.load(Ordering::Relaxed), 2);
        assert_eq!(
            format!("{key_via_trait:?}"),
            "DestinationTrustHmacKey([REDACTED])"
        );
        let resolver_dbg = format!("{resolver:?}");
        assert!(resolver_dbg.contains(TRUST_HMAC_KEYCHAIN_SERVICE));
        assert!(!resolver_dbg.to_ascii_lowercase().contains("a5"));
    }

    #[test]
    fn rejects_empty_nul_and_invalid_profile_before_seam() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);

        fn forbidden_lookup(
            _service: &[u8],
            _account: &[u8],
            _out_key: &mut [u8; KEY_LEN],
        ) -> LookupOutcome {
            CALLS.fetch_add(1, Ordering::Relaxed);
            panic!("seam must not be called for invalid profile or service");
        }

        let resolver = MacosKeychainTrustHmacKeyResolver::with_lookup(forbidden_lookup);
        let oversized = "p".repeat(MAX_PROFILE_ID_LEN + 1);
        for bad in [
            "",
            " ",
            " lead",
            "tail ",
            "prof\0evil",
            "a/b",
            "a\\b",
            ".",
            "..",
            "a:b",
            oversized.as_str(),
        ] {
            let mut buf = [0xCC; KEY_LEN];
            let err = resolver
                .resolve_into(bad, &mut buf)
                .expect_err("invalid profile must fail before seam");
            assert!(matches!(err, StorageError::InvalidProfileId(_)));
            assert_eq!(buf, [0u8; KEY_LEN]);
        }

        for bad_service in ["", "bad\0svc", " lead"] {
            let bad_resolver = MacosKeychainTrustHmacKeyResolver::with_service_and_lookup(
                bad_service,
                forbidden_lookup,
            );
            let mut buf = [0xCC; KEY_LEN];
            let err = bad_resolver
                .resolve_into("prof-valid-1", &mut buf)
                .expect_err("invalid service must fail before seam");
            assert!(matches!(err, StorageError::KeyUnavailable(_)));
            assert_eq!(buf, [0u8; KEY_LEN]);
        }

        assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn real_ffi_shim_rejects_invalid_inputs_before_keychain_and_zeroizes_buffer() {
        const MAX_SHIM_LABEL_LEN: usize = 1024;
        const SENTINEL: u8 = 0xA5;

        let valid_service = TRUST_HMAC_KEYCHAIN_SERVICE.as_bytes();
        let valid_account = b"prof-ffi-invalid-test";

        // SAFETY: `out_key` is null; the real shim checks `out_key == NULL` and returns
        // `STATUS_INVALID_INPUT` before touching `service`/`account`, `LAContext`, or Keychain.
        let null_out_code = unsafe {
            guanxid_macos_copy_trust_hmac_key(
                valid_service.as_ptr(),
                valid_service.len(),
                valid_account.as_ptr(),
                valid_account.len(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(null_out_code, STATUS_INVALID_INPUT);

        // SAFETY: all pointers are null with zero lengths; rejected before Keychain access.
        let all_null_code = unsafe {
            guanxid_macos_copy_trust_hmac_key(
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(all_null_code, STATUS_INVALID_INPUT);

        let empty: &[u8] = b"";
        let bad_ff: &[u8] = &[0xFF];
        let bad_2byte: &[u8] = &[0xC3, 0x28];
        let bad_truncated: &[u8] = &[0xE2, 0x82];
        let bad_overlong: &[u8] = &[0xC0, 0xAF];
        let bad_surrogate: &[u8] = &[0xED, 0xA0, 0x80];
        let nul_only: &[u8] = b"\0";
        let nul_mid: &[u8] = b"a\0b";
        let nul_start: &[u8] = b"\0tail";
        let nul_end: &[u8] = b"head\0";
        let oversized = vec![b'a'; MAX_SHIM_LABEL_LEN + 1];

        let invalid_cases: [(&str, *const u8, usize); 13] = [
            ("null_len_0", std::ptr::null(), 0),
            ("null_len_nonzero", std::ptr::null(), 5),
            ("empty", empty.as_ptr(), empty.len()),
            ("invalid_utf8_ff", bad_ff.as_ptr(), bad_ff.len()),
            ("invalid_utf8_2byte", bad_2byte.as_ptr(), bad_2byte.len()),
            (
                "invalid_utf8_truncated",
                bad_truncated.as_ptr(),
                bad_truncated.len(),
            ),
            (
                "invalid_utf8_overlong",
                bad_overlong.as_ptr(),
                bad_overlong.len(),
            ),
            (
                "invalid_utf8_surrogate",
                bad_surrogate.as_ptr(),
                bad_surrogate.len(),
            ),
            ("nul_only", nul_only.as_ptr(), nul_only.len()),
            ("nul_mid", nul_mid.as_ptr(), nul_mid.len()),
            ("nul_start", nul_start.as_ptr(), nul_start.len()),
            ("nul_end", nul_end.as_ptr(), nul_end.len()),
            ("oversized_1025", oversized.as_ptr(), oversized.len()),
        ];

        for (name, ptr, len) in invalid_cases {
            let mut out_key = [SENTINEL; KEY_LEN];
            // SAFETY: when `ptr` is null, `validated_utf8_string` rejects it before reading;
            // otherwise `ptr` points to a live byte slice of exact length `len`. `valid_account`
            // is readable for its length and `out_key` is a writable 32-byte buffer.
            let service_code = unsafe {
                guanxid_macos_copy_trust_hmac_key(
                    ptr,
                    len,
                    valid_account.as_ptr(),
                    valid_account.len(),
                    out_key.as_mut_ptr(),
                )
            };
            assert_eq!(service_code, STATUS_INVALID_INPUT, "service case {name}");
            assert_eq!(out_key, [0u8; KEY_LEN], "service case {name} must zeroize");

            out_key.fill(SENTINEL);
            // SAFETY: `valid_service` is readable for its length; when `ptr` is null,
            // `validated_utf8_string` rejects it before reading, otherwise `ptr` points to a
            // live byte slice of exact length `len`. `out_key` is a writable 32-byte buffer.
            let account_code = unsafe {
                guanxid_macos_copy_trust_hmac_key(
                    valid_service.as_ptr(),
                    valid_service.len(),
                    ptr,
                    len,
                    out_key.as_mut_ptr(),
                )
            };
            assert_eq!(account_code, STATUS_INVALID_INPUT, "account case {name}");
            assert_eq!(out_key, [0u8; KEY_LEN], "account case {name} must zeroize");
        }

        let mut out_key = [SENTINEL; KEY_LEN];
        // SAFETY: `oversized` is live for its exact length and `out_key` is a writable 32-byte
        // buffer; both lengths exceed the shim's 1024-byte limit before Keychain access.
        let both_oversized_code = unsafe {
            guanxid_macos_copy_trust_hmac_key(
                oversized.as_ptr(),
                oversized.len(),
                oversized.as_ptr(),
                oversized.len(),
                out_key.as_mut_ptr(),
            )
        };
        assert_eq!(both_oversized_code, STATUS_INVALID_INPUT);
        assert_eq!(out_key, [0u8; KEY_LEN]);
    }

    #[test]
    fn maps_failure_codes_without_leaking_key_and_zeroizes_buffer() {
        let resolver = MacosKeychainTrustHmacKeyResolver::with_lookup(scripted_lookup);
        let cases = [
            (STATUS_INVALID_INPUT, "invalid input"),
            (STATUS_NOT_FOUND, "not found"),
            (STATUS_AMBIGUOUS, "multiple matching"),
            (STATUS_INVALID_LENGTH, "not 32 bytes"),
            (STATUS_INTERACTION_NOT_ALLOWED, "requires interaction"),
            (STATUS_MISSING_ENTITLEMENT, "-34018"),
            (STATUS_UNSUPPORTED_OS, "macOS 10.15+"),
            (STATUS_CONTEXT_FLAG_FAILED, "non-interactive flag"),
            (STATUS_KEYCHAIN_ERROR, "lookup failed"),
            (99, "unknown error status"),
            (-1, "unknown error status"),
        ];

        for (code, expected_fragment) in cases {
            set_fake_reply(code, KEY_LEN, 0xA5);
            let mut buf = [0xFF; KEY_LEN];
            let err = resolver
                .resolve_into("prof-macos-err-1", &mut buf)
                .expect_err("failure code must be rejected");
            assert_eq!(buf, [0u8; KEY_LEN]);
            match err {
                StorageError::KeyUnavailable(msg) => {
                    assert!(
                        msg.contains(expected_fragment),
                        "code {code}: expected {expected_fragment:?} in {msg:?}"
                    );
                    let lower = msg.to_ascii_lowercase();
                    assert!(!lower.contains("a5"));
                }
                other => panic!("unexpected error variant for code {code}: {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_wrong_key_lengths_and_all_zero_key_and_zeroizes_buffer() {
        let resolver = MacosKeychainTrustHmacKeyResolver::with_lookup(scripted_lookup);
        for bad_len in [0usize, 31, 33] {
            set_fake_reply(STATUS_OK, bad_len, 0xE7);
            let mut buf = [0xFF; KEY_LEN];
            let err = resolver
                .resolve_into("prof-macos-len-1", &mut buf)
                .expect_err("non-32-byte key must be rejected");
            assert_eq!(buf, [0u8; KEY_LEN]);
            match err {
                StorageError::KeyUnavailable(msg) => {
                    assert!(msg.contains("not 32 bytes"));
                    assert!(!msg.to_ascii_lowercase().contains("e7"));
                }
                other => panic!("unexpected error variant for length {bad_len}: {other:?}"),
            }
        }

        set_fake_reply(STATUS_OK, KEY_LEN, 0x00);
        let mut buf = [0xFF; KEY_LEN];
        let err = resolver
            .resolve_into("prof-macos-zero-1", &mut buf)
            .expect_err("all-zero key must be rejected");
        assert_eq!(err, StorageError::EmptyKey);
        assert_eq!(buf, [0u8; KEY_LEN]);
    }

    #[test]
    fn default_resolver_implements_trait_send_sync_without_calling_shim() {
        fn assert_contract<T: DestinationTrustHmacKeyResolver + Send + Sync + fmt::Debug>() {}
        assert_contract::<MacosKeychainTrustHmacKeyResolver>();
        let resolver = MacosKeychainTrustHmacKeyResolver::default();
        assert_eq!(
            format!("{resolver:?}"),
            format!(
                "MacosKeychainTrustHmacKeyResolver {{ service: {:?} }}",
                TRUST_HMAC_KEYCHAIN_SERVICE
            )
        );
    }

    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_PARAM: i32 = -50;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
    const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
    const ERR_SEC_DECODE: i32 = -26275;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum QueryKey {
        Class,
        AttrService,
        AttrAccount,
        UseDataProtectionKeychain,
        UseAuthenticationContext,
        AttrSynchronizable,
        ReturnPersistentRef,
        ReturnAttributes,
        ReturnData,
        ValuePersistentRef,
        MatchLimit,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum QueryValue {
        GenericPassword,
        OtherClass,
        Utf8(Vec<u8>),
        Bool(bool),
        ContextId(u64),
        Data(Vec<u8>),
        MatchLimitOne,
        MatchLimitAll,
        InvalidType,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum FakeCopyResult {
        Array(Vec<QueryValue>),
        Dict(std::collections::BTreeMap<QueryKey, QueryValue>),
        UnexpectedType,
    }

    #[derive(Clone, Debug)]
    struct FakeLaContext {
        id: u64,
        interaction_not_allowed: bool,
        invalidated: bool,
    }

    fn map_fake_os_status(status: i32) -> i32 {
        match status {
            ERR_SEC_ITEM_NOT_FOUND => STATUS_NOT_FOUND,
            ERR_SEC_INTERACTION_NOT_ALLOWED => STATUS_INTERACTION_NOT_ALLOWED,
            ERR_SEC_MISSING_ENTITLEMENT => STATUS_MISSING_ENTITLEMENT,
            _ => STATUS_KEYCHAIN_ERROR,
        }
    }

    fn run_two_stage_spec<F>(
        service: &[u8],
        account: &[u8],
        out_key: &mut [u8; KEY_LEN],
        ctx: &mut FakeLaContext,
        flip_ctx_after_stage1: bool,
        mut copy_matching: F,
    ) -> LookupOutcome
    where
        F: FnMut(
            &std::collections::BTreeMap<QueryKey, QueryValue>,
        ) -> (i32, Option<FakeCopyResult>),
    {
        use std::collections::BTreeMap;

        out_key.zeroize();
        if !ctx.interaction_not_allowed {
            ctx.invalidated = true;
            return LookupOutcome {
                code: STATUS_CONTEXT_FLAG_FAILED,
                key_len: 0,
            };
        }

        let mut key_len = 0;

        let rc = 'lookup: {
            let ref_query = BTreeMap::from([
                (QueryKey::Class, QueryValue::GenericPassword),
                (QueryKey::AttrService, QueryValue::Utf8(service.to_vec())),
                (QueryKey::AttrAccount, QueryValue::Utf8(account.to_vec())),
                (QueryKey::UseDataProtectionKeychain, QueryValue::Bool(true)),
                (
                    QueryKey::UseAuthenticationContext,
                    QueryValue::ContextId(ctx.id),
                ),
                (QueryKey::AttrSynchronizable, QueryValue::Bool(false)),
                (QueryKey::ReturnPersistentRef, QueryValue::Bool(true)),
                (QueryKey::MatchLimit, QueryValue::MatchLimitAll),
            ]);

            let (ref_status, ref_result) = copy_matching(&ref_query);
            if ref_status != ERR_SEC_SUCCESS {
                break 'lookup map_fake_os_status(ref_status);
            }
            let Some(FakeCopyResult::Array(refs)) = ref_result else {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            };
            if refs.is_empty() {
                break 'lookup STATUS_NOT_FOUND;
            }
            if refs.len() > 1 {
                break 'lookup STATUS_AMBIGUOUS;
            }
            let QueryValue::Data(persistent_ref) = &refs[0] else {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            };
            if persistent_ref.is_empty() {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            }

            if flip_ctx_after_stage1 {
                ctx.interaction_not_allowed = false;
            }
            if !ctx.interaction_not_allowed {
                break 'lookup STATUS_CONTEXT_FLAG_FAILED;
            }

            let item_query = BTreeMap::from([
                (
                    QueryKey::ValuePersistentRef,
                    QueryValue::Data(persistent_ref.clone()),
                ),
                (QueryKey::UseDataProtectionKeychain, QueryValue::Bool(true)),
                (
                    QueryKey::UseAuthenticationContext,
                    QueryValue::ContextId(ctx.id),
                ),
                (QueryKey::AttrSynchronizable, QueryValue::Bool(false)),
                (QueryKey::ReturnAttributes, QueryValue::Bool(true)),
                (QueryKey::ReturnData, QueryValue::Bool(true)),
                (QueryKey::MatchLimit, QueryValue::MatchLimitOne),
            ]);

            let (item_status, item_result) = copy_matching(&item_query);
            if item_status != ERR_SEC_SUCCESS {
                break 'lookup map_fake_os_status(item_status);
            }
            let Some(FakeCopyResult::Dict(attrs)) = item_result else {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            };

            if attrs
                .get(&QueryKey::Class)
                .is_some_and(|v| v != &QueryValue::GenericPassword)
            {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            }
            if attrs.get(&QueryKey::AttrService) != Some(&QueryValue::Utf8(service.to_vec())) {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            }
            if attrs.get(&QueryKey::AttrAccount) != Some(&QueryValue::Utf8(account.to_vec())) {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            }
            if attrs
                .get(&QueryKey::AttrSynchronizable)
                .is_some_and(|v| v != &QueryValue::Bool(false))
            {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            }
            let Some(QueryValue::Data(secret)) = attrs.get(&QueryKey::ReturnData) else {
                break 'lookup STATUS_KEYCHAIN_ERROR;
            };
            if secret.len() != KEY_LEN {
                break 'lookup STATUS_INVALID_LENGTH;
            }
            out_key.copy_from_slice(secret);
            key_len = KEY_LEN;
            STATUS_OK
        };

        ctx.invalidated = true;
        if rc != STATUS_OK {
            out_key.zeroize();
            key_len = 0;
        }
        LookupOutcome { code: rc, key_len }
    }

    fn valid_stage2_map(
        service: &[u8],
        account: &[u8],
        key: Vec<u8>,
    ) -> std::collections::BTreeMap<QueryKey, QueryValue> {
        std::collections::BTreeMap::from([
            (QueryKey::Class, QueryValue::GenericPassword),
            (QueryKey::AttrService, QueryValue::Utf8(service.to_vec())),
            (QueryKey::AttrAccount, QueryValue::Utf8(account.to_vec())),
            (QueryKey::AttrSynchronizable, QueryValue::Bool(false)),
            (QueryKey::ReturnData, QueryValue::Data(key)),
        ])
    }

    fn valid_stage2_dict(service: &[u8], account: &[u8], key: Vec<u8>) -> FakeCopyResult {
        FakeCopyResult::Dict(valid_stage2_map(service, account, key))
    }

    fn assert_stage_queries(
        stage_index: usize,
        query: &std::collections::BTreeMap<QueryKey, QueryValue>,
        expected_ctx_id: u64,
        expected_service: &[u8],
        expected_account: &[u8],
        expected_ref: &[u8],
    ) {
        if query.get(&QueryKey::ReturnData) == Some(&QueryValue::Bool(true))
            && query.get(&QueryKey::MatchLimit) == Some(&QueryValue::MatchLimitAll)
        {
            panic!("forbidden kSecReturnData + kSecMatchLimitAll query");
        }
        assert_eq!(
            query.get(&QueryKey::UseDataProtectionKeychain),
            Some(&QueryValue::Bool(true))
        );
        assert_eq!(
            query.get(&QueryKey::UseAuthenticationContext),
            Some(&QueryValue::ContextId(expected_ctx_id))
        );
        assert_eq!(
            query.get(&QueryKey::AttrSynchronizable),
            Some(&QueryValue::Bool(false))
        );
        if stage_index == 0 {
            assert_eq!(
                query.get(&QueryKey::Class),
                Some(&QueryValue::GenericPassword)
            );
            assert_eq!(
                query.get(&QueryKey::AttrService),
                Some(&QueryValue::Utf8(expected_service.to_vec()))
            );
            assert_eq!(
                query.get(&QueryKey::AttrAccount),
                Some(&QueryValue::Utf8(expected_account.to_vec()))
            );
            assert_eq!(
                query.get(&QueryKey::ReturnPersistentRef),
                Some(&QueryValue::Bool(true))
            );
            assert_eq!(
                query.get(&QueryKey::MatchLimit),
                Some(&QueryValue::MatchLimitAll)
            );
            assert!(!query.contains_key(&QueryKey::ReturnData));
            assert!(!query.contains_key(&QueryKey::ReturnAttributes));
            assert!(!query.contains_key(&QueryKey::ValuePersistentRef));
        } else {
            assert_eq!(
                query.get(&QueryKey::ValuePersistentRef),
                Some(&QueryValue::Data(expected_ref.to_vec()))
            );
            assert_eq!(
                query.get(&QueryKey::ReturnAttributes),
                Some(&QueryValue::Bool(true))
            );
            assert_eq!(
                query.get(&QueryKey::ReturnData),
                Some(&QueryValue::Bool(true))
            );
            assert_eq!(
                query.get(&QueryKey::MatchLimit),
                Some(&QueryValue::MatchLimitOne)
            );
            assert!(!query.contains_key(&QueryKey::AttrService));
            assert!(!query.contains_key(&QueryKey::AttrAccount));
            assert!(!query.contains_key(&QueryKey::ReturnPersistentRef));
            assert!(!query.contains_key(&QueryKey::Class));
        }
    }

    #[test]
    fn two_stage_fake_sec_item_copy_matching_covers_full_matrix() {
        use std::collections::BTreeMap;

        let service = TRUST_HMAC_KEYCHAIN_SERVICE.as_bytes();
        let account = b"prof-two-stage-1";
        let pref = vec![0x11, 0x22, 0x33, 0x44];
        let valid_key = vec![0x5A; KEY_LEN];

        struct Case {
            name: &'static str,
            ctx_initial_flag: bool,
            flip_ctx_after_stage1: bool,
            stage1: (i32, Option<FakeCopyResult>),
            stage2: Option<(i32, Option<FakeCopyResult>)>,
            expected_calls: usize,
            expected_code: i32,
            expected_len: usize,
        }

        let wrong_service = valid_stage2_map(b"other.svc", account, valid_key.clone());
        let missing_service = {
            let mut m = valid_stage2_map(service, account, valid_key.clone());
            m.remove(&QueryKey::AttrService);
            m
        };
        let wrong_account = valid_stage2_map(service, b"prof-other", valid_key.clone());
        let missing_account = {
            let mut m = valid_stage2_map(service, account, valid_key.clone());
            m.remove(&QueryKey::AttrAccount);
            m
        };
        let wrong_class = {
            let mut m = valid_stage2_map(service, account, valid_key.clone());
            m.insert(QueryKey::Class, QueryValue::OtherClass);
            m
        };
        let sync_true = {
            let mut m = valid_stage2_map(service, account, valid_key.clone());
            m.insert(QueryKey::AttrSynchronizable, QueryValue::Bool(true));
            m
        };
        let sync_invalid = {
            let mut m = valid_stage2_map(service, account, valid_key.clone());
            m.insert(QueryKey::AttrSynchronizable, QueryValue::InvalidType);
            m
        };
        let omitted_optional_class_and_sync = FakeCopyResult::Dict(BTreeMap::from([
            (QueryKey::AttrService, QueryValue::Utf8(service.to_vec())),
            (QueryKey::AttrAccount, QueryValue::Utf8(account.to_vec())),
            (QueryKey::ReturnData, QueryValue::Data(valid_key.clone())),
        ]));
        let missing_data = FakeCopyResult::Dict(BTreeMap::from([
            (QueryKey::AttrService, QueryValue::Utf8(service.to_vec())),
            (QueryKey::AttrAccount, QueryValue::Utf8(account.to_vec())),
        ]));
        let non_data_secret = FakeCopyResult::Dict(BTreeMap::from([
            (QueryKey::AttrService, QueryValue::Utf8(service.to_vec())),
            (QueryKey::AttrAccount, QueryValue::Utf8(account.to_vec())),
            (QueryKey::ReturnData, QueryValue::InvalidType),
        ]));

        let one_ref = || {
            (
                ERR_SEC_SUCCESS,
                Some(FakeCopyResult::Array(vec![QueryValue::Data(pref.clone())])),
            )
        };

        let cases = vec![
            Case {
                name: "context_flag_false_before_stage1",
                ctx_initial_flag: false,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: None,
                expected_calls: 0,
                expected_code: STATUS_CONTEXT_FLAG_FAILED,
                expected_len: 0,
            },
            Case {
                name: "context_flag_cleared_before_stage2",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: true,
                stage1: one_ref(),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_CONTEXT_FLAG_FAILED,
                expected_len: 0,
            },
            Case {
                name: "stage1_not_found",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (ERR_SEC_ITEM_NOT_FOUND, None),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_NOT_FOUND,
                expected_len: 0,
            },
            Case {
                name: "stage1_interaction_not_allowed",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (ERR_SEC_INTERACTION_NOT_ALLOWED, None),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_INTERACTION_NOT_ALLOWED,
                expected_len: 0,
            },
            Case {
                name: "stage1_missing_entitlement",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (ERR_SEC_MISSING_ENTITLEMENT, None),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_MISSING_ENTITLEMENT,
                expected_len: 0,
            },
            Case {
                name: "stage1_other_status",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (ERR_SEC_DECODE, None),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage1_non_array",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (ERR_SEC_SUCCESS, Some(FakeCopyResult::UnexpectedType)),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage1_empty_array",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (ERR_SEC_SUCCESS, Some(FakeCopyResult::Array(vec![]))),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_NOT_FOUND,
                expected_len: 0,
            },
            Case {
                name: "stage1_ambiguous_two_refs",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (
                    ERR_SEC_SUCCESS,
                    Some(FakeCopyResult::Array(vec![
                        QueryValue::Data(pref.clone()),
                        QueryValue::Data(vec![0x99]),
                    ])),
                ),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_AMBIGUOUS,
                expected_len: 0,
            },
            Case {
                name: "stage1_non_data_ref",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (
                    ERR_SEC_SUCCESS,
                    Some(FakeCopyResult::Array(vec![QueryValue::InvalidType])),
                ),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage1_empty_data_ref",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: (
                    ERR_SEC_SUCCESS,
                    Some(FakeCopyResult::Array(vec![QueryValue::Data(vec![])])),
                ),
                stage2: None,
                expected_calls: 1,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_not_found",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_ITEM_NOT_FOUND, None)),
                expected_calls: 2,
                expected_code: STATUS_NOT_FOUND,
                expected_len: 0,
            },
            Case {
                name: "stage2_interaction_not_allowed",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_INTERACTION_NOT_ALLOWED, None)),
                expected_calls: 2,
                expected_code: STATUS_INTERACTION_NOT_ALLOWED,
                expected_len: 0,
            },
            Case {
                name: "stage2_missing_entitlement",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_MISSING_ENTITLEMENT, None)),
                expected_calls: 2,
                expected_code: STATUS_MISSING_ENTITLEMENT,
                expected_len: 0,
            },
            Case {
                name: "stage2_param_error",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_PARAM, None)),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_non_dict",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::UnexpectedType))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_wrong_class",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(wrong_class)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_substituted_service",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(wrong_service)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_missing_service",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(missing_service)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_substituted_account",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(wrong_account)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_missing_account",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(missing_account)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_synchronizable_true",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(sync_true)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_synchronizable_invalid",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(FakeCopyResult::Dict(sync_invalid)))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_missing_data",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(missing_data))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_non_data_secret",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(non_data_secret))),
                expected_calls: 2,
                expected_code: STATUS_KEYCHAIN_ERROR,
                expected_len: 0,
            },
            Case {
                name: "stage2_len_0",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((
                    ERR_SEC_SUCCESS,
                    Some(valid_stage2_dict(service, account, vec![])),
                )),
                expected_calls: 2,
                expected_code: STATUS_INVALID_LENGTH,
                expected_len: 0,
            },
            Case {
                name: "stage2_len_31",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((
                    ERR_SEC_SUCCESS,
                    Some(valid_stage2_dict(service, account, vec![0x33; 31])),
                )),
                expected_calls: 2,
                expected_code: STATUS_INVALID_LENGTH,
                expected_len: 0,
            },
            Case {
                name: "stage2_len_33",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((
                    ERR_SEC_SUCCESS,
                    Some(valid_stage2_dict(service, account, vec![0x33; 33])),
                )),
                expected_calls: 2,
                expected_code: STATUS_INVALID_LENGTH,
                expected_len: 0,
            },
            Case {
                name: "stage2_valid_32_bytes",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((
                    ERR_SEC_SUCCESS,
                    Some(valid_stage2_dict(service, account, valid_key.clone())),
                )),
                expected_calls: 2,
                expected_code: STATUS_OK,
                expected_len: KEY_LEN,
            },
            Case {
                name: "stage2_valid_with_omitted_optional_class_and_sync",
                ctx_initial_flag: true,
                flip_ctx_after_stage1: false,
                stage1: one_ref(),
                stage2: Some((ERR_SEC_SUCCESS, Some(omitted_optional_class_and_sync))),
                expected_calls: 2,
                expected_code: STATUS_OK,
                expected_len: KEY_LEN,
            },
        ];

        for (idx, case) in cases.into_iter().enumerate() {
            let ctx_id = (idx as u64) + 1;
            let mut ctx = FakeLaContext {
                id: ctx_id,
                interaction_not_allowed: case.ctx_initial_flag,
                invalidated: false,
            };
            let mut calls = 0usize;
            let mut buf = [0xFF; KEY_LEN];
            let outcome = run_two_stage_spec(
                service,
                account,
                &mut buf,
                &mut ctx,
                case.flip_ctx_after_stage1,
                |query| {
                    assert_stage_queries(calls, query, ctx_id, service, account, &pref);
                    let reply = if calls == 0 {
                        case.stage1.clone()
                    } else {
                        case.stage2
                            .clone()
                            .expect("unexpected second SecItemCopyMatching call")
                    };
                    calls += 1;
                    reply
                },
            );
            assert!(ctx.invalidated, "case {} must invalidate ctx", case.name);
            assert_eq!(calls, case.expected_calls, "case {}", case.name);
            assert_eq!(outcome.code, case.expected_code, "case {}", case.name);
            assert_eq!(outcome.key_len, case.expected_len, "case {}", case.name);
            if case.expected_code == STATUS_OK {
                assert_eq!(&buf[..], &valid_key[..], "case {}", case.name);
            } else {
                assert_eq!(buf, [0u8; KEY_LEN], "case {}", case.name);
            }
        }
    }

    fn strip_c_comments(source: &str) -> String {
        let bytes = source.as_bytes();
        let mut out = String::with_capacity(source.len());
        let mut i = 0;
        while i < bytes.len() {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                out.push(' ');
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push('\n');
            } else {
                let ch = source[i..].chars().next().expect("valid utf-8 boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn extract_dict_literal<'a>(source: &'a str, marker: &str) -> &'a str {
        let start = source
            .find(marker)
            .expect("query dictionary marker missing");
        let after_marker = &source[start + marker.len()..];
        let end = after_marker
            .find("};")
            .expect("query dictionary closing brace missing");
        &after_marker[..end]
    }

    fn normalize_ws(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn objc_shim_enforces_two_stage_non_interactive_contract() {
        let code = strip_c_comments(include_str!("macos_keychain_shim.m"));
        let flat = normalize_ws(&code);

        let ref_marker = "NSDictionary *ref_query = @{";
        let item_marker = "NSDictionary *item_query = @{";
        let ref_pos = code.find(ref_marker).expect("ref_query missing");
        let item_pos = code.find(item_marker).expect("item_query missing");
        assert!(ref_pos < item_pos, "stage 1 must precede stage 2");

        let ref_dict = normalize_ws(extract_dict_literal(&code, ref_marker));
        for required in [
            "(__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword",
            "(__bridge id)kSecAttrService : service_str",
            "(__bridge id)kSecAttrAccount : account_str",
            "(__bridge id)kSecUseDataProtectionKeychain : (__bridge id)kCFBooleanTrue",
            "(__bridge id)kSecUseAuthenticationContext : ctx",
            "(__bridge id)kSecAttrSynchronizable : (__bridge id)kCFBooleanFalse",
            "(__bridge id)kSecReturnPersistentRef : (__bridge id)kCFBooleanTrue",
            "(__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitAll",
        ] {
            assert!(ref_dict.contains(required), "ref_query missing {required}");
        }
        for forbidden in [
            "kSecReturnData",
            "kSecReturnAttributes",
            "kSecValuePersistentRef",
            "kSecMatchLimitOne",
        ] {
            assert!(
                !ref_dict.contains(forbidden),
                "ref_query must not contain {forbidden}"
            );
        }

        let item_dict = normalize_ws(extract_dict_literal(&code, item_marker));
        for required in [
            "(__bridge id)kSecValuePersistentRef : persistent_ref",
            "(__bridge id)kSecUseDataProtectionKeychain : (__bridge id)kCFBooleanTrue",
            "(__bridge id)kSecUseAuthenticationContext : ctx",
            "(__bridge id)kSecAttrSynchronizable : (__bridge id)kCFBooleanFalse",
            "(__bridge id)kSecReturnAttributes : (__bridge id)kCFBooleanTrue",
            "(__bridge id)kSecReturnData : (__bridge id)kCFBooleanTrue",
            "(__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne",
        ] {
            assert!(
                item_dict.contains(required),
                "item_query missing {required}"
            );
        }
        for forbidden in [
            "kSecAttrService",
            "kSecAttrAccount",
            "kSecReturnPersistentRef",
            "kSecMatchLimitAll",
            "kSecClass",
        ] {
            assert!(
                !item_dict.contains(forbidden),
                "item_query must not contain {forbidden}"
            );
        }

        assert_eq!(code.matches("SecItemCopyMatching(").count(), 2);
        assert!(code.matches("[ctx invalidate];").count() >= 2);
        assert!(code.matches("if (!ctx.interactionNotAllowed)").count() >= 2);
        for required in [
            "@autoreleasepool",
            "@available(macOS 10.15, *)",
            "ctx.interactionNotAllowed = YES;",
            "CFBridgingRelease(",
            "memset_s(",
            "attrs[(__bridge id)kSecClass]",
            "attrs[(__bridge id)kSecAttrService]",
            "attrs[(__bridge id)kSecAttrAccount]",
            "attrs[(__bridge id)kSecAttrSynchronizable]",
            "attrs[(__bridge id)kSecValueData]",
            "string_matches_utf8(",
            "memcpy(out_key, raw_bytes, kGuanxidKeyLen);",
            "if (rc != GUANXID_KEYCHAIN_OK) { clear_bytes(out_key, kGuanxidKeyLen); }",
        ] {
            assert!(flat.contains(required), "shim missing {required}");
        }
        for forbidden in [
            "SecItemAdd",
            "SecItemUpdate",
            "SecItemDelete",
            "objc_msgSend",
            "CFRelease",
            "goto ",
        ] {
            assert!(!code.contains(forbidden), "shim must not use {forbidden}");
        }
    }
}
