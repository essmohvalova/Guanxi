//! Public data types and validation helpers for the profile restore domain.

use std::collections::BTreeMap;
use std::fmt;

use guanxi_contract::capability::InstallScope;
use guanxi_contract::policy::EgressZone;
use guanxi_contract::{is_clean_identifier, is_lower_sha256_hex};
use serde::{Deserialize, Serialize};

use super::super::{ProfileId, StorageError};
use crate::authorization::{sha256_bytes, to_lower_hex};

/// Maximum accepted canonical envelope size in bytes.
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
/// Maximum accepted single artifact size in bytes.
pub const MAX_ARTIFACT_BYTES: usize = 256 * 1024;
/// Maximum accepted total size of the seven artifacts in bytes.
pub const MAX_TOTAL_ARTIFACT_BYTES: usize = 1024 * 1024;
/// Upper bound of consecutive failed boot attempts before fail-closed entry to safe/protected mode.
pub const MAX_BOOT_ATTEMPTS: u32 = 3;
const MAX_GENERATION_ID_LEN: usize = 128;
const MAX_OWNER_LEN: usize = 128;

pub(super) fn fail(code: &str) -> StorageError {
    StorageError::TransactionFailed(format!("restore:{code}"))
}

pub(super) fn safe_generation_id(value: &str) -> bool {
    is_clean_identifier(value, MAX_GENERATION_ID_LEN)
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains(':')
        && !value.contains('\0')
}

/// One of the seven immutable parts of an `#87` profile build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactPart {
    Theme,
    Layout,
    UiComponents,
    Features,
    Plugins,
    DependencyVersions,
    Settings,
}

impl ArtifactPart {
    pub const ALL: [Self; 7] = [
        Self::Theme,
        Self::Layout,
        Self::UiComponents,
        Self::Features,
        Self::Plugins,
        Self::DependencyVersions,
        Self::Settings,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Theme => "theme",
            Self::Layout => "layout",
            Self::UiComponents => "ui_components",
            Self::Features => "features",
            Self::Plugins => "plugins",
            Self::DependencyVersions => "dependency_versions",
            Self::Settings => "settings",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "theme" => Some(Self::Theme),
            "layout" => Some(Self::Layout),
            "ui_components" => Some(Self::UiComponents),
            "features" => Some(Self::Features),
            "plugins" => Some(Self::Plugins),
            "dependency_versions" => Some(Self::DependencyVersions),
            "settings" => Some(Self::Settings),
            _ => None,
        }
    }
}

impl fmt::Display for ArtifactPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Immutable build kind from the `#87` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildKind {
    UserBuild,
    BuiltinSafe,
}

impl BuildKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserBuild => "user_build",
            Self::BuiltinSafe => "builtin_safe",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "user_build" => Some(Self::UserBuild),
            "builtin_safe" => Some(Self::BuiltinSafe),
            _ => None,
        }
    }
}

/// Declared plugin permissions bound into the immutable manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredPermissions {
    pub permissions: Vec<String>,
    pub egress_zone: EgressZone,
}

/// Plugin entry inside the immutable manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub plugin_id: String,
    pub version: String,
    pub sha256: String,
    pub declared_permissions: DeclaredPermissions,
    pub scope: InstallScope,
}

/// Pinned dependency entry inside the immutable manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyVersion {
    pub version: String,
    pub lock_sha256: String,
}

/// Complete seven-part immutable manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildManifest {
    pub theme: serde_json::Value,
    pub layout: serde_json::Value,
    pub ui_components: Vec<String>,
    pub features: Vec<String>,
    pub plugins: Vec<PluginManifest>,
    pub dependency_versions: BTreeMap<String, DependencyVersion>,
    pub settings: serde_json::Value,
}

/// Signed envelope covered by the externally pinned full-envelope SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildEnvelope {
    pub generation_id: String,
    pub build_kind: BuildKind,
    pub built_at_ms: i64,
    pub contract_version: String,
    pub db_schema_min: u32,
    pub db_schema_max: u32,
    pub build_metadata_version: u64,
    pub manifest: BuildManifest,
}

/// Candidate generation with its exact local artifact bytes for all seven parts.
#[derive(Debug, Clone, PartialEq)]
pub struct PreparedBuild {
    pub digest_sha256: String,
    pub envelope: BuildEnvelope,
    pub artifacts: BTreeMap<ArtifactPart, Vec<u8>>,
}

/// Authenticated channel identity from the trusted transport boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedChannel {
    profile_id: ProfileId,
    actor_user_id: String,
}

impl TrustedChannel {
    pub fn new(
        profile_id: ProfileId,
        actor_user_id: impl Into<String>,
    ) -> Result<Self, StorageError> {
        let actor = actor_user_id.into();
        if !is_clean_identifier(&actor, MAX_OWNER_LEN) {
            return Err(fail("invalid_actor"));
        }
        Ok(Self {
            profile_id,
            actor_user_id: actor,
        })
    }

    pub fn profile_id(&self) -> &ProfileId {
        &self.profile_id
    }

    pub fn actor_user_id(&self) -> &str {
        &self.actor_user_id
    }
}

/// One externally pinned entry of the verified build index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedBuildPin {
    profile_id: String,
    generation_id: String,
    digest_sha256: String,
    envelope_sha256: String,
    build_metadata_version: u64,
}

impl TrustedBuildPin {
    pub fn new(
        profile_id: impl Into<String>,
        generation_id: impl Into<String>,
        digest_sha256: impl Into<String>,
        envelope_sha256: impl Into<String>,
        build_metadata_version: u64,
    ) -> Result<Self, StorageError> {
        let profile_id = profile_id.into();
        let generation_id = generation_id.into();
        let digest_sha256 = digest_sha256.into();
        let envelope_sha256 = envelope_sha256.into();
        if !is_clean_identifier(&profile_id, MAX_GENERATION_ID_LEN)
            || !safe_generation_id(&generation_id)
            || !is_lower_sha256_hex(&digest_sha256)
            || !is_lower_sha256_hex(&envelope_sha256)
            || build_metadata_version == 0
            || build_metadata_version > i64::MAX as u64
        {
            return Err(fail("invalid_trusted_pin"));
        }
        Ok(Self {
            profile_id,
            generation_id,
            digest_sha256,
            envelope_sha256,
            build_metadata_version,
        })
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn generation_id(&self) -> &str {
        &self.generation_id
    }

    pub fn digest_sha256(&self) -> &str {
        &self.digest_sha256
    }

    pub fn envelope_sha256(&self) -> &str {
        &self.envelope_sha256
    }

    pub fn build_metadata_version(&self) -> u64 {
        self.build_metadata_version
    }

    pub(super) fn retained_heap_bytes(&self) -> Option<usize> {
        self.profile_id
            .capacity()
            .checked_add(self.generation_id.capacity())?
            .checked_add(self.digest_sha256.capacity())?
            .checked_add(self.envelope_sha256.capacity())
    }
}

fn checked_strings_retained_bytes(capacity: usize, items: &[String]) -> Option<usize> {
    let mut total = capacity.checked_mul(std::mem::size_of::<String>())?;
    for item in items {
        total = total.checked_add(item.capacity())?;
    }
    Some(total)
}

fn checked_pins_retained_bytes(capacity: usize, pins: &[TrustedBuildPin]) -> Option<usize> {
    let mut total = capacity.checked_mul(std::mem::size_of::<TrustedBuildPin>())?;
    for pin in pins {
        total = total.checked_add(pin.retained_heap_bytes()?)?;
    }
    Some(total)
}

/// Current verified local index/decision supplied by the authorized trust layer.
#[derive(Debug, Clone)]
pub struct TrustedRecoveryAuthority {
    index_metadata_version: u64,
    pins: Vec<TrustedBuildPin>,
    revoked_build_digests: Vec<String>,
    global_revoked_build_digests: Vec<String>,
    banned_plugin_ids: Vec<String>,
    banned_plugin_digests: Vec<String>,
}

impl TrustedRecoveryAuthority {
    pub fn new(
        index_metadata_version: u64,
        pins: Vec<TrustedBuildPin>,
        revoked_build_digests: Vec<String>,
        global_revoked_build_digests: Vec<String>,
        banned_plugin_ids: Vec<String>,
        banned_plugin_digests: Vec<String>,
    ) -> Result<Self, StorageError> {
        if index_metadata_version == 0 || index_metadata_version > i64::MAX as u64 {
            return Err(fail("invalid_authority_version"));
        }
        for (idx, pin) in pins.iter().enumerate() {
            if pins[..idx].iter().any(|earlier| {
                earlier.profile_id.as_str() == pin.profile_id.as_str()
                    && earlier.generation_id.as_str() == pin.generation_id.as_str()
            }) {
                return Err(fail("ambiguous_authority_pin"));
            }
        }
        for digest in revoked_build_digests
            .iter()
            .chain(global_revoked_build_digests.iter())
            .chain(banned_plugin_digests.iter())
        {
            if !is_lower_sha256_hex(digest) {
                return Err(fail("invalid_authority_digest"));
            }
        }
        for plugin_id in &banned_plugin_ids {
            if !is_clean_identifier(plugin_id, 128) {
                return Err(fail("invalid_authority_plugin_id"));
            }
        }
        Ok(Self {
            index_metadata_version,
            pins,
            revoked_build_digests,
            global_revoked_build_digests,
            banned_plugin_ids,
            banned_plugin_digests,
        })
    }

    pub fn index_metadata_version(&self) -> u64 {
        self.index_metadata_version
    }

    /// Computes the overflow-checked size in bytes of all variable heap buffers retained by this
    /// authority: each `Vec`'s backing allocation (`capacity() * size_of::<T>()`) plus each owned
    /// `String`'s `capacity()`.
    pub(super) fn retained_bytes(&self) -> Option<usize> {
        checked_pins_retained_bytes(self.pins.capacity(), &self.pins)?
            .checked_add(checked_strings_retained_bytes(
                self.revoked_build_digests.capacity(),
                &self.revoked_build_digests,
            )?)?
            .checked_add(checked_strings_retained_bytes(
                self.global_revoked_build_digests.capacity(),
                &self.global_revoked_build_digests,
            )?)?
            .checked_add(checked_strings_retained_bytes(
                self.banned_plugin_ids.capacity(),
                &self.banned_plugin_ids,
            )?)?
            .checked_add(checked_strings_retained_bytes(
                self.banned_plugin_digests.capacity(),
                &self.banned_plugin_digests,
            )?)
    }

    pub(super) fn pin(&self, profile_id: &str, generation_id: &str) -> Option<&TrustedBuildPin> {
        self.pins.iter().find(|pin| {
            pin.profile_id.as_str() == profile_id && pin.generation_id.as_str() == generation_id
        })
    }

    pub(super) fn build_revoked(&self, digest_sha256: &str) -> bool {
        self.revoked_build_digests
            .iter()
            .chain(self.global_revoked_build_digests.iter())
            .any(|revoked| revoked.as_str() == digest_sha256)
    }

    pub(super) fn plugin_banned(&self, plugin_id: &str, plugin_digest: &str) -> bool {
        self.banned_plugin_ids
            .iter()
            .any(|banned| banned.as_str() == plugin_id)
            || self
                .banned_plugin_digests
                .iter()
                .any(|banned| banned.as_str() == plugin_digest)
    }
}

/// Runtime restore mode persisted for the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    Active,
    SafeMode,
    Protected,
}

impl RestoreMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::SafeMode => "safe_mode",
            Self::Protected => "protected",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "safe_mode" => Some(Self::SafeMode),
            "protected" => Some(Self::Protected),
            _ => None,
        }
    }
}

/// Durable boot-attempt phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootPhase {
    Idle,
    Started,
    Confirmed,
}

impl BootPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Started => "started",
            Self::Confirmed => "confirmed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "started" => Some(Self::Started),
            "confirmed" => Some(Self::Confirmed),
            _ => None,
        }
    }
}

/// Observable profile restore state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreState {
    pub profile_id: String,
    pub owner_user_id: String,
    pub schema_version: u32,
    pub index_metadata_version: u64,
    pub mode: RestoreMode,
    pub active_generation_id: String,
    pub verified_generation_id: String,
    pub builtin_safe_generation_id: String,
    pub generation_epoch: u64,
    pub admission_open: bool,
    pub boot_phase: BootPhase,
    pub boot_attempt_generation_id: String,
    pub boot_attempt_epoch: u64,
    pub boot_attempt_sequence: u64,
    pub consecutive_failures: u32,
    pub last_reason: Option<String>,
}

/// Full CAS request parameters; owner/profile come only from [`TrustedChannel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchRequest {
    pub expected_generation_id: String,
    pub expected_epoch: u64,
    pub target_generation_id: String,
}

/// Digest and size metadata of one published artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDigest {
    pub sha256: String,
    pub size_bytes: u64,
}

/// Result of preparing/registering an immutable generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedGeneration {
    pub generation_id: String,
    pub digest_sha256: String,
    pub envelope_sha256: String,
    pub artifacts: BTreeMap<ArtifactPart, ArtifactDigest>,
}

/// Verified, owned artifact bytes from one checked copy; no raw paths are exposed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGeneration {
    generation_id: String,
    generation_epoch: u64,
    build_digest_sha256: String,
    envelope_sha256: String,
    artifacts: BTreeMap<ArtifactPart, Vec<u8>>,
}

impl VerifiedGeneration {
    pub(super) fn new(
        generation_id: String,
        generation_epoch: u64,
        build_digest_sha256: String,
        envelope_sha256: String,
        artifacts: BTreeMap<ArtifactPart, Vec<u8>>,
    ) -> Self {
        Self {
            generation_id,
            generation_epoch,
            build_digest_sha256,
            envelope_sha256,
            artifacts,
        }
    }

    pub fn generation_id(&self) -> &str {
        &self.generation_id
    }

    pub fn generation_epoch(&self) -> u64 {
        self.generation_epoch
    }

    pub fn build_digest_sha256(&self) -> &str {
        &self.build_digest_sha256
    }

    pub fn envelope_sha256(&self) -> &str {
        &self.envelope_sha256
    }

    pub fn artifact(&self, part: ArtifactPart) -> Option<&[u8]> {
        self.artifacts.get(&part).map(Vec::as_slice)
    }

    pub fn artifact_sha256(&self, part: ArtifactPart) -> Option<String> {
        self.artifacts
            .get(&part)
            .map(|bytes| to_lower_hex(&sha256_bytes(bytes)))
    }

    pub fn artifact_count(&self) -> usize {
        self.artifacts.len()
    }
}

/// Startup decision with the verified bytes for the pending attempt, or no bytes in protected mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootDecision {
    pub mode: RestoreMode,
    pub generation_epoch: u64,
    pub attempt_epoch: u64,
    pub attempt_sequence: u64,
    pub admission_open: bool,
    pub generation: Option<VerifiedGeneration>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_digest(n: u64) -> String {
        format!("{n:064x}")
    }

    #[test]
    fn authority_retained_bytes_counts_vec_and_string_capacities() {
        let mut profile_id = String::with_capacity(48);
        profile_id.push_str("prof-cap");
        let mut generation_id = String::with_capacity(40);
        generation_id.push_str("gen-cap");
        let mut digest = String::with_capacity(96);
        digest.push_str(&hex_digest(1));
        let mut envelope = String::with_capacity(80);
        envelope.push_str(&hex_digest(2));

        let expected_pin_heap = profile_id.capacity()
            + generation_id.capacity()
            + digest.capacity()
            + envelope.capacity();
        let pin = TrustedBuildPin::new(profile_id, generation_id, digest, envelope, 1)
            .expect("valid pin");

        let mut pins = Vec::with_capacity(4);
        pins.push(pin);

        let mut revoked_item = String::with_capacity(128);
        revoked_item.push_str(&hex_digest(3));
        let revoked_item_cap = revoked_item.capacity();
        let mut revoked = Vec::with_capacity(8);
        revoked.push(revoked_item);

        let mut global_item = String::with_capacity(80);
        global_item.push_str(&hex_digest(4));
        let global_item_cap = global_item.capacity();
        let mut global_revoked = Vec::with_capacity(6);
        global_revoked.push(global_item);

        let mut banned_id = String::with_capacity(64);
        banned_id.push_str("plug.banned");
        let banned_id_cap = banned_id.capacity();
        let mut banned_plugin_ids = Vec::with_capacity(5);
        banned_plugin_ids.push(banned_id);

        let mut banned_digest = String::with_capacity(112);
        banned_digest.push_str(&hex_digest(5));
        let banned_digest_cap = banned_digest.capacity();
        let mut banned_plugin_digests = Vec::with_capacity(3);
        banned_plugin_digests.push(banned_digest);

        let expected = pins.capacity() * std::mem::size_of::<TrustedBuildPin>()
            + expected_pin_heap
            + (revoked.capacity()
                + global_revoked.capacity()
                + banned_plugin_ids.capacity()
                + banned_plugin_digests.capacity())
                * std::mem::size_of::<String>()
            + revoked_item_cap
            + global_item_cap
            + banned_id_cap
            + banned_digest_cap;

        let authority = TrustedRecoveryAuthority::new(
            1,
            pins,
            revoked,
            global_revoked,
            banned_plugin_ids,
            banned_plugin_digests,
        )
        .expect("valid authority");
        assert_eq!(authority.retained_bytes(), Some(expected));
    }

    #[test]
    fn retained_bytes_helpers_reject_overflow() {
        let string_size = std::mem::size_of::<String>();
        let max_strings = usize::MAX / string_size;
        assert_eq!(checked_strings_retained_bytes(max_strings + 1, &[]), None);
        assert_eq!(
            checked_strings_retained_bytes(max_strings, &[hex_digest(1)]),
            None
        );

        let pin_size = std::mem::size_of::<TrustedBuildPin>();
        let max_pins = usize::MAX / pin_size;
        let pin = TrustedBuildPin::new("prof", "gen-1", hex_digest(1), hex_digest(2), 1)
            .expect("valid pin");
        assert_eq!(checked_pins_retained_bytes(max_pins + 1, &[]), None);
        assert_eq!(checked_pins_retained_bytes(max_pins, &[pin]), None);
    }
}
