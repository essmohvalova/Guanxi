//! Offline envelope, artifact, compatibility, revocation, plugin-ban, and file verification.

use std::collections::BTreeMap;
use std::path::Path;

use guanxi_contract::{is_clean_identifier, is_lower_sha256_hex};

use super::super::{StorageError, StorageTx};
use super::schema::{self, BuildRow, LoadedBuild};
use super::store;
use super::types::{
    fail, safe_generation_id, ArtifactDigest, ArtifactPart, BuildEnvelope, BuildKind,
    BuildManifest, TrustedRecoveryAuthority, VerifiedGeneration, MAX_ARTIFACT_BYTES,
    MAX_ENVELOPE_BYTES, MAX_TOTAL_ARTIFACT_BYTES,
};
use crate::authorization::{sha256_bytes, to_lower_hex};

const MAX_PLUGINS: usize = 64;
const MAX_DEPENDENCIES: usize = 64;

#[derive(Debug, Clone)]
pub(super) struct VerifiedBuild {
    pub row: BuildRow,
    pub envelope_json: String,
    pub artifacts: BTreeMap<ArtifactPart, Vec<u8>>,
}

impl VerifiedBuild {
    pub(super) fn into_verified_generation(self, generation_epoch: u64) -> VerifiedGeneration {
        VerifiedGeneration::new(
            self.row.generation_id,
            generation_epoch,
            self.row.digest_sha256,
            self.row.envelope_sha256,
            self.artifacts,
        )
    }
}

fn canonical_json_value(value: &serde_json::Value) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(value).map_err(|_| fail("canonical_json"))
}

pub(super) fn canonical_envelope_bytes(envelope: &BuildEnvelope) -> Result<Vec<u8>, StorageError> {
    let value = serde_json::to_value(envelope).map_err(|_| fail("canonical_envelope"))?;
    canonical_json_value(&value)
}

/// Computes the lowercase SHA-256 digest of the canonical full build envelope.
pub fn canonical_envelope_sha256(envelope: &BuildEnvelope) -> Result<String, StorageError> {
    let bytes = canonical_envelope_bytes(envelope)?;
    Ok(to_lower_hex(&sha256_bytes(&bytes)))
}

/// Computes the exact canonical JSON bytes of one immutable manifest part.
pub fn canonical_artifact_bytes(
    part: ArtifactPart,
    manifest: &BuildManifest,
) -> Result<Vec<u8>, StorageError> {
    let value = match part {
        ArtifactPart::Theme => {
            serde_json::to_value(&manifest.theme).map_err(|_| fail("canonical_artifact"))?
        }
        ArtifactPart::Layout => {
            serde_json::to_value(&manifest.layout).map_err(|_| fail("canonical_artifact"))?
        }
        ArtifactPart::UiComponents => {
            serde_json::to_value(&manifest.ui_components).map_err(|_| fail("canonical_artifact"))?
        }
        ArtifactPart::Features => {
            serde_json::to_value(&manifest.features).map_err(|_| fail("canonical_artifact"))?
        }
        ArtifactPart::Plugins => {
            serde_json::to_value(&manifest.plugins).map_err(|_| fail("canonical_artifact"))?
        }
        ArtifactPart::DependencyVersions => serde_json::to_value(&manifest.dependency_versions)
            .map_err(|_| fail("canonical_artifact"))?,
        ArtifactPart::Settings => {
            serde_json::to_value(&manifest.settings).map_err(|_| fail("canonical_artifact"))?
        }
    };
    canonical_json_value(&value)
}

fn validate_identifier_list(values: &[String], code: &str) -> Result<(), StorageError> {
    if values.len() > 64 {
        return Err(fail(code));
    }
    for value in values {
        if !is_clean_identifier(value, 128) {
            return Err(fail(code));
        }
    }
    Ok(())
}

fn validate_manifest(manifest: &BuildManifest) -> Result<(), StorageError> {
    if !manifest.theme.is_object() || !manifest.layout.is_object() || !manifest.settings.is_object()
    {
        return Err(fail("invalid_manifest"));
    }
    validate_identifier_list(&manifest.ui_components, "invalid_manifest")?;
    validate_identifier_list(&manifest.features, "invalid_manifest")?;
    if manifest.plugins.len() > MAX_PLUGINS {
        return Err(fail("invalid_manifest"));
    }
    for (idx, plugin) in manifest.plugins.iter().enumerate() {
        if !is_clean_identifier(&plugin.plugin_id, 128)
            || !is_clean_identifier(&plugin.version, 64)
            || !is_lower_sha256_hex(&plugin.sha256)
        {
            return Err(fail("invalid_manifest"));
        }
        if manifest.plugins[..idx]
            .iter()
            .any(|earlier| earlier.plugin_id.as_str() == plugin.plugin_id.as_str())
        {
            return Err(fail("duplicate_plugin"));
        }
        for permission in &plugin.declared_permissions.permissions {
            if !is_clean_identifier(permission, 128) {
                return Err(fail("invalid_manifest"));
            }
        }
    }
    if manifest.dependency_versions.is_empty()
        || manifest.dependency_versions.len() > MAX_DEPENDENCIES
    {
        return Err(fail("invalid_manifest"));
    }
    for (name, dependency) in &manifest.dependency_versions {
        if !is_clean_identifier(name, 128)
            || !is_clean_identifier(&dependency.version, 64)
            || !is_lower_sha256_hex(&dependency.lock_sha256)
        {
            return Err(fail("invalid_manifest"));
        }
    }
    Ok(())
}

pub(super) fn validate_envelope_shape(
    envelope: &BuildEnvelope,
    schema_version: u32,
    authority: &TrustedRecoveryAuthority,
) -> Result<(), StorageError> {
    if !safe_generation_id(&envelope.generation_id) || envelope.built_at_ms <= 0 {
        return Err(fail("invalid_envelope"));
    }
    if envelope.contract_version.as_str() != guanxi_contract::CONTRACT_VERSION {
        return Err(fail("incompatible_contract"));
    }
    if envelope.db_schema_min == 0
        || envelope.db_schema_max < envelope.db_schema_min
        || schema_version < envelope.db_schema_min
        || schema_version > envelope.db_schema_max
    {
        return Err(fail("incompatible_schema"));
    }
    if envelope.build_metadata_version == 0
        || envelope.build_metadata_version > authority.index_metadata_version()
    {
        return Err(fail("metadata_version_mismatch"));
    }
    validate_manifest(&envelope.manifest)?;
    if envelope.build_kind == BuildKind::BuiltinSafe && !envelope.manifest.plugins.is_empty() {
        return Err(fail("builtin_safe_has_plugins"));
    }
    Ok(())
}

pub(super) fn verify_candidate(
    profile_id: &str,
    envelope: &BuildEnvelope,
    digest_sha256: &str,
    authority: &TrustedRecoveryAuthority,
    schema_version: u32,
) -> Result<String, StorageError> {
    if !is_clean_identifier(profile_id, 128) || !is_lower_sha256_hex(digest_sha256) {
        return Err(fail("invalid_candidate"));
    }
    validate_envelope_shape(envelope, schema_version, authority)?;
    let canonical = canonical_envelope_bytes(envelope)?;
    if canonical.len() > MAX_ENVELOPE_BYTES {
        return Err(fail("envelope_too_large"));
    }
    let envelope_sha256 = to_lower_hex(&sha256_bytes(&canonical));
    let pin = authority
        .pin(profile_id, &envelope.generation_id)
        .ok_or_else(|| fail("unpinned_build"))?;
    if pin.build_metadata_version() != envelope.build_metadata_version
        || envelope.build_metadata_version > authority.index_metadata_version()
    {
        return Err(fail("metadata_version_mismatch"));
    }
    if pin.digest_sha256() != digest_sha256 {
        return Err(fail("digest_mismatch"));
    }
    if pin.envelope_sha256() != envelope_sha256.as_str() {
        return Err(fail("envelope_digest_mismatch"));
    }
    if authority.build_revoked(digest_sha256) {
        return Err(fail("revoked_build"));
    }
    for plugin in &envelope.manifest.plugins {
        if authority.plugin_banned(&plugin.plugin_id, &plugin.sha256) {
            return Err(fail("banned_plugin"));
        }
    }
    Ok(envelope_sha256)
}

pub(super) fn validate_prepared_artifacts(
    envelope: &BuildEnvelope,
    artifacts: &BTreeMap<ArtifactPart, Vec<u8>>,
) -> Result<BTreeMap<ArtifactPart, ArtifactDigest>, StorageError> {
    if artifacts.len() != ArtifactPart::ALL.len() {
        return Err(fail("incomplete_artifacts"));
    }
    let mut total: u64 = 0;
    let mut out = BTreeMap::new();
    for part in ArtifactPart::ALL {
        let bytes = artifacts
            .get(&part)
            .ok_or_else(|| fail("incomplete_artifacts"))?;
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(fail("artifact_too_large"));
        }
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| fail("artifacts_too_large"))?;
        if total > MAX_TOTAL_ARTIFACT_BYTES as u64 {
            return Err(fail("artifacts_too_large"));
        }
        let canonical = canonical_artifact_bytes(part, &envelope.manifest)?;
        if bytes.as_slice() != canonical.as_slice() {
            return Err(fail("artifact_manifest_mismatch"));
        }
        out.insert(
            part,
            ArtifactDigest {
                sha256: to_lower_hex(&sha256_bytes(bytes)),
                size_bytes: bytes.len() as u64,
            },
        );
    }
    Ok(out)
}

fn validate_loaded_metadata(
    profile_id: &str,
    row: &BuildRow,
    envelope: &BuildEnvelope,
) -> Result<(), StorageError> {
    if row.profile_id.as_str() != profile_id
        || row.generation_id.as_str() != envelope.generation_id.as_str()
        || row.build_kind != envelope.build_kind
        || row.built_at_ms != envelope.built_at_ms
        || row.contract_version.as_str() != envelope.contract_version.as_str()
        || row.db_schema_min != envelope.db_schema_min
        || row.db_schema_max != envelope.db_schema_max
        || row.build_metadata_version != envelope.build_metadata_version
    {
        return Err(fail("stored_metadata_mismatch"));
    }
    Ok(())
}

pub(super) fn verify_stored_build(
    tx: &StorageTx<'_>,
    profile_id: &str,
    generation_id: &str,
    schema_version: u32,
    root: &Path,
    authority: &TrustedRecoveryAuthority,
) -> Result<VerifiedBuild, StorageError> {
    let loaded: LoadedBuild = schema::load_build(tx, profile_id, generation_id)?;
    let row = loaded.row;
    if row.envelope_json.len() > MAX_ENVELOPE_BYTES {
        return Err(fail("envelope_too_large"));
    }
    let envelope: BuildEnvelope =
        serde_json::from_str(&row.envelope_json).map_err(|_| fail("invalid_stored_envelope"))?;
    let canonical = canonical_envelope_bytes(&envelope)?;
    if canonical.as_slice() != row.envelope_json.as_bytes() {
        return Err(fail("stored_envelope_not_canonical"));
    }
    validate_loaded_metadata(profile_id, &row, &envelope)?;
    let envelope_sha256 = verify_candidate(
        profile_id,
        &envelope,
        &row.digest_sha256,
        authority,
        schema_version,
    )?;
    if row.envelope_sha256 != envelope_sha256 {
        return Err(fail("envelope_digest_mismatch"));
    }
    if loaded.artifacts.len() != ArtifactPart::ALL.len() {
        return Err(fail("incomplete_artifacts"));
    }
    let mut total: u64 = 0;
    let mut verified_artifacts = BTreeMap::new();
    for part in ArtifactPart::ALL {
        let artifact = loaded
            .artifacts
            .get(&part)
            .ok_or_else(|| fail("incomplete_artifacts"))?;
        let expected_bytes = canonical_artifact_bytes(part, &envelope.manifest)?;
        if expected_bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(fail("artifact_too_large"));
        }
        total = total
            .checked_add(expected_bytes.len() as u64)
            .ok_or_else(|| fail("artifacts_too_large"))?;
        if total > MAX_TOTAL_ARTIFACT_BYTES as u64 {
            return Err(fail("artifacts_too_large"));
        }
        let expected_sha = to_lower_hex(&sha256_bytes(&expected_bytes));
        if artifact.sha256 != expected_sha || artifact.size_bytes != expected_bytes.len() as u64 {
            return Err(fail("artifact_metadata_mismatch"));
        }
        let bytes = store::read_artifact(root, profile_id, &artifact.sha256, artifact.size_bytes)?;
        if bytes != expected_bytes {
            return Err(fail("artifact_content_mismatch"));
        }
        verified_artifacts.insert(part, bytes);
    }
    let envelope_json = row.envelope_json.clone();
    Ok(VerifiedBuild {
        row,
        envelope_json,
        artifacts: verified_artifacts,
    })
}
