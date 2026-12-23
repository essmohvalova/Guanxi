use std::collections::BTreeMap;
use std::fs;

use guanxid::authorization::{sha256_bytes, to_lower_hex};
use guanxid::storage::restore::{ArtifactPart, BootPhase, RestoreMode, TrustedChannel};

use super::common::{
    assert_artifacts, assert_independent_state, base_authority, boot_and_confirm, expect_code,
    expect_profile_mismatch, object_path, run_boot_begin, run_check_epoch, run_confirm, run_init,
    run_load_confirmed, run_prepare, run_state, run_switch, seed_independent_state, switch_request,
    unique_profile, AuthoritySpec, RestoreFixture, A_ID, B_ID, OWNER, SAFE_ID, SCHEMA_VERSION,
};

fn expected_digest_map(
    build: &guanxid::storage::restore::PreparedBuild,
) -> BTreeMap<ArtifactPart, (String, u64)> {
    build
        .artifacts
        .iter()
        .map(|(part, bytes)| {
            (
                *part,
                (
                    to_lower_hex(&sha256_bytes(bytes)),
                    u64::try_from(bytes.len()).expect("artifact size"),
                ),
            )
        })
        .collect()
}

#[test]
fn prepare_switch_a_b_a_verifies_all_seven_artifacts_and_monotonic_epochs() {
    let fixture = RestoreFixture::new("abba");
    let mut store = fixture.open_create();
    let initial = run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init profile restore tables");
    assert_eq!(initial.profile_id.as_str(), fixture.profile.as_str());
    assert_eq!(initial.owner_user_id, fixture.owner);
    assert_eq!(initial.schema_version, SCHEMA_VERSION);
    assert_eq!(initial.mode, RestoreMode::SafeMode);
    assert_eq!(initial.active_generation_id, SAFE_ID);
    assert_eq!(initial.verified_generation_id, SAFE_ID);
    assert_eq!(initial.builtin_safe_generation_id, SAFE_ID);
    assert_eq!(initial.generation_epoch, 1);
    assert!(!initial.admission_open);

    expect_code(
        run_init(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.safe,
            &fixture.authority,
        ),
        "already_initialized",
    );

    seed_independent_state(&mut store);

    let prepared_a = run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    assert_eq!(prepared_a.generation_id, A_ID);
    assert_eq!(prepared_a.digest_sha256, fixture.a.digest_sha256);
    assert_eq!(prepared_a.artifacts.len(), ArtifactPart::ALL.len());
    for (part, digest) in expected_digest_map(&fixture.a) {
        let got = prepared_a.artifacts.get(&part).expect("prepared part");
        assert_eq!(got.sha256, digest.0);
        assert_eq!(got.size_bytes, digest.1);
        assert!(object_path(&fixture.root, fixture.profile.as_str(), &fixture.a, part).exists());
    }
    let prepared_b = run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.b,
        &fixture.authority,
    )
    .expect("prepare B");
    assert_eq!(prepared_b.generation_id, B_ID);
    assert_eq!(prepared_b.artifacts.len(), ArtifactPart::ALL.len());

    let after_prepare = run_state(&mut store, &fixture.channel).expect("state after prepare");
    assert_eq!(after_prepare.active_generation_id, SAFE_ID);
    assert_eq!(after_prepare.verified_generation_id, SAFE_ID);
    assert_eq!(after_prepare.generation_epoch, 1);

    let switched_a = run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch to A");
    assert_eq!(switched_a.active_generation_id, A_ID);
    assert_eq!(switched_a.verified_generation_id, SAFE_ID);
    assert_eq!(switched_a.generation_epoch, 2);
    assert!(!switched_a.admission_open);
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, A_ID, 2),
        "admission_closed",
    );

    let (decision_a, confirmed_a) = boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    assert_eq!(decision_a.mode, RestoreMode::Active);
    assert!(!decision_a.admission_open);
    let boot_generation_a = decision_a
        .generation
        .as_ref()
        .expect("boot decision returns verified A bytes");
    assert_artifacts(boot_generation_a, &fixture.a, 2);
    assert_eq!(confirmed_a.verified_generation_id, A_ID);
    assert_eq!(confirmed_a.generation_epoch, 2);
    assert!(confirmed_a.admission_open);
    run_check_epoch(&mut store, &fixture.channel, A_ID, 2).expect("current A epoch admitted");
    let loaded_a = run_load_confirmed(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("load confirmed A");
    assert_artifacts(&loaded_a, &fixture.a, 2);
    let orphan_temp = fixture
        .root
        .join("restore-objects")
        .join(fixture.profile.as_str())
        .join(".restore-tmp-orphan");
    fs::write(&orphan_temp, b"orphan-temp").expect("create orphan temp object");
    fs::remove_file(&orphan_temp).expect("remove orphan temp object");
    run_check_epoch(&mut store, &fixture.channel, A_ID, 2)
        .expect("orphan temp cleanup must not affect active generation");

    let switched_b = run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(A_ID, 2, B_ID),
        &fixture.authority,
    )
    .expect("switch to B");
    assert_eq!(switched_b.active_generation_id, B_ID);
    assert_eq!(switched_b.verified_generation_id, A_ID);
    assert_eq!(switched_b.generation_epoch, 3);
    assert!(!switched_b.admission_open);
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, A_ID, 2),
        "admission_closed",
    );

    let (decision_b, confirmed_b) = boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    let boot_generation_b = decision_b
        .generation
        .as_ref()
        .expect("boot decision returns verified B bytes");
    assert_artifacts(boot_generation_b, &fixture.b, 3);
    assert_eq!(confirmed_b.verified_generation_id, B_ID);
    let loaded_b = run_load_confirmed(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("load confirmed B");
    assert_artifacts(&loaded_b, &fixture.b, 3);
    for part in ArtifactPart::ALL {
        assert_ne!(
            loaded_a.artifact(part),
            loaded_b.artifact(part),
            "A and B must differ in {part}"
        );
    }
    assert!(!loaded_a
        .artifact(ArtifactPart::Theme)
        .expect("A theme")
        .is_empty());
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, A_ID, 2),
        "fencing_conflict",
    );
    run_check_epoch(&mut store, &fixture.channel, B_ID, 3).expect("current B epoch admitted");

    let switched_back = run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(B_ID, 3, A_ID),
        &fixture.authority,
    )
    .expect("return to A");
    assert_eq!(switched_back.active_generation_id, A_ID);
    assert_eq!(switched_back.verified_generation_id, B_ID);
    assert_eq!(switched_back.generation_epoch, 4);
    assert!(!switched_back.admission_open);
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, A_ID, 2),
        "admission_closed",
    );

    let (decision_back, confirmed_back) = boot_and_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    );
    let boot_generation_back = decision_back
        .generation
        .as_ref()
        .expect("boot decision returns verified A bytes again");
    assert_artifacts(boot_generation_back, &fixture.a, 4);
    assert_eq!(confirmed_back.verified_generation_id, A_ID);
    assert_eq!(confirmed_back.generation_epoch, 4);
    let loaded_back = run_load_confirmed(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("load returned A");
    assert_artifacts(&loaded_back, &fixture.a, 4);
    run_check_epoch(&mut store, &fixture.channel, A_ID, 4)
        .expect("new A epoch admitted after A -> B -> A");
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, A_ID, 2),
        "fencing_conflict",
    );
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, B_ID, 3),
        "fencing_conflict",
    );

    assert_independent_state(&mut store);
    store.close().expect("close profile db");
}

#[test]
fn cas_two_switches_single_winner_and_other_profile_remains_unchanged() {
    let alpha = RestoreFixture::new("cas-alpha");
    let beta = RestoreFixture::new("cas-beta");
    let mut alpha_store = alpha.open_create();
    let mut beta_store = beta.open_create();

    let beta_channel =
        TrustedChannel::new(beta.profile.clone(), OWNER).expect("beta trusted channel");
    let beta_authority = base_authority(beta.profile.as_str(), &[&beta.safe, &beta.a, &beta.b]);
    let foreign_beta_channel =
        TrustedChannel::new(unique_profile("prof-beta"), OWNER).expect("foreign beta channel");

    run_init(
        &mut alpha_store,
        &alpha.channel,
        &alpha.root,
        &alpha.safe,
        &alpha.authority,
    )
    .expect("init alpha");
    run_prepare(
        &mut alpha_store,
        &alpha.channel,
        &alpha.root,
        &alpha.a,
        &alpha.authority,
    )
    .expect("prepare alpha A");
    run_prepare(
        &mut alpha_store,
        &alpha.channel,
        &alpha.root,
        &alpha.b,
        &alpha.authority,
    )
    .expect("prepare alpha B");

    run_init(
        &mut beta_store,
        &beta_channel,
        &beta.root,
        &beta.safe,
        &beta_authority,
    )
    .expect("init beta");
    run_prepare(
        &mut beta_store,
        &beta_channel,
        &beta.root,
        &beta.safe,
        &beta_authority,
    )
    .expect("idempotent prepare beta safe");
    let beta_before = run_state(&mut beta_store, &beta_channel).expect("beta state");

    let winner = run_switch(
        &mut alpha_store,
        &alpha.channel,
        &alpha.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &alpha.authority,
    )
    .expect("first CAS switch wins");
    assert_eq!(winner.active_generation_id, A_ID);
    assert_eq!(winner.generation_epoch, 2);
    expect_code(
        run_switch(
            &mut alpha_store,
            &alpha.channel,
            &alpha.root,
            &switch_request(SAFE_ID, 1, B_ID),
            &alpha.authority,
        ),
        "fencing_conflict",
    );
    expect_code(
        run_switch(
            &mut alpha_store,
            &alpha.channel,
            &alpha.root,
            &switch_request(A_ID, 1, B_ID),
            &alpha.authority,
        ),
        "fencing_conflict",
    );
    let alpha_after = run_state(&mut alpha_store, &alpha.channel).expect("alpha state");
    assert_eq!(alpha_after.active_generation_id, A_ID);
    assert_eq!(alpha_after.generation_epoch, 2);

    let beta_after = run_state(&mut beta_store, &beta_channel).expect("beta state2");
    assert_eq!(beta_before, beta_after);
    assert_eq!(beta_after.active_generation_id, SAFE_ID);
    assert_eq!(beta_after.generation_epoch, 1);

    expect_profile_mismatch(run_state(&mut alpha_store, &foreign_beta_channel));

    alpha_store.close().expect("close alpha");
    beta_store.close().expect("close beta");
}

#[test]
fn confirm_rejects_wrong_generation_or_epoch_and_closed_admission() {
    let fixture = RestoreFixture::new("confirm");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &fixture.authority,
    )
    .expect("switch A");
    expect_code(
        run_confirm(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.authority,
            A_ID,
            2,
            0,
        ),
        "boot_not_started",
    );
    let decision = run_boot_begin(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
    )
    .expect("boot begin A");
    assert_eq!(decision.mode, RestoreMode::Active);
    assert!(!decision.admission_open);
    let verified = decision.generation.as_ref().expect("verified A");
    assert_eq!(verified.generation_id(), A_ID);
    assert_eq!(verified.artifact_count(), 7);
    expect_code(
        run_confirm(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.authority,
            B_ID,
            decision.attempt_epoch,
            decision.attempt_sequence,
        ),
        "boot_attempt_mismatch",
    );
    expect_code(
        run_confirm(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.authority,
            A_ID,
            decision.attempt_epoch + 1,
            decision.attempt_sequence,
        ),
        "boot_attempt_mismatch",
    );
    expect_code(
        run_check_epoch(&mut store, &fixture.channel, A_ID, decision.attempt_epoch),
        "admission_closed",
    );
    let confirmed = run_confirm(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.authority,
        A_ID,
        decision.attempt_epoch,
        decision.attempt_sequence,
    )
    .expect("confirm A");
    assert!(confirmed.admission_open);
    assert_eq!(confirmed.boot_phase, BootPhase::Confirmed);
    run_check_epoch(&mut store, &fixture.channel, A_ID, 2).expect("A admitted after confirm");
    store.close().expect("close");
}

#[test]
fn idempotent_prepare_persists_newer_index_watermark_across_reopen() {
    let fixture = RestoreFixture::new("watermark-prepare");
    let old_authority = fixture.authority_with(AuthoritySpec {
        index_version: 14,
        ..AuthoritySpec::default()
    });
    let new_authority = fixture.authority_with(AuthoritySpec {
        index_version: 15,
        revoked: vec![fixture.b.digest_sha256.clone()],
        ..AuthoritySpec::default()
    });
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &old_authority,
    )
    .expect("init with index 14");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &old_authority,
    )
    .expect("prepare A with index 14");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.b,
        &old_authority,
    )
    .expect("prepare B with index 14");
    let before = run_state(&mut store, &fixture.channel).expect("state before newer index");
    assert_eq!(before.index_metadata_version, 14);

    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &new_authority,
    )
    .expect("idempotent prepare A with newer index");
    let after = run_state(&mut store, &fixture.channel).expect("state after newer index");
    assert_eq!(after.index_metadata_version, 15);
    assert_eq!(after.active_generation_id, SAFE_ID);
    assert_eq!(after.generation_epoch, 1);
    store.close().expect("close before reopen");

    let mut reopened = fixture.open_existing();
    let after_reopen = run_state(&mut reopened, &fixture.channel).expect("state after reopen");
    assert_eq!(after_reopen.index_metadata_version, 15);
    expect_code(
        run_switch(
            &mut reopened,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, B_ID),
            &old_authority,
        ),
        "metadata_rollback",
    );
    expect_code(
        run_switch(
            &mut reopened,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, B_ID),
            &new_authority,
        ),
        "revoked_build",
    );
    let unchanged = run_state(&mut reopened, &fixture.channel).expect("state unchanged");
    assert_eq!(unchanged.active_generation_id, SAFE_ID);
    assert_eq!(unchanged.generation_epoch, 1);
    assert_eq!(unchanged.index_metadata_version, 15);
    reopened.close().expect("close reopened");
}

#[test]
fn load_confirmed_persists_newer_index_watermark_across_reopen() {
    let fixture = RestoreFixture::new("watermark-load");
    let old_authority = fixture.authority_with(AuthoritySpec {
        index_version: 14,
        ..AuthoritySpec::default()
    });
    let new_authority = fixture.authority_with(AuthoritySpec {
        index_version: 15,
        ..AuthoritySpec::default()
    });
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &old_authority,
    )
    .expect("init with index 14");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &old_authority,
    )
    .expect("prepare A with index 14");
    run_switch(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &switch_request(SAFE_ID, 1, A_ID),
        &old_authority,
    )
    .expect("switch A with index 14");
    let (_, confirmed) =
        boot_and_confirm(&mut store, &fixture.channel, &fixture.root, &old_authority);
    assert_eq!(confirmed.index_metadata_version, 14);
    let loaded = run_load_confirmed(&mut store, &fixture.channel, &fixture.root, &new_authority)
        .expect("load confirmed with newer index");
    assert_artifacts(&loaded, &fixture.a, 2);
    let after = run_state(&mut store, &fixture.channel).expect("state after newer index");
    assert_eq!(after.index_metadata_version, 15);
    store.close().expect("close before reopen");

    let mut reopened = fixture.open_existing();
    let after_reopen = run_state(&mut reopened, &fixture.channel).expect("state after reopen");
    assert_eq!(after_reopen.index_metadata_version, 15);
    expect_code(
        run_load_confirmed(
            &mut reopened,
            &fixture.channel,
            &fixture.root,
            &old_authority,
        ),
        "metadata_rollback",
    );
    expect_code(
        run_switch(
            &mut reopened,
            &fixture.channel,
            &fixture.root,
            &switch_request(A_ID, 2, B_ID),
            &old_authority,
        ),
        "metadata_rollback",
    );
    let unchanged = run_state(&mut reopened, &fixture.channel).expect("state unchanged");
    assert_eq!(unchanged, after_reopen);
    reopened.close().expect("close reopened");
}
