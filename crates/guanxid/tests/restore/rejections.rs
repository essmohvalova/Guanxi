use guanxid::storage::restore::{ArtifactPart, RestoreMode, TrustedChannel};
use guanxid::storage::{ProfileStorage, SqlValue};

use super::common::{
    assert_independent_state, authority_with, corrupt_object, expect_code, expect_profile_mismatch,
    incompatible_build, object_path, remove_object, revoked_build, run_init, run_prepare,
    run_state, run_switch, seed_independent_state, switch_request, unique_profile, AuthoritySpec,
    RestoreFixture, INCOMPATIBLE_ID, OWNER, REVOKED_ID, SAFE_ID,
};

fn generation_count(store: &mut ProfileStorage, generation_id: &str) -> i64 {
    store
        .with_transaction(|tx| {
            let row = tx.query_row(
                "SELECT count(*) FROM restore_build WHERE generation_id = ?1;",
                &[SqlValue::Text(generation_id.to_owned())],
            )?;
            row.get_i64(0)
        })
        .expect("count builds")
}

fn assert_unchanged_safe(store: &mut ProfileStorage, fixture: &RestoreFixture) {
    let state = run_state(store, &fixture.channel).expect("state read");
    assert_eq!(state.active_generation_id, SAFE_ID);
    assert_eq!(state.verified_generation_id, SAFE_ID);
    assert_eq!(state.generation_epoch, 1);
    assert_eq!(state.mode, RestoreMode::SafeMode);
    assert!(!state.admission_open);
}

#[test]
fn rejects_foreign_owner_profile_and_metadata_rollback_without_mutation() {
    let fixture = RestoreFixture::new("foreign");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    seed_independent_state(&mut store);

    let foreign_owner = TrustedChannel::new(fixture.profile.clone(), "owner-synthetic-other")
        .expect("foreign owner channel");
    expect_code(run_state(&mut store, &foreign_owner), "forbidden_owner");
    expect_code(
        run_prepare(
            &mut store,
            &foreign_owner,
            &fixture.root,
            &fixture.a,
            &fixture.authority,
        ),
        "forbidden_owner",
    );
    expect_code(
        run_switch(
            &mut store,
            &foreign_owner,
            &fixture.root,
            &switch_request(SAFE_ID, 1, "gen-any"),
            &fixture.authority,
        ),
        "forbidden_owner",
    );
    assert_eq!(
        generation_count(&mut store, &fixture.a.envelope.generation_id),
        0
    );
    assert_unchanged_safe(&mut store, &fixture);

    let foreign_profile =
        TrustedChannel::new(unique_profile("prof-beta"), OWNER).expect("foreign profile channel");
    expect_profile_mismatch(run_state(&mut store, &foreign_profile));
    expect_profile_mismatch(run_prepare(
        &mut store,
        &foreign_profile,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    ));
    expect_profile_mismatch(run_switch(
        &mut store,
        &foreign_profile,
        &fixture.root,
        &switch_request(SAFE_ID, 1, "gen-any"),
        &fixture.authority,
    ));
    assert_unchanged_safe(&mut store, &fixture);

    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    let rollback_authority = fixture.authority_with(AuthoritySpec {
        index_version: 14,
        ..AuthoritySpec::default()
    });
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.a.envelope.generation_id),
            &rollback_authority,
        ),
        "metadata_rollback",
    );
    assert_unchanged_safe(&mut store, &fixture);
    assert_independent_state(&mut store);
    store.close().expect("close");
}

#[test]
fn rejects_incompatible_revoked_banned_oversized_and_unpinned_builds() {
    let fixture = RestoreFixture::new("reject-builds");
    let mut store = fixture.open_create();
    run_init(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.safe,
        &fixture.authority,
    )
    .expect("init");
    seed_independent_state(&mut store);

    let incompatible = incompatible_build();
    let authority_incompatible = authority_with(
        fixture.profile.as_str(),
        &[&fixture.safe, &fixture.a, &fixture.b, &incompatible],
        AuthoritySpec::default(),
    );
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &incompatible,
            &authority_incompatible,
        ),
        "incompatible_schema",
    );
    assert_eq!(generation_count(&mut store, INCOMPATIBLE_ID), 0);
    assert_unchanged_safe(&mut store, &fixture);

    let revoked = revoked_build();
    let authority_revoked = authority_with(
        fixture.profile.as_str(),
        &[&fixture.safe, &fixture.a, &fixture.b, &revoked],
        AuthoritySpec {
            revoked: vec![revoked.digest_sha256.clone()],
            ..AuthoritySpec::default()
        },
    );
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &revoked,
            &authority_revoked,
        ),
        "revoked_build",
    );
    assert_eq!(generation_count(&mut store, REVOKED_ID), 0);

    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.a,
        &fixture.authority,
    )
    .expect("prepare A");
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.b,
        &fixture.authority,
    )
    .expect("prepare B");

    let authority_revoke_a = fixture.authority_with(AuthoritySpec {
        revoked: vec![fixture.a.digest_sha256.clone()],
        ..AuthoritySpec::default()
    });
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.a.envelope.generation_id),
            &authority_revoke_a,
        ),
        "revoked_build",
    );

    let authority_banned_id = fixture.authority_with(AuthoritySpec {
        banned_plugin_ids: vec!["plug.canvas".to_owned()],
        ..AuthoritySpec::default()
    });
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.b.envelope.generation_id),
            &authority_banned_id,
        ),
        "banned_plugin",
    );
    let authority_banned_digest = fixture.authority_with(AuthoritySpec {
        banned_plugin_digests: vec![format!("22{}", "0".repeat(62))],
        ..AuthoritySpec::default()
    });
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.b.envelope.generation_id),
            &authority_banned_digest,
        ),
        "banned_plugin",
    );
    assert_unchanged_safe(&mut store, &fixture);

    let mut tampered = fixture.a.clone();
    tampered.envelope.manifest.settings =
        serde_json::json!({"density": "tampered", "language": "ru"});
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &tampered,
            &fixture.authority,
        ),
        "envelope_digest_mismatch",
    );

    let authority_safe_only = authority_with(
        fixture.profile.as_str(),
        &[&fixture.safe],
        AuthoritySpec::default(),
    );
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.a,
            &authority_safe_only,
        ),
        "unpinned_build",
    );

    let mut oversized = fixture.a.clone();
    oversized.envelope.generation_id = "gen-oversize".to_owned();
    oversized.digest_sha256 = "9".repeat(64);
    oversized.envelope.manifest.theme = serde_json::json!({
        "blob": "x".repeat(300 * 1024)
    });
    let authority_oversized = authority_with(
        fixture.profile.as_str(),
        &[&fixture.safe, &fixture.a, &fixture.b, &oversized],
        AuthoritySpec::default(),
    );
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &oversized,
            &authority_oversized,
        ),
        "envelope_too_large",
    );

    let mut bad_safe = fixture.safe.clone();
    bad_safe.envelope.manifest.plugins = fixture.a.envelope.manifest.plugins.clone();
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &bad_safe,
            &fixture.authority,
        ),
        "builtin_safe_has_plugins",
    );

    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, "gen-does-not-exist"),
            &fixture.authority,
        ),
        "build_not_found",
    );
    assert_unchanged_safe(&mut store, &fixture);
    assert_independent_state(&mut store);
    store.close().expect("close");
}

#[test]
fn rejects_corrupted_and_missing_artifacts_without_changing_active_state() {
    let fixture = RestoreFixture::new("corrupt");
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
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.b,
        &fixture.authority,
    )
    .expect("prepare B");

    corrupt_object(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.a,
        ArtifactPart::Theme,
    );
    let corrupt_path = object_path(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.a,
        ArtifactPart::Theme,
    );
    let corrupted_bytes = std::fs::read(&corrupt_path).expect("read corrupt object");
    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &fixture.a,
            &fixture.authority,
        ),
        "artifact_corrupt",
    );
    assert_eq!(
        std::fs::read(&corrupt_path).expect("corrupt object unchanged"),
        corrupted_bytes
    );
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.a.envelope.generation_id),
            &fixture.authority,
        ),
        "artifact_corrupt",
    );
    assert_unchanged_safe(&mut store, &fixture);

    remove_object(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.b,
        ArtifactPart::Features,
    );
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.b.envelope.generation_id),
            &fixture.authority,
        ),
        "artifact_missing",
    );
    assert_unchanged_safe(&mut store, &fixture);
    let safe_object = object_path(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.safe,
        ArtifactPart::Theme,
    );
    assert!(
        std::fs::symlink_metadata(safe_object)
            .expect("safe object exists")
            .len()
            > 0
    );
    store.close().expect("close");
}

#[test]
fn rejects_symlink_object_swap_without_following_foreign_file() {
    let fixture = RestoreFixture::new("symlink");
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

    #[cfg(unix)]
    {
        let target = object_path(
            &fixture.root,
            fixture.profile.as_str(),
            &fixture.a,
            ArtifactPart::Theme,
        );
        let foreign = object_path(
            &fixture.root,
            fixture.profile.as_str(),
            &fixture.safe,
            ArtifactPart::Theme,
        );
        std::fs::remove_file(&target).expect("remove A theme object");
        std::os::unix::fs::symlink(&foreign, &target).expect("create symlink swap");
        expect_code(
            run_switch(
                &mut store,
                &fixture.channel,
                &fixture.root,
                &switch_request(SAFE_ID, 1, &fixture.a.envelope.generation_id),
                &fixture.authority,
            ),
            "artifact_not_regular_file",
        );
        assert_unchanged_safe(&mut store, &fixture);
    }
    #[cfg(not(unix))]
    {
        let _ = &fixture;
    }
    store.close().expect("close");
}

#[test]
fn rejects_epoch_overflow_without_advancing_pointer_or_wrapping() {
    let fixture = RestoreFixture::new("epoch-overflow");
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
    store
        .with_transaction(|tx| {
            tx.execute(
                "UPDATE restore_meta SET generation_epoch = ?1 WHERE singleton_id = 1;",
                &[SqlValue::Integer(i64::MAX)],
            )?;
            Ok(())
        })
        .expect("set max epoch");
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, i64::MAX as u64, &fixture.a.envelope.generation_id),
            &fixture.authority,
        ),
        "epoch_overflow",
    );
    let state = run_state(&mut store, &fixture.channel).expect("state after overflow");
    assert_eq!(state.active_generation_id, SAFE_ID);
    assert_eq!(state.verified_generation_id, SAFE_ID);
    assert_eq!(state.generation_epoch, i64::MAX as u64);
    assert!(!state.admission_open);
    store.close().expect("close");
}

#[cfg(unix)]
#[test]
fn prepared_artifacts_have_single_link_and_no_leftover_temps() {
    use std::os::unix::fs::MetadataExt;

    let fixture = RestoreFixture::new("single-link-artifacts");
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
    run_prepare(
        &mut store,
        &fixture.channel,
        &fixture.root,
        &fixture.b,
        &fixture.authority,
    )
    .expect("prepare B");

    let profile_dir = fixture
        .root
        .join("restore-objects")
        .join(fixture.profile.as_str());
    for entry in std::fs::read_dir(&profile_dir).expect("read profile dir") {
        let name = entry
            .expect("dir entry")
            .file_name()
            .into_string()
            .expect("utf8 filename");
        assert!(
            !name.starts_with(".restore-tmp-"),
            "leftover temp file found: {name}"
        );
    }
    for build in [&fixture.safe, &fixture.a, &fixture.b] {
        for part in ArtifactPart::ALL {
            let path = object_path(&fixture.root, fixture.profile.as_str(), build, part);
            let meta = std::fs::symlink_metadata(&path).expect("stat artifact");
            assert_eq!(meta.nlink(), 1, "artifact {part} must have nlink=1");
        }
    }
    store.close().expect("close");
}

#[cfg(unix)]
#[test]
fn rejects_temp_named_hardlink_on_committed_a_when_preparing_shared_b() {
    use std::os::unix::fs::MetadataExt;

    let fixture = RestoreFixture::new("astra-shared-nlink");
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
    .expect("commit A");
    assert_eq!(
        generation_count(&mut store, &fixture.a.envelope.generation_id),
        1
    );

    // Add a second hardlink matching the historical temp naming format to A's committed theme.
    let theme_path = object_path(
        &fixture.root,
        fixture.profile.as_str(),
        &fixture.a,
        ArtifactPart::Theme,
    );
    let expected_theme = fixture
        .a
        .artifacts
        .get(&ArtifactPart::Theme)
        .expect("A theme bytes")
        .clone();
    let orig_ino = std::fs::symlink_metadata(&theme_path).expect("stat").ino();
    let profile_dir = theme_path.parent().expect("profile dir");
    let temp_named_link = profile_dir.join(".restore-tmp-42424-1700000000000-0");
    std::fs::hard_link(&theme_path, &temp_named_link).expect("add temp-named hardlink");
    assert_eq!(
        std::fs::symlink_metadata(&theme_path)
            .expect("stat")
            .nlink(),
        2
    );

    // Prepare a new trusted build B sharing A's exact theme content (build_exists == false).
    let mut shared_b = fixture.b.clone();
    shared_b.envelope.manifest.theme = fixture.a.envelope.manifest.theme.clone();
    shared_b
        .artifacts
        .insert(ArtifactPart::Theme, expected_theme.clone());
    let authority_shared_b = authority_with(
        fixture.profile.as_str(),
        &[&fixture.safe, &fixture.a, &shared_b],
        AuthoritySpec::default(),
    );

    expect_code(
        run_prepare(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &shared_b,
            &authority_shared_b,
        ),
        "artifact_unsafe",
    );
    assert_eq!(
        generation_count(&mut store, &shared_b.envelope.generation_id),
        0
    );
    let after_meta = std::fs::symlink_metadata(&theme_path).expect("stat after reject");
    assert_eq!(after_meta.nlink(), 2);
    assert_eq!(after_meta.ino(), orig_ino);
    assert!(
        temp_named_link.exists(),
        "B prepare must not delete existing link on committed A"
    );
    assert_eq!(
        std::fs::read(&theme_path).expect("theme bytes preserved"),
        expected_theme
    );

    // Switching to A also fails closed without touching either link.
    expect_code(
        run_switch(
            &mut store,
            &fixture.channel,
            &fixture.root,
            &switch_request(SAFE_ID, 1, &fixture.a.envelope.generation_id),
            &authority_shared_b,
        ),
        "artifact_unsafe",
    );
    assert_eq!(
        std::fs::symlink_metadata(&theme_path)
            .expect("stat after switch reject")
            .nlink(),
        2
    );
    assert!(temp_named_link.exists());
    assert_unchanged_safe(&mut store, &fixture);
    store.close().expect("close");
}
