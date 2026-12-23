#[path = "restore/atomic_rollback.rs"]
mod atomic_rollback;
#[path = "restore/common.rs"]
mod common;
#[path = "restore/crashes.rs"]
mod crashes;
#[path = "restore/faults.rs"]
mod faults;
#[path = "restore/lifecycle.rs"]
mod lifecycle;
#[path = "restore/measure.rs"]
mod measure;
#[path = "restore/queue_measure.rs"]
mod queue_measure;
#[path = "restore/rejections.rs"]
mod rejections;

/// Entry point used strictly when spawned by parent tests with `GUANXI_RESTORE_TEST_HELPER`.
#[test]
fn subprocess_helper_entry() {
    let Ok(mode) = std::env::var(common::HELPER_ENV) else {
        return;
    };
    common::run_helper(&mode);
}
