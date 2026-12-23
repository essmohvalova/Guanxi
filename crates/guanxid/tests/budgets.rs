//! Integration test target for local budget accounting (`#105` stage 1).

#[path = "budgets/accounting_tests.rs"]
mod accounting_tests;
#[path = "budgets/admitted_tests.rs"]
mod admitted_tests;
#[path = "budgets/coverage_tests.rs"]
mod coverage_tests;
#[path = "budgets/crash_tests.rs"]
mod crash_tests;
#[path = "budgets/state_tests.rs"]
mod state_tests;
#[path = "budgets/support.rs"]
mod support;

/// Entrypoint used strictly when spawned by crash tests with `GUANXI_BUDGET_CRASH_HELPER`.
#[test]
fn crash_helper_entry() {
    support::run_crash_helper_if_requested();
}
