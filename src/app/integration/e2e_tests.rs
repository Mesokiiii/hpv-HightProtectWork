//! End-to-end integration tests verifying all 20 modules wired together.

use crate::app::cli::args::CliCommand;
use crate::app::cli::bench::run_crypto_benchmarks;
use crate::app::cli::commands::execute;
use crate::app::integration::wiring::run_full_self_test;

#[test]
fn full_e2e_self_test_passes_all_subsystems() {
    let report = run_full_self_test().expect("full E2E self-test must pass");
    assert_eq!(report.passed_count(), 16);
    let text = report.format_summary();
    assert!(text.contains("ALL 16 STAGES PASSED"));
    assert!(text.contains("ML-KEM-1024"));
    assert!(text.contains("PQ Loopback"));
}

#[test]
fn cli_execute_version_help_status_import_route_check() {
    assert_eq!(execute(CliCommand::Help), 0);
    assert_eq!(execute(CliCommand::Version), 0);
    assert_eq!(execute(CliCommand::Status), 0);
    assert_eq!(
        execute(CliCommand::Import {
            uri: "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=reality#T".into()
        }),
        0
    );
    assert_eq!(
        execute(CliCommand::RouteCheck { target: "example.local".into() }),
        0
    );
}

#[test]
fn crypto_benchmarks_run_cleanly() {
    let rows = run_crypto_benchmarks();
    assert!(rows.len() >= 10);
    assert!(rows.iter().all(|r| r.iterations > 0));
}
