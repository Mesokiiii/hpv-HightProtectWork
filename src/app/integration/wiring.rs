//! End-to-end self-test orchestrator exercising all 19 peer subsystems.

use std::time::Instant;

use super::stages;

/// Result of a single subsystem verification stage inside `run_full_self_test`.
#[derive(Debug, Clone)]
pub struct StageResult {
    pub name: &'static str,
    pub detail: String,
    pub elapsed_us: u128,
}

/// Complete report returned by `run_full_self_test`.
#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub stages: Vec<StageResult>,
    pub total_us: u128,
}

impl SelfTestReport {
    /// Returns the number of stages that passed.
    pub fn passed_count(&self) -> usize {
        self.stages.len()
    }

    /// Formats a deterministic multi-line summary for CLI `--self-test`.
    pub fn format_summary(&self) -> String {
        let mut out = String::from("=== new_hpw End-to-End Post-Quantum Self-Test ===\n");
        for (idx, st) in self.stages.iter().enumerate() {
            out.push_str(&format!(
                "[{:02}] PASS {:<28} ({:>6} us) — {}\n",
                idx + 1,
                st.name,
                st.elapsed_us,
                st.detail
            ));
        }
        out.push_str(&format!(
            "ALL {} STAGES PASSED in {:.2} ms\n",
            self.stages.len(),
            self.total_us as f64 / 1000.0
        ));
        out
    }
}

/// Runs a named stage and times it, converting any failure into an attributed `String`.
pub(crate) fn run_stage<F>(name: &'static str, f: F) -> Result<StageResult, String>
where
    F: FnOnce() -> Result<String, String>,
{
    let t0 = Instant::now();
    let detail = f().map_err(|e| format!("stage [{name}] failed: {e}"))?;
    Ok(StageResult {
        name,
        detail,
        elapsed_us: t0.elapsed().as_micros(),
    })
}

/// Executes a real end-to-end verification across every subsystem of `new_hpw`:
/// LowLevel -> Hash -> Symmetric -> X25519 -> ML-KEM-1024 -> HybridSig ->
/// Cascaded Envelope -> PQ Tunnel loopback -> Packet/NAT -> SOCKS5/DPI ->
/// URI/Sub -> Routing -> Auth IPC -> WAL Storage -> Signed Updater -> Runtime/OS.
pub fn run_full_self_test() -> Result<SelfTestReport, String> {
    let start = Instant::now();
    let mut results = Vec::with_capacity(16);

    stages::crypto_stage::run_all(&mut results)?;
    stages::net_stage::run_all(&mut results)?;
    stages::sys_stage::run_all(&mut results)?;

    Ok(SelfTestReport {
        stages: results,
        total_us: start.elapsed().as_micros(),
    })
}
