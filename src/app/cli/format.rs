//! Deterministic ASCII formatting helpers for CLI dashboards, profile lists, and reports.

use core::fmt::Write as _;

use super::hex_util::strip_ansi_ctrl;
use crate::lowlevel::arch::{
    cpu_features, has_adx, has_sse41, has_sse42, has_ssse3, CpuFeatures,
};
use crate::protocol::{ProxyKind, ServerProfile};

/// Single microbenchmark measurement row.
#[derive(Debug, Clone)]
pub struct BenchRow {
    pub name: &'static str,
    pub iterations: u64,
    pub elapsed_us: u128,
    pub bytes_processed: Option<u64>,
}

impl BenchRow {
    /// Average nanoseconds per operation.
    pub fn ns_per_op(&self) -> f64 {
        if self.iterations == 0 { 0.0 } else { (self.elapsed_us as f64 * 1000.0) / self.iterations as f64 }
    }

    /// Average microseconds per operation.
    pub fn us_per_op(&self) -> f64 { self.ns_per_op() / 1000.0 }

    /// Optional MiB/s throughput when `bytes_processed` is provided.
    pub fn mib_per_sec(&self) -> Option<f64> {
        let bytes = self.bytes_processed?;
        if self.elapsed_us == 0 { return Some(0.0); }
        let secs = self.elapsed_us as f64 / 1_000_000.0;
        Some((bytes as f64 / (1024.0 * 1024.0)) / secs)
    }

    /// Operations per second for non-byte-throughput primitives.
    pub fn ops_per_sec(&self) -> f64 {
        if self.elapsed_us == 0 { 0.0 } else { (self.iterations as f64 * 1_000_000.0) / self.elapsed_us as f64 }
    }
}

/// Formats active ISA extensions and hardware fast-path dispatch lines from explicit flags.
pub fn format_isa_summary(
    cpu: CpuFeatures, ssse3: bool, sse41: bool, sse42: bool, adx: bool,
) -> String {
    let mut isa = Vec::with_capacity(10);
    for (flag, name) in [
        (cpu.avx2, "AVX2"), (cpu.aesni, "AES-NI"), (cpu.pclmul, "PCLMUL"), (cpu.bmi2, "BMI2"),
        (adx, "ADX"), (ssse3, "SSSE3"), (sse41, "SSE4.1"), (sse42, "SSE4.2"),
        (cpu.shani, "SHA-NI"), (cpu.sse2, "SSE2"),
    ] {
        if flag { isa.push(name); }
    }
    let isa_str = if isa.is_empty() { "Portable-Scalar".to_string() } else { isa.join(" ") };
    let aes = if cpu.aesni && cpu.pclmul && ssse3 { "AES-NI+PCLMUL-8x" } else { "Scalar" };
    let chacha = if cpu.avx2 { "AVX2-8x" } else if ssse3 { "SSSE3-4x" } else { "Scalar" };
    let arx = if cpu.avx2 { "AVX2-ChaCha+Poly4x" } else if ssse3 { "SSSE3-ChaCha+Poly4x" } else { "Scalar+Poly4x" };
    let b3 = if cpu.avx2 { "AVX2-8x" } else if sse41 { "SSE4.1" } else if ssse3 { "SSSE3" } else { "Scalar" };
    let shake = if cpu.avx2 { "AVX2-4x" } else { "Scalar" };
    let keccak = if cpu.bmi2 { "BMI1/2-Keccak" } else { "Scalar" };
    let kem = if cpu.avx2 { "AVX2-NTT+4x+Codec" } else { "Scalar" };
    let x25519 = if cpu.bmi2 && adx { "BMI2+ADX-asm" } else { "Scalar" };

    format!(
        "Active CPU ISA : {isa_str}\n\
         SIMD Dispatch  : AES={aes} ChaCha={chacha} BLAKE3={b3}\n\
         PQ/ECC Dispatch: SHAKE-x4={shake} ML-KEM={kem} X25519={x25519}\n\
         AsmOpt Kernels : AEAD={arx} Keccak={keccak} Codec=SWAR-LZ4\n"
    )
}

/// Detects runtime CPU capabilities and formats the benchmark hardware banner.
pub fn format_cpu_isa_banner() -> String {
    format_isa_summary(cpu_features(), has_ssse3(), has_sse41(), has_sse42(), has_adx())
}

/// Formats benchmark results into an aligned plain-text hardware-vs-protocol report.
pub fn format_bench_table(rows: &[BenchRow]) -> String {
    let mut out = String::from("=== new_hpw Hardware-Accelerated Cryptographic Benchmark Suite ===\n");
    out.push_str(&format_cpu_isa_banner());
    out.push_str(
        "Operation                           |    Iters |     us/op | Throughput\n\
         ------------------------------------+----------+-----------+----------------\n",
    );
    let mut total_us: u128 = 0;
    for row in rows {
        total_us = total_us.saturating_add(row.elapsed_us);
        let tp = match row.mib_per_sec() {
            Some(mib) => format!("{mib:>9.2} MiB/s"),
            None => format!("{:>10.1} op/s", row.ops_per_sec()),
        };
        let _ = writeln!(out, "{:<35} | {:>8} | {:>9.3} | {}", row.name, row.iterations, row.us_per_op(), tp);
    }
    let total_ms = total_us as f64 / 1000.0;
    let _ = write!(
        out,
        "------------------------------------+----------+-----------+----------------\n\
         Note: s+o = seal+open (2x1408B/iter => per-dir MiB/s); s+v = sign+verify\n\
         Total timed work: {total_ms:.1} ms across {} suites\n",
        rows.len()
    );
    out
}

/// Formats a single TCP/UDP ping latency line.
pub fn format_ping_line(target: &str, rtt_ms: Result<f64, &str>) -> String {
    match rtt_ms {
        Ok(ms) => format!("[OK]   {target:<32} rtt={ms:.2} ms"),
        Err(reason) => format!("[FAIL] {target:<32} err={reason}"),
    }
}

/// Formats stored profiles for `--list`, including balancer/outbound badges for `XrayJson`.
pub fn format_profile_list(list: &[&ServerProfile]) -> String {
    if list.is_empty() {
        return "No profiles stored (0 profiles).\n".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(out, "{:<18} {:<12} {:<24} {:<26} SECURITY", "ID", "KIND", "NAME", "ENDPOINT");
    for p in list {
        let info = strip_ansi_ctrl(&format_profile_security(p));
        let id = strip_ansi_ctrl(&p.id);
        let name = strip_ansi_ctrl(&p.name);
        let ep = strip_ansi_ctrl(&format!("{}:{}", p.host, p.port));
        let _ = writeln!(out, "{id:<18} {:<12?} {name:<24} {ep:<26} {info}", p.kind);
    }
    let _ = writeln!(out, "Total: {} profile(s)", list.len());
    out
}

fn format_profile_security(p: &ServerProfile) -> String {
    if p.kind == ProxyKind::XrayJson {
        let mut badge = Vec::with_capacity(2);
        if let Some(bal) = p.get_extra("balancers_count").filter(|v| !v.is_empty() && *v != "0") {
            match p.get_extra("balancer_types").filter(|v| !v.is_empty()) {
                Some(types) => badge.push(format!("{bal} bal: {types}")),
                None => badge.push(format!("{bal} bal")),
            }
        }
        if let Some(ob) = p.get_extra("outbounds_count").filter(|v| !v.is_empty() && *v != "0") {
            badge.push(format!("{ob} ob"));
        }
        if !badge.is_empty() {
            return format!("xray-json [{}]", badge.join(" | "));
        }
        return if p.security.is_empty() { "xray-json".to_owned() } else { p.security.clone() };
    }
    if p.security.is_empty() { "none".to_owned() } else { p.security.clone() }
}
