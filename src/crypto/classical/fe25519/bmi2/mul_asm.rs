//! Hand-tuned x86_64 BMI2+ADX (`mulx`+`adcx`+`adox`) 4x64-bit multiplication modulo `2^256 - 38`.
//!
//! Kept `#[inline(never)]` as a single compact (~320-byte) L1i-resident kernel so
//! callers avoid `.text` bloat while exploiting dual independent `CF`/`OF` carry chains.

use core::arch::asm;

/// Constant-time 4x64-bit field multiplication `a * b (mod 2^256 - 38)` using
/// true dual-carry `mulx` + `adcx` + `adox` inline assembly (20 `mulx`, 12 GPRs, 0 spills).
///
/// # Safety
/// Caller must ensure the running x86_64 CPU supports both `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
#[inline(never)]
pub(crate) unsafe fn fe64_mul_adx(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (r0, r1, r2, r3): (u64, u64, u64, u64);
    asm!(
        // Row 0: a[0] * b[0..4] -> (r0, r1, r2, r3, r4).
        "mov  rdx, [{a}]",
        "mulx {r1}, {r0}, [{b}]",
        "mulx {r2}, {lo}, [{b} + 8]",
        "add  {r1}, {lo}",
        "mulx {r3}, {lo}, [{b} + 16]",
        "adc  {r2}, {lo}",
        "mulx {r4}, {lo}, [{b} + 24]",
        "adc  {r3}, {lo}",
        "adc  {r4}, 0",

        // Row 1: (r1..r4) += a[1] * b[0..4] -> (r1..r5); r6 = hi, r7 = 0.
        "mov  rdx, [{a} + 8]",
        "xor  {r5:e}, {r5:e}",
        "xor  {r7:e}, {r7:e}",
        "mulx {r6}, {lo}, [{b}]",
        "adcx {r1}, {lo}",
        "adox {r2}, {r6}",
        "mulx {r6}, {lo}, [{b} + 8]",
        "adcx {r2}, {lo}",
        "adox {r3}, {r6}",
        "mulx {r6}, {lo}, [{b} + 16]",
        "adcx {r3}, {lo}",
        "adox {r4}, {r6}",
        "mulx {r6}, {lo}, [{b} + 24]",
        "adcx {r4}, {lo}",
        "adox {r5}, {r6}",
        "adcx {r5}, {r7}",

        // Row 2: (r2..r5) += a[2] * b[0..4] -> (r2..r6); r7 = hi.
        "mov  rdx, [{a} + 16]",
        "xor  {r6:e}, {r6:e}",
        "mulx {r7}, {lo}, [{b}]",
        "adcx {r2}, {lo}",
        "adox {r3}, {r7}",
        "mulx {r7}, {lo}, [{b} + 8]",
        "adcx {r3}, {lo}",
        "adox {r4}, {r7}",
        "mulx {r7}, {lo}, [{b} + 16]",
        "adcx {r4}, {lo}",
        "adox {r5}, {r7}",
        "mulx {r7}, {lo}, [{b} + 24]",
        "adcx {r5}, {lo}",
        "mov  {lo:e}, 0",
        "adox {r6}, {r7}",
        "adcx {r6}, {lo}",

        // Row 3: (r3..r6) += a[3] * b[0..4] -> (r3..r7); {a} dead after load -> hi.
        "mov  rdx, [{a} + 24]",
        "xor  {r7:e}, {r7:e}",
        "mulx {a},  {lo}, [{b}]",
        "adcx {r3}, {lo}",
        "adox {r4}, {a}",
        "mulx {a},  {lo}, [{b} + 8]",
        "adcx {r4}, {lo}",
        "adox {r5}, {a}",
        "mulx {a},  {lo}, [{b} + 16]",
        "adcx {r5}, {lo}",
        "adox {r6}, {a}",
        "mulx {a},  {lo}, [{b} + 24]",
        "adcx {r6}, {lo}",
        "mov  {lo:e}, 0",
        "adox {r7}, {a}",
        "adcx {r7}, {lo}",

        // Reduce 512 -> 256 modulo 2^256 - 38: (r0..r3) += 38 * (r4..r7).
        "mov  edx, 38",
        "xor  {a:e}, {a:e}",
        "mulx {a},  {lo}, {r4}",
        "adcx {r0}, {lo}",
        "adox {r1}, {a}",
        "mulx {a},  {lo}, {r5}",
        "adcx {r1}, {lo}",
        "adox {r2}, {a}",
        "mulx {a},  {lo}, {r6}",
        "adcx {r2}, {lo}",
        "adox {r3}, {a}",
        "mulx {a},  {lo}, {r7}",
        "adcx {r3}, {lo}",
        "mov  {r4:e}, 0",
        "adox {a},  {r4}",
        "adcx {a},  {r4}",

        // Fold top carry (a <= 39) * 38 <= 1482 into (r0..r3) + branchless final wrap.
        "imul {a},  {a}, 38",
        "add  {r0}, {a}",
        "adc  {r1}, 0",
        "adc  {r2}, 0",
        "adc  {r3}, 0",
        "cmovc {r4}, rdx",
        "add  {r0}, {r4}",

        a  = inout(reg) a.as_ptr() => _,
        b  = in(reg) b.as_ptr(),
        r0 = out(reg) r0,
        r1 = out(reg) r1,
        r2 = out(reg) r2,
        r3 = out(reg) r3,
        r4 = out(reg) _,
        r5 = out(reg) _,
        r6 = out(reg) _,
        r7 = out(reg) _,
        lo = out(reg) _,
        out("rdx") _,
        options(pure, readonly, nostack),
    );
    [r0, r1, r2, r3]
}
