//! Hand-tuned x86_64 BMI2+ADX (`mulx`+`adcx`+`adox`) 4x64-bit squaring modulo `2^256 - 38`.
//!
//! Exploits symmetry (6 off-diagonal + 4 diagonal + 4 reduction = 14 `mulx` total) with
//! fused `adcx` doubling and `adox` diagonal accumulation, plus an in-place looped
//! `fe64_sq_n_adx` kernel for zero-overhead `pow2k` chains in Fermat inversion.

use core::arch::asm;

macro_rules! sq_kernel {
    ($prefix:tt, $suffix:tt, [$($named:tt)*], options($($opts:ident),*)) => {
        asm!(
            $prefix,
            // Off-diagonal row a0: a0 * (a1, a2, a3) -> (r1..r4); rdx already holds a0.
            "mulx {r2}, {r1}, [{a} + 8]",
            "mulx {r3}, {lo}, [{a} + 16]",
            "add  {r2}, {lo}",
            "mulx {r4}, {lo}, [{a} + 24]",
            "adc  {r3}, {lo}",
            "adc  {r4}, 0",

            // Off-diagonal row a1: (r3..r4) += a1 * (a2, a3) -> (r3..r5); r0 = hi, r6 = 0.
            "mov  rdx, [{a} + 8]",
            "xor  {r5:e}, {r5:e}",
            "xor  {r6:e}, {r6:e}",
            "mulx {r0}, {lo}, [{a} + 16]",
            "adcx {r3}, {lo}",
            "adox {r4}, {r0}",
            "mulx {r0}, {lo}, [{a} + 24]",
            "adcx {r4}, {lo}",
            "adox {r5}, {r0}",
            "adcx {r5}, {r6}",

            // Off-diagonal term a2 * a3 -> accumulate into (r5, r6).
            "mov  rdx, [{a} + 16]",
            "mulx {r6}, {lo}, [{a} + 24]",
            "add  {r5}, {lo}",
            "adc  {r6}, 0",

            // Fused double (CF via adcx) + diagonal squares a0^2..a3^2 (OF via adox).
            "xor  {r7:e}, {r7:e}",
            "mov  rdx, [{a}]",
            "mulx rdx,  {r0}, rdx",
            "adcx {r1}, {r1}",
            "adox {r1}, rdx",
            "mov  rdx, [{a} + 8]",
            "mulx rdx,  {lo}, rdx",
            "adcx {r2}, {r2}",
            "adox {r2}, {lo}",
            "adcx {r3}, {r3}",
            "adox {r3}, rdx",
            "mov  rdx, [{a} + 16]",
            "mulx rdx,  {lo}, rdx",
            "adcx {r4}, {r4}",
            "adox {r4}, {lo}",
            "adcx {r5}, {r5}",
            "adox {r5}, rdx",
            "mov  rdx, [{a} + 24]",
            "mulx rdx,  {lo}, rdx",
            "adcx {r6}, {r6}",
            "adox {r6}, {lo}",
            "adcx {r7}, {r7}",
            "adox {r7}, rdx",

            // Reduce 512 -> 256 modulo 2^256 - 38: (r0..r3) += 38 * (r4..r7).
            "mov  edx, 38",
            "xor  {lo:e}, {lo:e}",
            "mulx {r4}, {lo}, {r4}",
            "adcx {r0}, {lo}",
            "adox {r1}, {r4}",
            "mulx {r5}, {lo}, {r5}",
            "adcx {r1}, {lo}",
            "adox {r2}, {r5}",
            "mulx {r6}, {lo}, {r6}",
            "adcx {r2}, {lo}",
            "adox {r3}, {r6}",
            "mulx {r7}, {lo}, {r7}",
            "adcx {r3}, {lo}",
            "mov  {r4:e}, 0",
            "adox {r7}, {r4}",
            "adcx {r7}, {r4}",

            // Fold top carry (r7 <= 39) * 38 <= 1482 + branchless final wrap.
            "imul {r7}, {r7}, 38",
            "add  {r0}, {r7}",
            "adc  {r1}, 0",
            "adc  {r2}, 0",
            "adc  {r3}, 0",
            "cmovc {r4}, rdx",
            $suffix,
            $($named)*
            r4 = out(reg) _,
            r5 = out(reg) _,
            r6 = out(reg) _,
            r7 = out(reg) _,
            lo = out(reg) _,
            out("rdx") _,
            options($($opts),*),
        )
    };
}

/// Constant-time 4x64-bit field squaring `a^2 (mod 2^256 - 38)` in 14 `mulx` (11 GPRs).
///
/// # Safety
/// Caller must ensure the running x86_64 CPU supports both `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
#[inline(never)]
pub(crate) unsafe fn fe64_sq_adx(a: &[u64; 4]) -> [u64; 4] {
    let (r0, r1, r2, r3): (u64, u64, u64, u64);
    sq_kernel!(
        "mov  rdx, [{a}]",
        "add  {r0}, {r4}",
        [a = in(reg) a.as_ptr(), r0 = out(reg) r0, r1 = out(reg) r1, r2 = out(reg) r2, r3 = out(reg) r3,],
        options(pure, readonly, nostack)
    );
    [r0, r1, r2, r3]
}

/// Perform `n` consecutive constant-time squarings `*a = (*a)^(2^n) (mod 2^256 - 38)`
/// inside a single tight BMI2+ADX assembly loop (public `n`, 12 GPRs).
///
/// # Safety
/// Caller must ensure the running x86_64 CPU supports both `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
#[inline(never)]
pub(crate) unsafe fn fe64_sq_n_adx(a: &mut [u64; 4], n: u32) {
    if n == 0 {
        return;
    }
    sq_kernel!(
        "mov  rdx, [{a}]\n2:",
        "add  {r0}, {r4}\n\
         mov  [{a}],      {r0}\n\
         mov  [{a} + 8],  {r1}\n\
         mov  [{a} + 16], {r2}\n\
         mov  [{a} + 24], {r3}\n\
         mov  rdx, {r0}\n\
         sub  {n}, 1\n\
         jnz  2b",
        [a = in(reg) a.as_mut_ptr(), n = inout(reg) n as u64 => _, r0 = out(reg) _, r1 = out(reg) _, r2 = out(reg) _, r3 = out(reg) _,],
        options(nostack)
    );
}
